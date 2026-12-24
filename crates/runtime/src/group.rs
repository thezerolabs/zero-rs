//! A runtime that runs as one replica of a replication group.
//!
//! Each partition of such a runtime is a replica of its partition's group:
//! the same partition on every node of the group. Its thread drives the
//! replica's protocol (`zr_cluster::Replica`) and the engine's [`Member`]
//! beside it, in the order the simulator checks (D345): after every call
//! into the replica the member is brought in line, and then what the
//! replica asked for is carried out. Messages for peers go to the
//! [`PeerLinks`]; operations for the disk go to a thread of the partition's
//! own, which runs them on the partition's log store ([`BatchStore`] or
//! [`SegmentStore`]) and hands each report back in strict log order, grouping
//! contiguous segment appends in flight while acknowledging only the unbroken
//! durable prefix. Whatever arrives
//! from either is put in the partition's inbox before the partition is
//! woken through `PartShared::wake`, so that a peer's acknowledgement
//! reaches a primary that sleeps at once (D352).
//!
//! A primary builds its engine from a copy of its standby: a second copy
//! of the partition that the follower thread feeds with what the group
//! committed, and that takes the snapshots. An application whose partition
//! cannot be copied gets an engine that replays the whole log (D353).
//! Whatever reads the log, the standby, views, sinks and subscriptions
//! catching up, reads it behind the replica's read point, never past what
//! the group committed.
//!
//! The standby's snapshots let the log go: the replica learns of each one
//! the standby saves, which it can send a peer that needs it, and releases
//! the batches that neither the snapshot before it nor a view or a sink
//! still needs (D366). A snapshot a peer sends travels over the same
//! links, and once the replica has installed it the standby starts again
//! from it (D379).
//!
//! The replica's time is the monotonic time of the runtime's [`Clock`], and
//! nothing a command or a query needs on its way waits for a tick: a batch
//! is written, sent, acknowledged and committed on what arrives from the
//! peers and the disk alone, each of which wakes the partition. A tick only
//! lets time pass, for heartbeats, timeouts and what is sent again
//! (D388).
//!
//! What a replica's disk work costs is counted where its store calls its
//! directories and files, and where the disk thread runs an operation:
//! the store is handed directories that count and time each creation,
//! write, sync and listing on their way through (DX22001). A store that
//! keeps its batches another way fills the same counters. The readers of
//! the log are handed its directory so that their listings of it are
//! counted too (DX22021).
//!
//! What the replica's threads hand each other is counted here too, where
//! the partition hands something on or takes something: the messages it
//! gives the links and those delivered to it, the operations it gives its
//! disk thread and the reports it takes back, and the wake-ups that takes
//! (DX22013). Nothing of it locks or allocates, and the clock is read for
//! a disk operation or a thread found asleep, never for a message
//! (DX22016).

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak, mpsc as std_mpsc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use zr_archive::{SecondCopy, SegmentMeta};
use zr_base::{TaggedCommand, crc32c, mpsc};
use zr_cluster::{
    AddressUse, AreaMark, BlobConfig as ClusterBlobConfig, BlobCopier, BlobMembers, BlobMessage,
    BlobOutput, BlobStart, BlobWholeQuestion, Body, Boot, Bounded, ChangeAccepted, ChangeError,
    Config as ReplicaConfig, DEFAULT_INCARNATION_AUTO_WINDOW_MS, DiskDone, DiskOp,
    FoundIncarnation, GroupArea, GroupRecord, IncarnationCause, IncarnationChange, JoinDecision,
    MAX_AREA_ADDRESSES, MAX_REPLICAS, Member as ClusterMember, MemberAddress, MemberChange,
    MemberRole, Members, MemoryAcks, MemoryStats, Message, NO_NODE, OnLoss, OpenReader, Output,
    ReadOnlyFence, ReadOnlyFenceStats, ReadPoint, Replica, ReplicaEvent, Role, SnapDone, SnapId,
    SnapOp, SnapWriteOutcome, StorePosition, TransferStatus, Versions, check_join, retired_notice,
    valid_address,
};
use zr_core::placement::{
    Address as PlacementAddress, Entry as PlacementEntry, Member as PlacementMember, NodeEntry,
    Table as PlacementTable, USE_ADMIN, USE_CLIENT, USE_PEER,
};
use zr_core::{
    App, BlobStore, Hooks, IdemDeriver, LogError, LogReader, Lsn, Nanos, PartitionId,
    PartitionRule, Partitioner, Projection, Promise, Records, Refusal, RefusalCode, RefusalRoute,
    RoutingSeed, Sink, SinkMode, SnapshotStore, StateStore, StateVersion, StoreError, Timestamp,
    ViewStore,
};
use zr_engine::{
    BlobPinFollower, BlobPins, Caller, CatchUpFollower, Core, Durability, EngineConfig,
    EngineError, EngineStats, Follower, Member, Outcome, Replica as Standby, SharedBlobStore,
    SinkLead, ViewFollower, Wanted,
};
use zr_io::{Clock, Dir, File, IoBuf, Pending};
use zr_state::cache::BlockCache;
use zr_state::disk::{DiskOpenError, SharedCacheTracker};
use zr_state::ladder::LadderError;
use zr_state::listing::{DeviceRecord, RateSource};
use zr_state::merge::{DeviceCounters, PROVISIONAL_RATE_CAP_BPS, SweepHold};
use zr_state::reader::{cleanup_export_dir, default_export_bytes};
use zr_state::transfer::{DiskRoomLedger, load_progress};
use zr_state::{DiskStore, DiskStoreConfig, DiskStoreSealing, DiskVersion, ViewPool};
use zr_store::FileSnapshotStore;
use zr_store::batches::{BatchStore, batch_of};
use zr_store::segments::{
    DEFAULT_MAX_GROUP_BATCHES, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_IN_FLIGHT_BYTES,
    MAX_SEGMENT_UNITS, SegmentConfig, SegmentStore, Shape, pool_of, segment_of,
};
use zr_wal::segments::{MIN_SEGMENT_UNITS, ReplicaSegment};
use zr_wal::{
    CopyStatus, LogSecret, SUPERBLOCK_MARK_NAME, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, StoreKind,
    Superblock, SuperblockWireVersions, read_superblock_segment_secret, verify_superblock,
};

use crate::admin::{
    AcceptLossResult, ActiveMembers, AdminCommand, AdminHandle, AdminOutcome, AdminQueue,
    ExpectedChange, ForgetResult, JoinResult, LearnerMove, LearnerMoveInfo, MembershipError,
    NewGroupResult, PartitionMembers, PartitionSlotState, PublishedNode, RebuildViewResult,
    check_forget_quorum, forget_target_record, run_worker,
};
use crate::archive::{
    ARCHIVE_CAUSE, ArchiveFollowerConfig, ArchiveFollowerHealth, ArchiveFollowerStats,
    ArchivePeerContext, ArchiveRole, ArchiveScrubOutcome, DEFAULT_SERVED_CACHE_BYTES,
    DEFAULT_SERVED_CACHE_ENTRIES, PartitionArchive, PeerFetchOutcome, ServedSegmentCache,
    archive_overloaded_refusal,
};
use crate::blob::{
    self, BlobControlEvent, BlobShared, GroupBlobs, GroupBlobsInit, PartitionBlobCounters,
    PartitionBlobHub, PartitionBlobOutputs, PartitionBlobStartInput, PartitionWholeReport,
    apply_partition_blob_start,
};
use crate::fleet::{FleetBlock, FleetHintStats, FleetMember, load_fleet_hints};
use crate::gossip::{
    GossipConfig, GossipOutbound, GossipStats, PlacementGossip, PlacementSnapshot,
};
use crate::transfer::{
    DEFAULT_DEVICE_RATE_BPS, DEFAULT_LINK_RATE_BPS, DeviceTransferConfig, DiskTransferHub,
    PartitionTransferHandle, SnapReadResult,
};

use crate::catchup::deliver as deliver_item;
use crate::config::{Profile, RuntimeConfig};
use crate::drr::{PartitionDrr, request_namespace};
use crate::edge::{EdgeEvent, EdgeRelease};
use crate::error::RuntimeError;
use crate::events::{EventKind, EventLevel};
use crate::follow::{
    self, DiskStandby, FollowerInbox, FollowerLagTable, GroupPinCap, OpenedViewsStart,
    PartFollowers, RebuildableViewCell, SharedProjection, ViewMeta, ViewSeed, open_view,
};
use crate::held::{Lease, Thread};
use crate::links::{Inbound, KeyPlacement, PeerLinks};
use crate::load::{
    self, FollowerTables, LoaderInbox, LoaderPart, PartitionTables, SharedDeviceState,
    TablesConfig, TablesShared,
};
use crate::partition::{
    StagedSubscribe, begin_priority_admission_tick, build_staging_queues, guarded,
    resolve_command_promise, resolve_read_point,
};
use crate::priority_admission::{
    PriorityAdmissionController, request_admission_class, request_write_criticality,
};
use crate::request::{Request, Stamped, Token};
use crate::resident::{
    DoneSignal, IDLE_POLL_EVERY, PollMode, Resident, ResidentClose, ResidentExit,
};
use crate::runtime::{
    MakeSink, MakeView, Notes, Runtime, View, check_sink_caps, check_sink_modes, check_view_caps,
    note, open_sink, touch_local,
};
use crate::shared::{
    AWAKE, DEFAULT_FENCE_WAIT, EmbeddedShare, FenceSide, IN_POLL, PARKED, PartShared, PeerDrops,
    RuntimeWatermarkState, Shared, ViewEntry, from_embedding, later, no_replica, shutting_down,
};
use crate::stats::{AtomicDiskStats, AtomicGroupStats, DiskCall, FollowerKind, GroupStats, bump};
use crate::storage::Storage;
use crate::stream::Offer;
use crate::system::{SystemShared, SystemSide};
use crate::watch::Stall;

/// Default maximum concurrent learner replicas held by one node at once (`2`).
pub const DEFAULT_MAX_MOVES: usize = 2;

/// Optional per-partition archive directory factory and second-copy configuration
/// attached to [`GroupConfig`].
type ArchiveDirFactory = Arc<dyn Fn(PartitionId) -> Result<Arc<dyn Dir>, io::Error> + Send + Sync>;

#[derive(Clone)]
struct GroupArchiveConfig {
    base: ArchiveFollowerConfig,
    open_dir: Option<ArchiveDirFactory>,
    second_copy: Option<Arc<dyn SecondCopy>>,
}

impl fmt::Debug for GroupArchiveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupArchiveConfig")
            .field("base", &self.base)
            .field("custom_dir", &self.open_dir.is_some())
            .field("second_copy", &self.second_copy.is_some())
            .finish()
    }
}

/// How a runtime joins a replication group. Given to
/// [`Builder::group`](crate::Builder::group).
#[derive(Clone)]
pub struct GroupConfig {
    /// The group's identity, which every message between its replicas
    /// carries. Messages of another group are dropped. Not 0.
    pub cluster_id: u64,
    /// This node's number in the group, from 0.
    pub me: u16,
    /// How many replicas the group has: 3 or 5, or 1 for a group of one.
    pub replicas: u16,
    /// The group's routing seed, which places every key in a partition, the
    /// same on every node. Made once for the group, with
    /// [`draw_routing_seed`](crate::draw_routing_seed), and given to each
    /// node with the rest of its configuration; a node never makes one.
    /// [`RoutingSeed::NONE`] is the placement of a group whose storage was
    /// made before seeds. A node whose storage keeps another seed is refused
    /// at start, by name.
    pub routing_seed: RoutingSeed,
    /// Whether this node may start a new group: a partition whose storage
    /// was never formatted is formatted, as view 0 with nothing in its log.
    /// Without it, such a partition learns the group's state from the
    /// others (D311). Set it on every node for the first start of a new
    /// group, and only then: a node whose disk was lost must recover from
    /// the others, never start afresh (D354).
    pub new_group: bool,
    /// How many messages from peers wait for each partition before more
    /// are dropped, as a network may drop them. Must be greater than zero.
    pub inbox: usize,
    /// How many bytes of messages from peers wait for each partition
    /// before more are dropped. A message longer than this is taken only
    /// when none waits. Must be greater than zero.
    pub inbox_bytes: usize,
    /// How many operations wait for each partition's disk. An operation
    /// past that fails, and the replica stops as it does after a failed
    /// write. Must be at least `rc.checked_max_disk_ops() +
    /// rc.snapshot_window.max(32)`.
    pub disk_queue: usize,
    /// Changes the settings of the partitions' replicas: their timers and
    /// their bounds. The default leaves them as [`ReplicaConfig::new`] made
    /// them.
    pub tune: fn(&mut ReplicaConfig),
    /// How long after the latest time as of which this node held every
    /// system record its group had committed of partition 0 its copy of
    /// them is fresh ([`System`](crate::System)): what a token check that
    /// waits for a fresh copy allows for a revocation it has not heard of.
    /// `None`, the default: four of partition 0's heartbeats.
    pub fresh_within: Option<Duration>,
    /// Maximum upload offers waiting for peer blob durability quorum at once
    /// before further uploads are refused as overloaded. Default `256`.
    pub blob_offers: usize,
    /// Maximum incoming blob bodies copied from peers concurrently. Default `4`.
    pub blob_transfers: usize,
    /// Maximum chunks requested ahead per incoming blob transfer. Default `4`.
    pub blob_window: usize,
    /// How long a group blob upload offer or remote load waits without peer
    /// progress before timing out as overloaded. Default `5 s`.
    pub blob_copy_timeout: Duration,
    /// Maximum client blob loads waiting on a remote peer fetch at once before
    /// further remote loads are refused as overloaded. Default `64`.
    pub blob_fetch_waiting: usize,
    /// Maximum peer blob messages queued in the copier inbox before excess
    /// frames are dropped and counted without blocking consensus messages.
    /// Default `4096`.
    pub blob_inbox: usize,
    /// Maximum total wire bytes queued in the copier inbox before excess
    /// frames are dropped and counted. A single frame longer than this is
    /// accepted only when the inbox is empty. Default `16 MiB`.
    pub blob_inbox_bytes: usize,
    /// Optional subset of partitions to start immediately during startup.
    /// `None` (the default) starts every non-retired partition `0..partitions`.
    initial_partitions: Option<Vec<PartitionId>>,
    /// Replica log store selection and segment-store tuning for newly formatted
    /// replicas (existing directories always auto-detect their store kind from
    /// the superblock).
    segment: SegmentStoreOptions,
    /// When `true`, start without a static formation list: discover partitions,
    /// peers, and addresses from superblocks on disk alone, leaving unformatted
    /// partition slots empty until joined or formed live.
    discover_only: bool,
    /// Explicit formation member list (with addresses) used when formatting a
    /// new group with epoch-0 superblock group areas.
    formation_members: Option<Vec<ClusterMember>>,
    /// This node's own advertised listener addresses by use (peer, client, admin).
    addresses: Vec<MemberAddress>,
    /// Opt-in replicated-memory acknowledgement mode. Defaults to
    /// [`MemoryAcks::Off`].
    pub memory_acks: MemoryAcks,
    /// Default promise applied to commands from capable clients that leave the
    /// promise bit clear. Clients that cannot read promises always receive
    /// [`Promise::Durable`]. Defaults to [`Promise::Durable`].
    pub default_promise: Promise,
    /// Whether this replica allows automatic incarnation opening when every
    /// voting member of the epoch is present and anchored after a whole-group
    /// power cut while exposed. Defaults to [`OnLoss::Automatic`].
    pub on_loss: OnLoss,
    /// Minimum wall-clock time in milliseconds after the latest prior
    /// incarnation's decision time before a collector may open a new
    /// incarnation automatically. Defaults to
    /// [`DEFAULT_INCARNATION_AUTO_WINDOW_MS`] (1 h).
    pub incarnation_auto_window_ms: u64,
    /// Optional explicit quorum of voting members carrying the operator's
    /// `accept_loss` flag required to waive the memory view-change rule in one
    /// view. `None` uses a strict majority (`f + 1`).
    pub restart_quorum: Option<usize>,
    /// Maximum concurrent learner replicas held by this node at once.
    ///
    /// Enforced under a node-wide admission lock on [`Runtime::join`]
    /// ([`DEFAULT_MAX_MOVES`], `2`): a join that would create another learner
    /// past this bound is refused with [`MembershipError::Overloaded`], while
    /// an idempotent re-join for an already-held learner on the same partition
    /// succeeds.
    pub max_moves: usize,
    /// Optional per-partition immutable segment archive setup (`None` disables
    /// archiving on group replicas).
    archive: Option<GroupArchiveConfig>,
    /// Optional shared per-device disk checkpoint transfer hub (`None` disables
    /// transfer hooks on group replicas).
    transfer_hub: Option<Arc<DiskTransferHub>>,
    /// Timing and framing settings for node-wide [`PlacementGossip`].
    gossip: GossipConfig,
    /// Peer wire protocol version range supported by VSR replicas for two-phase
    /// superblock rolling upgrades (defaults to [`Versions::KNOWN`]).
    wire_versions: Versions,
    /// Maximum cumulative encoded payload bytes permitted for a single peer
    /// view snapshot transfer (defaults to `256 MiB`).
    view_transfer_max_bytes: usize,
}

impl fmt::Debug for GroupConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupConfig")
            .field("cluster_id", &self.cluster_id)
            .field("me", &self.me)
            .field("replicas", &self.replicas)
            .field("routing_seed", &self.routing_seed)
            .field("new_group", &self.new_group)
            .field("inbox", &self.inbox)
            .field("inbox_bytes", &self.inbox_bytes)
            .field("disk_queue", &self.disk_queue)
            .field("fresh_within", &self.fresh_within)
            .field("blob_offers", &self.blob_offers)
            .field("blob_transfers", &self.blob_transfers)
            .field("blob_window", &self.blob_window)
            .field("blob_copy_timeout", &self.blob_copy_timeout)
            .field("blob_fetch_waiting", &self.blob_fetch_waiting)
            .field("blob_inbox", &self.blob_inbox)
            .field("blob_inbox_bytes", &self.blob_inbox_bytes)
            .field("initial_partitions", &self.initial_partitions)
            .field("segment", &self.segment)
            .field("discover_only", &self.discover_only)
            .field("formation_members", &self.formation_members)
            .field("addresses", &self.addresses)
            .field("memory_acks", &self.memory_acks)
            .field("default_promise", &self.default_promise)
            .field("on_loss", &self.on_loss)
            .field(
                "incarnation_auto_window_ms",
                &self.incarnation_auto_window_ms,
            )
            .field("restart_quorum", &self.restart_quorum)
            .field("max_moves", &self.max_moves)
            .field("archive", &self.archive)
            .field("transfer_hub", &self.transfer_hub.is_some())
            .field("gossip", &self.gossip)
            .field("wire_versions", &self.wire_versions)
            .field("view_transfer_max_bytes", &self.view_transfer_max_bytes)
            .finish()
    }
}

/// Default size of each pre-written replica segment file (`4 MiB`).
const DEFAULT_REPLICA_SEGMENT_BYTES: u64 = 4 << 20;
/// Default number of released replica segments zeroed in place and pooled for reuse.
const DEFAULT_REPLICA_REUSE_SEGMENTS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SegmentStoreOptions {
    enabled: bool,
    segment_bytes: u64,
    reuse_segments: usize,
    data_sync_writes: bool,
    group_appends: bool,
    direct_io: bool,
    max_in_flight: usize,
    max_group_batches: usize,
    max_in_flight_bytes: usize,
    secret: Option<u64>,
    shape_override: Option<Shape>,
}

impl Default for SegmentStoreOptions {
    fn default() -> SegmentStoreOptions {
        SegmentStoreOptions {
            enabled: false,
            segment_bytes: DEFAULT_REPLICA_SEGMENT_BYTES,
            reuse_segments: DEFAULT_REPLICA_REUSE_SEGMENTS,
            data_sync_writes: true,
            group_appends: true,
            direct_io: false,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_group_batches: DEFAULT_MAX_GROUP_BATCHES,
            max_in_flight_bytes: DEFAULT_MAX_IN_FLIGHT_BYTES,
            secret: None,
            shape_override: None,
        }
    }
}

fn as_is(_: &mut ReplicaConfig) {}

impl GroupConfig {
    /// Replica `me` of the group `cluster_id` of `replicas` replicas, whose
    /// keys are placed with `routing_seed`, with the usual settings.
    ///
    /// This is the address-less formation shorthand: members `0..replicas`
    /// with no peer link addresses in the group's record. Such a group can
    /// never add, remove, replace or re-address a member; every
    /// [`Runtime::change`](crate::Runtime::change) is refused naming that
    /// cause (issue #252). To keep membership changes open, form the group
    /// with [`Self::with_formation_members`], giving every member its
    /// [`AddressUse::Peer`](zr_cluster::AddressUse::Peer) address.
    pub fn new(cluster_id: u64, me: u16, replicas: u16, routing_seed: RoutingSeed) -> GroupConfig {
        GroupConfig {
            cluster_id,
            me,
            replicas,
            routing_seed,
            new_group: false,
            inbox: 8192,
            inbox_bytes: 64 << 20,
            disk_queue: 1 << 14,
            tune: as_is,
            fresh_within: None,
            blob_offers: 256,
            blob_transfers: 4,
            blob_window: 4,
            blob_copy_timeout: Duration::from_secs(5),
            blob_fetch_waiting: 64,
            blob_inbox: 4096,
            blob_inbox_bytes: 16 << 20,
            initial_partitions: None,
            segment: SegmentStoreOptions::default(),
            discover_only: false,
            formation_members: None,
            addresses: Vec::new(),
            memory_acks: MemoryAcks::Off,
            default_promise: Promise::Durable,
            on_loss: OnLoss::Automatic,
            incarnation_auto_window_ms: DEFAULT_INCARNATION_AUTO_WINDOW_MS,
            restart_quorum: None,
            max_moves: DEFAULT_MAX_MOVES,
            archive: None,
            transfer_hub: None,
            gossip: GossipConfig::default(),
            wire_versions: Versions::KNOWN,
            view_transfer_max_bytes: VIEW_TRANSFER_MAX_BYTES,
        }
    }

    /// Starts this node (`me`) in cluster `cluster_id` without a fixed
    /// formation member list.
    ///
    /// Partitions whose superblocks carry a durable group area start
    /// automatically, publishing their peer addresses to the runtime's address
    /// book; retired superblocks remain tombstones answering lower-epoch
    /// notices; unformatted slots remain empty until joined as learners
    /// ([`Runtime::join`]) or formed live ([`Runtime::new_group`]).
    pub fn node(cluster_id: u64, me: u16, routing_seed: RoutingSeed) -> GroupConfig {
        let mut cfg = GroupConfig::new(cluster_id, me, 0, routing_seed);
        cfg.discover_only = true;
        cfg
    }

    /// Supplies an explicit epoch-0 formation member list (including member
    /// addresses). When `new_group` is set, each newly formatted partition
    /// writes this epoch-0 record into both copies of its superblock so later
    /// restarts can boot with [`GroupConfig::node`] without repeating the list.
    pub fn with_formation_members(mut self, members: Vec<ClusterMember>) -> Self {
        if self.replicas == 0 {
            self.replicas = u16::try_from(members.len()).unwrap_or(u16::MAX);
        }
        self.formation_members = Some(members);
        self
    }

    /// Configures one advertised listener address for this node, replacing any
    /// earlier address configured for the same [`AddressUse`].
    pub fn with_address(mut self, address: MemberAddress) -> Self {
        if let Some(existing) = self
            .addresses
            .iter_mut()
            .find(|a| a.use_kind == address.use_kind)
        {
            existing.address = address.address;
        } else {
            self.addresses.push(address);
        }
        self
    }

    /// Configures this node's advertised peer link address (`"host:port"`).
    /// Validated when the runtime starts.
    pub fn with_peer_address(self, address: impl Into<String>) -> Self {
        self.with_address(MemberAddress {
            use_kind: AddressUse::Peer,
            address: address.into(),
        })
    }

    /// Configures this node's advertised native client address (`"host:port"`).
    /// Validated when the runtime starts.
    pub fn with_client_address(self, address: impl Into<String>) -> Self {
        self.with_address(MemberAddress {
            use_kind: AddressUse::Client,
            address: address.into(),
        })
    }

    /// Configures this node's advertised administration HTTP address
    /// (`"host:port"`). Validated when the runtime starts.
    pub fn with_admin_address(self, address: impl Into<String>) -> Self {
        self.with_address(MemberAddress {
            use_kind: AddressUse::Admin,
            address: address.into(),
        })
    }

    /// Configured advertised addresses of this node.
    pub fn addresses(&self) -> &[MemberAddress] {
        &self.addresses
    }

    /// Sets the maximum number of concurrent learner replicas this node admits
    /// via [`Runtime::join`] (default [`DEFAULT_MAX_MOVES`]).
    pub fn with_max_moves(mut self, max_moves: usize) -> Self {
        self.max_moves = max_moves;
        self
    }

    /// Configures the peer wire protocol version range supported by this node's
    /// VSR replicas for two-phase superblock rolling upgrades (defaults to
    /// [`Versions::KNOWN`]).
    pub fn with_wire_versions(mut self, versions: Versions) -> Self {
        self.wire_versions = versions;
        self
    }

    /// Configured peer wire protocol version range for two-phase superblock
    /// rolling upgrades.
    pub fn wire_versions(&self) -> Versions {
        self.wire_versions
    }

    /// Applies this node's [`max_moves`](Self::max_moves) learner admission
    /// bound ([`zr_core::placement::join`]) to a learner join on `partition`.
    ///
    /// `held` is any learner already held on `partition` (`(stint, move_info)`),
    /// and `learners` is the total number of learner replicas currently held by
    /// this node across all partitions. Returns `Ok(Some(stint))` for an
    /// idempotent re-join of an already-held learner with a matching move
    /// record, `Ok(None)` when a new learner is admitted,
    /// [`MembershipError::ConflictingMove`] when an existing learner on
    /// `partition` has a different move record, or
    /// [`MembershipError::Overloaded`] when admitting a new learner would
    /// exceed `self.max_moves`.
    pub fn admit_learner_join(
        &self,
        partition: PartitionId,
        held: Option<(u64, Option<LearnerMoveInfo>)>,
        learners: usize,
        requested: LearnerMove,
    ) -> Result<Option<u64>, MembershipError> {
        use zr_core::placement::{JoinAnswer as PlacementJoinAnswer, Learner as PlacementLearner};

        let (held_learner, joined_at_ms) = match held {
            Some((stint, Some(info))) => (
                Some(PlacementLearner::new(stint, info.move_for.replace)),
                info.joined_at_ms,
            ),
            Some((stint, None)) => (Some(PlacementLearner::new(stint, None)), 0),
            None => (None, 0),
        };
        match zr_core::placement::join(
            held_learner.as_ref(),
            requested.replace,
            learners,
            self.max_moves,
        ) {
            PlacementJoinAnswer::Has(stint) => Ok(Some(stint)),
            PlacementJoinAnswer::Refused(other) => Err(MembershipError::ConflictingMove {
                partition,
                node: self.me,
                existing_stint: other.stint(),
                existing_replace: other.record(),
                joined_at_ms,
            }),
            PlacementJoinAnswer::Overloaded => Err(MembershipError::Overloaded(format!(
                "node {} already holds {learners} learner(s) (max_moves = {})",
                self.me, self.max_moves
            ))),
            PlacementJoinAnswer::Join => Ok(None),
            _ => Err(MembershipError::Overloaded(format!(
                "node {} refused learner join (max_moves = {})",
                self.me, self.max_moves
            ))),
        }
    }

    fn peer_address(&self) -> Option<&str> {
        self.addresses
            .iter()
            .find(|a| a.use_kind == AddressUse::Peer)
            .map(|a| a.address.as_str())
    }

    /// Formats newly created replica logs using pre-written, reusable format-4
    /// segment files instead of one file per batch. Existing directories are
    /// always opened with the store kind recorded in their superblock.
    pub fn with_segments(mut self) -> Self {
        self.segment.enabled = true;
        self
    }

    /// Formats newly created replica logs using one file per batch (the
    /// default). Existing segment-backed directories are still detected and
    /// opened automatically from their superblock.
    pub fn with_batch_files(mut self) -> Self {
        self.segment.enabled = false;
        self
    }

    /// Whether newly formatted replica logs use segment files.
    pub fn uses_segments(&self) -> bool {
        self.segment.enabled
    }

    /// Sets the target byte length of each newly created replica segment file
    /// (rounded up to the directory's write unit, default `4 MiB`).
    pub fn with_segment_bytes(mut self, bytes: u64) -> Self {
        self.segment.segment_bytes = bytes;
        self
    }

    /// Sets how many released replica segment files are kept zero-filled in
    /// place for reuse instead of unlinked (`0` disables pooling; default `4`).
    pub fn with_reuse_segments(mut self, count: usize) -> Self {
        self.segment.reuse_segments = count;
        self
    }

    /// Controls whether segment-store appends use asynchronous data-only
    /// durable writes (`RWF_DSYNC` when aligned on direct files, or linked
    /// `fdatasync`; default `true`).
    pub fn with_data_sync_writes(mut self, enabled: bool) -> Self {
        self.segment.data_sync_writes = enabled;
        self
    }

    /// Controls whether contiguous queued replica appends are coalesced and
    /// piggybacked with shared completion marks on segment-backed stores
    /// (default `true`).
    pub fn with_group_appends(mut self, enabled: bool) -> Self {
        self.segment.group_appends = enabled;
        self
    }

    /// Requests direct I/O (`O_DIRECT`) on segment log directories when the
    /// underlying storage backend supports it, falling back to cached writes
    /// when unsupported (default `false`).
    pub fn with_segment_direct_io(mut self, enabled: bool) -> Self {
        self.segment.direct_io = enabled;
        self
    }

    /// Sets the secret that seals a new segment-backed replica log, in place
    /// of one drawn at random at its first start. Either is recorded in the
    /// superblock before the first segment is written (D602). A log that
    /// exists keeps the secret in its segment headers and its superblock. A
    /// log written by 0.3.1, which recorded none, is opened with this secret,
    /// or the one 0.3.1 derived, only where none of its headers can be read.
    pub fn with_segment_secret(mut self, secret: u64) -> Self {
        self.segment.secret = Some(secret);
        self
    }

    /// Overrides the grouped append pipeline bounds (`max_in_flight`,
    /// `max_group_batches`, `max_in_flight_bytes`) on segment-backed replicas.
    pub fn with_segment_group_limits(
        mut self,
        max_in_flight: usize,
        max_group_batches: usize,
        max_in_flight_bytes: usize,
    ) -> Self {
        self.segment.max_in_flight = max_in_flight;
        self.segment.max_group_batches = max_group_batches;
        self.segment.max_in_flight_bytes = max_in_flight_bytes;
        self
    }

    /// Configures segment-backed formatting using an exact [`Shape`]
    /// (including its secret and byte length).
    #[doc(hidden)]
    pub fn with_segment_shape(mut self, shape: Shape) -> Self {
        self.segment.enabled = true;
        self.segment.segment_bytes = shape.segment_bytes();
        self.segment.shape_override = Some(shape);
        self
    }

    fn segment_config(&self) -> SegmentConfig {
        SegmentConfig {
            reuse_segments: self.segment.reuse_segments,
            data_sync_writes: self.segment.data_sync_writes,
            max_in_flight: self.segment.max_in_flight,
            max_group_batches: self.segment.max_group_batches,
            max_in_flight_bytes: self.segment.max_in_flight_bytes,
        }
    }

    /// The shape of a log in segments under `secret`: the unit `log` asks
    /// for and the configured size of a segment.
    fn segment_shape(
        &self,
        partition: PartitionId,
        log: &dyn Dir,
        secret: LogSecret,
    ) -> Result<Shape, RuntimeError> {
        if let Some(shape) = self.segment.shape_override {
            return Ok(shape);
        }
        let unit = Shape::unit_for(log.write_unit());
        if self.segment.segment_bytes == 0 {
            return Err(RuntimeError::Config(format!(
                "partition {partition}: segment_bytes must be greater than zero"
            )));
        }
        let units_u64 = self.segment.segment_bytes.div_ceil(u64::from(unit));
        u32::try_from(units_u64)
            .ok()
            .and_then(|units| Shape::new(unit, units, secret, self.cluster_id))
            .ok_or_else(|| {
                RuntimeError::Config(format!(
                    "partition {partition}: segment size {} with unit {unit} is outside supported \
                     bounds ({MIN_SEGMENT_UNITS}..={MAX_SEGMENT_UNITS} units)",
                    self.segment.segment_bytes
                ))
            })
    }

    /// The secret of the log in segments in `dirs` when none of its segment
    /// headers can be read (D602). It is the one the superblock records,
    /// where it records one. Otherwise, where no segment holds a byte, the
    /// log is new: its secret is the one [`Self::with_segment_secret`] gives,
    /// or one drawn at random, and it is recorded in the superblock, both
    /// copies synced, before any segment is sealed under it, in a superblock
    /// a start does not trust too (D629). Otherwise the
    /// log was written by 0.3.1, which recorded no secret, and its secret is
    /// the one it was written with: the one `with_segment_secret` gives, or
    /// the one 0.3.1 derived from the cluster, the partition and the routing
    /// seed.
    fn segment_secret_at_start(
        &self,
        partition: PartitionId,
        dirs: &crate::storage::ReplicaDirs,
    ) -> Result<LogSecret, RuntimeError> {
        let io = |e: io::Error| RuntimeError::Log {
            partition,
            error: LogError::Io(e),
        };
        if let Some(secret) = read_superblock_segment_secret(&*dirs.meta).map_err(io)? {
            return Ok(secret);
        }
        if segments_hold_bytes(&*dirs.log).map_err(io)? {
            return Ok(self.segment.secret.map_or_else(
                || legacy_segment_secret(self.cluster_id, partition, self.routing_seed),
                LogSecret::new,
            ));
        }
        let secret = self
            .segment
            .secret
            .map_or_else(crate::storage::fresh_secret, LogSecret::new);
        record_segment_secret(partition, &dirs.meta, secret)?;
        Ok(secret)
    }

    /// Limits which partitions open replicas immediately at startup. Omitted
    /// slots start with closed queues and no partition or disk thread until a
    /// replica is started in them while the runtime runs.
    #[doc(hidden)]
    pub fn with_initial_partitions(
        mut self,
        partitions: impl IntoIterator<Item = PartitionId>,
    ) -> Self {
        self.initial_partitions = Some(partitions.into_iter().collect());
        self
    }

    /// Enables per-partition immutable segment archiving backed by
    /// [`Storage::archive_dir`].
    ///
    /// Each partition receives a copy of `cfg` with its partition number set.
    pub fn with_archive(mut self, cfg: ArchiveFollowerConfig) -> Self {
        let second_copy = self.archive.as_ref().and_then(|a| a.second_copy.clone());
        self.archive = Some(GroupArchiveConfig {
            base: cfg,
            open_dir: None,
            second_copy,
        });
        self
    }

    /// Enables per-partition immutable segment archiving backed by directories
    /// returned from `open_dir(partition)`.
    pub fn with_archive_dirs(
        mut self,
        cfg: ArchiveFollowerConfig,
        open_dir: impl Fn(PartitionId) -> Result<Arc<dyn Dir>, io::Error> + Send + Sync + 'static,
    ) -> Self {
        let second_copy = self.archive.as_ref().and_then(|a| a.second_copy.clone());
        self.archive = Some(GroupArchiveConfig {
            base: cfg,
            open_dir: Some(Arc::new(open_dir)),
            second_copy,
        });
        self
    }

    /// Attaches a remote [`SecondCopy`] store for verified archive uploads,
    /// eviction under quota pressure, and fallback repair.
    ///
    /// Has no effect until [`Self::with_archive`] or [`Self::with_archive_dirs`]
    /// is also called.
    pub fn with_archive_second_copy(mut self, remote: Arc<dyn SecondCopy>) -> Self {
        if let Some(arch) = self.archive.as_mut() {
            arch.second_copy = Some(remote);
        }
        self
    }

    /// Attaches a shared per-device [`DiskTransferHub`] to every partition of
    /// this replication group.
    ///
    /// Attaches a per-device [`DiskTransferHub`] for replicated `disk_state`
    /// checkpoint stream transfers.
    ///
    /// When omitted on a group with `disk_state` configured, a hub backed by
    /// the device's `MergePool` sweep-hold sink and `DiskRoomLedger` is created
    /// automatically at startup.
    pub fn with_transfer_hub(mut self, hub: Arc<DiskTransferHub>) -> Self {
        self.transfer_hub = Some(hub);
        self
    }

    /// Configures timing and framing parameters for the node's
    /// [`PlacementGossip`] service.
    pub fn with_gossip_config(mut self, cfg: GossipConfig) -> Self {
        self.gossip = cfg;
        self
    }

    /// Sets the maximum cumulative encoded payload bytes transferred during a
    /// peer view rebuild (`> 0`, default `256 MiB`).
    pub fn with_view_transfer_max_bytes(mut self, max_bytes: usize) -> Self {
        self.view_transfer_max_bytes = max_bytes;
        self
    }

    /// Returns the maximum cumulative encoded payload bytes transferred during
    /// a peer view rebuild.
    pub fn view_transfer_max_bytes(&self) -> usize {
        self.view_transfer_max_bytes
    }

    /// How long a copy of partition 0's system records is fresh after a
    /// confirmed time ([`GroupConfig::fresh_within`]).
    fn fresh_within(&self) -> Nanos {
        match self.fresh_within {
            Some(within) => u64::try_from(within.as_nanos()).unwrap_or(u64::MAX),
            None => self
                .replica_config(0, 0, false, false, zr_cluster::DEFAULT_ERASE_DEADLINE)
                .heartbeat
                .saturating_mul(4),
        }
    }

    /// The settings of the replica of `partition`.
    fn replica_config(
        &self,
        partition: PartitionId,
        seed: u64,
        relaxed_durability: bool,
        replicates_blobs: bool,
        erase_deadline: Nanos,
    ) -> ReplicaConfig {
        let mut c = ReplicaConfig::new(self.cluster_id, partition, self.me, self.replicas, seed);
        if let Some(ref members) = self.formation_members {
            c.members = Some(members.clone());
        }
        c.replicates_blobs = replicates_blobs;
        c.memory_acks = self.memory_acks;
        c.on_loss = self.on_loss;
        c.incarnation_auto_window_ms = self.incarnation_auto_window_ms;
        c.restart_quorum = self.restart_quorum;
        c.relaxed_durability = relaxed_durability;
        c.erase_deadline = erase_deadline;
        (self.tune)(&mut c);
        c
    }
}

/// Durable learner move/change record stored beside the superblock in
/// `dirs.meta` so concurrent moves to the same node never share or cancel each
/// other's learner.
const LEARNER_MOVE_FILE: &str = "learner.move";
const LEARNER_MOVE_TMP: &str = "learner.move.tmp";
const LEARNER_MOVE_MAGIC: [u8; 8] = *b"ZRMOVE\0\x01";
const LEARNER_MOVE_LEN: usize = 40;

fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn draw_nonzero_stint(avoid: Option<u64>) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    for _ in 0..32 {
        getrandom::fill(&mut buf).map_err(io::Error::other)?;
        let stint = u64::from_le_bytes(buf);
        if stint != 0 && avoid != Some(stint) {
            return Ok(stint);
        }
    }
    Err(io::Error::other(
        "could not draw a non-zero membership stint",
    ))
}

/// Writes the learner move metadata file durably into `meta`.
#[doc(hidden)]
pub fn write_learner_move(meta: &dyn Dir, stint: u64, info: LearnerMoveInfo) -> io::Result<()> {
    let mut buf = [0u8; LEARNER_MOVE_LEN];
    buf[..8].copy_from_slice(&LEARNER_MOVE_MAGIC);
    buf[8..16].copy_from_slice(&stint.to_le_bytes());
    buf[16..24].copy_from_slice(&info.joined_at_ms.to_le_bytes());
    match info.move_for.replace {
        Some((from_node, from_stint)) => {
            buf[24] = 1;
            buf[26..28].copy_from_slice(&from_node.to_le_bytes());
            buf[28..36].copy_from_slice(&from_stint.to_le_bytes());
        }
        None => {
            buf[24] = 0;
        }
    }
    let crc = crc32c(&buf[..36]);
    buf[36..40].copy_from_slice(&crc.to_le_bytes());
    match meta.remove(LEARNER_MOVE_TMP) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = meta.create(LEARNER_MOVE_TMP)?;
    file.write_at(0, &buf)?;
    file.sync()?;
    drop(file);
    meta.rename(LEARNER_MOVE_TMP, LEARNER_MOVE_FILE)?;
    meta.sync()
}

/// Reads and validates the learner move metadata file from `meta`, if present.
#[doc(hidden)]
pub fn read_learner_move(meta: &dyn Dir) -> io::Result<Option<(u64, LearnerMoveInfo)>> {
    if !meta.exists(LEARNER_MOVE_FILE)? {
        return Ok(None);
    }
    let file = meta.open(LEARNER_MOVE_FILE)?;
    if file.len()? != LEARNER_MOVE_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "learner move record has invalid length",
        ));
    }
    let mut buf = [0u8; LEARNER_MOVE_LEN];
    let mut filled = 0;
    while filled < buf.len() {
        let n = file.read_at(filled as u64, &mut buf[filled..])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "learner move record truncated",
            ));
        }
        filled += n;
    }
    if buf[..8] != LEARNER_MOVE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "learner move record magic mismatch",
        ));
    }
    let expected_crc = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]);
    if crc32c(&buf[..36]) != expected_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "learner move record checksum mismatch",
        ));
    }
    let stint = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let joined_at_ms = u64::from_le_bytes([
        buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
    ]);
    let has_replace = buf[24];
    if buf[25] != 0 || has_replace > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "learner move record flags invalid",
        ));
    }
    let from_node = u16::from_le_bytes([buf[26], buf[27]]);
    let from_stint = u64::from_le_bytes([
        buf[28], buf[29], buf[30], buf[31], buf[32], buf[33], buf[34], buf[35],
    ]);
    let replace = if has_replace == 1 {
        Some((from_node, from_stint))
    } else {
        if from_node != 0 || from_stint != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "learner move add record carries non-zero replacement fields",
            ));
        }
        None
    };
    Ok(Some((
        stint,
        LearnerMoveInfo {
            move_for: LearnerMove { replace },
            joined_at_ms,
        },
    )))
}

/// Removes any learner move metadata and temp files from `meta`, syncing when
/// anything was removed.
#[doc(hidden)]
pub fn remove_learner_move(meta: &dyn Dir) -> io::Result<()> {
    let mut removed = false;
    for name in [LEARNER_MOVE_FILE, LEARNER_MOVE_TMP] {
        match meta.remove(name) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if removed {
        meta.sync()?;
    }
    Ok(())
}

fn clear_superblock_files(meta: &dyn Dir) -> io::Result<()> {
    let mut removed = false;
    for name in [
        SUPERBLOCK_NAME,
        SUPERBLOCK_TWIN_NAME,
        "superblock.new",
        SUPERBLOCK_MARK_NAME,
        crate::erasure::ERASURE_GATE_FILE,
        crate::erasure::ERASURE_GATE_TMP,
    ] {
        match meta.remove(name) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if removed {
        meta.sync()?;
    }
    Ok(())
}

/// Returns whether `dirs` holds a freshly formatted empty-area superblock
/// (`generation <= 2`, `commit_lsn == 0`, `base == 0`, no log/snapshot files)
/// left behind by a crash between store formatting and writing the initial
/// group area.
fn is_recoverable_half_format(
    partition: PartitionId,
    dirs: &crate::storage::ReplicaDirs,
) -> Result<bool, RuntimeError> {
    let io = |e: io::Error| RuntimeError::Log {
        partition,
        error: LogError::Io(e),
    };
    if dir_has_files(&*dirs.log).map_err(io)? {
        return Ok(false);
    }
    if let Some(snap) = &dirs.snapshots
        && dir_has_files(&**snap).map_err(io)?
    {
        return Ok(false);
    }
    let report = verify_superblock(&*dirs.meta).map_err(io)?;
    let Some((slot, generation, state, _)) = report.active else {
        return Ok(false);
    };
    if generation > 2 || state.commit_lsn != Lsn::ZERO || state.base != Lsn::ZERO {
        return Ok(false);
    }
    if !matches!(report.copies[slot], CopyStatus::Whole { area_len: 0, .. }) {
        return Ok(false);
    }
    for copy in &report.copies {
        if let CopyStatus::Whole {
            generation: g,
            state: st,
            area_len,
            ..
        } = copy
            && (*g > 2 || *area_len != 0 || st.commit_lsn != Lsn::ZERO || st.base != Lsn::ZERO)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Formats an empty partition directory and durably writes `area` into both
/// copies of its superblock. Removes any half-formatted superblock files on
/// error so a subsequent retry does not observe an empty-area superblock.
#[doc(hidden)]
pub fn format_partition_with_area(
    partition: PartitionId,
    group: &GroupConfig,
    dirs: &crate::storage::ReplicaDirs,
    area: &GroupArea,
) -> Result<(), RuntimeError> {
    format_with_area(partition, group, dirs, area)
}

fn format_with_area(
    partition: PartitionId,
    group: &GroupConfig,
    dirs: &crate::storage::ReplicaDirs,
    area: &GroupArea,
) -> Result<(), RuntimeError> {
    let io = |e: io::Error| RuntimeError::Log {
        partition,
        error: LogError::Io(e),
    };
    let log_err = |error: LogError| RuntimeError::Log { partition, error };
    area.check()
        .map_err(|why| RuntimeError::Config(format!("partition {partition}: {why}")))?;
    if BatchStore::formatted(&*dirs.meta).map_err(io)? {
        return Err(io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the superblock is already formatted",
        )));
    }
    let area_bytes = area.to_arc();
    let format_res = if group.uses_segments() {
        let log_dir = if group.segment.direct_io {
            dirs.log.direct().unwrap_or_else(|_| dirs.log.clone())
        } else {
            dirs.log.clone()
        };
        // The size alone is checked here: the secret is chosen at the
        // first start (D602).
        let shape = group.segment_shape(partition, &*log_dir, LogSecret::PUBLIC)?;
        group
            .segment_config()
            .validate(shape)
            .map_err(|e| RuntimeError::Config(format!("partition {partition}: {e}")))?;
        SegmentStore::format(&*dirs.log, dirs.meta.clone(), group.cluster_id, partition).map_err(io)
    } else {
        BatchStore::format(&*dirs.log, dirs.meta.clone(), group.cluster_id, partition).map_err(io)
    };
    if let Err(err) = format_res {
        let _ = clear_superblock_files(&*dirs.meta);
        return Err(err);
    }
    let write_res = (|| -> Result<(), RuntimeError> {
        let mut sb = Superblock::open_with_area(dirs.meta.clone()).map_err(log_err)?;
        let mut state = *sb.state();
        state.view = state.view.max(area.record.first_view);
        state.voted_view = state.voted_view.max(area.record.first_view);
        sb.begin_write(&state, Some(&area_bytes)).map_err(log_err)?;
        while sb.write_step().map_err(log_err)?.is_none() {}
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = clear_superblock_files(&*dirs.meta);
        return Err(err);
    }
    Ok(())
}

/// Inspects a non-running partition directory's superblock for a durable
/// [`GroupArea`]. Returns `Ok(None)` when unformatted, `Ok(Some(None))` when
/// formatted without a group area, or `Ok(Some(Some(area)))` when formatted
/// with a decoded group area.
fn read_disk_area(
    partition: PartitionId,
    dirs: &crate::storage::ReplicaDirs,
) -> Result<Option<Option<GroupArea>>, RuntimeError> {
    let io = |e: io::Error| RuntimeError::Log {
        partition,
        error: LogError::Io(e),
    };
    if !BatchStore::formatted(&*dirs.meta).map_err(io)? {
        return Ok(None);
    }
    let sb = Superblock::open_with_area(dirs.meta.clone())
        .map_err(|error| RuntimeError::Log { partition, error })?;
    let raw = sb.area();
    if raw.is_empty() {
        return Ok(Some(None));
    }
    let area = GroupArea::decode(raw).map_err(|why| RuntimeError::Log {
        partition,
        error: LogError::Corrupt {
            lsn: Lsn::ZERO,
            detail: format!("superblock group area is invalid: {why}"),
        },
    })?;
    Ok(Some(Some(area)))
}

fn dir_has_files(dir: &dyn Dir) -> io::Result<bool> {
    if !dir.list()?.is_empty() {
        return Ok(true);
    }
    for sub in ["park", "incoming", "exports"] {
        if let Some(child) = dir.open_subdir(sub)?
            && dir_has_files(&*child)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Brief grace window during which a surviving member retains an outbound peer
/// link to a just-removed peer so the adopting `Body::Epoch` notice flushes
/// and reaches that peer before the link is torn down.
const FAREWELL_GRACE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct PartitionPeers {
    active_epoch: u32,
    active_seq: u64,
    active: HashMap<u16, String>,
    proposed_epoch: u32,
    proposed_seq: u64,
    proposed: HashMap<u16, String>,
    /// Peers removed from this partition that are retained briefly so outgoing
    /// `Body::Epoch` notices flush before `PeerLinks::peer(node, None)` closes
    /// their outbound sender thread. Cleared immediately when this partition
    /// itself retires.
    farewell: HashMap<u16, (String, Instant)>,
}

struct AddressBookState {
    seq: u64,
    configured_self_peer: Option<String>,
    partitions: Vec<PartitionPeers>,
    /// Peer addresses learned from the node's `FleetBlock` formation table
    /// (used for feeder link selection on empty nodes and fallback lookup,
    /// never opened eagerly on their own).
    fleet_peers: HashMap<u16, String>,
    /// Single selected feeder peer link maintained while this node holds zero
    /// partitions (`D551`).
    feeder: Option<(u16, String)>,
    /// Last address published by this book to `PeerLinks::peer`, per node.
    /// Nodes never published here are never cleared, preserving fixed
    /// `TcpLinks::bind` peer tables when records carry no peer addresses.
    published: HashMap<u16, String>,
}

/// Node-wide peer address book fed by active partition records and primary
/// change proposals, updating [`PeerLinks::peer`] without standing links for
/// retired partitions.
struct AddressBook {
    me: u16,
    has_farewell: AtomicBool,
    state: Mutex<AddressBookState>,
}

impl AddressBook {
    fn new(me: u16, partitions: usize, configured_self_peer: Option<String>) -> Self {
        Self {
            me,
            has_farewell: AtomicBool::new(false),
            state: Mutex::new(AddressBookState {
                seq: 0,
                configured_self_peer,
                partitions: (0..partitions).map(|_| PartitionPeers::default()).collect(),
                fleet_peers: HashMap::new(),
                feeder: None,
                published: HashMap::new(),
            }),
        }
    }

    fn seed_self_peer_if_unset(&self, addr: &str) {
        let mut st = lock(&self.state);
        if st.configured_self_peer.is_none() && valid_address(addr) {
            st.configured_self_peer = Some(addr.to_string());
        }
    }

    fn seed_fleet_peer(&self, node: u16, addr: &str) {
        if node == NO_NODE || !valid_address(addr) {
            return;
        }
        let mut st = lock(&self.state);
        if node == self.me {
            if st.configured_self_peer.is_none() {
                st.configured_self_peer = Some(addr.to_string());
            }
        } else {
            st.fleet_peers
                .entry(node)
                .or_insert_with(|| addr.to_string());
        }
    }

    fn fleet_candidates(&self) -> Vec<(u16, String)> {
        let st = lock(&self.state);
        st.fleet_peers
            .iter()
            .filter(|&(&node, _)| node != self.me && node != NO_NODE)
            .map(|(&node, addr)| (node, addr.clone()))
            .collect()
    }

    fn set_feeder(&self, feeder: Option<(u16, String)>, links: &dyn PeerLinks) {
        let next = feeder.filter(|(node, addr)| {
            *node != self.me && *node != NO_NODE && valid_address(addr.as_str())
        });
        let diffs = {
            let mut st = lock(&self.state);
            if st.feeder == next {
                return;
            }
            st.feeder = next;
            Self::compute_diffs(self.me, &mut st)
        };
        Self::apply_diffs(diffs, links);
    }

    fn remote_peer_count(&self) -> usize {
        let st = lock(&self.state);
        let mut peers = std::collections::HashSet::new();
        for &node in st.published.keys() {
            if node != self.me {
                peers.insert(node);
            }
        }
        for slot in &st.partitions {
            for &node in slot
                .active
                .keys()
                .chain(slot.proposed.keys())
                .chain(slot.farewell.keys())
            {
                if node != self.me {
                    peers.insert(node);
                }
            }
        }
        peers.len()
    }

    fn seed_from_record(&self, partition: PartitionId, record: &GroupRecord) {
        let mut st = lock(&self.state);
        if partition as usize >= st.partitions.len() {
            return;
        }
        st.seq += 1;
        let seq = st.seq;
        let slot = &mut st.partitions[partition as usize];
        slot.active_epoch = record.epoch;
        slot.active_seq = seq;
        slot.active.clear();
        for m in record.members.iter() {
            if let Some(addr) = m.address(AddressUse::Peer) {
                slot.active.insert(m.node, addr.to_string());
            }
        }
        slot.proposed.clear();
    }

    fn update_members(&self, partition: PartitionId, record: &GroupRecord, links: &dyn PeerLinks) {
        self.update_members_at(partition, record, Instant::now(), links);
    }

    fn update_members_at(
        &self,
        partition: PartitionId,
        record: &GroupRecord,
        now: Instant,
        links: &dyn PeerLinks,
    ) {
        let mut st = lock(&self.state);
        if partition as usize >= st.partitions.len() {
            return;
        }
        st.seq += 1;
        let seq = st.seq;
        let slot = &mut st.partitions[partition as usize];
        let prev = std::mem::take(&mut slot.active);
        slot.active_epoch = record.epoch;
        slot.active_seq = seq;
        for m in record.members.iter() {
            if let Some(addr) = m.address(AddressUse::Peer) {
                slot.active.insert(m.node, addr.to_string());
            }
        }
        slot.proposed.clear();
        slot.farewell
            .retain(|node, (_, exp)| *exp > now && !slot.active.contains_key(node));
        let expires = now + FAREWELL_GRACE;
        for (node, addr) in prev {
            if node != self.me && !slot.active.contains_key(&node) {
                slot.farewell.insert(node, (addr, expires));
            }
        }
        let any_farewell = st.partitions.iter().any(|p| !p.farewell.is_empty());
        self.has_farewell.store(any_farewell, Ordering::Relaxed);
        let diffs = Self::compute_diffs(self.me, &mut st);
        Self::apply_diffs(diffs, links);
    }

    fn update_proposed(
        &self,
        partition: PartitionId,
        epoch: u32,
        proposed: Option<&Members>,
        links: &dyn PeerLinks,
    ) {
        let mut st = lock(&self.state);
        if partition as usize >= st.partitions.len() {
            return;
        }
        st.seq += 1;
        let seq = st.seq;
        let slot = &mut st.partitions[partition as usize];
        slot.proposed_epoch = epoch.saturating_add(1);
        slot.proposed_seq = seq;
        slot.proposed.clear();
        if let Some(members) = proposed {
            for m in members.iter() {
                if let Some(addr) = m.address(AddressUse::Peer) {
                    slot.proposed.insert(m.node, addr.to_string());
                }
            }
        }
        let diffs = Self::compute_diffs(self.me, &mut st);
        Self::apply_diffs(diffs, links);
    }

    fn clear_partition(&self, partition: PartitionId, links: &dyn PeerLinks) {
        let mut st = lock(&self.state);
        let Some(slot) = st.partitions.get_mut(partition as usize) else {
            return;
        };
        slot.active.clear();
        slot.proposed.clear();
        slot.farewell.clear();
        let any_farewell = st.partitions.iter().any(|p| !p.farewell.is_empty());
        self.has_farewell.store(any_farewell, Ordering::Relaxed);
        let diffs = Self::compute_diffs(self.me, &mut st);
        Self::apply_diffs(diffs, links);
    }

    fn sweep_farewells(&self, now: Instant, links: &dyn PeerLinks) {
        if !self.has_farewell.load(Ordering::Relaxed) {
            return;
        }
        let mut st = lock(&self.state);
        let mut expired = false;
        for slot in &mut st.partitions {
            let before = slot.farewell.len();
            slot.farewell.retain(|_, (_, exp)| *exp > now);
            if slot.farewell.len() != before {
                expired = true;
            }
        }
        let any_farewell = st.partitions.iter().any(|p| !p.farewell.is_empty());
        self.has_farewell.store(any_farewell, Ordering::Relaxed);
        if expired {
            let diffs = Self::compute_diffs(self.me, &mut st);
            Self::apply_diffs(diffs, links);
        }
    }

    fn sync_links(&self, links: &dyn PeerLinks) {
        let mut st = lock(&self.state);
        let diffs = Self::compute_diffs(self.me, &mut st);
        Self::apply_diffs(diffs, links);
    }

    fn compute_diffs(me: u16, st: &mut AddressBookState) -> Vec<(u16, Option<String>)> {
        let mut desired: HashMap<u16, ((u32, u64), String)> = HashMap::new();
        for slot in &st.partitions {
            let active_key = (slot.active_epoch, slot.active_seq);
            for (&node, addr) in &slot.active {
                match desired.get_mut(&node) {
                    Some((best_key, best_addr)) if active_key > *best_key => {
                        *best_key = active_key;
                        best_addr.clone_from(addr);
                    }
                    None => {
                        desired.insert(node, (active_key, addr.clone()));
                    }
                    _ => {}
                }
            }
            let prop_key = (slot.proposed_epoch, slot.proposed_seq);
            for (&node, addr) in &slot.proposed {
                match desired.get_mut(&node) {
                    Some((best_key, best_addr)) if prop_key > *best_key => {
                        *best_key = prop_key;
                        best_addr.clone_from(addr);
                    }
                    None => {
                        desired.insert(node, (prop_key, addr.clone()));
                    }
                    _ => {}
                }
            }
            for (&node, (addr, _)) in &slot.farewell {
                desired.entry(node).or_insert(((0, 0), addr.clone()));
            }
        }
        if let Some((node, ref addr)) = st.feeder
            && node != me
            && node != NO_NODE
        {
            desired.entry(node).or_insert(((0, 0), addr.clone()));
        }
        if let Some(addr) = &st.configured_self_peer {
            desired.entry(me).or_insert(((0, 0), addr.clone()));
        }
        let mut diffs = Vec::new();
        let removed: Vec<u16> = st
            .published
            .keys()
            .copied()
            .filter(|node| !desired.contains_key(node))
            .collect();
        for node in removed {
            st.published.remove(&node);
            diffs.push((node, None));
        }
        for (node, (_, addr)) in desired {
            let unchanged = st
                .published
                .get(&node)
                .is_some_and(|cur| cur.as_str() == addr.as_str());
            if !unchanged {
                st.published.insert(node, addr.clone());
                diffs.push((node, Some(addr)));
            }
        }
        diffs
    }

    fn apply_diffs(diffs: Vec<(u16, Option<String>)>, links: &dyn PeerLinks) {
        for (node, addr) in diffs {
            links.peer(node, addr.as_deref());
        }
    }

    fn peer_addr(&self, node: u16) -> Option<String> {
        let st = lock(&self.state);
        if let Some(addr) = st.published.get(&node) {
            return Some(addr.clone());
        }
        if node == self.me {
            return st.configured_self_peer.clone();
        }
        for slot in &st.partitions {
            if let Some(addr) = slot.active.get(&node) {
                return Some(addr.clone());
            }
        }
        st.fleet_peers.get(&node).cloned()
    }

    fn known_peers(&self) -> Vec<u16> {
        let st = lock(&self.state);
        let mut peers = BTreeSet::new();
        for &node in st.published.keys() {
            if node != self.me && node != NO_NODE {
                peers.insert(node);
            }
        }
        if let Some((node, _)) = st.feeder
            && node != self.me
            && node != NO_NODE
        {
            peers.insert(node);
        }
        for slot in &st.partitions {
            for &node in slot.active.keys().chain(slot.proposed.keys()) {
                if node != self.me && node != NO_NODE {
                    peers.insert(node);
                }
            }
        }
        peers.into_iter().collect()
    }
}

/// Converts a consensus [`GroupRecord`] and leader/view metadata into a valid
/// [`PlacementEntry`] for [`PlacementGossip`], falling back to `peer_addr`
/// or a synthetic peer tag when fixed-formation tests carry no addresses.
#[doc(hidden)]
pub fn record_to_placement_entry(
    partition: PartitionId,
    record: &GroupRecord,
    view: u64,
    leader: Option<u16>,
    own_node: u16,
    own_addrs: &[MemberAddress],
    peer_addr: impl Fn(u16) -> Option<String>,
) -> Option<PlacementEntry> {
    fn push_placement_addr(addrs: &mut Vec<PlacementAddress>, usage: u8, text: &str) {
        if addrs.len() < 3
            && !addrs.iter().any(|a| a.usage() == usage)
            && let Ok(a) = PlacementAddress::new(usage, text)
        {
            addrs.push(a);
        }
    }
    let mut members = Vec::with_capacity(record.members.len());
    for m in record.members.iter() {
        let mut addrs: Vec<PlacementAddress> = Vec::new();
        for a in &m.addresses {
            let usage = match a.use_kind {
                AddressUse::Peer => USE_PEER,
                AddressUse::Client => USE_CLIENT,
                AddressUse::Admin => USE_ADMIN,
            };
            push_placement_addr(&mut addrs, usage, &a.address);
        }
        if m.node == own_node {
            for a in own_addrs {
                let usage = match a.use_kind {
                    AddressUse::Peer => USE_PEER,
                    AddressUse::Client => USE_CLIENT,
                    AddressUse::Admin => USE_ADMIN,
                };
                push_placement_addr(&mut addrs, usage, &a.address);
            }
        }
        if addrs.is_empty()
            && let Some(peer) = peer_addr(m.node)
        {
            push_placement_addr(&mut addrs, USE_PEER, &peer);
        }
        if addrs.is_empty() {
            push_placement_addr(&mut addrs, USE_PEER, &format!("node-{}", m.node));
        }
        members.push(PlacementMember::new(m.node, m.stint, addrs).ok()?);
    }
    let valid_leader = leader.filter(|&n| members.iter().any(|m| m.node() == n));
    let view_opt = valid_leader.map(|_| view.min(u64::MAX - 1));
    PlacementEntry::new(
        partition,
        0,
        u64::from(record.epoch),
        view_opt,
        valid_leader,
        members,
    )
    .ok()
}

fn record_to_placement_entry_for(
    partition: PartitionId,
    record: &GroupRecord,
    view: u64,
    leader: Option<u16>,
    address_book: &AddressBook,
    published_node: &PublishedNode,
) -> Option<PlacementEntry> {
    let own_node = published_node.node();
    let own_addrs = published_node.own_addresses();
    record_to_placement_entry(
        partition,
        record,
        view,
        leader,
        own_node,
        &own_addrs,
        |node| address_book.peer_addr(node),
    )
}

/// The peer-protocol version the link to `peer` speaks, for any valid node
/// id (`0..65_534`): one [`PeerLinks::version`] call, whose cost on the
/// runtime's links does not grow with the node's number.
fn peer_version<L: PeerLinks + ?Sized>(links: &L, peer: u16) -> u16 {
    if peer == NO_NODE {
        return Versions::RELEASED.highest();
    }
    match links.version(peer) {
        0 => Versions::RELEASED.highest(),
        version => version,
    }
}

/// Number of low-numbered peer slots tracked lock-free for gossip unheard-peer
/// detection. Higher node ids fall back to the overflow map.
const FAST_HEARD_SLOTS: usize = 64;
/// Maximum unheard peers included in one gossip [`NodeEntry`].
const MAX_GOSSIP_UNHEARD: usize = 256;
/// High-bit namespace for `GroupPart` placement-correction `Replica::read` IDs,
/// disjoint from `Member`'s ascending `1..` client query read IDs.
const PLACEMENT_READ_ID_BASE: u64 = 1 << 63;

#[derive(Copy, Clone, Debug)]
struct PendingPlacementCorrection {
    read_id: u64,
    epoch: u32,
    view: u64,
    target_hash: u64,
}

/// Maximum inbound empty-node feeder subscribers retained in `GroupGossip`.
const MAX_FEEDER_SUBSCRIBERS: usize = 64;

fn fleet_member_to_cluster_member(fm: &FleetMember) -> Result<ClusterMember, RuntimeError> {
    let mut addrs = Vec::with_capacity(3);
    addrs.push(
        MemberAddress::new(AddressUse::Peer, &fm.peer_addr)
            .map_err(|e| RuntimeError::Config(format!("fleet member {}: {e}", fm.node_id)))?,
    );
    if let Some(ref client) = fm.client_addr {
        addrs.push(
            MemberAddress::new(AddressUse::Client, client)
                .map_err(|e| RuntimeError::Config(format!("fleet member {}: {e}", fm.node_id)))?,
        );
    }
    if let Some(ref admin) = fm.admin_addr {
        addrs.push(
            MemberAddress::new(AddressUse::Admin, admin)
                .map_err(|e| RuntimeError::Config(format!("fleet member {}: {e}", fm.node_id)))?,
        );
    }
    ClusterMember::new(fm.node_id, 0, addrs)
        .map_err(|e| RuntimeError::Config(format!("fleet member {}: {e}", fm.node_id)))
}

/// Thread-safe runtime coordinator driving one node-wide [`PlacementGossip`]
/// instance over [`PeerLinks`].
struct GroupGossip {
    inner: Mutex<PlacementGossip>,
    address_book: Arc<AddressBook>,
    published_node: Arc<PublishedNode>,
    archives: Arc<[Mutex<Option<Arc<ArchivePublished>>>]>,
    hints_dir: Option<Arc<dyn Dir>>,
    hint_stats: FleetHintStats,
    static_replicas: u16,
    started_at: Nanos,
    digest_interval: Nanos,
    slot_dirty: Box<[AtomicBool]>,
    draining: AtomicBool,
    node_version: AtomicU64,
    node_counter: AtomicU64,
    next_digest_at: AtomicU64,
    last_node_marks: Mutex<(bool, bool, bool, Vec<u16>)>,
    last_heard_fast: [AtomicU64; FAST_HEARD_SLOTS],
    last_heard_extra: Mutex<BTreeMap<u16, Nanos>>,
    feeder_subscribers: Mutex<BTreeMap<u16, Nanos>>,
}

impl GroupGossip {
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn new(
        me: u16,
        cluster_id: u64,
        partitions: u32,
        routing_seed: RoutingSeed,
        static_replicas: u16,
        cfg: GossipConfig,
        address_book: Arc<AddressBook>,
        published_node: Arc<PublishedNode>,
        archives: Arc<[Mutex<Option<Arc<ArchivePublished>>>]>,
        started: Nanos,
    ) -> Result<Arc<Self>, RuntimeError> {
        Self::open(
            me,
            cluster_id,
            partitions,
            routing_seed,
            static_replicas,
            cfg,
            address_book,
            published_node,
            archives,
            started,
            None,
            Vec::new(),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open(
        me: u16,
        cluster_id: u64,
        partitions: u32,
        routing_seed: RoutingSeed,
        static_replicas: u16,
        cfg: GossipConfig,
        address_book: Arc<AddressBook>,
        published_node: Arc<PublishedNode>,
        archives: Arc<[Mutex<Option<Arc<ArchivePublished>>>]>,
        started: Nanos,
        fleet_block: Option<&FleetBlock>,
        own_entries: Vec<PlacementEntry>,
        hints_dir: Option<Arc<dyn Dir>>,
    ) -> Result<Arc<Self>, RuntimeError> {
        let hint_stats = FleetHintStats::new();
        let mut gossip = if let Some(fleet) = fleet_block {
            PlacementGossip::from_fleet(
                me,
                fleet,
                own_entries,
                hints_dir.as_deref(),
                Some(&hint_stats),
                cfg,
            )
            .map_err(|why| RuntimeError::Config(format!("placement gossip: {why}")))?
        } else {
            let mut table = PlacementTable::new(partitions)
                .map_err(|why| RuntimeError::Config(format!("placement table: {why}")))?;
            if let Some(hint_table) = hints_dir
                .as_deref()
                .and_then(|dir| load_fleet_hints(dir, cluster_id, partitions, Some(&hint_stats)))
            {
                for p in 0..partitions {
                    if let Some(slot) = hint_table.get(p) {
                        let _ = table.merge(slot.entry().clone(), zr_core::placement::Source::Hint);
                    }
                }
                for node_slot in hint_table.nodes() {
                    let _ = table
                        .merge_node(node_slot.entry().clone(), zr_core::placement::Source::Hint);
                }
            }
            let mut pg = PlacementGossip::new(me, cluster_id, routing_seed, table, cfg)
                .map_err(|why| RuntimeError::Config(format!("placement gossip: {why}")))?;
            for entry in own_entries {
                let _ = pg.note_own_partition(entry, &[]);
            }
            pg
        };
        let boot_node_version = gossip
            .table()
            .node(me)
            .map_or(1, |slot| slot.entry().version().saturating_add(1).max(1));
        if let Ok(node_entry) = NodeEntry::new(me, boot_node_version, 0, false, true, Vec::new()) {
            let _ = gossip.note_own_node(node_entry, false, &[]);
        }
        let digest_interval = cfg.table_interval_ns.max(MIN_TICK);
        let slot_dirty: Box<[AtomicBool]> = (0..partitions)
            .map(|_| AtomicBool::new(false))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Ok(Arc::new(Self {
            inner: Mutex::new(gossip),
            address_book,
            published_node,
            archives,
            hints_dir,
            hint_stats,
            static_replicas,
            started_at: started,
            digest_interval,
            slot_dirty,
            draining: AtomicBool::new(false),
            node_version: AtomicU64::new(boot_node_version),
            node_counter: AtomicU64::new(0),
            next_digest_at: AtomicU64::new(started.saturating_add(digest_interval)),
            last_node_marks: Mutex::new((false, true, false, Vec::new())),
            last_heard_fast: std::array::from_fn(|_| AtomicU64::new(0)),
            last_heard_extra: Mutex::new(BTreeMap::new()),
            feeder_subscribers: Mutex::new(BTreeMap::new()),
        }))
    }

    /// Records that a valid inbound peer frame was heard from `peer` at `now`.
    fn note_peer_heard(&self, peer: u16, now: Nanos) {
        if peer == NO_NODE {
            return;
        }
        let stamp = now.max(1);
        if let Some(slot) = self.last_heard_fast.get(usize::from(peer)) {
            slot.fetch_max(stamp, Ordering::Relaxed);
        } else {
            let mut extra = lock(&self.last_heard_extra);
            let entry = extra.entry(peer).or_insert(0);
            if stamp > *entry {
                *entry = stamp;
            }
        }
    }

    fn peer_last_heard(&self, peer: u16) -> Nanos {
        if let Some(slot) = self.last_heard_fast.get(usize::from(peer)) {
            slot.load(Ordering::Relaxed)
        } else {
            lock(&self.last_heard_extra)
                .get(&peer)
                .copied()
                .unwrap_or(0)
        }
    }

    fn set_draining(&self, draining: bool) {
        self.draining.store(draining, Ordering::Release);
    }

    fn is_archive_full(&self) -> bool {
        self.archives.iter().any(|slot| {
            lock(slot)
                .as_ref()
                .is_some_and(|p| p.full_for_leader_pref())
        })
    }

    fn is_caught_up(&self) -> bool {
        let parts = self.published_node.partitions();
        for p in 0..parts {
            if let Some(pm) = self.published_node.members(p)
                && let Some(active) = pm.active()
            {
                if active.info.role == MemberRole::Learner
                    && active.commit.saturating_sub(active.readable) > 0
                {
                    return false;
                }
                if active.commit.saturating_sub(active.readable) > 64 {
                    return false;
                }
            }
        }
        true
    }

    /// The peers this node has links to, rising: those the address book
    /// has given the links, and the fixed formation's replicas. They are the
    /// only nodes gossip is sent to and the only ones this node reports as
    /// unheard. What the placement table names is not among them unless it
    /// is one of these: the table holds what peers sent, and the links
    /// would drop a message to a node they have no address for.
    fn known_peers_locked(&self, gossip: &PlacementGossip) -> Vec<u16> {
        let me = gossip.node_id();
        let mut peers = BTreeSet::new();
        for node in self.address_book.known_peers() {
            if node != me && node != NO_NODE {
                peers.insert(node);
            }
        }
        for node in 0..self.static_replicas {
            if node != me && node != NO_NODE {
                peers.insert(node);
            }
        }
        for &node in lock(&self.feeder_subscribers).keys() {
            if node != me && node != NO_NODE {
                peers.insert(node);
            }
        }
        peers.into_iter().collect()
    }

    /// Selects and maintains a single feeder link via [`PlacementGossip::pick_feeder`]
    /// when this node holds zero partitions, or clears the standalone feeder link
    /// as soon as this node holds any partition (`D551`).
    fn refresh_feeder(&self, links: &dyn PeerLinks) {
        let selected = {
            let gossip = lock(&self.inner);
            if !gossip.held_partitions().is_empty() {
                None
            } else {
                let me = gossip.node_id();
                let mut cand_addrs: BTreeMap<u16, String> =
                    self.address_book.fleet_candidates().into_iter().collect();
                for p in 0..gossip.partitions() {
                    if let Some(slot) = gossip.table().get(p) {
                        for m in slot.entry().members() {
                            if m.node() != me
                                && m.node() != NO_NODE
                                && let Some(peer_addr) = m.address(USE_PEER)
                                && valid_address(peer_addr)
                            {
                                cand_addrs.insert(m.node(), peer_addr.to_owned());
                            }
                        }
                    }
                }
                let candidates: Vec<u16> = cand_addrs.keys().copied().collect();
                gossip
                    .pick_feeder(&candidates)
                    .and_then(|node| cand_addrs.remove(&node).map(|addr| (node, addr)))
            }
        };
        self.address_book.set_feeder(selected, links);
    }

    fn flush_hints_if_due(&self, now: Nanos) {
        let Some(ref dir) = self.hints_dir else {
            return;
        };
        let _ = lock(&self.inner).flush_hints(&**dir, now);
    }

    fn flush_hints_now(&self, now: Nanos) {
        let Some(ref dir) = self.hints_dir else {
            return;
        };
        let _ = lock(&self.inner).flush_hints_now(&**dir, now);
    }

    #[allow(dead_code)]
    fn hint_stats(&self) -> &FleetHintStats {
        &self.hint_stats
    }

    fn send_outbound(links: &dyn PeerLinks, outbound: Vec<GossipOutbound>) {
        if outbound.is_empty() {
            return;
        }
        let mut buf = Vec::new();
        for item in outbound {
            let version = peer_version(links, item.to);
            buf.clear();
            if item.message.encode_at(version, &mut buf).is_ok() {
                let _ = links.send(item.to, version, Bytes::copy_from_slice(&buf));
            }
        }
    }

    #[cfg(test)]
    fn seed_partition(
        &self,
        partition: PartitionId,
        record: &GroupRecord,
        view: u64,
        leader: Option<u16>,
    ) {
        let Some(entry) = record_to_placement_entry_for(
            partition,
            record,
            view,
            leader,
            &self.address_book,
            &self.published_node,
        ) else {
            return;
        };
        let mut gossip = lock(&self.inner);
        let _ = gossip.note_own_partition(entry, &[]);
    }

    fn digest_interval(&self) -> Nanos {
        self.digest_interval
    }

    fn has_slot_dirty(&self, partition: PartitionId) -> bool {
        self.slot_dirty
            .get(partition as usize)
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    fn take_slot_dirty(&self, partition: PartitionId) -> bool {
        self.slot_dirty
            .get(partition as usize)
            .is_some_and(|f| f.swap(false, Ordering::AcqRel))
    }

    fn note_partition(
        &self,
        partition: PartitionId,
        record: &GroupRecord,
        view: u64,
        leader: Option<u16>,
        links: &dyn PeerLinks,
    ) {
        let Some(entry) = record_to_placement_entry_for(
            partition,
            record,
            view,
            leader,
            &self.address_book,
            &self.published_node,
        ) else {
            return;
        };
        let outbound = {
            let mut gossip = lock(&self.inner);
            let peers = self.known_peers_locked(&gossip);
            match gossip.note_own_partition(entry, &peers) {
                Ok((_, msgs)) => msgs,
                Err(_) => Vec::new(),
            }
        };
        self.refresh_feeder(links);
        Self::send_outbound(links, outbound);
    }

    fn disagreeing_slot_hash(
        &self,
        partition: PartitionId,
        record: &GroupRecord,
        view: u64,
        leader: Option<u16>,
    ) -> Option<u64> {
        let entry = record_to_placement_entry_for(
            partition,
            record,
            view,
            leader,
            &self.address_book,
            &self.published_node,
        )?;
        let gossip = lock(&self.inner);
        gossip.disagreement_hash(&entry)
    }

    fn confirm_partition_correction(
        &self,
        partition: PartitionId,
        record: &GroupRecord,
        view: u64,
        leader: Option<u16>,
        target_hash: u64,
        links: &dyn PeerLinks,
    ) {
        let Some(entry) = record_to_placement_entry_for(
            partition,
            record,
            view,
            leader,
            &self.address_book,
            &self.published_node,
        ) else {
            return;
        };
        let outbound = {
            let mut gossip = lock(&self.inner);
            if gossip.disagreement_hash(&entry) != Some(target_hash) {
                return;
            }
            let peers = self.known_peers_locked(&gossip);
            match gossip.correct_own_partition(entry, &peers) {
                Ok((_, msgs)) => msgs,
                Err(_) => Vec::new(),
            }
        };
        Self::send_outbound(links, outbound);
    }

    fn note_partition_dropped(&self, partition: PartitionId, links: &dyn PeerLinks) {
        {
            let mut gossip = lock(&self.inner);
            let mut held = gossip.held_partitions().clone();
            if held.remove(&partition) {
                gossip.set_held_partitions(held);
            }
        }
        self.refresh_feeder(links);
    }

    fn handle_inbound(&self, msg: &Message, now: Nanos, links: &dyn PeerLinks) -> Vec<PartitionId> {
        let is_digest = matches!(msg.body, Body::GossipDigest { .. });
        let is_push_or_diff = matches!(msg.body, Body::GossipPush { .. } | Body::GossipDiff { .. });
        let (outcome, offered_wake, is_empty) = {
            let mut gossip = lock(&self.inner);
            let me = gossip.node_id();
            if is_digest
                && msg.cluster_id == gossip.cluster_id()
                && msg.from != me
                && msg.from != NO_NODE
            {
                let ttl = self.digest_interval.saturating_mul(3);
                let mut subs = lock(&self.feeder_subscribers);
                subs.retain(|_, ts| now.saturating_sub(*ts) < ttl);
                if subs.contains_key(&msg.from) || subs.len() < MAX_FEEDER_SUBSCRIBERS {
                    subs.insert(msg.from, now);
                }
            }
            let peers = self.known_peers_locked(&gossip);
            let outcome = gossip.handle_peer_message(msg, now, &peers);
            let offered_wake = if is_push_or_diff {
                gossip.offered_disagreement_partitions()
            } else {
                Vec::new()
            };
            (outcome, offered_wake, gossip.held_partitions().is_empty())
        };
        let mut wake_partitions = outcome.adopted_partitions;
        for p in offered_wake {
            if !wake_partitions.contains(&p) {
                wake_partitions.push(p);
            }
        }
        for &p in &wake_partitions {
            if let Some(flag) = self.slot_dirty.get(p as usize) {
                flag.store(true, Ordering::Release);
            }
        }
        if is_empty && !wake_partitions.is_empty() {
            self.refresh_feeder(links);
        }
        Self::send_outbound(links, outcome.outbound);
        wake_partitions
    }

    fn broadcast_initial(&self, links: &dyn PeerLinks) {
        let outbound = {
            let mut gossip = lock(&self.inner);
            let peers = self.known_peers_locked(&gossip);
            peers
                .into_iter()
                .map(|peer| gossip.on_link_up(peer))
                .collect()
        };
        Self::send_outbound(links, outbound);
    }

    fn maybe_tick_digest(&self, now: Nanos, links: &dyn PeerLinks) {
        let due = self.next_digest_at.load(Ordering::Relaxed);
        if now < due {
            return;
        }
        let next = now.saturating_add(self.digest_interval);
        if self
            .next_digest_at
            .compare_exchange(due, next, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let counter = self.node_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let draining = self.draining.load(Ordering::Acquire);
        let caught_up = self.is_caught_up();
        let archive_full = self.is_archive_full();
        let unheard_grace = self.digest_interval.saturating_mul(3);
        {
            let mut subs = lock(&self.feeder_subscribers);
            subs.retain(|_, ts| now.saturating_sub(*ts) < unheard_grace);
        }
        self.refresh_feeder(links);
        let check_unheard = now.saturating_sub(self.started_at) >= unheard_grace;
        let outbound = {
            let mut gossip = lock(&self.inner);
            let me = gossip.node_id();
            let peers = self.known_peers_locked(&gossip);
            gossip.prune_nodes(&peers);
            let mut unheard = Vec::new();
            if check_unheard {
                for &peer in &peers {
                    if peer == me || peer == NO_NODE {
                        continue;
                    }
                    let heard = self.peer_last_heard(peer);
                    if heard == 0 || now.saturating_sub(heard) > unheard_grace {
                        unheard.push(peer);
                        if unheard.len() >= MAX_GOSSIP_UNHEARD {
                            break;
                        }
                    }
                }
            }
            let version = {
                let mut prev = lock(&self.last_node_marks);
                // A peer that holds an entry for this node above the version
                // it publishes at, as after a restart, does not take a lower
                // one, and this node does not take its own entry from a
                // peer: publish past it.
                let offered = gossip.own_version_offered();
                let held = self.node_version.load(Ordering::Relaxed);
                if prev.0 != draining
                    || prev.1 != caught_up
                    || prev.2 != archive_full
                    || prev.3 != unheard
                    || offered >= held
                {
                    *prev = (draining, caught_up, archive_full, unheard.clone());
                    let next = held.max(offered).saturating_add(1);
                    self.node_version.store(next, Ordering::Relaxed);
                    next
                } else {
                    held
                }
            };
            let mut out = Vec::new();
            if let Ok(node_entry) =
                NodeEntry::new(me, version, counter, draining, caught_up, unheard)
                    .map(|e| e.with_archive_full(archive_full))
            {
                let (_, push) = gossip.note_own_node(node_entry, true, &peers);
                out.extend(push);
            }
            if let Some(digest) = gossip.next_digest_peer(&peers) {
                out.push(digest);
            }
            out
        };
        Self::send_outbound(links, outbound);
    }

    /// Builds a `NotLeader` refusal for an unheld partition using any non-self
    /// placement entry learned by gossip, falling back to `no_replica()` when
    /// no remote placement is known.
    fn refusal_for_unheld(&self, partition: PartitionId) -> Refusal {
        let gossip = lock(&self.inner);
        let me = gossip.node_id();
        let Some(slot) = gossip.table().get(partition) else {
            return no_replica();
        };
        let entry = slot.entry();
        let has_remote_member = entry.members().iter().any(|m| m.node() != me);
        if !has_remote_member {
            return no_replica();
        }
        let known_client_addrs = BTreeMap::new();
        let mut refusal = gossip.refusal_for_unheld_partition(partition, &known_client_addrs);
        if refusal.leader == Some(me) {
            refusal.leader = None;
        }
        refusal
    }

    fn snapshot(&self) -> PlacementSnapshot {
        lock(&self.inner).placement_snapshot_basic()
    }

    fn stats(&self) -> GossipStats {
        lock(&self.inner).stats()
    }
}

/// Runtime-internal peer frame tag requesting a point-in-time view snapshot
/// for online skipped-view rebuilds (`D380`). Distinct from cluster (`1..=22`)
/// and blob (`64..=72`) tags.
const VIEW_REQ_TAG: u8 = 96;
/// Runtime-internal peer frame tag delivering one page of a view snapshot.
const VIEW_REP_TAG: u8 = 97;
/// Runtime-internal peer frame tag querying a peer's published durable epoch
/// for a partition before forgetting a retired slot.
const DURABLE_EPOCH_REQ_TAG: u8 = 98;
/// Runtime-internal peer frame tag answering [`DURABLE_EPOCH_REQ_TAG`].
const DURABLE_EPOCH_REP_TAG: u8 = 99;
/// `VIEW_REP_TAG` status codes (`bytes[23]`).
const VIEW_STATUS_OK: u8 = 0;
const VIEW_STATUS_UNAVAILABLE: u8 = 1;
const VIEW_STATUS_TOO_LARGE: u8 = 2;
const VIEW_STATUS_ENTRY_TOO_LARGE: u8 = 3;
const VIEW_STATUS_BUSY: u8 = 4;
/// Sentinel `total_pages` carried on intermediate streamed pages until the
/// final page reports the exact page count.
const VIEW_STREAMING_PAGES: u32 = u32::MAX;
/// Maximum payload bytes packed into a single view transfer page frame.
const VIEW_TRANSFER_PAGE_BYTES: usize = 256 * 1024;
/// Maximum encoded byte length `(8 + k.len() + v.len())` of a single `(k, v)`
/// entry transferred over peer links so every page stays strictly below
/// `LinkConfig::max_message`.
const VIEW_TRANSFER_MAX_ENTRY_BYTES: usize = VIEW_TRANSFER_PAGE_BYTES;
/// Default hard cumulative payload byte cap across all pages of one in-flight
/// peer view transfer (`256 MiB`) to bound responder/requester memory.
const VIEW_TRANSFER_MAX_BYTES: usize = 256 * 1024 * 1024;
/// Maximum entries decoded from a single view transfer page frame.
const VIEW_TRANSFER_MAX_PAGE_ENTRIES: usize = 1_000_000;
/// Maximum total pages accepted for a single peer view transfer.
const VIEW_TRANSFER_MAX_PAGES: u32 = 65_536;
/// Maximum inbound view-rebuild request frames queued for the `zr-view-sync`
/// responder worker. A requester has one queued at most: a newer request from
/// it takes the place of the one before.
const VIEW_TRANSFER_MAX_REQUESTS: usize = 64;
/// Per-page progress timeout while fetching or sending a view snapshot over
/// peer links. Resets on every delivered page so large views making steady
/// progress complete.
const VIEW_TRANSFER_TIMEOUT: Duration = Duration::from_secs(2);
/// Retry interval when polling durable-epoch quorum replies during `forget`.
const FORGET_QUORUM_POLL: Duration = Duration::from_millis(50);
/// Overall timeout for confirming durable-epoch quorum during `forget`.
const FORGET_QUORUM_TIMEOUT: Duration = Duration::from_millis(750);

/// Key-value entries belonging to one page of a peer view snapshot transfer.
type ViewPageEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// One page of a view a responder is to send, in its encoding on the wire:
/// the entries one after another, each a key and a value with their lengths.
#[derive(Default)]
struct ViewPageBytes {
    count: u32,
    bytes: Vec<u8>,
}

/// Terminal error returned by a responder when refusing a peer view transfer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ViewTransferFailure {
    Unavailable,
    Busy,
    TooLarge(u64),
    EntryTooLarge(u64),
    Invalid,
}

/// Outcome of fetching a view snapshot from one peer.
enum FetchOutcome {
    Fetched(ViewSeed),
    Unavailable,
    Busy,
    Timeout,
    TooLarge { peer: u16, max_bytes: u64 },
    EntryTooLarge { peer: u16, max_entry_bytes: u64 },
}

fn send_frame_with_backpressure(
    links: &dyn PeerLinks,
    peer: u16,
    initial_version: u16,
    send_version: u16,
    frame: Bytes,
    stop: &AtomicBool,
) -> bool {
    let deadline = Instant::now() + VIEW_TRANSFER_TIMEOUT;
    let mut backoff = Duration::from_millis(1);
    loop {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        if links.version(peer) != initial_version {
            return false;
        }
        if links.send(peer, send_version, frame.clone()) {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        std::thread::sleep(backoff.min(deadline - now));
        backoff = (backoff * 2).min(Duration::from_millis(5));
    }
}
/// Per-view rebuild-cell registry entry holding optional per-partition
/// [`RebuildableViewCell`] slots (`None` for empty or retired partition slots).
pub(crate) struct ViewCellEntry {
    pub(crate) name: RwLock<Option<String>>,
    pub(crate) cells: Box<[RwLock<Option<Arc<RebuildableViewCell>>>]>,
}

impl ViewCellEntry {
    fn new(partitions: u32) -> ViewCellEntry {
        let cells: Vec<RwLock<Option<Arc<RebuildableViewCell>>>> =
            (0..partitions).map(|_| RwLock::new(None)).collect();
        ViewCellEntry {
            name: RwLock::new(None),
            cells: cells.into_boxed_slice(),
        }
    }

    fn matches_name(&self, want: &str) -> bool {
        self.name
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_deref()
            == Some(want)
    }

    fn cell(&self, partition: PartitionId) -> Option<Arc<RebuildableViewCell>> {
        let slot = self.cells.get(partition as usize)?;
        slot.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn set_cell(&self, partition: PartitionId, view_name: String, cell: Arc<RebuildableViewCell>) {
        {
            let mut n = self.name.write().unwrap_or_else(PoisonError::into_inner);
            if n.is_none() {
                *n = Some(view_name);
            }
        }
        let prev = if let Some(slot) = self.cells.get(partition as usize) {
            let mut guard = slot.write().unwrap_or_else(PoisonError::into_inner);
            guard.replace(cell)
        } else {
            None
        };
        drop(prev);
    }

    fn clear_cell(&self, partition: PartitionId) {
        let prev = if let Some(slot) = self.cells.get(partition as usize) {
            let mut guard = slot.write().unwrap_or_else(PoisonError::into_inner);
            guard.take()
        } else {
            None
        };
        drop(prev);
    }
}

/// Registered view rebuild cells keyed by view name and indexed by partition.
type ViewCellMap = [ViewCellEntry];

struct PendingViewTransfer {
    from_peer: u16,
    partition: PartitionId,
    checkpoint: Option<Lsn>,
    total_pages: Option<u32>,
    total_bytes: usize,
    pages: BTreeMap<u32, ViewPageEntries>,
    last_progress: Instant,
    done: bool,
    failure: Option<ViewTransferFailure>,
}

struct ViewRequestQueue {
    stopped: bool,
    /// Each request frame, and when it came.
    items: VecDeque<(Instant, Bytes)>,
}

/// Coordinates peer-to-peer view snapshot requests and paginated replies over
/// [`PeerLinks`] for [`Runtime::rebuild_view`].
struct PeerViewExchange {
    next_req: AtomicU64,
    stopped: AtomicBool,
    pending: Mutex<HashMap<u64, PendingViewTransfer>>,
    cv: Condvar,
    requests: Mutex<ViewRequestQueue>,
    req_cv: Condvar,
}

impl PeerViewExchange {
    fn new(has_views: bool) -> Arc<Self> {
        Arc::new(Self {
            next_req: AtomicU64::new(1),
            stopped: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
            cv: Condvar::new(),
            requests: Mutex::new(ViewRequestQueue {
                stopped: !has_views,
                items: VecDeque::new(),
            }),
            req_cv: Condvar::new(),
        })
    }

    fn notify_shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
        {
            let _pending = lock(&self.pending);
            self.cv.notify_all();
        }
        {
            let mut reqs = lock(&self.requests);
            reqs.stopped = true;
            reqs.items.clear();
            self.req_cv.notify_all();
        }
    }

    /// Enqueues an inbound `VIEW_REQ_TAG` frame from a link reader thread onto
    /// the bounded `zr-view-sync` worker queue without touching any view store.
    /// Returns `Err(())` when the bounded queue is full so the caller can send
    /// `VIEW_STATUS_BUSY` back immediately.
    fn enqueue_request(&self, frame: Bytes) -> Result<(), ()> {
        self.enqueue_request_at(frame, Instant::now())
    }

    /// Enqueues `frame`, which came at `now`. A requester waits for one view at
    /// a time, so a request takes the place of one queued from the same node.
    fn enqueue_request_at(&self, frame: Bytes, now: Instant) -> Result<(), ()> {
        let mut reqs = lock(&self.requests);
        if reqs.stopped {
            return Ok(());
        }
        let from = frame.get(13..15).map(<[u8]>::to_vec);
        if let Some(from) = from
            && let Some(item) = reqs
                .items
                .iter_mut()
                .find(|(_, queued)| queued.get(13..15) == Some(from.as_slice()))
        {
            *item = (now, frame);
            self.req_cv.notify_one();
            return Ok(());
        }
        if reqs.items.len() >= VIEW_TRANSFER_MAX_REQUESTS {
            return Err(());
        }
        reqs.items.push_back((now, frame));
        self.req_cv.notify_one();
        Ok(())
    }

    /// The next queued request whose requester still waits for it at `now`,
    /// and when it came; the ones it no longer waits for are dropped.
    fn take_request(
        items: &mut VecDeque<(Instant, Bytes)>,
        now: Instant,
    ) -> Option<(Instant, Bytes)> {
        while let Some((at, frame)) = items.pop_front() {
            if now.saturating_duration_since(at) < VIEW_TRANSFER_TIMEOUT {
                return Some((at, frame));
            }
        }
        None
    }

    fn peer_authorized_for_view(
        published_node: &PublishedNode,
        partition: PartitionId,
        me: u16,
        from: u16,
    ) -> bool {
        if from == me || from == NO_NODE {
            return false;
        }
        // Any cluster-authenticated peer (`cluster_id` + link peer identity
        // verified by `TcpLinks`/`TlsLinks`) may pull read-only view snapshots
        // while this node holds an active replica of `partition`, including
        // learners preparing views prior to membership registration.
        published_node
            .members(partition)
            .is_some_and(|pm| pm.active().is_some())
    }

    fn encode_request(
        cluster_id: u64,
        partition: PartitionId,
        from: u16,
        req_id: u64,
        min_checkpoint: Lsn,
        name: &str,
    ) -> Option<Bytes> {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).ok()?;
        let mut out = Vec::with_capacity(33 + name_bytes.len());
        out.push(VIEW_REQ_TAG);
        out.extend_from_slice(&cluster_id.to_le_bytes());
        out.extend_from_slice(&partition.to_le_bytes());
        out.extend_from_slice(&from.to_le_bytes());
        out.extend_from_slice(&req_id.to_le_bytes());
        out.extend_from_slice(&min_checkpoint.0.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(name_bytes);
        Some(Bytes::from(out))
    }

    fn encode_status_reply(
        cluster_id: u64,
        partition: PartitionId,
        from: u16,
        req_id: u64,
        status: u8,
        value: u64,
    ) -> Bytes {
        let mut out = Vec::with_capacity(44);
        out.push(VIEW_REP_TAG);
        out.extend_from_slice(&cluster_id.to_le_bytes());
        out.extend_from_slice(&partition.to_le_bytes());
        out.extend_from_slice(&from.to_le_bytes());
        out.extend_from_slice(&req_id.to_le_bytes());
        out.push(status);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        Bytes::from(out)
    }

    fn send_busy_reply(bytes: &[u8], cluster_id: u64, me: u16, links: &dyn PeerLinks) {
        if bytes.len() < 23 || bytes[0] != VIEW_REQ_TAG {
            return;
        }
        let Ok(cid_bytes) = bytes[1..9].try_into() else {
            return;
        };
        if u64::from_le_bytes(cid_bytes) != cluster_id {
            return;
        }
        let (Ok(part_bytes), Ok(from_bytes), Ok(req_bytes)) = (
            bytes[9..13].try_into(),
            bytes[13..15].try_into(),
            bytes[15..23].try_into(),
        ) else {
            return;
        };
        let partition = u32::from_le_bytes(part_bytes);
        let from = u16::from_le_bytes(from_bytes);
        let req_id = u64::from_le_bytes(req_bytes);
        if from == me || from == NO_NODE {
            return;
        }
        let version = peer_version(links, from);
        let _ = links.send(
            from,
            version,
            Self::encode_status_reply(cluster_id, partition, me, req_id, VIEW_STATUS_BUSY, 0),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_page_reply(
        cluster_id: u64,
        partition: PartitionId,
        from: u16,
        req_id: u64,
        page_idx: u32,
        total_pages: u32,
        checkpoint: Lsn,
        page: &ViewPageBytes,
    ) -> Bytes {
        let mut out = Vec::with_capacity(44 + page.bytes.len());
        out.push(VIEW_REP_TAG);
        out.extend_from_slice(&cluster_id.to_le_bytes());
        out.extend_from_slice(&partition.to_le_bytes());
        out.extend_from_slice(&from.to_le_bytes());
        out.extend_from_slice(&req_id.to_le_bytes());
        out.push(VIEW_STATUS_OK);
        out.extend_from_slice(&page_idx.to_le_bytes());
        out.extend_from_slice(&total_pages.to_le_bytes());
        out.extend_from_slice(&checkpoint.0.to_le_bytes());
        out.extend_from_slice(&page.count.to_le_bytes());
        out.extend_from_slice(&page.bytes);
        Bytes::from(out)
    }

    /// Answers a view request using the default transfer cap and no stop flag.
    #[cfg(test)]
    fn handle_request(
        bytes: &[u8],
        cluster_id: u64,
        me: u16,
        view_cells: &ViewCellMap,
        published_node: &PublishedNode,
        links: &dyn PeerLinks,
    ) {
        let stop = AtomicBool::new(false);
        Self::handle_request_by(
            bytes,
            cluster_id,
            me,
            view_cells,
            published_node,
            links,
            VIEW_TRANSFER_MAX_BYTES,
            &stop,
        );
    }

    /// Answers a view request by streaming one `VIEW_TRANSFER_PAGE_BYTES` page
    /// buffer at a time directly inside `scan_atomic_with_checkpoint`,
    /// aborting only on `stop`, disconnect, or configured byte/entry limits.
    #[allow(clippy::too_many_arguments)]
    fn handle_request_by(
        bytes: &[u8],
        cluster_id: u64,
        me: u16,
        view_cells: &ViewCellMap,
        published_node: &PublishedNode,
        links: &dyn PeerLinks,
        max_bytes: usize,
        stop: &AtomicBool,
    ) {
        if bytes.len() < 33 || bytes[0] != VIEW_REQ_TAG {
            return;
        }
        let cid = u64::from_le_bytes(match bytes[1..9].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        if cid != cluster_id {
            return;
        }
        let partition = u32::from_le_bytes(match bytes[9..13].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let from = u16::from_le_bytes(match bytes[13..15].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let req_id = u64::from_le_bytes(match bytes[15..23].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let min_cp = Lsn(u64::from_le_bytes(match bytes[23..31].try_into() {
            Ok(a) => a,
            Err(_) => return,
        }));
        let name_len = usize::from(u16::from_le_bytes(match bytes[31..33].try_into() {
            Ok(a) => a,
            Err(_) => return,
        }));
        if bytes.len() != 33 + name_len {
            return;
        }
        let Ok(name) = std::str::from_utf8(&bytes[33..33 + name_len]) else {
            return;
        };
        if !Self::peer_authorized_for_view(published_node, partition, me, from) {
            return;
        }
        let initial_version = links.version(from);
        let send_version = peer_version(links, from);
        let send_status = |status: u8, value: u64| {
            let frame = Self::encode_status_reply(cluster_id, partition, me, req_id, status, value);
            let _ = send_frame_with_backpressure(
                links,
                from,
                initial_version,
                send_version,
                frame,
                stop,
            );
        };
        if stop.load(Ordering::Acquire) {
            return;
        }
        let Some(cell) = view_cells
            .iter()
            .find(|entry| entry.matches_name(name))
            .and_then(|entry| entry.cell(partition))
        else {
            send_status(VIEW_STATUS_UNAVAILABLE, 0);
            return;
        };
        if cell.is_out_of_service() {
            send_status(VIEW_STATUS_UNAVAILABLE, 0);
            return;
        }
        enum ScanAbort {
            Stopped,
            SendFailed,
            Unavailable,
            TooLarge,
            EntryTooLarge,
        }
        let mut cur = ViewPageBytes::default();
        let mut total_bytes = 0usize;
        let mut page_idx = 0u32;
        let mut abort: Option<ScanAbort> = None;
        let scanned = cell.scan_atomic_with_checkpoint(min_cp, &mut |checkpoint, k, v| {
            if stop.load(Ordering::Acquire) {
                abort = Some(ScanAbort::Stopped);
                return false;
            }
            let entry_bytes = 8usize.saturating_add(k.len()).saturating_add(v.len());
            if entry_bytes > VIEW_TRANSFER_MAX_ENTRY_BYTES {
                abort = Some(ScanAbort::EntryTooLarge);
                return false;
            }
            total_bytes = total_bytes.saturating_add(entry_bytes);
            if total_bytes > max_bytes {
                abort = Some(ScanAbort::TooLarge);
                return false;
            }
            if cur.count > 0
                && cur.bytes.len().saturating_add(entry_bytes) > VIEW_TRANSFER_PAGE_BYTES
            {
                if page_idx.saturating_add(1) >= VIEW_TRANSFER_MAX_PAGES {
                    abort = Some(ScanAbort::Unavailable);
                    return false;
                }
                let frame = Self::encode_page_reply(
                    cluster_id,
                    partition,
                    me,
                    req_id,
                    page_idx,
                    VIEW_STREAMING_PAGES,
                    checkpoint,
                    &cur,
                );
                if !send_frame_with_backpressure(
                    links,
                    from,
                    initial_version,
                    send_version,
                    frame,
                    stop,
                ) {
                    abort = Some(ScanAbort::SendFailed);
                    return false;
                }
                page_idx = page_idx.saturating_add(1);
                cur.count = 0;
                cur.bytes.clear();
            }
            cur.bytes.extend_from_slice(&(k.len() as u32).to_le_bytes());
            cur.bytes.extend_from_slice(k);
            cur.bytes.extend_from_slice(&(v.len() as u32).to_le_bytes());
            cur.bytes.extend_from_slice(v);
            cur.count += 1;
            true
        });
        match (scanned, abort) {
            (_, Some(ScanAbort::Stopped | ScanAbort::SendFailed)) => {}
            (_, Some(ScanAbort::TooLarge)) => {
                send_status(VIEW_STATUS_TOO_LARGE, max_bytes as u64);
            }
            (_, Some(ScanAbort::EntryTooLarge)) => {
                send_status(
                    VIEW_STATUS_ENTRY_TOO_LARGE,
                    VIEW_TRANSFER_MAX_ENTRY_BYTES as u64,
                );
            }
            (_, Some(ScanAbort::Unavailable)) => {
                send_status(VIEW_STATUS_UNAVAILABLE, 0);
            }
            (Ok(Some(checkpoint)), None) => {
                let total_pages = page_idx.saturating_add(1);
                let frame = Self::encode_page_reply(
                    cluster_id,
                    partition,
                    me,
                    req_id,
                    page_idx,
                    total_pages,
                    checkpoint,
                    &cur,
                );
                let _ = send_frame_with_backpressure(
                    links,
                    from,
                    initial_version,
                    send_version,
                    frame,
                    stop,
                );
            }
            _ => {
                send_status(VIEW_STATUS_UNAVAILABLE, 0);
            }
        }
    }

    fn handle_reply(&self, bytes: &[u8], cluster_id: u64, max_bytes: usize) {
        if bytes.len() < 44 || bytes[0] != VIEW_REP_TAG {
            return;
        }
        let cid = u64::from_le_bytes(match bytes[1..9].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        if cid != cluster_id {
            return;
        }
        let partition = u32::from_le_bytes(match bytes[9..13].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let from = u16::from_le_bytes(match bytes[13..15].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let req_id = u64::from_le_bytes(match bytes[15..23].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let status = bytes[23];
        let page_idx = u32::from_le_bytes(match bytes[24..28].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let total_pages = u32::from_le_bytes(match bytes[28..32].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let cp_or_limit = u64::from_le_bytes(match bytes[32..40].try_into() {
            Ok(a) => a,
            Err(_) => return,
        });
        let checkpoint = Lsn(cp_or_limit);
        let entry_count = u32::from_le_bytes(match bytes[40..44].try_into() {
            Ok(a) => a,
            Err(_) => return,
        }) as usize;
        let payload_bytes = bytes.len() - 44;
        let is_streaming = total_pages == VIEW_STREAMING_PAGES;

        {
            let mut pending = lock(&self.pending);
            let Some(slot) = pending.get_mut(&req_id) else {
                return;
            };
            if slot.from_peer != from
                || slot.partition != partition
                || slot.failure.is_some()
                || slot.done
            {
                return;
            }
            if status != VIEW_STATUS_OK {
                slot.failure = Some(match status {
                    VIEW_STATUS_BUSY => ViewTransferFailure::Busy,
                    VIEW_STATUS_TOO_LARGE => ViewTransferFailure::TooLarge(cp_or_limit),
                    VIEW_STATUS_ENTRY_TOO_LARGE => ViewTransferFailure::EntryTooLarge(cp_or_limit),
                    _ => ViewTransferFailure::Unavailable,
                });
                slot.pages.clear();
                self.cv.notify_all();
                return;
            }
            let bounds_ok = if is_streaming {
                page_idx < VIEW_TRANSFER_MAX_PAGES
            } else {
                total_pages > 0 && total_pages <= VIEW_TRANSFER_MAX_PAGES && page_idx < total_pages
            };
            if !bounds_ok || entry_count > VIEW_TRANSFER_MAX_PAGE_ENTRIES {
                return;
            }
            if slot.pages.contains_key(&page_idx) {
                return;
            }
            if let Some(prev_cp) = slot.checkpoint
                && prev_cp != checkpoint
            {
                slot.failure = Some(ViewTransferFailure::Invalid);
                slot.pages.clear();
                self.cv.notify_all();
                return;
            }
            if let Some(prev_total) = slot.total_pages
                && ((!is_streaming && prev_total != total_pages) || page_idx >= prev_total)
            {
                slot.failure = Some(ViewTransferFailure::Invalid);
                slot.pages.clear();
                self.cv.notify_all();
                return;
            }
            if slot.total_bytes.saturating_add(payload_bytes) > max_bytes {
                slot.failure = Some(ViewTransferFailure::TooLarge(max_bytes as u64));
                slot.pages.clear();
                self.cv.notify_all();
                return;
            }
        }

        let mut cursor = 44usize;
        let mut entries = Vec::with_capacity(entry_count.min(1024));
        for _ in 0..entry_count {
            let Some(k_end) = cursor.checked_add(4) else {
                return;
            };
            if k_end > bytes.len() {
                return;
            }
            let k_len = u32::from_le_bytes(match bytes[cursor..k_end].try_into() {
                Ok(a) => a,
                Err(_) => return,
            }) as usize;
            cursor = k_end;
            let Some(k_data_end) = cursor.checked_add(k_len) else {
                return;
            };
            if k_data_end > bytes.len() {
                return;
            }
            let key = bytes[cursor..k_data_end].to_vec();
            cursor = k_data_end;
            let Some(v_end) = cursor.checked_add(4) else {
                return;
            };
            if v_end > bytes.len() {
                return;
            }
            let v_len = u32::from_le_bytes(match bytes[cursor..v_end].try_into() {
                Ok(a) => a,
                Err(_) => return,
            }) as usize;
            cursor = v_end;
            let Some(v_data_end) = cursor.checked_add(v_len) else {
                return;
            };
            if v_data_end > bytes.len() {
                return;
            }
            let val = bytes[cursor..v_data_end].to_vec();
            cursor = v_data_end;
            entries.push((key, val));
        }
        if cursor != bytes.len() {
            return;
        }
        let mut pending = lock(&self.pending);
        if let Some(slot) = pending.get_mut(&req_id) {
            if slot.from_peer != from
                || slot.partition != partition
                || slot.failure.is_some()
                || slot.done
                || slot.pages.contains_key(&page_idx)
            {
                return;
            }
            if let Some(prev_cp) = slot.checkpoint
                && prev_cp != checkpoint
            {
                slot.failure = Some(ViewTransferFailure::Invalid);
                slot.pages.clear();
                self.cv.notify_all();
                return;
            }
            if let Some(prev_total) = slot.total_pages
                && ((!is_streaming && prev_total != total_pages) || page_idx >= prev_total)
            {
                slot.failure = Some(ViewTransferFailure::Invalid);
                slot.pages.clear();
                self.cv.notify_all();
                return;
            }
            let next_bytes = slot.total_bytes.saturating_add(payload_bytes);
            if next_bytes > max_bytes {
                slot.failure = Some(ViewTransferFailure::TooLarge(max_bytes as u64));
                slot.pages.clear();
                self.cv.notify_all();
                return;
            }
            slot.checkpoint = Some(checkpoint);
            if !is_streaming {
                slot.total_pages = Some(total_pages);
            }
            slot.total_bytes = next_bytes;
            slot.pages.insert(page_idx, entries);
            slot.last_progress = Instant::now();
            if let Some(expected) = slot.total_pages
                && slot.pages.len() == expected as usize
            {
                slot.done = true;
            }
            self.cv.notify_all();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_from_peer(
        &self,
        links: &dyn PeerLinks,
        cluster_id: u64,
        me: u16,
        partition: PartitionId,
        peer: u16,
        name: &str,
        min_checkpoint: Lsn,
        max_bytes: usize,
        shutdown: &AtomicBool,
    ) -> FetchOutcome {
        let req_id = self.next_req.fetch_add(1, Ordering::Relaxed);
        let Some(frame) =
            Self::encode_request(cluster_id, partition, me, req_id, min_checkpoint, name)
        else {
            return FetchOutcome::Unavailable;
        };
        let started = Instant::now();
        {
            let mut pending = lock(&self.pending);
            pending.insert(
                req_id,
                PendingViewTransfer {
                    from_peer: peer,
                    partition,
                    checkpoint: None,
                    total_pages: None,
                    total_bytes: 0,
                    pages: BTreeMap::new(),
                    last_progress: started,
                    done: false,
                    failure: None,
                },
            );
        }
        struct RemoveOnDrop<'a>(&'a PeerViewExchange, u64);
        impl Drop for RemoveOnDrop<'_> {
            fn drop(&mut self) {
                lock(&self.0.pending).remove(&self.1);
            }
        }
        let _guard = RemoveOnDrop(self, req_id);
        let _ = max_bytes;
        let version = peer_version(links, peer);
        if !links.send(peer, version, frame) {
            return FetchOutcome::Unavailable;
        }
        let mut pending = lock(&self.pending);
        loop {
            if self.stopped.load(Ordering::Acquire) || shutdown.load(Ordering::SeqCst) {
                return FetchOutcome::Unavailable;
            }
            let Some(slot) = pending.get(&req_id) else {
                return FetchOutcome::Unavailable;
            };
            if let Some(fail) = slot.failure {
                return match fail {
                    ViewTransferFailure::Busy => FetchOutcome::Busy,
                    ViewTransferFailure::TooLarge(limit) => FetchOutcome::TooLarge {
                        peer,
                        max_bytes: limit,
                    },
                    ViewTransferFailure::EntryTooLarge(limit) => FetchOutcome::EntryTooLarge {
                        peer,
                        max_entry_bytes: limit,
                    },
                    ViewTransferFailure::Unavailable | ViewTransferFailure::Invalid => {
                        FetchOutcome::Unavailable
                    }
                };
            }
            if slot.done {
                let Some(slot) = pending.remove(&req_id) else {
                    return FetchOutcome::Unavailable;
                };
                let Some(cp) = slot.checkpoint else {
                    return FetchOutcome::Unavailable;
                };
                if cp < min_checkpoint {
                    return FetchOutcome::Unavailable;
                }
                let mut entries = Vec::new();
                for page in slot.pages.into_values() {
                    entries.extend(page);
                }
                return FetchOutcome::Fetched(ViewSeed {
                    checkpoint: cp,
                    entries,
                });
            }
            let deadline = slot.last_progress + VIEW_TRANSFER_TIMEOUT;
            let now = Instant::now();
            if now >= deadline {
                return FetchOutcome::Timeout;
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let (guard, _) = self
                .cv
                .wait_timeout(pending, wait)
                .unwrap_or_else(PoisonError::into_inner);
            pending = guard;
        }
    }
}

/// Coordinates non-blocking durable-epoch queries (`98` / `99`) used by
/// `GroupControl::forget` before deleting retired partition data.
struct DurableEpochExchange {
    next_req: AtomicU64,
    pending: Mutex<HashMap<u64, HashMap<u16, PartitionMembers>>>,
    cv: Condvar,
}

impl DurableEpochExchange {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_req: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            cv: Condvar::new(),
        })
    }

    fn notify_shutdown(&self) {
        let _pending = lock(&self.pending);
        self.cv.notify_all();
    }

    fn encode_request(cluster_id: u64, partition: PartitionId, from: u16, req_id: u64) -> Bytes {
        let mut out = Vec::with_capacity(23);
        out.push(DURABLE_EPOCH_REQ_TAG);
        out.extend_from_slice(&cluster_id.to_le_bytes());
        out.extend_from_slice(&partition.to_le_bytes());
        out.extend_from_slice(&from.to_le_bytes());
        out.extend_from_slice(&req_id.to_le_bytes());
        Bytes::from(out)
    }

    fn encode_reply(
        cluster_id: u64,
        partition: PartitionId,
        from: u16,
        req_id: u64,
        snap: Option<&PartitionMembers>,
    ) -> Bytes {
        let mut rec_bytes = Vec::new();
        let (slot_kind, has_de, de, stint) = match snap.map(|s| &s.state) {
            None | Some(PartitionSlotState::Empty) => (0u8, 0u8, 0u32, 0u64),
            Some(PartitionSlotState::Active(a)) => {
                a.info.record.encode(&mut rec_bytes);
                let kind = if a.info.role == MemberRole::Member {
                    1u8
                } else {
                    2u8
                };
                (
                    kind,
                    u8::from(a.durable_epoch.is_some()),
                    a.durable_epoch.unwrap_or(0),
                    a.info.stint,
                )
            }
            Some(PartitionSlotState::Retired {
                stint,
                record,
                durable_epoch,
                ..
            }) => {
                record.encode(&mut rec_bytes);
                (3u8, 1u8, *durable_epoch, *stint)
            }
        };
        let mut out = Vec::with_capacity(41 + rec_bytes.len());
        out.push(DURABLE_EPOCH_REP_TAG);
        out.extend_from_slice(&cluster_id.to_le_bytes());
        out.extend_from_slice(&partition.to_le_bytes());
        out.extend_from_slice(&from.to_le_bytes());
        out.extend_from_slice(&req_id.to_le_bytes());
        out.push(slot_kind);
        out.push(has_de);
        out.extend_from_slice(&de.to_le_bytes());
        out.extend_from_slice(&stint.to_le_bytes());
        out.extend_from_slice(&(rec_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&rec_bytes);
        Bytes::from(out)
    }

    fn handle_request(
        bytes: &[u8],
        cluster_id: u64,
        me: u16,
        published_node: &PublishedNode,
        links: &dyn PeerLinks,
    ) {
        if bytes.len() != 23 || bytes[0] != DURABLE_EPOCH_REQ_TAG {
            return;
        }
        let (Ok(cid_b), Ok(part_b), Ok(from_b), Ok(req_b)) = (
            bytes[1..9].try_into(),
            bytes[9..13].try_into(),
            bytes[13..15].try_into(),
            bytes[15..23].try_into(),
        ) else {
            return;
        };
        if u64::from_le_bytes(cid_b) != cluster_id {
            return;
        }
        let partition = u32::from_le_bytes(part_b);
        let from = u16::from_le_bytes(from_b);
        let req_id = u64::from_le_bytes(req_b);
        if from == me || from == NO_NODE {
            return;
        }
        let snap = published_node.members(partition);
        let reply = Self::encode_reply(cluster_id, partition, me, req_id, snap.as_ref());
        let version = peer_version(links, from);
        let _ = links.send(from, version, reply);
    }

    fn handle_reply(&self, bytes: &[u8], cluster_id: u64) {
        if bytes.len() < 41 || bytes[0] != DURABLE_EPOCH_REP_TAG {
            return;
        }
        let (Ok(cid_b), Ok(part_b), Ok(from_b), Ok(req_b), Ok(de_b), Ok(stint_b), Ok(rec_len_b)) = (
            bytes[1..9].try_into(),
            bytes[9..13].try_into(),
            bytes[13..15].try_into(),
            bytes[15..23].try_into(),
            bytes[25..29].try_into(),
            bytes[29..37].try_into(),
            bytes[37..41].try_into(),
        ) else {
            return;
        };
        if u64::from_le_bytes(cid_b) != cluster_id {
            return;
        }
        let partition = u32::from_le_bytes(part_b);
        let from = u16::from_le_bytes(from_b);
        let req_id = u64::from_le_bytes(req_b);
        let slot_kind = bytes[23];
        let has_de = bytes[24] != 0;
        let de = u32::from_le_bytes(de_b);
        let stint = u64::from_le_bytes(stint_b);
        let rec_len = u32::from_le_bytes(rec_len_b) as usize;
        if bytes.len() != 41 + rec_len {
            return;
        }
        let state = match slot_kind {
            0 => PartitionSlotState::Empty,
            1 | 2 => {
                let Ok(record) = GroupRecord::decode(&bytes[41..41 + rec_len]) else {
                    return;
                };
                let role = if slot_kind == 1 {
                    MemberRole::Member
                } else {
                    MemberRole::Learner
                };
                let durable_epoch = has_de.then_some(de);
                let n = record.members.len();
                let survives = n.saturating_sub(zr_cluster::quorum(n));
                PartitionSlotState::Active(Box::new(ActiveMembers {
                    info: zr_cluster::MembersInfo {
                        record,
                        node: from,
                        stint,
                        role,
                        mark: AreaMark::None,
                        survives,
                        wait_reason: None,
                        pending: None,
                        open_entry: None,
                        settling: false,
                        durable_log_view: None,
                    },
                    durable_epoch,
                    consensus_role: Role::Backup,
                    view: 0,
                    leader: None,
                    leader_admin: None,
                    learner_move: None,
                    commit: 0,
                    readable: 0,
                    held: 0,
                    addresses: Vec::new(),
                    views_live: false,
                    skipped_views: Vec::new(),
                    sinks_live: false,
                }))
            }
            3 => {
                let Ok(record) = GroupRecord::decode(&bytes[41..41 + rec_len]) else {
                    return;
                };
                PartitionSlotState::Retired {
                    stint,
                    record,
                    durable_epoch: de,
                    forgotten: false,
                }
            }
            _ => return,
        };
        let pm = PartitionMembers {
            partition,
            cluster_id,
            node: from,
            state,
        };
        let mut pending = lock(&self.pending);
        if let Some(replies) = pending.get_mut(&req_id) {
            replies.insert(from, pm);
            self.cv.notify_all();
        }
    }
}

/// Background worker thread (`zr-view-sync`) serving inbound `VIEW_REQ_TAG`
/// view-rebuild snapshot requests strictly off `TcpLinks` reader threads and
/// off `zr-rt-admin`.
#[allow(clippy::too_many_arguments)]
fn run_view_exchange_worker<A: App>(
    shared: Arc<Shared<A>>,
    links: Arc<dyn PeerLinks>,
    exchange: Arc<PeerViewExchange>,
    view_cells: Arc<ViewCellMap>,
    published_node: Arc<PublishedNode>,
    cluster_id: u64,
    me: u16,
    max_bytes: usize,
) {
    loop {
        if shared.workers_stop.load(Ordering::SeqCst) || exchange.stopped.load(Ordering::Acquire) {
            break;
        }
        let frame = {
            let mut reqs = lock(&exchange.requests);
            while reqs.items.is_empty()
                && !reqs.stopped
                && !shared.workers_stop.load(Ordering::SeqCst)
            {
                reqs = exchange
                    .req_cv
                    .wait(reqs)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            if reqs.stopped || shared.workers_stop.load(Ordering::SeqCst) {
                break;
            }
            PeerViewExchange::take_request(&mut reqs.items, Instant::now())
        };
        let Some((_came, frame)) = frame else {
            continue;
        };
        PeerViewExchange::handle_request_by(
            &frame,
            cluster_id,
            me,
            &view_cells,
            &published_node,
            &*links,
            max_bytes,
            &exchange.stopped,
        );
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
struct PubSig {
    epoch: u32,
    durable_epoch: Option<u32>,
    durable_log_view: Option<u64>,
    settling: bool,
    stint: u64,
    member_role: MemberRole,
    consensus_role: Role,
    view: u64,
    leader: Option<u16>,
    has_pending: bool,
    pending_handed_out: bool,
    pending_holding: bool,
    has_open_entry: bool,
    has_learner_move: bool,
    wait_reason: Option<&'static str>,
}

/// How many readers a primary's subscriptions catching up share.
const CATCH_UP_READERS: usize = 2;
/// How long a primary waits before it asks again for an engine that could
/// not be built, as while a batch it would replay is being repaired.
const BUILD_RETRY_NS: Nanos = 10_000_000;
/// The shortest time between two ticks of a replica.
const MIN_TICK: Nanos = 1_000_000;
/// How many steps the follower takes in one round to bring the standby up
/// to where a copy was asked for.
const COPY_STEPS: usize = 16;
/// How long the disk thread waits before it looks whether it is to end.
const DISK_POLL: Duration = Duration::from_millis(50);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What the follower produced for a primary that asked for a copy of its
/// standby.
#[doc(hidden)]
pub enum StandbyCopyOutcome<A: App> {
    /// A copy at the requested position.
    Core(Box<Core<A>>),
    /// No copy (snapshots off, or the standby moved past the requested
    /// position): an application without tables replays the whole log.
    None,
    /// An application with tables could not be copied at the head, so its
    /// engine cannot start without violating the head-only rule.
    Failed(String),
}

/// A copy of the standby, for the primary to build its engine from.
#[doc(hidden)]
pub struct StandbyCopied<A: App> {
    /// Where the primary asked for it.
    pub at: Lsn,
    /// Outcome produced for the requested position.
    pub outcome: StandbyCopyOutcome<A>,
    /// Disk-backed table version published alongside `outcome` when running
    /// with `disk_state`.
    pub disk_version: Option<Arc<zr_state::DiskVersion>>,
}

struct Copying<A: App> {
    asked: Option<Lsn>,
    answer: Option<StandbyCopied<A>>,
}

/// Lifecycle phase of a partition slot whose threads have been created.
const PHASE_RUNNING: u8 = 1;
const PHASE_RETIRING: u8 = 2;
const PHASE_EMPTY: u8 = 3;
const PHASE_FAILED: u8 = 4;

/// Final handshake handing a partition thread its follower-side handles after
/// the follower thread has taken `PartFollowers`.
struct PartGo<A: App> {
    tables: Option<Box<PartitionTables<A>>>,
    sink_lead: Option<SinkLead>,
    archive: Option<Arc<ArchivePartHandle>>,
    erasure_gate: Option<crate::erasure::RuntimeErasureGate>,
    ack: std_mpsc::SyncSender<()>,
}

/// Type alias for the startup handshake result returned by a live partition
/// thread after constructing `Replica` and `Member`.
type ReadyReplica = (ReadPoint, Lsn, Vec<(u32, Lsn, u64)>, BootBlobMeta);

/// Inputs passed to a partition thread so it builds `Replica` and `Member` on
/// its own thread during a live start or rejoin.
struct StartPayload<A: App> {
    rc: ReplicaConfig,
    boot: Boot,
    boot_incarnations: Vec<FoundIncarnation>,
    wire_versions: Versions,
    stored_wire_versions: Option<SuperblockWireVersions>,
    started: Nanos,
    wall_ms: u64,
    default_promise: Promise,
    tick_every: Nanos,
    engine_cfg: EngineConfig,
    open: OpenReader,
    initial_batches: u64,
    durable_epoch: Option<u32>,
    learner_move: Option<LearnerMoveInfo>,
    ready: std_mpsc::SyncSender<Result<ReadyReplica, RuntimeError>>,
    go: std_mpsc::Receiver<PartGo<A>>,
}

/// Reply from a live partition thread checking a learner join request.
enum JoinActiveCheck {
    ExistingLearner {
        stint: u64,
        learner_move: Option<LearnerMoveInfo>,
    },
    NotRunning,
}

/// Control request sent into a partition slot's thread through [`GroupInbox`].
enum PartCmd<A: App> {
    Start(Box<StartPayload<A>>),
    Stop {
        retired: Option<GroupArea>,
        reply: std_mpsc::SyncSender<()>,
    },
    Forget {
        reply: std_mpsc::SyncSender<Result<(), RuntimeError>>,
    },
    Members {
        reply: std_mpsc::SyncSender<PartitionMembers>,
    },
    Change {
        change: MemberChange,
        hold: Nanos,
        reply: std_mpsc::SyncSender<Result<ChangeAccepted, MembershipError>>,
    },
    DropChange {
        expected: Option<ExpectedChange>,
        reply: std_mpsc::SyncSender<Result<bool, MembershipError>>,
    },
    ClearPendingChangeForTest {
        reply: std_mpsc::SyncSender<bool>,
    },
    CheckJoin {
        incoming: GroupRecord,
        reply: std_mpsc::SyncSender<Result<JoinActiveCheck, MembershipError>>,
    },
    DropLearner {
        stint: Option<u64>,
        expected_move: Option<LearnerMove>,
        reply: std_mpsc::SyncSender<Result<bool, MembershipError>>,
    },
    AcceptLoss {
        reply: std_mpsc::SyncSender<Result<AcceptLossResult, Refusal>>,
    },
    BlobWhole {
        epoch: u32,
        view: u64,
        node: u16,
        stint: u64,
        nonce: u64,
    },
    TransferLeadership {
        target: u16,
        reply: std_mpsc::SyncSender<Result<TransferStatus, MembershipError>>,
    },
    ViewRebuildContext {
        reply: std_mpsc::SyncSender<(Lsn, Vec<u16>)>,
    },
}

/// Published read-only snapshot of one partition's [`PartitionArchive`], read
/// without blocking the partition thread.
struct ArchivePublished {
    stats: Mutex<ArchiveFollowerStats>,
    health: Mutex<ArchiveFollowerHealth>,
    log_floor: AtomicU64,
    overloaded: AtomicBool,
    full_for_leader_pref: AtomicBool,
}

impl ArchivePublished {
    fn new(archive: &PartitionArchive) -> Arc<Self> {
        Arc::new(Self {
            stats: Mutex::new(archive.stats()),
            health: Mutex::new(archive.health()),
            log_floor: AtomicU64::new(archive.log_floor().map_or(0, |lsn| lsn.0)),
            overloaded: AtomicBool::new(archive.should_refuse_overloaded()),
            full_for_leader_pref: AtomicBool::new(archive.is_archive_full_for_leader_pref()),
        })
    }

    fn update(&self, archive: &PartitionArchive) {
        *lock(&self.stats) = archive.stats();
        *lock(&self.health) = archive.health();
        self.log_floor.store(
            archive.log_floor().map_or(0, |lsn| lsn.0),
            Ordering::Release,
        );
        self.overloaded
            .store(archive.should_refuse_overloaded(), Ordering::Release);
        self.full_for_leader_pref
            .store(archive.is_archive_full_for_leader_pref(), Ordering::Release);
    }

    fn stats(&self) -> ArchiveFollowerStats {
        *lock(&self.stats)
    }

    fn health(&self) -> ArchiveFollowerHealth {
        lock(&self.health).clone()
    }

    fn log_floor(&self) -> Option<Lsn> {
        let raw = self.log_floor.load(Ordering::Acquire);
        (raw != 0).then_some(Lsn(raw))
    }

    fn clamp_release_before(&self, candidate: Lsn) -> Lsn {
        let limit = match self.log_floor() {
            None => Lsn::ZERO,
            Some(floor) => Lsn(floor.0.saturating_add(1)),
        };
        candidate.min(limit)
    }

    fn overloaded(&self) -> bool {
        self.overloaded.load(Ordering::Acquire)
    }

    fn full_for_leader_pref(&self) -> bool {
        self.full_for_leader_pref.load(Ordering::Acquire)
    }
}

/// Maximum durable records polled into one partition's [`PartitionArchive`]
/// per background worker turn.
const ARCHIVE_POLL_BATCH: usize = 256;
/// Maximum queued inbound peer archive messages (`ArchiveSegRequest` /
/// `ArchiveSegReply`) held by [`ArchiveWorkerHandle`] before dropping excess
/// messages (peers retry).
const MAX_ARCHIVE_PEER_QUEUE: usize = 256;
/// Periodic background archive maintenance poll interval for second-copy
/// uploads, 7-day scrubs, and peer repair timeouts.
const ARCHIVE_WORKER_POLL: Duration = Duration::from_millis(25);

/// Per-partition runtime archive state owned exclusively by the background
/// `zr-archive` worker thread (never touched on the partition consensus thread).
struct GroupArchiveState {
    archive: PartitionArchive,
    reader: Box<dyn LogReader>,
    second_copy: Option<Arc<dyn SecondCopy>>,
    published: Arc<ArchivePublished>,
    last_health_note: Option<String>,
    inflight_peer: Option<(u16, Nanos)>,
}

struct MountedArchive {
    state: Box<GroupArchiveState>,
    ctx: ArchivePeerContext,
    peers: Vec<u16>,
    durable_commit: Lsn,
}

struct ArchiveSlotSignal {
    durable_commit: AtomicU64,
    dirty: AtomicBool,
}

impl ArchiveSlotSignal {
    fn new() -> Self {
        Self {
            durable_commit: AtomicU64::new(0),
            dirty: AtomicBool::new(false),
        }
    }
}

enum ArchiveEvent {
    Mount {
        partition: PartitionId,
        mounted: Box<MountedArchive>,
    },
    Unmount {
        partition: PartitionId,
        reply: std_mpsc::SyncSender<()>,
    },
    Meta {
        partition: PartitionId,
        role: ArchiveRole,
        ctx: ArchivePeerContext,
        peers: Vec<u16>,
    },
    InstalledGap {
        partition: PartitionId,
        lsn: Lsn,
    },
    PeerMessage {
        partition: PartitionId,
        message: Message,
    },
    ScrubNow {
        partition: PartitionId,
        reply: std_mpsc::SyncSender<Result<ArchiveScrubOutcome, MembershipError>>,
    },
    FlushSegment {
        partition: PartitionId,
        reply: std_mpsc::SyncSender<Result<Option<SegmentMeta>, MembershipError>>,
    },
}

struct ArchiveWorkerQueue {
    events: VecDeque<ArchiveEvent>,
    peer_queued: usize,
    stopped: bool,
}

/// Non-blocking handle to the node's background `zr-archive` worker thread.
/// Holds no `Arc<Shared<A>>` or `Arc<dyn PeerLinks>` to prevent reference cycles.
struct ArchiveWorkerHandle {
    signals: Box<[ArchiveSlotSignal]>,
    archives: Arc<[Mutex<Option<Arc<ArchivePublished>>>]>,
    queue: Mutex<ArchiveWorkerQueue>,
    cv: Condvar,
}

/// Per-partition lightweight handle owned by [`GroupPart`] for lock-free
/// overload/log-floor checks and non-blocking commit/metadata notifications.
struct ArchivePartHandle {
    partition: PartitionId,
    published: Arc<ArchivePublished>,
    worker: Arc<ArchiveWorkerHandle>,
}

impl ArchivePartHandle {
    #[inline]
    fn overloaded(&self) -> bool {
        self.published.overloaded()
    }

    #[inline]
    fn clamp_release_before(&self, candidate: Lsn) -> Lsn {
        self.published.clamp_release_before(candidate)
    }

    #[inline]
    fn note_commit(&self, lsn: Lsn) {
        self.worker.note_commit(self.partition, lsn);
    }

    fn note_meta(&self, role: ArchiveRole, ctx: ArchivePeerContext, peers: Vec<u16>) {
        self.worker.push_meta(self.partition, role, ctx, peers);
    }

    fn note_installed_gap(&self, lsn: Lsn) {
        self.worker.push_installed_gap(self.partition, lsn);
    }
}

impl ArchiveWorkerHandle {
    fn new(partitions: u32, archives: Arc<[Mutex<Option<Arc<ArchivePublished>>>]>) -> Arc<Self> {
        Arc::new(Self {
            signals: (0..partitions).map(|_| ArchiveSlotSignal::new()).collect(),
            archives,
            queue: Mutex::new(ArchiveWorkerQueue {
                events: VecDeque::new(),
                peer_queued: 0,
                stopped: false,
            }),
            cv: Condvar::new(),
        })
    }

    fn wake(&self) {
        let _guard = lock(&self.queue);
        self.cv.notify_one();
    }

    #[inline]
    fn note_commit(&self, partition: PartitionId, lsn: Lsn) {
        if let Some(sig) = self.signals.get(partition as usize) {
            sig.durable_commit.fetch_max(lsn.0, Ordering::AcqRel);
            if !sig.dirty.swap(true, Ordering::AcqRel) {
                self.wake();
            }
        }
    }

    fn push_event(&self, event: ArchiveEvent) -> bool {
        let mut q = lock(&self.queue);
        if q.stopped {
            return false;
        }
        q.events.push_back(event);
        self.cv.notify_one();
        true
    }

    fn push_peer(&self, partition: PartitionId, message: Message) {
        let mut q = lock(&self.queue);
        if q.stopped || q.peer_queued >= MAX_ARCHIVE_PEER_QUEUE {
            return;
        }
        q.peer_queued += 1;
        q.events
            .push_back(ArchiveEvent::PeerMessage { partition, message });
        self.cv.notify_one();
    }

    fn push_meta(
        &self,
        partition: PartitionId,
        role: ArchiveRole,
        ctx: ArchivePeerContext,
        peers: Vec<u16>,
    ) {
        let _ = self.push_event(ArchiveEvent::Meta {
            partition,
            role,
            ctx,
            peers,
        });
    }

    fn push_installed_gap(&self, partition: PartitionId, lsn: Lsn) {
        let _ = self.push_event(ArchiveEvent::InstalledGap { partition, lsn });
    }

    fn part_handle(
        self: &Arc<Self>,
        partition: PartitionId,
        published: Arc<ArchivePublished>,
    ) -> Arc<ArchivePartHandle> {
        Arc::new(ArchivePartHandle {
            partition,
            published,
            worker: self.clone(),
        })
    }

    fn mount(
        self: &Arc<Self>,
        partition: PartitionId,
        state: Box<GroupArchiveState>,
        ctx: ArchivePeerContext,
        peers: Vec<u16>,
        durable_commit: Lsn,
    ) -> Option<Arc<ArchivePartHandle>> {
        let published = state.published.clone();
        if let Some(slot) = self.archives.get(partition as usize) {
            *lock(slot) = Some(published.clone());
        }
        if let Some(sig) = self.signals.get(partition as usize) {
            sig.durable_commit
                .store(durable_commit.0, Ordering::Release);
            sig.dirty
                .store(durable_commit > Lsn::ZERO, Ordering::Release);
        }
        let mounted = Box::new(MountedArchive {
            state,
            ctx,
            peers,
            durable_commit,
        });
        if self.push_event(ArchiveEvent::Mount { partition, mounted }) {
            Some(self.part_handle(partition, published))
        } else {
            if let Some(slot) = self.archives.get(partition as usize) {
                *lock(slot) = None;
            }
            None
        }
    }

    fn unmount(&self, partition: PartitionId) {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        if self.push_event(ArchiveEvent::Unmount {
            partition,
            reply: reply_tx,
        }) {
            let _ = reply_rx.recv();
        } else if let Some(slot) = self.archives.get(partition as usize) {
            *lock(slot) = None;
        }
    }

    fn scrub_now(&self, partition: PartitionId) -> Result<ArchiveScrubOutcome, MembershipError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        if !self.push_event(ArchiveEvent::ScrubNow {
            partition,
            reply: reply_tx,
        }) {
            return Err(MembershipError::ShuttingDown);
        }
        reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)?
    }

    fn flush_segment(
        &self,
        partition: PartitionId,
    ) -> Result<Option<SegmentMeta>, MembershipError> {
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        if !self.push_event(ArchiveEvent::FlushSegment {
            partition,
            reply: reply_tx,
        }) {
            return Err(MembershipError::ShuttingDown);
        }
        reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)?
    }

    fn stop(&self) {
        let drained = {
            let mut q = lock(&self.queue);
            q.stopped = true;
            q.peer_queued = 0;
            self.cv.notify_all();
            std::mem::take(&mut q.events)
        };
        for ev in drained {
            match ev {
                ArchiveEvent::Unmount { reply, .. } => {
                    let _ = reply.send(());
                }
                ArchiveEvent::ScrubNow { reply, .. } => {
                    let _ = reply.send(Err(MembershipError::ShuttingDown));
                }
                ArchiveEvent::FlushSegment { reply, .. } => {
                    let _ = reply.send(Err(MembershipError::ShuttingDown));
                }
                _ => {}
            }
        }
    }
}

fn send_archive_msg(links: &dyn PeerLinks, to: u16, msg: &Message) -> Result<bool, ()> {
    let version = peer_version(links, to);
    let mut bytes = Vec::new();
    if msg.encode_at(version, &mut bytes).is_err() {
        return Err(());
    }
    Ok(links.send(to, version, Bytes::from(bytes)))
}

fn sync_archive_health<A: App>(
    shared: &Shared<A>,
    partition: PartitionId,
    state: &mut GroupArchiveState,
) {
    state.published.update(&state.archive);
    let entry = state.archive.health_follower_entry();
    let next_note = entry.as_ref().map(|(_, _, msg)| msg.clone());
    if state.last_health_note == next_note {
        return;
    }
    state.last_health_note = next_note.clone();
    let mut errors = lock(&shared.follower_errors);
    errors.retain(|(p, name, _)| !(*p == partition && name == ARCHIVE_CAUSE));
    if let Some(msg) = next_note {
        errors.push((partition, ARCHIVE_CAUSE.to_string(), msg));
    }
}

fn clear_archive_health<A: App>(shared: &Shared<A>, partition: PartitionId) {
    lock(&shared.follower_errors)
        .retain(|(p, name, _)| !(*p == partition && name == ARCHIVE_CAUSE));
}

fn drive_mounted_archive_repairs<A: App>(
    shared: &Shared<A>,
    links: &dyn PeerLinks,
    partition: PartitionId,
    mounted: &mut MountedArchive,
    now: Nanos,
    timeout: Nanos,
) {
    let state = &mut mounted.state;
    if !state.archive.has_pending_repairs() {
        state.inflight_peer = None;
        sync_archive_health(shared, partition, state);
        return;
    }
    if let Some((peer, sent_at)) = state.inflight_peer {
        if now.saturating_sub(sent_at) < timeout {
            sync_archive_health(shared, partition, state);
            return;
        }
        state.archive.on_peer_timeout(peer);
        state.inflight_peer = None;
    }
    if let Some((peer, msg)) = state.archive.next_peer_request(&mounted.peers, mounted.ctx) {
        match send_archive_msg(links, peer, &msg) {
            Ok(true) => {
                state.inflight_peer = Some((peer, now));
            }
            Ok(false) => {
                state.archive.on_peer_timeout(peer);
            }
            Err(()) => {
                state.archive.on_peer_unknown_tag(peer);
            }
        }
    } else if state
        .archive
        .peers_exhausted(&mounted.peers, mounted.ctx.local_node)
    {
        if let Some(ref remote) = state.second_copy {
            let _ = state.archive.repair_pending_from_second_copy(&**remote);
        }
        if state.archive.has_pending_repairs() {
            state.archive.reset_peer_retries();
        }
    }
    sync_archive_health(shared, partition, state);
}

fn poll_mounted_archive_commits<A: App>(
    shared: &Shared<A>,
    partition: PartitionId,
    mounted: &mut MountedArchive,
    signal: &ArchiveSlotSignal,
    drain_all: bool,
) {
    let target = Lsn(signal.durable_commit.load(Ordering::Acquire));
    if target > mounted.durable_commit {
        mounted.durable_commit = target;
        mounted.state.archive.advance_durable_commit(target);
    }
    let mut batches = 0usize;
    let mut more_pending = false;
    loop {
        match mounted.state.archive.poll_from_log(
            &mut *mounted.state.reader,
            mounted.durable_commit,
            ARCHIVE_POLL_BATCH,
        ) {
            Ok(n) if n == ARCHIVE_POLL_BATCH => {
                batches += 1;
                if !drain_all && batches >= 8 {
                    more_pending = true;
                    break;
                }
            }
            _ => break,
        }
    }
    if more_pending {
        signal.dirty.store(true, Ordering::Release);
    }
    sync_archive_health(shared, partition, &mut mounted.state);
}

/// Background worker thread driving all per-partition [`PartitionArchive`]
/// disk I/O, SHA-256 scrubs, remote second-copy uploads/repairs, and peer
/// archive repair requests/replies strictly off partition consensus and link
/// reader threads.
fn run_archive_worker<A: App>(
    shared: Arc<Shared<A>>,
    links: Arc<dyn PeerLinks>,
    handle: Arc<ArchiveWorkerHandle>,
    initial: Vec<(PartitionId, Box<MountedArchive>)>,
    repair_timeout: Nanos,
) {
    let node_cache = Arc::new(Mutex::new(ServedSegmentCache::new(
        DEFAULT_SERVED_CACHE_ENTRIES,
        DEFAULT_SERVED_CACHE_BYTES,
    )));
    let mut mounted: BTreeMap<PartitionId, Box<MountedArchive>> = initial.into_iter().collect();
    for (&partition, m) in &mut mounted {
        m.state
            .archive
            .set_shared_served_cache(Arc::clone(&node_cache));
        sync_archive_health(&shared, partition, &mut m.state);
    }
    let mut events_buf: VecDeque<ArchiveEvent> = VecDeque::new();
    let mut last_maint = Instant::now();

    loop {
        if shared.workers_stop.load(Ordering::SeqCst) {
            break;
        }
        {
            let mut q = lock(&handle.queue);
            let any_dirty = handle
                .signals
                .iter()
                .any(|sig| sig.dirty.load(Ordering::Acquire));
            if q.events.is_empty() && !any_dirty && !q.stopped {
                let wait = ARCHIVE_WORKER_POLL.saturating_sub(last_maint.elapsed());
                if !wait.is_zero() {
                    let (guard, _) = handle
                        .cv
                        .wait_timeout(q, wait)
                        .unwrap_or_else(PoisonError::into_inner);
                    q = guard;
                }
            }
            if q.stopped && q.events.is_empty() {
                break;
            }
            events_buf.append(&mut q.events);
            q.peer_queued = 0;
        }

        let now = shared.clock.now();
        while let Some(ev) = events_buf.pop_front() {
            match ev {
                ArchiveEvent::Mount {
                    partition,
                    mounted: mut m,
                } => {
                    m.state
                        .archive
                        .set_shared_served_cache(Arc::clone(&node_cache));
                    drive_mounted_archive_repairs(
                        &shared,
                        &*links,
                        partition,
                        &mut m,
                        now,
                        repair_timeout,
                    );
                    mounted.insert(partition, m);
                }
                ArchiveEvent::Unmount { partition, reply } => {
                    mounted.remove(&partition);
                    lock(&node_cache).invalidate_partition(partition);
                    if let Some(slot) = handle.archives.get(partition as usize) {
                        *lock(slot) = None;
                    }
                    clear_archive_health(&shared, partition);
                    let _ = reply.send(());
                }
                ArchiveEvent::Meta {
                    partition,
                    role,
                    ctx,
                    peers,
                } => {
                    if let Some(m) = mounted.get_mut(&partition) {
                        m.state.archive.set_role(role);
                        m.ctx = ctx;
                        m.peers = peers;
                        drive_mounted_archive_repairs(
                            &shared,
                            &*links,
                            partition,
                            m,
                            now,
                            repair_timeout,
                        );
                    }
                }
                ArchiveEvent::InstalledGap { partition, lsn } => {
                    if let Some(m) = mounted.get_mut(&partition) {
                        let log_first = m.state.reader.first().unwrap_or_else(|| lsn.next());
                        let _ = m.state.archive.reconcile_log_first(log_first);
                        drive_mounted_archive_repairs(
                            &shared,
                            &*links,
                            partition,
                            m,
                            now,
                            repair_timeout,
                        );
                    }
                }
                ArchiveEvent::PeerMessage { partition, message } => {
                    let Some(m) = mounted.get_mut(&partition) else {
                        continue;
                    };
                    match &message.body {
                        Body::ArchiveSegRequest { .. } => {
                            if let Some(reply) = m.state.archive.handle_peer_request_with_remote(
                                &message,
                                m.ctx,
                                m.state.second_copy.as_deref(),
                            ) {
                                let _ = send_archive_msg(&*links, message.from, &reply);
                            }
                            sync_archive_health(&shared, partition, &mut m.state);
                        }
                        Body::ArchiveSegReply { .. } => {
                            let from = message.from;
                            let outcome = m.state.archive.handle_peer_reply(&message);
                            if !matches!(outcome, Ok(PeerFetchOutcome::Ignored))
                                && m.state.inflight_peer.is_some_and(|(p, _)| p == from)
                            {
                                m.state.inflight_peer = None;
                            }
                            if matches!(outcome, Ok(PeerFetchOutcome::Installed { .. }))
                                && !m
                                    .state
                                    .archive
                                    .archive()
                                    .manifest()
                                    .has_trailing_unknown_gap()
                                && let Some(sig) = handle.signals.get(partition as usize)
                            {
                                sig.dirty.store(false, Ordering::Release);
                                poll_mounted_archive_commits(&shared, partition, m, sig, false);
                            }
                            if let Ok(
                                PeerFetchOutcome::InProgress { .. }
                                | PeerFetchOutcome::Installed { .. }
                                | PeerFetchOutcome::PeerMissing { .. }
                                | PeerFetchOutcome::PeerRejected { .. },
                            ) = outcome
                            {
                                drive_mounted_archive_repairs(
                                    &shared,
                                    &*links,
                                    partition,
                                    m,
                                    now,
                                    repair_timeout,
                                );
                            } else {
                                sync_archive_health(&shared, partition, &mut m.state);
                            }
                        }
                        _ => {}
                    }
                }
                ArchiveEvent::ScrubNow { partition, reply } => {
                    let res = match mounted.get_mut(&partition) {
                        Some(m) => {
                            if let Some(sig) = handle.signals.get(partition as usize) {
                                sig.dirty.store(false, Ordering::Release);
                                poll_mounted_archive_commits(&shared, partition, m, sig, true);
                            }
                            let outcome = m
                                .state
                                .archive
                                .run_scrub_now(now, m.state.second_copy.as_deref());
                            drive_mounted_archive_repairs(
                                &shared,
                                &*links,
                                partition,
                                m,
                                now,
                                repair_timeout,
                            );
                            Ok(outcome)
                        }
                        None => Err(MembershipError::Invalid(format!(
                            "partition {partition} does not have archiving enabled"
                        ))),
                    };
                    let _ = reply.send(res);
                }
                ArchiveEvent::FlushSegment { partition, reply } => {
                    let res = match mounted.get_mut(&partition) {
                        Some(m) => {
                            if let Some(sig) = handle.signals.get(partition as usize) {
                                sig.dirty.store(false, Ordering::Release);
                                poll_mounted_archive_commits(&shared, partition, m, sig, true);
                            }
                            let out = m
                                .state
                                .archive
                                .flush_segment()
                                .map_err(|e| MembershipError::Failed(e.to_string()));
                            sync_archive_health(&shared, partition, &mut m.state);
                            out
                        }
                        None => Err(MembershipError::Invalid(format!(
                            "partition {partition} does not have archiving enabled"
                        ))),
                    };
                    let _ = reply.send(res);
                }
            }
        }

        // Poll any partitions whose durable commit advanced.
        for (&partition, m) in &mut mounted {
            if let Some(sig) = handle.signals.get(partition as usize)
                && sig.dirty.swap(false, Ordering::AcqRel)
            {
                poll_mounted_archive_commits(&shared, partition, m, sig, false);
            }
        }

        // Periodic maintenance: catch-up commit polls when log visibility lagged
        // commit notification, second-copy uploads, scheduled scrubs, and repair timeouts.
        if last_maint.elapsed() >= ARCHIVE_WORKER_POLL {
            last_maint = Instant::now();
            let now = shared.clock.now();
            for (&partition, m) in &mut mounted {
                if let Some(sig) = handle.signals.get(partition as usize) {
                    let target =
                        Lsn(sig.durable_commit.load(Ordering::Acquire)).max(m.durable_commit);
                    if m.state
                        .archive
                        .archive()
                        .expected_next_lsn()
                        .is_some_and(|next| next <= target)
                    {
                        poll_mounted_archive_commits(&shared, partition, m, sig, false);
                    }
                }
                if let Some(ref remote) = m.state.second_copy {
                    let _ = m.state.archive.maintain_second_copy(&**remote);
                }
                let scrub_remote = m
                    .state
                    .second_copy
                    .as_deref()
                    .filter(|_| m.state.archive.config().scrub_remote);
                let _ = m.state.archive.maybe_scrub(now, scrub_remote);
                drive_mounted_archive_repairs(&shared, &*links, partition, m, now, repair_timeout);
            }
        }
    }

    handle.stop();
}

/// Initial replica metadata captured at startup so [`PartitionBlobHub`] mounts
/// each active partition with its exact epoch, stint, view, and consensus role.
#[derive(Clone)]
struct BootBlobMeta {
    record: GroupRecord,
    record_bytes: Bytes,
    member_role: MemberRole,
    stint: u64,
    view: u64,
    leader: Option<u16>,
    consensus_role: Role,
    fence_view: u64,
    loading_open_entry: bool,
    commit: Lsn,
}

impl BootBlobMeta {
    fn from_replica(replica: &Replica) -> Self {
        let record = replica.group_record().clone();
        let record_bytes = record.to_bytes();
        Self {
            record,
            record_bytes,
            member_role: replica.member_role(),
            stint: replica.stint(),
            view: replica.view(),
            leader: replica.leader(),
            consensus_role: replica.role(),
            fence_view: replica.fence_view(),
            loading_open_entry: replica.is_loading_open_entry(),
            commit: replica.commit(),
        }
    }
}

/// Opens a partition's [`GroupArchiveState`] when `group.archive` is configured.
fn open_partition_archive(
    partition: PartitionId,
    group: &GroupConfig,
    storage: &mut dyn Storage,
    open: &OpenReader,
    point: &ReadPoint,
    initial_role: ArchiveRole,
    started: Nanos,
) -> Result<Option<Box<GroupArchiveState>>, RuntimeError> {
    let Some(ref arch_cfg) = group.archive else {
        return Ok(None);
    };
    let dir = if let Some(ref open_dir) = arch_cfg.open_dir {
        open_dir(partition).map_err(|e| RuntimeError::Log {
            partition,
            error: LogError::Io(e),
        })?
    } else {
        match storage.archive_dir(partition)? {
            Some(dir) => dir,
            None => {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}: archive requires storage that provides an archive \
                     directory or GroupConfig::with_archive_dirs"
                )));
            }
        }
    };
    let mut cfg = arch_cfg.base.clone();
    cfg.archive.partition = partition;
    cfg.role = initial_role;
    cfg.validate()
        .map_err(|e| RuntimeError::Config(format!("partition {partition}: archive config: {e}")))?;
    let mut archive = PartitionArchive::open_at(dir, cfg, started)
        .map_err(|e| RuntimeError::Config(format!("partition {partition}: archive open: {e}")))?;
    let reader = committed_reader(open, point).map_err(|e| RuntimeError::Partition {
        partition,
        error: e.into(),
    })?;
    if let Some(first) = reader.first() {
        archive.reconcile_log_first(first).map_err(|e| {
            RuntimeError::Config(format!("partition {partition}: archive reconcile: {e}"))
        })?;
    }
    let published = ArchivePublished::new(&archive);
    Ok(Some(Box::new(GroupArchiveState {
        archive,
        reader,
        second_copy: arch_cfg.second_copy.clone(),
        published,
        last_health_note: None,
        inflight_peer: None,
    })))
}

/// Constructs and initializes a partition's [`BlobCopier`] from its booted
/// [`BootBlobMeta`] and starting wholeness state.
fn build_partition_copier(
    bc: ClusterBlobConfig,
    partition: PartitionId,
    meta: &BootBlobMeta,
    start: BlobStart,
    now: Nanos,
    pin: Option<Lsn>,
) -> Result<BlobCopier, RuntimeError> {
    let members = BlobMembers::from_members(&meta.record.members)
        .map_err(|why| RuntimeError::Config(format!("partition {partition} blobs: {why}")))?;
    let mut copier = BlobCopier::new(bc, partition, members, start)
        .map_err(|why| RuntimeError::Config(format!("partition {partition} blobs: {why}")))?;
    let mut discard: Vec<BlobOutput> = Vec::new();
    copier
        .set_group_record(
            now,
            &meta.record,
            meta.member_role,
            meta.stint,
            meta.view,
            &mut discard,
        )
        .map_err(|why| RuntimeError::Config(format!("partition {partition} blobs: {why}")))?;
    copier.set_role(
        now,
        meta.consensus_role,
        meta.fence_view,
        meta.loading_open_entry,
        &mut discard,
    );
    if let Some(lsn) = pin {
        let _ = copier.set_pin(partition, lsn.0);
    }
    Ok(copier)
}

struct PendingCmds<A: App> {
    queue: VecDeque<PartCmd<A>>,
    closed: bool,
}

/// Encodes and sends a stateless `Epoch` notice when `message` carries a lower
/// epoch than the retired `area`. Returns `true` when an encoded notice was
/// handed to `links`.
#[doc(hidden)]
pub fn send_retired_peer_notice<L: PeerLinks + ?Sized>(
    links: &L,
    cluster_id: u64,
    partition: PartitionId,
    area: &GroupArea,
    message: &Message,
) -> bool {
    let Some(notice) = retired_notice(cluster_id, partition, area, message) else {
        return false;
    };
    let to = message.from;
    let version = if usize::from(to) < usize::from(MAX_REPLICAS) {
        let mut versions = [0u16; MAX_REPLICAS as usize];
        links.versions(&mut versions);
        versions
            .get(usize::from(to))
            .copied()
            .filter(|&v| v != 0)
            .unwrap_or_else(|| Versions::RELEASED.highest())
    } else {
        peer_version(links, to)
    };
    let mut bytes = Vec::new();
    if notice.encode_at(version, &mut bytes).is_ok() {
        return links.send(to, version, Bytes::from(bytes));
    }
    false
}

/// Encodes and sends a stateless `Epoch` notice when `message` carries a lower
/// epoch than the retired `area`.
fn send_retired_notice(
    links: &dyn PeerLinks,
    cluster_id: u64,
    partition: PartitionId,
    area: &GroupArea,
    message: &Message,
) {
    let _ = send_retired_peer_notice(links, cluster_id, partition, area, message);
}

/// Non-blocking snapshot of one active group partition's replication metrics.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPartitionMetrics {
    /// Partition index.
    pub partition: PartitionId,
    /// Consensus role label (`"primary"`, `"backup"`, `"view_change"`, `"recovering"`, `"stopped"`).
    pub role: &'static str,
    /// Current consensus view.
    pub view: u64,
    /// Current committed log position.
    pub commit_lsn: u64,
    /// Current local durable held log position.
    pub held_lsn: u64,
    /// Records this replica trails the primary's commit hint by (`0` on primary).
    pub replica_lag_records: u64,
    /// `(node, durable_ack_lsn)` for each voting member when primary; empty otherwise.
    pub member_acks: Vec<(u16, u64)>,
}

/// What reaches a partition of a group from other threads: messages from
/// peers, reports from its disk, and the copy of its standby it asked for;
/// and what the partition tells its follower thread about the standby.
pub(crate) struct GroupInbox<A: App> {
    peer: Mutex<PeerQueue>,
    /// Set under `peer` when a message is queued and cleared under `peer` when
    /// drained, so spinning turns skip the mutex while no message waits.
    has_peer: AtomicBool,
    /// The reports of the disk thread, each with when it was ready.
    disk: Mutex<VecDeque<(DiskDone, Instant)>>,
    /// Set under `disk` when a report is queued and cleared under `disk` when
    /// drained, so spinning turns skip the mutex while no report waits.
    has_disk: AtomicBool,
    copying: Mutex<Copying<A>>,
    /// Set under `copying` when a standby copy is answered and cleared under
    /// `copying` when taken, so spinning turns skip the mutex while idle.
    has_answer: AtomicBool,
    /// Live start, stop, retire and forget requests for this slot's thread.
    cmd: Mutex<PendingCmds<A>>,
    /// Set under `cmd` while at least one control request waits.
    has_cmd: AtomicBool,
    /// Current lifecycle phase (`PHASE_*`) of this slot's partition thread.
    phase: AtomicU8,
    /// Whether the empty-slot loop currently retains a retired record.
    has_retired: AtomicBool,
    /// Shared disk statistics tally reused across restarts of this slot.
    disk_tally: Arc<AtomicDiskStats>,
    /// Fixed follower thread inbox for this slot, used when a replica retires
    /// autonomously on `Output::Retired`.
    follower: OnceLock<Arc<FollowerInbox<A>>>,
    /// The position of the newest snapshot the standby saved, durable.
    newest: AtomicU64,
    /// Snapshot metadata queued for [`Replica::note_time`].
    pending_note: Mutex<Option<SnapshotNote>>,
    /// Lock-free flag paired with `pending_note` so hot turns skip the mutex.
    has_note: AtomicBool,
    /// Latest `note_time` status published by the replica thread.
    published_note: Mutex<GroupTimeNote>,
    /// Latest replicated-memory status published by the replica thread.
    published_memory: Mutex<MemoryStats>,
    /// Latest committed incarnation boundaries published by the replica thread.
    boundaries: Mutex<Vec<(u32, Lsn, u64)>>,
    /// Latest incarnation changes decided by this partition's replica as collector (up to 16).
    incarnation_changes: Mutex<VecDeque<IncarnationChange>>,
    /// Generation bumped whenever `boundaries` changes.
    boundaries_gen: AtomicU64,
    /// Number of stale snapshots discarded past a committed incarnation boundary.
    discarded_snapshots: AtomicU64,
    /// Pending local snapshot position reset (`u64::MAX` means none) sent by
    /// the follower thread after discarding a stale snapshot.
    reset_snapshot_to: AtomicU64,
    /// Set by the follower thread when discarding stale snapshots leaves the
    /// log base without an intact local snapshot.
    needs_snapshot: AtomicBool,
    /// The position of the last snapshot the replica installed from a
    /// peer, 0 for none: the standby starts again from the newest snapshot
    /// on the disk once it has not.
    installed: AtomicU64,
    /// Whether `failure` says anything. The partition looks at it on every
    /// turn.
    failed: AtomicBool,
    /// What the follower thread says became of the standby, once the
    /// application has panicked in it. The replica then leaves its group
    /// (DX11211).
    failure: Mutex<Option<String>>,
    /// Why the disk thread failed an operation, once it has: the first
    /// reason, which the stop of the replica that follows gives health.
    disk_failure: Mutex<Option<String>>,
    cap: usize,
    cap_bytes: usize,
    /// What the replica counts of its work, read by whoever asks for the
    /// partition's counters.
    counts: AtomicGroupStats,
    /// Number of batches currently held in the replica's log, published by the
    /// partition thread so the follower thread can fast-path the group view
    /// backup pin batch cap without listing the log directory.
    log_batches: AtomicU64,
    /// Aggregated replay low-water mark last published by the replica thread.
    replay_low_water: AtomicU64,
    /// Last applied LSN published by the standby follower thread.
    standby_applied: AtomicU64,
    /// Minimum peer snapshot LSN required to jump past a destroyed erasure key
    /// (Rule 6), pausing `Standby::step` while `standby_applied < erasure_snapshot_at`.
    erasure_snapshot_at: AtomicU64,
    /// Whether this partition's follower thread runs an active snapshot standby
    /// backed by a snapshot directory.
    has_standby: AtomicBool,
    /// True while the follower thread is actively duplicating a caught-up
    /// standby `Core` for primary promotion.
    duplicating_core: AtomicBool,
    /// Monotonic time since this active replica lost a healthy primary
    /// (`u64::MAX` when healthy or inactive).
    without_primary_since_ns: AtomicU64,
    /// Configured `3 * election_timeout` bound in nanoseconds.
    without_primary_bound_ns: AtomicU64,
    /// Latest per-partition replication metrics snapshot (updated on cold ticks
    /// or position/role changes, read only by `/metrics`).
    metrics: Mutex<Option<GroupPartitionMetrics>>,
    /// Latest `(view, view_changes, pre_votes)` published on every replica turn.
    election_view: AtomicU64,
    election_view_changes: AtomicU64,
    election_pre_votes: AtomicU64,
    /// Non-FIFO streaming snapshot completions queued by transfer workers or the
    /// follower thread for the partition thread.
    snap_dones: Mutex<VecDeque<SnapDone>>,
    /// Lock-free flag paired with `snap_dones`.
    has_snap_done: AtomicBool,
    /// Pending `SnapOp::Install` handed from the partition thread to `zr-follow-<k>`.
    snap_install: Mutex<Option<(u64, SnapId)>>,
    /// Pending `SnapOp::CancelReceive` handed from the partition thread to `zr-follow-<k>`.
    snap_cancel: AtomicBool,
    /// Whether this partition uses non-FIFO streaming snapshots (`disk_state`).
    streaming_snapshots: AtomicBool,
    /// Optional one-shot `(lsn, next_offset)` resume hint seeded from durable
    /// `incoming/progress.note` on boot.
    resumed_transfer_hint: Mutex<Option<(u64, u64)>>,
    /// Shared node-wide background transfer worker pool (`zr-xfer-<k>`).
    transfer_workers: OnceLock<Arc<TransferWorkerPool>>,
}

/// Snapshot metadata forwarded from open, durable save, or peer install to
/// [`Replica::note_time`].
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct SnapshotNote {
    /// Snapshot position covered by this note.
    pub lsn: Lsn,
    /// Partition record timestamp (`Core::at`) at `lsn`.
    pub time: Timestamp,
    /// Committed incarnation boundaries recorded at `lsn`.
    pub incarnations: Vec<(u32, Lsn, u64)>,
    /// Read-only fence `(epoch, fenced)` captured at `lsn`.
    pub read_only_fence: (u64, bool),
}

/// Latest `zr_cluster::Replica::note_time` status published by one partition of
/// a replication group.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupTimeNote {
    /// Snapshot position and partition record clock (`Core.at`), if noted.
    pub noted: Option<(Lsn, Timestamp)>,
    /// Log base incarnation and decision time (wall-clock milliseconds).
    pub base_incarnation: (u32, u64),
    /// Steps taken while the log base was above 0 without a covering note.
    pub unnoted_base: u64,
    /// Total `note_time` calls delivered to the replica since open.
    pub calls: u64,
}

/// Messages from peers, and how many bytes they took on the wire.
#[derive(Default)]
struct PeerQueue {
    messages: VecDeque<(u16, Message)>,
    bytes: usize,
    /// How many messages were taken in so far, and how many were dropped
    /// for want of room. Counted under the lock a message takes anyway; the
    /// partition publishes them when it takes what waits.
    delivered: u64,
    refused: u64,
}

impl PeerQueue {
    /// Hands over every message that waits.
    fn take_into(&mut self, into: &mut VecDeque<(u16, Message)>) {
        std::mem::swap(&mut self.messages, into);
        self.bytes = 0;
    }
}

impl<A: App> GroupInbox<A> {
    /// An inbox of at most `cap` messages and `cap_bytes` bytes of them,
    /// for a replica whose store counts its disk work into `disk`.
    fn new(cap: usize, cap_bytes: usize, disk: Arc<AtomicDiskStats>) -> GroupInbox<A> {
        let disk_tally = disk.clone();
        GroupInbox {
            peer: Mutex::new(PeerQueue::default()),
            has_peer: AtomicBool::new(false),
            disk: Mutex::new(VecDeque::new()),
            has_disk: AtomicBool::new(false),
            copying: Mutex::new(Copying {
                asked: None,
                answer: None,
            }),
            has_answer: AtomicBool::new(false),
            cmd: Mutex::new(PendingCmds {
                queue: VecDeque::new(),
                closed: false,
            }),
            has_cmd: AtomicBool::new(false),
            phase: AtomicU8::new(PHASE_RUNNING),
            has_retired: AtomicBool::new(false),
            disk_tally,
            follower: OnceLock::new(),
            newest: AtomicU64::new(0),
            pending_note: Mutex::new(None),
            has_note: AtomicBool::new(false),
            published_note: Mutex::new(GroupTimeNote::default()),
            published_memory: Mutex::new(MemoryStats::default()),
            boundaries: Mutex::new(Vec::new()),
            incarnation_changes: Mutex::new(VecDeque::new()),
            boundaries_gen: AtomicU64::new(0),
            discarded_snapshots: AtomicU64::new(0),
            reset_snapshot_to: AtomicU64::new(u64::MAX),
            needs_snapshot: AtomicBool::new(false),
            installed: AtomicU64::new(0),
            failed: AtomicBool::new(false),
            failure: Mutex::new(None),
            disk_failure: Mutex::new(None),
            cap: cap.max(1),
            cap_bytes,
            counts: AtomicGroupStats::new(disk),
            log_batches: AtomicU64::new(0),
            replay_low_water: AtomicU64::new(0),
            standby_applied: AtomicU64::new(0),
            erasure_snapshot_at: AtomicU64::new(0),
            has_standby: AtomicBool::new(false),
            duplicating_core: AtomicBool::new(false),
            without_primary_since_ns: AtomicU64::new(u64::MAX),
            without_primary_bound_ns: AtomicU64::new(0),
            metrics: Mutex::new(None),
            election_view: AtomicU64::new(0),
            election_view_changes: AtomicU64::new(0),
            election_pre_votes: AtomicU64::new(0),
            snap_dones: Mutex::new(VecDeque::new()),
            has_snap_done: AtomicBool::new(false),
            snap_install: Mutex::new(None),
            snap_cancel: AtomicBool::new(false),
            streaming_snapshots: AtomicBool::new(false),
            resumed_transfer_hint: Mutex::new(None),
            transfer_workers: OnceLock::new(),
        }
    }

    pub(crate) fn push_snap_done(&self, done: SnapDone) {
        lock(&self.snap_dones).push_back(done);
        self.has_snap_done.store(true, Ordering::Release);
    }

    fn take_snap_dones(&self, out: &mut VecDeque<SnapDone>) {
        if !self.has_snap_done.load(Ordering::Acquire) {
            return;
        }
        let mut q = lock(&self.snap_dones);
        std::mem::swap(&mut *q, out);
        self.has_snap_done.store(false, Ordering::Release);
    }

    fn push_snap_install(&self, req_id: u64, id: SnapId) {
        *lock(&self.snap_install) = Some((req_id, id));
    }

    pub(crate) fn take_snap_install(&self) -> Option<(u64, SnapId)> {
        lock(&self.snap_install).take()
    }

    fn push_snap_cancel(&self) {
        self.snap_cancel.store(true, Ordering::Release);
    }

    pub(crate) fn take_snap_cancel(&self) -> bool {
        self.snap_cancel.swap(false, Ordering::AcqRel)
    }

    fn set_streaming_snapshots(&self, enabled: bool) {
        self.streaming_snapshots.store(enabled, Ordering::Release);
    }

    fn streaming_snapshots(&self) -> bool {
        self.streaming_snapshots.load(Ordering::Acquire)
    }

    fn set_resumed_transfer_hint(&self, lsn: u64, next_offset: u64) {
        *lock(&self.resumed_transfer_hint) = Some((lsn, next_offset));
    }

    fn take_resumed_transfer_hint(&self) -> Option<(u64, u64)> {
        lock(&self.resumed_transfer_hint).take()
    }

    fn set_transfer_workers(&self, workers: Arc<TransferWorkerPool>) {
        let _ = self.transfer_workers.set(workers);
    }

    fn transfer_workers(&self) -> Option<&Arc<TransferWorkerPool>> {
        self.transfer_workers.get()
    }

    fn set_follower(&self, follower: Arc<FollowerInbox<A>>) {
        let _ = self.follower.set(follower);
    }

    fn follower(&self) -> Option<&Arc<FollowerInbox<A>>> {
        self.follower.get()
    }

    fn disk_tally(&self) -> Arc<AtomicDiskStats> {
        self.disk_tally.clone()
    }

    fn phase(&self) -> u8 {
        self.phase.load(Ordering::Acquire)
    }

    fn set_phase(&self, phase: u8) {
        self.phase.store(phase, Ordering::Release);
    }

    fn has_retired(&self) -> bool {
        self.has_retired.load(Ordering::Acquire)
    }

    fn set_retired(&self, retired: bool) {
        self.has_retired.store(retired, Ordering::Release);
    }

    fn has_cmd(&self) -> bool {
        self.has_cmd.load(Ordering::Acquire)
    }

    fn push_cmd(&self, cmd: PartCmd<A>) -> Result<(), PartCmd<A>> {
        let mut pending = lock(&self.cmd);
        if pending.closed {
            return Err(cmd);
        }
        pending.queue.push_back(cmd);
        self.has_cmd.store(true, Ordering::Release);
        Ok(())
    }

    fn take_cmd(&self) -> Option<PartCmd<A>> {
        if !self.has_cmd.load(Ordering::Acquire) {
            return None;
        }
        let mut pending = lock(&self.cmd);
        let next = pending.queue.pop_front();
        self.has_cmd
            .store(!pending.queue.is_empty(), Ordering::Release);
        next
    }

    fn close_cmds(&self) {
        let dropped = {
            let mut pending = lock(&self.cmd);
            pending.closed = true;
            self.has_cmd.store(false, Ordering::Release);
            std::mem::take(&mut pending.queue)
        };
        drop(dropped);
    }

    /// Clears transient per-replica inbox state before starting a fresh replica
    /// in an already-spawned slot (after follower and disk threads have both
    /// dropped the previous replica's parts). Cumulative stat counters stay
    /// monotonic.
    fn reset_for_restart(&self) {
        {
            let mut peer = lock(&self.peer);
            peer.messages.clear();
            peer.bytes = 0;
            self.has_peer.store(false, Ordering::Release);
        }
        self.clear_disk();
        {
            let mut copying = lock(&self.copying);
            copying.asked = None;
            copying.answer = None;
            self.has_answer.store(false, Ordering::Release);
        }
        self.newest.store(0, Ordering::Release);
        self.replay_low_water.store(0, Ordering::Release);
        self.standby_applied.store(0, Ordering::Release);
        self.erasure_snapshot_at.store(0, Ordering::Release);
        self.has_standby.store(false, Ordering::Release);
        self.duplicating_core.store(false, Ordering::Release);
        {
            *lock(&self.pending_note) = None;
            self.has_note.store(false, Ordering::Release);
        }
        *lock(&self.published_note) = GroupTimeNote::default();
        *lock(&self.published_memory) = MemoryStats::default();
        lock(&self.boundaries).clear();
        self.boundaries_gen.store(0, Ordering::Release);
        self.reset_snapshot_to.store(u64::MAX, Ordering::Release);
        self.needs_snapshot.store(false, Ordering::Release);
        self.installed.store(0, Ordering::Release);
        {
            *lock(&self.failure) = None;
            self.failed.store(false, Ordering::Release);
        }
        *lock(&self.disk_failure) = None;
        lock(&self.snap_dones).clear();
        self.has_snap_done.store(false, Ordering::Release);
        *lock(&self.snap_install) = None;
        self.snap_cancel.store(false, Ordering::Release);
        self.streaming_snapshots.store(false, Ordering::Release);
        *lock(&self.resumed_transfer_hint) = None;
        self.log_batches.store(0, Ordering::Release);
        self.clear_health_and_metrics();
    }

    fn set_without_primary_bound_ns(&self, bound_ns: u64) {
        self.without_primary_bound_ns
            .store(bound_ns, Ordering::Release);
    }

    fn set_without_primary_since_ns(&self, since_ns: Option<u64>) {
        self.without_primary_since_ns
            .store(since_ns.unwrap_or(u64::MAX), Ordering::Release);
    }

    pub(crate) fn without_primary_elapsed(&self, now_ns: u64) -> Option<Duration> {
        let since = self.without_primary_since_ns.load(Ordering::Acquire);
        let bound = self.without_primary_bound_ns.load(Ordering::Acquire);
        if since == u64::MAX || bound == 0 {
            return None;
        }
        let elapsed = now_ns.saturating_sub(since);
        (elapsed >= bound).then(|| Duration::from_nanos(elapsed))
    }

    fn set_metrics(&self, metrics: Option<GroupPartitionMetrics>) {
        *lock(&self.metrics) = metrics;
    }

    pub(crate) fn metrics(&self) -> Option<GroupPartitionMetrics> {
        lock(&self.metrics).clone()
    }

    pub(crate) fn set_election_stats(&self, view: u64, view_changes: u64, pre_votes: u64) {
        self.election_view.store(view, Ordering::Release);
        self.election_view_changes
            .store(view_changes, Ordering::Release);
        self.election_pre_votes.store(pre_votes, Ordering::Release);
    }

    pub(crate) fn election_stats(&self) -> (u64, u64, u64) {
        (
            self.election_view.load(Ordering::Acquire),
            self.election_view_changes.load(Ordering::Acquire),
            self.election_pre_votes.load(Ordering::Acquire),
        )
    }

    fn clear_health_and_metrics(&self) {
        self.without_primary_since_ns
            .store(u64::MAX, Ordering::Release);
        self.set_metrics(None);
        self.set_election_stats(0, 0, 0);
    }

    /// Approximate count of batches currently held in this replica's log.
    pub(crate) fn log_batches(&self) -> u64 {
        self.log_batches.load(Ordering::Acquire)
    }

    fn set_log_batches(&self, count: u64) {
        self.log_batches.store(count, Ordering::Release);
    }

    fn set_replay_low_water(&self, lsn: Lsn) {
        self.replay_low_water.store(lsn.0, Ordering::Release);
    }

    fn replay_low_water(&self) -> Lsn {
        Lsn(self.replay_low_water.load(Ordering::Acquire))
    }

    pub(crate) fn set_standby_applied(&self, lsn: Lsn) {
        self.standby_applied.store(lsn.0, Ordering::Release);
    }

    pub(crate) fn standby_applied(&self) -> Lsn {
        Lsn(self.standby_applied.load(Ordering::Acquire))
    }

    pub(crate) fn request_erasure_snapshot_at(&self, lsn: Lsn) {
        self.erasure_snapshot_at.fetch_max(lsn.0, Ordering::AcqRel);
    }

    pub(crate) fn erasure_snapshot_at(&self) -> Lsn {
        Lsn(self.erasure_snapshot_at.load(Ordering::Acquire))
    }

    pub(crate) fn set_has_standby(&self, has: bool) {
        self.has_standby.store(has, Ordering::Release);
    }

    pub(crate) fn has_standby(&self) -> bool {
        self.has_standby.load(Ordering::Acquire)
    }

    fn is_duplicating_or_ready_to_copy(&self, at: Lsn) -> bool {
        self.duplicating_core.load(Ordering::Acquire)
            || (self.has_standby()
                && self.standby_applied() >= at
                && lock(&self.copying).asked == Some(at))
    }

    fn clear_erasure_snapshot_up_to(&self, installed_lsn: Lsn) {
        let _ = self
            .erasure_snapshot_at
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur > 0 && installed_lsn.0 >= cur).then_some(0)
            });
    }

    /// What the replica has counted of its work so far. `sleeps` is how
    /// often its thread has gone to sleep, which the partition counts with
    /// its other sleeps.
    pub(crate) fn stats(&self, sleeps: u64) -> GroupStats {
        self.counts.load(sleeps)
    }

    /// Takes a message from a peer, `len` bytes on the wire. Returns false
    /// if it was dropped.
    fn push_peer(&self, version: u16, message: Message, len: usize) -> bool {
        let mut peer = lock(&self.peer);
        let full = peer.messages.len() >= self.cap
            || (!peer.messages.is_empty() && peer.bytes.saturating_add(len) > self.cap_bytes);
        if full {
            peer.refused += 1;
            return false;
        }
        peer.messages.push_back((version, message));
        peer.bytes = peer.bytes.saturating_add(len);
        peer.delivered += 1;
        self.has_peer.store(true, Ordering::Release);
        true
    }

    /// Takes every queued peer message into `into` and returns the inbox's
    /// cumulative `(delivered, refused)` counts, or `None` when no message
    /// waits.
    fn take_peers(&self, into: &mut VecDeque<(u16, Message)>) -> Option<(u64, u64)> {
        if !self.has_peer.load(Ordering::Acquire) {
            return None;
        }
        let mut peer = lock(&self.peer);
        peer.take_into(into);
        self.has_peer.store(false, Ordering::Release);
        Some((peer.delivered, peer.refused))
    }

    /// Appends one completed disk report from the partition's disk thread.
    fn push_disk(&self, report: (DiskDone, Instant)) {
        let mut disk = lock(&self.disk);
        disk.push_back(report);
        self.has_disk.store(true, Ordering::Release);
    }

    /// Swaps every queued disk report into `into` when at least one waits.
    fn take_disk(&self, into: &mut VecDeque<(DiskDone, Instant)>) {
        if !self.has_disk.load(Ordering::Acquire) {
            return;
        }
        let mut disk = lock(&self.disk);
        std::mem::swap(&mut *disk, into);
        self.has_disk.store(false, Ordering::Release);
    }

    /// Drops any queued disk reports after the partition stops.
    fn clear_disk(&self) {
        if !self.has_disk.load(Ordering::Acquire) {
            return;
        }
        let mut disk = lock(&self.disk);
        disk.clear();
        self.has_disk.store(false, Ordering::Release);
    }

    /// Whether anything waits for the partition.
    fn has_any(&self) -> bool {
        self.has_cmd.load(Ordering::Acquire)
            || self.failed.load(Ordering::Acquire)
            || self.has_snap_done.load(Ordering::Acquire)
            || self.has_note.load(Ordering::Acquire)
            || self.reset_snapshot_to.load(Ordering::Acquire) != u64::MAX
            || self.needs_snapshot.load(Ordering::Acquire)
            || !lock(&self.peer).messages.is_empty()
            || !lock(&self.disk).is_empty()
            || lock(&self.copying).answer.is_some()
    }

    /// The follower thread's side: the application panicked in the standby,
    /// and `reason` says how. The caller wakes the partition.
    pub(crate) fn standby_failed(&self, reason: String) {
        *lock(&self.failure) = Some(reason);
        self.failed.store(true, Ordering::Release);
    }

    /// What became of the standby, if the application panicked in it.
    fn failure(&self) -> Option<String> {
        if !self.failed.load(Ordering::Acquire) {
            return None;
        }
        lock(&self.failure).clone()
    }

    /// The disk thread's side: an operation failed, for `why`. The first
    /// reason is kept.
    fn disk_failed(&self, why: &str) {
        let mut held = lock(&self.disk_failure);
        if held.is_none() {
            *held = Some(why.to_string());
        }
    }

    /// Why the disk thread failed an operation, if it has.
    fn disk_failure(&self) -> Option<String> {
        lock(&self.disk_failure).clone()
    }

    /// Asks for a copy of the standby that has applied up to `at`.
    fn ask(&self, at: Lsn) {
        lock(&self.copying).asked = Some(at);
    }

    /// Clears any outstanding standby copy request when the partition no longer
    /// needs an engine built.
    fn cancel_ask(&self) {
        lock(&self.copying).asked = None;
    }

    /// Hands the partition the copy it asked for. A request made since,
    /// for another position, stays asked.
    fn answer(&self, copied: StandbyCopied<A>) {
        let mut copying = lock(&self.copying);
        if copying.asked == Some(copied.at) {
            copying.asked = None;
        }
        copying.answer = Some(copied);
        self.has_answer.store(true, Ordering::Release);
    }

    fn take_answer(&self) -> Option<StandbyCopied<A>> {
        if !self.has_answer.load(Ordering::Acquire) {
            return None;
        }
        let mut copying = lock(&self.copying);
        let answer = copying.answer.take();
        self.has_answer.store(false, Ordering::Release);
        answer
    }

    /// Records that a durable snapshot stands at `lsn` with partition record
    /// clock `time` and incarnation list `incarnations`. Returns whether `lsn`
    /// is newer than any before it.
    ///
    /// Publishes `pending_note` (with `Release` on `has_note`) strictly before
    /// advancing `newest` so a reader that loads `newest` (`Acquire`) before
    /// `take_note()` always observes the note matching or ahead of `newest`.
    pub(crate) fn saved_with_note(
        &self,
        lsn: Lsn,
        time: Timestamp,
        incarnations: Vec<(u32, Lsn, u64)>,
    ) -> bool {
        self.saved_with_fence(lsn, time, incarnations, (0, false))
    }

    pub(crate) fn saved_with_fence(
        &self,
        lsn: Lsn,
        time: Timestamp,
        incarnations: Vec<(u32, Lsn, u64)>,
        read_only_fence: (u64, bool),
    ) -> bool {
        if lsn.0 <= self.newest.load(Ordering::Acquire) {
            return false;
        }
        self.note_snapshot(lsn, time, incarnations, read_only_fence);
        self.newest.fetch_max(lsn.0, Ordering::AcqRel) < lsn.0
    }

    /// Records that the standby reopened from an installed snapshot at `lsn`,
    /// queueing `note_time` unconditionally before advancing `newest` so the
    /// replica thread sees the note whenever it observes the new `newest` and
    /// does not note the same snapshot twice in one round.
    #[allow(dead_code)]
    pub(crate) fn installed_with_note(
        &self,
        lsn: Lsn,
        time: Timestamp,
        incarnations: Vec<(u32, Lsn, u64)>,
    ) {
        self.installed_with_fence(lsn, time, incarnations, (0, false));
    }

    pub(crate) fn installed_with_fence(
        &self,
        lsn: Lsn,
        time: Timestamp,
        incarnations: Vec<(u32, Lsn, u64)>,
        read_only_fence: (u64, bool),
    ) {
        self.note_snapshot(lsn, time, incarnations, read_only_fence);
        self.newest.fetch_max(lsn.0, Ordering::AcqRel);
    }

    fn note_snapshot(
        &self,
        lsn: Lsn,
        time: Timestamp,
        incarnations: Vec<(u32, Lsn, u64)>,
        read_only_fence: (u64, bool),
    ) {
        let mut slot = lock(&self.pending_note);
        if slot.as_ref().is_none_or(|cur| lsn >= cur.lsn) {
            *slot = Some(SnapshotNote {
                lsn,
                time,
                incarnations,
                read_only_fence,
            });
            self.has_note.store(true, Ordering::Release);
        }
    }

    fn take_note(&self) -> Option<SnapshotNote> {
        if !self.has_note.load(Ordering::Acquire) {
            return None;
        }
        let mut slot = lock(&self.pending_note);
        let note = slot.take();
        self.has_note.store(false, Ordering::Release);
        note
    }

    fn publish_note(&self, note: GroupTimeNote) {
        *lock(&self.published_note) = note;
    }

    /// Latest `note_time` state published by this partition's replica thread.
    pub(crate) fn published_note(&self) -> GroupTimeNote {
        *lock(&self.published_note)
    }

    fn publish_memory_stats(&self, stats: MemoryStats) {
        *lock(&self.published_memory) = stats;
    }

    /// Latest replicated-memory state published by this partition's replica thread.
    pub(crate) fn published_memory_stats(&self) -> MemoryStats {
        *lock(&self.published_memory)
    }

    fn publish_boundaries(&self, list: Vec<(u32, Lsn, u64)>) {
        *lock(&self.boundaries) = list;
        self.boundaries_gen.fetch_add(1, Ordering::Release);
    }

    /// Generation counter incremented whenever committed incarnation boundaries change.
    pub(crate) fn boundaries_gen(&self) -> u64 {
        self.boundaries_gen.load(Ordering::Acquire)
    }

    /// Latest committed incarnation boundaries published by this partition's replica.
    pub(crate) fn boundaries(&self) -> Vec<(u32, Lsn, u64)> {
        lock(&self.boundaries).clone()
    }

    fn record_incarnation_changes(&self, changes: &[IncarnationChange]) {
        const MAX_KEPT_INCARNATIONS: usize = 16;
        if changes.is_empty() {
            return;
        }
        let part = &self.counts.part;
        let mut kept = lock(&self.incarnation_changes);
        for &change in changes {
            part.incarnation_changes.fetch_add(1, Ordering::Relaxed);
            let cause_str = match change.cause {
                IncarnationCause::Automatic => {
                    part.incarnation_changes_auto
                        .fetch_add(1, Ordering::Relaxed);
                    "automatic"
                }
                IncarnationCause::Operator => {
                    part.incarnation_changes_operator
                        .fetch_add(1, Ordering::Relaxed);
                    "operator"
                }
            };
            if kept.len() >= MAX_KEPT_INCARNATIONS {
                kept.pop_front();
            }
            kept.push_back(change);
            eprintln!(
                "zero-rs-runtime: partition {} entered incarnation {} in view {} at boundary {} \
                 (positions above {} in incarnation {} may be lost; cause={cause_str}, \
                 decided_at_ms={})",
                change.partition,
                change.incarnation,
                change.view,
                change.boundary.0,
                change.boundary.0,
                change.incarnation.saturating_sub(1),
                change.decided_at
            );
        }
    }

    pub(crate) fn incarnation_health(&self) -> (u64, u64, u64, Vec<IncarnationChange>) {
        let part = &self.counts.part;
        let total = part.incarnation_changes.load(Ordering::Relaxed);
        let auto = part.incarnation_changes_auto.load(Ordering::Relaxed);
        let op = part.incarnation_changes_operator.load(Ordering::Relaxed);
        let recent = lock(&self.incarnation_changes).iter().copied().collect();
        (total, auto, op, recent)
    }

    /// Increments the count of stale snapshots discarded past an incarnation boundary.
    pub(crate) fn note_snapshot_discarded(&self) {
        self.discarded_snapshots.fetch_add(1, Ordering::Relaxed);
    }

    /// Total number of stale snapshots discarded past a committed incarnation boundary.
    pub(crate) fn discarded_snapshots(&self) -> u64 {
        self.discarded_snapshots.load(Ordering::Acquire)
    }

    /// Resets the advertised snapshot position after discarding stale snapshots
    /// and optionally signals that the replica needs a peer replacement snapshot.
    pub(crate) fn reset_newest(&self, lsn: Lsn, need_peer_snapshot: bool) {
        {
            *lock(&self.pending_note) = None;
            self.has_note.store(false, Ordering::Release);
        }
        self.newest.store(lsn.0, Ordering::Release);
        self.installed.fetch_min(lsn.0, Ordering::AcqRel);
        self.reset_snapshot_to.store(lsn.0, Ordering::Release);
        self.needs_snapshot
            .store(need_peer_snapshot, Ordering::Release);
    }

    fn take_snapshot_reset(&self) -> Option<Lsn> {
        let raw = self.reset_snapshot_to.swap(u64::MAX, Ordering::AcqRel);
        (raw != u64::MAX).then_some(Lsn(raw))
    }

    fn take_needs_snapshot(&self) -> bool {
        self.needs_snapshot.swap(false, Ordering::AcqRel)
    }

    /// The position of the newest snapshot the standby saved.
    pub(crate) fn newest(&self) -> Lsn {
        Lsn(self.newest.load(Ordering::Acquire))
    }

    /// The position of the last snapshot the replica installed from a peer.
    pub(crate) fn installed(&self) -> Lsn {
        Lsn(self.installed.load(Ordering::Acquire))
    }
}

/// What a partition of a group needs to start its standby: from the newest
/// snapshot on its disk as it opens, and again once its replica installed a
/// snapshot from a peer, since its log may then start past the standby.
pub(crate) struct StandbyStart<A: App> {
    app: Arc<A>,
    partition: PartitionId,
    partition_rule: PartitionRule,
    idem_entries: usize,
    idem_bytes: usize,
    idem_legacy_max_records: Option<u64>,
    every: u64,
    snapshots: Arc<dyn Dir>,
    pending_dir: Option<Arc<dyn Dir>>,
    stop_on_erased_fact: bool,
    erasure_floor: Arc<AtomicU64>,
    keep: usize,
    open: OpenReader,
    point: ReadPoint,
    timer_factory: Option<zr_engine::TimerStoreFactory>,
    idem_factory: Option<zr_engine::IdemStoreFactory>,
}

impl<A: App> StandbyStart<A> {
    /// A standby from the newest snapshot that reads back whole, or from an
    /// empty partition if there is none, fed what the group committed
    /// (D340).
    pub(crate) fn start(&self) -> Result<Standby<A>, EngineError> {
        self.open_with(None)
    }

    /// Starts the standby again from the newest snapshot after the replica
    /// installed one from a peer, reusing `current`'s table store when the
    /// snapshot is past it so reader memory accounting stays exact across the
    /// install.
    pub(crate) fn restart(
        &self,
        current: &mut Option<Standby<A>>,
    ) -> Result<Standby<A>, EngineError> {
        let res = self.open_with(current.as_mut());
        if res.is_err()
            && !self.app.tables().is_empty()
            && current
                .as_ref()
                .is_some_and(|standby| standby.core().tables_version().is_none())
        {
            *current = None;
        }
        res
    }

    fn open_with(&self, current: Option<&mut Standby<A>>) -> Result<Standby<A>, EngineError> {
        let mut store = FileSnapshotStore::open(self.snapshots.clone(), self.keep)?;
        let latest = store.latest()?;
        // The snapshots kept before the one restored, newest first.
        let mut before: Vec<Lsn> = match &latest {
            Some((lsn, _)) => {
                let held = store.held().into_iter().rev();
                held.filter(|h| h < lsn).collect()
            }
            None => Vec::new(),
        };
        let reader = committed_reader(&self.open, &self.point)?;
        let empty_core = || {
            let mut c = Core::new(
                self.app.clone(),
                self.partition,
                self.idem_entries,
                self.idem_bytes,
            );
            c.set_partition_rule(self.partition_rule);
            c.set_idem_legacy_max_records(self.idem_legacy_max_records);
            c.set_stop_on_erased_fact(self.stop_on_erased_fact);
            if let Some(ref factory) = self.timer_factory {
                let _ = c.set_disk_timer_wheel_factory(Arc::clone(factory));
            }
            if let Some(ref factory) = self.idem_factory {
                let _ = c.set_ttl_idempotency_factory(Arc::clone(factory));
            }
            c
        };
        let can_recover_from_peer = self.point.first() > Lsn(1);
        let mut core = match latest {
            Some((lsn, bytes)) => {
                let restored = match current {
                    Some(standby) => standby.restore_core(lsn, &bytes),
                    None => Core::restore_with_aux_factories(
                        self.app.clone(),
                        self.partition,
                        self.idem_entries,
                        self.idem_bytes,
                        lsn,
                        &bytes,
                        self.timer_factory.clone(),
                        self.idem_factory.clone(),
                    ),
                };
                match restored {
                    Ok(mut core) => {
                        core.set_partition_rule(self.partition_rule);
                        core.set_idem_legacy_max_records(self.idem_legacy_max_records);
                        core.set_stop_on_erased_fact(self.stop_on_erased_fact);
                        core
                    }
                    Err(EngineError::Snapshot(_)) if can_recover_from_peer => {
                        before.clear();
                        empty_core()
                    }
                    Err(err) => return Err(err),
                }
            }
            None => empty_core(),
        };
        if core.applied() > Lsn::ZERO
            && let Some(ref pending_dir) = self.pending_dir
            && let Err(err) = core.load_pending_erasures(
                Arc::clone(pending_dir),
                zr_engine::DEFAULT_SPILL_THRESHOLD_BYTES,
            )
        {
            if matches!(
                err,
                EngineError::Snapshot(_) | EngineError::Store(StoreError::Corrupt(_))
            ) && can_recover_from_peer
            {
                before.clear();
                core = empty_core();
            } else {
                return Err(err);
            }
        }
        if !self.app.tables().is_empty() && core.tables_version().is_none() {
            if can_recover_from_peer {
                before.clear();
                core = empty_core();
            } else {
                return Err(EngineError::Snapshot(
                    "the snapshot does not hold the partition's tables".to_string(),
                ));
            }
        }
        let mut standby = Standby::new(core, reader, Box::new(store), self.every);
        if let Some(ref pending_dir) = self.pending_dir {
            standby = standby.with_pending_dir(
                Arc::clone(pending_dir),
                zr_engine::DEFAULT_SPILL_THRESHOLD_BYTES,
            );
        }
        // The snapshot kept before the one restored lets the log go up to it
        // at once. Without it, a log that was full when the replica stopped
        // would have no room for the records its next snapshot needs. The
        // store only listed that file, so the standby has it read back
        // first, and passes over one that is no longer whole for the one
        // before it (DX11704).
        for older in before {
            if standby.set_older(older)? {
                break;
            }
        }
        let erasure_floor = Lsn(self.erasure_floor.load(Ordering::Acquire));
        if erasure_floor > standby.settled() && standby.newest() >= erasure_floor {
            let _ = standby.settle_newest()?;
        }
        Ok(standby)
    }

    /// The first position the replica's log holds.
    pub(crate) fn first(&self) -> Lsn {
        self.point.first()
    }

    /// Removes intact on-disk snapshot files whose applied state fails
    /// [`Core::check_snapshot_against`] for `chosen_boundaries`.
    pub(crate) fn prune_stale_snapshots(
        &self,
        chosen_boundaries: &[(u32, Lsn, u64)],
    ) -> Result<Vec<(Lsn, Refusal)>, EngineError> {
        prune_stale_snapshots_in_dir(
            &self.app,
            self.partition,
            self.idem_entries,
            self.idem_bytes,
            &*self.snapshots,
            chosen_boundaries,
        )
    }
}

/// Removes intact snapshot files in `dir` whose applied state stands past a
/// closed incarnation boundary in `chosen_boundaries`, syncing `dir` if any
/// file was removed.
fn prune_stale_snapshots_in_dir<A: App>(
    app: &Arc<A>,
    partition: PartitionId,
    idem_entries: usize,
    idem_bytes: usize,
    dir: &dyn Dir,
    chosen_boundaries: &[(u32, Lsn, u64)],
) -> Result<Vec<(Lsn, Refusal)>, EngineError> {
    if chosen_boundaries.is_empty() {
        return Ok(Vec::new());
    }
    let intact = FileSnapshotStore::read_intact(dir)?;
    let mut removed = Vec::new();
    for (lsn, bytes) in intact {
        let Ok(core) = Core::restore(
            app.clone(),
            partition,
            idem_entries,
            idem_bytes,
            lsn,
            &bytes,
        ) else {
            continue;
        };
        if let Err(refusal) = core.check_snapshot_against(chosen_boundaries) {
            let name = FileSnapshotStore::file_name(lsn);
            match dir.remove(&name) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(EngineError::Store(StoreError::Io(err))),
            }
            removed.push((lsn, refusal));
        }
    }
    if !removed.is_empty() {
        dir.sync()
            .map_err(|err| EngineError::Store(StoreError::Io(err)))?;
    }
    Ok(removed)
}

/// The secret 0.3.1 sealed a new log in segments under when
/// [`GroupConfig::with_segment_secret`] was not used: a public mix of the
/// cluster, the partition and the routing key. Used only to open such a log
/// none of whose segment headers can be read (D602); a new log draws its
/// secret at random.
fn legacy_segment_secret(
    cluster_id: u64,
    partition: PartitionId,
    routing_seed: RoutingSeed,
) -> LogSecret {
    let key = routing_seed.routing_key();
    let lo = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let hi = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);
    let mut x = cluster_id.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ u64::from(partition).wrapping_mul(0xbf58_476d_1ce4_e5b9)
        ^ lo
        ^ hi.rotate_left(29);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    LogSecret::new(x)
}

/// Reads the fixed 64-byte format-4 segment header prefix from the start of `file`.
fn read_segment_head(file: &dyn File) -> io::Result<Option<[u8; 64]>> {
    let mut head = [0u8; 64];
    let mut filled = 0;
    while filled < head.len() {
        let n = file.read_at(filled as u64, &mut head[filled..])?;
        if n == 0 {
            return Ok(None);
        }
        filled += n;
    }
    Ok(Some(head))
}

/// Recovers the segment [`Shape`] from the earliest intact `.rseg` header in
/// `log` matching `cluster_id`, returning `None` when no intact segment exists.
fn probe_existing_shape(log: &dyn Dir, cluster_id: u64) -> io::Result<Option<(Shape, LogSecret)>> {
    let mut segs: Vec<(u64, String)> = log
        .list()?
        .into_iter()
        .filter_map(|name| segment_of(&name).map(|seq| (seq, name)))
        .collect();
    segs.sort_by_key(|(seq, _)| *seq);
    for (_, name) in segs {
        let Ok(file) = log.open(&name) else {
            continue;
        };
        let Ok(Some(head)) = read_segment_head(&*file) else {
            continue;
        };
        if let Some((header, unit, secret)) = ReplicaSegment::inspect(&head)
            && header.cluster_id == cluster_id
            && let Ok(units) = u32::try_from(header.size / u64::from(unit))
            && let Some(shape) = Shape::new(unit, units, secret, cluster_id)
        {
            return Ok(Some((shape, secret)));
        }
    }
    Ok(None)
}

/// Whether any segment file in `log` holds a byte that is not zero: whether
/// a log was ever written there. A segment made ahead holds zeros until its
/// first write.
fn segments_hold_bytes(log: &dyn Dir) -> io::Result<bool> {
    let mut buf = vec![0u8; 64 * 1024];
    for name in log.list()? {
        if segment_of(&name).is_none() {
            continue;
        }
        let file = match log.open(&name) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let len = file.len()?;
        let mut at = 0u64;
        while at < len {
            let n = file.read_at(at, &mut buf)?;
            if n == 0 {
                break;
            }
            if buf[..n].iter().any(|&b| b != 0) {
                return Ok(true);
            }
            at += n as u64;
        }
    }
    Ok(false)
}

/// Records `secret`, the secret of a new log in segments, in the superblock
/// in `meta`, both copies synced (D602). A superblock that a start does not
/// trust, or none at all, as on a replica started without a format, is made
/// again at generation 0 holding the record and naming the store as
/// segments, as the store would make it: a start still does not trust it,
/// and the replica still recovers from its peers, but every start opens the
/// log in segments under `secret` (D629).
fn record_segment_secret(
    partition: PartitionId,
    meta: &Arc<dyn Dir>,
    secret: LogSecret,
) -> Result<(), RuntimeError> {
    let log_err = |error: LogError| RuntimeError::Log { partition, error };
    if BatchStore::formatted(&**meta).map_err(|e| log_err(LogError::Io(e)))? {
        match Superblock::open_with_area(meta.clone()) {
            Ok(mut sb) if sb.trusted() => {
                sb.set_segment_secret(secret);
                let state = *sb.state();
                sb.write(&state).map_err(log_err)?;
                return Ok(());
            }
            Ok(_) => {}
            Err(LogError::Io(e)) => return Err(log_err(LogError::Io(e))),
            // No copy is whole: the store would make it again.
            Err(_) => {}
        }
    }
    Superblock::record_untrusted_segment_secret(meta.clone(), secret).map_err(log_err)
}

/// Decides whether `dirs` should be opened with [`SegmentStore`] (`true`) or
/// [`BatchStore`] (`false`) without mutating on-disk state, preferring the
/// active superblock copy's recorded store kind and falling back to log
/// directory file names only when no active superblock copy is readable or
/// the one read was made again, at generation 0.
fn detect_store_kind(
    dirs: &crate::storage::ReplicaDirs,
    default_segments: bool,
) -> io::Result<bool> {
    if !BatchStore::formatted(&*dirs.meta)? {
        return Ok(default_segments);
    }
    let report = verify_superblock(&*dirs.meta)?;
    // A copy at generation 0 was made again, naming batch files until its
    // first write whatever the log holds: the log's files say (D629).
    if let Some((_, generation, _, store)) = report.active
        && generation > 0
    {
        return Ok(store == StoreKind::Segments);
    }
    let names = dirs.log.list()?;
    if names
        .iter()
        .any(|name| segment_of(name).is_some() || pool_of(name).is_some())
    {
        Ok(true)
    } else if names.iter().any(|name| batch_of(name).is_some()) {
        Ok(false)
    } else {
        Ok(default_segments)
    }
}

/// In-flight phased operation handle on a [`ReplicaLogStore`].
#[doc(hidden)]
pub enum ReplicaDiskPending {
    /// Phased batch-store operation.
    Batches(zr_store::batches::Pending),
    /// Phased segment-store operation.
    Segments(zr_store::segments::Pending),
}

impl ReplicaDiskPending {
    /// Returns whether the last step is waiting on background I/O or segment
    /// preparation.
    pub fn waiting(&self) -> bool {
        match self {
            ReplicaDiskPending::Batches(_) => false,
            ReplicaDiskPending::Segments(p) => p.waiting(),
        }
    }
}

/// Replica log storage owned by a partition's disk thread (or simulated disk
/// worker).
#[doc(hidden)]
pub enum ReplicaLogStore {
    /// One file per batch ([`BatchStore`]).
    Batches {
        /// Underlying batch store.
        store: Box<BatchStore>,
        /// Highest position whose physical removal is deferred under a release hold.
        deferred_upto: Option<u64>,
    },
    /// Pre-allocated reusable segment files ([`SegmentStore`]).
    Segments {
        /// Underlying segment store.
        store: Box<SegmentStore>,
        /// Whether contiguous queued appends are grouped.
        group_appends: bool,
    },
}

impl ReplicaLogStore {
    /// Wraps a [`BatchStore`].
    pub fn batches(store: BatchStore) -> Self {
        ReplicaLogStore::Batches {
            store: Box::new(store),
            deferred_upto: None,
        }
    }

    /// Wraps a [`SegmentStore`].
    pub fn segments(store: SegmentStore, group_appends: bool) -> Self {
        ReplicaLogStore::Segments {
            store: Box::new(store),
            group_appends,
        }
    }

    /// Whether contiguous queued appends are grouped on this store.
    pub fn group_appends(&self) -> bool {
        match self {
            ReplicaLogStore::Batches { .. } => false,
            ReplicaLogStore::Segments { group_appends, .. } => *group_appends,
        }
    }

    /// Starts one phased disk operation.
    pub fn begin(&mut self, op: DiskOp) -> ReplicaDiskPending {
        match self {
            ReplicaLogStore::Batches { store, .. } => ReplicaDiskPending::Batches(store.begin(op)),
            ReplicaLogStore::Segments { store, .. } => {
                ReplicaDiskPending::Segments(store.begin(op))
            }
        }
    }

    /// Advances `pending` by one phase, returning `Some(done)` when finished.
    pub fn step(&mut self, pending: &mut ReplicaDiskPending) -> Option<DiskDone> {
        match (self, pending) {
            (ReplicaLogStore::Batches { store, .. }, ReplicaDiskPending::Batches(p)) => {
                store.step(p)
            }
            (ReplicaLogStore::Segments { store, .. }, ReplicaDiskPending::Segments(p)) => {
                store.step(p)
            }
            _ => Some(DiskDone::Failed),
        }
    }

    /// Starts one piece of background segment tidy work when supported and
    /// available.
    pub fn begin_tidy(&mut self) -> Option<ReplicaDiskPending> {
        match self {
            ReplicaLogStore::Batches { .. } => None,
            ReplicaLogStore::Segments { store, .. } => {
                store.begin_tidy().map(ReplicaDiskPending::Segments)
            }
        }
    }

    /// Waits for any asynchronous write or segment preparation currently in
    /// flight on segment-backed stores.
    pub fn wait_io(&mut self) {
        if let ReplicaLogStore::Segments { store, .. } = self {
            store.wait_append();
        }
    }

    /// Enables tracking of durable held-batch changes for simulation oracles.
    pub fn track_held(&mut self) {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.track_held(),
            ReplicaLogStore::Segments { store, .. } => store.track_held(),
        }
    }

    /// Drains tracked held-batch changes recorded since the previous call.
    pub fn take_held(&mut self) -> Vec<zr_store::batches::Held> {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.take_held(),
            ReplicaLogStore::Segments { store, .. } => store.take_held(),
        }
    }

    /// Whether the underlying store has stopped after an error.
    pub fn stopped(&self) -> bool {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.stopped(),
            ReplicaLogStore::Segments { store, .. } => store.stopped(),
        }
    }

    /// Generation of the superblock state held durable.
    pub fn superblock_generation(&self) -> u64 {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.superblock_generation(),
            ReplicaLogStore::Segments { store, .. } => store.superblock_generation(),
        }
    }

    /// Superblock state held durable.
    pub fn superblock_state(&self) -> &zr_wal::SuperblockState {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.superblock_state(),
            ReplicaLogStore::Segments { store, .. } => store.superblock_state(),
        }
    }

    /// Segment-store counters, or `None` on batch-file stores.
    pub fn counters(&self) -> Option<&zr_store::segments::SegmentCounters> {
        match self {
            ReplicaLogStore::Batches { .. } => None,
            ReplicaLogStore::Segments { store, .. } => Some(store.counters()),
        }
    }

    /// Opens readers against this store without runtime counting wrappers.
    pub fn raw_opener(&self, log: Arc<dyn Dir>) -> OpenReader {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.opener_with_dir(log),
            ReplicaLogStore::Segments { store, .. } => store.opener(),
        }
    }

    /// Whether any released log files are awaiting physical removal after a
    /// release hold drops.
    pub fn has_deferred_release(&self) -> bool {
        match self {
            ReplicaLogStore::Batches { deferred_upto, .. } => deferred_upto.is_some(),
            ReplicaLogStore::Segments { store, .. } => store.has_deferred_release(),
        }
    }

    /// Active segment sequence numbers containing at least one batch at or
    /// below `commit_floor` (empty for batch-backed stores).
    #[doc(hidden)]
    pub fn committed_segment_seqs(&self, commit_floor: u64) -> Vec<u64> {
        match self {
            ReplicaLogStore::Batches { .. } => Vec::new(),
            ReplicaLogStore::Segments { store, .. } => store.committed_segment_seqs(commit_floor),
        }
    }

    fn defer_release(&mut self, upto: u64) -> io::Result<()> {
        match self {
            ReplicaLogStore::Batches { deferred_upto, .. } => {
                *deferred_upto = Some(deferred_upto.map_or(upto, |prev| prev.max(upto)));
                Ok(())
            }
            ReplicaLogStore::Segments { store, .. } => store.defer_release(Lsn(upto)),
        }
    }

    fn flush_deferred_release(&mut self) -> io::Result<()> {
        match self {
            ReplicaLogStore::Batches {
                store,
                deferred_upto,
            } => {
                if let Some(upto) = *deferred_upto {
                    match store.run(DiskOp::Release { upto }) {
                        DiskDone::Done => {
                            *deferred_upto = None;
                            Ok(())
                        }
                        DiskDone::Failed => Err(io::Error::other(
                            store.failure().unwrap_or("deferred batch release failed"),
                        )),
                        other => Err(io::Error::other(format!(
                            "unexpected deferred batch release outcome: {other:?}"
                        ))),
                    }
                } else {
                    Ok(())
                }
            }
            ReplicaLogStore::Segments { store, .. } => store.flush_deferred_release(),
        }
    }

    fn boot_incarnations(&self) -> &[FoundIncarnation] {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.boot_incarnations(),
            ReplicaLogStore::Segments { store, .. } => store.boot_incarnations(),
        }
    }

    fn stored_wire_versions(&self) -> Option<SuperblockWireVersions> {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.stored_wire_versions(),
            ReplicaLogStore::Segments { store, .. } => store.stored_wire_versions(),
        }
    }

    fn set_wire_versions(&mut self, wv: SuperblockWireVersions) {
        let _ = match self {
            ReplicaLogStore::Batches { store, .. } => store.set_wire_versions(wv),
            ReplicaLogStore::Segments { store, .. } => store.set_wire_versions(wv),
        };
    }

    /// Runs `op` to completion synchronously.
    pub fn run(&mut self, op: DiskOp) -> DiskDone {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.run(op),
            ReplicaLogStore::Segments { store, .. } => store.run(op),
        }
    }

    /// First failure message recorded by this store, if stopped.
    pub fn failure(&self) -> Option<String> {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.failure().map(str::to_string),
            ReplicaLogStore::Segments { store, .. } => store.failure_message(),
        }
    }

    /// Attaches the snapshot directory used for peer snapshot transfers.
    pub fn keep_snapshots(&mut self, dir: Arc<dyn Dir>) -> io::Result<()> {
        match self {
            ReplicaLogStore::Batches { store, .. } => store.keep_snapshots(dir),
            ReplicaLogStore::Segments { store, .. } => store.keep_snapshots(dir),
        }
    }

    fn opener(&self, log: Arc<dyn Dir>, tally: &Arc<AtomicDiskStats>) -> OpenReader {
        match self {
            ReplicaLogStore::Batches { store, .. } => counted_readers(store, log, tally),
            ReplicaLogStore::Segments { store, .. } => store.opener(),
        }
    }

    fn raw_reader(&self, log: Arc<dyn Dir>) -> Box<dyn LogReader> {
        match self {
            ReplicaLogStore::Batches { store, .. } => Box::new(store.reader_with_dir(log)),
            ReplicaLogStore::Segments { store, .. } => Box::new(store.reader()),
        }
    }

    fn sync_counters(&self, tally: &AtomicDiskStats) {
        match self {
            ReplicaLogStore::Batches { store, .. } => {
                tally.set_retried(store.stats().retried);
            }
            ReplicaLogStore::Segments { store, .. } => {
                tally.set_retried(store.stats().retried);
                tally.set_segments(store.counters());
            }
        }
    }

    fn prepare_spare(&mut self, tally: &AtomicDiskStats) {
        if let ReplicaLogStore::Segments { store, .. } = self {
            store.warm_spare();
            for _ in 0..4 {
                if store.poll_spare() {
                    break;
                }
            }
            tally.set_segments(store.counters());
        }
    }

    fn poll_spare(&mut self, tally: &AtomicDiskStats) {
        if let ReplicaLogStore::Segments { store, .. } = self
            && !store.spare_ready()
        {
            let _ = store.poll_spare();
            tally.set_segments(store.counters());
        }
    }
}

/// Control request handing a replica log store to a partition's disk thread or
/// asking it to drain queued operations and drop its store.
enum DiskControl {
    Take {
        store: Box<ReplicaLogStore>,
        reply: std_mpsc::SyncSender<Result<(), Box<ReplicaLogStore>>>,
    },
    GiveUp {
        reply: std_mpsc::SyncSender<()>,
    },
}

/// Next item popped by the disk thread from [`DiskQueue`].
enum DiskEvent {
    Op(Given),
    Overflow,
    Control(DiskControl),
    Idle,
    Exit,
}

/// A partition's operations for its disk, on their way to the thread that
/// runs them.
struct DiskQueue {
    ops: Mutex<DiskOps>,
    ready: Condvar,
    /// Mirrors `!ops.core.is_empty() || ops.core.has_overflow() || ops.stop || !ops.control.is_empty()`
    /// so a spinning disk thread polls without acquiring `ops`.
    has_work: AtomicBool,
    /// Mirrors `ops.draining` so disk completions check without re-locking `ops`.
    draining: AtomicBool,
    spin: Duration,
    meta: Option<Arc<dyn Dir>>,
}

/// Bounded FIFO disk queue core shared by live [`DiskQueue`] and deterministic
/// simulation.
#[doc(hidden)]
pub struct ReplicaDiskQueue {
    queue: VecDeque<Given>,
    cap: usize,
    overflow: bool,
    halted: bool,
}

impl ReplicaDiskQueue {
    /// Creates an empty bounded queue holding at most `cap` operations (at
    /// least `1`).
    pub fn new(cap: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            cap: cap.max(1),
            overflow: false,
            halted: false,
        }
    }

    /// Number of operations currently waiting in the FIFO queue.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Whether no operation is waiting in the FIFO queue.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Whether an overflow is pending report or has already halted this queue.
    pub fn is_overflowed_or_halted(&self) -> bool {
        self.overflow || self.halted
    }

    /// Whether an overflow report is waiting behind queued operations.
    pub fn has_overflow(&self) -> bool {
        self.overflow
    }

    /// Whether queued operations or a pending overflow exist.
    pub fn has_work(&self) -> bool {
        !self.queue.is_empty() || self.overflow
    }

    fn push_inner(
        &mut self,
        op: DiskOp,
        wire_versions: Option<SuperblockWireVersions>,
        at: Instant,
        woke: bool,
    ) -> Option<bool> {
        if self.overflow || self.halted {
            return None;
        }
        if self.queue.len() >= self.cap {
            self.overflow = true;
            return None;
        }
        self.queue.push_back(Given {
            op,
            wire_versions,
            at,
            woke,
        });
        Some(woke)
    }

    fn pop_front_inner(&mut self) -> Option<Given> {
        self.queue.pop_front()
    }

    fn pop_front_append_inner(&mut self) -> Option<Given> {
        if !matches!(
            self.queue.front().map(|g| &g.op),
            Some(DiskOp::Append { .. })
        ) {
            return None;
        }
        self.queue.pop_front()
    }

    /// Consumes a pending overflow flag after earlier queued ops have drained,
    /// latching `halted` until reset.
    pub fn take_overflow(&mut self) -> bool {
        if self.overflow {
            self.overflow = false;
            self.halted = true;
            true
        } else {
            false
        }
    }

    /// Clears overflow and halted flags without dropping queued ops.
    pub fn clear_flags(&mut self) {
        self.overflow = false;
        self.halted = false;
    }

    /// Clears queued operations and resets overflow/halted flags.
    pub fn reset(&mut self) {
        self.queue.clear();
        self.overflow = false;
        self.halted = false;
    }
}

impl MemberDiskSink for ReplicaDiskQueue {
    fn give(&mut self, op: DiskOp) -> Option<bool> {
        self.give_with_wire_versions(op, None)
    }

    fn give_with_wire_versions(
        &mut self,
        op: DiskOp,
        wire_versions: Option<SuperblockWireVersions>,
    ) -> Option<bool> {
        self.push_inner(op, wire_versions, Instant::now(), false)
    }
}

struct DiskOps {
    core: ReplicaDiskQueue,
    control: VecDeque<DiskControl>,
    /// The slot is giving up its store or currently holds none: refuse new ops
    /// until `Take` installs a store.
    draining: bool,
    /// The runtime is shutting down or the partition permanently failed: the
    /// thread ends once the queue is empty.
    stop: bool,
    /// The disk thread has exited; refuse new control requests instead of
    /// letting callers block on replies.
    closed: bool,
    /// The disk thread waits for an operation. The first one given takes
    /// the mark with it, so that one wait is counted once.
    waiting: bool,
}

impl DiskOps {
    fn new(cap: usize) -> Self {
        Self {
            core: ReplicaDiskQueue::new(cap),
            control: VecDeque::new(),
            draining: false,
            stop: false,
            closed: false,
            waiting: false,
        }
    }
}

/// An operation on its way to the disk thread.
struct Given {
    op: DiskOp,
    wire_versions: Option<SuperblockWireVersions>,
    /// When the partition gave it.
    at: Instant,
    /// Whether it found the disk thread waiting for one.
    woke: bool,
}

impl DiskQueue {
    #[cfg(test)]
    fn new(cap: usize) -> DiskQueue {
        DiskQueue::with_spin(cap, Duration::ZERO)
    }

    fn with_spin(cap: usize, spin: Duration) -> DiskQueue {
        DiskQueue {
            ops: Mutex::new(DiskOps::new(cap)),
            ready: Condvar::new(),
            has_work: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            spin,
            meta: None,
        }
    }

    fn with_meta(mut self, meta: Arc<dyn Dir>) -> DiskQueue {
        self.meta = Some(meta);
        self
    }

    fn meta(&self) -> Option<&Arc<dyn Dir>> {
        self.meta.as_ref()
    }

    fn has_work_locked(ops: &DiskOps) -> bool {
        ops.core.has_work() || ops.stop || !ops.control.is_empty()
    }

    /// Gives the disk thread an operation. Returns whether it found the
    /// thread waiting for one, or `None` if it was not queued. The clock is
    /// read once, for the time the operation waits to be taken (DX22016).
    fn give(&self, op: DiskOp) -> Option<bool> {
        self.give_with_wire_versions(op, None)
    }

    fn give_with_wire_versions(
        &self,
        op: DiskOp,
        wire_versions: Option<SuperblockWireVersions>,
    ) -> Option<bool> {
        let at = Instant::now();
        let mut ops = lock(&self.ops);
        if ops.core.is_overflowed_or_halted() || ops.draining || ops.stop || ops.closed {
            return None;
        }
        let notify = std::mem::take(&mut ops.waiting);
        let given = ops.core.push_inner(op, wire_versions, at, notify);
        self.has_work.store(true, Ordering::Release);
        drop(ops);
        if notify {
            self.ready.notify_one();
        }
        given
    }

    /// Hands `store` to an idle disk thread and waits until it installs it.
    fn take(&self, store: ReplicaLogStore) -> Result<(), String> {
        let (tx, rx) = std_mpsc::sync_channel(1);
        let notify = {
            let mut ops = lock(&self.ops);
            if ops.stop || ops.closed {
                return Err("the partition's disk thread has stopped".to_string());
            }
            ops.control.push_back(DiskControl::Take {
                store: Box::new(store),
                reply: tx,
            });
            self.has_work.store(true, Ordering::Release);
            std::mem::take(&mut ops.waiting)
        };
        if notify {
            self.ready.notify_one();
        }
        match rx.recv() {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("the partition's disk thread already holds a store".to_string()),
            Err(_) => {
                Err("the partition's disk thread stopped before taking the store".to_string())
            }
        }
    }

    /// Stops accepting new operations, waits for the disk thread to run every
    /// operation already queued and drop its store, then returns. Idempotent
    /// when the disk thread already holds no store.
    fn give_up(&self) {
        let (tx, rx) = std_mpsc::sync_channel(1);
        let notify = {
            let mut ops = lock(&self.ops);
            if ops.closed {
                return;
            }
            ops.draining = true;
            self.draining.store(true, Ordering::Release);
            ops.control.push_back(DiskControl::GiveUp { reply: tx });
            self.has_work.store(true, Ordering::Release);
            std::mem::take(&mut ops.waiting)
        };
        if notify {
            self.ready.notify_one();
        }
        let _ = rx.recv();
    }

    /// Lets the disk thread end once it has run what it was given.
    fn stop(&self) {
        let mut ops = lock(&self.ops);
        ops.stop = true;
        self.has_work.store(true, Ordering::Release);
        drop(ops);
        self.ready.notify_one();
    }

    fn close(&self) {
        let dropped = {
            let mut ops = lock(&self.ops);
            ops.closed = true;
            self.has_work.store(false, Ordering::Release);
            std::mem::take(&mut ops.control)
        };
        drop(dropped);
    }

    fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    fn has_work_hint(&self) -> bool {
        self.has_work.load(Ordering::Acquire)
    }

    /// Pops the oldest queued operation only when it is a [`DiskOp::Append`],
    /// preserving strict queue order across all other operation kinds.
    fn pop_front_append(&self) -> Option<Given> {
        if !self.has_work.load(Ordering::Acquire) {
            return None;
        }
        let mut ops = lock(&self.ops);
        let given = ops.core.pop_front_append_inner();
        self.has_work
            .store(Self::has_work_locked(&ops), Ordering::Release);
        given
    }

    fn finish_give_up(&self) {
        let mut ops = lock(&self.ops);
        ops.core.clear_flags();
        ops.draining = true;
        self.draining.store(true, Ordering::Release);
        self.has_work
            .store(Self::has_work_locked(&ops), Ordering::Release);
    }

    fn finish_take(&self) {
        let mut ops = lock(&self.ops);
        ops.core.reset();
        ops.draining = false;
        self.draining.store(false, Ordering::Release);
        self.has_work
            .store(Self::has_work_locked(&ops), Ordering::Release);
    }

    #[cfg(test)]
    fn next(&self, workers_stop: &AtomicBool) -> Option<Option<Given>> {
        match self.next_event(workers_stop, true) {
            DiskEvent::Op(given) => Some(Some(given)),
            DiskEvent::Overflow => Some(None),
            DiskEvent::Exit | DiskEvent::Control(_) | DiskEvent::Idle => None,
        }
    }

    /// Returns the next operation, overflow report, live control request, or
    /// shutdown exit. Queued operations are always drained before any control
    /// request while `has_store` is true so `give_up` finishes every op given
    /// before dropping the store.
    ///
    /// When `has_store` is true and `self.spin` is non-zero, polls `has_work`
    /// and `workers_stop` for at most `self.spin` before parking on the
    /// condition variable. Idle poll timeouts and empty slots without a store
    /// park without spinning.
    fn next_event(&self, workers_stop: &AtomicBool, has_store: bool) -> DiskEvent {
        self.next_event_poll(workers_stop, has_store, false)
    }

    fn next_event_poll(
        &self,
        workers_stop: &AtomicBool,
        has_store: bool,
        wake_on_poll: bool,
    ) -> DiskEvent {
        if has_store
            && !self.spin.is_zero()
            && !self.has_work.load(Ordering::Acquire)
            && !workers_stop.load(Ordering::Acquire)
        {
            let start = Instant::now();
            while !self.has_work.load(Ordering::Acquire)
                && !workers_stop.load(Ordering::Acquire)
                && start.elapsed() < self.spin
            {
                std::hint::spin_loop();
            }
        }
        let mut ops = lock(&self.ops);
        loop {
            if has_store {
                if let Some(given) = ops.core.pop_front_inner() {
                    self.has_work
                        .store(Self::has_work_locked(&ops), Ordering::Release);
                    return DiskEvent::Op(given);
                }
                if ops.core.take_overflow() {
                    self.has_work
                        .store(Self::has_work_locked(&ops), Ordering::Release);
                    return DiskEvent::Overflow;
                }
            }
            if let Some(ctrl) = ops.control.pop_front() {
                self.has_work
                    .store(Self::has_work_locked(&ops), Ordering::Release);
                return DiskEvent::Control(ctrl);
            }
            if ops.stop || workers_stop.load(Ordering::SeqCst) {
                return DiskEvent::Exit;
            }
            self.has_work.store(false, Ordering::Release);
            ops.waiting = true;
            let timed_out;
            ops = match self.ready.wait_timeout(ops, DISK_POLL) {
                Ok((ops, wait)) => {
                    timed_out = wait.timed_out();
                    ops
                }
                Err(poisoned) => {
                    let (ops, wait) = poisoned.into_inner();
                    timed_out = wait.timed_out();
                    ops
                }
            };
            ops.waiting = false;
            if wake_on_poll
                && timed_out
                && !ops.stop
                && !workers_stop.load(Ordering::SeqCst)
                && !Self::has_work_locked(&ops)
            {
                return DiskEvent::Idle;
            }
        }
    }
}

struct CloseDiskOnDrop<'a>(&'a DiskQueue);

impl Drop for CloseDiskOnDrop<'_> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// How long it was from `from` to `to`, in nanoseconds.
fn nanos_between(from: Instant, to: Instant) -> u64 {
    u64::try_from(to.saturating_duration_since(from).as_nanos()).unwrap_or(u64::MAX)
}

/// How long it has been since `began`, in nanoseconds.
fn nanos_since(began: Instant) -> u64 {
    nanos_between(began, Instant::now())
}

/// A directory of a replica's store that counts and times the creations,
/// the syncs and the listings the store asks of it, and hands out files
/// that do the same (DX22001). Everything else goes to the directory
/// behind it unchanged.
///
/// Only the thread that runs the store may call it, since the counters are
/// that thread's: the one that opens the store, and then the partition's
/// disk thread. Whoever else reads the same directory is given another:
/// the readers of the log a [`ListedDir`].
struct CountedDir {
    inner: Arc<dyn Dir>,
    tally: Arc<AtomicDiskStats>,
}

impl CountedDir {
    fn over(inner: Arc<dyn Dir>, tally: &Arc<AtomicDiskStats>) -> Arc<dyn Dir> {
        Arc::new(CountedDir {
            inner,
            tally: tally.clone(),
        })
    }

    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(CountedFile {
            inner,
            tally: self.tally.clone(),
            unsynced: false,
            began: None,
        })
    }
}

impl Dir for CountedDir {
    fn list(&self) -> io::Result<Vec<String>> {
        let began = Instant::now();
        let names = self.inner.list();
        self.tally.call(DiskCall::List, nanos_since(began));
        names
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let began = Instant::now();
        let made = self.inner.create(name);
        self.tally.call(DiskCall::Create, nanos_since(began));
        Ok(self.file(made?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.inner.link_into(name, subdir, to)
    }

    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename_from_subdir(subdir, from, to)
    }

    fn free_bytes(&self) -> Option<u64> {
        self.inner.free_bytes()
    }

    fn sync(&self) -> io::Result<()> {
        let began = Instant::now();
        let synced = self.inner.sync();
        self.tally.call(DiskCall::DirSync, nanos_since(began));
        synced
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(CountedDir::over(self.inner.subdir(name)?, &self.tally))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self
            .inner
            .open_subdir(name)?
            .map(|dir| CountedDir::over(dir, &self.tally)))
    }

    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.inner.remove_empty_subdir(name)
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.inner.list_subdirs()
    }

    fn begin_sync(&self) -> Box<dyn Pending> {
        Box::new(CountedPending {
            inner: self.inner.begin_sync(),
            tally: self.tally.clone(),
            call: DiskCall::DirSync,
            began: Some(Instant::now()),
        })
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        Box::new(CountedPending {
            inner: self.inner.begin_prepare(name, len),
            tally: self.tally.clone(),
            call: DiskCall::Prepare,
            began: Some(Instant::now()),
        })
    }

    fn begin_rename(&self, from: &str, to: &str) -> Box<dyn Pending> {
        Box::new(CountedPending {
            inner: self.inner.begin_rename(from, to),
            tally: self.tally.clone(),
            call: DiskCall::Prepare,
            began: Some(Instant::now()),
        })
    }

    fn shares_full_flushes(&self) -> bool {
        self.inner.shares_full_flushes()
    }

    fn direct(&self) -> io::Result<Arc<dyn Dir>> {
        Ok(CountedDir::over(self.inner.direct()?, &self.tally))
    }

    fn writes_in_flight(&self, k: usize) -> io::Result<Arc<dyn Dir>> {
        Ok(CountedDir::over(
            self.inner.writes_in_flight(k)?,
            &self.tally,
        ))
    }

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn read_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        self.inner.read_ranges(ranges)
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        self.inner.read_direct_ranges(ranges)
    }
}

/// The directory of a replica's log as its readers are given it: it counts
/// how often it is listed, and everything else goes to the directory
/// behind it unchanged, its files as they are (DX22021).
///
/// The readers run on several threads, the partition's own and its
/// follower's, so a listing is added to the count as one step. Nothing is
/// added to a read: a listing is the one call a reader makes that grows
/// with the log.
struct ListedDir {
    inner: Arc<dyn Dir>,
    tally: Arc<AtomicDiskStats>,
}

impl ListedDir {
    fn over(inner: Arc<dyn Dir>, tally: &Arc<AtomicDiskStats>) -> Arc<dyn Dir> {
        Arc::new(ListedDir {
            inner,
            tally: tally.clone(),
        })
    }
}

impl Dir for ListedDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.tally.reader_listed();
        self.inner.list()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.open(name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.inner.link_into(name, subdir, to)
    }

    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename_from_subdir(subdir, from, to)
    }

    fn free_bytes(&self) -> Option<u64> {
        self.inner.free_bytes()
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(ListedDir::over(self.inner.subdir(name)?, &self.tally))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self
            .inner
            .open_subdir(name)?
            .map(|dir| ListedDir::over(dir, &self.tally)))
    }

    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.inner.remove_empty_subdir(name)
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.inner.list_subdirs()
    }

    fn begin_sync(&self) -> Box<dyn Pending> {
        self.inner.begin_sync()
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn begin_rename(&self, from: &str, to: &str) -> Box<dyn Pending> {
        self.inner.begin_rename(from, to)
    }

    fn shares_full_flushes(&self) -> bool {
        self.inner.shares_full_flushes()
    }

    fn direct(&self) -> io::Result<Arc<dyn Dir>> {
        Ok(ListedDir::over(self.inner.direct()?, &self.tally))
    }

    fn writes_in_flight(&self, k: usize) -> io::Result<Arc<dyn Dir>> {
        Ok(ListedDir::over(
            self.inner.writes_in_flight(k)?,
            &self.tally,
        ))
    }

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn read_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        self.inner.read_ranges(ranges)
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        self.inner.read_direct_ranges(ranges)
    }
}

/// Opens the readers of a replica's log in `log`, which count their
/// listings of it into `tally` (DX22021). Only what is opened here is
/// counted: a reader given the directory itself would list unseen, and
/// the count would say that nothing was listed.
fn counted_readers(
    store: &BatchStore,
    log: Arc<dyn Dir>,
    tally: &Arc<AtomicDiskStats>,
) -> OpenReader {
    store.opener_with_dir(ListedDir::over(log, tally))
}

/// A file of a [`CountedDir`].
struct CountedFile {
    inner: Box<dyn File>,
    tally: Arc<AtomicDiskStats>,
    /// Whether the file was changed since it was last synced: the sync that
    /// follows makes a write durable.
    unsynced: bool,
    /// When the write-and-sync in flight was begun.
    began: Option<Instant>,
}

impl File for CountedFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_direct(offset, buf)
    }

    fn read_ranges(&self, ranges: &mut [(u64, &mut [u8])]) -> io::Result<Vec<io::Result<usize>>> {
        self.inner.read_ranges(ranges)
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        self.inner.read_direct_ranges(ranges)
    }

    fn direct_read_align(&self) -> io::Result<usize> {
        self.inner.direct_read_align()
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let began = Instant::now();
        let written = self.inner.write_at(offset, data);
        self.tally.call(DiskCall::Write, nanos_since(began));
        self.unsynced = true;
        written
    }

    fn sync(&mut self) -> io::Result<()> {
        let began = Instant::now();
        let synced = self.inner.sync();
        self.tally.call(DiskCall::FileSync, nanos_since(began));
        if synced.is_ok() && std::mem::take(&mut self.unsynced) {
            self.tally.durable();
        }
        synced
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.unsynced = true;
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        let began = Instant::now();
        let begun = self.inner.begin_write_sync(offset, buf);
        if begun.is_ok() {
            self.began = Some(began);
        }
        begun
    }

    fn begin_write_sync_from(
        &mut self,
        offset: u64,
        buf: IoBuf,
        from: usize,
        pad: usize,
    ) -> io::Result<()> {
        let began = Instant::now();
        let begun = self.inner.begin_write_sync_from(offset, buf, from, pad);
        if begun.is_ok() {
            self.began = Some(began);
        }
        begun
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        let (buf, done) = self.inner.poll_write_sync()?;
        if let Some(began) = self.began.take() {
            self.tally.call(DiskCall::WriteSync, nanos_since(began));
            if done.is_ok() {
                self.tally.durable();
            }
        }
        Some((buf, done))
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        self.inner.wait_write_sync(timeout);
    }

    fn writes_in_flight(&self) -> usize {
        self.inner.writes_in_flight()
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.inner.wait_ends_on_bell()
    }

    fn direct_align(&self) -> usize {
        self.inner.direct_align()
    }

    fn direct_mem_align(&self) -> usize {
        self.inner.direct_mem_align()
    }
}

/// A file that a [`CountedDir`] creates ahead of its use.
struct CountedPending {
    inner: Box<dyn Pending>,
    tally: Arc<AtomicDiskStats>,
    call: DiskCall,
    began: Option<Instant>,
}

impl Pending for CountedPending {
    fn poll(&mut self) -> Option<io::Result<()>> {
        let done = self.inner.poll()?;
        if let Some(began) = self.began.take() {
            self.tally.call(self.call, nanos_since(began));
        }
        Some(done)
    }

    fn wait(&mut self, timeout: Duration) {
        self.inner.wait(timeout);
    }
}

/// Outcome of one non-blocking step of [`ReplicaDiskWorker`].
#[doc(hidden)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ReplicaDiskStep {
    /// No active operation, no queued operation, and no deferred release ready
    /// to flush.
    Idle,
    /// Advanced one phase (or flushed/deferred work); step again when the
    /// simulated or physical phase completes.
    Progress,
    /// Waiting on asynchronous I/O or background segment preparation.
    Waiting,
    /// Finished one or more operations or deferred release acknowledgements
    /// (see [`ReplicaDiskTrace::completed`]).
    Done,
}

/// Oracle and completion trace emitted by one [`ReplicaDiskWorker`] step.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct ReplicaDiskTrace {
    /// Completed FIFO [`DiskDone`] reports to deliver to `MemberDriver`.
    pub completed: Vec<DiskDone>,
    /// Durable held-batch transitions captured when oracle tracking is enabled.
    pub held: Vec<zr_store::batches::Held>,
    /// Superblock write answered during this step: `(state, generation, wrote_area)`.
    pub sb_answered: Option<(zr_wal::SuperblockState, u64, bool)>,
    /// Durable group area written by [`Self::sb_answered`] when `wrote_area` is `true`.
    pub sb_area: Option<Arc<[u8]>>,
    /// `(first, last)` ranges of batch writes begun during this step.
    pub wrote_ranges: Vec<(u64, u64)>,
    /// `(after, succeeded)` truncations answered during this step.
    pub cuts: Vec<(u64, bool)>,
    /// `(first, last, succeeded)` removals answered during this step.
    pub removes: Vec<(u64, u64, bool)>,
    /// Whether deferred log release files were physically flushed this step.
    pub deferred_release_flushed: bool,
    /// First fatal store error message observed during this step.
    pub failure: Option<String>,
}

impl ReplicaDiskTrace {
    /// Clears all recorded events while retaining allocated buffers.
    pub fn clear(&mut self) {
        self.completed.clear();
        self.held.clear();
        self.sb_answered = None;
        self.sb_area = None;
        self.wrote_ranges.clear();
        self.cuts.clear();
        self.removes.clear();
        self.deferred_release_flushed = false;
        self.failure = None;
    }
}

struct StandaloneDiskOp {
    pending: ReplicaDiskPending,
    is_append: bool,
    stamped: bool,
    began: Instant,
    clear_learner_move: bool,
    early_acked: bool,
    is_release: bool,
    cutting: Option<u64>,
    removing: Option<(u64, u64)>,
    sb_area: Option<Arc<[u8]>>,
    sb_state: Option<zr_wal::SuperblockState>,
}

struct AppendGroupState {
    inflight: VecDeque<(u64, Instant, bool)>,
    carry_retryable: bool,
    can_retry_carry: bool,
}

enum ActiveDiskOp {
    Standalone(StandaloneDiskOp),
    AppendGroup(AppendGroupState),
    Tidy(ReplicaDiskPending),
}

/// Shared phased replica disk worker used by both the live `disk_loop` thread
/// and deterministic simulation.
#[doc(hidden)]
pub struct ReplicaDiskWorker {
    store: ReplicaLogStore,
    active: Option<ActiveDiskOp>,
    carry: Option<Given>,
    resubmits: zr_io::Resubmits,
    last_sb_area: Option<Arc<[u8]>>,
    track_oracle: bool,
    plant_early_ack: bool,
    plant_ignore_release_hold: bool,
}

impl ReplicaDiskWorker {
    /// Wraps `store` and optional initial superblock group area bytes.
    pub fn new(store: ReplicaLogStore, initial_area: Option<Arc<[u8]>>) -> Self {
        Self {
            store,
            active: None,
            carry: None,
            resubmits: zr_io::Resubmits::default(),
            last_sb_area: initial_area,
            track_oracle: false,
            plant_early_ack: false,
            plant_ignore_release_hold: false,
        }
    }

    /// Enables oracle tracking (`store.track_held()` plus cut/remove/superblock
    /// write traces in [`ReplicaDiskTrace`]).
    pub fn set_track_oracle(&mut self, on: bool) {
        self.track_oracle = on;
        if on {
            self.store.track_held();
        }
    }

    /// Planted-defect toggle that emits `DiskDone::Done` as soon as an append
    /// starts (before its write and sync phases finish). Always `false` in
    /// production.
    #[doc(hidden)]
    pub fn set_plant_early_ack(&mut self, on: bool) {
        self.plant_early_ack = on;
    }

    /// Planted-defect toggle that runs `DiskOp::Release` directly even while a
    /// [`ReleaseGate`] hold is active. Always `false` in production.
    #[doc(hidden)]
    pub fn set_plant_ignore_release_hold(&mut self, on: bool) {
        self.plant_ignore_release_hold = on;
    }

    /// Borrows the underlying [`ReplicaLogStore`].
    pub fn store(&self) -> &ReplicaLogStore {
        &self.store
    }

    /// Mutably borrows the underlying [`ReplicaLogStore`].
    pub fn store_mut(&mut self) -> &mut ReplicaLogStore {
        &mut self.store
    }

    /// Consumes this worker and returns its underlying [`ReplicaLogStore`].
    pub fn into_store(self) -> ReplicaLogStore {
        self.store
    }

    /// Whether an operation, grouped append pipeline, or tidy step is active.
    pub fn is_busy(&self) -> bool {
        self.active.is_some()
    }

    /// Whether a non-deferred `DiskOp::Release` is currently executing phases.
    pub fn is_releasing(&self) -> bool {
        matches!(
            &self.active,
            Some(ActiveDiskOp::Standalone(op)) if op.is_release
        )
    }

    /// Number of operations currently executing inside this worker (excluding
    /// background tidy work and operations still waiting in the queue).
    pub fn in_flight_len(&self) -> usize {
        match &self.active {
            None | Some(ActiveDiskOp::Tidy(_)) => 0,
            Some(ActiveDiskOp::Standalone(op)) => usize::from(!op.early_acked),
            Some(ActiveDiskOp::AppendGroup(g)) => g
                .inflight
                .iter()
                .filter(|(_, _, early_acked)| !*early_acked)
                .count(),
        }
    }

    /// Number of carried-over operations waiting ahead of the queue.
    pub fn carry_len(&self) -> usize {
        usize::from(self.carry.is_some())
    }

    /// Last durable group area written by a superblock operation (or the
    /// initial area passed to [`Self::new`]).
    pub fn last_sb_area(&self) -> Option<&Arc<[u8]>> {
        self.last_sb_area.as_ref()
    }

    /// Whether logically released files await physical deletion.
    pub fn has_deferred_release(&self) -> bool {
        self.store.has_deferred_release()
    }

    /// Warms and briefly polls the spare segment file on segment-backed stores.
    pub fn prepare_spare(&mut self) {
        if let ReplicaLogStore::Segments { store, .. } = &mut self.store {
            store.warm_spare();
            for _ in 0..4 {
                if store.poll_spare() {
                    break;
                }
            }
        }
    }

    /// Advances spare segment preparation if not yet ready.
    pub fn poll_spare(&mut self) {
        if let ReplicaLogStore::Segments { store, .. } = &mut self.store
            && !store.spare_ready()
        {
            let _ = store.poll_spare();
        }
    }

    fn note_oracle_begin(op: &DiskOp, trace: &mut ReplicaDiskTrace) {
        match op {
            DiskOp::Append { first, frame }
            | DiskOp::Replace { first, frame }
            | DiskOp::Overwrite { first, frame } => {
                let last = zr_wal::batch::decode_replica_batch_header_mark(frame)
                    .map_or(u64::MAX, |(h, _)| h.last().0);
                trace.wrote_ranges.push((*first, last));
            }
            _ => {}
        }
    }

    fn drain_held(&mut self, trace: &mut ReplicaDiskTrace) {
        if self.track_oracle {
            let held = self.store.take_held();
            if !held.is_empty() {
                trace.held.extend(held);
            }
        }
    }

    fn start_given(
        &mut self,
        given: Given,
        began: Instant,
        release_hold: &crate::shared::ReleaseGate,
        meta: Option<&dyn Dir>,
        live: Option<(&AtomicDiskStats, &Stall, &AtomicBool)>,
        trace: &mut ReplicaDiskTrace,
    ) -> ReplicaDiskStep {
        let _ = meta;
        if let Some(wv) = given.wire_versions {
            self.store.set_wire_versions(wv);
        }
        if matches!(given.op, DiskOp::Append { .. })
            && let ReplicaLogStore::Segments {
                store: seg_store,
                group_appends: true,
            } = &mut self.store
            && !seg_store.stopped()
            && let DiskOp::Append { first, frame } = &given.op
            && seg_store.enqueue_append(*first, frame.clone()).is_ok()
        {
            if self.track_oracle {
                Self::note_oracle_begin(&given.op, trace);
            }
            if let Some((tally, stall, _)) = live {
                tally.begin(true);
                stall.begin(began);
            }
            let early_acked = if self.plant_early_ack {
                trace.completed.push(DiskDone::Done);
                true
            } else {
                false
            };
            let mut inflight = VecDeque::new();
            inflight.push_back((*first, began, early_acked));
            self.active = Some(ActiveDiskOp::AppendGroup(AppendGroupState {
                inflight,
                carry_retryable: false,
                can_retry_carry: false,
            }));
            return if early_acked {
                ReplicaDiskStep::Done
            } else {
                ReplicaDiskStep::Progress
            };
        }

        let is_release = matches!(given.op, DiskOp::Release { .. });
        if let DiskOp::Release { upto } = given.op
            && !self.plant_ignore_release_hold
            && release_hold.try_enter().is_none()
        {
            if let Some((tally, stall, _)) = live {
                tally.begin(false);
                stall.begin(began);
            }
            let defer_res = self.store.defer_release(upto);
            if let Some((tally, stall, _)) = live {
                stall.end();
                tally.end(nanos_since(began));
                self.store.sync_counters(tally);
            }
            self.drain_held(trace);
            match defer_res {
                Ok(()) => trace.completed.push(DiskDone::Done),
                Err(err) => {
                    trace.failure = Some(format!("deferred release failed: {err}"));
                    trace.completed.push(DiskDone::Failed);
                }
            }
            return ReplicaDiskStep::Done;
        }

        if let Some((tally, stall, _)) = live {
            tally.begin(matches!(given.op, DiskOp::Append { .. }));
            let stamped = is_stamped_disk_op(&given.op);
            if stamped {
                stall.begin(began);
            }
        }
        let is_append = matches!(given.op, DiskOp::Append { .. });
        let stamped = is_stamped_disk_op(&given.op);
        let clear_learner_move = matches!(
            &given.op,
            DiskOp::SuperblockWithArea(_, area)
                if GroupArea::decode(area)
                    .is_ok_and(|a| a.role != MemberRole::Learner)
        );
        let cutting = if self.track_oracle {
            match &given.op {
                DiskOp::Truncate { after } => Some(*after),
                _ => None,
            }
        } else {
            None
        };
        let removing = if self.track_oracle {
            match &given.op {
                DiskOp::Remove { first, last } => Some((*first, *last)),
                _ => None,
            }
        } else {
            None
        };
        let (sb_state, sb_area) = if self.track_oracle {
            match &given.op {
                DiskOp::Superblock(st) => (Some(*st), None),
                DiskOp::SuperblockWithArea(st, area) => (Some(*st), Some(area.clone())),
                _ => (None, None),
            }
        } else {
            (None, None)
        };
        if self.track_oracle {
            Self::note_oracle_begin(&given.op, trace);
        }
        let pending = self.store.begin(given.op);
        let early_acked = if self.plant_early_ack && is_append {
            trace.completed.push(DiskDone::Done);
            true
        } else {
            false
        };
        self.active = Some(ActiveDiskOp::Standalone(StandaloneDiskOp {
            pending,
            is_append,
            stamped,
            began,
            clear_learner_move,
            early_acked,
            is_release,
            cutting,
            removing,
            sb_area,
            sb_state,
        }));
        if early_acked {
            ReplicaDiskStep::Done
        } else {
            ReplicaDiskStep::Progress
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_active_phase(
        &mut self,
        release_hold: &crate::shared::ReleaseGate,
        meta: Option<&dyn Dir>,
        mut pop_append: impl FnMut() -> Option<Given>,
        mut on_extra_taken: impl FnMut(&Given, Instant),
        live: Option<(&AtomicDiskStats, &Stall)>,
        trace: &mut ReplicaDiskTrace,
    ) -> ReplicaDiskStep {
        let _ = release_hold;
        let Some(mut active) = self.active.take() else {
            return ReplicaDiskStep::Idle;
        };
        match &mut active {
            ActiveDiskOp::Tidy(pending) => {
                let done = self.store.step(pending);
                self.drain_held(trace);
                if let Some((tally, _)) = live {
                    self.store.sync_counters(tally);
                }
                match done {
                    None => {
                        let waiting = pending.waiting();
                        self.active = Some(active);
                        if waiting {
                            ReplicaDiskStep::Waiting
                        } else {
                            ReplicaDiskStep::Progress
                        }
                    }
                    Some(DiskDone::Failed) => {
                        trace.failure = self.store.failure();
                        ReplicaDiskStep::Progress
                    }
                    Some(_) => ReplicaDiskStep::Progress,
                }
            }
            ActiveDiskOp::Standalone(op) => {
                let done = self.store.step(&mut op.pending);
                self.drain_held(trace);
                if let Some(done) = done {
                    if let Some((tally, stall)) = live {
                        if op.stamped {
                            stall.end();
                        }
                        tally.end(nanos_since(op.began));
                        self.store.sync_counters(tally);
                    }
                    if op.clear_learner_move
                        && done == DiskDone::Done
                        && let Some(meta_dir) = meta
                    {
                        let _ = remove_learner_move(meta_dir);
                    }
                    if let Some(after) = op.cutting {
                        trace.cuts.push((after, done == DiskDone::Done));
                    }
                    if let Some((first, last)) = op.removing {
                        trace.removes.push((first, last, done == DiskDone::Done));
                    }
                    if let Some(st) = op.sb_state
                        && done == DiskDone::Done
                    {
                        let wrote_area = op.sb_area.is_some();
                        if let Some(area) = op.sb_area.take() {
                            self.last_sb_area = Some(area.clone());
                            trace.sb_area = Some(area);
                        }
                        let generation = self.store.superblock_generation();
                        trace.sb_answered = Some((st, generation, wrote_area));
                    }
                    if done == DiskDone::Failed {
                        trace.failure = self.store.failure();
                    }
                    if !op.early_acked {
                        trace.completed.push(done);
                    }
                    ReplicaDiskStep::Done
                } else {
                    let waiting = op.pending.waiting();
                    let _ = op.is_append;
                    self.active = Some(active);
                    if waiting {
                        ReplicaDiskStep::Waiting
                    } else {
                        ReplicaDiskStep::Progress
                    }
                }
            }
            ActiveDiskOp::AppendGroup(group) => {
                let ReplicaLogStore::Segments {
                    store: seg_store, ..
                } = &mut self.store
                else {
                    trace.failure = Some("append group active on non-segment store".to_string());
                    trace.completed.push(DiskDone::Failed);
                    return ReplicaDiskStep::Done;
                };
                while !seg_store.stopped() {
                    let extra = if self.carry.is_some() {
                        if !group.can_retry_carry {
                            break;
                        }
                        match self.carry.take() {
                            Some(held) => held,
                            None => break,
                        }
                    } else {
                        match pop_append() {
                            Some(next) => next,
                            None => break,
                        }
                    };
                    let Given {
                        op: extra_op,
                        wire_versions: extra_wv,
                        at: extra_at,
                        woke: extra_woke,
                    } = extra;
                    match extra_op {
                        DiskOp::Append { first, frame } => {
                            match seg_store.enqueue_append(first, frame.clone()) {
                                Ok(()) => {
                                    group.carry_retryable = false;
                                    group.can_retry_carry = false;
                                    let taken = Instant::now();
                                    let taken_given = Given {
                                        op: DiskOp::Append { first, frame },
                                        wire_versions: extra_wv,
                                        at: extra_at,
                                        woke: extra_woke,
                                    };
                                    on_extra_taken(&taken_given, taken);
                                    if self.track_oracle {
                                        Self::note_oracle_begin(&taken_given.op, trace);
                                    }
                                    let early_acked = if self.plant_early_ack {
                                        trace.completed.push(DiskDone::Done);
                                        true
                                    } else {
                                        false
                                    };
                                    group.inflight.push_back((first, taken, early_acked));
                                }
                                Err(err) => {
                                    group.carry_retryable = err.kind() == io::ErrorKind::WouldBlock;
                                    group.can_retry_carry = false;
                                    self.carry = Some(Given {
                                        op: DiskOp::Append { first, frame },
                                        wire_versions: extra_wv,
                                        at: extra_at,
                                        woke: extra_woke,
                                    });
                                    break;
                                }
                            }
                        }
                        other => {
                            group.carry_retryable = false;
                            group.can_retry_carry = false;
                            self.carry = Some(Given {
                                op: other,
                                wire_versions: extra_wv,
                                at: extra_at,
                                woke: extra_woke,
                            });
                            break;
                        }
                    }
                }
                let step = seg_store.step_appends();
                self.drain_held(trace);
                if let Some((tally, _)) = live {
                    self.store.sync_counters(tally);
                }
                let mut emitted = false;
                if !step.done.is_empty() {
                    if group.carry_retryable && self.carry.is_some() {
                        group.can_retry_carry = true;
                    }
                    let ended = Instant::now();
                    for (_, done) in step.done {
                        let (_, started, early_acked) =
                            group.inflight.pop_front().unwrap_or((0, ended, false));
                        if let Some((tally, _)) = live {
                            tally.record_append(nanos_between(started, ended));
                        }
                        if done == DiskDone::Failed {
                            trace.failure = self.store.failure();
                        }
                        if !early_acked {
                            trace.completed.push(done);
                            emitted = true;
                        }
                    }
                    if let Some((_, oldest, _)) = group.inflight.front()
                        && let Some((_, stall)) = live
                    {
                        stall.begin(*oldest);
                    }
                }
                if !step.active {
                    if let Some((tally, stall)) = live {
                        stall.end();
                        tally.finish_appends();
                        self.store.sync_counters(tally);
                    }
                    if emitted {
                        ReplicaDiskStep::Done
                    } else {
                        ReplicaDiskStep::Progress
                    }
                } else {
                    self.active = Some(active);
                    if emitted {
                        ReplicaDiskStep::Done
                    } else if step.waiting {
                        ReplicaDiskStep::Waiting
                    } else {
                        ReplicaDiskStep::Progress
                    }
                }
            }
        }
    }

    /// Executes one non-blocking phase against `queue` and `release_hold`,
    /// recording completions and oracle traces in `trace`.
    pub fn step_with_queue(
        &mut self,
        queue: &mut ReplicaDiskQueue,
        release_hold: &crate::shared::ReleaseGate,
        meta: Option<&dyn Dir>,
        trace: &mut ReplicaDiskTrace,
    ) -> ReplicaDiskStep {
        trace.clear();
        if self.active.is_some() {
            return self.step_active_phase(
                release_hold,
                meta,
                || queue.pop_front_append_inner(),
                |_, _| {},
                None,
                trace,
            );
        }
        if self.store.has_deferred_release() && release_hold.try_enter().is_some() {
            let flush_res = self.store.flush_deferred_release();
            self.drain_held(trace);
            trace.deferred_release_flushed = true;
            if let Err(err) = flush_res {
                trace.failure = Some(format!("deferred release failed: {err}"));
            }
            return ReplicaDiskStep::Progress;
        }
        if let Some(given) = self.carry.take().or_else(|| queue.pop_front_inner()) {
            return self.start_given(given, Instant::now(), release_hold, meta, None, trace);
        }
        if queue.take_overflow() {
            trace.failure =
                Some("an operation for the disk found the disk thread's queue full".to_string());
            trace.completed.push(DiskDone::Failed);
            return ReplicaDiskStep::Done;
        }
        if let Some(tidy) = self.store.begin_tidy() {
            self.active = Some(ActiveDiskOp::Tidy(tidy));
            return ReplicaDiskStep::Progress;
        }
        self.poll_spare();
        ReplicaDiskStep::Idle
    }
}

fn is_stamped_disk_op(op: &DiskOp) -> bool {
    matches!(
        op,
        DiskOp::Append { .. }
            | DiskOp::Replace { .. }
            | DiskOp::Truncate { .. }
            | DiskOp::Remove { .. }
            | DiskOp::Superblock(_)
            | DiskOp::SuperblockWithArea(_, _)
            | DiskOp::Release { .. }
    )
}

/// Runs one operation on a replica's store, which the disk thread took at
/// `began`, and counts it and how long it took. Returns when it ended
/// beside its report.
#[cfg(test)]
fn run_from(
    store: &mut ReplicaLogStore,
    tally: &AtomicDiskStats,
    op: DiskOp,
    began: Instant,
    stall: &Stall,
) -> (DiskDone, Instant) {
    tally.begin(matches!(op, DiskOp::Append { .. }));
    let stamped = is_stamped_disk_op(&op);
    if stamped {
        stall.begin(began);
    }
    let done = store.run(op);
    if stamped {
        stall.end();
    }
    let ended = Instant::now();
    tally.end(nanos_between(began, ended));
    store.sync_counters(tally);
    (done, ended)
}

/// The body of a partition's disk thread: runs the operations in the
/// order given, and hands each report to the partition in that order. A
/// transient directory sync error may be retried once (counted in
/// [`DiskStats::retried`]); an unrecovered write or sync failure stops the
/// store, and every operation after it fails (D41).
fn disk_run<A: App>(
    shared: Arc<Shared<A>>,
    inbox: Arc<GroupInbox<A>>,
    partition: PartitionId,
    store: ReplicaLogStore,
    queue: Arc<DiskQueue>,
) {
    if shared.cfg.profile == Profile::Latency {
        zr_io::keep_ring_workers_on(zr_io::thread::unpinned_kept_on());
    }
    let part = &shared.parts[partition as usize];
    disk_loop(
        &shared.release_hold,
        &shared.workers_stop,
        part,
        &inbox,
        store,
        &queue,
    );
}

fn disk_loop<A: App>(
    release_hold: &crate::shared::ReleaseGate,
    workers_stop: &AtomicBool,
    part: &PartShared<A>,
    inbox: &GroupInbox<A>,
    mut store: ReplicaLogStore,
    queue: &DiskQueue,
) {
    let _close_guard = CloseDiskOnDrop(queue);
    let counts = &inbox.counts;
    store.prepare_spare(&counts.disk);
    let mut worker = Some(ReplicaDiskWorker::new(store, None));
    let mut trace = ReplicaDiskTrace::default();
    let meta = queue.meta().map(|d| &**d);
    loop {
        if let Some(active) = worker.as_mut() {
            if !part.is_left()
                && active.has_deferred_release()
                && let Some(_guard) = release_hold.try_enter()
            {
                let flush_began = Instant::now();
                part.stall.begin(flush_began);
                let flush_res = active.store_mut().flush_deferred_release();
                part.stall.end();
                active.store().sync_counters(&counts.disk);
                if let Err(err) = flush_res {
                    inbox.disk_failed(&format!("deferred release failed: {err}"));
                }
            }
            let event = if let Some(pending) = active.carry.take() {
                DiskEvent::Op(pending)
            } else {
                if !queue.has_work_hint() {
                    active.store_mut().poll_spare(&counts.disk);
                }
                queue.next_event_poll(workers_stop, true, active.has_deferred_release())
            };
            match event {
                DiskEvent::Idle => continue,
                DiskEvent::Op(given) => {
                    if part.is_left() {
                        break;
                    }
                    let began = Instant::now();
                    let waited = nanos_between(given.at, began);
                    counts.disk_side.queue.record(waited);
                    if given.woke {
                        counts.disk_side.wake.record(waited);
                    }
                    let _release_guard = if matches!(given.op, DiskOp::Release { .. }) {
                        match release_hold.try_enter() {
                            Some(guard) => {
                                if active.has_deferred_release() {
                                    let flush_began = Instant::now();
                                    part.stall.begin(flush_began);
                                    let flush_res = active.store_mut().flush_deferred_release();
                                    part.stall.end();
                                    active.store().sync_counters(&counts.disk);
                                    if let Err(err) = flush_res {
                                        inbox.disk_failed(&format!(
                                            "deferred release failed: {err}"
                                        ));
                                    }
                                }
                                Some(guard)
                            }
                            None => None,
                        }
                    } else {
                        None
                    };
                    let run_began = if _release_guard.is_some() {
                        Instant::now()
                    } else {
                        began
                    };
                    trace.clear();
                    let _ = active.start_given(
                        given,
                        run_began,
                        release_hold,
                        meta,
                        Some((&counts.disk, &part.stall, workers_stop)),
                        &mut trace,
                    );
                    if let Some(msg) = trace.failure.take() {
                        inbox.disk_failed(&msg);
                    }
                    if !trace.completed.is_empty() {
                        let ended = Instant::now();
                        part.note_resubmits(&mut active.resubmits);
                        if !queue.is_draining() {
                            let mut woke_any = false;
                            for done in trace.completed.drain(..) {
                                inbox.push_disk((done, ended));
                                woke_any = true;
                            }
                            if woke_any && part.wake_noting(|| counts.found_asleep()) {
                                bump(&counts.disk_side.woke, 1);
                            }
                        } else {
                            trace.completed.clear();
                        }
                    }
                    while active.is_busy() {
                        trace.clear();
                        let step = active.step_active_phase(
                            release_hold,
                            meta,
                            || {
                                if part.is_left() {
                                    None
                                } else {
                                    queue.pop_front_append()
                                }
                            },
                            |extra, taken| {
                                let waited = nanos_between(extra.at, taken);
                                counts.disk_side.queue.record(waited);
                                if extra.woke {
                                    counts.disk_side.wake.record(waited);
                                }
                            },
                            Some((&counts.disk, &part.stall)),
                            &mut trace,
                        );
                        if let Some(msg) = trace.failure.take() {
                            inbox.disk_failed(&msg);
                        }
                        if !trace.completed.is_empty() {
                            let ended = Instant::now();
                            if !queue.is_draining() {
                                let mut woke_any = false;
                                for done in trace.completed.drain(..) {
                                    inbox.push_disk((done, ended));
                                    woke_any = true;
                                }
                                if woke_any && part.wake_noting(|| counts.found_asleep()) {
                                    bump(&counts.disk_side.woke, 1);
                                }
                            } else {
                                trace.completed.clear();
                            }
                        }
                        if step == ReplicaDiskStep::Waiting {
                            active.store_mut().wait_io();
                        }
                    }
                    part.stall.end();
                    part.note_resubmits(&mut active.resubmits);
                    if part.is_left() {
                        break;
                    }
                }
                DiskEvent::Overflow => {
                    if part.is_left() {
                        break;
                    }
                    let began = Instant::now();
                    inbox.disk_failed(
                        "an operation for the disk found the disk thread's queue full",
                    );
                    part.note_resubmits(&mut active.resubmits);
                    if !queue.is_draining() {
                        inbox.push_disk((DiskDone::Failed, began));
                        if part.wake_noting(|| counts.found_asleep()) {
                            bump(&counts.disk_side.woke, 1);
                        }
                    }
                }
                DiskEvent::Control(DiskControl::GiveUp { reply }) => {
                    if part.is_left() {
                        break;
                    }
                    worker = None;
                    queue.finish_give_up();
                    let _ = reply.send(());
                }
                DiskEvent::Control(DiskControl::Take {
                    store: extra,
                    reply,
                }) => {
                    let _ = reply.send(Err(extra));
                }
                DiskEvent::Exit => break,
            }
        } else {
            match queue.next_event(workers_stop, false) {
                DiskEvent::Control(DiskControl::Take {
                    store: mut incoming,
                    reply,
                }) => {
                    if part.is_left() {
                        let _ = reply.send(Err(incoming));
                        break;
                    }
                    incoming.prepare_spare(&counts.disk);
                    worker = Some(ReplicaDiskWorker::new(*incoming, None));
                    queue.finish_take();
                    let _ = reply.send(Ok(()));
                }
                DiskEvent::Control(DiskControl::GiveUp { reply }) => {
                    queue.finish_give_up();
                    let _ = reply.send(());
                }
                DiskEvent::Exit => break,
                DiskEvent::Op(_) | DiskEvent::Overflow | DiskEvent::Idle => {}
            }
        }
    }
}

/// A reader of the committed log: one of `open`'s, behind `point`.
fn committed_reader(open: &OpenReader, point: &ReadPoint) -> Result<Box<dyn LogReader>, LogError> {
    Ok(Box::new(Bounded::new(open()?, point.clone())))
}

/// Takes what arrives over the links and hands it to its partition (or to the
/// bounded peer blob inbox, placement gossip, or peer view exchange).
struct GroupInbound<A: App> {
    shared: Arc<Shared<A>>,
    cluster_id: u64,
    me: u16,
    /// How this replica places keys.
    told: KeyPlacement,
    /// Bounded peer blob inbox when this node replicates blobs over links.
    blobs: Option<Arc<GroupBlobs>>,
    /// Node-wide placement gossip service receiving tags `20..=22`.
    gossip: Arc<GroupGossip>,
    /// Peer-to-peer view rebuild exchange handling internal tags `96` and `97`.
    view_exchange: Arc<PeerViewExchange>,
    /// Maximum view transfer payload bytes enforced by requester replies.
    view_transfer_max_bytes: usize,
    /// Non-blocking durable-epoch query exchange handling tags `98` and `99`.
    epoch_exchange: Arc<DurableEpochExchange>,
    /// Published per-partition membership snapshots read without disk I/O.
    published_node: Arc<PublishedNode>,
    /// Optional background per-partition archive worker handle.
    archive_worker: Option<Arc<ArchiveWorkerHandle>>,
    /// Weak reference back to the peer links used only on the cold path when
    /// answering lower-epoch peer messages for a slot that booted retired
    /// (without spawning a partition thread), or replying to gossip frames.
    /// Weak avoids a reference cycle.
    links: Weak<dyn PeerLinks>,
}

/// How many of the peers refused for placing keys otherwise a runtime
/// lists, the latest.
const PEERS_REFUSED_KEPT: usize = 16;

impl<A: App> GroupInbound<A> {
    fn push_inbound(&self, version: u16, bytes: Bytes) -> Option<u32> {
        if let Some(&first_tag) = bytes.first() {
            if first_tag == VIEW_REQ_TAG {
                if self.view_exchange.enqueue_request(bytes.clone()).is_err()
                    && let Some(links) = self.links.upgrade()
                {
                    PeerViewExchange::send_busy_reply(&bytes, self.cluster_id, self.me, &*links);
                }
                return None;
            }
            if first_tag == VIEW_REP_TAG {
                self.view_exchange.handle_reply(
                    &bytes,
                    self.cluster_id,
                    self.view_transfer_max_bytes,
                );
                return None;
            }
            if first_tag == DURABLE_EPOCH_REQ_TAG {
                if let Some(links) = self.links.upgrade() {
                    DurableEpochExchange::handle_request(
                        &bytes,
                        self.cluster_id,
                        self.me,
                        &self.published_node,
                        &*links,
                    );
                }
                return None;
            }
            if first_tag == DURABLE_EPOCH_REP_TAG {
                self.epoch_exchange.handle_reply(&bytes, self.cluster_id);
                return None;
            }
        }
        if BlobMessage::is_blob(&bytes)
            && bytes.first().is_some_and(|&tag| tag <= blob::LAST_BLOB_TAG)
            && let Some(group_blobs) = self.blobs.as_ref()
        {
            match BlobMessage::decode(&bytes) {
                Ok(message) => {
                    if message.cluster_id == self.cluster_id {
                        self.gossip
                            .note_peer_heard(message.from, self.shared.clock.now());
                        let _ = group_blobs.push_peer(message, bytes.len());
                    }
                }
                Err(error) => {
                    self.shared.peer_drops.dropped(version, &bytes, error);
                }
            }
            return None;
        }
        // A message that cannot be read at the version of its link is
        // dropped, counted and kept for the health: one of a tag this node
        // does not know is what a newer node added, which this one does
        // without. One for another group or a partition this node does not
        // have is dropped as noise.
        let message = match Message::decode_at(version, &bytes) {
            Ok(message) => message,
            Err(error) => {
                self.shared.peer_drops.dropped(version, &bytes, error);
                return None;
            }
        };
        if message.cluster_id != self.cluster_id {
            return None;
        }
        let now = self.shared.clock.now();
        self.gossip.note_peer_heard(message.from, now);
        if matches!(
            message.body,
            Body::GossipPush { .. } | Body::GossipDigest { .. } | Body::GossipDiff { .. }
        ) {
            if let Some(links) = self.links.upgrade() {
                let adopted = self.gossip.handle_inbound(&message, now, &*links);
                for p in adopted {
                    if let Some(part) = self.shared.parts.get(p as usize)
                        && let Some(inbox) = part.group.get()
                    {
                        let _ = part.wake_noting(|| inbox.counts.found_asleep());
                    }
                }
            }
            return None;
        }
        if matches!(
            message.body,
            Body::ArchiveSegRequest { .. } | Body::ArchiveSegReply { .. }
        ) {
            if let Some(ref aw) = self.archive_worker {
                aw.push_peer(message.partition, message);
            }
            return None;
        }
        let partition = message.partition;
        let part = self.shared.parts.get(partition as usize)?;
        if let Some(inbox) = part.group.get() {
            return inbox
                .push_peer(version, message, bytes.len())
                .then_some(partition);
        }
        // Cold path: no partition thread has ever been started in this slot.
        // If it holds a retired record from boot (or prior retirement before
        // first start), answer lower-epoch messages statelessly.
        if let Some(ctrl) = self
            .shared
            .parts
            .first()
            .and_then(|p| p.group_control.get())
            && let Some(area) = ctrl.boot_retired(partition)
            && let Some(links) = self.links.upgrade()
        {
            send_retired_notice(&*links, self.cluster_id, partition, &area, &message);
        }
        None
    }
}

impl<A: App> Inbound for GroupInbound<A> {
    fn placement(&self) -> KeyPlacement {
        self.told
    }

    fn peer_refused(&self, why: String) {
        let mut listed = lock(&self.shared.peers_refused);
        if listed.contains(&why) {
            return;
        }
        if listed.len() == PEERS_REFUSED_KEPT {
            listed.remove(0);
        }
        listed.push(why);
    }

    fn deliver(&self, version: u16, bytes: Bytes) {
        let Some(partition) = self.push_inbound(version, bytes) else {
            return;
        };
        let Some(part) = self.shared.parts.get(partition as usize) else {
            return;
        };
        let Some(inbox) = part.group.get() else {
            return;
        };
        // Whichever thread reads from a peer runs this, and there is one
        // for each peer: what they count together is added as one step, and
        // only once a thread was found asleep, where an unpark follows.
        if part.wake_noting(|| inbox.counts.found_asleep()) {
            let woke = &inbox.counts.wakers.readers_woke;
            woke.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn deliver_deferred(&self, version: u16, bytes: Bytes) -> Option<u32> {
        self.push_inbound(version, bytes)
    }

    fn wake_batch(&self, targets: &[u32]) {
        if targets.is_empty() {
            return;
        }
        // Pairs with the fence in `GroupPart::serve` before parking: one
        // `SeqCst` fence covers every message pushed during this socket read.
        fence(Ordering::SeqCst);
        for &partition in targets {
            let Some(part) = self.shared.parts.get(partition as usize) else {
                continue;
            };
            let Some(inbox) = part.group.get() else {
                continue;
            };
            if part.wake_if_sleeping_noting(|| inbox.counts.found_asleep()) {
                inbox
                    .counts
                    .wakers
                    .readers_woke
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn panic_text(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "no message".to_string()
    }
}

/// Active resident mounted on a group partition thread.
struct MountedResident {
    resident: Box<dyn Resident>,
    done: Arc<DoneSignal>,
}

/// Resident lifecycle driver shared between an active [`GroupPart`] and an
/// empty-slot [`PartShell`] on the same partition thread.
struct ResidentHost {
    mounted: Option<MountedResident>,
}

impl ResidentHost {
    const fn new() -> ResidentHost {
        ResidentHost { mounted: None }
    }

    fn is_mounted(&self) -> bool {
        self.mounted.is_some()
    }

    /// Services a pending resident install or close request from the slot.
    /// Returns `true` when a resident was mounted or a close command ran.
    fn sync_slot<A: App>(
        &mut self,
        shared: &Arc<Shared<A>>,
        id: PartitionId,
        stopped: bool,
    ) -> bool {
        let me = &shared.parts[id as usize];
        let (pending, close) = me.resident.take_commands();
        let mut changed = false;
        if let Some(mut pending) = pending {
            if stopped {
                guarded(|| pending.resident.close(ResidentClose::Immediate));
                guarded(|| drop(pending.resident));
                me.resident
                    .finish_active(&pending.done, ResidentExit::EngineStopped);
                return false;
            }
            if shared.shutdown.load(Ordering::SeqCst) {
                guarded(|| pending.resident.close(ResidentClose::Immediate));
                guarded(|| drop(pending.resident));
                me.resident
                    .finish_active(&pending.done, ResidentExit::RuntimeShutdown);
                return false;
            }
            let resident = pending.resident;
            let done = pending.done;
            match catch_unwind(AssertUnwindSafe(|| resident.waker())) {
                Ok(waker) => {
                    me.set_resident_waker(Some(waker));
                    self.mounted = Some(MountedResident { resident, done });
                    changed = true;
                }
                Err(payload) => {
                    let why = panic_text(&*payload);
                    guarded(|| drop(resident));
                    me.resident
                        .finish_active(&done, ResidentExit::Panicked(why));
                    return false;
                }
            }
        }
        if let Some(how) = close
            && self.mounted.is_some()
        {
            changed = true;
            let res = catch_unwind(AssertUnwindSafe(|| {
                if let Some(mounted) = self.mounted.as_mut() {
                    mounted.resident.close(how);
                    mounted.resident.is_done()
                } else {
                    false
                }
            }));
            match res {
                Ok(true) => self.detach(shared, id, ResidentExit::Closed),
                Ok(false) => {}
                Err(payload) => {
                    self.detach(shared, id, ResidentExit::Panicked(panic_text(&*payload)));
                }
            }
        }
        changed
    }

    fn take_in<A: App>(
        &mut self,
        shared: &Arc<Shared<A>>,
        id: PartitionId,
        mode: PollMode,
    ) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Some(mounted) = self.mounted.as_mut() {
                let worked = mounted.resident.take_in(mode);
                let done = mounted.resident.is_done();
                (worked, done)
            } else {
                (false, false)
            }
        }));
        match res {
            Ok((worked, done)) => {
                if done {
                    self.detach(shared, id, ResidentExit::Closed);
                }
                worked
            }
            Err(payload) => {
                self.detach(shared, id, ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    fn hand_out<A: App>(&mut self, shared: &Arc<Shared<A>>, id: PartitionId) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Some(mounted) = self.mounted.as_mut() {
                let worked = mounted.resident.hand_out();
                let done = mounted.resident.is_done();
                (worked, done)
            } else {
                (false, false)
            }
        }));
        match res {
            Ok((worked, done)) => {
                if done {
                    self.detach(shared, id, ResidentExit::Closed);
                }
                worked
            }
            Err(payload) => {
                self.detach(shared, id, ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    fn has_pending_work<A: App>(&mut self, shared: &Arc<Shared<A>>, id: PartitionId) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            self.mounted
                .as_ref()
                .is_some_and(|mounted| mounted.resident.has_pending_work())
        }));
        match res {
            Ok(pending) => pending,
            Err(payload) => {
                self.detach(shared, id, ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    fn next_deadline<A: App>(
        &mut self,
        shared: &Arc<Shared<A>>,
        id: PartitionId,
    ) -> Option<Option<Instant>> {
        let res = catch_unwind(AssertUnwindSafe(|| {
            self.mounted
                .as_ref()
                .map(|mounted| mounted.resident.next_deadline())
        }));
        match res {
            Ok(deadline) => deadline,
            Err(payload) => {
                self.detach(shared, id, ResidentExit::Panicked(panic_text(&*payload)));
                None
            }
        }
    }

    fn prepare_sleep<A: App>(&mut self, shared: &Arc<Shared<A>>, id: PartitionId) -> Option<bool> {
        let res = catch_unwind(AssertUnwindSafe(|| {
            self.mounted
                .as_mut()
                .is_some_and(|mounted| mounted.resident.sleep())
        }));
        match res {
            Ok(clear) => Some(clear),
            Err(payload) => {
                self.detach(shared, id, ResidentExit::Panicked(panic_text(&*payload)));
                None
            }
        }
    }

    fn wait<A: App>(
        &mut self,
        shared: &Arc<Shared<A>>,
        id: PartitionId,
        timeout: Duration,
    ) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Some(mounted) = self.mounted.as_mut() {
                mounted.resident.wait(timeout);
            }
        }));
        match res {
            Ok(()) => true,
            Err(payload) => {
                self.detach(shared, id, ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    fn awake<A: App>(&mut self, shared: &Arc<Shared<A>>, id: PartitionId) -> bool {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if let Some(mounted) = self.mounted.as_mut() {
                mounted.resident.awake();
            }
        }));
        match res {
            Ok(()) => true,
            Err(payload) => {
                self.detach(shared, id, ResidentExit::Panicked(panic_text(&*payload)));
                false
            }
        }
    }

    /// Detaches and drops the mounted resident, clearing the slot's waker
    /// strictly before the resident's poller can drop.
    fn detach<A: App>(&mut self, shared: &Arc<Shared<A>>, id: PartitionId, exit: ResidentExit) {
        let Some(mut mounted) = self.mounted.take() else {
            return;
        };
        let me = &shared.parts[id as usize];
        me.set_resident_waker(None);
        if matches!(
            exit,
            ResidentExit::EngineStopped | ResidentExit::RuntimeShutdown
        ) {
            guarded(|| mounted.resident.close(ResidentClose::Immediate));
        }
        guarded(|| drop(mounted.resident));
        me.resident.finish_active(&mounted.done, exit);
    }

    /// Detaches any mounted resident and permanently closes this partition's
    /// resident slot, dropping any unmounted pending resident outside the lock.
    fn close_slot<A: App>(&mut self, shared: &Arc<Shared<A>>, id: PartitionId, exit: ResidentExit) {
        self.detach(shared, id, exit.clone());
        let me = &shared.parts[id as usize];
        if let Some(mut pending) = me.resident.mark_closed() {
            guarded(|| pending.resident.close(ResidentClose::Immediate));
            guarded(|| drop(pending.resident));
            pending.done.complete(exit);
        }
    }
}

/// FIFO disk queue sink driven by the shipped group member loop.
#[doc(hidden)]
pub trait MemberDiskSink {
    /// Queues one [`DiskOp`] for asynchronous execution. Returns `Some(woke)`
    /// when accepted (preserving FIFO pairing with the matching [`DiskDone`])
    /// or `None` when the queue refused the operation (for example after
    /// overflow or shutdown).
    fn give(&mut self, op: DiskOp) -> Option<bool>;

    /// Queues one [`DiskOp`] alongside optional staged `ZRWV` wire versions to
    /// persist on a superblock write.
    #[inline]
    fn give_with_wire_versions(
        &mut self,
        op: DiskOp,
        wire_versions: Option<SuperblockWireVersions>,
    ) -> Option<bool> {
        let _ = wire_versions;
        self.give(op)
    }
}

/// Side-effect callbacks invoked in exact shipped protocol order by
/// [`MemberDriver`] and the live partition thread.
#[doc(hidden)]
pub trait MemberStepSink {
    /// Whether this sink consumes blob replication role and wholeness updates.
    #[inline]
    fn wants_blob_sync(&self) -> bool {
        false
    }

    /// Called when an inbound `PrepareOk` carries a non-empty [`StorePosition`].
    #[inline]
    fn on_peer_store(&mut self, _from: u16, _store: &StorePosition) {}

    /// Optional local [`StorePosition`] stamped into outgoing v2+ `PrepareOk`s.
    #[inline]
    fn local_store_position(&self) -> Option<StorePosition> {
        None
    }

    /// Called when an outbound [`Message`] failed to encode at its link version.
    #[inline]
    fn on_encode_failed(&mut self) {}

    /// Called after [`MemberDiskSink::give`] accepts an operation.
    #[inline]
    fn on_disk_given(&mut self, _woke: bool) {}

    /// Called after a batch of outbound sends finishes (`sent`, `unsent`).
    #[inline]
    fn on_sends_flushed(&mut self, _sent: u64, _unsent: u64) {}

    /// Optional monotonic clock sample in microseconds used to enforce
    /// [`EngineConfig::timer_budget`] on a replicated primary.
    #[inline]
    fn timer_clock_us(&self) -> Option<u64> {
        None
    }

    /// Called on `Output::Installed { lsn }`.
    #[inline]
    fn on_installed(&mut self, _lsn: Lsn) {}

    /// Called on `Output::Committed { lsn }`.
    #[inline]
    fn on_committed(&mut self, _lsn: Lsn, _is_primary: bool) {}

    /// Called on `Output::Role { epoch, view, role }`.
    #[inline]
    fn on_role(&mut self, _epoch: u32, _view: u64, _role: Role) {}

    /// Called on `Output::Members` after decoding the committed [`GroupRecord`].
    #[inline]
    fn on_members(
        &mut self,
        _role: MemberRole,
        _stint: u64,
        _view: u64,
        _record: GroupRecord,
        _record_bytes: Bytes,
    ) {
    }

    /// Called on `Output::Proposed` after decoding the optional proposed list.
    #[inline]
    fn on_proposed(&mut self, _epoch: u32, _proposed: Option<Members>) {}

    /// Called when the replica emits `Output::Retired`.
    #[inline]
    fn on_retired(&mut self, _area: GroupArea) {}

    /// Called when `(role, fence_view, loading_open_entry)` changes for blob replication.
    #[inline]
    fn on_blob_role(&mut self, _role: Role, _fence_view: u64, _loading_open_entry: bool) {}

    /// Called when [`Replica::blob_whole_question`] changes for blob replication.
    #[inline]
    fn on_blob_whole_question(&mut self, _question: Option<BlobWholeQuestion>) {}

    /// Called when [`Member::after`] appends a batch of [`Records`] to [`Replica`].
    #[inline]
    fn on_written(&mut self, _first: Lsn, _records: &Records) {}

    /// Called when [`Replica::replay_low_water`] changes.
    #[inline]
    fn on_replay_low_water(&mut self, _lsn: Lsn) {}

    /// Local standby applied/installed/snapshot position for `want_core_wait`.
    #[inline]
    fn local_standby_pos(&self) -> Lsn {
        Lsn::ZERO
    }

    /// Whether the follower is currently duplicating or ready to answer a
    /// standby copy request at `at`.
    #[inline]
    fn is_copying_ready(&self, _at: Lsn) -> bool {
        false
    }

    /// Requests a standby copy at `at`.
    #[inline]
    fn on_ask_core(&mut self, _at: Lsn) {}

    /// Cancels any outstanding standby copy request.
    #[inline]
    fn on_cancel_ask_core(&mut self) {}

    /// Called when the partition has no active primary engine.
    #[inline]
    fn on_engine_left(&mut self) {}

    /// This node's advertised listener addresses for `ActiveMembers`.
    #[inline]
    fn own_addresses(&self) -> Vec<MemberAddress> {
        Vec::new()
    }

    /// Active durable learner move metadata when this replica is a learner.
    #[inline]
    fn learner_move(&self) -> Option<LearnerMoveInfo> {
        None
    }

    /// Called when a [`SnapshotNote`] ran or `unnoted_base` changed.
    #[inline]
    fn on_time_note(&mut self, _note: GroupTimeNote) {}

    /// Called with the combined replica/engine [`ReadOnlyFence`].
    #[inline]
    fn on_read_only_fence(&mut self, _fence: ReadOnlyFence) {}

    /// Called with the replica's current batch count.
    #[inline]
    fn on_log_batches(&mut self, _count: u64) {}

    /// Called when committed incarnation boundaries change.
    #[inline]
    fn on_boundaries(&mut self, _boundaries: Vec<(u32, Lsn, u64)>) {}

    /// Called with newly recorded incarnation changes.
    #[inline]
    fn on_incarnation_changes(&mut self, _changes: &[IncarnationChange]) {}

    /// Called when primary leadership state transitions.
    #[inline]
    fn on_leads(&mut self, _is_primary: bool) {}

    /// Called with published `(commit, readable, held, without_primary_since_ns)`.
    #[inline]
    fn on_positions(
        &mut self,
        _commit: u64,
        _readable: u64,
        _held: u64,
        _without_primary_since_ns: Option<Nanos>,
    ) {
    }

    /// Called when structural membership snapshot metadata updates.
    #[inline]
    fn on_active_members(&mut self, _active: ActiveMembers) {}

    /// Called with periodic or structural [`GroupPartitionMetrics`].
    #[inline]
    fn on_metrics(&mut self, _metrics: GroupPartitionMetrics) {}

    /// Called when replicated-memory statistics change.
    #[inline]
    fn on_memory_stats(&mut self, _stats: MemoryStats) {}
}

/// Summary of state changes observed during one [`DriverState::after`] pass.
#[derive(Copy, Clone, Default)]
struct AfterSummary {
    publish_force: bool,
    gossip_dirty: bool,
    archive_meta_dirty: bool,
    placement_read_ready: Option<u64>,
    placement_read_failed: Option<u64>,
}

type SendQueue = Vec<(u16, u16, Bytes)>;
type SendBatch = Vec<(u16, Bytes)>;

/// Result of [`DriverState::promote_copied`].
enum PromoteOutcome {
    Promoted {
        disk_version: Option<Arc<zr_state::DiskVersion>>,
    },
    KeptExisting {
        disk_version: Option<Arc<zr_state::DiskVersion>>,
    },
    Retry,
    Ignored,
    Failed(String),
}

/// Core shipped member driver state shared directly by [`GroupPart`] (in the
/// live runtime) and [`MemberDriver`] (in the deterministic simulator).
struct DriverState {
    /// Encoded outbound peer messages accumulated within one `after()` call so
    /// multiple messages to the same peer issue one gathered direct write.
    send_queue: SendQueue,
    /// Reusable per-peer slice passed to [`PeerLinks::send_batch`].
    send_batch: SendBatch,
    /// Set during [`Self::after`] when the replica emits `Output::Retired`.
    retired_out: Option<GroupArea>,
    /// Epoch of the superblock pair last written and synced on disk.
    durable_epoch: Option<u32>,
    /// FIFO mirror of `DiskOp`s given to the disk sink: `Some(epoch)` for
    /// `DiskOp::SuperblockWithArea`, `None` for all other disk ops.
    pending_disk_areas: VecDeque<Option<u32>>,
    /// Last negotiated peer protocol version reported to
    /// [`Replica::set_peer_version`] as `(node, version)` pairs for up to
    /// `MAX_REPLICAS` active members, keyed by arbitrary `u16` node ID.
    last_peer_versions: [(u16, u16); MAX_REPLICAS as usize],
    /// Last `(role, fence_view, loading_open_entry)` pushed to blob replication.
    last_blob_role: Option<(Role, u64, bool)>,
    /// Last `(epoch, view, nonce, missing_len)` blob-wholeness question pushed
    /// to blob replication.
    last_blob_whole_q: Option<(u32, u64, u64, usize)>,
    /// Rolling EWMA of encoded WAL record bytes per command on this partition.
    avg_log_record_bytes: u64,
    /// Last aggregated [`Replica::replay_low_water`] published by this driver.
    last_replay_low_water: Lsn,
    /// Where the follower was last asked for a copy of the standby.
    asked: Option<Lsn>,
    /// Monotonic deadline when an engine that could not be built is retried.
    retry_at: Option<Nanos>,
    /// `(last_progress_at, last_standby_pos)` while waiting for a standby copy.
    want_core_wait: Option<(Nanos, Lsn)>,
    /// Number of [`Replica::note_time`] calls delivered.
    note_calls: u64,
    /// Last `unnoted_base` counter value published.
    last_unnoted: u64,
    /// Compact signature of the last structural membership snapshot published.
    last_pub_sig: Option<PubSig>,
    /// Monotonic time of the last periodic progress snapshot publication.
    last_pub_tick: Nanos,
    /// Last replicated-memory snapshot published.
    published_memory: MemoryStats,
    /// Number of entries in `Replica::incarnation_changes()` already published.
    logged_incarnations: usize,
    /// Last committed incarnation boundary list published.
    last_committed_boundaries: Vec<(u32, Lsn, u64)>,
    /// Last published primary-leadership boolean.
    last_leads: bool,
    /// Whether an active primary engine was last observed mounted.
    had_engine: bool,
}

impl DriverState {
    fn new(
        durable_epoch: Option<u32>,
        started: Nanos,
        last_committed_boundaries: Vec<(u32, Lsn, u64)>,
        send_queue: SendQueue,
        send_batch: SendBatch,
    ) -> Self {
        Self {
            send_queue,
            send_batch,
            retired_out: None,
            durable_epoch,
            pending_disk_areas: VecDeque::new(),
            last_peer_versions: [(NO_NODE, 0); MAX_REPLICAS as usize],
            last_blob_role: None,
            last_blob_whole_q: None,
            avg_log_record_bytes: 0,
            last_replay_low_water: Lsn::ZERO,
            asked: None,
            retry_at: None,
            want_core_wait: None,
            note_calls: 0,
            last_unnoted: 0,
            last_pub_sig: None,
            last_pub_tick: started,
            published_memory: MemoryStats::default(),
            logged_incarnations: 0,
            last_committed_boundaries,
            last_leads: false,
            had_engine: false,
        }
    }

    /// Pairs the oldest queued [`DiskOp`] completion with its recorded
    /// superblock group-area epoch, calls [`Replica::disk_done`], syncs peer
    /// versions/caps, and updates `links.set_local_wire_caps` if the active
    /// wire version changed.
    fn handle_disk_done<L: PeerLinks + ?Sized>(
        &mut self,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        now: Nanos,
        done: DiskDone,
        links: &L,
    ) {
        let prev_active_wv = replica.active_wire_ver();
        self.note_disk_done(&done);
        replica.disk_done(now, done, out);
        self.sync_peer_versions_and_caps(replica, links, out);
        if replica.active_wire_ver() != prev_active_wv {
            links.set_local_wire_caps(Some(replica.wire_caps()));
        }
    }

    /// Delivers an optional durable [`SnapshotNote`] to `replica`, restores its
    /// read-only fence, publishes the combined fence, and emits a
    /// [`GroupTimeNote`] when a note ran or `unnoted_base` moved.
    fn apply_notes<S: MemberStepSink>(
        &mut self,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        note: Option<SnapshotNote>,
        engine_fence: Option<ReadOnlyFenceStats>,
        sink: &mut S,
    ) {
        let mut changed = false;
        if let Some(note) = note {
            replica.snapshot_saved(note.lsn);
            replica.note_time(note.lsn, note.time, &note.incarnations);
            replica.restore_read_only_fence(note.read_only_fence.0, note.read_only_fence.1, out);
            self.publish_fence(replica, engine_fence, sink);
            self.note_calls += 1;
            changed = true;
        }
        let unnoted = replica.counters().unnoted_base;
        if changed || unnoted != self.last_unnoted {
            self.last_unnoted = unnoted;
            sink.on_time_note(GroupTimeNote {
                noted: replica.noted_time(),
                base_incarnation: replica.base_incarnation(),
                unnoted_base: unnoted,
                calls: self.note_calls,
            });
        }
    }

    /// Publishes the combined replica + optional engine [`ReadOnlyFence`].
    fn publish_fence<S: MemberStepSink>(
        &self,
        replica: &Replica,
        engine_fence: Option<ReadOnlyFenceStats>,
        sink: &mut S,
    ) {
        let rep = replica.read_only_fence();
        let mut stats = rep.stats();
        if let Some(es) = engine_fence {
            stats = ReadOnlyFenceStats {
                blocked_client_commands: stats
                    .blocked_client_commands
                    .saturating_add(es.blocked_client_commands),
                blocked_namespace_mutations: stats
                    .blocked_namespace_mutations
                    .saturating_add(es.blocked_namespace_mutations),
                blocked_timer_commits: stats
                    .blocked_timer_commits
                    .saturating_add(es.blocked_timer_commits),
            };
        }
        let combined = ReadOnlyFence::from_parts(rep.current_epoch(), rep.is_fenced(), stats);
        sink.on_read_only_fence(combined);
    }

    /// Publishes newly committed incarnation boundaries when they change.
    fn sync_boundaries<S: MemberStepSink>(&mut self, replica: &Replica, sink: &mut S) {
        if replica.incarnation() > 0 || !self.last_committed_boundaries.is_empty() {
            let mut changed = false;
            for entry in replica.committed_boundaries() {
                match self
                    .last_committed_boundaries
                    .iter_mut()
                    .find(|(j, _, _)| *j == entry.0)
                {
                    Some(existing) if *existing == entry => {}
                    Some(existing) => {
                        *existing = entry;
                        changed = true;
                    }
                    None => {
                        self.last_committed_boundaries.push(entry);
                        changed = true;
                    }
                }
            }
            if changed {
                self.last_committed_boundaries.sort_by_key(|&(j, _, _)| j);
                sink.on_boundaries(self.last_committed_boundaries.clone());
            }
        }
    }

    /// Publishes newly recorded [`Replica::incarnation_changes`].
    fn sync_incarnations<S: MemberStepSink>(&mut self, replica: &Replica, sink: &mut S) {
        let list = replica.incarnation_changes();
        if list.len() <= self.logged_incarnations {
            return;
        }
        sink.on_incarnation_changes(&list[self.logged_incarnations..]);
        self.logged_incarnations = list.len();
    }

    fn build_active_members<S: MemberStepSink>(
        &self,
        replica: &Replica,
        sink: &S,
    ) -> ActiveMembers {
        let info = replica.members();
        let leader = replica.leader();
        let leader_admin = leader.and_then(|node| {
            info.record
                .members
                .address_of(node, AddressUse::Admin)
                .map(str::to_string)
        });
        let learner_move = if info.role == MemberRole::Learner {
            sink.learner_move()
        } else {
            None
        };
        ActiveMembers {
            info,
            durable_epoch: self.durable_epoch,
            consensus_role: replica.role(),
            view: replica.view(),
            leader,
            leader_admin,
            learner_move,
            commit: replica.commit().0,
            readable: replica.readable().0,
            held: replica.held().0,
            addresses: sink.own_addresses(),
            views_live: true,
            skipped_views: Vec::new(),
            sinks_live: true,
        }
    }

    /// Publishes positions, structural [`ActiveMembers`], and periodic
    /// [`GroupPartitionMetrics`].
    fn publish_members<S: MemberStepSink>(
        &mut self,
        replica: &Replica,
        now: Nanos,
        tick_every: Nanos,
        force: bool,
        sink: &mut S,
    ) {
        let commit = replica.commit().0;
        let readable = replica.readable().0;
        let held = replica.held().0;
        sink.on_positions(commit, readable, held, replica.without_primary_since());
        let metrics_tick = now.saturating_sub(self.last_pub_tick) >= tick_every.max(MIN_TICK);
        let learner_move_present = sink.learner_move().is_some();
        let info_preview = if force {
            Some(self.build_active_members(replica, sink))
        } else {
            let has_active_change = self
                .last_pub_sig
                .is_some_and(|s| s.has_pending || s.has_open_entry);
            let tick_due = has_active_change && metrics_tick;
            let quick_changed = self.last_pub_sig.is_none_or(|prev| {
                prev.epoch != replica.epoch()
                    || prev.durable_epoch != self.durable_epoch
                    || prev.durable_log_view != replica.durable_log_view()
                    || prev.settling != (replica.is_crossing() || replica.is_loading_open_entry())
                    || prev.stint != replica.stint()
                    || prev.member_role != replica.member_role()
                    || prev.consensus_role != replica.role()
                    || prev.view != replica.view()
                    || prev.leader != replica.leader()
                    || prev.has_learner_move != learner_move_present
            });
            if quick_changed || tick_due {
                Some(self.build_active_members(replica, sink))
            } else {
                None
            }
        };
        let update_metrics = info_preview.is_some() || metrics_tick;
        if let Some(active) = info_preview {
            let sig = PubSig {
                epoch: active.info.record.epoch,
                durable_epoch: active.durable_epoch,
                durable_log_view: active.info.durable_log_view,
                settling: active.info.settling,
                stint: active.info.stint,
                member_role: active.info.role,
                consensus_role: active.consensus_role,
                view: active.view,
                leader: active.leader,
                has_pending: active.info.pending.is_some(),
                pending_handed_out: active.info.pending.as_ref().is_some_and(|p| p.handed_out),
                pending_holding: active.info.pending.as_ref().is_some_and(|p| p.holding),
                has_open_entry: active.info.open_entry.is_some(),
                has_learner_move: active.learner_move.is_some(),
                wait_reason: active.info.wait_reason,
            };
            self.last_pub_sig = Some(sig);
            self.last_pub_tick = now;
            sink.on_active_members(active);
        }
        if update_metrics {
            self.last_pub_tick = now;
            let role = match replica.role() {
                Role::Primary => "primary",
                Role::Backup => "backup",
                Role::ViewChange => "view_change",
                Role::Recovering => "recovering",
                Role::Stopped => "stopped",
            };
            let replica_lag_records = if replica.role() == Role::Primary {
                0
            } else {
                replica.primary_commit_hint().0.saturating_sub(held)
            };
            let mut raw_acks = Vec::new();
            replica.member_acks(&mut raw_acks);
            let member_acks = raw_acks.into_iter().map(|(n, l)| (n, l.0)).collect();
            sink.on_metrics(GroupPartitionMetrics {
                partition: replica.partition(),
                role,
                view: replica.view(),
                commit_lsn: commit,
                held_lsn: held,
                replica_lag_records,
                member_acks,
            });
        }
    }

    /// Publishes replicated-memory statistics when memory acknowledgements are
    /// configured, exposed, in a nonzero incarnation, or explicitly forced.
    fn publish_memory<S: MemberStepSink>(
        &mut self,
        replica: &mut Replica,
        now: Nanos,
        force: bool,
        sink: &mut S,
    ) {
        if !force
            && !replica.config().memory_acks.is_on()
            && !replica.exposed()
            && replica.incarnation() == 0
        {
            return;
        }
        let stats = replica.memory_stats(now);
        if stats != self.published_memory {
            self.published_memory = stats;
            sink.on_memory_stats(stats);
        }
    }

    /// Updates `want_core_wait` and requests or cancels standby copies.
    fn sync_want_core<A: App, T: Clone + Eq + Hash, H: Hooks<A>, S: MemberStepSink>(
        &mut self,
        replica: &Replica,
        member: &Member<A, T, H>,
        now: Nanos,
        sink: &mut S,
    ) {
        if let Some(at) = member.wants_core(replica) {
            let pos = sink.local_standby_pos();
            match self.want_core_wait {
                Some((_, prev_pos)) if pos > prev_pos => {
                    self.want_core_wait = Some((now, pos));
                }
                None => {
                    self.want_core_wait = Some((now, pos));
                }
                Some(_) => {}
            }
            if self.asked != Some(at) && self.retry_at.is_none() {
                self.asked = Some(at);
                sink.on_ask_core(at);
            }
        } else if self.want_core_wait.is_some() || self.asked.is_some() || self.retry_at.is_some() {
            self.want_core_wait = None;
            self.asked = None;
            self.retry_at = None;
            sink.on_cancel_ask_core();
        }
    }

    fn take_due_retry(&mut self, now: Nanos) -> bool {
        if self.retry_at.is_some_and(|at| now >= at) {
            self.retry_at = None;
            true
        } else {
            false
        }
    }

    fn step_want_core_wait<A: App, T: Clone + Eq + Hash, H: Hooks<A>, S: MemberStepSink>(
        &mut self,
        replica: &mut Replica,
        member: &Member<A, T, H>,
        out: &mut Vec<Output>,
        now: Nanos,
        sink: &S,
    ) -> bool {
        if let Some((since, prev_pos)) = self.want_core_wait {
            let pos = sink.local_standby_pos();
            let copying_ready = self
                .retry_at
                .is_none()
                .then(|| member.wants_core(replica))
                .flatten()
                .is_some_and(|at| sink.is_copying_ready(at));
            if pos > prev_pos || copying_ready {
                self.want_core_wait = Some((now, pos));
            } else if now.saturating_sub(since) >= replica.config().transfer_timeout_in_force()
                && replica.give_up_leadership(now, out)
            {
                return true;
            }
        }
        false
    }

    fn step_timers_and_waits<A: App, T: Clone + Eq + Hash, H: Hooks<A>, S: MemberStepSink>(
        &mut self,
        replica: &mut Replica,
        member: &Member<A, T, H>,
        out: &mut Vec<Output>,
        now: Nanos,
        sink: &S,
    ) -> (bool, bool) {
        let retry_fired = self.take_due_retry(now);
        let stepped_down = self.step_want_core_wait(replica, member, out, now, sink);
        (retry_fired, stepped_down)
    }

    /// Runs the shared post-`after()` state publication bookkeeping used by
    /// both `GroupPart::after` and `MemberDriver::after`.
    #[allow(clippy::too_many_arguments)]
    fn finish_after<A: App, T: Clone + Eq + Hash, H: Hooks<A>, S: MemberStepSink>(
        &mut self,
        replica: &mut Replica,
        member: &Member<A, T, H>,
        now: Nanos,
        tick_every: Nanos,
        publish_force: bool,
        sink: &mut S,
    ) {
        self.sync_boundaries(replica, sink);
        let is_primary = replica.role() == Role::Primary;
        if self.last_leads != is_primary {
            self.last_leads = is_primary;
            sink.on_leads(is_primary);
        }
        self.sync_incarnations(replica, sink);
        self.publish_members(replica, now, tick_every, publish_force, sink);
        self.publish_memory(replica, now, publish_force, sink);
        if member.engine().is_none() {
            self.had_engine = false;
            sink.on_engine_left();
        } else {
            self.had_engine = true;
        }
        self.sync_want_core(replica, member, now, sink);
    }

    /// Promotes a primary engine from a standby copy answer using the exact
    /// shipped retry and cancellation semantics.
    #[allow(clippy::too_many_arguments)]
    fn promote_copied<A: App, T: Clone + Eq + Hash, H: Hooks<A>, S: MemberStepSink>(
        &mut self,
        replica: &Replica,
        member: &mut Member<A, T, H>,
        copied: StandbyCopied<A>,
        now: Nanos,
        hooks: H,
        fallback_core: impl FnOnce() -> Option<Core<A>>,
        sink: &mut S,
    ) -> PromoteOutcome {
        if self.asked == Some(copied.at) {
            self.asked = None;
        }
        if member.wants_core(replica) != Some(copied.at) {
            return PromoteOutcome::Ignored;
        }
        let core = match copied.outcome {
            StandbyCopyOutcome::Core(core) => *core,
            StandbyCopyOutcome::None => match fallback_core() {
                Some(core) => core,
                None => {
                    self.retry_at = Some(now.saturating_add(BUILD_RETRY_NS));
                    return PromoteOutcome::Retry;
                }
            },
            StandbyCopyOutcome::Failed(why) => return PromoteOutcome::Failed(why),
        };
        let had_engine = member.engine().is_some();
        match member.promote(replica, core, hooks) {
            Ok(true) => {
                self.want_core_wait = None;
                self.had_engine = true;
                sink.on_cancel_ask_core();
                PromoteOutcome::Promoted {
                    disk_version: copied.disk_version,
                }
            }
            Ok(false) => {
                if had_engine {
                    PromoteOutcome::KeptExisting {
                        disk_version: copied.disk_version,
                    }
                } else {
                    PromoteOutcome::Ignored
                }
            }
            Err(_) => {
                self.retry_at = Some(now.saturating_add(BUILD_RETRY_NS));
                PromoteOutcome::Retry
            }
        }
    }

    fn take_send_buffers(&mut self) -> (SendQueue, SendBatch) {
        self.send_queue.clear();
        self.send_queue.shrink_to(16);
        self.send_batch.clear();
        self.send_batch.shrink_to(16);
        (
            std::mem::take(&mut self.send_queue),
            std::mem::take(&mut self.send_batch),
        )
    }

    /// Pairs the oldest queued [`DiskOp`] completion with its recorded
    /// superblock group-area epoch in strict FIFO order.
    fn note_disk_done(&mut self, done: &DiskDone) {
        let done_area_epoch = self.pending_disk_areas.pop_front().flatten();
        if matches!(done, DiskDone::Done)
            && let Some(epoch) = done_area_epoch
        {
            self.durable_epoch = Some(self.durable_epoch.map_or(epoch, |cur| cur.max(epoch)));
        }
    }

    /// Records one peer's negotiated protocol version into [`Replica`] when it
    /// changes.
    fn record_peer_version(&mut self, replica: &mut Replica, peer: u16, version: u16) {
        if version == 0 || peer == replica.config().replica || peer == NO_NODE {
            return;
        }
        let mut empty = None;
        for (idx, (node, ver)) in self.last_peer_versions.iter_mut().enumerate() {
            if *node == peer {
                if *ver == version {
                    return;
                }
                *ver = version;
                replica.set_peer_version(peer, version);
                return;
            }
            if empty.is_none() && *node == NO_NODE {
                empty = Some(idx);
            }
        }
        if let Some(idx) = empty {
            self.last_peer_versions[idx] = (peer, version);
        }
        replica.set_peer_version(peer, version);
    }

    /// Reads the peer links' negotiated protocol versions for current members
    /// via O(1) [`PeerLinks::version`] lookups, evicts departed members from
    /// `last_peer_versions`, and forwards any changes to
    /// [`Replica::set_peer_version`].
    fn sync_peer_versions<L: PeerLinks + ?Sized>(&mut self, replica: &mut Replica, links: &L) {
        let me = replica.config().replica;
        let mut nodes = [NO_NODE; MAX_REPLICAS as usize];
        let mut count = 0usize;
        for m in replica.member_list().iter() {
            if m.node != me && count < nodes.len() {
                nodes[count] = m.node;
                count += 1;
            }
        }
        let active = &nodes[..count];
        for slot in &mut self.last_peer_versions {
            if slot.0 != NO_NODE && !active.contains(&slot.0) {
                *slot = (NO_NODE, 0);
            }
        }
        for &node in active {
            let ver = peer_version(links, node);
            if ver != 0 {
                self.record_peer_version(replica, node, ver);
            }
        }
    }

    /// Reads the peer links' negotiated protocol versions and optional hello
    /// [`PeerWireCaps`], forwarding caps into two-phase rolling-upgrade
    /// tracking and emitting any Phase 2 superblock [`Output::Disk`] into `out`.
    fn sync_peer_versions_and_caps<L: PeerLinks + ?Sized>(
        &mut self,
        replica: &mut Replica,
        links: &L,
        out: &mut Vec<Output>,
    ) {
        self.sync_peer_versions(replica, links);
        let me = replica.config().replica;
        let mut nodes = [NO_NODE; MAX_REPLICAS as usize];
        let mut count = 0usize;
        for m in replica.member_list().iter() {
            if m.node != me && count < nodes.len() {
                nodes[count] = m.node;
                count += 1;
            }
        }
        for &node in &nodes[..count] {
            if let Some(caps) = links.peer_wire_caps(node) {
                let _ = replica.observe_peer_wire_caps_with_output(node, caps, out);
            }
        }
    }

    /// Runs the pre-receive version and transfer-store hooks for one inbound
    /// peer message.
    fn prepare_peer_message(
        &mut self,
        replica: &mut Replica,
        version: u16,
        message: &Message,
        on_store: impl FnOnce(u16, &StorePosition),
    ) {
        self.record_peer_version(replica, message.from, version);
        if let Body::PrepareOk { store, .. } = &message.body
            && !store.is_none()
        {
            on_store(message.from, store);
        }
    }

    /// Updates local snapshot availability, sets [`Replica::set_local_replay_floor`]
    /// from the partition's retained release floor and log base, and requests
    /// log release when permitted.
    #[allow(clippy::too_many_arguments)]
    fn keep_replica<A: App, T: Clone + Eq + Hash, H: Hooks<A>, S: MemberStepSink>(
        &mut self,
        replica: &mut Replica,
        member: &Member<A, T, H>,
        out: &mut Vec<Output>,
        now: Nanos,
        newest: Lsn,
        reset_to: Option<Lsn>,
        needs_snapshot: bool,
        min_snapshot_lsn: Lsn,
        local_pos: Lsn,
        release_allowed: bool,
        clamp_wanted: impl FnOnce(Lsn) -> Lsn,
        sink: &mut S,
    ) {
        if let Some(reset_to) = reset_to {
            replica.reset_snapshot(reset_to);
        }
        if newest > Lsn::ZERO && newest >= min_snapshot_lsn && newest >= replica.base() {
            replica.snapshot_saved(newest);
        }
        if min_snapshot_lsn > local_pos
            && (!replica.needs_snapshot() || replica.snapshot_needed_at() < min_snapshot_lsn)
        {
            let _ = replica.need_snapshot_at(min_snapshot_lsn, now, out);
        } else if needs_snapshot {
            let _ = replica.need_snapshot(now, out);
        }
        let base_floor = if replica.base() > Lsn::ZERO {
            replica.base().next()
        } else {
            Lsn::ZERO
        };
        if !release_allowed
            || reset_to.is_some()
            || needs_snapshot
            || replica.needs_snapshot()
            || newest == Lsn::ZERO
        {
            replica.set_local_replay_floor(base_floor);
        } else {
            let wanted = clamp_wanted(member.point().release_wanted());
            let safe_cap = newest
                .next()
                .min(replica.commit().next())
                .min(replica.readable().next());
            let floor = wanted.min(safe_cap).max(base_floor);
            replica.set_local_replay_floor(floor);
            replica.release(now, Lsn(floor.0.saturating_sub(1)), out);
        }
        self.sync_replay_low_water(replica, sink);
    }

    /// Brings `member` in line with `replica`, dispatches every [`Output`] in
    /// exact shipped order through `links`, `disk`, and `sink`, flushes batched
    /// sends, and syncs blob control + `replay_low_water`.
    #[allow(clippy::too_many_arguments)]
    fn after<
        A: App,
        T: Clone + Eq + Hash,
        H: Hooks<A>,
        L: PeerLinks + ?Sized,
        D: MemberDiskSink,
        S: MemberStepSink,
    >(
        &mut self,
        replica: &mut Replica,
        member: &mut Member<A, T, H>,
        out: &mut Vec<Output>,
        now: Nanos,
        links: &L,
        disk: &mut D,
        sink: &mut S,
    ) -> AfterSummary {
        replica.set_now(now);
        let mut summary = AfterSummary {
            publish_force: out.iter().any(|o| matches!(o, Output::HandOut { .. })),
            gossip_dirty: false,
            archive_meta_dirty: false,
            placement_read_ready: None,
            placement_read_failed: None,
        };
        if sink.timer_clock_us().is_some() {
            let clock_sink = &*sink;
            let mut on_written = Vec::new();
            member.after_with_timer_clock(
                replica,
                out,
                &mut |first, recs| {
                    let mut copy = Records::new();
                    for rec in recs.iter() {
                        copy.push(rec);
                    }
                    on_written.push((first, copy));
                },
                || clock_sink.timer_clock_us().unwrap_or(0),
            );
            for (first, recs) in &on_written {
                sink.on_written(*first, recs);
            }
        } else {
            member.after(replica, out, &mut |first, recs| {
                sink.on_written(first, recs);
            });
        }
        // The version each peer's link speaks, cached on the stack once per
        // unique recipient in this round regardless of node ID.
        let mut round_versions = [(NO_NODE, 0u16); MAX_REPLICAS as usize];
        let mut round_len = 0usize;
        self.send_queue.clear();
        // When stepping down out of Primary, notify the blob copier of the role
        // loss BEFORE any member/proposed update or socket send so no upload
        // offer can be accepted or completed between a dropped proposed set and
        // the role change.
        if replica.role() != Role::Primary {
            self.sync_blob_role_if_changed(replica, sink, false);
        }
        let mut saw_proposed_drop = false;
        for output in out.drain(..) {
            match output {
                Output::Send { to, mut message } => {
                    let version = if let Some(&(_, ver)) = round_versions[..round_len]
                        .iter()
                        .find(|&&(node, _)| node == to)
                    {
                        ver
                    } else {
                        let ver = peer_version(links, to);
                        if round_len < round_versions.len() {
                            round_versions[round_len] = (to, ver);
                            round_len += 1;
                        }
                        ver
                    };
                    if version >= 2
                        && let Body::PrepareOk { ref mut store, .. } = message.body
                        && let Some(local_store) = sink.local_store_position()
                    {
                        *store = local_store;
                    }
                    let mut bytes = Vec::new();
                    if message.encode_at(version, &mut bytes).is_ok() {
                        self.send_queue.push((to, version, Bytes::from(bytes)));
                    } else {
                        sink.on_encode_failed();
                    }
                }
                Output::Disk(op) => {
                    if let DiskOp::Append { first, ref frame } = op
                        && replica.role() == Role::Primary
                    {
                        let count = replica
                            .head()
                            .0
                            .saturating_sub(first)
                            .saturating_add(1)
                            .max(1);
                        let per_rec = (frame.len() as u64 / count).max(1);
                        self.avg_log_record_bytes = if self.avg_log_record_bytes == 0 {
                            per_rec
                        } else {
                            self.avg_log_record_bytes
                                .saturating_mul(7)
                                .saturating_add(per_rec)
                                / 8
                        };
                    }
                    let area_epoch = match &op {
                        DiskOp::SuperblockWithArea(_, area) => {
                            GroupArea::decode(area).ok().map(|a| a.record.epoch)
                        }
                        _ => None,
                    };
                    let staged_wv =
                        if matches!(op, DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _)) {
                            replica.take_staged_wire_versions()
                        } else {
                            None
                        };
                    if let Some(woke) = disk.give_with_wire_versions(op, staged_wv) {
                        self.pending_disk_areas.push_back(area_epoch);
                        sink.on_disk_given(woke);
                    }
                }
                Output::Installed { lsn } => {
                    sink.on_installed(lsn);
                }
                Output::Committed { lsn } => {
                    sink.on_committed(lsn, replica.role() == Role::Primary);
                }
                Output::Role { epoch, view, role } => {
                    summary.publish_force = true;
                    summary.gossip_dirty = true;
                    summary.archive_meta_dirty = true;
                    sink.on_role(epoch, view, role);
                }
                Output::Members {
                    epoch: _,
                    role,
                    record,
                } => {
                    summary.publish_force = true;
                    summary.gossip_dirty = true;
                    summary.archive_meta_dirty = true;
                    self.last_peer_versions.fill((NO_NODE, 0));
                    if let Ok(rec) = GroupRecord::decode(&record) {
                        sink.on_members(role, replica.stint(), replica.view(), rec, record);
                    }
                }
                Output::Proposed { epoch, members } => {
                    summary.publish_force = true;
                    let decoded = members.as_deref().and_then(|b| Members::decode(b).ok());
                    if decoded.is_none() {
                        saw_proposed_drop = true;
                    }
                    sink.on_proposed(epoch, decoded);
                }
                Output::Retired { epoch: _, record } => {
                    summary.publish_force = true;
                    if let Ok(rec) = GroupRecord::decode(&record) {
                        let area = GroupArea {
                            role: MemberRole::Retired,
                            mark: AreaMark::None,
                            node: replica.config().replica,
                            stint: replica.stint(),
                            record: rec,
                        };
                        self.retired_out = Some(area.clone());
                        sink.on_retired(area);
                    }
                }
                Output::ReadReady { id, .. } => {
                    if id >= PLACEMENT_READ_ID_BASE {
                        summary.placement_read_ready = Some(id);
                    }
                }
                Output::ReadFailed { id, .. } => {
                    if id >= PLACEMENT_READ_ID_BASE {
                        summary.placement_read_failed = Some(id);
                    }
                }
                Output::HandOut { .. } => {}
            }
        }
        self.flush_sends(links, sink);
        self.sync_blob_hub(replica, sink, saw_proposed_drop);
        self.sync_replay_low_water(replica, sink);
        for &(node, ver) in &round_versions[..round_len] {
            self.record_peer_version(replica, node, ver);
        }
        summary
    }

    /// Sends encoded messages buffered during [`Self::after`], grouping
    /// multiple messages for the same peer into one [`PeerLinks::send_batch`]
    /// call while keeping strict FIFO order per peer.
    fn flush_sends<L: PeerLinks + ?Sized, S: MemberStepSink>(&mut self, links: &L, sink: &mut S) {
        let len = self.send_queue.len();
        if len == 0 {
            return;
        }
        if len == 1 || (len == 2 && self.send_queue[0].0 != self.send_queue[1].0) {
            let (mut sent, mut unsent) = (0u64, 0u64);
            for (to, version, bytes) in self.send_queue.drain(..) {
                if links.send(to, version, bytes) {
                    sent += 1;
                } else {
                    unsent += 1;
                }
            }
            sink.on_sends_flushed(sent, unsent);
            return;
        }
        let mut i = 0;
        let (mut sent, mut unsent) = (0u64, 0u64);
        while i < self.send_queue.len() {
            let target = self.send_queue[i].0;
            if self.send_queue[..i].iter().any(|(to, _, _)| *to == target) {
                i += 1;
                continue;
            }
            self.send_batch.clear();
            for (to, version, bytes) in &self.send_queue[i..] {
                if *to == target {
                    self.send_batch.push((*version, bytes.clone()));
                }
            }
            let total = self.send_batch.len() as u64;
            let accepted = if self.send_batch.len() == 1 {
                if let Some((version, bytes)) = self.send_batch.pop() {
                    u64::from(links.send(target, version, bytes))
                } else {
                    0
                }
            } else {
                links.send_batch(target, &self.send_batch) as u64
            };
            sent += accepted;
            unsent += total - accepted;
            i += 1;
        }
        self.send_batch.clear();
        self.send_queue.clear();
        sink.on_sends_flushed(sent, unsent);
    }

    fn sync_blob_role_if_changed<S: MemberStepSink>(
        &mut self,
        replica: &Replica,
        sink: &mut S,
        force: bool,
    ) {
        if !sink.wants_blob_sync() {
            return;
        }
        let role_sig = (
            replica.role(),
            replica.fence_view(),
            replica.is_loading_open_entry(),
        );
        if force || self.last_blob_role != Some(role_sig) {
            self.last_blob_role = Some(role_sig);
            sink.on_blob_role(role_sig.0, role_sig.1, role_sig.2);
        }
    }

    /// Pushes changed consensus role / fence view / blob-wholeness question
    /// updates to `sink` without touching blob state on steady hot-path turns.
    fn sync_blob_hub<S: MemberStepSink>(
        &mut self,
        replica: &Replica,
        sink: &mut S,
        force_role: bool,
    ) {
        if !sink.wants_blob_sync() {
            return;
        }
        self.sync_blob_role_if_changed(replica, sink, force_role);
        let question = replica.blob_whole_question();
        let q_sig = question
            .as_ref()
            .map(|q| (q.epoch, q.view, q.nonce, q.missing.len()));
        if self.last_blob_whole_q != q_sig {
            self.last_blob_whole_q = q_sig;
            sink.on_blob_whole_question(question);
        }
    }

    /// Publishes [`Replica::replay_low_water`] to `sink` whenever it changes.
    #[inline]
    fn sync_replay_low_water<S: MemberStepSink>(&mut self, replica: &Replica, sink: &mut S) {
        let lw = replica.replay_low_water();
        if lw != self.last_replay_low_water {
            self.last_replay_low_water = lw;
            sink.on_replay_low_water(lw);
        }
    }
}

/// Shipped partition member driver exposed for deterministic simulation over
/// trait-abstracted [`PeerLinks`], [`MemberDiskSink`], and [`Clock`].
///
/// Runs the exact same FIFO disk-report pairing, peer-version negotiation,
/// batched link sending, snapshot release, `replay_low_water` floor hook,
/// membership output dispatch, and blob control sync used by the live runtime.
#[doc(hidden)]
pub struct MemberDriver<A: App, T: Clone + Eq + Hash, H: Hooks<A> = ()> {
    replica: Replica,
    member: Member<A, T, H>,
    out: Vec<Output>,
    state: DriverState,
    tick_every: Nanos,
    next_tick: Nanos,
    peers: VecDeque<(u16, Message)>,
    dones: VecDeque<DiskDone>,
    peer_cap: usize,
}

impl<A: App, T: Clone + Eq + Hash, H: Hooks<A>> MemberDriver<A, T, H> {
    /// Creates a new shipped member driver wrapping `replica`, `member`, and
    /// any initial `out` emitted by [`Replica::new`].
    pub fn new(
        replica: Replica,
        member: Member<A, T, H>,
        out: Vec<Output>,
        tick_every: Nanos,
        started: Nanos,
        durable_epoch: Option<u32>,
        peer_cap: usize,
    ) -> Self {
        let tick_every = tick_every.max(1);
        let boundaries = replica.committed_boundaries();
        Self {
            replica,
            member,
            out,
            state: DriverState::new(durable_epoch, started, boundaries, Vec::new(), Vec::new()),
            tick_every,
            next_tick: started.saturating_add(tick_every),
            peers: VecDeque::new(),
            dones: VecDeque::new(),
            peer_cap: peer_cap.max(1),
        }
    }

    /// Runs the initial boot pass matching `GroupPart::serve`: reads time from
    /// `clock`, syncs peer versions, and dispatches initial boot outputs.
    pub fn start<L: PeerLinks + ?Sized, D: MemberDiskSink, S: MemberStepSink>(
        &mut self,
        clock: &dyn Clock,
        links: &L,
        disk: &mut D,
        sink: &mut S,
    ) {
        let now = clock.now();
        let wall = clock.wall();
        self.member.set_time(wall);
        self.replica.set_wall(wall.0 / 1_000_000);
        let engine_fence = self.member.engine().map(|e| e.read_only_fence().stats());
        self.state
            .apply_notes(&mut self.replica, &mut self.out, None, engine_fence, sink);
        self.state.publish_fence(&self.replica, engine_fence, sink);
        self.state.sync_peer_versions(&mut self.replica, links);
        let summary = self.state.after(
            &mut self.replica,
            &mut self.member,
            &mut self.out,
            now,
            links,
            disk,
            sink,
        );
        sink.on_log_batches(self.replica.batches().count() as u64);
        let engine_fence = self.member.engine().map(|e| e.read_only_fence().stats());
        self.state.publish_fence(&self.replica, engine_fence, sink);
        self.state.finish_after(
            &mut self.replica,
            &self.member,
            now,
            self.tick_every,
            summary.publish_force,
            sink,
        );
    }

    /// Enqueues an inbound decoded peer message in FIFO order, returning
    /// `false` if the bounded peer inbox is full.
    pub fn push_peer(&mut self, version: u16, message: Message) -> bool {
        if self.peers.len() >= self.peer_cap {
            return false;
        }
        self.peers.push_back((version, message));
        true
    }

    /// Enqueues one completed disk operation report in strict FIFO order.
    pub fn push_disk_done(&mut self, done: DiskDone) {
        self.dones.push_back(done);
    }

    /// Delivers a durable snapshot time note via shared [`DriverState::apply_notes`].
    pub fn note_time(&mut self, lsn: Lsn, time: Timestamp, incarnations: &[(u32, Lsn, u64)]) {
        self.replica.snapshot_saved(lsn);
        self.replica.note_time(lsn, time, incarnations);
        self.state.note_calls += 1;
    }

    /// Delivers a durable [`SnapshotNote`] through shared
    /// [`DriverState::apply_notes`].
    pub fn apply_note<S: MemberStepSink>(&mut self, note: SnapshotNote, sink: &mut S) {
        let engine_fence = self.member.engine().map(|e| e.read_only_fence().stats());
        self.state.apply_notes(
            &mut self.replica,
            &mut self.out,
            Some(note),
            engine_fence,
            sink,
        );
    }

    /// Returns the currently requested standby copy position, if any.
    pub fn asked_core(&self) -> Option<Lsn> {
        self.state.asked
    }

    /// Promotes a primary engine from a standby copy answer using the exact
    /// shipped [`DriverState::promote_copied`] path.
    #[allow(clippy::too_many_arguments)]
    pub fn copied<L: PeerLinks + ?Sized, D: MemberDiskSink, S: MemberStepSink>(
        &mut self,
        clock: &dyn Clock,
        copied: StandbyCopied<A>,
        hooks: H,
        fallback_core: impl FnOnce() -> Option<Core<A>>,
        links: &L,
        disk: &mut D,
        sink: &mut S,
    ) -> Result<bool, String> {
        let now = clock.now();
        match self.state.promote_copied(
            &self.replica,
            &mut self.member,
            copied,
            now,
            hooks,
            fallback_core,
            sink,
        ) {
            PromoteOutcome::Promoted { .. } => {
                self.after(clock, links, disk, sink);
                Ok(true)
            }
            PromoteOutcome::KeptExisting { .. } => {
                self.after(clock, links, disk, sink);
                Ok(false)
            }
            PromoteOutcome::Retry | PromoteOutcome::Ignored => Ok(false),
            PromoteOutcome::Failed(why) => Err(why),
        }
    }

    /// Executes one full shipped driver turn matching `GroupPart::turn`:
    /// reads time from `clock`, drains queued FIFO disk reports (pairing
    /// superblock group-area epochs and syncing wire caps), drains queued FIFO
    /// peer messages, fires [`Replica::tick`] when due, and steps retry/wait
    /// timers.
    pub fn step<L: PeerLinks + ?Sized, D: MemberDiskSink, S: MemberStepSink>(
        &mut self,
        clock: &dyn Clock,
        links: &L,
        disk: &mut D,
        sink: &mut S,
    ) -> bool {
        let now = clock.now();
        let wall = clock.wall();
        self.member.set_time(wall);
        self.replica.set_wall(wall.0 / 1_000_000);
        let engine_fence = self.member.engine().map(|e| e.read_only_fence().stats());
        self.state
            .apply_notes(&mut self.replica, &mut self.out, None, engine_fence, sink);
        let mut worked = false;
        while let Some(done) = self.dones.pop_front() {
            self.state
                .handle_disk_done(&mut self.replica, &mut self.out, now, done, links);
            self.after(clock, links, disk, sink);
            worked = true;
        }
        while let Some((version, message)) = self.peers.pop_front() {
            self.state
                .prepare_peer_message(&mut self.replica, version, &message, |from, store| {
                    sink.on_peer_store(from, store);
                });
            self.replica.receive(now, message, &mut self.out);
            self.after(clock, links, disk, sink);
            worked = true;
        }
        if now >= self.next_tick {
            self.next_tick = now.saturating_add(self.tick_every);
            self.state
                .sync_peer_versions_and_caps(&mut self.replica, links, &mut self.out);
            self.replica.tick(now, &mut self.out);
            self.after(clock, links, disk, sink);
            worked = true;
        }
        let (retry_fired, stepped_down) = self.state.step_timers_and_waits(
            &mut self.replica,
            &self.member,
            &mut self.out,
            now,
            sink,
        );
        if retry_fired || stepped_down {
            self.after(clock, links, disk, sink);
            worked |= stepped_down;
        }
        worked
    }

    /// Runs the shipped snapshot-retention, `set_local_replay_floor`, and log
    /// release pass matching `GroupPart::keep`.
    #[allow(clippy::too_many_arguments)]
    pub fn keep<L: PeerLinks + ?Sized, D: MemberDiskSink, S: MemberStepSink>(
        &mut self,
        clock: &dyn Clock,
        newest: Lsn,
        reset_to: Option<Lsn>,
        needs_snapshot: bool,
        release_allowed: bool,
        links: &L,
        disk: &mut D,
        sink: &mut S,
    ) {
        let now = clock.now();
        self.state.keep_replica(
            &mut self.replica,
            &self.member,
            &mut self.out,
            now,
            newest,
            reset_to,
            needs_snapshot,
            Lsn::ZERO,
            newest,
            release_allowed,
            |w| w,
            sink,
        );
        sink.on_log_batches(self.replica.batches().count() as u64);
        if !self.out.is_empty() {
            self.after(clock, links, disk, sink);
        }
    }

    /// Runs the shipped output-dispatch pass after external calls into
    /// [`Self::replica_and_out_mut`] or [`Self::member_mut`] (such as offering
    /// client commands, queries, membership changes, or blob wholeness
    /// reports).
    pub fn after<L: PeerLinks + ?Sized, D: MemberDiskSink, S: MemberStepSink>(
        &mut self,
        clock: &dyn Clock,
        links: &L,
        disk: &mut D,
        sink: &mut S,
    ) {
        let now = clock.now();
        let wall = clock.wall();
        self.member.set_time(wall);
        self.replica.set_wall(wall.0 / 1_000_000);
        let summary = self.state.after(
            &mut self.replica,
            &mut self.member,
            &mut self.out,
            now,
            links,
            disk,
            sink,
        );
        sink.on_log_batches(self.replica.batches().count() as u64);
        let engine_fence = self.member.engine().map(|e| e.read_only_fence().stats());
        self.state.publish_fence(&self.replica, engine_fence, sink);
        self.state.finish_after(
            &mut self.replica,
            &self.member,
            now,
            self.tick_every,
            summary.publish_force,
            sink,
        );
    }

    /// Borrows the underlying consensus [`Replica`].
    pub fn replica(&self) -> &Replica {
        &self.replica
    }

    /// Mutably borrows the underlying consensus [`Replica`] and its pending
    /// output buffer (follow with [`Self::after`]).
    pub fn replica_and_out_mut(&mut self) -> (&mut Replica, &mut Vec<Output>) {
        (&mut self.replica, &mut self.out)
    }

    /// Borrows the underlying engine [`Member`].
    pub fn member(&self) -> &Member<A, T, H> {
        &self.member
    }

    /// Mutably borrows the underlying engine [`Member`].
    pub fn member_mut(&mut self) -> &mut Member<A, T, H> {
        &mut self.member
    }

    /// Mutably borrows `replica`, `member`, and `out` together for operations
    /// such as [`Member::query`] and [`Member::promote`].
    pub fn parts_mut(&mut self) -> (&mut Replica, &mut Member<A, T, H>, &mut Vec<Output>) {
        (&mut self.replica, &mut self.member, &mut self.out)
    }

    /// Epoch of the last durably synced superblock group area.
    pub fn durable_epoch(&self) -> Option<u32> {
        self.state.durable_epoch
    }

    /// Number of queued disk operations awaiting FIFO [`DiskDone`] reports.
    pub fn pending_disk_len(&self) -> usize {
        self.state.pending_disk_areas.len()
    }

    /// Takes the retired [`GroupArea`] if the replica emitted `Output::Retired`.
    pub fn take_retired(&mut self) -> Option<GroupArea> {
        self.state.retired_out.take()
    }

    /// Monotonic time at which the next periodic tick is due.
    pub fn next_tick(&self) -> Nanos {
        self.next_tick
    }

    /// Latest aggregated replay low-water mark published by this driver.
    pub fn replay_low_water(&self) -> Lsn {
        self.state.last_replay_low_water
    }

    /// Whether any queued peer message or disk report awaits [`Self::step`].
    pub fn has_pending(&self) -> bool {
        !self.peers.is_empty() || !self.dones.is_empty()
    }
}

struct DiskQueueSink<'a>(&'a DiskQueue);

impl MemberDiskSink for DiskQueueSink<'_> {
    #[inline]
    fn give(&mut self, op: DiskOp) -> Option<bool> {
        self.0.give(op)
    }

    #[inline]
    fn give_with_wire_versions(
        &mut self,
        op: DiskOp,
        wire_versions: Option<SuperblockWireVersions>,
    ) -> Option<bool> {
        self.0.give_with_wire_versions(op, wire_versions)
    }
}

struct PartStepSink<'a, A: App> {
    id: PartitionId,
    shared: &'a Shared<A>,
    inbox: &'a GroupInbox<A>,
    links: &'a dyn PeerLinks,
    address_book: &'a AddressBook,
    published_node: &'a PublishedNode,
    sink_lead: &'a Option<SinkLead>,
    archive: &'a Option<Arc<ArchivePartHandle>>,
    transfer: &'a Option<Arc<PartitionTransferHandle>>,
    last_commit: &'a mut Lsn,
    last_commit_at: &'a mut Nanos,
    learner_move: &'a mut Option<LearnerMoveInfo>,
    prev_pub_sig: Option<PubSig>,
}

impl<A: App> MemberStepSink for PartStepSink<'_, A> {
    #[inline]
    fn timer_clock_us(&self) -> Option<u64> {
        Some(self.shared.clock.now() / 1_000)
    }

    #[inline]
    fn wants_blob_sync(&self) -> bool {
        self.shared
            .blobs
            .as_ref()
            .and_then(|b| b.group.as_ref())
            .is_some()
    }

    #[inline]
    fn on_peer_store(&mut self, from: u16, store: &StorePosition) {
        if let Some(xfer) = self.transfer {
            let _ = xfer.on_peer_store_position(from, store);
        }
    }

    #[inline]
    fn local_store_position(&self) -> Option<StorePosition> {
        self.transfer
            .as_ref()
            .filter(|xfer| xfer.has_local_store_position())
            .map(|xfer| xfer.local_store_position())
    }

    #[inline]
    fn on_encode_failed(&mut self) {
        bump(&self.inbox.counts.part.unsent, 1);
    }

    #[inline]
    fn on_disk_given(&mut self, woke: bool) {
        bump(&self.inbox.counts.part.disk_given, 1);
        bump(&self.inbox.counts.part.disk_woken, u64::from(woke));
    }

    #[inline]
    fn on_sends_flushed(&mut self, sent: u64, unsent: u64) {
        if sent > 0 {
            bump(&self.inbox.counts.part.sent, sent);
        }
        if unsent > 0 {
            bump(&self.inbox.counts.part.unsent, unsent);
        }
    }

    #[inline]
    fn on_installed(&mut self, lsn: Lsn) {
        self.inbox.installed.fetch_max(lsn.0, Ordering::AcqRel);
        self.inbox.clear_erasure_snapshot_up_to(lsn);
        self.shared.emit_event(
            EventLevel::Info,
            Some(self.id),
            EventKind::SnapshotInstalled { lsn: lsn.0 },
        );
        let me = &self.shared.parts[self.id as usize];
        if let Some(follower) = me.catch_up.follower.get() {
            follower.unpark();
        }
        if let Some(arch) = self.archive {
            arch.note_installed_gap(lsn);
        }
    }

    #[inline]
    fn on_committed(&mut self, lsn: Lsn, is_primary: bool) {
        if is_primary {
            bump(&self.inbox.counts.part.rounds, 1);
        }
        if self.shared.pins.is_some() && lsn > *self.last_commit {
            *self.last_commit = lsn;
            *self.last_commit_at = self.shared.clock.now();
        }
        if let Some(arch) = self.archive {
            arch.note_commit(lsn);
        }
    }

    #[inline]
    fn on_role(&mut self, _epoch: u32, view: u64, role: Role) {
        if let Some(lead) = self.sink_lead {
            let next = if role == Role::Primary { view } else { 0 };
            lead.set_view(next);
            if next != 0
                && let Some(follower) = self.shared.parts[self.id as usize].catch_up.follower.get()
            {
                follower.unpark();
            }
        }
        if let Some(xfer) = self.transfer {
            let _ = xfer.on_view_change(self.shared.clock.now(), view);
        }
    }

    #[inline]
    fn on_members(
        &mut self,
        role: MemberRole,
        stint: u64,
        view: u64,
        record: GroupRecord,
        record_bytes: Bytes,
    ) {
        self.address_book
            .update_members(self.id, &record, self.links);
        if let Some(gb) = self.shared.blobs.as_ref().and_then(|b| b.group.as_ref()) {
            gb.push_control(BlobControlEvent::Members {
                partition: self.id,
                record,
                record_bytes,
                role,
                stint,
                view,
            });
        }
        if role == MemberRole::Member {
            *self.learner_move = None;
        }
    }

    #[inline]
    fn on_proposed(&mut self, epoch: u32, proposed: Option<Members>) {
        self.address_book
            .update_proposed(self.id, epoch, proposed.as_ref(), self.links);
        if let Some(gb) = self.shared.blobs.as_ref().and_then(|b| b.group.as_ref()) {
            gb.push_control(BlobControlEvent::Proposed {
                partition: self.id,
                epoch,
                proposed,
            });
        }
    }

    #[inline]
    fn on_blob_role(&mut self, role: Role, fence_view: u64, loading_open_entry: bool) {
        if let Some(gb) = self.shared.blobs.as_ref().and_then(|b| b.group.as_ref()) {
            gb.push_control(BlobControlEvent::Role {
                partition: self.id,
                role,
                fence_view,
                loading_open_entry,
            });
        }
    }

    #[inline]
    fn on_blob_whole_question(&mut self, question: Option<BlobWholeQuestion>) {
        if let Some(gb) = self.shared.blobs.as_ref().and_then(|b| b.group.as_ref()) {
            gb.push_control(BlobControlEvent::WholeQuestion {
                partition: self.id,
                question,
            });
        }
    }

    #[inline]
    fn on_replay_low_water(&mut self, lsn: Lsn) {
        self.inbox.set_replay_low_water(lsn);
    }

    #[inline]
    fn local_standby_pos(&self) -> Lsn {
        self.inbox
            .standby_applied()
            .max(self.inbox.installed())
            .max(self.inbox.newest())
    }

    #[inline]
    fn is_copying_ready(&self, at: Lsn) -> bool {
        self.inbox.is_duplicating_or_ready_to_copy(at)
    }

    #[inline]
    fn on_ask_core(&mut self, at: Lsn) {
        self.inbox.ask(at);
        if let Some(follower) = self.shared.parts[self.id as usize].catch_up.follower.get() {
            follower.unpark();
        }
    }

    #[inline]
    fn on_cancel_ask_core(&mut self) {
        self.inbox.cancel_ask();
    }

    #[inline]
    fn own_addresses(&self) -> Vec<MemberAddress> {
        self.published_node.own_addresses()
    }

    #[inline]
    fn learner_move(&self) -> Option<LearnerMoveInfo> {
        *self.learner_move
    }

    #[inline]
    fn on_time_note(&mut self, note: GroupTimeNote) {
        self.inbox.publish_note(note);
    }

    #[inline]
    fn on_read_only_fence(&mut self, fence: ReadOnlyFence) {
        self.shared.parts[self.id as usize].fence.publish(&fence);
    }

    #[inline]
    fn on_log_batches(&mut self, count: u64) {
        self.inbox.set_log_batches(count);
    }

    #[inline]
    fn on_boundaries(&mut self, boundaries: Vec<(u32, Lsn, u64)>) {
        self.inbox.publish_boundaries(boundaries);
        if let Some(follower) = self.shared.parts[self.id as usize].catch_up.follower.get() {
            follower.unpark();
        }
    }

    #[inline]
    fn on_incarnation_changes(&mut self, changes: &[IncarnationChange]) {
        self.inbox.record_incarnation_changes(changes);
    }

    #[inline]
    fn on_leads(&mut self, is_primary: bool) {
        let me = &self.shared.parts[self.id as usize];
        if me.leads.load(Ordering::Relaxed) != is_primary {
            me.leads.store(is_primary, Ordering::Release);
        }
    }

    #[inline]
    fn on_positions(
        &mut self,
        commit: u64,
        readable: u64,
        held: u64,
        without_primary_since_ns: Option<Nanos>,
    ) {
        self.published_node
            .set_positions(self.id, commit, readable, held);
        self.inbox
            .set_without_primary_since_ns(without_primary_since_ns);
    }

    #[inline]
    fn on_active_members(&mut self, active: ActiveMembers) {
        let sig = PubSig {
            epoch: active.info.record.epoch,
            durable_epoch: active.durable_epoch,
            durable_log_view: active.info.durable_log_view,
            settling: active.info.settling,
            stint: active.info.stint,
            member_role: active.info.role,
            consensus_role: active.consensus_role,
            view: active.view,
            leader: active.leader,
            has_pending: active.info.pending.is_some(),
            pending_handed_out: active.info.pending.as_ref().is_some_and(|p| p.handed_out),
            pending_holding: active.info.pending.as_ref().is_some_and(|p| p.holding),
            has_open_entry: active.info.open_entry.is_some(),
            has_learner_move: active.learner_move.is_some(),
            wait_reason: active.info.wait_reason,
        };
        if let Some(prev) = self.prev_pub_sig.replace(sig)
            && self.shared.event_sink.is_some()
        {
            let role_str = role_name(active.consensus_role);
            let leader = active.leader.map(u64::from);
            if prev.view != active.view {
                self.shared.emit_event(
                    EventLevel::Info,
                    Some(self.id),
                    EventKind::ViewChanged {
                        epoch: active.info.record.epoch,
                        old_view: prev.view,
                        new_view: active.view,
                        role: role_str,
                        leader,
                    },
                );
            }
            if prev.consensus_role != active.consensus_role {
                self.shared.emit_event(
                    EventLevel::Info,
                    Some(self.id),
                    EventKind::RoleChanged {
                        epoch: active.info.record.epoch,
                        view: active.view,
                        old_role: role_name(prev.consensus_role),
                        new_role: role_str,
                        leader,
                    },
                );
            }
            if prev.epoch != active.info.record.epoch || prev.durable_epoch != active.durable_epoch
            {
                self.shared.emit_event(
                    EventLevel::Info,
                    Some(self.id),
                    EventKind::EpochChanged {
                        old_epoch: prev.epoch,
                        new_epoch: active.info.record.epoch,
                        durable_epoch: active.durable_epoch.unwrap_or(0),
                        view: active.view,
                        role: role_str,
                        leader,
                    },
                );
            }
        }
        self.published_node
            .set_slot(self.id, PartitionSlotState::Active(Box::new(active)));
    }

    #[inline]
    fn on_metrics(&mut self, metrics: GroupPartitionMetrics) {
        self.inbox.set_metrics(Some(metrics));
    }

    #[inline]
    fn on_memory_stats(&mut self, stats: MemoryStats) {
        self.inbox.publish_memory_stats(stats);
    }
}

/// The thread of one partition that is a replica of its group.
struct GroupPart<A: App, H: Hooks<A>> {
    id: PartitionId,
    shared: Arc<Shared<A>>,
    inbox: Arc<GroupInbox<A>>,
    replica: Replica,
    member: Member<A, Stamped<A>, H>,
    /// The hooks each engine is given a clone of.
    hooks: H,
    clone_hooks: fn(&H) -> H,
    open: OpenReader,
    /// The engine's subscriptions catching up, while there is an engine.
    /// They are read here, not on the follower thread, so that they end
    /// with the engine: nothing reaches a subscriber after the notice that
    /// its subscription ended (D358).
    catch_up: Option<CatchUpFollower<Stamped<A>>>,
    rx: mpsc::Receiver<Request<A>>,
    /// Optional per-namespace Deficit Round-Robin scheduler sitting between
    /// `rx` and `member`.
    drr: Option<PartitionDrr<Request<A>>>,
    /// Optional priority admission controller separating live online traffic
    /// from capped background catch-up work (`<= background_ceiling_pct`).
    priority_admission: Option<PriorityAdmissionController<Request<A>>>,
    /// Subscribes currently held in `drr` or `priority_admission`, by token,
    /// paired with any unsubscribes or drops that arrived after them.
    staged_subscribes: HashMap<Token<A>, StagedSubscribe<A>>,
    links: Arc<dyn PeerLinks>,
    disk: Arc<DiskQueue>,
    out: Vec<Output>,
    tick_every: Nanos,
    next_tick: Nanos,
    peers: VecDeque<(u16, Message)>,
    dones: VecDeque<(DiskDone, Instant)>,
    snap_dones: VecDeque<SnapDone>,
    snap_ops_buf: Vec<SnapOp>,
    streaming_enabled: bool,
    /// Edges that were given something this turn and must be woken.
    touched: Vec<u32>,
    /// The edge request being decided (edge, conn, request, arrival stamp),
    /// so that it still gets an answer and latency sample if the application
    /// panics while deciding it.
    current: Option<(u32, u16, u64, u64, u64)>,
    /// How many requests the member had taken when `current` was noted. If
    /// it has taken more since, the answer to `current` is the member's to
    /// give (DX11202).
    taken: u64,
    /// How many requests had been sent when the member's time was last
    /// read. See [`GroupPart::read_time`].
    sent_by_time: u64,
    reported_stop: bool,
    published: EngineStats,
    /// Partition 0's side of the system records ([`crate::system`]);
    /// `None` on every other partition.
    system: Option<SystemSide>,
    /// Per-partition read-only fence control write tracker.
    fence: FenceSide,
    /// For an application with tables: the ends of the queues to the standby
    /// and the loader.
    tables: Option<PartitionTables<A>>,
    /// Shared leadership handle updated on role transitions when this
    /// partition has any [`SinkMode::LeaderOnly`] sink.
    sink_lead: Option<SinkLead>,
    /// Latest timestamp a staged-blob sweep removed blobs before at open; no
    /// record is stamped earlier than this.
    swept: Timestamp,
    /// Highest committed position observed for idle-partition stamping while
    /// blob staging is enabled.
    last_commit: Lsn,
    /// Monotonic time when `last_commit` last advanced or an idle stamp record
    /// was appended.
    last_commit_at: Nanos,
    /// Shared shipped member driver state (send batching, FIFO disk pairing,
    /// peer-version tracking, blob control sync, `replay_low_water`, timers,
    /// notes, publication, and standby-copy waits).
    driver: DriverState,
    /// Replication group identity, retained when transitioning to the empty-slot
    /// loop so retired peer notices carry the cluster id without a `Replica`.
    cluster_id: u64,
    /// Node-wide peer address book updated from active records and proposals.
    address_book: Arc<AddressBook>,
    /// Node-wide published membership snapshot read without blocking by edge threads.
    published_node: Arc<PublishedNode>,
    /// Durable learner move metadata when this replica is a learner.
    learner_move: Option<LearnerMoveInfo>,
    /// Partition default promise for commands from capable clients that leave
    /// the promise bit clear.
    default_promise: Promise,
    /// Optional lightweight handle to this partition's background archive worker.
    archive: Option<Arc<ArchivePartHandle>>,
    /// Optional per-partition disk checkpoint transfer handle.
    transfer: Option<Arc<PartitionTransferHandle>>,
    /// Node-wide placement gossip coordinator updated on role/membership changes.
    gossip: Arc<GroupGossip>,
    /// Partition-resident network driver, when one is attached.
    resident: ResidentHost,
    /// Optional per-partition cryptographic erasure gate driven on commit,
    /// `keep`, and periodic ticks.
    erasure_gate: Option<crate::erasure::RuntimeErasureGate>,
    /// Next internal read ID for level-triggered primary placement corrections.
    next_placement_read_id: u64,
    /// In-flight linearizable `Replica::read` confirming primary status before
    /// raising this partition's placement correction count.
    correction_read: Option<PendingPlacementCorrection>,
    /// Timestamp when the last placement-correction read was started (at most
    /// once per `table_interval`).
    last_correction_start: Option<Nanos>,
    /// Next periodic `table_interval` deadline for level-triggered disagreement
    /// evaluation.
    next_placement_check_at: Nanos,
    /// Set at startup and after own-entry writes so `turn` evaluates placement
    /// disagreement immediately without recursing inside `after()`.
    placement_eval_due: bool,
}

/// Why [`GroupPart::serve`] left the active-replica loop.
enum ServeExit {
    /// Runtime shutdown was requested.
    Shutdown,
    /// The application or standby panicked; refuse requests as `Stopped`.
    Failed,
    /// The replica was stopped by a live control command (`reply: Some`),
    /// dropped atomically as an uncounted learner (`drop_done: Some`), or
    /// retired autonomously on `Output::Retired` (both `None`).
    Stopped {
        retired: Option<GroupArea>,
        reply: Option<std_mpsc::SyncSender<()>>,
        drop_done: Option<std_mpsc::SyncSender<Result<bool, MembershipError>>>,
    },
}

/// Long-lived state owned by a partition thread while no replica or member is
/// mounted in its slot. Runs the second loop ([`PartShell::wait_empty`]) so the
/// active loop holds `Replica` and `Member` by value with no `Option` branch on
/// the hot path.
struct PartShell<A: App, H: Hooks<A>> {
    id: PartitionId,
    cluster_id: u64,
    shared: Arc<Shared<A>>,
    inbox: Arc<GroupInbox<A>>,
    rx: mpsc::Receiver<Request<A>>,
    links: Arc<dyn PeerLinks>,
    disk: Arc<DiskQueue>,
    hooks: H,
    clone_hooks: fn(&H) -> H,
    peers: VecDeque<(u16, Message)>,
    dones: VecDeque<(DiskDone, Instant)>,
    touched: Vec<u32>,
    send_queue: Vec<(u16, u16, Bytes)>,
    send_batch: Vec<(u16, Bytes)>,
    swept: Timestamp,
    address_book: Arc<AddressBook>,
    published_node: Arc<PublishedNode>,
    transfer: Option<Arc<PartitionTransferHandle>>,
    gossip: Arc<GroupGossip>,
    resident: ResidentHost,
}

struct ClosePartCmdsOnDrop<'a, A: App>(&'a GroupInbox<A>);

impl<A: App> Drop for ClosePartCmdsOnDrop<'_, A> {
    fn drop(&mut self) {
        self.0.close_cmds();
    }
}

/// Delivers `refusal` for a client request without touching a `Member` or
/// `Replica` (used by the empty-slot second loop and during live shutdown/stop).
fn deliver_refusal<A: App>(
    shared: &Shared<A>,
    touched: &mut Vec<u32>,
    request: Request<A>,
    refusal: Refusal,
) {
    let to = match request {
        Request::Command { to, .. }
        | Request::Query { to, .. }
        | Request::Signal { to, .. }
        | Request::Subscribe { to, .. }
        | Request::Unsubscribe { to, .. }
        | Request::WaitDurable { to, .. }
        | Request::Boundaries { to, .. } => to,
        Request::Drop { .. } => return,
    };
    let outcome = Outcome::Refused(refusal);
    match to {
        Token::Slot { tx, .. } => tx.fill(outcome),
        Token::Stream(tx) => {
            let _ = tx.stream.offer(outcome);
        }
        Token::Edge {
            edge,
            generation,
            conn,
            request,
        } => {
            let Some(port) = shared.edge(edge) else {
                return;
            };
            if port.closed.load(Ordering::Relaxed) {
                return;
            }
            port.answer_released_gen(
                generation,
                EdgeEvent::Outcome {
                    conn,
                    request,
                    outcome,
                },
                None,
            );
            if !touched.contains(&edge) {
                touched.push(edge);
            }
        }
    }
}

fn wake_edge_list<A: App>(shared: &Shared<A>, touched: &mut Vec<u32>) {
    for edge in touched.drain(..) {
        if let Some(port) = shared.edge(edge) {
            port.wake();
        }
    }
}

/// Newly built replica and member ready to be mounted infallibly into a
/// [`GroupPart`] via [`PartShell::mount_part`].
struct PreparedPart<A: App, H: Hooks<A>> {
    replica: Replica,
    member: Member<A, Stamped<A>, H>,
    out: Vec<Output>,
    open: OpenReader,
    tick_every: Nanos,
    started: Nanos,
    initial_batches: u64,
    durable_epoch: Option<u32>,
    learner_move: Option<LearnerMoveInfo>,
    /// Inputs passed by `prepare_part` into `mount_part`.
    default_promise: Promise,
    go: PartGo<A>,
}

impl<A: App, H: Hooks<A>> PartShell<A, H> {
    /// Marks `no_replica` and closes/drains `rx` before running fallible
    /// incarnation setup on a rejoined slot, refusing queued requests as
    /// `NotLeader` with no leader.
    fn close_for_transition(&mut self) {
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        me.leads.store(false, Ordering::Release);
        me.no_replica.store(true, Ordering::SeqCst);
        let mut left = Vec::new();
        self.rx.close(|request| left.push(request));
        let had_left = !left.is_empty();
        let mut embedded = 0usize;
        for request in left {
            embedded += usize::from(from_embedding(&request));
            let _ = catch_unwind(AssertUnwindSafe(|| {
                deliver_refusal(&shared, &mut self.touched, request, no_replica());
            }));
        }
        if had_left {
            shared.taken_from_queue(self.id, embedded);
        }
        wake_edge_list(&shared, &mut self.touched);
    }

    /// Reopens `rx` for the empty-slot second loop and clears stale stop /
    /// `no_replica` flags in the order that keeps concurrent `is_closed()`
    /// senders from observing a bogus `ShuttingDown`.
    fn reopen_for_empty(&mut self) {
        let me = &self.shared.parts[self.id as usize];
        self.rx.reopen();
        me.stopped.store(false, Ordering::SeqCst);
        *lock(&me.reason) = None;
        me.no_replica.store(false, Ordering::SeqCst);
    }

    /// Builds `Replica` and `Member` on this partition thread from `start`,
    /// waiting for the caller to install followers before returning them for
    /// infallible mounting via [`Self::mount_part`].
    ///
    /// Takes `&mut self` so if an unexpected panic unwinds out of replica or
    /// member construction, the caller still owns [`PartShell`] (including
    /// `rx`) and can call [`Self::give_up_empty`].
    fn prepare_part(
        &mut self,
        start: StartPayload<A>,
        touch_memory: bool,
    ) -> Option<Box<PreparedPart<A, H>>> {
        let me = &self.shared.parts[self.id as usize];
        if !me.no_replica.load(Ordering::Acquire) || !me.tx.is_closed() {
            self.close_for_transition();
        }
        let before = touch_memory.then(zr_io::mem::private_regions);
        let mut out = Vec::new();
        let mut replica = match Replica::new_with_incarnations(
            start.rc,
            start.boot,
            &start.boot_incarnations,
            start.started,
            &mut out,
        ) {
            Ok(replica) => replica,
            Err(e) => {
                let _ = start.ready.send(Err(RuntimeError::Config(format!(
                    "partition {}: {e}",
                    self.id
                ))));
                return None;
            }
        };
        if let Err(e) =
            replica.boot_rolling_upgrade(start.wire_versions, start.stored_wire_versions)
        {
            let _ = start.ready.send(Err(RuntimeError::Config(format!(
                "partition {}: {e}",
                self.id
            ))));
            return None;
        }
        if start.wire_versions != Versions::KNOWN || start.stored_wire_versions.is_some() {
            self.links.set_local_wire_caps(Some(replica.wire_caps()));
        }
        replica.set_wall(start.wall_ms);
        let base = replica.base();
        let committed_boundaries = replica.committed_boundaries();
        let blob_meta = BootBlobMeta::from_replica(&replica);
        let point = ReadPoint::new();
        point.set_first(base.next());
        point.set(replica.readable());
        scan_boot_fence_records(&mut replica, &start.open, base, &mut out);
        let member = Member::new(start.engine_cfg, point.clone(), start.open.clone());
        if let Some(before) = before {
            let _ = touch_local(before, self.shared.cfg.huge_pages);
        }
        if start
            .ready
            .send(Ok((point, base, committed_boundaries, blob_meta)))
            .is_err()
        {
            return None;
        }
        // If the caller rolled back before handing followers over, drop
        // `member` and `replica` before returning to the empty-slot loop.
        let go = start.go.recv().ok()?;
        Some(Box::new(PreparedPart {
            replica,
            member,
            out,
            open: start.open,
            tick_every: start.tick_every,
            started: start.started,
            initial_batches: start.initial_batches,
            durable_epoch: start.durable_epoch,
            learner_move: start.learner_move,
            default_promise: start.default_promise,
            go,
        }))
    }

    /// Infallibly mounts `prepared` into a live [`GroupPart`], reopening `rx`
    /// strictly before clearing `stopped` and `no_replica`.
    fn mount_part(mut self, prepared: PreparedPart<A, H>) -> GroupPart<A, H> {
        let PreparedPart {
            replica,
            mut member,
            out,
            open,
            tick_every,
            started,
            initial_batches,
            durable_epoch,
            learner_move,
            default_promise,
            go,
        } = prepared;
        let me = &self.shared.parts[self.id as usize];
        if let Some(t) = me.tables() {
            member.set_residency(t.residency());
        }
        self.inbox.set_log_batches(initial_batches);
        self.inbox.set_retired(false);
        me.stats.store(&EngineStats::default());
        me.incarnation.store(0, Ordering::Release);
        // Reopen the queue strictly before clearing `stopped` and `no_replica`
        // so a sender racing on `is_closed()` never observes `ShuttingDown`.
        self.rx.reopen();
        me.stopped.store(false, Ordering::SeqCst);
        *lock(&me.reason) = None;
        me.no_replica.store(false, Ordering::SeqCst);
        self.inbox.set_phase(PHASE_RUNNING);
        let ack = go.ack;
        let last_commit = replica.commit();
        let last_committed_boundaries = replica.committed_boundaries();
        let initial_record = replica.group_record().clone();
        self.address_book
            .update_members(self.id, &initial_record, &*self.links);
        self.gossip.note_partition(
            self.id,
            &initial_record,
            replica.view(),
            replica.leader(),
            &*self.links,
        );
        if let Some(pins) = &self.shared.pins {
            pins.set_active(self.id, true);
        }
        let next_placement_check_at = started.saturating_add(self.gossip.digest_interval());
        let (drr, priority_admission) = build_staging_queues(&self.shared);
        let mut replica = replica;
        replica.set_record_events(self.shared.event_sink.is_some());
        if replica.counters().distrusted_logs > 0 {
            self.shared.emit_event(
                EventLevel::Error,
                Some(self.id),
                EventKind::DistrustedLogAtOpen,
            );
        }
        let mut part = GroupPart {
            id: self.id,
            shared: self.shared,
            inbox: self.inbox,
            replica,
            member,
            hooks: self.hooks,
            clone_hooks: self.clone_hooks,
            open,
            catch_up: None,
            rx: self.rx,
            drr,
            priority_admission,
            staged_subscribes: HashMap::new(),
            links: self.links,
            disk: self.disk,
            out,
            tick_every,
            next_tick: started.saturating_add(tick_every),
            peers: self.peers,
            dones: self.dones,
            snap_dones: VecDeque::new(),
            snap_ops_buf: Vec::new(),
            streaming_enabled: false,
            touched: self.touched,
            current: None,
            taken: 0,
            sent_by_time: 0,
            reported_stop: false,
            published: EngineStats::default(),
            system: (self.id == 0).then(SystemSide::default),
            fence: FenceSide::default(),
            tables: go.tables.map(|t| *t),
            sink_lead: go.sink_lead,
            swept: self.swept,
            last_commit,
            last_commit_at: started,
            driver: DriverState::new(
                durable_epoch,
                started,
                last_committed_boundaries,
                self.send_queue,
                self.send_batch,
            ),
            cluster_id: self.cluster_id,
            address_book: self.address_book,
            published_node: self.published_node,
            learner_move,
            default_promise,
            archive: go.archive,
            transfer: self.transfer,
            gossip: self.gossip,
            resident: self.resident,
            erasure_gate: go.erasure_gate,
            next_placement_read_id: PLACEMENT_READ_ID_BASE,
            correction_read: None,
            last_correction_start: None,
            next_placement_check_at,
            placement_eval_due: true,
        };
        part.publish_fence();
        part.publish_members(true);
        let _ = ack.send(());
        part
    }

    /// Second loop for a slot with no replica and no member: refuses client
    /// requests as `NotLeader` with no leader, answers lower-epoch peer
    /// messages with the retained retired record (if any) or drops them, and
    /// waits for a live `Start`, `Forget`, or runtime shutdown.
    ///
    /// Takes `&mut self` so if an unexpected panic unwinds out of the loop,
    /// the caller still owns the shell and can run [`Self::give_up_empty`].
    fn wait_empty(&mut self, retired: &mut Option<GroupArea>) -> Option<StartPayload<A>> {
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        self.inbox.set_retired(retired.is_some());
        let mut check_gossip = true;
        let mut last_gossip_check = Instant::now();
        while !shared.shutdown.load(Ordering::Relaxed) {
            if me.resident.has_command()
                && let Some(mut pending) = me.resident.take_pending()
            {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    pending.resident.close(ResidentClose::Immediate);
                }));
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    drop(pending.resident);
                }));
                pending.done.complete(ResidentExit::EngineStopped);
            }
            if let Some(cmd) = self.inbox.take_cmd() {
                match cmd {
                    PartCmd::Stop {
                        retired: new_retired,
                        reply,
                    } => {
                        if let Some(area) = new_retired
                            && retired
                                .as_ref()
                                .is_none_or(|cur| area.record.epoch >= cur.record.epoch)
                        {
                            self.published_node.set_slot(
                                self.id,
                                PartitionSlotState::Retired {
                                    stint: area.stint,
                                    record: area.record.clone(),
                                    durable_epoch: area.record.epoch,
                                    forgotten: false,
                                },
                            );
                            if let Some(gb) =
                                self.shared.blobs.as_ref().and_then(|b| b.group.as_ref())
                            {
                                gb.push_control(BlobControlEvent::Retired {
                                    partition: self.id,
                                    area: area.clone(),
                                });
                            }
                            if let Some(pins) = &self.shared.pins {
                                pins.set_active(self.id, false);
                            }
                            *retired = Some(area);
                            self.inbox.set_retired(true);
                            self.address_book.clear_partition(self.id, &*self.links);
                        }
                        let _ = reply.send(());
                        continue;
                    }
                    PartCmd::Forget { reply } => {
                        *retired = None;
                        self.inbox.set_retired(false);
                        self.published_node
                            .set_slot(self.id, PartitionSlotState::Empty);
                        if let Some(gb) = self.shared.blobs.as_ref().and_then(|b| b.group.as_ref())
                        {
                            gb.push_control(BlobControlEvent::DropPartition { partition: self.id });
                        }
                        if let Some(pins) = &self.shared.pins {
                            pins.set_active(self.id, false);
                        }
                        let _ = reply.send(Ok(()));
                        continue;
                    }
                    PartCmd::Members { reply } => {
                        let snap = self.published_node.members(self.id).unwrap_or_else(|| {
                            PartitionMembers {
                                partition: self.id,
                                cluster_id: self.cluster_id,
                                node: self.published_node.node(),
                                state: match retired.as_ref() {
                                    Some(area) => PartitionSlotState::Retired {
                                        stint: area.stint,
                                        record: area.record.clone(),
                                        durable_epoch: area.record.epoch,
                                        forgotten: false,
                                    },
                                    None => PartitionSlotState::Empty,
                                },
                            }
                        });
                        let _ = reply.send(snap);
                        continue;
                    }
                    PartCmd::Change { reply, .. } => {
                        let _ = reply.send(Err(MembershipError::NotHeld(self.id)));
                        continue;
                    }
                    PartCmd::DropChange { reply, .. } => {
                        let _ = reply.send(Err(MembershipError::NotHeld(self.id)));
                        continue;
                    }
                    PartCmd::ClearPendingChangeForTest { reply } => {
                        let _ = reply.send(false);
                        continue;
                    }
                    PartCmd::CheckJoin { reply, .. } => {
                        let _ = reply.send(Ok(JoinActiveCheck::NotRunning));
                        continue;
                    }
                    PartCmd::DropLearner { reply, .. } => {
                        if retired.is_some() {
                            let _ = reply.send(Err(MembershipError::DropRefused(
                                "partition is retired; use forget to reclaim its log and snapshot \
                                 space while keeping its tombstone"
                                    .to_string(),
                            )));
                        } else {
                            let _ = reply.send(Ok(false));
                        }
                        continue;
                    }
                    PartCmd::AcceptLoss { reply } => {
                        let _ = reply.send(Err(no_replica()));
                        continue;
                    }
                    PartCmd::BlobWhole { .. } => {
                        continue;
                    }
                    PartCmd::TransferLeadership { reply, .. } => {
                        let _ = reply.send(Err(MembershipError::NotHeld(self.id)));
                        continue;
                    }
                    PartCmd::ViewRebuildContext { reply } => {
                        let _ = reply.send((Lsn(1), Vec::new()));
                        continue;
                    }
                    PartCmd::Start(start) => return Some(*start),
                }
            }
            if check_gossip || last_gossip_check.elapsed() >= Duration::from_millis(50) {
                check_gossip = false;
                last_gossip_check = Instant::now();
                self.gossip
                    .maybe_tick_digest(self.shared.clock.now(), &*self.links);
            }
            if self.inbox.take_peers(&mut self.peers).is_some() {
                if let Some(area) = retired.as_ref() {
                    while let Some((_, message)) = self.peers.pop_front() {
                        send_retired_notice(&*self.links, self.cluster_id, self.id, area, &message);
                    }
                } else {
                    self.peers.clear();
                }
            }
            self.inbox.clear_disk();
            let _ = self.inbox.take_answer();
            let mut cached_refusal: Option<Refusal> = None;
            if self.id == 0 && shared.system.has_news() {
                let refusal = cached_refusal
                    .get_or_insert_with(|| {
                        unheld_slot_refusal(self.id, retired.as_ref(), &self.gossip)
                    })
                    .clone();
                for write in shared.system.take_writes() {
                    let _ = write.answer.try_send(Err(refusal.clone()));
                }
            }
            if me.fence.has_news() {
                let refusal = cached_refusal
                    .get_or_insert_with(|| {
                        unheld_slot_refusal(self.id, retired.as_ref(), &self.gossip)
                    })
                    .clone();
                for write in me.fence.take_writes() {
                    let _ = write.answer.try_send(Err(refusal.clone()));
                }
            }
            let (mut refused, mut embedded) = (false, 0);
            while let Some(request) = self.rx.pop() {
                embedded += usize::from(from_embedding(&request));
                let refusal = cached_refusal
                    .get_or_insert_with(|| {
                        unheld_slot_refusal(self.id, retired.as_ref(), &self.gossip)
                    })
                    .clone();
                deliver_refusal(&shared, &mut self.touched, request, refusal);
                refused = true;
            }
            if refused {
                shared.taken_from_queue(self.id, embedded);
            }
            wake_edge_list(&shared, &mut self.touched);
            if refused || self.inbox.has_cmd() {
                continue;
            }
            me.sleeping.store(PARKED, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            let waiting = !self.rx.is_empty()
                || self.inbox.has_any()
                || (self.id == 0 && shared.system.has_news())
                || me.fence.has_news()
                || me.resident.has_command();
            if !waiting && !shared.shutdown.load(Ordering::SeqCst) {
                std::thread::park_timeout(shared.cfg.max_sleep);
                check_gossip = true;
            }
            me.sleeping.store(AWAKE, Ordering::SeqCst);
        }
        self.wind_down_empty();
        None
    }

    fn wind_down_empty(&mut self) {
        let shared = self.shared.clone();
        self.resident
            .close_slot(&shared, self.id, ResidentExit::RuntimeShutdown);
        if self.id == 0 {
            shared.system.close(&shutting_down());
        }
        shared.parts[self.id as usize].fence.close(&shutting_down());
        let mut left = Vec::new();
        self.rx.close(|request| left.push(request));
        let had_left = !left.is_empty();
        let mut embedded = 0usize;
        for request in left {
            embedded += usize::from(from_embedding(&request));
            let _ = catch_unwind(AssertUnwindSafe(|| {
                deliver_refusal(&shared, &mut self.touched, request, shutting_down());
            }));
        }
        if had_left {
            shared.taken_from_queue(self.id, embedded);
        }
        self.disk.stop();
        wake_edge_list(&shared, &mut self.touched);
    }

    fn give_up_empty(&mut self, payload: &(dyn Any + Send)) {
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let reason = format!("the partition's thread failed: {}", panic_text(payload));
        me.report_stop(reason.clone());
        self.inbox.set_phase(PHASE_FAILED);
        guarded(|| {
            self.resident
                .close_slot(&shared, self.id, ResidentExit::EngineStopped);
        });
        guarded(|| self.disk.stop());
        let mut left = Vec::new();
        self.rx.close(|request| left.push(request));
        let had_left = !left.is_empty();
        let mut embedded = 0usize;
        for request in left {
            embedded += usize::from(from_embedding(&request));
            let refusal = Refusal::new(RefusalCode::Stopped, reason.clone());
            guarded(|| deliver_refusal(&shared, &mut self.touched, request, refusal));
        }
        if had_left {
            guarded(|| shared.taken_from_queue(self.id, embedded));
        }
        let stop_refusal = Refusal::new(RefusalCode::Stopped, reason);
        if self.id == 0 {
            let r = stop_refusal.clone();
            guarded(|| shared.system.close(&r));
        }
        guarded(|| me.fence.close(&stop_refusal));
        for edge in std::mem::take(&mut self.touched) {
            if let Some(port) = shared.edge(edge) {
                guarded(|| port.wake());
            }
        }
        me.sleeping.store(AWAKE, Ordering::SeqCst);
    }
}

/// Builds the [`RefusalCode::NotLeader`] refusal for an unheld or retired
/// partition slot from a durable retired [`GroupRecord`] and the current
/// gossip refusal, preferring the retired successor record whenever gossip
/// does not hold a strictly newer epoch.
#[doc(hidden)]
pub fn retired_refusal_with_gossip(
    partition: PartitionId,
    retired_record: &GroupRecord,
    gossip_refusal: Refusal,
) -> Refusal {
    let retired_epoch = u64::from(retired_record.epoch);
    if gossip_refusal
        .route
        .as_deref()
        .and_then(|r| r.epoch)
        .is_some_and(|e| e > retired_epoch)
    {
        return gossip_refusal;
    }
    let record = retired_record;
    let same_epoch_gossip = gossip_refusal
        .route
        .as_deref()
        .is_some_and(|r| r.epoch == Some(retired_epoch));
    let leader = same_epoch_gossip
        .then_some(gossip_refusal.leader)
        .flatten()
        .filter(|&l| record.members.contains_node(l));
    let view = leader
        .and_then(|_| gossip_refusal.route.as_deref().and_then(|r| r.view))
        .filter(|&v| v != u64::MAX);
    let any_client_addr = record
        .members
        .iter()
        .any(|m| m.address(AddressUse::Client).is_some());
    let mut route = RefusalRoute::default()
        .with_epoch(retired_epoch)
        .with_own(false);
    if let Some(v) = view {
        route = route.with_view(v);
    }
    if any_client_addr {
        if let Some(l) = leader
            && let Some(addr) = record.members.address_of(l, AddressUse::Client)
            && !addr.is_empty()
        {
            route = route.with_address(addr);
        }
        let members = record
            .members
            .iter()
            .map(|m| {
                (
                    m.node,
                    m.address(AddressUse::Client).unwrap_or("").to_string(),
                )
            })
            .collect();
        route = route.with_members(members);
    }
    Refusal::not_leader(leader, "this node retired from the partition")
        .with_partition(partition)
        .with_route(route)
}

fn unheld_slot_refusal(
    partition: PartitionId,
    retired: Option<&GroupArea>,
    gossip: &GroupGossip,
) -> Refusal {
    let gossip_refusal = gossip.refusal_for_unheld(partition);
    match retired {
        Some(area) => retired_refusal_with_gossip(partition, &area.record, gossip_refusal),
        None => gossip_refusal,
    }
}

/// Drives a partition slot's thread across alternating active [`GroupPart`]
/// runs and empty-slot [`PartShell::wait_empty`] waits until shutdown or fatal
/// thread failure.
fn part_thread_loop<A: App, H: Hooks<A>>(
    initial_part: Option<GroupPart<A, H>>,
    initial_shell: Option<PartShell<A, H>>,
    initial_retired: Option<GroupArea>,
) {
    let inbox = match (&initial_part, &initial_shell) {
        (Some(part), _) => part.inbox.clone(),
        (None, Some(shell)) => shell.inbox.clone(),
        (None, None) => return,
    };
    let _close_cmds = ClosePartCmdsOnDrop(&inbox);
    let mut active = initial_part;
    let mut empty = initial_shell.map(|shell| (shell, initial_retired));
    loop {
        if let Some(mut part) = active.take() {
            match catch_unwind(AssertUnwindSafe(|| part.serve())) {
                Ok(ServeExit::Shutdown) => {
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| part.wind_down())) {
                        part.give_up(&*payload);
                        part.inbox.set_phase(PHASE_FAILED);
                    }
                    return;
                }
                Ok(ServeExit::Failed) => {
                    part.inbox.set_phase(PHASE_FAILED);
                    part.inbox.close_cmds();
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                        part.refuse_while_stopped();
                        part.wind_down();
                    })) {
                        part.give_up(&*payload);
                    }
                    return;
                }
                Ok(ServeExit::Stopped {
                    retired,
                    reply,
                    drop_done,
                }) => {
                    let autonomous = reply.is_none();
                    let shared = part.shared.clone();
                    let id = part.id;
                    let disk = part.disk.clone();
                    let address_book = part.address_book.clone();
                    let links = part.links.clone();
                    let part_archive = part.archive.clone();
                    let part_transfer = part.transfer.clone();
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                        if autonomous {
                            // Reverse stop order: follower, loader, views and
                            // tables give up partition first.
                            if let Some(ctrl) =
                                shared.parts.first().and_then(|p| p.group_control.get())
                            {
                                ctrl.detach_partition_parts(&shared, part.id);
                            } else if let Some(follower) = part.inbox.follower() {
                                let _ = follower.give_up(part.id);
                            }
                        }
                        part.stop_replica();
                    })) {
                        part.give_up(&*payload);
                        part.inbox.set_phase(PHASE_FAILED);
                        address_book.clear_partition(id, &*links);
                        return;
                    }
                    // `stop_replica` left `rx` closed and drained with
                    // `no_replica = true`. Drop `Member` and `Replica` strictly
                    // before reopening `rx`, acknowledging the caller, or
                    // asking the disk thread to give up the store.
                    let mut shell = match catch_unwind(AssertUnwindSafe(|| part.into_shell())) {
                        Ok(shell) => shell,
                        Err(payload) => {
                            let reason = format!(
                                "the partition's thread failed while stopping: {}",
                                panic_text(&*payload)
                            );
                            shared.parts[id as usize].report_stop(reason.clone());
                            inbox.set_phase(PHASE_FAILED);
                            guarded(|| disk.stop());
                            guarded(|| address_book.clear_partition(id, &*links));
                            let stop_refusal = Refusal::new(RefusalCode::Stopped, reason);
                            if id == 0 {
                                let r = stop_refusal.clone();
                                guarded(|| shared.system.close(&r));
                            }
                            guarded(|| shared.parts[id as usize].fence.close(&stop_refusal));
                            shared.parts[id as usize]
                                .sleeping
                                .store(AWAKE, Ordering::SeqCst);
                            return;
                        }
                    };
                    shell.inbox.set_retired(retired.is_some());
                    shell.address_book.clear_partition(shell.id, &*shell.links);
                    shell.gossip.note_partition_dropped(shell.id, &*shell.links);
                    if let Some(area) = retired.as_ref() {
                        shell.published_node.set_slot(
                            shell.id,
                            PartitionSlotState::Retired {
                                stint: area.stint,
                                record: area.record.clone(),
                                durable_epoch: area.record.epoch,
                                forgotten: false,
                            },
                        );
                        if let Some(gb) = shell.shared.blobs.as_ref().and_then(|b| b.group.as_ref())
                        {
                            gb.push_control(BlobControlEvent::Retired {
                                partition: shell.id,
                                area: area.clone(),
                            });
                        }
                    } else {
                        shell
                            .published_node
                            .set_slot(shell.id, PartitionSlotState::Empty);
                        if let Some(gb) = shell.shared.blobs.as_ref().and_then(|b| b.group.as_ref())
                        {
                            gb.push_control(BlobControlEvent::DropPartition {
                                partition: shell.id,
                            });
                        }
                    }
                    if let Some(pins) = &shell.shared.pins {
                        pins.set_active(shell.id, false);
                    }
                    if let Some(reply) = reply {
                        shell.reopen_for_empty();
                        let _ = reply.send(());
                    } else {
                        // Autonomous retirement or atomic learner drop: unmount
                        // background archive (releasing its log reader), reset
                        // transient transfer state, and ask disk thread to drop
                        // the store last.
                        if let Some(arch) = part_archive {
                            arch.worker.unmount(id);
                        }
                        if let Some(xfer) = part_transfer {
                            let _ = xfer.on_store_restart(shared.clock.now());
                        }
                        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
                            shell.disk.give_up();
                        })) {
                            shell.give_up_empty(&*payload);
                            return;
                        }
                        shell.inbox.clear_disk();
                        shell.reopen_for_empty();
                        shell.inbox.set_phase(PHASE_EMPTY);
                        if let Some(done) = drop_done {
                            let _ = done.send(Ok(true));
                        }
                    }
                    empty = Some((shell, retired));
                }
                Err(payload) => {
                    part.give_up(&*payload);
                    part.inbox.set_phase(PHASE_FAILED);
                    return;
                }
            }
        } else if let Some((mut shell, mut retired)) = empty.take() {
            match catch_unwind(AssertUnwindSafe(|| shell.wait_empty(&mut retired))) {
                Ok(Some(start)) => {
                    match catch_unwind(AssertUnwindSafe(|| shell.prepare_part(start, false))) {
                        Ok(Some(prepared)) => active = Some(shell.mount_part(*prepared)),
                        Ok(None) => {
                            shell.reopen_for_empty();
                            shell.inbox.set_retired(retired.is_some());
                            empty = Some((shell, retired));
                        }
                        Err(payload) => {
                            shell.give_up_empty(&*payload);
                            return;
                        }
                    }
                }
                Ok(None) => return,
                Err(payload) => {
                    shell.give_up_empty(&*payload);
                    return;
                }
            }
        } else {
            return;
        }
    }
}

/// Why a system record written by a primary that left its view is not
/// answered as written.
const LEFT_VIEW: &str = "the primary left its view before the system record was committed: it may or may not be written";

impl<A: App, H: Hooks<A>> GroupPart<A, H> {
    /// The replica's time: the runtime clock's monotonic time.
    fn now(&self) -> Nanos {
        self.shared.clock.now()
    }

    /// The thread's body. Alternates between serving an active replica and
    /// running the empty-slot loop until the runtime shuts down or the thread
    /// fails outside its turns.
    fn run(self) {
        part_thread_loop(Some(self), None, None);
    }

    /// Serves the partition until the runtime shuts down, a live stop or
    /// retirement arrives, or the application fails on this thread.
    fn serve(&mut self) -> ServeExit {
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let _ = me.thread.set(std::thread::current());
        if shared.cfg.profile == Profile::Latency {
            zr_io::keep_ring_workers_on(zr_io::thread::unpinned_kept_on());
        }
        let spin = shared.cfg.spin.max(1);
        let never_sleeps = shared.cfg.profile == Profile::Latency;
        let mut idle: u32 = 0;
        let mut just_waited_in_poller = false;
        let mut force_poll = false;
        // Pass the wall clock, negotiated peer versions, and the open
        // snapshot's time and incarnation list before the replica's first step.
        self.read_time();
        self.apply_notes();
        self.publish_fence();
        self.sync_peer_versions();
        // What the replica asked for as it started.
        let mut failed = false;
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| {
            self.after();
            self.publish_memory(self.now(), true);
        })) {
            self.after_panic(&*payload);
            failed = true;
        }
        if !failed && let Some(area) = self.driver.retired_out.take() {
            self.inbox.set_phase(PHASE_RETIRING);
            return ServeExit::Stopped {
                retired: Some(area),
                reply: None,
                drop_done: None,
            };
        }
        while !failed && !shared.shutdown.load(Ordering::Relaxed) {
            if me.resident.has_command() {
                let stopped = self.reported_stop || self.replica.role() == Role::Stopped;
                if self.resident.sync_slot(&shared, self.id, stopped) {
                    idle = 0;
                    force_poll = true;
                }
            }
            if self.inbox.has_cmd()
                && let Some(exit) = self.handle_cmd()
            {
                return exit;
            }
            if let Some(area) = self.driver.retired_out.take() {
                self.inbox.set_phase(PHASE_RETIRING);
                return ServeExit::Stopped {
                    retired: Some(area),
                    reply: None,
                    drop_done: None,
                };
            }
            if let Some(reason) = self.inbox.failure() {
                // The application panicked in the standby, on the follower
                // thread. The standby is what the next engine would be
                // copied from, so this replica takes no further part in its
                // group either (D356).
                self.fail(format!("the partition failed: {reason}"));
                failed = true;
                break;
            }
            // Step N1: resident take-in under its own panic guard so a failure
            // in network/check/decode code never harms the replica.
            let n1_worked = if self.resident.is_mounted() {
                let poll_mode = if just_waited_in_poller {
                    PollMode::SkipPoll
                } else if never_sleeps
                    || force_poll
                    || idle == 0
                    || idle.is_multiple_of(IDLE_POLL_EVERY)
                {
                    PollMode::Poll
                } else {
                    PollMode::SkipPoll
                };
                just_waited_in_poller = false;
                force_poll = false;
                self.resident.take_in(&shared, self.id, poll_mode)
            } else {
                just_waited_in_poller = false;
                force_poll = false;
                false
            };
            // Step E: the replica's own turn, as without a resident.
            let worked = match catch_unwind(AssertUnwindSafe(|| self.turn())) {
                Ok(worked) => worked,
                Err(payload) => {
                    // What the application left behind cannot be trusted,
                    // and neither can the replica beside it. This replica
                    // takes no further part in its group, which goes on
                    // with the others (D356).
                    self.after_panic(&*payload);
                    failed = true;
                    break;
                }
            };
            self.report_stop();
            if let Some(area) = self.driver.retired_out.take() {
                self.inbox.set_phase(PHASE_RETIRING);
                return ServeExit::Stopped {
                    retired: Some(area),
                    reply: None,
                    drop_done: None,
                };
            }
            // Step N2: resident hand-out under its own panic guard.
            let n2_worked = if self.resident.is_mounted() {
                self.resident.hand_out(&shared, self.id)
            } else {
                false
            };
            let resident_pending = if self.resident.is_mounted() {
                self.resident.has_pending_work(&shared, self.id)
            } else {
                false
            };
            if n1_worked || worked || n2_worked || resident_pending {
                idle = 0;
                continue;
            }
            if never_sleeps {
                std::hint::spin_loop();
                continue;
            }
            let spin_limit = if self.resident.is_mounted() {
                shared.cfg.spin
            } else {
                spin
            };
            if idle < spin_limit {
                idle += 1;
                std::hint::spin_loop();
                continue;
            }
            #[cfg(test)]
            crate::trip::at(&self.shared, self.id, crate::trip::Place::Sleep);
            let base_wait = self.until_due().min(shared.cfg.max_sleep);
            if self.resident.is_mounted() {
                let Some(deadline) = self.resident.next_deadline(&shared, self.id) else {
                    idle = 0;
                    continue;
                };
                let wait = match deadline {
                    Some(at) => base_wait.min(at.saturating_duration_since(Instant::now())),
                    None => base_wait,
                };
                self.inbox.counts.before_sleep();
                me.sleeping.store(IN_POLL, Ordering::SeqCst);
                // Pairs with `PartShared::wake`, `PartShared::wake_noting`, and
                // `EdgePort::flush`.
                fence(Ordering::SeqCst);
                let Some(res_clear) = self.resident.prepare_sleep(&shared, self.id) else {
                    me.sleeping.store(AWAKE, Ordering::SeqCst);
                    idle = 0;
                    continue;
                };
                let waiting = !res_clear
                    || self.has_intake_work()
                    || self.inbox.has_any()
                    || (self.system.is_some() && shared.system.has_news())
                    || me.fence.has_news()
                    || self.tables.as_ref().is_some_and(PartitionTables::has_news)
                    || self.gossip.has_slot_dirty(self.id)
                    || me.resident.has_command();
                if !waiting && !shared.shutdown.load(Ordering::SeqCst) && !wait.is_zero() {
                    me.sleeps.in_poll.fetch_add(1, Ordering::Relaxed);
                    if !self.resident.wait(&shared, self.id, wait) {
                        self.inbox.counts.after_sleep();
                        me.sleeping.store(AWAKE, Ordering::SeqCst);
                        idle = 0;
                        continue;
                    }
                    self.inbox.counts.after_sleep();
                    just_waited_in_poller = true;
                } else {
                    force_poll = true;
                }
                me.sleeping.store(AWAKE, Ordering::SeqCst);
                if !self.resident.awake(&shared, self.id) {
                    idle = 0;
                }
            } else {
                self.inbox.counts.before_sleep();
                me.sleeping.store(PARKED, Ordering::SeqCst);
                // Pairs with the fence in `PartShared::wake`: either this thread
                // sees what was handed to it, or whoever handed it sees that it
                // sleeps and unparks it.
                fence(Ordering::SeqCst);
                let waiting = self.has_intake_work()
                    || self.inbox.has_any()
                    || (self.system.is_some() && shared.system.has_news())
                    || me.fence.has_news()
                    || self.tables.as_ref().is_some_and(PartitionTables::has_news)
                    || self.gossip.has_slot_dirty(self.id)
                    || me.resident.has_command();
                if !waiting && !shared.shutdown.load(Ordering::SeqCst) && !base_wait.is_zero() {
                    me.sleeps.parked.fetch_add(1, Ordering::Relaxed);
                    std::thread::park_timeout(base_wait);
                    self.inbox.counts.after_sleep();
                }
                me.sleeping.store(AWAKE, Ordering::SeqCst);
            }
        }
        if failed {
            ServeExit::Failed
        } else {
            ServeExit::Shutdown
        }
    }

    fn leader_admin_for_node(&self, leader: Option<u16>) -> Option<String> {
        let node = leader?;
        self.replica
            .group_record()
            .members
            .address_of(node, AddressUse::Admin)
            .map(str::to_string)
    }

    fn leader_admin_for(&self, err: &ChangeError) -> Option<String> {
        match err {
            ChangeError::NotPrimary { leader } => self.leader_admin_for_node(*leader),
            _ => None,
        }
    }

    fn build_active_members(&mut self) -> ActiveMembers {
        let sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive: &self.archive,
            transfer: &self.transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig: self.driver.last_pub_sig,
        };
        self.driver.build_active_members(&self.replica, &sink)
    }

    fn publish_members(&mut self, force: bool) {
        let now = self.now();
        let prev_pub_sig = self.driver.last_pub_sig;
        let mut sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive: &self.archive,
            transfer: &self.transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig,
        };
        self.driver
            .publish_members(&self.replica, now, self.tick_every, force, &mut sink);
    }

    /// Processes control requests arriving while a replica is mounted: refuses
    /// duplicate `Start` and premature `Forget`, handles live membership
    /// queries/changes/drops atomically on this thread, and yields on `Stop`
    /// or `DropLearner`.
    fn handle_cmd(&mut self) -> Option<ServeExit> {
        while let Some(cmd) = self.inbox.take_cmd() {
            match cmd {
                PartCmd::Start(start) => {
                    let _ = start.ready.send(Err(RuntimeError::Config(format!(
                        "partition {} already has a running replica",
                        self.id
                    ))));
                }
                PartCmd::Forget { reply } => {
                    let _ = reply.send(Err(RuntimeError::Config(format!(
                        "partition {} replica is still running; stop or retire it before \
                         forgetting",
                        self.id
                    ))));
                }
                PartCmd::Stop { retired, reply } => {
                    return Some(ServeExit::Stopped {
                        retired,
                        reply: Some(reply),
                        drop_done: None,
                    });
                }
                PartCmd::Members { reply } => {
                    let active = self.build_active_members();
                    let snap = PartitionMembers {
                        partition: self.id,
                        cluster_id: self.cluster_id,
                        node: self.replica.config().replica,
                        state: PartitionSlotState::Active(Box::new(active.clone())),
                    };
                    self.published_node
                        .set_slot(self.id, PartitionSlotState::Active(Box::new(active)));
                    let _ = reply.send(snap);
                }
                PartCmd::Change {
                    change,
                    hold,
                    reply,
                } => {
                    let now = self.now();
                    let result = self
                        .replica
                        .change(now, change, hold, &mut self.out)
                        .map_err(|error| MembershipError::Change {
                            leader_admin: self.leader_admin_for(&error),
                            error,
                        });
                    self.after();
                    self.publish_members(true);
                    let _ = reply.send(result);
                }
                PartCmd::DropChange { expected, reply } => {
                    let result = if let Some(exp) = expected {
                        if self.replica.role() != Role::Primary {
                            let leader = self.replica.leader();
                            Err(MembershipError::Change {
                                leader_admin: self.leader_admin_for_node(leader),
                                error: ChangeError::NotPrimary { leader },
                            })
                        } else {
                            let info = self.replica.members();
                            if info.open_entry.is_none()
                                && let Some(pending) = &info.pending
                                && !exp.matches(&pending.change)
                            {
                                Err(MembershipError::ChangeMismatch {
                                    detail: format!(
                                        "registered change on partition {} does not match \
                                         expected change",
                                        self.id
                                    ),
                                })
                            } else {
                                self.replica.drop_change(&mut self.out).map_err(|error| {
                                    MembershipError::Change {
                                        leader_admin: self.leader_admin_for(&error),
                                        error,
                                    }
                                })
                            }
                        }
                    } else {
                        self.replica.drop_change(&mut self.out).map_err(|error| {
                            MembershipError::Change {
                                leader_admin: self.leader_admin_for(&error),
                                error,
                            }
                        })
                    };
                    self.after();
                    self.publish_members(true);
                    let _ = reply.send(result);
                }
                PartCmd::ClearPendingChangeForTest { reply } => {
                    let cleared = self.replica.clear_pending_change_for_test();
                    self.after();
                    self.publish_members(true);
                    let _ = reply.send(cleared);
                }
                PartCmd::CheckJoin { incoming, reply } => {
                    let result = match self.replica.check_join(&incoming) {
                        Ok(JoinDecision::ExistingLearner { stint }) => {
                            Ok(JoinActiveCheck::ExistingLearner {
                                stint,
                                learner_move: self.learner_move,
                            })
                        }
                        Ok(JoinDecision::Fresh | JoinDecision::ReplaceRetired) => {
                            Err(MembershipError::Busy(format!(
                                "partition {} currently has a running replica",
                                self.id
                            )))
                        }
                        Err(err) => Err(MembershipError::Join(err)),
                    };
                    let _ = reply.send(result);
                }
                PartCmd::DropLearner {
                    stint,
                    expected_move,
                    reply,
                } => {
                    if let Err(error) = self.replica.can_drop_partition() {
                        let _ = reply.send(Err(MembershipError::Change {
                            error,
                            leader_admin: None,
                        }));
                        continue;
                    }
                    if self.replica.member_role() != MemberRole::Learner {
                        let _ = reply.send(Err(MembershipError::Change {
                            error: ChangeError::DropRefusedMember,
                            leader_admin: None,
                        }));
                        continue;
                    }
                    if let Some(want_stint) = stint
                        && self.replica.stint() != want_stint
                    {
                        let _ = reply.send(Err(MembershipError::DropRefused(format!(
                            "learner stint {} does not match requested stint {want_stint}",
                            self.replica.stint()
                        ))));
                        continue;
                    }
                    if let Some(want_move) = expected_move
                        && self.learner_move.map(|m| m.move_for) != Some(want_move)
                    {
                        let _ = reply.send(Err(MembershipError::DropRefused(
                            "learner move record does not match the move being cancelled"
                                .to_string(),
                        )));
                        continue;
                    }
                    self.inbox.set_phase(PHASE_RETIRING);
                    return Some(ServeExit::Stopped {
                        retired: None,
                        reply: None,
                        drop_done: Some(reply),
                    });
                }
                PartCmd::AcceptLoss { reply } => {
                    let now = self.now();
                    let prev_len = self.replica.incarnation_changes().len();
                    let result = self.replica.accept_loss(now, &mut self.out).map(|()| {
                        let decided = self
                            .replica
                            .incarnation_changes()
                            .get(prev_len..)
                            .and_then(|s| s.last().copied());
                        AcceptLossResult {
                            partition: self.id,
                            durable_head: self.replica.head(),
                            commit: self.replica.commit(),
                            incarnation: self.replica.incarnation(),
                            decided,
                        }
                    });
                    self.after();
                    self.publish_memory(now, true);
                    let _ = reply.send(result);
                }
                PartCmd::BlobWhole {
                    epoch,
                    view,
                    node,
                    stint,
                    nonce,
                } => {
                    let now = self.now();
                    if self.replica.note_blob_whole(
                        now,
                        epoch,
                        view,
                        node,
                        stint,
                        nonce,
                        &mut self.out,
                    ) {
                        self.after();
                    }
                }
                PartCmd::TransferLeadership { target, reply } => {
                    let now = self.now();
                    let result = match self.replica.transfer_leadership(target, now, &mut self.out)
                    {
                        Ok(status) => {
                            self.after();
                            Ok(status)
                        }
                        Err(error) => {
                            let leader = self.replica.leader();
                            let leader_admin = self.leader_admin_for_node(leader);
                            Err(MembershipError::Transfer {
                                error,
                                leader,
                                leader_admin,
                            })
                        }
                    };
                    let _ = reply.send(result);
                }
                PartCmd::ViewRebuildContext { reply } => {
                    let first = self.replica.base().next();
                    let local = self.replica.config().replica;
                    let peers: Vec<u16> = self
                        .replica
                        .group_record()
                        .members
                        .iter()
                        .map(|m| m.node)
                        .filter(|&node| node != local)
                        .collect();
                    let _ = reply.send((first, peers));
                }
            }
        }
        None
    }

    /// Stops this mounted replica cleanly: steps down the engine so every
    /// in-flight client request receives `NotLeader` (no leader), flushes any
    /// waiting read-barrier queries and system writes as `NotLeader`, closes
    /// and drains `rx` with `NotLeader`, leaving `rx` closed with `no_replica`
    /// set until [`Self::into_shell`] finishes dropping `Member` and `Replica`.
    fn stop_replica(&mut self) {
        self.resident
            .detach(&self.shared, self.id, ResidentExit::EngineStopped);
        if let Some(mut pending) = self.shared.parts[self.id as usize].resident.take_pending() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                pending.resident.close(ResidentClose::Immediate);
            }));
            let _ = catch_unwind(AssertUnwindSafe(|| {
                drop(pending.resident);
            }));
            pending.done.complete(ResidentExit::EngineStopped);
        }
        if let Some(lead) = &self.sink_lead {
            lead.set_view(0);
        }
        self.catch_up = None;
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if let Some(engine) = self.member.engine_mut() {
                engine.step_down(None);
            }
            // Deliver already-decided answers plus all `NotLeader` refusals
            // and subscription ends produced by `step_down(None)`.
            self.release();
            // Flush any read-barrier queries still held inside `Member`
            // outside the engine (`engine` is already stopped so `halt` is a
            // no-op on it), rewriting their refusals to `NotLeader`.
            self.member
                .halt("this node stopped its replica of the partition");
            let mut release_now = None;
            while let Some((token, outcome, incarnation, release)) = self.member.next_released() {
                let outcome = match outcome {
                    Outcome::Refused(_) => Outcome::Refused(no_replica()),
                    other => other,
                };
                let released = Some(EdgeRelease {
                    incarnation,
                    release,
                });
                self.deliver(token, outcome, released, &mut release_now);
            }
            if let Some(tables) = &mut self.tables {
                tables.on_leave(&mut self.member);
            }
        }));
        if let Some(side) = self.system.as_mut() {
            let refusal = no_replica();
            side.refuse_all(&refusal);
            if self.shared.system.has_news() {
                for write in self.shared.system.take_writes() {
                    let _ = write.answer.try_send(Err(refusal.clone()));
                }
            }
        }
        {
            let refusal = no_replica();
            self.fence.refuse_all(&refusal);
            let slot = &self.shared.parts[self.id as usize].fence;
            if slot.has_news() {
                for write in slot.take_writes() {
                    let _ = write.answer.try_send(Err(refusal.clone()));
                }
            }
        }
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        // Mark `no_replica` before closing `rx` so any concurrent sender that
        // observes the closed queue gets `NotLeader` with no leader.
        me.leads.store(false, Ordering::Release);
        me.no_replica.store(true, Ordering::SeqCst);
        let mut staged_left = Vec::new();
        self.drain_staged_requests(&mut staged_left);
        for request in staged_left {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                self.refuse(request, no_replica());
            }));
        }
        let mut left = Vec::new();
        self.rx.close(|request| left.push(request));
        let had_left = !left.is_empty();
        let mut embedded = 0usize;
        for request in left {
            embedded += usize::from(from_embedding(&request));
            let _ = catch_unwind(AssertUnwindSafe(|| {
                self.refuse(request, no_replica());
            }));
        }
        if had_left {
            shared.taken_from_queue(self.id, embedded);
        }
        me.stats.store(&EngineStats::default());
        me.incarnation.store(0, Ordering::Release);
        self.inbox.set_replay_low_water(Lsn::ZERO);
        self.inbox.clear_health_and_metrics();
        self.wake_edges();
    }

    /// Drops `Replica`, `Member`, and all per-incarnation state, returning the
    /// reusable slot shell for the empty-slot second loop.
    fn into_shell(mut self) -> PartShell<A, H> {
        self.inbox.clear_health_and_metrics();
        self.peers.clear();
        self.peers.shrink_to(64);
        self.dones.clear();
        self.dones.shrink_to(64);
        self.touched.clear();
        self.touched.shrink_to(16);
        let (send_queue, send_batch) = self.driver.take_send_buffers();
        PartShell {
            id: self.id,
            cluster_id: self.cluster_id,
            shared: self.shared,
            inbox: self.inbox,
            rx: self.rx,
            links: self.links,
            disk: self.disk,
            hooks: self.hooks,
            clone_hooks: self.clone_hooks,
            peers: self.peers,
            dones: self.dones,
            touched: self.touched,
            send_queue,
            send_batch,
            swept: self.swept,
            address_book: self.address_book,
            published_node: self.published_node,
            transfer: self.transfer,
            gossip: self.gossip,
            resident: self.resident,
        }
    }

    /// After the application panicked: refuses every request with the
    /// reason, as a single node whose partition stopped does, until the
    /// runtime shuts down. The replica is not driven again, and what its
    /// peers send is dropped unread.
    fn refuse_while_stopped(&mut self) {
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let reason = lock(&me.reason)
            .clone()
            .unwrap_or_else(|| "the partition failed".to_string());
        self.refuse_system(&Refusal::new(RefusalCode::Stopped, reason.clone()));
        self.disk.stop();
        while !shared.shutdown.load(Ordering::Relaxed) {
            let _ = self.inbox.take_peers(&mut self.peers);
            self.peers.clear();
            self.inbox.clear_disk();
            let _ = self.inbox.take_answer();
            if let Some(tables) = &mut self.tables {
                tables.drain_stopped();
            }
            let (mut refused, mut embedded) = (false, 0);
            let mut staged_left = Vec::new();
            self.drain_staged_requests(&mut staged_left);
            for request in staged_left {
                self.refuse(request, Refusal::new(RefusalCode::Stopped, reason.clone()));
                refused = true;
            }
            let mut pulled = false;
            while let Some(request) = self.rx.pop() {
                embedded += usize::from(from_embedding(&request));
                self.refuse(request, Refusal::new(RefusalCode::Stopped, reason.clone()));
                refused = true;
                pulled = true;
            }
            if pulled {
                // The embedding program's places come back, and its drops
                // that wait come in to be refused too.
                shared.taken_from_queue(self.id, embedded);
            }
            self.wake_edges();
            if refused {
                continue;
            }
            me.sleeping.store(PARKED, Ordering::SeqCst);
            // Pairs with the fence in `PartShared::wake`, as in `run`.
            fence(Ordering::SeqCst);
            if !self.has_queued_requests() && !shared.shutdown.load(Ordering::SeqCst) {
                std::thread::park_timeout(shared.cfg.max_sleep);
            }
            me.sleeping.store(AWAKE, Ordering::SeqCst);
        }
    }

    /// How long until the replica's next tick, the engine's next timer, the
    /// next try at building an engine, or the next look at subscriptions
    /// catching up.
    fn until_due(&self) -> Duration {
        let now_mono = self.now();
        let mut wait = Duration::from_nanos(
            self.next_tick
                .min(self.next_placement_check_at)
                .saturating_sub(now_mono),
        );
        if let Some(at) = self.member.engine().and_then(|e| e.next_timer()) {
            let now = self.shared.clock.wall();
            wait = wait.min(Duration::from_nanos(at.0.saturating_sub(now.0)));
        }
        if let Some(at) = self.driver.retry_at {
            wait = wait.min(Duration::from_nanos(at.saturating_sub(now_mono)));
        }
        if self.catch_up.as_ref().is_some_and(|f| !f.is_empty()) {
            wait = wait.min(self.shared.cfg.follower_idle);
        }
        if self.shared.pins.is_some() && self.member.engine().is_some() {
            let every = u64::try_from(self.shared.cfg.sweep_every.as_nanos())
                .unwrap_or(u64::MAX)
                .max(MIN_TICK);
            let due = self.last_commit_at.saturating_add(every);
            wait = wait.min(Duration::from_nanos(due.saturating_sub(self.now())));
        }
        wait
    }

    /// Whether requests can be taken: always without an engine, since the
    /// member then refuses them at once.
    fn can_accept(&self) -> bool {
        self.member.engine().is_none_or(|e| e.can_accept())
    }

    fn has_queued_requests(&self) -> bool {
        !self.rx.is_empty()
            || self.drr.as_ref().is_some_and(|d| !d.is_empty())
            || self
                .priority_admission
                .as_ref()
                .is_some_and(|pa| !pa.is_empty())
    }

    fn has_intake_work(&self) -> bool {
        (self.can_accept() && self.has_queued_requests())
            || ((self.drr.is_some() || self.priority_admission.is_some()) && !self.rx.is_empty())
    }

    fn drain_staged_requests(&mut self, left: &mut Vec<Request<A>>) {
        if let Some(drr) = &mut self.drr {
            drr.drain_all(|tagged| left.push(tagged.item));
        }
        if let Some(pa) = &mut self.priority_admission {
            pa.drain_all(|request| left.push(request));
        }
        for (_, staged) in self.staged_subscribes.drain() {
            left.extend(staged.ends);
        }
    }

    fn take_end(
        &mut self,
        request: Request<A>,
        now: Nanos,
    ) -> Option<(Request<A>, Option<Token<A>>)> {
        match &request {
            Request::Unsubscribe { to, .. } | Request::Drop { to, .. } => {
                match self.staged_subscribes.get_mut(to) {
                    Some(staged) => staged.ends.push(request),
                    None => self.offer_end(request, now),
                }
                None
            }
            Request::Subscribe { to, .. } => {
                let to = to.clone();
                Some((request, Some(to)))
            }
            _ => Some((request, None)),
        }
    }

    fn staged(&mut self, token: Option<Token<A>>) {
        if let Some(token) = token {
            self.staged_subscribes
                .entry(token)
                .or_insert_with(|| StagedSubscribe {
                    subscribes: 0,
                    ends: Vec::new(),
                })
                .subscribes += 1;
        }
    }

    fn unstage(&mut self, request: &Request<A>) -> Vec<Request<A>> {
        let Request::Subscribe { to, .. } = request else {
            return Vec::new();
        };
        let Some(staged) = self.staged_subscribes.get_mut(to) else {
            return Vec::new();
        };
        staged.subscribes -= 1;
        if staged.subscribes > 0 {
            return Vec::new();
        }
        self.staged_subscribes
            .remove(to)
            .map(|staged| staged.ends)
            .unwrap_or_default()
    }

    fn offer_end(&mut self, request: Request<A>, now: Nanos) {
        self.offer(request, now);
    }

    /// Gives the member the time, noting first how many requests had been
    /// sent by then, as a single node's partition does: a request taken
    /// past that count is decided at a new reading, never at a time from
    /// before it was sent.
    fn read_time(&mut self) {
        self.sent_by_time = self.shared.parts[self.id as usize].sent();
        let wall = self.shared.clock.wall().max(self.swept);
        self.member.set_time(wall);
        self.replica.set_wall(wall.0 / 1_000_000);
    }

    /// Delivers any pending durable snapshot note to [`Replica::note_time`]
    /// and updates the published status when a note ran or `unnoted_base` moved.
    fn apply_notes(&mut self) {
        let note = self.inbox.take_note();
        let engine_fence = self.member.engine().map(|e| e.read_only_fence().stats());
        let prev_pub_sig = self.driver.last_pub_sig;
        let mut sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive: &self.archive,
            transfer: &self.transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig,
        };
        self.driver.apply_notes(
            &mut self.replica,
            &mut self.out,
            note,
            engine_fence,
            &mut sink,
        );
    }

    /// Reads the peer links' negotiated protocol versions and forwards any
    /// changes to [`Replica::set_peer_version`].
    fn sync_peer_versions(&mut self) {
        self.driver
            .sync_peer_versions_and_caps(&mut self.replica, &*self.links, &mut self.out);
    }

    /// Publishes replicated-memory statistics when memory acknowledgements are
    /// configured, exposed, in a nonzero incarnation, or explicitly forced.
    fn publish_memory(&mut self, now: Nanos, force: bool) {
        let prev_pub_sig = self.driver.last_pub_sig;
        let mut sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive: &self.archive,
            transfer: &self.transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig,
        };
        self.driver
            .publish_memory(&mut self.replica, now, force, &mut sink);
    }

    /// One round of work. Returns whether there was any.
    fn turn(&mut self) -> bool {
        self.inbox.take_disk(&mut self.dones);
        let peer_counts = self.inbox.take_peers(&mut self.peers);
        // Read once what arrived is taken: under leases, a backup's promise
        // runs from a time after every message it answers arrived (D382).
        let now = self.now();
        self.read_time();
        self.apply_notes();
        self.count_taken(peer_counts);
        let mut worked = false;
        if let Some(tables) = &mut self.tables {
            // Hand incoming versions and loads to the engine (or drain
            // stragglers while no engine is mounted) before any tick runs.
            worked |= tables.before_group(self.member.engine_mut());
        }
        if !self.streaming_enabled && self.inbox.streaming_snapshots() {
            self.streaming_enabled = true;
            self.replica.set_streaming_snapshots(true);
            if let Some((lsn, off)) = self.inbox.take_resumed_transfer_hint() {
                self.replica.set_resumed_transfer_hint(lsn, off);
            }
        }
        self.inbox.take_snap_dones(&mut self.snap_dones);
        while let Some(done) = self.snap_dones.pop_front() {
            self.replica.snap_done(now, done, &mut self.out);
            self.after();
            worked = true;
        }
        while let Some((done, _)) = self.dones.pop_front() {
            self.driver
                .handle_disk_done(&mut self.replica, &mut self.out, now, done, &*self.links);
            self.after();
            worked = true;
        }
        {
            let me = &self.shared.parts[self.id as usize];
            let stalled = me.stall.is_marked()
                || (me.stall.is_busy()
                    && me
                        .stall
                        .exceeded(Instant::now(), self.shared.cfg.stall_after));
            if stalled != self.replica.is_disk_stalled() {
                self.replica.set_disk_stalled(now, stalled, &mut self.out);
                self.after();
                worked = true;
            }
        }
        while let Some((version, message)) = self.peers.pop_front() {
            let transfer = &self.transfer;
            self.driver.prepare_peer_message(
                &mut self.replica,
                version,
                &message,
                |from, store| {
                    if let Some(xfer) = transfer {
                        let _ = xfer.on_peer_store_position(from, store);
                    }
                },
            );
            self.replica.receive(now, message, &mut self.out);
            self.after();
            worked = true;
        }
        if let Some(copied) = self.inbox.take_answer() {
            self.copied(copied);
            worked = true;
        }
        if now >= self.next_tick {
            self.next_tick = now + self.tick_every;
            self.sync_peer_versions();
            self.replica.tick(now, &mut self.out);
            self.after();
            self.publish_memory(now, true);
            self.address_book
                .sweep_farewells(Instant::now(), &*self.links);
            self.gossip.maybe_tick_digest(now, &*self.links);
            if let Some(ref xfer) = self.transfer {
                let _ = xfer.check_pacing_time(now);
            }
        }
        if self.driver.take_due_retry(now) {
            self.after();
        }
        self.keep(now);
        let stepped_down = {
            let prev_pub_sig = self.driver.last_pub_sig;
            let sink = PartStepSink {
                id: self.id,
                shared: &self.shared,
                inbox: &self.inbox,
                links: &*self.links,
                address_book: &self.address_book,
                published_node: &self.published_node,
                sink_lead: &self.sink_lead,
                archive: &self.archive,
                transfer: &self.transfer,
                last_commit: &mut self.last_commit,
                last_commit_at: &mut self.last_commit_at,
                learner_move: &mut self.learner_move,
                prev_pub_sig,
            };
            self.driver.step_want_core_wait(
                &mut self.replica,
                &self.member,
                &mut self.out,
                now,
                &sink,
            )
        };
        if stepped_down {
            self.after();
            worked = true;
        }
        // Read again for the requests: a query that a primary answers under
        // its backups' leases is answered as of this time, so the margin
        // for drift need not cover the work above (D382).
        let mut now = self.now();
        let (mut taken, mut embedded) = (0, 0);
        if self.priority_admission.is_some() {
            let pull_limit = self
                .shared
                .cfg
                .request_queue
                .max(self.shared.cfg.intake_burst.saturating_mul(4))
                .max(64);
            let mut pulled = 0usize;
            while pulled < pull_limit {
                let Some(request) = self.rx.pop() else { break };
                pulled += 1;
                embedded += usize::from(from_embedding(&request));
                let Some((request, subscribe)) = self.take_end(request, now) else {
                    continue;
                };
                let ns = request_namespace(&request);
                let class = request_admission_class(&request);
                let crit = request_write_criticality(&request);
                let admit_res = self
                    .priority_admission
                    .as_mut()
                    .expect("priority_admission checked Some")
                    .admit_with_criticality(class, crit, ns, 0, request);
                match admit_res {
                    Ok(()) => self.staged(subscribe),
                    Err(err) => {
                        let refusal = err.to_refusal(self.shared.cfg.engine.retry_after_ms);
                        self.refuse(err.into_item(), refusal);
                        worked = true;
                    }
                }
            }
            if pulled > 0 {
                self.shared.taken_from_queue(self.id, embedded);
            }
            let can_accept = self.can_accept();
            if let Some(mut cursor) = begin_priority_admission_tick(
                self.priority_admission
                    .as_mut()
                    .expect("priority_admission checked Some"),
                self.shared.cfg.intake_burst,
                can_accept,
            ) {
                while taken < self.shared.cfg.intake_burst && self.can_accept() {
                    let Some((request, _class)) = self
                        .priority_admission
                        .as_mut()
                        .expect("priority_admission checked Some")
                        .next_for_tick(&mut cursor)
                    else {
                        break;
                    };
                    let ends = self.unstage(&request);
                    if self.shared.parts[self.id as usize].taken() > self.sent_by_time {
                        self.read_time();
                        now = self.now();
                    }
                    self.offer(request, now);
                    taken += 1;
                    for end in ends {
                        self.offer_end(end, now);
                    }
                }
                let _report = self
                    .priority_admission
                    .as_mut()
                    .expect("priority_admission checked Some")
                    .finish_tick(cursor);
            }
            worked |= pulled > 0 || taken > 0;
        } else if self.drr.is_some() {
            let pull_limit = self
                .shared
                .cfg
                .request_queue
                .max(self.shared.cfg.intake_burst.saturating_mul(4))
                .max(64);
            let mut pulled = 0usize;
            while pulled < pull_limit {
                let Some(request) = self.rx.pop() else { break };
                pulled += 1;
                embedded += usize::from(from_embedding(&request));
                let Some((request, subscribe)) = self.take_end(request, now) else {
                    continue;
                };
                let ns = request_namespace(&request);
                let push_res = self
                    .drr
                    .as_mut()
                    .expect("drr checked Some")
                    .push(TaggedCommand::new(ns, request));
                match push_res {
                    Ok(()) => self.staged(subscribe),
                    Err(err) => {
                        let refusal = Refusal::overloaded(self.shared.cfg.engine.retry_after_ms);
                        self.refuse(err.into_item(), refusal);
                        worked = true;
                    }
                }
            }
            if pulled > 0 {
                self.shared.taken_from_queue(self.id, embedded);
            }
            while taken < self.shared.cfg.intake_burst && self.can_accept() {
                let Some(tagged) = self.drr.as_mut().expect("drr checked Some").pop() else {
                    break;
                };
                let request = tagged.item;
                let ends = self.unstage(&request);
                if self.shared.parts[self.id as usize].taken() > self.sent_by_time {
                    self.read_time();
                    now = self.now();
                }
                self.offer(request, now);
                taken += 1;
                for end in ends {
                    self.offer_end(end, now);
                }
            }
            worked |= pulled > 0 || taken > 0;
        } else {
            while taken < self.shared.cfg.intake_burst && self.can_accept() {
                let Some(request) = self.rx.pop() else { break };
                if self.shared.parts[self.id as usize].taken() > self.sent_by_time {
                    self.read_time();
                    now = self.now();
                }
                embedded += usize::from(from_embedding(&request));
                self.offer(request, now);
                taken += 1;
            }
            if taken > 0 {
                // The places of the embedding program's requests come back, once
                // for the turn.
                self.shared.taken_from_queue(self.id, embedded);
            }
        }
        // The system records written meanwhile go into the batch too.
        let wrote = self.system.is_some() && self.take_system_writes();
        let fence_wrote = self.take_fence_writes();
        let stamped = self.shared.pins.is_some() && self.maybe_stamp(now);
        if taken > 0 || wrote || fence_wrote || stamped || self.member.engine().is_some() {
            // The engine decides what it was given and what its timers
            // asked for, and its batch goes to the replica.
            self.after();
        }
        worked |= taken > 0 || wrote || fence_wrote || stamped;
        if worked || self.tables.is_some() {
            // Before anything is handed out, so that whoever has an answer
            // reads counters that count its request.
            self.publish();
        }
        if let Some(tables) = &mut self.tables {
            let parked = self.member.engine().is_some() && self.published.parked > 0;
            if tables.after_group(self.member.engine_mut(), parked) {
                worked = true;
            }
        }
        if self.release() {
            self.publish();
            worked = true;
        }
        if self.catch_ups() {
            // What a subscriber caught up on lets the engine release what
            // it held for it, and may add topic mismatch counts.
            self.release();
            self.publish();
            worked = true;
        }
        if self.system.is_some() {
            worked |= self.settle_system();
        }
        worked |= self.settle_fence();
        let slot_changed = self.gossip.take_slot_dirty(self.id);
        let timer_due = now >= self.next_placement_check_at;
        if timer_due {
            self.next_placement_check_at = now.saturating_add(self.gossip.digest_interval());
        }
        if self.placement_eval_due || slot_changed || timer_due {
            self.placement_eval_due = false;
            if self.maybe_start_placement_correction(now) {
                worked = true;
            }
        }
        worked
    }

    fn is_normal_primary_for_correction(&self) -> bool {
        self.replica.role() == Role::Primary
            && self.replica.member_role() == MemberRole::Member
            && self.replica.leader() == Some(self.replica.config().replica)
            && !self.replica.is_crossing()
            && !self.replica.is_healing()
            && self.replica.is_anchored()
            && self.replica.members().open_entry.is_none()
    }

    fn is_confirmed_normal_primary_at(&self, epoch: u32, view: u64) -> bool {
        self.is_normal_primary_for_correction()
            && self.replica.epoch() == epoch
            && self.replica.view() == view
    }

    fn maybe_start_placement_correction(&mut self, now: Nanos) -> bool {
        if self.correction_read.is_some() || !self.is_normal_primary_for_correction() {
            return false;
        }
        let interval = self.gossip.digest_interval();
        if self
            .last_correction_start
            .is_some_and(|prev| now < prev.saturating_add(interval))
        {
            return false;
        }
        let Some(target_hash) = self.gossip.disagreeing_slot_hash(
            self.id,
            self.replica.group_record(),
            self.replica.view(),
            self.replica.leader(),
        ) else {
            return false;
        };
        let read_id = self.next_placement_read_id;
        self.next_placement_read_id = self.next_placement_read_id.saturating_add(1);
        self.last_correction_start = Some(now);
        let epoch = self.replica.epoch();
        let view = self.replica.view();
        if self.replica.read(now, read_id, &mut self.out).is_ok() {
            self.correction_read = Some(PendingPlacementCorrection {
                read_id,
                epoch,
                view,
                target_hash,
            });
            self.after();
            true
        } else {
            false
        }
    }

    /// On an idle primary while staged-blob sweeping is active, appends one
    /// empty record stamped with the engine's current time every `sweep_every`
    /// so every replica's pin horizon moves forward even with no client writes.
    fn maybe_stamp(&mut self, now: Nanos) -> bool {
        if self.member.engine().is_none() {
            self.last_commit_at = now;
            return false;
        }
        let commit = self.replica.commit();
        if commit > self.last_commit {
            self.last_commit = commit;
            self.last_commit_at = now;
            return false;
        }
        if self.replica.head() > commit {
            return false;
        }
        let every = u64::try_from(self.shared.cfg.sweep_every.as_nanos())
            .unwrap_or(u64::MAX)
            .max(MIN_TICK);
        if now.saturating_sub(self.last_commit_at) < every {
            return false;
        }
        self.last_commit_at = now;
        self.member.stamp().is_ok()
    }

    /// Partition 0: writes the system records waiting in their slot, if
    /// the replica is the primary with its engine up; refuses them
    /// otherwise, naming the primary when it is known. One relaxed load
    /// when there is nothing.
    fn take_system_writes(&mut self) -> bool {
        let system = &self.shared.system;
        let Some(side) = self.system.as_mut() else {
            return false;
        };
        if !system.has_news() {
            return false;
        }
        let view = self.replica.view();
        for write in system.take_writes() {
            match self.member.system(write.kind, &write.entries()) {
                Ok(lsn) => side.wait(view, lsn, write.answer),
                Err(refusal) => {
                    let _ = write.answer.try_send(Err(refusal));
                }
            }
        }
        true
    }

    /// Partition 0, at the end of a turn: answers the system records
    /// written that the group has committed in the view they were written
    /// in, refuses those of a view the replica left, and, while the feed is
    /// taken, publishes the replica's commit point and the time it
    /// confirmed with it, which the standby's freshness is judged on.
    fn settle_system(&mut self) -> bool {
        let Some(side) = self.system.as_mut() else {
            return false;
        };
        let replica = &self.replica;
        let answered = side.is_waiting()
            && side.settle(replica.view(), replica.commit(), || {
                Refusal::not_leader(replica.leader(), LEFT_VIEW)
                    .with_partition(replica.partition())
                    .with_route(Member::<A, Stamped<A>, H>::committed_route(replica))
            });
        if self.shared.system.feeding().is_some() {
            self.shared
                .system
                .confirm(replica.commit(), replica.confirmed());
        }
        answered
    }

    /// Partition 0, as its thread leaves or stops: every system record
    /// written and not yet answered, and every write still in the slot or
    /// sent from here on, is refused with `refusal`.
    fn refuse_system(&mut self, refusal: &Refusal) {
        if let Some(side) = self.system.as_mut() {
            side.refuse_all(refusal);
            self.shared.system.close(refusal);
        }
    }

    fn publish_fence(&mut self) {
        let engine_fence = self.member.engine().map(|e| e.read_only_fence().stats());
        let prev_pub_sig = self.driver.last_pub_sig;
        let mut sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive: &self.archive,
            transfer: &self.transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig,
        };
        self.driver
            .publish_fence(&self.replica, engine_fence, &mut sink);
    }

    fn take_fence_writes(&mut self) -> bool {
        let slot = &self.shared.parts[self.id as usize].fence;
        if !slot.has_news() {
            return false;
        }
        let view = self.replica.view();
        for write in slot.take_writes() {
            let res = if write.fenced {
                self.member
                    .fence_read_only(&mut self.replica, write.epoch, &mut self.out)
            } else {
                self.member
                    .unfence_read_only(&mut self.replica, write.epoch, &mut self.out)
            };
            match res {
                Ok(lsn) => self.fence.wait(view, lsn, write.answer),
                Err(refusal) => {
                    let _ = write.answer.try_send(Err(refusal));
                }
            }
        }
        self.publish_fence();
        true
    }

    fn settle_fence(&mut self) -> bool {
        if !self.fence.is_waiting() {
            return false;
        }
        let replica = &self.replica;
        let answered = self.fence.settle(replica.view(), replica.commit(), || {
            Refusal::not_leader(replica.leader(), LEFT_VIEW)
                .with_partition(replica.partition())
                .with_route(Member::<A, Stamped<A>, H>::committed_route(replica))
        });
        self.publish_fence();
        answered
    }

    fn refuse_fence(&mut self, refusal: &Refusal) {
        self.fence.refuse_all(refusal);
        self.shared.parts[self.id as usize].fence.close(refusal);
    }

    /// Counts what this turn took from the inbox: the messages, as the inbox
    /// counted them when they were taken, and the reports of the disk
    /// thread, with how long each waited. The clock is read once, and only
    /// in a turn that took a report.
    fn count_taken(&self, peer_counts: Option<(u64, u64)>) {
        let part = &self.inbox.counts.part;
        if let Some((delivered, refused)) = peer_counts
            && !self.peers.is_empty()
        {
            // A message is dropped only while others wait, so a turn that
            // took none has no drop to tell of either.
            part.delivered.store(delivered, Ordering::Relaxed);
            part.undelivered.store(refused, Ordering::Relaxed);
        }
        if self.dones.is_empty() {
            return;
        }
        let taken = Instant::now();
        for (_, ready) in &self.dones {
            part.done_wait.record(nanos_between(*ready, taken));
        }
        bump(&part.disk_done, self.dones.len() as u64);
    }

    /// Has the log released behind the standby's snapshots: the replica
    /// learns of the newest, durable, which it can send a peer, and releases
    /// what the one before it, the views and the sinks no longer need, as
    /// they asked through their readers (D366).
    fn keep(&mut self, now: Nanos) {
        self.step_erasure_gate();
        // Apply any snapshot discard reset before advertising `newest` so a
        // discarded stale snapshot is never re-advertised to peers.
        let reset_to = self.inbox.take_snapshot_reset();
        // Load `newest` (`Acquire`) before draining `pending_note` so any note
        // published before `newest.fetch_max` (`AcqRel`) is handed to
        // `Replica::note_time` before `snapshot_saved` and `release`.
        let newest = self.inbox.newest();
        self.apply_notes();
        let local_pos = self
            .inbox
            .standby_applied()
            .max(self.inbox.installed())
            .max(newest);
        let needs_snapshot = self.inbox.take_needs_snapshot()
            || (self.inbox.has_standby()
                && self.replica.base() > Lsn::ZERO
                && local_pos < self.replica.base());
        let destroyed_floor = self
            .erasure_gate
            .as_ref()
            .map_or(Lsn::ZERO, |g| g.destroyed_snapshot_floor(local_pos));
        let min_snapshot_lsn = self.inbox.erasure_snapshot_at().max(destroyed_floor);
        let release_allowed = !self.shared.release_hold.is_held();
        let archive = &self.archive;
        let transfer = &self.transfer;
        let prev_pub_sig = self.driver.last_pub_sig;
        let mut sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive,
            transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig,
        };
        self.driver.keep_replica(
            &mut self.replica,
            &self.member,
            &mut self.out,
            now,
            newest,
            reset_to,
            needs_snapshot,
            min_snapshot_lsn,
            local_pos,
            release_allowed,
            |mut wanted| {
                if let Some(arch) = archive {
                    wanted = arch.clamp_release_before(wanted);
                }
                if let Some(xfer) = transfer {
                    let floor = xfer.log_truncation_floor();
                    if floor > 0 {
                        wanted = wanted.min(Lsn(floor.saturating_add(1)));
                    }
                }
                wanted
            },
            &mut sink,
        );
        self.inbox
            .set_log_batches(self.replica.batches().count() as u64);
        if !self.out.is_empty() {
            self.after();
        }
    }

    /// Scans newly committed WAL records into [`RuntimeErasureGate`], steps key
    /// tombstoning/destruction, and updates any Rule-6 peer snapshot floor
    /// ahead of raising `ReadPoint`.
    fn step_erasure_gate(&mut self) {
        let Some(gate) = self.erasure_gate.as_mut() else {
            return;
        };
        let up_to = self.replica.commit().min(self.replica.readable());
        if up_to > gate.max_scanned_lsn()
            && let Ok(mut reader) = (self.open)()
        {
            gate.scan_with_reader(
                reader.as_mut(),
                up_to,
                &*self.shared.app,
                self.shared.placement.rule(),
            );
        }
        gate.step(
            self.replica.commit(),
            self.replica.replay_low_water(),
            &*self.shared.clock,
        );
        self.replica
            .set_want_low_water(gate.has_entries(), &mut self.out);
        let local_pos = self
            .inbox
            .standby_applied()
            .max(self.inbox.installed())
            .max(self.inbox.newest());
        let floor = gate.destroyed_snapshot_floor(local_pos);
        if floor > local_pos {
            self.inbox.request_erasure_snapshot_at(floor);
        }
    }

    /// Brings the member in line with the replica after a call into it,
    /// then carries out what the replica asked for, in order.
    fn after(&mut self) {
        self.step_erasure_gate();
        let now = self.now();
        let mut disk = DiskQueueSink(&self.disk);
        let prev_pub_sig = self.driver.last_pub_sig;
        let mut sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive: &self.archive,
            transfer: &self.transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig,
        };
        let summary = self.driver.after(
            &mut self.replica,
            &mut self.member,
            &mut self.out,
            now,
            &*self.links,
            &mut disk,
            &mut sink,
        );
        let counters = self.replica.counters();
        self.inbox.set_election_stats(
            self.replica.view(),
            counters.view_changes,
            counters.pre_votes,
        );
        if self.replica.has_events() {
            let mut evs = Vec::new();
            self.replica.take_events(&mut evs);
            for ev in evs {
                emit_replica_event(&self.shared, self.id, ev);
            }
        }
        if self.streaming_enabled {
            let mut ops = std::mem::take(&mut self.snap_ops_buf);
            self.replica.take_snap_ops(&mut ops);
            for op in ops.drain(..) {
                match op {
                    SnapOp::Read {
                        req_id,
                        to,
                        lsn,
                        offset,
                        len,
                        non_member: _,
                    } => {
                        if let (Some(workers), Some(xfer)) =
                            (self.inbox.transfer_workers(), self.transfer.as_ref())
                        {
                            let weak = Arc::downgrade(&self.shared);
                            let pid = self.id as usize;
                            let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                                if let Some(s) = weak.upgrade() {
                                    s.parts[pid].wake();
                                }
                            });
                            workers.submit_read(
                                self.shared.clock.clone(),
                                wake,
                                self.inbox.clone(),
                                xfer.clone(),
                                req_id,
                                to,
                                lsn,
                                offset,
                                len,
                            );
                        } else {
                            self.inbox.push_snap_done(SnapDone::Read {
                                req_id,
                                total: 0,
                                bytes: Bytes::new(),
                            });
                            self.shared.parts[self.id as usize].wake();
                        }
                    }
                    SnapOp::Write {
                        req_id,
                        id,
                        offset,
                        bytes,
                    } => {
                        if let (Some(workers), Some(xfer)) =
                            (self.inbox.transfer_workers(), self.transfer.as_ref())
                        {
                            let job_gen = xfer.cancel_gen();
                            let weak = Arc::downgrade(&self.shared);
                            let pid = self.id as usize;
                            let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                                if let Some(s) = weak.upgrade() {
                                    s.parts[pid].wake();
                                }
                            });
                            workers.submit_write(
                                self.shared.clock.clone(),
                                wake,
                                self.inbox.clone(),
                                xfer.clone(),
                                job_gen,
                                req_id,
                                id,
                                offset,
                                bytes,
                            );
                        } else {
                            self.inbox.push_snap_done(SnapDone::Written {
                                req_id,
                                id,
                                outcome: SnapWriteOutcome::Failed,
                            });
                            self.shared.parts[self.id as usize].wake();
                        }
                    }
                    SnapOp::Install { req_id, id } => {
                        self.inbox.push_snap_install(req_id, id);
                        if let Some(follower) =
                            self.shared.parts[self.id as usize].catch_up.follower.get()
                        {
                            follower.unpark();
                        }
                    }
                    SnapOp::CancelReceive => {
                        if let Some(ref xfer) = self.transfer {
                            xfer.bump_cancel_gen();
                        }
                        self.inbox.push_snap_cancel();
                        if let Some(follower) =
                            self.shared.parts[self.id as usize].catch_up.follower.get()
                        {
                            follower.unpark();
                        }
                    }
                    _ => {}
                }
            }
            self.snap_ops_buf = ops;
        }
        self.inbox
            .set_log_batches(self.replica.batches().count() as u64);
        self.publish_fence();
        self.step_erasure_gate();
        if let Some(failed_id) = summary.placement_read_failed
            && self.correction_read.is_some_and(|c| c.read_id == failed_id)
        {
            self.correction_read = None;
        }
        if let Some(c) = self.correction_read
            && !self.is_confirmed_normal_primary_at(c.epoch, c.view)
        {
            self.correction_read = None;
        }
        if summary.gossip_dirty {
            self.gossip.note_partition(
                self.id,
                self.replica.group_record(),
                self.replica.view(),
                self.replica.leader(),
                &*self.links,
            );
            self.placement_eval_due = true;
        }
        if let Some(ready_id) = summary.placement_read_ready
            && let Some(c) = self.correction_read.filter(|c| c.read_id == ready_id)
        {
            self.correction_read = None;
            if self.is_confirmed_normal_primary_at(c.epoch, c.view) {
                self.gossip.confirm_partition_correction(
                    self.id,
                    self.replica.group_record(),
                    self.replica.view(),
                    self.replica.leader(),
                    c.target_hash,
                    &*self.links,
                );
            }
        }
        if summary.archive_meta_dirty
            && let Some(ref arch) = self.archive
        {
            let role = if self.replica.role() == Role::Primary {
                ArchiveRole::Primary
            } else {
                ArchiveRole::Backup
            };
            arch.note_meta(role, self.archive_ctx(), self.archive_peers());
        }
        let prev_pub_sig = self.driver.last_pub_sig;
        let mut sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive: &self.archive,
            transfer: &self.transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig,
        };
        self.driver.finish_after(
            &mut self.replica,
            &self.member,
            now,
            self.tick_every,
            summary.publish_force,
            &mut sink,
        );
        if self.member.engine().is_none() {
            self.catch_up = None;
            if let Some(tables) = &mut self.tables {
                tables.on_leave(&mut self.member);
            }
        }
    }

    fn archive_ctx(&self) -> ArchivePeerContext {
        ArchivePeerContext {
            cluster_id: self.cluster_id,
            local_node: self.replica.config().replica,
            epoch: self.replica.group_record().epoch,
            stint: self.replica.stint(),
            view: self.replica.view(),
        }
    }

    fn archive_peers(&self) -> Vec<u16> {
        let local = self.replica.config().replica;
        self.replica
            .group_record()
            .members
            .iter()
            .map(|m| m.node)
            .filter(|&node| node != local)
            .collect()
    }

    /// The follower answered: builds the engine from the copy, if the
    /// replica still wants one there.
    fn copied(&mut self, copied: StandbyCopied<A>) {
        let wants_copied = self.member.wants_core(&self.replica) == Some(copied.at);
        if wants_copied
            && !matches!(copied.outcome, StandbyCopyOutcome::Failed(_))
            && (!matches!(copied.outcome, StandbyCopyOutcome::None)
                || self.shared.app.tables().is_empty())
            && let (Some(tables), Some(engine)) = (&mut self.tables, self.member.engine_mut())
        {
            tables.retire_from(engine);
        }
        let now = self.now();
        let hooks = (self.clone_hooks)(&self.hooks);
        let shared = self.shared.clone();
        let id = self.id;
        let prev_pub_sig = self.driver.last_pub_sig;
        let mut sink = PartStepSink {
            id: self.id,
            shared: &self.shared,
            inbox: &self.inbox,
            links: &*self.links,
            address_book: &self.address_book,
            published_node: &self.published_node,
            sink_lead: &self.sink_lead,
            archive: &self.archive,
            transfer: &self.transfer,
            last_commit: &mut self.last_commit,
            last_commit_at: &mut self.last_commit_at,
            learner_move: &mut self.learner_move,
            prev_pub_sig,
        };
        let outcome = self.driver.promote_copied(
            &self.replica,
            &mut self.member,
            copied,
            now,
            hooks,
            || {
                if !shared.app.tables().is_empty() {
                    return None;
                }
                let cfg = &shared.cfg.engine;
                let mut c = Core::new(shared.app.clone(), id, cfg.idem_entries, cfg.idem_bytes)
                    .with_partition_rule(shared.placement.rule())
                    .with_idem_legacy_max_records(cfg.effective_idem_legacy_max_records());
                if let Some(tw_cfg) = shared.disk_timer_wheel {
                    let factory = crate::runtime::build_timer_store_factory(
                        shared.aux_root_dir.clone(),
                        shared.clock.clone(),
                        id,
                        tw_cfg,
                    );
                    let _ = c.set_disk_timer_wheel_factory(factory);
                }
                if let Some(idem_cfg) = shared.ttl_idempotency {
                    let factory = crate::runtime::build_idem_store_factory(
                        shared.aux_root_dir.clone(),
                        shared.clock.clone(),
                        id,
                        idem_cfg,
                    );
                    let _ = c.set_ttl_idempotency_factory(factory);
                }
                Some(c)
            },
            &mut sink,
        );
        match outcome {
            PromoteOutcome::Promoted { disk_version } => {
                if let (Some(ver), Some(engine)) = (disk_version, self.member.engine_mut()) {
                    let dyn_ver: Arc<dyn StateVersion> = ver;
                    if let Some(old) = engine.take_version(dyn_ver)
                        && let Some(tables) = &mut self.tables
                    {
                        tables.retire(old);
                    }
                }
                if let Some(tables) = &mut self.tables {
                    tables.on_promote();
                }
                let point = self.member.point().clone();
                let readers = (0..CATCH_UP_READERS)
                    .filter_map(|_| committed_reader(&self.open, &point).ok())
                    .collect();
                self.catch_up = Some(
                    CatchUpFollower::new(readers).with_partition_rule(self.shared.placement.rule()),
                );
                if self.tables.is_some() {
                    self.after();
                }
                self.publish();
            }
            PromoteOutcome::KeptExisting { disk_version } => {
                if let (Some(ver), Some(engine)) = (disk_version, self.member.engine_mut()) {
                    let dyn_ver: Arc<dyn StateVersion> = ver;
                    if let Some(old) = engine.take_version(dyn_ver)
                        && let Some(tables) = &mut self.tables
                    {
                        tables.retire(old);
                    }
                }
                if self.tables.is_some() {
                    self.after();
                    self.publish();
                }
            }
            PromoteOutcome::Retry | PromoteOutcome::Ignored => {}
            PromoteOutcome::Failed(why) => {
                panic!("the engine could not be built from its standby: {why}");
            }
        }
    }

    fn offer(&mut self, request: Request<A>, now: Nanos) {
        match request {
            Request::Command {
                to,
                key,
                principal,
                tenant,
                meta,
                command,
            } => {
                if self.member.engine().is_some() {
                    if self.archive.as_ref().is_some_and(|a| a.overloaded()) {
                        let refusal =
                            archive_overloaded_refusal(self.shared.cfg.engine.retry_after_ms);
                        self.deliver(
                            Stamped::command(to, now),
                            Outcome::Refused(refusal),
                            None,
                            &mut None,
                        );
                        return;
                    }
                    if !self.member.engine().is_some_and(|e| e.is_stopped()) {
                        let floor_bytes = 64u64
                            .saturating_add(key.len() as u64)
                            .saturating_add(principal.len() as u64)
                            .saturating_add(tenant.len() as u64)
                            .saturating_add(std::mem::size_of_val(&command) as u64);
                        let approx_bytes = floor_bytes.max(self.driver.avg_log_record_bytes).max(1);
                        if let Err(refusal) = self.shared.check_client_write_watermark(approx_bytes)
                        {
                            self.deliver(
                                Stamped::command(to, now),
                                Outcome::Refused(refusal),
                                None,
                                &mut None,
                            );
                            return;
                        }
                    }
                    if let Some(ref xfer) = self.transfer
                        && xfer.is_pacing_active()
                    {
                        let floor_bytes = 64u64
                            .saturating_add(key.len() as u64)
                            .saturating_add(principal.len() as u64)
                            .saturating_add(tenant.len() as u64)
                            .saturating_add(std::mem::size_of_val(&command) as u64);
                        let cmd_bytes = floor_bytes.max(self.driver.avg_log_record_bytes).max(1);
                        if let Some(refusal) = xfer.admit_command(now, cmd_bytes).into_refusal() {
                            self.deliver(
                                Stamped::command(to, now),
                                Outcome::Refused(refusal),
                                None,
                                &mut None,
                            );
                            return;
                        }
                    }
                }
                let (idem, promise, causal) = meta.unpack();
                let promise = resolve_command_promise(promise, self.default_promise);
                let stamped = Stamped::command(
                    to,
                    if self.shared.cfg.latency_histograms {
                        now
                    } else {
                        0
                    },
                );
                self.mark(&stamped);
                let caller = Caller::new(&key, &principal, &tenant);
                let cmd_meta = causal.map(|env| zr_engine::CommandMeta::new(*env));
                self.member
                    .command_with_meta(stamped, &caller, idem, command, cmd_meta, promise);
            }
            Request::Query {
                to,
                key,
                principal,
                tenant,
                meta,
                query,
            } => {
                let (after, after_incarnation, promise) = meta.unpack();
                let promise = resolve_read_point(promise);
                let stamped = Stamped::plain(to);
                self.mark(&stamped);
                let caller = Caller::new(&key, &principal, &tenant);
                self.member.query_with(
                    &mut self.replica,
                    now,
                    stamped,
                    &caller,
                    after,
                    after_incarnation,
                    query,
                    promise,
                    &mut self.out,
                );
            }
            Request::Signal { to, key, payload } => {
                let stamped = Stamped::plain(to);
                self.mark(&stamped);
                self.member.signal(stamped, &key, payload);
            }
            Request::Subscribe {
                to,
                key,
                caller,
                after,
                after_incarnation,
                promise,
            } => {
                let promise = resolve_read_point(promise);
                let stamped = Stamped::plain(to);
                if after.is_none() && after_incarnation.is_some() {
                    self.deliver(
                        stamped,
                        Outcome::Refused(Refusal::new(
                            RefusalCode::BadMessage,
                            "an incarnation of \"after\" requires an \"after\" mark",
                        )),
                        None,
                        &mut None,
                    );
                } else if let Some(caller) = caller {
                    self.mark(&stamped);
                    self.member.subscribe_as_with(
                        &self.replica,
                        stamped,
                        &caller,
                        &key,
                        after.map(|mark| *mark),
                        after_incarnation,
                        promise,
                    );
                } else if let Some(after) = after {
                    self.member.subscribe_after_with(
                        &self.replica,
                        stamped,
                        &key,
                        *after,
                        after_incarnation,
                        promise,
                    );
                } else {
                    self.member.subscribe_with(stamped, &key, promise);
                }
            }
            Request::Unsubscribe { to, key } => {
                self.member.unsubscribe(Stamped::plain(to), &key);
            }
            Request::WaitDurable {
                to,
                incarnation,
                lsn,
            } => {
                self.member
                    .wait_durable(Stamped::plain(to), incarnation, lsn);
            }
            Request::Boundaries { to, since } => {
                self.member.boundaries(Stamped::plain(to), since);
            }
            Request::Drop { to, key } => {
                if let Some(engine) = self.member.engine_mut() {
                    engine.drop_subscription(&Stamped::plain(to), &key);
                }
            }
        }
        self.current = None;
    }

    fn mark(&mut self, stamped: &Stamped<A>) {
        if let Token::Edge {
            edge,
            generation,
            conn,
            request,
        } = stamped.token
        {
            self.current = Some((edge, generation, conn, request, stamped.arrived));
            self.taken = self.member.taken();
        }
    }

    /// Hands out everything the member releases, and wakes the edges that
    /// got something.
    fn release(&mut self) -> bool {
        let mut any = false;
        let mut release_now: Option<Nanos> = None;
        while let Some((token, outcome, incarnation, release)) = self.member.next_released() {
            any = true;
            let released = Some(EdgeRelease {
                incarnation,
                release,
            });
            self.deliver(token, outcome, released, &mut release_now);
        }
        self.wake_edges();
        any
    }

    fn wake_edges(&mut self) {
        for edge in self.touched.drain(..) {
            if let Some(port) = self.shared.edge(edge) {
                port.wake();
            }
        }
    }

    /// One bounded round of the engine's subscriptions that catch up.
    /// Returns whether anything happened.
    fn catch_ups(&mut self) -> bool {
        let (Some(engine), Some(follower)) = (self.member.engine_mut(), self.catch_up.as_mut())
        else {
            return false;
        };
        // Only now, with everything the engine released before them
        // delivered (D270).
        let mut worked = false;
        while let Some(part) = engine.take_catch_up() {
            follower.add(part);
            worked = true;
        }
        if follower.is_empty() {
            return worked;
        }
        let shared = &*self.shared;
        let touched = &mut self.touched;
        worked |= follower.step(&*shared.app, &mut |token, key, position, body| {
            deliver_item(shared, token, key, position, body, touched)
        });
        // A part that met damage in the log ends its subscription with the
        // damage and its position (`CaughtUp::Damaged`). This path keeps no
        // notes of its followers in health, so the error's text, which
        // `take_damage` would give, is not shown.
        while let Some((id, through, how)) = follower.take_done() {
            engine.caught_up(id, through, how);
            worked = true;
        }
        let mismatches = follower.take_publish_topic_mismatches();
        if mismatches > 0 {
            engine.note_publish_topic_mismatches(mismatches);
            worked = true;
        }
        self.wake_edges();
        worked
    }

    fn touch(&mut self, edge: u32) {
        if !self.touched.contains(&edge) {
            self.touched.push(edge);
        }
    }

    /// Hands one outcome to whoever waits for it, as a partition of a
    /// single node does. A subscription whose subscriber has gone, or
    /// cannot keep up, is ended in the engine, if there still is one.
    fn deliver(
        &mut self,
        stamped: Stamped<A>,
        outcome: Outcome<A>,
        released: Option<EdgeRelease>,
        release_now: &mut Option<Nanos>,
    ) {
        if stamped.arrived != 0 && outcome.is_answer() {
            let now = *release_now.get_or_insert_with(|| self.now());
            if let Some(elapsed) = stamped.elapsed(now) {
                self.shared.parts[self.id as usize].latency.record(elapsed);
            }
        }
        match stamped.token {
            Token::Slot { tx, .. } => tx.fill(outcome),
            Token::Stream(tx) => match tx.stream.offer(outcome) {
                Offer::Taken => {}
                Offer::Full(Outcome::Push { key, place, .. }) => {
                    if let Some(engine) = self.member.engine_mut() {
                        engine.drop_subscription(&Stamped::plain(Token::Stream(tx.clone())), &key);
                    }
                    self.publish();
                    tx.stream.end(Outcome::Lagged {
                        key,
                        position: place.position(),
                    });
                }
                Offer::Gone(Outcome::Push { key, .. }) => {
                    if let Some(engine) = self.member.engine_mut() {
                        engine.drop_subscription(&Stamped::plain(Token::Stream(tx.clone())), &key);
                    }
                }
                Offer::Full(_) | Offer::Gone(_) => {}
            },
            Token::Edge {
                edge,
                generation,
                conn,
                request,
            } => {
                let Some(port) = self.shared.edge(edge).cloned() else {
                    return;
                };
                let token = Stamped::plain(Token::Edge {
                    edge,
                    generation,
                    conn,
                    request,
                });
                if port.closed.load(Ordering::Relaxed) {
                    if let (Outcome::Push { key, .. }, Some(engine)) =
                        (&outcome, self.member.engine_mut())
                    {
                        engine.drop_subscription(&token, key);
                    }
                    return;
                }
                if outcome.is_answer() {
                    port.answer_released_gen(
                        generation,
                        EdgeEvent::Outcome {
                            conn,
                            request,
                            outcome,
                        },
                        released,
                    );
                } else if matches!(outcome, Outcome::Push { .. }) {
                    if let Err(event) = port.item_released_gen(
                        generation,
                        EdgeEvent::Outcome {
                            conn,
                            request,
                            outcome,
                        },
                        released,
                    ) {
                        let EdgeEvent::Outcome {
                            outcome: Outcome::Push { key, place, .. },
                            ..
                        } = event
                        else {
                            return;
                        };
                        let position = place.position();
                        // The subscription ends here, and the items the
                        // engine holds for it go, so that nothing follows
                        // the one that was lost.
                        if let Some(engine) = self.member.engine_mut() {
                            engine.cut_subscription(&token, &key);
                        }
                        self.publish();
                        port.spill_released_gen(
                            generation,
                            EdgeEvent::Outcome {
                                conn,
                                request,
                                outcome: Outcome::Lagged { key, position },
                            },
                            released,
                        );
                    }
                } else {
                    port.notice_released_gen(
                        generation,
                        EdgeEvent::Outcome {
                            conn,
                            request,
                            outcome,
                        },
                        released,
                    );
                }
                self.touch(edge);
            }
        }
    }

    /// Answers a request without the member.
    fn refuse(&mut self, request: Request<A>, refusal: Refusal) {
        match request {
            Request::Command { to, .. }
            | Request::Query { to, .. }
            | Request::Signal { to, .. }
            | Request::Subscribe { to, .. }
            | Request::Unsubscribe { to, .. }
            | Request::WaitDurable { to, .. }
            | Request::Boundaries { to, .. } => {
                self.deliver(
                    Stamped::plain(to),
                    Outcome::Refused(refusal),
                    None,
                    &mut None,
                );
            }
            Request::Drop { .. } => {}
        }
    }

    /// Publishes the engine's counters for other threads, while there is
    /// an engine, if they changed (D448).
    fn publish(&mut self) {
        self.publish_fence();
        let Some(engine) = self.member.engine() else {
            return;
        };
        let me = &self.shared.parts[self.id as usize];
        me.incarnation
            .store(engine.incarnation(), Ordering::Release);
        let stats = engine.stats();
        if stats != self.published {
            if let Some(tables) = &mut self.tables {
                tables.note_health(engine, &stats, &self.published);
            }
            me.stats.store(&stats);
            self.published = stats;
        }
    }

    /// Reports the partition stopped once its replica has: an operation of
    /// its disk failed, which the reason names, with the error the store
    /// met. The member refuses every request from then on.
    fn report_stop(&mut self) {
        if self.reported_stop || self.replica.role() != Role::Stopped {
            return;
        }
        let reason = match self.inbox.disk_failure() {
            Some(why) => format!("the replica stopped: {why}"),
            None => "the replica stopped after a write or a sync failed".to_string(),
        };
        self.stopped(reason);
    }

    fn stopped(&mut self, reason: String) {
        self.reported_stop = true;
        self.publish();
        let me = &self.shared.parts[self.id as usize];
        me.leads.store(false, Ordering::Release);
        me.report_stop(reason);
        self.resident
            .close_slot(&self.shared, self.id, ResidentExit::EngineStopped);
    }

    /// After the application panicked on this thread: the engine halts,
    /// what it held is refused, and so is every query that waited for its
    /// read barrier. The request being decided is answered here if the
    /// member never took it.
    fn after_panic(&mut self, payload: &(dyn Any + Send)) {
        #[cfg(test)]
        crate::trip::at(&self.shared, self.id, crate::trip::Place::AfterPanic);
        self.fail(format!("the partition failed: {}", panic_text(payload)));
    }

    /// The replica can no longer be trusted, for `reason`: halts the
    /// engine, hands out what the member holds, and reports the partition
    /// stopped.
    fn fail(&mut self, reason: String) {
        if let Some(lead) = &self.sink_lead {
            lead.set_view(0);
        }
        // A request the member took has its answer there already, and the
        // halt below settles what it is. Only one whose token went with the
        // panic is answered from here: a second answer would be one too
        // many (DX11202).
        let lost = self
            .current
            .take()
            .filter(|_| self.member.taken() == self.taken);
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if let Some(tables) = &mut self.tables {
                tables.deactivate();
            }
            self.member.halt(reason.clone());
            if let Some((edge, generation, conn, request, arrived)) = lost {
                let refusal = Refusal::new(RefusalCode::Internal, reason.clone());
                let mut release_now = None;
                self.deliver(
                    Stamped {
                        token: Token::Edge {
                            edge,
                            generation,
                            conn,
                            request,
                        },
                        arrived,
                    },
                    Outcome::Refused(refusal),
                    None,
                    &mut release_now,
                );
            }
            self.release();
        }));
        self.stopped(reason);
    }

    /// The thread failed outside its turns, and does not go on. Health is
    /// told why, the engine halts, and nobody is left waiting: what the
    /// member holds is handed out, the queue is closed, and whoever is in
    /// it is told that the partition stopped. The replica takes no further
    /// part in its group, as after a panic of the application (D356). Each
    /// step has a guard of its own, so that one that fails does not keep
    /// the next from being made (DX11220).
    fn give_up(&mut self, payload: &(dyn Any + Send)) {
        if let Some(lead) = &self.sink_lead {
            lead.set_view(0);
        }
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let mut reason = format!("the partition's thread failed: {}", panic_text(payload));
        // First of all where health reads it, so that nothing below can
        // keep it from there. A reason given before stays in front: it is
        // where the trouble began.
        {
            let mut told = lock(&me.reason);
            let earlier = told.clone().or_else(|| {
                let engine = self.member.engine()?;
                engine.stop_reason().map(str::to_string)
            });
            if let Some(earlier) = earlier {
                reason = format!("{earlier}; then {reason}");
            }
            *told = Some(reason.clone());
        }
        me.leads.store(false, Ordering::Release);
        me.stopped.store(true, Ordering::SeqCst);
        self.reported_stop = true;
        guarded(|| {
            self.resident
                .close_slot(&shared, self.id, ResidentExit::EngineStopped);
        });
        guarded(|| {
            if let Some(tables) = &mut self.tables {
                tables.deactivate();
            }
        });
        // Nothing that the group has not committed is acknowledged: the
        // engine refuses it.
        guarded(|| self.member.halt(reason.clone()));
        // The request in hand, if its token went with a panic and its
        // caller has been told nothing (DX11202).
        let lost = self
            .current
            .take()
            .filter(|_| self.member.taken() == self.taken);
        let mut release_now = None;
        if let Some((edge, generation, conn, request, arrived)) = lost {
            let refusal = Refusal::new(RefusalCode::Internal, reason.clone());
            guarded(|| {
                self.deliver(
                    Stamped {
                        token: Token::Edge {
                            edge,
                            generation,
                            conn,
                            request,
                        },
                        arrived,
                    },
                    Outcome::Refused(refusal),
                    None,
                    &mut release_now,
                );
            });
        }
        // What the member holds: the one answer of every request it took,
        // and the notice that ends every subscription.
        loop {
            let next = catch_unwind(AssertUnwindSafe(|| self.member.next_released()));
            let Ok(Some((token, outcome, incarnation, release))) = next else {
                break;
            };
            let released = Some(EdgeRelease {
                incarnation,
                release,
            });
            guarded(|| self.deliver(token, outcome, released, &mut release_now));
        }
        // The disk thread ends once it has run what it was given.
        if let Some(ref arch) = self.archive {
            guarded(|| arch.worker.unmount(self.id));
        }
        guarded(|| self.disk.stop());
        // From here on senders are told at the door that the partition
        // stopped, and whoever is in the queue is told so here.
        let mut left = Vec::new();
        self.drain_staged_requests(&mut left);
        self.rx.close(|request| left.push(request));
        for request in left {
            let refusal = Refusal::new(RefusalCode::Stopped, reason.clone());
            guarded(|| self.refuse(request, refusal));
        }
        guarded(|| self.publish());
        let refusal = Refusal::new(RefusalCode::Stopped, reason.clone());
        guarded(|| self.refuse_system(&refusal));
        guarded(|| self.refuse_fence(&refusal));
        for edge in std::mem::take(&mut self.touched) {
            if let Some(port) = shared.edge(edge) {
                guarded(|| port.wake());
            }
        }
        me.sleeping.store(AWAKE, Ordering::SeqCst);
    }

    /// Leaves in order: requests still queued are refused, what the engine
    /// appended is given the time of a shutdown to be committed by the
    /// group, subscribers are told, and the disk thread ends once it has
    /// run what it was given.
    fn wind_down(&mut self) {
        #[cfg(test)]
        crate::trip::at(&self.shared, self.id, crate::trip::Place::WindDown);
        self.resident
            .close_slot(&self.shared, self.id, ResidentExit::RuntimeShutdown);
        if self.system.is_some() {
            // No more system records are taken; those written may still be
            // committed in the grace below.
            self.shared.system.close(&shutting_down());
        }
        self.shared.parts[self.id as usize]
            .fence
            .close(&shutting_down());
        let mut left = Vec::new();
        self.drain_staged_requests(&mut left);
        self.rx.close(|request| left.push(request));
        // Each under a guard of its own: a request that cannot be answered
        // does not take the answers of the rest with it. What failed is
        // passed on once they are given (DX11220).
        let mut failed = None;
        for request in left {
            let refused = catch_unwind(AssertUnwindSafe(|| {
                self.refuse(request, shutting_down());
            }));
            if let Err(payload) = refused
                && failed.is_none()
            {
                failed = Some(payload);
            }
        }
        if let Some(payload) = failed {
            resume_unwind(payload);
        }
        let shared = self.shared.clone();
        let me = &shared.parts[self.id as usize];
        let gave_up = "shutdown gave up waiting for the group to commit";
        let begin_res = catch_unwind(AssertUnwindSafe(|| {
            let now = self.now();
            self.replica.begin_shutdown(now, &mut self.out);
            self.after();
        }));
        if let Err(payload) = begin_res {
            self.after_panic(&*payload);
        } else {
            let deadline = later(Instant::now(), self.shared.cfg.shutdown_grace);
            while self
                .member
                .engine()
                .is_some_and(|e| !e.is_idle() && !e.is_stopped())
                || (self.replica.role() != Role::Stopped && !self.replica.shutdown_ready())
            {
                // Left running by the shutdown: nothing more is given the
                // disk.
                if me.is_left() {
                    if let Some(lead) = &self.sink_lead {
                        lead.set_view(0);
                    }
                    guarded(|| {
                        if let Some(engine) = self.member.engine_mut() {
                            engine.halt(gave_up);
                        }
                    });
                    break;
                }
                if Instant::now() >= deadline {
                    guarded(|| {
                        if let Some(engine) = self.member.engine_mut() {
                            engine.halt(gave_up);
                        }
                    });
                    break;
                }
                match catch_unwind(AssertUnwindSafe(|| self.turn())) {
                    Ok(true) => {}
                    Ok(false) => {
                        std::thread::park_timeout(Duration::from_millis(1));
                    }
                    Err(payload) => {
                        self.after_panic(&*payload);
                        break;
                    }
                }
            }
        }
        guarded(|| {
            if let Some(engine) = self.member.engine_mut() {
                engine.end_subscriptions(shutting_down());
            }
        });
        let mut release_now: Option<Nanos> = None;
        loop {
            let next = catch_unwind(AssertUnwindSafe(|| self.member.next_released()));
            let Ok(Some((token, outcome, incarnation, release))) = next else {
                break;
            };
            let released = Some(EdgeRelease {
                incarnation,
                release,
            });
            guarded(|| self.deliver(token, outcome, released, &mut release_now));
        }
        guarded(|| {
            self.settle_system();
        });
        guarded(|| self.refuse_system(&shutting_down()));
        guarded(|| {
            self.settle_fence();
        });
        guarded(|| self.refuse_fence(&shutting_down()));
        guarded(|| self.publish());
        if let Some(lead) = &self.sink_lead {
            lead.set_view(0);
        }
        guarded(|| {
            if let Some(tables) = &mut self.tables {
                tables.deactivate();
            }
        });
        guarded(|| self.disk.stop());
        guarded(|| self.wake_edges());
    }
}

/// A seed for a replica's random choices, which differ between replicas
/// and between starts.
fn seed(me: u16, partition: PartitionId) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    now ^ (u64::from(me) << 48) ^ (u64::from(partition) << 16) ^ 0x5bd1_e995
}

/// Scans committed and prepared records in `base.next()..=replica.readable()`
/// via `open` so `replica.read_only_fence` and `pending_fences` reflect on-disk
/// fence records immediately after boot.
#[doc(hidden)]
pub fn boot_scan_replica_records(
    replica: &mut Replica,
    open: &OpenReader,
    base: Lsn,
    out: &mut Vec<Output>,
) {
    let readable = replica.readable();
    if readable <= base {
        return;
    }
    let Ok(mut reader) = (open)() else {
        return;
    };
    let mut cursor = base.next();
    while cursor <= readable {
        let max =
            usize::try_from((readable.0 - cursor.0).saturating_add(1).min(256)).unwrap_or(256);
        let mut last_visited = Lsn::ZERO;
        let mut visited_any = false;
        let res = reader.read(cursor, max, &mut |lsn, payload| {
            if lsn <= readable {
                visited_any = true;
                last_visited = lsn;
                replica.note_boot_record(lsn, payload, out);
            }
            Ok(())
        });
        if visited_any && last_visited >= cursor {
            cursor = last_visited.next();
        } else {
            match res {
                Ok(next) if next > cursor => cursor = next,
                _ => break,
            }
        }
    }
}

fn scan_boot_fence_records(
    replica: &mut Replica,
    open: &OpenReader,
    base: Lsn,
    out: &mut Vec<Output>,
) {
    boot_scan_replica_records(replica, open, base, out);
}

/// What the builder hands over to start a runtime as a replica of a group.
pub(crate) struct Start<'a, A: App, H: Hooks<A>> {
    pub(crate) app: Arc<A>,
    pub(crate) cfg: RuntimeConfig,
    pub(crate) storage: Box<dyn Storage>,
    pub(crate) hooks: Box<dyn FnMut(PartitionId) -> H>,
    pub(crate) clone_hooks: fn(&H) -> H,
    pub(crate) views: Vec<MakeView<A>>,
    pub(crate) state_views: Vec<crate::runtime::MakeStateView<A>>,
    pub(crate) sinks: Vec<MakeSink>,
    pub(crate) blobs: Option<Box<dyn BlobStore>>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) group: GroupConfig,
    /// Where the group's keys go: its seed, which the storage keeps.
    pub(crate) placement: Partitioner,
    /// Derives idempotency keys with the derivation key of the same seed,
    /// so that every member derives the keys every other does.
    pub(crate) idem_deriver: IdemDeriver,
    /// How this replica places keys, as its links tell its peers.
    pub(crate) told: KeyPlacement,
    pub(crate) links: Arc<dyn PeerLinks>,
    pub(crate) threads: usize,
    /// What the runtime's threads are started with: the storage's lock.
    pub(crate) lease: Arc<Mutex<Lease>>,
    /// Settings refused during startup, reported in `Health::refused`.
    pub(crate) notes: &'a mut Notes,
    /// Optional storage capacity watermark monitor and cached-blob evictors.
    pub(crate) storage_watermark: Option<Arc<RuntimeWatermarkState>>,
    /// Optional shared [`IngressGate`] for online [`PriorityAdmissionController`] queues.
    pub(crate) priority_online_gate: Option<Arc<crate::ingress::IngressGate>>,
    /// Optional shared [`IngressGate`] for background [`PriorityAdmissionController`] queues.
    pub(crate) priority_background_gate: Option<Arc<crate::ingress::IngressGate>>,
    /// Optional cryptographic erasure key store driven per partition.
    pub(crate) erase_key_store: Option<Arc<dyn zr_core::EraseKeyStore>>,
    /// Optional explicit observer payload decryptor.
    pub(crate) observer_decryptor: Option<Arc<dyn zr_engine::PayloadDecryptor>>,
    /// Validated `FleetBlock` opened at startup, when present.
    pub(crate) fleet_block: Option<FleetBlock>,
    /// Root directory handle used to load and flush `fleet.hints` when formatted.
    pub(crate) fleet_hints_dir: Option<Arc<dyn Dir>>,
    /// Optional disk-backed durable timer wheel configuration.
    pub(crate) disk_timer_wheel: Option<zr_state::TimerWheelConfig>,
    /// Optional TTL-bounded Bloom+disk idempotency store configuration.
    pub(crate) ttl_idempotency: Option<zr_engine::TtlIdemConfig>,
    /// Optional disk-state sealing hook shared across group partitions.
    pub(crate) disk_state_sealing: Option<DiskStoreSealing>,
    /// Root directory handle for auxiliary spill stores.
    pub(crate) aux_root_dir: Option<Arc<dyn Dir>>,
}

/// Partition-owned state opened on the starting thread when `local_memory` is
/// off or partitions are not pinned.
struct UnspawnedPart<A: App, H: Hooks<A>> {
    replica: Replica,
    out: Vec<Output>,
    /// When the replica started, by the runtime's clock.
    started: Nanos,
    tick_every: Nanos,
    member: Member<A, Stamped<A>, H>,
    hooks: H,
    open: OpenReader,
    rx: mpsc::Receiver<Request<A>>,
    durable_epoch: Option<u32>,
    learner_move: Option<LearnerMoveInfo>,
}

/// Metadata returned by a pinned replica partition thread after allocating its
/// partition-owned state and touching newly mapped pages.
struct LocalGroupOpened<A: App> {
    tx: mpsc::Sender<Request<A>>,
    inbox: Arc<GroupInbox<A>>,
    point: ReadPoint,
    base: Lsn,
    committed_boundaries: Vec<(u32, Lsn, u64)>,
    blob_meta: BootBlobMeta,
    touch_note: Option<String>,
    slot_state: PartitionSlotState,
}

/// Result sent back by a pinned replica partition thread after opening.
type LocalGroupOpenResult<A> =
    Result<Result<LocalGroupOpened<A>, RuntimeError>, Box<dyn Any + Send>>;

/// Startup payload handed to a waiting pinned replica partition thread.
struct GroupStartMsg<A: App> {
    shared: Arc<Shared<A>>,
    disk: Arc<DiskQueue>,
    tables: Option<Box<PartitionTables<A>>>,
    sink_lead: Option<SinkLead>,
    archive: Option<Arc<ArchivePartHandle>>,
    transfer: Option<Arc<PartitionTransferHandle>>,
    gossip: Arc<GroupGossip>,
    erasure_gate: Option<crate::erasure::RuntimeErasureGate>,
}

/// Channel sender handing `Shared`, the disk queue, and table handles to a
/// waiting replica partition thread.
type GroupStartSender<A> = std_mpsc::SyncSender<GroupStartMsg<A>>;

/// A single pinned replica partition thread waiting for `Shared` and its disk
/// queue. Dropping the guard on an early error closes the channel and joins the
/// thread so no thread holds the storage lock after `start` returns.
struct PinnedWaiter<A: App> {
    tx: Option<GroupStartSender<A>>,
    thread: Option<Thread>,
}

impl<A: App> PinnedWaiter<A> {
    fn new(tx: GroupStartSender<A>, thread: Thread) -> Self {
        PinnedWaiter {
            tx: Some(tx),
            thread: Some(thread),
        }
    }

    fn launch(mut self, msg: GroupStartMsg<A>) -> Option<Thread> {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(msg);
        }
        self.thread.take()
    }
}

impl<A: App> Drop for PinnedWaiter<A> {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(thread) = self.thread.take() {
            thread.join();
        }
    }
}

/// How an initially active partition's thread is started in [`start`].
enum PartOrigin<A: App, H: Hooks<A>> {
    Pinned(PinnedWaiter<A>),
    Unspawned(Box<UnspawnedPart<A, H>>),
}

/// One partition, opened and ready for its threads.
struct Opened<A: App, H: Hooks<A>> {
    tx: mpsc::Sender<Request<A>>,
    inbox: Arc<GroupInbox<A>>,
    store: ReplicaLogStore,
    followers: PartFollowers<A>,
    lag: Arc<FollowerLagTable>,
    /// The position of the snapshot the standby started from.
    newest: Lsn,
    /// What this partition's engine, standby, loader, edges and readers share,
    /// when the application declares tables.
    tables_shared: Option<Arc<TablesShared<A>>>,
    /// The partition thread's ends of the table queues.
    part_tables: Option<PartitionTables<A>>,
    /// Shared leadership handle for leader-only sinks on this partition.
    sink_lead: Option<SinkLead>,
    meta_dir: Arc<dyn Dir>,
    archive: Option<Arc<ArchivePartHandle>>,
    transfer: Option<Arc<PartitionTransferHandle>>,
    erasure_gate: Option<crate::erasure::RuntimeErasureGate>,
    origin: PartOrigin<A, H>,
}

/// Arguments handed to a type-erased launcher when a slot that started with no
/// replica spawns its permanent partition thread for the first time.
struct PartBootArgs<A: App> {
    id: PartitionId,
    cluster_id: u64,
    shared: Arc<Shared<A>>,
    inbox: Arc<GroupInbox<A>>,
    rx: mpsc::Receiver<Request<A>>,
    links: Arc<dyn PeerLinks>,
    disk: Arc<DiskQueue>,
    swept: Timestamp,
    touch_memory: bool,
    address_book: Arc<AddressBook>,
    published_node: Arc<PublishedNode>,
    transfer: Option<Arc<PartitionTransferHandle>>,
    gossip: Arc<GroupGossip>,
    first_start: StartPayload<A>,
}

type SpawnPartFn<A> =
    Box<dyn FnOnce(&Lease, &str, Option<usize>, PartBootArgs<A>) -> io::Result<Thread> + Send>;

fn make_spawn_fn<A: App, H: Hooks<A>>(hooks: H, clone_hooks: fn(&H) -> H) -> SpawnPartFn<A> {
    Box::new(move |lease, name, core, args| {
        lease.spawn(name, core, move || {
            let me = &args.shared.parts[args.id as usize];
            let _ = me.thread.set(std::thread::current());
            if args.shared.cfg.profile == Profile::Latency {
                zr_io::keep_ring_workers_on(zr_io::thread::unpinned_kept_on());
            }
            let mut shell = PartShell {
                id: args.id,
                cluster_id: args.cluster_id,
                shared: args.shared,
                inbox: args.inbox,
                rx: args.rx,
                links: args.links,
                disk: args.disk,
                hooks,
                clone_hooks,
                peers: VecDeque::new(),
                dones: VecDeque::new(),
                touched: Vec::new(),
                send_queue: Vec::new(),
                send_batch: Vec::new(),
                swept: args.swept,
                address_book: args.address_book,
                published_node: args.published_node,
                transfer: args.transfer,
                gossip: args.gossip,
                resident: ResidentHost::new(),
            };
            match catch_unwind(AssertUnwindSafe(|| {
                shell.prepare_part(args.first_start, args.touch_memory)
            })) {
                Ok(Some(prepared)) => {
                    let part = shell.mount_part(*prepared);
                    part_thread_loop(Some(part), None, None);
                }
                Ok(None) => {
                    // First start failed or rolled back before entering `serve`.
                    // Reopen `rx` and keep the permanent slot thread parked in
                    // the empty-slot loop answering `NotLeader`.
                    shell.reopen_for_empty();
                    shell.inbox.set_phase(PHASE_EMPTY);
                    part_thread_loop(None, Some(shell), None);
                }
                Err(payload) => {
                    shell.give_up_empty(&*payload);
                    shell.inbox.close_cmds();
                }
            }
        })
    })
}

/// First half of [`start`]: builds a partition's [`PartShared`] slot, closing
/// its queue and setting `no_replica` when no replica starts in it yet.
fn make_slot<A: App>(tx: mpsc::Sender<Request<A>>, start_closed: bool) -> PartShared<A> {
    let part = PartShared::new(tx, Stall::new());
    part.leads.store(false, Ordering::SeqCst);
    if start_closed {
        part.no_replica.store(true, Ordering::SeqCst);
    }
    part
}

/// Builds a closed queue pair for a slot in which no replica starts during
/// startup.
fn make_empty_slot<A: App>(
    request_queue: usize,
) -> (mpsc::Sender<Request<A>>, mpsc::Receiver<Request<A>>) {
    let (tx, mut rx) = mpsc::channel(request_queue);
    rx.close(|_| {});
    (tx, rx)
}

enum SlotInit<A: App, H: Hooks<A>> {
    Active(Box<Opened<A, H>>),
    Empty {
        tx: mpsc::Sender<Request<A>>,
        rx: mpsc::Receiver<Request<A>>,
        retired: Option<(GroupArea, bool)>,
        spawn: SpawnPartFn<A>,
    },
    Failed {
        tx: mpsc::Sender<Request<A>>,
        reason: String,
    },
}

enum SlotState<A: App> {
    NeverStarted {
        rx: mpsc::Receiver<Request<A>>,
        spawn: SpawnPartFn<A>,
    },
    Started {
        inbox: Arc<GroupInbox<A>>,
        disk: Arc<DiskQueue>,
    },
    SpawnFailed,
    BootFailed {
        reason: String,
    },
}

struct SlotControl<A: App> {
    /// Serializes live start, stop, retire and forget operations on this slot.
    op_lock: Mutex<()>,
    state: Mutex<SlotState<A>>,
    /// Lock-free mirror of `boot_retired.is_some()` for cold peer delivery to
    /// slots where no partition thread has ever spawned.
    has_boot_retired: AtomicBool,
    boot_retired: Mutex<Option<GroupArea>>,
}

impl<A: App> SlotControl<A> {
    fn started(inbox: Arc<GroupInbox<A>>, disk: Arc<DiskQueue>) -> Self {
        SlotControl {
            op_lock: Mutex::new(()),
            state: Mutex::new(SlotState::Started { inbox, disk }),
            has_boot_retired: AtomicBool::new(false),
            boot_retired: Mutex::new(None),
        }
    }

    fn never_started(
        rx: mpsc::Receiver<Request<A>>,
        spawn: SpawnPartFn<A>,
        retired: Option<GroupArea>,
    ) -> Self {
        let has_retired = retired.is_some();
        SlotControl {
            op_lock: Mutex::new(()),
            state: Mutex::new(SlotState::NeverStarted { rx, spawn }),
            has_boot_retired: AtomicBool::new(has_retired),
            boot_retired: Mutex::new(retired),
        }
    }

    fn boot_failed(reason: String) -> Self {
        SlotControl {
            op_lock: Mutex::new(()),
            state: Mutex::new(SlotState::BootFailed { reason }),
            has_boot_retired: AtomicBool::new(false),
            boot_retired: Mutex::new(None),
        }
    }

    fn boot_retired(&self) -> Option<GroupArea> {
        if !self.has_boot_retired.load(Ordering::Acquire) {
            return None;
        }
        lock(&self.boot_retired).clone()
    }

    fn set_boot_retired(&self, area: Option<GroupArea>) {
        let mut slot = lock(&self.boot_retired);
        match area {
            Some(next) => {
                if slot
                    .as_ref()
                    .is_none_or(|cur| next.record.epoch >= cur.record.epoch)
                {
                    *slot = Some(next);
                    self.has_boot_retired.store(true, Ordering::Release);
                }
            }
            None => {
                *slot = None;
                self.has_boot_retired.store(false, Ordering::Release);
            }
        }
    }
}

const TRANSFER_WORKERS: usize = 2;

struct XferJob {
    run: Box<dyn FnMut() -> Option<Duration> + Send>,
}

struct TransferWorkerPool {
    queue: Mutex<VecDeque<(Instant, XferJob)>>,
    cv: Condvar,
}

impl TransferWorkerPool {
    fn new() -> Arc<TransferWorkerPool> {
        Arc::new(TransferWorkerPool {
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
        })
    }

    fn spawn(
        self: &Arc<Self>,
        lease: &Mutex<Lease>,
        stop_check: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> io::Result<Vec<Thread>> {
        let mut handles = Vec::with_capacity(TRANSFER_WORKERS);
        for idx in 0..TRANSFER_WORKERS {
            let pool = self.clone();
            let stop = stop_check.clone();
            let handle = lock(lease).spawn(&format!("zr-xfer-{idx}"), None, move || {
                loop {
                    if stop() {
                        return;
                    }
                    let next = {
                        let mut q = lock(&pool.queue);
                        let now = Instant::now();
                        if let Some(pos) = q.iter().position(|(ready, _)| *ready <= now) {
                            q.remove(pos).map(|(_, job)| job)
                        } else {
                            let wait = q
                                .iter()
                                .map(|(ready, _)| ready.saturating_duration_since(now))
                                .min()
                                .unwrap_or(Duration::from_millis(10))
                                .min(Duration::from_millis(10));
                            let _ = pool.cv.wait_timeout(q, wait);
                            None
                        }
                    };
                    if let Some(mut job) = next
                        && let Some(delay) = (job.run)()
                    {
                        if stop() {
                            return;
                        }
                        let mut q = lock(&pool.queue);
                        q.push_back((Instant::now() + delay, job));
                        pool.cv.notify_one();
                    }
                }
            })?;
            handles.push(handle);
        }
        Ok(handles)
    }

    fn push(&self, job: XferJob) {
        let mut q = lock(&self.queue);
        q.push_back((Instant::now(), job));
        self.cv.notify_one();
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_read<A: App>(
        &self,
        clock: Arc<dyn Clock>,
        wake: Arc<dyn Fn() + Send + Sync>,
        inbox: Arc<GroupInbox<A>>,
        transfer: Arc<PartitionTransferHandle>,
        req_id: u64,
        to: u16,
        lsn: u64,
        offset: u64,
        len: usize,
    ) {
        self.push(XferJob {
            run: Box::new(move || {
                let now_ns = clock.now();
                match transfer.serve_snap_chunk(to, lsn, offset, len, now_ns) {
                    SnapReadResult::Chunk { total, bytes } => {
                        inbox.push_snap_done(SnapDone::Read {
                            req_id,
                            total,
                            bytes,
                        });
                        wake();
                        None
                    }
                    SnapReadResult::WaitUntil(wake_ns) => {
                        let delay_ns = wake_ns.saturating_sub(now_ns).max(100_000);
                        Some(Duration::from_nanos(delay_ns))
                    }
                }
            }),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_write<A: App>(
        &self,
        clock: Arc<dyn Clock>,
        wake: Arc<dyn Fn() + Send + Sync>,
        inbox: Arc<GroupInbox<A>>,
        transfer: Arc<PartitionTransferHandle>,
        job_gen: u64,
        req_id: u64,
        id: SnapId,
        offset: u64,
        bytes: Bytes,
    ) {
        self.push(XferJob {
            run: Box::new(move || {
                let now_ns = clock.now();
                let outcome =
                    transfer.write_snap_chunk(job_gen, id.lsn, id.total, offset, &bytes, now_ns);
                inbox.push_snap_done(SnapDone::Written {
                    req_id,
                    id,
                    outcome,
                });
                wake();
                None
            }),
        });
    }
}

struct GroupDiskCtx {
    base: DiskStoreConfig,
    effective_snapshot_every: u64,
    stated_device_rate: Option<u64>,
    device_dir: Arc<dyn Dir>,
    block_cache: Arc<BlockCache>,
    cache_tracker: Arc<SharedCacheTracker>,
    counters: Arc<DeviceCounters>,
    view_pool: Arc<ViewPool>,
    device: Arc<SharedDeviceState>,
    hub: Arc<DiskTransferHub>,
    workers: Arc<TransferWorkerPool>,
    clock: Arc<dyn Clock>,
    wall_ms: u64,
    sealing: Option<DiskStoreSealing>,
}

fn group_disk_open_error(err: DiskOpenError) -> RuntimeError {
    match err {
        DiskOpenError::DeviceRecordIo(e) => RuntimeError::Storage(StoreError::Io(e)),
        DiskOpenError::Ladder(LadderError::Io(e)) => RuntimeError::Storage(StoreError::Io(e)),
        DiskOpenError::Ladder(LadderError::SettingsMismatch(e)) => {
            RuntimeError::Storage(StoreError::Invalid(e.to_string()))
        }
        DiskOpenError::Ladder(other) => {
            RuntimeError::Storage(StoreError::Corrupt(other.to_string()))
        }
    }
}

fn clear_corrupt_checkpoint_metadata(state_dir: &dyn Dir) -> io::Result<()> {
    let mut removed = false;
    for name in state_dir.list()? {
        if name.starts_with("seal.") || name.starts_with("intent.") || name.ends_with(".tmp") {
            let _ = state_dir.remove(&name);
            removed = true;
        }
    }
    if removed {
        state_dir.sync()?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn open_group_disk_standby<A: App>(
    dctx: &GroupDiskCtx,
    app: &Arc<A>,
    cfg: &RuntimeConfig,
    partition_rule: PartitionRule,
    partition: PartitionId,
    state_dir: Arc<dyn Dir>,
    open: &OpenReader,
    point: &ReadPoint,
    base: Lsn,
    chosen_boundaries: &[(u32, Lsn, u64)],
    link_cfg: &TablesConfig,
    transfer: Option<Arc<PartitionTransferHandle>>,
    inbox: &GroupInbox<A>,
    part: &mut PartFollowers<A>,
    timer_factory: Option<zr_engine::TimerStoreFactory>,
    idem_factory: Option<zr_engine::IdemStoreFactory>,
) -> Result<(Lsn, Arc<TablesShared<A>>, PartitionTables<A>, LoaderPart<A>), RuntimeError> {
    let failed = |error| RuntimeError::Partition { partition, error };
    cleanup_export_dir(&*state_dir).map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
    let mut dcfg = dctx.base.clone();
    dcfg.settings.snapshot_every = dctx.effective_snapshot_every;
    dcfg.stated_device_rate = dctx.stated_device_rate;
    dcfg.in_group = true;
    dcfg.run_merges_in_step = false;

    let open_once = || {
        DiskStore::open_with_shared_tracked_and_sealing(
            state_dir.clone(),
            dctx.device_dir.clone(),
            app.tables(),
            dcfg.clone(),
            dctx.clock.clone(),
            dctx.wall_ms,
            dctx.block_cache.clone(),
            dctx.counters.clone(),
            partition,
            dctx.cache_tracker.clone(),
            dctx.sealing.clone(),
        )
    };
    let mut need_peer_snapshot = false;
    let mut disk_store = match open_once() {
        Ok(store) => store,
        Err(DiskOpenError::Ladder(
            LadderError::NeedsPeerRepair { .. } | LadderError::Unrecoverable { .. },
        )) => {
            // Preserve intact `.run` files so peer repair reuses them, remove
            // unusable checkpoint metadata, and reopen an empty store (D376).
            clear_corrupt_checkpoint_metadata(&*state_dir)
                .map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
            need_peer_snapshot = true;
            open_once().map_err(group_disk_open_error)?
        }
        Err(err) => return Err(group_disk_open_error(err)),
    };

    let state_dir = disk_store.dir().clone();
    let cp_lsn = disk_store.recovered_position();
    if cp_lsn < base {
        need_peer_snapshot = true;
    }
    let legacy_max = cfg.engine.effective_idem_legacy_max_records();
    let mut standby_core = if !need_peer_snapshot && cp_lsn > Lsn::ZERO {
        let small = disk_store.recovered_small();
        if small.is_empty() {
            need_peer_snapshot = true;
            let mut c = Core::new(
                app.clone(),
                partition,
                cfg.engine.idem_entries,
                cfg.engine.idem_bytes,
            );
            if let Some(ref factory) = timer_factory {
                let _ = c.set_disk_timer_wheel_factory(Arc::clone(factory));
            }
            if let Some(ref factory) = idem_factory {
                let _ = c.set_ttl_idempotency_factory(Arc::clone(factory));
            }
            c
        } else {
            Core::restore_with_aux_factories(
                app.clone(),
                partition,
                cfg.engine.idem_entries,
                cfg.engine.idem_bytes,
                cp_lsn,
                small,
                timer_factory.clone(),
                idem_factory.clone(),
            )
            .map_err(failed)?
        }
    } else {
        let mut c = Core::new(
            app.clone(),
            partition,
            cfg.engine.idem_entries,
            cfg.engine.idem_bytes,
        );
        if let Some(ref factory) = timer_factory {
            let _ = c.set_disk_timer_wheel_factory(Arc::clone(factory));
        }
        if let Some(ref factory) = idem_factory {
            let _ = c.set_ttl_idempotency_factory(Arc::clone(factory));
        }
        c
    };
    standby_core.set_partition_rule(partition_rule);
    standby_core.set_idem_legacy_max_records(legacy_max);

    if !need_peer_snapshot
        && !chosen_boundaries.is_empty()
        && standby_core
            .check_snapshot_against(chosen_boundaries)
            .is_err()
    {
        inbox.note_snapshot_discarded();
        need_peer_snapshot = true;
    }

    let _ = disk_store.publish();
    let _ = dctx
        .device
        .seed_from(disk_store.rate_monitor_mut().record_mut(), &dctx.view_pool);
    let part_sealing = disk_store.sealing().cloned();
    dctx.device.register_merge_partition(
        partition,
        state_dir.clone(),
        disk_store.settings().clone(),
        Arc::clone(disk_store.cache()),
        part_sealing.clone(),
    );
    if let Ok(Some(prog)) = load_progress(&*state_dir, disk_store.reads())
        && prog.seal_verified
        && !prog.installing
        && prog.next_offset > 0
        && prog.next_offset < prog.announced_total
    {
        inbox.set_resumed_transfer_hint(prog.position, prog.next_offset);
    }
    if let Some(ref xfer) = transfer {
        xfer.bind_store(&disk_store);
    }
    inbox.set_streaming_snapshots(true);
    inbox.set_transfer_workers(dctx.workers.clone());

    let head_disk = disk_store.disk_version();
    let cp_disk =
        (!disk_store.levels().kept_seals().is_empty()).then(|| disk_store.checkpoint_version());
    let export_bytes = cfg
        .export_bytes
        .unwrap_or_else(|| default_export_bytes(disk_store.live_run_bytes()));
    let residency = Arc::new(zr_engine::Residency::for_config(
        app.tables(),
        cfg.engine.state_table_bytes,
    ));
    let (link, _view_dir, _head_ver) = load::link_disk_standby(
        residency,
        &head_disk,
        cp_disk.as_ref(),
        partition,
        state_dir,
        dctx.view_pool.clone(),
        export_bytes,
        dctx.cache_tracker.clone(),
        dctx.device.clone(),
        disk_store.health(),
        part_sealing,
        link_cfg,
    );
    let reader = committed_reader(open, point).map_err(|e| failed(e.into()))?;
    let mut ds = DiskStandby::new(
        partition,
        standby_core,
        disk_store,
        reader,
        cfg,
        dctx.clock.now(),
    );
    ds.configure_group(
        partition_rule,
        timer_factory,
        idem_factory,
        need_peer_snapshot,
        transfer,
    );
    let newest = if need_peer_snapshot {
        inbox.set_has_standby(true);
        inbox.set_standby_applied(Lsn::ZERO);
        inbox.reset_newest(Lsn::ZERO, true);
        if cp_lsn > Lsn::ZERO {
            inbox.request_erasure_snapshot_at(cp_lsn);
        }
        Lsn::ZERO
    } else {
        inbox.set_has_standby(true);
        inbox.set_standby_applied(cp_lsn);
        if cp_lsn > Lsn::ZERO {
            let core = ds.core();
            let rof = core.read_only_fence();
            inbox.saved_with_fence(
                cp_lsn,
                core.at(),
                core.incarnations().to_vec(),
                (rof.current_epoch(), rof.is_fenced()),
            );
            cp_lsn
        } else {
            Lsn::ZERO
        }
    };
    part.disk_standby = Some(ds);
    part.tables = Some(link.follower);
    Ok((newest, link.shared, link.partition, link.loader))
}

/// Live per-partition replica lifecycle controller stored once on partition 0
/// of a replication group runtime. Holds no `Arc<Shared<A>>` so there is no
/// reference cycle.
pub(crate) struct GroupControl<A: App> {
    storage: Mutex<Box<dyn Storage>>,
    group: GroupConfig,
    swept: Timestamp,
    follower_inboxes: Vec<Arc<FollowerInbox<A>>>,
    loader_inboxes: Vec<Arc<LoaderInbox<A>>>,
    tables_cfg: Option<TablesConfig>,
    disk_ctx: Option<Arc<GroupDiskCtx>>,
    view_makers: Mutex<Vec<MakeView<A>>>,
    view_cells: Arc<[ViewCellEntry]>,
    sink_makers: Mutex<Vec<MakeSink>>,
    pins: Option<Arc<BlobPins>>,
    wanted: Option<Arc<Wanted>>,
    pin_stores: Vec<SharedBlobStore>,
    sync_io: Arc<Mutex<()>>,
    replicate_blobs: bool,
    blob_cfg: Option<ClusterBlobConfig>,
    staging: bool,
    archives: Arc<[Mutex<Option<Arc<ArchivePublished>>>]>,
    archive_worker: Option<Arc<ArchiveWorkerHandle>>,
    transfer_hub: Option<Arc<DiskTransferHub>>,
    transfers: Vec<Option<Arc<PartitionTransferHandle>>>,
    /// Serializes learner join admission across partitions so `max_moves` is
    /// enforced atomically before formatting or starting a new learner.
    join_lock: Mutex<()>,
    slots: Vec<SlotControl<A>>,
    address_book: Arc<AddressBook>,
    published_node: Arc<PublishedNode>,
    gossip: Arc<GroupGossip>,
    view_exchange: Arc<PeerViewExchange>,
    epoch_exchange: Arc<DurableEpochExchange>,
    links: Weak<dyn PeerLinks>,
    lease: Arc<Mutex<Lease>>,
    spawned_partitions: Mutex<Vec<Thread>>,
    spawned_workers: Mutex<Vec<Thread>>,
}

type BuiltView<A> = (Box<dyn Projection<A>>, Box<dyn ViewStore>);

struct PreparedFollowers<A: App> {
    views: Vec<BuiltView<A>>,
    sinks: Vec<Box<dyn Sink>>,
}

struct BuiltLiveFollowers<A: App> {
    followers: PartFollowers<A>,
    lag: Arc<FollowerLagTable>,
    start_pin: Lsn,
    skipped: bool,
    existing_sync: Option<Lsn>,
    has_data: bool,
    tables_shared: Option<Arc<TablesShared<A>>>,
    part_tables: Option<PartitionTables<A>>,
    loader_part: Option<LoaderPart<A>>,
    sink_lead: Option<SinkLead>,
    erasure_gate: Option<crate::erasure::RuntimeErasureGate>,
}

/// Active store opened by [`boot_partition_store`].
#[doc(hidden)]
pub struct ActiveBoot {
    /// Opened replica log store.
    pub store: ReplicaLogStore,
    /// Boot metadata passed to `Replica::new_with_incarnations`.
    pub boot: Boot,
    /// Incarnation-marked batches found above `base`.
    pub boot_incarnations: Vec<FoundIncarnation>,
    /// Snapshot directory attached when snapshots are enabled.
    pub snapshots: Option<Arc<dyn Dir>>,
    /// Whether any batch was found on disk.
    pub has_batches: bool,
    /// Number of batches found on disk at boot.
    pub initial_batches: u64,
    /// Durable membership epoch recorded in the superblock.
    pub durable_epoch: Option<u32>,
    /// Durable learner move metadata when booting as a learner.
    pub learner_move: Option<LearnerMoveInfo>,
    /// Decoded superblock group area, if present.
    pub boot_area: Option<GroupArea>,
}

/// Outcome of [`boot_partition_store`].
#[doc(hidden)]
pub enum BootedStore {
    /// Active partition store ready to start.
    Active(Box<ActiveBoot>),
    /// Partition superblock marks this replica as retired.
    Retired {
        /// Durable retired group area.
        area: GroupArea,
        /// Whether log and snapshot directories are already empty.
        forgotten: bool,
    },
}

/// Formats (when permitted and unformatted) and boots a partition's replica
/// log store ([`BatchStore`] or [`SegmentStore`]), auto-detecting existing
/// directories from their superblock and identifying superblocks whose group
/// area marks the replica as `Retired` without starting its threads.
#[doc(hidden)]
pub fn boot_partition_store(
    partition: PartitionId,
    group: &GroupConfig,
    dirs: &crate::storage::ReplicaDirs,
    snapshot_every: u64,
    may_format: bool,
    use_disk_state: bool,
) -> Result<BootedStore, RuntimeError> {
    let tally = Arc::new(AtomicDiskStats::default());
    boot_partition_store_counted(
        partition,
        group,
        dirs,
        snapshot_every,
        may_format,
        use_disk_state,
        &tally,
    )
}

fn boot_partition_store_counted(
    partition: PartitionId,
    group: &GroupConfig,
    dirs: &crate::storage::ReplicaDirs,
    snapshot_every: u64,
    may_format: bool,
    use_disk_state: bool,
    tally: &Arc<AtomicDiskStats>,
) -> Result<BootedStore, RuntimeError> {
    let io = |e: io::Error| RuntimeError::Log {
        partition,
        error: LogError::Io(e),
    };
    let held = match &dirs.snapshots {
        Some(dir) => !FileSnapshotStore::open(dir.clone(), dirs.keep_snapshots)?
            .held()
            .is_empty(),
        None => false,
    };
    let formatted = BatchStore::formatted(&*dirs.meta).map_err(io)?;
    if formatted {
        let log_empty = !dir_has_files(&*dirs.log).map_err(io)?;
        let snaps_empty = match &dirs.snapshots {
            Some(dir) => !dir_has_files(&**dir).map_err(io)?,
            None => true,
        };
        // Restrict pre-boot retired short-circuiting strictly to forgotten
        // tombstones (`log_empty && snaps_empty` with an active whole copy that
        // carries a group area). Active partitions holding log/snapshot data
        // never call `open_with_area` before store boot, preserving damaged-copy
        // reporting and avoiding any pre-boot superblock mutation.
        if log_empty && snaps_empty {
            let report = verify_superblock(&*dirs.meta).map_err(io)?;
            let active_copy =
                report
                    .active
                    .as_ref()
                    .and_then(|(slot, _, st, _)| match &report.copies[*slot] {
                        CopyStatus::Whole { area_len, .. } if *area_len > 0 => Some(*st),
                        _ => None,
                    });
            if let Some(st) = active_copy
                && (report.is_clean() || st.commit_lsn > Lsn::ZERO)
                && let Some(Some(area)) = read_disk_area(partition, dirs)?
            {
                if st.cluster_id != 0
                    && (st.cluster_id != group.cluster_id || st.partition != partition)
                {
                    return Err(RuntimeError::Config(format!(
                        "partition {partition}: superblock belongs to cluster {} partition {}, \
                         not cluster {} partition {partition}",
                        st.cluster_id, st.partition, group.cluster_id
                    )));
                }
                if area.node != group.me {
                    return Err(RuntimeError::Config(format!(
                        "partition {partition}: superblock group area is for node {}, not {}",
                        area.node, group.me
                    )));
                }
                if area.role == MemberRole::Retired {
                    let _ = remove_learner_move(&*dirs.meta);
                    return Ok(BootedStore::Retired {
                        area,
                        forgotten: true,
                    });
                }
            }
        }
    }
    if may_format && !formatted {
        if held || !dirs.log.list().map_err(io)?.is_empty() {
            return Err(RuntimeError::Config(format!(
                "partition {partition} holds data, so it cannot start a new group"
            )));
        }
        if let Some(ref formation) = group.formation_members {
            let members = Members::from_vec(formation.clone())
                .map_err(|why| RuntimeError::Config(format!("partition {partition}: {why}")))?;
            if members.len().is_multiple_of(2) {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}: the number of replicas is not odd"
                )));
            }
            if members.iter().any(|m| m.stint != 0) {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}: formation members must have stint 0"
                )));
            }
            if members.position_of(group.me, 0).is_none() {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}: this node is not in the formation member list"
                )));
            }
            let area = GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: group.me,
                stint: 0,
                record: GroupRecord::formation(members),
            };
            format_with_area(partition, group, dirs, &area)?;
        } else if group.uses_segments() {
            let log_dir = if group.segment.direct_io {
                dirs.log.direct().unwrap_or_else(|_| dirs.log.clone())
            } else {
                dirs.log.clone()
            };
            // The size alone is checked here: the secret is chosen at the
            // first start (D602).
            let shape = group.segment_shape(partition, &*log_dir, LogSecret::PUBLIC)?;
            group
                .segment_config()
                .validate(shape)
                .map_err(|e| RuntimeError::Config(format!("partition {partition}: {e}")))?;
            SegmentStore::format(&*dirs.log, dirs.meta.clone(), group.cluster_id, partition)
                .map_err(io)?;
        } else {
            BatchStore::format(&*dirs.log, dirs.meta.clone(), group.cluster_id, partition)
                .map_err(io)?;
        }
    }
    let mut probe = ReplicaConfig::new(group.cluster_id, partition, 0, 1, 0);
    (group.tune)(&mut probe);
    let max_batch_bytes = probe.max_batch_bytes;
    let use_segments = detect_store_kind(dirs, group.uses_segments()).map_err(io)?;
    let (mut store, boot, found) = if use_segments {
        let log_dir = if group.segment.direct_io {
            dirs.log.direct().unwrap_or_else(|_| dirs.log.clone())
        } else {
            dirs.log.clone()
        };
        let shape = match probe_existing_shape(&*dirs.log, group.cluster_id).map_err(io)? {
            Some((shape, secret)) => {
                // A superblock that records no secret, as one made again or
                // one 0.3.1 wrote, records the one the headers say before
                // the store opens it, so that a start that later loses every
                // header opens the log under it (D629).
                if read_superblock_segment_secret(&*dirs.meta)
                    .map_err(io)?
                    .is_none()
                {
                    record_segment_secret(partition, &dirs.meta, secret)?;
                }
                shape
            }
            None => {
                if let Some(shape) = group.segment.shape_override {
                    shape
                } else {
                    // The size is checked before a secret is drawn and recorded.
                    group.segment_shape(partition, &*log_dir, LogSecret::PUBLIC)?;
                    let secret = group.segment_secret_at_start(partition, dirs)?;
                    group.segment_shape(partition, &*log_dir, secret)?
                }
            }
        };
        let seg_cfg = group.segment_config();
        seg_cfg
            .validate(shape)
            .map_err(|e| RuntimeError::Config(format!("partition {partition}: {e}")))?;
        let (store, boot, found) = SegmentStore::boot_with_max_batch_bytes(
            CountedDir::over(log_dir, tally),
            CountedDir::over(dirs.meta.clone(), tally),
            shape,
            seg_cfg,
            max_batch_bytes,
        )
        .map_err(io)?;
        (
            ReplicaLogStore::Segments {
                store: Box::new(store),
                group_appends: group.segment.group_appends,
            },
            boot,
            found,
        )
    } else {
        let (store, boot, found) = BatchStore::boot_with_max_batch_bytes(
            CountedDir::over(dirs.log.clone(), tally),
            CountedDir::over(dirs.meta.clone(), tally),
            max_batch_bytes,
        )
        .map_err(io)?;
        (ReplicaLogStore::batches(store), boot, found)
    };
    let boot_area = match boot.area.as_deref() {
        Some(bytes) => Some(GroupArea::decode(bytes).map_err(|why| {
            RuntimeError::Config(format!(
                "partition {partition}: superblock group area is invalid: {why}"
            ))
        })?),
        None => None,
    };
    if let Some(area) = &boot_area {
        if let Some(st) = boot.superblock.as_ref()
            && st.cluster_id != 0
            && (st.cluster_id != group.cluster_id || st.partition != partition)
        {
            return Err(RuntimeError::Config(format!(
                "partition {partition}: superblock belongs to cluster {} partition {}, not \
                 cluster {} partition {partition}",
                st.cluster_id, st.partition, group.cluster_id
            )));
        }
        if area.node != group.me {
            return Err(RuntimeError::Config(format!(
                "partition {partition}: superblock group area is for node {}, not {}",
                area.node, group.me
            )));
        }
        if area.role == MemberRole::Retired {
            let _ = remove_learner_move(&*dirs.meta);
            let log_empty = !dir_has_files(&*dirs.log).map_err(io)?;
            let snaps_empty = match &dirs.snapshots {
                Some(dir) => !dir_has_files(&**dir).map_err(io)?,
                None => true,
            };
            return Ok(BootedStore::Retired {
                area: area.clone(),
                forgotten: log_empty && snaps_empty,
            });
        }
        if area.role != MemberRole::Learner {
            let _ = remove_learner_move(&*dirs.meta);
        }
    }
    let durable_epoch = if let Some(area) = &boot_area {
        Some(area.record.epoch)
    } else if boot.superblock.is_some() {
        Some(0)
    } else {
        None
    };
    let learner_move = if let Some(area) = &boot_area
        && area.role == MemberRole::Learner
    {
        match read_learner_move(&*dirs.meta).map_err(io)? {
            Some((stint, info)) if stint == area.stint => Some(info),
            _ => None,
        }
    } else {
        None
    };
    let has_batches = !boot.batches.is_empty();
    let initial_batches = boot.batches.len() as u64;
    tally.started(&found);
    // Without a standby that takes snapshots, the replica keeps its whole log,
    // and has no snapshot to send or to start from. Partitions using
    // `disk_state` keep checkpoints in `state/` rather than `replica/snap/`.
    let snapshots = dirs
        .snapshots
        .as_ref()
        .filter(|_| snapshot_every > 0 && !use_disk_state)
        .cloned();
    if let Some(dir) = &snapshots {
        store
            .keep_snapshots(CountedDir::over(dir.clone(), tally))
            .map_err(io)?;
    }
    let boot_incarnations = store.boot_incarnations().to_vec();
    store.sync_counters(tally);
    Ok(BootedStore::Active(Box::new(ActiveBoot {
        store,
        boot,
        boot_incarnations,
        snapshots,
        has_batches,
        initial_batches,
        durable_epoch,
        learner_move,
        boot_area,
    })))
}

/// Opens the partition's standby copy (or restores snapshot time metadata when
/// snapshots are off and `base > 0`) and attaches it to `part`.
#[allow(clippy::too_many_arguments)]
fn attach_standby<A: App>(
    app: &Arc<A>,
    cfg: &RuntimeConfig,
    partition_rule: PartitionRule,
    partition: PartitionId,
    dirs: &crate::storage::ReplicaDirs,
    snapshots: Option<Arc<dyn Dir>>,
    stop_on_erased_fact: bool,
    erasure_floor: Arc<AtomicU64>,
    open: &OpenReader,
    point: &ReadPoint,
    base: Lsn,
    chosen_boundaries: &[(u32, Lsn, u64)],
    inbox: &GroupInbox<A>,
    part: &mut PartFollowers<A>,
    timer_factory: Option<zr_engine::TimerStoreFactory>,
    idem_factory: Option<zr_engine::IdemStoreFactory>,
) -> Result<Lsn, RuntimeError> {
    let failed = |error| RuntimeError::Partition { partition, error };
    if !chosen_boundaries.is_empty() {
        inbox.publish_boundaries(chosen_boundaries.to_vec());
        part.boundaries_gen = inbox.boundaries_gen();
        if let Some(dir) = &dirs.snapshots {
            let removed = prune_stale_snapshots_in_dir(
                app,
                partition,
                cfg.engine.idem_entries,
                cfg.engine.idem_bytes,
                &**dir,
                chosen_boundaries,
            )
            .map_err(failed)?;
            for _ in &removed {
                inbox.note_snapshot_discarded();
            }
        }
    }
    let mut newest = Lsn::ZERO;
    if let Some(dir) = snapshots {
        let begin = StandbyStart {
            app: app.clone(),
            partition,
            partition_rule,
            idem_entries: cfg.engine.idem_entries,
            idem_bytes: cfg.engine.idem_bytes,
            idem_legacy_max_records: cfg.engine.effective_idem_legacy_max_records(),
            every: cfg.snapshot_every,
            snapshots: Arc::clone(&dir),
            pending_dir: Some(dir),
            stop_on_erased_fact,
            erasure_floor,
            keep: dirs.keep_snapshots,
            open: open.clone(),
            point: point.clone(),
            timer_factory: timer_factory.clone(),
            idem_factory: idem_factory.clone(),
        };
        let mut standby = begin.start().map_err(failed)?;
        if !chosen_boundaries.is_empty()
            && standby
                .discard_if_past_boundary(chosen_boundaries)
                .is_some()
        {
            inbox.note_snapshot_discarded();
        }
        newest = standby.newest();
        inbox.set_has_standby(true);
        if newest > Lsn::ZERO && newest >= base {
            let core = standby.core();
            let rof = core.read_only_fence();
            inbox.saved_with_fence(
                newest,
                core.at(),
                core.incarnations().to_vec(),
                (rof.current_epoch(), rof.is_fenced()),
            );
        } else {
            newest = Lsn::ZERO;
            if base > Lsn::ZERO {
                inbox.reset_newest(Lsn::ZERO, true);
            }
        }
        inbox.set_standby_applied(standby.lag_from());
        part.replica = Some(standby);
        part.restart = Some(begin);
    } else if base > Lsn::ZERO
        && let Some(dir) = &dirs.snapshots
    {
        let mut snap_store = FileSnapshotStore::open(dir.clone(), dirs.keep_snapshots)?;
        if let Some((lsn, bytes)) = snap_store.latest()?
            && lsn >= base
        {
            let core = Core::restore_with_aux_factories(
                app.clone(),
                partition,
                cfg.engine.idem_entries,
                cfg.engine.idem_bytes,
                lsn,
                &bytes,
                timer_factory,
                idem_factory,
            )
            .map_err(failed)?
            .with_partition_rule(partition_rule);
            if chosen_boundaries.is_empty()
                || core.check_snapshot_against(chosen_boundaries).is_ok()
            {
                let rof = core.read_only_fence();
                inbox.saved_with_fence(
                    lsn,
                    core.at(),
                    core.incarnations().to_vec(),
                    (rof.current_epoch(), rof.is_fenced()),
                );
                newest = lsn;
            }
        }
    }
    Ok(newest)
}

/// Attaches the staged-blob pin follower to `part` when blob staging is active.
#[allow(clippy::too_many_arguments)]
fn attach_blob_pins<A: App>(
    app: &Arc<A>,
    cfg: &RuntimeConfig,
    partition_rule: PartitionRule,
    partition: PartitionId,
    open: &OpenReader,
    point: &ReadPoint,
    first: Lsn,
    pins: Option<&Arc<BlobPins>>,
    wanted: Option<&Arc<Wanted>>,
    pin_stores: &[SharedBlobStore],
    sync_io: &Arc<Mutex<()>>,
    part: &mut PartFollowers<A>,
) -> Result<(Lsn, bool), RuntimeError> {
    let failed = |error| RuntimeError::Partition { partition, error };
    let reader = || committed_reader(open, point).map_err(|e| failed(e.into()));
    let pin_slack = if cfg.snapshot_every > 0 {
        cfg.snapshot_every.min(4096)
    } else {
        4096
    };
    let Some(pins_ref) = pins else {
        return Ok((Lsn(first.0.saturating_sub(1)), false));
    };
    let store_handle = pin_stores[partition as usize % pin_stores.len()].clone();
    if let Some(wanted_ref) = wanted {
        let (mut follower, skipped) = BlobPinFollower::new_group(
            app.clone(),
            partition,
            store_handle,
            reader()?,
            pins_ref.clone(),
            wanted_ref.clone(),
            first,
        )
        .map_err(failed)?;
        follower = follower
            .with_sync_io(sync_io.clone())
            .with_partition_rule(partition_rule);
        follower.set_limits(1024, 4096, pin_slack);
        let pin_at = follower.pinned_to();
        part.push_other(FollowerKind::BlobPins, Box::new(follower), None, false);
        Ok((pin_at, skipped))
    } else {
        let mut follower = BlobPinFollower::new(
            app.clone(),
            partition,
            store_handle,
            reader()?,
            pins_ref.clone(),
            first,
        )
        .map_err(failed)?
        .with_commit_horizon()
        .with_partition_rule(partition_rule);
        follower.set_limits(1024, 4096, pin_slack);
        let pin_at = follower.pinned_to();
        part.push_other(FollowerKind::BlobPins, Box::new(follower), None, false);
        Ok((pin_at, false))
    }
}

fn clear_dir(dir: &dyn Dir) -> io::Result<()> {
    for sub in ["park", "incoming", "exports"] {
        if let Some(child) = dir.open_subdir(sub)? {
            clear_dir(&*child)?;
        }
    }
    let names = dir.list()?;
    if names.is_empty() {
        return Ok(());
    }
    for name in names {
        match dir.remove(&name) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    dir.sync()
}

fn sync_rollback<A: App>(
    shared: &Shared<A>,
    partition: PartitionId,
    inbox: &GroupInbox<A>,
    disk: &DiskQueue,
) {
    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
    if inbox
        .push_cmd(PartCmd::Stop {
            retired: None,
            reply: reply_tx,
        })
        .is_ok()
    {
        shared.parts[partition as usize].wake();
        let _ = reply_rx.recv();
    }
    disk.give_up();
    inbox.clear_disk();
    if inbox.phase() != PHASE_FAILED {
        inbox.set_phase(PHASE_EMPTY);
    }
}

impl<A: App> GroupControl<A> {
    pub(crate) fn take_spawned(&self) -> (Vec<Thread>, Vec<Thread>) {
        let parts = std::mem::take(&mut *lock(&self.spawned_partitions));
        let workers = std::mem::take(&mut *lock(&self.spawned_workers));
        (parts, workers)
    }

    pub(crate) fn spawned_count(&self) -> usize {
        lock(&self.spawned_partitions).len() + lock(&self.spawned_workers).len()
    }

    fn boot_retired(&self, partition: PartitionId) -> Option<GroupArea> {
        self.slots.get(partition as usize)?.boot_retired()
    }

    fn slot(&self, partition: PartitionId) -> Result<&SlotControl<A>, RuntimeError> {
        self.slots
            .get(partition as usize)
            .ok_or_else(|| RuntimeError::Config(format!("no such partition {partition}")))
    }

    fn slot_checked(&self, partition: PartitionId) -> Result<&SlotControl<A>, MembershipError> {
        self.slots
            .get(partition as usize)
            .ok_or(MembershipError::UnknownPartition(partition))
    }

    fn follower_for(&self, partition: PartitionId) -> &Arc<FollowerInbox<A>> {
        &self.follower_inboxes[partition as usize % self.follower_inboxes.len()]
    }

    fn loader_for(&self, partition: PartitionId) -> Option<&Arc<LoaderInbox<A>>> {
        if self.loader_inboxes.is_empty() {
            None
        } else {
            Some(&self.loader_inboxes[partition as usize % self.loader_inboxes.len()])
        }
    }

    pub(crate) fn detach_partition_parts(&self, shared: &Shared<A>, partition: PartitionId) {
        if let Some(ref dctx) = self.disk_ctx {
            dctx.hub
                .apply_sweep_hold(u64::from(partition), SweepHold::none());
            dctx.view_pool.unregister_partition(u64::from(partition));
            dctx.device.remove_partition(partition);
        }
        let _ = self.follower_for(partition).give_up(partition);
        if let Some(loader) = self.loader_for(partition) {
            let _ = loader.give_up(partition);
        }
        shared.parts[partition as usize].set_follower_lag(None);
        for entry in shared.views.iter() {
            entry.clear_slot(partition);
        }
        for entry in self.view_cells.iter() {
            entry.clear_cell(partition);
        }
        if let Some(old_tables) = shared.parts[partition as usize].set_tables(None) {
            old_tables.readers.close();
        }
    }

    fn preflight_live_start(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        dirs: &crate::storage::ReplicaDirs,
    ) -> Result<PreparedFollowers<A>, RuntimeError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(RuntimeError::Config(
                "cannot start a replica while the runtime is shutting down".to_string(),
            ));
        }
        let relaxed_durability = shared.cfg.engine.durability == Durability::Relaxed;
        let rc = self.group.replica_config(
            partition,
            seed(self.group.me, partition),
            relaxed_durability,
            self.replicate_blobs,
            shared.cfg.erase_deadline_ns(),
        );
        if self.group.default_promise == Promise::Replicated && !rc.memory_acks.is_on() {
            return Err(RuntimeError::Config(format!(
                "partition {partition}: default_promise Replicated requires memory_acks to be \
                 enabled"
            )));
        }
        if self.tables_cfg.is_some()
            && self.disk_ctx.is_none()
            && (shared.cfg.snapshot_every == 0 || dirs.snapshots.is_none())
        {
            return Err(RuntimeError::Config(
                "an application with tables needs a snapshot store: its standby saves the \
                 store of its tables with the snapshots"
                    .to_string(),
            ));
        }
        if let Some(ref arch_cfg) = self.group.archive {
            let mut cfg = arch_cfg.base.clone();
            cfg.archive.partition = partition;
            cfg.validate().map_err(|e| {
                RuntimeError::Config(format!("partition {partition}: archive config: {e}"))
            })?;
            if let Some(ref open_dir) = arch_cfg.open_dir {
                open_dir(partition).map_err(|e| RuntimeError::Log {
                    partition,
                    error: LogError::Io(e),
                })?;
            } else if lock(&self.storage).archive_dir(partition)?.is_none() {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}: archive requires storage that provides an archive \
                     directory or GroupConfig::with_archive_dirs"
                )));
            }
        }
        let mut views = Vec::new();
        let mut seen_views = BTreeSet::new();
        {
            let mut makers = lock(&self.view_makers);
            views.reserve(makers.len());
            for make in makers.iter_mut() {
                let (projection, store) = make(partition).map_err(RuntimeError::Storage)?;
                seen_views.insert(projection.name().to_string());
                views.push((projection, store));
            }
        }
        let mut sinks = Vec::new();
        let mut seen_sinks = BTreeSet::new();
        {
            let mut makers = lock(&self.sink_makers);
            sinks.reserve(makers.len());
            for make in makers.iter_mut() {
                let sink = make(partition);
                let name = sink.name().to_string();
                seen_sinks.insert(name.clone());
                let cap = shared.cfg.effective_sink_cap(&name);
                let mode = shared
                    .cfg
                    .sink_modes
                    .get(&name)
                    .copied()
                    .unwrap_or_default();
                if mode == SinkMode::LeaderOnly && cap.is_none() {
                    return Err(RuntimeError::Config(format!(
                        "leader-only sink {name:?} in a replication group requires a lag cap \
                         (max_follower_lag_bytes or default_sink_lag_bytes)"
                    )));
                }
                sinks.push(sink);
            }
        }
        check_sink_caps(&shared.cfg.max_follower_lag_bytes, &seen_sinks)?;
        check_view_caps(&shared.cfg.max_view_lag_bytes, &seen_views)?;
        check_sink_modes(&shared.cfg.sink_modes, &seen_sinks)?;
        Ok(PreparedFollowers { views, sinks })
    }

    fn wait_while_retiring(inbox: &GroupInbox<A>) {
        if inbox.phase() != PHASE_RETIRING {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while inbox.phase() == PHASE_RETIRING && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_live_followers(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        dirs: &crate::storage::ReplicaDirs,
        snapshots: Option<Arc<dyn Dir>>,
        open: &OpenReader,
        lag_raw: Box<dyn LogReader>,
        point: &ReadPoint,
        base: Lsn,
        has_batches: bool,
        max_batches: u64,
        chosen_boundaries: &[(u32, Lsn, u64)],
        group_pin_limit: Option<u64>,
        inbox: &GroupInbox<A>,
        prepared: PreparedFollowers<A>,
        started: Nanos,
    ) -> Result<BuiltLiveFollowers<A>, RuntimeError> {
        let failed = |error| RuntimeError::Partition { partition, error };
        let reader = || committed_reader(open, point).map_err(|e| failed(e.into()));
        let mut followers = PartFollowers::new(
            partition,
            CatchUpFollower::new(Vec::new()).with_partition_rule(shared.placement.rule()),
        );
        let stop_on_erased_fact = self.group.discover_only || self.group.replicas != 1;
        let erasure_floor = Arc::new(AtomicU64::new(0));
        let mut erasure_gate = if shared.erase_key_store.is_some() {
            Some(crate::erasure::RuntimeErasureGate::open(
                partition,
                shared.cfg.erase_deadline_ns(),
                Some(dirs.meta.clone()),
                shared.erase_key_store.clone(),
                &*shared.clock,
                erasure_floor.clone(),
            )?)
        } else {
            None
        };
        let (newest, disk_tables) = if let (Some(dctx), Some(link_cfg)) =
            (self.disk_ctx.as_ref(), self.tables_cfg.as_ref())
        {
            let Some(state_dir) = lock(&self.storage).state_dir(partition)? else {
                return Err(RuntimeError::Config(
                    "disk_state requires storage with per-partition state directories".to_string(),
                ));
            };
            let timer_factory = shared.disk_timer_wheel.map(|tw_cfg| {
                crate::runtime::build_timer_store_factory(
                    shared.aux_root_dir.clone(),
                    shared.clock.clone(),
                    partition,
                    tw_cfg,
                )
            });
            let idem_factory = shared.ttl_idempotency.map(|idem_cfg| {
                crate::runtime::build_idem_store_factory(
                    shared.aux_root_dir.clone(),
                    shared.clock.clone(),
                    partition,
                    idem_cfg,
                )
            });
            let transfer = self.transfers.get(partition as usize).cloned().flatten();
            let (newest, ts, pt, lp) = open_group_disk_standby(
                dctx,
                &shared.app,
                &shared.cfg,
                shared.placement.rule(),
                partition,
                state_dir,
                open,
                point,
                base,
                chosen_boundaries,
                link_cfg,
                transfer,
                inbox,
                &mut followers,
                timer_factory,
                idem_factory,
            )?;
            (newest, Some((ts, pt, lp)))
        } else {
            let newest = attach_standby(
                &shared.app,
                &shared.cfg,
                shared.placement.rule(),
                partition,
                dirs,
                snapshots,
                stop_on_erased_fact,
                erasure_floor,
                open,
                point,
                base,
                chosen_boundaries,
                inbox,
                &mut followers,
                shared.disk_timer_wheel.map(|tw_cfg| {
                    crate::runtime::build_timer_store_factory(
                        shared.aux_root_dir.clone(),
                        shared.clock.clone(),
                        partition,
                        tw_cfg,
                    )
                }),
                shared.ttl_idempotency.map(|idem_cfg| {
                    crate::runtime::build_idem_store_factory(
                        shared.aux_root_dir.clone(),
                        shared.clock.clone(),
                        partition,
                        idem_cfg,
                    )
                }),
            )?;
            (newest, None)
        };
        if let Some(ref mut gate) = erasure_gate {
            let boot_up_to = point.get();
            gate.reconcile_boot(boot_up_to, &*shared.clock);
            if boot_up_to > gate.max_scanned_lsn()
                && let Ok(mut raw) = (open)()
            {
                gate.scan_with_reader(
                    raw.as_mut(),
                    boot_up_to,
                    &*shared.app,
                    shared.placement.rule(),
                );
            }
            let floor = gate.destroyed_snapshot_floor(newest);
            if floor > newest {
                inbox.request_erasure_snapshot_at(floor);
            }
        }
        let (tables_shared, part_tables, loader_part) = if let Some((ts, pt, lp)) = disk_tables {
            (Some(ts), Some(pt), Some(lp))
        } else if let Some(ref link_cfg) = self.tables_cfg {
            let Some(standby) = followers.replica.as_ref() else {
                return Err(RuntimeError::Config(
                    "an application with tables needs a snapshot store: its standby saves the \
                     store of its tables with the snapshots"
                        .to_string(),
                ));
            };
            let engine_cfg = EngineConfig {
                partition,
                partition_rule: shared.placement.rule(),
                ..shared.cfg.engine.clone()
            };
            let link = load::link_standby(standby, partition, &engine_cfg, link_cfg)
                .map_err(|why| RuntimeError::Config(why.to_string()))?;
            followers.tables = Some(link.follower);
            (Some(link.shared), Some(link.partition), Some(link.loader))
        } else {
            (None, None, None)
        };
        inbox.newest.fetch_max(newest.0, Ordering::AcqRel);
        followers.initial_snapshot = newest;
        if let Some(limit) = group_pin_limit {
            followers.group_pin_cap = Some(GroupPinCap {
                limit,
                log_dir: dirs.log.clone(),
            });
        }
        followers.log_free_dir = Some(dirs.log.clone());
        followers.max_batches = Some(max_batches);
        let first = base.next();
        let mut views_start = OpenedViewsStart::default();
        let mut part_has_pin_capable = false;
        for (at, (projection, store)) in prepared.views.into_iter().enumerate() {
            let view_name = projection.name().to_string();
            let view_cap = shared.cfg.effective_view_cap(&view_name);
            let shared_proj = SharedProjection::new(projection);
            let (store, cell, out_of_service) = match open_view(
                partition,
                &view_name,
                store,
                first,
                None,
                view_cap.is_some(),
                &mut views_start,
                &mut part_has_pin_capable,
            ) {
                Ok(opened) => opened,
                Err(err) => {
                    for prev in 0..at {
                        if let Some(entry) = shared.views.get(prev) {
                            entry.clear_slot(partition);
                        }
                        if let Some(entry) = self.view_cells.get(prev) {
                            entry.clear_cell(partition);
                        }
                    }
                    return Err(err);
                }
            };
            if let Some(entry) = shared.views.get(at) {
                entry.set_slot(partition, view_name.clone(), store.clone());
            }
            if let Some(entry) = self.view_cells.get(at) {
                entry.set_cell(partition, view_name.clone(), cell.clone());
            }
            let open_for_view = open.clone();
            let point_for_view = point.clone();
            let meta = ViewMeta::new(
                view_name,
                shared_proj.clone(),
                cell.clone(),
                store.clone(),
                Box::new(move || {
                    committed_reader(&open_for_view, &point_for_view).map_err(EngineError::from)
                }),
            );
            followers.push_view(
                Box::new(ViewFollower::new(
                    shared.app.clone(),
                    partition,
                    Box::new(shared_proj),
                    store,
                    reader()?,
                )),
                cell,
                view_cap,
                out_of_service,
                Some(meta),
            );
        }
        if views_start.views_out_of_service > 0 {
            shared
                .views_out_of_service
                .fetch_add(views_start.views_out_of_service, Ordering::Relaxed);
        }
        if !views_start.follower_errors.is_empty() {
            lock(&shared.follower_errors).extend(views_start.follower_errors);
        }
        let mut sink_lead: Option<SinkLead> = None;
        for sink in prepared.sinks {
            let name = sink.name().to_string();
            let cap = shared.cfg.effective_sink_cap(&name);
            let mode = shared
                .cfg
                .sink_modes
                .get(&name)
                .copied()
                .unwrap_or_default();
            let leader_only = (mode == SinkMode::LeaderOnly).then(|| {
                let lead = sink_lead
                    .get_or_insert_with(|| {
                        let lead = SinkLead::new();
                        lead.set_now(started);
                        lead
                    })
                    .clone();
                (lead, shared.cfg.sink_poll)
            });
            let follower = match open_sink(partition, sink, reader()?, first, newest, leader_only) {
                Ok(follower) => follower,
                Err(err) => {
                    for entry in shared.views.iter() {
                        entry.clear_slot(partition);
                    }
                    for entry in self.view_cells.iter() {
                        entry.clear_cell(partition);
                    }
                    return Err(err);
                }
            };
            followers.push_other(
                FollowerKind::Sink,
                Box::new(follower),
                cap,
                mode == SinkMode::LeaderOnly,
            );
        }
        followers.sink_lead = sink_lead.clone();
        let existing_sync =
            if blob::tracks_sync(self.replicate_blobs) && !self.pin_stores.is_empty() {
                let _io = lock(&self.sync_io);
                let store_handle = &self.pin_stores[partition as usize % self.pin_stores.len()];
                lock(store_handle)
                    .sync_mark(partition)
                    .map_err(RuntimeError::Storage)?
            } else {
                None
            };
        let log_last = match reader() {
            Ok(r) => r.last(),
            Err(_) => Lsn::ZERO,
        };
        let has_data =
            has_batches || base > Lsn::ZERO || log_last > Lsn::ZERO || newest > Lsn::ZERO;
        let (start_pin, skipped) = match attach_blob_pins(
            &shared.app,
            &shared.cfg,
            shared.placement.rule(),
            partition,
            open,
            point,
            first,
            self.pins.as_ref(),
            self.wanted.as_ref(),
            &self.pin_stores,
            &self.sync_io,
            &mut followers,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                for entry in shared.views.iter() {
                    entry.clear_slot(partition);
                }
                for entry in self.view_cells.iter() {
                    entry.clear_cell(partition);
                }
                return Err(err);
            }
        };
        let lag_reader: Box<dyn LogReader> = Box::new(Bounded::new(lag_raw, point.clone()));
        let lag = followers.init_lag(lag_reader, shared.cfg.follower_slow_after, Instant::now());
        if shared.cfg.has_any_lag_cap() && !lag.can_measure_bytes() {
            for entry in shared.views.iter() {
                entry.clear_slot(partition);
            }
            for entry in self.view_cells.iter() {
                entry.clear_cell(partition);
            }
            return Err(RuntimeError::Config(format!(
                "partition {partition}: follower lag caps require a log reader that reports held \
                 bytes"
            )));
        }
        Ok(BuiltLiveFollowers {
            followers,
            lag,
            start_pin,
            skipped,
            existing_sync,
            has_data,
            tables_shared,
            part_tables,
            loader_part,
            sink_lead,
            erasure_gate,
        })
    }

    /// Starts a replica in `partition` in strict order:
    /// 1. Disk thread takes the log store.
    /// 2. Partition thread builds [`Replica`] and [`Member`].
    /// 3. Follower thread takes [`PartFollowers`].
    /// 4. Partition thread reopens the queue (if closed) and enters `serve`.
    fn start_replica(
        &self,
        shared: &Arc<Shared<A>>,
        links: &Arc<dyn PeerLinks>,
        partition: PartitionId,
        format: bool,
    ) -> Result<(), RuntimeError> {
        let slot = self.slot(partition)?;
        let op = lock(&slot.op_lock);
        self.start_replica_locked(shared, links, partition, format, format, None, &op)
    }

    #[allow(clippy::too_many_arguments)]
    fn start_replica_locked(
        &self,
        shared: &Arc<Shared<A>>,
        links: &Arc<dyn PeerLinks>,
        partition: PartitionId,
        format: bool,
        is_new_group: bool,
        prepared: Option<PreparedFollowers<A>>,
        _op: &MutexGuard<'_, ()>,
    ) -> Result<(), RuntimeError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(RuntimeError::Config(
                "cannot start a replica while the runtime is shutting down".to_string(),
            ));
        }
        let slot = self.slot(partition)?;
        let existing = match &*lock(&slot.state) {
            SlotState::NeverStarted { .. } => {
                if slot.has_boot_retired.load(Ordering::Acquire) {
                    return Err(RuntimeError::Config(format!(
                        "partition {partition} is retired; use Runtime::join to replace the \
                         retired record or forget_replica before start_replica"
                    )));
                }
                None
            }
            SlotState::Started { inbox, disk } => match inbox.phase() {
                PHASE_RUNNING => {
                    return Err(RuntimeError::Config(format!(
                        "partition {partition} already has a running replica"
                    )));
                }
                PHASE_RETIRING => {
                    return Err(RuntimeError::Config(format!(
                        "partition {partition} replica is currently stopping"
                    )));
                }
                PHASE_FAILED => {
                    return Err(RuntimeError::Config(format!(
                        "partition {partition} replica failed and cannot be restarted"
                    )));
                }
                _ if inbox.has_retired() => {
                    return Err(RuntimeError::Config(format!(
                        "partition {partition} is retired; use Runtime::join to replace the \
                         retired record or forget_replica before start_replica"
                    )));
                }
                _ => Some((inbox.clone(), disk.clone())),
            },
            SlotState::SpawnFailed => {
                return Err(RuntimeError::Config(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(RuntimeError::Config(format!(
                    "partition {partition} failed to start at boot: {reason}"
                )));
            }
        };
        let dirs = lock(&self.storage).replica(partition)?;
        let prepared = match prepared {
            Some(prepared) => prepared,
            None => self.preflight_live_start(shared, partition, &dirs)?,
        };
        let tally = match &existing {
            Some((inbox, _)) => inbox.disk_tally(),
            None => Arc::new(AtomicDiskStats::default()),
        };
        let active = match boot_partition_store_counted(
            partition,
            &self.group,
            &dirs,
            shared.cfg.snapshot_every,
            format,
            self.disk_ctx.is_some(),
            &tally,
        )? {
            BootedStore::Active(active) => *active,
            BootedStore::Retired { area, forgotten } => {
                if existing.is_none() {
                    slot.set_boot_retired(Some(area.clone()));
                }
                self.published_node.set_slot(
                    partition,
                    PartitionSlotState::Retired {
                        stint: area.stint,
                        record: area.record.clone(),
                        durable_epoch: area.record.epoch,
                        forgotten,
                    },
                );
                return Err(RuntimeError::Config(format!(
                    "partition {partition} superblock is retired; use Runtime::join to replace \
                     the retired record or forget_replica before start_replica"
                )));
            }
        };
        let ActiveBoot {
            store,
            boot,
            boot_incarnations,
            snapshots,
            has_batches,
            initial_batches,
            durable_epoch,
            learner_move,
            boot_area,
            ..
        } = active;
        if let Some(area) = &boot_area {
            self.address_book
                .update_members(partition, &area.record, &**links);
        }
        let relaxed_durability = shared.cfg.engine.durability == Durability::Relaxed;
        let rc = self.group.replica_config(
            partition,
            seed(self.group.me, partition),
            relaxed_durability,
            self.replicate_blobs,
            shared.cfg.erase_deadline_ns(),
        );
        if self.group.default_promise == Promise::Replicated && !rc.memory_acks.is_on() {
            return Err(RuntimeError::Config(format!(
                "partition {partition}: default_promise Replicated requires memory_acks to be \
                 enabled"
            )));
        }
        let max_batches = u64::try_from(rc.max_batches).unwrap_or(u64::MAX);
        let without_primary_bound_ns = rc.election_timeout.saturating_mul(3);
        let group_pin_limit = (shared.cfg.snapshot_every > 0)
            .then(|| max_batches.saturating_sub(shared.cfg.snapshot_every.saturating_mul(2)));
        let tick_every = (rc.heartbeat.min(rc.request_timeout) / 4).max(MIN_TICK);
        let started = shared.clock.now();
        let wall_ms = shared.clock.wall().max(self.swept).0 / 1_000_000;
        let open = store.opener(dirs.log.clone(), &tally);
        let lag_raw = store.raw_reader(dirs.log.clone());
        let engine_cfg = EngineConfig {
            partition,
            partition_rule: shared.placement.rule(),
            ..shared.cfg.engine.clone()
        };
        let follower_inbox = self.follower_for(partition).clone();
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        let (go_tx, go_rx) = std_mpsc::sync_channel(1);
        let stored_wire_versions = store.stored_wire_versions();
        let payload = StartPayload {
            rc,
            boot,
            boot_incarnations,
            wire_versions: self.group.wire_versions,
            stored_wire_versions,
            started,
            wall_ms,
            default_promise: self.group.default_promise,
            tick_every,
            engine_cfg,
            open: open.clone(),
            initial_batches,
            durable_epoch,
            learner_move,
            ready: ready_tx,
            go: go_rx,
        };

        let (inbox, disk) = if let Some((inbox, disk)) = existing {
            inbox.reset_for_restart();
            // Step 1: disk thread takes the store.
            disk.take(store).map_err(RuntimeError::Config)?;
            // Step 2: partition thread builds Replica and Member.
            if inbox.push_cmd(PartCmd::Start(Box::new(payload))).is_err() {
                disk.give_up();
                inbox.clear_disk();
                return Err(RuntimeError::Config(format!(
                    "partition {partition} thread has stopped"
                )));
            }
            shared.parts[partition as usize].wake();
            (inbox, disk)
        } else {
            let inbox = Arc::new(GroupInbox::new(
                self.group.inbox,
                self.group.inbox_bytes,
                tally,
            ));
            inbox.set_phase(PHASE_EMPTY);
            inbox.set_follower(follower_inbox.clone());
            let disk = Arc::new(
                DiskQueue::with_spin(self.group.disk_queue, shared.cfg.disk_spin)
                    .with_meta(dirs.meta.clone()),
            );
            // Step 1: spawn the permanent disk thread owning `store`.
            let (shared2, inbox2, disk2) = (shared.clone(), inbox.clone(), disk.clone());
            let disk_handle = lock(&self.lease)
                .spawn(&format!("zr-disk-{partition}"), None, move || {
                    disk_run(shared2, inbox2, partition, store, disk2)
                })
                .map_err(RuntimeError::Thread)?;
            lock(&self.spawned_workers).push(disk_handle);

            let taken = {
                let mut state = lock(&slot.state);
                match std::mem::replace(&mut *state, SlotState::SpawnFailed) {
                    SlotState::NeverStarted { rx, spawn } => (rx, spawn),
                    other => {
                        *state = other;
                        disk.give_up();
                        disk.stop();
                        return Err(RuntimeError::Config(format!(
                            "partition {partition} slot changed state while starting"
                        )));
                    }
                }
            };
            let (rx, spawn_fn) = taken;
            let core = shared.cfg.pin_from.map(|first| first + partition as usize);
            let touch_memory = shared.cfg.local_memory && shared.cfg.pin_from.is_some();
            let args = PartBootArgs {
                id: partition,
                cluster_id: self.group.cluster_id,
                shared: shared.clone(),
                inbox: inbox.clone(),
                rx,
                links: links.clone(),
                disk: disk.clone(),
                swept: self.swept,
                touch_memory,
                address_book: self.address_book.clone(),
                published_node: self.published_node.clone(),
                transfer: self.transfers.get(partition as usize).cloned().flatten(),
                gossip: self.gossip.clone(),
                first_start: payload,
            };
            // Step 2: spawn the permanent partition thread to build Replica and Member.
            let part_handle = {
                let lease = lock(&self.lease);
                match spawn_fn(&lease, &format!("zr-part-{partition}"), core, args) {
                    Ok(handle) => handle,
                    Err(err) => {
                        drop(lease);
                        disk.give_up();
                        disk.stop();
                        return Err(RuntimeError::starting(partition, err));
                    }
                }
            };
            lock(&self.spawned_partitions).push(part_handle);
            slot.set_boot_retired(None);
            *lock(&slot.state) = SlotState::Started {
                inbox: inbox.clone(),
                disk: disk.clone(),
            };
            let _ = shared.parts[partition as usize].group.set(inbox.clone());
            (inbox, disk)
        };

        let (point, base, committed_boundaries, blob_meta) = match ready_rx.recv() {
            Ok(Ok(quad)) => quad,
            Ok(Err(err)) => {
                drop(go_tx);
                sync_rollback(shared, partition, &inbox, &disk);
                self.address_book.clear_partition(partition, &**links);
                return Err(err);
            }
            Err(_) => {
                drop(go_tx);
                disk.give_up();
                inbox.clear_disk();
                self.address_book.clear_partition(partition, &**links);
                return Err(RuntimeError::Config(format!(
                    "partition {partition} thread stopped while building the replica"
                )));
            }
        };

        let archive_state = {
            let initial_role = if blob_meta.consensus_role == Role::Primary {
                ArchiveRole::Primary
            } else {
                ArchiveRole::Backup
            };
            let mut storage_guard = lock(&self.storage);
            match open_partition_archive(
                partition,
                &self.group,
                &mut **storage_guard,
                &open,
                &point,
                initial_role,
                started,
            ) {
                Ok(arch) => arch,
                Err(err) => {
                    drop(storage_guard);
                    drop(go_tx);
                    sync_rollback(shared, partition, &inbox, &disk);
                    self.address_book.clear_partition(partition, &**links);
                    return Err(err);
                }
            }
        };

        // Step 3: follower and loader threads take the partition's followers
        // and loader state.
        let BuiltLiveFollowers {
            followers,
            lag,
            start_pin,
            skipped,
            existing_sync,
            has_data,
            tables_shared,
            part_tables,
            loader_part,
            sink_lead,
            erasure_gate,
        } = match self.build_live_followers(
            shared,
            partition,
            &dirs,
            snapshots,
            &open,
            lag_raw,
            &point,
            base,
            has_batches,
            max_batches,
            &committed_boundaries,
            group_pin_limit,
            &inbox,
            prepared,
            started,
        ) {
            Ok(built) => built,
            Err(err) => {
                drop(go_tx);
                sync_rollback(shared, partition, &inbox, &disk);
                self.address_book.clear_partition(partition, &**links);
                return Err(err);
            }
        };
        if let Some(ts) = tables_shared
            && let Some(prev) = shared.parts[partition as usize].set_tables(Some(ts))
        {
            prev.readers.close();
        }
        inbox.set_without_primary_bound_ns(without_primary_bound_ns);
        let blob_add = if self.replicate_blobs
            && let Some(ref bc) = self.blob_cfg
        {
            let decision = {
                let _io = lock(&self.sync_io);
                let mut store_guard = (!self.pin_stores.is_empty())
                    .then(|| lock(&self.pin_stores[partition as usize % self.pin_stores.len()]));
                let joined = match store_guard.as_mut() {
                    Some(store) => store.joined().map_err(RuntimeError::Storage)?,
                    None => true,
                };
                let input = PartitionBlobStartInput {
                    partition,
                    member_role: blob_meta.member_role,
                    member_count: blob_meta.record.members.len(),
                    joined,
                    is_new_group,
                    has_data,
                    staging: self.staging,
                    start_pin,
                    skipped,
                    existing_sync,
                };
                let store_ref = store_guard.as_mut().map(|g| g.as_mut());
                match apply_partition_blob_start(input, store_ref, self.wanted.as_deref()) {
                    Ok(decision) => decision,
                    Err(err) => {
                        drop(go_tx);
                        self.detach_partition_parts(shared, partition);
                        sync_rollback(shared, partition, &inbox, &disk);
                        self.address_book.clear_partition(partition, &**links);
                        return Err(RuntimeError::Storage(err));
                    }
                }
            };
            let pin_lsn = self.wanted.as_ref().map(|w| w.pin(partition));
            match build_partition_copier(
                bc.clone(),
                partition,
                &blob_meta,
                decision.start,
                started,
                pin_lsn,
            ) {
                Ok(copier) => Some(BlobControlEvent::AddPartition {
                    partition,
                    copier: Box::new(copier),
                    record_bytes: blob_meta.record_bytes.clone(),
                    first_view: blob_meta.record.first_view,
                    initial_sync: decision.sync_target,
                }),
                Err(err) => {
                    drop(go_tx);
                    self.detach_partition_parts(shared, partition);
                    sync_rollback(shared, partition, &inbox, &disk);
                    self.address_book.clear_partition(partition, &**links);
                    return Err(err);
                }
            }
        } else {
            None
        };
        if let Some(loader_part) = loader_part
            && let Some(loader_inbox) = self.loader_for(partition)
            && let Err(why) = loader_inbox.take(loader_part)
        {
            drop(go_tx);
            self.detach_partition_parts(shared, partition);
            sync_rollback(shared, partition, &inbox, &disk);
            self.address_book.clear_partition(partition, &**links);
            return Err(RuntimeError::Config(why));
        }
        if let Err(why) = follower_inbox.take(followers) {
            drop(go_tx);
            self.detach_partition_parts(shared, partition);
            sync_rollback(shared, partition, &inbox, &disk);
            self.address_book.clear_partition(partition, &**links);
            return Err(RuntimeError::Config(why));
        }
        shared.parts[partition as usize].set_follower_lag(Some(lag));

        // Step 4: register the partition in the blob hub and archive worker
        // strictly before releasing the partition thread to enter `serve`, so
        // initial `Role` / `Members` / `Proposed` / `WholeQuestion` control
        // events and archive signals are never dropped ahead of mount.
        let mut blob_added = false;
        if let Some(event) = blob_add
            && let Some(gb) = shared.blobs.as_ref().and_then(|b| b.group.as_ref())
        {
            gb.push_control(event);
            blob_added = true;
        }
        let archive_part_handle =
            if let (Some(worker), Some(state)) = (self.archive_worker.as_ref(), archive_state) {
                let ctx = ArchivePeerContext {
                    cluster_id: self.group.cluster_id,
                    local_node: self.group.me,
                    epoch: blob_meta.record.epoch,
                    stint: blob_meta.stint,
                    view: blob_meta.view,
                };
                let peers: Vec<u16> = blob_meta
                    .record
                    .members
                    .iter()
                    .map(|m| m.node)
                    .filter(|&n| n != self.group.me)
                    .collect();
                worker.mount(partition, state, ctx, peers, blob_meta.commit)
            } else {
                None
            };
        let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
        if go_tx
            .send(PartGo {
                tables: part_tables.map(Box::new),
                sink_lead,
                archive: archive_part_handle,
                erasure_gate,
                ack: ack_tx,
            })
            .is_err()
            || ack_rx.recv().is_err()
        {
            if let Some(worker) = self.archive_worker.as_ref() {
                worker.unmount(partition);
            }
            if blob_added && let Some(gb) = shared.blobs.as_ref().and_then(|b| b.group.as_ref()) {
                gb.push_control(BlobControlEvent::DropPartition { partition });
            }
            self.detach_partition_parts(shared, partition);
            sync_rollback(shared, partition, &inbox, &disk);
            self.address_book.clear_partition(partition, &**links);
            return Err(RuntimeError::Config(format!(
                "partition {partition} thread stopped before serving"
            )));
        }
        Ok(())
    }

    /// Stops a replica in `partition` in reverse order:
    /// 1. Follower thread gives up and drops [`PartFollowers`].
    /// 2. Partition thread steps down its engine (`NotLeader`), drains the
    ///    queue (`NotLeader`), drops [`Member`] and [`Replica`], and enters
    ///    the empty-slot loop (retaining `retired` when `Some`).
    /// 3. Disk thread drains queued operations and drops its log store.
    fn stop_or_retire(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        retired: Option<GroupArea>,
    ) -> Result<bool, RuntimeError> {
        if let Some(area) = &retired {
            if area.role != MemberRole::Retired {
                return Err(RuntimeError::Config(
                    "retired group area must carry MemberRole::Retired".to_string(),
                ));
            }
            area.check()
                .map_err(|why| RuntimeError::Config(format!("invalid retired area: {why}")))?;
        }
        let slot = self.slot(partition)?;
        let _op = lock(&slot.op_lock);
        let started = match &*lock(&slot.state) {
            SlotState::NeverStarted { .. } => {
                if let Some(area) = retired {
                    self.published_node.set_slot(
                        partition,
                        PartitionSlotState::Retired {
                            stint: area.stint,
                            record: area.record.clone(),
                            durable_epoch: area.record.epoch,
                            forgotten: false,
                        },
                    );
                    if let Some(gb) = shared.blobs.as_ref().and_then(|b| b.group.as_ref()) {
                        gb.push_control(BlobControlEvent::Retired {
                            partition,
                            area: area.clone(),
                        });
                    }
                    if let Some(pins) = &shared.pins {
                        pins.set_active(partition, false);
                    }
                    slot.set_boot_retired(Some(area));
                    if let Some(links) = self.links.upgrade() {
                        self.address_book.clear_partition(partition, &*links);
                    }
                }
                return Ok(false);
            }
            SlotState::SpawnFailed => {
                return Err(RuntimeError::Config(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(RuntimeError::Config(format!(
                    "partition {partition} failed to start at boot: {reason}"
                )));
            }
            SlotState::Started { inbox, disk } => (inbox.clone(), disk.clone()),
        };
        let (inbox, disk) = started;
        let phase = inbox.phase();
        if phase == PHASE_FAILED {
            return Err(RuntimeError::Config(format!(
                "partition {partition} replica failed"
            )));
        }
        let was_running = phase == PHASE_RUNNING || phase == PHASE_RETIRING;
        if phase == PHASE_RUNNING {
            inbox.set_phase(PHASE_RETIRING);
        }
        // Step 1: follower, loader, views, tables and background archive
        // worker give up partition first.
        self.detach_partition_parts(shared, partition);
        if let Some(ref worker) = self.archive_worker {
            worker.unmount(partition);
        }
        // Step 2: partition stops and drops Member and Replica second.
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        if inbox
            .push_cmd(PartCmd::Stop {
                retired,
                reply: reply_tx,
            })
            .is_ok()
        {
            shared.parts[partition as usize].wake();
            let _ = reply_rx.recv();
        }
        if let Some(Some(xfer)) = self.transfers.get(partition as usize) {
            let _ = xfer.on_store_restart(shared.clock.now());
        }
        // Step 3: disk thread finishes queued operations and drops store last.
        disk.give_up();
        inbox.clear_disk();
        if inbox.phase() == PHASE_FAILED {
            return Err(RuntimeError::Config(format!(
                "partition {partition} replica failed while stopping"
            )));
        }
        inbox.set_phase(PHASE_EMPTY);
        Ok(was_running)
    }

    /// Clears any retained retired record for `partition` and removes its
    /// on-disk log, superblock, and snapshot files. Refused while the slot
    /// holds a running replica.
    fn forget_replica(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
    ) -> Result<(), RuntimeError> {
        let slot = self.slot(partition)?;
        let _op = lock(&slot.op_lock);
        let started = match &*lock(&slot.state) {
            SlotState::NeverStarted { .. } => None,
            SlotState::SpawnFailed => {
                return Err(RuntimeError::Config(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(RuntimeError::Config(format!(
                    "partition {partition} failed to start at boot and cannot be forgotten while \
                     the runtime runs: {reason}"
                )));
            }
            SlotState::Started { inbox, .. } => {
                match inbox.phase() {
                    PHASE_RUNNING | PHASE_RETIRING => {
                        return Err(RuntimeError::Config(format!(
                            "partition {partition} replica is still running; stop or retire it \
                             before forgetting"
                        )));
                    }
                    PHASE_FAILED => {
                        return Err(RuntimeError::Config(format!(
                            "partition {partition} replica failed and cannot be forgotten while \
                             the runtime runs"
                        )));
                    }
                    _ => {}
                }
                Some(inbox.clone())
            }
        };
        let dirs = lock(&self.storage).replica(partition)?;
        let state_dir = if shared.cfg.disk_state.is_some() {
            lock(&self.storage).state_dir(partition)?
        } else {
            None
        };
        let io = |e: io::Error| RuntimeError::Log {
            partition,
            error: LogError::Io(e),
        };
        // Clear log, snapshots, and any disk_state checkpoint directory strictly
        // BEFORE `dirs.meta` so an error or crash mid-teardown never leaves data
        // files without their superblock.
        clear_dir(&*dirs.log).map_err(io)?;
        if let Some(snap) = &dirs.snapshots {
            clear_dir(&**snap).map_err(io)?;
        }
        if let Some(state) = &state_dir {
            clear_dir(&**state).map_err(io)?;
        }
        clear_dir(&*dirs.meta).map_err(io)?;
        if let Some(inbox) = started {
            let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
            if inbox.push_cmd(PartCmd::Forget { reply: reply_tx }).is_err() {
                return Err(RuntimeError::Config(format!(
                    "partition {partition} thread has stopped"
                )));
            }
            shared.parts[partition as usize].wake();
            match reply_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(RuntimeError::Config(format!(
                        "partition {partition} thread stopped before completing forget"
                    )));
                }
            }
        } else {
            slot.set_boot_retired(None);
            if let Some(gb) = shared.blobs.as_ref().and_then(|b| b.group.as_ref()) {
                gb.push_control(BlobControlEvent::DropPartition { partition });
            }
            if let Some(pins) = &shared.pins {
                pins.set_active(partition, false);
            }
        }
        self.published_node
            .set_slot(partition, PartitionSlotState::Empty);
        let me = &shared.parts[partition as usize];
        me.stopped.store(false, Ordering::SeqCst);
        *lock(&me.reason) = None;
        Ok(())
    }

    fn is_running(&self, partition: PartitionId) -> bool {
        let Some(slot) = self.slots.get(partition as usize) else {
            return false;
        };
        match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } => inbox.phase() == PHASE_RUNNING,
            SlotState::NeverStarted { .. }
            | SlotState::SpawnFailed
            | SlotState::BootFailed { .. } => false,
        }
    }

    fn is_retired(&self, partition: PartitionId) -> bool {
        let Some(slot) = self.slots.get(partition as usize) else {
            return false;
        };
        match &*lock(&slot.state) {
            SlotState::NeverStarted { .. } => slot.has_boot_retired.load(Ordering::Acquire),
            SlotState::Started { inbox, .. } => inbox.has_retired(),
            SlotState::SpawnFailed | SlotState::BootFailed { .. } => false,
        }
    }

    fn members_live(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
    ) -> Result<PartitionMembers, MembershipError> {
        let slot = self.slot_checked(partition)?;
        let running_inbox = match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => {
                Some(inbox.clone())
            }
            _ => None,
        };
        if let Some(inbox) = running_inbox {
            let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
            if inbox.push_cmd(PartCmd::Members { reply: reply_tx }).is_ok() {
                shared.parts[partition as usize].wake();
                if let Ok(snap) = reply_rx.recv() {
                    return Ok(snap);
                }
            }
        }
        self.published_node
            .members(partition)
            .ok_or(MembershipError::UnknownPartition(partition))
    }

    fn join(
        &self,
        shared: &Arc<Shared<A>>,
        partition: PartitionId,
        incoming: GroupRecord,
        move_for: LearnerMove,
    ) -> Result<JoinResult, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let links = self.links.upgrade().ok_or(MembershipError::ShuttingDown)?;
        let slot = self.slot_checked(partition)?;
        let _join_guard = lock(&self.join_lock);
        let op = lock(&slot.op_lock);
        let other_learners = self.published_node.learner_count(Some(partition));
        let started_inbox = match &*lock(&slot.state) {
            SlotState::NeverStarted { .. } => None,
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            SlotState::Started { inbox, .. } => Some(inbox.clone()),
        };
        if let Some(inbox) = &started_inbox {
            Self::wait_while_retiring(inbox);
            match inbox.phase() {
                PHASE_RUNNING => {
                    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
                    inbox
                        .push_cmd(PartCmd::CheckJoin {
                            incoming: incoming.clone(),
                            reply: reply_tx,
                        })
                        .map_err(|_| MembershipError::ShuttingDown)?;
                    shared.parts[partition as usize].wake();
                    match reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)? {
                        Ok(JoinActiveCheck::ExistingLearner {
                            stint,
                            learner_move,
                        }) => {
                            self.group.admit_learner_join(
                                partition,
                                Some((stint, learner_move)),
                                other_learners + 1,
                                move_for,
                            )?;
                            return Ok(JoinResult {
                                partition,
                                node: self.group.me,
                                stint,
                                addresses: self.published_node.own_addresses(),
                                already_learner: true,
                                move_for,
                            });
                        }
                        Ok(JoinActiveCheck::NotRunning) => {
                            Self::wait_while_retiring(inbox);
                            if inbox.phase() == PHASE_RETIRING {
                                return Err(MembershipError::Busy(format!(
                                    "partition {partition} is still stopping; retry join"
                                )));
                            }
                        }
                        Err(err) => return Err(err),
                    }
                }
                PHASE_RETIRING => {
                    return Err(MembershipError::Busy(format!(
                        "partition {partition} is currently stopping; retry join"
                    )));
                }
                PHASE_FAILED => {
                    return Err(MembershipError::Failed(format!(
                        "partition {partition} failed and cannot accept a join"
                    )));
                }
                _ => {}
            }
        }
        let dirs = lock(&self.storage)
            .replica(partition)
            .map_err(|e| MembershipError::Failed(e.to_string()))?;
        if is_recoverable_half_format(partition, &dirs)
            .map_err(|e| MembershipError::Failed(e.to_string()))?
        {
            clear_superblock_files(&*dirs.meta)
                .map_err(|e| MembershipError::Failed(e.to_string()))?;
            let _ = remove_learner_move(&*dirs.meta);
        }
        let existing_disk =
            read_disk_area(partition, &dirs).map_err(|e| MembershipError::Failed(e.to_string()))?;
        let existing_area = match existing_disk {
            None => None,
            Some(None) => {
                return Err(MembershipError::Invalid(format!(
                    "partition {partition} already holds a formatted replica without a group \
                     area"
                )));
            }
            Some(Some(area)) => Some(area),
        };
        let decision = check_join(self.group.me, existing_area.as_ref(), &incoming)
            .map_err(MembershipError::Join)?;
        match decision {
            JoinDecision::ExistingLearner { stint } => {
                let existing_move = match read_learner_move(&*dirs.meta)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?
                {
                    Some((s, info)) if s == stint => Some(info),
                    _ => None,
                };
                self.group.admit_learner_join(
                    partition,
                    Some((stint, existing_move)),
                    other_learners + 1,
                    move_for,
                )?;
                let prepared = self
                    .preflight_live_start(shared, partition, &dirs)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                self.start_replica_locked(
                    shared,
                    &links,
                    partition,
                    false,
                    false,
                    Some(prepared),
                    &op,
                )
                .map_err(|e| MembershipError::Failed(e.to_string()))?;
                Ok(JoinResult {
                    partition,
                    node: self.group.me,
                    stint,
                    addresses: self.published_node.own_addresses(),
                    already_learner: true,
                    move_for,
                })
            }
            JoinDecision::Fresh => {
                self.group
                    .admit_learner_join(partition, None, other_learners, move_for)?;
                let has_log = dir_has_files(&*dirs.log)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                let has_snaps = match &dirs.snapshots {
                    Some(s) => {
                        dir_has_files(&**s).map_err(|e| MembershipError::Failed(e.to_string()))?
                    }
                    None => false,
                };
                let has_state = if shared.cfg.disk_state.is_some() {
                    match lock(&self.storage)
                        .state_dir(partition)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?
                    {
                        Some(state) => dir_has_files(&*state)
                            .map_err(|e| MembershipError::Failed(e.to_string()))?,
                        None => false,
                    }
                } else {
                    false
                };
                if has_log || has_snaps || has_state {
                    return Err(MembershipError::Invalid(format!(
                        "partition {partition} holds data without a superblock"
                    )));
                }
                let stint =
                    draw_nonzero_stint(None).map_err(|e| MembershipError::Failed(e.to_string()))?;
                let area = GroupArea::new_learner(self.group.me, stint, incoming)
                    .map_err(|why| MembershipError::Invalid(why.to_string()))?;
                // Pre-flight validate all views, sinks, tables, archive and
                // replica config strictly BEFORE writing `learner.move` or
                // formatting `superblock`.
                let prepared = self
                    .preflight_live_start(shared, partition, &dirs)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                let move_info = LearnerMoveInfo {
                    move_for,
                    joined_at_ms: now_wall_ms(),
                };
                // Persist `learner.move` strictly BEFORE formatting the learner
                // superblock so a crash can never leave a learner without its
                // durable move record.
                write_learner_move(&*dirs.meta, stint, move_info)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                if let Err(err) = format_with_area(partition, &self.group, &dirs, &area) {
                    let _ = remove_learner_move(&*dirs.meta);
                    return Err(MembershipError::Failed(err.to_string()));
                }
                self.start_replica_locked(
                    shared,
                    &links,
                    partition,
                    false,
                    false,
                    Some(prepared),
                    &op,
                )
                .map_err(|e| MembershipError::Failed(e.to_string()))?;
                Ok(JoinResult {
                    partition,
                    node: self.group.me,
                    stint,
                    addresses: self.published_node.own_addresses(),
                    already_learner: false,
                    move_for,
                })
            }
            JoinDecision::ReplaceRetired => {
                self.group
                    .admit_learner_join(partition, None, other_learners, move_for)?;
                let old_stint = existing_area.as_ref().map(|a| a.stint);
                let stint = draw_nonzero_stint(old_stint)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                let area = GroupArea::new_learner(self.group.me, stint, incoming)
                    .map_err(|why| MembershipError::Invalid(why.to_string()))?;
                // Pre-flight validate strictly BEFORE clearing retired files or
                // writing `learner.move` / `superblock`.
                let prepared = self
                    .preflight_live_start(shared, partition, &dirs)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                if let Some(inbox) = &started_inbox {
                    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
                    inbox
                        .push_cmd(PartCmd::Forget { reply: reply_tx })
                        .map_err(|_| MembershipError::ShuttingDown)?;
                    shared.parts[partition as usize].wake();
                    reply_rx
                        .recv()
                        .map_err(|_| MembershipError::ShuttingDown)?
                        .map_err(|e| MembershipError::Failed(e.to_string()))?;
                } else {
                    slot.set_boot_retired(None);
                }
                // Clear log, snapshots, and any disk_state checkpoint directory
                // strictly BEFORE `dirs.meta` so a crash mid-teardown never
                // leaves unreferenced data without its retired superblock tombstone.
                clear_dir(&*dirs.log).map_err(|e| MembershipError::Failed(e.to_string()))?;
                if let Some(snap) = &dirs.snapshots {
                    clear_dir(&**snap).map_err(|e| MembershipError::Failed(e.to_string()))?;
                }
                if shared.cfg.disk_state.is_some()
                    && let Some(state) = lock(&self.storage)
                        .state_dir(partition)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?
                {
                    clear_dir(&*state).map_err(|e| MembershipError::Failed(e.to_string()))?;
                }
                clear_dir(&*dirs.meta).map_err(|e| MembershipError::Failed(e.to_string()))?;
                let move_info = LearnerMoveInfo {
                    move_for,
                    joined_at_ms: now_wall_ms(),
                };
                write_learner_move(&*dirs.meta, stint, move_info)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                if let Err(err) = format_with_area(partition, &self.group, &dirs, &area) {
                    let _ = remove_learner_move(&*dirs.meta);
                    return Err(MembershipError::Failed(err.to_string()));
                }
                self.start_replica_locked(
                    shared,
                    &links,
                    partition,
                    false,
                    false,
                    Some(prepared),
                    &op,
                )
                .map_err(|e| MembershipError::Failed(e.to_string()))?;
                Ok(JoinResult {
                    partition,
                    node: self.group.me,
                    stint,
                    addresses: self.published_node.own_addresses(),
                    already_learner: false,
                    move_for,
                })
            }
        }
    }

    fn change(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        change: MemberChange,
        hold: Nanos,
    ) -> Result<ChangeAccepted, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        let inbox = match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => inbox.clone(),
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_FAILED => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} replica failed"
                )));
            }
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            _ => return Err(MembershipError::NotHeld(partition)),
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        inbox
            .push_cmd(PartCmd::Change {
                change,
                hold,
                reply: reply_tx,
            })
            .map_err(|_| MembershipError::ShuttingDown)?;
        shared.parts[partition as usize].wake();
        reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)?
    }

    fn drop_change(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        expected: Option<ExpectedChange>,
    ) -> Result<bool, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        let inbox = match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => inbox.clone(),
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_FAILED => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} replica failed"
                )));
            }
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            _ => return Err(MembershipError::NotHeld(partition)),
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        inbox
            .push_cmd(PartCmd::DropChange {
                expected,
                reply: reply_tx,
            })
            .map_err(|_| MembershipError::ShuttingDown)?;
        shared.parts[partition as usize].wake();
        reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)?
    }

    fn clear_pending_change_for_test(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
    ) -> Result<bool, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        let inbox = match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => inbox.clone(),
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_FAILED => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} replica failed"
                )));
            }
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            _ => return Err(MembershipError::NotHeld(partition)),
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        inbox
            .push_cmd(PartCmd::ClearPendingChangeForTest { reply: reply_tx })
            .map_err(|_| MembershipError::ShuttingDown)?;
        shared.parts[partition as usize].wake();
        reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)
    }

    fn drop_partition(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        stint: Option<u64>,
        expected_move: Option<LearnerMove>,
    ) -> Result<bool, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        let _op = lock(&slot.op_lock);
        let started_inbox = match &*lock(&slot.state) {
            SlotState::NeverStarted { .. } => None,
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            SlotState::Started { inbox, .. } => Some(inbox.clone()),
        };
        if let Some(inbox) = &started_inbox {
            Self::wait_while_retiring(inbox);
            match inbox.phase() {
                PHASE_RUNNING => {
                    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
                    inbox
                        .push_cmd(PartCmd::DropLearner {
                            stint,
                            expected_move,
                            reply: reply_tx,
                        })
                        .map_err(|_| MembershipError::ShuttingDown)?;
                    shared.parts[partition as usize].wake();
                    let dropped = reply_rx
                        .recv()
                        .map_err(|_| MembershipError::ShuttingDown)??;
                    if !dropped {
                        return Ok(false);
                    }
                    let dirs = lock(&self.storage)
                        .replica(partition)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?;
                    clear_dir(&*dirs.log).map_err(|e| MembershipError::Failed(e.to_string()))?;
                    if let Some(snap) = &dirs.snapshots {
                        clear_dir(&**snap).map_err(|e| MembershipError::Failed(e.to_string()))?;
                    }
                    if shared.cfg.disk_state.is_some()
                        && let Some(state) = lock(&self.storage)
                            .state_dir(partition)
                            .map_err(|e| MembershipError::Failed(e.to_string()))?
                    {
                        clear_dir(&*state).map_err(|e| MembershipError::Failed(e.to_string()))?;
                    }
                    clear_dir(&*dirs.meta).map_err(|e| MembershipError::Failed(e.to_string()))?;
                    self.published_node
                        .set_slot(partition, PartitionSlotState::Empty);
                    let me = &shared.parts[partition as usize];
                    me.stopped.store(false, Ordering::SeqCst);
                    *lock(&me.reason) = None;
                    return Ok(true);
                }
                PHASE_RETIRING => {
                    return Err(MembershipError::Busy(format!(
                        "partition {partition} is currently stopping"
                    )));
                }
                PHASE_FAILED => {
                    return Err(MembershipError::Failed(format!(
                        "partition {partition} replica failed"
                    )));
                }
                _ => {}
            }
        }
        let dirs = lock(&self.storage)
            .replica(partition)
            .map_err(|e| MembershipError::Failed(e.to_string()))?;
        let existing_disk =
            read_disk_area(partition, &dirs).map_err(|e| MembershipError::Failed(e.to_string()))?;
        match existing_disk {
            None => Ok(false),
            Some(None) => Err(MembershipError::Change {
                error: ChangeError::DropRefusedMember,
                leader_admin: None,
            }),
            Some(Some(area)) => match area.role {
                MemberRole::Member => Err(MembershipError::Change {
                    error: ChangeError::DropRefusedMember,
                    leader_admin: None,
                }),
                MemberRole::Retired => Err(MembershipError::DropRefused(
                    "partition is retired; use forget to reclaim its log and snapshot space while \
                     keeping its tombstone"
                        .to_string(),
                )),
                MemberRole::Learner => {
                    if let Some(want_stint) = stint
                        && area.stint != want_stint
                    {
                        return Err(MembershipError::DropRefused(format!(
                            "learner stint {} does not match requested stint {want_stint}",
                            area.stint
                        )));
                    }
                    if dir_has_files(&*dirs.log)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?
                    {
                        return Err(MembershipError::DropRefused(
                            "cannot drop a non-running learner with log files without verifying \
                             it through Replica::can_drop_partition"
                                .to_string(),
                        ));
                    }
                    if let Some(want_move) = expected_move {
                        let stored = match read_learner_move(&*dirs.meta)
                            .map_err(|e| MembershipError::Failed(e.to_string()))?
                        {
                            Some((s, info)) if s == area.stint => Some(info.move_for),
                            _ => None,
                        };
                        if stored != Some(want_move) {
                            return Err(MembershipError::DropRefused(
                                "learner move record does not match the move being cancelled"
                                    .to_string(),
                            ));
                        }
                    }
                    clear_dir(&*dirs.log).map_err(|e| MembershipError::Failed(e.to_string()))?;
                    if let Some(snap) = &dirs.snapshots {
                        clear_dir(&**snap).map_err(|e| MembershipError::Failed(e.to_string()))?;
                    }
                    if shared.cfg.disk_state.is_some()
                        && let Some(state) = lock(&self.storage)
                            .state_dir(partition)
                            .map_err(|e| MembershipError::Failed(e.to_string()))?
                    {
                        clear_dir(&*state).map_err(|e| MembershipError::Failed(e.to_string()))?;
                    }
                    clear_dir(&*dirs.meta).map_err(|e| MembershipError::Failed(e.to_string()))?;
                    self.published_node
                        .set_slot(partition, PartitionSlotState::Empty);
                    Ok(true)
                }
            },
        }
    }

    /// Reclaims log and snapshot space of a retired partition while keeping its
    /// retired superblock pair tombstone and notice responder intact. Unless
    /// `force` is true and data files remain, confirms via peers that a voting
    /// majority of the next epoch (or a newer one discovered over up to 8 hops)
    /// durably recorded that epoch first.
    fn forget(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        force: bool,
    ) -> Result<ForgetResult, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        let _op = lock(&slot.op_lock);
        match &*lock(&slot.state) {
            SlotState::NeverStarted { .. } => {}
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            SlotState::Started { inbox, .. } => {
                Self::wait_while_retiring(inbox);
                match inbox.phase() {
                    PHASE_RUNNING | PHASE_RETIRING => {
                        return Err(MembershipError::Busy(format!(
                            "partition {partition} is still active; wait until it retires before \
                             forgetting"
                        )));
                    }
                    PHASE_FAILED => {
                        return Err(MembershipError::Failed(format!(
                            "partition {partition} replica failed"
                        )));
                    }
                    _ => {}
                }
            }
        }
        let dirs = lock(&self.storage)
            .replica(partition)
            .map_err(|e| MembershipError::Failed(e.to_string()))?;
        let existing_disk =
            read_disk_area(partition, &dirs).map_err(|e| MembershipError::Failed(e.to_string()))?;
        match existing_disk {
            None => Ok(ForgetResult {
                partition,
                deleted_data: false,
                kept_tombstone: false,
                epoch: None,
            }),
            Some(None) => Err(MembershipError::Invalid(format!(
                "partition {partition} is not retired"
            ))),
            Some(Some(area)) => {
                if area.node != self.group.me {
                    return Err(MembershipError::Invalid(format!(
                        "partition {partition} belongs to node {}, not {}",
                        area.node, self.group.me
                    )));
                }
                if area.role != MemberRole::Retired {
                    return Err(MembershipError::Invalid(format!(
                        "partition {partition} is not retired"
                    )));
                }
                let had_log = dir_has_files(&*dirs.log)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                let had_snaps = match &dirs.snapshots {
                    Some(snap) => dir_has_files(&**snap)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?,
                    None => false,
                };
                let state_dir = if shared.cfg.disk_state.is_some() {
                    lock(&self.storage)
                        .state_dir(partition)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?
                } else {
                    None
                };
                let had_state = match &state_dir {
                    Some(state) => dir_has_files(&**state)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?,
                    None => false,
                };
                if !force && (had_log || had_snaps || had_state) {
                    self.confirm_forget_quorum(shared, partition, &area.record)?;
                }
                clear_dir(&*dirs.log).map_err(|e| MembershipError::Failed(e.to_string()))?;
                if let Some(snap) = &dirs.snapshots {
                    clear_dir(&**snap).map_err(|e| MembershipError::Failed(e.to_string()))?;
                }
                if let Some(state) = &state_dir {
                    clear_dir(&**state).map_err(|e| MembershipError::Failed(e.to_string()))?;
                }
                remove_learner_move(&*dirs.meta)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                // Keep the retired superblock pair tombstone and notice
                // responder intact so delayed lower-epoch peers still learn
                // the newer epoch across restarts.
                self.published_node.set_slot(
                    partition,
                    PartitionSlotState::Retired {
                        stint: area.stint,
                        record: area.record.clone(),
                        durable_epoch: area.record.epoch,
                        forgotten: true,
                    },
                );
                Ok(ForgetResult {
                    partition,
                    deleted_data: had_log || had_snaps,
                    kept_tombstone: true,
                    epoch: Some(area.record.epoch),
                })
            }
        }
    }

    fn confirm_forget_quorum(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        local_record: &GroupRecord,
    ) -> Result<(), MembershipError> {
        let links = self.links.upgrade().ok_or(MembershipError::ShuttingDown)?;
        struct RestoreLinks<'a> {
            book: &'a AddressBook,
            links: &'a dyn PeerLinks,
        }
        impl Drop for RestoreLinks<'_> {
            fn drop(&mut self) {
                self.book.sync_links(self.links);
            }
        }
        let _restore = RestoreLinks {
            book: &self.address_book,
            links: &*links,
        };
        let register_missing = |record: &GroupRecord| {
            for m in record.members.iter() {
                if m.node == self.group.me || m.node == NO_NODE {
                    continue;
                }
                if self.address_book.peer_addr(m.node).is_none()
                    && let Some(addr) = m.address(AddressUse::Peer)
                {
                    links.peer(m.node, Some(addr));
                }
            }
        };

        let req_id = self.epoch_exchange.next_req.fetch_add(1, Ordering::Relaxed);
        {
            let mut pending = lock(&self.epoch_exchange.pending);
            pending.insert(req_id, HashMap::new());
        }
        struct RemoveQuery<'a>(&'a DurableEpochExchange, u64);
        impl Drop for RemoveQuery<'_> {
            fn drop(&mut self) {
                lock(&self.0.pending).remove(&self.1);
            }
        }
        let _guard = RemoveQuery(&self.epoch_exchange, req_id);

        let mut target = local_record.clone();
        register_missing(&target);
        let req_frame = DurableEpochExchange::encode_request(
            self.group.cluster_id,
            partition,
            self.group.me,
            req_id,
        );
        let deadline = Instant::now() + FORGET_QUORUM_TIMEOUT;
        let mut next_send = Instant::now();
        let last_err = loop {
            if shared.shutdown.load(Ordering::SeqCst) {
                return Err(MembershipError::ShuttingDown);
            }
            let now = Instant::now();
            if now >= next_send {
                for m in target.members.iter() {
                    if m.node == self.group.me || m.node == NO_NODE {
                        continue;
                    }
                    let version = peer_version(&*links, m.node);
                    let _ = links.send(m.node, version, req_frame.clone());
                }
                next_send = now + FORGET_QUORUM_POLL;
            }
            let pending = lock(&self.epoch_exchange.pending);
            let snaps: Vec<PartitionMembers> = pending
                .get(&req_id)
                .map(|m| m.values().cloned().collect())
                .unwrap_or_default();
            let updated = forget_target_record(local_record, &snaps);
            if updated.epoch > target.epoch {
                target = updated;
                drop(pending);
                register_missing(&target);
                next_send = Instant::now();
                continue;
            }
            match check_forget_quorum(&target, &snaps) {
                Ok(_) => return Ok(()),
                Err(counts) => {
                    if now >= deadline {
                        break counts;
                    }
                    let wait = deadline.min(next_send).saturating_duration_since(now);
                    let (guard, _) = self
                        .epoch_exchange
                        .cv
                        .wait_timeout(pending, wait)
                        .unwrap_or_else(PoisonError::into_inner);
                    drop(guard);
                }
            }
        };
        Err(MembershipError::Busy(format!(
            "cannot forget partition {partition}: only {}/{} voting members of epoch {} confirmed \
             durable epoch >= {}; retry when quorum is reachable or call forget_forced",
            last_err.0, last_err.1, target.epoch, target.epoch
        )))
    }

    fn new_group(
        &self,
        shared: &Arc<Shared<A>>,
        partition: PartitionId,
        members: Members,
    ) -> Result<NewGroupResult, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        if members.len().is_multiple_of(2) {
            return Err(MembershipError::Invalid(
                "a new group must have an odd number of members".to_string(),
            ));
        }
        for m in members.iter() {
            if m.stint != 0 {
                return Err(MembershipError::Invalid(
                    "formation members must have stint 0".to_string(),
                ));
            }
            if m.address(AddressUse::Peer).is_none() {
                return Err(MembershipError::Invalid(format!(
                    "member {} is missing a peer address",
                    m.node
                )));
            }
            if m.addresses.len() > MAX_AREA_ADDRESSES {
                return Err(MembershipError::Invalid(format!(
                    "member {} lists too many addresses",
                    m.node
                )));
            }
        }
        if members.position_of(self.group.me, 0).is_none() {
            return Err(MembershipError::Invalid(format!(
                "this node ({}) is not in the new group's member list",
                self.group.me
            )));
        }
        let links = self.links.upgrade().ok_or(MembershipError::ShuttingDown)?;
        let slot = self.slot_checked(partition)?;
        let op = lock(&slot.op_lock);
        let started_inbox = match &*lock(&slot.state) {
            SlotState::NeverStarted { .. } => None,
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            SlotState::Started { inbox, .. } => Some(inbox.clone()),
        };
        if let Some(inbox) = &started_inbox {
            Self::wait_while_retiring(inbox);
            match inbox.phase() {
                PHASE_RUNNING => {
                    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
                    inbox
                        .push_cmd(PartCmd::Members { reply: reply_tx })
                        .map_err(|_| MembershipError::ShuttingDown)?;
                    shared.parts[partition as usize].wake();
                    let current = reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)?;
                    if let PartitionSlotState::Active(active) = current.state
                        && active.info.record.epoch == 0
                        && active.info.role == MemberRole::Member
                        && active.info.stint == 0
                        && active.info.record.members == members
                    {
                        return Ok(NewGroupResult {
                            partition,
                            epoch: 0,
                            members,
                            already_formed: true,
                        });
                    }
                    return Err(MembershipError::Invalid(format!(
                        "partition {partition} is already running with another membership"
                    )));
                }
                PHASE_RETIRING => {
                    return Err(MembershipError::Busy(format!(
                        "partition {partition} is currently stopping"
                    )));
                }
                PHASE_FAILED => {
                    return Err(MembershipError::Failed(format!(
                        "partition {partition} replica failed"
                    )));
                }
                _ => {}
            }
        }
        let dirs = lock(&self.storage)
            .replica(partition)
            .map_err(|e| MembershipError::Failed(e.to_string()))?;
        if is_recoverable_half_format(partition, &dirs)
            .map_err(|e| MembershipError::Failed(e.to_string()))?
        {
            clear_superblock_files(&*dirs.meta)
                .map_err(|e| MembershipError::Failed(e.to_string()))?;
            let _ = remove_learner_move(&*dirs.meta);
        }
        let existing_disk =
            read_disk_area(partition, &dirs).map_err(|e| MembershipError::Failed(e.to_string()))?;
        match existing_disk {
            Some(Some(area))
                if area.role == MemberRole::Member
                    && area.node == self.group.me
                    && area.stint == 0
                    && area.record.epoch == 0
                    && area.record.members == members =>
            {
                let prepared = self
                    .preflight_live_start(shared, partition, &dirs)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                self.start_replica_locked(
                    shared,
                    &links,
                    partition,
                    false,
                    true,
                    Some(prepared),
                    &op,
                )
                .map_err(|e| MembershipError::Failed(e.to_string()))?;
                Ok(NewGroupResult {
                    partition,
                    epoch: 0,
                    members,
                    already_formed: true,
                })
            }
            Some(_) => Err(MembershipError::Invalid(format!(
                "partition {partition} already holds a superblock; refusing to form a new group"
            ))),
            None => {
                let has_log = dir_has_files(&*dirs.log)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                let has_snaps = match &dirs.snapshots {
                    Some(snap) => dir_has_files(&**snap)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?,
                    None => false,
                };
                let has_state = if shared.cfg.disk_state.is_some() {
                    match lock(&self.storage)
                        .state_dir(partition)
                        .map_err(|e| MembershipError::Failed(e.to_string()))?
                    {
                        Some(state) => dir_has_files(&*state)
                            .map_err(|e| MembershipError::Failed(e.to_string()))?,
                        None => false,
                    }
                } else {
                    false
                };
                if has_log || has_snaps || has_state {
                    return Err(MembershipError::Invalid(format!(
                        "partition {partition} holds data, so it cannot form a new group"
                    )));
                }
                let area = GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    node: self.group.me,
                    stint: 0,
                    record: GroupRecord::formation(members.clone()),
                };
                // Pre-flight validate all views, sinks, tables, archive and
                // replica config strictly BEFORE formatting `superblock`.
                let prepared = self
                    .preflight_live_start(shared, partition, &dirs)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                format_with_area(partition, &self.group, &dirs, &area)
                    .map_err(|e| MembershipError::Failed(e.to_string()))?;
                self.start_replica_locked(
                    shared,
                    &links,
                    partition,
                    false,
                    true,
                    Some(prepared),
                    &op,
                )
                .map_err(|e| MembershipError::Failed(e.to_string()))?;
                Ok(NewGroupResult {
                    partition,
                    epoch: 0,
                    members,
                    already_formed: false,
                })
            }
        }
    }

    pub(crate) fn accept_loss_detail(
        &self,
        shared: &Arc<Shared<A>>,
        partition: PartitionId,
    ) -> Result<AcceptLossResult, Refusal> {
        let Some(slot) = self.slots.get(partition as usize) else {
            return Err(Refusal::no_such_position());
        };
        let inbox = match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } => inbox.clone(),
            SlotState::BootFailed { reason } => {
                return Err(Refusal::new(RefusalCode::Stopped, reason.clone()));
            }
            SlotState::NeverStarted { .. } | SlotState::SpawnFailed => return Err(no_replica()),
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        if inbox
            .push_cmd(PartCmd::AcceptLoss { reply: reply_tx })
            .is_err()
        {
            return Err(shutting_down());
        }
        shared.parts[partition as usize].wake();
        reply_rx
            .recv()
            .unwrap_or_else(|_| Err(Refusal::new(RefusalCode::Stopped, "the partition stopped")))
    }

    pub(crate) fn accept_loss(
        &self,
        shared: &Arc<Shared<A>>,
        partition: PartitionId,
    ) -> Result<(), Refusal> {
        self.accept_loss_detail(shared, partition).map(|_| ())
    }

    fn accept_loss_admin(
        &self,
        shared: &Arc<Shared<A>>,
        partition: PartitionId,
    ) -> Result<AcceptLossResult, MembershipError> {
        if (partition as usize) >= self.slots.len() {
            return Err(MembershipError::UnknownPartition(partition));
        }
        {
            let slot = &self.slots[partition as usize];
            match &*lock(&slot.state) {
                SlotState::Started { .. } => {}
                SlotState::BootFailed { reason } => {
                    return Err(MembershipError::Failed(reason.clone()));
                }
                SlotState::NeverStarted { .. } | SlotState::SpawnFailed => {
                    return Err(MembershipError::NotHeld(partition));
                }
            }
        }
        self.accept_loss_detail(shared, partition)
            .map_err(|r| match r.code {
                RefusalCode::ShuttingDown => MembershipError::ShuttingDown,
                RefusalCode::TooEarly => MembershipError::Busy(r.detail),
                RefusalCode::Forbidden => MembershipError::Invalid(r.detail),
                RefusalCode::Stopped => MembershipError::Failed(r.detail),
                _ => MembershipError::Failed(r.detail),
            })
    }

    pub(crate) fn archive_stats(&self, partition: PartitionId) -> Option<ArchiveFollowerStats> {
        let published = lock(self.archives.get(partition as usize)?).clone()?;
        Some(published.stats())
    }

    pub(crate) fn archive_health(&self, partition: PartitionId) -> Option<ArchiveFollowerHealth> {
        let published = lock(self.archives.get(partition as usize)?).clone()?;
        Some(published.health())
    }

    pub(crate) fn archive_log_floor(&self, partition: PartitionId) -> Option<Lsn> {
        let published = lock(self.archives.get(partition as usize)?).clone()?;
        published.log_floor()
    }

    pub(crate) fn archive_overloaded(&self, partition: PartitionId) -> bool {
        self.archives
            .get(partition as usize)
            .and_then(|slot| lock(slot).clone())
            .is_some_and(|published| published.overloaded())
    }

    pub(crate) fn archive_full_for_leader_pref(&self, partition: PartitionId) -> bool {
        self.archives
            .get(partition as usize)
            .and_then(|slot| lock(slot).clone())
            .is_some_and(|published| published.full_for_leader_pref())
    }

    pub(crate) fn archive_scrub_now(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
    ) -> Result<ArchiveScrubOutcome, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => {}
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_FAILED => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} replica failed"
                )));
            }
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            _ => return Err(MembershipError::NotHeld(partition)),
        }
        let Some(ref worker) = self.archive_worker else {
            return Err(MembershipError::Invalid(format!(
                "partition {partition} does not have archiving enabled"
            )));
        };
        worker.scrub_now(partition)
    }

    pub(crate) fn archive_flush_segment(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
    ) -> Result<Option<SegmentMeta>, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => {}
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_FAILED => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} replica failed"
                )));
            }
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            _ => return Err(MembershipError::NotHeld(partition)),
        }
        let Some(ref worker) = self.archive_worker else {
            return Err(MembershipError::Invalid(format!(
                "partition {partition} does not have archiving enabled"
            )));
        };
        worker.flush_segment(partition)
    }

    pub(crate) fn notify_view_shutdown(&self) {
        self.gossip.set_draining(true);
        self.view_exchange.notify_shutdown();
        self.epoch_exchange.notify_shutdown();
    }

    pub(crate) fn notify_shutdown(&self) {
        if let Some(ref worker) = self.archive_worker {
            worker.stop();
        }
        self.view_exchange.notify_shutdown();
        self.epoch_exchange.notify_shutdown();
    }

    pub(crate) fn gossip_tick_ns(&self) -> Nanos {
        self.gossip.digest_interval()
    }

    pub(crate) fn tick_gossip(&self, now: Nanos) {
        if let Some(links) = self.links.upgrade() {
            self.gossip.maybe_tick_digest(now, &*links);
        }
        self.gossip.flush_hints_if_due(now);
    }

    pub(crate) fn flush_hints_on_shutdown(&self, now: Nanos) {
        self.gossip.flush_hints_now(now);
    }

    pub(crate) fn refusal_for_unheld(&self, partition: PartitionId) -> Refusal {
        self.gossip.refusal_for_unheld(partition)
    }

    pub(crate) fn has_slot_thread(&self, partition: PartitionId) -> bool {
        self.slots
            .get(partition as usize)
            .is_some_and(|slot| matches!(*lock(&slot.state), SlotState::Started { .. }))
    }

    pub(crate) fn transfer_hub(&self) -> Option<Arc<DiskTransferHub>> {
        self.transfer_hub.clone()
    }

    pub(crate) fn transfer(&self, partition: PartitionId) -> Option<Arc<PartitionTransferHandle>> {
        self.transfers.get(partition as usize).cloned().flatten()
    }

    pub(crate) fn placement_snapshot(&self) -> PlacementSnapshot {
        self.gossip.snapshot()
    }

    pub(crate) fn gossip_stats(&self) -> GossipStats {
        self.gossip.stats()
    }

    pub(crate) fn replication_descriptor_shape(&self) -> (bool, usize) {
        let me = self.group.me;
        let from_cfg = usize::from(self.group.replicas.saturating_sub(1));
        let from_links = self.links.upgrade().map_or(0, |links| links.peer_count());
        let from_book = self.address_book.remote_peer_count();
        let from_gossip = self
            .gossip
            .snapshot()
            .nodes
            .iter()
            .filter(|n| n.node != me)
            .count();
        let peers = from_cfg.max(from_links).max(from_book).max(from_gossip);
        (true, peers)
    }

    fn transfer_leadership(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        target: u16,
    ) -> Result<TransferStatus, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        let inbox = match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => inbox.clone(),
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_FAILED => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} replica failed"
                )));
            }
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            _ => return Err(MembershipError::NotHeld(partition)),
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        inbox
            .push_cmd(PartCmd::TransferLeadership {
                target,
                reply: reply_tx,
            })
            .map_err(|_| MembershipError::ShuttingDown)?;
        shared.parts[partition as usize].wake();
        reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)?
    }

    fn view_rebuild_context(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
    ) -> Result<(Lsn, Vec<u16>), MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let slot = self.slot_checked(partition)?;
        let inbox = match &*lock(&slot.state) {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => inbox.clone(),
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_FAILED => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} replica failed"
                )));
            }
            SlotState::SpawnFailed => {
                return Err(MembershipError::Failed(format!(
                    "partition {partition} thread failed to spawn earlier"
                )));
            }
            SlotState::BootFailed { reason } => {
                return Err(MembershipError::Failed(reason.clone()));
            }
            _ => return Err(MembershipError::NotHeld(partition)),
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        inbox
            .push_cmd(PartCmd::ViewRebuildContext { reply: reply_tx })
            .map_err(|_| MembershipError::ShuttingDown)?;
        shared.parts[partition as usize].wake();
        reply_rx.recv().map_err(|_| MembershipError::ShuttingDown)
    }

    fn rebuild_view(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        name: &str,
    ) -> Result<RebuildViewResult, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let _ = self.slot_checked(partition)?;
        if shared.views.is_empty()
            || (shared.views.iter().all(ViewEntry::is_named)
                && !shared.views.iter().any(|v| v.matches_name(name)))
        {
            return Err(MembershipError::Invalid(format!(
                "no view named {name:?} is registered on this runtime"
            )));
        }
        let (first, peers) = self.view_rebuild_context(shared, partition)?;
        if !shared.views.iter().any(|v| v.matches_name(name)) {
            return Err(MembershipError::Invalid(format!(
                "no view named {name:?} is registered on this runtime"
            )));
        }
        let seed = if first <= Lsn(1) {
            ViewSeed {
                checkpoint: Lsn::ZERO,
                entries: Vec::new(),
            }
        } else {
            let min_cp = Lsn(first.0.saturating_sub(1));
            let links = self.links.upgrade().ok_or(MembershipError::ShuttingDown)?;
            let mut fetched = None;
            let mut saw_busy = false;
            let mut saw_timeout = false;
            'outer: for _ in 0..3 {
                for &peer in &peers {
                    if shared.shutdown.load(Ordering::SeqCst) {
                        return Err(MembershipError::ShuttingDown);
                    }
                    match self.view_exchange.fetch_from_peer(
                        &*links,
                        self.group.cluster_id,
                        self.group.me,
                        partition,
                        peer,
                        name,
                        min_cp,
                        self.group.view_transfer_max_bytes,
                        &shared.shutdown,
                    ) {
                        FetchOutcome::Fetched(seed) => {
                            fetched = Some(seed);
                            break 'outer;
                        }
                        FetchOutcome::TooLarge { peer, max_bytes } => {
                            return Err(MembershipError::Invalid(format!(
                                "view {name:?} on partition {partition} from peer {peer} exceeds \
                                 the view transfer limit ({max_bytes} bytes); raise \
                                 GroupConfig::with_view_transfer_max_bytes or use offline zr-ctl \
                                 view restore"
                            )));
                        }
                        FetchOutcome::EntryTooLarge {
                            peer,
                            max_entry_bytes,
                        } => {
                            return Err(MembershipError::Invalid(format!(
                                "view {name:?} on partition {partition} from peer {peer} contains \
                                 an entry exceeding the transfer entry limit ({max_entry_bytes} \
                                 bytes); use offline zr-ctl view restore"
                            )));
                        }
                        FetchOutcome::Busy => saw_busy = true,
                        FetchOutcome::Timeout => saw_timeout = true,
                        FetchOutcome::Unavailable => {}
                    }
                }
            }
            fetched.ok_or_else(|| {
                if saw_busy {
                    MembershipError::Busy(format!(
                        "peers were busy serving view {name:?} for partition {partition} at \
                         checkpoint >= {min_cp}; retry shortly"
                    ))
                } else if saw_timeout {
                    MembershipError::Failed(format!(
                        "timed out fetching view {name:?} for partition {partition} at \
                         checkpoint >= {min_cp} from peers"
                    ))
                } else {
                    MembershipError::Failed(format!(
                        "no healthy peer supplied view {name:?} for partition {partition} at \
                         checkpoint >= {min_cp}"
                    ))
                }
            })?
        };
        let checkpoint =
            self.follower_for(partition)
                .rebuild_view(partition, name.to_string(), seed)?;
        Ok(RebuildViewResult {
            partition,
            name: name.to_string(),
            checkpoint,
        })
    }

    fn rebuild_view_from(
        &self,
        shared: &Shared<A>,
        partition: PartitionId,
        name: &str,
        source: &View,
    ) -> Result<RebuildViewResult, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let _ = self.slot_checked(partition)?;
        if shared.views.is_empty()
            || (shared.views.iter().all(ViewEntry::is_named)
                && !shared.views.iter().any(|v| v.matches_name(name)))
        {
            return Err(MembershipError::Invalid(format!(
                "no view named {name:?} is registered on this runtime"
            )));
        }
        let (first, _) = self.view_rebuild_context(shared, partition)?;
        if !shared.views.iter().any(|v| v.matches_name(name)) {
            return Err(MembershipError::Invalid(format!(
                "no view named {name:?} is registered on this runtime"
            )));
        }
        let min_cp = Lsn(first.0.saturating_sub(1));
        let mut seed = None;
        for _ in 0..8 {
            let cp_before = source.checkpoint(partition).map_err(|e| {
                MembershipError::Failed(format!("read source view checkpoint: {e}"))
            })?;
            let mut entries = Vec::new();
            source
                .scan(partition, b"", |k, v| {
                    entries.push((k.to_vec(), v.to_vec()));
                    true
                })
                .map_err(|e| MembershipError::Failed(format!("scan source view: {e}")))?;
            let cp_after = source.checkpoint(partition).map_err(|e| {
                MembershipError::Failed(format!("read source view checkpoint: {e}"))
            })?;
            if cp_before == cp_after {
                seed = Some(ViewSeed {
                    checkpoint: cp_before,
                    entries,
                });
                break;
            }
        }
        let seed = seed.ok_or_else(|| {
            MembershipError::Busy(format!(
                "source view {name:?} for partition {partition} moved continuously while reading"
            ))
        })?;
        if seed.checkpoint < min_cp {
            return Err(MembershipError::Invalid(format!(
                "source view {name:?} for partition {partition} is at checkpoint {}, behind the \
                 local log start {}",
                seed.checkpoint, first
            )));
        }
        let checkpoint =
            self.follower_for(partition)
                .rebuild_view(partition, name.to_string(), seed)?;
        Ok(RebuildViewResult {
            partition,
            name: name.to_string(),
            checkpoint,
        })
    }

    /// Reads the last published replay low-water mark for `partition` when
    /// running, or `None` when out of range or unheld.
    pub(crate) fn replay_low_water(&self, partition: PartitionId) -> Option<Lsn> {
        let slot = self.slots.get(partition as usize)?;
        let state = lock(&slot.state);
        match &*state {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => {
                Some(inbox.replay_low_water())
            }
            _ => None,
        }
    }

    /// Reads the last peer-installed snapshot position for `partition` when
    /// running (`Lsn::ZERO` if none has been installed in this run), or `None`
    /// when out of range or unheld.
    pub(crate) fn installed_snapshot_lsn(&self, partition: PartitionId) -> Option<Lsn> {
        let slot = self.slots.get(partition as usize)?;
        let state = lock(&slot.state);
        match &*state {
            SlotState::Started { inbox, .. } if inbox.phase() == PHASE_RUNNING => {
                Some(inbox.installed())
            }
            _ => None,
        }
    }

    fn execute(
        &self,
        shared: &Arc<Shared<A>>,
        command: AdminCommand,
    ) -> Result<AdminOutcome, MembershipError> {
        match command {
            AdminCommand::Join {
                partition,
                record,
                move_for,
            } => self
                .join(shared, partition, record, move_for)
                .map(AdminOutcome::Joined),
            AdminCommand::Change {
                partition,
                change,
                hold,
            } => self
                .change(shared, partition, change, hold)
                .map(AdminOutcome::Changed),
            AdminCommand::DropChange {
                partition,
                expected,
            } => self
                .drop_change(shared, partition, expected)
                .map(AdminOutcome::DroppedChange),
            AdminCommand::DropPartition {
                partition,
                stint,
                expected_move,
            } => self
                .drop_partition(shared, partition, stint, expected_move)
                .map(AdminOutcome::DroppedPartition),
            AdminCommand::Forget { partition } => self
                .forget(shared, partition, false)
                .map(AdminOutcome::Forgotten),
            AdminCommand::ForgetForced { partition } => self
                .forget(shared, partition, true)
                .map(AdminOutcome::Forgotten),
            AdminCommand::NewGroup { partition, members } => self
                .new_group(shared, partition, members)
                .map(AdminOutcome::Formed),
            AdminCommand::TransferLeadership { partition, target } => self
                .transfer_leadership(shared, partition, target)
                .map(|status| AdminOutcome::TransferredLeadership { partition, status }),
            AdminCommand::RebuildView { partition, name } => self
                .rebuild_view(shared, partition, &name)
                .map(AdminOutcome::RebuiltView),
            AdminCommand::FenceReadOnly { partition, epoch } => self
                .fence_control(shared, partition, true, epoch)
                .map(|partitions| AdminOutcome::FencedReadOnly { epoch, partitions }),
            AdminCommand::UnfenceReadOnly { partition, epoch } => self
                .fence_control(shared, partition, false, epoch)
                .map(|partitions| AdminOutcome::UnfencedReadOnly { epoch, partitions }),
            AdminCommand::AcceptLoss { partition } => self
                .accept_loss_admin(shared, partition)
                .map(AdminOutcome::AcceptedLoss),
        }
    }

    fn fence_control(
        &self,
        shared: &Arc<Shared<A>>,
        partition: Option<PartitionId>,
        fenced: bool,
        epoch: u64,
    ) -> Result<Vec<(PartitionId, Lsn)>, MembershipError> {
        if shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        let targets: Vec<PartitionId> = match partition {
            Some(p) => {
                if p >= shared.cfg.partitions {
                    return Err(MembershipError::UnknownPartition(p));
                }
                vec![p]
            }
            None => (0..shared.cfg.partitions).collect(),
        };
        let mut out = Vec::with_capacity(targets.len());
        for p in targets {
            match shared.submit_fence(p, fenced, epoch, DEFAULT_FENCE_WAIT) {
                Ok(lsn) => out.push((p, lsn)),
                Err(refusal) => return Err(self.map_fence_refusal(p, refusal)),
            }
        }
        Ok(out)
    }

    fn map_fence_refusal(&self, partition: PartitionId, refusal: Refusal) -> MembershipError {
        match refusal.code {
            RefusalCode::ShuttingDown => MembershipError::ShuttingDown,
            RefusalCode::Overloaded => MembershipError::Busy(refusal.detail),
            RefusalCode::BadMessage => MembershipError::StaleFenceEpoch(refusal.detail),
            RefusalCode::NotLeader => {
                let leader_admin = self
                    .published_node
                    .members(partition)
                    .and_then(|pm| pm.active().cloned())
                    .and_then(|active| match refusal.leader {
                        Some(node) => active
                            .info
                            .record
                            .members
                            .address_of(node, AddressUse::Admin)
                            .map(str::to_string),
                        None => active.leader_admin,
                    });
                MembershipError::Change {
                    error: ChangeError::NotPrimary {
                        leader: refusal.leader,
                    },
                    leader_admin,
                }
            }
            _ => MembershipError::Failed(refusal.detail),
        }
    }
}

impl<A: App> Runtime<A> {
    fn group_control(&self) -> Result<&Arc<GroupControl<A>>, RuntimeError> {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .ok_or_else(|| {
                RuntimeError::Config("runtime was not started as a replication group".to_string())
            })
    }

    fn group_control_membership(&self) -> Result<&Arc<GroupControl<A>>, MembershipError> {
        if self.down || self.shared.shutdown.load(Ordering::SeqCst) {
            return Err(MembershipError::ShuttingDown);
        }
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .ok_or(MembershipError::NotGrouped)
    }

    /// Returns the live membership snapshot for `partition`, including both its
    /// in-memory epoch and its last durably synced superblock epoch.
    pub fn members(&self, partition: PartitionId) -> Result<PartitionMembers, MembershipError> {
        let control = self.group_control_membership()?;
        control.members_live(&self.shared, partition)
    }

    /// Returns the partition's aggregated replay low-water mark as known by
    /// this node's replica, or `None` on a single-node runtime, out-of-range
    /// partition, or unheld partition slot.
    ///
    /// On a partition's primary this is the minimum replay floor reported by
    /// the primary and every voting member (plus any active incoming learner)
    /// in the current view; on non-primaries, or before every peer has
    /// reported in the current view, it returns `Some(Lsn::ZERO)`.
    pub fn replay_low_water(&self, partition: PartitionId) -> Option<Lsn> {
        let control = self.group_control().ok()?;
        control.replay_low_water(partition)
    }

    /// Returns the position of the latest snapshot installed from a peer on
    /// `partition` during this run (`Some(Lsn::ZERO)` if none has been
    /// installed), or `None` on a single-node runtime, out-of-range partition,
    /// or unheld partition slot.
    pub fn installed_snapshot_lsn(&self, partition: PartitionId) -> Option<Lsn> {
        let control = self.group_control().ok()?;
        control.installed_snapshot_lsn(partition)
    }

    /// Joins this node as a learner of `partition` using `record` and durable
    /// move descriptor `move_for`, returning its non-zero stint and advertised
    /// addresses. Idempotent when re-invoked for the same move; refuses
    /// conflicting open moves naming the remedy.
    pub fn join(
        &self,
        partition: PartitionId,
        record: GroupRecord,
        move_for: LearnerMove,
    ) -> Result<JoinResult, MembershipError> {
        let control = self.group_control_membership()?;
        control.join(&self.shared, partition, record, move_for)
    }

    /// Registers a single-step membership `change` on `partition`'s primary
    /// with maximum head-hold duration `hold` (`0..=MAX_CHANGE_HOLD`).
    pub fn change(
        &self,
        partition: PartitionId,
        change: MemberChange,
        hold: Nanos,
    ) -> Result<ChangeAccepted, MembershipError> {
        let control = self.group_control_membership()?;
        control.change(&self.shared, partition, change, hold)
    }

    /// Drops a pending membership change registration on `partition`'s primary,
    /// atomically checking `expected` on the partition thread when supplied.
    pub fn drop_change(
        &self,
        partition: PartitionId,
        expected: Option<ExpectedChange>,
    ) -> Result<bool, MembershipError> {
        let control = self.group_control_membership()?;
        control.drop_change(&self.shared, partition, expected)
    }

    /// Test-only hook simulating a silent loss of `pending_change` on a stable
    /// primary without advancing the view or emitting `Output::Proposed`.
    #[doc(hidden)]
    pub fn clear_pending_change_for_test(
        &self,
        partition: PartitionId,
    ) -> Result<bool, MembershipError> {
        let control = self.group_control_membership()?;
        control.clear_pending_change_for_test(&self.shared, partition)
    }

    /// Atomically checks and stops an unwanted learner replica of `partition`
    /// on this node, deleting its local directory only if it is still a learner
    /// whose log cannot have been counted toward any marked entry and whose
    /// optional `stint` and `expected_move` match.
    pub fn drop_partition(
        &self,
        partition: PartitionId,
        stint: Option<u64>,
        expected_move: Option<LearnerMove>,
    ) -> Result<bool, MembershipError> {
        let control = self.group_control_membership()?;
        control.drop_partition(&self.shared, partition, stint, expected_move)
    }

    /// Deletes log and snapshot files of a retired `partition` while preserving
    /// its retired superblock pair tombstone and lower-epoch notice responder,
    /// after confirming a voting majority of the next epoch durably recorded
    /// that epoch (or a newer one).
    pub fn forget(&self, partition: PartitionId) -> Result<ForgetResult, MembershipError> {
        let control = self.group_control_membership()?;
        control.forget(&self.shared, partition, false)
    }

    /// Deletes log and snapshot files of a retired `partition` while preserving
    /// its retired superblock pair tombstone and lower-epoch notice responder,
    /// skipping the remote durable-epoch quorum check.
    pub fn forget_forced(&self, partition: PartitionId) -> Result<ForgetResult, MembershipError> {
        let control = self.group_control_membership()?;
        control.forget(&self.shared, partition, true)
    }

    /// Formats an empty, unformatted `partition` slot with an explicit odd
    /// epoch-0 member list (every member having stint `0` and a peer address),
    /// writes the epoch-0 record to both superblock copies, and starts it.
    pub fn new_group(
        &self,
        partition: PartitionId,
        members: Members,
    ) -> Result<NewGroupResult, MembershipError> {
        let control = self.group_control_membership()?;
        control.new_group(&self.shared, partition, members)
    }

    /// Records the operator's volatile word to waive the memory view-change
    /// k-rule on `partition` while it is out of normal status.
    ///
    /// Refused with [`RefusalCode::Unsupported`] on a single-node runtime,
    /// [`RefusalCode::ShuttingDown`] while shutting down,
    /// [`RefusalCode::Forbidden`] when the partition is in normal status or
    /// not a voting member, and [`RefusalCode::TooEarly`] if the partition
    /// left normal status less than four election timeouts ago.
    pub fn accept_loss(&self, partition: PartitionId) -> Result<(), Refusal> {
        if self.down || self.shared.shutdown.load(Ordering::SeqCst) {
            return Err(shutting_down());
        }
        let Some(control) = self
            .shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
        else {
            return Err(Refusal::new(
                RefusalCode::Unsupported,
                "runtime was not started as a replication group",
            ));
        };
        control.accept_loss(&self.shared, partition)
    }

    /// Returns the live [`ArchiveFollowerStats`] snapshot for `partition` when
    /// per-partition archiving is configured, without blocking the partition
    /// thread.
    pub fn archive_stats(&self, partition: PartitionId) -> Option<ArchiveFollowerStats> {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .and_then(|control| control.archive_stats(partition))
    }

    /// Returns the live [`ArchiveFollowerHealth`] snapshot for `partition` when
    /// per-partition archiving is configured, without blocking the partition
    /// thread.
    pub fn archive_health(&self, partition: PartitionId) -> Option<ArchiveFollowerHealth> {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .and_then(|control| control.archive_health(partition))
    }

    /// Returns the current archive log-retention floor for `partition` when
    /// per-partition archiving is configured (`None` when disabled or when no
    /// floor is needed).
    pub fn archive_log_floor(&self, partition: PartitionId) -> Option<Lsn> {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .and_then(|control| control.archive_log_floor(partition))
    }

    /// Whether `partition`'s archive is currently refusing new commands on the
    /// primary with `Overloaded("archive")`.
    pub fn archive_overloaded(&self, partition: PartitionId) -> bool {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .is_some_and(|control| control.archive_overloaded(partition))
    }

    /// Whether `partition`'s archive is full for leader-preference evaluation
    /// (true on both primary and backup when local bytes reach the cap).
    pub fn archive_full_for_leader_pref(&self, partition: PartitionId) -> bool {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .is_some_and(|control| control.archive_full_for_leader_pref(partition))
    }

    /// Runs a full verification scrub immediately on `partition`'s archive
    /// follower and queues any discovered damage or gaps for peer or
    /// second-copy repair.
    pub fn archive_scrub_now(
        &self,
        partition: PartitionId,
    ) -> Result<ArchiveScrubOutcome, MembershipError> {
        let control = self.group_control_membership()?;
        control.archive_scrub_now(&self.shared, partition)
    }

    /// Polls durable log entries into `partition`'s archive and flushes any
    /// open segment into a closed immutable segment immediately.
    pub fn archive_flush_segment(
        &self,
        partition: PartitionId,
    ) -> Result<Option<SegmentMeta>, MembershipError> {
        let control = self.group_control_membership()?;
        control.archive_flush_segment(&self.shared, partition)
    }

    /// Returns the shared [`DiskTransferHub`] attached to this replication
    /// group, if configured via [`GroupConfig::with_transfer_hub`].
    pub fn transfer_hub(&self) -> Option<Arc<DiskTransferHub>> {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .and_then(|control| control.transfer_hub())
    }

    /// Returns the per-partition [`PartitionTransferHandle`] for `partition`,
    /// if a [`DiskTransferHub`] was configured on this replication group.
    pub fn transfer(&self, partition: PartitionId) -> Option<Arc<PartitionTransferHandle>> {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .and_then(|control| control.transfer(partition))
    }

    /// Returns the latest counters snapshot from the per-partition blob
    /// replication hub (`zr-blob-copy`), or `None` when peer blob replication
    /// is not active.
    pub fn blob_hub_counters(&self) -> Option<PartitionBlobCounters> {
        self.shared
            .blobs
            .as_ref()
            .and_then(|b| b.group.as_ref())
            .map(|gb| gb.hub_counters())
    }

    /// Returns `(has_group_links, remote_peer_count)` for open-file-descriptor
    /// sizing when starting a server on this runtime.
    #[doc(hidden)]
    pub fn replication_descriptor_shape(&self) -> (bool, usize) {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .map_or((false, 0), |control| control.replication_descriptor_shape())
    }

    /// Returns a point-in-time [`PlacementSnapshot`] of this node's live
    /// placement gossip table, or `None` on a single-node runtime.
    pub fn placement_snapshot(&self) -> Option<PlacementSnapshot> {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .map(|control| control.placement_snapshot())
    }

    /// Returns cumulative [`GossipStats`] counters from this node's placement
    /// gossip service, or `None` on a single-node runtime.
    pub fn gossip_stats(&self) -> Option<GossipStats> {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .map(|control| control.gossip_stats())
    }

    /// Requests a graceful leadership transfer of `partition` from this node's
    /// active primary to voting member `target`.
    pub fn transfer_leadership(
        &self,
        partition: PartitionId,
        target: u16,
    ) -> Result<TransferStatus, MembershipError> {
        let control = self.group_control_membership()?;
        control.transfer_leadership(&self.shared, partition, target)
    }

    /// Rebuilds a skipped or out-of-service view named `name` on `partition`,
    /// replaying from genesis when the local log still begins at position `1`
    /// or streaming a consistent snapshot from a healthy peer over peer links
    /// when a snapshot replaced the start of the log, then catching up to the
    /// committed log and clearing health errors.
    ///
    /// Peer transfers enforce
    /// [`GroupConfig::with_view_transfer_max_bytes`](crate::GroupConfig::with_view_transfer_max_bytes)
    /// (default `256 MiB`) and a per-entry size limit; larger views require
    /// raising that limit or using offline `zr-ctl view restore`.
    pub fn rebuild_view(
        &self,
        partition: PartitionId,
        name: &str,
    ) -> Result<RebuildViewResult, MembershipError> {
        let control = self.group_control_membership()?;
        control.rebuild_view(&self.shared, partition, name)
    }

    /// Rebuilds view `name` on `partition` by seeding directly from an
    /// in-process healthy `source` [`View`] handle and catching up from the
    /// local committed log.
    pub fn rebuild_view_from(
        &self,
        partition: PartitionId,
        name: &str,
        source: &View,
    ) -> Result<RebuildViewResult, MembershipError> {
        let control = self.group_control_membership()?;
        control.rebuild_view_from(&self.shared, partition, name, source)
    }

    /// Starts a replica in `partition` while the group runtime is running.
    /// When `format` is true and the partition has no superblock yet, formats
    /// an empty log and superblock (refusing if data files already exist).
    #[doc(hidden)]
    pub fn start_replica(
        &mut self,
        partition: PartitionId,
        format: bool,
    ) -> Result<(), RuntimeError> {
        if self.down {
            return Err(RuntimeError::Config(
                "cannot start a replica on a stopped runtime".to_string(),
            ));
        }
        let control = self.group_control()?.clone();
        let links = self.links.clone().ok_or_else(|| {
            RuntimeError::Config("runtime has no peer links for group replication".to_string())
        })?;
        control.start_replica(&self.shared, &links, partition, format)
    }

    /// Stops `partition`'s running replica in reverse ownership order
    /// (follower, partition, disk), keeping its permanent slot threads parked
    /// in the empty-slot loop answering `NotLeader` with no leader. Returns
    /// whether a replica was running.
    #[doc(hidden)]
    pub fn stop_replica(&mut self, partition: PartitionId) -> Result<bool, RuntimeError> {
        if self.down {
            return Err(RuntimeError::Config(
                "cannot stop a replica on a stopped runtime".to_string(),
            ));
        }
        let control = self.group_control()?.clone();
        control.stop_or_retire(&self.shared, partition, None)
    }

    /// Stops `partition`'s replica in reverse ownership order and retains
    /// `area` so lower-epoch peer messages are answered statelessly with an
    /// `Epoch` notice until [`Runtime::forget_replica`] removes it.
    #[doc(hidden)]
    pub fn retire_replica(
        &mut self,
        partition: PartitionId,
        area: GroupArea,
    ) -> Result<bool, RuntimeError> {
        if self.down {
            return Err(RuntimeError::Config(
                "cannot retire a replica on a stopped runtime".to_string(),
            ));
        }
        let control = self.group_control()?.clone();
        control.stop_or_retire(&self.shared, partition, Some(area))
    }

    /// Clears any retained retired record for `partition` and removes its log,
    /// superblock, and snapshot files. Refused while the replica is running.
    #[doc(hidden)]
    pub fn forget_replica(&mut self, partition: PartitionId) -> Result<(), RuntimeError> {
        if self.down {
            return Err(RuntimeError::Config(
                "cannot forget a replica on a stopped runtime".to_string(),
            ));
        }
        let control = self.group_control()?.clone();
        control.forget_replica(&self.shared, partition)
    }

    /// Whether `partition` currently holds an active replica in its slot.
    #[doc(hidden)]
    pub fn replica_running(&self, partition: PartitionId) -> bool {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .is_some_and(|control| control.is_running(partition))
    }

    /// Whether `partition` currently retains a retired record for stateless
    /// peer notices.
    #[doc(hidden)]
    pub fn replica_retired(&self, partition: PartitionId) -> bool {
        self.shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .is_some_and(|control| control.is_retired(partition))
    }

    /// Number of partition and worker threads currently owned by this runtime.
    #[doc(hidden)]
    pub fn thread_count(&self) -> usize {
        let extra = self
            .shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
            .map_or(0, |control| control.spawned_count());
        self.partitions.len()
            + self.workers.len()
            + usize::from(self.admin_thread.is_some())
            + usize::from(self.observer_worker.is_some())
            + extra
    }
}

fn active_members_snapshot(
    replica: &Replica,
    durable_epoch: Option<u32>,
    learner_move: Option<LearnerMoveInfo>,
) -> ActiveMembers {
    let info = replica.members();
    let leader = replica.leader();
    let leader_admin = leader.and_then(|node| {
        info.record
            .members
            .address_of(node, AddressUse::Admin)
            .map(str::to_string)
    });
    let learner_move = if info.role == MemberRole::Learner {
        learner_move
    } else {
        None
    };
    ActiveMembers {
        info,
        durable_epoch,
        consensus_role: replica.role(),
        view: replica.view(),
        leader,
        leader_admin,
        learner_move,
        commit: replica.commit().0,
        readable: replica.readable().0,
        held: replica.held().0,
        addresses: Vec::new(),
        views_live: true,
        skipped_views: Vec::new(),
        sinks_live: true,
    }
}

/// Opens every partition as a replica of its group and starts the threads.
pub(crate) fn start<A: App, H: Hooks<A>>(s: Start<'_, A, H>) -> Result<Runtime<A>, RuntimeError> {
    let Start {
        app,
        cfg,
        mut storage,
        mut hooks,
        clone_hooks,
        mut views,
        state_views,
        mut sinks,
        mut blobs,
        clock,
        group,
        placement,
        idem_deriver,
        told,
        links,
        threads,
        lease,
        notes,
        storage_watermark,
        priority_online_gate,
        priority_background_gate,
        erase_key_store,
        observer_decryptor,
        fleet_block,
        fleet_hints_dir,
        disk_timer_wheel,
        ttl_idempotency,
        aux_root_dir,
        disk_state_sealing,
    } = s;
    for addr in &group.addresses {
        if !valid_address(&addr.address) {
            return Err(RuntimeError::Config(format!(
                "the group: invalid node address {:?}",
                addr.address
            )));
        }
    }
    let shared_blob_store = blobs.as_ref().is_some_and(|store| store.shared_by_group());
    let replicate_blobs = blobs.is_some() && !shared_blob_store;
    let discover_only = group.discover_only && group.formation_members.is_none();
    let relaxed_durability = cfg.engine.durability == Durability::Relaxed;
    let rc = if discover_only {
        if group.cluster_id == 0 {
            return Err(RuntimeError::Config(
                "the group: the cluster id is 0".to_string(),
            ));
        }
        if group.me == NO_NODE {
            return Err(RuntimeError::Config(
                "the group: the replica uses the reserved node number 65535".to_string(),
            ));
        }
        if group.new_group {
            return Err(RuntimeError::Config(
                "the group: new_group requires a formation member list (use GroupConfig::new or \
                 with_formation_members, or call Runtime::new_group after startup)"
                    .to_string(),
            ));
        }
        let mut probe = ReplicaConfig::new(group.cluster_id, 0, 0, 1, 0);
        probe.replicates_blobs = replicate_blobs;
        probe.memory_acks = group.memory_acks;
        probe.on_loss = group.on_loss;
        probe.incarnation_auto_window_ms = group.incarnation_auto_window_ms;
        probe.restart_quorum = group.restart_quorum;
        probe.relaxed_durability = relaxed_durability;
        probe.erase_deadline = cfg.erase_deadline_ns();
        (group.tune)(&mut probe);
        if let Err(why) = probe.check_common() {
            return Err(RuntimeError::Config(format!("the group: {why}")));
        }
        probe
    } else {
        let rc = group.replica_config(
            0,
            0,
            relaxed_durability,
            replicate_blobs,
            cfg.erase_deadline_ns(),
        );
        if let Err(why) = rc.check() {
            return Err(RuntimeError::Config(format!("the group: {why}")));
        }
        rc
    };
    if group.default_promise == Promise::Replicated && !rc.memory_acks.is_on() {
        return Err(RuntimeError::Config(
            "the group: default_promise Replicated requires memory_acks to be enabled".to_string(),
        ));
    }
    if group.fresh_within.is_some_and(|within| within.is_zero()) {
        return Err(RuntimeError::Config(
            "the group: fresh_within is zero, so no copy of the system records would ever be \
             fresh"
                .to_string(),
        ));
    }
    const DISK_QUEUE_HEADROOM: usize = 32;
    if group.inbox == 0 || group.inbox_bytes == 0 {
        return Err(RuntimeError::Config(
            "the group: inbox and inbox_bytes must be greater than zero".to_string(),
        ));
    }
    let headroom = rc.snapshot_window.max(DISK_QUEUE_HEADROOM);
    let Some(min_disk_queue) = rc
        .checked_max_disk_ops()
        .and_then(|bound| bound.checked_add(headroom))
    else {
        return Err(RuntimeError::Config(
            "the group: disk_queue bound overflows usize".to_string(),
        ));
    };
    if group.disk_queue < min_disk_queue {
        return Err(RuntimeError::Config(format!(
            "the group: disk_queue ({}) must exceed the replica disk bound ({}) by at least {} \
             (minimum {})",
            group.disk_queue,
            rc.max_disk_ops(),
            headroom,
            min_disk_queue,
        )));
    }
    if group.blob_offers == 0
        || group.blob_transfers == 0
        || group.blob_window == 0
        || group.blob_fetch_waiting == 0
        || group.blob_inbox == 0
        || group.blob_inbox_bytes == 0
        || group.blob_copy_timeout.is_zero()
    {
        return Err(RuntimeError::Config(
            "the group: blob replication bounds and timeout must be greater than zero".to_string(),
        ));
    }
    if group.view_transfer_max_bytes == 0 {
        return Err(RuntimeError::Config(
            "the group: view_transfer_max_bytes must be greater than zero".to_string(),
        ));
    }
    let address_book = Arc::new(AddressBook::new(
        group.me,
        cfg.partitions as usize,
        group.peer_address().map(str::to_string),
    ));
    let published_node = Arc::new(PublishedNode::new(
        group.me,
        group.cluster_id,
        cfg.partitions as usize,
        group.addresses.clone(),
    ));
    if let Some(ref formation) = group.formation_members
        && let Some(me_entry) = formation.iter().find(|m| m.node == group.me)
    {
        if let Some(peer) = me_entry.address(AddressUse::Peer) {
            address_book.seed_self_peer_if_unset(peer);
        }
        published_node.seed_own_addresses(&me_entry.addresses);
    }
    if let Some(ref block) = fleet_block {
        for part_members in &block.formation {
            for fm in part_members {
                address_book.seed_fleet_peer(fm.node_id, &fm.peer_addr);
                if fm.node_id == group.me
                    && let Ok(cm) = fleet_member_to_cluster_member(fm)
                {
                    published_node.seed_own_addresses(&cm.addresses);
                }
            }
        }
    }
    let blob_cfg = if let Some(store) = blobs.as_ref().filter(|_| replicate_blobs) {
        let timeout_ns = u64::try_from(group.blob_copy_timeout.as_nanos()).unwrap_or(u64::MAX);
        let retry_ns = 100_000_000u64.min((timeout_ns / 4).max(1));
        let pause_ns = 1_000_000_000u64.min((timeout_ns / 2).max(retry_ns));
        let mut bc = ClusterBlobConfig::new(group.cluster_id, group.me, seed(group.me, u32::MAX));
        bc.scope = store.scope_check();
        bc.offers = group.blob_offers;
        bc.incoming = group.blob_transfers;
        bc.window = group.blob_window;
        bc.loads = group.blob_fetch_waiting;
        bc.partitions = (cfg.partitions as usize).max(1);
        bc.retry = retry_ns;
        bc.pause = pause_ns;
        bc.offer_timeout = timeout_ns;
        bc.load_timeout = timeout_ns;
        bc.validate()
            .map_err(|why| RuntimeError::Config(format!("the group blobs: {why}")))?;
        Some(bc)
    } else {
        None
    };
    let swept = match &blobs {
        Some(store) => store.swept().map_err(RuntimeError::Storage)?,
        None => Timestamp(0),
    };
    let staging = A::TRACKS_BLOBS && blobs.as_ref().is_some_and(|store| store.stages());
    let pins = staging.then(|| Arc::new(BlobPins::new(cfg.partitions)));
    let wanted = (staging && replicate_blobs).then(|| {
        let cap = blob_cfg.as_ref().map_or(1024, |c| c.wanted);
        Arc::new(Wanted::new(
            cfg.partitions,
            cap,
            blob::tracks_sync(replicate_blobs),
        ))
    });
    let sync_io = Arc::new(Mutex::new(()));
    let copier_store = if let Some(store) = blobs.as_ref().filter(|_| replicate_blobs) {
        let Some(handle) = store.share() else {
            return Err(RuntimeError::Config(
                "the group blob store gives no shared handle for peer replication".to_string(),
            ));
        };
        Some(handle)
    } else {
        None
    };
    let mut pin_stores: Vec<SharedBlobStore> = Vec::new();
    if let Some(store) = blobs.as_ref().filter(|_| staging) {
        for _ in 0..threads.min(cfg.partitions as usize) {
            let Some(handle) = store.share() else {
                return Err(RuntimeError::Config(
                    "the blob store stages, but gives no handle for pinning blobs: \
                     that takes one for each follower thread besides the copier and blob workers'"
                        .to_string(),
                ));
            };
            pin_stores.push(Arc::new(Mutex::new(handle)));
        }
    }
    let mut any_has_data = false;
    let mut blob_parts: Vec<(PartitionId, Lsn, bool, Option<Lsn>, BootBlobMeta)> = Vec::new();
    let mut boot_retired_blobs: Vec<(PartitionId, GroupArea)> = Vec::new();
    let archives_published: Arc<[Mutex<Option<Arc<ArchivePublished>>>]> = (0..cfg.partitions)
        .map(|_| Mutex::new(None))
        .collect::<Vec<_>>()
        .into();
    let archive_worker = group
        .archive
        .as_ref()
        .map(|_| ArchiveWorkerHandle::new(cfg.partitions, archives_published.clone()));
    let mut initial_archives: Vec<(PartitionId, Box<MountedArchive>)> = Vec::new();
    // The links say the group's cluster in their hello, unless they name
    // another, and then the node does not start.
    links
        .cluster(group.cluster_id)
        .map_err(|named| RuntimeError::Cluster {
            group: group.cluster_id,
            links: named,
        })?;
    // A replica's log is released behind the snapshot before its standby's
    // newest. At one record a batch, a log that cannot hold two stretches of
    // `snapshot_every` records fills before there is a second snapshot, and
    // then stays full.
    let max_batches = u64::try_from(rc.max_batches).unwrap_or(u64::MAX);
    if cfg.snapshot_every > 0 && max_batches < cfg.snapshot_every.saturating_mul(2) {
        return Err(RuntimeError::Config(format!(
            "the group: a log of at most {} batches cannot hold two stretches of \
             snapshot_every ({}) records, behind which it is released",
            rc.max_batches, cfg.snapshot_every
        )));
    }
    if !app.tables().is_empty()
        && let Some(dc) = &cfg.disk_state
    {
        let snap_every = cfg.effective_disk_snapshot_every(dc);
        if let Err(why) =
            zr_state::checkpoint::check_disk_log_room(max_batches, snap_every, dc.l0_max, 1)
        {
            return Err(RuntimeError::Config(why));
        }
    }
    let disk_ctx: Option<Arc<GroupDiskCtx>> = if !app.tables().is_empty()
        && let Some(base_disk_cfg) = &cfg.disk_state
    {
        let Some(device_dir) = storage.state_device_dir()? else {
            return Err(RuntimeError::Config(
                "disk_state requires storage with a state device directory".to_string(),
            ));
        };
        let effective_snapshot_every = cfg.effective_disk_snapshot_every(base_disk_cfg);
        let stated_device_rate = base_disk_cfg.stated_device_rate.or(cfg.device_rate);
        let init_limit = base_disk_cfg
            .block_cache_bytes
            .unwrap_or(1 << 30)
            .min(base_disk_cfg.cache_account_bytes)
            .max(base_disk_cfg.settings.block_size.max(1) as u64);
        let block_cache = Arc::new(BlockCache::new(
            init_limit,
            base_disk_cfg.cache_shards.max(1),
        ));
        let cache_tracker = Arc::new(SharedCacheTracker::new());
        let counters = Arc::new(DeviceCounters::default());
        let wall_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let init_rate = stated_device_rate.unwrap_or(PROVISIONAL_RATE_CAP_BPS);
        let view_pool = Arc::new(ViewPool::for_device_rate(init_rate, cfg.view_pool_bytes));
        let seed_record = DeviceRecord {
            rate: init_rate,
            source: if stated_device_rate.is_some() {
                RateSource::Stated
            } else {
                RateSource::Measured {
                    window_ms: 1000,
                    run_ms: 1000,
                }
            },
            found_ms: wall_ms,
            provisional: stated_device_rate.is_none(),
            background_bytes: 0,
            lowered: 0,
            lowered_ms: 0,
        };
        let device = SharedDeviceState::with_scrubber(
            seed_record,
            cfg.scrub_rate,
            cfg.scrub_interval,
            base_disk_cfg.reads(),
            counters.clone(),
        );
        let kept_cores =
            zr_io::thread::allowed_cores().and_then(|allowed| cfg.unpinned_cores(Some(&allowed)));
        device
            .start_merge_pool(
                base_disk_cfg.explicit_merge_threads,
                kept_cores,
                base_disk_cfg.settings.piece_bytes,
                base_disk_cfg.reads(),
                counters.clone(),
                base_disk_cfg.adopt_existing,
            )
            .map_err(RuntimeError::Thread)?;
        let hub = if let Some(existing) = group.transfer_hub.clone() {
            existing
        } else {
            let (free_bytes, reserves_bytes) = match storage.free_bytes() {
                Some(free) => (free, base_disk_cfg.log_reserve_bytes),
                None => (u64::MAX / 2, 0),
            };
            let ledger = Arc::new(DiskRoomLedger::new(free_bytes, reserves_bytes));
            let xfer_cfg = DeviceTransferConfig {
                device_rate_bps: stated_device_rate.unwrap_or(DEFAULT_DEVICE_RATE_BPS),
                lowered_rate_bps: 0,
                link_bps: DEFAULT_LINK_RATE_BPS,
                log_shares_device: base_disk_cfg.log_shares_device,
                piece_bytes: base_disk_cfg.settings.piece_bytes.max(1),
                queue_time_ns: zr_state::transfer::DEFAULT_TRANSFER_QUEUE_TIME_NS,
                reserves_bytes,
            };
            if let Some(pool) = device.merge_pool() {
                DiskTransferHub::with_sweep_sink(xfer_cfg, ledger, pool)
            } else {
                DiskTransferHub::with_ledger(xfer_cfg, ledger)
            }
        };
        Some(Arc::new(GroupDiskCtx {
            base: base_disk_cfg.clone(),
            effective_snapshot_every,
            stated_device_rate,
            device_dir,
            block_cache,
            cache_tracker,
            counters,
            view_pool,
            device,
            hub,
            workers: TransferWorkerPool::new(),
            clock: clock.clone(),
            wall_ms,
            sealing: disk_state_sealing,
        }))
    } else {
        None
    };
    let state_view_resources = crate::runtime::build_state_view_resources(
        &cfg,
        disk_ctx.as_ref().map(|d| &d.block_cache),
        !state_views.is_empty(),
        &clock,
    );
    crate::runtime::bind_state_views(&mut views, state_views, state_view_resources.as_ref());
    let effective_hub = disk_ctx
        .as_ref()
        .map(|d| d.hub.clone())
        .or_else(|| group.transfer_hub.clone());
    let transfers: Vec<Option<Arc<PartitionTransferHandle>>> = (0..cfg.partitions)
        .map(|p| {
            effective_hub
                .as_ref()
                .map(|hub| PartitionTransferHandle::new(u64::from(p), hub.clone()))
        })
        .collect();
    let mut initial_active = vec![true; cfg.partitions as usize];
    if let Some(ref only) = group.initial_partitions {
        initial_active.fill(false);
        for &partition in only {
            let Some(slot) = initial_active.get_mut(partition as usize) else {
                return Err(RuntimeError::Config(format!(
                    "the group: initial partition {partition} is out of range (partitions = {})",
                    cfg.partitions
                )));
            };
            *slot = true;
        }
    }
    let follower_threads = threads.min(cfg.partitions as usize);
    let follower_inboxes: Vec<Arc<FollowerInbox<A>>> = (0..follower_threads)
        .map(|_| Arc::new(FollowerInbox::new()))
        .collect();
    let link_cfg = (!app.tables().is_empty()).then(|| TablesConfig::new(&cfg, &*app, &clock));
    let loader_threads = if link_cfg.is_some() {
        cfg.loaders.clamp(1, cfg.partitions as usize)
    } else {
        0
    };
    let loader_inboxes: Vec<Arc<LoaderInbox<A>>> = (0..loader_threads)
        .map(|_| Arc::new(LoaderInbox::new()))
        .collect();
    let mut loader_parts = Vec::new();
    let mut slot_inits: Vec<SlotInit<A, H>> = Vec::with_capacity(cfg.partitions as usize);
    let mut any_active_started = false;
    let mut first_isolated_err: Option<RuntimeError> = None;
    let mut seen_sinks = BTreeSet::new();
    let mut seen_views = BTreeSet::new();
    let view_stores: Arc<[ViewEntry]> = views
        .iter()
        .map(|_| ViewEntry::new(cfg.partitions))
        .collect::<Vec<_>>()
        .into();
    let view_cells: Arc<[ViewCellEntry]> = views
        .iter()
        .map(|_| ViewCellEntry::new(cfg.partitions))
        .collect::<Vec<_>>()
        .into();
    let mut views_start = OpenedViewsStart::default();
    let gossip_digest_interval = group.gossip.table_interval_ns.max(MIN_TICK);
    let mut own_boot_entries: Vec<(PartitionId, GroupRecord, u64, Option<u16>)> = Vec::new();
    let view_exchange = PeerViewExchange::new(!views.is_empty());
    let epoch_exchange = DurableEpochExchange::new();
    for partition in 0..cfg.partitions {
        if !initial_active[partition as usize] {
            if let Some(ref p) = pins {
                p.set_active(partition, false);
            }
            let (tx, rx) = make_empty_slot(cfg.request_queue);
            let spawn = make_spawn_fn(hooks(partition), clone_hooks);
            slot_inits.push(SlotInit::Empty {
                tx,
                rx,
                retired: None,
                spawn,
            });
            continue;
        }
        #[allow(clippy::large_enum_variant)]
        enum PartOpen<A: App, H: Hooks<A>> {
            Empty {
                tx: mpsc::Sender<Request<A>>,
                rx: mpsc::Receiver<Request<A>>,
                spawn: SpawnPartFn<A>,
            },
            Retired {
                area: GroupArea,
                forgotten: bool,
                tx: mpsc::Sender<Request<A>>,
                rx: mpsc::Receiver<Request<A>>,
                spawn: SpawnPartFn<A>,
            },
            Failed {
                reason: String,
            },
            Active {
                slot_state: PartitionSlotState,
                seed_record: Option<GroupRecord>,
                seed_peer: Option<String>,
                seed_own_addresses: Option<Vec<MemberAddress>>,
                own_boot_entry: (PartitionId, GroupRecord, u64, Option<u16>),
                initial_archive: Option<(Box<MountedArchive>, Arc<ArchivePublished>, Lsn)>,
                loader_part: Option<LoaderPart<A>>,
                view_slots: Vec<(
                    usize,
                    String,
                    zr_engine::SharedView,
                    Arc<RebuildableViewCell>,
                )>,
                seen_views: BTreeSet<String>,
                seen_sinks: BTreeSet<String>,
                views_start: OpenedViewsStart,
                notes: Notes,
                has_data: bool,
                blob_part: Option<(PartitionId, Lsn, bool, Option<Lsn>, BootBlobMeta)>,
                opened: Box<Opened<A, H>>,
            },
        }
        let open_res: Result<PartOpen<A, H>, RuntimeError> = (|| {
            let mut part_notes = Notes::new();
            let mut part_views_start = OpenedViewsStart::default();
            let mut part_seen_views = BTreeSet::new();
            let mut part_seen_sinks = BTreeSet::new();
            let mut part_view_slots: Vec<(
                usize,
                String,
                zr_engine::SharedView,
                Arc<RebuildableViewCell>,
            )> = Vec::new();
            let failed = |error| RuntimeError::Partition { partition, error };
            let dirs = storage.replica(partition)?;
            let fleet_healing_members = fleet_block
                .as_ref()
                .filter(|fb| fb.is_formation_member(partition, group.me))
                .and_then(|fb| fb.formation_members(partition))
                .map(|members| {
                    members
                        .iter()
                        .map(fleet_member_to_cluster_member)
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?;
            let mut part_group_override: Option<GroupConfig> = None;
            if discover_only {
                let io_err = |e: io::Error| RuntimeError::Log {
                    partition,
                    error: LogError::Io(e),
                };
                if is_recoverable_half_format(partition, &dirs)? {
                    clear_superblock_files(&*dirs.meta).map_err(io_err)?;
                    let _ = remove_learner_move(&*dirs.meta);
                }
                if !BatchStore::formatted(&*dirs.meta).map_err(io_err)? {
                    let has_log = dir_has_files(&*dirs.log).map_err(io_err)?;
                    let has_state = if disk_ctx.is_some() {
                        match storage.state_dir(partition)? {
                            Some(state) => dir_has_files(&*state).map_err(io_err)?,
                            None => false,
                        }
                    } else {
                        false
                    };
                    let snap_check = match &dirs.snapshots {
                        Some(dir) => FileSnapshotStore::open(dir.clone(), dirs.keep_snapshots)
                            .map(|s| !s.held().is_empty()),
                        None => Ok(false),
                    };
                    match snap_check {
                        Err(err) => {
                            return Ok(PartOpen::Failed {
                                reason: format!(
                                    "partition {partition} holds unreadable snapshots without a \
                                     superblock: {err}"
                                ),
                            });
                        }
                        Ok(has_snaps) if has_log || has_snaps || has_state => {
                            if let Some(ref fm) = fleet_healing_members {
                                part_group_override =
                                    Some(group.clone().with_formation_members(fm.clone()));
                            } else {
                                return Ok(PartOpen::Failed {
                                    reason: format!(
                                        "partition {partition} holds data without a superblock; \
                                         cannot start without a formation list"
                                    ),
                                });
                            }
                        }
                        Ok(_) => {}
                    }
                    if part_group_override.is_none() {
                        let _ = clear_superblock_files(&*dirs.meta);
                        let _ = remove_learner_move(&*dirs.meta);
                        let (tx, rx) = make_empty_slot(cfg.request_queue);
                        let spawn = make_spawn_fn(hooks(partition), clone_hooks);
                        return Ok(PartOpen::Empty { tx, rx, spawn });
                    }
                } else {
                    let sb_report = verify_superblock(&*dirs.meta).map_err(io_err)?;
                    let isolate_reason = match sb_report.active {
                        None => {
                            let detail = sb_report
                                .findings
                                .first()
                                .map(|f| f.detail.as_str())
                                .unwrap_or("no whole superblock copy");
                            Some(format!(
                                "partition {partition} has no whole superblock copy ({detail}); \
                                 cannot discover membership without a formation list"
                            ))
                        }
                        Some((slot, _, _, _))
                            if matches!(
                                sb_report.copies[slot],
                                CopyStatus::Whole { area_len: 0, .. }
                            ) =>
                        {
                            Some(format!(
                                "partition {partition} superblock carries no group area; cannot \
                                 discover membership without a formation list"
                            ))
                        }
                        Some(_) => None,
                    };
                    if let Some(reason) = isolate_reason {
                        if let Some(ref fm) = fleet_healing_members {
                            part_group_override =
                                Some(group.clone().with_formation_members(fm.clone()));
                        } else {
                            return Ok(PartOpen::Failed { reason });
                        }
                    }
                }
            }
            let eff_group = part_group_override.as_ref().unwrap_or(&group);
            // The store is handed directories that count its disk work, from
            // here on. The store itself runs on the unpinned disk thread, while
            // the readers of the log and the standby run on other threads, so
            // they stay off the partition's pinned processor.
            let tally = Arc::new(AtomicDiskStats::default());
            let active_boot = match boot_partition_store_counted(
                partition,
                eff_group,
                &dirs,
                cfg.snapshot_every,
                eff_group.new_group,
                disk_ctx.is_some(),
                &tally,
            )? {
                BootedStore::Active(active) => *active,
                BootedStore::Retired { area, forgotten } => {
                    let (tx, rx) = make_empty_slot(cfg.request_queue);
                    let spawn = make_spawn_fn(hooks(partition), clone_hooks);
                    return Ok(PartOpen::Retired {
                        area,
                        forgotten,
                        tx,
                        rx,
                        spawn,
                    });
                }
            };
            let ActiveBoot {
                store,
                boot,
                boot_incarnations,
                snapshots,
                has_batches,
                initial_batches,
                durable_epoch,
                learner_move,
                boot_area,
            } = active_boot;
            if discover_only && boot_area.is_none() && eff_group.formation_members.is_none() {
                return Ok(PartOpen::Failed {
                    reason: format!(
                        "partition {partition} superblock carries no group area; cannot discover \
                         membership without a formation list"
                    ),
                });
            }
            let mut seed_record: Option<GroupRecord> = None;
            let mut seed_peer: Option<String> = None;
            let mut seed_own_addresses: Option<Vec<MemberAddress>> = None;
            if let Some(area) = &boot_area {
                seed_record = Some(area.record.clone());
                if let Some(me_entry) = area.record.members.iter().find(|m| m.node == group.me) {
                    if let Some(peer) = me_entry.address(AddressUse::Peer) {
                        seed_peer = Some(peer.to_string());
                    }
                    seed_own_addresses = Some(me_entry.addresses.clone());
                }
            } else if let Some(ref fm) = eff_group.formation_members
                && let Ok(members) = Members::from_vec(fm.clone())
            {
                seed_record = Some(GroupRecord::formation(members));
            }
            let rc = eff_group.replica_config(
                partition,
                seed(group.me, partition),
                relaxed_durability,
                replicate_blobs,
                cfg.erase_deadline_ns(),
            );
            if group.default_promise == Promise::Replicated && !rc.memory_acks.is_on() {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}: default_promise Replicated requires memory_acks to be \
                 enabled"
                )));
            }
            if let Some(area) = &boot_area
                && area.role == MemberRole::Member
                && area.record.epoch > 0
            {
                let q = area.record.members.quorum();
                let n = area.record.members.len();
                if let Some(rq) = rc.restart_quorum
                    && (rq < q || rq > n)
                {
                    let eff = rq.clamp(q, n);
                    note(
                        &mut part_notes,
                        "restart_quorum",
                        format!(
                            "partition {partition}: configured restart_quorum {rq} clamped to {eff} \
                         for {n}-member epoch {}",
                            area.record.epoch
                        ),
                    );
                }
                if rc.memory_acks.is_on() && n < 2 {
                    note(
                        &mut part_notes,
                        "memory_acks",
                        format!(
                            "partition {partition}: memory_acks inactive with {n} voting member in \
                         epoch {}",
                            area.record.epoch
                        ),
                    );
                }
            }
            let max_batches = u64::try_from(rc.max_batches).unwrap_or(u64::MAX);
            let without_primary_bound_ns = rc.election_timeout.saturating_mul(3);
            let group_pin_limit = (cfg.snapshot_every > 0)
                .then(|| max_batches.saturating_sub(cfg.snapshot_every.saturating_mul(2)));
            let tick_every = (rc.heartbeat.min(rc.request_timeout) / 4).max(MIN_TICK);
            let started = clock.now();
            let wall_ms = clock.wall().max(swept).0 / 1_000_000;
            let stored_wire_versions = store.stored_wire_versions();
            let wire_versions = eff_group.wire_versions;
            let default_promise = group.default_promise;
            let open = store.opener(dirs.log.clone(), &tally);
            let engine_cfg = EngineConfig {
                partition,
                partition_rule: placement.rule(),
                ..cfg.engine.clone()
            };
            let cluster_id = group.cluster_id;
            let (tx, inbox, point, base, committed_boundaries, blob_meta, slot_state, origin) =
                if let (true, Some(first)) = (cfg.local_memory, cfg.pin_from) {
                    // Make hooks on the starting thread so any thread the application
                    // spawns from them keeps the starting thread's affinity.
                    let partition_hooks = hooks(partition);
                    let core = first + partition as usize;
                    let before = zr_io::mem::private_regions();
                    let (opened_tx, opened_rx) =
                        std_mpsc::sync_channel::<LocalGroupOpenResult<A>>(1);
                    let (start_tx, start_rx) = std_mpsc::sync_channel::<GroupStartMsg<A>>(1);
                    let open_for_part = open.clone();
                    let tally_for_part = tally.clone();
                    let links_for_part = links.clone();
                    let address_book_for_part = address_book.clone();
                    let published_for_part = published_node.clone();
                    let request_queue = cfg.request_queue;
                    let inbox_cap = group.inbox;
                    let inbox_bytes = group.inbox_bytes;
                    let profile = cfg.profile;
                    let huge_pages = cfg.huge_pages;
                    let handle = lock(&lease)
                        .spawn(&format!("zr-part-{partition}"), Some(core), move || {
                            if profile == Profile::Latency {
                                zr_io::keep_ring_workers_on(zr_io::thread::unpinned_kept_on());
                            }
                            let built = catch_unwind(AssertUnwindSafe(|| {
                                let mut out = Vec::new();
                                let mut replica = Replica::new_with_incarnations(
                                    rc,
                                    boot,
                                    &boot_incarnations,
                                    started,
                                    &mut out,
                                )
                                .map_err(|e| {
                                    RuntimeError::Config(format!("partition {partition}: {e}"))
                                })?;
                                replica
                                    .boot_rolling_upgrade(wire_versions, stored_wire_versions)
                                    .map_err(|e| {
                                        RuntimeError::Config(format!("partition {partition}: {e}"))
                                    })?;
                                if wire_versions != Versions::KNOWN
                                    || stored_wire_versions.is_some()
                                {
                                    links_for_part.set_local_wire_caps(Some(replica.wire_caps()));
                                }
                                replica.set_wall(wall_ms);
                                let base = replica.base();
                                let committed_boundaries = replica.committed_boundaries();
                                let blob_meta = BootBlobMeta::from_replica(&replica);
                                let point = ReadPoint::new();
                                point.set_first(base.next());
                                point.set(replica.readable());
                                scan_boot_fence_records(
                                    &mut replica,
                                    &open_for_part,
                                    base,
                                    &mut out,
                                );
                                let member =
                                    Member::new(engine_cfg, point.clone(), open_for_part.clone());
                                let (tx, rx) = mpsc::channel(request_queue);
                                let inbox = Arc::new(GroupInbox::new(
                                    inbox_cap,
                                    inbox_bytes,
                                    tally_for_part,
                                ));
                                let touch_note = touch_local(before, huge_pages);
                                let slot_state = PartitionSlotState::Active(Box::new(
                                    active_members_snapshot(&replica, durable_epoch, learner_move),
                                ));
                                Ok((
                                    replica,
                                    out,
                                    member,
                                    rx,
                                    inbox.clone(),
                                    LocalGroupOpened {
                                        tx,
                                        inbox,
                                        point,
                                        base,
                                        committed_boundaries,
                                        blob_meta,
                                        touch_note,
                                        slot_state,
                                    },
                                ))
                            }));
                            let (replica, out, mut member, rx, inbox) = match built {
                                Ok(Ok((replica, out, member, rx, inbox, meta))) => {
                                    if opened_tx.send(Ok(Ok(meta))).is_err() {
                                        return;
                                    }
                                    (replica, out, member, rx, inbox)
                                }
                                Ok(Err(err)) => {
                                    let _ = opened_tx.send(Ok(Err(err)));
                                    return;
                                }
                                Err(payload) => {
                                    let _ = opened_tx.send(Err(payload));
                                    return;
                                }
                            };
                            let Ok(start_msg) = start_rx.recv() else {
                                return;
                            };
                            let GroupStartMsg {
                                shared,
                                disk,
                                tables,
                                sink_lead,
                                archive,
                                transfer,
                                gossip,
                                erasure_gate,
                            } = start_msg;
                            if let Some(t) = shared.parts[partition as usize].tables() {
                                member.set_residency(t.residency());
                            }
                            let last_commit = replica.commit();
                            let last_committed_boundaries = replica.committed_boundaries();
                            let next_placement_check_at =
                                started.saturating_add(gossip_digest_interval);
                            let (drr, priority_admission) = build_staging_queues(&shared);
                            let mut replica = replica;
                            replica.set_record_events(shared.event_sink.is_some());
                            if replica.counters().distrusted_logs > 0 {
                                shared.emit_event(
                                    EventLevel::Error,
                                    Some(partition),
                                    EventKind::DistrustedLogAtOpen,
                                );
                            }
                            let part = GroupPart {
                                id: partition,
                                shared,
                                inbox,
                                replica,
                                member,
                                hooks: partition_hooks,
                                clone_hooks,
                                open: open_for_part,
                                catch_up: None,
                                rx,
                                drr,
                                priority_admission,
                                staged_subscribes: HashMap::new(),
                                links: links_for_part,
                                disk,
                                out,
                                tick_every,
                                // The replica did what its start asked for as it was
                                // made: its first tick is one interval later.
                                next_tick: started.saturating_add(tick_every),
                                peers: VecDeque::new(),
                                dones: VecDeque::new(),
                                snap_dones: VecDeque::new(),
                                snap_ops_buf: Vec::new(),
                                streaming_enabled: false,
                                touched: Vec::new(),
                                current: None,
                                taken: 0,
                                sent_by_time: 0,
                                reported_stop: false,
                                published: EngineStats::default(),
                                system: (partition == 0).then(SystemSide::default),
                                fence: FenceSide::default(),
                                tables: tables.map(|t| *t),
                                sink_lead,
                                swept,
                                last_commit,
                                last_commit_at: started,
                                driver: DriverState::new(
                                    durable_epoch,
                                    started,
                                    last_committed_boundaries,
                                    Vec::new(),
                                    Vec::new(),
                                ),
                                cluster_id,
                                address_book: address_book_for_part,
                                published_node: published_for_part,
                                learner_move,
                                default_promise,
                                archive,
                                transfer,
                                gossip,
                                resident: ResidentHost::new(),
                                erasure_gate,
                                next_placement_read_id: PLACEMENT_READ_ID_BASE,
                                correction_read: None,
                                last_correction_start: None,
                                next_placement_check_at,
                                placement_eval_due: true,
                            };
                            part.run();
                        })
                        .map_err(|e| RuntimeError::starting(partition, e))?;
                    match opened_rx.recv() {
                        Ok(Ok(Ok(meta))) => {
                            if let Some(why) = meta.touch_note {
                                note(&mut part_notes, "local_memory", why);
                            }
                            (
                                meta.tx,
                                meta.inbox,
                                meta.point,
                                meta.base,
                                meta.committed_boundaries,
                                meta.blob_meta,
                                meta.slot_state,
                                PartOrigin::Pinned(PinnedWaiter::new(start_tx, handle)),
                            )
                        }
                        Ok(Ok(Err(err))) => {
                            handle.join();
                            return Err(err);
                        }
                        Ok(Err(payload)) => {
                            handle.join();
                            resume_unwind(payload);
                        }
                        Err(_) => {
                            handle.join();
                            return Err(RuntimeError::Thread(io::Error::other(format!(
                                "partition {partition} thread ended while opening"
                            ))));
                        }
                    }
                } else {
                    let mut out = Vec::new();
                    let mut replica = Replica::new_with_incarnations(
                        rc,
                        boot,
                        &boot_incarnations,
                        started,
                        &mut out,
                    )
                    .map_err(|e| RuntimeError::Config(format!("partition {partition}: {e}")))?;
                    replica
                        .boot_rolling_upgrade(wire_versions, stored_wire_versions)
                        .map_err(|e| RuntimeError::Config(format!("partition {partition}: {e}")))?;
                    if wire_versions != Versions::KNOWN || stored_wire_versions.is_some() {
                        links.set_local_wire_caps(Some(replica.wire_caps()));
                    }
                    replica.set_wall(wall_ms);
                    let base = replica.base();
                    let committed_boundaries = replica.committed_boundaries();
                    let blob_meta = BootBlobMeta::from_replica(&replica);
                    let point = ReadPoint::new();
                    point.set_first(base.next());
                    point.set(replica.readable());
                    scan_boot_fence_records(&mut replica, &open, base, &mut out);
                    let member = Member::new(engine_cfg, point.clone(), open.clone());
                    let (tx, rx) = mpsc::channel(cfg.request_queue);
                    let inbox = Arc::new(GroupInbox::new(group.inbox, group.inbox_bytes, tally));
                    let slot_state = PartitionSlotState::Active(Box::new(active_members_snapshot(
                        &replica,
                        durable_epoch,
                        learner_move,
                    )));
                    (
                        tx,
                        inbox,
                        point,
                        base,
                        committed_boundaries,
                        blob_meta,
                        slot_state,
                        PartOrigin::Unspawned(Box::new(UnspawnedPart {
                            replica,
                            out,
                            started,
                            tick_every,
                            member,
                            hooks: hooks(partition),
                            open: open.clone(),
                            rx,
                            durable_epoch,
                            learner_move,
                        })),
                    )
                };
            let own_boot_entry = (
                partition,
                blob_meta.record.clone(),
                blob_meta.view,
                blob_meta.leader,
            );
            let initial_archive_role = if blob_meta.consensus_role == Role::Primary {
                ArchiveRole::Primary
            } else {
                ArchiveRole::Backup
            };
            let archive_state = open_partition_archive(
                partition,
                &group,
                &mut *storage,
                &open,
                &point,
                initial_archive_role,
                started,
            )?;
            let (archive_part_handle, initial_archive) =
                if let (Some(worker), Some(state)) = (archive_worker.as_ref(), archive_state) {
                    let published = state.published.clone();
                    let ctx = ArchivePeerContext {
                        cluster_id: group.cluster_id,
                        local_node: group.me,
                        epoch: blob_meta.record.epoch,
                        stint: blob_meta.stint,
                        view: blob_meta.view,
                    };
                    let peers: Vec<u16> = blob_meta
                        .record
                        .members
                        .iter()
                        .map(|m| m.node)
                        .filter(|&n| n != group.me)
                        .collect();
                    let mounted = Box::new(MountedArchive {
                        state,
                        ctx,
                        peers,
                        durable_commit: blob_meta.commit,
                    });
                    (
                        Some(worker.part_handle(partition, published.clone())),
                        Some((mounted, published, blob_meta.commit)),
                    )
                } else {
                    (None, None)
                };
            inbox.set_follower(follower_inboxes[partition as usize % follower_threads].clone());
            let reader = || committed_reader(&open, &point).map_err(|e| failed(e.into()));
            let mut part = PartFollowers::new(
                partition,
                CatchUpFollower::new(Vec::new()).with_partition_rule(placement.rule()),
            );
            let stop_on_erased_fact = group.discover_only || group.replicas != 1;
            let erasure_floor = Arc::new(AtomicU64::new(0));
            let mut erasure_gate = if erase_key_store.is_some() {
                Some(crate::erasure::RuntimeErasureGate::open(
                    partition,
                    cfg.erase_deadline_ns(),
                    Some(dirs.meta.clone()),
                    erase_key_store.clone(),
                    &*clock,
                    erasure_floor.clone(),
                )?)
            } else {
                None
            };
            let (newest, disk_tables) =
                if let (Some(dctx), Some(link_cfg)) = (disk_ctx.as_ref(), link_cfg.as_ref()) {
                    let Some(state_dir) = storage.state_dir(partition)? else {
                        return Err(RuntimeError::Config(
                            "disk_state requires storage with per-partition state directories"
                                .to_string(),
                        ));
                    };
                    let timer_factory = disk_timer_wheel.map(|tw_cfg| {
                        crate::runtime::build_timer_store_factory(
                            aux_root_dir.clone(),
                            clock.clone(),
                            partition,
                            tw_cfg,
                        )
                    });
                    let idem_factory = ttl_idempotency.map(|idem_cfg| {
                        crate::runtime::build_idem_store_factory(
                            aux_root_dir.clone(),
                            clock.clone(),
                            partition,
                            idem_cfg,
                        )
                    });
                    let transfer = transfers[partition as usize].clone();
                    let (newest, ts, pt, lp) = open_group_disk_standby(
                        dctx,
                        &app,
                        &cfg,
                        placement.rule(),
                        partition,
                        state_dir,
                        &open,
                        &point,
                        base,
                        &committed_boundaries,
                        link_cfg,
                        transfer,
                        &inbox,
                        &mut part,
                        timer_factory,
                        idem_factory,
                    )?;
                    (newest, Some((ts, pt, lp)))
                } else {
                    let newest = attach_standby(
                        &app,
                        &cfg,
                        placement.rule(),
                        partition,
                        &dirs,
                        snapshots,
                        stop_on_erased_fact,
                        erasure_floor,
                        &open,
                        &point,
                        base,
                        &committed_boundaries,
                        &inbox,
                        &mut part,
                        disk_timer_wheel.map(|tw_cfg| {
                            crate::runtime::build_timer_store_factory(
                                aux_root_dir.clone(),
                                clock.clone(),
                                partition,
                                tw_cfg,
                            )
                        }),
                        ttl_idempotency.map(|idem_cfg| {
                            crate::runtime::build_idem_store_factory(
                                aux_root_dir.clone(),
                                clock.clone(),
                                partition,
                                idem_cfg,
                            )
                        }),
                    )?;
                    (newest, None)
                };
            if let Some(ref mut gate) = erasure_gate {
                let boot_up_to = blob_meta.commit.min(point.get());
                gate.reconcile_boot(blob_meta.commit, &*clock);
                if boot_up_to > gate.max_scanned_lsn()
                    && let Ok(mut raw) = (open)()
                {
                    gate.scan_with_reader(raw.as_mut(), boot_up_to, &*app, placement.rule());
                }
                gate.step(blob_meta.commit, Lsn::ZERO, &*clock);
                let floor = gate.destroyed_snapshot_floor(newest);
                if floor > newest {
                    inbox.request_erasure_snapshot_at(floor);
                }
            }
            let (tables_shared, part_tables, loader_part) = if let Some((ts, pt, lp)) = disk_tables
            {
                (Some(ts), Some(pt), Some(lp))
            } else if let Some(link_cfg) = &link_cfg {
                let Some(standby) = part.replica.as_ref() else {
                    return Err(RuntimeError::Config(
                        "an application with tables needs a snapshot store: its standby saves the \
                     store of its tables with the snapshots"
                            .to_string(),
                    ));
                };
                let link = load::link_standby(standby, partition, &cfg.engine, link_cfg)
                    .map_err(|why| RuntimeError::Config(why.to_string()))?;
                part.tables = Some(link.follower);
                (Some(link.shared), Some(link.partition), Some(link.loader))
            } else {
                (None, None, None)
            };
            part.initial_snapshot = newest;
            inbox.set_log_batches(initial_batches);
            inbox.set_without_primary_bound_ns(without_primary_bound_ns);
            if let Some(limit) = group_pin_limit {
                part.group_pin_cap = Some(GroupPinCap {
                    limit,
                    log_dir: dirs.log.clone(),
                });
            }
            part.log_free_dir = Some(dirs.log.clone());
            part.max_batches = Some(max_batches);
            // A view or a sink starts only where the log still reaches back
            // to: its replica's log holds the batches after its base (D366).
            let first = base.next();
            let mut part_has_pin_capable = false;
            for (at, make) in views.iter_mut().enumerate() {
                let (projection, store) = make(partition)?;
                let view_name = projection.name().to_string();
                part_seen_views.insert(view_name.clone());
                let view_cap = cfg.effective_view_cap(&view_name);
                let shared_proj = SharedProjection::new(projection);
                let (store, cell, out_of_service) = open_view(
                    partition,
                    &view_name,
                    store,
                    first,
                    None,
                    view_cap.is_some(),
                    &mut part_views_start,
                    &mut part_has_pin_capable,
                )?;
                part_view_slots.push((at, view_name.clone(), store.clone(), cell.clone()));
                let open_for_view = open.clone();
                let point_for_view = point.clone();
                let meta = ViewMeta::new(
                    view_name,
                    shared_proj.clone(),
                    cell.clone(),
                    store.clone(),
                    Box::new(move || {
                        committed_reader(&open_for_view, &point_for_view).map_err(EngineError::from)
                    }),
                );
                part.push_view(
                    Box::new(ViewFollower::new(
                        app.clone(),
                        partition,
                        Box::new(shared_proj),
                        store,
                        reader()?,
                    )),
                    cell,
                    view_cap,
                    out_of_service,
                    Some(meta),
                );
            }
            if part_has_pin_capable {
                part_views_start.pin_capable_partitions =
                    part_views_start.pin_capable_partitions.saturating_add(1);
            }
            let mut sink_lead: Option<SinkLead> = None;
            for make in sinks.iter_mut() {
                let sink = make(partition);
                let name = sink.name().to_string();
                part_seen_sinks.insert(name.clone());
                let cap = cfg.effective_sink_cap(&name);
                let mode = cfg.sink_modes.get(&name).copied().unwrap_or_default();
                if mode == SinkMode::LeaderOnly && cap.is_none() {
                    return Err(RuntimeError::Config(format!(
                        "leader-only sink {name:?} in a replication group requires a lag cap \
                     (max_follower_lag_bytes or default_sink_lag_bytes)"
                    )));
                }
                let leader_only = (mode == SinkMode::LeaderOnly).then(|| {
                    let lead = sink_lead
                        .get_or_insert_with(|| {
                            let lead = SinkLead::new();
                            lead.set_now(started);
                            lead
                        })
                        .clone();
                    (lead, cfg.sink_poll)
                });
                let follower = open_sink(partition, sink, reader()?, first, newest, leader_only)?;
                part.push_other(
                    FollowerKind::Sink,
                    Box::new(follower),
                    cap,
                    mode == SinkMode::LeaderOnly,
                );
            }
            part.sink_lead = sink_lead.clone();
            let existing_sync = if blob::tracks_sync(replicate_blobs) {
                match blobs.as_ref() {
                    Some(store) => store.sync_mark(partition).map_err(RuntimeError::Storage)?,
                    None => None,
                }
            } else {
                None
            };
            let log_last = reader()?.last();
            let has_data =
                has_batches || base > Lsn::ZERO || log_last > Lsn::ZERO || newest > Lsn::ZERO;
            let (start_pin, skipped) = attach_blob_pins(
                &app,
                &cfg,
                placement.rule(),
                partition,
                &open,
                &point,
                first,
                pins.as_ref(),
                wanted.as_ref(),
                &pin_stores,
                &sync_io,
                &mut part,
            )?;
            let blob_part = replicate_blobs.then_some((
                partition,
                start_pin,
                skipped,
                existing_sync,
                blob_meta,
            ));
            // Use the uncounted log directory for observability snapshots so
            // polling health or metrics does not inflate replica reader listings.
            let lag_reader: Box<dyn LogReader> = Box::new(Bounded::new(
                store.raw_reader(dirs.log.clone()),
                point.clone(),
            ));
            let lag = part.init_lag(lag_reader, cfg.follower_slow_after, Instant::now());
            if cfg.has_any_lag_cap() && !lag.can_measure_bytes() {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}: follower lag caps require a log reader that reports held \
                 bytes"
                )));
            }
            Ok(PartOpen::Active {
                slot_state,
                seed_record,
                seed_peer,
                seed_own_addresses,
                own_boot_entry,
                initial_archive,
                loader_part,
                view_slots: part_view_slots,
                seen_views: part_seen_views,
                seen_sinks: part_seen_sinks,
                views_start: part_views_start,
                notes: part_notes,
                has_data,
                blob_part,
                opened: Box::new(Opened {
                    tx,
                    inbox,
                    store,
                    followers: part,
                    lag,
                    newest,
                    tables_shared,
                    part_tables,
                    sink_lead,
                    meta_dir: dirs.meta.clone(),
                    archive: archive_part_handle,
                    transfer: transfers[partition as usize].clone(),
                    erasure_gate,
                    origin,
                }),
            })
        })();
        match open_res {
            Ok(PartOpen::Empty { tx, rx, spawn }) => {
                if let Some(ref p) = pins {
                    p.set_active(partition, false);
                }
                slot_inits.push(SlotInit::Empty {
                    tx,
                    rx,
                    retired: None,
                    spawn,
                });
            }
            Ok(PartOpen::Retired {
                area,
                forgotten,
                tx,
                rx,
                spawn,
            }) => {
                // Retired superblock: do not start a replica or spawn threads.
                // Retain the record so lower-epoch peer messages still get the
                // stateless `Epoch` notice until forgotten or rejoined.
                published_node.set_slot(
                    partition,
                    PartitionSlotState::Retired {
                        stint: area.stint,
                        record: area.record.clone(),
                        durable_epoch: area.record.epoch,
                        forgotten,
                    },
                );
                if replicate_blobs {
                    boot_retired_blobs.push((partition, area.clone()));
                }
                if let Some(ref p) = pins {
                    p.set_active(partition, false);
                }
                slot_inits.push(SlotInit::Empty {
                    tx,
                    rx,
                    retired: Some((area, forgotten)),
                    spawn,
                });
            }
            Ok(PartOpen::Failed { reason }) => {
                any_has_data = true;
                let (tx, _rx) = make_empty_slot(cfg.request_queue);
                slot_inits.push(SlotInit::Failed { tx, reason });
            }
            Ok(PartOpen::Active {
                slot_state,
                seed_record,
                seed_peer,
                seed_own_addresses,
                own_boot_entry,
                initial_archive,
                loader_part,
                view_slots,
                seen_views: part_seen_views,
                seen_sinks: part_seen_sinks,
                views_start: part_views_start,
                notes: part_notes,
                has_data,
                blob_part,
                opened,
            }) => {
                if let Some(record) = &seed_record {
                    address_book.seed_from_record(partition, record);
                }
                if let Some(peer) = &seed_peer {
                    address_book.seed_self_peer_if_unset(peer);
                }
                if let Some(addrs) = &seed_own_addresses {
                    published_node.seed_own_addresses(addrs);
                }
                published_node.set_slot(partition, slot_state);
                own_boot_entries.push(own_boot_entry);
                if let Some((mounted, published, commit)) = initial_archive {
                    *lock(&archives_published[partition as usize]) = Some(published);
                    if let Some(worker) = archive_worker.as_ref()
                        && let Some(sig) = worker.signals.get(partition as usize)
                    {
                        sig.durable_commit.store(commit.0, Ordering::Release);
                        sig.dirty.store(commit > Lsn::ZERO, Ordering::Release);
                    }
                    initial_archives.push((partition, mounted));
                }
                if let Some(loader) = loader_part {
                    loader_parts.push(loader);
                }
                for (at, view_name, store, cell) in view_slots {
                    view_stores[at].set_slot(partition, view_name.clone(), store);
                    view_cells[at].set_cell(partition, view_name, cell);
                }
                seen_views.extend(part_seen_views);
                seen_sinks.extend(part_seen_sinks);
                views_start
                    .follower_errors
                    .extend(part_views_start.follower_errors);
                views_start.views_out_of_service = views_start
                    .views_out_of_service
                    .saturating_add(part_views_start.views_out_of_service);
                views_start
                    .view_marks_cleared
                    .extend(part_views_start.view_marks_cleared);
                views_start.pin_capable_partitions = views_start
                    .pin_capable_partitions
                    .saturating_add(part_views_start.pin_capable_partitions);
                for (setting, why) in part_notes {
                    note(notes, setting, why);
                }
                any_has_data |= has_data;
                if let Some(bp) = blob_part {
                    blob_parts.push(bp);
                }
                any_active_started = true;
                slot_inits.push(SlotInit::Active(opened));
            }
            Err(
                err @ (RuntimeError::Log { .. }
                | RuntimeError::Storage(_)
                | RuntimeError::Partition { .. }
                | RuntimeError::Behind { .. }),
            ) => {
                any_has_data = true;
                let reason = err.to_string();
                if first_isolated_err.is_none() {
                    first_isolated_err = Some(err);
                }
                let (tx, _rx) = make_empty_slot(cfg.request_queue);
                slot_inits.push(SlotInit::Failed { tx, reason });
            }
            Err(err) => return Err(err),
        }
    }
    if !discover_only
        && !any_active_started
        && let Some(err) = first_isolated_err
    {
        return Err(err);
    }
    if sinks.is_empty() || any_active_started {
        check_sink_caps(&cfg.max_follower_lag_bytes, &seen_sinks)?;
        check_sink_modes(&cfg.sink_modes, &seen_sinks)?;
    }
    if views.is_empty() || any_active_started {
        check_view_caps(&cfg.max_view_lag_bytes, &seen_views)?;
    }
    let seeded_own_entries: Vec<PlacementEntry> = own_boot_entries
        .iter()
        .filter_map(|(p, record, view, leader)| {
            record_to_placement_entry_for(
                *p,
                record,
                *view,
                *leader,
                &address_book,
                &published_node,
            )
        })
        .collect();
    let gossip = GroupGossip::open(
        group.me,
        group.cluster_id,
        cfg.partitions,
        group.routing_seed,
        group.replicas,
        group.gossip,
        address_book.clone(),
        published_node.clone(),
        archives_published.clone(),
        clock.now(),
        fleet_block.as_ref(),
        seeded_own_entries,
        fleet_hints_dir,
    )?;
    {
        let gossip_for_admin = gossip.clone();
        published_node.set_placement_reader(Arc::new(move || gossip_for_admin.snapshot()));
    }

    struct ActiveLaunch<A: App, H: Hooks<A>> {
        id: PartitionId,
        store: ReplicaLogStore,
        inbox: Arc<GroupInbox<A>>,
        disk: Arc<DiskQueue>,
        part_tables: Option<PartitionTables<A>>,
        sink_lead: Option<SinkLead>,
        archive: Option<Arc<ArchivePartHandle>>,
        transfer: Option<Arc<PartitionTransferHandle>>,
        erasure_gate: Option<crate::erasure::RuntimeErasureGate>,
        origin: PartOrigin<A, H>,
    }

    let mut parts = Vec::with_capacity(cfg.partitions as usize);
    let mut active_launches = Vec::new();
    let mut followers = Vec::new();
    let mut slot_controls = Vec::with_capacity(cfg.partitions as usize);
    for (partition, init) in slot_inits.into_iter().enumerate() {
        let id = partition as PartitionId;
        match init {
            SlotInit::Active(o) => {
                let part = make_slot(o.tx, false);
                // The standby started from a snapshot on the disk: the replica can
                // send it, once it has committed that far. `saved_with_note` already
                // populated both `newest` and `pending_note` when opening a snapshot;
                // retain the atomic max for completeness.
                o.inbox.newest.fetch_max(o.newest.0, Ordering::AcqRel);
                let _ = part.group.set(o.inbox.clone());
                part.set_follower_lag(Some(o.lag));
                if let Some(tables) = o.tables_shared {
                    let _ = part.set_tables(Some(tables));
                }
                let disk = Arc::new(
                    DiskQueue::with_spin(group.disk_queue, cfg.disk_spin).with_meta(o.meta_dir),
                );
                slot_controls.push(SlotControl::started(o.inbox.clone(), disk.clone()));
                active_launches.push(ActiveLaunch {
                    id,
                    store: o.store,
                    inbox: o.inbox,
                    disk,
                    part_tables: o.part_tables,
                    sink_lead: o.sink_lead,
                    archive: o.archive,
                    transfer: o.transfer,
                    erasure_gate: o.erasure_gate,
                    origin: o.origin,
                });
                followers.push(o.followers);
                parts.push(part);
            }
            SlotInit::Empty {
                tx,
                rx,
                retired,
                spawn,
            } => {
                let part = make_slot(tx, true);
                let retired_area = retired.map(|(area, _)| area);
                slot_controls.push(SlotControl::never_started(rx, spawn, retired_area));
                parts.push(part);
            }
            SlotInit::Failed { tx, reason } => {
                let part = make_slot(tx, false);
                part.report_stop(reason.clone());
                slot_controls.push(SlotControl::boot_failed(reason));
                parts.push(part);
            }
        }
    }
    let blob_cfg_for_control = blob_cfg.clone();
    let (group_blobs, copier_state) = if let (Some(bc), Some(copier_store)) =
        (blob_cfg, copier_store)
    {
        let mut initial_sync: Vec<(u32, u64)> = Vec::new();
        let mut hub = PartitionBlobHub::new(group.cluster_id, group.me, bc.retry);
        let joined = match blobs.as_mut() {
            Some(main_store) => main_store.joined().map_err(RuntimeError::Storage)?,
            None => true,
        };
        let now = clock.now();
        for (partition, start_pin, skipped, existing_sync, meta) in &blob_parts {
            let input = PartitionBlobStartInput {
                partition: *partition,
                member_role: meta.member_role,
                member_count: meta.record.members.len(),
                joined,
                is_new_group: group.new_group,
                has_data: any_has_data,
                staging,
                start_pin: *start_pin,
                skipped: *skipped,
                existing_sync: *existing_sync,
            };
            let decision = {
                let _io = lock(&sync_io);
                let store_ref = blobs.as_deref_mut();
                apply_partition_blob_start(input, store_ref, wanted.as_deref())
                    .map_err(RuntimeError::Storage)?
            };
            if let Some(target) = decision.sync_target {
                initial_sync.push((*partition, target.0));
            }
            let pin_lsn = wanted.as_ref().map(|w| w.pin(*partition));
            let copier =
                build_partition_copier(bc.clone(), *partition, meta, decision.start, now, pin_lsn)?;
            hub.add_partition(
                *partition,
                copier,
                meta.record_bytes.clone(),
                meta.record.first_view,
                pins.as_deref(),
            );
        }
        if initial_sync.is_empty()
            && !blob_parts.is_empty()
            && !joined
            && let Some(main_store) = blobs.as_mut()
        {
            main_store.mark_joined().map_err(RuntimeError::Storage)?;
        }
        if !boot_retired_blobs.is_empty() {
            let mut discard = PartitionBlobOutputs::default();
            for (partition, area) in boot_retired_blobs {
                hub.set_retired(partition, area, pins.as_deref(), &mut discard);
            }
        }
        let retry_every = bc.retry;
        let shared_group = Arc::new(GroupBlobs::new(GroupBlobsInit {
            offers_cap: group.blob_offers,
            loads_cap: group.blob_fetch_waiting,
            inbox_cap: group.blob_inbox,
            inbox_bytes_cap: group.blob_inbox_bytes,
            max_blob: cfg.max_blob,
            retry_after_ms: cfg.engine.retry_after_ms,
            initially_whole: hub.all_active_whole(),
            swept,
            wanted: wanted.clone(),
            sync_io: sync_io.clone(),
        }));
        (
            Some(shared_group),
            Some((copier_store, hub, initial_sync, retry_every)),
        )
    } else {
        (None, None)
    };
    let mut blob_stores: Vec<Box<dyn BlobStore>> = blobs.into_iter().collect();
    while blob_stores.len() < cfg.blob_workers {
        match blob_stores.first().and_then(|first| first.share()) {
            Some(more) => blob_stores.push(more),
            None => break,
        }
    }
    let names_store = copier_state
        .as_ref()
        .and_then(|(copier_store, _, _, _)| copier_store.share());
    if names_store.is_some()
        && let Some(gb) = &group_blobs
    {
        gb.enable_names();
    }
    let blob_shared = (!blob_stores.is_empty()).then(|| {
        let bs = BlobShared::new(
            mpsc::channel(cfg.blob_queue),
            blob_stores.len(),
            cfg.max_blob,
        );
        match &group_blobs {
            Some(gb) => bs.with_group(gb.clone()),
            None => bs,
        }
    });
    if !cfg.disk_spin.is_zero()
        && let Some(allowed) = zr_io::thread::allowed_cores()
    {
        let spare = cfg
            .unpinned_cores(Some(&allowed))
            .map_or(allowed.len(), |cores| cores.len());
        let disk_threads = cfg.partitions as usize;
        if disk_threads > spare {
            note(
                notes,
                "disk_spin",
                format!(
                    "{disk_threads} group disk threads spin up to {:?} before sleeping on \
                     {spare} unpinned processor(s) (of {} allowed): bounded poll-before-sleep \
                     stays active and may share processors while busy",
                    cfg.disk_spin,
                    allowed.len(),
                ),
            );
        }
    }
    let view_pin_warning = views_start.pin_space_warning(cfg.view_pin_bytes, storage.free_bytes());
    let storage_not_local = storage.not_local();
    let group_control = Arc::new(GroupControl {
        storage: Mutex::new(storage),
        group: group.clone(),
        swept,
        follower_inboxes: follower_inboxes.clone(),
        loader_inboxes: loader_inboxes.clone(),
        tables_cfg: link_cfg,
        disk_ctx: disk_ctx.clone(),
        view_makers: Mutex::new(views),
        view_cells: view_cells.clone(),
        sink_makers: Mutex::new(sinks),
        pins: pins.clone(),
        wanted,
        pin_stores,
        sync_io,
        replicate_blobs,
        blob_cfg: blob_cfg_for_control,
        staging,
        archives: archives_published,
        archive_worker: archive_worker.clone(),
        transfer_hub: effective_hub,
        transfers,
        join_lock: Mutex::new(()),
        slots: slot_controls,
        address_book: address_book.clone(),
        published_node: published_node.clone(),
        gossip: gossip.clone(),
        view_exchange: view_exchange.clone(),
        epoch_exchange: epoch_exchange.clone(),
        links: Arc::downgrade(&links),
        lease: lease.clone(),
        spawned_partitions: Mutex::new(Vec::new()),
        spawned_workers: Mutex::new(Vec::new()),
    });
    if let Some(first) = parts.first() {
        let _ = first.group_control.set(group_control.clone());
    }
    let left_running = lock(&lease).left();
    let shared = Arc::new(Shared {
        app,
        clock,
        parts,
        placement,
        idem_deriver,
        edges: (0..cfg.max_edges).map(|_| OnceLock::new()).collect(),
        next_edge: AtomicU32::new(0),
        embedded_share: EmbeddedShare::default(),
        blobs: blob_shared,
        pins,
        sweep_error: Mutex::new(None),
        watch_error: Mutex::new(None),
        storage_not_local,
        run_book: None,
        views: view_stores,
        shutdown: AtomicBool::new(false),
        workers_stop: AtomicBool::new(false),
        follower_errors: Mutex::new(views_start.follower_errors),
        views_out_of_service: AtomicU64::new(views_start.views_out_of_service),
        view_pins_dropped: AtomicU64::new(0),
        view_marks_cleared: views_start.view_marks_cleared,
        view_pin_notes: Mutex::new(Vec::new()),
        view_pin_warning,
        follower_threads,
        followers_by: OnceLock::new(),
        left_running,
        peers_refused: Mutex::new(Vec::new()),
        peer_drops: PeerDrops::default(),
        release_hold: Arc::default(),
        storage_watermark,
        priority_online_gate,
        priority_background_gate,
        erase_key_store,
        observer_decryptor,
        disk_timer_wheel,
        ttl_idempotency,
        aux_root_dir,
        disk_device: {
            let cell = OnceLock::new();
            if let Some(ref dctx) = disk_ctx {
                let _ = cell.set(dctx.device.clone());
            }
            cell
        },
        view_pool: {
            let cell = OnceLock::new();
            if let Some(ref dctx) = disk_ctx {
                let _ = cell.set(dctx.view_pool.clone());
            }
            cell
        },
        state_view_resources,
        node_id: Some(u64::from(group.me)),
        event_sink: cfg.event_sink.as_arc().cloned(),
        cfg,
        system: Arc::new(SystemShared::new(group.fresh_within())),
    });
    shared.bind_part_event_sinks();
    if let Some(sink) = &shared.event_sink {
        links.set_event_sink(u64::from(group.me), sink.clone());
    }
    let admin_queue = Arc::new(AdminQueue::new());
    {
        let weak_shared = Arc::downgrade(&shared);
        published_node.set_fence_reader(Arc::new(move |partition| {
            weak_shared
                .upgrade()
                .and_then(|s| s.read_only_fence_state(partition))
        }));
        let weak_shared = Arc::downgrade(&shared);
        published_node.set_follower_state_reader(Arc::new(move |partition, commit, healing| {
            weak_shared.upgrade().map_or((true, Vec::new(), true), |s| {
                s.views_and_sinks_state(partition, commit, healing)
            })
        }));
    }
    let admin_handle = AdminHandle::new(published_node.clone(), admin_queue.clone());
    let mut runtime = Runtime {
        shared: shared.clone(),
        partitions: Vec::new(),
        workers: Vec::new(),
        links: Some(links.clone()),
        lease,
        admin_queue: Some(admin_queue.clone()),
        admin_handle: Some(admin_handle),
        admin_thread: None,
        observer_worker: None,
        down: false,
    };
    let thread = RuntimeError::Thread;
    // Fixed-size pool of follower threads (indexed by `partition % follower_threads`),
    // each listening on its `FollowerInbox` so empty slots can join later without
    // resizing the pool. Spawn followers before partition threads (and close all
    // inboxes on spawn failure) so no live partition thread can block in
    // `FollowerInbox::give_up` during autonomous retirement if startup fails partway.
    let mut groups: Vec<Vec<PartFollowers<A>>> =
        (0..follower_threads).map(|_| Vec::new()).collect();
    for part in followers {
        let bucket = part.partition as usize % follower_threads;
        groups[bucket].push(part);
    }
    for (at, (parts, inbox)) in groups.into_iter().zip(&follower_inboxes).enumerate() {
        let shared = shared.clone();
        let inbox_for_thread = inbox.clone();
        let handle = match lock(&runtime.lease).spawn(&format!("zr-follow-{at}"), None, move || {
            follow::run_with_inbox(shared, parts, inbox_for_thread)
        }) {
            Ok(handle) => handle,
            Err(err) => {
                for inbox in &follower_inboxes {
                    inbox.close();
                }
                return Err(thread(err));
            }
        };
        inbox.set_thread(handle.thread().clone());
        runtime.workers.push(handle);
    }
    if let Some(ref dctx) = disk_ctx {
        let weak_shared = Arc::downgrade(&shared);
        let stop_check: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            weak_shared
                .upgrade()
                .is_none_or(|s| s.workers_stop.load(Ordering::Acquire))
        });
        let xfer_handles = dctx
            .workers
            .spawn(&runtime.lease, stop_check)
            .map_err(thread)?;
        runtime.workers.extend(xfer_handles);
    }
    for launch in active_launches {
        let ActiveLaunch {
            id,
            store,
            inbox,
            disk,
            part_tables,
            sink_lead,
            archive,
            transfer,
            erasure_gate,
            origin,
        } = launch;
        let partition = id as usize;
        let (shared2, inbox2, disk2) = (shared.clone(), inbox.clone(), disk.clone());
        // Disk thread owns the store.
        let handle = lock(&runtime.lease)
            .spawn(&format!("zr-disk-{id}"), None, move || {
                disk_run(shared2, inbox2, id, store, disk2)
            })
            .map_err(thread)?;
        runtime.workers.push(handle);
        // Partition thread owns the replica and member.
        match origin {
            PartOrigin::Pinned(waiter) => {
                if let Some(handle) = waiter.launch(GroupStartMsg {
                    shared: shared.clone(),
                    disk,
                    tables: part_tables.map(Box::new),
                    sink_lead,
                    archive,
                    transfer,
                    gossip: gossip.clone(),
                    erasure_gate,
                }) {
                    runtime.partitions.push(handle);
                }
            }
            PartOrigin::Unspawned(mut u) => {
                if let Some(t) = shared.parts[partition].tables() {
                    u.member.set_residency(t.residency());
                }
                let last_commit = u.replica.commit();
                let last_committed_boundaries = u.replica.committed_boundaries();
                let (drr, priority_admission) = build_staging_queues(&shared);
                u.replica.set_record_events(shared.event_sink.is_some());
                if u.replica.counters().distrusted_logs > 0 {
                    shared.emit_event(EventLevel::Error, Some(id), EventKind::DistrustedLogAtOpen);
                }
                let part = GroupPart {
                    id,
                    shared: shared.clone(),
                    inbox,
                    replica: u.replica,
                    member: u.member,
                    hooks: u.hooks,
                    clone_hooks,
                    open: u.open,
                    catch_up: None,
                    rx: u.rx,
                    drr,
                    priority_admission,
                    staged_subscribes: HashMap::new(),
                    links: links.clone(),
                    disk,
                    out: u.out,
                    tick_every: u.tick_every,
                    // The replica did what its start asked for as it was made: its
                    // first tick is one interval later.
                    next_tick: u.started.saturating_add(u.tick_every),
                    peers: VecDeque::new(),
                    dones: VecDeque::new(),
                    snap_dones: VecDeque::new(),
                    snap_ops_buf: Vec::new(),
                    streaming_enabled: false,
                    touched: Vec::new(),
                    current: None,
                    taken: 0,
                    sent_by_time: 0,
                    reported_stop: false,
                    published: EngineStats::default(),
                    system: (id == 0).then(SystemSide::default),
                    fence: FenceSide::default(),
                    tables: part_tables,
                    sink_lead,
                    swept,
                    last_commit,
                    last_commit_at: u.started,
                    driver: DriverState::new(
                        u.durable_epoch,
                        u.started,
                        last_committed_boundaries,
                        Vec::new(),
                        Vec::new(),
                    ),
                    cluster_id: group.cluster_id,
                    address_book: address_book.clone(),
                    published_node: published_node.clone(),
                    learner_move: u.learner_move,
                    default_promise: group.default_promise,
                    archive,
                    transfer,
                    gossip: gossip.clone(),
                    resident: ResidentHost::new(),
                    erasure_gate,
                    next_placement_read_id: PLACEMENT_READ_ID_BASE,
                    correction_read: None,
                    last_correction_start: None,
                    next_placement_check_at: u.started.saturating_add(gossip.digest_interval()),
                    placement_eval_due: true,
                };
                let core = shared.cfg.pin_from.map(|first| first + partition);
                let handle = lock(&runtime.lease)
                    .spawn(&format!("zr-part-{id}"), core, move || part.run())
                    .map_err(|e| RuntimeError::starting(id, e))?;
                runtime.partitions.push(handle);
            }
        }
    }
    load::spawn_with_inboxes(
        &lock(&runtime.lease),
        &shared,
        loader_parts,
        &loader_inboxes,
        &mut runtime.workers,
    )
    .map_err(|err| {
        for inbox in &follower_inboxes {
            inbox.close();
        }
        thread(err)
    })?;
    for (index, store) in blob_stores.into_iter().enumerate() {
        let shared = shared.clone();
        let handle = lock(&runtime.lease)
            .spawn(&format!("zr-blobs-{index}"), None, move || {
                blob::run(shared, index, store)
            })
            .map_err(thread)?;
        runtime.workers.push(handle);
    }
    if let Some((copier_store, hub, initial_sync, retry_every)) = copier_state {
        let shared_for_copier = shared.clone();
        let shared_for_whole = shared.clone();
        let links = links.clone();
        let handle = lock(&runtime.lease)
            .spawn(blob::COPIER_THREAD, None, move || {
                blob::run_copier(
                    shared_for_copier,
                    copier_store,
                    hub,
                    links,
                    initial_sync,
                    retry_every,
                    move |report: PartitionWholeReport| {
                        if let Some(part) = shared_for_whole.parts.get(report.partition as usize)
                            && let Some(inbox) = part.group.get()
                            && inbox
                                .push_cmd(PartCmd::BlobWhole {
                                    epoch: report.epoch,
                                    view: report.view,
                                    node: report.node,
                                    stint: report.stint,
                                    nonce: report.nonce,
                                })
                                .is_ok()
                        {
                            part.wake();
                        }
                    },
                )
            })
            .map_err(thread)?;
        runtime.workers.push(handle);
    }
    if let Some(names_store) = names_store {
        let shared_for_names = shared.clone();
        let handle = lock(&runtime.lease)
            .spawn(blob::NAMES_THREAD, None, move || {
                blob::run_names(shared_for_names, names_store)
            })
            .map_err(thread)?;
        runtime.workers.push(handle);
    }
    {
        let shared_weak = Arc::downgrade(&shared);
        let control_for_admin = group_control;
        let queue_for_admin = admin_queue;
        let admin_handle_thread = lock(&runtime.lease)
            .spawn("zr-rt-admin", None, move || {
                run_worker(queue_for_admin, move |cmd| {
                    let Some(shared) = shared_weak.upgrade() else {
                        return Err(MembershipError::ShuttingDown);
                    };
                    let meta = shared.event_sink.as_ref().map(|_| admin_command_meta(&cmd));
                    let res = control_for_admin.execute(&shared, cmd);
                    if let Some((partition, action, target_node)) = meta {
                        emit_admin_command_event(&shared, partition, action, target_node, &res);
                    }
                    res
                });
            })
            .map_err(thread)?;
        runtime.admin_thread = Some(admin_handle_thread);
    }
    if let Some(worker) = archive_worker.clone() {
        let shared_for_arch = shared.clone();
        let links_for_arch = links.clone();
        let arch_rc = group.replica_config(0, 0, false, false, shared.cfg.erase_deadline_ns());
        let repair_timeout = arch_rc.heartbeat.min(arch_rc.request_timeout).max(MIN_TICK);
        let arch_thread = lock(&runtime.lease)
            .spawn("zr-archive", None, move || {
                run_archive_worker(
                    shared_for_arch,
                    links_for_arch,
                    worker,
                    initial_archives,
                    repair_timeout,
                );
            })
            .map_err(thread)?;
        runtime.workers.push(arch_thread);
    }
    gossip.refresh_feeder(&*links);
    address_book.sync_links(&*links);
    if !view_cells.is_empty() {
        let shared_for_views = shared.clone();
        let links_for_views = links.clone();
        let exchange_for_views = view_exchange.clone();
        let cells_for_views = view_cells;
        let pub_for_views = published_node.clone();
        let cluster_for_views = group.cluster_id;
        let me_for_views = group.me;
        let max_bytes_for_views = group.view_transfer_max_bytes;
        let view_thread = lock(&runtime.lease)
            .spawn("zr-view-sync", None, move || {
                run_view_exchange_worker(
                    shared_for_views,
                    links_for_views,
                    exchange_for_views,
                    cells_for_views,
                    pub_for_views,
                    cluster_for_views,
                    me_for_views,
                    max_bytes_for_views,
                );
            })
            .map_err(thread)?;
        runtime.workers.push(view_thread);
    }
    let inbound = Arc::new(GroupInbound {
        shared: shared.clone(),
        cluster_id: group.cluster_id,
        me: group.me,
        told,
        blobs: group_blobs,
        gossip: gossip.clone(),
        view_exchange,
        view_transfer_max_bytes: group.view_transfer_max_bytes,
        epoch_exchange,
        published_node,
        archive_worker,
        links: Arc::downgrade(&links),
    });
    if shared.cfg.profile == Profile::Latency {
        links.set_spin(crate::config::LATENCY_LINK_SPIN);
    }
    links.start(inbound).map_err(thread)?;
    gossip.broadcast_initial(&*links);
    Ok(runtime)
}

/// Shared result of syncing a group standby against committed incarnation
/// boundaries.
pub(crate) struct StandbyBoundaryOutcome {
    pub(crate) changed: bool,
    pub(crate) discards: usize,
    pub(crate) new_newest: Lsn,
    pub(crate) need_peer: bool,
    pub(crate) note: Option<SnapshotNote>,
}

/// Shared result of restarting a group standby after a peer snapshot install.
pub(crate) struct StandbyInstallOutcome {
    pub(crate) started: bool,
    #[allow(dead_code)]
    pub(crate) new_newest: Lsn,
    pub(crate) need_peer: bool,
    pub(crate) note: Option<SnapshotNote>,
}

pub(crate) fn standby_note_of<A: App>(lsn: Lsn, standby: &Standby<A>) -> Option<SnapshotNote> {
    if lsn == Lsn::ZERO {
        return None;
    }
    let core = standby.core();
    let rof = core.read_only_fence();
    Some(SnapshotNote {
        lsn,
        time: core.at(),
        incarnations: core.incarnations().to_vec(),
        read_only_fence: (rof.current_epoch(), rof.is_fenced()),
    })
}

pub(crate) fn standby_sync_boundaries_shared<A: App>(
    start: &StandbyStart<A>,
    standby_slot: &mut Option<Standby<A>>,
    chosen: &[(u32, Lsn, u64)],
    restarted: &mut Lsn,
    restart_failed: &mut Lsn,
    before_restart: impl FnOnce(),
) -> Result<StandbyBoundaryOutcome, EngineError> {
    if chosen.is_empty() {
        return Ok(StandbyBoundaryOutcome {
            changed: false,
            discards: 0,
            new_newest: Lsn::ZERO,
            need_peer: false,
            note: None,
        });
    }
    let pruned = start.prune_stale_snapshots(chosen)?;
    let mem_refusal = standby_slot
        .as_mut()
        .and_then(|standby| standby.discard_if_past_boundary(chosen));
    if pruned.is_empty() && mem_refusal.is_none() {
        return Ok(StandbyBoundaryOutcome {
            changed: false,
            discards: 0,
            new_newest: Lsn::ZERO,
            need_peer: false,
            note: None,
        });
    }
    let discards = if pruned.is_empty() { 1 } else { pruned.len() };
    before_restart();
    let base = Lsn(start.first().0.saturating_sub(1));
    let standby = start.restart(standby_slot)?;
    let new_newest = standby.newest();
    let need_peer = base > Lsn::ZERO && new_newest < base;
    let note = standby_note_of(new_newest, &standby);
    *restarted = (*restarted).min(new_newest);
    *restart_failed = (*restart_failed).min(new_newest);
    *standby_slot = Some(standby);
    Ok(StandbyBoundaryOutcome {
        changed: true,
        discards,
        new_newest,
        need_peer,
        note,
    })
}

pub(crate) fn standby_sync_installed_shared<A: App>(
    start: &StandbyStart<A>,
    standby_slot: &mut Option<Standby<A>>,
    installed: Lsn,
    restarted: &mut Lsn,
    restart_failed: &mut Lsn,
) -> Result<StandbyInstallOutcome, EngineError> {
    if installed <= *restarted {
        return Ok(StandbyInstallOutcome {
            started: false,
            new_newest: Lsn::ZERO,
            need_peer: false,
            note: None,
        });
    }
    let standby = start.restart(standby_slot)?;
    let base = Lsn(start.first().0.saturating_sub(1));
    let new_newest = standby.newest();
    let (need_peer, note) = if new_newest > Lsn::ZERO && new_newest >= base {
        let note = standby_note_of(new_newest, &standby);
        *restarted = installed;
        (false, note)
    } else if base > Lsn::ZERO && new_newest < base {
        *restarted = Lsn::ZERO;
        *restart_failed = Lsn::ZERO;
        (true, None)
    } else {
        *restarted = installed;
        (false, None)
    };
    *standby_slot = Some(standby);
    Ok(StandbyInstallOutcome {
        started: true,
        new_newest,
        need_peer,
        note,
    })
}

pub(crate) fn standby_answer_copy_shared<A: App>(
    standby: Option<&mut Standby<A>>,
    has_tables: bool,
    at: Lsn,
    chosen_boundaries: &[(u32, Lsn, u64)],
    max_steps: usize,
    mut on_duplicating: impl FnMut(bool),
    mut on_tables_version: impl FnMut(Arc<dyn StateVersion>),
) -> (Option<StandbyCopyOutcome<A>>, bool) {
    let mut moved = false;
    let outcome = match standby {
        None if has_tables => StandbyCopyOutcome::Failed(
            "the standby of an application with tables is no longer running".to_string(),
        ),
        None => StandbyCopyOutcome::None,
        Some(standby) => {
            if !chosen_boundaries.is_empty()
                && standby
                    .core()
                    .check_snapshot_against(chosen_boundaries)
                    .is_err()
            {
                return (None, false);
            }
            for _ in 0..max_steps {
                if standby.core().applied() >= at {
                    break;
                }
                if standby.is_poisoned() {
                    return (None, moved);
                }
                match standby.step() {
                    Ok(true) => moved = true,
                    Ok(false) | Err(_) => break,
                }
            }
            let applied = standby.core().applied();
            if applied < at {
                return (None, moved);
            }
            if applied == at {
                struct Guard<F: FnMut(bool)>(F);
                impl<F: FnMut(bool)> Drop for Guard<F> {
                    fn drop(&mut self) {
                        (self.0)(false);
                    }
                }
                on_duplicating(true);
                let _dup_guard = Guard(on_duplicating);
                match standby.core().duplicate() {
                    Ok(Some(core)) => {
                        if let Some(version) = core.tables_version() {
                            on_tables_version(version);
                        }
                        StandbyCopyOutcome::Core(Box::new(core))
                    }
                    Ok(None) if has_tables => StandbyCopyOutcome::Failed(
                        "an application with tables must support snapshots so its standby can \
                         be copied at the head"
                            .to_string(),
                    ),
                    Ok(None) => StandbyCopyOutcome::None,
                    Err(e) if has_tables => StandbyCopyOutcome::Failed(e.to_string()),
                    Err(_) => StandbyCopyOutcome::None,
                }
            } else {
                StandbyCopyOutcome::None
            }
        }
    };
    (Some(outcome), moved)
}

/// Shared group standby wrapper driven identically by deterministic simulation
/// and sharing its boundary, install, and copy logic with live `PartFollowers`
/// and `answer_copy`.
#[doc(hidden)]
pub struct GroupStandby<A: App> {
    start: StandbyStart<A>,
    standby: Option<Standby<A>>,
    restarted: Lsn,
    restart_failed: Lsn,
    boundaries_gen: u64,
    has_tables: bool,
}

impl<A: App> GroupStandby<A> {
    /// Opens a group standby from the newest intact snapshot in `snapshots` (or
    /// an empty core when absent).
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        app: Arc<A>,
        partition: PartitionId,
        partition_rule: PartitionRule,
        engine_cfg: &EngineConfig,
        every: u64,
        snapshots: Arc<dyn Dir>,
        keep: usize,
        open: OpenReader,
        point: ReadPoint,
    ) -> Result<Self, EngineError> {
        let has_tables = !app.tables().is_empty();
        let start = StandbyStart {
            app,
            partition,
            partition_rule,
            idem_entries: engine_cfg.idem_entries,
            idem_bytes: engine_cfg.idem_bytes,
            idem_legacy_max_records: engine_cfg.effective_idem_legacy_max_records(),
            every,
            snapshots,
            pending_dir: None,
            stop_on_erased_fact: false,
            erasure_floor: Arc::new(AtomicU64::new(0)),
            keep,
            open,
            point,
            timer_factory: None,
            idem_factory: None,
        };
        let standby = start.start()?;
        Ok(Self {
            start,
            standby: Some(standby),
            restarted: Lsn::ZERO,
            restart_failed: Lsn::ZERO,
            boundaries_gen: 0,
            has_tables,
        })
    }

    /// Borrows the underlying standby replica, if active.
    pub fn standby(&self) -> Option<&Standby<A>> {
        self.standby.as_ref()
    }

    /// Borrows the standby's application [`Core`], if active.
    pub fn core(&self) -> Option<&Core<A>> {
        self.standby.as_ref().map(Standby::core)
    }

    /// Latest position applied by the standby.
    pub fn applied(&self) -> Lsn {
        self.standby
            .as_ref()
            .map_or(Lsn::ZERO, |s| s.core().applied())
    }

    /// Newest durable snapshot LSN held by the standby.
    pub fn newest(&self) -> Lsn {
        self.standby.as_ref().map_or(Lsn::ZERO, Standby::newest)
    }

    /// Builds a [`SnapshotNote`] for the standby's current newest snapshot, if
    /// above zero.
    pub fn initial_note(&self) -> Option<SnapshotNote> {
        self.standby
            .as_ref()
            .and_then(|s| standby_note_of(s.newest(), s))
    }

    /// Releases obsolete snapshots up to `upto`.
    pub fn release(&mut self, upto: Lsn) -> Result<(), EngineError> {
        if let Some(standby) = &mut self.standby {
            standby.release(upto)?;
        }
        Ok(())
    }

    /// Syncs the standby and on-disk snapshots against committed incarnation
    /// boundaries, returning `(changed, need_peer, optional SnapshotNote)`.
    pub fn sync_boundaries(
        &mut self,
        chosen: &[(u32, Lsn, u64)],
        generation: u64,
    ) -> Result<(bool, bool, Option<SnapshotNote>), EngineError> {
        if generation == self.boundaries_gen {
            return Ok((false, false, None));
        }
        let res = standby_sync_boundaries_shared(
            &self.start,
            &mut self.standby,
            chosen,
            &mut self.restarted,
            &mut self.restart_failed,
            || {},
        )?;
        self.boundaries_gen = generation;
        Ok((res.changed, res.need_peer, res.note))
    }

    /// Restarts the standby from a freshly installed peer snapshot when
    /// `installed > self.restarted`.
    pub fn sync_installed(
        &mut self,
        installed: Lsn,
    ) -> Result<(bool, bool, Option<SnapshotNote>), EngineError> {
        let res = standby_sync_installed_shared(
            &self.start,
            &mut self.standby,
            installed,
            &mut self.restarted,
            &mut self.restart_failed,
        )?;
        Ok((res.started, res.need_peer, res.note))
    }

    /// Steps the standby up to `max_steps` records, returning
    /// `(saved_new_snapshot, optional SnapshotNote, need_peer_snapshot)`.
    pub fn step_batch(
        &mut self,
        max_steps: usize,
    ) -> Result<(bool, Option<SnapshotNote>, bool), EngineError> {
        let base = Lsn(self.start.first().0.saturating_sub(1));
        if self.applied() < base {
            return Ok((false, None, true));
        }
        let Some(standby) = &mut self.standby else {
            return Ok((false, None, false));
        };
        let prev_newest = standby.newest();
        for _ in 0..max_steps {
            match standby.step() {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => return Err(e),
            }
        }
        let new_newest = standby.newest();
        if new_newest > prev_newest {
            let note = standby_note_of(new_newest, standby);
            Ok((true, note, false))
        } else {
            Ok((false, None, false))
        }
    }

    /// Answers a primary's standby copy request at `at` using the shared
    /// `answer_copy` implementation.
    pub fn answer_copy(
        &mut self,
        at: Lsn,
        chosen_boundaries: &[(u32, Lsn, u64)],
        max_steps: usize,
    ) -> Option<StandbyCopied<A>> {
        let (outcome, _) = standby_answer_copy_shared(
            self.standby.as_mut(),
            self.has_tables,
            at,
            chosen_boundaries,
            max_steps,
            |_| {},
            |_| {},
        );
        outcome.map(|outcome| StandbyCopied {
            at,
            outcome,
            disk_version: None,
        })
    }
}

/// The follower thread's side of the copy of the standby a partition of a
/// group asks for when it is to build its engine: once the standby has
/// applied up to where the partition asked, hands it a copy. Returns
/// whether anything happened.
pub(crate) fn answer_copy<A: App>(
    shared: &Shared<A>,
    partition: PartitionId,
    standby: Option<&mut Standby<A>>,
    disk_standby: Option<&mut DiskStandby<A>>,
    tables: Option<&mut FollowerTables<A>>,
) -> bool {
    let part = &shared.parts[partition as usize];
    let Some(inbox) = part.group.get() else {
        return false;
    };
    let Some(at) = lock(&inbox.copying).asked else {
        return false;
    };
    let has_tables = !shared.app.tables().is_empty();
    let mut moved = false;
    let mut disk_version: Option<Arc<DiskVersion>> = None;
    let outcome = if let Some(ds) = disk_standby {
        if ds.need_peer_snapshot() {
            return false;
        }
        if inbox.boundaries_gen() > 0 {
            let chosen = inbox.boundaries();
            if !chosen.is_empty() && ds.core().check_snapshot_against(&chosen).is_err() {
                return false;
            }
        }
        for _ in 0..COPY_STEPS {
            if ds.applied() >= at {
                break;
            }
            let (applied_any, fatal, log_err) = ds.apply_batch_for_copy();
            if applied_any {
                moved = true;
            }
            if fatal.is_some() || log_err.is_some() || !applied_any {
                break;
            }
        }
        let applied = ds.applied();
        if applied < at {
            return moved;
        }
        if applied == at {
            struct DuplicatingGuard<'a, A: App>(&'a GroupInbox<A>);
            impl<A: App> Drop for DuplicatingGuard<'_, A> {
                fn drop(&mut self) {
                    self.0.duplicating_core.store(false, Ordering::Release);
                }
            }
            inbox.duplicating_core.store(true, Ordering::Release);
            let _dup_guard = DuplicatingGuard(inbox);
            let _ = ds.store_mut().publish();
            ds.clear_dirty_version();
            let view_dir = tables
                .as_deref()
                .and_then(|t| t.disk_link().map(|l| l.view_dir.clone()));
            match ds.duplicate_core() {
                Ok(core) => {
                    let ver = match view_dir {
                        Some(dir) => {
                            let dir_dyn: Arc<dyn Dir> = dir;
                            Arc::new(ds.store_mut().disk_version().with_dir(dir_dyn))
                        }
                        None => ds.store_mut().disk_version(),
                    };
                    if let Some(tables) = tables {
                        tables.slot_or_note_disk(ver.clone());
                    }
                    disk_version = Some(ver);
                    StandbyCopyOutcome::Core(Box::new(core))
                }
                Err(why) => StandbyCopyOutcome::Failed(why),
            }
        } else {
            StandbyCopyOutcome::None
        }
    } else {
        let chosen = if inbox.boundaries_gen() > 0 {
            inbox.boundaries()
        } else {
            Vec::new()
        };
        let mut tables_slot = tables;
        match standby_answer_copy_shared(
            standby,
            has_tables,
            at,
            &chosen,
            COPY_STEPS,
            |active| inbox.duplicating_core.store(active, Ordering::Release),
            |version| {
                if let Some(t) = tables_slot.as_deref_mut() {
                    t.slot_or_note(version);
                }
            },
        ) {
            (Some(outcome), _) => outcome,
            (None, did_move) => return did_move,
        }
    };
    inbox.answer(StandbyCopied {
        at,
        outcome,
        disk_version,
    });
    part.wake();
    true
}

const fn role_name(role: Role) -> &'static str {
    match role {
        Role::Primary => "primary",
        Role::Backup => "backup",
        Role::ViewChange => "view_change",
        Role::Recovering => "recovering",
        Role::Stopped => "stopped",
    }
}

fn emit_replica_event<A: App>(shared: &Shared<A>, partition: PartitionId, ev: ReplicaEvent) {
    match ev {
        ReplicaEvent::BatchDamaged {
            first_lsn,
            last_lsn,
            reason,
        } => shared.emit_event(
            EventLevel::Warn,
            Some(partition),
            EventKind::BatchDamaged {
                first_lsn,
                last_lsn,
                reason,
            },
        ),
        ReplicaEvent::BatchRepaired {
            first_lsn,
            last_lsn,
            view,
            from_peer,
        } => shared.emit_event(
            EventLevel::Warn,
            Some(partition),
            EventKind::BatchRepaired {
                first_lsn,
                last_lsn,
                view,
                from_peer: from_peer.map(u64::from),
            },
        ),
        ReplicaEvent::PrimarySteppedDown { view, reason } => shared.emit_event(
            EventLevel::Warn,
            Some(partition),
            EventKind::PrimarySteppedDown { view, reason },
        ),
        ReplicaEvent::DistrustedLogAtOpen => shared.emit_event(
            EventLevel::Error,
            Some(partition),
            EventKind::DistrustedLogAtOpen,
        ),
        ReplicaEvent::ProtocolAnomaly { site } => shared.emit_event(
            EventLevel::Warn,
            Some(partition),
            EventKind::ProtocolAnomaly { site },
        ),
        _ => {}
    }
}

fn admin_command_meta(cmd: &AdminCommand) -> (Option<PartitionId>, &'static str, Option<u64>) {
    match cmd {
        AdminCommand::Join { partition, .. } => (Some(*partition), "join", None),
        AdminCommand::Change {
            partition, change, ..
        } => {
            let (action, target) = match change {
                MemberChange::Add(m) => ("add", Some(u64::from(m.node))),
                MemberChange::Remove { node, .. } => ("remove", Some(u64::from(*node))),
                MemberChange::Replace { new, .. } => ("replace", Some(u64::from(new.node))),
                MemberChange::NewAddress { node, .. } => ("addresses", Some(u64::from(*node))),
            };
            (Some(*partition), action, target)
        }
        AdminCommand::DropChange { partition, .. } => (Some(*partition), "drop_change", None),
        AdminCommand::DropPartition { partition, .. } => (Some(*partition), "drop_partition", None),
        AdminCommand::Forget { partition } => (Some(*partition), "forget", None),
        AdminCommand::ForgetForced { partition } => (Some(*partition), "forget_forced", None),
        AdminCommand::NewGroup { partition, .. } => (Some(*partition), "new_group", None),
        AdminCommand::TransferLeadership { partition, target } => (
            Some(*partition),
            "transfer_leadership",
            Some(u64::from(*target)),
        ),
        AdminCommand::RebuildView { partition, .. } => (Some(*partition), "rebuild_view", None),
        AdminCommand::FenceReadOnly { partition, .. } => (*partition, "fence_read_only", None),
        AdminCommand::UnfenceReadOnly { partition, .. } => (*partition, "unfence_read_only", None),
        AdminCommand::AcceptLoss { partition } => (Some(*partition), "accept_loss", None),
    }
}

fn emit_admin_command_event<A: App>(
    shared: &Shared<A>,
    partition: Option<PartitionId>,
    action: &'static str,
    target_node: Option<u64>,
    res: &Result<AdminOutcome, MembershipError>,
) {
    match res {
        Ok(outcome) => {
            let (epoch, detail) = match outcome {
                AdminOutcome::Joined(_) => (None, "joined"),
                AdminOutcome::Changed(ChangeAccepted::Done) => (None, "done"),
                AdminOutcome::Changed(ChangeAccepted::UnderWay) => (None, "under_way"),
                AdminOutcome::DroppedChange(true) => (None, "dropped"),
                AdminOutcome::DroppedChange(false) => (None, "none_pending"),
                AdminOutcome::DroppedPartition(true) => (None, "dropped"),
                AdminOutcome::DroppedPartition(false) => (None, "not_present"),
                AdminOutcome::Forgotten(_) => (None, "forgotten"),
                AdminOutcome::Formed(f) => (Some(f.epoch), "formed"),
                AdminOutcome::TransferredLeadership { .. } => (None, "transferred"),
                AdminOutcome::RebuiltView(_) => (None, "rebuilt"),
                AdminOutcome::FencedReadOnly { .. } => (None, "fenced"),
                AdminOutcome::UnfencedReadOnly { .. } => (None, "unfenced"),
                AdminOutcome::AcceptedLoss(_) => (None, "accepted_loss"),
            };
            shared.emit_event(
                EventLevel::Info,
                partition,
                EventKind::MembershipChange {
                    action,
                    target_node,
                    epoch,
                    accepted: true,
                    detail,
                },
            );
        }
        Err(err) => {
            let detail = err.to_string();
            shared.emit_event(
                EventLevel::Warn,
                partition,
                EventKind::MembershipChange {
                    action,
                    target_node,
                    epoch: None,
                    accepted: false,
                    detail: &detail,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use zr_core::{Records, ViewBatch, ViewStore};
    use zr_io::{SimClock, SimDisk};
    use zr_wal::{SuperblockState, encode_batch};

    use super::*;
    use crate::stats::{DiskCalls, DiskStats};

    /// A batch of one record that starts at `first`, after the batch whose
    /// chain hash is `parent`, as the log stores it; and its chain hash.
    fn frame(first: u64, parent: u64) -> (Bytes, u64) {
        let mut records = Records::new();
        records.push(b"a record");
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(first), 1, parent, &records);
        (Bytes::from(out), hash)
    }

    /// Runs one operation as the disk thread does one it has just taken.
    fn run_op(store: &mut ReplicaLogStore, tally: &AtomicDiskStats, op: DiskOp) -> DiskDone {
        run_from(store, tally, op, Instant::now(), &Stall::new()).0
    }

    /// The steps of an append that took a place, as (call, which of its
    /// kind, how often it was timed).
    fn steps(stats: &DiskStats) -> Vec<(DiskCall, u32, u64)> {
        let placed = stats.steps.iter();
        placed
            .filter_map(|step| Some((step.call?, step.nth, step.times.count())))
            .collect()
    }

    #[test]
    fn one_appended_batch_counts_a_creation_two_writes_one_file_sync_and_a_directory_sync() {
        let disk = SimDisk::new(22, SimClock::new(0));
        BatchStore::format(&*disk.dir("log"), disk.dir("meta"), 9, 0).unwrap();
        let tally = Arc::new(AtomicDiskStats::default());
        let (store, _, _) = BatchStore::boot(
            CountedDir::over(disk.dir("log"), &tally),
            CountedDir::over(disk.dir("meta"), &tally),
        )
        .unwrap();
        let mut store = ReplicaLogStore::batches(store);
        // Whatever the store did as it opened is no append, and no
        // operation of the disk thread.
        let opened = tally.load();
        assert_eq!((opened.appends, opened.others), (0, 0));
        assert_eq!(opened.append_calls, DiskCalls::default());

        let (first, parent) = frame(1, 0);
        let op = DiskOp::Append {
            first: 1,
            frame: first,
        };
        assert_eq!(run_op(&mut store, &tally, op), DiskDone::Done);
        let one = tally.load();
        assert_eq!(one.appends, 1);
        // The temporary part file is created; its header-copy sector and body
        // are written and synced once; it is renamed into place; and the
        // directory is synced for the file's name.
        let calls = DiskCalls {
            creates: 1,
            writes: 2,
            file_syncs: 1,
            dir_syncs: 1,
            write_syncs: 0,
            prepares: 0,
            lists: 0,
            durable_writes: 1,
        };
        assert_eq!(one.append_calls, calls);
        assert_eq!(one.append_calls.waits(), 2);
        assert_eq!(one.append.count(), 1);
        let order: [(DiskCall, u32, u64); 5] = [
            (DiskCall::Create, 1, 1),
            (DiskCall::Write, 1, 1),
            (DiskCall::Write, 2, 1),
            (DiskCall::FileSync, 1, 1),
            (DiskCall::DirSync, 1, 1),
        ];
        assert_eq!(steps(&one), order);
        assert_eq!(one.unplaced, 0);
        assert_eq!((one.others, one.other_calls), (0, opened.other_calls));

        // A second batch makes the same calls, each timed with its step.
        let op = DiskOp::Append {
            first: 2,
            frame: frame(2, parent).0,
        };
        assert_eq!(run_op(&mut store, &tally, op), DiskDone::Done);
        let two = tally.load();
        assert_eq!(two.appends, 2);
        assert_eq!(two.append_calls.durable_writes, 2);
        assert_eq!(two.append_calls.waits(), 4);
        assert_eq!(steps(&two), order.map(|(call, nth, _)| (call, nth, 2)));
        assert_eq!(two.unplaced, 0);

        // A write of the superblock is one durable write of an operation
        // that is not an append; single-copy commit-only writes go out of
        // place via `superblock.new` + file sync + rename + directory sync
        // (`D894`), so they take two sync waits.
        let state = SuperblockState {
            cluster_id: 9,
            ..SuperblockState::default()
        };
        let op = DiskOp::Superblock(state);
        assert_eq!(run_op(&mut store, &tally, op), DiskDone::Done);
        let three = tally.load();
        assert_eq!((three.appends, three.append_calls), (2, two.append_calls));
        assert_eq!((three.others, three.other.count()), (1, 1));
        assert_eq!(
            three.other_calls.durable_writes,
            opened.other_calls.durable_writes + 1
        );
        assert_eq!(three.other_calls.waits(), opened.other_calls.waits() + 2);
    }

    #[test]
    fn a_reader_that_seeks_lists_the_log_once_and_one_that_reads_on_lists_nothing() {
        struct OpenCountingDir {
            inner: Arc<dyn Dir>,
            opens: Arc<AtomicU64>,
        }
        impl Dir for OpenCountingDir {
            fn list(&self) -> io::Result<Vec<String>> {
                self.inner.list()
            }
            fn list_subdirs(&self) -> io::Result<Vec<String>> {
                self.inner.list_subdirs()
            }
            fn write_unit(&self) -> usize {
                self.inner.write_unit()
            }
            fn exists(&self, name: &str) -> io::Result<bool> {
                self.inner.exists(name)
            }
            fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
                self.opens.fetch_add(1, Ordering::Relaxed);
                self.inner.open(name)
            }
            fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
                self.inner.create(name)
            }
            fn remove(&self, name: &str) -> io::Result<()> {
                self.inner.remove(name)
            }
            fn rename(&self, from: &str, to: &str) -> io::Result<()> {
                self.inner.rename(from, to)
            }
            fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
                self.inner.link_into(name, subdir, to)
            }
            fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
                self.inner.rename_from_subdir(subdir, from, to)
            }
            fn free_bytes(&self) -> Option<u64> {
                self.inner.free_bytes()
            }
            fn sync(&self) -> io::Result<()> {
                self.inner.sync()
            }
            fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
                Ok(Arc::new(OpenCountingDir {
                    inner: self.inner.subdir(name)?,
                    opens: self.opens.clone(),
                }))
            }
            fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
                Ok(self.inner.open_subdir(name)?.map(|inner| {
                    Arc::new(OpenCountingDir {
                        inner,
                        opens: self.opens.clone(),
                    }) as Arc<dyn Dir>
                }))
            }
            fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
                self.inner.remove_empty_subdir(name)
            }
            fn begin_sync(&self) -> Box<dyn Pending> {
                self.inner.begin_sync()
            }
            fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
                self.inner.begin_prepare(name, len)
            }
            fn begin_rename(&self, from: &str, to: &str) -> Box<dyn Pending> {
                self.inner.begin_rename(from, to)
            }
            fn shares_full_flushes(&self) -> bool {
                self.inner.shares_full_flushes()
            }
            fn direct(&self) -> io::Result<Arc<dyn Dir>> {
                Ok(Arc::new(OpenCountingDir {
                    inner: self.inner.direct()?,
                    opens: self.opens.clone(),
                }))
            }
            fn writes_in_flight(&self, k: usize) -> io::Result<Arc<dyn Dir>> {
                Ok(Arc::new(OpenCountingDir {
                    inner: self.inner.writes_in_flight(k)?,
                    opens: self.opens.clone(),
                }))
            }
            fn lock(&self, name: &str) -> io::Result<Option<zr_io::DirLock>> {
                self.inner.lock(name)
            }
            fn lock_anywhere(
                &self,
                name: &str,
            ) -> io::Result<(Option<zr_io::DirLock>, Option<String>)> {
                self.inner.lock_anywhere(name)
            }
            fn read_ranges(
                &self,
                ranges: &mut [(&str, u64, &mut [u8])],
            ) -> io::Result<Vec<io::Result<usize>>> {
                self.inner.read_ranges(ranges)
            }
            fn read_direct_ranges(
                &self,
                ranges: &mut [(&str, u64, &mut [u8])],
            ) -> io::Result<Vec<io::Result<usize>>> {
                self.inner.read_direct_ranges(ranges)
            }
        }

        let disk = SimDisk::new(23, SimClock::new(0));
        BatchStore::format(&*disk.dir("log"), disk.dir("meta"), 9, 0).unwrap();
        let tally = Arc::new(AtomicDiskStats::default());
        let (store, _, _) = BatchStore::boot(
            CountedDir::over(disk.dir("log"), &tally),
            CountedDir::over(disk.dir("meta"), &tally),
        )
        .unwrap();
        let mut store = ReplicaLogStore::batches(store);
        // The store lists its log once as it opens, to find what it holds.
        let opened = tally.load();
        assert_eq!(opened.other_calls.lists, 1);
        assert_eq!((opened.append_calls.lists, opened.reader_lists), (0, 0));

        // Six batches of one record each. Appends list nothing.
        let mut parent = 0;
        let mut hashes = Vec::new();
        for first in 1..=6 {
            let (bytes, hash) = frame(first, parent);
            hashes.push((bytes.clone(), hash, parent));
            parent = hash;
            let op = DiskOp::Append {
                first,
                frame: bytes,
            };
            assert_eq!(run_op(&mut store, &tally, op), DiskDone::Done);
        }
        let appended = tally.load();
        assert_eq!(appended.appends, 6);
        assert_eq!(appended.lists(), 1);

        let opens = Arc::new(AtomicU64::new(0));
        let log_dir: Arc<dyn Dir> = Arc::new(OpenCountingDir {
            inner: disk.dir("log"),
            opens: opens.clone(),
        });
        let open = store.opener(log_dir, &tally);
        let mut reader = open().unwrap();
        let mut read = Vec::new();
        let mut visit = |lsn: Lsn, _: &[u8]| -> Result<(), LogError> {
            read.push(lsn.0);
            Ok(())
        };
        // Forward reads, repeated reads, past-end reads, backward seeks, a
        // second reader, and anchor lookups never list the directory.
        assert_eq!(reader.read(Lsn(3), 1, &mut visit).unwrap(), Lsn(4));
        assert_eq!(reader.read(Lsn(4), 2, &mut visit).unwrap(), Lsn(6));
        assert_eq!(reader.read(Lsn(5), 1, &mut visit).unwrap(), Lsn(6));
        assert_eq!(reader.read(Lsn(6), 9, &mut visit).unwrap(), Lsn(7));
        assert_eq!(reader.read(Lsn(7), 9, &mut visit).unwrap(), Lsn(7));
        assert_eq!(reader.read(Lsn(1), 1, &mut visit).unwrap(), Lsn(2));
        let mut other = open().unwrap();
        assert_eq!(other.read(Lsn(1), 9, &mut visit).unwrap(), Lsn(7));
        drop(visit);
        assert_eq!(read, [3, 4, 5, 5, 6, 1, 1, 2, 3, 4, 5, 6]);
        assert!(reader.anchor(Lsn(3)).unwrap().is_some());
        assert!(reader.anchor(Lsn(9)).unwrap().is_none());

        // held_bytes reads purely from the shared index with zero file opens.
        let opens_before = opens.load(Ordering::Relaxed);
        let total_held = reader.held_bytes(Lsn(1)).unwrap();
        assert!(total_held > 0);
        assert!(reader.held_bytes(Lsn(4)).unwrap() < total_held);
        assert_eq!(reader.held_bytes(Lsn(7)), Some(0));
        assert_eq!(opens.load(Ordering::Relaxed), opens_before);

        // Overwrite, Remove, Truncate, and Release all keep lists at 1.
        let (ow_bytes, _) = frame(2, hashes[0].1);
        assert_eq!(
            run_op(
                &mut store,
                &tally,
                DiskOp::Overwrite {
                    first: 2,
                    frame: ow_bytes,
                },
            ),
            DiskDone::Done
        );
        assert_eq!(
            run_op(&mut store, &tally, DiskOp::Remove { first: 5, last: 5 }),
            DiskDone::Done
        );
        assert_eq!(
            run_op(&mut store, &tally, DiskOp::Truncate { after: 4 }),
            DiskDone::Done
        );
        assert_eq!(
            run_op(&mut store, &tally, DiskOp::Release { upto: 2 }),
            DiskDone::Done
        );
        let opens_after_ops = opens.load(Ordering::Relaxed);
        assert!(reader.held_bytes(Lsn(3)).unwrap() > 0);
        assert_eq!(reader.held_bytes(Lsn(5)), Some(0));
        assert_eq!(opens.load(Ordering::Relaxed), opens_after_ops);
        assert_eq!(reader.read(Lsn(1), 1, &mut |_, _| Ok(())).unwrap(), Lsn(1));
        assert_eq!(reader.read(Lsn(5), 1, &mut |_, _| Ok(())).unwrap(), Lsn(5));

        let final_stats = tally.load();
        assert_eq!(final_stats.other_calls.lists, 1);
        assert_eq!(final_stats.append_calls.lists, 0);
        assert_eq!(final_stats.reader_lists, 0);
        assert_eq!(final_stats.lists(), 1);
    }

    /// How long each write, sync and read of a [`SlowDir`] takes.
    const SLOW: Duration = Duration::from_millis(30);

    /// The watch, made to look at a stamp as each call of a [`SlowDir`]
    /// ends, with a `stall_after` shorter than the call.
    struct Watching {
        stall: Stall,
        marked: Mutex<u64>,
    }

    impl Watching {
        fn slow(&self) {
            std::thread::sleep(SLOW);
            self.stall
                .look(Instant::now(), SLOW / 3, &mut lock(&self.marked));
        }
    }

    /// A directory whose files take [`SLOW`] over each write, sync and
    /// read, as do its own syncs, and that has the watch look then.
    struct SlowDir {
        inner: Arc<dyn Dir>,
        watching: Arc<Watching>,
    }

    impl SlowDir {
        fn over(inner: Arc<dyn Dir>, watching: &Arc<Watching>) -> Arc<dyn Dir> {
            Arc::new(SlowDir {
                inner,
                watching: watching.clone(),
            })
        }

        fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
            Box::new(SlowFile {
                inner,
                watching: self.watching.clone(),
            })
        }
    }

    impl Dir for SlowDir {
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(self.file(self.inner.open(name)?))
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(self.file(self.inner.create(name)?))
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn sync(&self) -> io::Result<()> {
            self.watching.slow();
            self.inner.sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            Ok(SlowDir::over(self.inner.subdir(name)?, &self.watching))
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
            self.inner.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.inner.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
    }

    struct SlowFile {
        inner: Box<dyn File>,
        watching: Arc<Watching>,
    }

    impl File for SlowFile {
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn len(&self) -> io::Result<u64> {
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.watching.slow();
            self.inner.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.watching.slow();
            self.inner.write_at(offset, data)
        }

        fn sync(&mut self) -> io::Result<()> {
            self.watching.slow();
            self.inner.sync()
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.inner.set_len(len)
        }

        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
            self.inner.begin_write_sync(offset, buf)
        }

        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            self.inner.poll_write_sync()
        }
    }

    /// A replica's stall is a write-and-sync of its log outstanding too
    /// long: reading its log, and receiving and installing a snapshot, take
    /// as long as they take, and are no stall however long that is.
    #[test]
    fn only_a_write_of_the_log_that_is_outstanding_too_long_is_a_stall() {
        let disk = SimDisk::new(23, SimClock::new(0));
        disk.set_faults(zr_io::Faults {
            latency: (0, 0),
            ..zr_io::Faults::default()
        });
        BatchStore::format(&*disk.dir("log"), disk.dir("meta"), 9, 0).unwrap();
        let watching = Arc::new(Watching {
            stall: Stall::new(),
            marked: Mutex::new(0),
        });
        let tally = AtomicDiskStats::default();
        let (mut store, _, _) = BatchStore::boot(
            SlowDir::over(disk.dir("log"), &watching),
            SlowDir::over(disk.dir("meta"), &watching),
        )
        .unwrap();
        store
            .keep_snapshots(SlowDir::over(disk.dir("snapshots"), &watching))
            .unwrap();
        // A snapshot as a peer sends it: the file the store keeps.
        let lsn = Lsn(5);
        let made = disk.dir("made");
        let mut snapshots = FileSnapshotStore::open(made.clone(), 1).unwrap();
        zr_core::SnapshotStore::save(&mut snapshots, lsn, b"the state at 5").unwrap();
        let file = made.open(&FileSnapshotStore::file_name(lsn)).unwrap();
        let mut sent = vec![0; file.len().unwrap() as usize];
        assert_eq!(file.read_at(0, &mut sent).unwrap(), sent.len());

        let mut store = ReplicaLogStore::batches(store);
        let mut run =
            |op: DiskOp| run_from(&mut store, &tally, op, Instant::now(), &watching.stall).0;
        let len = sent.len() as u64;
        let (first, _) = frame(1, 0);
        let long = [
            (
                DiskOp::SnapWrite {
                    offset: 0,
                    bytes: Bytes::from(sent),
                },
                DiskDone::Done,
            ),
            (DiskOp::SnapInstall { lsn: lsn.0, len }, DiskDone::Done),
        ];
        for (op, done) in long {
            let what = format!("{op:?}");
            assert_eq!(run(op), done, "{what}");
            assert_eq!(watching.stall.stalls(), 0, "{what} was taken for a stall");
        }
        assert!(
            disk.dir("snapshots")
                .exists(&FileSnapshotStore::file_name(lsn))
                .unwrap()
        );
        // A write of the log as slow is one.
        let op = DiskOp::Append {
            first: 1,
            frame: first,
        };
        assert_eq!(run(op), DiskDone::Done);
        assert_eq!(watching.stall.stalls(), 1);
        // Reading it back is none.
        assert!(matches!(
            run(DiskOp::Read { first: 1 }),
            DiskDone::Read(Some(_))
        ));
        assert_eq!(watching.stall.stalls(), 1);
        assert_eq!(watching.stall.stalled(Instant::now()), None);
    }

    /// A release of the log's batches holds the disk thread, and every
    /// write given to it after, until it ends: one outstanding too long is
    /// a stall, as a write of the log is, and is counted once.
    #[test]
    fn a_release_of_the_log_outstanding_too_long_is_a_stall() {
        let disk = SimDisk::new(29, SimClock::new(0));
        disk.set_faults(zr_io::Faults {
            latency: (0, 0),
            ..zr_io::Faults::default()
        });
        BatchStore::format(&*disk.dir("log"), disk.dir("meta"), 9, 0).unwrap();
        let watching = Arc::new(Watching {
            stall: Stall::new(),
            marked: Mutex::new(0),
        });
        let tally = AtomicDiskStats::default();
        let (store, _, _) = BatchStore::boot(
            SlowDir::over(disk.dir("log"), &watching),
            SlowDir::over(disk.dir("meta"), &watching),
        )
        .unwrap();
        let mut store = ReplicaLogStore::batches(store);
        let mut run =
            |op: DiskOp| run_from(&mut store, &tally, op, Instant::now(), &watching.stall).0;
        let (first, hash) = frame(1, 0);
        let (second, _) = frame(2, hash);
        for (at, frame) in [(1, first), (2, second)] {
            let op = DiskOp::Append { first: at, frame };
            assert_eq!(run(op), DiskDone::Done);
        }
        assert_eq!(watching.stall.stalls(), 2);
        assert_eq!(run(DiskOp::Release { upto: 1 }), DiskDone::Done);
        assert_eq!(
            watching.stall.stalls(),
            3,
            "a release slower than stall_after was not taken for a stall"
        );
        assert_eq!(watching.stall.stalled(Instant::now()), None);
    }

    #[test]
    fn directory_wrappers_forward_every_method_of_dir() {
        let dir_source = concat!(env!("CARGO_MANIFEST_DIR"), "/../io/src/fs.rs");
        let Ok(trait_src) = std::fs::read_to_string(dir_source) else {
            return;
        };
        let group_src =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/group.rs")).unwrap();
        let methods = |src: &str, opening: &str| {
            let mut names: Vec<String> = src
                .lines()
                .skip_while(|line| !line.starts_with(opening))
                .skip(1)
                .take_while(|line| *line != "}")
                .filter_map(|line| line.strip_prefix("    fn "))
                .filter_map(|rest| rest.split(['(', '<']).next())
                .map(str::to_string)
                .collect();
            names.sort();
            names
        };
        let declared = methods(&trait_src, "pub trait Dir:");
        assert!(
            declared.iter().any(|name| name == "begin_rename"),
            "Dir methods not found: {declared:?}"
        );
        for wrapper in ["impl Dir for CountedDir", "impl Dir for ListedDir"] {
            assert_eq!(
                methods(&group_src, wrapper),
                declared,
                "{wrapper} must forward every method declared on Dir"
            );
        }
    }

    #[test]
    fn group_inbox_atomic_flags_track_disk_and_answer_queues() {
        let inbox: GroupInbox<zr_testkit::ledger::Ledger> =
            GroupInbox::new(4, 1024, Arc::new(AtomicDiskStats::default()));
        let mut dones = VecDeque::new();
        inbox.take_disk(&mut dones);
        assert!(dones.is_empty());
        assert!(!inbox.has_any());

        inbox.push_disk((DiskDone::Done, Instant::now()));
        assert!(inbox.has_any());
        inbox.take_disk(&mut dones);
        assert_eq!(dones.len(), 1);
        dones.clear();
        assert!(!inbox.has_any());
        inbox.take_disk(&mut dones);
        assert!(dones.is_empty());

        inbox.push_disk((DiskDone::Failed, Instant::now()));
        inbox.clear_disk();
        assert!(!inbox.has_any());

        assert!(inbox.take_answer().is_none());
        inbox.ask(Lsn(3));
        inbox.answer(StandbyCopied {
            at: Lsn(3),
            outcome: StandbyCopyOutcome::None,
            disk_version: None,
        });
        assert!(inbox.has_any());
        let answer = inbox.take_answer().expect("answer present");
        assert_eq!(answer.at, Lsn(3));
        assert!(inbox.take_answer().is_none());
        assert!(!inbox.has_any());
    }

    #[test]
    fn disk_thread_gates_queued_release_behind_release_hold_and_exits_on_stop() {
        use crate::shared::ReleaseGate;
        use zr_store::batches::batch_file;

        let disk = SimDisk::new(77, SimClock::new(0));
        BatchStore::format(&*disk.dir("log"), disk.dir("meta"), 1, 0).unwrap();
        let (store, _, _) = BatchStore::boot(disk.dir("log"), disk.dir("meta")).unwrap();
        let gate = Arc::new(ReleaseGate::default());
        let workers_stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::channel(4);
        let part = Arc::new(PartShared::<zr_testkit::ledger::Ledger>::new(
            tx,
            Stall::new(),
        ));
        let inbox = Arc::new(GroupInbox::<zr_testkit::ledger::Ledger>::new(
            8,
            4096,
            Arc::new(AtomicDiskStats::default()),
        ));
        let queue = Arc::new(DiskQueue::new(8));

        let g2 = gate.clone();
        let ws2 = workers_stop.clone();
        let p2 = part.clone();
        let i2 = inbox.clone();
        let q2 = queue.clone();
        let handle = std::thread::spawn(move || {
            disk_loop(&g2, &ws2, &p2, &i2, ReplicaLogStore::batches(store), &q2);
        });

        let mut dones = VecDeque::new();
        let mut wait_done = |inbox: &GroupInbox<zr_testkit::ledger::Ledger>| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Some((done, _)) = dones.pop_front() {
                    return done;
                }
                inbox.take_disk(&mut dones);
                if let Some((done, _)) = dones.pop_front() {
                    return done;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            panic!("timed out waiting for disk completion");
        };

        let (f1, h1) = frame(1, 0);
        let (f2, h2) = frame(2, h1);
        let (f3, h3) = frame(3, h2);
        for (first, frame) in [(1, f1), (2, f2), (3, f3)] {
            assert!(queue.give(DiskOp::Append { first, frame }).is_some());
            assert_eq!(wait_done(&inbox), DiskDone::Done);
        }
        assert!(disk.dir("log").exists(&batch_file(1)).unwrap());

        // Acquire ReleaseHold and enqueue Release + Append. Both complete
        // immediately in FIFO order without parking the disk thread, while
        // batch 1 remains intact on disk until ReleaseHold drops.
        let hold = ReleaseGate::acquire(gate.clone());
        assert!(queue.give(DiskOp::Release { upto: 1 }).is_some());
        let (f4, _) = frame(4, h3);
        assert!(
            queue
                .give(DiskOp::Append {
                    first: 4,
                    frame: f4
                })
                .is_some()
        );
        assert_eq!(wait_done(&inbox), DiskDone::Done);
        assert_eq!(wait_done(&inbox), DiskDone::Done);
        assert!(
            disk.dir("log").exists(&batch_file(1)).unwrap(),
            "batch 1 must not be removed while ReleaseHold is active"
        );
        assert!(
            disk.dir("log").exists(&batch_file(4)).unwrap(),
            "append queued behind deferred release must complete while ReleaseHold is active"
        );

        // Dropping ReleaseHold lets the idle DISK_POLL flush unlink batch 1.
        drop(hold);
        let deadline = Instant::now() + Duration::from_secs(5);
        while disk.dir("log").exists(&batch_file(1)).unwrap() {
            assert!(
                Instant::now() < deadline,
                "batch 1 should be removed after ReleaseHold drops"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // Stopping the queue while a Release is deferred exits cleanly without
        // unlinking batch 2 or deadlocking.
        let hold2 = ReleaseGate::acquire(gate);
        assert!(queue.give(DiskOp::Release { upto: 2 }).is_some());
        assert_eq!(wait_done(&inbox), DiskDone::Done);
        queue.stop();
        handle.join().expect("disk_loop exits cleanly on stop");
        drop(hold2);
        assert!(
            disk.dir("log").exists(&batch_file(2)).unwrap(),
            "batch 2 must remain intact when stopped under ReleaseHold"
        );
    }

    #[test]
    fn disk_queue_spin_zero_parks_and_nonzero_bounds_wait_and_exits_on_stop() {
        // spin == 0 parks immediately and give() reports waking the thread.
        let zero = Arc::new(DiskQueue::new(4));
        let ws = Arc::new(AtomicBool::new(false));
        let z2 = zero.clone();
        let ws2 = ws.clone();
        let t = std::thread::spawn(move || z2.next(&ws2).is_some());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !lock(&zero.ops).waiting {
            assert!(Instant::now() < deadline, "disk queue did not park");
            std::thread::sleep(Duration::from_millis(1));
        }
        let (f1, _) = frame(1, 0);
        assert_eq!(
            zero.give(DiskOp::Append {
                first: 1,
                frame: f1
            }),
            Some(true)
        );
        assert!(t.join().unwrap());

        // Short non-zero spin eventually parks when idle.
        let bounded = Arc::new(DiskQueue::with_spin(4, Duration::from_millis(5)));
        let ws_b = Arc::new(AtomicBool::new(false));
        let b2 = bounded.clone();
        let wsb2 = ws_b.clone();
        let tb = std::thread::spawn(move || b2.next(&wsb2).is_none());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !lock(&bounded.ops).waiting {
            assert!(
                Instant::now() < deadline,
                "bounded spin did not transition to park"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        bounded.stop();
        assert!(tb.join().unwrap());

        // Long non-zero spin exits promptly on workers_stop and queue.stop().
        let long_a = Arc::new(DiskQueue::with_spin(4, Duration::from_secs(30)));
        let ws_a = Arc::new(AtomicBool::new(false));
        let la2 = long_a.clone();
        let wsa2 = ws_a.clone();
        let started = Instant::now();
        let ta = std::thread::spawn(move || la2.next(&wsa2).is_none());
        std::thread::sleep(Duration::from_millis(15));
        ws_a.store(true, Ordering::SeqCst);
        assert!(ta.join().unwrap());
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "workers_stop waited past spin"
        );

        let long_b = Arc::new(DiskQueue::with_spin(4, Duration::from_secs(30)));
        let ws_c = Arc::new(AtomicBool::new(false));
        let lb2 = long_b.clone();
        let wsc2 = ws_c.clone();
        let started_b = Instant::now();
        let tc = std::thread::spawn(move || lb2.next(&wsc2).is_none());
        std::thread::sleep(Duration::from_millis(15));
        long_b.stop();
        assert!(tc.join().unwrap());
        assert!(
            started_b.elapsed() < Duration::from_secs(10),
            "queue.stop waited past spin"
        );
    }

    #[test]
    fn batch_wake_notifies_parked_partition_once_for_multiple_queued_peer_messages() {
        let (tx, _rx) = mpsc::channel(4);
        let part = Arc::new(PartShared::<zr_testkit::ledger::Ledger>::new(
            tx,
            Stall::new(),
        ));
        let inbox = Arc::new(GroupInbox::<zr_testkit::ledger::Ledger>::new(
            16,
            64 * 1024,
            Arc::new(AtomicDiskStats::default()),
        ));
        let p2 = part.clone();
        let i2 = inbox.clone();
        let parking = Arc::new(AtomicBool::new(false));
        let pk2 = parking.clone();
        let consumer = std::thread::spawn(move || {
            let _ = p2.thread.set(std::thread::current());
            p2.sleeping.store(PARKED, Ordering::SeqCst);
            fence(Ordering::SeqCst);
            while !i2.has_any() {
                pk2.store(true, Ordering::Release);
                std::thread::park_timeout(Duration::from_secs(5));
            }
            p2.sleeping.store(AWAKE, Ordering::SeqCst);
            let mut got = VecDeque::new();
            let drain_by = Instant::now() + Duration::from_secs(5);
            while got.len() < 8 {
                let _ = i2.take_peers(&mut got);
                if got.len() < 8 {
                    assert!(
                        Instant::now() < drain_by,
                        "expected 8 peer messages, got {}",
                        got.len()
                    );
                    std::thread::yield_now();
                }
            }
            got.into_iter().map(|(_, m)| m.view).collect::<Vec<_>>()
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !parking.load(Ordering::Acquire)
            || part.sleeping.load(Ordering::Acquire) != PARKED
            || part.thread.get().is_none()
        {
            assert!(Instant::now() < deadline, "partition thread did not park");
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(1));
        for view in 0..8u64 {
            let msg = Message::new(7, 0, 1, view, zr_cluster::Body::StartViewChange);
            assert!(inbox.push_peer(Versions::RELEASED.highest(), msg, 32));
        }
        fence(Ordering::SeqCst);
        if part.wake_if_sleeping_noting(|| inbox.counts.found_asleep()) {
            inbox
                .counts
                .wakers
                .readers_woke
                .fetch_add(1, Ordering::Relaxed);
        }
        let views = consumer.join().unwrap();
        assert_eq!(views, (0..8u64).collect::<Vec<_>>());
        assert_eq!(inbox.counts.wakers.readers_woke.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn disk_thread_drains_queued_ops_on_give_up_and_reuses_thread_on_take() {
        use crate::shared::ReleaseGate;
        use zr_store::batches::batch_file;

        let disk1 = SimDisk::new(91, SimClock::new(0));
        disk1.set_faults(zr_io::Faults {
            latency: (0, 0),
            ..zr_io::Faults::default()
        });
        BatchStore::format(&*disk1.dir("log"), disk1.dir("meta"), 7, 0).unwrap();
        let (store1, _, _) = BatchStore::boot(disk1.dir("log"), disk1.dir("meta")).unwrap();

        let disk2 = SimDisk::new(92, SimClock::new(0));
        disk2.set_faults(zr_io::Faults {
            latency: (0, 0),
            ..zr_io::Faults::default()
        });
        BatchStore::format(&*disk2.dir("log"), disk2.dir("meta"), 7, 0).unwrap();
        let (store2, _, _) = BatchStore::boot(disk2.dir("log"), disk2.dir("meta")).unwrap();

        let disk3 = SimDisk::new(93, SimClock::new(0));
        disk3.set_faults(zr_io::Faults {
            latency: (0, 0),
            ..zr_io::Faults::default()
        });
        BatchStore::format(&*disk3.dir("log"), disk3.dir("meta"), 7, 0).unwrap();
        let (store3, _, _) = BatchStore::boot(disk3.dir("log"), disk3.dir("meta")).unwrap();

        let gate = Arc::new(ReleaseGate::default());
        let workers_stop = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::channel(4);
        let part = Arc::new(PartShared::<zr_testkit::ledger::Ledger>::new(
            tx,
            Stall::new(),
        ));
        let inbox = Arc::new(GroupInbox::<zr_testkit::ledger::Ledger>::new(
            8,
            4096,
            Arc::new(AtomicDiskStats::default()),
        ));
        let queue = Arc::new(DiskQueue::new(8));

        let g2 = gate.clone();
        let ws2 = workers_stop.clone();
        let p2 = part.clone();
        let i2 = inbox.clone();
        let q2 = queue.clone();
        let handle = std::thread::spawn(move || {
            disk_loop(&g2, &ws2, &p2, &i2, ReplicaLogStore::batches(store1), &q2);
        });

        let (f1, h1) = frame(1, 0);
        let (f2, h2) = frame(2, h1);
        let (f3, _h3) = frame(3, h2);
        assert!(
            queue
                .give(DiskOp::Append {
                    first: 1,
                    frame: f1
                })
                .is_some()
        );
        assert!(
            queue
                .give(DiskOp::Append {
                    first: 2,
                    frame: f2
                })
                .is_some()
        );
        assert!(
            queue
                .give(DiskOp::Append {
                    first: 3,
                    frame: f3
                })
                .is_some()
        );
        // `give_up` must finish all three queued appends before returning and dropping `store1`.
        queue.give_up();
        for first in 1..=3 {
            assert!(
                disk1.dir("log").exists(&batch_file(first)).unwrap(),
                "queued batch {first} was not drained on give_up"
            );
        }
        // Idempotent while empty, and rejects new ops until `take` installs a store.
        queue.give_up();
        let (extra, _) = frame(4, 0);
        assert!(
            queue
                .give(DiskOp::Append {
                    first: 4,
                    frame: extra
                })
                .is_none()
        );
        inbox.clear_disk();

        // Install `store2` onto the same disk thread; a second `take` while active is refused.
        queue.take(ReplicaLogStore::batches(store2)).unwrap();
        assert!(queue.take(ReplicaLogStore::batches(store3)).is_err());

        let (s2_f1, _) = frame(1, 0);
        assert!(
            queue
                .give(DiskOp::Append {
                    first: 1,
                    frame: s2_f1
                })
                .is_some()
        );
        let mut dones = VecDeque::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while dones.is_empty() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for store2 append"
            );
            inbox.take_disk(&mut dones);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(dones.pop_front().unwrap().0, DiskDone::Done);
        assert!(disk2.dir("log").exists(&batch_file(1)).unwrap());

        queue.stop();
        handle.join().unwrap();
    }

    /// Links that record what the placement gossip sends and how it asks for
    /// a peer's version.
    #[derive(Default)]
    struct CountingLinks {
        sent: Mutex<Vec<(u16, Bytes)>>,
        longest_versions: AtomicUsize,
        version_reads: AtomicUsize,
    }

    impl PeerLinks for CountingLinks {
        fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
            Ok(())
        }
        fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
            Ok(())
        }
        fn send(&self, to: u16, _version: u16, message: Bytes) -> bool {
            lock(&self.sent).push((to, message));
            true
        }
        fn versions(&self, into: &mut [u16]) {
            self.longest_versions
                .fetch_max(into.len(), Ordering::Relaxed);
            into.fill(Versions::RELEASED.highest());
        }
        fn version(&self, _node: u16) -> u16 {
            self.version_reads.fetch_add(1, Ordering::Relaxed);
            Versions::RELEASED.highest()
        }
        fn stop(&self) {}
    }

    #[test]
    fn gossip_keeps_only_named_nodes_and_pushes_to_link_peers_only() {
        const TAG_GOSSIP_PUSH: u8 = 20;
        // A link peer with a high node number.
        const FAR: u16 = 65_200;
        let mk = |node: u16, addr: &str| {
            ClusterMember::new(
                node,
                0,
                vec![MemberAddress::new(AddressUse::Peer, addr).unwrap()],
            )
            .unwrap()
        };
        let record = GroupRecord::formation(
            Members::from_vec(vec![
                mk(0, "127.0.0.1:7000"),
                mk(1, "127.0.0.1:7001"),
                mk(FAR, "127.0.0.1:7002"),
            ])
            .unwrap(),
        );
        let book = Arc::new(AddressBook::new(0, 1, Some("127.0.0.1:7000".to_string())));
        book.seed_from_record(0, &record);
        let published = Arc::new(PublishedNode::new(0, 9, 1, Vec::new()));
        let started: Nanos = 1_000_000_000;
        let gossip = GroupGossip::new(
            0,
            9,
            1,
            RoutingSeed::NONE,
            2,
            GossipConfig::default(),
            book,
            published,
            Arc::from([]),
            started,
        )
        .unwrap();
        gossip.seed_partition(0, &record, 1, Some(0));
        let links = CountingLinks::default();

        // Peer 1 pushes 65,000 entries for nodes that no partition and no
        // link names.
        let unknown: u32 = 65_000;
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&u32::MAX.to_le_bytes());
        zr_core::record::put_var(&mut payload, 0);
        zr_core::record::put_var(&mut payload, 0);
        zr_core::record::put_var(&mut payload, u64::from(unknown));
        for i in 0..unknown {
            let entry = NodeEntry::new(16 + i as u16, 1, 0, false, true, Vec::new()).unwrap();
            zr_core::record::put_var(&mut payload, entry.bytes().len() as u64);
            payload.extend_from_slice(entry.bytes());
        }
        assert!(payload.len() <= Body::GOSSIP_MAX_PAYLOAD_BYTES);
        let push = Message::new(
            9,
            0,
            1,
            0,
            Body::GossipPush {
                payload: Bytes::from(payload),
            },
        );
        gossip.handle_inbound(&push, started, &links);

        let mut problems = Vec::new();

        // The table keeps a node's entry only for this node, its link peers
        // and the members its partitions' entries name.
        let kept: Vec<u16> = gossip.snapshot().nodes.iter().map(|n| n.node).collect();
        if kept.iter().any(|node| ![0, 1, FAR].contains(node)) {
            problems.push(format!("the table keeps {} node entries", kept.len()));
        }

        // The next push of this node's own entry goes once to each link peer.
        lock(&links.sent).clear();
        links.longest_versions.store(0, Ordering::Relaxed);
        links.version_reads.store(0, Ordering::Relaxed);
        gossip.set_draining(true);
        gossip.maybe_tick_digest(
            started + 2 * crate::gossip::DEFAULT_TABLE_INTERVAL_NS,
            &links,
        );
        let sent = std::mem::take(&mut *lock(&links.sent));
        let mut pushes: BTreeMap<u16, usize> = BTreeMap::new();
        for (to, bytes) in &sent {
            if bytes.first() == Some(&TAG_GOSSIP_PUSH) {
                *pushes.entry(*to).or_insert(0) += 1;
            }
        }
        if pushes.keys().copied().collect::<Vec<_>>() != vec![1, FAR]
            || pushes.values().any(|&n| n != 1)
        {
            problems.push(format!(
                "the own entry was pushed {} times to {} targets",
                pushes.values().sum::<usize>(),
                pushes.len()
            ));
        }

        // Reading a target's version does not grow with its node number:
        // one lookup for each message, and no slice that reaches the node.
        let longest = links.longest_versions.load(Ordering::Relaxed);
        if longest > usize::from(MAX_REPLICAS) + 1 {
            problems.push(format!("a version was read from a slice of {longest}"));
        }
        let reads = links.version_reads.load(Ordering::Relaxed);
        if reads != sent.len() {
            problems.push(format!("{reads} version reads for {} messages", sent.len()));
        }

        // What was dropped is counted.
        let stats = gossip.stats();
        if stats.nodes_dropped_unknown != u64::from(unknown) {
            problems.push(format!(
                "{} entries counted as dropped",
                stats.nodes_dropped_unknown
            ));
        }

        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn a_restarted_node_publishes_its_entry_past_the_version_a_peer_holds() {
        let mk = |node: u16, addr: &str| {
            ClusterMember::new(
                node,
                0,
                vec![MemberAddress::new(AddressUse::Peer, addr).unwrap()],
            )
            .unwrap()
        };
        let record = GroupRecord::formation(
            Members::from_vec(vec![mk(0, "127.0.0.1:7000"), mk(1, "127.0.0.1:7001")]).unwrap(),
        );
        let book = Arc::new(AddressBook::new(0, 1, Some("127.0.0.1:7000".to_string())));
        book.seed_from_record(0, &record);
        let published = Arc::new(PublishedNode::new(0, 9, 1, Vec::new()));
        let started: Nanos = 1_000_000_000;
        let gossip = GroupGossip::new(
            0,
            9,
            1,
            RoutingSeed::NONE,
            2,
            GossipConfig::default(),
            book,
            published,
            Arc::from([]),
            started,
        )
        .unwrap();
        gossip.seed_partition(0, &record, 1, Some(0));
        let links = CountingLinks::default();

        // Peer 1 still holds this node's entry from before a restart, at
        // version 50 and marked draining; this node starts at version 1.
        let old = NodeEntry::new(0, 50, 0, true, false, Vec::new()).unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&u32::MAX.to_le_bytes());
        zr_core::record::put_var(&mut payload, 0);
        zr_core::record::put_var(&mut payload, 0);
        zr_core::record::put_var(&mut payload, 1);
        zr_core::record::put_var(&mut payload, old.bytes().len() as u64);
        payload.extend_from_slice(old.bytes());
        let diff = Message::new(
            9,
            0,
            1,
            0,
            Body::GossipDiff {
                payload: Bytes::from(payload),
            },
        );
        gossip.handle_inbound(&diff, started, &links);

        // The next entry this node publishes is above it, with this node's
        // own marks.
        gossip.maybe_tick_digest(
            started + 2 * crate::gossip::DEFAULT_TABLE_INTERVAL_NS,
            &links,
        );
        let snapshot = gossip.snapshot();
        let own = snapshot
            .nodes
            .iter()
            .find(|n| n.node == 0)
            .expect("this node's entry");
        assert!(own.version > 50, "published at version {}", own.version);
        assert!(!own.draining);
        assert_eq!(own.source, zr_core::placement::Source::Own);
    }

    /// A view of `entries` entries of a 16-byte key and a `value`-byte value
    /// each, made up as it is read, that counts the reads and the bytes read.
    struct CountedView {
        checkpoint: Lsn,
        entries: usize,
        value: Vec<u8>,
        scans: Arc<AtomicU64>,
        read_bytes: Arc<AtomicU64>,
    }

    impl ViewStore for CountedView {
        fn checkpoint(&self) -> Lsn {
            self.checkpoint
        }
        fn commit(&mut self, _batch: &ViewBatch, _checkpoint: Lsn) -> Result<(), StoreError> {
            Ok(())
        }
        fn get(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(None)
        }
        fn scan(
            &self,
            _prefix: &[u8],
            visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
        ) -> Result<(), StoreError> {
            self.scans.fetch_add(1, Ordering::Relaxed);
            for i in 0..self.entries {
                let key = format!("key-{i:012}");
                self.read_bytes
                    .fetch_add((8 + key.len() + self.value.len()) as u64, Ordering::Relaxed);
                if !visit(key.as_bytes(), &self.value) {
                    break;
                }
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct SentFrames {
        frames: Mutex<Vec<(u16, Bytes)>>,
    }

    impl PeerLinks for SentFrames {
        fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
            Ok(())
        }
        fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
            Ok(())
        }
        fn send(&self, to: u16, _version: u16, message: Bytes) -> bool {
            lock(&self.frames).push((to, message));
            true
        }
        fn peer(&self, _node: u16, _address: Option<&str>) {}
        fn stop(&self) {}
    }

    /// Node 0 holding partition 0 of cluster 7 as an active member.
    fn node_holding_partition_0() -> PublishedNode {
        let node = PublishedNode::new(0, 7, 1, Vec::new());
        let member = ClusterMember::new(
            0,
            0,
            vec![MemberAddress::new(AddressUse::Peer, "127.0.0.1:7000").unwrap()],
        )
        .unwrap();
        let record = GroupRecord {
            epoch: 1,
            q: 1,
            hash: 1,
            first_view: 1,
            members: Members::from_vec(vec![member]).unwrap(),
        };
        node.set_slot(
            0,
            PartitionSlotState::Active(Box::new(ActiveMembers {
                info: zr_cluster::MembersInfo {
                    record,
                    node: 0,
                    stint: 0,
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    survives: 0,
                    wait_reason: None,
                    pending: None,
                    open_entry: None,
                    settling: false,
                    durable_log_view: Some(1),
                },
                durable_epoch: Some(1),
                consensus_role: Role::Primary,
                view: 1,
                leader: Some(0),
                leader_admin: None,
                learner_move: None,
                commit: 10,
                readable: 10,
                held: 10,
                addresses: Vec::new(),
                views_live: true,
                skipped_views: Vec::new(),
                sinks_live: true,
            })),
        );
        node
    }

    /// Node 1 asks node 0 for view "v" of partition 0 at `min_checkpoint` or
    /// later; what node 0 reads of the view, how often, and what it answers.
    fn ask_for_view(view: CountedView, min_checkpoint: Lsn) -> (u64, u64, Vec<Bytes>) {
        let scans = view.scans.clone();
        let read_bytes = view.read_bytes.clone();
        let entry = ViewCellEntry::new(1);
        entry.set_cell(0, "v".to_string(), RebuildableViewCell::new(Box::new(view)));
        let cells = vec![entry];
        let links = SentFrames::default();
        let request = PeerViewExchange::encode_request(7, 0, 1, 5, min_checkpoint, "v").unwrap();
        PeerViewExchange::handle_request(
            &request,
            7,
            0,
            &cells,
            &node_holding_partition_0(),
            &links,
        );
        let frames = lock(&links.frames)
            .iter()
            .map(|(to, frame)| {
                assert_eq!(*to, 1);
                frame.clone()
            })
            .collect();
        (
            scans.load(Ordering::Relaxed),
            read_bytes.load(Ordering::Relaxed),
            frames,
        )
    }

    fn counted_view(checkpoint: u64, entries: usize, value: usize) -> CountedView {
        CountedView {
            checkpoint: Lsn(checkpoint),
            entries,
            value: vec![7u8; value],
            scans: Arc::new(AtomicU64::new(0)),
            read_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Whether `frames` is the one answer that the view is not available.
    fn refused(frames: &[Bytes]) -> bool {
        frames.len() == 1
            && frames[0][0] == VIEW_REP_TAG
            && frames[0][23] == VIEW_STATUS_UNAVAILABLE
    }

    #[test]
    fn a_view_responder_stops_reading_a_view_once_it_passes_the_transfer_cap() {
        // Entries of 8 + 16 + 65,512 bytes: 4,160 of them are 64 entries
        // past 256 MiB.
        let entry = 64 * 1024;
        let entries = VIEW_TRANSFER_MAX_BYTES / entry + 64;
        let (scans, read, frames) = ask_for_view(counted_view(10, entries, entry - 8 - 16), Lsn(1));
        assert_eq!(scans, 1);
        let last = frames.last().expect("expected terminal TOO_LARGE frame");
        assert_eq!(last[0], VIEW_REP_TAG);
        assert_eq!(last[23], VIEW_STATUS_TOO_LARGE);
        assert_eq!(
            u64::from_le_bytes(last[32..40].try_into().unwrap()),
            VIEW_TRANSFER_MAX_BYTES as u64
        );
        for streamed in &frames[..frames.len() - 1] {
            assert_eq!(streamed[23], VIEW_STATUS_OK);
            assert_eq!(
                u32::from_le_bytes(streamed[28..32].try_into().unwrap()),
                VIEW_STREAMING_PAGES
            );
        }
        assert!(
            read <= (VIEW_TRANSFER_MAX_BYTES + entry) as u64,
            "read {read} bytes of a view of {}",
            entries * entry
        );

        // A view under the cap is streamed page by page, with the exact total
        // only on the final page.
        let (scans, read, frames) = ask_for_view(counted_view(10, 100, 10_000), Lsn(1));
        assert_eq!(scans, 1);
        assert_eq!(read, 100 * (8 + 16 + 10_000));
        assert!(!refused(&frames));
        let mut count = 0u64;
        for (i, frame) in frames.iter().enumerate() {
            assert_eq!(frame[23], VIEW_STATUS_OK);
            assert_eq!(
                u32::from_le_bytes(frame[24..28].try_into().unwrap()),
                i as u32
            );
            let want_total = if i + 1 == frames.len() {
                frames.len() as u32
            } else {
                VIEW_STREAMING_PAGES
            };
            assert_eq!(
                u32::from_le_bytes(frame[28..32].try_into().unwrap()),
                want_total
            );
            assert_eq!(u64::from_le_bytes(frame[32..40].try_into().unwrap()), 10);
            count += u64::from(u32::from_le_bytes(frame[40..44].try_into().unwrap()));
            assert!(frame.len() - 44 <= VIEW_TRANSFER_PAGE_BYTES);
        }
        assert_eq!(count, 100);
        assert!(frames.len() > 1);
    }

    #[test]
    fn a_view_responder_refuses_a_checkpoint_it_has_not_reached_without_reading_the_view() {
        let (scans, read, frames) = ask_for_view(counted_view(10, 1_000, 100), Lsn(11));
        assert!(refused(&frames));
        assert_eq!((scans, read), (0, 0));
    }

    #[test]
    fn a_view_request_waits_in_the_queue_once_per_requester_and_only_while_it_is_waited_for() {
        let exchange = PeerViewExchange::new(true);
        let request = |from: u16, req_id: u64| {
            PeerViewExchange::encode_request(7, 0, from, req_id, Lsn(1), "v").unwrap()
        };
        let start = Instant::now();
        exchange.enqueue_request_at(request(1, 1), start).unwrap();
        exchange.enqueue_request_at(request(2, 2), start).unwrap();
        exchange
            .enqueue_request_at(request(1, 3), start + Duration::from_millis(500))
            .unwrap();
        let mut reqs = lock(&exchange.requests);
        assert_eq!(
            reqs.items.len(),
            2,
            "node 1's second request took its first's place"
        );
        let (came, frame) = PeerViewExchange::take_request(&mut reqs.items, start).unwrap();
        assert_eq!(
            (came, &frame[15..23]),
            (start + Duration::from_millis(500), &3u64.to_le_bytes()[..])
        );
        // Node 2's request waited past the time its requester waits: dropped.
        assert!(
            PeerViewExchange::take_request(&mut reqs.items, start + VIEW_TRANSFER_TIMEOUT)
                .is_none()
        );
        assert!(reqs.items.is_empty());
    }

    #[test]
    fn a_view_responder_aborts_immediately_when_stopped() {
        let view = counted_view(10, 100, 100);
        let scans = view.scans.clone();
        let entry = ViewCellEntry::new(1);
        entry.set_cell(0, "v".to_string(), RebuildableViewCell::new(Box::new(view)));
        let cells = vec![entry];
        let links = SentFrames::default();
        let request = PeerViewExchange::encode_request(7, 0, 1, 5, Lsn(1), "v").unwrap();
        let stop = AtomicBool::new(true);
        PeerViewExchange::handle_request_by(
            &request,
            7,
            0,
            &cells,
            &node_holding_partition_0(),
            &links,
            VIEW_TRANSFER_MAX_BYTES,
            &stop,
        );
        assert!(lock(&links.frames).is_empty());
        assert_eq!(scans.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_own_entry_offered_at_the_highest_version_leaves_this_node_versions_to_publish() {
        let mk = |node: u16, addr: &str| {
            ClusterMember::new(
                node,
                0,
                vec![MemberAddress::new(AddressUse::Peer, addr).unwrap()],
            )
            .unwrap()
        };
        let record = GroupRecord::formation(
            Members::from_vec(vec![mk(0, "127.0.0.1:7000"), mk(1, "127.0.0.1:7001")]).unwrap(),
        );
        let book = Arc::new(AddressBook::new(0, 1, Some("127.0.0.1:7000".to_string())));
        book.seed_from_record(0, &record);
        let published = Arc::new(PublishedNode::new(0, 9, 1, Vec::new()));
        let started: Nanos = 1_000_000_000;
        let gossip = GroupGossip::new(
            0,
            9,
            1,
            RoutingSeed::NONE,
            2,
            GossipConfig::default(),
            book,
            published,
            Arc::from([]),
            started,
        )
        .unwrap();
        gossip.seed_partition(0, &record, 1, Some(0));
        let links = CountingLinks::default();

        // Peer 1 offers this node's entry at the highest version there is.
        let forged = NodeEntry::new(0, u64::MAX, u64::MAX, true, false, Vec::new()).unwrap();
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&u32::MAX.to_le_bytes());
        zr_core::record::put_var(&mut payload, 0);
        zr_core::record::put_var(&mut payload, 0);
        zr_core::record::put_var(&mut payload, 1);
        zr_core::record::put_var(&mut payload, forged.bytes().len() as u64);
        payload.extend_from_slice(forged.bytes());
        let diff = Message::new(
            9,
            0,
            1,
            0,
            Body::GossipDiff {
                payload: Bytes::from(payload),
            },
        );
        gossip.handle_inbound(&diff, started, &links);

        // This node publishes past the version it held by a bounded step,
        // far below the highest, and stays there while its marks stay.
        let interval = crate::gossip::DEFAULT_TABLE_INTERVAL_NS;
        let own_version = |gossip: &GroupGossip| {
            let snapshot = gossip.snapshot();
            let own = snapshot
                .nodes
                .iter()
                .find(|n| n.node == 0)
                .expect("own entry");
            own.version
        };
        gossip.maybe_tick_digest(started + interval, &links);
        let first = own_version(&gossip);
        assert_eq!(first, 2 + (1u64 << 32), "published at version {first}");
        gossip.maybe_tick_digest(started + 2 * interval, &links);
        assert_eq!(own_version(&gossip), first);
    }

    #[derive(Default)]
    struct SpyLinks {
        calls: Mutex<Vec<(u16, Option<String>)>>,
    }

    impl PeerLinks for SpyLinks {
        fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
            Ok(())
        }
        fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
            Ok(())
        }
        fn send(&self, _to: u16, _version: u16, _message: Bytes) -> bool {
            true
        }
        fn peer(&self, node: u16, address: Option<&str>) {
            lock(&self.calls).push((node, address.map(str::to_string)));
        }
        fn stop(&self) {}
    }

    #[test]
    fn address_book_tracks_partitions_epochs_proposals_and_retirement() {
        let links = SpyLinks::default();
        let book = AddressBook::new(0, 2, Some("127.0.0.1:7000".to_string()));
        let mk = |node: u16, stint: u64, addr: &str| {
            ClusterMember::new(
                node,
                stint,
                vec![MemberAddress::new(AddressUse::Peer, addr).unwrap()],
            )
            .unwrap()
        };
        let rec0 = GroupRecord::formation(
            Members::from_vec(vec![
                mk(0, 0, "127.0.0.1:7000"),
                mk(1, 0, "127.0.0.1:7001"),
                mk(2, 0, "127.0.0.1:7002"),
            ])
            .unwrap(),
        );
        book.seed_from_record(0, &rec0);
        book.seed_from_record(1, &rec0);
        book.sync_links(&links);
        let first_calls = std::mem::take(&mut *lock(&links.calls));
        assert!(first_calls.contains(&(0, Some("127.0.0.1:7000".to_string()))));
        assert!(first_calls.contains(&(1, Some("127.0.0.1:7001".to_string()))));
        assert!(first_calls.contains(&(2, Some("127.0.0.1:7002".to_string()))));

        // Proposal adds learner 3 and moves peer 2 to a newer address at epoch 1.
        let proposed = Members::from_vec(vec![
            mk(0, 0, "127.0.0.1:7000"),
            mk(1, 0, "127.0.0.1:7001"),
            mk(2, 0, "127.0.0.1:7022"),
            mk(3, 9, "127.0.0.1:7003"),
        ])
        .unwrap();
        book.update_proposed(0, 0, Some(&proposed), &links);
        let prop_calls = std::mem::take(&mut *lock(&links.calls));
        assert!(prop_calls.contains(&(2, Some("127.0.0.1:7022".to_string()))));
        assert!(prop_calls.contains(&(3, Some("127.0.0.1:7003".to_string()))));

        // Clearing proposal drops learner 3 and reverts peer 2 back to epoch-0 address.
        book.update_proposed(0, 0, None, &links);
        let clear_calls = std::mem::take(&mut *lock(&links.calls));
        assert!(clear_calls.contains(&(3, None)));
        assert!(clear_calls.contains(&(2, Some("127.0.0.1:7002".to_string()))));

        // Retiring partition 0 keeps peers 1 and 2 because partition 1 still needs them.
        book.clear_partition(0, &links);
        assert!(lock(&links.calls).is_empty());

        // Retiring partition 1 drops peers 1 and 2, while preserving configured self address.
        book.clear_partition(1, &links);
        let retire_calls = std::mem::take(&mut *lock(&links.calls));
        assert!(retire_calls.contains(&(1, None)));
        assert!(retire_calls.contains(&(2, None)));
        assert!(!retire_calls.iter().any(|(n, _)| *n == 0));

        // Removing a peer via update_members keeps its link for FAREWELL_GRACE
        // so Body::Epoch notices flush, then clears it once expired.
        let t0 = Instant::now();
        book.update_members_at(0, &rec0, t0, &links);
        let _ = std::mem::take(&mut *lock(&links.calls));
        let rec1 = GroupRecord {
            epoch: 1,
            q: 1,
            hash: 1,
            first_view: 1,
            members: Members::from_vec(vec![
                mk(0, 0, "127.0.0.1:7000"),
                mk(1, 0, "127.0.0.1:7001"),
            ])
            .unwrap(),
        };
        book.update_members_at(0, &rec1, t0, &links);
        assert!(
            lock(&links.calls).is_empty(),
            "removed peer link must stay open during farewell grace"
        );
        book.sweep_farewells(t0 + FAREWELL_GRACE, &links);
        let swept = std::mem::take(&mut *lock(&links.calls));
        assert!(swept.contains(&(2, None)));
    }

    #[test]
    fn address_book_never_clears_unmanaged_fixed_formation_links() {
        let links = SpyLinks::default();
        let book = AddressBook::new(0, 1, None);
        let rec0 = GroupRecord::formation(Members::formation(3).unwrap());
        book.update_members(0, &rec0, &links);
        book.clear_partition(0, &links);
        assert!(lock(&links.calls).is_empty());
    }

    #[test]
    fn learner_move_roundtrips_detects_corruption_and_removes() {
        let disk = SimDisk::new(7, SimClock::new(0));
        let meta = disk.dir("meta");
        assert!(read_learner_move(&*meta).unwrap().is_none());

        let info = LearnerMoveInfo {
            move_for: LearnerMove {
                replace: Some((2, 42)),
            },
            joined_at_ms: 1_700_000_000_123,
        };
        write_learner_move(&*meta, 99, info).unwrap();
        assert_eq!(read_learner_move(&*meta).unwrap(), Some((99, info)));

        // Corrupt one byte and ensure checksum check fails closed.
        let mut raw = [0u8; LEARNER_MOVE_LEN];
        meta.open(LEARNER_MOVE_FILE)
            .unwrap()
            .read_at(0, &mut raw)
            .unwrap();
        raw[10] ^= 0x55;
        let mut f = meta.open(LEARNER_MOVE_FILE).unwrap();
        f.write_at(0, &raw).unwrap();
        f.sync().unwrap();
        drop(f);
        assert!(read_learner_move(&*meta).is_err());

        remove_learner_move(&*meta).unwrap();
        assert!(read_learner_move(&*meta).unwrap().is_none());
    }

    #[test]
    fn group_inbox_reset_newest_clears_pending_needs_snapshot_flag() {
        let inbox = GroupInbox::<zr_testkit::ledger::Ledger>::new(
            8,
            1024,
            Arc::new(AtomicDiskStats::default()),
        );
        inbox.reset_newest(Lsn::ZERO, true);
        assert_eq!(inbox.newest(), Lsn::ZERO);
        assert_eq!(inbox.take_snapshot_reset(), Some(Lsn::ZERO));
        // A subsequent reset with `need_peer_snapshot = false` must clear a
        // pending `needs_snapshot` flag before the partition consumes it.
        inbox.reset_newest(Lsn(12), false);
        assert_eq!(inbox.newest(), Lsn(12));
        assert_eq!(inbox.take_snapshot_reset(), Some(Lsn(12)));
        assert!(!inbox.take_needs_snapshot());
    }

    #[test]
    fn replay_low_water_hook_propagates_release_floor_and_resets_on_restart() {
        let inbox = GroupInbox::<zr_testkit::ledger::Ledger>::new(
            8,
            1024,
            Arc::new(AtomicDiskStats::default()),
        );
        assert_eq!(inbox.replay_low_water(), Lsn::ZERO);
        inbox.set_replay_low_water(Lsn(42));
        assert_eq!(inbox.replay_low_water(), Lsn(42));
        inbox.reset_for_restart();
        assert_eq!(inbox.replay_low_water(), Lsn::ZERO);

        // Single-node primary MemberDriver wires ReadPoint::release_wanted ->
        // Replica::set_local_replay_floor -> Replica::replay_low_water, capped
        // by durable snapshot, commit, and readable positions and clamped back
        // to log base whenever release is held or a snapshot reset/repair is needed.
        #[derive(Default)]
        struct CountingDisk {
            pending: usize,
        }
        impl MemberDiskSink for CountingDisk {
            fn give(&mut self, _op: DiskOp) -> Option<bool> {
                self.pending += 1;
                Some(false)
            }
        }
        #[derive(Default)]
        struct WatchSink {
            published: Vec<Lsn>,
        }
        impl MemberStepSink for WatchSink {
            fn on_replay_low_water(&mut self, lsn: Lsn) {
                self.published.push(lsn);
            }
        }
        struct EmptyLog;
        impl LogReader for EmptyLog {
            fn last(&self) -> Lsn {
                Lsn::ZERO
            }
            fn read(
                &mut self,
                from: Lsn,
                _max: usize,
                _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
            ) -> Result<Lsn, LogError> {
                Ok(from)
            }
            fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
                Ok(())
            }
        }

        let clock = SimClock::new(1_000);
        let cfg = ReplicaConfig::new(7, 0, 0, 1, 1);
        let mut out = Vec::new();
        let boot = Boot {
            superblock: Some(zr_wal::SuperblockState {
                cluster_id: 7,
                partition: 0,
                view: 0,
                voted_view: 0,
                commit_lsn: Lsn::ZERO,
                commit_chain_hash: 0,
                base: Lsn::ZERO,
                base_chain_hash: 0,
                recovering: false,
                exposed: false,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
                read_only_fence: Default::default(),
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let replica = Replica::new(cfg, boot, clock.now(), &mut out).unwrap();
        let point = ReadPoint::new();
        let mut bounded = Bounded::new(Box::new(EmptyLog), point.clone());
        let open: OpenReader = Arc::new(|| Ok(Box::new(EmptyLog)));
        let member =
            Member::<zr_testkit::ledger::Ledger, u64>::new(EngineConfig::default(), point, open);
        let mut driver =
            MemberDriver::new(replica, member, out, 10_000_000, clock.now(), Some(0), 64);
        let links = SpyLinks::default();
        let mut disk = CountingDisk::default();
        let mut sink = WatchSink::default();
        driver.start(&clock, &links, &mut disk, &mut sink);
        while disk.pending > 0 {
            disk.pending -= 1;
            driver.push_disk_done(DiskDone::Done);
            driver.step(&clock, &links, &mut disk, &mut sink);
        }
        assert_eq!(driver.replay_low_water(), Lsn::ZERO);

        // Commit and make readable 30 records on the single-node primary so
        // `commit()` and `readable()` reach Lsn(30).
        let mut records = Records::new();
        for _ in 0..30 {
            records.push(b"rec");
        }
        {
            let (rep, rep_out) = driver.replica_and_out_mut();
            rep.submit(&records, rep_out).unwrap();
        }
        driver.after(&clock, &links, &mut disk, &mut sink);
        while disk.pending > 0 {
            disk.pending -= 1;
            driver.push_disk_done(DiskDone::Done);
            driver.step(&clock, &links, &mut disk, &mut sink);
        }
        assert_eq!(driver.replica().commit(), Lsn(30));
        assert_eq!(driver.replica().readable(), Lsn(30));

        // Normal release floor propagates when snapshot, commit, and readable cover it.
        bounded.release_before(Lsn(25)).unwrap();
        driver.keep(
            &clock,
            Lsn(24),
            None,
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn(25));
        assert_eq!(driver.replay_low_water(), Lsn(25));
        assert_eq!(sink.published.last().copied(), Some(Lsn(25)));

        // Floor never exceeds `newest.next()` even if `release_wanted()` is higher.
        bounded.release_before(Lsn(30)).unwrap();
        driver.keep(
            &clock,
            Lsn(24),
            None,
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn(25));
        assert_eq!(driver.replay_low_water(), Lsn(25));
        assert_eq!(driver.replica().base(), Lsn::ZERO);

        // Snapshot reset clamps `local_replay_floor` back to log base.
        driver.keep(
            &clock,
            Lsn(24),
            Some(Lsn::ZERO),
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn::ZERO);
        assert_eq!(driver.replay_low_water(), Lsn::ZERO);

        // Restoring normal release advances again, then `needs_snapshot` clamps back.
        driver.keep(
            &clock,
            Lsn(24),
            None,
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn(25));
        driver.keep(
            &clock,
            Lsn(24),
            None,
            true,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn::ZERO);
        assert_eq!(driver.replay_low_water(), Lsn::ZERO);

        // `newest == Lsn::ZERO` clamps back to log base.
        driver.keep(
            &clock,
            Lsn(24),
            None,
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn(25));
        driver.keep(
            &clock,
            Lsn::ZERO,
            None,
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn::ZERO);
        assert_eq!(driver.replay_low_water(), Lsn::ZERO);

        // While release is held, local replay floor stays clamped to log base.
        driver.keep(
            &clock,
            Lsn(24),
            None,
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn(25));
        driver.keep(
            &clock,
            Lsn(24),
            None,
            false,
            false,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn::ZERO);
        assert_eq!(driver.replay_low_water(), Lsn::ZERO);

        // Floor never exceeds `commit.next()` / `readable.next()`, and once
        // the batch releases (`base == Lsn(30)`), `reset_to` sets
        // `replica.needs_snapshot()` and keeps the floor clamped at `base.next()`.
        bounded.release_before(Lsn(40)).unwrap();
        driver.keep(
            &clock,
            Lsn(40),
            None,
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert_eq!(driver.replica().local_replay_floor(), Lsn(31));
        assert_eq!(driver.replay_low_water(), Lsn(31));
        assert_eq!(driver.replica().base(), Lsn(30));

        driver.keep(
            &clock,
            Lsn::ZERO,
            Some(Lsn::ZERO),
            false,
            true,
            &links,
            &mut disk,
            &mut sink,
        );
        assert!(driver.replica().needs_snapshot());
        assert_eq!(driver.replica().local_replay_floor(), Lsn(31));
        assert_eq!(driver.replay_low_water(), Lsn(31));
    }

    /// A group of three on segments of 16 units, as node 0, placed by `seed`.
    fn on_segments(seed: RoutingSeed) -> GroupConfig {
        GroupConfig::new(9, 0, 3, seed)
            .with_segments()
            .with_segment_bytes(16 * 4096)
    }

    /// A disk whose calls take no time on its clock, so that a store's
    /// waits for its writes return.
    fn quick_disk(seed: u64) -> SimDisk {
        let disk = SimDisk::new(seed, SimClock::new(0));
        disk.set_faults(zr_io::Faults {
            latency: (0, 0),
            flush_latency: (0, 0),
            ..zr_io::Faults::default()
        });
        disk
    }

    /// The directories of a replica named `name` on `disk`, without
    /// snapshots.
    fn replica_dirs(disk: &SimDisk, name: &str) -> crate::storage::ReplicaDirs {
        crate::storage::ReplicaDirs {
            log: disk.dir(&format!("{name}/log")),
            meta: disk.dir(&format!("{name}/meta")),
            snapshots: None,
            keep_snapshots: 0,
        }
    }

    /// Boots partition 0's store in `dirs` as a start of the runtime does,
    /// formatting it when `format` and it is not formatted.
    fn boot_active(
        group: &GroupConfig,
        dirs: &crate::storage::ReplicaDirs,
        format: bool,
        tally: &Arc<AtomicDiskStats>,
    ) -> ActiveBoot {
        match boot_partition_store_counted(0, group, dirs, 0, format, false, tally).unwrap() {
            BootedStore::Active(active) => *active,
            BootedStore::Retired { .. } => panic!("the replica is retired"),
        }
    }

    /// Appends batches `from..=to` of one record each, the first after the
    /// batch whose chain hash is `parent`, and returns the last one's.
    fn append_through(
        store: &mut ReplicaLogStore,
        tally: &AtomicDiskStats,
        from: u64,
        to: u64,
        mut parent: u64,
    ) -> u64 {
        for first in from..=to {
            let (bytes, hash) = frame(first, parent);
            let op = DiskOp::Append {
                first,
                frame: bytes,
            };
            assert_eq!(run_op(store, tally, op), DiskDone::Done, "append {first}");
            parent = hash;
        }
        parent
    }

    /// The secret in the header of the lowest segment of `log` whose header
    /// can be read.
    fn header_secret(log: &dyn Dir) -> Option<LogSecret> {
        let mut seqs: Vec<(u64, String)> = log
            .list()
            .unwrap()
            .into_iter()
            .filter_map(|name| segment_of(&name).map(|seq| (seq, name)))
            .collect();
        seqs.sort_unstable();
        seqs.into_iter().find_map(|(_, name)| {
            let head = read_segment_head(&*log.open(&name).unwrap()).unwrap()?;
            ReplicaSegment::inspect(&head).map(|(_, _, secret)| secret)
        })
    }

    /// Flips a byte of the header of every segment in `log`, so that none
    /// can be read.
    fn lose_segment_headers(log: &dyn Dir) {
        for name in log.list().unwrap() {
            if segment_of(&name).is_none() {
                continue;
            }
            let mut file = log.open(&name).unwrap();
            let mut byte = [0u8; 1];
            file.read_at(20, &mut byte).unwrap();
            file.write_at(20, &[byte[0] ^ 0xff]).unwrap();
            file.sync().unwrap();
        }
        assert!(header_secret(log).is_none());
    }

    /// The first position of each batch a start found whole.
    fn whole(boot: &Boot) -> Vec<u64> {
        boot.batches
            .iter()
            .filter(|found| found.intact && found.header.is_some())
            .map(|found| found.first)
            .collect()
    }

    #[test]
    fn a_new_log_in_segments_is_sealed_under_a_secret_drawn_at_random() {
        let seed = RoutingSeed::from_bytes([7; 16]);
        let group = on_segments(seed);
        let derived = legacy_segment_secret(9, 0, seed);
        let disk = quick_disk(41);
        let mut secrets = Vec::new();
        for name in ["a", "b"] {
            let dirs = replica_dirs(&disk, name);
            let tally = Arc::new(AtomicDiskStats::default());
            let mut active = boot_active(&group, &dirs, true, &tally);
            append_through(&mut active.store, &tally, 1, 2, 0);
            let secret = header_secret(&*dirs.log).expect("the first segment's header");
            secrets.push((secret, dirs));
        }
        // The same cluster, partition and routing seed, and neither secret
        // is the one they derive, nor the other's.
        assert!(
            secrets.iter().all(|(s, _)| *s != derived),
            "a derived secret"
        );
        assert!(secrets[0].0 != secrets[1].0, "the same secret twice");
        // Each is recorded in its superblock.
        for (secret, dirs) in &secrets {
            assert!(read_superblock_segment_secret(&*dirs.meta).unwrap() == Some(*secret));
        }

        // A secret set in the configuration is taken in place of a draw,
        // and recorded the same way.
        let dirs = replica_dirs(&disk, "c");
        let tally = Arc::new(AtomicDiskStats::default());
        let set = on_segments(seed).with_segment_secret(0x0123_4567_89ab_cdef);
        let mut active = boot_active(&set, &dirs, true, &tally);
        append_through(&mut active.store, &tally, 1, 1, 0);
        let given = LogSecret::new(0x0123_4567_89ab_cdef);
        assert!(header_secret(&*dirs.log) == Some(given));
        assert!(read_superblock_segment_secret(&*dirs.meta).unwrap() == Some(given));
    }

    #[test]
    fn a_new_log_in_segments_whose_headers_are_lost_opens_under_the_secret_its_superblock_records()
    {
        let group = on_segments(RoutingSeed::from_bytes([3; 16]));
        let disk = quick_disk(42);
        let dirs = replica_dirs(&disk, "a");
        let tally = Arc::new(AtomicDiskStats::default());
        let mut active = boot_active(&group, &dirs, true, &tally);
        append_through(&mut active.store, &tally, 1, 3, 0);
        let secret = header_secret(&*dirs.log).unwrap();
        drop(active);

        lose_segment_headers(&*dirs.log);
        // A start, its configuration unchanged, reads the secret back from
        // the superblock and finds every batch.
        let active = boot_active(&group, &dirs, false, &tally);
        assert_eq!(whole(&active.boot), [1, 2, 3]);
        drop(active);
        assert!(header_secret(&*dirs.log) == Some(secret));
    }

    /// Starts the replica in `dirs` without a format, as one rebuilt from its
    /// peers, on a superblock a start does not trust; appends batches 1 to 3;
    /// loses every segment header; and checks that each start after opens
    /// the log under the secret it was sealed with and finds every batch.
    fn a_new_log_opens_under_its_secret_where_no_superblock_is_trusted(
        name: &str,
        dirs: &crate::storage::ReplicaDirs,
    ) {
        let seed = RoutingSeed::from_bytes([4; 16]);
        let group = on_segments(seed);
        let derived = legacy_segment_secret(9, 0, seed);
        let tally = Arc::new(AtomicDiskStats::default());
        let mut active = boot_active(&group, dirs, false, &tally);
        assert!(active.boot.superblock.is_none(), "{name}: trusted");
        append_through(&mut active.store, &tally, 1, 3, 0);
        drop(active);
        let secret = header_secret(&*dirs.log).unwrap();
        assert!(secret != derived, "{name}: the derived secret");
        assert!(
            read_superblock_segment_secret(&*dirs.meta).unwrap() == Some(secret),
            "{name}: not recorded"
        );

        // With every header lost, a start opens the log in segments under
        // the secret recorded, not under the one derived for a log 0.3.1
        // wrote, and finds every batch, as often as it starts.
        lose_segment_headers(&*dirs.log);
        for _ in 0..2 {
            assert!(
                group.segment_secret_at_start(0, dirs).unwrap() == secret,
                "{name}: not the log's secret"
            );
            let active = boot_active(&group, dirs, false, &tally);
            assert!(active.boot.superblock.is_none(), "{name}: trusted");
            assert_eq!(whole(&active.boot), [1, 2, 3], "{name}");
        }
    }

    #[test]
    fn a_new_log_on_a_replica_started_without_a_format_records_its_secret() {
        let disk = quick_disk(44);
        let dirs = replica_dirs(&disk, "unformatted");
        a_new_log_opens_under_its_secret_where_no_superblock_is_trusted("unformatted", &dirs);
    }

    #[test]
    fn a_new_log_on_a_replica_whose_superblock_was_made_again_records_its_secret() {
        let disk = quick_disk(46);
        let dirs = replica_dirs(&disk, "remade");
        // Formatted, then both copies of its superblock damaged, with nothing
        // in its log: a start makes the superblock again.
        SegmentStore::format(&*dirs.log, dirs.meta.clone(), 9, 0).unwrap();
        for file in [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME] {
            let mut file = dirs.meta.open(file).unwrap();
            file.write_at(100, &[0xff; 8]).unwrap();
            file.sync().unwrap();
        }
        a_new_log_opens_under_its_secret_where_no_superblock_is_trusted("remade", &dirs);
    }

    /// Damages both copies of the superblock in `meta`.
    fn damage_superblock(meta: &dyn Dir) {
        for file in [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME] {
            let mut file = meta.open(file).unwrap();
            file.write_at(100, &[0xff; 8]).unwrap();
            file.sync().unwrap();
        }
    }

    #[test]
    fn a_log_in_segments_whose_superblock_is_made_again_records_its_secret_again() {
        let group = on_segments(RoutingSeed::from_bytes([6; 16]));
        let disk = quick_disk(47);
        let dirs = replica_dirs(&disk, "a");
        let tally = Arc::new(AtomicDiskStats::default());
        let mut active = boot_active(&group, &dirs, true, &tally);
        append_through(&mut active.store, &tally, 1, 3, 0);
        drop(active);
        let secret = header_secret(&*dirs.log).unwrap();

        // Both copies lost: a start makes the superblock again, and takes the
        // secret from the segment headers.
        damage_superblock(&*dirs.meta);
        let active = boot_active(&group, &dirs, false, &tally);
        assert!(active.boot.superblock.is_none(), "trusted");
        assert_eq!(whole(&active.boot), [1, 2, 3]);
        drop(active);
        assert!(
            read_superblock_segment_secret(&*dirs.meta).unwrap() == Some(secret),
            "not recorded again"
        );

        // A start before the superblock is next written opens the log in
        // segments, and with every header lost too, under the secret.
        let active = boot_active(&group, &dirs, false, &tally);
        assert_eq!(whole(&active.boot), [1, 2, 3], "started again");
        drop(active);
        lose_segment_headers(&*dirs.log);
        let active = boot_active(&group, &dirs, false, &tally);
        assert_eq!(whole(&active.boot), [1, 2, 3], "headers lost");
    }

    #[test]
    fn a_superblock_made_again_does_not_decide_the_store_of_a_log() {
        let group = on_segments(RoutingSeed::from_bytes([8; 16]));
        let disk = quick_disk(48);
        let dirs = replica_dirs(&disk, "a");
        let tally = Arc::new(AtomicDiskStats::default());
        let mut active = boot_active(&group, &dirs, true, &tally);
        append_through(&mut active.store, &tally, 1, 1, 0);
        drop(active);
        // Made again as the store makes it, before its next write: at
        // generation 0, naming batch files.
        damage_superblock(&*dirs.meta);
        drop(Superblock::remake(dirs.meta.clone()).unwrap());
        let report = verify_superblock(&*dirs.meta).unwrap();
        assert!(matches!(
            report.active,
            Some((_, 0, _, StoreKind::BatchFiles))
        ));
        // The log's files say which store it is.
        assert!(detect_store_kind(&dirs, false).unwrap());
        assert!(detect_store_kind(&dirs, true).unwrap());
    }

    #[test]
    fn a_log_in_segments_written_by_0_3_1_opens_under_the_secret_it_was_written_with() {
        let seed = RoutingSeed::from_bytes([5; 16]);
        let group = on_segments(seed);
        let derived = legacy_segment_secret(9, 0, seed);
        let disk = quick_disk(43);
        let tally = Arc::new(AtomicDiskStats::default());
        // Written as 0.3.1 wrote it: formatted, its first segment sealed
        // under the secret derived from the cluster, the partition and the
        // routing seed, and no secret recorded in the superblock.
        let written_by_0_3_1 = |name: &str| {
            let dirs = replica_dirs(&disk, name);
            SegmentStore::format(&*dirs.log, dirs.meta.clone(), 9, 0).unwrap();
            let shape = group.segment_shape(0, &*dirs.log, derived).unwrap();
            let (store, _, _) = SegmentStore::boot_with_config(
                dirs.log.clone(),
                dirs.meta.clone(),
                shape,
                group.segment_config(),
            )
            .unwrap();
            let mut store = ReplicaLogStore::Segments {
                store: Box::new(store),
                group_appends: true,
            };
            let parent = append_through(&mut store, &tally, 1, 2, 0);
            drop(store);
            assert!(
                read_superblock_segment_secret(&*dirs.meta)
                    .unwrap()
                    .is_none()
            );
            (dirs, parent)
        };

        // A start of this build finds its batches and appends after them
        // under the same secret, which it records from the headers
        // (D629).
        let (dirs, parent) = written_by_0_3_1("a");
        let mut active = boot_active(&group, &dirs, false, &tally);
        assert_eq!(whole(&active.boot), [1, 2]);
        append_through(&mut active.store, &tally, 3, 3, parent);
        drop(active);
        assert!(header_secret(&*dirs.log) == Some(derived));
        assert!(read_superblock_segment_secret(&*dirs.meta).unwrap() == Some(derived));
        lose_segment_headers(&*dirs.log);
        let active = boot_active(&group, &dirs, false, &tally);
        assert_eq!(whole(&active.boot), [1, 2, 3]);

        // With no header left to read and no secret recorded, as when the
        // headers were lost before a start of this build, a start opens it
        // under the secret 0.3.1 derived.
        let (dirs, _) = written_by_0_3_1("b");
        lose_segment_headers(&*dirs.log);
        let active = boot_active(&group, &dirs, false, &tally);
        assert_eq!(whole(&active.boot), [1, 2]);
    }

    #[test]
    fn driver_state_after_caches_peer_versions_per_round_for_low_and_high_node_ids() {
        #[derive(Default)]
        struct NoopDisk;
        impl MemberDiskSink for NoopDisk {
            fn give(&mut self, _op: DiskOp) -> Option<bool> {
                Some(false)
            }
        }
        #[derive(Default)]
        struct NoopSink;
        impl MemberStepSink for NoopSink {}
        struct EmptyLog;
        impl LogReader for EmptyLog {
            fn last(&self) -> Lsn {
                Lsn::ZERO
            }
            fn read(
                &mut self,
                from: Lsn,
                _max: usize,
                _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
            ) -> Result<Lsn, LogError> {
                Ok(from)
            }
            fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
                Ok(())
            }
        }

        let run_case = |nodes: [u16; 3]| -> (usize, usize, usize, Vec<(u16, Bytes)>) {
            let me = nodes[0];
            let p1 = nodes[1];
            let p2 = nodes[2];
            let members = Members::from_vec(
                nodes
                    .iter()
                    .map(|&n| ClusterMember::new(n, 0, Vec::new()).unwrap())
                    .collect(),
            )
            .unwrap();
            let area = GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: me,
                stint: 0,
                record: GroupRecord::formation(members),
            };
            let mut area_bytes = Vec::new();
            area.encode(&mut area_bytes);
            let cfg = ReplicaConfig::new(7, 0, me, 3, 1);
            let boot = Boot {
                superblock: Some(zr_wal::SuperblockState {
                    cluster_id: 7,
                    partition: 0,
                    view: 0,
                    voted_view: 0,
                    commit_lsn: Lsn::ZERO,
                    commit_chain_hash: 0,
                    base: Lsn::ZERO,
                    base_chain_hash: 0,
                    recovering: false,
                    exposed: false,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                    read_only_fence: Default::default(),
                }),
                area: Some(Arc::from(area_bytes)),
                batches: Vec::new(),
                repairs: true,
            };
            let mut out = Vec::new();
            let mut replica = Replica::new(cfg, boot, 1_000, &mut out).unwrap();
            out.clear();
            let open: OpenReader = Arc::new(|| Ok(Box::new(EmptyLog)));
            let mut member = Member::<zr_testkit::ledger::Ledger, u64>::new(
                EngineConfig::default(),
                ReadPoint::new(),
                open,
            );
            let mut state = DriverState::new(Some(0), 0, Vec::new(), Vec::new(), Vec::new());
            let links = CountingLinks::default();
            let mut disk = NoopDisk;
            let mut sink = NoopSink;

            // Emit two messages per peer in one round; each unique recipient must
            // trigger at most one `PeerLinks::version` lookup and zero `versions` calls.
            for &to in &[p1, p2, p1, p2] {
                out.push(Output::Send {
                    to,
                    message: Message::new(7, 0, me, 0, Body::StartViewChange),
                });
            }
            state.after(
                &mut replica,
                &mut member,
                &mut out,
                1_000,
                &links,
                &mut disk,
                &mut sink,
            );
            let after_reads = links.version_reads.load(Ordering::Relaxed);
            assert_eq!(after_reads, 2);

            // Second round caches per-round versions again while `record_peer_version`
            // keeps deduplicating unchanged member versions for arbitrary node IDs.
            assert_eq!(
                state.last_peer_versions[..2],
                [
                    (p1, Versions::RELEASED.highest()),
                    (p2, Versions::RELEASED.highest()),
                ]
            );
            state.sync_peer_versions(&mut replica, &links);
            let sync_reads = links.version_reads.load(Ordering::Relaxed);
            let longest = links.longest_versions.load(Ordering::Relaxed);
            let sent = lock(&links.sent).clone();
            (after_reads, sync_reads, longest, sent)
        };

        let (low_after, low_sync, low_longest, low_sent) = run_case([0, 1, 2]);
        let (high_after, high_sync, high_longest, high_sent) = run_case([1_000, 2_000, 3_000]);
        assert_eq!(low_after, high_after);
        assert_eq!(low_sync, high_sync);
        assert_eq!(low_longest, 0);
        assert_eq!(high_longest, 0);
        assert_eq!(low_sent.len(), 4);
        assert_eq!(high_sent.len(), 4);
    }
}
