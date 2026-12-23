//! The runtime: one thread per partition, and everything around them.
//!
//! A [`Runtime`] opens the partitions of an application, gives each its own
//! thread and its own log, and runs the followers that take snapshots, feed
//! views and deliver to sinks. It is what an embedding program starts, and
//! what the server is built on.
//!
//! ```
//! # use zr_testkit::ledger::{Command, Ledger, Query};
//! use zero_rs_runtime::{Outcome, Runtime};
//!
//! let runtime = Runtime::builder(Ledger::default()).memory().start().unwrap();
//! let handle = runtime.handle();
//!
//! let outcome = handle.command("alice", Command::Deposit(5)).wait();
//! assert!(matches!(outcome, Outcome::Accepted { .. }));
//!
//! let outcome = handle.query("alice", Query::Balance).wait();
//! assert!(matches!(outcome, Outcome::Answer { .. }));
//! runtime.shutdown();
//! ```
//!
//! # Threads
//!
//! * One thread per partition. It owns the partition's engine and is the
//!   only writer of its log. It never blocks: requests reach it through a
//!   bounded queue, and when the queue is full the sender is refused.
//! * Follower threads. They read the log behind the partitions and do the
//!   work that may take time: snapshots, views, sinks, and the history and
//!   floor checks of a subscriber that resumes from a mark or position
//!   ([`Handle::subscribe_after`]).
//! * Blob workers, when a blob store is configured: four by default, so
//!   that a large blob being stored does not hold up the others.
//!
//! Callers are either threads of the embedding program, which use a
//! [`Handle`], or threads that own connections, which use an [`EdgePort`].
//!
//! # What a caller can rely on
//!
//! * Every request gets exactly one answer, whatever happens: an outcome
//!   from the engine, or a refusal that says why not.
//! * An answer to a command is given only after its facts are durable.
//! * A partition whose log fails stops and stays stopped. Its requests are
//!   refused from then on, and [`Runtime::health`] says so.
//! * Nothing queues without bound. A slow subscriber is cut off and told so
//!   rather than held for.
//! * A subscriber that resumes after a mark or position gets everything
//!   published for its key since, including the remaining facts of a record
//!   cut in two, then the live items, with no gap and nothing twice; or, if
//!   the log no longer holds what it missed or the mark's run no longer
//!   holds, it is told it lagged.
//! * A partition's counters are read without asking it
//!   ([`Handle::stats_snapshot`]), so a full queue, a full engine or a
//!   stopped partition does not keep anyone from reading them.
//!
//! # A replication group
//!
//! A runtime started with [`Builder::group`] is one node of a replication
//! group of three or five nodes. Every partition then has a replica on
//! each node, and the replicas of a partition agree on its log: the one
//! that is the partition's primary decides its commands, and answers a
//! command only once a majority of the group holds it durably. So the
//! group keeps every command it acknowledged while a majority of its
//! nodes are up, whichever nodes those are. A node whose replica is not
//! the primary refuses requests with
//! [`RefusalCode::NotLeader`](zr_core::RefusalCode::NotLeader), naming the
//! node that is when it knows it; `zero-rs-client`'s `GroupClient` follows
//! that in one hop. A primary answers a query once a round of heartbeats
//! shows it is still the primary, or, with the replicas' `query_mode` set
//! to [`QueryMode::Lease`] through [`GroupConfig::tune`], at once while its
//! backups' leases last, which is safe only while the nodes' clocks keep
//! within the drift that allows for. Snapshots, views and sinks follow only
//! what the group committed, on every node.
//!
//! To start a group of three, start a runtime on each of three machines,
//! each with its own number, from 0, and the same list of the addresses
//! at which the nodes listen for each other. A group across hosts talks
//! over `zero-rs-server`'s `TlsLinks`, which come after this example. The
//! example gives the nodes this crate's plain [`TcpLinks`], the choice for
//! a network the group trusts, as every other step is the same with
//! either:
//!
//! ```no_run
//! # use zr_testkit::ledger::Ledger;
//! use std::sync::Arc;
//! use zero_rs_runtime::{GroupConfig, LinkConfig, Runtime, TcpLinks};
//! # fn seed_from_configuration() -> zr_core::RoutingSeed { zr_core::RoutingSeed::NONE }
//!
//! // Plain links: the three machines are on a private network that the
//! // group trusts and nothing else reaches.
//! let peers = vec![
//!     "10.0.0.1:7071".parse()?,
//!     "10.0.0.2:7071".parse()?,
//!     "10.0.0.3:7071".parse()?,
//! ];
//! let me = 0; // 1 and 2 on the other machines.
//! // The hello each connection opens with says the group's identity, which
//! // the runtime gives the links as it starts.
//! let links = TcpLinks::bind(me, peers, LinkConfig::default())?;
//! // The group's routing seed: drawn once for the group, with
//! // `draw_routing_seed()`, and kept with every node's configuration.
//! let seed = seed_from_configuration();
//! let mut group = GroupConfig::new(7, me, 3, seed);
//! // On the first start of a new group only, and then on every node.
//! group.new_group = true;
//! let runtime = Runtime::builder(Ledger::default())
//!     .partitions(4)
//!     .dir("/var/lib/ledger")
//!     .group(group, Arc::new(links))
//!     .start()?;
//! # runtime.shutdown();
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Every node must have the same number of partitions, the same group
//! identity, 7 here (links whose settings name another are refused at
//! start), and the same routing seed: a node whose storage keeps another
//! seed is refused at start. A node restarted later is started the same way
//! but without `new_group`, and catches up from the others. A node whose
//! disk was lost is too: it learns the group's state from the others, and
//! must never start a group afresh (D354). A group of one, for trying
//! things out, is started with a list of one address and
//! `GroupConfig::new(7, 0, 1, seed)`.
//!
//! A group across hosts runs over `zero-rs-server`'s `TlsLinks`: the same
//! links, each connection over TLS that proves both ends (D392). Every
//! node then holds a certificate and key from the group's own certificate
//! authority, and trusts that authority alone. The certificate names the
//! node's replica, one name in a list of the replicas' names that every
//! node is given, so a peer can only speak as the replica its certificate
//! names (D393, D394). Only the links change:
//!
//! ```text
//! let names = ["node-0.ledger.internal", "node-1.ledger.internal", "node-2.ledger.internal"];
//! let tls = PeerTls::from_pem_files(me, &names, "ca.pem", "node.pem", "node-key.pem")?;
//! let links = TlsLinks::bind(peers, tls, cfg)?;
//! ```
//!
//! [`TcpLinks`] as made in the example are plain TCP, neither encrypted
//! nor authenticated: whoever can reach a node's peer address can speak as
//! any replica, and whoever is on the path can read and change what the
//! replicas say (D351). They are the choice for a network the group
//! trusts, such as one host or a private network that nothing else
//! reaches.
//!
//! `zero-rs-server` documents its `TlsLinks`. Another transport can be
//! given as [`PeerLinks`], or as a [`LinkSecurity`] that sets up the
//! connections of [`TcpLinks`]. When a blob store is attached to a group
//! replica, bodies are replicated to a quorum over the peer links unless the
//! store is shared by the group.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod admin;
pub mod archive;
mod blob;
#[cfg(feature = "latency-breakdown")]
mod breakdown;
mod catchup;
mod config;
mod delta_sync;
pub mod dir_tools;
pub mod drr;
mod edge;
mod erasure;
mod error;
pub mod events;
pub mod fleet;
mod follow;
pub mod gossip;
mod group;
mod held;
pub mod ingress;
mod links;
mod load;
pub mod ns_migration;
pub mod observer;
mod partition;
pub mod priority_admission;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub mod rdma;
mod request;
mod resident;
mod runtime;
mod scrub;
mod shared;
mod slot;
mod stats;
mod storage;
mod stream;
mod system;
pub mod transfer;
#[cfg(test)]
mod trip;
pub mod view_tools;
mod watch;

pub use admin::{
    AcceptLossResult, ActiveMembers, AdminCommand, AdminCommandStatus, AdminHandle,
    AdminNodeSnapshot, AdminOutcome, AdminQueueError, ExpectedChange, ForgetResult, JoinResult,
    KEPT_ADMIN_OUTCOMES, LearnerMove, LearnerMoveInfo, MAX_ADMIN_QUEUE, MembershipError,
    NewGroupResult, NodePartitionRole, PartitionMembers, PartitionSlotState, RebuildViewResult,
};
#[doc(hidden)]
pub use admin::{check_forget_quorum, forget_target_record};
pub use archive::{
    ARCHIVE_CAUSE, ArchiveConfig, ArchiveFollowerConfig, ArchiveFollowerHealth,
    ArchiveFollowerStats, ArchivePeerContext, ArchiveRole, ArchiveScrubOutcome, CutPolicy,
    DEFAULT_ARCHIVE_CHUNK_BYTES, DEFAULT_ARCHIVE_SCRUB_INTERVAL, MAX_ARCHIVE_CHUNK_BYTES,
    MAX_REPAIR_SEGMENT_BYTES, PartitionArchive, PeerFetchOutcome, PeerFetchTarget,
    archive_overloaded_refusal,
};
pub use blob::PartitionBlobCounters;
#[doc(hidden)]
pub use blob::{
    PartitionBlobHub, PartitionBlobOutputs, PartitionBlobStartDecision, PartitionBlobStartInput,
    PartitionWholeReport, apply_partition_blob_start, decide_partition_blob_start,
};
#[cfg(feature = "latency-breakdown")]
pub use breakdown::{
    AtomicLatencyBreakdown, BreakdownHistogram, LatencyBreakdown, RequestStamps, STEP_COUNT,
    STEP_NAMES, StepLatency, stamp_now,
};
pub use config::{
    DEFAULT_VIEW_PIN_BYTES, DEFAULT_WATERMARK_EVICT_TARGET_PCT, DEFAULT_WATERMARK_POLL_INTERVAL,
    LATENCY_CALL_SPIN, LATENCY_DISK_SPIN, LATENCY_LINK_SPIN, Profile, RuntimeConfig,
    RuntimeWatermarkConfig,
};
pub use delta_sync::DeltaSyncBridge;
pub use drr::{DrrStats, PartitionDrr, namespace_for_tenant};
pub use edge::{EdgeEvent, EdgePort, EdgeRelease, Notify, Origin};
pub use error::{RuntimeError, RuntimeErrorCode, RuntimeErrorRow};
pub use events::{
    BlobSummary, DEFAULT_LOG_QUEUE_CAPACITY, EventKind, EventLevel, EventSink, EventSinkHandle,
    LogEventSink, LogFormat, NoopEventSink, OperationalEvent, REDACTED, REFUSAL_RATE_LIMIT_PER_SEC,
    current_timestamp_ns, format_rfc3339_utc_micros, redact_bearer_principal, redact_blob_kind,
    redact_secret,
};
pub use fleet::{FleetBlock, FleetError, FleetHintStats, FleetMember, FleetOpen, FleetRepair};
pub use gossip::{
    GossipConfig, GossipDropReason, GossipHandleOutcome, GossipOutbound, GossipStats,
    NodePlacementSnapshot, PartitionPlacementSnapshot, PlacementGossip, PlacementSnapshot,
    ReplicaLagInfo,
};
#[doc(hidden)]
pub use group::{
    ActiveBoot, BootedStore, GroupPartitionMetrics, GroupStandby, MemberDiskSink, MemberDriver,
    MemberStepSink, ReplicaDiskPending, ReplicaDiskQueue, ReplicaDiskStep, ReplicaDiskTrace,
    ReplicaDiskWorker, ReplicaLogStore, SnapshotNote, StandbyCopied, StandbyCopyOutcome,
    boot_partition_store, boot_scan_replica_records, format_partition_with_area, read_learner_move,
    record_to_placement_entry, remove_learner_move, retired_refusal_with_gossip,
    send_retired_peer_notice, write_learner_move,
};
pub use group::{DEFAULT_MAX_MOVES, GroupConfig, GroupTimeNote};
pub use ingress::{
    DEFAULT_INGRESS_MAX_DEPTH, DEFAULT_INGRESS_RETRY_AFTER_MS, IngressCapConfig, IngressGate,
    IngressOverloaded, IngressPermit, IngressStats, OwnedIngressPermit,
};
#[doc(hidden)]
pub use links::message_class_for_tag;
pub use links::{
    Inbound, KeyPlacement, LinkConfig, LinkRefusal, LinkRefused, LinkSecurity, LinkStats,
    LinkStream, PeerLinks, RdmaConfig, RdmaMode, RdmaPoll, TcpLinks, Unanswered,
};
pub use ns_migration::{
    NamespaceMigrating, NamespaceMigratingState, NamespaceMigrationOptions,
    NamespaceMigrationReport, NamespacePartition, NamespacePartitionConfig, NamespaceStateSlice,
    PartitionMigrationError, PostImportFailure, PostImportStage, RuntimeMigrationAnswer,
    RuntimeMigrationCommand, RuntimeMigrationFact, RuntimeMigrationQuery,
    RuntimeMigrationRejection, RuntimeMigrationReply, RuntimeNamespaceImage,
    RuntimeNamespaceMigrationError, RuntimeNamespaceMigrationReport, RuntimeNamespaceTableRow,
    WriteOutcome, begin_namespace_migration, cutover_namespace_migration, drop_runtime_namespace,
    export_runtime_namespace, finish_post_import_migration, freeze_runtime_namespace,
    import_runtime_namespace, migrate_namespace, migrate_runtime_namespace,
    rollback_post_import_migration, unfreeze_runtime_namespace, wal_delta_from_envelope,
};
pub use observer::{
    BoundedObserverTap, CatchUpBatch, CatchUpError, CommittedDelta,
    DEFAULT_OBSERVER_CATCH_UP_BATCH, DEFAULT_OBSERVER_POLL_INTERVAL,
    DEFAULT_OBSERVER_RING_CAPACITY, DecryptOutcome, NoopDecryptor, ObserverCatchUp,
    ObserverCatchUpDriver, ObserverConfig, ObserverCursorPin, ObserverDrainStats, ObserverEvent,
    ObserverReceiver, ObserverSender, ObserverStepOutcome, ObserverTapStats, ObserverWorker,
    PayloadDecryptor, StateCatchUpReader, WalObserver, catch_up_all, observer_channel,
};
pub use priority_admission::{
    AdmissionClass, AdmissionShedError, AdmissionShedReason, BACKGROUND_TENANT_PREFIX,
    BlobEvictingWatermarkListener, CATCHUP_TENANT_PREFIX, DEFAULT_BACKGROUND_CEILING_PCT,
    DEFAULT_MAX_BACKGROUND_QUEUE, DEFAULT_MAX_ONLINE_QUEUE, DEFAULT_TICK_BUDGET,
    PriorityAdmissionConfig, PriorityAdmissionController, PriorityAdmissionStats, TickCursor,
    TickDispatchReport, WriteCriticality, classify_tenant_bytes,
};
pub use resident::{
    IDLE_POLL_EVERY, PartitionWake, PathCounts, PollMode, Resident, ResidentClose, ResidentExit,
    ResidentHandle, ResidentWaker,
};
pub use runtime::{BreachWindow, Builder, Handle, Health, Runtime, View};
#[doc(hidden)]
pub use shared::ReleaseGate;
pub use shared::{DroppedMessage, ReleaseHold, Sleeps};
pub use slot::Call;
pub use stats::{
    DiskCall, DiskCalls, DiskStats, DiskStep, FollowerKind, FollowerLag, GroupStats, HandOffs,
    PartitionStats, SegmentDiskStats, Times,
};
pub use storage::{
    DirStorage, MAX_RUN_BOOK, PartitionWormRestore, ReplicaDirs, RunAt, RunBook, RunEntry, Storage,
    WormRestoreReport, draw_routing_seed, draw_run_nonce, draw_run_nonce_from,
    restore_dir_from_worm_archive,
};
pub use stream::{Next, Subscription, TimedOut};
pub use system::{System, SystemEvent, SystemFeed};
pub use transfer::{
    Cl5Status, DeviceBudgetBusy, DeviceReadPermit, DeviceTransferConfig, DeviceTransferStats,
    DiskTransferHub, ModeDecision, NowAdmission, PartitionTransferDriver, PartitionTransferHandle,
    RemotePacingGrant, ServeOutcome, SweepHoldEvalParams, SweepHoldSink, TRANSFER_PACED_DETAIL,
    TransferChunkFrame, TransferDriverError, TransferStreamOffer,
};
pub use zr_base::{
    DrrConfig, DrrPushError, DrrScheduler, DrrTableFull, Histogram, Latency, NamespaceId,
    NamespaceTagged, SmallBytes, TaggedCommand,
};
pub use zr_blob::{
    BlobCacheEvictor, BlobCacheStats, BlobEvictionReport, BlobWatermarkError, BlobWatermarkPolicy,
    DEFAULT_BLOB_EVICT_TARGET_PCT, DEFAULT_BLOB_SHED_PCT, DEFAULT_BLOB_WARN_PCT,
    EvictableBlobCache, OffWalBlobReader, WatermarkedBlobStore, on_disk_blob_bytes,
};
pub use zr_cluster::PeerWireCaps;
pub use zr_cluster::{
    AddressUse, AreaMark, ChangeAccepted, ChangeError, ClusterWriteFence, Config as ReplicaConfig,
    DEFAULT_CHANGE_HOLD, DEFAULT_FROZEN_RETRY_AFTER_MS, DEFAULT_INCARNATION_AUTO_WINDOW_MS,
    DEFAULT_MAX_UNSYNCED_AGE, DEFAULT_MAX_UNSYNCED_BYTES, DEFAULT_MEMORY_CLEAN_AFTER,
    FenceEpochError, FencedReadOnly, GroupArea, GroupRecord, HealingMark, IncarnationCause,
    IncarnationChange, JoinError, MAX_CHANGE_HOLD, Member, MemberAddress, MemberChange, MemberRole,
    Members, MembersInfo, MemoryAcks, MemoryQuorum, MemoryStats, MovedOrFrozen, NO_NODE,
    NamespaceFenceError, NamespaceFenceTable, NamespaceLifecycleState, NotConverging, OnLoss,
    OpenEntryInfo, PendingChangeInfo, QueryMode, ReadOnlyFence, ReadOnlyFenceStats, Role,
    TransferError, TransferStatus, WriteFenceRefusal, WritePath, plan_drain_transfers,
    plan_leader_transfers, quorum,
};
pub use zr_core::placement::DrainPlanError;
pub use zr_core::{EraseKeyStore, Incarnation, KeyDestroyReason, Promise, SinkEvent, SinkMode};
pub use zr_engine::CausalCommand;
pub use zr_engine::{
    DiskTimerWheel, DrainReport, Durability, EngineConfig, EngineStats, MissingBlob, Outcome,
    TimerBudgetConfig, TimerRecord, TimerWheelConfig,
};
/// The lock that [`Storage::lock`] returns, held while a runtime runs, so
/// that a storage of an application's own can name it.
pub use zr_io::DirLock;
/// A set of processors, as [`RuntimeConfig::keep_off`] takes it.
pub use zr_io::thread::CoreSet;
/// The settings and types of a partition's readers, as
/// [`RuntimeConfig::readers`] takes and [`Handle::reader`] returns them.
pub use zr_state::{
    Behind, Estimate, Expired, ExpiredReason, Page, ReadError, Reader, ReaderSettings, ReaderStats,
    View as ReaderView,
};
/// Shared node-wide cache and merge-pacer handle for `StateBack` views.
pub use zr_store::StateViewResources;
pub use zr_wal::CausalEnvelope;
pub use zr_wal::{
    ArchiveHookError, ArchiveReplayError, ArchiveReplaySpec, ArchiveStreamError, ArchivedRecord,
    CallbackWatermarkListener, DEFAULT_HYSTERESIS_PCT, DEFAULT_SHED_WATERMARK_PCT,
    DEFAULT_WARN_WATERMARK_PCT, DEFAULT_WATERMARK_RETRY_AFTER_MS, DirWormArchive, DiskSpaceSample,
    DiskUsageSource, ManualDiskUsage, MemWormArchive, PathDiskUsage, SealedWalSegment,
    SimDiskUsage, StorageWatermarkConfig, StorageWatermarkEvent, StorageWatermarkLevel,
    StorageWatermarkListener, StorageWatermarkMonitor, StorageWatermarkStats, WalArchiveCallback,
    WatermarkConfigError, WatermarkDecision, WatermarkShedError, WatermarkedWal,
    WatermarkedWalError, WormArchiveSink, WritePriority, replay_archived_segments,
    replay_archived_segments_up_to, replay_archived_segments_with_spec,
    restore_wal_dir_from_archive, stream_archived_segments, usage_percent,
};
