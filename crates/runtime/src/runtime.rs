//! Building, running and stopping a runtime.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak, mpsc as std_mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use zr_base::{CachePadded, DrrConfig, Histogram, Latency, SmallBytes, mpsc};
use zr_cluster::{IncarnationChange, MemoryStats, ReadOnlyFence};
use zr_core::{
    App, BlobRef, BlobStore, CodecError, EraseKeyStore, Hooks, IdemDeriver, IdemKey, Incarnation,
    LogAnchor, LogError, LogHalt, LogReader, LogReaderFactory, Lsn, OpenCut, PartitionId,
    PartitionRule, Partitioner, Position, Projection, Promise, Refusal, RefusalCode, RoutingHash,
    Run, RunKind, Scrub, ScrubDamage, Sink, SinkEvent, SinkMode, SnapshotStore, StateStore,
    StateVersion, StoreError, Timestamp, ViewStore,
};
use zr_engine::{
    BlobPinFollower, BlobPins, CatchUpFollower, Core, Durability, Engine, EngineConfig,
    EngineError, EngineStats, Follower, LineRun, MissingBlob, Outcome, Replica, Residency,
    RunHistory, SharedBlobStore, SharedView, SinkFollower, SinkLead, ViewFollower, WalObserver,
    view_checkpoint, view_get, view_scan,
};
use zr_io::{Clock, Dir, StdOptions, SystemClock};
use zr_state::cache::BlockCache;
use zr_state::disk::{DiskOpenError, DiskStoreHealth, SharedCacheTracker};
use zr_state::ladder::LadderError;
use zr_state::merge::{
    DeviceCounters, DeviceRecordMissing, PROVISIONAL_RATE_CAP_BPS, RateBindCause,
};
use zr_state::reader::{cleanup_export_dir, default_export_bytes};
use zr_state::{DiskStore, DiskStoreConfig, ViewPool, ViewPoolStats};

use crate::admin::{AdminHandle, AdminQueue};
use crate::blob::{self, BlobJob, BlobShared, LoadTo, StoreTo};
use crate::config::{Profile, RuntimeConfig, RuntimeWatermarkConfig};
use crate::edge::{EdgePort, Notify, Origin};
use crate::error::RuntimeError;
use crate::events::{EventKind, EventLevel, EventSink};
use crate::follow::{self, DiskStandby, OpenedViewsStart, PartFollowers, open_view};
use crate::group::{GroupConfig, GroupTimeNote};
use crate::held::{Lease, Thread};
use crate::links::{KeyPlacement, PeerLinks};
use crate::load::{self, PartitionTables, SharedDeviceState, TablesConfig};
use crate::observer::{
    BoundedObserverTap, ObserverCatchUp, ObserverCatchUpDriver, ObserverConfig, ObserverWorker,
    StateCatchUpReader,
};
use crate::partition::Partition;
use crate::priority_admission::{BlobEvictingWatermarkListener, PriorityAdmissionConfig};
use crate::request::{CommandMeta, QueryMeta, Request, Stamped, Token};
use crate::resident::{
    PartitionWake, PathCounts, Resident, ResidentClose, ResidentExit, ResidentHandle,
    ResidentPortSlot,
};
use crate::shared::{
    DEFAULT_FENCE_WAIT, DroppedMessage, EmbeddedShare, PartShared, PeerDrops,
    RuntimeWatermarkState, Shared, Sleeps, ViewEntry, later, shutting_down,
};
use crate::slot::{self, Call};
use crate::stats::{FollowerKind, FollowerLag, PartitionStats};
use crate::storage::{
    DirStorage, MAX_RUN_BOOK, RunAt, RunBook, RunEntry, Storage, draw_run_nonce_from,
};
use crate::stream::Subscription;
use crate::system::{System, SystemShared};
use crate::watch::Stall;

pub(crate) type MakeView<A> = Box<
    dyn FnMut(PartitionId) -> Result<(Box<dyn Projection<A>>, Box<dyn ViewStore>), StoreError>
        + Send,
>;
pub(crate) type MakeStateView<A> = Box<
    dyn FnMut(
            PartitionId,
            &zr_store::StateViewResources,
        ) -> Result<(Box<dyn Projection<A>>, zr_store::DiskViewStore), StoreError>
        + Send,
>;
pub(crate) type MakeSink = Box<dyn FnMut(PartitionId) -> Box<dyn Sink> + Send>;

pub(crate) fn build_state_view_resources(
    cfg: &RuntimeConfig,
    disk_block_cache: Option<&Arc<BlockCache>>,
    has_state_views: bool,
    clock: &Arc<dyn Clock>,
) -> Option<zr_store::StateViewResources> {
    if !has_state_views && cfg.view_cache_bytes.is_none() {
        return None;
    }
    Some(match (cfg.view_cache_bytes, disk_block_cache) {
        (None, Some(cache)) => zr_store::StateViewResources::from_shared_cache(
            cache.clone(),
            cfg.view_merge_write_rate_bps,
            clock.clone(),
        ),
        (explicit, _) => zr_store::StateViewResources::new(
            explicit.unwrap_or(zr_store::dview::DEFAULT_CACHE_BYTES),
            cfg.view_merge_write_rate_bps,
            clock.clone(),
        ),
    })
}

pub(crate) fn bind_state_views<A: App>(
    views: &mut Vec<MakeView<A>>,
    state_views: Vec<MakeStateView<A>>,
    resources: Option<&zr_store::StateViewResources>,
) {
    if state_views.is_empty() {
        return;
    }
    let res =
        resources.expect("state_view_resources must be initialized when state_views is non-empty");
    for mut make in state_views {
        let res = res.clone();
        views.push(Box::new(move |partition| {
            let (proj, store) = make(partition, &res)?;
            Ok((proj, Box::new(store)))
        }));
    }
}

/// Readers of each partition's log kept for subscriptions that catch up.
const CATCH_UP_READERS: usize = 2;

/// The most follower threads `follower_threads: 0` gives: one for each
/// partition up to this many. A thread that has caught up wakes every
/// `follower_idle` to look again, so each one costs a little even at rest.
const AUTO_FOLLOWER_THREADS: usize = 4;

/// Sets a runtime up. Made by [`Runtime::builder`].
pub struct Builder<A: App, H: Hooks<A> = ()> {
    app: Arc<A>,
    cfg: RuntimeConfig,
    storage: Option<Result<Box<dyn Storage>, RuntimeError>>,
    hooks: Box<dyn FnMut(PartitionId) -> H>,
    views: Vec<MakeView<A>>,
    state_views: Vec<MakeStateView<A>>,
    sinks: Vec<MakeSink>,
    blobs: Option<Box<dyn BlobStore>>,
    clock: Arc<dyn Clock>,
    observer: Option<Arc<dyn WalObserver>>,
    observer_decryptor: Option<Arc<dyn crate::PayloadDecryptor>>,
    observer_worker: Option<(
        Arc<BoundedObserverTap>,
        Arc<dyn WalObserver>,
        ObserverConfig,
    )>,
    disk_usage_source: Option<Arc<dyn zr_wal::DiskUsageSource>>,
    blob_cache_evictors: Vec<Arc<dyn zr_blob::BlobCacheEvictor>>,
    erase_key_store: Option<Arc<dyn EraseKeyStore>>,
    wal_archive_callback: Option<crate::storage::WalArchiveCallbackMaker>,
    disk_timer_wheel: Option<zr_state::TimerWheelConfig>,
    ttl_idempotency: Option<zr_engine::TtlIdemConfig>,
    disk_state_sealing: Option<zr_state::DiskStoreSealing>,
    priority_online_gate: Option<Arc<crate::ingress::IngressGate>>,
    priority_background_gate: Option<Arc<crate::ingress::IngressGate>>,
    group: Option<GroupSetup<H>>,
}

/// How a runtime joins its group, as [`Builder::group`] was given it.
struct GroupSetup<H> {
    cfg: GroupConfig,
    links: Arc<dyn PeerLinks>,
    /// How each engine gets its hooks. `None` once the hooks were replaced
    /// after the group was set.
    clone_hooks: Option<fn(&H) -> H>,
}

impl<A: App, H: Hooks<A>> Builder<A, H> {
    /// Replaces every setting.
    pub fn config(mut self, cfg: RuntimeConfig) -> Self {
        self.cfg = cfg;
        self
    }

    /// Sets the number of partitions.
    pub fn partitions(mut self, partitions: u32) -> Self {
        self.cfg.partitions = partitions;
        self
    }

    /// Sets the partition rule that turns a routing key into its placement key.
    pub fn partition_rule(mut self, rule: PartitionRule) -> Self {
        self.cfg.partition_rule = rule;
        self
    }

    /// Sets the limits of each partition's engine.
    pub fn engine(mut self, engine: EngineConfig) -> Self {
        self.cfg.engine = engine;
        self
    }

    /// Enables per-namespace Deficit Round-Robin (DRR) fair queuing on each
    /// partition's MPSC intake ring with `drr`.
    pub fn drr(mut self, drr: DrrConfig) -> Self {
        self.cfg.drr = Some(drr);
        self
    }

    /// Enables priority admission control on each partition, capping background
    /// catch-up traffic at `<= background_ceiling_pct` (default `30%`) per
    /// partition tick whenever live online requests are active.
    pub fn priority_admission(mut self, priority_admission: PriorityAdmissionConfig) -> Self {
        self.cfg.priority_admission = Some(priority_admission);
        self
    }

    /// Attaches shared lock-free [`IngressGate`](crate::IngressGate)s to each
    /// partition's [`PriorityAdmissionController`](crate::PriorityAdmissionController)
    /// for online and/or background catch-up traffic when
    /// [`Builder::priority_admission`] is enabled.
    pub fn priority_admission_gates(
        mut self,
        online_gate: Option<Arc<crate::ingress::IngressGate>>,
        background_gate: Option<Arc<crate::ingress::IngressGate>>,
    ) -> Self {
        self.priority_online_gate = online_gate;
        self.priority_background_gate = background_gate;
        self
    }

    /// Sets the profile, and the settings it chooses
    /// ([`RuntimeConfig::set_profile`]). The latency profile needs
    /// [`pin_from`](RuntimeConfig::pin_from) too.
    pub fn profile(mut self, profile: Profile) -> Self {
        self.cfg.set_profile(profile);
        self
    }

    /// Changes settings in place.
    pub fn configure(mut self, change: impl FnOnce(&mut RuntimeConfig)) -> Self {
        change(&mut self.cfg);
        self
    }

    /// Keeps the partitions in `storage`.
    pub fn storage(mut self, storage: impl Storage) -> Self {
        self.storage = Some(Ok(Box::new(storage)));
        self
    }

    /// Keeps the partitions in a directory, created if it is not there.
    pub fn dir(self, path: impl AsRef<Path>) -> Self {
        self.dir_with(path, StdOptions::default())
    }

    /// Keeps the partitions in a directory, with options for how files are
    /// written.
    pub fn dir_with(mut self, path: impl AsRef<Path>, options: StdOptions) -> Self {
        self.storage = Some(match DirStorage::open_with(path, options) {
            Ok(storage) => Ok(Box::new(storage) as Box<dyn Storage>),
            Err(e) => Err(RuntimeError::Storage(StoreError::Io(e))),
        });
        self
    }

    /// Keeps the partitions in memory. Nothing survives the process. For
    /// tests and for trying things out.
    pub fn memory(mut self) -> Self {
        self.storage = Some(Ok(Box::new(DirStorage::memory())));
        self
    }

    /// Gives each partition its hooks. `make` is called once per partition.
    pub fn hooks<H2: Hooks<A>>(
        self,
        make: impl FnMut(PartitionId) -> H2 + 'static,
    ) -> Builder<A, H2> {
        Builder {
            app: self.app,
            cfg: self.cfg,
            storage: self.storage,
            hooks: Box::new(make),
            views: self.views,
            state_views: self.state_views,
            sinks: self.sinks,
            blobs: self.blobs,
            clock: self.clock,
            observer: self.observer,
            observer_decryptor: self.observer_decryptor,
            observer_worker: self.observer_worker,
            disk_usage_source: self.disk_usage_source,
            blob_cache_evictors: self.blob_cache_evictors,
            erase_key_store: self.erase_key_store,
            wal_archive_callback: self.wal_archive_callback,
            disk_timer_wheel: self.disk_timer_wheel,
            ttl_idempotency: self.ttl_idempotency,
            disk_state_sealing: self.disk_state_sealing,
            priority_online_gate: self.priority_online_gate,
            priority_background_gate: self.priority_background_gate,
            group: self.group.map(|g| GroupSetup {
                cfg: g.cfg,
                links: g.links,
                clone_hooks: None,
            }),
        }
    }

    /// Runs the runtime as replica `cfg.me` of a replication group, whose
    /// replicas talk over `links`. Each partition is then a replica of its
    /// group: it decides commands only while it is the group's primary, and
    /// acknowledges a command only once a majority of the group holds it
    /// durably. Any other replica refuses with
    /// [`RefusalCode::NotLeader`](zr_core::RefusalCode::NotLeader), naming
    /// the primary when it knows it. See the crate's documentation for how
    /// to start a group.
    ///
    /// Each engine a replica builds gets a clone of its partition's hooks,
    /// so call this after [`Builder::hooks`]. A replica keeps its log in
    /// the storage's [`Storage::replica`] directories. When a blob store is
    /// configured, bodies are replicated to a quorum over `links` unless
    /// [`BlobStore::shared_by_group`] is `true`.
    pub fn group(mut self, cfg: GroupConfig, links: Arc<dyn PeerLinks>) -> Self
    where
        H: Clone,
    {
        self.group = Some(GroupSetup {
            cfg,
            links,
            clone_hooks: Some(<H as Clone>::clone),
        });
        self
    }

    /// Adds a view: a projection of the facts into a store that can be read
    /// from any thread. `make` is called once per partition and gives the
    /// projection and the store for that partition's part of the view.
    ///
    /// A view follows the log, so it is a little behind the partition. It
    /// resumes where its store left off. A store that has got less far than
    /// the first record the log still holds, as that of a view added after
    /// the log was shortened has, makes [`Builder::start`] fail with
    /// [`RuntimeError::Behind`].
    pub fn view(
        mut self,
        make: impl FnMut(
            PartitionId,
        ) -> Result<(Box<dyn Projection<A>>, Box<dyn ViewStore>), StoreError>
        + Send
        + 'static,
    ) -> Self {
        self.views.push(Box::new(make));
        self
    }

    /// Adds a durable `StateBack` view backed by `zero-rs-state` sorted runs,
    /// passing the node-wide [`zr_store::StateViewResources`] handle so every
    /// partition's view shares one block cache and merge pacer.
    pub fn state_view(
        mut self,
        make: impl FnMut(
            PartitionId,
            &zr_store::StateViewResources,
        )
            -> Result<(Box<dyn Projection<A>>, zr_store::DiskViewStore), StoreError>
        + Send
        + 'static,
    ) -> Self {
        self.state_views.push(Box::new(make));
        self
    }

    /// Sets [`RuntimeConfig::view_cache_bytes`]: the node-wide block-cache byte
    /// ceiling shared by all views registered via [`Builder::state_view`].
    pub fn view_cache_bytes(mut self, bytes: u64) -> Self {
        self.cfg.view_cache_bytes = Some(bytes);
        self
    }

    /// Sets [`RuntimeConfig::view_merge_write_rate_bps`]: the shared merge
    /// write-rate cap (bytes/sec, `0` unpaced) for views registered via
    /// [`Builder::state_view`].
    pub fn view_merge_write_rate_bps(mut self, bytes_per_sec: u64) -> Self {
        self.cfg.view_merge_write_rate_bps = bytes_per_sec;
        self
    }

    /// Adds a sink: something downstream that is given every durable record.
    /// `make` is called once per partition. A sink that says it has got less
    /// far than the first record the log still holds makes
    /// [`Builder::start`] fail with [`RuntimeError::Behind`].
    pub fn sink(mut self, make: impl FnMut(PartitionId) -> Box<dyn Sink> + Send + 'static) -> Self {
        self.sinks.push(Box::new(make));
        self
    }

    /// Sets [`RuntimeConfig::max_follower_lag_bytes`] for the sink named
    /// `name`: once the log storage holding durable records past the sink's
    /// settled position exceeds `bytes`, the sink is cut, stops holding the
    /// log back, and is reported failing until reseeded, rebuilt or dropped.
    ///
    /// None by default. Passing `0`, naming an unknown sink, or setting a
    /// cap over a log whose reader cannot measure held bytes makes
    /// [`Builder::start`] fail with [`RuntimeError::Config`].
    pub fn sink_cap(mut self, name: impl Into<String>, bytes: u64) -> Self {
        self.cfg.max_follower_lag_bytes.insert(name.into(), bytes);
        self
    }

    /// Sets [`RuntimeConfig::sink_modes`] for the sink named `name`.
    ///
    /// Defaults to [`SinkMode::Every`]. Naming an unknown sink, or configuring
    /// [`SinkMode::LeaderOnly`] in a replication group without also setting a
    /// lag cap via [`Builder::sink_cap`] or [`Builder::default_sink_cap`],
    /// makes [`Builder::start`] fail with [`RuntimeError::Config`]. A
    /// single-node runtime always leads.
    pub fn sink_mode(mut self, name: impl Into<String>, mode: SinkMode) -> Self {
        self.cfg.sink_modes.insert(name.into(), mode);
        self
    }

    /// Sets [`RuntimeConfig::max_view_lag_bytes`] for the view named `name`:
    /// once the log storage holding durable records past the view's settled
    /// position exceeds `max_bytes`, the view is marked out of service, stops
    /// holding the log back, and refuses reads until rebuilt.
    ///
    /// None by default. Passing `0`, naming an unknown view, or setting a cap
    /// over a log whose reader cannot measure held bytes makes
    /// [`Builder::start`] fail with [`RuntimeError::Config`].
    pub fn view_cap(mut self, name: impl Into<String>, max_bytes: u64) -> Self {
        self.cfg.max_view_lag_bytes.insert(name.into(), max_bytes);
        self
    }

    /// Sets [`RuntimeConfig::default_view_lag_bytes`] for views absent from
    /// [`RuntimeConfig::max_view_lag_bytes`].
    pub fn default_view_cap(mut self, max_bytes: u64) -> Self {
        self.cfg.default_view_lag_bytes = Some(max_bytes);
        self
    }

    /// Sets [`RuntimeConfig::default_sink_lag_bytes`] for sinks absent from
    /// [`RuntimeConfig::max_follower_lag_bytes`].
    pub fn default_sink_cap(mut self, max_bytes: u64) -> Self {
        self.cfg.default_sink_lag_bytes = Some(max_bytes);
        self
    }

    /// Adds a blob store, for payloads too large to travel through the log.
    pub fn blobs(mut self, blobs: impl BlobStore) -> Self {
        self.blobs = Some(Box::new(blobs));
        self
    }

    /// Replaces the clock that stamps records and fires timers. The
    /// replicas of a group run on its monotonic time too: their timers, and
    /// the leases of a group that answers queries under them, whose bound on
    /// drift is a bound on this clock's.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Attaches a non-blocking plaintext [`WalObserver`] notified once records
    /// become durable on each partition engine.
    pub fn observer(mut self, observer: Arc<dyn WalObserver>) -> Self {
        self.observer = Some(observer);
        self.observer_worker = None;
        self
    }

    /// Attaches a bounded live [`BoundedObserverTap`] paired with an owned
    /// background [`ObserverWorker`] that drains live deltas and automatically
    /// catches up lagged partitions (including [`zr_core::StateVersion`]
    /// bootstrap fallback after WAL segment trimming).
    pub fn observer_worker(
        mut self,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> Self {
        let tap = Arc::new(BoundedObserverTap::new(cfg.ring_capacity.max(1)));
        self.observer = Some(Arc::clone(&tap) as Arc<dyn WalObserver>);
        self.observer_worker = Some((tap, downstream, cfg));
        self
    }

    /// Attaches a [`crate::PayloadDecryptor`] applied uniformly to both live
    /// committed deltas and [`Handle::observer_catch_up`] /
    /// [`Handle::observer_driver`] catch-up readers.
    pub fn observer_decryptor(mut self, decryptor: Arc<dyn crate::PayloadDecryptor>) -> Self {
        self.observer_decryptor = Some(decryptor);
        self
    }

    /// Sets [`RuntimeConfig::observer_pin_bytes`]: the maximum WAL bytes per
    /// partition held for registered observer cursors before log release drops
    /// the observer clamp and alerts in [`Health::view_pin_notes`].
    pub fn observer_pin_bytes(mut self, bytes: u64) -> Self {
        self.cfg.observer_pin_bytes = bytes;
        self
    }

    /// Sets [`RuntimeConfig::max_state_memory_bytes`]: the node-wide memory
    /// ceiling in bytes verified against the summed per-partition and node-pool
    /// reservations of an application with tables before any partition is
    /// opened.
    pub fn max_state_memory_bytes(mut self, bytes: u64) -> Self {
        self.cfg.max_state_memory_bytes = Some(bytes);
        self
    }

    /// Enables storage capacity watermark monitoring (`80%` cached-blob
    /// eviction / `90%` non-critical client write shedding).
    pub fn storage_watermark(mut self, cfg: RuntimeWatermarkConfig) -> Self {
        self.cfg.storage_watermark = Some(cfg);
        self
    }

    /// Supplies an explicit [`zr_wal::DiskUsageSource`] (such as
    /// [`zr_wal::SimDiskUsage`], [`zr_wal::ManualDiskUsage`], or
    /// [`zr_wal::PathDiskUsage`]) for [`Builder::storage_watermark`].
    pub fn disk_usage_source(mut self, source: Arc<dyn zr_wal::DiskUsageSource>) -> Self {
        self.disk_usage_source = Some(source);
        self
    }

    /// Registers a [`zr_blob::BlobCacheEvictor`] (such as
    /// [`zr_blob::EvictableBlobCache`]) invoked automatically whenever storage
    /// utilization enters [`zr_wal::StorageWatermarkLevel::Warn`] (`80%`) or
    /// [`zr_wal::StorageWatermarkLevel::Shed`] (`90%`).
    pub fn blob_cache_evictor(mut self, evictor: Arc<dyn zr_blob::BlobCacheEvictor>) -> Self {
        self.blob_cache_evictors.push(evictor);
        self
    }

    /// Sets [`RuntimeConfig::erase_deadline`]: the maximum duration between a
    /// cryptographic erasure record becoming durably committed and its scope
    /// encryption key being destroyed.
    pub fn erase_deadline(mut self, deadline: Duration) -> Self {
        self.cfg.erase_deadline = deadline;
        self
    }

    /// Attaches a structured operational event sink to this runtime.
    ///
    /// A `Server::builder(&runtime)` created from this runtime inherits the
    /// sink automatically unless overridden.
    pub fn event_sink(mut self, sink: impl EventSink) -> Self {
        self.cfg.event_sink = crate::events::EventSinkHandle::new(sink);
        self
    }

    /// Attaches an [`EraseKeyStore`] (such as `zero_rs_seal::KeyRingEraseStore`)
    /// driven automatically by each partition's erasure gate to tombstone
    /// erased scope keys once durable and wipe them once the replay low-water
    /// mark passes `q` or `erase_deadline` elapses.
    pub fn erase_key_store(mut self, store: Arc<dyn EraseKeyStore>) -> Self {
        self.erase_key_store = Some(store);
        self
    }

    /// Registers a per-partition [`zr_wal::WalArchiveCallback`] factory attached
    /// to each single-node partition WAL before it opens, shipping immutable
    /// [`zr_wal::SealedWalSegment`]s upon segment rotation and clean shutdown.
    pub fn wal_archive_callback(
        mut self,
        make: impl FnMut(PartitionId) -> Option<Arc<dyn zr_wal::WalArchiveCallback>> + Send + 'static,
    ) -> Self {
        self.wal_archive_callback = Some(Box::new(make));
        self
    }

    /// Backs every partition's durable timers with a `zr-state`
    /// [`zr_state::DiskTimerWheel`], keeping only timers within
    /// `config.prefetch_window_ms` (default `60_000` ms = 60 seconds, bounded
    /// by `config.max_prefetch_entries`) hot in RAM while spilling long-horizon
    /// timers to disk.
    pub fn disk_timer_wheel(mut self, config: zr_state::TimerWheelConfig) -> Self {
        self.disk_timer_wheel = Some(config);
        self
    }

    /// Backs every partition's idempotency table with a `zr-state`
    /// [`zr_engine::TtlIdempotencyStore`], keeping only `config.ram_capacity`
    /// recent entries and the partitioned counting Bloom filter in RAM while
    /// spilling older unexpired entries to disk and expiring past `config.ttl_ms`.
    pub fn ttl_idempotency(mut self, config: zr_engine::TtlIdemConfig) -> Self {
        self.ttl_idempotency = Some(config);
        self
    }

    /// Configures two-layer whole-block encryption and optional Layer-2 value
    /// compaction on every single-node `disk_state` partition's [`zr_state::DiskStore`].
    pub fn disk_state_sealing(mut self, sealing: zr_state::DiskStoreSealing) -> Self {
        self.disk_state_sealing = Some(sealing);
        self
    }

    /// Opens every partition, replays what has to be replayed, and starts
    /// the threads.
    pub fn start(self) -> Result<Runtime<A>, RuntimeError> {
        self.start_with_nonce_source(|buf| getrandom::fill(buf).map_err(std::io::Error::other))
    }

    /// Opens the runtime as [`Builder::start`] does, drawing a single-node
    /// run's non-zero 64-bit nonce from `fill` instead of the operating
    /// system's random source. Fails the open if `fill` returns an error.
    pub fn start_with_nonce_source(
        self,
        mut fill: impl FnMut(&mut [u8]) -> std::io::Result<()>,
    ) -> Result<Runtime<A>, RuntimeError> {
        let Builder {
            app,
            mut cfg,
            storage,
            mut hooks,
            mut views,
            state_views,
            mut sinks,
            blobs,
            clock,
            observer,
            observer_decryptor,
            observer_worker,
            disk_usage_source,
            blob_cache_evictors,
            erase_key_store,
            wal_archive_callback,
            disk_timer_wheel,
            ttl_idempotency,
            disk_state_sealing,
            priority_online_gate,
            priority_background_gate,
            group,
        } = self;
        let bad = |why: &str| Err(RuntimeError::Config(why.to_string()));
        if cfg.partitions == 0 {
            return bad("there must be at least one partition");
        }
        if let Err(err) = cfg.partition_rule.validate() {
            return Err(RuntimeError::Config(err.to_string()));
        }
        if cfg.request_queue < 2 || cfg.edge_queue < 4 || cfg.blob_queue < 1 {
            return bad("a queue is too small to be of use");
        }
        if cfg.request_queue > crate::edge::MAX_QUEUE || cfg.blob_queue > crate::edge::MAX_QUEUE {
            return bad("request_queue and blob_queue may have at most 2^30 places");
        }
        if cfg.edge_queue < 4 * (cfg.partitions as usize + 1) {
            return bad("edge_queue must be at least four times the number of partitions plus one");
        }
        if cfg.intake_burst == 0 || cfg.max_edges == 0 || cfg.blob_workers == 0 {
            return bad("intake_burst, max_edges and blob_workers must be at least one");
        }
        cfg.check_profile(zr_io::thread::can_pin())?;
        cfg.check_stall()?;
        cfg.check_erase_deadline()?;
        if erase_key_store.is_some() && cfg.snapshot_every == 0 && cfg.disk_state.is_none() {
            return bad(
                "erase_key_store requires snapshotting (snapshot_every > 0 or disk_state) so \
                 partitions can checkpoint past erased scopes",
            );
        }
        cfg.check_log_writes_in_flight()?;
        cfg.check_drr()?;
        cfg.check_priority_admission()?;
        cfg.check_storage_watermark()?;
        cfg.check_follower_caps()?;
        cfg.check_sink_poll()?;
        cfg.check_tables(!app.tables().is_empty())?;
        cfg.check_state_memory(!app.tables().is_empty(), !state_views.is_empty())?;
        // Before anything is opened: a partition pinned where its thread
        // cannot run refuses the start. Where nothing can be pinned, the
        // partitions run unpinned and health says so.
        let allowed = zr_io::thread::allowed_cores();
        let mut notes = Notes::new();
        if let Some(why) = cfg.check_pins(zr_io::thread::can_pin(), allowed.as_ref())? {
            cfg.pin_from = None;
            notes.push(("pin_from", why));
        }
        cfg.check_room(allowed.as_ref())?;
        // The threads started from here on that are not pinned, and the
        // threads those and the partitions' threads start in turn (the
        // ones that write and sync a log where io_uring is not used, and
        // prepare its files), keep off every partition's processor and
        // those of keep_off.
        let (kept, why) = cfg.kept_cores(allowed.as_ref());
        if let Some((setting, why)) = why {
            note(&mut notes, setting, why);
        }
        let _kept = zr_io::thread::keep_unpinned_on(kept);
        if cfg.local_memory && cfg.pin_from.is_none() {
            note(
                &mut notes,
                "local_memory",
                "the partitions are not pinned, so none has a processor to be opened on"
                    .to_string(),
            );
        }
        let Some(storage) = storage else {
            return bad("no storage was given: call dir(), memory() or storage()");
        };
        let mut storage = storage?;
        // Before anything of the storage is read: no other runtime has it,
        // nor any thread one left running at its shutdown.
        let lease = Arc::new(Mutex::new(Lease::new(storage.lock()?)));
        let storage_root_dir = storage.root_dir();
        let map_fleet_err = |err: crate::fleet::FleetError| match err {
            crate::fleet::FleetError::Io { source, .. } => {
                RuntimeError::Storage(StoreError::Io(source))
            }
            crate::fleet::FleetError::Corrupt { file, detail } => RuntimeError::Storage(
                StoreError::Corrupt(format!("corrupt fleet file {file}: {detail}")),
            ),
            other => RuntimeError::Config(other.to_string()),
        };
        let mut fleet_block = match storage_root_dir.as_deref() {
            Some(dir) => match crate::fleet::open_fleet_block(dir) {
                Err(err) => {
                    if group.is_some() {
                        return Err(map_fleet_err(err));
                    }
                    None
                }
                Ok(crate::fleet::FleetOpen::Unformatted) => None,
                Ok(crate::fleet::FleetOpen::Formatted { block, .. }) => {
                    let Some(ref setup) = group else {
                        return Err(RuntimeError::Config(format!(
                            "data directory is formatted for fleet cluster {} (node {}), cannot \
                             start without GroupConfig",
                            block.cluster_id, block.node_id
                        )));
                    };
                    block
                        .validate_config(
                            setup.cfg.me,
                            Some(setup.cfg.cluster_id),
                            Some(cfg.partitions),
                        )
                        .map_err(|e| RuntimeError::Config(e.to_string()))?;
                    let check_seed =
                        if block.routing_seed.is_none() && !setup.cfg.routing_seed.is_none() {
                            None
                        } else {
                            Some(setup.cfg.routing_seed)
                        };
                    block
                        .validate_routing(check_seed, Some(cfg.partition_rule))
                        .map_err(|e| RuntimeError::Config(e.to_string()))?;
                    Some(block)
                }
            },
            None => None,
        };
        // A replica places keys with its group's seed, which its storage
        // must keep; a runtime on its own, with the seed its storage keeps.
        // Both check and record the partition rule beside the partition count.
        let (seed, rule) = storage.check_partition_routing(
            cfg.partitions,
            group.as_ref().map(|g| g.cfg.routing_seed),
            cfg.partition_rule,
        )?;
        if let (Some(dir), Some(block)) = (storage_root_dir.as_deref(), fleet_block.as_mut())
            && block.routing_seed.is_none()
            && !seed.is_none()
        {
            block.routing_seed = seed;
            block.partition_rule = rule;
            block.generation = block.generation.saturating_add(1);
            crate::fleet::write_fleet_block(dir, block).map_err(map_fleet_err)?;
        }
        let fleet_hints_dir = match (&fleet_block, storage_root_dir) {
            (Some(_), Some(dir)) => Some(dir),
            (None, Some(dir)) if dir.exists(crate::fleet::FLEET_HINTS_NAME).unwrap_or(false) => {
                Some(dir)
            }
            _ => None,
        };
        cfg.partition_rule = rule;
        let placement = Partitioner::new(cfg.partitions, seed)
            .with_rule(rule)
            .map_err(|e| RuntimeError::Config(e.to_string()))?;
        let told = KeyPlacement::new(cfg.partitions, seed)
            .with_rule(rule)
            .map_err(|e| RuntimeError::Config(e.to_string()))?;
        let idem_deriver = IdemDeriver::new(seed);
        // Before any log is opened. A replica keeps its log apart, as files
        // of batches, which the setting does not reach.
        if cfg.direct_io {
            let refused = if group.is_some() {
                Err(
                    "a replica of a group keeps its log as files of batches, which this setting \
                     does not reach"
                        .to_string(),
                )
            } else {
                storage.write_direct()
            };
            if let Err(why) = refused {
                note(&mut notes, "direct_io", why);
            }
        }
        if cfg.log_writes_in_flight > 1 {
            let refused = if group.is_some() {
                Err(
                    "a replica of a group keeps its log as files of batches, written one at a time"
                        .to_string(),
                )
            } else {
                storage.log_writes_in_flight(cfg.log_writes_in_flight)
            };
            if let Err(why) = refused {
                note(&mut notes, "log_writes_in_flight", why);
            }
        }
        if cfg.log_reuse_segments > 0 {
            let refused = if group.is_some() {
                Err(
                    "a replica of a group uses GroupConfig::with_reuse_segments for its own store"
                        .to_string(),
                )
            } else {
                storage.log_reuse_segments(cfg.log_reuse_segments)
            };
            if let Err(why) = refused {
                note(&mut notes, "log_reuse_segments", why);
            }
        }
        let threads = match cfg.follower_threads {
            0 => (cfg.partitions as usize).clamp(1, AUTO_FOLLOWER_THREADS),
            threads => threads,
        };
        if group.is_some() && observer_worker.is_some() {
            return bad("observer_worker is supported on single-node runtimes only");
        }
        if let Some(make) = wal_archive_callback {
            if group.is_some() {
                return bad(
                    "wal_archive_callback applies to single-node WAL storage; replicated groups \
                     use GroupConfig::archive",
                );
            }
            storage
                .set_wal_archive_callback(make)
                .map_err(RuntimeError::Config)?;
        }
        let aux_root_dir = storage.root_dir();
        let storage_root_path = storage.filesystem_path().map(Path::to_path_buf);
        let storage_watermark = build_runtime_watermark(
            &cfg,
            storage_root_path.as_deref(),
            disk_usage_source,
            blob_cache_evictors,
        )?;
        if let Some(setup) = group {
            let Some(clone_hooks) = setup.clone_hooks else {
                return bad("the hooks were replaced after the group was set: call group() last");
            };
            let mut min_election_ns = u64::MAX;
            for part in 0..cfg.partitions.max(1) {
                let mut rc = zr_cluster::Config::new(
                    setup.cfg.cluster_id,
                    part,
                    setup.cfg.me,
                    setup.cfg.replicas,
                    0,
                );
                rc.erase_deadline = cfg.erase_deadline_ns();
                (setup.cfg.tune)(&mut rc);
                min_election_ns = min_election_ns.min(rc.election_timeout);
            }
            setup
                .links
                .bound_failure_detection(Duration::from_nanos(min_election_ns / 2));
            let mut runtime = crate::group::start(crate::group::Start {
                app,
                cfg,
                storage,
                hooks,
                clone_hooks,
                views,
                state_views,
                sinks,
                blobs,
                clock,
                group: setup.cfg,
                placement,
                idem_deriver,
                told,
                links: setup.links,
                threads,
                lease,
                notes: &mut notes,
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
            })?;
            let watch = crate::watch::spawn(
                &runtime
                    .lease
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
                &runtime.shared,
            )
            .map_err(RuntimeError::Thread)?;
            runtime.workers.push(watch);
            note_refused(&runtime, &notes);
            note_refused(&runtime, &settle_memory(&runtime.shared.cfg));
            return Ok(runtime);
        }
        // Uploads are staged only for an application that says which blobs
        // its facts name, and only in a store that stages. Otherwise every
        // upload is kept for good, as it always was.
        let staging = A::TRACKS_BLOBS && blobs.as_ref().is_some_and(|store| store.stages());
        // No record is stamped earlier than the latest time a sweep removed
        // blobs before, so that a fact stamped at or before the expiry of a
        // blob that was swept can never be decided again, whatever the
        // clock says after a restart (D435).
        let swept = match &blobs {
            Some(store) => store.swept().map_err(RuntimeError::Storage)?,
            None => Timestamp(0),
        };
        let pins = staging.then(|| Arc::new(BlobPins::new(cfg.partitions)));
        // The pin followers on one follower thread share a handle onto the
        // store. They are taken before the blob workers take theirs.
        let mut pin_stores: Vec<SharedBlobStore> = Vec::new();
        if let Some(store) = blobs.as_ref().filter(|_| staging) {
            for _ in 0..threads.min(cfg.partitions as usize) {
                let Some(handle) = store.share() else {
                    return bad(
                        "the blob store stages, but gives no handle for pinning blobs: \
                                that takes one for each follower thread besides the blob workers'",
                    );
                };
                pin_stores.push(Arc::new(Mutex::new(handle)));
            }
        }

        // The scrub's rate is shared evenly by the partitions' logs and the
        // blob store.
        let scrub_shares = u64::from(cfg.partitions) + u64::from(blobs.is_some());
        let mut waiting = WaitingParts::<A>(Vec::new());
        let mut unspawned = Vec::new();
        let mut opened_floors = Vec::with_capacity(cfg.partitions as usize);
        let mut open_readers = Vec::with_capacity(cfg.partitions as usize);
        let mut followers = Vec::new();
        let mut lag_tables = Vec::new();
        let mut seen_sinks = BTreeSet::new();
        let mut seen_views = BTreeSet::new();
        let mut senders = Vec::new();
        let mut stamps = Vec::new();
        let mut halts = Vec::new();
        let mut log_reader_factories = Vec::with_capacity(cfg.partitions as usize);
        // The damage each partition's log kept at its open, which the
        // partition's snapshot covers: reported once the partitions are made.
        let mut covered = Vec::new();
        let mut cuts = Vec::new();
        // For an application with tables, what each partition's threads
        // share and the ends each is given.
        let link_cfg = TablesConfig::new(&cfg, &*app, &clock);
        let (disk_ctx, view_pool) = if !app.tables().is_empty()
            && let Some(base_disk_cfg) = &cfg.disk_state
        {
            let Some(device_dir) = storage.state_device_dir()? else {
                return bad("disk_state requires storage with a state device directory");
            };
            let effective_snapshot_every = cfg.effective_disk_snapshot_every(base_disk_cfg);
            let stated_device_rate = base_disk_cfg.stated_device_rate.or(cfg.device_rate);
            let init_limit = base_disk_cfg
                .block_cache_bytes
                .unwrap_or(1 << 30)
                .min(base_disk_cfg.cache_account_bytes);
            let block_cache = Arc::new(BlockCache::new(
                init_limit,
                base_disk_cfg.cache_shards.max(1),
            ));
            let cache_tracker = Arc::new(SharedCacheTracker::new());
            let counters = Arc::new(DeviceCounters::default());
            let wall_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            let pool = Arc::new(ViewPool::for_device_rate(
                stated_device_rate.unwrap_or(PROVISIONAL_RATE_CAP_BPS),
                cfg.view_pool_bytes,
            ));
            (
                Some(DiskOpenCtx {
                    base: base_disk_cfg.clone(),
                    effective_snapshot_every,
                    stated_device_rate,
                    device_dir,
                    block_cache,
                    cache_tracker,
                    counters,
                    clock: clock.clone(),
                    wall_ms,
                    sealing: disk_state_sealing,
                }),
                Some(pool),
            )
        } else {
            (None, None)
        };
        let state_view_resources = build_state_view_resources(
            &cfg,
            disk_ctx.as_ref().map(|c| &c.block_cache),
            !state_views.is_empty(),
            &clock,
        );
        bind_state_views(&mut views, state_views, state_view_resources.as_ref());
        let mut device_state: Option<Arc<SharedDeviceState>> = None;
        let mut tables_shared = Vec::new();
        let mut part_tables = Vec::new();
        let mut loader_parts = Vec::new();
        let mut initial_versions: Vec<Option<Arc<dyn StateVersion>>> = Vec::new();
        let view_stores: Arc<[ViewEntry]> = views
            .iter()
            .map(|_| ViewEntry::new(cfg.partitions))
            .collect::<Vec<_>>()
            .into();
        let mut views_start = OpenedViewsStart::default();
        for partition in 0..cfg.partitions {
            let failed = |error| RuntimeError::Partition { partition, error };
            let engine_cfg = EngineConfig {
                partition,
                partition_rule: rule,
                ..cfg.engine.clone()
            };
            let (meta, local_tx) = if let (true, Some(first)) = (cfg.local_memory, cfg.pin_from) {
                // Make the application's hooks on the starting thread so any
                // thread they spawn keeps the starting thread's affinity, not
                // the partition's single-core pin.
                let partition_hooks = hooks(partition);
                let core = first + partition as usize;
                let before = zr_io::mem::private_regions();
                let (opened_tx, opened_rx) = std_mpsc::sync_channel::<LocalOpenResult<A>>(1);
                let (init_tx, init_rx) = std_mpsc::sync_channel::<PartInit<A>>(1);
                let app_for_part = app.clone();
                let pins_for_part = pins.clone();
                let disk_for_part = disk_ctx.clone();
                let observer_for_part = observer.clone();
                let observer_decryptor_for_part = observer_decryptor.clone();
                let request_queue = cfg.request_queue;
                let profile = cfg.profile;
                let bell = cfg.bell;
                let huge_pages = cfg.huge_pages;
                let mut moved_storage = storage;
                let timer_factory_for_part = disk_timer_wheel.map(|tw_cfg| {
                    build_timer_store_factory(
                        aux_root_dir.clone(),
                        clock.clone(),
                        partition,
                        tw_cfg,
                    )
                });
                let idem_factory_for_part = ttl_idempotency.map(|idem_cfg| {
                    build_idem_store_factory(
                        aux_root_dir.clone(),
                        clock.clone(),
                        partition,
                        idem_cfg,
                    )
                });
                let handle = lease
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .spawn(&format!("zr-part-{partition}"), Some(core), move || {
                        // Install ring-worker affinity and doorbell before the
                        // log opens, in case opening creates a ring on this
                        // thread.
                        if profile == Profile::Latency {
                            zr_io::keep_ring_workers_on(zr_io::thread::unpinned_kept_on());
                        }
                        if bell {
                            let _ = zr_io::Doorbell::install();
                        }
                        let opened = catch_unwind(AssertUnwindSafe(|| {
                            let OpenedPart { engine, rx, meta } = open_partition_state(
                                &mut *moved_storage,
                                partition,
                                app_for_part,
                                || partition_hooks,
                                engine_cfg,
                                swept,
                                pins_for_part.as_deref(),
                                request_queue,
                                disk_for_part.as_ref(),
                                observer_for_part,
                                observer_decryptor_for_part,
                                timer_factory_for_part,
                                idem_factory_for_part,
                            )?;
                            let touch_note = touch_local(before, huge_pages);
                            Ok((engine, rx, meta, touch_note))
                        }));
                        let (mut engine, rx) = match opened {
                            Ok(Ok((engine, rx, meta, touch_note))) => {
                                if opened_tx
                                    .send(Ok((moved_storage, Ok((meta, touch_note)))))
                                    .is_err()
                                {
                                    return;
                                }
                                (engine, rx)
                            }
                            Ok(Err(err)) => {
                                let _ = opened_tx.send(Ok((moved_storage, Err(err))));
                                return;
                            }
                            Err(payload) => {
                                let _ = opened_tx.send(Err(payload));
                                return;
                            }
                        };
                        while let Ok(msg) = init_rx.recv() {
                            match msg {
                                PartInit::Reader(reply) => {
                                    let _ = reply.send(engine.reader());
                                }
                                PartInit::Run {
                                    shared,
                                    tables,
                                    initial_version,
                                    run,
                                    history,
                                } => {
                                    if let Some(version) = initial_version {
                                        let _ = engine.take_version(version);
                                    }
                                    engine.set_run(run, history);
                                    let part =
                                        Partition::new(partition, shared.clone(), engine, rx)
                                            .with_tables(tables.map(|t| *t));
                                    part.run();
                                    // The log is dropped with the partition: no write
                                    // of it is outstanding any more, whatever the
                                    // partition last noted.
                                    shared.parts[partition as usize].stall.end();
                                    return;
                                }
                            }
                        }
                    })
                    .map_err(|e| RuntimeError::starting(partition, e))?;
                match opened_rx.recv() {
                    Ok(Ok((returned, Ok((meta, touch_note))))) => {
                        storage = returned;
                        let reader_tx = init_tx.clone();
                        waiting.0.push((init_tx, handle));
                        if let Some(why) = touch_note {
                            note(&mut notes, "local_memory", why);
                        }
                        (meta, Some(reader_tx))
                    }
                    Ok(Ok((_returned, Err(err)))) => {
                        handle.join();
                        return Err(err);
                    }
                    Ok(Err(payload)) => {
                        handle.join();
                        drop(waiting);
                        resume_unwind(payload);
                    }
                    Err(_) => {
                        handle.join();
                        return Err(RuntimeError::Thread(std::io::Error::other(format!(
                            "partition {partition} thread ended while opening"
                        ))));
                    }
                }
            } else {
                let OpenedPart { engine, rx, meta } = open_partition_state(
                    &mut *storage,
                    partition,
                    app.clone(),
                    || hooks(partition),
                    engine_cfg,
                    swept,
                    pins.as_deref(),
                    cfg.request_queue,
                    disk_ctx.as_ref(),
                    observer.clone(),
                    observer_decryptor.clone(),
                    disk_timer_wheel.map(|tw_cfg| {
                        build_timer_store_factory(
                            aux_root_dir.clone(),
                            clock.clone(),
                            partition,
                            tw_cfg,
                        )
                    }),
                    ttl_idempotency.map(|idem_cfg| {
                        build_idem_store_factory(
                            aux_root_dir.clone(),
                            clock.clone(),
                            partition,
                            idem_cfg,
                        )
                    }),
                )?;
                unspawned.push((engine, rx));
                (meta, None)
            };
            let OpenedPartMeta {
                tx,
                halt,
                reader_factory,
                first,
                open_floor,
                scrub,
                damage,
                cut,
                snapshots,
                snapshot,
                stamp,
                residency,
                tables_version,
                disk,
            } = meta;
            halts.push(halt);
            covered.push(damage);
            cuts.push(cut);
            opened_floors.push(open_floor);
            // What the followers use is made on the starting thread: they run
            // on the follower threads, off the partition's processor.
            let reader = || -> Result<Box<dyn LogReader>, RuntimeError> {
                if let Some(init_tx) = &local_tx {
                    let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
                    init_tx
                        .send(PartInit::Reader(reply_tx))
                        .map_err(|_| failed(LogError::Stopped.into()))?;
                    reply_rx
                        .recv()
                        .map_err(|_| failed(LogError::Stopped.into()))?
                        .map_err(|e| failed(e.into()))
                } else {
                    unspawned
                        .last()
                        .expect("partition engine opened on starting thread")
                        .0
                        .reader()
                        .map_err(|e| failed(e.into()))
                }
            };

            // Subscriptions that catch up share a few readers of their own,
            // so that they never wait on a snapshot or a view (D273).
            let factory = match reader_factory {
                Some(factory) => factory,
                None => shared_fallback_reader_factory(reader()?),
            };
            log_reader_factories.push(factory);
            open_readers.push(reader()?);
            let catch_up = (0..CATCH_UP_READERS)
                .map(|_| reader())
                .collect::<Result<Vec<_>, _>>()?;
            let mut part = PartFollowers::new(
                partition,
                CatchUpFollower::new(catch_up).with_partition_rule(rule),
            );
            part.scrub = scrub.and_then(|scrub| {
                crate::scrub::Paced::new(scrub, &cfg, scrub_shares, std::time::Instant::now())
            });
            let newest = if let Some(mut opened_disk) = disk {
                let Some(pool) = view_pool.clone() else {
                    return bad("missing shared view pool for disk_state");
                };
                let Some(residency) = residency else {
                    return bad("an application with tables is missing residency metadata");
                };
                let dev_state = match &device_state {
                    Some(existing) => Arc::clone(existing),
                    None => {
                        let Some(dctx) = disk_ctx.as_ref() else {
                            return bad("missing disk open context for disk_state");
                        };
                        let created = SharedDeviceState::with_scrubber(
                            *opened_disk.store.rate_monitor().record(),
                            cfg.scrub_rate,
                            cfg.scrub_interval,
                            opened_disk.store.reads(),
                            Arc::clone(opened_disk.store.counters()),
                        );
                        created
                            .start_merge_pool(
                                dctx.base.explicit_merge_threads,
                                kept,
                                opened_disk.store.settings().piece_bytes,
                                opened_disk.store.reads(),
                                Arc::clone(&dctx.counters),
                                dctx.base.adopt_existing,
                            )
                            .map_err(RuntimeError::Thread)?;
                        device_state = Some(Arc::clone(&created));
                        created
                    }
                };
                let _ =
                    dev_state.seed_from(opened_disk.store.rate_monitor_mut().record_mut(), &pool);
                let part_sealing = opened_disk.store.sealing().cloned();
                dev_state.register_merge_partition(
                    partition,
                    opened_disk.store.dir().clone(),
                    opened_disk.store.settings().clone(),
                    Arc::clone(opened_disk.store.cache()),
                    part_sealing.clone(),
                );
                let head_disk = opened_disk.store.disk_version();
                let cp_disk = (!opened_disk.store.levels().kept_seals().is_empty())
                    .then(|| opened_disk.store.checkpoint_version());
                let export_limit = cfg
                    .export_bytes
                    .unwrap_or_else(|| default_export_bytes(opened_disk.store.live_run_bytes()));
                let initial_health = opened_disk.store.health();
                let (link, _view_dir, head_view_ver) = load::link_disk(
                    residency,
                    &head_disk,
                    cp_disk.as_ref(),
                    partition,
                    opened_disk.state_dir,
                    pool.clone(),
                    export_limit,
                    opened_disk.cache_tracker,
                    dev_state,
                    initial_health,
                    part_sealing,
                    &link_cfg,
                );
                let pid = u64::from(partition);
                let live_ids: BTreeSet<_> = opened_disk
                    .store
                    .levels()
                    .installed()
                    .file_ids()
                    .into_iter()
                    .collect();
                pool.update_live_files(pid, live_ids);
                opened_disk
                    .store
                    .set_reader_pins(link.follower.collect_disk_pins());
                if let Some(dlink) = link.follower.disk_link() {
                    let oldest_kept = opened_disk
                        .store
                        .levels()
                        .kept_seals()
                        .first()
                        .map_or(0, |s| s.boundary);
                    dlink.set_scrub_pins_handle(opened_disk.store.scrub_pins());
                    dlink.update_scrub_target(
                        opened_disk.store.scrub_target(u64::from(partition)),
                        oldest_kept,
                    );
                }
                let newest_cp = opened_disk
                    .store
                    .levels()
                    .kept_seals()
                    .last()
                    .map_or(opened_disk.recovered_lsn, |seal| Lsn(seal.position));
                part.initial_snapshot = newest_cp;
                part.disk_standby = Some(DiskStandby::new(
                    partition,
                    opened_disk.core,
                    opened_disk.store,
                    reader()?,
                    &cfg,
                    clock.now(),
                ));
                part.tables = Some(link.follower);
                tables_shared.push(Some(link.shared));
                part_tables.push(Some(link.partition));
                loader_parts.push(link.loader);
                let head_dyn: Arc<dyn StateVersion> = head_view_ver;
                initial_versions.push(Some(head_dyn));
                newest_cp
            } else {
                if let Some(store) = snapshots.filter(|_| cfg.snapshot_every > 0) {
                    // The copy that snapshots are taken from starts from what is
                    // on disk, never from the live partition: a copy of the live
                    // partition would claim a snapshot that does not exist.
                    let standby_timer_factory = disk_timer_wheel.map(|tw_cfg| {
                        build_timer_store_factory(
                            aux_root_dir.clone(),
                            clock.clone(),
                            partition,
                            tw_cfg,
                        )
                    });
                    let standby_idem_factory = ttl_idempotency.map(|idem_cfg| {
                        build_idem_store_factory(
                            aux_root_dir.clone(),
                            clock.clone(),
                            partition,
                            idem_cfg,
                        )
                    });
                    let mut core = match &snapshot {
                        Some((lsn, bytes)) => Core::restore_with_aux_factories(
                            app.clone(),
                            partition,
                            cfg.engine.idem_entries,
                            cfg.engine.idem_bytes,
                            *lsn,
                            bytes,
                            standby_timer_factory,
                            standby_idem_factory,
                        )
                        .map_err(failed)?,
                        None => {
                            let mut c = Core::new(
                                app.clone(),
                                partition,
                                cfg.engine.idem_entries,
                                cfg.engine.idem_bytes,
                            );
                            if let Some(factory) = standby_timer_factory {
                                let _ = c.set_disk_timer_wheel_factory(factory);
                            }
                            if let Some(factory) = standby_idem_factory {
                                let _ = c.set_ttl_idempotency_factory(factory);
                            }
                            c
                        }
                    };
                    core.set_partition_rule(rule);
                    core.set_idem_legacy_max_records(
                        cfg.engine.effective_idem_legacy_max_records(),
                    );
                    let snap_dir = open_single_node_snap_dir(aux_root_dir.as_ref(), partition);
                    if snapshot.is_some()
                        && let Some(ref dir) = snap_dir
                    {
                        core.load_pending_erasures(
                            Arc::clone(dir),
                            zr_engine::DEFAULT_SPILL_THRESHOLD_BYTES,
                        )
                        .map_err(failed)?;
                    }
                    let mut standby = Replica::new(core, reader()?, store, cfg.snapshot_every);
                    if let Some(dir) = snap_dir {
                        standby =
                            standby.with_pending_dir(dir, zr_engine::DEFAULT_SPILL_THRESHOLD_BYTES);
                    }
                    part.replica = Some(standby);
                }
                let newest = snapshot.as_ref().map_or(Lsn::ZERO, |(lsn, _)| *lsn);
                part.initial_snapshot = newest;
                drop(snapshot);
                match load::link(residency, tables_version, partition, &link_cfg) {
                    Some(Err(why)) => return bad(why),
                    Some(Ok(link)) => {
                        // The standby writes the store and publishes its
                        // versions, and saves it with the snapshots.
                        if part.replica.is_none() {
                            return bad(
                                "an application with tables needs a snapshot store: its standby \
                                 saves the store of its tables with the snapshots",
                            );
                        }
                        part.tables = Some(link.follower);
                        tables_shared.push(Some(link.shared));
                        part_tables.push(Some(link.partition));
                        loader_parts.push(link.loader);
                    }
                    None => {
                        tables_shared.push(None);
                        part_tables.push(None);
                    }
                }
                initial_versions.push(None);
                newest
            };
            let mut part_has_pin_capable = false;
            for (at, make) in views.iter_mut().enumerate() {
                let (projection, store) = make(partition)?;
                let view_name = projection.name().to_string();
                seen_views.insert(view_name.clone());
                let view_cap = cfg.effective_view_cap(&view_name);
                let (store, cell, out_of_service) = open_view(
                    partition,
                    &view_name,
                    store,
                    first,
                    Some(open_floor.0),
                    view_cap.is_some(),
                    &mut views_start,
                    &mut part_has_pin_capable,
                )?;
                view_stores[at].set_slot(partition, view_name, store.clone());
                part.push_view(
                    Box::new(ViewFollower::new(
                        app.clone(),
                        partition,
                        projection,
                        store,
                        reader()?,
                    )),
                    cell,
                    view_cap,
                    out_of_service,
                    None,
                );
            }
            if part_has_pin_capable {
                views_start.pin_capable_partitions =
                    views_start.pin_capable_partitions.saturating_add(1);
            }
            for make in sinks.iter_mut() {
                let sink = make(partition);
                let name = sink.name().to_string();
                seen_sinks.insert(name.clone());
                let cap = cfg.effective_sink_cap(&name);
                // A single-node runtime always leads, even for sinks marked
                // `SinkMode::LeaderOnly`. A sink behind `first` is offered
                // `SinkEvent::ReseedRequired` before `Behind` is returned.
                let follower = open_sink(partition, sink, reader()?, first, newest, None)?;
                part.push_other(FollowerKind::Sink, Box::new(follower), cap, false);
            }
            if let Some(ref root) = storage_root_path {
                part.log_free_dir = zr_io::StdDir::open(
                    root.join(format!("p{partition:04}")),
                    StdOptions::default(),
                )
                .ok()
                .map(|d| d as Arc<dyn Dir>);
            }
            if let Some(pins) = &pins {
                // Before the partition writes anything: a checkpoint the
                // log no longer reaches is saved where it does.
                let follower = BlobPinFollower::new(
                    app.clone(),
                    partition,
                    pin_stores[partition as usize % threads].clone(),
                    reader()?,
                    pins.clone(),
                    first,
                )
                .map_err(failed)?
                .with_partition_rule(rule);
                part.push_other(FollowerKind::BlobPins, Box::new(follower), None, false);
            }
            if erase_key_store.is_some() {
                let meta_dir = match &storage_root_path {
                    Some(root) => {
                        let pdir = root.join(format!("p{partition:04}"));
                        zr_io::StdDir::open(pdir, StdOptions::default())
                            .ok()
                            .map(|d| d as Arc<dyn Dir>)
                    }
                    None => None,
                };
                let gate_reader = reader()?;
                let mut gate = crate::erasure::RuntimeErasureGate::open(
                    partition,
                    cfg.erase_deadline_ns(),
                    meta_dir,
                    erase_key_store.clone(),
                    &*clock,
                    Arc::new(AtomicU64::new(0)),
                )?;
                gate.reconcile_boot(gate_reader.last(), &*clock);
                let max_erased = Lsn(gate.max_erasure_lsn_shared().load(Ordering::Acquire));
                if let Some(standby) = part.replica.as_mut()
                    && max_erased > standby.settled()
                    && standby.newest() >= max_erased
                {
                    let _ = standby.settle_newest().map_err(failed)?;
                }
                part.erasure_gate = Some((gate, gate_reader));
            }
            let lag = part.init_lag(reader()?, cfg.follower_slow_after, Instant::now());
            if cfg.has_any_lag_cap() && !lag.can_measure_bytes() {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}: follower lag caps require a log reader that reports \
                     held bytes"
                )));
            }
            followers.push(part);
            lag_tables.push(lag);
            senders.push(tx);
            stamps.push(stamp);
        }
        check_sink_caps(&cfg.max_follower_lag_bytes, &seen_sinks)?;
        check_view_caps(&cfg.max_view_lag_bytes, &seen_views)?;
        check_sink_modes(&cfg.sink_modes, &seen_sinks)?;

        // Single-node run token and book: draw one non-zero nonce, test each
        // partition's floor in parallel against earlier booked runs, save the
        // new book before any partition serves, and install each engine's line.
        let nonce =
            draw_run_nonce_from(&mut fill).map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
        let (part_runs, run_book) = record_runs(
            &mut *storage,
            &opened_floors,
            &mut open_readers,
            nonce,
            cfg.engine.durability,
        )?;
        drop(open_readers);

        // Each partition's stall is watched through its engine's stamp,
        // which the engine clears as each write ends.
        let parts: Vec<PartShared<A>> = senders
            .into_iter()
            .zip(stamps)
            .map(|(tx, stamp)| PartShared::new(tx, Stall::over(stamp)))
            .collect();
        for (part, damage) in parts.iter().zip(covered) {
            if let Some(damage) = damage {
                part.scrub.count_damage(damage);
            }
        }
        for (part, cut) in parts.iter().zip(cuts) {
            if let Some(cut) = cut {
                let _ = part.log_cut.set(cut);
            }
        }
        for (part, halt) in parts.iter().zip(halts) {
            if let Some(halt) = halt {
                let _ = part.halt.set(halt);
            }
        }
        for (part, lag) in parts.iter().zip(lag_tables) {
            part.set_follower_lag(Some(lag));
        }
        for (part, factory) in parts.iter().zip(log_reader_factories) {
            part.set_log_reader(Some(factory));
        }
        // Each blob worker has a handle of its own onto the store, as many
        // as the store gives, up to `blob_workers`.
        let mut blob_stores: Vec<Box<dyn BlobStore>> = blobs.into_iter().collect();
        while blob_stores.len() < cfg.blob_workers {
            match blob_stores.first().and_then(|first| first.share()) {
                Some(more) => blob_stores.push(more),
                None => break,
            }
        }
        let blob_shared = (!blob_stores.is_empty()).then(|| {
            BlobShared::new(
                mpsc::channel(cfg.blob_queue),
                blob_stores.len(),
                cfg.max_blob,
            )
        });
        let view_pin_warning =
            views_start.pin_space_warning(cfg.view_pin_bytes, storage.free_bytes());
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
            storage_not_local: storage.not_local(),
            run_book,
            views: view_stores,
            shutdown: AtomicBool::new(false),
            workers_stop: AtomicBool::new(false),
            follower_errors: Mutex::new(views_start.follower_errors),
            views_out_of_service: std::sync::atomic::AtomicU64::new(
                views_start.views_out_of_service,
            ),
            view_pins_dropped: std::sync::atomic::AtomicU64::new(0),
            view_marks_cleared: views_start.view_marks_cleared,
            view_pin_notes: Mutex::new(Vec::new()),
            view_pin_warning,
            follower_threads: threads.min(cfg.partitions as usize),
            followers_by: OnceLock::new(),
            left_running: lease
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .left(),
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
                if let Some(dev) = device_state {
                    let _ = cell.set(dev);
                }
                cell
            },
            view_pool: {
                let cell = OnceLock::new();
                if let Some(pool) = view_pool {
                    let _ = cell.set(pool);
                }
                cell
            },
            state_view_resources,
            node_id: None,
            event_sink: cfg.event_sink.as_arc().cloned(),
            cfg,
            system: Arc::new(SystemShared::new(0)),
        });
        shared.bind_part_event_sinks();
        if shared.event_sink.is_some() {
            for (partition, view, reason) in shared
                .follower_errors
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
            {
                shared.emit_event(
                    EventLevel::Error,
                    Some(*partition),
                    EventKind::ViewOutOfService { view, reason },
                );
            }
        }
        for (part, tables) in shared.parts.iter().zip(tables_shared) {
            if let Some(tables) = tables {
                let _ = part.set_tables(Some(tables));
            }
        }

        let mut runtime = Runtime {
            shared: shared.clone(),
            partitions: Vec::new(),
            workers: Vec::new(),
            links: None,
            lease,
            admin_queue: None,
            admin_handle: None,
            admin_thread: None,
            observer_worker: None,
            down: false,
        };
        note_refused(&runtime, &notes);
        let thread = RuntimeError::Thread;
        if !waiting.0.is_empty() {
            for ((((tx, handle), tables), initial_version), (run, history)) in waiting
                .0
                .drain(..)
                .zip(part_tables)
                .zip(initial_versions)
                .zip(part_runs)
            {
                let _ = tx.send(PartInit::Run {
                    shared: shared.clone(),
                    tables: tables.map(Box::new),
                    initial_version,
                    run,
                    history,
                });
                runtime.partitions.push(handle);
            }
        } else {
            for (partition, ((((mut engine, rx), tables), initial_version), (run, history))) in
                unspawned
                    .into_iter()
                    .zip(part_tables)
                    .zip(initial_versions)
                    .zip(part_runs)
                    .enumerate()
            {
                if let Some(version) = initial_version {
                    let _ = engine.take_version(version);
                }
                engine.set_run(run, history);
                let core = shared.cfg.pin_from.map(|first| first + partition);
                let part = Partition::new(partition as PartitionId, shared.clone(), engine, rx)
                    .with_tables(tables);
                let after = shared.clone();
                let handle = runtime
                    .lease
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .spawn(&format!("zr-part-{partition}"), core, move || {
                        part.run();
                        // The log is dropped with the partition: no write of it
                        // is outstanding any more, whatever the partition last
                        // noted.
                        after.parts[partition].stall.end();
                    })
                    .map_err(|e| RuntimeError::starting(partition as PartitionId, e))?;
                runtime.partitions.push(handle);
            }
        }
        // Every partition has a follower thread, if only to catch
        // subscriptions up. One with nothing else to do sleeps until it is
        // handed something.
        let mut groups: Vec<Vec<PartFollowers<A>>> = (0..threads).map(|_| Vec::new()).collect();
        for (at, part) in followers.into_iter().enumerate() {
            groups[at % threads].push(part);
        }
        for (at, group) in groups.into_iter().enumerate() {
            if group.is_empty() {
                continue;
            }
            let shared = shared.clone();
            let handle = runtime
                .lease
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .spawn(&format!("zr-follow-{at}"), None, move || {
                    follow::run(shared, group)
                })
                .map_err(thread)?;
            runtime.workers.push(handle);
        }
        // The loaders of an application with tables: each serves the
        // partitions whose number leaves its own when divided by how many
        // there are.
        load::spawn(
            &runtime
                .lease
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            &shared,
            loader_parts,
            &mut runtime.workers,
        )
        .map_err(thread)?;
        for (index, blobs) in blob_stores.into_iter().enumerate() {
            let shared = shared.clone();
            let handle = runtime
                .lease
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .spawn(&format!("zr-blobs-{index}"), None, move || {
                    blob::run(shared, index, blobs)
                })
                .map_err(thread)?;
            runtime.workers.push(handle);
        }
        let watch = crate::watch::spawn(
            &runtime
                .lease
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            &shared,
        )
        .map_err(thread)?;
        runtime.workers.push(watch);
        if let Some((tap, downstream, obs_cfg)) = observer_worker {
            let worker = runtime
                .spawn_observer_worker("zr-observer", tap, downstream, obs_cfg)
                .map_err(|error| RuntimeError::Log {
                    partition: 0,
                    error,
                })?;
            runtime.observer_worker = Some(worker);
        }
        // Last, so that every thread's stack is there to be touched.
        note_refused(&runtime, &settle_memory(&shared.cfg));
        Ok(runtime)
    }
}

fn open_single_node_snap_dir(
    root: Option<&Arc<dyn Dir>>,
    partition: PartitionId,
) -> Option<Arc<dyn Dir>> {
    let root = root?;
    let pdir = root.open_subdir(&format!("p{partition:04}")).ok()??;
    pdir.open_subdir("snap").ok()?
}

/// Settings that were refused at a start, each named, with why.
pub(crate) type Notes = Vec<(&'static str, String)>;

/// Notes that `setting` was refused, unless it was already.
pub(crate) fn note(notes: &mut Notes, setting: &'static str, why: String) {
    if !notes.iter().any(|(named, _)| *named == setting) {
        notes.push((setting, why));
    }
}

/// Names each refused setting in the runtime's health.
fn note_refused<A: App>(runtime: &Runtime<A>, notes: &[(&'static str, String)]) {
    for (setting, why) in notes {
        runtime.shared.parts[0].note_refused(setting, why.clone());
    }
}

/// What the memory settings ask of the whole process, done at the end of a
/// start: huge pages offered for its large regions, then all of its private
/// writable memory touched, then all of it locked in. Returns what the
/// system refused.
fn settle_memory(cfg: &RuntimeConfig) -> Notes {
    let mut notes = Notes::new();
    if cfg.huge_pages || cfg.prefault {
        match zr_io::mem::private_regions() {
            Ok(regions) => {
                if cfg.huge_pages
                    && let Err(e) = zr_io::mem::offer_huge_pages(&regions)
                {
                    notes.push(("huge_pages", e.to_string()));
                }
                if cfg.prefault
                    && let Err(e) = zr_io::mem::populate(&regions)
                {
                    notes.push(("prefault", e.to_string()));
                }
            }
            Err(e) => {
                for (on, setting) in [(cfg.huge_pages, "huge_pages"), (cfg.prefault, "prefault")] {
                    if on {
                        notes.push((setting, e.to_string()));
                    }
                }
            }
        }
    }
    if cfg.lock_memory
        && let Err(e) = zr_io::mem::lock_all()
    {
        notes.push(("lock_memory", e.to_string()));
    }
    notes
}

fn build_runtime_watermark(
    cfg: &RuntimeConfig,
    fs_path: Option<&Path>,
    explicit_source: Option<Arc<dyn zr_wal::DiskUsageSource>>,
    evictors: Vec<Arc<dyn zr_blob::BlobCacheEvictor>>,
) -> Result<Option<Arc<RuntimeWatermarkState>>, RuntimeError> {
    let Some(wm_cfg) = cfg.storage_watermark else {
        return Ok(None);
    };
    let source: Arc<dyn zr_wal::DiskUsageSource> = match (explicit_source, fs_path) {
        (Some(source), _) => source,
        (None, Some(path)) => match wm_cfg.total_bytes {
            Some(total) => Arc::new(zr_wal::PathDiskUsage::for_directory_quota(
                path.to_path_buf(),
                total,
            )),
            None => Arc::new(
                zr_wal::PathDiskUsage::from_filesystem(path)
                    .map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?,
            ),
        },
        (None, None) => {
            return Err(RuntimeError::Config(
                "storage_watermark requires a filesystem-backed storage path or \
                 Builder::disk_usage_source"
                    .to_string(),
            ));
        }
    };
    let sample = source
        .sample()
        .map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
    let total_bytes = wm_cfg.total_bytes.unwrap_or(sample.total_bytes);
    let monitor_cfg = zr_wal::StorageWatermarkConfig {
        warn_pct: wm_cfg.warn_pct,
        shed_pct: wm_cfg.shed_pct,
        total_bytes,
        hysteresis_pct: wm_cfg.hysteresis_pct,
    };
    let monitor = Arc::new(
        zr_wal::StorageWatermarkMonitor::with_source(monitor_cfg, source)
            .map_err(|e| RuntimeError::Config(e.to_string()))?,
    );
    let mut evict_listeners = Vec::with_capacity(evictors.len());
    for evictor in evictors {
        let listener = Arc::new(BlobEvictingWatermarkListener::new(
            evictor,
            wm_cfg.evict_target_pct,
        ));
        monitor.add_listener(Arc::clone(&listener) as Arc<dyn zr_wal::StorageWatermarkListener>);
        evict_listeners.push(listener);
    }
    let _ = monitor
        .poll_source()
        .map_err(|e| RuntimeError::Storage(StoreError::Io(e)))?;
    Ok(Some(Arc::new(RuntimeWatermarkState {
        monitor,
        evict_listeners: evict_listeners.into_boxed_slice(),
        poll_interval: wm_cfg.poll_interval,
    })))
}

/// Shared node-wide handles passed into each partition open when `disk_state`
/// is enabled on a single-node runtime.
#[derive(Clone)]
struct DiskOpenCtx {
    base: DiskStoreConfig,
    effective_snapshot_every: u64,
    stated_device_rate: Option<u64>,
    device_dir: Arc<dyn Dir>,
    block_cache: Arc<BlockCache>,
    cache_tracker: Arc<SharedCacheTracker>,
    counters: Arc<DeviceCounters>,
    clock: Arc<dyn Clock>,
    wall_ms: u64,
    sealing: Option<zr_state::DiskStoreSealing>,
}

/// Recovered disk-backed standby state returned by `open_partition_state`.
struct OpenedDiskState<A: App> {
    state_dir: Arc<dyn Dir>,
    store: DiskStore,
    core: Core<A>,
    recovered_lsn: Lsn,
    cache_tracker: Arc<SharedCacheTracker>,
}

fn disk_open_error(err: DiskOpenError) -> RuntimeError {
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

/// Metadata returned by opening a single-node partition before followers and
/// `Shared` are constructed.
struct OpenedPartMeta<A: App> {
    tx: mpsc::Sender<Request<A>>,
    halt: Option<LogHalt>,
    reader_factory: Option<LogReaderFactory>,
    first: Lsn,
    open_floor: (Lsn, u64, bool, Lsn),
    scrub: Option<Box<dyn Scrub>>,
    damage: Option<ScrubDamage>,
    /// What the open of the log cut off beyond a batch it took for a torn
    /// write, for health.
    cut: Option<OpenCut>,
    snapshots: Option<Box<dyn SnapshotStore>>,
    snapshot: Option<(Lsn, Vec<u8>)>,
    stamp: Arc<CachePadded<AtomicU64>>,
    residency: Option<Arc<Residency>>,
    tables_version: Option<Arc<dyn StateVersion>>,
    disk: Option<OpenedDiskState<A>>,
}

/// Result returned by a pinned partition thread after opening its partition.
type LocalOpenResult<A> = Result<
    (
        Box<dyn Storage>,
        Result<(OpenedPartMeta<A>, Option<String>), RuntimeError>,
    ),
    Box<dyn Any + Send>,
>;

/// Messages sent from the starting thread to a pinned partition thread before
/// its run loop begins.
enum PartInit<A: App> {
    Reader(std_mpsc::SyncSender<Result<Box<dyn LogReader>, LogError>>),
    Run {
        shared: Arc<Shared<A>>,
        tables: Option<Box<PartitionTables<A>>>,
        initial_version: Option<Arc<dyn StateVersion>>,
        run: Run,
        history: RunHistory,
    },
}

/// One single-node partition opened before its followers and `Shared` exist.
struct OpenedPart<A: App, H: Hooks<A>> {
    engine: Engine<A, Stamped<A>, H>,
    rx: mpsc::Receiver<Request<A>>,
    meta: OpenedPartMeta<A>,
}

/// Pinned partition threads waiting for `Shared`. Dropping the guard on any
/// early error closes every channel and joins every thread so the storage lock
/// is released before `Builder::start` returns.
struct WaitingParts<A: App>(Vec<(std_mpsc::SyncSender<PartInit<A>>, Thread)>);

impl<A: App> Drop for WaitingParts<A> {
    fn drop(&mut self) {
        for (tx, thread) in self.0.drain(..) {
            drop(tx);
            thread.join();
        }
    }
}

/// Peeks the highest durably sealed checkpoint or snapshot position on disk
/// (best-effort, ignoring unreadable or missing state so `Log::damage_at_open`
/// precedence is preserved) to pass as a strict WAL recovery floor.
fn peek_partition_log_floor(
    storage: &mut dyn Storage,
    partition: PartitionId,
    durability: Durability,
    disk_ctx: Option<&DiskOpenCtx>,
) -> Lsn {
    if durability != Durability::Strict {
        return Lsn::ZERO;
    }
    if disk_ctx.is_some() {
        let Ok(Some(state_dir)) = storage.state_dir(partition) else {
            return Lsn::ZERO;
        };
        let Ok(listing) = zr_state::checkpoint::list_checkpoints(&*state_dir) else {
            return Lsn::ZERO;
        };
        for &b in listing.seals.iter().rev() {
            if let Ok((seal, _)) =
                zr_state::checkpoint::read_seal(&*state_dir, b, zr_state::run::Reads::ThroughCache)
            {
                return Lsn(seal.position);
            }
        }
        return Lsn::ZERO;
    }
    let Ok(Some(mut snaps)) = storage.snapshots(partition) else {
        return Lsn::ZERO;
    };
    snaps
        .latest_for(Lsn(1))
        .ok()
        .flatten()
        .map_or(Lsn::ZERO, |(lsn, _)| lsn)
}

pub(crate) fn build_timer_store_factory(
    root_dir: Option<Arc<dyn Dir>>,
    clock: Arc<dyn Clock>,
    partition: PartitionId,
    config: zr_state::TimerWheelConfig,
) -> zr_engine::TimerStoreFactory {
    static NEXT_AUX_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    Arc::new(move || {
        let spec = zr_state::timer_table_spec(config.table);
        let Some(ref root) = root_dir else {
            return Ok((
                Box::new(zr_state::MemStore::new(&[spec])) as Box<dyn zr_core::StateStore>,
                config,
            ));
        };
        let seq = NEXT_AUX_SEQ.fetch_add(1, Ordering::Relaxed);
        let aux_root = root.subdir("aux").map_err(StoreError::Io)?;
        let part_dir = aux_root
            .subdir(&format!("p{partition:04}-timers-{seq}"))
            .map_err(StoreError::Io)?;
        if let Ok(existing) = part_dir.list() {
            for name in existing {
                let _ = part_dir.remove(&name);
            }
        }
        let dev_dir = aux_root.subdir("dev").map_err(StoreError::Io)?;
        let tables = [spec];
        let settings = zr_state::disk::settings_for_tables(
            &tables,
            zr_state::Settings {
                block_size: 16 * 1024,
                table_bytes: 2 << 20,
                snapshot_every: u64::MAX / 2,
                tier_ratio: 6,
                ..zr_state::Settings::default()
            },
        );
        let dcfg = zr_state::DiskStoreConfig {
            settings,
            stated_device_rate: Some(4_000_000_000),
            device_measure: zr_state::merge::DeviceMeasureMode::Never,
            block_cache_bytes: Some(8 << 20),
            cache_account_bytes: 8 << 20,
            cache_shards: 8,
            log_reserve_bytes: 0,
            read_back_through_cache: true,
            run_merges_in_step: true,
            ..zr_state::DiskStoreConfig::default()
        };
        let wall_ms = clock.now() / 1_000_000;
        let store =
            zr_state::DiskStore::open(part_dir, dev_dir, &tables, dcfg, clock.clone(), wall_ms)
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
        Ok((Box::new(store) as Box<dyn zr_core::StateStore>, config))
    })
}

pub(crate) fn build_idem_store_factory(
    root_dir: Option<Arc<dyn Dir>>,
    clock: Arc<dyn Clock>,
    partition: PartitionId,
    config: zr_engine::TtlIdemConfig,
) -> zr_engine::IdemStoreFactory {
    static NEXT_IDEM_AUX_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    Arc::new(move || {
        let spec = zr_engine::idem_table_spec(config.table);
        let Some(ref root) = root_dir else {
            return Ok((
                Box::new(zr_state::MemStore::new(&[spec])) as Box<dyn zr_core::StateStore>,
                config,
            ));
        };
        let seq = NEXT_IDEM_AUX_SEQ.fetch_add(1, Ordering::Relaxed);
        let aux_root = root.subdir("aux").map_err(StoreError::Io)?;
        let part_dir = aux_root
            .subdir(&format!("p{partition:04}-idem-{seq}"))
            .map_err(StoreError::Io)?;
        if let Ok(existing) = part_dir.list() {
            for name in existing {
                let _ = part_dir.remove(&name);
            }
        }
        let dev_dir = aux_root.subdir("dev").map_err(StoreError::Io)?;
        let tables = [spec];
        let settings = zr_state::disk::settings_for_tables(
            &tables,
            zr_state::Settings {
                block_size: 16 * 1024,
                table_bytes: 4 << 20,
                snapshot_every: u64::MAX / 2,
                tier_ratio: 6,
                ..zr_state::Settings::default()
            },
        );
        let dcfg = zr_state::DiskStoreConfig {
            settings,
            stated_device_rate: Some(4_000_000_000),
            device_measure: zr_state::merge::DeviceMeasureMode::Never,
            block_cache_bytes: Some(8 << 20),
            cache_account_bytes: 8 << 20,
            cache_shards: 8,
            log_reserve_bytes: 0,
            read_back_through_cache: true,
            run_merges_in_step: true,
            ..zr_state::DiskStoreConfig::default()
        };
        let wall_ms = clock.now() / 1_000_000;
        let store =
            zr_state::DiskStore::open(part_dir, dev_dir, &tables, dcfg, clock.clone(), wall_ms)
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
        Ok((Box::new(store) as Box<dyn zr_core::StateStore>, config))
    })
}

#[allow(clippy::too_many_arguments)]
fn open_partition_state<A: App, H: Hooks<A>>(
    storage: &mut dyn Storage,
    partition: PartitionId,
    app: Arc<A>,
    make_hooks: impl FnOnce() -> H,
    engine_cfg: EngineConfig,
    swept: Timestamp,
    pins: Option<&BlobPins>,
    request_queue: usize,
    disk_ctx: Option<&DiskOpenCtx>,
    observer: Option<Arc<dyn WalObserver>>,
    observer_decryptor: Option<Arc<dyn crate::PayloadDecryptor>>,
    timer_factory: Option<zr_engine::TimerStoreFactory>,
    idem_factory: Option<zr_engine::IdemStoreFactory>,
) -> Result<OpenedPart<A, H>, RuntimeError> {
    let failed = |error| RuntimeError::Partition { partition, error };
    let log_floor = peek_partition_log_floor(storage, partition, engine_cfg.durability, disk_ctx);
    let mut log = storage.log_at_least(partition, log_floor)?;
    // Taken before the engine has the log: a shutdown that leaves the
    // partition's thread running halts it.
    let halt = log.halt_handle();
    // Views and sinks have to start from where the log still reaches back to.
    let first = log.first();
    // Made before the engine takes the log; run on the follower thread.
    let scrub = log.scrubber();
    // Damage the log's open kept rather than refuse to open. A start from a
    // snapshot that covers it goes on, and reports it; any other start is
    // refused with the error of an open that keeps nothing, also where the
    // snapshots cannot be read.
    let kept = log.damage_at_open();
    // Sealed batches the open cut off beyond a batch it took for a torn
    // write: a crash with several writes in flight, or damage at rest to an
    // acknowledged batch, which the open cannot tell apart. Reported in
    // health; the start goes on.
    let cut = log.cut_at_open();
    let refused = |error: RuntimeError| match &kept {
        Some(damage) => RuntimeError::Log {
            partition,
            error: damage.error(),
        },
        None => error,
    };
    if let Some(dctx) = disk_ctx {
        let Some(state_dir) = storage.state_dir(partition).map_err(refused)? else {
            return Err(RuntimeError::Config(
                "disk_state requires storage with per-partition state directories".to_string(),
            ));
        };
        cleanup_export_dir(&*state_dir)
            .map_err(|e| refused(RuntimeError::Storage(StoreError::Io(e))))?;
        let mut dcfg = dctx.base.clone();
        let frozen_max = dcfg.frozen_max.max(1);
        dcfg.settings.snapshot_every = dctx.effective_snapshot_every;
        dcfg.stated_device_rate = dctx.stated_device_rate;
        dcfg.in_group = false;
        dcfg.run_merges_in_step = false;
        let mut disk_store = DiskStore::open_with_shared_tracked_and_sealing(
            state_dir,
            dctx.device_dir.clone(),
            app.tables(),
            dcfg,
            dctx.clock.clone(),
            dctx.wall_ms,
            dctx.block_cache.clone(),
            dctx.counters.clone(),
            partition,
            dctx.cache_tracker.clone(),
            dctx.sealing.clone(),
        )
        .map_err(|e| refused(disk_open_error(e)))?;
        let state_dir = disk_store.dir().clone();
        let cp_lsn = disk_store.recovered_position();
        if let Some(damage) = &kept
            && !damage.covered(cp_lsn)
        {
            return Err(RuntimeError::Log {
                partition,
                error: damage.error(),
            });
        }
        let last = log.last();
        if cp_lsn > last {
            return Err(failed(EngineError::Snapshot(format!(
                "disk checkpoint was taken at {cp_lsn}, but the log ends at {last}"
            ))));
        }
        if first > cp_lsn.next() {
            return Err(failed(EngineError::Gap {
                expected: cp_lsn.next(),
                found: first,
            }));
        }
        let mut standby_core = if cp_lsn > Lsn::ZERO {
            let small = disk_store.recovered_small();
            if small.is_empty() {
                return Err(failed(EngineError::Snapshot(format!(
                    "disk checkpoint at {cp_lsn} is missing kernel state"
                ))));
            }
            Core::restore_with_aux_factories(
                app.clone(),
                partition,
                engine_cfg.idem_entries,
                engine_cfg.idem_bytes,
                cp_lsn,
                small,
                timer_factory.clone(),
                idem_factory.clone(),
            )
            .map_err(failed)?
        } else {
            let mut c = Core::new(
                app.clone(),
                partition,
                engine_cfg.idem_entries,
                engine_cfg.idem_bytes,
            );
            if let Some(ref factory) = timer_factory {
                let _ = c.set_disk_timer_wheel_factory(Arc::clone(factory));
            }
            if let Some(ref factory) = idem_factory {
                let _ = c.set_ttl_idempotency_factory(Arc::clone(factory));
            }
            c
        };
        let legacy_max = engine_cfg.effective_idem_legacy_max_records();
        standby_core.set_partition_rule(engine_cfg.partition_rule);
        standby_core.set_idem_legacy_max_records(legacy_max);
        let mut replay_err: Option<EngineError> = None;
        let mut small_buf = Vec::new();
        let replayed = log.replay(cp_lsn.next(), &mut |lsn, payload| {
            let Some(writer) = disk_store.record(lsn) else {
                let detail = "disk state store already holds this record".to_string();
                replay_err = Some(EngineError::Record {
                    lsn,
                    error: CodecError::new(detail.clone()),
                });
                return Err(LogError::Corrupt { lsn, detail });
            };
            if let Err(err) = standby_core.apply_record_to(lsn, payload, writer) {
                let detail = err.to_string();
                replay_err = Some(err);
                return Err(LogError::Corrupt { lsn, detail });
            }
            let small = if disk_store.will_freeze_checkpoint() {
                if !standby_core.snapshot_kernel(&mut small_buf) {
                    let detail = "application does not support kernel snapshots".to_string();
                    replay_err = Some(EngineError::Snapshot(detail.clone()));
                    return Err(LogError::Corrupt { lsn, detail });
                }
                small_buf.clone()
            } else {
                Vec::new()
            };
            let _ = disk_store.end_record(small);
            if disk_store.frozen_count() >= frozen_max {
                match disk_store.flush_next() {
                    Ok(_) | Err(StoreError::Full(_)) => {}
                    Err(err) => {
                        let detail = err.to_string();
                        replay_err = Some(EngineError::Snapshot(detail.clone()));
                        return Err(LogError::Corrupt { lsn, detail });
                    }
                }
            }
            Ok(())
        });
        if let Some(err) = replay_err {
            return Err(failed(err));
        }
        replayed.map_err(|e| failed(e.into()))?;
        if standby_core.applied() != last {
            return Err(failed(EngineError::Gap {
                expected: standby_core.applied().next(),
                found: last.next(),
            }));
        }
        let _ = disk_store.publish();
        let mut engine_core = if standby_core.applied() > Lsn::ZERO {
            if !standby_core.snapshot_kernel(&mut small_buf) {
                return Err(failed(EngineError::Snapshot(
                    "application does not support kernel snapshots".to_string(),
                )));
            }
            Core::restore_with_aux_factories(
                app,
                partition,
                engine_cfg.idem_entries,
                engine_cfg.idem_bytes,
                standby_core.applied(),
                &small_buf,
                timer_factory,
                idem_factory,
            )
            .map_err(failed)?
        } else {
            let mut c = Core::new(
                app,
                partition,
                engine_cfg.idem_entries,
                engine_cfg.idem_bytes,
            );
            if let Some(factory) = timer_factory {
                let _ = c.set_disk_timer_wheel_factory(factory);
            }
            if let Some(factory) = idem_factory {
                let _ = c.set_ttl_idempotency_factory(factory);
            }
            c
        };
        engine_core.set_idem_legacy_max_records(legacy_max);
        let damage = kept.map(|damage| damage.damage().clone());
        let partition_hooks = make_hooks();
        let mut engine: Engine<A, Stamped<A>, H> =
            Engine::from_core(engine_core, partition_hooks, log, engine_cfg).map_err(failed)?;
        engine.set_time(swept);
        if observer_decryptor.is_some() {
            engine.set_observer_decryptor(observer_decryptor);
        }
        engine.set_observer(observer);
        if let Some(pins) = pins {
            pins.publish(partition, engine.assigned().next(), engine.now());
        }
        let (tx, rx) = mpsc::channel(request_queue);
        let (floor, hash, has_chain) = engine.open_floor();
        let meta = OpenedPartMeta {
            tx,
            halt,
            reader_factory: engine.reader_factory(),
            first,
            open_floor: (floor, hash, has_chain, engine.first_lsn()),
            scrub,
            damage,
            cut,
            snapshots: None,
            snapshot: None,
            stamp: engine.append_stamp(),
            residency: engine.residency(),
            tables_version: None,
            disk: Some(OpenedDiskState {
                state_dir,
                store: disk_store,
                core: standby_core,
                recovered_lsn: cp_lsn,
                cache_tracker: dctx.cache_tracker.clone(),
            }),
        };
        return Ok(OpenedPart { engine, rx, meta });
    }
    let mut snapshots = storage.snapshots(partition).map_err(refused)?;
    // A start that lacks records because the disk damaged the snapshots that
    // held them is told so here, as damage.
    let snapshot = match &mut snapshots {
        Some(store) => store.latest_for(first).map_err(|e| refused(e.into()))?,
        None => None,
    };
    if let Some(damage) = &kept {
        let from = snapshot.as_ref().map_or(Lsn::ZERO, |(lsn, _)| *lsn);
        if !damage.covered(from) {
            return Err(RuntimeError::Log {
                partition,
                error: damage.error(),
            });
        }
    }
    let damage = kept.map(|damage| damage.damage().clone());
    let partition_hooks = make_hooks();
    let pending_dir = open_single_node_snap_dir(storage.root_dir().as_ref(), partition)
        .map(|dir| (dir, zr_engine::DEFAULT_SPILL_THRESHOLD_BYTES));
    let mut engine: Engine<A, Stamped<A>, H> = if timer_factory.is_some() || idem_factory.is_some()
    {
        let mut core = match snapshot.as_ref() {
            Some((lsn, bytes)) => Core::restore_with_aux_factories(
                app,
                partition,
                engine_cfg.idem_entries,
                engine_cfg.idem_bytes,
                *lsn,
                bytes,
                timer_factory,
                idem_factory,
            )
            .map_err(failed)?,
            None => {
                let mut c = Core::new(
                    app,
                    partition,
                    engine_cfg.idem_entries,
                    engine_cfg.idem_bytes,
                );
                if let Some(factory) = timer_factory {
                    let _ = c.set_disk_timer_wheel_factory(factory);
                }
                if let Some(factory) = idem_factory {
                    let _ = c.set_ttl_idempotency_factory(factory);
                }
                c
            }
        };
        core.set_partition_rule(engine_cfg.partition_rule);
        core.set_idem_legacy_max_records(engine_cfg.effective_idem_legacy_max_records());
        if let Some((dir, spill_threshold_bytes)) = pending_dir {
            if snapshot.is_some() {
                core.load_pending_erasures(dir, spill_threshold_bytes)
                    .map_err(failed)?;
            } else {
                core.set_pending_dir(dir, spill_threshold_bytes);
            }
        }
        Engine::from_core(core, partition_hooks, log, engine_cfg).map_err(failed)?
    } else {
        Engine::open_with_pending_dir(
            app,
            partition_hooks,
            log,
            snapshot.as_ref().map(|(lsn, bytes)| (*lsn, &bytes[..])),
            engine_cfg,
            pending_dir,
        )
        .map_err(failed)?
    };
    engine.set_time(swept);
    if observer_decryptor.is_some() {
        engine.set_observer_decryptor(observer_decryptor);
    }
    engine.set_observer(observer);
    if let Some(pins) = pins {
        pins.publish(partition, engine.assigned().next(), engine.now());
    }
    let (tx, rx) = mpsc::channel(request_queue);
    let (floor, hash, has_chain) = engine.open_floor();
    let meta = OpenedPartMeta {
        tx,
        halt,
        reader_factory: engine.reader_factory(),
        first,
        open_floor: (floor, hash, has_chain, engine.first_lsn()),
        scrub,
        damage,
        cut,
        snapshots,
        snapshot,
        stamp: engine.append_stamp(),
        residency: engine.residency(),
        tables_version: engine.tables_version(),
        disk: None,
    };
    Ok(OpenedPart { engine, rx, meta })
}

/// Offers huge pages (where `huge_pages` is set) and touches, on the calling
/// pinned partition thread, the private writable regions added since `before`
/// together with this thread's own stack region. Returns a note for health if
/// the memory could not be touched.
pub(crate) fn touch_local(
    before: std::io::Result<Vec<zr_io::mem::Region>>,
    huge_pages: bool,
) -> Option<String> {
    let touched = before.and_then(|before| {
        let after = zr_io::mem::private_regions()?;
        let mut regions = zr_io::mem::added(&before, &after);
        let here = 0u8;
        let stack = std::hint::black_box(&here) as *const u8 as usize;
        if let Some(region) = after.iter().find(|region| region.contains(stack))
            && !regions.iter().any(|r| r.contains(stack))
        {
            regions.push(*region);
        }
        if huge_pages {
            // Refused here, it is named at the end of the start.
            let _ = zr_io::mem::offer_huge_pages(&regions);
        }
        zr_io::mem::populate(&regions)
    });
    touched.err().map(|e| {
        format!(
            "each partition was opened on its thread, but the memory it took was not all touched \
             there: {e}"
        )
    })
}

/// A running engine: its partitions, their followers and its workers.
///
/// Dropping the runtime shuts it down.
pub struct Runtime<A: App> {
    pub(crate) shared: Arc<Shared<A>>,
    pub(crate) partitions: Vec<Thread>,
    pub(crate) workers: Vec<Thread>,
    /// The links to the rest of the group, for a replica of one.
    pub(crate) links: Option<Arc<dyn PeerLinks>>,
    /// What the runtime's threads are started with: the storage's lock,
    /// held by the runtime until it has stopped.
    pub(crate) lease: Arc<Mutex<Lease>>,
    /// Bounded administration command queue for a replication group runtime.
    pub(crate) admin_queue: Option<Arc<AdminQueue>>,
    /// Non-blocking administration handle for HTTP edge threads.
    pub(crate) admin_handle: Option<AdminHandle>,
    /// Dedicated `zr-rt-admin` thread executing queued membership commands.
    pub(crate) admin_thread: Option<Thread>,
    /// Optional owned background [`ObserverWorker`] configured via [`Builder::observer_worker`].
    pub(crate) observer_worker: Option<ObserverWorker>,
    pub(crate) down: bool,
}

impl<A: App> Runtime<A> {
    /// Starts setting a runtime up for `app`.
    pub fn builder(app: impl Into<Arc<A>>) -> Builder<A, ()> {
        Builder {
            app: app.into(),
            cfg: RuntimeConfig::default(),
            storage: None,
            hooks: Box::new(|_| ()),
            views: Vec::new(),
            state_views: Vec::new(),
            sinks: Vec::new(),
            blobs: None,
            clock: Arc::new(SystemClock::new()),
            observer: None,
            observer_decryptor: None,
            observer_worker: None,
            disk_usage_source: None,
            blob_cache_evictors: Vec::new(),
            erase_key_store: None,
            wal_archive_callback: None,
            disk_timer_wheel: None,
            ttl_idempotency: None,
            disk_state_sealing: None,
            priority_online_gate: None,
            priority_background_gate: None,
            group: None,
        }
    }

    /// A handle for sending requests from any thread.
    pub fn handle(&self) -> Handle<A> {
        Handle {
            shared: self.shared.clone(),
        }
    }

    /// Opens an independent [`LogReader`] over `partition`'s write-ahead log
    /// ([`Handle::log_reader`]).
    pub fn log_reader(&self, partition: PartitionId) -> Result<Box<dyn LogReader>, LogError> {
        self.handle().log_reader(partition)
    }

    /// Returns the newest published [`zr_core::StateVersion`] of `partition`
    /// when application tables are configured ([`Handle::state_version`]).
    pub fn state_version(&self, partition: PartitionId) -> Option<Arc<dyn zr_core::StateVersion>> {
        self.handle().state_version(partition)
    }

    /// Constructs a [`StateCatchUpReader`] scoped to `partition`
    /// ([`Handle::observer_catch_up`]).
    pub fn observer_catch_up(
        &self,
        partition: PartitionId,
    ) -> Result<StateCatchUpReader, LogError> {
        self.handle().observer_catch_up(partition)
    }

    /// Constructs a multi-partition [`ObserverCatchUpDriver`] across all
    /// partitions of this runtime ([`Handle::observer_driver`]).
    pub fn observer_driver(
        &self,
        tap: Arc<BoundedObserverTap>,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> Result<ObserverCatchUpDriver, LogError> {
        self.handle().observer_driver(tap, downstream, cfg)
    }

    /// Spawns a background [`ObserverWorker`] wired to every partition's
    /// [`LogReader`], [`zr_core::StateVersion`], and [`crate::ObserverCursorPin`]
    /// ([`Handle::spawn_observer_worker`]).
    pub fn spawn_observer_worker(
        &self,
        name: &str,
        tap: Arc<BoundedObserverTap>,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> Result<ObserverWorker, LogError> {
        self.handle()
            .spawn_observer_worker(name, tap, downstream, cfg)
    }

    /// Opens a [`crate::DeltaSyncBridge`] wired to this runtime's
    /// [`BoundedObserverTap`] and optional durable `cursor_dir`
    /// ([`Handle::delta_sync_bridge`]).
    pub fn delta_sync_bridge(
        &self,
        tap: Arc<BoundedObserverTap>,
        observer_cfg: ObserverConfig,
        sync_cfg: zr_cluster::delta_sync::DeltaSyncConfig,
        hlc: Option<zr_base::HlcClock>,
        cursor_dir: Option<Arc<dyn Dir>>,
        now_us: u64,
    ) -> Result<crate::DeltaSyncBridge, LogError> {
        self.handle()
            .delta_sync_bridge(tap, observer_cfg, sync_cfg, hlc, cursor_dir, now_us)
    }

    /// Offers a [`zr_engine::CausalCommand`] through [`Handle::command_causal`],
    /// persisting its [`zr_wal::CausalEnvelope`] alongside the committed WAL
    /// record.
    pub fn command_causal(
        &self,
        from: Origin,
        idem: Option<IdemKey>,
        causal: zr_engine::CausalCommand<A::Command>,
        promise: Option<Promise>,
    ) -> Call<Outcome<A>> {
        self.handle().command_causal(from, idem, causal, promise)
    }

    /// Reads the persisted [`zr_wal::CausalEnvelope`] of the record at `lsn` on
    /// `partition`, if retained in the write-ahead log ([`Handle::envelope_at`]).
    pub fn envelope_at(&self, partition: PartitionId, lsn: Lsn) -> Option<zr_wal::CausalEnvelope> {
        self.handle().envelope_at(partition, lsn)
    }

    /// Non-blocking administration handle for a replication group runtime, or
    /// `None` on a single-node runtime.
    pub fn admin(&self) -> Option<AdminHandle> {
        self.admin_handle.clone()
    }

    /// The non-zero fleet identity of a replication group runtime, or `None`
    /// on a single-node runtime.
    pub fn cluster_id(&self) -> Option<u64> {
        self.admin_handle
            .as_ref()
            .map(AdminHandle::cluster_id)
            .filter(|&id| id != 0)
    }

    /// Opens a port for a thread that owns connections. `notify` wakes that
    /// thread when it sleeps and something has arrived for it.
    ///
    /// A runtime has a fixed number of ports over its lifetime; a port that
    /// is dropped is not given out again.
    pub fn edge(&self, notify: impl Notify) -> Result<EdgePort<A>, RuntimeError> {
        self.open_edge_slot(Box::new(notify), None)
    }

    fn open_edge_slot(
        &self,
        notify: Box<dyn Notify>,
        resident_partition: Option<PartitionId>,
    ) -> Result<EdgePort<A>, RuntimeError> {
        // The count stops at the number of places, so no number is given
        // out twice however many calls are refused.
        let places = self.shared.edges.len();
        let given = self
            .shared
            .next_edge
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_add(1).filter(|_| (n as usize) < places)
            });
        let Some((id, place)) = given
            .ok()
            .and_then(|id| Some((id, self.shared.edges.get(id as usize)?)))
        else {
            let msg = if resident_partition.is_some() {
                format!("all {places} edge ports have been given out (raise max_edges)")
            } else {
                format!("all {places} edge ports have been given out")
            };
            return Err(RuntimeError::Config(msg));
        };
        let cfg = &self.shared.cfg;
        let before = (cfg.prefault || cfg.huge_pages)
            .then(zr_io::mem::private_regions)
            .and_then(Result::ok);
        let (mut port, me) = match resident_partition {
            Some(partition) => {
                EdgePort::new_for_resident(id, partition, self.shared.clone(), notify)
            }
            None => EdgePort::new(id, self.shared.clone(), notify),
        };
        if place.set(me).is_err() {
            port.cancel_resident_init();
            return Err(RuntimeError::Config(format!(
                "edge port {id} has been given out already"
            )));
        }
        // The port's queue is touched before its first request, as the rest
        // was at the start. What the system refuses here it refused then,
        // and health names it.
        if let Some(before) = before
            && let Ok(after) = zr_io::mem::private_regions()
        {
            let new = zr_io::mem::added(&before, &after);
            if cfg.huge_pages {
                let _ = zr_io::mem::offer_huge_pages(&new);
            }
            if cfg.prefault {
                let _ = zr_io::mem::populate(&new);
            }
        }
        Ok(port)
    }

    /// How many fresh edge port slots remain in `max_edges` before resident
    /// port reuse.
    pub fn edge_ports_remaining(&self) -> usize {
        self.shared
            .edges
            .len()
            .saturating_sub(self.shared.next_edge.load(Ordering::Acquire) as usize)
    }

    /// Returns whether `partition` currently has a running partition thread
    /// capable of mounting a [`Resident`].
    ///
    /// Returns `true` for live partitions of a single-node runtime, and `false`
    /// for group runtime slots that have never been started or booted retired
    /// without a partition thread.
    pub fn partition_accepts_resident(&self, partition: PartitionId) -> bool {
        if self.down || self.shared.shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let Some(part) = self.shared.parts.get(partition as usize) else {
            return false;
        };
        if part.stopped.load(Ordering::SeqCst) {
            return false;
        }
        if let Some(ctrl) = self
            .shared
            .parts
            .first()
            .and_then(|p| p.group_control.get())
        {
            return ctrl.has_slot_thread(partition);
        }
        true
    }

    /// How many fresh edge port slots lending every active partition's resident
    /// port would currently consume from `max_edges` (counting only partitions
    /// whose resident port is still unallocated and that accept a resident,
    /// excluding ports already parked in the reusable resident pool).
    pub fn resident_ports_needed(&self) -> usize {
        self.shared
            .parts
            .iter()
            .enumerate()
            .filter(|(idx, part)| {
                if !self.partition_accepts_resident(*idx as PartitionId) {
                    return false;
                }
                let slot = part
                    .resident_port
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                matches!(*slot, ResidentPortSlot::Unallocated)
            })
            .count()
    }

    /// Returns a small cloneable handle that wakes `partition`'s thread (for
    /// example after an edge places an attached connection into its dock).
    pub fn partition_wake(&self, partition: PartitionId) -> Result<PartitionWake, RuntimeError> {
        if self.shared.parts.get(partition as usize).is_none() {
            return Err(RuntimeError::Config(format!(
                "partition {partition} does not exist"
            )));
        }
        let weak: Weak<Shared<A>> = Arc::downgrade(&self.shared);
        Ok(PartitionWake::new(
            partition,
            Arc::new(move || {
                if let Some(shared) = weak.upgrade() {
                    shared.parts[partition as usize].wake();
                }
            }),
        ))
    }

    /// Lends `partition`'s reusable resident [`EdgePort`], allocating it once
    /// from `max_edges` on first use and handing back the same port on later
    /// lendings after clean return via [`Runtime::return_resident_port`].
    ///
    /// A resident port dropped without being returned (for example after a
    /// resident panic) is permanently lost for the runtime's life.
    pub fn lend_resident_port(&self, partition: PartitionId) -> Result<EdgePort<A>, RuntimeError> {
        if self.down || self.shared.shutdown.load(Ordering::SeqCst) {
            return Err(RuntimeError::Config(
                "cannot lend a resident port while the runtime is shutting down".to_string(),
            ));
        }
        let Some(part) = self.shared.parts.get(partition as usize) else {
            return Err(RuntimeError::Config(format!(
                "partition {partition} does not exist"
            )));
        };
        if part.stopped.load(Ordering::SeqCst) {
            return Err(RuntimeError::Config(format!(
                "partition {partition} has stopped"
            )));
        }
        let mut slot = part
            .resident_port
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match std::mem::replace(&mut *slot, ResidentPortSlot::Lost) {
            ResidentPortSlot::Available(mut port) => {
                *slot = ResidentPortSlot::Lent;
                drop(slot);
                port.resume_from_pool();
                return Ok(*port);
            }
            ResidentPortSlot::Lent => {
                *slot = ResidentPortSlot::Lent;
                return Err(RuntimeError::Config(format!(
                    "partition {partition}'s resident port is already lent"
                )));
            }
            ResidentPortSlot::Allocating => {
                *slot = ResidentPortSlot::Allocating;
                return Err(RuntimeError::Config(format!(
                    "partition {partition}'s resident port is already being allocated"
                )));
            }
            ResidentPortSlot::Lost => {
                return Err(RuntimeError::Config(format!(
                    "partition {partition}'s resident port was lost and cannot be lent again"
                )));
            }
            ResidentPortSlot::Unallocated => {
                *slot = ResidentPortSlot::Allocating;
                drop(slot);
            }
        }
        // Allocate and register the edge slot outside `part.resident_port` so
        // no queue allocation, prefaulting, or failure drop ever runs while
        // holding the mutex.
        struct AllocGuard<'a, A: App> {
            part: &'a PartShared<A>,
            armed: bool,
        }
        impl<A: App> Drop for AllocGuard<'_, A> {
            fn drop(&mut self) {
                if self.armed {
                    let mut slot = self
                        .part
                        .resident_port
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if matches!(*slot, ResidentPortSlot::Allocating) {
                        *slot = ResidentPortSlot::Unallocated;
                    }
                }
            }
        }
        let mut guard = AllocGuard { part, armed: true };
        let weak: Weak<Shared<A>> = Arc::downgrade(&self.shared);
        let notify: Box<dyn Notify> = Box::new(move || {
            if let Some(shared) = weak.upgrade() {
                shared.parts[partition as usize].wake();
            }
        });
        let port = self.open_edge_slot(notify, Some(partition))?;
        let mut slot = part
            .resident_port
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = ResidentPortSlot::Lent;
        guard.armed = false;
        drop(slot);
        Ok(port)
    }

    /// Cleanly returns a lent resident [`EdgePort`] so a subsequent resident on
    /// the same runtime reuses the same port id without consuming another slot
    /// from `max_edges`.
    pub fn return_resident_port(&self, port: EdgePort<A>) -> Result<(), RuntimeError> {
        if self.down {
            if !port.same_runtime(&self.shared) {
                return Err(RuntimeError::Config(
                    "resident port does not belong to this runtime".to_string(),
                ));
            }
            if port.resident_partition().is_none() {
                return Err(RuntimeError::Config(
                    "ordinary edge ports cannot be returned as resident ports".to_string(),
                ));
            }
            drop(port);
            return Ok(());
        }
        return_resident_port_inner(&self.shared, port)
    }

    /// Attaches `resident` to `partition`'s thread and wakes that thread so it
    /// mounts the resident promptly.
    pub fn attach_resident(
        &self,
        partition: PartitionId,
        resident: Box<dyn Resident>,
    ) -> Result<ResidentHandle, RuntimeError> {
        if self.down || self.shared.shutdown.load(Ordering::SeqCst) {
            return Err(RuntimeError::Config(
                "cannot attach a resident while the runtime is shutting down".to_string(),
            ));
        }
        let Some(part) = self.shared.parts.get(partition as usize) else {
            return Err(RuntimeError::Config(format!(
                "partition {partition} does not exist"
            )));
        };
        if part.stopped.load(Ordering::SeqCst) {
            return Err(RuntimeError::Config(format!(
                "partition {partition} has stopped"
            )));
        }
        if let Some(ctrl) = self
            .shared
            .parts
            .first()
            .and_then(|p| p.group_control.get())
            && !ctrl.has_slot_thread(partition)
        {
            return Err(RuntimeError::Config(format!(
                "partition {partition} is not held on this node"
            )));
        }
        let done = part
            .resident
            .attach(resident)
            .map_err(|why| RuntimeError::Config(format!("partition {partition}: {why}")))?;
        part.wake();
        let wake = self.partition_wake(partition)?;
        let weak: Weak<Shared<A>> = Arc::downgrade(&self.shared);
        let done_for_close = done.clone();
        let request_close: Arc<dyn Fn(ResidentClose) + Send + Sync> = Arc::new(move |how| {
            if let Some(shared) = weak.upgrade() {
                let part = &shared.parts[partition as usize];
                if part.thread.get().is_none()
                    && part.no_replica.load(Ordering::SeqCst)
                    && let Some(mut pending) = part.resident.cancel_pending(&done_for_close)
                {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        pending.resident.close(ResidentClose::Immediate);
                    }));
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        drop(pending.resident);
                    }));
                    pending.done.complete(ResidentExit::Closed);
                    return;
                }
                if part.resident.request_close(&done_for_close, how) {
                    part.wake();
                }
            }
        });
        Ok(ResidentHandle::new(partition, done, wake, request_close))
    }

    /// The settings the runtime was started with.
    pub fn config(&self) -> &RuntimeConfig {
        &self.shared.cfg
    }

    /// Returns the attached structured operational event sink, if any.
    pub fn event_sink(&self) -> Option<&Arc<dyn EventSink>> {
        self.shared.event_sink.as_ref()
    }

    /// The system records of partition 0: a writer of them, and the one
    /// feed of what partition 0 applies ([`System`]).
    pub fn system(&self) -> System {
        let shared = self.shared.clone();
        System::new(
            self.shared.system.clone(),
            // Partition 0's thread takes the writes; in a group its
            // follower feeds the feed from the standby.
            Arc::new(move || {
                let part = &shared.parts[0];
                part.wake();
                if let Some(follower) = part.catch_up.follower.get() {
                    follower.unpark();
                }
            }),
            self.shared.clock.clone(),
        )
    }

    /// How the partitions and their followers are doing.
    pub fn health(&self) -> Health {
        health(&self.shared)
    }

    /// Lock-free point-in-time snapshot of storage watermark state and eviction
    /// counters (`(stats, evictions_total, reclaimed_bytes_total)`), or `None`
    /// when [`RuntimeConfig::storage_watermark`] is disabled.
    #[doc(hidden)]
    pub fn storage_watermark_snapshot(&self) -> Option<(zr_wal::StorageWatermarkStats, u64, u64)> {
        self.shared
            .storage_watermark
            .as_ref()
            .map(|wm| wm.snapshot())
    }

    /// Non-blocking snapshot of `(partition, stats, overloaded)` for every
    /// partition with per-partition archiving configured.
    #[doc(hidden)]
    pub fn archive_metrics_snapshot(
        &self,
    ) -> Vec<(PartitionId, crate::archive::ArchiveFollowerStats, bool)> {
        let Some(control) = self
            .shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
        else {
            return Vec::new();
        };
        let count = self.shared.parts.len() as PartitionId;
        let mut out = Vec::new();
        for p in 0..count {
            if let Some(stats) = control.archive_stats(p) {
                out.push((p, stats, control.archive_overloaded(p)));
            }
        }
        out
    }

    /// Non-blocking snapshot of replication metrics for every active group
    /// partition on this node (empty on a single-node runtime).
    #[doc(hidden)]
    pub fn group_metrics_snapshot(&self) -> Vec<crate::group::GroupPartitionMetrics> {
        let mut out = Vec::new();
        for part in self.shared.parts.iter() {
            if let Some(inbox) = part.group.get()
                && let Some(metrics) = inbox.metrics()
            {
                out.push(metrics);
            }
        }
        out
    }

    /// Returns `(view, view_changes, pre_votes)` for active group `partition`,
    /// or `None` when not held or not a group runtime.
    #[doc(hidden)]
    pub fn election_stats(&self, partition: PartitionId) -> Option<(u64, u64, u64)> {
        self.shared
            .parts
            .get(partition as usize)?
            .group
            .get()
            .map(|inbox| inbox.election_stats())
    }

    /// Command latency merged across every partition's histogram, read without
    /// locking or asking the partitions.
    pub fn latency(&self) -> Histogram {
        merged_latency(&self.shared)
    }

    /// One partition's command latency histogram, read without locking or
    /// asking the partition. `None` for a partition that does not exist.
    pub fn partition_latency(&self, partition: PartitionId) -> Option<Histogram> {
        self.shared
            .parts
            .get(partition as usize)
            .map(|part| part.latency.snapshot())
    }

    /// Latest replica `note_time` status for one partition of a replication
    /// group, or `None` on a single-node runtime or out-of-range partition.
    pub fn group_time_note(&self, partition: PartitionId) -> Option<GroupTimeNote> {
        self.shared
            .parts
            .get(partition as usize)
            .and_then(|part| part.group.get())
            .map(|inbox| inbox.published_note())
    }

    /// Latest replicated-memory acknowledgement counters for one partition of a
    /// replication group, or `None` on a single-node runtime or out-of-range
    /// partition.
    pub fn memory_stats(&self, partition: PartitionId) -> Option<MemoryStats> {
        self.shared
            .parts
            .get(partition as usize)
            .and_then(|part| part.group.get())
            .map(|inbox| inbox.published_memory_stats())
    }

    /// Number of stale local snapshots discarded past a committed incarnation
    /// boundary on one partition of a replication group, or `None` on a
    /// single-node runtime or out-of-range partition.
    pub fn discarded_snapshots(&self, partition: PartitionId) -> Option<u64> {
        self.shared
            .parts
            .get(partition as usize)
            .and_then(|part| part.group.get())
            .map(|inbox| inbox.discarded_snapshots())
    }

    /// Lock-free point-in-time snapshot of `partition`'s published
    /// [`ReadOnlyFence`] state, or `None` when `partition` is out of range.
    pub fn read_only_fence_state(&self, partition: PartitionId) -> Option<ReadOnlyFence> {
        self.shared.read_only_fence_state(partition)
    }

    /// Hard-fences `partition` into read-only mode at monotonic `fence_epoch`,
    /// waiting for durability (single-node) or VSR commitment (group).
    pub fn fence_partition_read_only(
        &self,
        partition: PartitionId,
        fence_epoch: u64,
    ) -> Result<Lsn, Refusal> {
        if self.down {
            return Err(shutting_down());
        }
        self.shared
            .submit_fence(partition, true, fence_epoch, DEFAULT_FENCE_WAIT)
    }

    /// Clears `partition`'s read-only write fence at strictly higher monotonic
    /// `new_epoch`, waiting for durability (single-node) or VSR commitment (group).
    pub fn unfence_partition_read_only(
        &self,
        partition: PartitionId,
        new_epoch: u64,
    ) -> Result<Lsn, Refusal> {
        if self.down {
            return Err(shutting_down());
        }
        self.shared
            .submit_fence(partition, false, new_epoch, DEFAULT_FENCE_WAIT)
    }

    /// Hard-fences every partition of this runtime into read-only mode at
    /// monotonic `fence_epoch`.
    pub fn fence_read_only(&self, fence_epoch: u64) -> Result<Vec<(PartitionId, Lsn)>, Refusal> {
        if self.down {
            return Err(shutting_down());
        }
        let mut out = Vec::with_capacity(self.shared.cfg.partitions as usize);
        for p in 0..self.shared.cfg.partitions {
            let lsn = self
                .shared
                .submit_fence(p, true, fence_epoch, DEFAULT_FENCE_WAIT)?;
            out.push((p, lsn));
        }
        Ok(out)
    }

    /// Clears the read-only write fence across every partition of this runtime
    /// at strictly higher monotonic `new_epoch`.
    pub fn unfence_read_only(&self, new_epoch: u64) -> Result<Vec<(PartitionId, Lsn)>, Refusal> {
        if self.down {
            return Err(shutting_down());
        }
        let mut out = Vec::with_capacity(self.shared.cfg.partitions as usize);
        for p in 0..self.shared.cfg.partitions {
            let lsn = self
                .shared
                .submit_fence(p, false, new_epoch, DEFAULT_FENCE_WAIT)?;
            out.push((p, lsn));
        }
        Ok(out)
    }

    /// Latest point-in-time health snapshot for a disk-backed partition's
    /// state store, or `None` when `disk_state` is disabled or `partition` is
    /// out of range.
    pub fn disk_store_health(&self, partition: PartitionId) -> Option<DiskStoreHealth> {
        disk_store_health_of(&self.shared, partition)
    }

    /// Withheld-scope [`zr_state::SetAside`] items recorded on `partition`'s
    /// disk-backed state store, or `None` when `disk_state` is disabled or
    /// `partition` is out of range.
    pub fn disk_store_set_aside(&self, partition: PartitionId) -> Option<Vec<zr_state::SetAside>> {
        disk_store_set_aside_of(&self.shared, partition)
    }

    /// Cumulative `(flush_refusals, merge_piece_refusals)` refused with
    /// [`zr_core::StoreError::Full`] to protect `log_reserve_bytes`, plus
    /// whether inline merge pieces are currently paused on `partition`.
    pub fn disk_store_full_guard(&self, partition: PartitionId) -> Option<(u64, u64, bool)> {
        disk_store_full_guard_of(&self.shared, partition)
    }

    /// Cumulative device-wide background [`zr_state::scrub::Scrubber`] statistics
    /// across all `disk_state` partitions, or `None` when `disk_state` is disabled
    /// or `scrub_rate == 0`.
    pub fn disk_store_scrub_stats(&self) -> Option<zr_state::scrub::ScrubStats> {
        disk_store_scrub_stats_of(&self.shared)
    }

    /// Point-in-time statistics for the shared per-device [`zr_state::merge::MergePool`]
    /// driving background compactions across all `disk_state` partitions, or `None`
    /// when `disk_state` is disabled.
    pub fn disk_store_merge_pool_stats(&self) -> Option<zr_state::merge::DeviceStats> {
        disk_store_merge_pool_stats_of(&self.shared)
    }

    /// Shared device-wide reader view pool handle when `disk_state` is active.
    pub fn view_pool(&self) -> Option<Arc<ViewPool>> {
        view_pool_of(&self.shared)
    }

    /// Shared node-wide cache and merge-pacer handle for `StateBack` views,
    /// when [`Builder::state_view`] or [`RuntimeConfig::view_cache_bytes`] is
    /// configured.
    pub fn state_view_resources(&self) -> Option<&zr_store::StateViewResources> {
        self.shared.state_view_resources.as_ref()
    }

    /// Point-in-time statistics for the shared device-wide reader view pool,
    /// or `None` when `disk_state` is disabled.
    pub fn view_pool_stats(&self) -> Option<ViewPoolStats> {
        view_pool_of(&self.shared).map(|pool| pool.stats())
    }

    /// Total filter and index bytes declared across all disk-backed partitions
    /// sharing this runtime's block cache, or `None` when `disk_state` is
    /// disabled.
    pub fn disk_cache_declared_bytes(&self) -> Option<u64> {
        disk_cache_declared_bytes_of(&self.shared)
    }

    /// Acquires a release hold preventing log segments and replica batch files
    /// from being removed while a live filesystem backup is copied.
    ///
    /// Waits for any release operation currently in flight to complete before
    /// returning. Release resumes automatically when all guards are dropped.
    pub fn hold_release(&self) -> crate::shared::ReleaseHold {
        crate::shared::ReleaseGate::acquire(Arc::clone(&self.shared.release_hold))
    }

    /// Takes a consistent live filesystem backup of `src` into `dst` while
    /// holding [`Runtime::hold_release`].
    pub fn backup(
        &self,
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
        opts: &crate::dir_tools::BackupOptions,
    ) -> std::io::Result<crate::dir_tools::BackupManifest> {
        let _hold = self.hold_release();
        let mut live = opts.clone();
        live.allow_live = true;
        crate::dir_tools::backup_dir(src.as_ref(), dst.as_ref(), &live)
    }

    /// Stops the runtime: requests still queued are refused, what was
    /// decided is given time to reach the disk, subscribers are told, the
    /// followers catch up, and the threads that end in time are joined.
    ///
    /// It waits for the threads it stops for at most
    /// [`shutdown_grace`](RuntimeConfig::shutdown_grace) and a second from
    /// the call: the partitions' threads for the grace and half a second,
    /// and the other threads until the second is up. The followers catch up
    /// until the grace is up, and end in the second after it: a view or a
    /// sink still behind then reads the rest at the next start.
    ///
    /// A single node returns within that bound. A replica of a group then
    /// stops its links to the others, which this bound does not hold: the
    /// links of this crate end within a poll of 50 ms, unless one is
    /// connecting to a peer or writing to one that does not read, which
    /// their connect and write timeouts (1 s and 2 s a call) cut short. A
    /// replica so returns within the grace and a second, and, with these
    /// links, at most a write's timeout and four polls (2.2 s) more; with
    /// links of its own, what their `stop` takes.
    ///
    /// A thread that has not ended by then (one that waits for a disk that
    /// does not answer, say) is left running, and [`Handle::health`] says
    /// so: a partition's thread or a replica's disk thread lists its
    /// partition as stopped, with the reason; a follower thread lists
    /// itself as failing for each partition it follows, and a loader as a
    /// failing `loader` of each partition it loads for; a blob worker lists
    /// itself in [`Health::blob_workers`]; the watch of stalls says so in
    /// [`Health::watch_error`]; and [`Health::left_running`] counts the
    /// threads left that have not ended yet, these included. What is left of
    /// such a thread:
    ///
    /// - The call it waits in is not taken back. A write the disk holds may
    ///   still land, and nothing that waits for it is acknowledged; a
    ///   snapshot, a view's file or a blob that was being written may be
    ///   written whole.
    /// - Once that call returns it starts nothing more on the storage. The
    ///   thread that writes a partition's log (the partition's own, or a
    ///   replica's disk thread) starts no other operation on it: a
    ///   partition's own log is halted
    ///   ([`Log::halt_handle`](zr_core::Log::halt_handle)), so that the
    ///   partition, once the call it is held in returns (the disk's or the
    ///   application's, a hook say), writes nothing more, not even a batch
    ///   it had built; and a replica's disk thread ends the operation it is
    ///   in and runs none of those queued behind it. A follower thread
    ///   releases none of the log and takes no snapshot, and the logs of
    ///   the partitions it follows are halted too: a release it is held in,
    ///   in the sync of a segment it has emptied say, removes no segment
    ///   once the sync returns, whether or not the partition's own thread
    ///   was left. A blob worker begins no other blob, and the blobs still
    ///   queued are refused by the shutdown, with
    ///   [`ShuttingDown`](zr_core::RefusalCode::ShuttingDown). A log of a
    ///   [`Storage`] of your own that gives no halt handle is stopped only
    ///   between the calls made on it.
    /// - It may still call the application's code as it ends: hooks, the
    ///   ends of subscriptions, sinks, views, and an edge's
    ///   [`Notify`](crate::Notify).
    /// - It holds the storage's lock ([`Storage::lock`]) until it ends, so
    ///   a runtime started on the same storage meanwhile, in this process or
    ///   another, is refused with [`RuntimeError::StorageInUse`] and never
    ///   has its files written over. The threads are counted as they are
    ///   left, at the end of the shutdown: once `shutdown` has returned, or
    ///   the runtime has been dropped, a `left_running` of 0 says that no
    ///   thread of this runtime holds the storage. Before then it reads 0
    ///   while a thread the shutdown is about to leave still runs.
    ///
    /// Such a thread ends when what it waits for does, or with the process.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        if std::mem::replace(&mut self.down, true) {
            return;
        }
        // Deadlines from the call: a thread that waits for a disk that never
        // answers holds the shutdown up no longer. A partition that gave up
        // on its disk at the grace and has not ended half a second later is
        // held where nothing it does can end it; the other threads still
        // get the other half to finish, even then.
        // A grace too long to count is one that never ends.
        let call = Instant::now();
        let grace = self.shared.cfg.shutdown_grace;
        let by = |margin: Duration| later(call, grace.saturating_add(margin));
        let (partitions_by, deadline) = (by(STOP_MARGIN / 2), by(STOP_MARGIN));
        // Before the followers are told to stop: they end their catching up
        // when the grace is up, and so have the whole margin to end in: one
        // still making progress is not left. What they had not read yet they
        // read at the next start.
        let _ = self.shared.followers_by.set(by(Duration::ZERO));
        if let Some(queue) = &self.admin_queue {
            queue.stop();
        }
        self.shared.shutdown.store(true, Ordering::SeqCst);
        if let Some(ctrl) = self
            .shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
        {
            ctrl.notify_view_shutdown();
        }
        // The readers' views are told the store closed, and their versions
        // let go, whoever still holds a handle.
        for part in &self.shared.parts {
            if let Some(tables) = part.tables() {
                tables.readers.close();
            }
        }
        // A thread asleep in its log is woken by its bell, not by an unpark.
        for part in &self.shared.parts {
            part.wake();
        }
        let mut left = Vec::new();
        if let Some(worker) = self.observer_worker.take() {
            worker.shutdown();
        }
        if let Some(admin) = self.admin_thread.take() {
            admin.thread().unpark();
            left.extend(join_by(admin, partitions_by));
        }
        if let Some(ctrl) = self
            .shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
        {
            let (extra_parts, extra_workers) = ctrl.take_spawned();
            self.partitions.extend(extra_parts);
            self.workers.extend(extra_workers);
        }
        for handle in &self.partitions {
            handle.thread().unpark();
        }
        for handle in self.partitions.drain(..) {
            left.extend(join_by(handle, partitions_by));
        }
        // Close any unmounted pending resident (such as on a partition slot
        // that never started a thread) and drop pooled resident ports so no
        // `Arc<Shared<A>>` remains inside `PartShared` after shutdown.
        for part in &self.shared.parts {
            if let Some(mut pending) = part.resident.mark_closed() {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    pending.resident.close(ResidentClose::Immediate);
                }));
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    drop(pending.resident);
                }));
                pending.done.complete(ResidentExit::RuntimeShutdown);
            }
            part.clear_resident_port();
            part.set_log_reader(None);
        }
        self.shared.workers_stop.store(true, Ordering::SeqCst);
        if let Some(ctrl) = self
            .shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
        {
            ctrl.notify_shutdown();
            let (extra_parts, extra_workers) = ctrl.take_spawned();
            self.workers.extend(extra_parts);
            self.workers.extend(extra_workers);
        }
        for handle in &self.workers {
            handle.thread().unpark();
        }
        for handle in self.workers.drain(..) {
            left.extend(join_by(handle, deadline));
        }
        // A partition's thread passed over at its own deadline has the rest
        // of the time too; only one still running at the end is left, and
        // told.
        for handle in left {
            if let Some(handle) = join_by(handle, deadline) {
                leave(&self.shared, handle);
            }
        }
        if let Some(dev) = self.shared.disk_device.get().cloned().or_else(|| {
            self.shared
                .parts
                .iter()
                .filter_map(|part| part.tables())
                .find_map(|tables| Some(Arc::clone(&tables.disk.as_ref()?.device)))
        }) {
            dev.shutdown_merge_pool();
        }
        // Last, so that a replica winding down could still reach its group.
        if let Some(links) = &self.links {
            links.stop();
        }
        // Clear finished partitions' view slots so a caller holding `Handle<A>`
        // past `shutdown()` does not keep a disk view directory locked.
        for (p, part) in self.shared.parts.iter().enumerate() {
            if !part.followers_left.load(Ordering::SeqCst) {
                for entry in self.shared.views.iter() {
                    entry.clear_slot(p as PartitionId);
                }
            }
        }
        // The threads left keep the storage; the runtime lets it go.
        self.lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .let_go();
    }
}

/// How long past its grace a shutdown waits for the threads it stops, at
/// most: half for a partition that has given up on its disk to answer what
/// waited and end, and the rest for the other threads to end, the
/// followers among them, which catch up no further than the grace.
const STOP_MARGIN: Duration = Duration::from_secs(1);

/// Shared implementation for [`Runtime::return_resident_port`] and
/// [`EdgePort::return_resident`], bumping the lending generation and parking
/// the port back into `ResidentPortSlot::Available` (or retiring it to `Lost`
/// if its generation space is exhausted).
pub(crate) fn return_resident_port_inner<A: App>(
    shared: &Arc<Shared<A>>,
    mut port: EdgePort<A>,
) -> Result<(), RuntimeError> {
    if !port.same_runtime(shared) {
        return Err(RuntimeError::Config(
            "resident port does not belong to this runtime".to_string(),
        ));
    }
    let Some(partition) = port.resident_partition() else {
        return Err(RuntimeError::Config(
            "ordinary edge ports cannot be returned as resident ports".to_string(),
        ));
    };
    if shared.shutdown.load(Ordering::SeqCst) {
        drop(port);
        return Ok(());
    }
    let Some(part) = shared.parts.get(partition as usize) else {
        return Err(RuntimeError::Config(format!(
            "partition {partition} does not exist"
        )));
    };
    let mut slot = part
        .resident_port
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !matches!(*slot, ResidentPortSlot::Lent) {
        drop(slot);
        return Err(RuntimeError::Config(format!(
            "partition {partition}'s resident port is not currently lent"
        )));
    }
    if !port.prepare_for_pool() {
        *slot = ResidentPortSlot::Lost;
        drop(slot);
        drop(port);
        return Ok(());
    }
    *slot = ResidentPortSlot::Available(Box::new(port));
    Ok(())
}

/// Joins the thread if it ends by `deadline`, and otherwise hands it back,
/// still running, to be left.
fn join_by(handle: Thread, deadline: Instant) -> Option<Thread> {
    loop {
        if handle.is_finished() {
            handle.join();
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return Some(handle);
        }
        std::thread::sleep((deadline - now).min(Duration::from_micros(200)));
    }
}

/// The partition whose thread, or whose disk thread, is called `name`,
/// with which of the two it is.
fn partition_thread(name: &str) -> Option<(usize, &'static str)> {
    let number = |prefix: &str| name.strip_prefix(prefix)?.parse::<usize>().ok();
    number("zr-part-")
        .map(|p| (p, "its thread"))
        .or_else(|| number("zr-disk-").map(|p| (p, "its disk thread")))
}

/// The partitions whose followers the follower thread numbered `thread`
/// runs.
fn followed<A: App>(shared: &Shared<A>, thread: usize) -> impl Iterator<Item = usize> {
    (thread..shared.parts.len()).step_by(shared.follower_threads.max(1))
}

/// The partitions whose loads the loader numbered `loader` serves: of the
/// partitions with tables, in order, those whose place leaves `loader` when
/// divided by the number of loaders, as the start gives them out.
fn loaded<A: App>(shared: &Shared<A>, loader: usize) -> Vec<usize> {
    let with_tables: Vec<usize> = (0..shared.parts.len())
        .filter(|&partition| shared.parts[partition].tables().is_some())
        .collect();
    let count = shared.cfg.loaders.clamp(1, with_tables.len().max(1));
    with_tables
        .into_iter()
        .enumerate()
        .filter(|(at, _)| at % count == loader)
        .map(|(_, partition)| partition)
        .collect()
}

/// Halts the partition's own log, where it can be halted from another
/// thread.
fn halt<A: App>(part: &PartShared<A>) {
    if let Some(halt) = part.halt.get() {
        halt.halt();
    }
}

/// Leaves a thread running that has not ended by the shutdown's deadline,
/// and says so in health. The thread is told first that it is left, so
/// that the call it is in is the last it makes of the storage: the thread
/// of a partition, or its disk thread, with the partition's own log
/// halted; a follower thread, with the logs of the partitions it follows
/// halted; a blob worker, with the blobs still queued refused. One that
/// ended meanwhile is joined, and not told of.
fn leave<A: App>(shared: &Shared<A>, thread: Thread) {
    let name = thread.name();
    let number = |prefix: &str| name.strip_prefix(prefix)?.parse::<usize>().ok();
    if let Some(part) = partition_thread(&name).and_then(|(p, _)| shared.parts.get(p)) {
        part.left.store(true, Ordering::SeqCst);
        halt(part);
    } else if let Some(follower) = number("zr-follow-") {
        for partition in followed(shared, follower) {
            let part = &shared.parts[partition];
            part.followers_left.store(true, Ordering::SeqCst);
            halt(part);
        }
    } else if let Some(worker) = number("zr-blobs-") {
        blob::leave(shared, worker);
    } else if name == blob::COPIER_THREAD {
        blob::leave_copier(shared);
    } else if name == blob::NAMES_THREAD {
        blob::leave_names(shared);
    }
    if thread.leave() {
        report_left(shared, &name);
    }
}

/// Says in health that the thread called `name` was left running at
/// shutdown: for a partition's thread or a replica's disk thread, as the
/// partition's stop, after the reason it gave if it gave one; for a
/// follower thread, as a failing follower of each partition it follows;
/// for a blob worker, among the blob workers out of service.
/// A stop the partition reports later is told after this, not over it
/// ([`PartShared::report_stop`](crate::shared::PartShared::report_stop)):
/// both are written under the same lock.
fn report_left<A: App>(shared: &Shared<A>, name: &str) {
    let number = |prefix: &str| name.strip_prefix(prefix)?.parse::<usize>().ok();
    if let Some((partition, what)) = partition_thread(name) {
        let Some(part) = shared.parts.get(partition) else {
            return;
        };
        let note = format!(
            "left running at shutdown: {what} had not ended within the grace and \
             {STOP_MARGIN:?} more"
        );
        let mut reason = part
            .reason
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *reason = Some(match reason.take() {
            Some(given) => format!("{given}; {note}"),
            None => note,
        });
        drop(reason);
        part.stopped.store(true, Ordering::SeqCst);
        shared.emit_event(
            EventLevel::Error,
            Some(partition as u32),
            EventKind::ComponentStopped {
                component: "partition",
                id: Some(partition as u32),
                reason: LEFT,
            },
        );
    } else if let Some(thread) = number("zr-follow-") {
        let mut errors = shared
            .follower_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for partition in followed(shared, thread) {
            errors.push((
                partition as PartitionId,
                "follower thread".to_string(),
                LEFT.to_string(),
            ));
        }
        drop(errors);
        shared.emit_event(
            EventLevel::Error,
            None,
            EventKind::ComponentStopped {
                component: "follower",
                id: Some(thread as u32),
                reason: LEFT,
            },
        );
    } else if let Some(loader) = number("zr-load-") {
        let mut errors = shared
            .follower_errors
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for partition in loaded(shared, loader) {
            errors.push((
                partition as PartitionId,
                crate::load::LOADER.to_string(),
                LEFT.to_string(),
            ));
        }
        drop(errors);
        shared.emit_event(
            EventLevel::Error,
            None,
            EventKind::ComponentStopped {
                component: "loader",
                id: Some(loader as u32),
                reason: LEFT,
            },
        );
    } else if let Some(worker) = number("zr-blobs-")
        && let Some(blobs) = &shared.blobs
    {
        blobs.left_running(worker);
        shared.emit_event(
            EventLevel::Error,
            None,
            EventKind::ComponentStopped {
                component: "blob_worker",
                id: Some(worker as u32),
                reason: LEFT,
            },
        );
    } else if (name == blob::COPIER_THREAD || name == blob::NAMES_THREAD)
        && let Some(blobs) = &shared.blobs
    {
        blobs.copier_failed(LEFT.to_string());
        shared.emit_event(
            EventLevel::Error,
            None,
            EventKind::ComponentStopped {
                component: "blob_copier",
                id: None,
                reason: LEFT,
            },
        );
    } else if name == crate::watch::THREAD {
        *shared
            .watch_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(LEFT.to_string());
        shared.emit_event(
            EventLevel::Error,
            None,
            EventKind::ComponentStopped {
                component: "watch",
                id: None,
                reason: LEFT,
            },
        );
    }
}

/// What health says of a thread other than a partition's that a shutdown
/// left running.
const LEFT: &str = "left running at shutdown: it had not ended within the grace and the margin";

impl<A: App> Drop for Runtime<A> {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Refuses a configured sink lag cap that names no registered sink.
pub(crate) fn check_sink_caps(
    caps: &BTreeMap<String, u64>,
    seen: &BTreeSet<String>,
) -> Result<(), RuntimeError> {
    for name in caps.keys() {
        if !seen.contains(name) {
            return Err(RuntimeError::Config(format!(
                "max_follower_lag_bytes names unknown sink {name:?}"
            )));
        }
    }
    Ok(())
}

/// Refuses a configured view lag cap that names no registered view.
pub(crate) fn check_view_caps(
    caps: &BTreeMap<String, u64>,
    seen: &BTreeSet<String>,
) -> Result<(), RuntimeError> {
    for name in caps.keys() {
        if !seen.contains(name) {
            return Err(RuntimeError::Config(format!(
                "max_view_lag_bytes names unknown view {name:?}"
            )));
        }
    }
    Ok(())
}

/// Refuses a configured sink mode that names no registered sink.
pub(crate) fn check_sink_modes(
    modes: &BTreeMap<String, SinkMode>,
    seen: &BTreeSet<String>,
) -> Result<(), RuntimeError> {
    for name in modes.keys() {
        if !seen.contains(name) {
            return Err(RuntimeError::Config(format!(
                "sink_modes names unknown sink {name:?}"
            )));
        }
    }
    Ok(())
}

/// Wraps `sink` in a [`SinkFollower`], offering [`SinkEvent::ReseedRequired`]
/// when the sink starts behind `first` unless it starts paused as a
/// leader-only sink in a replication group.
pub(crate) fn open_sink(
    partition: PartitionId,
    mut sink: Box<dyn Sink>,
    reader: Box<dyn LogReader>,
    first: Lsn,
    newest: Lsn,
    leader_only: Option<(SinkLead, Duration)>,
) -> Result<SinkFollower, RuntimeError> {
    let name = sink.name().to_string();
    let follower = match sink.position(partition) {
        Ok(at) if at.next() < first => {
            if let Some((lead, poll)) = leader_only {
                SinkFollower::new(partition, sink, reader)
                    .starting_at(at)
                    .with_snapshot(newest)
                    .leader_only(lead, poll)
            } else {
                let event = SinkEvent::ReseedRequired {
                    partition,
                    held: at,
                    first,
                    snapshot: newest,
                };
                if sink.event(&event).is_err() {
                    return Err(RuntimeError::Behind {
                        partition,
                        kind: "sink",
                        name,
                        at,
                        first,
                    });
                }
                SinkFollower::new(partition, sink, reader)
                    .starting_at(at)
                    .with_snapshot(newest)
                    .awaiting_reseed(newest)
            }
        }
        Ok(at) => {
            let follower = SinkFollower::new(partition, sink, reader)
                .starting_at(at)
                .with_snapshot(newest);
            match leader_only {
                Some((lead, poll)) => follower.leader_only(lead, poll),
                None => follower,
            }
        }
        // A sink that cannot say yet how far it got is asked again by its
        // follower. Nothing is released until it has answered.
        Err(_) => {
            let follower = SinkFollower::new(partition, sink, reader).with_snapshot(newest);
            match leader_only {
                Some((lead, poll)) => follower.leader_only(lead, poll),
                None => follower,
            }
        }
    };
    Ok(follower)
}

/// Refuses a view or sink that has got less far than `first`, the first
/// record its partition's log still holds: what it needs next is gone.
pub(crate) fn reaches(
    partition: PartitionId,
    kind: &'static str,
    name: &str,
    at: Lsn,
    first: Lsn,
) -> Result<(), RuntimeError> {
    if at.next() < first {
        return Err(RuntimeError::Behind {
            partition,
            kind,
            name: name.to_string(),
            at,
            first,
        });
    }
    Ok(())
}

fn disk_store_health_of<A: App>(
    shared: &Shared<A>,
    partition: PartitionId,
) -> Option<DiskStoreHealth> {
    let tables = shared.parts.get(partition as usize)?.tables()?;
    tables.disk.as_ref()?.health()
}

fn disk_store_set_aside_of<A: App>(
    shared: &Shared<A>,
    partition: PartitionId,
) -> Option<Vec<zr_state::SetAside>> {
    let tables = shared.parts.get(partition as usize)?.tables()?;
    Some(tables.disk.as_ref()?.set_aside())
}

fn disk_store_full_guard_of<A: App>(
    shared: &Shared<A>,
    partition: PartitionId,
) -> Option<(u64, u64, bool)> {
    let tables = shared.parts.get(partition as usize)?.tables()?;
    Some(tables.disk.as_ref()?.full_refusals())
}

fn disk_store_scrub_stats_of<A: App>(shared: &Shared<A>) -> Option<zr_state::scrub::ScrubStats> {
    shared
        .disk_device
        .get()
        .and_then(|dev| dev.state_scrub_stats())
        .or_else(|| {
            shared
                .parts
                .iter()
                .filter_map(|part| part.tables())
                .find_map(|tables| tables.disk.as_ref()?.device.state_scrub_stats())
        })
}

fn disk_store_merge_pool_stats_of<A: App>(
    shared: &Shared<A>,
) -> Option<zr_state::merge::DeviceStats> {
    shared
        .disk_device
        .get()
        .and_then(|dev| dev.merge_pool_stats())
        .or_else(|| {
            shared
                .parts
                .iter()
                .filter_map(|part| part.tables())
                .find_map(|tables| tables.disk.as_ref()?.device.merge_pool_stats())
        })
}

fn view_pool_of<A: App>(shared: &Shared<A>) -> Option<Arc<ViewPool>> {
    shared.view_pool.get().cloned().or_else(|| {
        shared
            .parts
            .iter()
            .filter_map(|part| part.tables())
            .find_map(|tables| tables.disk.as_ref().map(|disk| Arc::clone(&disk.view_pool)))
    })
}

fn disk_cache_declared_bytes_of<A: App>(shared: &Shared<A>) -> Option<u64> {
    shared
        .parts
        .iter()
        .filter_map(|part| part.tables())
        .find_map(|tables| {
            tables
                .disk
                .as_ref()
                .map(|disk| disk.cache_tracker.total_declared())
        })
}

fn merged_latency<A: App>(shared: &Shared<A>) -> Histogram {
    let mut merged = Histogram::new();
    for part in &shared.parts {
        part.latency.merge_into(&mut merged);
    }
    merged
}

fn health<A: App>(shared: &Shared<A>) -> Health {
    let stopped = shared
        .parts
        .iter()
        .enumerate()
        .filter(|(_, part)| part.stopped.load(Ordering::SeqCst))
        .map(|(partition, part)| {
            let reason = part
                .reason
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (partition as PartitionId, reason.clone().unwrap_or_default())
        })
        .collect();
    let followers = shared
        .follower_errors
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let (missing_blobs, last_missing) = match &shared.pins {
        Some(pins) => (pins.missing(), pins.recent_missing()),
        None => (0, Vec::new()),
    };
    let sweep_error = shared
        .sweep_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let watch_error = shared
        .watch_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let blob_workers = shared
        .blobs
        .as_ref()
        .map(|blobs| blobs.failures())
        .unwrap_or_default();
    let refused = shared
        .parts
        .iter()
        .flat_map(|part| {
            part.refused
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        })
        .collect();
    let log_damage = shared
        .parts
        .iter()
        .enumerate()
        .flat_map(|(partition, part)| {
            let partition = partition as PartitionId;
            part.scrub.recent().into_iter().map(move |d| (partition, d))
        })
        .collect();
    let log_cut = shared
        .parts
        .iter()
        .enumerate()
        .filter_map(|(partition, part)| {
            part.log_cut
                .get()
                .map(|cut| (partition as PartitionId, *cut))
        })
        .collect();
    let (blob_damage, last_blob_damage, blobs_whole, blobs_wanted) = match &shared.blobs {
        Some(blobs) => (
            blobs.scrub.damage.load(Ordering::Relaxed),
            blobs.scrub.recent(),
            blobs.blobs_whole(),
            blobs.blobs_wanted(),
        ),
        None => (0, Vec::new(), true, 0),
    };
    let now = Instant::now();
    let stalled = shared
        .parts
        .iter()
        .enumerate()
        .filter_map(|(partition, part)| {
            let waited = part.stall.stalled(now)?;
            Some((partition as PartitionId, waited))
        })
        .collect();
    let mut windows = Vec::new();
    let mut stuck_timers = Vec::new();
    let mut device_rate_binds = Vec::new();
    let mut device_rate_provisional_binds = Vec::new();
    let mut device_rate_low = Vec::new();
    let mut device_record_missing = Vec::new();
    let mut filters_not_pinned = Vec::new();
    for (partition, part) in shared.parts.iter().enumerate() {
        let Some(tables) = part.tables() else {
            continue;
        };
        let partition = partition as PartitionId;
        let health = load::lock(&tables.health);
        let nanos = part.stats.load().window_nanos;
        if nanos > 0 || !health.breaches.is_empty() {
            windows.push(BreachWindow {
                partition,
                nanos,
                breaches: health.breaches.clone(),
            });
        }
        stuck_timers.extend(health.stuck.iter().map(|id| (partition, *id)));
        drop(health);
        if let Some(dh) = tables.disk.as_ref().and_then(|disk| disk.health()) {
            if let Some(w) = dh.device_rate_binds {
                let text = match w.cause {
                    RateBindCause::Stated { rate_bps } => format!(
                        "stated device rate {rate_bps} B/s binds (runs_owed={}, commands_refused={})",
                        w.runs_owed, w.commands_refused
                    ),
                    RateBindCause::Lowered {
                        rate_bps,
                        lowered_bps,
                        ..
                    } => format!(
                        "lowered device rate {lowered_bps} B/s (base {rate_bps} B/s) binds \
                         (runs_owed={}, commands_refused={})",
                        w.runs_owed, w.commands_refused
                    ),
                };
                device_rate_binds.push((partition, text));
            }
            if let Some(w) = dh.device_rate_provisional_binds {
                device_rate_provisional_binds.push((
                    partition,
                    format!(
                        "provisional device rate {} B/s binds (pace={}, threads={}, \
                         runs_owed={}, commands_refused={})",
                        w.rate_bps,
                        w.waited_on_pace,
                        w.waited_on_threads,
                        w.runs_owed,
                        w.commands_refused
                    ),
                ));
            }
            if let Some(w) = dh.device_rate_low {
                device_rate_low.push((
                    partition,
                    format!(
                        "lowest 24h counted device window {} B/s below 80% of {} B/s",
                        w.lowest_window_bps, w.effective_rate_bps
                    ),
                ));
            }
            if let Some(missing) = dh.device_record_missing {
                let text = match missing {
                    DeviceRecordMissing::Absent => {
                        "device rate record missing at startup; using provisional rate".to_string()
                    }
                    DeviceRecordMissing::Invalid(why) => {
                        format!(
                            "device rate record invalid at startup ({why}); using provisional rate"
                        )
                    }
                };
                device_record_missing.push((partition, text));
            }
            if let Some(np) = dh.filters_not_pinned {
                filters_not_pinned.push((
                    partition,
                    format!(
                        "pinned cache holds {} B with {} B declared unpinned ({} part reads)",
                        np.pinned, np.not_pinned, np.part_reads
                    ),
                ));
            }
        }
    }
    let (views_made_exports, views_revoked_for_budget) = view_pool_of(shared).map_or((0, 0), |p| {
        let s = p.stats();
        (s.views_made_exports, s.views_revoked_for_budget)
    });
    // The counts first: a drop they count is its sender's newest, or a
    // newer one is, by the time the newest are read.
    let (unknown_messages, unreadable_messages) = shared.peer_drops.counts();
    let last_dropped = shared.peer_drops.newest();
    let follower_lag = shared
        .parts
        .iter()
        .flat_map(|part| part.follower_lag_snapshot(now))
        .collect();
    let mut log_retention_warnings = Vec::new();
    for (partition, part) in shared.parts.iter().enumerate() {
        let table = part
            .follower_lag
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(table) = table {
            for warning in table.retention_warnings() {
                log_retention_warnings.push((partition as PartitionId, warning));
            }
        }
    }
    let now_ns = shared.clock.now();
    let mut without_primary = Vec::new();
    for (partition, part) in shared.parts.iter().enumerate() {
        if let Some(inbox) = part.group.get()
            && let Some(elapsed) = inbox.without_primary_elapsed(now_ns)
        {
            without_primary.push((partition as PartitionId, elapsed));
        }
    }
    let mut incarnation_changes = 0u64;
    let mut incarnation_changes_auto = 0u64;
    let mut incarnation_changes_operator = 0u64;
    let mut last_incarnation_changes = Vec::new();
    let mut dir_sync_retries = 0u64;
    for part in shared.parts.iter() {
        if let Some(inbox) = part.group.get() {
            let (tot, auto, op, recent) = inbox.incarnation_health();
            incarnation_changes = incarnation_changes.saturating_add(tot);
            incarnation_changes_auto = incarnation_changes_auto.saturating_add(auto);
            incarnation_changes_operator = incarnation_changes_operator.saturating_add(op);
            last_incarnation_changes.extend(recent);
            dir_sync_retries = dir_sync_retries.saturating_add(inbox.stats(0).disk.retried);
        }
    }
    Health {
        partitions: shared.parts.len() as u32,
        stopped,
        followers,
        missing_blobs,
        last_missing,
        sweep_error,
        watch_error,
        storage_not_local: shared.storage_not_local.clone(),
        run_book: shared.run_book.clone(),
        blob_workers,
        refused,
        log_damage,
        log_cut,
        blob_damage,
        last_blob_damage,
        blobs_whole,
        blobs_wanted,
        stalled,
        left_running: shared.left_running.load(Ordering::SeqCst),
        windows,
        stuck_timers,
        peers_refused: shared
            .peers_refused
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone(),
        unknown_messages,
        unreadable_messages,
        last_dropped,
        follower_lag,
        log_retention_warnings,
        without_primary,
        command_latency: merged_latency(shared).summary(),
        views_out_of_service: shared.views_out_of_service.load(Ordering::Acquire),
        view_pins_dropped: shared.view_pins_dropped.load(Ordering::Relaxed),
        view_marks_cleared: shared.view_marks_cleared.clone(),
        view_pin_notes: shared
            .view_pin_notes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone(),
        view_pin_warning: shared.view_pin_warning.clone(),
        views_made_exports,
        views_revoked_for_budget,
        device_rate_binds,
        device_rate_provisional_binds,
        device_rate_low,
        device_record_missing,
        filters_not_pinned,
        storage_watermark: shared
            .storage_watermark
            .as_ref()
            .map(|wm| wm.monitor.stats()),
        storage_watermark_evictions: shared
            .storage_watermark
            .as_ref()
            .map_or(0, |wm| wm.evictions_total()),
        storage_watermark_reclaimed_bytes: shared
            .storage_watermark
            .as_ref()
            .map_or(0, |wm| wm.reclaimed_bytes_total()),
        incarnation_changes,
        incarnation_changes_auto,
        incarnation_changes_operator,
        last_incarnation_changes,
        dir_sync_retries,
    }
}

/// The time a partition of an application with tables has spent within a
/// minute of a breach of a record's limits, while every record's `apply`
/// writes aside until it returns, and the breaches that opened or held
/// that minute open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreachWindow {
    /// The partition.
    pub partition: PartitionId,
    /// The nanoseconds it has spent within a minute of a breach, in all.
    pub nanos: u64,
    /// The breaches, by tenant: the first 64 tenants by name, the others
    /// together under `(others)`.
    pub breaches: Vec<(Vec<u8>, u64)>,
}

/// How a runtime is doing. A later release may tell more, so it is made
/// outside this crate from [`Health::default`], a runtime of no partitions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Health {
    /// The number of partitions.
    pub partitions: u32,
    /// The partitions that have stopped, each with the reason. A stopped
    /// partition refuses everything until the process is restarted.
    pub stopped: Vec<(PartitionId, String)>,
    /// The followers that are failing: partition, follower, error. They are
    /// tried again; the partition itself is not affected.
    ///
    /// A follower that panicked is listed with `panicked:` and what the
    /// panic said. A view, a sink and the copy that snapshots are taken
    /// from are tried again from where they were, and leave the list when
    /// they get further. The entry named `catch-up` stays until the process
    /// is restarted: the subscriptions it was catching up were ended as
    /// lagged, and later ones are served.
    pub followers: Vec<(PartitionId, String, String)>,
    /// How many times since the start a committed fact has named a blob
    /// the blob store did not hold when the fact was pinned: one that was
    /// swept, or never stored. Counted only when uploads are staged. A
    /// fact read again after a restart counts again.
    ///
    /// It does not make the runtime unhealthy: any client can send a
    /// command that names a blob that was never stored.
    pub missing_blobs: u64,
    /// The latest of those, oldest first, up to
    /// [`RECENT_MISSING`](zr_engine::RECENT_MISSING).
    pub last_missing: Vec<MissingBlob>,
    /// The error of the last sweep of staged blobs, if it failed. Sweeps
    /// are tried again.
    pub sweep_error: Option<String>,
    /// Why the watch of stalls is not running, once it is not: a shutdown
    /// left it running. While it is not, no stall is listed in
    /// [`stalled`](Health::stalled), so a runtime with one is not well.
    pub watch_error: Option<String>,
    /// The type of the file system the storage is on, where its locks may
    /// not keep out a runtime on another machine and the storage was
    /// allowed on it all the same
    /// ([`DirStorage::allow_not_local`](crate::DirStorage::allow_not_local())):
    /// a warning that stands for as long as the runtime runs, that a
    /// runtime on another machine may believe it holds the storage too.
    ///
    /// It does not make the runtime unhealthy: the start on it was asked
    /// for, and nothing the runtime does while it runs changes it.
    pub storage_not_local: Option<String>,
    /// What was wrong with the record of runs at the open, if anything: it was
    /// missing, could not be read, or did not check; or a read of the log
    /// failed while the node checked it against the runs before. The node
    /// started anyway. A resume from a run the record no longer vouches for,
    /// past where that run began, is answered `Lagged` once. It is kept until
    /// the process restarts. It does not make the node unhealthy.
    pub run_book: Option<String>,
    /// The blob workers whose blob store panicked, or that a shutdown left
    /// running ([`Runtime::shutdown`]): the worker's number and what the
    /// panic said, or that it was left. A worker whose store panicked does
    /// not use its store again until the process is restarted; the others
    /// go on. With none left, every blob request is refused.
    pub blob_workers: Vec<(usize, String)>,
    /// The settings the system refused at start, each named as in
    /// [`RuntimeConfig`] with why: the runtime runs without them. A
    /// partition pinned with `pin_from` on a system that cannot pin runs
    /// unpinned, and is listed here.
    ///
    /// It does not make the runtime unhealthy: what it runs without is a
    /// way of running faster, and a setting the runtime cannot run without
    /// refuses the start instead.
    pub refused: Vec<(&'static str, String)>,
    /// The damage the scrub has found in the partitions' logs since the
    /// start ([`RuntimeConfig::scrub_interval`]), oldest first, the latest
    /// 16 of each partition: the segment, where in it, and what failed. The
    /// scrub reports damage and changes nothing; each partition's
    /// [`PartitionStats::scrub_damage`](crate::PartitionStats::scrub_damage)
    /// counts it all.
    ///
    /// First among it, the damage the start found in the segment before the
    /// last of a partition's log, which the snapshot the partition started
    /// from covers ([`Log::damage_at_open`](zr_core::Log::damage_at_open)):
    /// listed at every start while the segment is there, and not reported
    /// again by the scrub. Readers that reach into that segment, such as a view or
    /// sink that has got less far, meet the damage there as an error.
    pub log_damage: Vec<(PartitionId, ScrubDamage)>,
    /// For each partition whose log's open at this start cut off sealed
    /// batches beyond a batch it took for a torn write, what it cut off:
    /// the position it cut from, how many sealed batches after it, and the
    /// positions they held ([`Log::cut_at_open`](zr_core::Log::cut_at_open)).
    ///
    /// Only a log written with more than one write in flight
    /// ([`RuntimeConfig::log_writes_in_flight`](crate::RuntimeConfig::log_writes_in_flight))
    /// has such a cut. A crash leaves it with batches that were never
    /// acknowledged; damage at rest to a batch that had been acknowledged,
    /// when each batch after it began while it was in flight, leaves the same
    /// bytes, and then acknowledged batches were cut off too. The open
    /// cannot tell the two apart. A warning, kept until the next start: it
    /// does not make the runtime unhealthy. If clients were told of a commit
    /// at a position that was cut off, restore from a backup or an archive.
    pub log_cut: Vec<(PartitionId, OpenCut)>,
    /// How many blobs the scrub has found damaged since the start: blobs
    /// whose bytes no longer match their name.
    pub blob_damage: u64,
    /// The latest of those, oldest first, up to 16. A blob's name may be all
    /// it takes to read it, so whoever shows these to others shows them with
    /// care.
    pub last_blob_damage: Vec<ScrubDamage>,
    /// The partitions whose write-and-sync of the log (or, on a replica, a
    /// release of the log's batches) has been outstanding for longer than
    /// [`stall_after`](RuntimeConfig::stall_after), each with how long
    /// it has waited. A partition is listed within a quarter of
    /// `stall_after` past it (at most a quarter second), and leaves the list
    /// as soon as the write ends, however it ends, even while a hook told of
    /// it holds the partition's thread, or once the partition's log is
    /// dropped. Meanwhile nothing is retried and nothing
    /// that waits for the write is acknowledged: a disk that never answers
    /// keeps its partition here, through a shutdown too, until the thread
    /// left waiting for it ends. Each stall is counted once in
    /// [`PartitionStats::stalls`](crate::PartitionStats::stalls).
    pub stalled: Vec<(PartitionId, Duration)>,
    /// The threads a shutdown left running that have not ended yet
    /// ([`Runtime::shutdown`]). They are counted as they are left, at the
    /// end of the shutdown: until `shutdown` has returned, or the runtime
    /// has been dropped, this reads 0 even while a thread the shutdown is
    /// about to leave still runs. From then on each holds the storage until
    /// it ends; at 0 none does, and the storage can be opened again. Each
    /// takes itself off as it ends, after it has let go of the storage.
    pub left_running: usize,
    /// For an application with tables: each partition that has spent time
    /// within a minute of a breach of a record's limits, with the breaches
    /// by tenant. It does not make the runtime unhealthy: a breach is
    /// refused, and the partition goes on.
    pub windows: Vec<BreachWindow>,
    /// For an application with tables: the timers whose commands were
    /// dropped 100 times in a row, by partition and id. They are tried
    /// again, and leave the list when one runs.
    pub stuck_timers: Vec<(PartitionId, u64)>,
    /// The peers this replica's links have refused since the start because
    /// they place keys otherwise ([`Inbound::peer_refused`]): each named
    /// once, by where it connected from, the replica it proved it is over
    /// links that prove it, and how each side places keys; the latest 16,
    /// oldest first. Such a peer takes no part in the group until it is
    /// given the group's number of partitions and routing seed, and, if it
    /// recorded others in its storage, a new storage.
    ///
    /// It does not make the runtime unhealthy: the rest of the group goes on
    /// without such a peer, and over plain links whoever can reach this
    /// node's port can send what such a peer sends.
    ///
    /// [`Inbound::peer_refused`]: crate::Inbound::peer_refused
    pub peers_refused: Vec<String>,
    /// How many messages from peers since the start were of a tag this
    /// node does not know, and were dropped: messages a newer node added,
    /// which an older one does without, as while a group is upgraded one
    /// node at a time. The links they came over stay up.
    ///
    /// It does not make the runtime unhealthy.
    pub unknown_messages: u64,
    /// How many messages from peers since the start could not be read at
    /// the version of the peer protocol of the link they came over, and
    /// were dropped. A node of this software sends none: one that does is
    /// faulty, or is something else.
    ///
    /// It does not make the runtime unhealthy: the protocol sends again
    /// what matters, and a node cannot stop its peers from sending.
    pub unreadable_messages: u64,
    /// The newest of both from each sender: from whom, at which version,
    /// and why. One for each replica of a group that sent one, by replica,
    /// then one for the messages that named no replica a group can have or
    /// were too short to name one: up to 16. Of the reasons that are
    /// neither of a tag nor of a version, the first 32 the runtime sees are
    /// shown, more than a build of this source has; a drop is counted
    /// whatever its reason.
    pub last_dropped: Vec<DroppedMessage>,
    /// Lag behind the end of the log for each active follower (the snapshot
    /// replica, each view, each sink, and the blob pins follower when
    /// uploads are staged). Any entry with [`FollowerLag::slow`] set makes
    /// [`Health::is_ok`] return `false`.
    pub follower_lag: Vec<FollowerLag>,
    /// Non-fatal warnings emitted when an active follower holds at least `50%`
    /// of its lag cap, `max_batches` (in group mode), or available filesystem
    /// free space. Cleared automatically once lag drops; does not affect
    /// [`Health::is_ok`].
    pub log_retention_warnings: Vec<(PartitionId, String)>,
    /// Group partitions that have gone at least `3 * election_timeout` without
    /// a healthy primary, sorted by partition id. Makes [`Health::is_ok`]
    /// return `false`.
    pub without_primary: Vec<(PartitionId, Duration)>,
    /// Command latency across all partitions (merged from each partition
    /// thread's histogram), from arrival at the partition to release of the
    /// answer, in nanoseconds: sample count, p50, p99, p99.9 and maximum.
    /// Does not affect [`Health::is_ok`].
    pub command_latency: Latency,
    /// Whether this node's blob store is whole (`true` when no blob store is
    /// configured, on a single node, with a group-shared store, or once a
    /// group replica has finished merging covering name lists from a quorum of
    /// other whole replicas; `false` while catching up after a lost disk or
    /// skipped pin checkpoint). Does not affect [`Health::is_ok`].
    pub blobs_whole: bool,
    /// Number of distinct blobs referenced by committed facts that group pin
    /// followers are currently waiting on peers to supply or confirm absent.
    /// Zero when staging or peer blob replication is inactive. Does not affect
    /// [`Health::is_ok`].
    pub blobs_wanted: usize,
    /// Monotonic count of views placed out of service on this node since start
    /// (marked damaged at start or during a run, or a disk view started behind
    /// the start of its partition's log). Only grows while the node runs. Each
    /// such view also appears in [`Health::followers`] prefixed with
    /// `"out of service:"`, making [`Health::is_ok`] return `false`.
    pub views_out_of_service: u64,
    /// Monotonic count of view backup log pins dropped since start because the
    /// log past the backup passed [`RuntimeConfig::view_pin_bytes`], the
    /// replication group batch cap (`max_batches - 2 * snapshot_every`), or
    /// released past `P + 1`. Does not affect [`Health::is_ok`]; no append is
    /// ever refused for a pin.
    pub view_pins_dropped: u64,
    /// Per-view durable count of damage marks cleared offline after a clean
    /// whole-view check (`MARKS_CLEARED`), reported at startup for every view
    /// whose count is greater than zero. Does not affect [`Health::is_ok`].
    pub view_marks_cleared: Vec<(PartitionId, String, u64)>,
    /// Health lines for dropped view backup pins, keyed by `(partition, view)`
    /// (formatted as `"backup at P no longer pins the log: ..."`). Cleared for
    /// a view only if a newer complete backup supersedes `P`. Does not affect
    /// [`Health::is_ok`].
    pub view_pin_notes: Vec<(PartitionId, String, String)>,
    /// Non-fatal startup warning emitted when `view_pin_bytes` multiplied by
    /// the partitions hosting pin-capable views exceeds available free space on
    /// the storage device. Does not affect [`Health::is_ok`].
    pub view_pin_warning: Option<String>,
    /// Cumulative disk-backed reader views converted into hard-linked files
    /// under `exports/` when the shared device `view_pool_bytes` budget filled.
    /// Does not affect [`Health::is_ok`].
    pub views_made_exports: u64,
    /// Cumulative disk-backed reader views revoked because neither
    /// `view_pool_bytes` nor the partition's `export_bytes` budget could keep
    /// them. Does not affect [`Health::is_ok`].
    pub views_revoked_for_budget: u64,
    /// Active warning per disk-backed partition whose merge threads waited on
    /// the write pace alone under a stated or lowered device rate. Does not
    /// affect [`Health::is_ok`].
    pub device_rate_binds: Vec<(PartitionId, String)>,
    /// Active warning per disk-backed partition whose merge threads waited on
    /// the pace or thread count under a provisional device rate. Does not
    /// affect [`Health::is_ok`].
    pub device_rate_provisional_binds: Vec<(PartitionId, String)>,
    /// Active warning per disk-backed partition whose lowest 24-hour counted
    /// device-rate window fell below 80% of `min(B, L)`. Does not affect
    /// [`Health::is_ok`].
    pub device_rate_low: Vec<(PartitionId, String)>,
    /// Non-fatal warning per disk-backed partition opened without a valid
    /// persisted `device` rate record (started at the capped provisional rate).
    /// Does not affect [`Health::is_ok`].
    pub device_record_missing: Vec<(PartitionId, String)>,
    /// Active warning per disk-backed partition whose shared block cache pinned
    /// half cannot hold all filter and index bytes declared by live run
    /// footers. Does not affect [`Health::is_ok`].
    pub filters_not_pinned: Vec<(PartitionId, String)>,
    /// Latest storage capacity watermark level, utilization, and shedding
    /// counters when [`RuntimeConfig::storage_watermark`] is enabled (`None`
    /// when disabled). [`zr_wal::StorageWatermarkLevel::Shed`] marks
    /// [`Health::is_ok`] `false` (`"degraded"`, HTTP `200` on `/healthz`)
    /// without marking the server stopped.
    pub storage_watermark: Option<zr_wal::StorageWatermarkStats>,
    /// Cumulative cached-blob eviction passes triggered by storage watermark
    /// transitions that reclaimed at least one cached blob.
    pub storage_watermark_evictions: u64,
    /// Cumulative on-disk bytes reclaimed by storage watermark cached-blob
    /// eviction passes.
    pub storage_watermark_reclaimed_bytes: u64,
    /// Cumulative incarnation changes decided by group replicas on this node
    /// as view-change collector since start. Does not affect [`Health::is_ok`].
    pub incarnation_changes: u64,
    /// Cumulative incarnation changes decided automatically on this node since
    /// start. Does not affect [`Health::is_ok`].
    pub incarnation_changes_auto: u64,
    /// Cumulative incarnation changes decided under the operator's `accept_loss`
    /// quorum on this node since start. Does not affect [`Health::is_ok`].
    pub incarnation_changes_operator: u64,
    /// Latest incarnation changes decided on this node since start (oldest
    /// first, up to 16 per partition), recording cause, boundary, and view.
    /// Does not affect [`Health::is_ok`].
    pub last_incarnation_changes: Vec<IncarnationChange>,
    /// Cumulative single-batch directory-sync retries across all group
    /// partitions since start. Does not affect [`Health::is_ok`].
    pub dir_sync_retries: u64,
}

impl Health {
    /// Whether every partition is running and none is stalled, no
    /// follower is failing, out of service or slow, the last sweep of staged
    /// blobs did not fail, no blob worker has lost its store, the scrub has
    /// found no damage, no timer is stuck and no thread a shutdown left is
    /// running.
    pub fn is_ok(&self) -> bool {
        self.stopped.is_empty()
            && self.followers.is_empty()
            && self.views_out_of_service == 0
            && self.follower_lag.iter().all(|f| !f.slow)
            && self.without_primary.is_empty()
            && self.sweep_error.is_none()
            && self.blob_workers.is_empty()
            && self.log_damage.is_empty()
            && self.blob_damage == 0
            && self.stalled.is_empty()
            && self.left_running == 0
            && self.stuck_timers.is_empty()
            && self.watch_error.is_none()
            && !self
                .storage_watermark
                .is_some_and(|wm| wm.level == zr_wal::StorageWatermarkLevel::Shed)
    }
}

/// Sends requests to a runtime from any thread. Cheap to clone.
///
/// Every method returns at once. A request whose partition has no room is
/// answered with a refusal that says so; nothing here waits for room.
///
/// A routing key is taken as anything that becomes a [`SmallBytes`]: one of
/// up to [`SmallBytes::MAX_INLINE`] bytes, given as a `&str`, a `&[u8]` or
/// an owned string, travels to its partition without an allocation (D248).
pub struct Handle<A: App> {
    shared: Arc<Shared<A>>,
}

impl<A: App> Clone for Handle<A> {
    fn clone(&self) -> Handle<A> {
        Handle {
            shared: self.shared.clone(),
        }
    }
}

impl<A: App> Handle<A> {
    /// The application.
    pub fn app(&self) -> &Arc<A> {
        &self.shared.app
    }

    /// The number of partitions.
    pub fn partitions(&self) -> u32 {
        self.shared.parts.len() as u32
    }

    /// The partition that owns `key`.
    pub fn partition_of(&self, key: &[u8]) -> PartitionId {
        self.shared.partition_of(key)
    }

    /// The partition rule that turns a routing key into its placement key.
    pub fn partition_rule(&self) -> PartitionRule {
        self.shared.placement.rule()
    }

    /// How keys are placed on the partitions: what a server's native
    /// listener that tells routing tells its clients, so that they can tell
    /// which partition a key is in. Whoever has it can choose keys that all
    /// land on one partition, which the routing seed is there to stop, so
    /// it goes only where the operator trusts the clients.
    pub fn routing_hash(&self) -> RoutingHash {
        self.shared.placement.routing_hash()
    }

    /// A call as the runtime gives it out: [`Call::wait`] looks for its
    /// result for [`RuntimeConfig::call_spin`] before the thread sleeps.
    fn spun<T>(&self, call: Call<T>) -> Call<T> {
        call.spin(self.shared.cfg.call_spin)
    }

    fn request(
        &self,
        partition: PartitionId,
        make: impl FnOnce(Token<A>) -> Request<A>,
    ) -> Call<Outcome<A>> {
        let (tx, call) = slot::pair();
        let call = self.spun(call);
        if let Err((request, refusal)) = self.shared.send(partition, make(Token::call(tx)))
            && let Request::Command {
                to: Token::Slot { tx, .. },
                ..
            }
            | Request::Query {
                to: Token::Slot { tx, .. },
                ..
            }
            | Request::Signal {
                to: Token::Slot { tx, .. },
                ..
            }
            | Request::WaitDurable {
                to: Token::Slot { tx, .. },
                ..
            }
            | Request::Boundaries {
                to: Token::Slot { tx, .. },
                ..
            } = request
        {
            tx.fill(Outcome::Refused(refusal));
        }
        call
    }

    /// Offers a command for `key`. The call resolves once the command's
    /// facts are durable, or with the reason it was not accepted.
    pub fn command(&self, key: impl Into<SmallBytes>, command: A::Command) -> Call<Outcome<A>> {
        self.command_from(Origin::key(key), None, command)
    }

    /// Offers a command that is decided at most once: sending it again with
    /// the same idempotency key and routing key returns the first reply.
    pub fn command_once(
        &self,
        key: impl Into<SmallBytes>,
        idem: IdemKey,
        command: A::Command,
    ) -> Call<Outcome<A>> {
        self.command_from(Origin::key(key), Some(idem), command)
    }

    /// Offers a command with everything spelled out.
    pub fn command_from(
        &self,
        from: Origin,
        idem: Option<IdemKey>,
        command: A::Command,
    ) -> Call<Outcome<A>> {
        self.command_with(from, idem, command, Some(Promise::Durable))
    }

    /// Offers a command with an optional requested `promise` (`None` leaves it
    /// to the partition's configured default promise).
    pub fn command_with(
        &self,
        from: Origin,
        idem: Option<IdemKey>,
        command: A::Command,
        promise: Option<Promise>,
    ) -> Call<Outcome<A>> {
        self.command_inner(from, idem, command, None, promise)
    }

    /// Offers a [`zr_engine::CausalCommand`], persisting its
    /// [`zr_wal::CausalEnvelope`] alongside the committed WAL record so live
    /// observers, catch-up readers, and [`Handle::envelope_at`] preserve causal
    /// metadata across restarts and past the in-memory cache window.
    pub fn command_causal(
        &self,
        from: Origin,
        idem: Option<IdemKey>,
        causal: zr_engine::CausalCommand<A::Command>,
        promise: Option<Promise>,
    ) -> Call<Outcome<A>> {
        self.command_inner(from, idem, causal.command, Some(causal.envelope), promise)
    }

    fn command_inner(
        &self,
        from: Origin,
        idem: Option<IdemKey>,
        command: A::Command,
        causal: Option<zr_wal::CausalEnvelope>,
        promise: Option<Promise>,
    ) -> Call<Outcome<A>> {
        let Origin {
            key,
            principal,
            tenant,
            admission,
        } = from;
        let partition = match self.shared.route_local(&key) {
            Ok(partition) => partition,
            Err(refusal) => return self.spun(slot::done(Outcome::Refused(refusal))),
        };
        self.request(partition, |to| Request::Command {
            to,
            key,
            principal,
            tenant,
            meta: CommandMeta::with_causal_and_admission(idem, promise, causal, admission),
            command,
        })
    }

    /// Asks a question about the state of the partition that owns `key`.
    pub fn query(&self, key: impl Into<SmallBytes>, query: A::Query) -> Call<Outcome<A>> {
        self.query_from(Origin::key(key), None, query)
    }

    /// Asks a question that must see at least what `after` saw: the position
    /// returned with an earlier outcome. Refused if `after` is from another
    /// partition or the partition has not reached it, with the same refusal
    /// either way, the one a client of a server is given.
    ///
    /// Under [`Durability::Strict`](crate::Durability::Strict) the refusal
    /// of a position the partition has not reached waits, as an answer
    /// does, until what the partition decided before it is durable, so
    /// while a write is held this call waits for it: it is no way to see
    /// whether a partition answers.
    pub fn query_after(
        &self,
        key: impl Into<SmallBytes>,
        after: Position,
        query: A::Query,
    ) -> Call<Outcome<A>> {
        let key = key.into();
        let (partition, routed) = self.shared.route_key(&key);
        if after.partition != partition {
            return self.spun(slot::done(Outcome::Refused(Refusal::no_such_position())));
        }
        if let Err(refusal) = self.shared.check_routed_leader(partition, routed) {
            return self.spun(slot::done(Outcome::Refused(refusal)));
        }
        self.query_at(
            partition,
            Origin::key(key),
            Some(after.lsn),
            None,
            query,
            Some(Promise::Durable),
        )
    }

    /// Asks a question with everything spelled out.
    pub fn query_from(
        &self,
        from: Origin,
        after: Option<Lsn>,
        query: A::Query,
    ) -> Call<Outcome<A>> {
        self.query_with(from, after, None, query, Some(Promise::Durable))
    }

    /// Asks a question with an optional incarnation for `after` and an optional
    /// read point (`promise`).
    pub fn query_with(
        &self,
        from: Origin,
        after: Option<Lsn>,
        after_incarnation: Option<u32>,
        query: A::Query,
        promise: Option<Promise>,
    ) -> Call<Outcome<A>> {
        let partition = match self.shared.route_local(&from.key) {
            Ok(partition) => partition,
            Err(refusal) => return self.spun(slot::done(Outcome::Refused(refusal))),
        };
        self.query_at(partition, from, after, after_incarnation, query, promise)
    }

    fn query_at(
        &self,
        partition: PartitionId,
        from: Origin,
        after: Option<Lsn>,
        after_incarnation: Option<u32>,
        query: A::Query,
        promise: Option<Promise>,
    ) -> Call<Outcome<A>> {
        let Origin {
            key,
            principal,
            tenant,
            admission,
        } = from;
        self.request(partition, |to| Request::Query {
            to,
            key,
            principal,
            tenant,
            meta: QueryMeta::new_with_admission(after, after_incarnation, promise, admission),
            query,
        })
    }

    /// Waits until `lsn` in `incarnation` is durable on `partition`.
    ///
    /// Swapping `partition` and `incarnation` is rejected at compile time:
    ///
    /// ```compile_fail,E0308
    /// # use zero_rs_runtime::{Handle, Incarnation};
    /// # use zr_core::{App, Lsn};
    /// # fn swapped<A: App>(handle: &Handle<A>) {
    /// let _ = handle.wait_durable(Incarnation(0), 0, Lsn(1));
    /// # }
    /// ```
    pub fn wait_durable(
        &self,
        partition: PartitionId,
        incarnation: Incarnation,
        lsn: Lsn,
    ) -> Call<Outcome<A>> {
        if partition >= self.shared.cfg.partitions {
            return self.spun(slot::done(Outcome::Refused(Refusal::no_such_position())));
        }
        self.request(partition, |to| Request::WaitDurable {
            to,
            incarnation: incarnation.0,
            lsn,
        })
    }

    /// Lists closed incarnation boundaries on `partition` strictly after
    /// `since`, or all closed boundaries when `since` is `None`.
    pub fn boundaries(&self, partition: PartitionId, since: Option<u32>) -> Call<Outcome<A>> {
        if partition >= self.shared.cfg.partitions {
            return self.spun(slot::done(Outcome::Refused(Refusal::no_such_position())));
        }
        self.request(partition, |to| Request::Boundaries { to, since })
    }

    /// Passes `payload` on to the subscribers of `key`. Nothing is written.
    pub fn signal(
        &self,
        key: impl Into<SmallBytes>,
        payload: impl Into<Bytes>,
    ) -> Call<Outcome<A>> {
        let key = key.into();
        let payload = payload.into();
        let partition = match self.shared.route_local(&key) {
            Ok(partition) => partition,
            Err(refusal) => return self.spun(slot::done(Outcome::Refused(refusal))),
        };
        self.request(partition, |to| Request::Signal { to, key, payload })
    }

    /// Subscribes to what is published for `key`.
    ///
    /// The subscription is the embedding program's own: it is not put to
    /// [`App::admit`](zr_core::App::admit), and
    /// [`ApplyCtx::end_subscriptions_for`](zr_core::ApplyCtx::end_subscriptions_for)
    /// never matches it. A subscribe made for someone else goes through
    /// [`Handle::subscribe_as`], as every subscribe from the network does.
    pub fn subscribe(&self, key: impl Into<SmallBytes>) -> Subscription<A> {
        Subscription::open(&self.shared, key.into(), None)
    }

    /// Subscribes to what is published for `key` after `after`, a position
    /// an earlier outcome or item gave: everything published for the key
    /// since, in order and once each, then everything published from now
    /// on. What came before now is read from the log on a follower thread,
    /// never on the partition's, and only once it is durable.
    ///
    /// Refused if `after` is from another partition than the key's, or the
    /// partition has not reached it, with the same refusal either way, the
    /// one a client of a server is given. If the log no longer holds the
    /// records after it, as after a snapshot let them go, the subscription
    /// ends at once with [`Outcome::Lagged`]: read the state again, and
    /// subscribe from its position.
    ///
    /// Accepts a [`Mark`](zr_core::Mark) or a [`Position`]. A record that
    /// publishes several items gives each its fact index, so a subscriber that
    /// resumes after a whole-record mark gets none of that record's items
    /// again, and one that resumes after a fact gets the remaining facts of
    /// that record first. Signals are not in the log and are not caught up on.
    ///
    /// Like [`Handle::subscribe`], it is not put to
    /// [`App::admit`](zr_core::App::admit).
    pub fn subscribe_after(
        &self,
        key: impl Into<SmallBytes>,
        after: impl Into<zr_core::Mark>,
    ) -> Subscription<A> {
        Subscription::open(&self.shared, key.into(), Some(after.into()))
    }

    /// Subscribes to what is published for `key` as `caller` (optionally after
    /// `after`), checking [`App::admit`](zr_core::App::admit) on the partition
    /// thread in command order and recording `caller` for
    /// [`ApplyCtx::end_subscriptions_for`](zr_core::ApplyCtx::end_subscriptions_for).
    pub fn subscribe_as(
        &self,
        key: impl Into<SmallBytes>,
        after: Option<zr_core::Mark>,
        caller: impl Into<SmallBytes>,
    ) -> Subscription<A> {
        Subscription::open_as(&self.shared, key.into(), after, caller.into())
    }

    /// Stores `data` as a blob and resolves to its name, for no tenant in
    /// particular: [`Handle::store_blob_for`] with an empty tenant.
    pub fn store_blob(&self, data: impl Into<Bytes>) -> Call<Result<BlobRef, Refusal>> {
        self.store_blob_for(Bytes::new(), data)
    }

    /// Stores `data` as a blob for `tenant` and resolves to its name. A
    /// store that keeps blobs apart by tenant names it in the tenant's
    /// space.
    ///
    /// When uploads are staged, the blob is kept only if a committed fact
    /// names it in time: see [`RuntimeConfig::blob_ttl`].
    pub fn store_blob_for(
        &self,
        tenant: impl Into<Bytes>,
        data: impl Into<Bytes>,
    ) -> Call<Result<BlobRef, Refusal>> {
        self.store_blob_impl(None, tenant.into(), data.into())
    }

    /// Stores `data` as a blob routed explicitly through `partition`'s
    /// replication group copier, for `tenant`.
    pub fn store_blob_on(
        &self,
        partition: PartitionId,
        tenant: impl Into<Bytes>,
        data: impl Into<Bytes>,
    ) -> Call<Result<BlobRef, Refusal>> {
        self.store_blob_impl(Some(partition), tenant.into(), data.into())
    }

    fn store_blob_impl(
        &self,
        partition: Option<PartitionId>,
        tenant: Bytes,
        data: Bytes,
    ) -> Call<Result<BlobRef, Refusal>> {
        let (tx, call) = slot::pair();
        let call = self.spun(call);
        if let Err((job, refusal)) = self.shared.blob(BlobJob::Store {
            to: StoreTo::Slot(tx),
            tenant,
            data,
            partition,
        }) && let BlobJob::Store {
            to: StoreTo::Slot(tx),
            ..
        } = job
        {
            tx.fill(Err(refusal));
        }
        call
    }

    /// Loads a blob for no tenant in particular: [`Handle::load_blob_for`]
    /// with an empty tenant.
    pub fn load_blob(&self, blob: BlobRef) -> Call<Result<Bytes, Refusal>> {
        self.load_blob_for(Bytes::new(), blob)
    }

    /// Loads a blob for `tenant`. A store that keeps blobs apart by tenant
    /// refuses another tenant's blob with `NotFound`, as it refuses one
    /// that does not exist.
    pub fn load_blob_for(
        &self,
        tenant: impl Into<Bytes>,
        blob: BlobRef,
    ) -> Call<Result<Bytes, Refusal>> {
        self.load_blob_impl(None, tenant.into(), blob)
    }

    /// Loads a blob for `tenant`, routing peer fetches on a local miss
    /// explicitly through `partition`'s replication group copier.
    pub fn load_blob_on(
        &self,
        partition: PartitionId,
        tenant: impl Into<Bytes>,
        blob: BlobRef,
    ) -> Call<Result<Bytes, Refusal>> {
        self.load_blob_impl(Some(partition), tenant.into(), blob)
    }

    fn load_blob_impl(
        &self,
        partition: Option<PartitionId>,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Call<Result<Bytes, Refusal>> {
        let (tx, call) = slot::pair();
        let call = self.spun(call);
        if let Err((job, refusal)) = self.shared.blob(BlobJob::Load {
            to: LoadTo::Slot(tx),
            tenant,
            blob,
            partition,
        }) && let BlobJob::Load {
            to: LoadTo::Slot(tx),
            ..
        } = job
        {
            tx.fill(Err(refusal));
        }
        call
    }

    /// Roughly how many requests wait in a partition's queue for its engine
    /// to take them, now. It is read without asking the partition, so it
    /// answers even when the engine is full. Zero for a partition that does
    /// not exist.
    pub fn queued(&self, partition: PartitionId) -> usize {
        self.shared
            .parts
            .get(partition as usize)
            .map_or(0, |part| part.tx.len())
    }

    /// The most of the embedding program's requests that may be in one
    /// partition's queue at once, its share of each partition's queue: the
    /// share an edge port has
    /// ([`RuntimeConfig::edge_share`](crate::RuntimeConfig::edge_share)),
    /// while a port is alive. `None` while it is held to no share of its
    /// own: before the first port is made, once every port made has been
    /// dropped (a server's goes when the server stops), and when the share
    /// is the whole queue. Past it a request, a subscription included, is
    /// refused as overloaded. The drop of a subscription is never refused
    /// and never let go: past the share, or with the queue full, it waits
    /// and goes first, on the next call for its partition and as soon as the
    /// partition has taken requests from its queue.
    pub fn share(&self) -> Option<usize> {
        self.shared.embedded_share()
    }

    /// How many of the embedding program's requests were refused because
    /// they would have taken it past its share of a partition's queue (see
    /// [`Handle::share`]), over every partition, as
    /// [`EdgePort::share_refused`](crate::EdgePort::share_refused) counts a
    /// port's. A drop is never refused, so never counted.
    pub fn share_refused(&self) -> u64 {
        let parts = self.shared.parts.iter();
        parts.map(|part| part.embedded.refused()).sum()
    }

    /// One partition's counters, read at once from what the partition last
    /// published, without asking it (D448). It answers while the
    /// partition's queue is full, while its engine is full, and after it has
    /// stopped or the runtime has shut down. `None` for a partition that
    /// does not exist.
    ///
    /// See [`PartitionStats`] for how fresh each figure is.
    pub fn stats_snapshot(&self, partition: PartitionId) -> Option<PartitionStats> {
        self.shared
            .parts
            .get(partition as usize)
            .map(PartShared::snapshot)
    }

    /// Snapshots every partition's counters alongside the command latency
    /// histogram merged from those same per-partition snapshots, without
    /// locking or asking the partitions.
    pub fn stats_with_latency(&self) -> (Vec<PartitionStats>, Histogram) {
        let mut merged = Histogram::new();
        let stats = self
            .shared
            .parts
            .iter()
            .map(|part| part.snapshot_into(&mut merged))
            .collect();
        (stats, merged)
    }

    /// Command latency merged across every partition's histogram, read without
    /// locking or asking the partitions.
    pub fn latency(&self) -> Histogram {
        merged_latency(&self.shared)
    }

    /// One partition's command latency histogram, read without locking or
    /// asking the partition. `None` for a partition that does not exist.
    pub fn partition_latency(&self, partition: PartitionId) -> Option<Histogram> {
        self.shared
            .parts
            .get(partition as usize)
            .map(|part| part.latency.snapshot())
    }

    /// Latest replica `note_time` status for one partition of a replication
    /// group, or `None` on a single-node runtime or out-of-range partition.
    pub fn group_time_note(&self, partition: PartitionId) -> Option<GroupTimeNote> {
        self.shared
            .parts
            .get(partition as usize)
            .and_then(|part| part.group.get())
            .map(|inbox| inbox.published_note())
    }

    /// Latest replicated-memory acknowledgement counters for one partition of a
    /// replication group, or `None` on a single-node runtime or out-of-range
    /// partition.
    pub fn memory_stats(&self, partition: PartitionId) -> Option<MemoryStats> {
        self.shared
            .parts
            .get(partition as usize)
            .and_then(|part| part.group.get())
            .map(|inbox| inbox.published_memory_stats())
    }

    /// Number of stale local snapshots discarded past a committed incarnation
    /// boundary on one partition of a replication group, or `None` on a
    /// single-node runtime or out-of-range partition.
    pub fn discarded_snapshots(&self, partition: PartitionId) -> Option<u64> {
        self.shared
            .parts
            .get(partition as usize)
            .and_then(|part| part.group.get())
            .map(|inbox| inbox.discarded_snapshots())
    }

    /// Lock-free point-in-time snapshot of `partition`'s published
    /// [`ReadOnlyFence`] state, or `None` when `partition` is out of range.
    pub fn read_only_fence_state(&self, partition: PartitionId) -> Option<ReadOnlyFence> {
        self.shared.read_only_fence_state(partition)
    }

    /// Hard-fences `partition` into read-only mode at monotonic `fence_epoch`,
    /// waiting for durability (single-node) or VSR commitment (group).
    pub fn fence_partition_read_only(
        &self,
        partition: PartitionId,
        fence_epoch: u64,
    ) -> Result<Lsn, Refusal> {
        self.shared
            .submit_fence(partition, true, fence_epoch, DEFAULT_FENCE_WAIT)
    }

    /// Clears `partition`'s read-only write fence at strictly higher monotonic
    /// `new_epoch`, waiting for durability (single-node) or VSR commitment (group).
    pub fn unfence_partition_read_only(
        &self,
        partition: PartitionId,
        new_epoch: u64,
    ) -> Result<Lsn, Refusal> {
        self.shared
            .submit_fence(partition, false, new_epoch, DEFAULT_FENCE_WAIT)
    }

    /// Hard-fences every partition of this runtime into read-only mode at
    /// monotonic `fence_epoch`.
    pub fn fence_read_only(&self, fence_epoch: u64) -> Result<Vec<(PartitionId, Lsn)>, Refusal> {
        let mut out = Vec::with_capacity(self.shared.cfg.partitions as usize);
        for p in 0..self.shared.cfg.partitions {
            let lsn = self
                .shared
                .submit_fence(p, true, fence_epoch, DEFAULT_FENCE_WAIT)?;
            out.push((p, lsn));
        }
        Ok(out)
    }

    /// Clears the read-only write fence across every partition of this runtime
    /// at strictly higher monotonic `new_epoch`.
    pub fn unfence_read_only(&self, new_epoch: u64) -> Result<Vec<(PartitionId, Lsn)>, Refusal> {
        let mut out = Vec::with_capacity(self.shared.cfg.partitions as usize);
        for p in 0..self.shared.cfg.partitions {
            let lsn = self
                .shared
                .submit_fence(p, false, new_epoch, DEFAULT_FENCE_WAIT)?;
            out.push((p, lsn));
        }
        Ok(out)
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
        if self.shared.shutdown.load(Ordering::SeqCst) {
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

    /// Latest point-in-time health snapshot for a disk-backed partition's
    /// state store, or `None` when `disk_state` is disabled or `partition` is
    /// out of range.
    pub fn disk_store_health(&self, partition: PartitionId) -> Option<DiskStoreHealth> {
        disk_store_health_of(&self.shared, partition)
    }

    /// Withheld-scope [`zr_state::SetAside`] items recorded on `partition`'s
    /// disk-backed state store, or `None` when `disk_state` is disabled or
    /// `partition` is out of range.
    pub fn disk_store_set_aside(&self, partition: PartitionId) -> Option<Vec<zr_state::SetAside>> {
        disk_store_set_aside_of(&self.shared, partition)
    }

    /// Cumulative `(flush_refusals, merge_piece_refusals)` refused with
    /// [`zr_core::StoreError::Full`] to protect `log_reserve_bytes`, plus
    /// whether inline merge pieces are currently paused on `partition`.
    pub fn disk_store_full_guard(&self, partition: PartitionId) -> Option<(u64, u64, bool)> {
        disk_store_full_guard_of(&self.shared, partition)
    }

    /// Cumulative device-wide background [`zr_state::scrub::Scrubber`] statistics
    /// across all `disk_state` partitions, or `None` when `disk_state` is disabled
    /// or `scrub_rate == 0`.
    pub fn disk_store_scrub_stats(&self) -> Option<zr_state::scrub::ScrubStats> {
        disk_store_scrub_stats_of(&self.shared)
    }

    /// Point-in-time statistics for the shared per-device [`zr_state::merge::MergePool`]
    /// driving background compactions across all `disk_state` partitions, or `None`
    /// when `disk_state` is disabled.
    pub fn disk_store_merge_pool_stats(&self) -> Option<zr_state::merge::DeviceStats> {
        disk_store_merge_pool_stats_of(&self.shared)
    }

    /// Shared device-wide reader view pool handle when `disk_state` is active.
    pub fn view_pool(&self) -> Option<Arc<ViewPool>> {
        view_pool_of(&self.shared)
    }

    /// Shared node-wide cache and merge-pacer handle for `StateBack` views,
    /// when [`Builder::state_view`] or [`RuntimeConfig::view_cache_bytes`] is
    /// configured.
    pub fn state_view_resources(&self) -> Option<&zr_store::StateViewResources> {
        self.shared.state_view_resources.as_ref()
    }

    /// Point-in-time statistics for the shared device-wide reader view pool,
    /// or `None` when `disk_state` is disabled.
    pub fn view_pool_stats(&self) -> Option<ViewPoolStats> {
        view_pool_of(&self.shared).map(|pool| pool.stats())
    }

    /// Total filter and index bytes declared across all disk-backed partitions
    /// sharing this runtime's block cache, or `None` when `disk_state` is
    /// disabled.
    pub fn disk_cache_declared_bytes(&self) -> Option<u64> {
        disk_cache_declared_bytes_of(&self.shared)
    }

    /// How often one partition's thread has slept so far, and how. Read
    /// without asking the partition. All zero for a partition that does not
    /// exist.
    pub fn sleeps(&self, partition: PartitionId) -> Sleeps {
        self.shared
            .parts
            .get(partition as usize)
            .map_or_else(Sleeps::default, |part| part.sleeps.snapshot())
    }

    /// Cross-thread hand-off and wake-up counts recorded for `partition`.
    #[doc(hidden)]
    pub fn path_counts(&self, partition: PartitionId) -> PathCounts {
        self.shared
            .parts
            .get(partition as usize)
            .map_or_else(PathCounts::default, |part| part.path_counts.snapshot())
    }

    /// The counters of one partition's engine, from
    /// [`Handle::stats_snapshot`]: the answer is there at once. A partition
    /// that does not exist is refused as `NotFound`, and every partition as
    /// `ShuttingDown` once the runtime has shut down. A partition whose
    /// thread failed answers with its counters as they were then.
    pub fn stats(&self, partition: PartitionId) -> Call<Result<EngineStats, Refusal>> {
        let down = self.shared.shutdown.load(Ordering::SeqCst);
        let answer = match self.shared.parts.get(partition as usize) {
            None => Err(Refusal::new(RefusalCode::NotFound, "no such partition")),
            Some(part)
                if part.tx.is_closed()
                    && (down
                        || part.closed(&self.shared.shutdown).code
                            == RefusalCode::ShuttingDown) =>
            {
                Err(shutting_down())
            }
            Some(part) => Ok(part.stats.load()),
        };
        self.spun(slot::done(answer))
    }

    /// A reader of one partition's tables, for threads other than the
    /// partition's: each view it gives reads one version of the tables, at a
    /// position the log has committed, and none of its calls touches the
    /// partition's command path. A screen that follows its own write waits
    /// with [`Reader::wait`](zr_state::Reader::wait) for the position its
    /// command's `Accepted` carried. `None` for a partition that does not
    /// exist, or an application with no tables. Its views are told they
    /// expired once the runtime stops.
    pub fn reader(&self, partition: PartitionId) -> Option<zr_state::Reader> {
        let tables = self.shared.parts.get(partition as usize)?.tables()?;
        Some(tables.readers.reader())
    }

    /// A view by the name of its projection.
    ///
    /// When a replication group starts with zero active partitions, view names
    /// are resolved lazily once the first partition opens so callers can hold a
    /// [`View`] handle before any partition joins.
    pub fn view(&self, name: &str) -> Option<View> {
        if self.shared.views.is_empty() {
            return None;
        }
        if let Some(entry) = self.shared.views.iter().find(|e| e.matches_name(name)) {
            return Some(View {
                backing: ViewBacking::Resolved(Arc::clone(&entry.slots)),
            });
        }
        if self.shared.views.iter().all(ViewEntry::is_named) {
            return None;
        }
        Some(View {
            backing: ViewBacking::Deferred {
                want_name: Arc::from(name),
                entries: Arc::clone(&self.shared.views),
                partitions: self.shared.parts.len() as u32,
                resolved: Arc::new(OnceLock::new()),
            },
        })
    }

    /// How the partitions and their followers are doing.
    pub fn health(&self) -> Health {
        health(&self.shared)
    }

    /// Lock-free point-in-time snapshot of storage watermark state and eviction
    /// counters (`(stats, evictions_total, reclaimed_bytes_total)`), or `None`
    /// when [`RuntimeConfig::storage_watermark`] is disabled.
    #[doc(hidden)]
    pub fn storage_watermark_snapshot(&self) -> Option<(zr_wal::StorageWatermarkStats, u64, u64)> {
        self.shared
            .storage_watermark
            .as_ref()
            .map(|wm| wm.snapshot())
    }

    /// Non-blocking snapshot of `(partition, stats, overloaded)` for every
    /// partition with per-partition archiving configured.
    #[doc(hidden)]
    pub fn archive_metrics_snapshot(
        &self,
    ) -> Vec<(PartitionId, crate::archive::ArchiveFollowerStats, bool)> {
        let Some(control) = self
            .shared
            .parts
            .first()
            .and_then(|part| part.group_control.get())
        else {
            return Vec::new();
        };
        let count = self.shared.parts.len() as PartitionId;
        let mut out = Vec::new();
        for p in 0..count {
            if let Some(stats) = control.archive_stats(p) {
                out.push((p, stats, control.archive_overloaded(p)));
            }
        }
        out
    }

    /// Non-blocking snapshot of replication metrics for every active group
    /// partition on this node (empty on a single-node runtime).
    #[doc(hidden)]
    pub fn group_metrics_snapshot(&self) -> Vec<crate::group::GroupPartitionMetrics> {
        let mut out = Vec::new();
        for part in self.shared.parts.iter() {
            if let Some(inbox) = part.group.get()
                && let Some(metrics) = inbox.metrics()
            {
                out.push(metrics);
            }
        }
        out
    }

    /// Returns `(view, view_changes, pre_votes)` for active group `partition`,
    /// or `None` when not held or not a group runtime.
    #[doc(hidden)]
    pub fn election_stats(&self, partition: PartitionId) -> Option<(u64, u64, u64)> {
        self.shared
            .parts
            .get(partition as usize)?
            .group
            .get()
            .map(|inbox| inbox.election_stats())
    }

    /// Acquires a release hold preventing log segments and replica batch files
    /// from being removed while a live filesystem backup is copied.
    ///
    /// Waits for any release operation currently in flight to complete before
    /// returning. Release resumes automatically when all guards are dropped.
    pub fn hold_release(&self) -> crate::shared::ReleaseHold {
        crate::shared::ReleaseGate::acquire(Arc::clone(&self.shared.release_hold))
    }

    /// Takes a consistent live filesystem backup of `src` into `dst` while
    /// holding [`Handle::hold_release`].
    pub fn backup(
        &self,
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
        opts: &crate::dir_tools::BackupOptions,
    ) -> std::io::Result<crate::dir_tools::BackupManifest> {
        let _hold = self.hold_release();
        let mut live = opts.clone();
        live.allow_live = true;
        crate::dir_tools::backup_dir(src.as_ref(), dst.as_ref(), &live)
    }

    /// Opens an off-thread [`LogReader`] for `partition`.
    pub fn log_reader(&self, partition: PartitionId) -> Result<Box<dyn LogReader>, LogError> {
        if self.shared.shutdown.load(Ordering::SeqCst) {
            return Err(LogError::Stopped);
        }
        let Some(part) = self.shared.parts.get(partition as usize) else {
            return Err(LogError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("partition {partition} does not exist"),
            )));
        };
        if part.stopped.load(Ordering::SeqCst) {
            return Err(LogError::Stopped);
        }
        let Some(factory) = part.log_reader() else {
            return Err(LogError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                format!("partition {partition} does not expose an off-thread log reader"),
            )));
        };
        factory()
    }

    /// Returns the latest published [`zr_core::StateVersion`] for `partition`
    /// when the application declares tables, or `None` otherwise.
    ///
    /// If the partition's WAL has already released records past the last
    /// periodically published table version, nudges the follower thread to
    /// publish a version covering the released prefix.
    pub fn state_version(&self, partition: PartitionId) -> Option<Arc<dyn zr_core::StateVersion>> {
        let part = self.shared.parts.get(partition as usize)?;
        let tables = part.tables()?;
        let cur = tables.newest();
        let min_lsn = part
            .log_reader()
            .and_then(|f| f().ok())
            .and_then(|r| r.first())
            .map_or(Lsn::ZERO, |f| Lsn(f.0.saturating_sub(1)));
        if cur.position() < min_lsn {
            Some(tables.wait(min_lsn, Duration::from_millis(250)))
        } else {
            Some(cur)
        }
    }

    /// Registers a per-partition [`crate::ObserverCursorPin`] clamping
    /// single-node WAL release up to [`RuntimeConfig::observer_pin_bytes`].
    pub fn register_observer_pin(
        &self,
        partition: PartitionId,
    ) -> Result<crate::ObserverCursorPin, LogError> {
        let reader = self.log_reader(partition)?;
        let initial = reader.first().map_or(0, |f| f.0.saturating_sub(1));
        let Some(part) = self.shared.parts.get(partition as usize) else {
            return Err(LogError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("partition {partition} does not exist"),
            )));
        };
        Ok(part.register_observer_pin(initial))
    }

    /// Constructs a [`StateCatchUpReader`] scoped to `partition`, wired to the
    /// partition's latest [`zr_core::StateVersion`] when application tables are
    /// present.
    pub fn observer_catch_up(
        &self,
        partition: PartitionId,
    ) -> Result<StateCatchUpReader, LogError> {
        let reader = self.log_reader(partition)?;
        let handle = self.clone();
        let mut catch_up = StateCatchUpReader::new(reader)
            .with_partition(partition)
            .with_state_version_fn(move || handle.state_version(partition));
        if let Some(ref dec) = self.shared.observer_decryptor {
            catch_up = catch_up.with_decryptor(Arc::clone(dec));
        } else if self.shared.app.has_sealed_facts() {
            catch_up = catch_up.with_decryptor(Arc::new(zr_engine::AppFactDecryptor::new(
                self.shared.app.clone(),
                partition,
            )));
        }
        Ok(catch_up)
    }

    /// Constructs a multi-partition [`ObserverCatchUpDriver`] wiring a
    /// per-partition [`StateCatchUpReader`] and [`crate::ObserverCursorPin`]
    /// for every partition of this runtime.
    pub fn observer_driver(
        &self,
        tap: Arc<BoundedObserverTap>,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> Result<ObserverCatchUpDriver, LogError> {
        let mut catch_ups = Vec::with_capacity(self.partitions() as usize);
        let mut pins = Vec::with_capacity(self.partitions() as usize);
        for partition in 0..self.partitions() {
            let reader = self
                .observer_catch_up(partition)?
                .with_default_namespace(cfg.default_namespace);
            let pin = self.register_observer_pin(partition)?;
            catch_ups.push((
                partition,
                Box::new(reader) as Box<dyn ObserverCatchUp + Send>,
            ));
            pins.push((partition, pin));
        }
        let mut driver = ObserverCatchUpDriver::with_partitions(tap, catch_ups, downstream, cfg);
        for (partition, pin) in pins {
            driver = driver.with_pin(partition, pin);
        }
        Ok(driver)
    }

    /// Opens a [`crate::DeltaSyncBridge`] wired to every partition's
    /// [`ObserverCatchUpDriver`] and optional durable `cursor_dir`.
    pub fn delta_sync_bridge(
        &self,
        tap: Arc<BoundedObserverTap>,
        observer_cfg: ObserverConfig,
        sync_cfg: zr_cluster::delta_sync::DeltaSyncConfig,
        hlc: Option<zr_base::HlcClock>,
        cursor_dir: Option<Arc<dyn Dir>>,
        now_us: u64,
    ) -> Result<crate::DeltaSyncBridge, LogError> {
        crate::DeltaSyncBridge::open_for_handle(
            self,
            tap,
            observer_cfg,
            sync_cfg,
            hlc,
            cursor_dir,
            now_us,
        )
    }

    /// Spawns a background [`ObserverWorker`] wired to every partition's
    /// [`LogReader`], [`zr_core::StateVersion`], and [`crate::ObserverCursorPin`].
    pub fn spawn_observer_worker(
        &self,
        name: &str,
        tap: Arc<BoundedObserverTap>,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> Result<ObserverWorker, LogError> {
        let driver = self.observer_driver(tap, downstream, cfg)?;
        ObserverWorker::spawn(name, driver).map_err(LogError::Io)
    }

    /// Reads the persisted [`zr_wal::CausalEnvelope`] of the record committed at
    /// `lsn` on `partition`, if retained in the write-ahead log.
    pub fn envelope_at(&self, partition: PartitionId, lsn: Lsn) -> Option<zr_wal::CausalEnvelope> {
        if lsn == Lsn::ZERO {
            return None;
        }
        let mut reader = self.log_reader(partition).ok()?;
        if lsn > reader.last() {
            return None;
        }
        let max_bytes = self
            .shared
            .cfg
            .engine
            .max_batch_bytes
            .saturating_mul(2)
            .max(65_536);
        let mut found = None;
        let _ = reader.read(lsn, max_bytes, &mut |got_lsn, raw| {
            if got_lsn == lsn
                && zr_wal::has_envelope_magic(raw)
                && let Ok((env, _)) = zr_wal::decode_enveloped_record(raw)
            {
                found = Some(env);
            }
            if got_lsn >= lsn {
                Err(LogError::Stopped)
            } else {
                Ok(())
            }
        });
        found
    }
}

struct SharedFallbackReader(Arc<Mutex<Box<dyn LogReader>>>);

impl LogReader for SharedFallbackReader {
    fn last(&self) -> Lsn {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .read(from, max, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .release_before(lsn)
    }

    fn first(&self) -> Option<Lsn> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .first()
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .held_bytes(from)
    }

    fn chain_hash_at(&mut self, lsn: Lsn) -> Result<Option<u64>, LogError> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .chain_hash_at(lsn)
    }

    fn anchor(&mut self, at: Lsn) -> Result<Option<LogAnchor>, LogError> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .anchor(at)
    }
}

fn shared_fallback_reader_factory(reader: Box<dyn LogReader>) -> LogReaderFactory {
    let shared = Arc::new(Mutex::new(reader));
    Arc::new(move || Ok(Box::new(SharedFallbackReader(Arc::clone(&shared)))))
}

type ViewSlots = Arc<[RwLock<Option<SharedView>>]>;

#[derive(Clone)]
enum ViewBacking {
    Resolved(ViewSlots),
    Deferred {
        want_name: Arc<str>,
        entries: Arc<[ViewEntry]>,
        partitions: u32,
        resolved: Arc<OnceLock<Option<ViewSlots>>>,
    },
}

/// A view, for reading from any thread.
///
/// A view has one part per partition, fed from that partition's log, and
/// each part is a little behind its partition. To read your own write, wait
/// until [`View::checkpoint`] has reached the position the command was
/// accepted at.
#[derive(Clone)]
pub struct View {
    backing: ViewBacking,
}

impl View {
    /// The number of partitions.
    pub fn partitions(&self) -> u32 {
        match &self.backing {
            ViewBacking::Resolved(slots) => slots.len() as u32,
            ViewBacking::Deferred { partitions, .. } => *partitions,
        }
    }

    /// Returns `true` when `partition` is currently held and its view slot is
    /// populated on this node.
    pub fn held(&self, partition: PartitionId) -> bool {
        let Ok(Some(slots)) = self.try_slots() else {
            return false;
        };
        slots.get(partition as usize).is_some_and(|slot| {
            slot.read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some()
        })
    }

    /// The value for `key` in one partition's part of the view.
    pub fn get(&self, partition: PartitionId, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let store = self.store(partition)?;
        view_get(&store, key)
    }

    /// Visits the entries of one partition's part of the view whose keys
    /// start with `prefix`, in key order, until `visit` returns false. The
    /// part's follower may wait for `visit` to finish before it can show its
    /// next batch, so `visit` should be quick, and it must not read the view.
    pub fn scan(
        &self,
        partition: PartitionId,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        let store = self.store(partition)?;
        view_scan(&store, prefix, &mut visit)
    }

    /// The position up to which one partition's facts are in the view.
    pub fn checkpoint(&self, partition: PartitionId) -> Result<Lsn, StoreError> {
        let store = self.store(partition)?;
        Ok(view_checkpoint(&store))
    }

    fn try_slots(&self) -> Result<Option<ViewSlots>, StoreError> {
        match &self.backing {
            ViewBacking::Resolved(slots) => Ok(Some(Arc::clone(slots))),
            ViewBacking::Deferred {
                want_name,
                entries,
                resolved,
                ..
            } => {
                if let Some(cached) = resolved.get() {
                    return match cached {
                        Some(slots) => Ok(Some(Arc::clone(slots))),
                        None => Err(StoreError::Invalid(format!(
                            "no view named {want_name:?} is registered on this runtime"
                        ))),
                    };
                }
                if let Some(entry) = entries.iter().find(|e| e.matches_name(want_name)) {
                    let slots = Arc::clone(&entry.slots);
                    let _ = resolved.set(Some(Arc::clone(&slots)));
                    return Ok(Some(slots));
                }
                if entries.iter().all(ViewEntry::is_named) {
                    let _ = resolved.set(None);
                    return Err(StoreError::Invalid(format!(
                        "no view named {want_name:?} is registered on this runtime"
                    )));
                }
                Ok(None)
            }
        }
    }

    fn store(&self, partition: PartitionId) -> Result<SharedView, StoreError> {
        if partition >= self.partitions() {
            return Err(StoreError::Invalid(format!(
                "there is no partition {partition}"
            )));
        }
        let Some(slots) = self.try_slots()? else {
            return Err(StoreError::NotHeld(partition));
        };
        let slot = &slots[partition as usize];
        let cloned = slot
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        cloned.ok_or(StoreError::NotHeld(partition))
    }
}

type RecordedRuns = (Vec<(Run, RunHistory)>, Option<String>);

/// Checks each partition's opened log against earlier booked runs in parallel
/// (one scoped thread per partition), writes this run's book entry once via
/// [`Storage::runs`], and returns each partition's [`Run`] and [`RunHistory`]
/// for the caller to install before serving.
///
/// An error saving the new book fails the open; a damaged or missing book, or
/// a log read error during the open-time check, is returned for
/// [`Health::run_book`].
fn record_runs(
    storage: &mut dyn Storage,
    opened: &[(Lsn, u64, bool, Lsn)],
    readers: &mut [Box<dyn LogReader>],
    nonce: u64,
    durability: Durability,
) -> Result<RecordedRuns, RuntimeError> {
    let partitions = opened.len();
    let mut links: Vec<Option<usize>> = vec![None; partitions];
    let mut read_errors: Vec<String> = Vec::new();
    let book = storage
        .runs(&mut |book: &RunBook| {
            let usable =
                !book.runs.is_empty() && book.runs.iter().all(|entry| entry.at.len() == partitions);
            if !usable {
                let at = opened
                    .iter()
                    .map(|&(floor, hash, _, _)| RunAt {
                        floor,
                        hash,
                        back: 0,
                    })
                    .collect();
                return RunEntry { nonce, at };
            }
            let results: Vec<(RunAt, Option<usize>, Option<String>)> =
                std::thread::scope(|scope| {
                    let handles: Vec<_> = readers
                        .iter_mut()
                        .enumerate()
                        .map(|(p, reader)| {
                            let (this_floor, this_hash, has_chain, first) = opened[p];
                            let runs = &book.runs;
                            scope.spawn(move || {
                                find_back_link(
                                    p as PartitionId,
                                    runs,
                                    this_floor,
                                    this_hash,
                                    has_chain,
                                    first,
                                    &mut **reader,
                                )
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("open-time run-book check panicked"))
                        .collect()
                });
            let mut at = Vec::with_capacity(partitions);
            for (p, (run_at, link, err)) in results.into_iter().enumerate() {
                at.push(run_at);
                links[p] = link;
                if let Some(err) = err {
                    read_errors.push(err);
                }
            }
            RunEntry { nonce, at }
        })
        .map_err(RuntimeError::Storage)?;

    let kind = match durability {
        Durability::Strict => RunKind::Strict,
        Durability::Relaxed => RunKind::Relaxed,
    };
    let mut notes = Vec::new();
    if let Some(book) = &book
        && let Some(lost) = &book.lost
    {
        notes.push(lost.clone());
    }
    notes.extend(read_errors);
    let health_note = (!notes.is_empty()).then(|| notes.join("; "));

    let mut part_runs = Vec::with_capacity(partitions);
    for (p, &(this_floor, this_hash, _, _)) in opened.iter().enumerate() {
        let run = Run {
            kind,
            id: nonce,
            floor: this_floor,
            hash: this_hash,
        };
        let history = match &book {
            None => RunHistory::default(),
            Some(book) => build_partition_history(book, p, this_floor, links[p]),
        };
        part_runs.push((run, history));
    }
    Ok((part_runs, health_note))
}

/// Tests partition `p`'s opened log against the newest run in `runs`; if that
/// floor does not hold, binary-searches the previous line for the newest run
/// whose floor still holds.
fn find_back_link(
    partition: PartitionId,
    runs: &[RunEntry],
    this_floor: Lsn,
    this_hash: u64,
    has_chain: bool,
    first: Lsn,
    reader: &mut dyn LogReader,
) -> (RunAt, Option<usize>, Option<String>) {
    let p = partition as usize;
    let mut read_err: Option<String> = None;
    let mut test = |idx: usize| -> bool {
        let ra = runs[idx].at[p];
        if ra.floor > this_floor {
            return false;
        }
        if ra.floor == this_floor {
            return ra.hash == this_hash || ra.hash == 0 || this_hash == 0 || !has_chain;
        }
        if ra.floor == Lsn::ZERO || ra.hash == 0 || !has_chain || ra.floor < first {
            return true;
        }
        match reader.chain_hash_at(ra.floor) {
            Ok(Some(found)) => found == ra.hash,
            Ok(None) => true,
            Err(e) => {
                if read_err.is_none() {
                    read_err = Some(format!(
                        "partition {partition}: could not check floor {}: {e}",
                        ra.floor
                    ));
                }
                false
            }
        }
    };

    let newest = runs.len() - 1;
    let link = if test(newest) {
        Some(newest)
    } else {
        // Walk the previous line backward from `newest`, then reverse to get
        // oldest-first order where holding floors form a prefix.
        let mut prev_line = Vec::new();
        let mut idx = newest;
        loop {
            let back = runs[idx].at[p].back as usize;
            if back == 0 || back > idx || prev_line.len() >= runs.len() {
                break;
            }
            idx -= back;
            prev_line.push(idx);
        }
        prev_line.reverse();
        let mut lo = 0usize;
        let mut hi = prev_line.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if test(prev_line[mid]) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        (lo > 0).then(|| prev_line[lo - 1])
    };
    let back = link.map_or(0, |idx| u8::try_from(runs.len() - idx).unwrap_or(0));
    (
        RunAt {
            floor: this_floor,
            hash: this_hash,
            back,
        },
        link,
        read_err,
    )
}

fn build_partition_history(
    book: &RunBook,
    p: usize,
    this_floor: Lsn,
    link: Option<usize>,
) -> RunHistory {
    let n = book.runs.len();
    if n == 0 || book.runs.iter().any(|e| e.at.len() <= p) {
        return RunHistory {
            has_book: true,
            ..RunHistory::default()
        };
    }
    let mut in_line = vec![false; n];
    let mut line = Vec::new();
    let mut cur = link;
    let mut prev_idx = n;
    let mut next_floor = this_floor;
    while let Some(idx) = cur {
        if in_line[idx] {
            break;
        }
        in_line[idx] = true;
        let entry = &book.runs[idx];
        let ra = entry.at[p];
        // Across a break (`prev_idx - idx > 1`), the newer run verified only
        // `ra.floor`, not records written during `entry` past `ra.floor`.
        let verified_floor = if prev_idx - idx == 1 {
            next_floor
        } else {
            ra.floor
        };
        line.push(LineRun {
            nonce: entry.nonce,
            floor: ra.floor,
            hash: ra.hash,
            next_floor: verified_floor,
        });
        prev_idx = idx;
        next_floor = ra.floor;
        let back = ra.back as usize;
        cur = (back > 0 && back <= idx).then(|| idx - back);
    }
    let off_line: Vec<u64> = book
        .runs
        .iter()
        .enumerate()
        .filter(|&(i, _)| !in_line[i])
        .map(|(_, entry)| entry.nonce)
        .collect();
    let book_full = n >= MAX_RUN_BOOK;
    let oldest_floor = book.runs[0].at[p].floor;
    let no_break = off_line.is_empty() && in_line[0] && book.runs[0].at[p].back == 1;
    RunHistory {
        line,
        off_line,
        has_book: true,
        book_full,
        oldest_floor,
        no_break,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use zr_core::{
        App, ApplyCtx, CodecError, DecideCtx, Log, PartitionId, QueryCtx, SnapshotStore, StoreError,
    };

    use super::Runtime;
    use crate::slot::WAKES;
    use crate::{Call, Outcome, RuntimeError, Storage};

    /// How long an answer is held for a caller that spins, so that it most
    /// likely comes while the caller looks for it.
    const SLOW: Duration = Duration::from_millis(200);
    /// The time to spin of a runtime whose callers spin: far longer than
    /// [`SLOW`].
    const SPIN: Duration = Duration::from_secs(20);
    /// Far longer than any answer here takes.
    const LONG: Duration = Duration::from_secs(20);

    /// The questions [`Asked`] answers, each on its partition's thread.
    enum Ask {
        /// Answered with 0 once the flag is set, or with 1 if it is not set
        /// in [`LONG`].
        Held(Arc<AtomicBool>),
        /// How many waiters the partition's thread has woken so far.
        Wakes,
    }

    /// An application with nothing to decide, whose questions are answered
    /// on the partition's thread.
    struct Asked;

    impl App for Asked {
        type Command = ();
        type Query = Ask;
        type Fact = ();
        type Reply = ();
        type Answer = u64;
        type Rejection = ();
        type State = ();

        fn init(&self, _partition: PartitionId) {}

        fn decide(
            &self,
            _state: &(),
            _command: &(),
            _ctx: &DecideCtx<'_>,
            _facts: &mut Vec<()>,
        ) -> Result<(), ()> {
            Ok(())
        }

        fn apply(&self, _state: &mut (), _fact: &(), _ctx: &mut ApplyCtx<'_>) {}

        fn query(&self, _state: &(), query: &Ask, _ctx: &QueryCtx<'_>) -> u64 {
            match query {
                Ask::Held(go) => {
                    let deadline = Instant::now() + LONG;
                    while !go.load(Ordering::Acquire) {
                        if Instant::now() >= deadline {
                            return 1;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    0
                }
                Ask::Wakes => WAKES.with(|wakes| wakes.get()),
            }
        }

        fn encode_fact(&self, _fact: &(), _ctx: &zr_core::CodecCtx<'_>, _out: &mut Vec<u8>) {}

        fn decode_fact(
            &self,
            _bytes: &[u8],
            _ctx: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<()>, CodecError> {
            Ok(zr_core::DecodeOutcome::Value(()))
        }

        fn encode_reply(&self, _reply: &(), _ctx: &zr_core::CodecCtx<'_>, _out: &mut Vec<u8>) {}

        fn decode_reply(
            &self,
            _bytes: &[u8],
            _ctx: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<()>, CodecError> {
            Ok(zr_core::DecodeOutcome::Value(()))
        }
    }

    fn answer(outcome: Outcome<Asked>) -> u64 {
        match outcome {
            Outcome::Answer { answer, .. } => answer,
            _ => panic!("the question was not answered"),
        }
    }

    /// The answer of a call that is looked at until it has come: its caller
    /// never sleeps, so the partition wakes nobody for it.
    fn polled(call: Call<Outcome<Asked>>) -> u64 {
        let deadline = Instant::now() + LONG;
        while !call.is_ready() {
            assert!(Instant::now() < deadline, "no answer in {LONG:?}");
            std::thread::yield_now();
        }
        answer(call.wait())
    }

    /// How many waiters the partition's thread woke for one held question
    /// that its caller waited for with [`Call::wait`], in a runtime whose
    /// time to spin is `spin`.
    fn woken_for_a_slow_answer(spin: Duration) -> u64 {
        woken_for_a_late_wait(spin, Duration::ZERO)
    }

    #[test]
    fn a_caller_looks_for_its_answer_as_long_as_the_runtime_says_before_it_sleeps() {
        // With no time to spin, as by default, the caller sleeps and is
        // woken once.
        assert_eq!(woken_for_a_slow_answer(Duration::ZERO), 1);
        // With time enough, it takes the answer as it comes, and nobody is
        // woken.
        assert_eq!(woken_for_a_slow_answer(SPIN), 0);
    }

    /// As [`woken_for_a_slow_answer`], with the caller `late` to wait, as on
    /// a machine too busy to run it at once.
    ///
    /// Where the caller does not spin, the answer is held until the caller
    /// is seen asleep on it ([`Call::sleeping`]), not for a time: it is
    /// woken once however slow the machine is. Where it spins, the answer is
    /// let go after [`SLOW`], when the caller most likely looks for it; if
    /// the caller has not begun to look by then, the answer is there before
    /// it does and nobody is woken either, so a slow machine makes that case
    /// prove less, never fail.
    fn woken_for_a_late_wait(spin: Duration, late: Duration) -> u64 {
        let runtime = Runtime::builder(Asked)
            .memory()
            .configure(|cfg| cfg.call_spin = spin)
            .start()
            .unwrap();
        let handle = runtime.handle();
        let before = polled(handle.query("k", Ask::Wakes));
        let go = Arc::new(AtomicBool::new(false));
        let call = handle.query("k", Ask::Held(Arc::clone(&go)));
        let sleeping = call.sleeping();
        let giver = std::thread::spawn(move || {
            if spin.is_zero() {
                let deadline = Instant::now() + LONG;
                while !sleeping() {
                    assert!(
                        Instant::now() < deadline,
                        "the caller was not seen asleep in {LONG:?}"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            } else {
                std::thread::sleep(SLOW);
            }
            go.store(true, Ordering::Release);
        });
        std::thread::sleep(late);
        let held = answer(call.wait());
        giver.join().unwrap();
        let after = polled(handle.query("k", Ask::Wakes));
        runtime.shutdown();
        assert_eq!(held, 0, "the answer was not let go in {LONG:?}");
        after - before
    }

    #[test]
    fn a_caller_that_does_not_spin_is_woken_once_however_late_it_waits() {
        // Later than the answer would take: a slower machine makes the test
        // slower, not wrong.
        assert_eq!(woken_for_a_late_wait(Duration::ZERO, SLOW * 2), 1);
    }

    /// A storage whose partitions' logs do not open.
    struct NoLog;

    impl Storage for NoLog {
        fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
            Ok(())
        }

        fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
            Err(RuntimeError::Storage(StoreError::Invalid(format!(
                "partition {partition} has no log here"
            ))))
        }

        fn snapshots(
            &mut self,
            _partition: PartitionId,
        ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
            Ok(None)
        }

        /// Nothing to guard: it opens no log.
        fn lock(&mut self) -> Result<Option<crate::DirLock>, crate::RuntimeError> {
            Ok(None)
        }

        fn runs(
            &mut self,
            _build: &mut dyn FnMut(&crate::RunBook) -> crate::RunEntry,
        ) -> Result<Option<crate::RunBook>, StoreError> {
            Ok(None)
        }
    }

    #[test]
    fn with_the_default_settings_no_hooks_are_made_for_a_partition_whose_log_does_not_open() {
        let made = Arc::new(AtomicUsize::new(0));
        let counted = made.clone();
        let started = Runtime::builder(Asked)
            .storage(NoLog)
            .hooks(move |_partition| {
                counted.fetch_add(1, Ordering::Relaxed);
            })
            .start();
        match started {
            Err(RuntimeError::Storage(StoreError::Invalid(why))) => {
                assert!(why.contains("no log"), "{why}")
            }
            Err(other) => panic!("{other}"),
            Ok(runtime) => {
                runtime.shutdown();
                panic!("a runtime started without a log")
            }
        }
        assert_eq!(
            made.load(Ordering::Relaxed),
            0,
            "hooks made for a partition whose log did not open"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_latency_profile_refuses_to_start_where_its_threads_leave_no_processor_for_the_others() {
        let allowed = zr_io::thread::allowed_cores().unwrap();
        if allowed.len() < 2 {
            println!("skipped: this needs two processors, and there is {allowed}");
            return;
        }
        let first = allowed.iter().next().unwrap();
        // One partition on the first processor, and every other one named
        // in keep_off, as for edges.
        let mut keep_off = allowed;
        keep_off.remove(first);
        let configure = |cfg: &mut crate::RuntimeConfig| {
            cfg.partitions = 1;
            cfg.pin_from = Some(first);
            cfg.keep_off = keep_off;
        };
        let started = Runtime::builder(Asked)
            .memory()
            .profile(crate::Profile::Latency)
            .configure(configure)
            .start();
        match started {
            Err(RuntimeError::Config(why)) => {
                for said in [
                    format!("{} processors are needed", allowed.len() + 1),
                    format!("may run on {}", allowed.len()),
                ] {
                    assert!(why.contains(&said), "{said}: {why}");
                }
            }
            Err(other) => panic!("{other}"),
            Ok(runtime) => {
                let health = runtime.health();
                runtime.shutdown();
                panic!(
                    "the latency profile started with its other threads on the processors of \
                     its spinning threads: {health:?}"
                );
            }
        }
        // The frugal profile starts, its other threads on the processors of
        // keep_off, and says so.
        let runtime = Runtime::builder(Asked)
            .memory()
            .configure(configure)
            .start()
            .unwrap();
        let health = runtime.health();
        runtime.shutdown();
        assert!(
            health
                .refused
                .iter()
                .any(|(setting, _)| *setting == "keep_off"),
            "{health:?}"
        );
    }

    /// A thread a shutdown leaves running is told in health by its name: a
    /// partition's thread or a replica's disk thread as its partition's
    /// stop, after the reason the partition gave; a follower thread as a
    /// failing follower of each partition it follows; a name that is no
    /// thread of the runtime's not at all. The watch and a loader are told
    /// as the next test shows.
    #[test]
    fn a_thread_left_running_at_shutdown_is_told_by_its_name() {
        let runtime = Runtime::builder(Asked)
            .memory()
            .partitions(5)
            .configure(|cfg| cfg.follower_threads = 2)
            .start()
            .unwrap();
        let shared = &runtime.shared;
        *shared.parts[1].reason.lock().unwrap() = Some("it failed".to_string());
        for name in [
            "zr-part-1",
            "zr-disk-3",
            "zr-follow-1",
            "zr-blobs-0",
            "zr-part-9",
            "",
        ] {
            super::report_left(shared, name);
        }
        let health = runtime.health();
        runtime.shutdown();
        let left = "left running at shutdown";
        assert_eq!(
            health.stopped,
            vec![
                (
                    1,
                    format!(
                        "it failed; {left}: its thread had not ended within the grace and 1s more"
                    )
                ),
                (
                    3,
                    format!("{left}: its disk thread had not ended within the grace and 1s more")
                ),
            ]
        );
        let followers: Vec<_> = health
            .followers
            .iter()
            .map(|(partition, follower, error)| {
                (*partition, follower.as_str(), error.starts_with(left))
            })
            .collect();
        assert_eq!(
            followers,
            vec![(1, "follower thread", true), (3, "follower thread", true)]
        );
    }

    /// The watch of stalls, left running at shutdown, is told in health as
    /// the reason it is not running, which makes the runtime unhealthy; a
    /// loader, as a failing loader of each partition it loads for, as a
    /// loader that panicked is.
    #[test]
    fn the_watch_and_a_loader_left_running_at_shutdown_are_told_in_health() {
        let runtime = Runtime::builder(zr_testkit::shelf::Shelf::new())
            .memory()
            .partitions(3)
            .configure(|cfg| cfg.loaders = 2)
            .start()
            .unwrap();
        let shared = &runtime.shared;
        let before = runtime.health();
        assert_eq!(before.watch_error, None);
        assert!(before.followers.is_empty(), "{:?}", before.followers);
        super::report_left(shared, "zr-watch");
        let health = runtime.health();
        assert!(!health.is_ok(), "{health:?}");
        super::report_left(shared, "zr-load-0");
        let health = runtime.health();
        runtime.shutdown();
        let left = "left running at shutdown: it had not ended within the grace and the margin";
        assert_eq!(health.watch_error.as_deref(), Some(left), "{health:?}");
        let loaders: Vec<_> = health
            .followers
            .iter()
            .map(|(partition, follower, error)| (*partition, follower.as_str(), error.as_str()))
            .collect();
        // Loader 0 of 2 loads for the partitions 0 and 2.
        assert_eq!(loaders, vec![(0, "loader", left), (2, "loader", left)]);
    }

    /// A shutdown has the followers stop catching up when the partitions'
    /// grace ends, so that they have the whole margin after it to end in.
    #[test]
    fn the_followers_stop_catching_up_when_the_grace_of_the_shutdown_ends() {
        let grace = Duration::from_millis(1500);
        let runtime = Runtime::builder(Asked)
            .memory()
            .partitions(2)
            .configure(|cfg| {
                cfg.follower_threads = 1;
                cfg.shutdown_grace = grace;
            })
            .start()
            .unwrap();
        let shared = runtime.shared.clone();
        let before = Instant::now();
        runtime.shutdown();
        let after = Instant::now();
        let by = *shared
            .followers_by
            .get()
            .expect("the shutdown set when the followers stop catching up");
        assert!(
            by >= before + grace && by <= after + grace,
            "the followers stop catching up {:?} after the call, for a grace of {grace:?} \
             (the shutdown took {:?})",
            by.saturating_duration_since(before),
            after - before
        );
    }
}
