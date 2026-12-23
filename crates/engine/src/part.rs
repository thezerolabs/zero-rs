//! What a partition is made of: its state and what the engine keeps beside
//! it. The engine holds one of these, and so does a follower that rebuilds
//! the same state from the log to take snapshots.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use zr_base::crc32c;
use zr_cluster::ReadOnlyFence;
use zr_core::record::{
    IncarnationBody, SYSTEM_KEY_MAX, SYSTEM_KIND_READ_ONLY_FENCE, SystemBody, VarRefusal,
    decode_read_only_fence_key, put_var, read_var,
};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecodeOutcome, IdemKey, Lsn, PartitionId, PartitionRule,
    Position, ReadSet, Refusal, RefusalCode, SnapshotCtx, StateStore, StateVersion, StateWrite,
    SubscriptionEnd, TableId, TableSpec, Timer, TimerOps, Timestamp, check_tables, hash64, limits,
};
use zr_io::Dir;
use zr_state::MemStore;

use crate::erasure::PendingErasures;
use crate::error::EngineError;
use crate::idem::{IdemStoreFactory, IdemTable, Place};
use crate::system::{SystemApplied, SystemTable};
use crate::timers::{TimerLimitError, TimerLimits, TimerStoreFactory, Timers, timer_bytes};

/// The snapshot's first bytes, which end with its version. Version 2 holds
/// the routing key of each remembered command, where version 1 held its
/// hash. Version 3 holds besides, after each command's idempotency key, one
/// byte that says whether it answers any caller ([`LEGACY`]) or the callers
/// of one scope ([`SCOPED`]), and then that scope after its length. A
/// partition that remembers no command for a scope is written in version 2,
/// byte for byte as before scopes, and both versions are read. Version 4
/// Version 5 is version 4 (allowing zero system entries) with the incarnation
/// boundary list after the system section and before the tables' section; a
/// partition at incarnation 0 (empty list) is written in version 4, 3 or 2,
/// byte for byte as before. Version 6 is version 5 (allowing zero system
/// entries and zero incarnations) with the active erased-reply watermark map
/// after the incarnation list and before the tables' section; a partition with
/// no active erased-reply watermarks is written in version 5, 4, 3 or 2, byte
/// for byte as before.
const MAGIC: &[u8; 8] = b"ZRSNAP\0\x03";

/// The first bytes of a snapshot of version 6.
const MAGIC_V6: &[u8; 8] = b"ZRSNAP\0\x06";

/// The first bytes of a snapshot of version 5.
const MAGIC_V5: &[u8; 8] = b"ZRSNAP\0\x05";

/// The first bytes of a snapshot of version 4.
const MAGIC_V4: &[u8; 8] = b"ZRSNAP\0\x04";

/// The first bytes of a snapshot of version 2.
const MAGIC_V2: &[u8; 8] = b"ZRSNAP\0\x02";

/// The bytes in front of the application's snapshot: the first bytes, the
/// partition, the position, the time and the length of what follows.
const HEADER: usize = 8 + 4 + 8 + 8 + 8;

/// What a snapshot of version 3 holds for a command that answers any
/// caller, remembered from a record written before scopes.
const LEGACY: u8 = 0;

/// What a snapshot of version 3 holds for a command that answers the
/// callers of one scope.
const SCOPED: u8 = 1;

/// The last position there is, which no record takes, so that the position
/// after every record is one there is (D475, D478).
const LAST: Lsn = Lsn(u64::MAX);

/// One partition's state, together with the idempotency table and the
/// timers, and the position up to which records have been applied.
///
/// There is one way a record changes a partition, and both the engine and
/// replay go through it, so a state rebuilt from the log is the state the
/// engine had.
pub struct Core<A: App> {
    pub(crate) app: Arc<A>,
    pub(crate) partition: PartitionId,
    pub(crate) partition_rule: PartitionRule,
    pub(crate) state: A::State,
    pub(crate) idem: IdemTable,
    pub(crate) timers: Timers,
    /// The stamp of the `set` that made each timer.
    pub(crate) stamps: Stamps,
    pub(crate) applied: Lsn,
    /// The time on the last record applied.
    pub(crate) at: Timestamp,
    /// The entries of the system records applied.
    pub(crate) system: SystemTable,
    /// Cluster-wide monotonic epoch-gated read-only write fence reconstructed
    /// from [`SYSTEM_KIND_READ_ONLY_FENCE`] system records.
    pub(crate) read_only_fence: ReadOnlyFence,
    /// Closed incarnations in order: `(incarnation, boundary, decided_at_ms)`.
    /// Entry `j` is closed by the incarnation entry `j + 1` placed after
    /// `boundary` at `decided_at_ms` milliseconds since the Unix epoch.
    /// The current incarnation is `last.0 + 1`, or `0` when empty.
    pub(crate) incarnations: Vec<(u32, Lsn, u64)>,
    /// Unbounded pending `(erased_at_lsn, placement_key)` expectations recorded
    /// whenever replay skips an erased fact at `p < q`, verified at `q`.
    pub(crate) pending_erasures: PendingErasures,
    /// Active erased-reply watermarks (`placement_key -> latest erasure LSN q`),
    /// kept only while `q` is newer than the oldest remembered idempotency entry.
    pub(crate) erased_replies: BTreeMap<Box<[u8]>, Lsn>,
    /// Highest committed record LSN on this copy that applied at least one
    /// cryptographic erasure (`App::erases`), or `Lsn::ZERO` if none since
    /// open/restore.
    pub(crate) last_erasure_lsn: Lsn,
    /// When `true` (multi-node group standbys), encountering an erased fact
    /// during replay halts cleanly before mutating `applied` or `store` and
    /// sets `erased_barrier` so the member installs a peer snapshot `>= q`
    /// (Rule 6) rather than replaying across a destroyed key.
    stop_on_erased_fact: bool,
    /// Minimum snapshot LSN `q` required when `stop_on_erased_fact` halted
    /// replay on an erased pre-`q` fact.
    erased_barrier: Option<Lsn>,
    /// The system records applied since they were last taken, kept only
    /// once someone watches ([`Core::watch_system`]).
    pub(crate) watched: Option<Vec<SystemApplied>>,
    idem_entries: usize,
    idem_bytes: usize,
    scratch: Vec<A::Fact>,
    /// Reusable buffer for timer operations staged during a live commit so a
    /// record that breaches timer limits leaves `timers` unchanged.
    staged_timers: Vec<TimerOp>,
    /// Set while the application applies a record's facts, and cleared once
    /// it has applied them all. A panic of the application in between
    /// leaves it set, with a state that holds half of the record (DX11210).
    poisoned: bool,
    /// The counts of the record being applied against the limits of one
    /// record, kept outside the call that applies it, so that a panic
    /// after a limit is broken still finds the mark.
    pub(crate) tally: Tally,
    /// What the facts of a record read from the log name, for the check
    /// of the names' limits.
    named: ReadSet,
    /// For an application with tables: the store its tables are written
    /// into, which [`Core::apply_record`] writes through and whose
    /// checkpoint a snapshot carries. The standby's copy holds one; a copy
    /// made for an engine ([`Core::duplicate`]) and the engine's own hold
    /// none. The lock is taken only by the thread that applies, so that it
    /// can publish a version from a shared reference
    /// ([`Core::publish_tables`]); applying takes no lock.
    store: Option<Mutex<Box<dyn StateStore>>>,
    /// On a copy made for an engine: the tables at the copy's position,
    /// which the engine starts from.
    pub(crate) version: Option<Arc<dyn StateVersion>>,
}

/// Destination store/writer passed into [`Core::apply_record_in`].
enum ApplyTarget<'a> {
    None,
    Store(&'a mut dyn StateStore),
    Writer(&'a mut dyn StateWrite),
}

/// The store a new partition of an application with tables writes into:
/// the store in memory, in this stage.
fn new_store(tables: &[TableSpec]) -> Option<Mutex<Box<dyn StateStore>>> {
    (!tables.is_empty()).then(|| Mutex::new(Box::new(MemStore::new(tables)) as Box<dyn StateStore>))
}

impl<A: App> Core<A> {
    /// An empty partition. The idempotency table remembers up to
    /// `idem_entries` commands and `idem_bytes` bytes of replies.
    ///
    /// For an application with tables it holds an empty store of them,
    /// which the records it applies write into.
    pub fn new(
        app: Arc<A>,
        partition: PartitionId,
        idem_entries: usize,
        idem_bytes: usize,
    ) -> Core<A> {
        let state = app.init(partition);
        let stamps = Stamps::new(!app.tables().is_empty());
        let store = new_store(app.tables());
        Core {
            app,
            partition,
            partition_rule: PartitionRule::WholeKey,
            state,
            idem: IdemTable::new(idem_entries, idem_bytes),
            timers: Timers::default(),
            stamps,
            applied: Lsn::ZERO,
            at: Timestamp(0),
            system: SystemTable::default(),
            read_only_fence: ReadOnlyFence::new(),
            incarnations: Vec::new(),
            pending_erasures: PendingErasures::new(),
            erased_replies: BTreeMap::new(),
            last_erasure_lsn: Lsn::ZERO,
            stop_on_erased_fact: false,
            erased_barrier: None,
            watched: None,
            idem_entries,
            idem_bytes,
            scratch: Vec::new(),
            staged_timers: Vec::new(),
            poisoned: false,
            tally: Tally::default(),
            named: ReadSet::new(),
            store,
            version: None,
        }
    }

    /// Publishes a version of the tables at this copy's position, if they
    /// changed since the last one, and returns it. `None` for an
    /// application with no tables, a copy that holds no store, or tables
    /// unchanged. When to publish is the caller's to say: the standby's
    /// thread, every so often and when a reader or the engine waits
    /// (2.6).
    ///
    /// **Not stable**: the standby's side of the tables, for the runtime
    /// and the simulator.
    #[doc(hidden)]
    pub fn publish_tables(&self) -> Option<Arc<dyn StateVersion>> {
        let store = self.store.as_ref()?;
        store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .publish()
    }

    /// The newest version of the tables published, or the version a copy
    /// made for an engine holds. `None` for an application with no tables.
    ///
    /// **Not stable**, as [`Core::publish_tables`].
    #[doc(hidden)]
    pub fn tables_version(&self) -> Option<Arc<dyn StateVersion>> {
        match &self.store {
            Some(store) => Some(
                store
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .version(),
            ),
            None => self.version.clone(),
        }
    }

    /// Whether a reader waits for a position this copy's store holds and
    /// no published version shows yet ([`StateStore::wanted`]).
    ///
    /// **Not stable**, as [`Core::publish_tables`].
    #[doc(hidden)]
    pub fn tables_wanted(&self) -> bool {
        self.store.as_ref().is_some_and(|store| {
            store
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .wanted()
        })
    }

    /// The bytes the checkpoint of this copy's store takes now; zero for a
    /// copy with no store, or a store that cannot say.
    ///
    /// **Not stable**, as [`Core::publish_tables`].
    #[doc(hidden)]
    pub fn tables_checkpoint_bytes(&self) -> u64 {
        self.store.as_ref().map_or(0, |store| {
            store
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .checkpoint_bytes()
        })
    }

    /// Whether this copy holds a store of its tables.
    pub(crate) fn has_store(&self) -> bool {
        self.store.is_some()
    }

    /// Takes the store out of this copy and returns a version of the
    /// tables at its position: what an engine built from this copy starts
    /// from. The version a copy made for an engine holds, if it holds no
    /// store.
    ///
    /// `None` if the tables it holds are not at its position: those of a
    /// copy whose records were written elsewhere
    /// ([`Core::apply_record_to`]).
    pub(crate) fn take_tables(&mut self) -> Option<Arc<dyn StateVersion>> {
        let version = match self.store.take() {
            Some(store) => {
                let mut store = store.into_inner().unwrap_or_else(PoisonError::into_inner);
                store.publish();
                store.version()
            }
            None => self.version.take()?,
        };
        (version.position() == self.applied).then_some(version)
    }

    /// An empty partition like this one: the same application, the same
    /// partition and the same bounds.
    pub(crate) fn emptied(&self) -> Core<A> {
        let mut core = Core::new(
            self.app.clone(),
            self.partition,
            self.idem_entries,
            self.idem_bytes,
        )
        .with_partition_rule(self.partition_rule)
        .with_idem_legacy_max_records(self.idem.legacy_max_records())
        .with_stop_on_erased_fact(self.stop_on_erased_fact);
        if let Some(factory) = self.timers.disk_factory()
            && let Ok((store, cfg)) = factory()
        {
            core.timers.set_disk_wheel(store, cfg, Some(factory));
        }
        if let Some(factory) = self.idem.ttl_factory()
            && let Ok((store, cfg)) = factory()
        {
            core.idem
                .set_ttl_store(store, cfg, Some(factory), Timestamp(0));
        }
        core
    }

    /// A partition like this one, rebuilt from a snapshot taken at `lsn`.
    pub(crate) fn restored(&self, lsn: Lsn, bytes: &[u8]) -> Result<Core<A>, EngineError> {
        let mut core = Core::restore_with(
            self.app.clone(),
            self.partition,
            self.idem_entries,
            self.idem_bytes,
            lsn,
            bytes,
            None,
            self.timers.disk_factory(),
            self.idem.ttl_factory(),
        )?;
        core.set_partition_rule(self.partition_rule);
        core.set_idem_legacy_max_records(self.idem.legacy_max_records());
        core.set_stop_on_erased_fact(self.stop_on_erased_fact);
        Ok(core)
    }

    /// Sets the partition's [`PartitionRule`] used to extract placement keys
    /// for cryptographic erasure timer cancellation, pending-erasure tracking,
    /// and erased-reply checks.
    pub fn set_partition_rule(&mut self, rule: PartitionRule) {
        self.partition_rule = rule;
    }

    /// Returns this partition with [`Core::set_partition_rule`] applied.
    pub fn with_partition_rule(mut self, rule: PartitionRule) -> Core<A> {
        self.partition_rule = rule;
        self
    }

    /// The [`PartitionRule`] configured on this partition core.
    pub fn partition_rule(&self) -> PartitionRule {
        self.partition_rule
    }

    /// Cluster-wide monotonic epoch-gated read-only write fence state applied
    /// on this partition core.
    pub fn read_only_fence(&self) -> &ReadOnlyFence {
        &self.read_only_fence
    }

    /// Monotonically synchronizes this partition core's [`ReadOnlyFence`] with
    /// an authoritative `fence` (such as a VSR replica's superblock/effective
    /// fence state).
    pub fn sync_read_only_fence(&mut self, fence: &ReadOnlyFence) {
        let cur = (
            self.read_only_fence.current_epoch(),
            self.read_only_fence.is_fenced(),
        );
        let incoming = (fence.current_epoch(), fence.is_fenced());
        if incoming <= cur {
            return;
        }
        if fence.is_fenced() {
            let _ = self.read_only_fence.fence_read_only(fence.current_epoch());
        } else if self.read_only_fence.is_fenced() {
            let _ = self.read_only_fence.unfence(fence.current_epoch());
        } else {
            let _ = self.read_only_fence.advance_epoch(fence.current_epoch());
        }
    }

    /// Highest record LSN applied by this copy since open/restore that carried
    /// at least one cryptographic erasure fact (`App::erases`), or `Lsn::ZERO`
    /// if none.
    pub fn last_erasure_lsn(&self) -> Lsn {
        self.last_erasure_lsn
    }

    /// Configures whether encountering a [`DecodeOutcome::Erased`] fact during
    /// replay halts before advancing `applied` and records an
    /// [`Core::erased_barrier`] so a live group member installs a peer snapshot
    /// `>= q` (Rule 6) instead of replaying across a destroyed key.
    pub fn set_stop_on_erased_fact(&mut self, stop: bool) {
        self.stop_on_erased_fact = stop;
        if !stop {
            self.erased_barrier = None;
        }
    }

    /// Builder form of [`Core::set_stop_on_erased_fact`].
    pub fn with_stop_on_erased_fact(mut self, stop: bool) -> Core<A> {
        self.set_stop_on_erased_fact(stop);
        self
    }

    /// Minimum peer snapshot LSN `q` required when replay halted on an erased
    /// pre-`q` fact under [`Core::set_stop_on_erased_fact`].
    pub fn erased_barrier(&self) -> Option<Lsn> {
        self.erased_barrier
    }

    /// Clears any recorded [`Core::erased_barrier`].
    pub fn clear_erased_barrier(&mut self) {
        self.erased_barrier = None;
    }

    /// Pending erasure expectations recorded during replay of erased facts.
    pub fn pending_erasures(&self) -> &PendingErasures {
        &self.pending_erasures
    }

    /// Configures a directory and in-memory byte threshold for spilling
    /// unbounded pending-erasure runs during replay.
    pub fn set_pending_dir(&mut self, dir: Arc<dyn Dir>, spill_threshold_bytes: usize) {
        self.pending_erasures
            .set_spill_dir(dir, spill_threshold_bytes);
    }

    /// Atomically writes `pending_erasures.bin` beside a checkpoint at
    /// [`Core::applied`] in `dir`, returning the number of pending entries
    /// persisted.
    pub fn save_pending_erasures(&mut self, dir: &dyn Dir) -> Result<u64, EngineError> {
        self.pending_erasures.write_companion(dir, self.applied)
    }

    /// Two-phase stage of pending erasures for [`Core::applied`] without
    /// overwriting an existing companion file until the checkpoint commits.
    pub(crate) fn stage_pending_erasures(&self, dir: &dyn Dir) -> Result<u64, EngineError> {
        self.pending_erasures.stage_companion(dir, self.applied)
    }

    /// Promotes a staged pending-erasures companion file after checkpoint
    /// durability succeeds.
    pub(crate) fn commit_pending_erasures(
        &mut self,
        dir: &dyn Dir,
        count: u64,
    ) -> Result<(), EngineError> {
        self.pending_erasures.commit_staged_companion(dir, count)
    }

    /// Opens and validates `pending_erasures.bin` in `dir` for a partition
    /// restored at [`Core::applied`].
    pub fn load_pending_erasures(
        &mut self,
        dir: Arc<dyn Dir>,
        spill_threshold_bytes: usize,
    ) -> Result<(), EngineError> {
        self.pending_erasures =
            PendingErasures::open_companion(dir, self.applied, spill_threshold_bytes)?;
        Ok(())
    }

    /// Returns the erasure position `q > lsn` if a repeated command under
    /// routing `key` originally decided at `lsn` had its placement key erased
    /// at a later position.
    #[inline]
    pub(crate) fn reply_erased_at(&self, key: &[u8], lsn: Lsn) -> Option<Lsn> {
        if self.erased_replies.is_empty() {
            return None;
        }
        self.partition_rule
            .placement_key(key)
            .ok()
            .and_then(|pk| self.erased_replies.get(pk).copied())
            .filter(|&erased_at| lsn < erased_at)
    }

    /// Cancels every durable timer whose routing key maps to `placement_key`
    /// under [`Core::partition_rule`], removing each cancelled timer's stamp.
    pub(crate) fn cancel_timers_for_placement_key(&mut self, placement_key: &[u8]) {
        let cancelled = self
            .timers
            .cancel_by_placement_key(self.partition_rule, placement_key);
        for id in cancelled {
            self.stamps.remove(id);
        }
    }

    /// Drops erased-reply watermarks once every idempotency entry decided
    /// before that erasure has aged out of [`Core::idem`].
    fn prune_erased_replies(&mut self) {
        if self.erased_replies.is_empty() {
            return;
        }
        let oldest = self.idem.oldest_lsn();
        self.erased_replies
            .retain(|_, &mut erased_at| oldest.is_some_and(|o| o < erased_at));
    }

    /// Sets the maximum age, in committed records, for legacy idempotency
    /// entries remembered from version-1 records or version-2 snapshots,
    /// immediately dropping any already at or past that age at
    /// [`Core::applied`]. `None` keeps legacy entries until normal count or
    /// byte eviction.
    pub fn set_idem_legacy_max_records(&mut self, max_records: Option<u64>) {
        self.idem.set_legacy_max_records(max_records, self.applied);
        self.prune_erased_replies();
    }

    /// Returns this partition with [`Core::set_idem_legacy_max_records`]
    /// applied.
    pub fn with_idem_legacy_max_records(mut self, max_records: Option<u64>) -> Core<A> {
        self.set_idem_legacy_max_records(max_records);
        self
    }

    /// The maximum age, in committed records, configured for legacy
    /// idempotency entries, if any.
    pub fn idem_legacy_max_records(&self) -> Option<u64> {
        self.idem.legacy_max_records()
    }

    /// Whether the application panicked while it applied a record to this
    /// partition. Its state may then hold half of that record, while
    /// [`Core::applied`] still says the record before it. Such a partition
    /// is not applied to again ([`Core::apply_record`]), and neither saved
    /// ([`Core::snapshot`]) nor copied ([`Core::duplicate`]): whoever holds
    /// it drops it and starts from a snapshot taken before (DX11210).
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// The application.
    pub fn app(&self) -> &Arc<A> {
        &self.app
    }

    /// The partition this is.
    pub fn partition(&self) -> PartitionId {
        self.partition
    }

    /// The position of the last record applied.
    pub fn applied(&self) -> Lsn {
        self.applied
    }

    /// The application's state.
    pub fn state(&self) -> &A::State {
        &self.state
    }

    /// The number of commands remembered for idempotency.
    pub fn remembered(&self) -> usize {
        self.idem.len()
    }

    /// Live entries held in the bounded hot RAM ring when backed by a
    /// [`crate::TtlIdempotencyStore`], or `None` when using the default
    /// in-RAM `IdemTable`.
    pub fn ttl_idem_ram_len(&self) -> Option<usize> {
        self.idem.ttl_ram_len()
    }

    /// Spilled idempotency records tracked in `zr-state` when backed by a
    /// [`crate::TtlIdempotencyStore`], or `None` when using the default
    /// in-RAM `IdemTable`.
    pub fn ttl_idem_spilled_count(&self) -> Option<u64> {
        self.idem.ttl_spilled_count()
    }

    /// Cumulative lookup, Bloom, spillover, and expiration statistics when
    /// backed by a [`crate::TtlIdempotencyStore`].
    pub fn ttl_idem_stats(&self) -> Option<crate::TtlIdemStats> {
        self.idem.ttl_stats()
    }

    /// Attaches a `zr-state`-backed [`crate::TtlIdempotencyStore`] to this
    /// partition core so only `config.ram_capacity` hot entries and the
    /// partitioned counting Bloom filter remain in RAM while older unexpired
    /// keys spill to `store` and expire at `config.ttl_ms`.
    pub fn set_ttl_idempotency<S: StateStore>(&mut self, store: S, config: crate::TtlIdemConfig) {
        self.idem
            .set_ttl_store(Box::new(store), config, None, self.at);
    }

    /// Builder variant of [`Core::set_ttl_idempotency`].
    pub fn with_ttl_idempotency<S: StateStore>(
        mut self,
        store: S,
        config: crate::TtlIdemConfig,
    ) -> Core<A> {
        self.set_ttl_idempotency(store, config);
        self
    }

    /// Attaches a factory opening a `zr-state`-backed [`crate::TtlIdempotencyStore`]
    /// on this partition core and on any duplicate/restored core derived from it.
    #[doc(hidden)]
    pub fn set_ttl_idempotency_factory(
        &mut self,
        factory: IdemStoreFactory,
    ) -> Result<(), zr_core::StoreError> {
        let (store, cfg) = factory()?;
        self.idem.set_ttl_store(store, cfg, Some(factory), self.at);
        Ok(())
    }

    /// The number of timers set.
    pub fn timers(&self) -> usize {
        self.timers.len()
    }

    /// Number of durable timers currently cached in the bounded RAM prefetch
    /// window (or total in-RAM timers when no [`zr_state::DiskTimerWheel`] is
    /// configured).
    pub fn timer_prefetched_len(&self) -> usize {
        self.timers.prefetched_len()
    }

    /// Attaches a `zr-state`-backed [`zr_state::DiskTimerWheel`] to this
    /// partition core so only timers within `config.prefetch_window_ms` (bounded
    /// by `config.max_prefetch_entries`) remain in RAM while long-horizon timers
    /// spill to `store`.
    pub fn set_disk_timer_wheel<S: StateStore>(
        &mut self,
        store: S,
        config: zr_state::TimerWheelConfig,
    ) {
        self.timers.set_disk_wheel(Box::new(store), config, None);
    }

    /// Builder variant of [`Core::set_disk_timer_wheel`].
    pub fn with_disk_timer_wheel<S: StateStore>(
        mut self,
        store: S,
        config: zr_state::TimerWheelConfig,
    ) -> Core<A> {
        self.set_disk_timer_wheel(store, config);
        self
    }

    /// Attaches a factory opening a `zr-state`-backed [`zr_state::DiskTimerWheel`]
    /// on this partition core and on any duplicate/restored core derived from it.
    #[doc(hidden)]
    pub fn set_disk_timer_wheel_factory(
        &mut self,
        factory: TimerStoreFactory,
    ) -> Result<(), zr_core::StoreError> {
        let (store, cfg) = factory()?;
        self.timers.set_disk_wheel(store, cfg, Some(factory));
        Ok(())
    }

    /// Flushes any staged auxiliary disk-backed timer or TTL idempotency
    /// mutations to the backing state stores.
    pub fn flush_auxiliary_stores(&mut self) {
        self.timers.flush_pending();
        self.idem.flush_pending();
    }

    /// The timer set under `id`, if there is one. For the simulator's
    /// oracle, which runs a timer's record again.
    #[doc(hidden)]
    pub fn timer(&self, id: u64) -> Option<&Timer> {
        self.timers.get(id)
    }

    /// The entries of the system records applied.
    pub fn system(&self) -> &SystemTable {
        &self.system
    }

    /// The current incarnation of this partition's applied state: one above
    /// the last closed incarnation in [`Core::incarnations`], or `0` when the
    /// list is empty.
    pub fn incarnation(&self) -> u32 {
        self.incarnations.last().map_or(0, |&(j, _, _)| j + 1)
    }

    /// Closed incarnations in ascending order: each element is
    /// `(incarnation, boundary, decided_at_ms)`, where `boundary` is the last
    /// position kept from `incarnation` and `decided_at_ms` is the wall-clock
    /// decision time in milliseconds since the Unix epoch of the incarnation
    /// entry `incarnation + 1` that ended it.
    pub fn incarnations(&self) -> &[(u32, Lsn, u64)] {
        &self.incarnations
    }

    /// The kept boundary of closed `incarnation`, or `None` if `incarnation`
    /// is the current incarnation or a later one.
    pub fn boundary_of(&self, incarnation: u32) -> Option<Lsn> {
        let index = usize::try_from(incarnation).ok()?;
        let &(ended, boundary, _) = self.incarnations.get(index)?;
        debug_assert_eq!(ended, incarnation);
        Some(boundary)
    }

    /// Each closed `(incarnation, boundary)` strictly after `since`, or all
    /// closed incarnations when `since` is `None`.
    pub fn boundaries_since(&self, since: Option<u32>) -> Vec<(u32, Lsn)> {
        let start = match since {
            None => 0,
            Some(s) => usize::try_from(s)
                .ok()
                .and_then(|n| n.checked_add(1))
                .unwrap_or(usize::MAX),
        };
        if start >= self.incarnations.len() {
            return Vec::new();
        }
        self.incarnations[start..]
            .iter()
            .map(|&(j, boundary, _)| (j, boundary))
            .collect()
    }

    /// Appends a closed incarnation `(ended, boundary, decided_at)` to the
    /// applied incarnation list, advancing [`Core::incarnation`] to
    /// `ended + 1`.
    ///
    /// Returns an error if the partition is poisoned, `ended` does not match
    /// the current incarnation, `ended` is [`u32::MAX`], `boundary` is not
    /// strictly above the previous closed boundary, or `boundary` lies past
    /// [`Core::applied`].
    pub fn record_incarnation(
        &mut self,
        ended: u32,
        boundary: Lsn,
        decided_at: u64,
    ) -> Result<(), EngineError> {
        if self.poisoned {
            return Err(EngineError::Poisoned);
        }
        let lsn = self.applied.next();
        if ended != self.incarnation() {
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new("incarnation number does not match the current incarnation"),
            });
        }
        if ended == u32::MAX {
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new("incarnation number overflow"),
            });
        }
        if self
            .incarnations
            .last()
            .is_some_and(|&(_, prev, _)| boundary <= prev)
        {
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new(
                    "incarnation boundary is not strictly above the previous boundary",
                ),
            });
        }
        if boundary > self.applied {
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new("incarnation boundary is past the last applied position"),
            });
        }
        self.incarnations.push((ended, boundary, decided_at));
        Ok(())
    }

    /// Checks a client-supplied position `(incarnation, lsn)` against the
    /// applied incarnation list.
    ///
    /// An absent incarnation means the current incarnation and always passes
    /// here. An incarnation above the current one is refused `NotCaughtUp`
    /// carrying this partition's current incarnation; a closed incarnation
    /// whose kept boundary lies below `lsn` is refused `PositionLost` carrying
    /// the position's own incarnation and its boundary.
    pub(crate) fn check_position(
        &self,
        incarnation: Option<u32>,
        lsn: Lsn,
        retry_after_ms: u32,
    ) -> Result<(), Refusal> {
        let Some(inc) = incarnation else {
            return Ok(());
        };
        let current = self.incarnation();
        if inc > current {
            return Err(Refusal::not_caught_up(current, retry_after_ms));
        }
        if inc < current {
            let Some(boundary) = self.boundary_of(inc) else {
                return Err(Refusal::new(
                    RefusalCode::Damaged,
                    format!("incarnation boundary missing for incarnation {inc}"),
                ));
            };
            if lsn > boundary {
                return Err(Refusal::position_lost(inc, boundary));
            }
        }
        Ok(())
    }

    /// Checks a reader, subscriber, sink cursor, or backup position
    /// `(incarnation, lsn)` against the applied incarnation boundary list.
    ///
    /// Returns [`RefusalCode::PositionLost`] (carrying `incarnation` and the
    /// last kept position of that incarnation) when `incarnation` is closed
    /// and `lsn` lies past its boundary, or [`RefusalCode::NotCaughtUp`] when
    /// `incarnation` is above [`Core::incarnation`].
    pub fn check_reader_position(
        &self,
        incarnation: u32,
        lsn: Lsn,
        retry_after_ms: u32,
    ) -> Result<(), Refusal> {
        self.check_position(Some(incarnation), lsn, retry_after_ms)
    }

    /// Checks this partition core's applied `(incarnation, applied)` position
    /// and closed boundary prefix against a cluster's chosen incarnation
    /// boundary list `(j, H_j, T)`.
    ///
    /// Returns [`RefusalCode::PositionLost`] naming the stale incarnation and
    /// its kept boundary if a closed incarnation in `chosen_boundaries` ended
    /// strictly below [`Core::applied`], or if any local closed boundary
    /// differs from or extends beyond `chosen_boundaries` (for example a
    /// snapshot or checkpoint taken after an abandoned incarnation change).
    pub fn check_snapshot_against(
        &self,
        chosen_boundaries: &[(u32, Lsn, u64)],
    ) -> Result<(), Refusal> {
        for &(ended, local_boundary, local_at) in &self.incarnations {
            match chosen_boundaries.iter().find(|&&(j, _, _)| j == ended) {
                Some(&(_, chosen_boundary, chosen_at))
                    if chosen_boundary == local_boundary && chosen_at == local_at => {}
                Some(&(_, chosen_boundary, _)) => {
                    return Err(Refusal::position_lost(ended, chosen_boundary));
                }
                None => {
                    return Err(Refusal::position_lost(ended, local_boundary));
                }
            }
        }
        let my_inc = self.incarnation();
        if let Some(&(_, kept_boundary, _)) =
            chosen_boundaries.iter().find(|&&(j, _, _)| j == my_inc)
            && self.applied > kept_boundary
        {
            return Err(Refusal::position_lost(my_inc, kept_boundary));
        }
        Ok(())
    }

    /// The time on the last record applied.
    pub fn at(&self) -> Timestamp {
        self.at
    }

    /// Keeps, from now on, each system record applied, to be taken with
    /// [`Core::take_system`].
    pub fn watch_system(&mut self) {
        self.watched.get_or_insert_with(Vec::new);
    }

    /// The system records applied since the last call, in the order of the
    /// log; none unless [`Core::watch_system`] was called.
    pub fn take_system(&mut self) -> Vec<SystemApplied> {
        self.watched
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Applies a system record at `lsn`, the one after the last applied:
    /// its entries, then the record's place in the log, as a record with no
    /// key, no reply and no facts.
    pub(crate) fn commit_system(
        &mut self,
        lsn: Lsn,
        at: Timestamp,
        body: &SystemBody<'_>,
        replay: bool,
    ) {
        if body.kind() == SYSTEM_KIND_READ_ONLY_FENCE {
            for (key, end) in body.entries() {
                if end > at
                    && let Some((fenced, epoch)) = decode_read_only_fence_key(key)
                {
                    if fenced {
                        let _ = self.read_only_fence.fence_read_only(epoch);
                    } else {
                        let _ = self.read_only_fence.unfence(epoch);
                    }
                }
            }
        }
        self.system.apply(at, body);
        if let Some(watched) = &mut self.watched {
            watched.push(SystemTable::applied(lsn, at, body));
        }
        self.commit(lsn, at, b"", None, None, b"", &[], replay, None, None, None);
    }

    /// Applies an incarnation-change record at `lsn`, verifying that its
    /// boundary equals the last applied position and its number is strictly
    /// one above the current incarnation. Any violation poisons the core so a
    /// standby halts as damaged rather than continuing with a divergent list.
    fn commit_incarnation(
        &mut self,
        lsn: Lsn,
        at: Timestamp,
        inc: IncarnationBody,
    ) -> Result<(), EngineError> {
        let Some(ended) = inc.incarnation.checked_sub(1) else {
            self.poisoned = true;
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new("incarnation number must be at least 1"),
            });
        };
        if inc.boundary != self.applied {
            self.poisoned = true;
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new("incarnation boundary must equal the preceding position"),
            });
        }
        if let Err(err) = self.record_incarnation(ended, inc.boundary, inc.decided_at) {
            self.poisoned = true;
            return Err(err);
        }
        self.commit(lsn, at, b"", None, None, b"", &[], true, None, None, None);
        Ok(())
    }

    /// The one place a record changes the partition. A command with an
    /// idempotency key is remembered where the table files it, for the scope
    /// it comes with, or, with none, for any caller, as one read from a
    /// record written before scopes is.
    ///
    /// `writing` is where `apply` writes the tables, for an application
    /// with tables: the engine's table on the primary, the store on a
    /// standby. Each write is counted against the limits of one record, and
    /// none is taken past the first that breaks one: the facts after it are
    /// not applied, the breach is returned, and the partition is left
    /// poisoned with half of the record, for its owner to replace. Inside
    /// the window after a breach the timers the record sets, cancels or
    /// fires are held in `writing.held` too, for the engine to apply once
    /// the record is whole.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit(
        &mut self,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        idem: Option<(Place, Option<&[u8]>)>,
        timer: Option<u64>,
        reply: &[u8],
        facts: &[A::Fact],
        replay: bool,
        writing: Option<Writing<'_>>,
        timer_limits: Option<TimerLimits>,
        mut sub_ends: Option<&mut Vec<SubscriptionEnd>>,
    ) -> Option<Breach> {
        debug_assert_eq!(lsn, self.applied.next());
        let was_poisoned = self.poisoned;
        // Cleared below, once every fact is applied. If the application
        // panics in between, the mark stays.
        self.poisoned = true;
        let mut erased_keys: Vec<Box<[u8]>> = Vec::new();
        for fact in facts {
            if let Some(pk) = self.app.erases(fact) {
                erased_keys.push(Box::<[u8]>::from(pk));
            }
        }
        match writing {
            None => match timer_limits {
                None => {
                    if let Some(id) = timer {
                        // The timer fired. Its facts may set it again.
                        self.timers.remove_id(id);
                        self.stamps.remove(id);
                    }
                    for fact in facts {
                        let mut timers = Stamped {
                            timers: &mut self.timers,
                            stamps: &mut self.stamps,
                            limits: None,
                            breach: None,
                        };
                        let mut ctx = ApplyCtx::new(lsn, at, key, replay, &mut timers);
                        if let Some(ends) = &mut sub_ends {
                            ctx = ctx.with_subscription_ends(ends);
                        }
                        self.app.apply(&mut self.state, fact, &mut ctx);
                    }
                    for pk in &erased_keys {
                        self.cancel_timers_for_placement_key(pk);
                    }
                }
                Some(limits) => {
                    let mut staged = std::mem::take(&mut self.staged_timers);
                    staged.clear();
                    let mut count = self.timers.len();
                    if timer.is_some_and(|id| self.timers.contains(id)) {
                        count -= 1;
                    }
                    let mut overrides: Option<HashMap<u64, bool>> = None;
                    let mut timer_err: Option<TimerLimitError> = None;
                    for fact in facts {
                        let mut timers = StagedTimers {
                            existing: &self.timers,
                            fired: timer,
                            list: &mut staged,
                            overrides: &mut overrides,
                            count: &mut count,
                            limits,
                            breach: &mut timer_err,
                        };
                        let mut ctx = ApplyCtx::new(lsn, at, key, replay, &mut timers);
                        if let Some(ends) = &mut sub_ends {
                            ctx = ctx.with_subscription_ends(ends);
                        }
                        self.app.apply(&mut self.state, fact, &mut ctx);
                        if let Some(err) = timer_err {
                            staged.clear();
                            self.staged_timers = staged;
                            return Some(timer_breach(err));
                        }
                    }
                    if let Some(id) = timer {
                        self.timers.remove_id(id);
                        self.stamps.remove(id);
                    }
                    if !staged.is_empty() {
                        self.release_timers(&mut staged);
                    }
                    self.staged_timers = staged;
                    for pk in &erased_keys {
                        self.cancel_timers_for_placement_key(pk);
                    }
                }
            },
            Some(Writing {
                store,
                mut held,
                named,
            }) => {
                let named = named.unwrap_or(&self.named);
                self.tally.reset();
                let mut held_count = self.timers.len();
                match held.as_deref_mut() {
                    Some(list) => {
                        list.clear();
                        if let Some(id) = timer {
                            if self.timers.contains(id) {
                                held_count -= 1;
                            }
                            list.push(TimerOp::Fired(id));
                        }
                    }
                    None => {
                        if let Some(id) = timer {
                            self.timers.remove_id(id);
                            self.stamps.remove(id);
                        }
                    }
                }
                let tables = self.app.tables();
                for fact in facts {
                    let mut counted = Counted {
                        inner: &mut *store,
                        tally: &mut self.tally,
                        tables,
                        named,
                    };
                    let mut timer_err: Option<TimerLimitError> = None;
                    let mut stamped;
                    let mut holding;
                    let timers: &mut dyn TimerOps = match held.as_deref_mut() {
                        Some(list) => {
                            holding = Held {
                                list,
                                stamps: &self.stamps,
                                count: &mut held_count,
                                limits: timer_limits,
                                breach: &mut timer_err,
                            };
                            &mut holding
                        }
                        None => {
                            stamped = Stamped {
                                timers: &mut self.timers,
                                stamps: &mut self.stamps,
                                limits: timer_limits,
                                breach: Some(&mut timer_err),
                            };
                            &mut stamped
                        }
                    };
                    let mut ctx =
                        ApplyCtx::new(lsn, at, key, replay, timers).with_store(&mut counted);
                    if let Some(ends) = &mut sub_ends {
                        ctx = ctx.with_subscription_ends(ends);
                    }
                    self.app.apply(&mut self.state, fact, &mut ctx);
                    if let Some(breach) = self.tally.breach {
                        return Some(breach);
                    }
                    if let Some(err) = timer_err {
                        let breach = timer_breach(err);
                        self.tally.breach = Some(breach);
                        return Some(breach);
                    }
                }
                match held {
                    Some(list) => {
                        for pk in &erased_keys {
                            list.push(TimerOp::CancelPlacement(pk.clone()));
                        }
                    }
                    None => {
                        for pk in &erased_keys {
                            self.cancel_timers_for_placement_key(pk);
                        }
                    }
                }
            }
        }
        self.idem.evict_legacy(lsn);
        if let Some((place, scope)) = idem {
            self.idem
                .insert_at_with_time(place, key, scope, lsn, reply, at);
        }
        if !erased_keys.is_empty() {
            self.last_erasure_lsn = self.last_erasure_lsn.max(lsn);
        }
        for pk in erased_keys {
            self.erased_replies
                .entry(pk)
                .and_modify(|cur| *cur = (*cur).max(lsn))
                .or_insert(lsn);
        }
        self.prune_erased_replies();
        self.applied = lsn;
        if at > self.at {
            self.at = at;
        }
        self.poisoned = was_poisoned;
        None
    }

    /// Applies the timers a record set, cancelled or fired, held while its
    /// `apply` ran inside the window, in the order it made them.
    pub(crate) fn release_timers(&mut self, held: &mut Vec<TimerOp>) {
        for op in held.drain(..) {
            match op {
                TimerOp::Fired(id) => {
                    self.timers.remove_id(id);
                    self.stamps.remove(id);
                }
                TimerOp::Set(timer) => {
                    self.stamps.set(timer.id);
                    self.timers.set(timer);
                }
                TimerOp::Cancel(id) => {
                    self.stamps.remove(id);
                    self.timers.cancel(id);
                }
                TimerOp::CancelPlacement(pk) => {
                    self.cancel_timers_for_placement_key(&pk);
                }
            }
        }
    }

    /// Takes the state of `copy`, a copy of the partition at the same
    /// position, in place of a state that a record which broke a limit left
    /// half changed inside the window: nothing else of the record was kept.
    pub(crate) fn take_state(&mut self, copy: Core<A>) {
        debug_assert_eq!(copy.applied, self.applied);
        self.state = copy.state;
        self.poisoned = false;
    }

    /// Applies one record read from the log. The record must be the one
    /// after the last applied. No record takes the last position there is,
    /// 2^64 - 1, so one said to be there is refused (D478). On an error
    /// nothing has changed.
    ///
    /// If the application panics while it applies the record, the partition
    /// is poisoned ([`Core::is_poisoned`]), and every later call returns
    /// [`EngineError::Poisoned`].
    ///
    /// For an application with tables the record's writes go into the
    /// store this copy holds: the standby writes through its store. A copy
    /// that holds none applies no record.
    pub fn apply_record(&mut self, lsn: Lsn, payload: &[u8]) -> Result<(), EngineError> {
        let Some(mut store) = self.store.take() else {
            return self.apply_record_in(lsn, payload, ApplyTarget::None);
        };
        let result = {
            let inner = store.get_mut().unwrap_or_else(PoisonError::into_inner);
            self.apply_record_in(lsn, payload, ApplyTarget::Store(inner.as_mut()))
        };
        self.store = Some(store);
        result
    }

    /// Applies one record read from the log as [`Core::apply_record`] does,
    /// writing the partition's tables into `store` in place of a store of
    /// its own: for a copy whose tables are kept elsewhere. A store this
    /// copy held is dropped, since it no longer follows the copy.
    ///
    /// **Not stable**: the standby's path, for the runtime and the
    /// simulator.
    #[doc(hidden)]
    pub fn apply_record_to(
        &mut self,
        lsn: Lsn,
        payload: &[u8],
        store: &mut dyn StateWrite,
    ) -> Result<(), EngineError> {
        self.store = None;
        self.apply_record_in(lsn, payload, ApplyTarget::Writer(store))
    }

    /// Whether the record at `lsn` is the one this copy applies next.
    fn admit(&self, lsn: Lsn) -> Result<(), EngineError> {
        if self.poisoned {
            return Err(EngineError::Poisoned);
        }
        if lsn == LAST {
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new("no record takes the last position there is"),
            });
        }
        if lsn != self.applied.next() {
            return Err(EngineError::Gap {
                expected: self.applied.next(),
                found: lsn,
            });
        }
        Ok(())
    }

    fn apply_record_in(
        &mut self,
        lsn: Lsn,
        payload: &[u8],
        target: ApplyTarget<'_>,
    ) -> Result<(), EngineError> {
        self.admit(lsn)?;
        let (_, view) = crate::observer::parse_log_record(payload)
            .map_err(|error| EngineError::Record { lsn, error })?;
        if let Some(body) = &view.system {
            self.pending_erasures
                .verify_and_consume(self.partition, lsn, &[])?;
            if let ApplyTarget::Store(s) = target
                && s.record(lsn).is_none()
            {
                return Err(EngineError::Record {
                    lsn,
                    error: CodecError::new("the store of the tables holds this record already"),
                });
            }
            self.commit_system(lsn, view.at, body, true);
            return Ok(());
        }
        if let Some(inc) = view.incarnation {
            self.pending_erasures
                .verify_and_consume(self.partition, lsn, &[])?;
            let took_store = match target {
                ApplyTarget::Store(s) => {
                    if s.record(lsn).is_none() {
                        return Err(EngineError::Record {
                            lsn,
                            error: CodecError::new(
                                "the store of the tables holds this record already",
                            ),
                        });
                    }
                    true
                }
                ApplyTarget::None | ApplyTarget::Writer(_) => false,
            };
            let res = self.commit_incarnation(lsn, view.at, inc);
            if took_store && res.is_err() {
                self.poisoned = true;
            }
            return res;
        }
        let mut facts = std::mem::take(&mut self.scratch);
        facts.clear();
        let codec_ctx = CodecCtx::new(
            self.partition,
            view.key,
            Position {
                partition: self.partition,
                lsn,
            },
        );
        let mut skipped_by: Vec<Lsn> = Vec::new();
        let fact_count = view.fact_count();
        for (idx, bytes) in view.facts().enumerate() {
            let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
            match self.app.decode_fact(bytes, &fact_ctx) {
                Ok(DecodeOutcome::Value(fact)) => facts.push(fact),
                Ok(DecodeOutcome::Erased { by }) => {
                    // Rule 4: non-future or cross-partition erasure is fatal.
                    if by.partition != self.partition || by.lsn <= lsn {
                        facts.clear();
                        self.scratch = facts;
                        return Err(EngineError::Record {
                            lsn,
                            error: CodecError::new(format!(
                                "invalid erasure position: fact at partition {} lsn {} cannot be erased by partition {} lsn {}",
                                self.partition, lsn.0, by.partition, by.lsn.0
                            )),
                        });
                    }
                    // Rule 2 & 3: skip applying this fact and remember (placement_key, q).
                    skipped_by.push(by.lsn);
                }
                Ok(_) => {
                    facts.clear();
                    self.scratch = facts;
                    return Err(EngineError::Record {
                        lsn,
                        error: CodecError::new("unsupported decode outcome"),
                    });
                }
                Err(error) => {
                    facts.clear();
                    self.scratch = facts;
                    return Err(EngineError::Record { lsn, error });
                }
            }
        }
        // Rule 6: on a multi-node live standby, never replay across a destroyed
        // key; halt before mutating `store` or `applied` so the member requests
        // a peer snapshot `>= q`.
        if self.stop_on_erased_fact
            && let Some(&max_q) = skipped_by.iter().max()
        {
            self.erased_barrier = Some(self.erased_barrier.map_or(max_q, |prev| prev.max(max_q)));
            facts.clear();
            self.scratch = facts;
            return Ok(());
        }
        let (took_store, store) = match target {
            ApplyTarget::None => (false, None),
            ApplyTarget::Writer(w) => (false, Some(w)),
            ApplyTarget::Store(s) => {
                let Some(w) = s.record(lsn) else {
                    facts.clear();
                    self.scratch = facts;
                    return Err(EngineError::Record {
                        lsn,
                        error: CodecError::new("the store of the tables holds this record already"),
                    });
                };
                (true, Some(w))
            }
        };
        let finish = |core: &mut Self, res: Result<(), EngineError>| {
            if took_store && res.is_err() {
                core.poisoned = true;
            }
            res
        };
        let skipped_pk = if !skipped_by.is_empty() {
            match self.partition_rule.placement_key(view.key) {
                Ok(pk) => {
                    if u16::try_from(pk.len()).is_err() {
                        facts.clear();
                        self.scratch = facts;
                        return finish(
                            self,
                            Err(EngineError::Record {
                                lsn,
                                error: CodecError::new(format!(
                                    "placement key length {} exceeds u16::MAX",
                                    pk.len()
                                )),
                            }),
                        );
                    }
                    Some(pk)
                }
                Err(error) => {
                    facts.clear();
                    self.scratch = facts;
                    return finish(
                        self,
                        Err(EngineError::Record {
                            lsn,
                            error: CodecError::new(error.to_string()),
                        }),
                    );
                }
            }
        } else {
            None
        };
        // Rule 3: if any pending erasure expects `lsn`, verify every pending
        // placement key is named by `App::erases` on at least one fact in this record.
        if self
            .pending_erasures
            .next_due()
            .is_some_and(|first| first <= lsn)
        {
            let erased_in_record: Vec<&[u8]> =
                facts.iter().filter_map(|f| self.app.erases(f)).collect();
            if let Err(err) =
                self.pending_erasures
                    .verify_and_consume(self.partition, lsn, &erased_in_record)
            {
                facts.clear();
                self.scratch = facts;
                return finish(self, Err(err));
            }
        }
        // A record of version 1 holds no scope, and what it remembers
        // answers any caller. One of version 2 is remembered for its scope,
        // whatever the engine's setting: replay follows the record.
        let idem = view
            .idem
            .map(|k| (self.idem.place(k, view.key, view.scope), view.scope));
        // A record that breaks a limit is never logged by its primary: one
        // here is the fault of a release that counts otherwise.
        let fault = |breach: Breach| EngineError::Record {
            lsn,
            error: CodecError::new(format!(
                "the record breaks a limit its primary checks before it logs one: {}",
                breach.detail()
            )),
        };
        let breach = match store {
            Some(store) => match check_names(self.app.as_ref(), &facts, &mut self.named) {
                Some(breach) => {
                    // Nothing more is applied to this copy.
                    self.poisoned = true;
                    Some(breach)
                }
                None => self.commit(
                    lsn,
                    view.at,
                    view.key,
                    idem,
                    view.timer,
                    view.reply,
                    &facts,
                    true,
                    Some(Writing {
                        store,
                        held: None,
                        named: None,
                    }),
                    None,
                    None,
                ),
            },
            None => self.commit(
                lsn, view.at, view.key, idem, view.timer, view.reply, &facts, true, None, None,
                None,
            ),
        };
        facts.clear();
        self.scratch = facts;
        let res = match breach {
            Some(breach) => Err(fault(breach)),
            None => {
                if let Some(pk) = skipped_pk {
                    for q_lsn in skipped_by {
                        if let Err(err) = self.pending_erasures.insert(q_lsn, pk) {
                            self.poisoned = true;
                            return Err(err);
                        }
                    }
                }
                Ok(())
            }
        };
        finish(self, res)
    }

    /// Writes a snapshot of the partition as of [`Core::applied`] into
    /// `out`, replacing what was there. Returns false, leaving `out` empty,
    /// if the application does not support snapshots, or if the partition
    /// is poisoned ([`Core::is_poisoned`]): there is no position its state
    /// is the state of.
    ///
    /// The snapshot holds the application's own snapshot, the idempotency
    /// table and the timers, then, for an application with tables, the
    /// checkpoint of its store, and ends with a checksum. The same partition
    /// always gives the same bytes, provided the application's snapshot does.
    ///
    /// A copy of an application with tables that holds no store, the
    /// engine's own or one made for it, takes none.
    pub fn snapshot(&self, out: &mut Vec<u8>) -> bool {
        if !self.app.tables().is_empty() && self.store.is_none() {
            out.clear();
            return false;
        }
        self.write_snapshot(out, true)
    }

    /// Writes a snapshot as [`Core::snapshot`] does without the store's
    /// checkpoint: the kernel's state alone, which a copy that holds no
    /// store writes too. For the simulator's checks.
    #[doc(hidden)]
    pub fn snapshot_kernel(&self, out: &mut Vec<u8>) -> bool {
        self.write_snapshot(out, false)
    }

    /// Writes a snapshot as [`Core::snapshot`] does, with the store's
    /// checkpoint only if `tables` says so.
    fn write_snapshot(&self, out: &mut Vec<u8>, tables: bool) -> bool {
        out.clear();
        if self.poisoned {
            return false;
        }
        // The application writes its snapshot into the empty buffer, and
        // the header goes in front of it after: whatever the application
        // does to the buffer it is handed, it reaches no byte of the header.
        let snap_ctx = SnapshotCtx::new(
            self.partition,
            Position {
                partition: self.partition,
                lsn: self.applied,
            },
        );
        if !self.app.snapshot(&self.state, snap_ctx, out) {
            out.clear();
            return false;
        }
        let has_erased_replies = !self.erased_replies.is_empty();
        let has_incarnations = !self.incarnations.is_empty();
        let system = self.system.in_force(self.at).count();
        // Versions 4, 5 and 6 write the scope of each command as version 3 does.
        let scoped = self.idem.scoped() > 0 || system > 0 || has_incarnations || has_erased_replies;
        let mut header = [0u8; HEADER];
        header[..8].copy_from_slice(
            match (has_erased_replies, has_incarnations, system > 0, scoped) {
                (true, _, _, _) => MAGIC_V6,
                (false, true, _, _) => MAGIC_V5,
                (false, false, true, _) => MAGIC_V4,
                (false, false, false, true) => MAGIC,
                (false, false, false, false) => MAGIC_V2,
            },
        );
        header[8..12].copy_from_slice(&self.partition.to_le_bytes());
        header[12..20].copy_from_slice(&self.applied.0.to_le_bytes());
        header[20..28].copy_from_slice(&self.at.0.to_le_bytes());
        header[28..].copy_from_slice(&(out.len() as u64).to_le_bytes());
        let len = out.len();
        out.extend_from_slice(&header);
        out.copy_within(..len, HEADER);
        out[..HEADER].copy_from_slice(&header);

        put_var(out, self.idem.snapshot_len() as u64);
        for (key, entry) in self.idem.entries() {
            out.extend_from_slice(&key.0.to_le_bytes());
            if scoped {
                match entry.scope() {
                    None => out.push(LEGACY),
                    Some(scope) => {
                        out.push(SCOPED);
                        put_var(out, scope.len() as u64);
                        out.extend_from_slice(scope);
                    }
                }
            }
            let routing = entry.routing();
            put_var(out, routing.len() as u64);
            out.extend_from_slice(routing);
            out.extend_from_slice(&entry.lsn.0.to_le_bytes());
            put_var(out, entry.reply.len() as u64);
            out.extend_from_slice(&entry.reply);
        }
        put_var(out, self.timers.len() as u64);
        self.timers.visit_all_in_order(|timer| {
            out.extend_from_slice(&timer.id.to_le_bytes());
            out.extend_from_slice(&timer.due.0.to_le_bytes());
            put_var(out, timer.key.len() as u64);
            out.extend_from_slice(&timer.key);
            put_var(out, timer.payload.len() as u64);
            out.extend_from_slice(&timer.payload);
        });
        if system > 0 || has_incarnations || has_erased_replies {
            put_var(out, system as u64);
            for (kind, key, end) in self.system.in_force(self.at) {
                out.push(kind);
                out.push(key.len() as u8);
                out.extend_from_slice(key);
                out.extend_from_slice(&end.0.to_le_bytes());
            }
        }
        if has_incarnations || has_erased_replies {
            put_var(out, self.incarnations.len() as u64);
            for &(ended, boundary, decided_at) in &self.incarnations {
                out.extend_from_slice(&ended.to_le_bytes());
                out.extend_from_slice(&boundary.0.to_le_bytes());
                out.extend_from_slice(&decided_at.to_le_bytes());
            }
        }
        if has_erased_replies {
            put_var(out, self.erased_replies.len() as u64);
            for (pk, erased_at) in &self.erased_replies {
                put_var(out, pk.len() as u64);
                out.extend_from_slice(pk);
                out.extend_from_slice(&erased_at.0.to_le_bytes());
            }
        }
        if let Some(store) = self.store.as_ref().filter(|_| tables) {
            let mut section = Vec::new();
            let mut store = store.lock().unwrap_or_else(PoisonError::into_inner);
            if store.checkpoint(&mut section).is_err() {
                out.clear();
                return false;
            }
            put_var(out, section.len() as u64);
            out.extend_from_slice(&section);
        }
        let crc = crc32c(out);
        out.extend_from_slice(&crc.to_le_bytes());
        true
    }

    /// Rebuilds a partition from a snapshot taken at `lsn`.
    ///
    /// No record takes the last position there is, 2^64 - 1, so no snapshot
    /// is taken there: one that says it was is refused (D478).
    pub fn restore(
        app: Arc<A>,
        partition: PartitionId,
        idem_entries: usize,
        idem_bytes: usize,
        lsn: Lsn,
        bytes: &[u8],
    ) -> Result<Core<A>, EngineError> {
        Core::restore_with(
            app,
            partition,
            idem_entries,
            idem_bytes,
            lsn,
            bytes,
            None,
            None,
            None,
        )
    }

    /// Restores a snapshot while streaming durable timers directly into a
    /// disk-backed [`zr_state::DiskTimerWheel`] opened from `timer_factory`.
    #[doc(hidden)]
    pub fn restore_with_timer_factory(
        app: Arc<A>,
        partition: PartitionId,
        idem_entries: usize,
        idem_bytes: usize,
        lsn: Lsn,
        bytes: &[u8],
        timer_factory: Option<TimerStoreFactory>,
    ) -> Result<Core<A>, EngineError> {
        Core::restore_with_aux_factories(
            app,
            partition,
            idem_entries,
            idem_bytes,
            lsn,
            bytes,
            timer_factory,
            None,
        )
    }

    /// Restores a snapshot while streaming durable timers and TTL idempotency
    /// entries directly into auxiliary `zr-state` stores opened from factories.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn restore_with_aux_factories(
        app: Arc<A>,
        partition: PartitionId,
        idem_entries: usize,
        idem_bytes: usize,
        lsn: Lsn,
        bytes: &[u8],
        timer_factory: Option<TimerStoreFactory>,
        idem_factory: Option<IdemStoreFactory>,
    ) -> Result<Core<A>, EngineError> {
        Core::restore_with(
            app,
            partition,
            idem_entries,
            idem_bytes,
            lsn,
            bytes,
            None,
            timer_factory,
            idem_factory,
        )
    }

    /// Restores a snapshot taken at `lsn`, reusing this copy's store of
    /// tables when it is not poisoned and `lsn` is past it so the store's
    /// accounting of versions readers still hold stays intact.
    ///
    /// **Not stable**: for a replica whose standby starts again from a
    /// snapshot installed from a peer.
    #[doc(hidden)]
    pub fn restore_replacing(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<Core<A>, EngineError> {
        let max_records = self.idem.legacy_max_records();
        let timer_factory = self.timers.disk_factory();
        let idem_factory = self.idem.ttl_factory();
        let existing = (!self.poisoned && lsn > self.applied && self.store.is_some())
            .then_some(&mut self.store);
        let mut core = Core::restore_with(
            self.app.clone(),
            self.partition,
            self.idem_entries,
            self.idem_bytes,
            lsn,
            bytes,
            existing,
            timer_factory,
            idem_factory,
        )?;
        core.set_partition_rule(self.partition_rule);
        core.set_idem_legacy_max_records(max_records);
        core.set_stop_on_erased_fact(self.stop_on_erased_fact);
        Ok(core)
    }

    #[allow(clippy::too_many_arguments)]
    fn restore_with(
        app: Arc<A>,
        partition: PartitionId,
        idem_entries: usize,
        idem_bytes: usize,
        lsn: Lsn,
        bytes: &[u8],
        existing: Option<&mut Option<Mutex<Box<dyn StateStore>>>>,
        timer_factory: Option<TimerStoreFactory>,
        idem_factory: Option<IdemStoreFactory>,
    ) -> Result<Core<A>, EngineError> {
        let bad = |why: &str| EngineError::Snapshot(why.to_string());
        if bytes.len() < HEADER + 4 {
            return Err(bad("too short"));
        }
        let (body, crc) = bytes.split_at(bytes.len() - 4);
        if crc32c(body).to_le_bytes() != crc {
            return Err(bad("checksum does not match"));
        }
        let mut cur = Cur(body);
        let (scoped, with_system, with_incarnations, with_erased_replies) =
            match cur.take(MAGIC.len()) {
                Some(magic) if magic == MAGIC_V6 => (true, true, true, true),
                Some(magic) if magic == MAGIC_V5 => (true, true, true, false),
                Some(magic) if magic == MAGIC_V4 => (true, true, false, false),
                Some(magic) if magic == MAGIC => (true, false, false, false),
                Some(magic) if magic == MAGIC_V2 => (false, false, false, false),
                // The magic with another version in its last byte: a snapshot
                // of a partition that this build does not read, named as the
                // other formats name theirs.
                Some(magic) if magic[..MAGIC.len() - 1] == MAGIC[..MAGIC.len() - 1] => {
                    return Err(EngineError::Snapshot(format!(
                        "the partition's snapshot has format version {}; this code reads \
                         versions {} to {}",
                        magic[MAGIC.len() - 1],
                        MAGIC_V2[MAGIC.len() - 1],
                        MAGIC_V6[MAGIC.len() - 1]
                    )));
                }
                _ => return Err(bad("not a partition's snapshot")),
            };
        if cur.u32() != Some(partition) {
            return Err(bad("taken of another partition"));
        }
        if cur.u64() != Some(lsn.0) {
            return Err(bad("not taken at the position it is stored under"));
        }
        if lsn == LAST {
            return Err(bad(
                "taken at the last position there is, which no record takes",
            ));
        }
        let truncated = || bad(ENDS_EARLY);
        let at = cur.u64().ok_or_else(truncated)?;
        let app_len = cur.u64().ok_or_else(truncated)?;
        let app_bytes = usize::try_from(app_len)
            .ok()
            .and_then(|n| cur.take(n))
            .ok_or_else(truncated)?;
        let snap_ctx = SnapshotCtx::new(partition, Position { partition, lsn });
        let state = app.restore(app_bytes, snap_ctx).map_err(|e| {
            EngineError::Snapshot(format!("the application could not read it: {e}"))
        })?;

        let mut idem = IdemTable::new(idem_entries, idem_bytes);
        if let Some(factory) = idem_factory
            && let Ok((store, cfg)) = factory()
        {
            idem.set_ttl_store(store, cfg, Some(factory), Timestamp(at));
        }
        for _ in 0..cur.var().map_err(bad)? {
            let key = cur.u128().ok_or_else(truncated)?;
            // Version 2 knew no scopes: what it remembers answers any caller.
            let scope = if scoped {
                match cur.take(1).ok_or_else(truncated)? {
                    [LEGACY] => None,
                    [SCOPED] => Some(cur.bytes().map_err(bad)?),
                    _ => return Err(bad("remembers a command of an unknown kind")),
                }
            } else {
                None
            };
            let routing = cur.bytes().map_err(bad)?;
            let recorded = cur.u64().ok_or_else(truncated)?;
            let reply = cur.bytes().map_err(bad)?;
            let place = idem.place(IdemKey(key), routing, scope);
            idem.insert_at_with_time(place, routing, scope, Lsn(recorded), reply, Timestamp(at));
        }
        idem.flush_pending();
        let mut timers = Timers::default();
        if let Some(factory) = timer_factory
            && let Ok((store, cfg)) = factory()
        {
            timers.set_disk_wheel(store, cfg, Some(factory));
        }
        for _ in 0..cur.var().map_err(bad)? {
            let id = cur.u64().ok_or_else(truncated)?;
            let due = cur.u64().ok_or_else(truncated)?;
            let key = cur.bytes().map_err(bad)?.to_vec();
            let payload = cur.bytes().map_err(bad)?.to_vec();
            timers.set(Timer::new(id, Timestamp(due), key, payload));
        }
        timers.flush_pending();
        // Versions 4 and 5: the system's entries, before the incarnation list
        // (version 5) and the tables' section, which runs to the end.
        let mut system = SystemTable::default();
        if with_system {
            let count = cur.var().map_err(bad)?;
            if count == 0 && !with_incarnations {
                return Err(bad("of version 4 holds no entry of the system"));
            }
            let mut last: Option<(u8, &[u8])> = None;
            for _ in 0..count {
                let kind = cur.take(1).ok_or_else(truncated)?[0];
                let len = usize::from(cur.take(1).ok_or_else(truncated)?[0]);
                let key = cur.take(len).ok_or_else(truncated)?;
                let end = Timestamp(cur.u64().ok_or_else(truncated)?);
                if kind == 0 || !(1..=SYSTEM_KEY_MAX).contains(&len) {
                    return Err(bad("holds an entry of the system that is none"));
                }
                if last.is_some_and(|last| last >= (kind, key)) {
                    return Err(bad("holds the entries of the system out of order"));
                }
                if end.0 <= at {
                    return Err(bad("holds an entry of the system that has ended"));
                }
                system.restore(kind, key, end);
                last = Some((kind, key));
            }
        }
        // Version 5 and 6: closed incarnations `(ended, boundary, decided_at_ms)`.
        let mut incarnations = Vec::new();
        if with_incarnations {
            let count = cur.var().map_err(bad)?;
            if count == 0 && !with_erased_replies {
                return Err(bad("of version 5 holds no incarnation"));
            }
            if count > u64::from(u32::MAX) {
                return Err(bad("holds more incarnations than fit in u32"));
            }
            let need = count.checked_mul(20).ok_or_else(truncated)?;
            if need > cur.0.len() as u64 {
                return Err(truncated());
            }
            let count_usize = usize::try_from(count).map_err(|_| truncated())?;
            incarnations.reserve_exact(count_usize);
            let mut prev: Option<Lsn> = None;
            for expected in 0..count {
                let ended = cur.u32().ok_or_else(truncated)?;
                let boundary = Lsn(cur.u64().ok_or_else(truncated)?);
                let decided_at = cur.u64().ok_or_else(truncated)?;
                if u64::from(ended) != expected || ended == u32::MAX {
                    return Err(bad(
                        "holds incarnation entries that do not start at zero and rise by one",
                    ));
                }
                if prev.is_some_and(|p| boundary <= p) {
                    return Err(bad("holds incarnation boundaries out of order"));
                }
                if boundary > lsn {
                    return Err(bad(
                        "holds an incarnation boundary past the snapshot position",
                    ));
                }
                incarnations.push((ended, boundary, decided_at));
                prev = Some(boundary);
            }
        }
        // Version 6: active erased-reply watermarks `(placement_key, erased_at_lsn)`.
        let mut erased_replies = BTreeMap::new();
        if with_erased_replies {
            let count = cur.var().map_err(bad)?;
            if count == 0 {
                return Err(bad("of version 6 holds no erased reply watermark"));
            }
            let mut prev_pk: Option<&[u8]> = None;
            for _ in 0..count {
                let pk = cur.bytes().map_err(bad)?;
                let erased_at = Lsn(cur.u64().ok_or_else(truncated)?);
                if erased_at == Lsn::ZERO || erased_at > lsn {
                    return Err(bad(
                        "holds an erased reply watermark outside 1..=snapshot position",
                    ));
                }
                if prev_pk.is_some_and(|last| pk <= last) {
                    return Err(bad("holds erased reply watermarks out of order"));
                }
                erased_replies.insert(Box::<[u8]>::from(pk), erased_at);
                prev_pk = Some(pk);
            }
        }
        // An application with tables: the store's checkpoint, which only a
        // snapshot of the standby's copy holds.
        let store = if !app.tables().is_empty() && !cur.0.is_empty() {
            let section = cur.bytes().map_err(bad)?;
            if !cur.0.is_empty() {
                return Err(bad("has bytes left over"));
            }
            if let Some(slot) = existing
                && let Some(mut store) = slot.take()
            {
                let inner = store.get_mut().unwrap_or_else(PoisonError::into_inner);
                let took = match inner.restore(lsn, section) {
                    Ok(took) => took,
                    Err(e) => {
                        *slot = Some(store);
                        return Err(EngineError::Snapshot(format!(
                            "its tables could not be read: {e}"
                        )));
                    }
                };
                if took != section.len() {
                    return Err(bad("its tables have bytes left over"));
                }
                check_tables(app.tables(), inner.recorded(), true)
                    .map_err(|e| EngineError::Snapshot(e.to_string()))?;
                Some(store)
            } else {
                let store = new_store(app.tables()).expect("tables are non-empty");
                let mut inner = store.into_inner().unwrap_or_else(PoisonError::into_inner);
                let took = inner.restore(lsn, section).map_err(|e| {
                    EngineError::Snapshot(format!("its tables could not be read: {e}"))
                })?;
                if took != section.len() {
                    return Err(bad("its tables have bytes left over"));
                }
                check_tables(app.tables(), inner.recorded(), true)
                    .map_err(|e| EngineError::Snapshot(e.to_string()))?;
                Some(Mutex::new(inner))
            }
        } else {
            if !cur.0.is_empty() {
                return Err(bad("has bytes left over"));
            }
            None
        };
        // A timer restored gets a new stamp: no command made before is still
        // waiting for it.
        let mut stamps = Stamps::new(!app.tables().is_empty());
        for timer in timers.in_order() {
            stamps.set(timer.id);
        }
        let mut read_only_fence = ReadOnlyFence::new();
        for (kind, key, end) in system.entries() {
            if kind == SYSTEM_KIND_READ_ONLY_FENCE
                && end > Timestamp(at)
                && let Some((fenced, epoch)) = decode_read_only_fence_key(key)
                && (epoch > read_only_fence.current_epoch()
                    || (epoch == read_only_fence.current_epoch() && fenced))
            {
                read_only_fence = ReadOnlyFence::from_persisted(epoch, fenced);
            }
        }
        Ok(Core {
            app,
            partition,
            partition_rule: PartitionRule::WholeKey,
            state,
            idem,
            timers,
            stamps,
            applied: lsn,
            at: Timestamp(at),
            system,
            read_only_fence,
            incarnations,
            pending_erasures: PendingErasures::new(),
            erased_replies,
            last_erasure_lsn: Lsn::ZERO,
            stop_on_erased_fact: false,
            erased_barrier: None,
            watched: None,
            idem_entries,
            idem_bytes,
            scratch: Vec::new(),
            staged_timers: Vec::new(),
            poisoned: false,
            tally: Tally::default(),
            named: ReadSet::new(),
            store,
            version: None,
        })
    }

    /// A second copy of the partition, made by taking a snapshot and
    /// restoring it. `None` if the application does not support snapshots.
    /// A poisoned partition ([`Core::is_poisoned`]) is not copied.
    ///
    /// For an application with tables the copy is one to build an engine
    /// from: it holds no store, but a version of the tables at its position,
    /// shared with this copy and not copied (2.6, DX28066). A copy that
    /// holds neither is not copied.
    pub fn duplicate(&self) -> Result<Option<Core<A>>, EngineError> {
        if self.poisoned {
            return Err(EngineError::Poisoned);
        }
        let version = if self.app.tables().is_empty() {
            None
        } else {
            if self.store.is_some() {
                self.publish_tables();
            }
            match self.tables_version() {
                Some(version) if version.position() == self.applied => Some(version),
                _ => return Ok(None),
            }
        };
        let mut bytes = Vec::new();
        if !self.write_snapshot(&mut bytes, false) {
            return Ok(None);
        }
        let mut copy = Core::restore_with_aux_factories(
            self.app.clone(),
            self.partition,
            self.idem_entries,
            self.idem_bytes,
            self.applied,
            &bytes,
            self.timers.disk_factory(),
            self.idem.ttl_factory(),
        )?;
        self.idem.clone_ttl_into(&mut copy.idem, self.at);
        copy.set_partition_rule(self.partition_rule);
        copy.set_idem_legacy_max_records(self.idem.legacy_max_records());
        copy.sync_read_only_fence(&self.read_only_fence);
        copy.pending_erasures = self.pending_erasures.try_clone()?;
        copy.version = version;
        Ok(Some(copy))
    }
}

/// A stamp for each timer set, from a counter of its own: what a timer's
/// command set aside for data carries, so that it is dropped if its timer
/// was cancelled or set again meanwhile. Never written to a record or a
/// snapshot, and kept only for an application with tables, the only one
/// whose timers' commands are set aside.
pub(crate) struct Stamps {
    on: bool,
    by_id: HashMap<u64, u64>,
    next: u64,
}

impl Stamps {
    fn new(on: bool) -> Stamps {
        Stamps {
            on,
            by_id: HashMap::new(),
            next: 0,
        }
    }

    fn set(&mut self, id: u64) {
        if self.on {
            self.next += 1;
            self.by_id.insert(id, self.next);
        }
    }

    fn remove(&mut self, id: u64) {
        if self.on {
            self.by_id.remove(&id);
        }
    }

    /// The stamp of the timer set under `id`, if one is.
    pub(crate) fn get(&self, id: u64) -> Option<u64> {
        self.by_id.get(&id).copied()
    }
}

/// The timers as `apply` sees them, stamping each `set` and optionally
/// enforcing partition timer limits.
struct Stamped<'a> {
    timers: &'a mut Timers,
    stamps: &'a mut Stamps,
    limits: Option<TimerLimits>,
    breach: Option<&'a mut Option<TimerLimitError>>,
}

impl TimerOps for Stamped<'_> {
    fn set(&mut self, timer: Timer) {
        if let (Some(limits), Some(slot)) = (self.limits, self.breach.as_deref_mut()) {
            if slot.is_some() {
                return;
            }
            let bytes = timer_bytes(&timer);
            if bytes > limits.max_bytes {
                *slot = Some(TimerLimitError::Bytes {
                    bytes,
                    limit: limits.max_bytes,
                });
                return;
            }
            if !self.timers.contains(timer.id) && self.timers.len() >= limits.max_timers {
                *slot = Some(TimerLimitError::Count {
                    count: self.timers.len() + 1,
                    limit: limits.max_timers,
                });
                return;
            }
        }
        self.stamps.set(timer.id);
        self.timers.set(timer);
    }

    fn cancel(&mut self, id: u64) -> bool {
        if self.breach.as_deref().is_some_and(Option::is_some) {
            return false;
        }
        self.stamps.remove(id);
        self.timers.cancel(id)
    }
}

/// Stages live timer operations until every fact of a record completes within
/// the configured timer limits, leaving `existing` untouched on a breach.
struct StagedTimers<'a> {
    existing: &'a Timers,
    fired: Option<u64>,
    list: &'a mut Vec<TimerOp>,
    overrides: &'a mut Option<HashMap<u64, bool>>,
    count: &'a mut usize,
    limits: TimerLimits,
    breach: &'a mut Option<TimerLimitError>,
}

impl StagedTimers<'_> {
    fn is_live(&self, id: u64) -> bool {
        if let Some(map) = self.overrides.as_ref() {
            return map
                .get(&id)
                .copied()
                .unwrap_or_else(|| self.fired != Some(id) && self.existing.contains(id));
        }
        self.list
            .iter()
            .rev()
            .find_map(|op| match op {
                TimerOp::Set(timer) if timer.id == id => Some(true),
                TimerOp::Cancel(i) | TimerOp::Fired(i) if *i == id => Some(false),
                _ => None,
            })
            .unwrap_or_else(|| self.fired != Some(id) && self.existing.contains(id))
    }

    fn note(&mut self, id: u64, live: bool) {
        if let Some(map) = self.overrides.as_mut() {
            map.insert(id, live);
        } else if self.list.len() > 32 {
            let mut map = HashMap::with_capacity(self.list.len() + 1);
            for op in self.list.iter() {
                match op {
                    TimerOp::Set(t) => {
                        map.insert(t.id, true);
                    }
                    TimerOp::Cancel(i) | TimerOp::Fired(i) => {
                        map.insert(*i, false);
                    }
                    TimerOp::CancelPlacement(_) => {}
                }
            }
            map.insert(id, live);
            *self.overrides = Some(map);
        }
    }
}

impl TimerOps for StagedTimers<'_> {
    fn set(&mut self, timer: Timer) {
        if self.breach.is_some() {
            return;
        }
        let bytes = timer_bytes(&timer);
        if bytes > self.limits.max_bytes {
            *self.breach = Some(TimerLimitError::Bytes {
                bytes,
                limit: self.limits.max_bytes,
            });
            return;
        }
        let id = timer.id;
        if !self.is_live(id) {
            let next = *self.count + 1;
            if next > self.limits.max_timers {
                *self.breach = Some(TimerLimitError::Count {
                    count: next,
                    limit: self.limits.max_timers,
                });
                return;
            }
            *self.count = next;
        }
        self.list.push(TimerOp::Set(timer));
        self.note(id, true);
    }

    fn cancel(&mut self, id: u64) -> bool {
        if self.breach.is_some() {
            return false;
        }
        let was_live = self.is_live(id);
        if was_live {
            *self.count -= 1;
        }
        self.list.push(TimerOp::Cancel(id));
        self.note(id, false);
        was_live
    }
}

/// Converts a [`TimerLimitError`] into a [`Breach`].
fn timer_breach(err: TimerLimitError) -> Breach {
    match err {
        TimerLimitError::Count { count, limit } => Breach {
            limit: "timers",
            count,
            most: limit,
        },
        TimerLimitError::Bytes { bytes, limit } => Breach {
            limit: "timer bytes",
            count: bytes,
            most: limit,
        },
    }
}

/// Where `apply` writes a record's tables, and how its timers are kept.
pub(crate) struct Writing<'a> {
    pub(crate) store: &'a mut dyn StateWrite,
    /// Inside the window after a breach: where the record's timers wait for
    /// `apply` to return with no limit broken. `None`: applied as made.
    pub(crate) held: Option<&'a mut Vec<TimerOp>>,
    /// What the record's facts named, as the engine counted it before the
    /// run. `None`: as the core counted it itself, a copy's.
    pub(crate) named: Option<&'a ReadSet>,
}

/// A timer a record set, cancelled or fired, held inside the window.
pub(crate) enum TimerOp {
    Fired(u64),
    Set(Timer),
    Cancel(u64),
    CancelPlacement(Box<[u8]>),
}

/// The timers as `apply` sees them inside the window: what it sets and
/// cancels is held, and what it asks is answered from what it held, then
/// from the partition's timers.
struct Held<'a> {
    list: &'a mut Vec<TimerOp>,
    /// Every timer set has a stamp in an application with tables, the only
    /// one with a window.
    stamps: &'a Stamps,
    count: &'a mut usize,
    limits: Option<TimerLimits>,
    breach: &'a mut Option<TimerLimitError>,
}

impl Held<'_> {
    fn is_live(&self, id: u64) -> bool {
        self.list
            .iter()
            .rev()
            .find_map(|op| match op {
                TimerOp::Set(timer) if timer.id == id => Some(true),
                TimerOp::Cancel(i) | TimerOp::Fired(i) if *i == id => Some(false),
                _ => None,
            })
            .unwrap_or_else(|| self.stamps.get(id).is_some())
    }
}

impl TimerOps for Held<'_> {
    fn set(&mut self, timer: Timer) {
        if self.breach.is_some() {
            return;
        }
        if let Some(limits) = self.limits {
            let bytes = timer_bytes(&timer);
            if bytes > limits.max_bytes {
                *self.breach = Some(TimerLimitError::Bytes {
                    bytes,
                    limit: limits.max_bytes,
                });
                return;
            }
            if !self.is_live(timer.id) {
                let next = *self.count + 1;
                if next > limits.max_timers {
                    *self.breach = Some(TimerLimitError::Count {
                        count: next,
                        limit: limits.max_timers,
                    });
                    return;
                }
                *self.count = next;
            }
        }
        self.list.push(TimerOp::Set(timer));
    }

    fn cancel(&mut self, id: u64) -> bool {
        if self.breach.is_some() {
            return false;
        }
        let set = self.is_live(id);
        if set && self.limits.is_some() {
            *self.count -= 1;
        }
        self.list.push(TimerOp::Cancel(id));
        set
    }
}

/// The limit a record broke, the count that broke it and the most it
/// allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Breach {
    pub(crate) limit: &'static str,
    pub(crate) count: usize,
    pub(crate) most: usize,
}

impl Breach {
    /// Whether this breach is a partition timer count or timer byte limit.
    pub(crate) fn is_timer(&self) -> bool {
        self.limit == "timers" || self.limit == "timer bytes"
    }

    /// The refusal code matching this limit.
    pub(crate) fn code(&self) -> RefusalCode {
        if self.limit == "timers" {
            RefusalCode::Overloaded
        } else {
            RefusalCode::TooLarge
        }
    }

    /// What the refusal says.
    pub(crate) fn detail(&self) -> String {
        format!(
            "the record breaks its limit of {}: {} where the most is {}",
            self.limit, self.count, self.most
        )
    }

    /// Builds the refusal returned to the caller.
    pub(crate) fn refusal(&self, retry_after_ms: u32) -> Refusal {
        match self.code() {
            RefusalCode::Overloaded => {
                let mut refusal = Refusal::overloaded(retry_after_ms);
                refusal.detail = self.detail();
                refusal
            }
            code => Refusal::new(code, self.detail()),
        }
    }
}

/// The counts of one record's writes against the limits of one record.
#[derive(Default)]
pub(crate) struct Tally {
    bytes: usize,
    entries: usize,
    ranges: usize,
    /// The first limit broken, once one is.
    pub(crate) breach: Option<Breach>,
}

impl Tally {
    pub(crate) fn reset(&mut self) {
        *self = Tally::default();
    }

    fn mark(&mut self, limit: &'static str, count: usize, most: usize) -> bool {
        self.breach = Some(Breach { limit, count, most });
        false
    }

    /// Counts one write of a key, of a value, of entries and of range
    /// deletions. False once a limit is broken, by this write or one before.
    fn take(&mut self, key: usize, value: usize, entries: usize, ranges: usize) -> bool {
        if self.breach.is_some() {
            return false;
        }
        if key > limits::KEY_BYTES {
            return self.mark("key bytes", key, limits::KEY_BYTES);
        }
        if value > limits::VALUE_BYTES {
            return self.mark("value bytes", value, limits::VALUE_BYTES);
        }
        self.entries += entries;
        if self.entries > limits::RECORD_ENTRIES {
            return self.mark("entries", self.entries, limits::RECORD_ENTRIES);
        }
        self.ranges += ranges;
        if self.ranges > limits::RECORD_RANGE_DELETIONS {
            return self.mark(
                "range deletions",
                self.ranges,
                limits::RECORD_RANGE_DELETIONS,
            );
        }
        if ranges == 0 {
            self.bytes += key + value;
            if self.bytes > limits::RECORD_BYTES {
                return self.mark("bytes", self.bytes, limits::RECORD_BYTES);
            }
        }
        true
    }
}

/// The writer `apply` is given, around the one that takes the writes: it
/// counts each write against the limits of one record and passes on none
/// from the first that breaks one, and it answers `named` only for a key
/// the record's facts named.
struct Counted<'a, 'b> {
    inner: &'a mut (dyn StateWrite + 'b),
    tally: &'a mut Tally,
    tables: &'a [TableSpec],
    /// What the record's facts named for `apply` to read.
    named: &'a ReadSet,
}

impl StateWrite for Counted<'_, '_> {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        if self.tally.take(key.len(), value.len(), 1, 0) {
            self.inner.put(table, key, value);
        }
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        if self.tally.take(key.len(), 0, 1, 0) {
            self.inner.delete(table, key);
        }
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        if self.tally.take(from.len().max(to.len()), 0, 0, 1) {
            self.inner.delete_range(table, from, to);
        }
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        let width = self
            .tables
            .iter()
            .find(|t| t.id == table)
            .map_or(lanes.len(), TableSpec::lanes);
        if self.tally.take(key.len(), 16 * width, 1, 0) {
            self.inner.add(table, key, lanes);
        }
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        // The same on the engine and on every copy, whatever is in memory
        // (DX28360): at most 64 keys, looked through in place.
        if !self.named.keys().any(|(t, k)| t == table && k == key) {
            panic!(
                "apply read a record of table {table} through named that its fact did not name \
                 in apply_reads"
            );
        }
        self.inner.named(table, key)
    }

    fn boundary(&mut self) {
        self.inner.boundary();
    }
}

/// Checks what a record's facts name for `apply` to read against the
/// limits of one record: at most [`limits::FACT_NAMED`] keys a fact, and
/// [`limits::RECORD_NAMED`] distinct keys a record. `named` is left holding
/// every key the facts named.
pub(crate) fn check_names<A: App>(
    app: &A,
    facts: &[A::Fact],
    named: &mut ReadSet,
) -> Option<Breach> {
    named.clear();
    for fact in facts {
        let before = named.len();
        app.apply_reads(fact, named);
        let n = named.len() - before;
        if n > limits::FACT_NAMED {
            return Some(Breach {
                limit: "keys named by a fact",
                count: n,
                most: limits::FACT_NAMED,
            });
        }
    }
    if named.len() <= limits::RECORD_NAMED {
        return None;
    }
    // Distinct keys, counted until one more than the most is seen.
    let mut seen: [(TableId, &[u8]); limits::RECORD_NAMED + 1] =
        [(TableId(0), &[]); limits::RECORD_NAMED + 1];
    let mut distinct = 0;
    for (table, key) in named.keys() {
        if seen[..distinct].contains(&(table, key)) {
            continue;
        }
        seen[distinct] = (table, key);
        distinct += 1;
        if distinct > limits::RECORD_NAMED {
            return Some(Breach {
                limit: "keys named by a record",
                count: distinct,
                most: limits::RECORD_NAMED,
            });
        }
    }
    None
}

/// How long a repeat of a breaking command is refused, and how long the
/// window lasts after the latest breach (DX28219, DX28255).
pub(crate) const BREACH_HOLD: u64 = 60_000_000_000;

/// Breaking commands the ring remembers.
const RING: usize = 1024;

/// Slots of the ring's filter: a power of two, twice the ring.
const FILTER: usize = 2 * RING;

/// Tenants named in the window's account; the others are counted together.
const TENANTS: usize = 64;

/// The name the tenants past the first [`TENANTS`] are counted under.
pub(crate) const OTHER_TENANTS: &[u8] = b"(others)";

#[derive(Clone, Copy)]
struct Broken {
    print: u64,
    at: Timestamp,
    breach: Breach,
}

/// What a partition remembers of the records that broke a limit: the ring
/// of breaking commands whose repeats are refused for a minute, the window
/// during which `apply` writes through an overlay, and the window's account
/// by tenant. It is the partition's, not an engine's: a member hands it from
/// the engine that leaves to the next.
pub(crate) struct Breaches {
    ring: Box<[Option<Broken>]>,
    next: usize,
    /// For each slot, the print of the newest breaking command that fell in
    /// it: a command whose print is not there was not in the ring, which
    /// one load and one compare tell.
    filter: Box<[u64]>,
    /// The end of the window: a minute after the latest breach.
    until: Timestamp,
    /// When the window open now, or the last one, opened.
    opened: Timestamp,
    /// Nanoseconds in windows that have closed.
    closed: u64,
    /// Breaches that opened the window or held it open, by tenant.
    tenants: Vec<(Vec<u8>, u64)>,
    others: u64,
}

impl Breaches {
    pub(crate) fn new() -> Breaches {
        Breaches {
            ring: vec![None; RING].into_boxed_slice(),
            next: 0,
            filter: vec![0; FILTER].into_boxed_slice(),
            until: Timestamp(0),
            opened: Timestamp(0),
            closed: 0,
            tenants: Vec::with_capacity(TENANTS),
            others: 0,
        }
    }

    /// A command's print: its routing key and what it is, its idempotency
    /// key with the scope it was taken in, or its facts as encoded. Never
    /// zero, the filter's empty slot.
    pub(crate) fn print(key: &[u8], identity: &[u8], scope: &[u8]) -> u64 {
        (hash64(key) ^ hash64(identity).rotate_left(23) ^ hash64(scope).rotate_left(41)) | 1
    }

    /// Whether a repeat may be in the ring at `now`: a minute has not passed
    /// since the latest breach. Outside that, nothing is asked of the ring.
    pub(crate) fn live(&self, now: Timestamp) -> bool {
        now < self.until
    }

    /// The breach a command of this print made within the last minute.
    pub(crate) fn repeat(&self, print: u64, now: Timestamp) -> Option<Breach> {
        if self.filter[print as usize & (FILTER - 1)] != print {
            return None;
        }
        self.ring
            .iter()
            .flatten()
            .find(|b| b.print == print && now.0 < b.at.0.saturating_add(BREACH_HOLD))
            .map(|b| b.breach)
    }

    /// Whether `apply` writes through the overlay at `now`.
    pub(crate) fn in_window(&self, now: Timestamp) -> bool {
        now < self.until
    }

    /// Remembers a breach of `apply` at `now`: the print of its command, if
    /// it has one, and its tenant. Opens the window, or holds it open a
    /// minute more.
    pub(crate) fn record(
        &mut self,
        print: Option<u64>,
        breach: Breach,
        tenant: &[u8],
        now: Timestamp,
    ) {
        if let Some(print) = print {
            self.ring[self.next] = Some(Broken {
                print,
                at: now,
                breach,
            });
            self.next = (self.next + 1) % RING;
            self.filter[print as usize & (FILTER - 1)] = print;
        }
        if !self.in_window(now) {
            self.closed += self.until.0.saturating_sub(self.opened.0);
            self.opened = now;
        }
        self.until = Timestamp(now.0.saturating_add(BREACH_HOLD));
        match self.tenants.iter().position(|(t, _)| t == tenant) {
            Some(at) => self.tenants[at].1 += 1,
            None if self.tenants.len() < TENANTS => self.tenants.push((tenant.to_vec(), 1)),
            None => self.others += 1,
        }
    }

    /// Nanoseconds spent in the window, up to `now`.
    pub(crate) fn window_nanos(&self, now: Timestamp) -> u64 {
        self.closed + self.until.0.min(now.0).saturating_sub(self.opened.0)
    }

    /// The breaches that opened the window or held it open, by tenant, the
    /// tenants past the first 64 together under [`OTHER_TENANTS`].
    pub(crate) fn by_tenant(&self) -> Vec<(Vec<u8>, u64)> {
        let mut all = self.tenants.clone();
        if self.others > 0 {
            all.push((OTHER_TENANTS.to_vec(), self.others));
        }
        all
    }
}

/// A reader over bytes that never runs off the end.
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn u128(&mut self) -> Option<u128> {
        Some(u128::from_le_bytes(self.take(16)?.try_into().ok()?))
    }

    /// A count or a length, or why there is none there: the bytes end
    /// first, or it is in a longer form than its shortest, or it is past 64
    /// bits. They are told apart as a record's lengths are.
    fn var(&mut self) -> Result<u64, &'static str> {
        let (v, used) = read_var(self.0).map_err(var_refused)?;
        self.0 = &self.0[used..];
        Ok(v)
    }

    fn bytes(&mut self) -> Result<&'a [u8], &'static str> {
        let len = usize::try_from(self.var()?).map_err(|_| ENDS_EARLY)?;
        self.take(len).ok_or(ENDS_EARLY)
    }
}

/// Why a snapshot is refused when it ends before what it says it holds.
const ENDS_EARLY: &str = "ends early";

/// Why a snapshot is refused whose count or length [`read_var`] refused.
fn var_refused(why: VarRefusal) -> &'static str {
    match why {
        VarRefusal::EndsFirst => ENDS_EARLY,
        VarRefusal::NotShortest => "holds a count or a length not in its shortest form",
        VarRefusal::Past64 => "holds a count or a length past 64 bits",
    }
}
