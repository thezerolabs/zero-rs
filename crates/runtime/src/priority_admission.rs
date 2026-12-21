//! Priority admission control for partition intake and storage watermark
//! backpressure integration.
//!
//! During edge reconnect storms (for example, hundreds of spokes reconnecting
//! simultaneously after an extended outage to stream bulk catch-up deltas),
//! unbounded background ingestion can saturate a partition's tick budget and
//! degrade tail latency for live online requests.
//!
//! [`PriorityAdmissionController`] isolates [`AdmissionClass::Online`] traffic
//! from [`AdmissionClass::BackgroundCatchUp`] traffic using pre-allocated,
//! zero-allocation-on-hot-path queues (either fixed rings or per-namespace
//! [`PartitionDrr`] fair queues):
//!
//! * Online requests are always dispatched ahead of background catch-up work.
//! * Whenever online work is present in a tick (or on every tick when
//!   [`PriorityAdmissionConfig::strict_cap`] is enabled), background catch-up
//!   dispatch is hard-capped at `<= background_ceiling_pct` (default `30%`) of
//!   the tick's dispatch budget.
//! * When the online queue is empty and `strict_cap` is `false`, background
//!   catch-up may use unused idle partition capacity so offline spokes recover
//!   quickly once live pressure subsides.
//! * Optional lock-free [`IngressGate`] permits and [`StorageWatermarkMonitor`]
//!   checks compose directly into admission so non-critical background writes
//!   shed cleanly at the `90%` storage watermark while critical online writes
//!   retain reserved headroom.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_base::{DrrConfig, DrrTableFull, NamespaceId, TaggedCommand};
use zr_blob::BlobCacheEvictor;
use zr_core::{App, Refusal};
use zr_wal::{
    StorageWatermarkEvent, StorageWatermarkLevel, StorageWatermarkListener,
    StorageWatermarkMonitor, WatermarkShedError, WritePriority,
};

use crate::drr::PartitionDrr;
use crate::ingress::{IngressGate, IngressOverloaded, OwnedIngressPermit};
use crate::request::Request;

/// Default maximum percentage (`30%`) of a partition tick's dispatch budget
/// that background catch-up work may consume whenever online traffic is active.
pub const DEFAULT_BACKGROUND_CEILING_PCT: u8 = 30;

/// Default per-tick dispatch budget used by [`PriorityAdmissionConfig::default`],
/// matching [`RuntimeConfig::default().intake_burst`](crate::RuntimeConfig::intake_burst).
pub const DEFAULT_TICK_BUDGET: u32 = 1_024;

/// Default maximum queued items for [`AdmissionClass::Online`], matching
/// [`RuntimeConfig::default().request_queue`](crate::RuntimeConfig::request_queue).
pub const DEFAULT_MAX_ONLINE_QUEUE: usize = 16_384;

/// Default maximum queued items for [`AdmissionClass::BackgroundCatchUp`],
/// matching [`RuntimeConfig::default().request_queue`](crate::RuntimeConfig::request_queue).
pub const DEFAULT_MAX_BACKGROUND_QUEUE: usize = 16_384;

/// Tenant byte prefix classifying requests into [`AdmissionClass::BackgroundCatchUp`].
pub const BACKGROUND_TENANT_PREFIX: &[u8] = b"bg:";

/// Alternate tenant byte prefix classifying catch-up delta streams into
/// [`AdmissionClass::BackgroundCatchUp`].
pub const CATCHUP_TENANT_PREFIX: &[u8] = b"catchup:";

/// Priority class governing partition intake scheduling and tick-budget caps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AdmissionClass {
    /// Latency-sensitive live online traffic prioritized ahead of background
    /// catch-up work on every tick.
    #[default]
    Online,
    /// Bulk catch-up, spoke reconnect delta replay, or background backfill
    /// traffic hard-capped at `<= background_ceiling_pct` (default `30%`) of
    /// each partition tick whenever online traffic is present.
    BackgroundCatchUp,
}

impl AdmissionClass {
    /// Default storage [`WriteCriticality`] associated with this admission class.
    #[inline]
    pub const fn default_criticality(self) -> WriteCriticality {
        match self {
            Self::Online => WriteCriticality::Critical,
            Self::BackgroundCatchUp => WriteCriticality::NonCritical,
        }
    }
}

/// Write criticality used when coordinating partition admission with storage
/// watermark backpressure (`80%` warn / `90%` shed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WriteCriticality {
    /// Critical commits, metadata, and recovery writes kept alive above the
    /// `90%` shedding watermark using reserved storage headroom.
    Critical,
    /// Bulk or catch-up writes shed cleanly at the `90%` storage watermark.
    #[default]
    NonCritical,
}

impl From<WriteCriticality> for WritePriority {
    #[inline]
    fn from(value: WriteCriticality) -> Self {
        match value {
            WriteCriticality::Critical => WritePriority::Critical,
            WriteCriticality::NonCritical => WritePriority::NonCritical,
        }
    }
}

impl From<WritePriority> for WriteCriticality {
    #[inline]
    fn from(value: WritePriority) -> Self {
        match value {
            WritePriority::Critical => WriteCriticality::Critical,
            WritePriority::NonCritical => WriteCriticality::NonCritical,
        }
    }
}

/// Configuration for [`PriorityAdmissionController`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PriorityAdmissionConfig {
    /// Maximum percentage (`1..=100`, default `30`) of each partition tick's
    /// dispatch budget allowed for [`AdmissionClass::BackgroundCatchUp`] when
    /// online work is present (or unconditionally when [`Self::strict_cap`] is
    /// `true`).
    pub background_ceiling_pct: u8,
    /// Total dispatch budget per partition tick across online and background
    /// classes (must be at least `1`).
    pub tick_budget: u32,
    /// Maximum queued items permitted in the background catch-up queue.
    pub max_background_queue: usize,
    /// Maximum queued items permitted in the online queue.
    pub max_online_queue: usize,
    /// When `false` (default), background catch-up may use unused idle tick
    /// budget whenever the online queue is empty. When `true`, background
    /// catch-up is strictly capped at `<= background_ceiling_pct` on every
    /// tick even while the online queue is empty.
    pub strict_cap: bool,
}

impl Default for PriorityAdmissionConfig {
    fn default() -> Self {
        Self {
            background_ceiling_pct: DEFAULT_BACKGROUND_CEILING_PCT,
            tick_budget: DEFAULT_TICK_BUDGET,
            max_background_queue: DEFAULT_MAX_BACKGROUND_QUEUE,
            max_online_queue: DEFAULT_MAX_ONLINE_QUEUE,
            strict_cap: false,
        }
    }
}

impl PriorityAdmissionConfig {
    /// Constructs a configuration with `background_ceiling_pct` clamped to
    /// `1..=100` and `strict_cap` set to `false`.
    pub const fn new(
        background_ceiling_pct: u8,
        tick_budget: u32,
        max_online_queue: usize,
        max_background_queue: usize,
    ) -> Self {
        Self {
            background_ceiling_pct: clamp_ceiling_pct(background_ceiling_pct),
            tick_budget,
            max_background_queue,
            max_online_queue,
            strict_cap: false,
        }
    }

    /// Enables or disables strict hard ceiling enforcement on idle ticks.
    pub const fn with_strict_cap(mut self, strict_cap: bool) -> Self {
        self.strict_cap = strict_cap;
        self
    }

    /// Returns `background_ceiling_pct` clamped into `1..=100`.
    #[inline]
    pub const fn effective_ceiling_pct(&self) -> u8 {
        clamp_ceiling_pct(self.background_ceiling_pct)
    }

    /// Computes the integer per-tick background dispatch ceiling for
    /// `tick_budget`, guaranteed never to exceed `effective_ceiling_pct%` of
    /// `tick_budget`.
    #[inline]
    pub const fn background_budget_for(&self, tick_budget: u32) -> u32 {
        ((tick_budget as u64) * (self.effective_ceiling_pct() as u64) / 100) as u32
    }

    /// Computes the guaranteed background floor reserved at the tail of a
    /// full tick so continuous online load cannot starve background catch-up.
    #[inline]
    const fn background_floor_for(&self, tick_budget: u32, background_ceiling: u32) -> u32 {
        if background_ceiling == 0 || tick_budget == 0 {
            return 0;
        }
        // Cap guaranteed contention floor at 50% of tick_budget (1 when
        // tick_budget == 1) so online always retains >= 50% even if ceiling_pct > 50.
        let half = if tick_budget == 1 { 1 } else { tick_budget / 2 };
        if background_ceiling < half {
            background_ceiling
        } else {
            half
        }
    }

    /// Consecutive online items dispatched while background work waits before
    /// a cut-short tick grants one overdue background item at the head of the
    /// next tick.
    #[inline]
    const fn overdue_online_stride(&self) -> u64 {
        let floor_pct = self.effective_ceiling_pct();
        let capped_pct = if floor_pct > 50 { 50 } else { floor_pct };
        let online_pct = (100 - capped_pct) as u64;
        let bg_pct = capped_pct as u64;
        let stride = online_pct.div_ceil(bg_pct);
        if stride == 0 { 1 } else { stride }
    }

    /// Validates that every configured bound is well-formed.
    pub const fn validate(&self) -> Result<(), &'static str> {
        if self.background_ceiling_pct == 0 || self.background_ceiling_pct > 100 {
            return Err("priority_admission background_ceiling_pct must be between 1 and 100");
        }
        if self.tick_budget == 0 {
            return Err("priority_admission tick_budget must be at least 1");
        }
        if self.max_online_queue == 0 {
            return Err("priority_admission max_online_queue must be at least 1");
        }
        if self.max_background_queue == 0 {
            return Err("priority_admission max_background_queue must be at least 1");
        }
        Ok(())
    }
}

#[inline]
const fn clamp_ceiling_pct(pct: u8) -> u8 {
    match pct {
        0 => 1,
        101..=u8::MAX => 100,
        valid => valid,
    }
}

/// Cause explaining why an item was shed during priority admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdmissionShedReason {
    /// Target admission class queue reached its configured capacity (or per-namespace
    /// DRR cap).
    QueueFull,
    /// Attached lock-free [`IngressGate`] reached its hard depth cap.
    IngressOverloaded(IngressOverloaded),
    /// Attached [`StorageWatermarkMonitor`] shed a non-critical write at or
    /// above the `90%` shedding watermark.
    StorageWatermark(WatermarkShedError),
}

/// Typed shedding error returned by [`PriorityAdmissionController`] returning
/// the rejected item without dropping it.
#[derive(Debug)]
pub struct AdmissionShedError<T> {
    /// Admission class of the shed item.
    pub class: AdmissionClass,
    /// Why admission was refused.
    pub reason: AdmissionShedReason,
    /// Rejected payload handed back to the caller.
    pub item: T,
}

impl<T> AdmissionShedError<T> {
    /// Extracts the rejected payload `T`.
    #[inline]
    pub fn into_item(self) -> T {
        self.item
    }

    /// Translates this shed error into a [`Refusal`] carrying an appropriate
    /// retry delay hint.
    pub fn to_refusal(&self, default_retry_after_ms: u32) -> Refusal {
        match self.reason {
            AdmissionShedReason::QueueFull => Refusal::overloaded(default_retry_after_ms),
            AdmissionShedReason::IngressOverloaded(err) => err.to_refusal(),
            AdmissionShedReason::StorageWatermark(err) => err.to_refusal(default_retry_after_ms),
        }
    }
}

impl<T> fmt::Display for AdmissionShedError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.reason {
            AdmissionShedReason::QueueFull => {
                write!(f, "{:?} admission queue is full", self.class)
            }
            AdmissionShedReason::IngressOverloaded(err) => {
                write!(f, "{:?} admission shed: {err}", self.class)
            }
            AdmissionShedReason::StorageWatermark(err) => {
                write!(f, "{:?} admission shed: {err}", self.class)
            }
        }
    }
}

impl<T: fmt::Debug> std::error::Error for AdmissionShedError<T> {}

/// Cumulative scheduling and backpressure statistics tracked by
/// [`PriorityAdmissionController`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PriorityAdmissionStats {
    /// Total online items admitted.
    pub online_admitted: u64,
    /// Total online items dispatched.
    pub online_dispatched: u64,
    /// Total online items shed due to queue or ingress saturation.
    pub online_shed: u64,
    /// Total background catch-up items admitted.
    pub background_admitted: u64,
    /// Total background catch-up items dispatched.
    pub background_dispatched: u64,
    /// Number of ticks in which background catch-up remained queued after
    /// hitting the tick's background ceiling.
    pub background_throttled: u64,
    /// Total background catch-up items shed due to queue cap, ingress cap, or
    /// storage watermark backpressure.
    pub background_shed: u64,
    /// Maximum wait in partition ticks observed for any dispatched online item.
    pub peak_online_wait_ticks: u64,
    /// Maximum wait in partition ticks observed for any dispatched background item.
    pub peak_background_wait_ticks: u64,
    /// Total partition dispatch ticks executed.
    pub ticks_executed: u64,
    /// Number of ticks during which online work was present.
    pub online_active_ticks: u64,
    /// Cumulative background items dispatched across ticks where the
    /// background ceiling applied.
    pub background_dispatched_under_cap: u64,
    /// Cumulative tick budget across ticks where the background ceiling applied.
    pub capped_tick_budget_total: u64,
}

impl PriorityAdmissionStats {
    /// Percentage of capped tick budget consumed by background catch-up work
    /// across all ticks where the background ceiling applied.
    pub fn background_share_pct_under_cap(&self) -> f64 {
        if self.capped_tick_budget_total == 0 {
            return 0.0;
        }
        (self.background_dispatched_under_cap as f64) * 100.0
            / (self.capped_tick_budget_total as f64)
    }
}

/// Summary of one completed partition dispatch tick.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TickDispatchReport {
    /// Zero-based tick number that completed.
    pub tick: u64,
    /// Total dispatch budget granted for this tick.
    pub tick_budget: u32,
    /// Online items dispatched during this tick.
    pub online_dispatched: u32,
    /// Background catch-up items dispatched during this tick.
    pub background_dispatched: u32,
    /// Effective background item cap enforced during this tick.
    pub background_ceiling: u32,
    /// Whether online work was present during this tick.
    pub online_was_present: bool,
    /// Whether queued background items were throttled by the ceiling.
    pub background_throttled: bool,
}

/// Stack-allocated per-tick dispatch cursor enabling borrow-friendly stepping
/// inside `Partition::turn` without moving the controller out of `self`.
#[derive(Clone, Copy, Debug)]
pub struct TickCursor {
    tick_budget: u32,
    online_dispatched: u32,
    background_dispatched: u32,
    background_ceiling: u32,
    background_floor: u32,
    online_was_present: bool,
    cap_applies: bool,
    overdue_bg_pending: bool,
    exhausted: bool,
}

impl TickCursor {
    #[inline]
    const fn total_dispatched(&self) -> u32 {
        self.online_dispatched
            .saturating_add(self.background_dispatched)
    }
}

/// Pre-allocated fixed-capacity FIFO ring buffer with zero hot-path allocations.
struct FixedRing<T> {
    slots: Box<[Option<T>]>,
    head: usize,
    len: usize,
}

impl<T> FixedRing<T> {
    fn new(capacity: usize) -> Self {
        let mut slots = Vec::with_capacity(capacity);
        slots.resize_with(capacity, || None);
        Self {
            slots: slots.into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, item: T) -> Result<(), T> {
        let cap = self.slots.len();
        if cap == 0 || self.len >= cap {
            return Err(item);
        }
        let mut tail = self.head + self.len;
        if tail >= cap {
            tail -= cap;
        }
        self.slots[tail] = Some(item);
        self.len += 1;
        Ok(())
    }

    #[inline]
    fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.slots[self.head].take();
        self.head += 1;
        if self.head == self.slots.len() {
            self.head = 0;
        }
        self.len -= 1;
        item
    }

    fn drain_all(&mut self, mut each: impl FnMut(T)) {
        while let Some(item) = self.pop() {
            each(item);
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

struct QueuedEntry<T> {
    item: T,
    enqueued_tick: u64,
    _permit: Option<OwnedIngressPermit>,
}

enum ClassQueue<T> {
    Ring(FixedRing<QueuedEntry<T>>),
    Drr(PartitionDrr<QueuedEntry<T>>),
}

impl<T> ClassQueue<T> {
    fn push(
        &mut self,
        namespace_id: NamespaceId,
        entry: QueuedEntry<T>,
    ) -> Result<(), QueuedEntry<T>> {
        match self {
            Self::Ring(ring) => ring.push(entry),
            Self::Drr(drr) => drr
                .push(TaggedCommand::new(namespace_id, entry))
                .map_err(|err| err.into_item()),
        }
    }

    fn pop(&mut self) -> Option<QueuedEntry<T>> {
        match self {
            Self::Ring(ring) => ring.pop(),
            Self::Drr(drr) => drr.pop().map(TaggedCommand::into_item),
        }
    }

    fn drain_all(&mut self, mut each: impl FnMut(QueuedEntry<T>)) {
        match self {
            Self::Ring(ring) => ring.drain_all(each),
            Self::Drr(drr) => drr.drain_all(|tagged| each(tagged.into_item())),
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        match self {
            Self::Ring(ring) => ring.len(),
            Self::Drr(drr) => drr.len(),
        }
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        match self {
            Self::Ring(ring) => ring.is_empty(),
            Self::Drr(drr) => drr.is_empty(),
        }
    }

    fn set_quantum(&mut self, namespace_id: NamespaceId, quantum: u32) -> Result<(), DrrTableFull> {
        match self {
            Self::Ring(_) => Ok(()),
            Self::Drr(drr) => drr.set_quantum(namespace_id, quantum),
        }
    }

    fn clear_quantum(&mut self, namespace_id: NamespaceId) {
        if let Self::Drr(drr) = self {
            drr.clear_quantum(namespace_id);
        }
    }

    #[inline]
    const fn active_namespaces(&self) -> usize {
        match self {
            Self::Ring(ring) => {
                if ring.is_empty() {
                    0
                } else {
                    1
                }
            }
            Self::Drr(drr) => drr.active_namespaces(),
        }
    }
}

/// Zero-allocation-on-hot-path priority admission controller isolating live
/// online work from bulk background catch-up traffic.
///
/// Supports both fixed-capacity FIFO ring mode ([`Self::new`]) and per-namespace
/// Deficit Round-Robin fair queuing mode ([`Self::with_drr`]) so hundreds of
/// reconnecting spokes share the capped `<= 30%` background slice fairly without
/// starving one another or degrading online p99 latency.
pub struct PriorityAdmissionController<T> {
    config: PriorityAdmissionConfig,
    online: ClassQueue<T>,
    background: ClassQueue<T>,
    online_gate: Option<Arc<IngressGate>>,
    background_gate: Option<Arc<IngressGate>>,
    watermark: Option<Arc<StorageWatermarkMonitor>>,
    current_tick: u64,
    /// Fixed-point hundredths accumulator used only when `tick_budget * ceiling_pct < 100`
    /// so tiny tick budgets still make bounded progress without starving background.
    small_budget_credit_hundredths: u64,
    /// Consecutive online items dispatched while background work was waiting.
    online_since_bg: u64,
    /// Whether the previous tick stopped early (before exhausting its budget or
    /// queues) without dispatching any background item while background waited.
    cut_short_without_bg: bool,
    stats: PriorityAdmissionStats,
}

impl<T> fmt::Debug for PriorityAdmissionController<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PriorityAdmissionController")
            .field("config", &self.config)
            .field("online_len", &self.online.len())
            .field("background_len", &self.background.len())
            .field("current_tick", &self.current_tick)
            .field("stats", &self.stats)
            .finish()
    }
}

impl<T> PriorityAdmissionController<T> {
    /// Creates a new priority admission controller backed by pre-allocated
    /// fixed-capacity FIFO rings (zero hot-path allocations).
    pub fn new(mut config: PriorityAdmissionConfig) -> Self {
        config.background_ceiling_pct = config.effective_ceiling_pct();
        config.tick_budget = config.tick_budget.max(1);
        Self {
            online: ClassQueue::Ring(FixedRing::new(config.max_online_queue)),
            background: ClassQueue::Ring(FixedRing::new(config.max_background_queue)),
            config,
            online_gate: None,
            background_gate: None,
            watermark: None,
            current_tick: 0,
            small_budget_credit_hundredths: 0,
            online_since_bg: 0,
            cut_short_without_bg: false,
            stats: PriorityAdmissionStats::default(),
        }
    }

    /// Creates a new priority admission controller backed by pre-allocated
    /// per-namespace [`PartitionDrr`] schedulers for both online and background
    /// queues (zero hot-path allocations).
    pub fn with_drr(
        mut config: PriorityAdmissionConfig,
        online_drr: DrrConfig,
        background_drr: DrrConfig,
    ) -> Self {
        config.background_ceiling_pct = config.effective_ceiling_pct();
        config.tick_budget = config.tick_budget.max(1);
        Self {
            online: ClassQueue::Drr(PartitionDrr::with_item_capacity(
                online_drr,
                config.max_online_queue,
            )),
            background: ClassQueue::Drr(PartitionDrr::with_item_capacity(
                background_drr,
                config.max_background_queue,
            )),
            config,
            online_gate: None,
            background_gate: None,
            watermark: None,
            current_tick: 0,
            small_budget_credit_hundredths: 0,
            online_since_bg: 0,
            cut_short_without_bg: false,
            stats: PriorityAdmissionStats::default(),
        }
    }

    /// Attaches an [`IngressGate`] bounding in-flight [`AdmissionClass::Online`]
    /// admissions.
    pub fn with_online_gate(mut self, gate: Arc<IngressGate>) -> Self {
        self.online_gate = Some(gate);
        self
    }

    /// Attaches an [`IngressGate`] bounding in-flight
    /// [`AdmissionClass::BackgroundCatchUp`] admissions independently of online
    /// traffic.
    pub fn with_background_gate(mut self, gate: Arc<IngressGate>) -> Self {
        self.background_gate = Some(gate);
        self
    }

    /// Attaches a [`StorageWatermarkMonitor`] so non-critical admissions shed
    /// cleanly once storage crosses the `90%` shedding watermark while critical
    /// admissions remain alive.
    pub fn with_storage_watermark(mut self, monitor: Arc<StorageWatermarkMonitor>) -> Self {
        self.watermark = Some(monitor);
        self
    }

    /// Sets a per-namespace DRR quantum override for `class` (no-op in fixed-ring
    /// mode).
    pub fn set_quantum(
        &mut self,
        class: AdmissionClass,
        namespace_id: NamespaceId,
        quantum: u32,
    ) -> Result<(), DrrTableFull> {
        match class {
            AdmissionClass::Online => self.online.set_quantum(namespace_id, quantum),
            AdmissionClass::BackgroundCatchUp => self.background.set_quantum(namespace_id, quantum),
        }
    }

    /// Clears a per-namespace DRR quantum override for `class`.
    pub fn clear_quantum(&mut self, class: AdmissionClass, namespace_id: NamespaceId) {
        match class {
            AdmissionClass::Online => self.online.clear_quantum(namespace_id),
            AdmissionClass::BackgroundCatchUp => self.background.clear_quantum(namespace_id),
        }
    }

    /// Admits `item` into `class` under [`NamespaceId::DEFAULT`] using the
    /// class's default [`WriteCriticality`].
    pub fn admit(&mut self, class: AdmissionClass, item: T) -> Result<(), AdmissionShedError<T>> {
        self.admit_with_criticality(
            class,
            class.default_criticality(),
            NamespaceId::DEFAULT,
            0,
            item,
        )
    }

    /// Admits `item` tagged with `namespace_id` into `class` using the class's
    /// default [`WriteCriticality`].
    pub fn admit_tagged(
        &mut self,
        class: AdmissionClass,
        namespace_id: NamespaceId,
        item: T,
    ) -> Result<(), AdmissionShedError<T>> {
        self.admit_with_criticality(class, class.default_criticality(), namespace_id, 0, item)
    }

    /// Admits `item` into `class` with explicit `criticality`, `namespace_id`,
    /// and estimated `pending_bytes` for storage watermark backpressure checks.
    pub fn admit_with_criticality(
        &mut self,
        class: AdmissionClass,
        criticality: WriteCriticality,
        namespace_id: NamespaceId,
        pending_bytes: u64,
        item: T,
    ) -> Result<(), AdmissionShedError<T>> {
        if let Some(monitor) = &self.watermark
            && let Err(shed_err) = monitor.check_write(criticality.into(), pending_bytes)
        {
            self.record_shed(class);
            return Err(AdmissionShedError {
                class,
                reason: AdmissionShedReason::StorageWatermark(shed_err),
                item,
            });
        }

        let permit = match self.gate_for(class) {
            Some(gate) => match gate.try_admit_owned() {
                Ok(permit) => Some(permit),
                Err(overloaded) => {
                    self.record_shed(class);
                    return Err(AdmissionShedError {
                        class,
                        reason: AdmissionShedReason::IngressOverloaded(overloaded),
                        item,
                    });
                }
            },
            None => None,
        };

        let entry = QueuedEntry {
            item,
            enqueued_tick: self.current_tick,
            _permit: permit,
        };

        let push_res = match class {
            AdmissionClass::Online => self.online.push(namespace_id, entry),
            AdmissionClass::BackgroundCatchUp => self.background.push(namespace_id, entry),
        };

        match push_res {
            Ok(()) => {
                match class {
                    AdmissionClass::Online => self.stats.online_admitted += 1,
                    AdmissionClass::BackgroundCatchUp => self.stats.background_admitted += 1,
                }
                Ok(())
            }
            Err(entry) => {
                self.record_shed(class);
                Err(AdmissionShedError {
                    class,
                    reason: AdmissionShedReason::QueueFull,
                    item: entry.item,
                })
            }
        }
    }

    /// Begins a dispatch tick using [`PriorityAdmissionConfig::tick_budget`].
    #[inline]
    pub fn begin_tick(&mut self) -> TickCursor {
        self.begin_tick_with_budget(self.config.tick_budget)
    }

    /// Begins a dispatch tick with an explicit per-tick `tick_budget`.
    pub fn begin_tick_with_budget(&mut self, tick_budget: u32) -> TickCursor {
        let online_was_present = !self.online.is_empty();
        let cap_applies = self.config.strict_cap || online_was_present;
        let background_ceiling = if !cap_applies {
            tick_budget
        } else {
            let base = self.config.background_budget_for(tick_budget);
            if base > 0 || tick_budget == 0 {
                base
            } else {
                let credit_delta =
                    u64::from(tick_budget) * u64::from(self.config.effective_ceiling_pct());
                self.small_budget_credit_hundredths = self
                    .small_budget_credit_hundredths
                    .saturating_add(credit_delta);
                if self.small_budget_credit_hundredths >= 100 {
                    self.small_budget_credit_hundredths -= 100;
                    1
                } else {
                    0
                }
            }
        };

        if self.background.is_empty() {
            self.online_since_bg = 0;
        }
        let background_floor = if cap_applies {
            self.config
                .background_floor_for(tick_budget, background_ceiling)
        } else {
            tick_budget
        };
        let overdue_bg_pending = self.cut_short_without_bg
            && self.online_since_bg >= self.config.overdue_online_stride()
            && background_ceiling > 0
            && !self.background.is_empty();
        self.cut_short_without_bg = false;

        TickCursor {
            tick_budget,
            online_dispatched: 0,
            background_dispatched: 0,
            background_ceiling,
            background_floor,
            online_was_present,
            cap_applies,
            overdue_bg_pending,
            exhausted: false,
        }
    }

    fn pop_background(&mut self, cursor: &mut TickCursor) -> Option<T> {
        let entry = self.background.pop()?;
        let wait = self.current_tick.saturating_sub(entry.enqueued_tick);
        if wait > self.stats.peak_background_wait_ticks {
            self.stats.peak_background_wait_ticks = wait;
        }
        self.stats.background_dispatched += 1;
        cursor.background_dispatched += 1;
        self.online_since_bg = 0;
        Some(entry.item)
    }

    /// Pops the next item permitted during the tick described by `cursor`,
    /// keeping online items ahead of background within normal full ticks while
    /// reserving a background floor so continuous online load cannot starve
    /// background catch-up.
    pub fn next_for_tick(&mut self, cursor: &mut TickCursor) -> Option<(T, AdmissionClass)> {
        if cursor.total_dispatched() >= cursor.tick_budget {
            cursor.exhausted = true;
            return None;
        }

        // If previous ticks were cut short by the caller (e.g. engine
        // `max_waiting`) before reaching the background tail and background
        // work is overdue, dispatch one background item at the head of this
        // tick within `background_ceiling`.
        if cursor.overdue_bg_pending {
            cursor.overdue_bg_pending = false;
            if cursor.background_dispatched < cursor.background_ceiling
                && let Some(item) = self.pop_background(cursor)
            {
                return Some((item, AdmissionClass::BackgroundCatchUp));
            }
        }

        // Reserve enough slots at the tail of this tick for waiting background
        // items to reach `cursor.background_floor` without ever reserving more
        // slots than queued background work needs.
        let bg_avail = u32::try_from(self.background.len()).unwrap_or(u32::MAX);
        let bg_target = cursor
            .background_floor
            .min(cursor.background_ceiling)
            .min(cursor.background_dispatched.saturating_add(bg_avail));
        let bg_reserved_remaining = bg_target.saturating_sub(cursor.background_dispatched);
        let budget_remaining = cursor.tick_budget.saturating_sub(cursor.total_dispatched());

        if budget_remaining > bg_reserved_remaining
            && let Some(entry) = self.online.pop()
        {
            let wait = self.current_tick.saturating_sub(entry.enqueued_tick);
            if wait > self.stats.peak_online_wait_ticks {
                self.stats.peak_online_wait_ticks = wait;
            }
            self.stats.online_dispatched += 1;
            cursor.online_dispatched += 1;
            if self.background.is_empty() {
                self.online_since_bg = 0;
            } else {
                self.online_since_bg = self.online_since_bg.saturating_add(1);
            }
            if !cursor.online_was_present {
                cursor.online_was_present = true;
                cursor.cap_applies = true;
                cursor.background_ceiling = cursor
                    .background_ceiling
                    .min(self.config.background_budget_for(cursor.tick_budget));
                cursor.background_floor = self
                    .config
                    .background_floor_for(cursor.tick_budget, cursor.background_ceiling);
            }
            return Some((entry.item, AdmissionClass::Online));
        }

        if cursor.background_dispatched < cursor.background_ceiling
            && let Some(item) = self.pop_background(cursor)
        {
            return Some((item, AdmissionClass::BackgroundCatchUp));
        }

        cursor.exhausted = true;
        None
    }

    /// Finalizes `cursor`, updates cumulative stats, advances the controller's
    /// tick counter, and returns a [`TickDispatchReport`].
    pub fn finish_tick(&mut self, cursor: TickCursor) -> TickDispatchReport {
        self.cut_short_without_bg =
            !cursor.exhausted && cursor.background_dispatched == 0 && !self.background.is_empty();
        let background_throttled = cursor.cap_applies
            && !self.background.is_empty()
            && cursor.background_dispatched >= cursor.background_ceiling;

        self.stats.ticks_executed += 1;
        if cursor.online_was_present {
            self.stats.online_active_ticks += 1;
        }
        if cursor.cap_applies {
            self.stats.background_dispatched_under_cap += u64::from(cursor.background_dispatched);
            self.stats.capped_tick_budget_total += u64::from(cursor.tick_budget);
        }
        if background_throttled {
            self.stats.background_throttled += 1;
        }

        let finished_tick = self.current_tick;
        self.current_tick = self.current_tick.saturating_add(1);

        TickDispatchReport {
            tick: finished_tick,
            tick_budget: cursor.tick_budget,
            online_dispatched: cursor.online_dispatched,
            background_dispatched: cursor.background_dispatched,
            background_ceiling: cursor.background_ceiling,
            online_was_present: cursor.online_was_present,
            background_throttled,
        }
    }

    /// Executes one full dispatch tick using [`PriorityAdmissionConfig::tick_budget`]
    /// while `can_accept` returns `true`, invoking `on_dispatch` for each
    /// dispatched item.
    pub fn dispatch_tick(
        &mut self,
        can_accept: impl FnMut() -> bool,
        on_dispatch: impl FnMut(T, AdmissionClass),
    ) -> TickDispatchReport {
        self.dispatch_tick_with_budget(self.config.tick_budget, can_accept, on_dispatch)
    }

    /// Executes one full dispatch tick using an explicit `tick_budget` while
    /// `can_accept` returns `true`.
    pub fn dispatch_tick_with_budget(
        &mut self,
        tick_budget: u32,
        mut can_accept: impl FnMut() -> bool,
        mut on_dispatch: impl FnMut(T, AdmissionClass),
    ) -> TickDispatchReport {
        let mut cursor = self.begin_tick_with_budget(tick_budget);
        while can_accept() {
            let Some((item, class)) = self.next_for_tick(&mut cursor) else {
                break;
            };
            on_dispatch(item, class);
        }
        self.finish_tick(cursor)
    }

    /// Drains every queued online and background item unconditionally (used
    /// during partition shutdown or panic wind-down).
    pub fn drain_all(&mut self, mut each: impl FnMut(T)) {
        self.online.drain_all(|entry| each(entry.item));
        self.background.drain_all(|entry| each(entry.item));
        self.online_since_bg = 0;
        self.cut_short_without_bg = false;
    }

    /// Effective controller configuration.
    #[inline]
    pub const fn config(&self) -> PriorityAdmissionConfig {
        self.config
    }

    /// Cumulative admission and dispatch counters.
    #[inline]
    pub const fn stats(&self) -> PriorityAdmissionStats {
        self.stats
    }

    /// Current zero-based tick counter.
    #[inline]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Number of queued online items.
    #[inline]
    pub const fn online_len(&self) -> usize {
        self.online.len()
    }

    /// Number of queued background catch-up items.
    #[inline]
    pub const fn background_len(&self) -> usize {
        self.background.len()
    }

    /// Total queued items across online and background queues.
    #[inline]
    pub const fn len(&self) -> usize {
        self.online.len() + self.background.len()
    }

    /// Returns `true` when both online and background queues are empty.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.online.is_empty() && self.background.is_empty()
    }

    /// Number of active namespaces currently queued in `class`.
    #[inline]
    pub const fn active_namespaces(&self, class: AdmissionClass) -> usize {
        match class {
            AdmissionClass::Online => self.online.active_namespaces(),
            AdmissionClass::BackgroundCatchUp => self.background.active_namespaces(),
        }
    }

    #[inline]
    fn gate_for(&self, class: AdmissionClass) -> Option<&Arc<IngressGate>> {
        match class {
            AdmissionClass::Online => self.online_gate.as_ref(),
            AdmissionClass::BackgroundCatchUp => self.background_gate.as_ref(),
        }
    }

    #[inline]
    fn record_shed(&mut self, class: AdmissionClass) {
        match class {
            AdmissionClass::Online => self.stats.online_shed += 1,
            AdmissionClass::BackgroundCatchUp => self.stats.background_shed += 1,
        }
    }
}

/// Zero-allocation classification of a raw tenant identifier into
/// [`AdmissionClass::Online`] or [`AdmissionClass::BackgroundCatchUp`].
///
/// Tenants prefixed with `"bg:"` or `"catchup:"` are routed to
/// [`AdmissionClass::BackgroundCatchUp`]; all other tenants default to
/// [`AdmissionClass::Online`].
#[inline]
pub fn classify_tenant_bytes(tenant: &[u8]) -> AdmissionClass {
    if tenant.starts_with(BACKGROUND_TENANT_PREFIX) || tenant.starts_with(CATCHUP_TENANT_PREFIX) {
        AdmissionClass::BackgroundCatchUp
    } else {
        AdmissionClass::Online
    }
}

/// Zero-allocation classification of an inbound partition [`Request`] into
/// [`AdmissionClass::Online`] or [`AdmissionClass::BackgroundCatchUp`].
///
/// Server-assigned [`Origin::admission`](crate::Origin::admission) takes
/// precedence over [`classify_tenant_bytes`] so catch-up sessions keep their
/// real tenant identity without relying on client-chosen prefixes.
#[inline]
pub(crate) fn request_admission_class<A: App>(request: &Request<A>) -> AdmissionClass {
    match request {
        Request::Command { tenant, meta, .. } => meta
            .admission()
            .unwrap_or_else(|| classify_tenant_bytes(tenant)),
        Request::Query { tenant, meta, .. } => meta
            .admission()
            .unwrap_or_else(|| classify_tenant_bytes(tenant)),
        Request::Subscribe { caller, after, .. } => {
            if after.is_some() {
                return AdmissionClass::BackgroundCatchUp;
            }
            match caller {
                Some(c) => classify_tenant_bytes(c),
                None => AdmissionClass::Online,
            }
        }
        Request::Signal { .. }
        | Request::Unsubscribe { .. }
        | Request::WaitDurable { .. }
        | Request::Boundaries { .. }
        | Request::Drop { .. } => AdmissionClass::Online,
    }
}

/// Classifies whether an intake [`Request`] is a client write that should shed
/// at the `90%` storage watermark (`NonCritical`) or a read/control operation
/// that must remain open (`Critical`).
#[inline]
pub(crate) fn request_write_criticality<A: App>(request: &Request<A>) -> WriteCriticality {
    match request {
        Request::Command { .. } | Request::Signal { .. } => WriteCriticality::NonCritical,
        Request::Query { .. }
        | Request::Subscribe { .. }
        | Request::Unsubscribe { .. }
        | Request::WaitDurable { .. }
        | Request::Boundaries { .. }
        | Request::Drop { .. } => WriteCriticality::Critical,
    }
}

/// [`StorageWatermarkListener`] bridge that automatically triggers cached blob
/// eviction via a [`BlobCacheEvictor`] whenever storage transitions into
/// [`StorageWatermarkLevel::Warn`] or [`StorageWatermarkLevel::Shed`].
pub struct BlobEvictingWatermarkListener {
    evictor: Arc<dyn BlobCacheEvictor>,
    target_usage_pct: u8,
    events_received: AtomicU64,
    evictions_triggered: AtomicU64,
    reclaimed_bytes_total: AtomicU64,
}

impl fmt::Debug for BlobEvictingWatermarkListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobEvictingWatermarkListener")
            .field("target_usage_pct", &self.target_usage_pct)
            .field("events_received", &self.events_received())
            .field("evictions_triggered", &self.evictions_triggered())
            .field("reclaimed_bytes_total", &self.reclaimed_bytes_total())
            .finish()
    }
}

impl BlobEvictingWatermarkListener {
    /// Creates a watermark listener that evicts cached blobs down toward
    /// `target_usage_pct` (clamped to `0..=99`) upon entering `Warn` or `Shed`.
    pub fn new(evictor: Arc<dyn BlobCacheEvictor>, target_usage_pct: u8) -> Self {
        Self {
            evictor,
            target_usage_pct: target_usage_pct.min(99),
            events_received: AtomicU64::new(0),
            evictions_triggered: AtomicU64::new(0),
            reclaimed_bytes_total: AtomicU64::new(0),
        }
    }

    /// Total watermark transition events delivered to this listener.
    #[inline]
    pub fn events_received(&self) -> u64 {
        self.events_received.load(Ordering::Relaxed)
    }

    /// Total eviction passes that reclaimed at least one cached blob.
    #[inline]
    pub fn evictions_triggered(&self) -> u64 {
        self.evictions_triggered.load(Ordering::Relaxed)
    }

    /// Cumulative on-disk bytes reclaimed across all triggered eviction passes.
    #[inline]
    pub fn reclaimed_bytes_total(&self) -> u64 {
        self.reclaimed_bytes_total.load(Ordering::Relaxed)
    }
}

impl StorageWatermarkListener for BlobEvictingWatermarkListener {
    fn on_watermark_event(&self, event: StorageWatermarkEvent) {
        self.events_received.fetch_add(1, Ordering::Relaxed);
        if matches!(
            event.current,
            StorageWatermarkLevel::Warn | StorageWatermarkLevel::Shed
        ) {
            let target_bytes =
                ((event.total_bytes as u128 * self.target_usage_pct as u128) / 100) as u64;
            let to_reclaim = event.used_bytes.saturating_sub(target_bytes);
            if to_reclaim > 0
                && let Ok(report) = self.evictor.evict_to_reclaim(to_reclaim)
                && report.evicted_blobs > 0
            {
                self.evictions_triggered.fetch_add(1, Ordering::Relaxed);
                self.reclaimed_bytes_total
                    .fetch_add(report.reclaimed_bytes, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_wal::StorageWatermarkConfig;

    #[test]
    fn background_is_capped_at_30_pct_when_online_active_and_uses_idle_capacity_otherwise() {
        let cfg = PriorityAdmissionConfig {
            background_ceiling_pct: 30,
            tick_budget: 100,
            max_online_queue: 256,
            max_background_queue: 1024,
            strict_cap: false,
        };
        let mut ctrl = PriorityAdmissionController::<u32>::new(cfg);

        for i in 0..400u32 {
            ctrl.admit(AdmissionClass::BackgroundCatchUp, i).unwrap();
        }
        for i in 0..50u32 {
            ctrl.admit(AdmissionClass::Online, 10_000 + i).unwrap();
        }

        // Tick 0: online is present -> all 50 online run first, background capped at 30.
        let mut dispatched = Vec::new();
        let r0 = ctrl.dispatch_tick(|| true, |item, class| dispatched.push((item, class)));
        assert!(r0.online_was_present);
        assert_eq!(r0.online_dispatched, 50);
        assert_eq!(r0.background_dispatched, 30);
        assert_eq!(r0.background_ceiling, 30);
        assert!(r0.background_throttled);
        assert!(
            dispatched[..50]
                .iter()
                .all(|&(_, c)| c == AdmissionClass::Online)
        );
        assert!(
            dispatched[50..]
                .iter()
                .all(|&(_, c)| c == AdmissionClass::BackgroundCatchUp)
        );

        // Tick 1: online queue is empty and strict_cap is false -> idle tick uses full 100 budget.
        let r1 = ctrl.dispatch_tick(|| true, |_, _| {});
        assert!(!r1.online_was_present);
        assert_eq!(r1.online_dispatched, 0);
        assert_eq!(r1.background_dispatched, 100);
        assert!(!r1.background_throttled);
    }

    #[test]
    fn strict_cap_mode_enforces_30_pct_ceiling_even_when_online_is_empty() {
        let cfg = PriorityAdmissionConfig::new(30, 100, 128, 512).with_strict_cap(true);
        let mut ctrl = PriorityAdmissionController::<u32>::new(cfg);
        for i in 0..100u32 {
            ctrl.admit(AdmissionClass::BackgroundCatchUp, i).unwrap();
        }

        let r0 = ctrl.dispatch_tick(|| true, |_, _| {});
        assert!(!r0.online_was_present);
        assert_eq!(r0.background_dispatched, 30);
        assert_eq!(r0.background_ceiling, 30);
        assert!(r0.background_throttled);
        assert_eq!(ctrl.background_len(), 70);
    }

    #[test]
    fn storage_watermark_integration_sheds_non_critical_while_keeping_critical_alive() {
        let monitor =
            Arc::new(StorageWatermarkMonitor::new(StorageWatermarkConfig::new(1_000)).unwrap());
        monitor.evaluate(920); // >= 90% -> Shed

        let mut ctrl = PriorityAdmissionController::<u32>::new(PriorityAdmissionConfig::default())
            .with_storage_watermark(Arc::clone(&monitor));

        let err = ctrl
            .admit_with_criticality(
                AdmissionClass::BackgroundCatchUp,
                WriteCriticality::NonCritical,
                NamespaceId::new(1),
                32,
                1,
            )
            .expect_err("non-critical sheds at >= 90%");
        assert!(matches!(
            err.reason,
            AdmissionShedReason::StorageWatermark(WatermarkShedError { shed_pct: 90, .. })
        ));
        assert_eq!(err.into_item(), 1);

        ctrl.admit_with_criticality(
            AdmissionClass::Online,
            WriteCriticality::Critical,
            NamespaceId::new(1),
            32,
            2,
        )
        .expect("critical online write stays admitted at >= 90%");
        assert_eq!(ctrl.stats().background_shed, 1);
        assert_eq!(ctrl.stats().online_admitted, 1);
    }

    #[test]
    fn continuous_online_saturation_preserves_background_floor_and_tail_order() {
        let cfg = PriorityAdmissionConfig::new(30, 100, 256, 1024);
        let mut ctrl = PriorityAdmissionController::<u32>::new(cfg);
        for i in 0..500u32 {
            ctrl.admit(AdmissionClass::BackgroundCatchUp, i).unwrap();
        }
        let mut next_online = 0u32;
        for tick in 0..50u64 {
            while ctrl.online_len() < 120 {
                ctrl.admit(AdmissionClass::Online, 100_000 + next_online)
                    .unwrap();
                next_online += 1;
            }
            let mut dispatched = Vec::new();
            let report = ctrl.dispatch_tick(|| true, |item, class| dispatched.push((item, class)));
            if tick < 16 {
                assert_eq!(report.online_dispatched, 70);
                assert_eq!(report.background_dispatched, 30);
                assert!(
                    dispatched[..70]
                        .iter()
                        .all(|&(_, c)| c == AdmissionClass::Online)
                );
                assert!(
                    dispatched[70..]
                        .iter()
                        .all(|&(_, c)| c == AdmissionClass::BackgroundCatchUp)
                );
            } else if tick == 16 {
                assert_eq!(report.online_dispatched, 80);
                assert_eq!(report.background_dispatched, 20);
                assert!(
                    dispatched[..80]
                        .iter()
                        .all(|&(_, c)| c == AdmissionClass::Online)
                );
                assert!(
                    dispatched[80..]
                        .iter()
                        .all(|&(_, c)| c == AdmissionClass::BackgroundCatchUp)
                );
            } else {
                assert_eq!(report.online_dispatched, 100);
                assert_eq!(report.background_dispatched, 0);
            }
        }
        assert_eq!(ctrl.background_len(), 0);
        assert_eq!(ctrl.stats().background_dispatched, 500);
        assert!(ctrl.stats().peak_background_wait_ticks <= 17);

        // tick_budget = 1 still drains background via small_budget_credit_hundredths.
        let mut tiny =
            PriorityAdmissionController::<u32>::new(PriorityAdmissionConfig::new(30, 1, 64, 64));
        for i in 0..5u32 {
            tiny.admit(AdmissionClass::BackgroundCatchUp, i).unwrap();
        }
        for _ in 0..30 {
            if tiny.online_len() < 4 {
                tiny.admit(AdmissionClass::Online, 1).unwrap();
            }
            let _ = tiny.dispatch_tick(|| true, |_, _| {});
        }
        assert_eq!(tiny.background_len(), 0);
        assert_eq!(tiny.stats().background_dispatched, 5);
    }

    #[test]
    fn cut_short_ticks_still_advance_background_without_starvation() {
        for max_waiting in [1usize, 2] {
            let cfg = PriorityAdmissionConfig::new(30, 1024, 256, 256);
            let mut ctrl = PriorityAdmissionController::<u32>::new(cfg);
            for i in 0..10u32 {
                ctrl.admit(AdmissionClass::BackgroundCatchUp, i).unwrap();
            }
            let mut online_total = 0u32;
            let mut bg_total = 0u32;
            for _ in 0..60 {
                while ctrl.online_len() < 100 {
                    ctrl.admit(AdmissionClass::Online, 1).unwrap();
                }
                let mut taken = 0usize;
                let report = ctrl.dispatch_tick(
                    || {
                        let ok = taken < max_waiting;
                        taken += 1;
                        ok
                    },
                    |_, _| {},
                );
                online_total += report.online_dispatched;
                bg_total += report.background_dispatched;
            }
            assert_eq!(ctrl.background_len(), 0, "max_waiting={max_waiting}");
            assert_eq!(bg_total, 10, "max_waiting={max_waiting}");
            assert!(
                online_total > 0 && bg_total > 0,
                "max_waiting={max_waiting}: online={online_total} bg={bg_total}"
            );
        }
    }
}
