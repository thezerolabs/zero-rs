//! A partition's durable timers.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use zr_base::NamespaceId;
use zr_core::{
    KeyRange, Lsn, PartitionRule, Refusal, RefusalCode, StateStore, StateVersion, StateWrite,
    StoreError, TableSpec, Timer, TimerChange, TimerOps, TimerPlan, Timestamp,
};
use zr_state::timer_wheel::{
    DiskTimerWheel, TIMER_KEY_END, TIMER_KEY_PREFIX, TimerRecord, TimerWheelConfig,
    decode_timer_key, encode_timer_id_key, encode_timer_key,
};

/// Factory creating a fresh `(Box<dyn StateStore>, TimerWheelConfig)` when a
/// partition [`Core`](crate::Core) is duplicated, emptied, or restored.
pub type TimerStoreFactory =
    Arc<dyn Fn() -> Result<(Box<dyn StateStore>, TimerWheelConfig), StoreError> + Send + Sync>;

const ENGINE_TIMER_MAGIC: [u8; 8] = *b"ZRET0001";
const ENGINE_TIMER_HDR_LEN: usize = 24;
const DISK_TIMER_STAGE_MAX: usize = 512;

/// [`StateStore`] adapter for engine auxiliary tables (`DiskTimerWheel` and
/// `EngineTtlIdem`) whose durability is already provided by the partition WAL.
///
/// Routes `record_durable` / `commit_durable` through `record` + `publish` +
/// bounded `step()` flushes so cold entries spill to immutable `DiskStore`
/// `.run` files without double-journaling every record to `standalone.jnl`.
pub(crate) struct WalBackedStateStore(pub(crate) Box<dyn StateStore>);

impl std::fmt::Debug for WalBackedStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalBackedStateStore")
            .field("position", &self.0.position())
            .finish()
    }
}

impl StateStore for WalBackedStateStore {
    fn tables(&self) -> &[TableSpec] {
        self.0.tables()
    }

    fn recorded(&self) -> Option<&[TableSpec]> {
        self.0.recorded()
    }

    fn position(&self) -> Lsn {
        self.0.position()
    }

    fn record(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
        self.0.record(lsn)
    }

    fn record_durable(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
        self.0.record(lsn)
    }

    fn commit_durable(&mut self) -> Result<(), StoreError> {
        let _ = self.0.publish();
        for _ in 0..8 {
            if !self.0.step()? {
                break;
            }
        }
        while self.0.must_wait() && self.0.step()? {}
        Ok(())
    }

    fn publish(&mut self) -> Option<Arc<dyn StateVersion>> {
        self.0.publish()
    }

    fn version(&self) -> Arc<dyn StateVersion> {
        self.0.version()
    }

    fn wanted(&self) -> bool {
        self.0.wanted()
    }

    fn checkpoint_bytes(&self) -> u64 {
        self.0.checkpoint_bytes()
    }

    fn step(&mut self) -> Result<bool, StoreError> {
        self.0.step()
    }

    fn must_wait(&self) -> bool {
        self.0.must_wait()
    }

    fn checkpoint(&mut self, out: &mut Vec<u8>) -> Result<(), StoreError> {
        self.0.checkpoint(out)
    }

    fn restore(&mut self, at: Lsn, bytes: &[u8]) -> Result<usize, StoreError> {
        self.0.restore(at, bytes)
    }
}

fn encode_engine_timer_record(timer: &Timer, generation: u64) -> TimerRecord {
    let fire_at_ms = timer.due.0 / 1_000_000;
    let mut payload = Vec::with_capacity(ENGINE_TIMER_HDR_LEN + timer.payload.len());
    payload.extend_from_slice(&ENGINE_TIMER_MAGIC);
    payload.extend_from_slice(&timer.due.0.to_be_bytes());
    payload.extend_from_slice(&generation.to_be_bytes());
    payload.extend_from_slice(&timer.payload);
    TimerRecord::new(
        fire_at_ms,
        timer.id,
        NamespaceId::DEFAULT,
        timer.key.clone(),
        payload,
    )
}

fn decode_engine_timer_record(rec: &TimerRecord) -> (Timer, u64) {
    if rec.payload.len() >= ENGINE_TIMER_HDR_LEN && rec.payload[..8] == ENGINE_TIMER_MAGIC {
        let mut due_bytes = [0u8; 8];
        let mut gen_bytes = [0u8; 8];
        due_bytes.copy_from_slice(&rec.payload[8..16]);
        gen_bytes.copy_from_slice(&rec.payload[16..24]);
        let due = Timestamp(u64::from_be_bytes(due_bytes));
        let generation = u64::from_be_bytes(gen_bytes).max(1);
        let user_payload = rec.payload[ENGINE_TIMER_HDR_LEN..].to_vec();
        (
            Timer::new(rec.timer_id, due, rec.routing_key.clone(), user_payload),
            generation,
        )
    } else {
        (
            Timer::new(
                rec.timer_id,
                Timestamp(rec.fire_at_ms.saturating_mul(1_000_000)),
                rec.routing_key.clone(),
                rec.payload.clone(),
            ),
            1,
        )
    }
}

struct DiskTimers {
    wheel: DiskTimerWheel,
    store: WalBackedStateStore,
    hot_by_id: HashMap<u64, (Timer, u64)>,
    hot_due: BTreeSet<(Timestamp, u64)>,
    pending_sets: BTreeMap<u64, (Timer, u64)>,
    pending_removes: BTreeSet<u64>,
    total_live: usize,
    current_now: Timestamp,
    last_refill_horizon_ms: u64,
    min_flushed_id: u64,
    max_flushed_id: u64,
    factory: Option<TimerStoreFactory>,
}

impl DiskTimers {
    fn new(
        store: Box<dyn StateStore>,
        config: TimerWheelConfig,
        factory: Option<TimerStoreFactory>,
    ) -> Self {
        let store = WalBackedStateStore(store);
        let wheel = DiskTimerWheel::new(config);
        let pre_populated = store.position().0 > 0;
        let total_live = if pre_populated {
            wheel.disk_count(&store).unwrap_or(0)
        } else {
            0
        };
        let mut dt = Self {
            wheel,
            store,
            hot_by_id: HashMap::new(),
            hot_due: BTreeSet::new(),
            pending_sets: BTreeMap::new(),
            pending_removes: BTreeSet::new(),
            total_live,
            current_now: Timestamp(0),
            last_refill_horizon_ms: 0,
            min_flushed_id: if pre_populated { 0 } else { u64::MAX },
            max_flushed_id: if pre_populated { u64::MAX } else { 0 },
            factory,
        };
        if total_live > 0 {
            dt.prepare_due(Timestamp(0));
        }
        dt
    }

    #[inline]
    fn horizon_ns(&self, now: Timestamp) -> Timestamp {
        let window_ns = self
            .wheel
            .config()
            .prefetch_window_ms
            .saturating_mul(1_000_000);
        Timestamp(now.0.saturating_add(window_ns))
    }

    fn raw_store_lookup(&self, id: u64) -> Option<(Timer, u64)> {
        let table = self.wheel.config().table;
        let version = self.store.version();
        let mut ms_buf = Vec::with_capacity(8);
        if !version
            .get(table, &encode_timer_id_key(id), &mut ms_buf)
            .ok()?
            || ms_buf.len() != 8
        {
            return None;
        }
        let mut ms_bytes = [0u8; 8];
        ms_bytes.copy_from_slice(&ms_buf);
        let fire_at_ms = u64::from_be_bytes(ms_bytes);
        let mut val_buf = Vec::new();
        if !version
            .get(table, &encode_timer_key(fire_at_ms, id), &mut val_buf)
            .ok()?
        {
            return None;
        }
        let rec = TimerRecord::decode(fire_at_ms, id, &val_buf).ok()?;
        Some(decode_engine_timer_record(&rec))
    }

    fn raw_store_has_id(&self, id: u64) -> bool {
        if self.min_flushed_id > self.max_flushed_id
            || id < self.min_flushed_id
            || id > self.max_flushed_id
        {
            return false;
        }
        let table = self.wheel.config().table;
        let mut ms_buf = Vec::with_capacity(8);
        self.store
            .version()
            .get(table, &encode_timer_id_key(id), &mut ms_buf)
            .is_ok_and(|found| found && ms_buf.len() == 8)
    }

    fn exists_on_disk(&self, id: u64) -> bool {
        if self.pending_removes.contains(&id) {
            return false;
        }
        if self.hot_by_id.contains_key(&id) {
            return true;
        }
        self.raw_store_has_id(id)
    }

    fn contains(&self, id: u64) -> bool {
        self.pending_sets.contains_key(&id) || self.exists_on_disk(id)
    }

    fn generation(&self, id: u64) -> Option<u64> {
        if let Some((_, g)) = self.pending_sets.get(&id) {
            return Some(*g);
        }
        if self.pending_removes.contains(&id) {
            return None;
        }
        if let Some((_, g)) = self.hot_by_id.get(&id) {
            return Some(*g);
        }
        self.raw_store_lookup(id).map(|(_, g)| g)
    }

    fn maybe_insert_hot(&mut self, timer: Timer, generation: u64) {
        let horizon = self.horizon_ns(self.current_now);
        if timer.due > horizon {
            return;
        }
        let cap = self.wheel.config().max_prefetch_entries.max(1);
        if self.hot_due.len() < cap {
            self.hot_due.insert((timer.due, timer.id));
            self.hot_by_id.insert(timer.id, (timer, generation));
            return;
        }
        if let Some(&(max_due, max_id)) = self.hot_due.last()
            && (timer.due, timer.id) < (max_due, max_id)
        {
            self.hot_due.pop_last();
            self.hot_by_id.remove(&max_id);
            self.hot_due.insert((timer.due, timer.id));
            self.hot_by_id.insert(timer.id, (timer, generation));
        }
    }

    fn set(&mut self, timer: Timer, generation: u64) {
        if !self.contains(timer.id) {
            self.total_live += 1;
        }
        self.pending_removes.remove(&timer.id);
        if let Some((old, _)) = self.hot_by_id.remove(&timer.id) {
            self.hot_due.remove(&(old.due, timer.id));
            let _ = self
                .wheel
                .remove_prefetched(old.due.0 / 1_000_000, timer.id);
        }
        self.pending_sets
            .insert(timer.id, (timer.clone(), generation));
        self.maybe_insert_hot(timer, generation);
        if self.pending_sets.len() + self.pending_removes.len() >= DISK_TIMER_STAGE_MAX {
            self.flush_pending();
        }
    }

    fn remove_bool(&mut self, id: u64) -> bool {
        if let Some((timer, _)) = self.pending_sets.remove(&id) {
            if let Some((old, _)) = self.hot_by_id.remove(&id) {
                self.hot_due.remove(&(old.due, id));
            }
            let _ = self.wheel.remove_prefetched(timer.due.0 / 1_000_000, id);
            if self.raw_store_has_id(id) {
                self.pending_removes.insert(id);
            }
            self.total_live = self.total_live.saturating_sub(1);
            if self.pending_sets.len() + self.pending_removes.len() >= DISK_TIMER_STAGE_MAX {
                self.flush_pending();
            }
            return true;
        }
        if self.pending_removes.contains(&id) {
            return false;
        }
        if let Some((timer, _)) = self.hot_by_id.remove(&id) {
            self.hot_due.remove(&(timer.due, id));
            let _ = self.wheel.remove_prefetched(timer.due.0 / 1_000_000, id);
            self.pending_removes.insert(id);
            self.total_live = self.total_live.saturating_sub(1);
            if self.pending_sets.len() + self.pending_removes.len() >= DISK_TIMER_STAGE_MAX {
                self.flush_pending();
            }
            return true;
        }
        if !self.raw_store_has_id(id) {
            return false;
        }
        self.pending_removes.insert(id);
        self.total_live = self.total_live.saturating_sub(1);
        if self.pending_sets.len() + self.pending_removes.len() >= DISK_TIMER_STAGE_MAX {
            self.flush_pending();
        }
        true
    }

    fn remove(&mut self, id: u64) -> Option<Timer> {
        if let Some((timer, _)) = self.pending_sets.remove(&id) {
            if let Some((old, _)) = self.hot_by_id.remove(&id) {
                self.hot_due.remove(&(old.due, id));
            }
            let _ = self.wheel.remove_prefetched(timer.due.0 / 1_000_000, id);
            if self.raw_store_has_id(id) {
                self.pending_removes.insert(id);
            }
            self.total_live = self.total_live.saturating_sub(1);
            if self.pending_sets.len() + self.pending_removes.len() >= DISK_TIMER_STAGE_MAX {
                self.flush_pending();
            }
            return Some(timer);
        }
        if self.pending_removes.contains(&id) {
            return None;
        }
        if let Some((timer, _)) = self.hot_by_id.remove(&id) {
            self.hot_due.remove(&(timer.due, id));
            let _ = self.wheel.remove_prefetched(timer.due.0 / 1_000_000, id);
            self.pending_removes.insert(id);
            self.total_live = self.total_live.saturating_sub(1);
            if self.pending_sets.len() + self.pending_removes.len() >= DISK_TIMER_STAGE_MAX {
                self.flush_pending();
            }
            return Some(timer);
        }
        let (timer, _) = self.raw_store_lookup(id)?;
        let _ = self.wheel.remove_prefetched(timer.due.0 / 1_000_000, id);
        self.pending_removes.insert(id);
        self.total_live = self.total_live.saturating_sub(1);
        if self.pending_sets.len() + self.pending_removes.len() >= DISK_TIMER_STAGE_MAX {
            self.flush_pending();
        }
        Some(timer)
    }

    fn flush_pending(&mut self) {
        if !self.pending_removes.is_empty() {
            let ids: Vec<u64> = std::mem::take(&mut self.pending_removes)
                .into_iter()
                .filter(|id| !self.pending_sets.contains_key(id))
                .collect();
            if !ids.is_empty() {
                let _ = self.wheel.cancel_batch(&mut self.store, &ids);
            }
        }
        if !self.pending_sets.is_empty() {
            let now_ms = self.current_now.0 / 1_000_000;
            let mut records: Vec<TimerRecord> = Vec::with_capacity(self.pending_sets.len());
            for (timer, generation) in std::mem::take(&mut self.pending_sets).into_values() {
                self.min_flushed_id = self.min_flushed_id.min(timer.id);
                self.max_flushed_id = self.max_flushed_id.max(timer.id);
                records.push(encode_engine_timer_record(&timer, generation));
            }
            let _ = self.wheel.schedule_batch(&mut self.store, now_ms, records);
            self.sync_hot_from_wheel();
        }
    }

    fn sync_hot_from_wheel(&mut self) {
        self.hot_by_id.clear();
        self.hot_due.clear();
        for rec in self.wheel.prefetched_records() {
            if self.pending_removes.contains(&rec.timer_id)
                || self.pending_sets.contains_key(&rec.timer_id)
            {
                continue;
            }
            let (timer, generation) = decode_engine_timer_record(rec);
            self.hot_due.insert((timer.due, timer.id));
            self.hot_by_id.insert(timer.id, (timer, generation));
        }
        let pending: Vec<(Timer, u64)> = self.pending_sets.values().cloned().collect();
        for (timer, generation) in pending {
            self.maybe_insert_hot(timer, generation);
        }
    }

    fn prepare_due(&mut self, now: Timestamp) {
        if now > self.current_now {
            self.current_now = now;
        }
        let now_ms = self.current_now.0 / 1_000_000;
        let horizon_ms = now_ms.saturating_add(self.wheel.config().prefetch_window_ms);
        let cap = self.wheel.config().max_prefetch_entries.max(1);
        let low_water = (cap / 4).max(1);
        let horizon_advanced = horizon_ms > self.last_refill_horizon_ms;
        let need_refill = self.total_live > self.hot_due.len()
            && (self.hot_due.len() <= low_water || (horizon_advanced && self.hot_due.len() < cap));
        let need_flush =
            !self.pending_sets.is_empty() || (!self.pending_removes.is_empty() && need_refill);
        if need_flush {
            self.flush_pending();
        }
        if need_refill {
            self.last_refill_horizon_ms = horizon_ms;
            if let Ok(loaded) = self.wheel.refill_prefetch(&self.store, now_ms)
                && loaded > 0
            {
                for rec in self.wheel.prefetched_records() {
                    if !self.hot_by_id.contains_key(&rec.timer_id)
                        && !self.pending_removes.contains(&rec.timer_id)
                        && !self.pending_sets.contains_key(&rec.timer_id)
                    {
                        let (timer, generation) = decode_engine_timer_record(rec);
                        self.hot_due.insert((timer.due, timer.id));
                        self.hot_by_id.insert(timer.id, (timer, generation));
                    }
                }
            }
        }
    }

    fn earliest_on_disk(&self) -> Option<Timestamp> {
        let mut best: Option<Timestamp> = self.pending_sets.values().map(|(t, _)| t.due).min();
        let table = self.wheel.config().table;
        let version = self.store.version();
        let range = KeyRange::between(TIMER_KEY_PREFIX, TIMER_KEY_END);
        let mut target_ms: Option<u64> = None;
        let _ = version.range(table, range, usize::MAX, &mut |k, v| {
            let Some((fire_at_ms, timer_id)) = decode_timer_key(k) else {
                return;
            };
            if self.pending_removes.contains(&timer_id) || self.pending_sets.contains_key(&timer_id)
            {
                return;
            }
            if let Some(first_ms) = target_ms
                && fire_at_ms > first_ms
            {
                return;
            }
            target_ms = Some(fire_at_ms);
            if let Ok(rec) = TimerRecord::decode(fire_at_ms, timer_id, v) {
                let (timer, _) = decode_engine_timer_record(&rec);
                best = Some(match best {
                    Some(cur) => cur.min(timer.due),
                    None => timer.due,
                });
            }
        });
        best
    }

    fn next_due(&self) -> Option<Timestamp> {
        if self.total_live == 0 {
            return None;
        }
        if let Some((at, _)) = self.hot_due.first() {
            return Some(*at);
        }
        self.earliest_on_disk()
    }

    fn peek_due(&self, now: Timestamp) -> Option<&Timer> {
        let (at, id) = self.hot_due.first()?;
        if *at > now {
            return None;
        }
        self.hot_by_id.get(id).map(|(t, _)| t)
    }

    fn cancel_by_placement_key(&mut self, rule: PartitionRule, placement_key: &[u8]) -> Vec<u64> {
        if self.total_live == 0 {
            return Vec::new();
        }
        self.flush_pending();
        let table = self.wheel.config().table;
        let version = self.store.version();
        let range = KeyRange::between(TIMER_KEY_PREFIX, TIMER_KEY_END);
        let mut ids = Vec::new();
        let _ = version.range(table, range, usize::MAX, &mut |k, v| {
            let Some((fire_at_ms, timer_id)) = decode_timer_key(k) else {
                return;
            };
            if let Ok(rec) = TimerRecord::decode(fire_at_ms, timer_id, v)
                && rule.placement_key(&rec.routing_key).ok() == Some(placement_key)
            {
                ids.push(timer_id);
            }
        });
        drop(version);
        for chunk in ids.chunks(DISK_TIMER_STAGE_MAX) {
            if let Ok(removed) = self.wheel.cancel_batch(&mut self.store, chunk) {
                self.total_live = self.total_live.saturating_sub(removed);
            }
            for id in chunk {
                if let Some((old, _)) = self.hot_by_id.remove(id) {
                    self.hot_due.remove(&(old.due, *id));
                }
            }
        }
        ids
    }

    fn visit_all_in_order(&self, mut emit: impl FnMut(&Timer)) {
        if self.total_live == 0 {
            return;
        }
        let mut pending_sorted: Vec<&Timer> = self.pending_sets.values().map(|(t, _)| t).collect();
        pending_sorted.sort_by_key(|t| (t.due, t.id));
        let mut p_idx = 0usize;

        let flush_bucket =
            |bucket: &mut Vec<Timer>, p_idx: &mut usize, emit: &mut dyn FnMut(&Timer)| {
                if bucket.is_empty() {
                    return;
                }
                bucket.sort_by_key(|t| (t.due, t.id));
                for timer in bucket.drain(..) {
                    while *p_idx < pending_sorted.len()
                        && (pending_sorted[*p_idx].due, pending_sorted[*p_idx].id)
                            < (timer.due, timer.id)
                    {
                        emit(pending_sorted[*p_idx]);
                        *p_idx += 1;
                    }
                    emit(&timer);
                }
            };

        let table = self.wheel.config().table;
        let version = self.store.version();
        let range = KeyRange::between(TIMER_KEY_PREFIX, TIMER_KEY_END);
        let mut current_ms: Option<u64> = None;
        let mut bucket: Vec<Timer> = Vec::new();
        let _ = version.range(table, range, usize::MAX, &mut |k, v| {
            let Some((fire_at_ms, timer_id)) = decode_timer_key(k) else {
                return;
            };
            if self.pending_removes.contains(&timer_id) || self.pending_sets.contains_key(&timer_id)
            {
                return;
            }
            if current_ms.is_some_and(|ms| fire_at_ms != ms) {
                flush_bucket(&mut bucket, &mut p_idx, &mut emit);
            }
            current_ms = Some(fire_at_ms);
            if let Ok(rec) = TimerRecord::decode(fire_at_ms, timer_id, v) {
                let (timer, _) = decode_engine_timer_record(&rec);
                bucket.push(timer);
            }
        });
        flush_bucket(&mut bucket, &mut p_idx, &mut emit);
        while p_idx < pending_sorted.len() {
            emit(pending_sorted[p_idx]);
            p_idx += 1;
        }
    }
}

/// Configured bounds on one partition's durable timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TimerLimits {
    /// Maximum number of live durable timers on the partition.
    pub(crate) max_timers: usize,
    /// Maximum combined `key.len() + payload.len()` of one durable timer.
    pub(crate) max_bytes: usize,
}

/// Which timer bound a record would exceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimerLimitError {
    /// Setting a new timer would exceed [`TimerLimits::max_timers`].
    Count { count: usize, limit: usize },
    /// A timer's `key.len() + payload.len()` exceeds [`TimerLimits::max_bytes`].
    Bytes { bytes: usize, limit: usize },
}

impl TimerLimitError {
    pub(crate) fn detail(self) -> String {
        match self {
            TimerLimitError::Count { count, limit } => {
                format!("the record breaks its limit of timers: {count} where the most is {limit}")
            }
            TimerLimitError::Bytes { bytes, limit } => format!(
                "the record breaks its limit of timer bytes: {bytes} where the most is {limit}"
            ),
        }
    }

    pub(crate) fn refusal(self, retry_after_ms: u32) -> Refusal {
        match self {
            TimerLimitError::Count { .. } => {
                let mut refusal = Refusal::overloaded(retry_after_ms);
                refusal.detail = self.detail();
                refusal
            }
            TimerLimitError::Bytes { .. } => Refusal::new(RefusalCode::TooLarge, self.detail()),
        }
    }
}

/// Combined byte size of a timer's routing key and payload.
#[inline]
pub(crate) fn timer_bytes(timer: &Timer) -> usize {
    timer.key.len().saturating_add(timer.payload.len())
}

/// Timers by id and by due time. Set and cancelled only while facts are
/// applied, so replaying the log rebuilds exactly this table.
#[derive(Default)]
pub(crate) struct Timers {
    by_id: HashMap<u64, (Timer, u64)>,
    due: BTreeSet<(Timestamp, u64)>,
    next_gen: u64,
    disk: Option<Box<DiskTimers>>,
}

impl Timers {
    /// Attaches a `zr-state`-backed [`DiskTimerWheel`] to this partition's
    /// durable timer table, migrating any already-loaded in-RAM timers onto
    /// `store` and keeping only the bounded prefetch window hot in RAM.
    pub(crate) fn set_disk_wheel(
        &mut self,
        store: Box<dyn StateStore>,
        config: TimerWheelConfig,
        factory: Option<TimerStoreFactory>,
    ) {
        let mut dt = DiskTimers::new(store, config, factory);
        if !self.by_id.is_empty() {
            let mut existing: Vec<(Timer, u64)> =
                std::mem::take(&mut self.by_id).into_values().collect();
            existing.sort_by_key(|(t, _)| (t.due, t.id));
            self.due = BTreeSet::new();
            self.by_id.shrink_to_fit();
            for (timer, generation) in existing {
                dt.set(timer, generation);
            }
            dt.flush_pending();
        }
        self.disk = Some(Box::new(dt));
    }

    pub(crate) fn disk_factory(&self) -> Option<TimerStoreFactory> {
        self.disk.as_ref().and_then(|d| d.factory.clone())
    }

    /// Number of timers currently held in the in-RAM prefetch cache (or total
    /// in-RAM timers when no [`DiskTimerWheel`] is attached).
    pub(crate) fn prefetched_len(&self) -> usize {
        match &self.disk {
            Some(d) => d.hot_due.len(),
            None => self.by_id.len(),
        }
    }

    /// Refills the bounded RAM prefetch window up to `now + prefetch_window_ms`
    /// when backed by [`DiskTimerWheel`].
    pub(crate) fn prepare_due(&mut self, now: Timestamp) {
        if let Some(d) = self.disk.as_mut() {
            d.prepare_due(now);
        }
    }

    /// Flushes any staged [`DiskTimerWheel`] mutations to the backing store.
    pub(crate) fn flush_pending(&mut self) {
        if let Some(d) = self.disk.as_mut() {
            d.flush_pending();
        }
    }

    pub(crate) fn len(&self) -> usize {
        match &self.disk {
            Some(d) => d.total_live,
            None => self.by_id.len(),
        }
    }

    pub(crate) fn contains(&self, id: u64) -> bool {
        match &self.disk {
            Some(d) => d.contains(id),
            None => self.by_id.contains_key(&id),
        }
    }

    /// Monotonic generation assigned to the live timer `id`, if present.
    pub(crate) fn generation(&self, id: u64) -> Option<u64> {
        match &self.disk {
            Some(d) => d.generation(id),
            None => self.by_id.get(&id).map(|(_, g)| *g),
        }
    }

    /// When the earliest timer is due.
    pub(crate) fn next_due(&self) -> Option<Timestamp> {
        match &self.disk {
            Some(d) => d.next_due(),
            None => self.due.first().map(|(at, _)| *at),
        }
    }

    /// The earliest timer, if it is due at `now`.
    pub(crate) fn peek_due(&self, now: Timestamp) -> Option<&Timer> {
        match &self.disk {
            Some(d) => d.peek_due(now),
            None => {
                let (at, id) = self.due.first()?;
                if *at > now {
                    return None;
                }
                self.by_id.get(id).map(|(t, _)| t)
            }
        }
    }

    pub(crate) fn get(&self, id: u64) -> Option<&Timer> {
        match &self.disk {
            Some(d) => d
                .pending_sets
                .get(&id)
                .map(|(t, _)| t)
                .or_else(|| d.hot_by_id.get(&id).map(|(t, _)| t)),
            None => self.by_id.get(&id).map(|(t, _)| t),
        }
    }

    pub(crate) fn remove_id(&mut self, id: u64) -> bool {
        if let Some(d) = self.disk.as_mut() {
            return d.remove_bool(id);
        }
        self.remove(id).is_some()
    }

    pub(crate) fn remove(&mut self, id: u64) -> Option<Timer> {
        if let Some(d) = self.disk.as_mut() {
            return d.remove(id);
        }
        let (timer, _) = self.by_id.remove(&id)?;
        self.due.remove(&(timer.due, id));
        Some(timer)
    }

    /// Cancels every durable timer whose routing key maps to `placement_key`
    /// under `rule`, returning the cancelled timer ids.
    pub(crate) fn cancel_by_placement_key(
        &mut self,
        rule: PartitionRule,
        placement_key: &[u8],
    ) -> Vec<u64> {
        if let Some(d) = self.disk.as_mut() {
            return d.cancel_by_placement_key(rule, placement_key);
        }
        if self.by_id.is_empty() {
            return Vec::new();
        }
        let ids: Vec<u64> = self
            .by_id
            .iter()
            .filter_map(|(&id, (timer, _))| {
                (rule.placement_key(&timer.key).ok() == Some(placement_key)).then_some(id)
            })
            .collect();
        for &id in &ids {
            self.remove(id);
        }
        ids
    }

    /// The prefetched/in-RAM timers in the order they fall due.
    pub(crate) fn in_order(&self) -> impl Iterator<Item = &Timer> {
        let (due, by_id) = match &self.disk {
            Some(d) => (&d.hot_due, &d.hot_by_id),
            None => (&self.due, &self.by_id),
        };
        due.iter()
            .filter_map(move |(_, id)| by_id.get(id).map(|(t, _)| t))
    }

    /// Visits every live durable timer (including unprefetched on-disk timers)
    /// in `(due, id)` order for snapshot serialization.
    pub(crate) fn visit_all_in_order(&self, mut emit: impl FnMut(&Timer)) {
        match &self.disk {
            Some(d) => d.visit_all_in_order(emit),
            None => {
                for timer in self.in_order() {
                    emit(timer);
                }
            }
        }
    }

    /// Checks whether applying `plan` (after removing `fired`, if any) stays
    /// within `limits`. Allocates nothing for plans of up to 32 changes.
    pub(crate) fn check_plan(
        &self,
        fired: Option<u64>,
        plan: &TimerPlan,
        limits: TimerLimits,
    ) -> Option<TimerLimitError> {
        let changes = plan.changes();
        if changes.is_empty() {
            return None;
        }
        let mut count = self.len();
        if fired.is_some_and(|id| self.contains(id)) {
            count -= 1;
        }
        if changes.len() <= 32 {
            for (i, &change) in changes.iter().enumerate() {
                let was_live = |id: u64| {
                    changes[..i]
                        .iter()
                        .rev()
                        .find_map(|prev| match *prev {
                            TimerChange::Set { id: pid, .. } if pid == id => Some(true),
                            TimerChange::Cancel(pid) if pid == id => Some(false),
                            _ => None,
                        })
                        .unwrap_or_else(|| fired != Some(id) && self.contains(id))
                };
                match change {
                    TimerChange::Set { id, bytes } => {
                        if bytes > limits.max_bytes {
                            return Some(TimerLimitError::Bytes {
                                bytes,
                                limit: limits.max_bytes,
                            });
                        }
                        if !was_live(id) {
                            count += 1;
                            if count > limits.max_timers {
                                return Some(TimerLimitError::Count {
                                    count,
                                    limit: limits.max_timers,
                                });
                            }
                        }
                    }
                    TimerChange::Cancel(id) => {
                        if was_live(id) {
                            count -= 1;
                        }
                    }
                }
            }
            return None;
        }

        let mut seen: HashMap<u64, bool> = HashMap::with_capacity(changes.len());
        for &change in changes {
            match change {
                TimerChange::Set { id, bytes } => {
                    if bytes > limits.max_bytes {
                        return Some(TimerLimitError::Bytes {
                            bytes,
                            limit: limits.max_bytes,
                        });
                    }
                    let was_live = seen
                        .get(&id)
                        .copied()
                        .unwrap_or_else(|| fired != Some(id) && self.contains(id));
                    if !was_live {
                        count += 1;
                        if count > limits.max_timers {
                            return Some(TimerLimitError::Count {
                                count,
                                limit: limits.max_timers,
                            });
                        }
                    }
                    seen.insert(id, true);
                }
                TimerChange::Cancel(id) => {
                    let was_live = seen
                        .get(&id)
                        .copied()
                        .unwrap_or_else(|| fired != Some(id) && self.contains(id));
                    if was_live {
                        count -= 1;
                    }
                    seen.insert(id, false);
                }
            }
        }
        None
    }
}

impl TimerOps for Timers {
    fn set(&mut self, timer: Timer) {
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        let generation = self.next_gen;
        if let Some(d) = self.disk.as_mut() {
            d.set(timer, generation);
            return;
        }
        self.remove(timer.id);
        self.due.insert((timer.due, timer.id));
        self.by_id.insert(timer.id, (timer, generation));
    }

    fn cancel(&mut self, id: u64) -> bool {
        self.remove_id(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn timer(id: u64, due: u64) -> Timer {
        Timer::new(id, Timestamp(due), vec![id as u8], vec![])
    }

    #[test]
    fn fire_in_due_order_and_replace_by_id() {
        let mut t = Timers::default();
        t.set(timer(1, 300));
        t.set(timer(2, 100));
        t.set(timer(3, 200));
        t.set(timer(1, 50));
        assert_eq!(t.len(), 3);
        assert_eq!(t.next_due(), Some(Timestamp(50)));
        assert!(t.peek_due(Timestamp(49)).is_none());
        assert_eq!(t.peek_due(Timestamp(150)).unwrap().id, 1);
        assert_eq!(t.remove(1).unwrap().id, 1);
        assert_eq!(t.peek_due(Timestamp(150)).unwrap().id, 2);
        assert_eq!(t.remove(2).unwrap().id, 2);
        assert!(t.peek_due(Timestamp(150)).is_none());
        assert!(t.cancel(3));
        assert!(!t.cancel(3));
        assert_eq!(t.len(), 0);
        assert_eq!(t.next_due(), None);
    }

    #[test]
    fn timers_due_at_the_same_time_fire_by_id() {
        let mut t = Timers::default();
        for id in [5, 2, 9] {
            t.set(timer(id, 10));
        }
        let ids: Vec<u64> = t.in_order().map(|t| t.id).collect();
        assert_eq!(ids, vec![2, 5, 9]);
    }

    #[test]
    fn check_plan_enforces_count_bytes_replace_cancel_and_fire() {
        let mut t = Timers::default();
        t.set(timer(1, 10));
        t.set(timer(2, 20));
        let limits = TimerLimits {
            max_timers: 2,
            max_bytes: 16,
        };

        // One past count limit is refused.
        let mut p = TimerPlan::new();
        p.set(3, 4, 4);
        assert_eq!(
            t.check_plan(None, &p, limits),
            Some(TimerLimitError::Count { count: 3, limit: 2 })
        );

        // Replacing an existing id stays within limit.
        p.clear();
        p.set(1, 8, 8);
        assert_eq!(t.check_plan(None, &p, limits), None);

        // Exceeding byte limit is refused even on replacement.
        p.clear();
        p.set(1, 9, 8);
        assert_eq!(
            t.check_plan(None, &p, limits),
            Some(TimerLimitError::Bytes {
                bytes: 17,
                limit: 16
            })
        );

        // Cancelling one makes room for a new one.
        p.clear();
        p.cancel(1);
        p.set(3, 4, 4);
        assert_eq!(t.check_plan(None, &p, limits), None);

        // Firing a timer frees its slot for re-arming.
        p.clear();
        p.set(1, 4, 4);
        assert_eq!(t.check_plan(Some(1), &p, limits), None);

        // Lowered limit after replay still allows replacement, refuses adding new.
        let tight = TimerLimits {
            max_timers: 1,
            max_bytes: 16,
        };
        p.clear();
        p.set(1, 1, 1);
        assert_eq!(t.check_plan(None, &p, tight), None);
        p.clear();
        p.set(3, 1, 1);
        assert_eq!(
            t.check_plan(None, &p, tight),
            Some(TimerLimitError::Count { count: 3, limit: 1 })
        );

        // Large plan (>32 entries) exercises map path.
        let mut big = TimerPlan::new();
        for i in 10..50u64 {
            big.set(i, 1, 1);
            big.cancel(i);
        }
        assert_eq!(
            t.check_plan(
                None,
                &big,
                TimerLimits {
                    max_timers: 3,
                    max_bytes: 16
                }
            ),
            None
        );
        big.set(99, 1, 1);
        big.set(100, 1, 1);
        assert_eq!(
            t.check_plan(
                None,
                &big,
                TimerLimits {
                    max_timers: 3,
                    max_bytes: 16
                }
            ),
            Some(TimerLimitError::Count { count: 4, limit: 3 })
        );
    }
}
