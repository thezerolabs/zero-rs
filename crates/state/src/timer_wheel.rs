//! Disk-backed, time-ordered durable timer wheel in `zr-state`.
//!
//! Durable timers are persisted in a `zr-state` table under fixed 22-byte
//! big-endian keys of the form:
//!
//! ```text
//! timer:<fire_at_ms: 8 BE bytes><timer_id: 8 BE bytes>
//! ```
//!
//! A companion lookup key `timer_id:<timer_id: 8 BE bytes> -> <fire_at_ms: 8 BE>`
//! enables O(1) cancel and replacement by `timer_id` without scanning the
//! time-ordered range.
//!
//! [`DiskTimerWheel`] keeps only timers within `now_ms + prefetch_window_ms`
//! (default `60_000` ms = 60 s) hot in RAM, bounded by `max_prefetch_entries`.
//! Long-horizon timers remain strictly on disk until time advances into the
//! prefetch horizon. [`DiskTimerWheel::drain_due`] enforces a strict per-tick
//! CPU budget ([`TimerBudgetConfig::max_us_per_tick`], default `200` µs) so
//! large timer storms pace smoothly across ticks without starving live OLTP
//! writes, while durably deleting fired timers so crash/restart delivers
//! exactly-once firing semantics.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use zr_base::NamespaceId;
use zr_core::{KeyRange, Lsn, StateStore, StoreError, TableId, TableSpec};

/// Default prefetch horizon kept hot in RAM: 60 seconds (`60_000` ms).
pub const DEFAULT_PREFETCH_WINDOW_MS: u64 = 60_000;

/// Default maximum number of timers cached in the RAM prefetch map at once.
pub const DEFAULT_MAX_PREFETCH_ENTRIES: usize = 65_536;

/// Default per-tick CPU budget for draining due timers: `200` microseconds.
pub const DEFAULT_TIMER_BUDGET_US: u64 = 200;

/// Default dedicated `zr-state` [`TableId`] for durable timer entries.
pub const TIMER_TABLE_ID: TableId = TableId(0xFF01);

/// Key prefix for time-ordered durable timer records: `timer:`.
pub const TIMER_KEY_PREFIX: &[u8] = b"timer:";

/// Exclusive upper bound immediately following [`TIMER_KEY_PREFIX`].
pub const TIMER_KEY_END: &[u8] = b"timer;";

/// Fixed byte length of a time-ordered timer key: `6 + 8 + 8 = 22` bytes.
pub const TIMER_KEY_LEN: usize = 22;

/// Key prefix for the companion `timer_id -> fire_at_ms` index: `timer_id:`.
pub const TIMER_ID_INDEX_PREFIX: &[u8] = b"timer_id:";

/// Fixed byte length of a companion timer-id index key: `9 + 8 = 17` bytes.
pub const TIMER_ID_INDEX_LEN: usize = 17;

/// Key prefix marking a namespace whose bounded-batch import is still in progress:
/// `__zr_ns_meta__:importing:<namespace_id: 16 BE>`.
pub const NS_IMPORT_MARKER_PREFIX: &[u8] = b"__zr_ns_meta__:importing:";

/// Exclusive upper bound immediately following [`NS_IMPORT_MARKER_PREFIX`].
pub const NS_IMPORT_MARKER_END: &[u8] = b"__zr_ns_meta__:importing;";

/// Fixed byte length of an import-in-progress marker key: `25 + 16 = 41` bytes.
pub const NS_IMPORT_MARKER_LEN: usize = 41;

/// Default number of `(timer_key, timer_id_key)` pairs deleted per durable batch
/// during [`DiskTimerWheel::purge_namespace`].
pub const DEFAULT_TIMER_PURGE_BATCH: usize = 512;

/// Encodes `namespace_id` into the 41-byte durable import-in-progress marker key
/// `__zr_ns_meta__:importing:<namespace_id: 16 BE>`.
#[inline]
pub fn encode_ns_import_marker_key(namespace_id: NamespaceId) -> [u8; NS_IMPORT_MARKER_LEN] {
    let mut out = [0u8; NS_IMPORT_MARKER_LEN];
    out[..NS_IMPORT_MARKER_PREFIX.len()].copy_from_slice(NS_IMPORT_MARKER_PREFIX);
    out[NS_IMPORT_MARKER_PREFIX.len()..].copy_from_slice(&namespace_id.to_be_bytes());
    out
}

/// Decodes a 41-byte import-in-progress marker key into `namespace_id`.
#[inline]
pub fn decode_ns_import_marker_key(key: &[u8]) -> Option<NamespaceId> {
    if key.len() != NS_IMPORT_MARKER_LEN || !key.starts_with(NS_IMPORT_MARKER_PREFIX) {
        return None;
    }
    NamespaceId::from_slice(&key[NS_IMPORT_MARKER_PREFIX.len()..])
}

/// Binary value encoding version for [`TimerRecord`].
const RECORD_VERSION: u8 = 1;

/// Fixed header length in an encoded [`TimerRecord`] value:
/// `1 (version) + 16 (namespace_id) + 4 (routing_key len) + 4 (payload len)`.
const RECORD_HEADER_LEN: usize = 25;

/// Returns a recommended [`TableSpec`] for storing durable timers in `zr-state`.
pub fn timer_table_spec(table: TableId) -> TableSpec {
    TableSpec::records(table, "timers").filter_bits(10)
}

/// Encodes `(fire_at_ms, timer_id)` into the 22-byte big-endian key
/// `timer:<fire_at_ms: 8 BE bytes><timer_id: 8 BE bytes>`.
#[inline]
pub fn encode_timer_key(fire_at_ms: u64, timer_id: u64) -> [u8; TIMER_KEY_LEN] {
    let mut out = [0u8; TIMER_KEY_LEN];
    out[..6].copy_from_slice(TIMER_KEY_PREFIX);
    out[6..14].copy_from_slice(&fire_at_ms.to_be_bytes());
    out[14..22].copy_from_slice(&timer_id.to_be_bytes());
    out
}

/// Decodes a 22-byte time-ordered timer key into `(fire_at_ms, timer_id)`.
#[inline]
pub fn decode_timer_key(key: &[u8]) -> Option<(u64, u64)> {
    if key.len() != TIMER_KEY_LEN || &key[..6] != TIMER_KEY_PREFIX {
        return None;
    }
    let mut fire = [0u8; 8];
    let mut id = [0u8; 8];
    fire.copy_from_slice(&key[6..14]);
    id.copy_from_slice(&key[14..22]);
    Some((u64::from_be_bytes(fire), u64::from_be_bytes(id)))
}

/// Encodes `timer_id` into the 17-byte companion lookup key
/// `timer_id:<timer_id: 8 BE bytes>`.
#[inline]
pub fn encode_timer_id_key(timer_id: u64) -> [u8; TIMER_ID_INDEX_LEN] {
    let mut out = [0u8; TIMER_ID_INDEX_LEN];
    out[..9].copy_from_slice(TIMER_ID_INDEX_PREFIX);
    out[9..17].copy_from_slice(&timer_id.to_be_bytes());
    out
}

/// Decodes a 17-byte companion timer-id key into `timer_id`.
#[inline]
pub fn decode_timer_id_key(key: &[u8]) -> Option<u64> {
    if key.len() != TIMER_ID_INDEX_LEN || &key[..9] != TIMER_ID_INDEX_PREFIX {
        return None;
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&key[9..17]);
    Some(u64::from_be_bytes(id))
}

/// Reads the owning [`NamespaceId`] directly from an encoded timer value header
/// without decoding or allocating the routing key or payload.
#[inline]
pub fn decode_timer_namespace(value: &[u8]) -> Option<NamespaceId> {
    if value.len() < RECORD_HEADER_LEN || value[0] != RECORD_VERSION {
        return None;
    }
    NamespaceId::from_slice(&value[1..17])
}

/// A durable timer stored in [`DiskTimerWheel`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimerRecord {
    /// Firing instant in milliseconds.
    pub fire_at_ms: u64,
    /// Unique timer identifier within the partition.
    pub timer_id: u64,
    /// Owning namespace (used for namespace-scoped filtering and migration).
    pub namespace_id: NamespaceId,
    /// Application routing key associated with this timer.
    pub routing_key: Vec<u8>,
    /// Opaque timer payload delivered when the timer fires.
    pub payload: Vec<u8>,
}

impl TimerRecord {
    /// Constructs a new durable timer record.
    pub fn new(
        fire_at_ms: u64,
        timer_id: u64,
        namespace_id: NamespaceId,
        routing_key: Vec<u8>,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            fire_at_ms,
            timer_id,
            namespace_id,
            routing_key,
            payload,
        }
    }

    /// Encodes the value portion of this record into `out` (reusing `out`'s
    /// capacity).
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), StoreError> {
        let klen = u32::try_from(self.routing_key.len())
            .map_err(|_| StoreError::Invalid("timer routing key exceeds u32::MAX bytes".into()))?;
        let plen = u32::try_from(self.payload.len())
            .map_err(|_| StoreError::Invalid("timer payload exceeds u32::MAX bytes".into()))?;
        out.clear();
        out.reserve(RECORD_HEADER_LEN + self.routing_key.len() + self.payload.len());
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.namespace_id.to_be_bytes());
        out.extend_from_slice(&klen.to_be_bytes());
        out.extend_from_slice(&plen.to_be_bytes());
        out.extend_from_slice(&self.routing_key);
        out.extend_from_slice(&self.payload);
        Ok(())
    }

    /// Decodes a timer record value for `(fire_at_ms, timer_id)`.
    pub fn decode(fire_at_ms: u64, timer_id: u64, bytes: &[u8]) -> Result<Self, StoreError> {
        if bytes.len() < RECORD_HEADER_LEN {
            return Err(StoreError::Corrupt(
                "truncated durable timer value header".into(),
            ));
        }
        if bytes[0] != RECORD_VERSION {
            return Err(StoreError::Corrupt(format!(
                "unsupported durable timer value version {}",
                bytes[0]
            )));
        }
        let namespace_id = NamespaceId::from_slice(&bytes[1..17])
            .ok_or_else(|| StoreError::Corrupt("invalid timer namespace header".into()))?;
        let klen = u32::from_be_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]) as usize;
        let plen = u32::from_be_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]) as usize;
        let expected = RECORD_HEADER_LEN
            .checked_add(klen)
            .and_then(|n| n.checked_add(plen))
            .ok_or_else(|| StoreError::Corrupt("durable timer value length overflow".into()))?;
        if bytes.len() != expected {
            return Err(StoreError::Corrupt(
                "durable timer value length mismatch".into(),
            ));
        }
        let routing_key = bytes[RECORD_HEADER_LEN..RECORD_HEADER_LEN + klen].to_vec();
        let payload = bytes[RECORD_HEADER_LEN + klen..expected].to_vec();
        Ok(Self {
            fire_at_ms,
            timer_id,
            namespace_id,
            routing_key,
            payload,
        })
    }
}

/// Configuration for [`DiskTimerWheel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerWheelConfig {
    /// Table identifier in `zr-state` storing durable timer keys.
    pub table: TableId,
    /// Lookahead horizon ahead of `now_ms` kept prefetched in RAM (default
    /// `60_000` ms = 60 seconds). Timers beyond this window remain strictly on
    /// disk in `zr-state`.
    pub prefetch_window_ms: u64,
    /// Maximum number of timers held in the RAM prefetch map at once.
    pub max_prefetch_entries: usize,
}

impl Default for TimerWheelConfig {
    fn default() -> Self {
        Self {
            table: TIMER_TABLE_ID,
            prefetch_window_ms: DEFAULT_PREFETCH_WINDOW_MS,
            max_prefetch_entries: DEFAULT_MAX_PREFETCH_ENTRIES,
        }
    }
}

/// Per-tick CPU time and count budget for firing due timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerBudgetConfig {
    /// Maximum CPU time in microseconds allowed per tick (default `200`).
    pub max_us_per_tick: u64,
    /// Maximum number of timers fired in a single tick (`usize::MAX` by default).
    pub max_timers_per_tick: usize,
}

impl Default for TimerBudgetConfig {
    fn default() -> Self {
        Self {
            max_us_per_tick: DEFAULT_TIMER_BUDGET_US,
            max_timers_per_tick: usize::MAX,
        }
    }
}

/// Summary returned by [`DiskTimerWheel::drain_due`].
fn next_fire_sub_batch_cap(
    remaining_timers: usize,
    elapsed_us: u64,
    max_us_per_tick: u64,
    fired_so_far: usize,
    max_observed_fire_us: u64,
    zero_cost_cap: usize,
) -> Option<usize> {
    if remaining_timers == 0 || elapsed_us >= max_us_per_tick {
        return None;
    }
    let remaining_us = max_us_per_tick - elapsed_us;
    if fired_so_far > 0 && max_observed_fire_us > 0 && remaining_us < max_observed_fire_us {
        return None;
    }
    let by_cpu = if fired_so_far == 0 {
        1
    } else if max_observed_fire_us == 0 {
        zero_cost_cap
    } else {
        let safe = remaining_us / max_observed_fire_us.saturating_mul(2);
        usize::try_from(safe).unwrap_or(usize::MAX).max(1)
    };
    Some(by_cpu.min(remaining_timers).max(1))
}

/// Summary returned by [`DiskTimerWheel::drain_due`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrainReport {
    /// Number of due timers fired during this tick.
    pub fired: usize,
    /// Elapsed CPU time in microseconds measured via `clock_us_fn`.
    pub elapsed_us: u64,
    /// `true` when draining stopped because `max_us_per_tick` or
    /// `max_timers_per_tick` was reached while additional due timers remain.
    pub budget_exhausted: bool,
    /// Number of timers pulled from `zr-state` into the RAM prefetch window
    /// during this tick.
    pub refilled: usize,
}

/// Disk-backed, time-ordered durable timer wheel with bounded 60-second RAM
/// prefetch and per-tick CPU budget enforcement.
///
/// Timers are written durably into `zr-state` under `timer:<fire_at_ms><id>`.
/// Only timers with `fire_at_ms <= now_ms + prefetch_window_ms` are loaded into
/// the bounded in-RAM [`BTreeMap`]; long-horizon timers remain strictly on disk
/// until time advances into the prefetch window.
#[derive(Debug)]
pub struct DiskTimerWheel {
    config: TimerWheelConfig,
    /// Bounded RAM prefetch map holding only timers within the prefetch horizon.
    prefetch: BTreeMap<(u64, u64), TimerRecord>,
    /// Whether the wheel has completed at least one initial scan against `zr-state`.
    initialized: bool,
    /// Highest `(fire_at_ms, timer_id)` already scanned into `prefetch`.
    prefetched_through: Option<(u64, u64)>,
    /// Highest `now_ms + prefetch_window_ms` horizon fully scanned to disk end.
    prefetched_horizon_ms: u64,
    /// Whether disk scan reached `(prefetched_horizon_ms, u64::MAX)` without
    /// hitting `max_prefetch_entries`.
    disk_exhausted_to_horizon: bool,
    /// Persisted circular skip cursor for `drain_due_filtered` so frozen due
    /// timers exceeding one tick's CPU budget never starve active timers behind
    /// them across subsequent ticks.
    filtered_skip_cursor: Option<(u64, u64)>,
    /// Inclusive lower bound on `timer_id` values ever persisted in `store`
    /// (`u64::MAX` when empty; `0` when attached to a pre-populated store).
    min_seen_id: u64,
    /// Inclusive upper bound on `timer_id` values ever persisted in `store`.
    max_seen_id: u64,
    /// Namespaces whose durable import-in-progress marker is currently set.
    /// Cached in RAM so hot-path timer firing pays zero disk reads.
    importing_namespaces: BTreeSet<NamespaceId>,
    /// Whether `importing_namespaces` has been hydrated from `store`.
    importing_loaded: bool,
    /// Reusable scratch buffer for encoding/lookup values.
    scratch_val: Vec<u8>,
}

impl DiskTimerWheel {
    /// Creates a new timer wheel with `config`. Call [`refill_prefetch`](Self::refill_prefetch)
    /// or [`drain_due`](Self::drain_due) against the backing `zr-state` store
    /// to warm the prefetch window (including after crash/restart recovery).
    pub fn new(mut config: TimerWheelConfig) -> Self {
        config.max_prefetch_entries = config.max_prefetch_entries.max(1);
        Self {
            config,
            prefetch: BTreeMap::new(),
            initialized: false,
            prefetched_through: None,
            prefetched_horizon_ms: 0,
            disk_exhausted_to_horizon: false,
            filtered_skip_cursor: None,
            min_seen_id: u64::MAX,
            max_seen_id: 0,
            importing_namespaces: BTreeSet::new(),
            importing_loaded: false,
            scratch_val: Vec::with_capacity(128),
        }
    }

    /// Returns the wheel's active configuration.
    #[inline]
    pub const fn config(&self) -> TimerWheelConfig {
        self.config
    }

    /// Number of timers currently cached in the RAM prefetch window.
    #[inline]
    pub fn prefetched_len(&self) -> usize {
        self.prefetch.len()
    }

    /// Earliest firing timestamp among currently prefetched timers, if any.
    #[inline]
    pub fn next_prefetched_ms(&self) -> Option<u64> {
        self.prefetch.first_key_value().map(|(&(ms, _), _)| ms)
    }

    /// Returns `true` when at least one prefetched timer is due at `now_ms`.
    #[inline]
    pub fn has_due_prefetched(&self, now_ms: u64) -> bool {
        self.next_prefetched_ms().is_some_and(|ms| ms <= now_ms)
    }

    /// Clears all in-RAM prefetch state (for example when reattaching to a
    /// restored store snapshot). The next refill rescans from `zr-state`.
    pub fn reset_prefetch(&mut self) {
        self.prefetch.clear();
        self.initialized = false;
        self.prefetched_through = None;
        self.prefetched_horizon_ms = 0;
        self.disk_exhausted_to_horizon = false;
        self.filtered_skip_cursor = None;
        self.min_seen_id = 0;
        self.max_seen_id = u64::MAX;
        self.importing_namespaces.clear();
        self.importing_loaded = false;
    }

    /// Rehydrates the cached set of importing namespaces from
    /// [`NS_IMPORT_MARKER_PREFIX`] markers persisted in `store`.
    pub fn refresh_importing_namespaces<S: StateStore>(
        &mut self,
        store: &S,
    ) -> Result<usize, StoreError> {
        const PAGE: usize = 256;
        let table = self.config.table;
        let mut loaded = BTreeSet::new();
        let mut cursor = [0u8; NS_IMPORT_MARKER_LEN];
        let mut has_cursor = false;
        let mut fallback_cursor: Option<Vec<u8>> = None;
        let version = store.version();
        loop {
            let prev_cursor = cursor;
            let prev_fb = fallback_cursor.clone();
            let lo_bound = if let Some(ref fb) = prev_fb {
                Bound::Excluded(fb.as_slice())
            } else if has_cursor {
                Bound::Excluded(prev_cursor.as_slice())
            } else {
                Bound::Included(NS_IMPORT_MARKER_PREFIX)
            };
            let mut visited = 0usize;
            let done = version.range(
                table,
                KeyRange::new(lo_bound, Bound::Excluded(NS_IMPORT_MARKER_END)),
                PAGE,
                &mut |k, _| {
                    visited += 1;
                    if k.len() == NS_IMPORT_MARKER_LEN {
                        cursor.copy_from_slice(k);
                        has_cursor = true;
                        fallback_cursor = None;
                    } else {
                        fallback_cursor = Some(k.to_vec());
                    }
                    if let Some(ns) = decode_ns_import_marker_key(k) {
                        loaded.insert(ns);
                    }
                },
            )?;
            if done || visited == 0 {
                break;
            }
        }
        let count = loaded.len();
        self.importing_namespaces = loaded;
        self.importing_loaded = true;
        Ok(count)
    }

    /// Returns the cached set of namespaces currently marked as importing.
    #[inline]
    pub fn importing_namespaces(&self) -> &BTreeSet<NamespaceId> {
        &self.importing_namespaces
    }

    /// Returns `true` when `namespace_id` currently has an import in progress
    /// (zero disk cost once hydrated).
    pub fn is_namespace_importing<S: StateStore>(
        &self,
        store: &S,
        namespace_id: NamespaceId,
    ) -> Result<bool, StoreError> {
        if self.importing_namespaces.contains(&namespace_id) {
            return Ok(true);
        }
        if self.importing_loaded || store.position().0 == 0 {
            return Ok(false);
        }
        let key = encode_ns_import_marker_key(namespace_id);
        let mut buf = Vec::new();
        store.version().get(self.config.table, &key, &mut buf)
    }

    #[inline]
    pub(crate) fn mark_importing(&mut self, namespace_id: NamespaceId) {
        self.importing_namespaces.insert(namespace_id);
    }

    #[inline]
    pub(crate) fn clear_importing(&mut self, namespace_id: NamespaceId) {
        self.importing_namespaces.remove(&namespace_id);
    }

    fn ensure_importing_loaded<S: StateStore>(&mut self, store: &S) -> Result<(), StoreError> {
        if self.importing_loaded {
            return Ok(());
        }
        if store.position().0 == 0 {
            self.importing_loaded = true;
            return Ok(());
        }
        let _ = self.refresh_importing_namespaces(store)?;
        Ok(())
    }

    /// Durably schedules (or replaces, if `record.timer_id` already exists) a
    /// single timer in `store`.
    ///
    /// If `record.fire_at_ms <= now_ms + prefetch_window_ms` and room exists
    /// within `max_prefetch_entries`, the timer is also placed in the RAM
    /// prefetch cache; timers beyond the prefetch window remain strictly on disk.
    pub fn schedule<S: StateStore>(
        &mut self,
        store: &mut S,
        now_ms: u64,
        record: TimerRecord,
    ) -> Result<(), StoreError> {
        self.schedule_batch(store, now_ms, std::iter::once(record))
    }

    /// Durably schedules a batch of timers in a single atomic `zr-state` record.
    ///
    /// Only timers falling inside `now_ms + prefetch_window_ms` (and within
    /// `max_prefetch_entries`) enter RAM; timers further in the future remain
    /// strictly on disk.
    pub fn schedule_batch<S, I>(
        &mut self,
        store: &mut S,
        now_ms: u64,
        records: I,
    ) -> Result<(), StoreError>
    where
        S: StateStore,
        I: IntoIterator<Item = TimerRecord>,
    {
        if !self.initialized {
            if store.position().0 > 0 {
                self.min_seen_id = 0;
                self.max_seen_id = u64::MAX;
            }
            let _ = self.refill_prefetch(store, now_ms)?;
        }

        let batch: Vec<TimerRecord> = {
            let raw: Vec<TimerRecord> = records.into_iter().collect();
            if raw.len() <= 1 {
                raw
            } else {
                let mut last_idx = std::collections::HashMap::with_capacity(raw.len());
                for (i, rec) in raw.iter().enumerate() {
                    last_idx.insert(rec.timer_id, i);
                }
                raw.into_iter()
                    .enumerate()
                    .filter_map(|(i, rec)| (last_idx.get(&rec.timer_id) == Some(&i)).then_some(rec))
                    .collect()
            }
        };
        if batch.is_empty() {
            return Ok(());
        }

        let table = self.config.table;
        let version = store.version();
        let mut stale_keys: Vec<(u64, u64)> = Vec::new();
        for rec in &batch {
            if self.min_seen_id <= self.max_seen_id
                && rec.timer_id >= self.min_seen_id
                && rec.timer_id <= self.max_seen_id
            {
                let id_key = encode_timer_id_key(rec.timer_id);
                self.scratch_val.clear();
                if version.get(table, &id_key, &mut self.scratch_val)?
                    && self.scratch_val.len() == 8
                {
                    let mut old_ms_bytes = [0u8; 8];
                    old_ms_bytes.copy_from_slice(&self.scratch_val);
                    let old_ms = u64::from_be_bytes(old_ms_bytes);
                    stale_keys.push((old_ms, rec.timer_id));
                }
            }
        }
        drop(version);

        // Encode all records before opening the store write batch so any error
        // leaves the store untouched.
        let mut encoded_values: Vec<Vec<u8>> = Vec::with_capacity(batch.len());
        for rec in &batch {
            let mut buf = Vec::new();
            rec.encode_into(&mut buf)?;
            encoded_values.push(buf);
        }

        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused timer schedule record".into(),
            ));
        };
        for &(old_ms, old_id) in &stale_keys {
            writer.delete(table, &encode_timer_key(old_ms, old_id));
        }
        for (rec, val) in batch.iter().zip(encoded_values.iter()) {
            writer.put(table, &encode_timer_key(rec.fire_at_ms, rec.timer_id), val);
            writer.put(
                table,
                &encode_timer_id_key(rec.timer_id),
                &rec.fire_at_ms.to_be_bytes(),
            );
        }
        store.commit_durable()?;

        for (old_ms, old_id) in stale_keys {
            self.prefetch.remove(&(old_ms, old_id));
        }

        let horizon = now_ms.saturating_add(self.config.prefetch_window_ms);
        for rec in batch {
            self.min_seen_id = self.min_seen_id.min(rec.timer_id);
            self.max_seen_id = self.max_seen_id.max(rec.timer_id);
            self.maybe_cache_in_prefetch(rec, horizon);
        }
        Ok(())
    }

    /// Looks up the current `(fire_at_ms, owning_namespace)` for `timer_id` in
    /// `store`, returning `Ok(None)` when no live timer with `timer_id` exists.
    pub fn lookup_owner<S: StateStore>(
        &self,
        store: &S,
        timer_id: u64,
    ) -> Result<Option<(u64, NamespaceId)>, StoreError> {
        let table = self.config.table;
        let id_key = encode_timer_id_key(timer_id);
        let version = store.version();
        let mut ms_buf = Vec::with_capacity(8);
        if !version.get(table, &id_key, &mut ms_buf)? || ms_buf.len() != 8 {
            return Ok(None);
        }
        let mut ms_bytes = [0u8; 8];
        ms_bytes.copy_from_slice(&ms_buf);
        let fire_at_ms = u64::from_be_bytes(ms_bytes);

        let mut val_buf = Vec::new();
        let t_key = encode_timer_key(fire_at_ms, timer_id);
        if !version.get(table, &t_key, &mut val_buf)? {
            return Ok(None);
        }
        let owner = decode_timer_namespace(&val_buf).ok_or_else(|| {
            StoreError::Corrupt("corrupt or unsupported durable timer value header".into())
        })?;
        Ok(Some((fire_at_ms, owner)))
    }

    /// Durably schedules (or replaces, if `record.timer_id` is already owned by
    /// `record.namespace_id`) a single timer in `store`.
    ///
    /// Returns `Ok(Err(owner))` without mutating `store` or the RAM prefetch
    /// cache when `record.timer_id` is currently owned by a different namespace
    /// `owner != record.namespace_id`.
    pub fn schedule_for_namespace<S: StateStore>(
        &mut self,
        store: &mut S,
        now_ms: u64,
        record: TimerRecord,
    ) -> Result<Result<(), NamespaceId>, StoreError> {
        if let Some((_, owner)) = self.lookup_owner(store, record.timer_id)?
            && owner != record.namespace_id
        {
            return Ok(Err(owner));
        }
        self.schedule(store, now_ms, record)?;
        Ok(Ok(()))
    }

    /// Cancels `timer_id` durably in `store` only if it exists and is owned by
    /// `namespace_id`, removing it from the RAM prefetch cache if present.
    ///
    /// Returns `Ok(false)` without mutating `store` or the RAM prefetch cache
    /// when `timer_id` does not exist or belongs to a different namespace.
    pub fn cancel_for_namespace<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        timer_id: u64,
    ) -> Result<bool, StoreError> {
        let Some((fire_at_ms, owner)) = self.lookup_owner(store, timer_id)? else {
            return Ok(false);
        };
        if owner != namespace_id {
            return Ok(false);
        }
        let table = self.config.table;
        let id_key = encode_timer_id_key(timer_id);
        let Some(next_lsn) = store.position().0.checked_add(1).map(Lsn) else {
            return Err(StoreError::Invalid(
                "state store LSN overflow during timer cancel".into(),
            ));
        };
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused timer cancel record".into(),
            ));
        };
        writer.delete(table, &encode_timer_key(fire_at_ms, timer_id));
        writer.delete(table, &id_key);
        store.commit_durable()?;

        self.prefetch.remove(&(fire_at_ms, timer_id));
        Ok(true)
    }

    /// Cancels `timer_id` durably in `store` and removes it from the RAM
    /// prefetch cache if present. Returns `true` if a live timer existed.
    pub fn cancel<S: StateStore>(
        &mut self,
        store: &mut S,
        timer_id: u64,
    ) -> Result<bool, StoreError> {
        let table = self.config.table;
        let id_key = encode_timer_id_key(timer_id);
        self.scratch_val.clear();
        let found = store.version().get(table, &id_key, &mut self.scratch_val)?;
        if !found || self.scratch_val.len() != 8 {
            return Ok(false);
        }
        let mut ms_bytes = [0u8; 8];
        ms_bytes.copy_from_slice(&self.scratch_val);
        let fire_at_ms = u64::from_be_bytes(ms_bytes);

        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused timer cancel record".into(),
            ));
        };
        writer.delete(table, &encode_timer_key(fire_at_ms, timer_id));
        writer.delete(table, &id_key);
        store.commit_durable()?;

        self.prefetch.remove(&(fire_at_ms, timer_id));
        Ok(true)
    }

    /// Cancels a slice of `timer_ids` in a single atomic `store` record and
    /// removes them from the RAM prefetch cache, returning how many existed.
    #[doc(hidden)]
    pub fn cancel_batch<S: StateStore>(
        &mut self,
        store: &mut S,
        timer_ids: &[u64],
    ) -> Result<usize, StoreError> {
        if timer_ids.is_empty() {
            return Ok(0);
        }
        let table = self.config.table;
        let version = store.version();
        let mut found: Vec<(u64, u64)> = Vec::with_capacity(timer_ids.len());
        for &timer_id in timer_ids {
            let id_key = encode_timer_id_key(timer_id);
            self.scratch_val.clear();
            if version.get(table, &id_key, &mut self.scratch_val)? && self.scratch_val.len() == 8 {
                let mut ms_bytes = [0u8; 8];
                ms_bytes.copy_from_slice(&self.scratch_val);
                found.push((u64::from_be_bytes(ms_bytes), timer_id));
            }
        }
        drop(version);
        if found.is_empty() {
            return Ok(0);
        }
        let next_lsn = Lsn(store.position().0.saturating_add(1));
        let Some(writer) = store.record_durable(next_lsn) else {
            return Err(StoreError::Invalid(
                "state store refused timer batch cancel record".into(),
            ));
        };
        for &(fire_at_ms, timer_id) in &found {
            writer.delete(table, &encode_timer_key(fire_at_ms, timer_id));
            writer.delete(table, &encode_timer_id_key(timer_id));
        }
        store.commit_durable()?;
        for (fire_at_ms, timer_id) in &found {
            self.prefetch.remove(&(*fire_at_ms, *timer_id));
        }
        Ok(found.len())
    }

    /// Borrows all [`TimerRecord`]s currently held in the bounded RAM prefetch window.
    #[doc(hidden)]
    pub fn prefetched_records(&self) -> impl Iterator<Item = &TimerRecord> {
        self.prefetch.values()
    }

    /// Removes `(fire_at_ms, timer_id)` from the in-RAM prefetch cache if present.
    #[doc(hidden)]
    pub fn remove_prefetched(&mut self, fire_at_ms: u64, timer_id: u64) -> Option<TimerRecord> {
        self.prefetch.remove(&(fire_at_ms, timer_id))
    }

    /// Incrementally refills the RAM prefetch map from `store` up to
    /// `now_ms + prefetch_window_ms` (bounded by `max_prefetch_entries`).
    ///
    /// Returns the number of newly prefetched timers loaded from `zr-state`.
    pub fn refill_prefetch<S: StateStore>(
        &mut self,
        store: &S,
        now_ms: u64,
    ) -> Result<usize, StoreError> {
        self.ensure_importing_loaded(store)?;
        let horizon = now_ms.saturating_add(self.config.prefetch_window_ms);
        let room = self
            .config
            .max_prefetch_entries
            .saturating_sub(self.prefetch.len());
        if self.initialized
            && (room == 0
                || (self.disk_exhausted_to_horizon && horizon <= self.prefetched_horizon_ms))
        {
            return Ok(0);
        }

        let lo_key_buf;
        let lo_bound = match self.prefetched_through {
            Some((last_ms, last_id)) => {
                lo_key_buf = encode_timer_key(last_ms, last_id);
                Bound::Excluded(lo_key_buf.as_slice())
            }
            None => {
                lo_key_buf = encode_timer_key(0, 0);
                Bound::Included(lo_key_buf.as_slice())
            }
        };
        let hi_key_buf = encode_timer_key(horizon, u64::MAX);
        let hi_bound = Bound::Included(hi_key_buf.as_slice());

        // Short-circuit empty range when `lo > hi` (e.g. clock did not advance).
        if let Bound::Excluded(lo) = lo_bound
            && lo >= hi_key_buf.as_slice()
        {
            self.initialized = true;
            return Ok(0);
        }

        let version = store.version();
        let mut loaded = 0usize;
        let mut last_loaded: Option<(u64, u64)> = None;
        let mut decode_err: Option<StoreError> = None;

        let done = version.range(
            self.config.table,
            KeyRange::new(lo_bound, hi_bound),
            room,
            &mut |k, v| {
                if decode_err.is_some() {
                    return;
                }
                let Some((fire_at_ms, timer_id)) = decode_timer_key(k) else {
                    return;
                };
                match TimerRecord::decode(fire_at_ms, timer_id, v) {
                    Ok(rec) => {
                        self.prefetch.insert((fire_at_ms, timer_id), rec);
                        last_loaded = Some((fire_at_ms, timer_id));
                        loaded += 1;
                    }
                    Err(err) => {
                        decode_err = Some(err);
                    }
                }
            },
        )?;
        if let Some(err) = decode_err {
            return Err(err);
        }

        self.initialized = true;
        if done {
            self.prefetched_horizon_ms = self.prefetched_horizon_ms.max(horizon);
            self.prefetched_through = Some((self.prefetched_horizon_ms, u64::MAX));
            self.disk_exhausted_to_horizon = true;
        } else if let Some(last) = last_loaded {
            self.prefetched_through = Some(last);
            self.disk_exhausted_to_horizon = false;
        }
        Ok(loaded)
    }

    /// Drains due timers (`fire_at_ms <= now_ms`) in strict `(fire_at_ms, timer_id)`
    /// order while respecting `budget` (`max_us_per_tick` and `max_timers_per_tick`).
    ///
    /// Stops cleanly as soon as elapsed CPU time measured via `clock_us_fn`
    /// reaches `budget.max_us_per_tick` (default `200` µs) or `max_timers_per_tick`,
    /// leaving any remaining due timers durably queued for subsequent ticks.
    /// Every fired timer is durably deleted from `store` in one atomic batch so
    /// crash/restart guarantees exactly-once delivery.
    pub fn drain_due<S, C, F>(
        &mut self,
        store: &mut S,
        now_ms: u64,
        mut clock_us_fn: C,
        budget: TimerBudgetConfig,
        mut on_fire: F,
    ) -> Result<DrainReport, StoreError>
    where
        S: StateStore,
        C: FnMut() -> u64,
        F: FnMut(&TimerRecord),
    {
        self.ensure_importing_loaded(store)?;
        if !self.importing_namespaces.is_empty() {
            return self.drain_due_filtered(store, now_ms, clock_us_fn, budget, |_| true, on_fire);
        }
        let start_us = clock_us_fn();
        let horizon = now_ms.saturating_add(self.config.prefetch_window_ms);
        let low_water = (self.config.max_prefetch_entries / 4).max(1);
        let should_refill = !self.initialized
            || (!self.disk_exhausted_to_horizon && self.prefetch.len() <= low_water)
            || (horizon > self.prefetched_horizon_ms
                && self.prefetch.len() < self.config.max_prefetch_entries);
        let mut refilled = if should_refill {
            self.refill_prefetch(store, now_ms)?
        } else {
            0
        };
        let mut fired = 0usize;
        let mut budget_exhausted = false;
        let mut max_observed_fire_us = 0u64;
        let mut zero_cost_cap = 8usize;

        loop {
            if self.prefetch.is_empty()
                && (!self.disk_exhausted_to_horizon || horizon > self.prefetched_horizon_ms)
            {
                if clock_us_fn().saturating_sub(start_us) >= budget.max_us_per_tick {
                    budget_exhausted = true;
                    break;
                }
                let more = self.refill_prefetch(store, now_ms)?;
                refilled += more;
            }
            let Some((&(fire_at_ms, _), _)) = self.prefetch.first_key_value() else {
                break;
            };
            if fire_at_ms > now_ms {
                break;
            }
            let remaining_timers = budget.max_timers_per_tick.saturating_sub(fired);
            let elapsed = clock_us_fn().saturating_sub(start_us);
            let Some(sub_batch_cap) = next_fire_sub_batch_cap(
                remaining_timers,
                elapsed,
                budget.max_us_per_tick,
                fired,
                max_observed_fire_us,
                zero_cost_cap,
            ) else {
                budget_exhausted = true;
                break;
            };

            // Acquire and durably commit the sub-batch deletion record BEFORE
            // invoking `on_fire` so a store refusal, I/O error, or pre-checkpoint
            // power cut never re-fires an already-delivered timer.
            let Some(next_lsn) = store.position().0.checked_add(1).map(Lsn) else {
                return Err(StoreError::Invalid(
                    "state store LSN overflow during timer fire deletion".into(),
                ));
            };
            let Some(writer) = store.record_durable(next_lsn) else {
                return Err(StoreError::Invalid(
                    "state store refused timer fire deletion record".into(),
                ));
            };
            let table = self.config.table;
            let mut batch_popped: Vec<((u64, u64), TimerRecord)> =
                Vec::with_capacity(sub_batch_cap.min(64));
            while let Some((&(due_ms, _), _)) = self.prefetch.first_key_value() {
                if due_ms > now_ms || batch_popped.len() >= sub_batch_cap {
                    break;
                }
                if !batch_popped.is_empty()
                    && clock_us_fn().saturating_sub(start_us) >= budget.max_us_per_tick
                {
                    budget_exhausted = true;
                    break;
                }
                let Some(((due_ms, timer_id), record)) = self.prefetch.pop_first() else {
                    break;
                };
                writer.delete(table, &encode_timer_key(due_ms, timer_id));
                writer.delete(table, &encode_timer_id_key(timer_id));
                batch_popped.push(((due_ms, timer_id), record));
            }
            if let Err(err) = store.commit_durable() {
                for (k, rec) in batch_popped {
                    self.prefetch.insert(k, rec);
                }
                return Err(err);
            }
            for (_, record) in &batch_popped {
                let t0 = clock_us_fn();
                on_fire(record);
                let t1 = clock_us_fn();
                max_observed_fire_us = max_observed_fire_us.max(t1.saturating_sub(t0));
                fired += 1;
            }
            if max_observed_fire_us == 0 && batch_popped.len() >= sub_batch_cap {
                zero_cost_cap = zero_cost_cap.saturating_mul(4).min(256);
            }
            if budget_exhausted {
                break;
            }
        }

        let elapsed_us = clock_us_fn().saturating_sub(start_us);
        Ok(DrainReport {
            fired,
            elapsed_us,
            budget_exhausted,
            refilled,
        })
    }

    /// Drains due timers (`fire_at_ms <= now_ms`) whose owning [`NamespaceId`]
    /// satisfies `can_fire(ns)`, respecting `budget` without allowing frozen
    /// namespaces to head-of-line block active namespaces.
    ///
    /// Due timers for which `can_fire(ns)` returns `false` remain untouched in
    /// both the RAM prefetch window and `store` so they can be migrated or
    /// resumed cleanly later.
    pub fn drain_due_filtered<S, C, P, F>(
        &mut self,
        store: &mut S,
        now_ms: u64,
        mut clock_us_fn: C,
        budget: TimerBudgetConfig,
        mut can_fire: P,
        mut on_fire: F,
    ) -> Result<DrainReport, StoreError>
    where
        S: StateStore,
        C: FnMut() -> u64,
        P: FnMut(NamespaceId) -> bool,
        F: FnMut(&TimerRecord),
    {
        self.ensure_importing_loaded(store)?;
        let start_us = clock_us_fn();
        let horizon = now_ms.saturating_add(self.config.prefetch_window_ms);
        let low_water = (self.config.max_prefetch_entries / 4).max(1);
        let should_refill = !self.initialized
            || (!self.disk_exhausted_to_horizon && self.prefetch.len() <= low_water)
            || (horizon > self.prefetched_horizon_ms
                && self.prefetch.len() < self.config.max_prefetch_entries);
        let mut refilled = if should_refill {
            self.refill_prefetch(store, now_ms)?
        } else {
            0
        };
        let mut fired = 0usize;
        let mut budget_exhausted = false;
        let mut max_observed_fire_us = 0u64;
        let mut zero_cost_cap = 8usize;
        let due_end = (now_ms, u64::MAX);
        if self.filtered_skip_cursor.is_some_and(|c| c > due_end) {
            self.filtered_skip_cursor = None;
        }
        let initial_cursor = self.filtered_skip_cursor;

        // Run up to two disjoint passes (`(initial_cursor, due_end]` followed,
        // when `initial_cursor` was `Some(c)` and budget remains, by
        // `[(0, 0), c]`) while persisting the progress cursor across ticks.
        let mut pass = 0u8;
        while pass < 2 {
            let (seg_lo, seg_hi) = if pass == 0 {
                (initial_cursor, due_end)
            } else {
                let Some(wrap_hi) = initial_cursor else {
                    break;
                };
                (None, wrap_hi.min(due_end))
            };
            let mut resume_after = seg_lo;
            let mut need_disk_stream = false;

            // Phase 1: Drain due fireable timers from the RAM prefetch window,
            // checking the CPU budget BEFORE skipping any frozen-namespace timer.
            loop {
                let mut first_fireable: Option<(u64, u64)> = None;
                loop {
                    let next_entry = match resume_after {
                        Some(prev) if prev >= seg_hi => None,
                        Some(prev) => self
                            .prefetch
                            .range((Bound::Excluded(prev), Bound::Included(seg_hi)))
                            .next()
                            .map(|(&k, r)| (k, r.namespace_id)),
                        None => self
                            .prefetch
                            .range(..=seg_hi)
                            .next()
                            .map(|(&k, r)| (k, r.namespace_id)),
                    };

                    let Some((key, ns)) = next_entry else {
                        break;
                    };

                    if clock_us_fn().saturating_sub(start_us) >= budget.max_us_per_tick {
                        budget_exhausted = true;
                        break;
                    }
                    if self.importing_namespaces.contains(&ns) || !can_fire(ns) {
                        resume_after = Some(key);
                        continue;
                    }
                    if fired >= budget.max_timers_per_tick {
                        budget_exhausted = true;
                        break;
                    }
                    first_fireable = Some(key);
                    break;
                }

                if budget_exhausted {
                    break;
                }

                let Some(first_key) = first_fireable else {
                    let has_unscanned_to_horizon =
                        !self.disk_exhausted_to_horizon || horizon > self.prefetched_horizon_ms;
                    let has_unscanned_to_now =
                        !self.disk_exhausted_to_horizon || now_ms > self.prefetched_horizon_ms;

                    if self.prefetch.len() < self.config.max_prefetch_entries {
                        if has_unscanned_to_horizon
                            && self.prefetched_through.is_none_or(|hwm| hwm < seg_hi)
                        {
                            if clock_us_fn().saturating_sub(start_us) >= budget.max_us_per_tick {
                                budget_exhausted = true;
                                break;
                            }
                            let more = self.refill_prefetch(store, now_ms)?;
                            refilled += more;
                            if more > 0 {
                                continue;
                            }
                        }
                    } else if has_unscanned_to_now
                        && self.prefetched_through.is_none_or(|hwm| hwm < seg_hi)
                    {
                        need_disk_stream = true;
                    }
                    break;
                };

                let remaining_timers = budget.max_timers_per_tick.saturating_sub(fired);
                let elapsed = clock_us_fn().saturating_sub(start_us);
                let Some(sub_batch_cap) = next_fire_sub_batch_cap(
                    remaining_timers,
                    elapsed,
                    budget.max_us_per_tick,
                    fired,
                    max_observed_fire_us,
                    zero_cost_cap,
                ) else {
                    budget_exhausted = true;
                    break;
                };

                // Acquire and durably commit the sub-batch deletion record BEFORE
                // invoking `on_fire` so a store refusal, I/O error, or pre-checkpoint
                // power cut never re-fires an already-delivered timer.
                let Some(next_lsn) = store.position().0.checked_add(1).map(Lsn) else {
                    return Err(StoreError::Invalid(
                        "state store LSN overflow during timer fire deletion".into(),
                    ));
                };
                let Some(writer) = store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "state store refused timer fire deletion record".into(),
                    ));
                };
                let table = self.config.table;
                let mut batch_popped: Vec<((u64, u64), TimerRecord)> =
                    Vec::with_capacity(sub_batch_cap.min(64));

                if let Some(record) = self.prefetch.remove(&first_key) {
                    writer.delete(table, &encode_timer_key(first_key.0, first_key.1));
                    writer.delete(table, &encode_timer_id_key(first_key.1));
                    batch_popped.push((first_key, record));
                    resume_after = Some(first_key);
                }

                while batch_popped.len() < sub_batch_cap {
                    let next_entry = match resume_after {
                        Some(prev) if prev >= seg_hi => None,
                        Some(prev) => self
                            .prefetch
                            .range((Bound::Excluded(prev), Bound::Included(seg_hi)))
                            .next()
                            .map(|(&k, r)| (k, r.namespace_id)),
                        None => self
                            .prefetch
                            .range(..=seg_hi)
                            .next()
                            .map(|(&k, r)| (k, r.namespace_id)),
                    };

                    let Some((key, ns)) = next_entry else {
                        break;
                    };

                    if clock_us_fn().saturating_sub(start_us) >= budget.max_us_per_tick {
                        budget_exhausted = true;
                        break;
                    }
                    if self.importing_namespaces.contains(&ns) || !can_fire(ns) {
                        resume_after = Some(key);
                        continue;
                    }
                    let Some(record) = self.prefetch.remove(&key) else {
                        break;
                    };
                    writer.delete(table, &encode_timer_key(key.0, key.1));
                    writer.delete(table, &encode_timer_id_key(key.1));
                    batch_popped.push((key, record));
                    resume_after = Some(key);
                }

                if let Err(err) = store.commit_durable() {
                    for (k, rec) in batch_popped {
                        self.prefetch.insert(k, rec);
                    }
                    return Err(err);
                }
                for (_, record) in &batch_popped {
                    let t0 = clock_us_fn();
                    on_fire(record);
                    let t1 = clock_us_fn();
                    max_observed_fire_us = max_observed_fire_us.max(t1.saturating_sub(t0));
                    fired += 1;
                }
                if max_observed_fire_us == 0 && batch_popped.len() >= sub_batch_cap {
                    zero_cost_cap = zero_cost_cap.saturating_mul(4).min(256);
                }
                if budget_exhausted {
                    break;
                }
            }

            // Phase 2: When `prefetch` is saturated with skipped frozen timers,
            // stream directly from `store` past `prefetched_through` in bounded
            // pages while strictly honoring the CPU and timer budgets so active
            // namespaces behind frozen namespaces on disk are never starved.
            if need_disk_stream && !budget_exhausted {
                const DISK_STREAM_PAGE: usize = 64;
                let table = self.config.table;
                let mut disk_cursor = match (self.prefetched_through, resume_after) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (a, b) => a.or(b),
                };
                let hi_key_buf = encode_timer_key(seg_hi.0, seg_hi.1);
                let mut page_candidates: Vec<TimerRecord> = Vec::with_capacity(DISK_STREAM_PAGE);

                loop {
                    if clock_us_fn().saturating_sub(start_us) >= budget.max_us_per_tick {
                        budget_exhausted = true;
                        break;
                    }

                    let lo_key_buf;
                    let lo_bound = match disk_cursor {
                        Some((last_ms, last_id)) => {
                            if (last_ms, last_id) >= seg_hi {
                                break;
                            }
                            lo_key_buf = encode_timer_key(last_ms, last_id);
                            Bound::Excluded(lo_key_buf.as_slice())
                        }
                        None => {
                            lo_key_buf = encode_timer_key(0, 0);
                            Bound::Included(lo_key_buf.as_slice())
                        }
                    };
                    let hi_bound = Bound::Included(hi_key_buf.as_slice());

                    page_candidates.clear();
                    let mut last_scanned: Option<(u64, u64)> = None;
                    let mut last_frozen_prefix: Option<(u64, u64)> = None;
                    let mut decode_err: Option<StoreError> = None;
                    let mut page_budget_hit = false;

                    let version = store.version();
                    let done = version.range(
                        table,
                        KeyRange::new(lo_bound, hi_bound),
                        DISK_STREAM_PAGE,
                        &mut |k, v| {
                            if decode_err.is_some() || page_budget_hit {
                                return;
                            }
                            let Some((fire_at_ms, timer_id)) = decode_timer_key(k) else {
                                return;
                            };
                            if clock_us_fn().saturating_sub(start_us) >= budget.max_us_per_tick {
                                page_budget_hit = true;
                                return;
                            }
                            let Some(ns) = decode_timer_namespace(v) else {
                                decode_err = Some(StoreError::Corrupt(
                                    "truncated or unsupported durable timer value header".into(),
                                ));
                                return;
                            };
                            if self.importing_namespaces.contains(&ns) || !can_fire(ns) {
                                last_scanned = Some((fire_at_ms, timer_id));
                                if page_candidates.is_empty() {
                                    last_frozen_prefix = Some((fire_at_ms, timer_id));
                                }
                                return;
                            }
                            if fired.saturating_add(page_candidates.len())
                                >= budget.max_timers_per_tick
                            {
                                page_budget_hit = true;
                                return;
                            }
                            last_scanned = Some((fire_at_ms, timer_id));
                            match TimerRecord::decode(fire_at_ms, timer_id, v) {
                                Ok(rec) => page_candidates.push(rec),
                                Err(err) => decode_err = Some(err),
                            }
                        },
                    )?;
                    drop(version);

                    if let Some(err) = decode_err {
                        return Err(err);
                    }

                    let mut fired_in_page = 0usize;
                    let mut last_fired_key: Option<(u64, u64)> = None;
                    while fired_in_page < page_candidates.len() {
                        let remaining_timers = budget.max_timers_per_tick.saturating_sub(fired);
                        let elapsed = clock_us_fn().saturating_sub(start_us);
                        let Some(sub_batch_cap) = next_fire_sub_batch_cap(
                            remaining_timers.min(page_candidates.len() - fired_in_page),
                            elapsed,
                            budget.max_us_per_tick,
                            fired,
                            max_observed_fire_us,
                            zero_cost_cap,
                        ) else {
                            budget_exhausted = true;
                            break;
                        };
                        let Some(next_lsn) = store.position().0.checked_add(1).map(Lsn) else {
                            return Err(StoreError::Invalid(
                                "state store LSN overflow during timer fire deletion".into(),
                            ));
                        };
                        let Some(writer) = store.record_durable(next_lsn) else {
                            return Err(StoreError::Invalid(
                                "state store refused timer fire deletion record".into(),
                            ));
                        };
                        let slice = &page_candidates[fired_in_page..fired_in_page + sub_batch_cap];
                        for rec in slice {
                            writer.delete(table, &encode_timer_key(rec.fire_at_ms, rec.timer_id));
                            writer.delete(table, &encode_timer_id_key(rec.timer_id));
                        }
                        store.commit_durable()?;
                        for rec in slice {
                            let t0 = clock_us_fn();
                            on_fire(rec);
                            let t1 = clock_us_fn();
                            max_observed_fire_us = max_observed_fire_us.max(t1.saturating_sub(t0));
                            fired += 1;
                            fired_in_page += 1;
                            last_fired_key = Some((rec.fire_at_ms, rec.timer_id));
                        }
                        if max_observed_fire_us == 0 && slice.len() >= sub_batch_cap {
                            zero_cost_cap = zero_cost_cap.saturating_mul(4).min(256);
                        }
                    }

                    if fired_in_page == page_candidates.len() {
                        if let Some(last) = last_scanned {
                            disk_cursor = Some(last);
                        }
                    } else if let Some(k) = last_fired_key {
                        disk_cursor = Some(k);
                    } else if let Some(k) = last_frozen_prefix {
                        disk_cursor = Some(k);
                    }
                    resume_after = disk_cursor;

                    if page_budget_hit {
                        budget_exhausted = true;
                    }
                    if budget_exhausted || done || last_scanned.is_none() {
                        break;
                    }
                }
            }

            if budget_exhausted {
                self.filtered_skip_cursor = resume_after;
                break;
            }
            self.filtered_skip_cursor = None;
            pass += 1;
        }

        let elapsed_us = clock_us_fn().saturating_sub(start_us);
        Ok(DrainReport {
            fired,
            elapsed_us,
            budget_exhausted,
            refilled,
        })
    }

    /// Durably removes every timer belonging to `namespace_id` from both
    /// `store` and the RAM prefetch cache in bounded batches, returning the
    /// number of timers purged.
    pub fn purge_namespace<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
    ) -> Result<usize, StoreError> {
        self.purge_namespace_bounded(store, namespace_id, DEFAULT_TIMER_PURGE_BATCH)
    }

    /// Durably removes every timer belonging to `namespace_id` from both
    /// `store` and the RAM prefetch cache, committing at most `batch_limit`
    /// `(timer_key, timer_id_key)` delete pairs per durable record (clamped to
    /// `1..=zr_core::limits::RECORD_ENTRIES / 2`) and stepping `store` after
    /// each batch so memory stays bounded.
    pub fn purge_namespace_bounded<S: StateStore>(
        &mut self,
        store: &mut S,
        namespace_id: NamespaceId,
        batch_limit: usize,
    ) -> Result<usize, StoreError> {
        let max_pairs_per_record = (zr_core::limits::RECORD_ENTRIES / 2).max(1);
        let batch_cap = batch_limit.clamp(1, max_pairs_per_record);
        let scan_page = batch_cap.clamp(64, 512);
        let table = self.config.table;
        let mut cursor = [0u8; TIMER_KEY_LEN];
        let mut has_cursor = false;
        let mut fallback_cursor: Option<Vec<u8>> = None;
        let mut batch: Vec<(u64, u64)> = Vec::with_capacity(batch_cap.min(512));
        let mut total_purged = 0usize;

        loop {
            batch.clear();
            let mut batch_full = false;
            let mut visited = 0usize;
            let version = store.version();
            let prev_cursor = cursor;
            let prev_fb = fallback_cursor.clone();
            let lo_bound = if let Some(ref fb) = prev_fb {
                Bound::Excluded(fb.as_slice())
            } else if has_cursor {
                Bound::Excluded(prev_cursor.as_slice())
            } else {
                Bound::Included(TIMER_KEY_PREFIX)
            };
            let done = version.range(
                table,
                KeyRange::new(lo_bound, Bound::Excluded(TIMER_KEY_END)),
                scan_page,
                &mut |k, v| {
                    if batch_full {
                        return;
                    }
                    visited += 1;
                    if k.len() == TIMER_KEY_LEN {
                        cursor.copy_from_slice(k);
                        has_cursor = true;
                        fallback_cursor = None;
                    } else {
                        fallback_cursor = Some(k.to_vec());
                    }
                    if decode_timer_namespace(v) == Some(namespace_id)
                        && let Some((fire_at_ms, timer_id)) = decode_timer_key(k)
                    {
                        batch.push((fire_at_ms, timer_id));
                        if batch.len() >= batch_cap {
                            batch_full = true;
                        }
                    }
                },
            )?;
            drop(version);

            if !batch.is_empty() {
                let next_lsn = Lsn(store.position().0.saturating_add(1));
                let Some(writer) = store.record_durable(next_lsn) else {
                    return Err(StoreError::Invalid(
                        "state store refused namespace timer purge record".into(),
                    ));
                };
                for &(fire_at_ms, timer_id) in &batch {
                    writer.delete(table, &encode_timer_key(fire_at_ms, timer_id));
                    writer.delete(table, &encode_timer_id_key(timer_id));
                }
                store.commit_durable()?;
                for &(fire_at_ms, timer_id) in &batch {
                    self.prefetch.remove(&(fire_at_ms, timer_id));
                }
                total_purged += batch.len();
                while store.step()? {}
            }

            if (done && !batch_full) || visited == 0 {
                break;
            }
        }

        self.prefetch
            .retain(|_, rec| rec.namespace_id != namespace_id);
        if total_purged > 0 {
            self.filtered_skip_cursor = None;
        }
        Ok(total_purged)
    }

    /// Scans durable timers in `store` belonging to `namespace_id` (up to `limit`
    /// records), using [`decode_timer_namespace`] to skip non-matching entries
    /// without decoding their payloads.
    ///
    /// Returns an empty list while `namespace_id` has an import in progress.
    pub fn list_by_namespace<S: StateStore>(
        &self,
        store: &S,
        namespace_id: NamespaceId,
        limit: usize,
    ) -> Result<Vec<TimerRecord>, StoreError> {
        if limit == 0 || self.is_namespace_importing(store, namespace_id)? {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut decode_err: Option<StoreError> = None;
        let version = store.version();
        let range = KeyRange::between(TIMER_KEY_PREFIX, TIMER_KEY_END);
        let _ = version.range(self.config.table, range, usize::MAX, &mut |k, v| {
            if decode_err.is_some() || out.len() >= limit {
                return;
            }
            if decode_timer_namespace(v) != Some(namespace_id) {
                return;
            }
            let Some((fire_at_ms, timer_id)) = decode_timer_key(k) else {
                return;
            };
            match TimerRecord::decode(fire_at_ms, timer_id, v) {
                Ok(rec) => out.push(rec),
                Err(err) => decode_err = Some(err),
            }
        })?;
        if let Some(err) = decode_err {
            return Err(err);
        }
        Ok(out)
    }

    /// Counts all live durable timers currently persisted in `store`.
    pub fn disk_count<S: StateStore>(&self, store: &S) -> Result<usize, StoreError> {
        let mut count = 0usize;
        let version = store.version();
        let range = KeyRange::between(TIMER_KEY_PREFIX, TIMER_KEY_END);
        let _ = version.range(self.config.table, range, usize::MAX, &mut |k, _| {
            if decode_timer_key(k).is_some() {
                count += 1;
            }
        })?;
        Ok(count)
    }

    fn maybe_cache_in_prefetch(&mut self, record: TimerRecord, horizon: u64) {
        let key = (record.fire_at_ms, record.timer_id);
        if record.fire_at_ms > horizon {
            // Strictly outside the 60s prefetch horizon: keep on disk only.
            // Guard against a backwards clock move that left `prefetched_through`
            // ahead of this newly written key.
            if self.prefetched_through.is_some_and(|hwm| hwm >= key) {
                self.prefetched_horizon_ms = self.prefetched_horizon_ms.min(horizon);
                let new_hwm = (self.prefetched_horizon_ms, u64::MAX);
                self.prefetched_through = Some(new_hwm);
                self.prefetch.retain(|&k, _| k <= new_hwm);
                self.disk_exhausted_to_horizon = false;
            }
            return;
        }

        if self.prefetch.len() < self.config.max_prefetch_entries {
            if self.prefetched_through.is_some_and(|hwm| key <= hwm) {
                self.prefetch.insert(key, record);
            } else if record.fire_at_ms <= self.prefetched_horizon_ms {
                self.disk_exhausted_to_horizon = false;
            }
            return;
        }

        // Prefetch cache is at capacity: keep the earliest `max_prefetch_entries`
        // timers hot and leave later ones strictly on disk.
        if let Some((&max_key, _)) = self.prefetch.last_key_value() {
            if key < max_key {
                if self.prefetched_through.is_some_and(|hwm| key <= hwm) {
                    self.prefetch.pop_last();
                    self.prefetch.insert(key, record);
                    if let Some((&last, _)) = self.prefetch.last_key_value() {
                        self.prefetched_through = Some(match self.prefetched_through {
                            Some(old) => old.min(last),
                            None => last,
                        });
                    }
                    self.disk_exhausted_to_horizon = false;
                } else if record.fire_at_ms <= self.prefetched_horizon_ms {
                    self.disk_exhausted_to_horizon = false;
                }
            } else {
                if self.prefetched_through.is_some_and(|hwm| hwm >= key) {
                    self.prefetched_through = Some(match self.prefetched_through {
                        Some(old) => old.min(max_key),
                        None => max_key,
                    });
                }
                if record.fire_at_ms <= self.prefetched_horizon_ms {
                    self.disk_exhausted_to_horizon = false;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::Arc;

    use zr_core::{StateVersion, StateWrite};

    use crate::MemStore;

    use super::*;

    #[test]
    fn key_encoding_preserves_time_and_id_order() {
        let a = encode_timer_key(100, 1);
        let b = encode_timer_key(100, 2);
        let c = encode_timer_key(101, 0);
        assert!(a < b);
        assert!(b < c);
        assert_eq!(decode_timer_key(&a), Some((100, 1)));
        assert_eq!(decode_timer_key(&c), Some((101, 0)));
        assert_eq!(decode_timer_key(b"timer_id:12345678"), None);
    }

    #[test]
    fn long_horizon_timers_stay_on_disk_until_prefetch_window_advances() {
        let mut store = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
        let mut wheel = DiskTimerWheel::new(TimerWheelConfig::default());

        let now = 10_000u64;
        let ns_a = NamespaceId::new(1);
        let ns_b = NamespaceId::new(2);

        // Within 60s window: prefetched immediately.
        wheel
            .schedule(
                &mut store,
                now,
                TimerRecord::new(now + 5_000, 1, ns_a, b"k1".to_vec(), b"p1".to_vec()),
            )
            .unwrap();
        // Beyond 60s window (5 minutes out): must stay strictly on disk.
        wheel
            .schedule(
                &mut store,
                now,
                TimerRecord::new(now + 300_000, 2, ns_b, b"k2".to_vec(), b"p2".to_vec()),
            )
            .unwrap();

        assert_eq!(wheel.prefetched_len(), 1);
        assert_eq!(wheel.disk_count(&store).unwrap(), 2);

        // Namespace filtering works cleanly.
        let ns_b_timers = wheel.list_by_namespace(&store, ns_b, 16).unwrap();
        assert_eq!(ns_b_timers.len(), 1);
        assert_eq!(ns_b_timers[0].timer_id, 2);

        // Advance time into the 60s window of timer 2.
        let refilled = wheel.refill_prefetch(&store, now + 250_000).unwrap();
        assert_eq!(refilled, 1);
        assert_eq!(wheel.prefetched_len(), 2);

        // Fire both timers.
        let mut fired = Vec::new();
        let rep = wheel
            .drain_due(
                &mut store,
                now + 300_000,
                || 0,
                TimerBudgetConfig::default(),
                |rec| fired.push(rec.timer_id),
            )
            .unwrap();
        assert_eq!(rep.fired, 2);
        assert!(!rep.budget_exhausted);
        assert_eq!(fired, vec![1, 2]);
        assert_eq!(wheel.prefetched_len(), 0);
        assert_eq!(wheel.disk_count(&store).unwrap(), 0);
    }

    #[test]
    fn cpu_budget_stops_at_200us_and_resumes_cleanly_across_ticks() {
        let mut store = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
        let mut wheel = DiskTimerWheel::new(TimerWheelConfig {
            max_prefetch_entries: 64,
            ..TimerWheelConfig::default()
        });
        let ns = NamespaceId::new(7);
        let batch: Vec<TimerRecord> = (0..250u64)
            .map(|id| TimerRecord::new(1_000, id, ns, b"k".to_vec(), b"v".to_vec()))
            .collect();
        wheel.schedule_batch(&mut store, 1_000, batch).unwrap();
        assert_eq!(wheel.prefetched_len(), 64);

        let clock_us = Cell::new(0u64);
        let mut fired_ids = Vec::new();
        let mut ticks = 0usize;
        loop {
            ticks += 1;
            let tick_start = clock_us.get();
            let rep = wheel
                .drain_due(
                    &mut store,
                    1_000,
                    || clock_us.get(),
                    TimerBudgetConfig {
                        max_us_per_tick: 200,
                        max_timers_per_tick: usize::MAX,
                    },
                    |rec| {
                        fired_ids.push(rec.timer_id);
                        // Each timer costs 10 us of simulated CPU.
                        clock_us.set(clock_us.get() + 10);
                    },
                )
                .unwrap();
            assert!(
                rep.elapsed_us <= 200,
                "tick {ticks} exceeded 200us budget: {}",
                rep.elapsed_us
            );
            assert_eq!(clock_us.get() - tick_start, rep.elapsed_us);
            if !rep.budget_exhausted {
                break;
            }
        }
        assert_eq!(fired_ids.len(), 250);
        let expected: Vec<u64> = (0..250).collect();
        assert_eq!(fired_ids, expected);
        assert_eq!(wheel.disk_count(&store).unwrap(), 0);
    }

    #[test]
    fn cancel_and_replace_update_both_ram_and_state() {
        let mut store = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
        let mut wheel = DiskTimerWheel::new(TimerWheelConfig::default());
        let ns = NamespaceId::new(3);
        wheel
            .schedule(&mut store, 0, TimerRecord::new(500, 9, ns, vec![], vec![]))
            .unwrap();
        // Replace timer 9 with a later firing time.
        wheel
            .schedule(&mut store, 0, TimerRecord::new(900, 9, ns, vec![], vec![]))
            .unwrap();
        assert_eq!(wheel.prefetched_len(), 1);
        assert_eq!(wheel.disk_count(&store).unwrap(), 1);
        assert_eq!(wheel.next_prefetched_ms(), Some(900));

        assert!(wheel.cancel(&mut store, 9).unwrap());
        assert!(!wheel.cancel(&mut store, 9).unwrap());
        assert_eq!(wheel.prefetched_len(), 0);
        assert_eq!(wheel.disk_count(&store).unwrap(), 0);
    }

    #[test]
    fn maybe_cache_does_not_skip_unscanned_disk_timers_or_jump_hwm() {
        let mut store = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
        let mut wheel = DiskTimerWheel::new(TimerWheelConfig::default());
        let ns = NamespaceId::new(11);

        // At now=0 (horizon=60_000), timer 1 enters prefetch while timer 2 stays on disk.
        wheel
            .schedule(
                &mut store,
                0,
                TimerRecord::new(5_000, 1, ns, vec![], vec![]),
            )
            .unwrap();
        wheel
            .schedule(
                &mut store,
                0,
                TimerRecord::new(70_000, 2, ns, vec![], vec![]),
            )
            .unwrap();
        assert_eq!(wheel.prefetched_len(), 1);

        // At now=20_000 (horizon=80_000), timer 3 (75_000) is past `prefetched_through`
        // (60_000, u64::MAX) and must stay on disk so timer 2 (70_000) is not bypassed.
        wheel
            .schedule(
                &mut store,
                20_000,
                TimerRecord::new(75_000, 3, ns, vec![], vec![]),
            )
            .unwrap();
        assert_eq!(wheel.prefetched_len(), 1);

        let mut fired = Vec::new();
        let rep = wheel
            .drain_due(
                &mut store,
                80_000,
                || 0,
                TimerBudgetConfig::default(),
                |rec| fired.push(rec.timer_id),
            )
            .unwrap();
        assert_eq!(rep.fired, 3);
        assert_eq!(fired, vec![1, 2, 3]);
        assert_eq!(wheel.disk_count(&store).unwrap(), 0);

        // Also verify backwards clock move + eviction monotonically clamps `prefetched_through`.
        let mut store2 = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
        let mut wheel2 = DiskTimerWheel::new(TimerWheelConfig {
            prefetch_window_ms: 100,
            max_prefetch_entries: 2,
            ..TimerWheelConfig::default()
        });
        wheel2
            .schedule(
                &mut store2,
                100,
                TimerRecord::new(110, 1, ns, vec![], vec![]),
            )
            .unwrap();
        wheel2
            .schedule(
                &mut store2,
                100,
                TimerRecord::new(190, 2, ns, vec![], vec![]),
            )
            .unwrap();
        assert_eq!(wheel2.prefetched_len(), 2);

        // Backwards clock move: 160 > horizon(150) lowers `prefetched_through` to 150.
        wheel2
            .schedule(
                &mut store2,
                50,
                TimerRecord::new(160, 3, ns, vec![], vec![]),
            )
            .unwrap();
        // Subsequent schedule at 170 (now=80, horizon=180) must stay on disk behind 160.
        wheel2
            .schedule(
                &mut store2,
                80,
                TimerRecord::new(170, 4, ns, vec![], vec![]),
            )
            .unwrap();
        // Scheduling 105 (within `prefetched_through`) evicts into prefetch safely.
        wheel2
            .schedule(
                &mut store2,
                80,
                TimerRecord::new(105, 5, ns, vec![], vec![]),
            )
            .unwrap();

        let mut fired2 = Vec::new();
        let rep2 = wheel2
            .drain_due(
                &mut store2,
                200,
                || 0,
                TimerBudgetConfig::default(),
                |rec| fired2.push(rec.timer_id),
            )
            .unwrap();
        assert_eq!(rep2.fired, 5);
        assert_eq!(fired2, vec![5, 1, 3, 4, 2]);
        assert_eq!(wheel2.disk_count(&store2).unwrap(), 0);
    }

    #[test]
    fn drain_due_filtered_enforces_cpu_budget_before_skipping_frozen_timers() {
        let mut store = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
        let mut wheel = DiskTimerWheel::new(TimerWheelConfig {
            max_prefetch_entries: 256,
            ..TimerWheelConfig::default()
        });
        let ns_frozen = NamespaceId::new(1);
        let ns_active = NamespaceId::new(2);

        let mut batch: Vec<TimerRecord> = (0..100u64)
            .map(|id| TimerRecord::new(1_000, id, ns_frozen, vec![], vec![]))
            .collect();
        batch.push(TimerRecord::new(1_000, 100, ns_active, vec![], vec![]));
        wheel.schedule_batch(&mut store, 1_000, batch).unwrap();

        let clock_us = Cell::new(0u64);
        let inspected = Cell::new(0usize);
        let mut fired = Vec::new();
        let rep = wheel
            .drain_due_filtered(
                &mut store,
                1_000,
                || clock_us.get(),
                TimerBudgetConfig {
                    max_us_per_tick: 200,
                    max_timers_per_tick: usize::MAX,
                },
                |ns| {
                    inspected.set(inspected.get() + 1);
                    clock_us.set(clock_us.get() + 10);
                    ns == ns_active
                },
                |rec| fired.push(rec.timer_id),
            )
            .unwrap();

        assert!(rep.budget_exhausted);
        assert_eq!(rep.fired, 0);
        assert_eq!(rep.elapsed_us, 200);
        assert_eq!(inspected.get(), 20);
        assert!(fired.is_empty());
    }

    #[test]
    fn drain_due_filtered_streams_disk_when_prefetch_is_saturated_by_frozen_ns() {
        let mut store = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
        let mut wheel = DiskTimerWheel::new(TimerWheelConfig {
            prefetch_window_ms: 60_000,
            max_prefetch_entries: 4,
            ..TimerWheelConfig::default()
        });
        let ns_frozen = NamespaceId::new(1);
        let ns_active = NamespaceId::new(2);

        let mut batch: Vec<TimerRecord> = (0..8u64)
            .map(|id| TimerRecord::new(1_000, id, ns_frozen, vec![], vec![]))
            .collect();
        for id in 8..12u64 {
            batch.push(TimerRecord::new(1_000, id, ns_active, vec![], vec![]));
        }
        // Long-horizon active timer beyond the initial 60s window as well.
        batch.push(TimerRecord::new(100_000, 12, ns_active, vec![], vec![]));
        wheel.schedule_batch(&mut store, 1_000, batch).unwrap();
        assert_eq!(wheel.prefetched_len(), 4);

        // Drain active timers behind saturated frozen prefetch across budgeted ticks.
        let mut fired = Vec::new();
        let rep1 = wheel
            .drain_due_filtered(
                &mut store,
                1_000,
                || 0,
                TimerBudgetConfig {
                    max_us_per_tick: 200,
                    max_timers_per_tick: 2,
                },
                |ns| ns == ns_active,
                |rec| fired.push(rec.timer_id),
            )
            .unwrap();
        assert_eq!(rep1.fired, 2);
        assert!(rep1.budget_exhausted);
        assert_eq!(fired, vec![8, 9]);

        let rep2 = wheel
            .drain_due_filtered(
                &mut store,
                1_000,
                || 0,
                TimerBudgetConfig {
                    max_us_per_tick: 200,
                    max_timers_per_tick: 10,
                },
                |ns| ns == ns_active,
                |rec| fired.push(rec.timer_id),
            )
            .unwrap();
        assert_eq!(rep2.fired, 2);
        assert!(!rep2.budget_exhausted);
        assert_eq!(fired, vec![8, 9, 10, 11]);

        // Advance past `prefetched_horizon_ms` while `prefetch` is still saturated by frozen timers.
        let rep3 = wheel
            .drain_due_filtered(
                &mut store,
                100_000,
                || 0,
                TimerBudgetConfig::default(),
                |ns| ns == ns_active,
                |rec| fired.push(rec.timer_id),
            )
            .unwrap();
        assert_eq!(rep3.fired, 1);
        assert!(!rep3.budget_exhausted);
        assert_eq!(fired, vec![8, 9, 10, 11, 12]);

        // All 8 frozen timers remain completely untouched on disk.
        assert_eq!(
            wheel
                .list_by_namespace(&store, ns_frozen, 100)
                .unwrap()
                .len(),
            8
        );
        assert!(
            wheel
                .list_by_namespace(&store, ns_active, 100)
                .unwrap()
                .is_empty()
        );
    }

    struct RefusingStore {
        inner: MemStore,
        refuse_writes: bool,
    }

    impl StateStore for RefusingStore {
        fn tables(&self) -> &[TableSpec] {
            self.inner.tables()
        }

        fn recorded(&self) -> Option<&[TableSpec]> {
            self.inner.recorded()
        }

        fn position(&self) -> Lsn {
            self.inner.position()
        }

        fn record(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
            if self.refuse_writes {
                return None;
            }
            self.inner.record(lsn)
        }

        fn publish(&mut self) -> Option<Arc<dyn StateVersion>> {
            self.inner.publish()
        }

        fn version(&self) -> Arc<dyn StateVersion> {
            self.inner.version()
        }

        fn wanted(&self) -> bool {
            self.inner.wanted()
        }

        fn step(&mut self) -> Result<bool, StoreError> {
            self.inner.step()
        }

        fn must_wait(&self) -> bool {
            self.inner.must_wait()
        }

        fn checkpoint(&mut self, out: &mut Vec<u8>) -> Result<(), StoreError> {
            self.inner.checkpoint(out)
        }

        fn restore(&mut self, at: Lsn, bytes: &[u8]) -> Result<usize, StoreError> {
            self.inner.restore(at, bytes)
        }
    }

    #[test]
    fn store_record_refusal_never_fires_or_drops_prefetch_timers() {
        let mut store = RefusingStore {
            inner: MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]),
            refuse_writes: false,
        };
        let mut wheel = DiskTimerWheel::new(TimerWheelConfig::default());
        let ns = NamespaceId::new(9);

        wheel
            .schedule(&mut store, 0, TimerRecord::new(100, 1, ns, vec![], vec![]))
            .unwrap();

        store.refuse_writes = true;
        let mut fired = 0usize;
        assert!(
            wheel
                .drain_due(
                    &mut store,
                    200,
                    || 0,
                    TimerBudgetConfig::default(),
                    |_| fired += 1,
                )
                .is_err()
        );
        assert_eq!(fired, 0);
        assert_eq!(wheel.prefetched_len(), 1);
        assert_eq!(wheel.disk_count(&store).unwrap(), 1);

        assert!(
            wheel
                .drain_due_filtered(
                    &mut store,
                    200,
                    || 0,
                    TimerBudgetConfig::default(),
                    |_| true,
                    |_| fired += 1,
                )
                .is_err()
        );
        assert_eq!(fired, 0);
        assert_eq!(wheel.prefetched_len(), 1);
        assert_eq!(wheel.disk_count(&store).unwrap(), 1);

        // Once writes are accepted again, the timer fires exactly once.
        store.refuse_writes = false;
        let rep = wheel
            .drain_due(
                &mut store,
                200,
                || 0,
                TimerBudgetConfig::default(),
                |_| fired += 1,
            )
            .unwrap();
        assert_eq!(rep.fired, 1);
        assert_eq!(fired, 1);
        assert_eq!(wheel.prefetched_len(), 0);
        assert_eq!(wheel.disk_count(&store).unwrap(), 0);
    }

    #[test]
    fn ownership_checked_helpers_isolate_cross_namespace_timer_ids() {
        let mut store = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
        let mut wheel = DiskTimerWheel::new(TimerWheelConfig::default());
        let ns_a = NamespaceId::new(1);
        let ns_b = NamespaceId::new(2);

        wheel
            .schedule(
                &mut store,
                0,
                TimerRecord::new(500, 42, ns_a, vec![], vec![]),
            )
            .unwrap();
        assert_eq!(wheel.lookup_owner(&store, 42).unwrap(), Some((500, ns_a)));

        // Foreign namespace cannot cancel or overwrite timer 42.
        assert!(!wheel.cancel_for_namespace(&mut store, ns_b, 42).unwrap());
        assert_eq!(
            wheel
                .schedule_for_namespace(
                    &mut store,
                    0,
                    TimerRecord::new(600, 42, ns_b, vec![], vec![]),
                )
                .unwrap(),
            Err(ns_a)
        );
        assert_eq!(wheel.lookup_owner(&store, 42).unwrap(), Some((500, ns_a)));

        // Owning namespace can replace and cancel its own timer.
        assert_eq!(
            wheel
                .schedule_for_namespace(
                    &mut store,
                    0,
                    TimerRecord::new(700, 42, ns_a, vec![], vec![]),
                )
                .unwrap(),
            Ok(())
        );
        assert_eq!(wheel.lookup_owner(&store, 42).unwrap(), Some((700, ns_a)));
        assert!(wheel.cancel_for_namespace(&mut store, ns_a, 42).unwrap());
        assert_eq!(wheel.lookup_owner(&store, 42).unwrap(), None);
        assert_eq!(wheel.disk_count(&store).unwrap(), 0);
    }

    #[test]
    fn drain_due_filtered_persists_skip_cursor_across_ticks_for_10k_frozen_timers() {
        let ns_frozen = NamespaceId::new(1);
        let ns_active = NamespaceId::new(2);

        for max_prefetch_entries in [DEFAULT_MAX_PREFETCH_ENTRIES, 64] {
            let mut store = MemStore::new(&[timer_table_spec(TIMER_TABLE_ID)]);
            let mut wheel = DiskTimerWheel::new(TimerWheelConfig {
                max_prefetch_entries,
                ..TimerWheelConfig::default()
            });

            let mut batch: Vec<TimerRecord> = (0..10_000u64)
                .map(|id| TimerRecord::new(1_000, id, ns_frozen, vec![], vec![]))
                .collect();
            batch.push(TimerRecord::new(1_000, 10_000, ns_active, vec![], vec![]));
            wheel.schedule_batch(&mut store, 1_000, batch).unwrap();

            let clock_us = Cell::new(0u64);
            let mut fired = Vec::new();
            let mut ticks = 0usize;
            while fired.is_empty() && ticks < 100 {
                ticks += 1;
                let _ = wheel
                    .drain_due_filtered(
                        &mut store,
                        1_000,
                        || clock_us.get(),
                        TimerBudgetConfig::default(),
                        |ns| {
                            clock_us.set(clock_us.get() + 1);
                            ns == ns_active
                        },
                        |rec| fired.push(rec.timer_id),
                    )
                    .unwrap();
            }
            assert_eq!(
                fired,
                vec![10_000],
                "active timer behind 10,000 frozen timers must fire (prefetch={max_prefetch_entries}, ticks={ticks})"
            );
            assert!(
                (50..=55).contains(&ticks),
                "expected ~51 ticks at 200 skips/tick, got {ticks} (prefetch={max_prefetch_entries})"
            );
            assert_eq!(wheel.disk_count(&store).unwrap(), 10_000);

            // Unfreeze mid-cursor and verify all 10,000 previously skipped timers fire cleanly.
            let mut unfrozen_fired = 0usize;
            for _ in 0..32 {
                let rep = wheel
                    .drain_due_filtered(
                        &mut store,
                        1_000,
                        || 0,
                        TimerBudgetConfig::default(),
                        |_| true,
                        |_| unfrozen_fired += 1,
                    )
                    .unwrap();
                if !rep.budget_exhausted && unfrozen_fired == 10_000 {
                    break;
                }
            }
            assert_eq!(unfrozen_fired, 10_000);
            assert_eq!(wheel.disk_count(&store).unwrap(), 0);
        }
    }
}
