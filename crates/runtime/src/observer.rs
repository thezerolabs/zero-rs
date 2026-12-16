//! Runtime orchestration for non-blocking plaintext [`WalObserver`] taps and
//! resumable catch-up workers.
//!
//! Partitions push committed plaintext deltas into a fixed-capacity
//! [`BoundedObserverTap`] without blocking. When an observer stalls and the
//! ring overflows, [`ObserverCatchUpDriver`] receives per-partition
//! [`ObserverEvent::ObserverLagged`], pages through each lagged partition's
//! missed cursor range via its [`ObserverCatchUp`] reader (such as
//! [`StateCatchUpReader`]) in fair round-robin order, delivers every missed
//! committed delta in strict per-partition cursor order with zero gaps or
//! duplicates, and resumes live ring polling.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zr_base::NamespaceId;
use zr_core::{PartitionId, StateVersion, StoreError};
pub use zr_engine::{
    BoundedObserverTap, CatchUpBatch, CatchUpError, CommittedDelta, DecryptOutcome, NoopDecryptor,
    ObserverCatchUp, ObserverEvent, ObserverReceiver, ObserverSender, ObserverTapStats,
    PayloadDecryptor, StateCatchUpReader, WalObserver, catch_up_all, observer_channel,
};

static NEXT_OBSERVER_PIN_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) struct ObserverPinSlot {
    id: u64,
    cursor: AtomicU64,
}

impl ObserverPinSlot {
    pub(crate) fn new(initial_cursor: u64) -> Arc<ObserverPinSlot> {
        Arc::new(ObserverPinSlot {
            id: NEXT_OBSERVER_PIN_ID.fetch_add(1, Ordering::Relaxed),
            cursor: AtomicU64::new(initial_cursor),
        })
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn cursor(&self) -> u64 {
        self.cursor.load(Ordering::Acquire)
    }
}

/// Shared per-partition observer cursor handle that clamps single-node WAL
/// release up to
/// [`RuntimeConfig::observer_pin_bytes`](crate::RuntimeConfig::observer_pin_bytes).
///
/// Dropping every clone of an [`ObserverCursorPin`] unregisters the pin so an
/// abandoned observer stops holding WAL segments.
#[derive(Clone)]
pub struct ObserverCursorPin {
    pub(crate) slot: Arc<ObserverPinSlot>,
}

impl ObserverCursorPin {
    pub(crate) fn new(slot: Arc<ObserverPinSlot>) -> ObserverCursorPin {
        ObserverCursorPin { slot }
    }

    /// Returns the currently registered delivered cursor.
    pub fn cursor(&self) -> u64 {
        self.slot.cursor()
    }

    /// Updates the registered delivered cursor monotonically forward.
    pub fn advance_to(&self, cursor: u64) {
        self.slot.cursor.fetch_max(cursor, Ordering::AcqRel);
    }

    /// Sets the registered cursor directly (used when an initial lag notice
    /// reports an earlier `missed_from_cursor` before any delta was delivered).
    pub fn set_cursor(&self, cursor: u64) {
        self.slot.cursor.store(cursor, Ordering::Release);
    }
}

/// Default fixed ring capacity for [`ObserverConfig::ring_capacity`].
pub const DEFAULT_OBSERVER_RING_CAPACITY: usize = 4096;

/// Default batch size for [`ObserverConfig::catch_up_batch_size`].
pub const DEFAULT_OBSERVER_CATCH_UP_BATCH: usize = 256;

/// Default idle sleep interval for [`ObserverWorker`].
pub const DEFAULT_OBSERVER_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Configuration for a runtime [`WalObserver`] tap and catch-up driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObserverConfig {
    /// Fixed bounded capacity of the hot-path observer ring in deltas.
    pub ring_capacity: usize,
    /// Maximum records read per resumable catch-up page.
    pub catch_up_batch_size: usize,
    /// Sleep duration between empty polls in [`ObserverWorker`].
    pub poll_interval: Duration,
    /// Default namespace assigned to legacy records lacking a causal envelope.
    pub default_namespace: NamespaceId,
}

impl Default for ObserverConfig {
    fn default() -> ObserverConfig {
        ObserverConfig {
            ring_capacity: DEFAULT_OBSERVER_RING_CAPACITY,
            catch_up_batch_size: DEFAULT_OBSERVER_CATCH_UP_BATCH,
            poll_interval: DEFAULT_OBSERVER_POLL_INTERVAL,
            default_namespace: NamespaceId::DEFAULT,
        }
    }
}

/// Result of one non-blocking [`ObserverCatchUpDriver::step`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ObserverStepOutcome {
    /// No live events queued and no catch-up range in progress.
    Idle,
    /// Delivered one live [`CommittedDelta`] for `partition` at `cursor`.
    Delivered {
        /// Partition that committed the delivered delta.
        partition: PartitionId,
        /// Committed cursor of the delivered delta.
        cursor: u64,
    },
    /// Observed [`ObserverEvent::ObserverLagged`] and entered (or extended)
    /// catch-up mode for `partition`.
    LagEntered {
        /// Partition whose live notifications lagged.
        partition: PartitionId,
        /// First missed cursor reported by the tap.
        missed_from_cursor: u64,
        /// Latest committed cursor covered by this catch-up range.
        target_cursor: u64,
    },
    /// Delivered one resumable catch-up page for `partition`.
    CaughtUpBatch {
        /// Partition caught up by this page.
        partition: PartitionId,
        /// Number of previously undelivered deltas forwarded downstream.
        delivered: usize,
        /// Next cursor to read on the following step for `partition`.
        next_cursor: u64,
        /// `true` when additional catch-up pages remain for `partition`.
        remaining: bool,
    },
    /// Missed WAL range for `partition` was already released; emitted
    /// [`ObserverEvent::ResyncRequired`] downstream and advanced catch-up to
    /// `resume_from_cursor`.
    Resynced {
        /// Partition that required a state resynchronization.
        partition: PartitionId,
        /// First missed cursor that was no longer retained in the WAL.
        missed_from_cursor: u64,
        /// Cursor from which WAL catch-up or live delivery resumes.
        resume_from_cursor: u64,
        /// Committed cursor of the attached [`StateVersion`], if any.
        state_cursor: Option<u64>,
        /// `true` when WAL records in `resume_from_cursor..=target_cursor`
        /// remain queued for catch-up.
        remaining: bool,
    },
    /// Skipped one undecryptable or unparseable WAL record at `cursor` on
    /// `partition` so catch-up and live delivery do not wedge.
    SkippedRecord {
        /// Partition containing the skipped record.
        partition: PartitionId,
        /// Committed cursor of the skipped record.
        cursor: u64,
        /// Next cursor queued for catch-up.
        next_cursor: u64,
        /// `true` when additional catch-up records remain for `partition`.
        remaining: bool,
    },
}

/// Summary counters returned by [`ObserverCatchUpDriver::drain_until_idle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObserverDrainStats {
    /// Live deltas delivered directly from the bounded ring.
    pub live_deltas: u64,
    /// Missed deltas recovered and delivered through [`ObserverCatchUp`].
    pub catch_up_deltas: u64,
    /// Number of [`ObserverEvent::ObserverLagged`] transitions handled.
    pub lag_events: u64,
    /// Number of [`ObserverEvent::ResyncRequired`] transitions emitted when
    /// missed ranges fell behind WAL retention.
    pub resync_events: u64,
    /// Number of undecryptable or unparseable catch-up records skipped.
    pub skipped_records: u64,
    /// Highest committed cursor delivered downstream across all partitions.
    pub delivered_through: u64,
    /// Highest committed cursor delivered downstream per partition.
    pub delivered_through_by_partition: BTreeMap<PartitionId, u64>,
}

#[derive(Default)]
struct PartitionDriverState {
    catch_up: Option<Box<dyn ObserverCatchUp + Send>>,
    pin: Option<ObserverCursorPin>,
    delivered_through: u64,
    catching_up: Option<(u64, u64)>,
}

/// Deterministic, non-blocking poll-and-catch-up driver pairing a
/// [`BoundedObserverTap`] with one or more per-partition [`ObserverCatchUp`]
/// readers.
///
/// Works identically inside single-threaded deterministic simulations and
/// inside [`ObserverWorker`] background threads.
pub struct ObserverCatchUpDriver {
    tap: Arc<BoundedObserverTap>,
    partitions: BTreeMap<PartitionId, PartitionDriverState>,
    catch_up_queue: VecDeque<PartitionId>,
    poll_turn: bool,
    downstream: Arc<dyn WalObserver>,
    cfg: ObserverConfig,
    last_skip_error: Option<String>,
}

impl ObserverCatchUpDriver {
    /// Constructs a single-partition driver (partition `0`) reading live events
    /// from `tap`, catching up missed cursor ranges via `catch_up`, and
    /// forwarding every event to `downstream`.
    pub fn new(
        tap: Arc<BoundedObserverTap>,
        catch_up: Box<dyn ObserverCatchUp + Send>,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> ObserverCatchUpDriver {
        ObserverCatchUpDriver::with_partitions(tap, [(0, catch_up)], downstream, cfg)
    }

    /// Constructs a multi-partition driver pairing `tap` with per-partition
    /// `(PartitionId, Box<dyn ObserverCatchUp + Send>)` readers and forwarding
    /// every event in per-partition cursor order to `downstream`.
    pub fn with_partitions<I>(
        tap: Arc<BoundedObserverTap>,
        catch_ups: I,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> ObserverCatchUpDriver
    where
        I: IntoIterator<Item = (PartitionId, Box<dyn ObserverCatchUp + Send>)>,
    {
        let mut partitions = BTreeMap::new();
        for (partition, catch_up) in catch_ups {
            partitions.insert(
                partition,
                PartitionDriverState {
                    catch_up: Some(catch_up),
                    pin: None,
                    delivered_through: 0,
                    catching_up: None,
                },
            );
        }
        ObserverCatchUpDriver {
            tap,
            partitions,
            catch_up_queue: VecDeque::new(),
            poll_turn: false,
            downstream,
            cfg,
            last_skip_error: None,
        }
    }

    /// Attaches a per-partition [`ObserverCursorPin`] updated automatically as
    /// `partition` advances through live delivery, catch-up, or state resync.
    pub fn with_pin(mut self, partition: PartitionId, pin: ObserverCursorPin) -> Self {
        let st = self.partitions.entry(partition).or_default();
        if st.delivered_through > 0 {
            pin.advance_to(st.delivered_through);
        }
        st.pin = Some(pin);
        self
    }

    /// Returns the latest committed [`StateVersion`] exposed by `partition`'s
    /// catch-up reader, if any, for range bootstrap on
    /// [`ObserverEvent::ResyncRequired`].
    pub fn state_version(&self, partition: PartitionId) -> Option<Arc<dyn StateVersion>> {
        self.partitions
            .get(&partition)
            .and_then(|st| st.catch_up.as_ref())
            .and_then(|c| c.state_version())
    }

    /// Diagnostic description of the most recent undecryptable or unparseable
    /// record skipped by [`Self::step`], if any.
    pub fn last_skip_error(&self) -> Option<&str> {
        self.last_skip_error.as_deref()
    }

    /// Returns the highest committed cursor delivered to `downstream` across
    /// all partitions so far.
    pub fn delivered_through(&self) -> u64 {
        self.partitions
            .values()
            .map(|st| st.delivered_through)
            .max()
            .unwrap_or(0)
    }

    /// Returns the highest committed cursor delivered to `downstream` for
    /// `partition` so far.
    pub fn delivered_through_partition(&self, partition: PartitionId) -> u64 {
        self.partitions
            .get(&partition)
            .map_or(0, |st| st.delivered_through)
    }

    /// Returns a per-partition map of the highest committed cursor delivered to
    /// `downstream` so far.
    pub fn delivered_through_by_partition(&self) -> BTreeMap<PartitionId, u64> {
        self.partitions
            .iter()
            .filter(|(_, st)| st.catch_up.is_some() || st.delivered_through > 0)
            .map(|(&p, st)| (p, st.delivered_through))
            .collect()
    }

    /// Returns `true` while actively paging through a lagged cursor range on at
    /// least one partition.
    pub fn is_catching_up(&self) -> bool {
        !self.catch_up_queue.is_empty()
    }

    /// Returns `true` while actively paging through a lagged cursor range on
    /// `partition`.
    pub fn is_partition_catching_up(&self, partition: PartitionId) -> bool {
        self.partitions
            .get(&partition)
            .is_some_and(|st| st.catching_up.is_some())
    }

    /// Returns the underlying hot-path [`BoundedObserverTap`].
    pub fn tap(&self) -> &Arc<BoundedObserverTap> {
        &self.tap
    }

    /// Returns a snapshot of ring statistics from the underlying tap.
    pub fn tap_stats(&self) -> ObserverTapStats {
        self.tap.stats()
    }

    fn try_poll_tap(&mut self) -> Result<Option<ObserverStepOutcome>, CatchUpError> {
        loop {
            match self.tap.poll() {
                None => return Ok(None),
                Some(ObserverEvent::Delta(delta)) => {
                    let partition = delta.partition;
                    let st = self.partitions.entry(partition).or_default();
                    if let Some((next, target)) = st.catching_up {
                        if delta.cursor > target {
                            st.catching_up = Some((next, delta.cursor));
                        }
                        continue;
                    }
                    if delta.cursor <= st.delivered_through {
                        continue;
                    }
                    let cursor = delta.cursor;
                    self.downstream.on_event(ObserverEvent::Delta(delta));
                    st.delivered_through = cursor;
                    if let Some(pin) = &st.pin {
                        pin.advance_to(cursor);
                    }
                    return Ok(Some(ObserverStepOutcome::Delivered { partition, cursor }));
                }
                Some(ObserverEvent::ObserverLagged {
                    partition,
                    missed_from_cursor,
                    current_cursor,
                }) => {
                    let st = self.partitions.entry(partition).or_default();
                    let Some(catch_up) = st.catch_up.as_ref() else {
                        return Err(CatchUpError::State(StoreError::Invalid(format!(
                            "observer lagged on partition {partition} with no registered catch-up reader"
                        ))));
                    };
                    let committed = catch_up.committed_cursor();
                    if st.delivered_through == 0
                        && let Some(pin) = &st.pin
                    {
                        let want_floor = missed_from_cursor.saturating_sub(1);
                        if want_floor < pin.cursor() {
                            pin.set_cursor(want_floor);
                        }
                    }
                    self.downstream.on_event(ObserverEvent::ObserverLagged {
                        partition,
                        missed_from_cursor,
                        current_cursor,
                    });
                    let target = current_cursor.max(committed);
                    if let Some((next, prev_target)) = st.catching_up {
                        let merged_target = prev_target.max(target);
                        st.catching_up = Some((next, merged_target));
                        return Ok(Some(ObserverStepOutcome::LagEntered {
                            partition,
                            missed_from_cursor,
                            target_cursor: merged_target,
                        }));
                    }
                    let start = missed_from_cursor.max(st.delivered_through.saturating_add(1));
                    if start <= target {
                        st.catching_up = Some((start, target));
                        self.catch_up_queue.push_back(partition);
                    }
                    return Ok(Some(ObserverStepOutcome::LagEntered {
                        partition,
                        missed_from_cursor,
                        target_cursor: target,
                    }));
                }
                Some(ObserverEvent::ResyncRequired { .. }) => {}
                Some(other) => self.downstream.on_event(other),
            }
        }
    }

    fn step_catch_up(&mut self) -> Result<Option<ObserverStepOutcome>, CatchUpError> {
        while let Some(partition) = self.catch_up_queue.pop_front() {
            let Some(st) = self.partitions.get_mut(&partition) else {
                continue;
            };
            let Some((next_cursor, target_cursor)) = st.catching_up else {
                continue;
            };
            let Some(catch_up) = st.catch_up.as_mut() else {
                st.catching_up = None;
                return Err(CatchUpError::State(StoreError::Invalid(format!(
                    "observer lagged on partition {partition} with no registered catch-up reader"
                ))));
            };
            let batch_size = self.cfg.catch_up_batch_size.max(1);
            let batch = catch_up.read_batch(next_cursor, Some(target_cursor), batch_size);
            let batch = match batch {
                Ok(b) => b,
                Err(CatchUpError::OutOfRange {
                    requested,
                    first_available,
                }) => {
                    let state_cursor = catch_up.state_position();
                    let resume = match state_cursor {
                        Some(sc) if sc.saturating_add(1) >= first_available => sc.saturating_add(1),
                        _ => first_available,
                    };
                    self.downstream.on_event(ObserverEvent::ResyncRequired {
                        partition,
                        missed_from_cursor: requested,
                        first_available_cursor: first_available,
                        state_cursor,
                    });
                    st.delivered_through = st.delivered_through.max(resume.saturating_sub(1));
                    if let Some(pin) = &st.pin {
                        pin.advance_to(st.delivered_through);
                    }
                    let remaining = if resume <= target_cursor {
                        st.catching_up = Some((resume, target_cursor));
                        self.catch_up_queue.push_back(partition);
                        true
                    } else {
                        st.catching_up = None;
                        false
                    };
                    return Ok(Some(ObserverStepOutcome::Resynced {
                        partition,
                        missed_from_cursor: requested,
                        resume_from_cursor: resume,
                        state_cursor,
                        remaining,
                    }));
                }
                Err(
                    err @ (CatchUpError::Decrypt(_)
                    | CatchUpError::Decode(_)
                    | CatchUpError::Envelope(_)),
                ) => {
                    self.last_skip_error = Some(err.to_string());
                    let next = next_cursor.saturating_add(1);
                    st.delivered_through = st.delivered_through.max(next_cursor);
                    if let Some(pin) = &st.pin {
                        pin.advance_to(st.delivered_through);
                    }
                    let remaining = if next <= target_cursor {
                        st.catching_up = Some((next, target_cursor));
                        self.catch_up_queue.push_back(partition);
                        true
                    } else {
                        st.catching_up = None;
                        false
                    };
                    return Ok(Some(ObserverStepOutcome::SkippedRecord {
                        partition,
                        cursor: next_cursor,
                        next_cursor: next,
                        remaining,
                    }));
                }
                Err(err) => {
                    // Keep `partition` queued so a transient I/O or state
                    // failure can be retried on a subsequent step.
                    self.catch_up_queue.push_front(partition);
                    return Err(err);
                }
            };
            let mut delivered = 0usize;
            for mut delta in batch.deltas {
                delta.partition = partition;
                if delta.cursor > st.delivered_through {
                    let cursor = delta.cursor;
                    self.downstream.on_event(ObserverEvent::Delta(delta));
                    st.delivered_through = cursor;
                    delivered += 1;
                }
            }
            let next = batch.next_cursor;
            if next > 0 {
                st.delivered_through = st.delivered_through.max(next.saturating_sub(1));
            }
            if let Some(pin) = &st.pin {
                pin.advance_to(st.delivered_through);
            }
            let done = next > target_cursor || (batch.caught_up && delivered == 0);
            let remaining = if done {
                st.catching_up = None;
                false
            } else {
                st.catching_up = Some((next, target_cursor));
                self.catch_up_queue.push_back(partition);
                true
            };
            return Ok(Some(ObserverStepOutcome::CaughtUpBatch {
                partition,
                delivered,
                next_cursor: next,
                remaining,
            }));
        }
        Ok(None)
    }

    /// Advances the driver by one bounded unit of work: either one catch-up
    /// page (round-robin across catching-up partitions) or one live event from
    /// the bounded tap.
    pub fn step(&mut self) -> Result<ObserverStepOutcome, CatchUpError> {
        if !self.catch_up_queue.is_empty() {
            if self.poll_turn {
                self.poll_turn = false;
                if let Some(outcome) = self.try_poll_tap()? {
                    return Ok(outcome);
                }
            } else {
                self.poll_turn = true;
            }
            if let Some(outcome) = self.step_catch_up()? {
                return Ok(outcome);
            }
        }
        self.poll_turn = false;
        Ok(self.try_poll_tap()?.unwrap_or(ObserverStepOutcome::Idle))
    }

    /// Drives [`Self::step`] until [`ObserverStepOutcome::Idle`] or until
    /// `max_steps` iterations have run.
    pub fn drain_until_idle(
        &mut self,
        max_steps: usize,
    ) -> Result<ObserverDrainStats, CatchUpError> {
        let mut stats = ObserverDrainStats {
            delivered_through: self.delivered_through(),
            delivered_through_by_partition: self.delivered_through_by_partition(),
            ..ObserverDrainStats::default()
        };
        for _ in 0..max_steps {
            match self.step()? {
                ObserverStepOutcome::Idle => break,
                ObserverStepOutcome::Delivered { .. } => {
                    stats.live_deltas = stats.live_deltas.saturating_add(1);
                }
                ObserverStepOutcome::LagEntered { .. } => {
                    stats.lag_events = stats.lag_events.saturating_add(1);
                }
                ObserverStepOutcome::CaughtUpBatch { delivered, .. } => {
                    stats.catch_up_deltas = stats.catch_up_deltas.saturating_add(delivered as u64);
                }
                ObserverStepOutcome::Resynced { .. } => {
                    stats.resync_events = stats.resync_events.saturating_add(1);
                }
                ObserverStepOutcome::SkippedRecord { .. } => {
                    stats.skipped_records = stats.skipped_records.saturating_add(1);
                }
            }
        }
        stats.delivered_through = self.delivered_through();
        stats.delivered_through_by_partition = self.delivered_through_by_partition();
        Ok(stats)
    }
}

/// Dedicated OS thread driving an [`ObserverCatchUpDriver`] completely off the
/// partition hot path (no async runtime required).
pub struct ObserverWorker {
    stop: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    thread: Option<JoinHandle<()>>,
}

impl ObserverWorker {
    /// Spawns a background thread named `name` driving `driver` until
    /// [`ObserverWorker::shutdown`] or drop.
    pub fn spawn(
        name: impl Into<String>,
        mut driver: ObserverCatchUpDriver,
    ) -> std::io::Result<ObserverWorker> {
        let stop = Arc::new(AtomicBool::new(false));
        let last_error = Arc::new(Mutex::new(None));
        let stop_bg = Arc::clone(&stop);
        let err_bg = Arc::clone(&last_error);
        let poll_interval = driver.cfg.poll_interval;
        let handle = thread::Builder::new().name(name.into()).spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match driver.step() {
                    Ok(ObserverStepOutcome::Idle) => {
                        if !poll_interval.is_zero() {
                            thread::sleep(poll_interval);
                        } else {
                            thread::yield_now();
                        }
                    }
                    Ok(ObserverStepOutcome::SkippedRecord { .. }) => {
                        if let Some(msg) = driver.last_skip_error() {
                            *err_bg.lock().unwrap_or_else(PoisonError::into_inner) =
                                Some(msg.to_string());
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        *err_bg.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(e.to_string());
                        if !poll_interval.is_zero() {
                            thread::sleep(poll_interval);
                        } else {
                            thread::yield_now();
                        }
                    }
                }
            }
        })?;
        Ok(ObserverWorker {
            stop,
            last_error,
            thread: Some(handle),
        })
    }

    /// Spawns a background thread named `name` driving a multi-partition
    /// [`ObserverCatchUpDriver`] constructed from `tap` and `catch_ups`.
    pub fn spawn_partitions<I>(
        name: impl Into<String>,
        tap: Arc<BoundedObserverTap>,
        catch_ups: I,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> std::io::Result<ObserverWorker>
    where
        I: IntoIterator<Item = (PartitionId, Box<dyn ObserverCatchUp + Send>)>,
    {
        ObserverWorker::spawn(
            name,
            ObserverCatchUpDriver::with_partitions(tap, catch_ups, downstream, cfg),
        )
    }

    /// Returns the most recent catch-up error encountered by the worker, if
    /// any.
    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Signals the worker thread to stop and waits for it to exit cleanly.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ObserverWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use zr_base::HlcTimestamp;
    use zr_wal::ENVELOPE_SCHEMA_VER;

    struct VecCatchUp {
        deltas: Vec<CommittedDelta>,
    }

    impl ObserverCatchUp for VecCatchUp {
        fn read_batch(
            &mut self,
            from_cursor: u64,
            through_cursor: Option<u64>,
            max_records: usize,
        ) -> Result<CatchUpBatch, CatchUpError> {
            let committed = self.deltas.last().map_or(0, |d| d.cursor);
            let limit = through_cursor.map_or(committed, |t| t.min(committed));
            let mut out = Vec::new();
            for d in &self.deltas {
                if d.cursor >= from_cursor && d.cursor <= limit && out.len() < max_records {
                    out.push(d.clone());
                }
            }
            let next = out.last().map_or(from_cursor, |d| d.cursor + 1);
            Ok(CatchUpBatch {
                deltas: out,
                next_cursor: next,
                committed_cursor: committed,
                caught_up: next > committed,
            })
        }

        fn committed_cursor(&self) -> u64 {
            self.deltas.last().map_or(0, |d| d.cursor)
        }
    }

    #[derive(Default)]
    struct Collector {
        by_part: Mutex<BTreeMap<PartitionId, Vec<u64>>>,
        lags: Mutex<Vec<(PartitionId, u64, u64)>>,
    }

    impl WalObserver for Collector {
        fn on_event(&self, event: ObserverEvent) {
            match event {
                ObserverEvent::Delta(d) => {
                    self.by_part
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .entry(d.partition)
                        .or_default()
                        .push(d.cursor);
                }
                ObserverEvent::ObserverLagged {
                    partition,
                    missed_from_cursor,
                    current_cursor,
                } => {
                    self.lags
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((partition, missed_from_cursor, current_cursor));
                }
                ObserverEvent::ResyncRequired { .. } => {}
                _ => {}
            }
        }
    }

    fn mk_delta(partition: PartitionId, cursor: u64) -> CommittedDelta {
        CommittedDelta {
            partition,
            cursor,
            namespace_id: NamespaceId::new(3),
            hlc_ts: HlcTimestamp::new(100 + cursor, 0, u64::from(partition)),
            key: Bytes::from(format!("p{partition}-k{cursor}")),
            facts: vec![Bytes::from(format!("v{cursor}"))],
            payload: Bytes::from(format!("p{cursor}")),
            schema_ver: ENVELOPE_SCHEMA_VER,
            envelope: None,
        }
    }

    #[test]
    fn driver_recovers_from_bounded_ring_overflow_with_zero_missed_cursors() {
        let tap = Arc::new(BoundedObserverTap::new(4));
        let mut backing = Vec::new();
        for c in 1..=20u64 {
            let delta = mk_delta(0, c);
            backing.push(delta.clone());
            let _ = tap.push_delta(delta);
        }
        assert!(tap.is_lagged());

        let collector = Arc::new(Collector::default());
        let mut driver = ObserverCatchUpDriver::new(
            Arc::clone(&tap),
            Box::new(VecCatchUp { deltas: backing }),
            Arc::clone(&collector) as Arc<dyn WalObserver>,
            ObserverConfig {
                ring_capacity: 4,
                catch_up_batch_size: 3,
                ..ObserverConfig::default()
            },
        );
        let drain = driver.drain_until_idle(64).unwrap();
        assert_eq!(drain.live_deltas, 4);
        assert_eq!(drain.lag_events, 1);
        assert_eq!(drain.catch_up_deltas, 16);
        assert_eq!(drain.delivered_through, 20);
        assert_eq!(drain.delivered_through_by_partition.get(&0), Some(&20));
        let seen = collector
            .by_part
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&0)
            .cloned()
            .unwrap_or_default();
        assert_eq!(seen, (1..=20u64).collect::<Vec<_>>());
        let lags = collector
            .lags
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(lags, vec![(0, 5, 20)]);
    }

    #[test]
    fn driver_extends_catch_up_target_when_live_deltas_arrive_during_catch_up_and_errors_on_unregistered_lag()
     {
        let tap = Arc::new(BoundedObserverTap::new(4));
        let backing_p0: Vec<CommittedDelta> = (1..=12u64).map(|c| mk_delta(0, c)).collect();
        let backing_p1: Vec<CommittedDelta> = (1..=6u64).map(|c| mk_delta(1, c)).collect();

        // Overflow partition 0 at 5..=10 while partition 1 pushes live 1..=2.
        for c in 1..=10u64 {
            let _ = tap.push_delta(mk_delta(0, c));
        }

        let collector = Arc::new(Collector::default());
        let mut driver = ObserverCatchUpDriver::with_partitions(
            Arc::clone(&tap),
            [
                (
                    0,
                    Box::new(VecCatchUp { deltas: backing_p0 }) as Box<dyn ObserverCatchUp + Send>,
                ),
                (
                    1,
                    Box::new(VecCatchUp { deltas: backing_p1 }) as Box<dyn ObserverCatchUp + Send>,
                ),
            ],
            Arc::clone(&collector) as Arc<dyn WalObserver>,
            ObserverConfig {
                ring_capacity: 4,
                catch_up_batch_size: 2,
                ..ObserverConfig::default()
            },
        );

        // Drain buffered prefix 1..=4 + LagEntered(0, 5..=12) + first page 5..=6.
        for _ in 0..6 {
            driver.step().unwrap();
        }
        assert!(driver.is_partition_catching_up(0));
        // Now push live deltas 11 and 12 for partition 0 and 1..=2 for partition 1
        // while partition 0 is still catching up at cursor 6!
        assert!(tap.push_delta(mk_delta(0, 11)));
        assert!(tap.push_delta(mk_delta(0, 12)));
        assert!(tap.push_delta(mk_delta(1, 1)));
        assert!(tap.push_delta(mk_delta(1, 2)));

        driver.drain_until_idle(64).unwrap();
        let by_part = collector
            .by_part
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(by_part.get(&0), Some(&(1..=12u64).collect::<Vec<_>>()));
        assert_eq!(by_part.get(&1), Some(&vec![1, 2]));

        // Lag on unregistered partition 99 returns an explicit error instead of
        // silently dropping missed records.
        tap.on_event(ObserverEvent::ObserverLagged {
            partition: 99,
            missed_from_cursor: 1,
            current_cursor: 5,
        });
        let err = driver.step().unwrap_err();
        assert!(
            err.to_string().contains("partition 99"),
            "unexpected error: {err}"
        );
    }
}
