//! Runtime orchestration for non-blocking plaintext [`WalObserver`] taps and
//! resumable catch-up workers.
//!
//! Partitions push committed plaintext deltas into a fixed-capacity
//! [`BoundedObserverTap`] without blocking. When an observer stalls and the
//! ring overflows, [`ObserverCatchUpDriver`] receives
//! [`ObserverEvent::ObserverLagged`], pages through the missed cursor range via
//! [`ObserverCatchUp`] (such as [`StateCatchUpReader`]), delivers every missed
//! committed delta in strict cursor order with zero gaps or duplicates, and
//! resumes live ring polling.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zr_base::NamespaceId;
pub use zr_engine::{
    BoundedObserverTap, CatchUpBatch, CatchUpError, CommittedDelta, NoopDecryptor, ObserverCatchUp,
    ObserverEvent, ObserverReceiver, ObserverSender, ObserverTapStats, PayloadDecryptor,
    StateCatchUpReader, WalObserver, catch_up_all, observer_channel,
};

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
pub enum ObserverStepOutcome {
    /// No live events queued and no catch-up range in progress.
    Idle,
    /// Delivered one live [`CommittedDelta`] at `cursor`.
    Delivered(u64),
    /// Observed [`ObserverEvent::ObserverLagged`] and entered catch-up mode.
    LagEntered {
        /// First missed cursor reported by the tap.
        missed_from_cursor: u64,
        /// Latest committed cursor covered by this catch-up range.
        target_cursor: u64,
    },
    /// Delivered one resumable catch-up page.
    CaughtUpBatch {
        /// Number of previously undelivered deltas forwarded downstream.
        delivered: usize,
        /// Next cursor to read on the following step.
        next_cursor: u64,
        /// `true` when additional catch-up pages remain before live polling.
        remaining: bool,
    },
}

/// Summary counters returned by [`ObserverCatchUpDriver::drain_until_idle`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ObserverDrainStats {
    /// Live deltas delivered directly from the bounded ring.
    pub live_deltas: u64,
    /// Missed deltas recovered and delivered through [`ObserverCatchUp`].
    pub catch_up_deltas: u64,
    /// Number of [`ObserverEvent::ObserverLagged`] transitions handled.
    pub lag_events: u64,
    /// Highest committed cursor delivered downstream after draining.
    pub delivered_through: u64,
}

/// Deterministic, non-blocking poll-and-catch-up driver pairing a
/// [`BoundedObserverTap`] with an [`ObserverCatchUp`] reader.
///
/// Works identically inside single-threaded deterministic simulations and
/// inside [`ObserverWorker`] background threads.
pub struct ObserverCatchUpDriver {
    tap: Arc<BoundedObserverTap>,
    catch_up: Box<dyn ObserverCatchUp + Send>,
    downstream: Arc<dyn WalObserver>,
    cfg: ObserverConfig,
    delivered_through: u64,
    catching_up: Option<(u64, u64)>,
}

impl ObserverCatchUpDriver {
    /// Constructs a driver reading live events from `tap`, catching up missed
    /// cursor ranges via `catch_up`, and forwarding every event to
    /// `downstream`.
    pub fn new(
        tap: Arc<BoundedObserverTap>,
        catch_up: Box<dyn ObserverCatchUp + Send>,
        downstream: Arc<dyn WalObserver>,
        cfg: ObserverConfig,
    ) -> ObserverCatchUpDriver {
        ObserverCatchUpDriver {
            tap,
            catch_up,
            downstream,
            cfg,
            delivered_through: 0,
            catching_up: None,
        }
    }

    /// Returns the highest committed cursor delivered to `downstream` so far.
    pub const fn delivered_through(&self) -> u64 {
        self.delivered_through
    }

    /// Returns `true` while actively paging through a lagged cursor range.
    pub const fn is_catching_up(&self) -> bool {
        self.catching_up.is_some()
    }

    /// Returns the underlying hot-path [`BoundedObserverTap`].
    pub fn tap(&self) -> &Arc<BoundedObserverTap> {
        &self.tap
    }

    /// Returns a snapshot of ring statistics from the underlying tap.
    pub fn tap_stats(&self) -> ObserverTapStats {
        self.tap.stats()
    }

    /// Advances the driver by one bounded unit of work: either one catch-up
    /// page (when recovering from lag) or one live event from the bounded tap.
    pub fn step(&mut self) -> Result<ObserverStepOutcome, CatchUpError> {
        if let Some((next_cursor, target_cursor)) = self.catching_up {
            let batch_size = self.cfg.catch_up_batch_size.max(1);
            let batch = self
                .catch_up
                .read_batch(next_cursor, Some(target_cursor), batch_size)?;
            let mut delivered = 0usize;
            for delta in batch.deltas {
                if delta.cursor > self.delivered_through {
                    let cursor = delta.cursor;
                    self.downstream.on_event(ObserverEvent::Delta(delta));
                    self.delivered_through = cursor;
                    delivered += 1;
                }
            }
            let next = batch.next_cursor;
            let done = next > target_cursor || (batch.caught_up && delivered == 0);
            if done {
                self.catching_up = None;
            } else {
                self.catching_up = Some((next, target_cursor));
            }
            return Ok(ObserverStepOutcome::CaughtUpBatch {
                delivered,
                next_cursor: next,
                remaining: self.catching_up.is_some(),
            });
        }

        loop {
            match self.tap.poll() {
                None => return Ok(ObserverStepOutcome::Idle),
                Some(ObserverEvent::Delta(delta)) => {
                    if delta.cursor <= self.delivered_through {
                        continue;
                    }
                    let cursor = delta.cursor;
                    self.downstream.on_event(ObserverEvent::Delta(delta));
                    self.delivered_through = cursor;
                    return Ok(ObserverStepOutcome::Delivered(cursor));
                }
                Some(ObserverEvent::ObserverLagged {
                    missed_from_cursor,
                    current_cursor,
                }) => {
                    self.downstream.on_event(ObserverEvent::ObserverLagged {
                        missed_from_cursor,
                        current_cursor,
                    });
                    let start = missed_from_cursor.max(self.delivered_through.saturating_add(1));
                    let target = current_cursor.max(self.catch_up.committed_cursor());
                    if start <= target {
                        self.catching_up = Some((start, target));
                    }
                    return Ok(ObserverStepOutcome::LagEntered {
                        missed_from_cursor,
                        target_cursor: target,
                    });
                }
            }
        }
    }

    /// Drives [`Self::step`] until [`ObserverStepOutcome::Idle`] or until
    /// `max_steps` iterations have run.
    pub fn drain_until_idle(
        &mut self,
        max_steps: usize,
    ) -> Result<ObserverDrainStats, CatchUpError> {
        let mut stats = ObserverDrainStats {
            delivered_through: self.delivered_through,
            ..ObserverDrainStats::default()
        };
        for _ in 0..max_steps {
            match self.step()? {
                ObserverStepOutcome::Idle => break,
                ObserverStepOutcome::Delivered(_) => {
                    stats.live_deltas = stats.live_deltas.saturating_add(1);
                }
                ObserverStepOutcome::LagEntered { .. } => {
                    stats.lag_events = stats.lag_events.saturating_add(1);
                }
                ObserverStepOutcome::CaughtUpBatch { delivered, .. } => {
                    stats.catch_up_deltas = stats.catch_up_deltas.saturating_add(delivered as u64);
                }
            }
            stats.delivered_through = self.delivered_through;
        }
        stats.delivered_through = self.delivered_through;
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
        cursors: Mutex<Vec<u64>>,
        lags: Mutex<Vec<(u64, u64)>>,
    }

    impl WalObserver for Collector {
        fn on_event(&self, event: ObserverEvent) {
            match event {
                ObserverEvent::Delta(d) => {
                    self.cursors
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(d.cursor);
                }
                ObserverEvent::ObserverLagged {
                    missed_from_cursor,
                    current_cursor,
                } => {
                    self.lags
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((missed_from_cursor, current_cursor));
                }
            }
        }
    }

    #[test]
    fn driver_recovers_from_bounded_ring_overflow_with_zero_missed_cursors() {
        let tap = Arc::new(BoundedObserverTap::new(4));
        let mut backing = Vec::new();
        for c in 1..=20u64 {
            let delta = CommittedDelta {
                cursor: c,
                namespace_id: NamespaceId::new(3),
                hlc_ts: HlcTimestamp::new(100 + c, 0, 1),
                key: Bytes::from(format!("k{c}")),
                facts: vec![Bytes::from(format!("v{c}"))],
                payload: Bytes::from(format!("p{c}")),
                schema_ver: ENVELOPE_SCHEMA_VER,
                envelope: None,
            };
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
        let seen = collector
            .cursors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(seen, (1..=20u64).collect::<Vec<_>>());
        let lags = collector
            .lags
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        assert_eq!(lags, vec![(5, 20)]);
    }
}
