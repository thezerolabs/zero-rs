//! The scrub of a partition's log, or of the blob store, paced to its share
//! of the rate, and what it has done and found, for other threads to read.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use zr_core::{Scrub, ScrubDamage, ScrubStep};

use crate::RuntimeConfig;
use crate::events::{EventKind, EventLevel, EventSink, OperationalEvent};

/// How much damage a scrub keeps for health to show: the latest found.
const RECENT_DAMAGE: usize = 16;

/// The least time from the start of one pass to the start of the next,
/// whatever the interval: a scrub with nothing to read does not spin.
const MIN_INTERVAL: Duration = Duration::from_millis(1);

type ScrubEventSink = (Option<u64>, Option<u32>, &'static str, Arc<dyn EventSink>);

/// What a scrub has done and found. Its thread writes it; health and the
/// partition's counters read it.
#[derive(Default)]
pub(crate) struct ScrubCounts {
    /// Passes made.
    pub(crate) passes: AtomicU64,
    /// Bytes read back and checked.
    pub(crate) bytes: AtomicU64,
    /// Damage found, each counted once.
    pub(crate) damage: AtomicU64,
    /// The latest damage found, oldest first, up to [`RECENT_DAMAGE`].
    found: Mutex<VecDeque<ScrubDamage>>,
    /// Optional structured event sink metadata (`(node_id, partition, store, sink)`).
    event_sink: OnceLock<ScrubEventSink>,
}

impl std::fmt::Debug for ScrubCounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScrubCounts")
            .field("passes", &self.passes)
            .field("bytes", &self.bytes)
            .field("damage", &self.damage)
            .field("found", &self.found)
            .field("event_sink", &self.event_sink.get().is_some())
            .finish()
    }
}

impl ScrubCounts {
    /// Binds an operational event sink so detected damage emits
    /// [`EventKind::StorageDamageDetected`].
    pub(crate) fn set_event_sink(
        &self,
        node_id: Option<u64>,
        partition: Option<u32>,
        store: &'static str,
        sink: Arc<dyn EventSink>,
    ) {
        let _ = self.event_sink.set((node_id, partition, store, sink));
    }

    /// The latest damage found, oldest first.
    pub(crate) fn recent(&self) -> Vec<ScrubDamage> {
        self.lock().iter().cloned().collect()
    }

    /// Counts what a step did. Only a step that found damage takes the
    /// lock.
    fn record(&self, step: ScrubStep) {
        if step.checked > 0 {
            self.bytes.fetch_add(step.checked, Ordering::Relaxed);
        }
        if step.passed {
            self.passes.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(damage) = step.damage {
            self.count_damage(damage);
        }
    }

    /// Counts damage found once: by a step, or by the start, in the log's
    /// open.
    pub(crate) fn count_damage(&self, damage: ScrubDamage) {
        let event_reason = self
            .event_sink
            .get()
            .map(|_| (damage.offset, damage.why.clone()));
        let mut found = self.lock();
        if found.len() == RECENT_DAMAGE {
            found.pop_front();
        }
        found.push_back(damage);
        drop(found);
        self.damage.fetch_add(1, Ordering::Relaxed);
        if let (Some((node_id, partition, store, sink)), Some((offset, reason))) =
            (self.event_sink.get(), event_reason.as_ref())
        {
            sink.emit(&OperationalEvent::now(
                EventLevel::Error,
                *node_id,
                *partition,
                EventKind::StorageDamageDetected {
                    store,
                    offset: *offset,
                    reason,
                },
            ));
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<ScrubDamage>> {
        self.found
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// A scrub, and when its next step is due: each step is paid for at the
/// scrub's rate after it is taken, and a pass begins no sooner than an
/// interval after the one before began.
pub(crate) struct Paced {
    scrub: Box<dyn Scrub>,
    /// Bytes a second.
    rate: u64,
    /// The bytes of a step.
    step: u64,
    interval: Duration,
    /// When the next step may be taken.
    due: Instant,
    /// When the pass under way began, if one is.
    began: Option<Instant>,
}

impl Paced {
    /// `scrub` paced to one of `shares` even shares of the configured rate.
    /// `None` when the scrub is off.
    pub(crate) fn new(
        scrub: Box<dyn Scrub>,
        cfg: &RuntimeConfig,
        shares: u64,
        now: Instant,
    ) -> Option<Paced> {
        // A rate too low to give each a byte a second still gives each one:
        // only 0 turns the scrub off.
        let rate = (cfg.scrub_rate / shares.max(1)).max(1);
        (cfg.scrub_rate > 0).then(|| Paced {
            scrub,
            rate,
            step: cfg.scrub_step.max(1),
            interval: cfg.scrub_interval.max(MIN_INTERVAL),
            due: now,
            began: None,
        })
    }

    /// When the next step is due.
    pub(crate) fn due(&self) -> Instant {
        self.due
    }

    /// Takes a step if one is due at `now`, and counts it in `counts`.
    pub(crate) fn run(&mut self, now: Instant, counts: &ScrubCounts) {
        if now < self.due {
            return;
        }
        let began = *self.began.get_or_insert(now);
        let step = self.scrub.step(self.step);
        let nanos = u128::from(step.checked) * 1_000_000_000 / u128::from(self.rate);
        let paid = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        self.due = now.checked_add(paid).unwrap_or(now);
        if step.passed {
            self.began = None;
            self.due = self
                .due
                .max(began.checked_add(self.interval).unwrap_or(self.due));
        }
        counts.record(step);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scrub of a store of `len` bytes that reads what a step allows, and
    /// finds damage in each step if `damaging`.
    struct Fixed {
        len: u64,
        at: u64,
        damaging: bool,
    }

    impl Scrub for Fixed {
        fn step(&mut self, max_bytes: u64) -> ScrubStep {
            let checked = max_bytes.min(self.len - self.at);
            self.at += checked;
            let passed = self.at == self.len;
            if passed {
                self.at = 0;
            }
            ScrubStep {
                checked,
                passed,
                damage: self.damaging.then(|| ScrubDamage {
                    unit: format!("unit-{}", self.at),
                    offset: self.at,
                    why: "damaged".to_string(),
                    expected: String::new(),
                    found: String::new(),
                }),
                ..ScrubStep::default()
            }
        }
    }

    fn config(rate: u64, step: u64, interval: Duration) -> RuntimeConfig {
        RuntimeConfig {
            scrub_rate: rate,
            scrub_step: step,
            scrub_interval: interval,
            ..RuntimeConfig::default()
        }
    }

    fn fixed(len: u64) -> Box<dyn Scrub> {
        Box::new(Fixed {
            len,
            at: 0,
            damaging: false,
        })
    }

    const MIB: u64 = 1 << 20;

    #[test]
    fn each_step_is_paid_for_at_its_share_of_the_rate_before_the_next_is_due() {
        let cfg = config(4 * MIB, MIB, Duration::from_secs(60));
        let start = Instant::now();
        let counts = ScrubCounts::default();
        // One of two shares: 2 MiB a second.
        let mut paced = Paced::new(fixed(8 * MIB), &cfg, 2, start).unwrap();
        assert_eq!(paced.due(), start);
        paced.run(start, &counts);
        assert_eq!(counts.bytes.load(Ordering::Relaxed), MIB);
        assert_eq!(paced.due(), start + Duration::from_millis(500));
        // Not yet due: nothing is read.
        paced.run(start + Duration::from_millis(499), &counts);
        assert_eq!(counts.bytes.load(Ordering::Relaxed), MIB);
        // A step taken late is paid for from when it is taken.
        let late = start + Duration::from_secs(2);
        paced.run(late, &counts);
        assert_eq!(counts.bytes.load(Ordering::Relaxed), 2 * MIB);
        assert_eq!(paced.due(), late + Duration::from_millis(500));
    }

    #[test]
    fn a_pass_begins_no_sooner_than_an_interval_after_the_one_before_began() {
        let cfg = config(1 << 40, MIB, Duration::from_secs(60));
        let start = Instant::now();
        let counts = ScrubCounts::default();
        let mut paced = Paced::new(fixed(2 * MIB), &cfg, 1, start).unwrap();
        paced.run(start, &counts);
        let end = start + Duration::from_secs(1);
        paced.run(end, &counts);
        assert_eq!(counts.passes.load(Ordering::Relaxed), 1);
        assert_eq!(paced.due(), start + Duration::from_secs(60));
        paced.run(start + Duration::from_secs(59), &counts);
        assert_eq!(counts.bytes.load(Ordering::Relaxed), 2 * MIB);
        // A pass that takes longer than the interval is followed at once.
        let slow = config(MIB, MIB, Duration::from_secs(1));
        let mut paced = Paced::new(fixed(4 * MIB), &slow, 1, start).unwrap();
        let mut now = start;
        while counts.passes.load(Ordering::Relaxed) < 2 {
            paced.run(now, &counts);
            now = paced.due();
        }
        assert_eq!(now, start + Duration::from_secs(4));
    }

    #[test]
    fn only_a_rate_of_nought_turns_the_scrub_off() {
        let start = Instant::now();
        let off = config(0, MIB, Duration::from_secs(1));
        assert!(Paced::new(fixed(MIB), &off, 1, start).is_none());
        // Less than a byte a second for each of four shares still scrubs.
        let low = config(3, MIB, Duration::from_secs(1));
        assert!(Paced::new(fixed(MIB), &low, 4, start).is_some());
    }

    #[test]
    fn damage_is_counted_each_time_and_the_latest_sixteen_are_kept() {
        let cfg = config(1 << 40, 1, Duration::from_secs(1));
        let start = Instant::now();
        let counts = ScrubCounts::default();
        let scrub = Box::new(Fixed {
            len: 1000,
            at: 0,
            damaging: true,
        });
        let mut paced = Paced::new(scrub, &cfg, 1, start).unwrap();
        for _ in 0..20 {
            paced.run(paced.due(), &counts);
        }
        assert_eq!(counts.damage.load(Ordering::Relaxed), 20);
        let recent = counts.recent();
        assert_eq!(recent.len(), RECENT_DAMAGE);
        assert_eq!(recent[0].offset, 5);
        assert_eq!(recent[RECENT_DAMAGE - 1].offset, 20);
    }
}
