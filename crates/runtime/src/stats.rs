//! A partition's counters, published for other threads to read without
//! asking the partition (DX0801).
//!
//! At the end of each turn that changed them, a partition stores its
//! engine's counters in a block of atomics of its own. A reader loads them
//! from there, so it is answered at once however full the partition's queue
//! is, and whether or not the partition is still running.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use zr_core::Lsn;
use zr_engine::EngineStats;

/// One partition's counters, read without asking the partition.
///
/// The engine's counters are those the partition published at the end of a
/// turn. Each field is exact as of some turn, but the fields are not read
/// together atomically: a snapshot taken while the partition publishes may
/// have some fields from one turn and the rest from the next. A partition
/// publishes before it hands out the answers of a turn, so whoever has had
/// an answer from the engine reads counters that count its request. What
/// handing out changes is published just after: `waiting` falls as the
/// answers go out, so it may lag the last of them by a moment.
///
/// The queue's figures are read when the snapshot is taken.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartitionStats {
    /// The engine's counters and gauges.
    pub engine: EngineStats,
    /// Requests waiting in the partition's queue for its engine to take
    /// them, now.
    pub queued: usize,
    /// The most requests the queue holds.
    pub queue_capacity: usize,
    /// Requests refused as overloaded because the queue was full, since the
    /// runtime started. The engine never saw them, so its own `refused`
    /// does not count them. The drop of a subscription is not counted
    /// either: nobody waits for an answer to it.
    pub queue_refused: u64,
}

/// The engine's counters as a partition last published them. Only the
/// partition's own thread stores into it.
#[derive(Debug, Default)]
pub(crate) struct AtomicEngineStats {
    commands: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    duplicates: AtomicU64,
    queries: AtomicU64,
    signals: AtomicU64,
    refused: AtomicU64,
    records: AtomicU64,
    batches: AtomicU64,
    pushes: AtomicU64,
    lagged: AtomicU64,
    timers_fired: AtomicU64,
    timers_dropped: AtomicU64,
    gathers: AtomicU64,
    gather_timeouts: AtomicU64,
    waiting: AtomicUsize,
    subscriptions: AtomicUsize,
    remembered: AtomicUsize,
    timers: AtomicUsize,
    assigned: AtomicU64,
    durable: AtomicU64,
    stopped: AtomicBool,
}

impl AtomicEngineStats {
    /// Publishes `stats`.
    ///
    /// The stores are relaxed. A reader that has had an answer the
    /// partition handed out after this sees them, because handing an answer
    /// out releases everything the partition did before.
    pub(crate) fn store(&self, stats: &EngineStats) {
        // Every field is named, so that one added to `EngineStats` cannot
        // be left out here unseen.
        let EngineStats {
            commands,
            accepted,
            rejected,
            duplicates,
            queries,
            signals,
            refused,
            records,
            batches,
            pushes,
            lagged,
            timers_fired,
            timers_dropped,
            gathers,
            gather_timeouts,
            waiting,
            subscriptions,
            remembered,
            timers,
            assigned,
            durable,
            stopped,
        } = stats;
        let relaxed = Ordering::Relaxed;
        self.commands.store(*commands, relaxed);
        self.accepted.store(*accepted, relaxed);
        self.rejected.store(*rejected, relaxed);
        self.duplicates.store(*duplicates, relaxed);
        self.queries.store(*queries, relaxed);
        self.signals.store(*signals, relaxed);
        self.refused.store(*refused, relaxed);
        self.records.store(*records, relaxed);
        self.batches.store(*batches, relaxed);
        self.pushes.store(*pushes, relaxed);
        self.lagged.store(*lagged, relaxed);
        self.timers_fired.store(*timers_fired, relaxed);
        self.timers_dropped.store(*timers_dropped, relaxed);
        self.gathers.store(*gathers, relaxed);
        self.gather_timeouts.store(*gather_timeouts, relaxed);
        self.waiting.store(*waiting, relaxed);
        self.subscriptions.store(*subscriptions, relaxed);
        self.remembered.store(*remembered, relaxed);
        self.timers.store(*timers, relaxed);
        self.assigned.store(assigned.0, relaxed);
        self.durable.store(durable.0, relaxed);
        self.stopped.store(*stopped, relaxed);
    }

    /// Reads what was last published, one field at a time.
    pub(crate) fn load(&self) -> EngineStats {
        let relaxed = Ordering::Relaxed;
        EngineStats {
            commands: self.commands.load(relaxed),
            accepted: self.accepted.load(relaxed),
            rejected: self.rejected.load(relaxed),
            duplicates: self.duplicates.load(relaxed),
            queries: self.queries.load(relaxed),
            signals: self.signals.load(relaxed),
            refused: self.refused.load(relaxed),
            records: self.records.load(relaxed),
            batches: self.batches.load(relaxed),
            pushes: self.pushes.load(relaxed),
            lagged: self.lagged.load(relaxed),
            timers_fired: self.timers_fired.load(relaxed),
            timers_dropped: self.timers_dropped.load(relaxed),
            gathers: self.gathers.load(relaxed),
            gather_timeouts: self.gather_timeouts.load(relaxed),
            waiting: self.waiting.load(relaxed),
            subscriptions: self.subscriptions.load(relaxed),
            remembered: self.remembered.load(relaxed),
            timers: self.timers.load(relaxed),
            assigned: Lsn(self.assigned.load(relaxed)),
            durable: Lsn(self.durable.load(relaxed)),
            stopped: self.stopped.load(relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_comes_back_as_it_was_published() {
        let stats = EngineStats {
            commands: 1,
            accepted: 2,
            rejected: 3,
            duplicates: 4,
            queries: 5,
            signals: 6,
            refused: 7,
            records: 8,
            batches: 9,
            pushes: 10,
            lagged: 11,
            timers_fired: 12,
            timers_dropped: 13,
            gathers: 20,
            gather_timeouts: 21,
            waiting: 14,
            subscriptions: 15,
            remembered: 16,
            timers: 17,
            assigned: Lsn(18),
            durable: Lsn(19),
            stopped: true,
        };
        let block = AtomicEngineStats::default();
        assert_eq!(block.load(), EngineStats::default());
        block.store(&stats);
        assert_eq!(block.load(), stats);
        block.store(&EngineStats::default());
        assert_eq!(block.load(), EngineStats::default());
    }
}
