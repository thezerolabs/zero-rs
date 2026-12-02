//! A partition's counters, published for other threads to read without
//! asking the partition (D448).
//!
//! At the end of each turn that changed them, a partition stores its
//! engine's counters in a block of atomics of its own. A reader loads them
//! from there, so it is answered at once however full the partition's queue
//! is, and whether or not the partition is still running.
//!
//! A partition that is a replica of a group also counts the work of its
//! disk thread ([`GroupStats`]). Each of those counters is written by one
//! thread only, which adds to it with a load and a store, and is read from
//! where it is counted: nothing is locked and nothing is copied to publish
//! it (DX22002).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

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
    /// What the partition counted as a replica of a group, read when the
    /// snapshot is taken. `None` for a partition that is not a replica of a
    /// group.
    pub group: Option<Box<GroupStats>>,
}

/// How many buckets each power of two of a time is split into.
const SUB_BITS: u32 = 3;
const SUB: usize = 1 << SUB_BITS;
/// Times under `1 << LOW` nanoseconds share the first bucket.
const LOW: u32 = 8;
/// Times of `1 << HIGH` nanoseconds and over share the last.
const HIGH: u32 = 36;
const TIME_BUCKETS: usize = (HIGH - LOW) as usize * SUB + 2;

/// The bucket a time of `nanos` falls in.
fn bucket(nanos: u64) -> usize {
    if nanos < 1 << LOW {
        return 0;
    }
    let e = 63 - nanos.leading_zeros();
    if e >= HIGH {
        return TIME_BUCKETS - 1;
    }
    let sub = (nanos >> (e - SUB_BITS)) as usize & (SUB - 1);
    1 + (e - LOW) as usize * SUB + sub
}

/// The longest time that falls in bucket `i`; for the last bucket, the
/// shortest.
fn upper(i: usize) -> u64 {
    if i == 0 {
        return (1 << LOW) - 1;
    }
    if i >= TIME_BUCKETS - 1 {
        return 1 << HIGH;
    }
    let e = LOW + ((i - 1) / SUB) as u32;
    let sub = ((i - 1) % SUB) as u64;
    let low = (1u64 << e) | (sub << (e - SUB_BITS));
    low + (1u64 << (e - SUB_BITS)) - 1
}

/// How long something took, each time it was done: how often, how long in
/// all, and how many times fell in each of a fixed set of ranges.
///
/// The mean is exact. A quantile is the upper end of the range it falls in,
/// so it is at most an eighth over the time itself; a time under 256 ns is
/// given as 255 ns, and one of 2^36 ns (about 69 s) or more as 2^36 ns.
#[derive(Clone, PartialEq, Eq)]
pub struct Times {
    count: u64,
    nanos: u64,
    buckets: [u64; TIME_BUCKETS],
}

impl Default for Times {
    fn default() -> Times {
        Times {
            count: 0,
            nanos: 0,
            buckets: [0; TIME_BUCKETS],
        }
    }
}

impl fmt::Debug for Times {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Times")
            .field("count", &self.count)
            .field("nanos", &self.nanos)
            .field("p50", &self.quantile(0.5))
            .field("p99", &self.quantile(0.99))
            .finish()
    }
}

impl Times {
    /// Adds one time, in nanoseconds.
    pub fn record(&mut self, nanos: u64) {
        self.count += 1;
        self.nanos = self.nanos.saturating_add(nanos);
        self.buckets[bucket(nanos)] += 1;
    }

    /// How many times were taken.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The sum of the times, in nanoseconds.
    pub fn nanos(&self) -> u64 {
        self.nanos
    }

    /// The mean time in nanoseconds, or 0 when there is none.
    pub fn mean(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.nanos as f64 / self.count as f64
        }
    }

    /// The time, in nanoseconds, at or under which the fraction `q` (0 to
    /// 1) of the times fall, to the width of a range. 0 when there is none.
    pub fn quantile(&self, q: f64) -> u64 {
        // Counted from the buckets, which a snapshot reads one at a time: a
        // count read a moment apart may differ from their sum.
        let total: u64 = self.buckets.iter().sum();
        if total == 0 {
            return 0;
        }
        let rank = ((q.clamp(0.0, 1.0) * total as f64).ceil() as u64).clamp(1, total);
        let mut seen = 0;
        for (i, n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= rank {
                return upper(i);
            }
        }
        upper(TIME_BUCKETS - 1)
    }

    /// Adds every time of `other`.
    pub fn add(&mut self, other: &Times) {
        self.count += other.count;
        self.nanos = self.nanos.saturating_add(other.nanos);
        for (mine, theirs) in self.buckets.iter_mut().zip(other.buckets.iter()) {
            *mine += theirs;
        }
    }

    /// The times taken since `earlier`, an earlier reading of the same
    /// counter.
    pub fn since(&self, earlier: &Times) -> Times {
        let mut left = self.clone();
        left.count = left.count.saturating_sub(earlier.count);
        left.nanos = left.nanos.saturating_sub(earlier.nanos);
        for (mine, theirs) in left.buckets.iter_mut().zip(earlier.buckets.iter()) {
            *mine = mine.saturating_sub(*theirs);
        }
        left
    }
}

/// Adds to a counter that only the calling thread writes. A load and a
/// store are enough for it, where a counter that several threads write
/// needs an addition no other can come between.
pub(crate) fn bump(counter: &AtomicU64, by: u64) {
    counter.store(
        counter.load(Ordering::Relaxed).wrapping_add(by),
        Ordering::Relaxed,
    );
}

/// [`Times`] as one thread takes them and any thread reads them.
pub(crate) struct AtomicTimes {
    count: AtomicU64,
    nanos: AtomicU64,
    buckets: [AtomicU64; TIME_BUCKETS],
}

impl Default for AtomicTimes {
    fn default() -> AtomicTimes {
        AtomicTimes {
            count: AtomicU64::new(0),
            nanos: AtomicU64::new(0),
            buckets: [const { AtomicU64::new(0) }; TIME_BUCKETS],
        }
    }
}

impl AtomicTimes {
    /// Adds one time. Only for the thread that owns the counter.
    pub(crate) fn record(&self, nanos: u64) {
        let relaxed = Ordering::Relaxed;
        bump(&self.count, 1);
        self.nanos
            .store(self.nanos.load(relaxed).saturating_add(nanos), relaxed);
        bump(&self.buckets[bucket(nanos)], 1);
    }

    pub(crate) fn load(&self) -> Times {
        let relaxed = Ordering::Relaxed;
        Times {
            count: self.count.load(relaxed),
            nanos: self.nanos.load(relaxed),
            buckets: std::array::from_fn(|i| self.buckets[i].load(relaxed)),
        }
    }
}

/// A call that the store of a replica makes of its directories and files,
/// and that is counted and timed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskCall {
    /// The creation of a file.
    Create,
    /// A write to a file, which a sync after it makes durable.
    Write,
    /// A sync of a file.
    FileSync,
    /// A sync of a directory.
    DirSync,
    /// A write that syncs its file itself, timed from when it was begun
    /// until it was found done.
    WriteSync,
    /// The creation of a file ahead of its use, durable in name and
    /// content, timed from when it was begun until it was found done: not
    /// how long the work took if nobody looked for a while.
    Prepare,
}

/// How many kinds of [`DiskCall`] there are.
const CALLS: usize = 6;

impl DiskCall {
    const ALL: [DiskCall; CALLS] = [
        DiskCall::Create,
        DiskCall::Write,
        DiskCall::FileSync,
        DiskCall::DirSync,
        DiskCall::WriteSync,
        DiskCall::Prepare,
    ];

    /// What the call is, in words.
    pub fn name(self) -> &'static str {
        match self {
            DiskCall::Create => "creation",
            DiskCall::Write => "write",
            DiskCall::FileSync => "file sync",
            DiskCall::DirSync => "directory sync",
            DiskCall::WriteSync => "write-and-sync",
            DiskCall::Prepare => "creation ahead",
        }
    }
}

/// How many calls of each kind a store made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskCalls {
    /// Files created.
    pub creates: u64,
    /// Writes to files, not durable until a sync.
    pub writes: u64,
    /// Syncs of files.
    pub file_syncs: u64,
    /// Syncs of directories.
    pub dir_syncs: u64,
    /// Writes that sync their file themselves.
    pub write_syncs: u64,
    /// Files created ahead of their use.
    pub prepares: u64,
    /// Durable writes: syncs of a file that had been written to since its
    /// last sync, and writes that sync their file themselves, each counted
    /// once it succeeded. A sync of a file with nothing new in it is not
    /// one.
    pub durable_writes: u64,
}

impl DiskCalls {
    /// How many of the calls wait for the device: the syncs of files and of
    /// directories, and the writes that sync themselves.
    pub fn waits(&self) -> u64 {
        self.file_syncs + self.dir_syncs + self.write_syncs
    }

    fn add(&mut self, other: &DiskCalls) {
        self.creates += other.creates;
        self.writes += other.writes;
        self.file_syncs += other.file_syncs;
        self.dir_syncs += other.dir_syncs;
        self.write_syncs += other.write_syncs;
        self.prepares += other.prepares;
        self.durable_writes += other.durable_writes;
    }

    fn since(&self, earlier: &DiskCalls) -> DiskCalls {
        DiskCalls {
            creates: self.creates.saturating_sub(earlier.creates),
            writes: self.writes.saturating_sub(earlier.writes),
            file_syncs: self.file_syncs.saturating_sub(earlier.file_syncs),
            dir_syncs: self.dir_syncs.saturating_sub(earlier.dir_syncs),
            write_syncs: self.write_syncs.saturating_sub(earlier.write_syncs),
            prepares: self.prepares.saturating_sub(earlier.prepares),
            durable_writes: self.durable_writes.saturating_sub(earlier.durable_writes),
        }
    }
}

#[derive(Default)]
struct AtomicDiskCalls {
    calls: [AtomicU64; CALLS],
    durable: AtomicU64,
}

impl AtomicDiskCalls {
    fn load(&self) -> DiskCalls {
        let of = |call: DiskCall| self.calls[call as usize].load(Ordering::Relaxed);
        DiskCalls {
            creates: of(DiskCall::Create),
            writes: of(DiskCall::Write),
            file_syncs: of(DiskCall::FileSync),
            dir_syncs: of(DiskCall::DirSync),
            write_syncs: of(DiskCall::WriteSync),
            prepares: of(DiskCall::Prepare),
            durable_writes: self.durable.load(Ordering::Relaxed),
        }
    }
}

/// How many steps of an append are timed each on its own.
const DISK_STEPS: usize = 8;

/// One step of an append: one of the calls it makes, and how long that
/// call took in each append.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiskStep {
    /// The call, or `None` for a place that no step has taken.
    pub call: Option<DiskCall>,
    /// Which of the append's calls of that kind it is, counted from 1.
    pub nth: u32,
    /// How long the call took.
    pub times: Times,
}

/// The work of a replica's disk thread, counted at the calls its store
/// makes of its directories and files (DX22001).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiskStats {
    /// Appends of a batch that the disk thread ran.
    pub appends: u64,
    /// The calls those appends made.
    pub append_calls: DiskCalls,
    /// How long an append took, from when the disk thread started it until
    /// its report was ready.
    pub append: Times,
    /// The steps of an append, in the order in which an append first made
    /// them: its first creation, its first and second write, and so on.
    pub steps: [DiskStep; DISK_STEPS],
    /// Calls of appends timed with no step: there were more kinds of step
    /// than places for them.
    pub unplaced: u64,
    /// Other operations the disk thread ran: writes of the superblock,
    /// reads, releases, truncations, replacements and chunks of snapshots.
    pub others: u64,
    /// The calls those made, and the calls the store made as it opened.
    pub other_calls: DiskCalls,
    /// How long each of the other operations took.
    pub other: Times,
}

impl DiskStats {
    fn add(&mut self, other: &DiskStats) {
        self.appends += other.appends;
        self.append_calls.add(&other.append_calls);
        self.append.add(&other.append);
        self.unplaced += other.unplaced;
        for step in other.steps.iter().filter(|step| step.call.is_some()) {
            let place = self.steps.iter_mut().find(|mine| {
                mine.call.is_none() || (mine.call == step.call && mine.nth == step.nth)
            });
            match place {
                Some(mine) => {
                    mine.call = step.call;
                    mine.nth = step.nth;
                    mine.times.add(&step.times);
                }
                None => self.unplaced += step.times.count(),
            }
        }
        self.others += other.others;
        self.other_calls.add(&other.other_calls);
        self.other.add(&other.other);
    }

    fn since(&self, earlier: &DiskStats) -> DiskStats {
        // A step keeps the place it took, so the same place of an earlier
        // reading holds the same step, or none yet.
        let mut steps = self.steps.clone();
        for (mine, theirs) in steps.iter_mut().zip(earlier.steps.iter()) {
            mine.times = mine.times.since(&theirs.times);
        }
        DiskStats {
            appends: self.appends.saturating_sub(earlier.appends),
            append_calls: self.append_calls.since(&earlier.append_calls),
            append: self.append.since(&earlier.append),
            steps,
            unplaced: self.unplaced.saturating_sub(earlier.unplaced),
            others: self.others.saturating_sub(earlier.others),
            other_calls: self.other_calls.since(&earlier.other_calls),
            other: self.other.since(&earlier.other),
        }
    }
}

/// [`DiskStats`] as they are counted. Only the thread that runs the store
/// writes them: the one that opens it as the runtime starts, and from then
/// on the partition's disk thread.
#[derive(Default)]
pub(crate) struct AtomicDiskStats {
    /// Whether the operation under way is an append.
    appending: AtomicBool,
    /// How many calls of each kind the operation under way has made.
    made: [AtomicU32; CALLS],
    appends: AtomicU64,
    append_calls: AtomicDiskCalls,
    append: AtomicTimes,
    /// Which step has each place of `steps`: 0 for none, or the kind of
    /// call plus one in the low byte and its number among the append's
    /// calls of that kind above it.
    keys: [AtomicU32; DISK_STEPS],
    steps: [AtomicTimes; DISK_STEPS],
    unplaced: AtomicU64,
    others: AtomicU64,
    other_calls: AtomicDiskCalls,
    other: AtomicTimes,
}

impl AtomicDiskStats {
    /// The disk thread is about to run an operation.
    pub(crate) fn begin(&self, appending: bool) {
        self.appending.store(appending, Ordering::Relaxed);
        for made in &self.made {
            made.store(0, Ordering::Relaxed);
        }
    }

    /// The store made `call`, which took `nanos`.
    pub(crate) fn call(&self, call: DiskCall, nanos: u64) {
        let relaxed = Ordering::Relaxed;
        let made = &self.made[call as usize];
        let nth = made.load(relaxed).saturating_add(1);
        made.store(nth, relaxed);
        if !self.appending.load(relaxed) {
            bump(&self.other_calls.calls[call as usize], 1);
            return;
        }
        bump(&self.append_calls.calls[call as usize], 1);
        let key = (nth.min(0x00ff_ffff) << 8) | (call as u32 + 1);
        for (place, times) in self.keys.iter().zip(&self.steps) {
            let taken = place.load(relaxed);
            if taken == 0 {
                place.store(key, relaxed);
            }
            if taken == 0 || taken == key {
                times.record(nanos);
                return;
            }
        }
        bump(&self.unplaced, 1);
    }

    /// A call of the store made a write durable.
    pub(crate) fn durable(&self) {
        if self.appending.load(Ordering::Relaxed) {
            bump(&self.append_calls.durable, 1);
        } else {
            bump(&self.other_calls.durable, 1);
        }
    }

    /// The operation under way is done, `nanos` after it was started.
    pub(crate) fn end(&self, nanos: u64) {
        if self.appending.swap(false, Ordering::Relaxed) {
            bump(&self.appends, 1);
            self.append.record(nanos);
        } else {
            bump(&self.others, 1);
            self.other.record(nanos);
        }
    }

    pub(crate) fn load(&self) -> DiskStats {
        let relaxed = Ordering::Relaxed;
        DiskStats {
            appends: self.appends.load(relaxed),
            append_calls: self.append_calls.load(),
            append: self.append.load(),
            steps: std::array::from_fn(|i| {
                let key = self.keys[i].load(relaxed);
                DiskStep {
                    call: (key & 0xff)
                        .checked_sub(1)
                        .and_then(|at| DiskCall::ALL.get(at as usize).copied()),
                    nth: key >> 8,
                    times: self.steps[i].load(),
                }
            }),
            unplaced: self.unplaced.load(relaxed),
            others: self.others.load(relaxed),
            other_calls: self.other_calls.load(),
            other: self.other.load(),
        }
    }
}

/// What a partition counted as a replica of a group.
///
/// Every figure is counted from the start of the runtime. They are read one
/// at a time while the threads that count them go on, so figures that
/// belong together may be a moment apart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupStats {
    /// The work of the replica's disk thread.
    pub disk: DiskStats,
}

impl GroupStats {
    /// Adds what another replica counted.
    pub fn add(&mut self, other: &GroupStats) {
        self.disk.add(&other.disk);
    }

    /// What was counted since `earlier`, an earlier reading of the same
    /// replica, or a sum of earlier readings of the same replicas.
    pub fn since(&self, earlier: &GroupStats) -> GroupStats {
        GroupStats {
            disk: self.disk.since(&earlier.disk),
        }
    }
}

/// [`GroupStats`] as they are counted.
pub(crate) struct AtomicGroupStats {
    /// Shared with the directories the store was given, which count into
    /// it.
    pub(crate) disk: Arc<AtomicDiskStats>,
}

impl AtomicGroupStats {
    pub(crate) fn new(disk: Arc<AtomicDiskStats>) -> AtomicGroupStats {
        AtomicGroupStats { disk }
    }

    pub(crate) fn load(&self) -> GroupStats {
        GroupStats {
            disk: self.disk.load(),
        }
    }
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

    #[test]
    fn the_ranges_of_times_leave_no_gap_and_none_is_wider_than_an_eighth_of_its_times() {
        for i in 0..TIME_BUCKETS - 1 {
            let top = upper(i);
            assert_eq!(bucket(top), i, "the longest time of range {i}");
            assert_eq!(bucket(top + 1), i + 1, "the time after range {i}");
        }
        assert_eq!(bucket(0), 0);
        assert_eq!(bucket(u64::MAX), TIME_BUCKETS - 1);
        for nanos in [256u64, 1_000, 123_456, 9_999_999, 1 << 35] {
            let top = upper(bucket(nanos));
            assert!(top >= nanos && top - nanos <= nanos / 8, "{nanos}: {top}");
        }
    }

    #[test]
    fn times_give_their_mean_exactly_and_a_quantile_as_the_top_of_its_range() {
        let mut times = Times::default();
        assert_eq!(times.count(), 0);
        assert_eq!(times.quantile(0.5), 0);
        assert!(times.mean() < f64::EPSILON);
        for micros in 1..=100u64 {
            times.record(micros * 1_000);
        }
        assert_eq!(times.count(), 100);
        assert_eq!(times.nanos(), 5_050_000);
        assert!((times.mean() - 50_500.0).abs() < f64::EPSILON);
        assert_eq!(times.quantile(0.0), upper(bucket(1_000)));
        assert_eq!(times.quantile(0.5), upper(bucket(50_000)));
        assert_eq!(times.quantile(0.99), upper(bucket(99_000)));
        assert_eq!(times.quantile(1.0), upper(bucket(100_000)));
    }

    #[test]
    fn times_add_up_and_an_earlier_reading_comes_off_them() {
        let (mut a, mut b) = (Times::default(), Times::default());
        a.record(300);
        a.record(5_000);
        b.record(5_000);
        b.record(70_000);
        let mut sum = a.clone();
        sum.add(&b);
        assert_eq!(sum.count(), 4);
        assert_eq!(sum.nanos(), 80_300);
        assert_eq!(sum.since(&a), b);
        assert_eq!(sum.since(&sum), Times::default());
    }

    #[test]
    fn times_one_thread_took_read_back_as_they_were_taken() {
        let block = AtomicTimes::default();
        let mut times = Times::default();
        assert_eq!(block.load(), times);
        for nanos in [0, 255, 256, 40_000, u64::MAX, 7] {
            block.record(nanos);
            times.record(nanos);
        }
        assert_eq!(block.load(), times);
    }

    /// The steps that took a place, as (call, which of its kind, how often,
    /// nanoseconds in all).
    fn steps(stats: &DiskStats) -> Vec<(DiskCall, u32, u64, u64)> {
        stats
            .steps
            .iter()
            .filter_map(|step| {
                let times = &step.times;
                Some((step.call?, step.nth, times.count(), times.nanos()))
            })
            .collect()
    }

    #[test]
    fn the_calls_of_an_append_are_told_from_the_others_and_take_their_places_in_order() {
        let tally = AtomicDiskStats::default();
        // As the store opens, no operation is under way.
        tally.call(DiskCall::DirSync, 10);
        for _ in 0..2 {
            tally.begin(true);
            tally.call(DiskCall::Create, 1_000);
            tally.call(DiskCall::Write, 2_000);
            tally.call(DiskCall::FileSync, 3_000);
            tally.durable();
            tally.call(DiskCall::Write, 4_000);
            tally.call(DiskCall::FileSync, 5_000);
            tally.durable();
            tally.call(DiskCall::DirSync, 6_000);
            tally.end(21_000);
        }
        tally.begin(false);
        tally.call(DiskCall::Write, 7_000);
        tally.call(DiskCall::FileSync, 8_000);
        tally.durable();
        tally.end(15_000);

        let stats = tally.load();
        assert_eq!(stats.appends, 2);
        let calls = DiskCalls {
            creates: 2,
            writes: 4,
            file_syncs: 4,
            dir_syncs: 2,
            write_syncs: 0,
            prepares: 0,
            durable_writes: 4,
        };
        assert_eq!(stats.append_calls, calls);
        assert_eq!(stats.append_calls.waits(), 6);
        assert_eq!((stats.append.count(), stats.append.nanos()), (2, 42_000));
        assert_eq!(
            steps(&stats),
            [
                (DiskCall::Create, 1, 2, 2_000),
                (DiskCall::Write, 1, 2, 4_000),
                (DiskCall::FileSync, 1, 2, 6_000),
                (DiskCall::Write, 2, 2, 8_000),
                (DiskCall::FileSync, 2, 2, 10_000),
                (DiskCall::DirSync, 1, 2, 12_000),
            ]
        );
        assert_eq!(stats.unplaced, 0);
        assert_eq!(stats.others, 1);
        let others = DiskCalls {
            writes: 1,
            file_syncs: 1,
            dir_syncs: 1,
            durable_writes: 1,
            ..DiskCalls::default()
        };
        assert_eq!(stats.other_calls, others);
        assert_eq!((stats.other.count(), stats.other.nanos()), (1, 15_000));
    }

    #[test]
    fn an_append_with_more_kinds_of_step_than_places_counts_the_rest_with_no_step() {
        let tally = AtomicDiskStats::default();
        tally.begin(true);
        for _ in 0..DISK_STEPS + 2 {
            tally.call(DiskCall::Write, 500);
        }
        tally.end(5_000);
        let stats = tally.load();
        assert_eq!(stats.append_calls.writes, DISK_STEPS as u64 + 2);
        assert_eq!(stats.unplaced, 2);
        assert_eq!(steps(&stats).len(), DISK_STEPS);
        assert_eq!(stats.steps[DISK_STEPS - 1].nth, DISK_STEPS as u32);
    }

    #[test]
    fn what_two_replicas_counted_adds_up_step_by_step_and_an_earlier_reading_comes_off() {
        let (a, b) = (AtomicDiskStats::default(), AtomicDiskStats::default());
        a.begin(true);
        a.call(DiskCall::Create, 100);
        a.call(DiskCall::Write, 200);
        a.end(300);
        // The other replica's store makes its calls in another order.
        b.begin(true);
        b.call(DiskCall::Write, 1_000);
        b.call(DiskCall::DirSync, 2_000);
        b.end(3_000);
        let before = GroupStats { disk: a.load() };
        let mut sum = before.clone();
        sum.add(&GroupStats { disk: b.load() });
        assert_eq!(sum.disk.appends, 2);
        assert_eq!(sum.disk.append.nanos(), 3_300);
        assert_eq!(
            steps(&sum.disk),
            [
                (DiskCall::Create, 1, 1, 100),
                (DiskCall::Write, 1, 2, 1_200),
                (DiskCall::DirSync, 1, 1, 2_000),
            ]
        );
        let since = sum.since(&before);
        assert_eq!(since.disk.appends, 1);
        assert_eq!(since.disk.append_calls, b.load().append_calls);
        assert_eq!(
            steps(&since.disk),
            [
                (DiskCall::Create, 1, 0, 0),
                (DiskCall::Write, 1, 1, 1_000),
                (DiskCall::DirSync, 1, 1, 2_000),
            ]
        );
    }
}
