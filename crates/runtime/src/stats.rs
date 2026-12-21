//! A partition's counters, published for other threads to read without
//! asking the partition (D448).
//!
//! At the end of each turn that changed them, a partition stores its
//! engine's counters in a block of atomics of its own. A reader loads them
//! from there, so it is answered at once however full the partition's queue
//! is, and whether or not the partition is still running.
//!
//! A partition that is a replica of a group also counts the work of its
//! disk thread, and what its threads hand each other ([`GroupStats`]).
//! Each of those counters but three is written by one thread only, which
//! adds to it with a load and a store, and is read from where it is
//! counted: nothing is locked and nothing is copied to publish it
//! (DX22002). The three that several threads may write at once are added
//! to as one step, off the paths that run for each command: two by a
//! thread that has just found another asleep and is about to wake it, one
//! by a reader of the log that lists its directory (DX22021).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use zr_base::{CachePadded, Latency};
use zr_core::{Lsn, PartitionId};
use zr_engine::EngineStats;
use zr_store::batches::BootStats;
use zr_store::segments::SegmentCounters;

/// What kind of follower a [`FollowerLag`] describes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FollowerKind {
    /// The standby copy that snapshots are taken from (`"snapshots"`).
    Snapshot,
    /// A projection feeding a view store.
    View,
    /// A sink delivering committed records downstream.
    Sink,
    /// The follower that pins blobs named by committed facts (`"blob pins"`).
    BlobPins,
}

impl FollowerKind {
    /// The short label used in health JSON and Prometheus metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            FollowerKind::Snapshot => "snapshot",
            FollowerKind::View => "view",
            FollowerKind::Sink => "sink",
            FollowerKind::BlobPins => "blob_pins",
        }
    }
}

/// How far behind the end of its partition's log one follower is, as of now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowerLag {
    /// The partition.
    pub partition: PartitionId,
    /// What kind of follower it is.
    pub kind: FollowerKind,
    /// The follower's name (`"snapshots"`, the view's name, the sink's name,
    /// or `"blob pins"`).
    pub follower: String,
    /// Durable records behind the end of the partition's log.
    pub records: u64,
    /// Bytes of log storage holding durable records not yet reached by this
    /// follower (whole file lengths for segment and batch-file logs, `0`
    /// when caught up), or `None` when the log reader cannot measure them.
    pub bytes: Option<u64>,
    /// Time elapsed since this follower last made progress (or since the
    /// runtime started, if it has not yet moved).
    pub since_progress: Duration,
    /// Whether this follower has made no progress for at least
    /// [`RuntimeConfig::follower_slow_after`](crate::RuntimeConfig::follower_slow_after)
    /// while durable records wait past its position.
    pub slow: bool,
    /// Whether this sink passed its
    /// [`RuntimeConfig::max_follower_lag_bytes`](crate::RuntimeConfig::max_follower_lag_bytes)
    /// cap and no longer holds the log back.
    pub cut: bool,
}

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
    /// The passes the scrub has made over the partition's log since the
    /// start, each of which read back every segment that was sealed when it
    /// began ([`RuntimeConfig::scrub_interval`](crate::RuntimeConfig::scrub_interval)).
    pub scrub_passes: u64,
    /// The bytes of the log the scrub has read back and checked.
    pub scrub_bytes: u64,
    /// The damage the scrub has found in the log: each a segment that failed
    /// a check, counted once. Runtime health lists the latest. It counts
    /// the damage the start found and went on from a snapshot past, too.
    pub scrub_damage: u64,
    /// The writes to the partition's log found stalled since the runtime
    /// started: outstanding for longer than
    /// [`stall_after`](crate::RuntimeConfig::stall_after). Each is counted
    /// once, however long it lasts. See [`Health::stalled`](crate::Health).
    pub stalls: u64,
    /// The submissions of the partition's log that the kernel refused whole
    /// and that were entered again, since the runtime started.
    pub resubmits: u64,
    /// The time the partition's thread paused before those, in all.
    pub resubmit_pause: Duration,
    /// Lag of each active follower on this partition, read when the
    /// snapshot is taken.
    pub followers: Vec<FollowerLag>,
    /// Command latency from arrival at the partition thread to answer release,
    /// in nanoseconds: sample count, p50, p99, p99.9 and maximum.
    pub latency: Latency,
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
    /// A listing of the names in a directory.
    List,
}

/// How many kinds of [`DiskCall`] there are.
const CALLS: usize = 7;

impl DiskCall {
    const ALL: [DiskCall; CALLS] = [
        DiskCall::Create,
        DiskCall::Write,
        DiskCall::FileSync,
        DiskCall::DirSync,
        DiskCall::WriteSync,
        DiskCall::Prepare,
        DiskCall::List,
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
            DiskCall::List => "directory listing",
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
    /// Listings of a directory (DX22021).
    pub lists: u64,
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
        self.lists += other.lists;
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
            lists: self.lists.saturating_sub(earlier.lists),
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
            lists: of(DiskCall::List),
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

/// Counters reported by the segment-backed replica log store.
///
/// All fields remain zero when a partition runs on the per-batch file store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SegmentDiskStats {
    /// Writes that carried frames.
    pub frame_writes: u64,
    /// Batches written inside those frame-carrying writes.
    pub frames: u64,
    /// Marks written at the head of a frame-carrying write.
    pub marks_at_head: u64,
    /// Marks written on their own without a frame.
    pub marks_alone: u64,
    /// Appends that found the next segment file not yet ready and waited.
    pub waited_for_segment: u64,
    /// Segment files prepared ahead for a following segment.
    pub prepared: u64,
    /// Durable writes waited for by appends, including segment-closing marks.
    pub append_syncs: u64,
    /// Recovery steps executed while opening the store.
    pub start_steps: u64,
    /// Batches currently held in the park outside segments.
    pub park_entries: u64,
    /// Total file bytes of batches currently held in the park.
    pub park_bytes: u64,
    /// Appends completed since the oldest parked batch entered the park, or `0`.
    pub park_oldest_age: u64,
    /// Zero bytes written through to pre-fill, refill, or recycle segments.
    pub write_through_bytes: u64,
    /// Whole segment files zero-filled and synced.
    pub segments_zeroed: u64,
    /// Next segments prepared by reusing an already-zeroed pooled segment file.
    pub segments_reused: u64,
    /// Segment file writes made durable across appends, marks, repairs, cuts, and startup.
    pub durable_writes: u64,
    /// Subset of `durable_writes` issued asynchronously with aligned direct writes.
    pub direct_writes: u64,
    /// File data-sync barriers completed on segment and pooled files.
    pub data_syncs: u64,
    /// Directory syncs completed on the replica log directory.
    pub dir_syncs: u64,
    /// Directory syncs waited for on the append path because the next segment was not ready.
    pub append_dir_syncs: u64,
    /// Batches written through the grouped append pipeline.
    pub grouped_batches: u64,
    /// Frame-carrying writes submitted and settled through the grouped append pipeline.
    pub groups_submitted: u64,
    /// Completion marks piggybacked onto a following grouped frame write.
    pub shared_marks: u64,
    /// Cumulative lifetime high-water mark of batches coalesced into a single
    /// frame-carrying write. Across an interval (`since`), returns this
    /// cumulative peak when at least one new group was submitted, or `0`
    /// otherwise.
    pub max_group_size: u64,
    /// Steps that returned waiting for an asynchronous write or segment preparation.
    pub step_waits: u64,
}

impl SegmentDiskStats {
    /// Whether any segment-store counter recorded work or live park state.
    pub fn is_active(&self) -> bool {
        self.frame_writes > 0
            || self.frames > 0
            || self.marks_at_head > 0
            || self.marks_alone > 0
            || self.prepared > 0
            || self.start_steps > 0
            || self.park_entries > 0
            || self.write_through_bytes > 0
            || self.segments_zeroed > 0
            || self.segments_reused > 0
            || self.durable_writes > 0
            || self.data_syncs > 0
            || self.dir_syncs > 0
            || self.grouped_batches > 0
            || self.groups_submitted > 0
    }

    fn add(&mut self, other: &SegmentDiskStats) {
        self.frame_writes += other.frame_writes;
        self.frames += other.frames;
        self.marks_at_head += other.marks_at_head;
        self.marks_alone += other.marks_alone;
        self.waited_for_segment += other.waited_for_segment;
        self.prepared += other.prepared;
        self.append_syncs += other.append_syncs;
        self.start_steps += other.start_steps;
        self.park_entries += other.park_entries;
        self.park_bytes += other.park_bytes;
        self.park_oldest_age = self.park_oldest_age.max(other.park_oldest_age);
        self.write_through_bytes += other.write_through_bytes;
        self.segments_zeroed += other.segments_zeroed;
        self.segments_reused += other.segments_reused;
        self.durable_writes += other.durable_writes;
        self.direct_writes += other.direct_writes;
        self.data_syncs += other.data_syncs;
        self.dir_syncs += other.dir_syncs;
        self.append_dir_syncs += other.append_dir_syncs;
        self.grouped_batches += other.grouped_batches;
        self.groups_submitted += other.groups_submitted;
        self.shared_marks += other.shared_marks;
        self.max_group_size = self.max_group_size.max(other.max_group_size);
        self.step_waits += other.step_waits;
    }

    fn since(&self, earlier: &SegmentDiskStats) -> SegmentDiskStats {
        SegmentDiskStats {
            frame_writes: self.frame_writes.saturating_sub(earlier.frame_writes),
            frames: self.frames.saturating_sub(earlier.frames),
            marks_at_head: self.marks_at_head.saturating_sub(earlier.marks_at_head),
            marks_alone: self.marks_alone.saturating_sub(earlier.marks_alone),
            waited_for_segment: self
                .waited_for_segment
                .saturating_sub(earlier.waited_for_segment),
            prepared: self.prepared.saturating_sub(earlier.prepared),
            append_syncs: self.append_syncs.saturating_sub(earlier.append_syncs),
            start_steps: self.start_steps.saturating_sub(earlier.start_steps),
            park_entries: self.park_entries,
            park_bytes: self.park_bytes,
            park_oldest_age: self.park_oldest_age,
            write_through_bytes: self
                .write_through_bytes
                .saturating_sub(earlier.write_through_bytes),
            segments_zeroed: self.segments_zeroed.saturating_sub(earlier.segments_zeroed),
            segments_reused: self.segments_reused.saturating_sub(earlier.segments_reused),
            durable_writes: self.durable_writes.saturating_sub(earlier.durable_writes),
            direct_writes: self.direct_writes.saturating_sub(earlier.direct_writes),
            data_syncs: self.data_syncs.saturating_sub(earlier.data_syncs),
            dir_syncs: self.dir_syncs.saturating_sub(earlier.dir_syncs),
            append_dir_syncs: self
                .append_dir_syncs
                .saturating_sub(earlier.append_dir_syncs),
            grouped_batches: self.grouped_batches.saturating_sub(earlier.grouped_batches),
            groups_submitted: self
                .groups_submitted
                .saturating_sub(earlier.groups_submitted),
            shared_marks: self.shared_marks.saturating_sub(earlier.shared_marks),
            // Cumulative lifetime high-water mark (not a per-interval peak);
            // zeroed only when no new group was submitted since `earlier`.
            max_group_size: if self.groups_submitted > earlier.groups_submitted {
                self.max_group_size
            } else {
                0
            },
            step_waits: self.step_waits.saturating_sub(earlier.step_waits),
        }
    }
}

#[derive(Default)]
struct AtomicSegmentDiskStats {
    frame_writes: AtomicU64,
    frames: AtomicU64,
    marks_at_head: AtomicU64,
    marks_alone: AtomicU64,
    waited_for_segment: AtomicU64,
    prepared: AtomicU64,
    append_syncs: AtomicU64,
    start_steps: AtomicU64,
    park_entries: AtomicU64,
    park_bytes: AtomicU64,
    park_oldest_age: AtomicU64,
    write_through_bytes: AtomicU64,
    segments_zeroed: AtomicU64,
    segments_reused: AtomicU64,
    durable_writes: AtomicU64,
    direct_writes: AtomicU64,
    data_syncs: AtomicU64,
    dir_syncs: AtomicU64,
    append_dir_syncs: AtomicU64,
    grouped_batches: AtomicU64,
    groups_submitted: AtomicU64,
    shared_marks: AtomicU64,
    max_group_size: AtomicU64,
    step_waits: AtomicU64,
}

impl AtomicSegmentDiskStats {
    fn store_from(&self, c: &SegmentCounters) {
        let relaxed = Ordering::Relaxed;
        self.frame_writes.store(c.frame_writes, relaxed);
        self.frames.store(c.frames, relaxed);
        self.marks_at_head.store(c.marks_at_head, relaxed);
        self.marks_alone.store(c.marks_alone, relaxed);
        self.waited_for_segment.store(c.waited_for_segment, relaxed);
        self.prepared.store(c.prepared, relaxed);
        self.append_syncs.store(c.append_syncs, relaxed);
        self.start_steps.store(c.start_steps, relaxed);
        self.park_entries.store(c.park_entries, relaxed);
        self.park_bytes.store(c.park_bytes, relaxed);
        self.park_oldest_age.store(c.park_oldest_age, relaxed);
        self.write_through_bytes
            .store(c.write_through_bytes, relaxed);
        self.segments_zeroed.store(c.segments_zeroed, relaxed);
        self.segments_reused.store(c.segments_reused, relaxed);
        self.durable_writes.store(c.durable_writes, relaxed);
        self.direct_writes.store(c.direct_writes, relaxed);
        self.data_syncs.store(c.data_syncs, relaxed);
        self.dir_syncs.store(c.dir_syncs, relaxed);
        self.append_dir_syncs.store(c.append_dir_syncs, relaxed);
        self.grouped_batches.store(c.grouped_batches, relaxed);
        self.groups_submitted.store(c.groups_submitted, relaxed);
        self.shared_marks.store(c.shared_marks, relaxed);
        self.max_group_size.store(c.max_group_size, relaxed);
        self.step_waits.store(c.step_waits, relaxed);
    }

    fn load(&self) -> SegmentDiskStats {
        let relaxed = Ordering::Relaxed;
        SegmentDiskStats {
            frame_writes: self.frame_writes.load(relaxed),
            frames: self.frames.load(relaxed),
            marks_at_head: self.marks_at_head.load(relaxed),
            marks_alone: self.marks_alone.load(relaxed),
            waited_for_segment: self.waited_for_segment.load(relaxed),
            prepared: self.prepared.load(relaxed),
            append_syncs: self.append_syncs.load(relaxed),
            start_steps: self.start_steps.load(relaxed),
            park_entries: self.park_entries.load(relaxed),
            park_bytes: self.park_bytes.load(relaxed),
            park_oldest_age: self.park_oldest_age.load(relaxed),
            write_through_bytes: self.write_through_bytes.load(relaxed),
            segments_zeroed: self.segments_zeroed.load(relaxed),
            segments_reused: self.segments_reused.load(relaxed),
            durable_writes: self.durable_writes.load(relaxed),
            direct_writes: self.direct_writes.load(relaxed),
            data_syncs: self.data_syncs.load(relaxed),
            dir_syncs: self.dir_syncs.load(relaxed),
            append_dir_syncs: self.append_dir_syncs.load(relaxed),
            grouped_batches: self.grouped_batches.load(relaxed),
            groups_submitted: self.groups_submitted.load(relaxed),
            shared_marks: self.shared_marks.load(relaxed),
            max_group_size: self.max_group_size.load(relaxed),
            step_waits: self.step_waits.load(relaxed),
        }
    }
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
    /// Listings of the log's directory that the readers of the log made,
    /// on whichever thread reads: the standby, the engine, a subscription
    /// catching up. The store's own listings are with its calls (DX22021).
    pub reader_lists: u64,
    /// Starts of the store that found no room on the disk to copy the file
    /// of the last batch, and so left that file, and its name, as the
    /// append that made it left them: what the store's start counts as
    /// `uncopied`.
    pub uncopied: u64,
    /// Single-batch directory syncs that failed once, recorded `doubt.mark`,
    /// rewrote and synced a fresh `.part` file, and succeeded on the one
    /// retry.
    pub retried: u64,
    /// Counters reported by the segment-backed replica log store (all zero when
    /// running on per-batch files).
    pub segments: SegmentDiskStats,
}

impl DiskStats {
    /// How often a directory was listed: by the store, in its appends, its
    /// other operations and as it opened, and by the readers of its log.
    pub fn lists(&self) -> u64 {
        self.append_calls.lists + self.other_calls.lists + self.reader_lists
    }

    fn add(&mut self, other: &DiskStats) {
        self.reader_lists += other.reader_lists;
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
        self.uncopied += other.uncopied;
        self.retried += other.retried;
        self.segments.add(&other.segments);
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
            reader_lists: self.reader_lists.saturating_sub(earlier.reader_lists),
            uncopied: self.uncopied.saturating_sub(earlier.uncopied),
            retried: self.retried.saturating_sub(earlier.retried),
            segments: self.segments.since(&earlier.segments),
        }
    }
}

/// [`DiskStats`] as they are counted. Only the thread that runs the store
/// writes them: the one that opens it as the runtime starts, and from then
/// on the partition's disk thread. The one exception is the count of the
/// readers' listings, which whoever reads the log adds to as one step.
#[derive(Default)]
pub(crate) struct AtomicDiskStats {
    /// Listings by the readers of the log, on a line of its own: several
    /// threads write it.
    reader_lists: CachePadded<AtomicU64>,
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
    uncopied: AtomicU64,
    retried: AtomicU64,
    segments: AtomicSegmentDiskStats,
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

    /// What the store's start found and did, as far as these figures show
    /// it.
    pub(crate) fn started(&self, boot: &BootStats) {
        bump(&self.uncopied, boot.uncopied);
    }

    /// A reader of the log listed its directory. Any thread may say so.
    pub(crate) fn reader_listed(&self) {
        self.reader_lists.fetch_add(1, Ordering::Relaxed);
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

    /// Records one completed append while keeping grouped-append call tracking
    /// active until [`AtomicDiskStats::finish_appends`] is called.
    pub(crate) fn record_append(&self, nanos: u64) {
        bump(&self.appends, 1);
        self.append.record(nanos);
    }

    /// Leaves grouped-append call tracking without recording an extra operation.
    pub(crate) fn finish_appends(&self) {
        self.appending.store(false, Ordering::Relaxed);
    }

    /// Publishes the latest segment-store counters from the single writer thread.
    pub(crate) fn set_segments(&self, counters: &SegmentCounters) {
        self.segments.store_from(counters);
    }

    /// Publishes the cumulative single-batch directory-sync retry count.
    pub(crate) fn set_retried(&self, v: u64) {
        self.retried.store(v, Ordering::Relaxed);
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
            reader_lists: self.reader_lists.load(relaxed),
            uncopied: self.uncopied.load(relaxed),
            retried: self.retried.load(relaxed),
            segments: self.segments.load(),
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
    /// What the replica's threads handed each other, and the wake-ups that
    /// took.
    pub hand: HandOffs,
    /// Incarnation changes decided by this replica as view-change collector.
    pub incarnation_changes: u64,
    /// Incarnation changes decided automatically by this replica as collector.
    pub incarnation_changes_auto: u64,
    /// Incarnation changes decided under the operator's `accept_loss` quorum by this replica.
    pub incarnation_changes_operator: u64,
}

impl GroupStats {
    /// Adds what another replica counted.
    pub fn add(&mut self, other: &GroupStats) {
        self.disk.add(&other.disk);
        self.hand.add(&other.hand);
        self.incarnation_changes += other.incarnation_changes;
        self.incarnation_changes_auto += other.incarnation_changes_auto;
        self.incarnation_changes_operator += other.incarnation_changes_operator;
    }

    /// What was counted since `earlier`, an earlier reading of the same
    /// replica, or a sum of earlier readings of the same replicas.
    pub fn since(&self, earlier: &GroupStats) -> GroupStats {
        GroupStats {
            disk: self.disk.since(&earlier.disk),
            hand: self.hand.since(&earlier.hand),
            incarnation_changes: self
                .incarnation_changes
                .saturating_sub(earlier.incarnation_changes),
            incarnation_changes_auto: self
                .incarnation_changes_auto
                .saturating_sub(earlier.incarnation_changes_auto),
            incarnation_changes_operator: self
                .incarnation_changes_operator
                .saturating_sub(earlier.incarnation_changes_operator),
        }
    }
}

/// What the threads of a replica handed each other, and the wake-ups that
/// took: the partition's thread, its disk thread, and the threads of the
/// links that send to its peers and read from them (DX22013).
///
/// A hand-off wakes the thread it is for: each message delivered and each
/// report handed back is one wake-up of the partition's thread, and each
/// operation given is one of the disk thread. Most find their thread
/// awake. Those that found it asleep are counted beside them, where that
/// can be told (DX22015): the partition's thread says that it sleeps
/// before it looks once more at what waits for it, so a few that find it
/// asleep find a thread that never slept, and there can be more of them
/// than [`sleeps`](Self::sleeps).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HandOffs {
    /// Rounds the replica committed as the primary of its partition: the
    /// times its commit point moved while it was. One move can cover
    /// several batches (DX22014).
    pub rounds: u64,
    /// Messages for peers that the partition handed to its links, for a
    /// sender thread to write.
    pub sent: u64,
    /// Messages for peers that the links did not take, as when a queue to
    /// a peer is full.
    pub unsent: u64,
    /// Messages from peers that a reader thread delivered and the
    /// partition has taken.
    pub delivered: u64,
    /// Messages from peers dropped because the partition's inbox was full.
    pub undelivered: u64,
    /// The messages delivered that found the partition's thread asleep,
    /// and woke it.
    pub woken_by_readers: u64,
    /// Operations the partition gave its disk thread.
    pub disk_given: u64,
    /// The operations given that found the disk thread waiting for one.
    pub disk_woken: u64,
    /// Reports of the disk thread that the partition has taken.
    pub disk_done: u64,
    /// The reports handed back that found the partition's thread asleep,
    /// and woke it.
    pub woken_by_disk: u64,
    /// The times the partition's thread went to sleep, whoever woke it:
    /// a reader thread, its disk thread, a caller, its follower or a timer.
    pub sleeps: u64,
    /// How long an operation waited for the disk thread to take it.
    pub disk_queue: Times,
    /// The same, for the operations that found the disk thread waiting:
    /// how long it took to wake.
    pub disk_wake: Times,
    /// How long a report of the disk thread waited for the partition's
    /// thread to take it.
    pub done_wait: Times,
    /// How long the partition's thread took to run again once a reader
    /// thread or its disk thread had found it asleep.
    pub wake: Times,
}

impl HandOffs {
    fn add(&mut self, other: &HandOffs) {
        self.rounds += other.rounds;
        self.sent += other.sent;
        self.unsent += other.unsent;
        self.delivered += other.delivered;
        self.undelivered += other.undelivered;
        self.woken_by_readers += other.woken_by_readers;
        self.disk_given += other.disk_given;
        self.disk_woken += other.disk_woken;
        self.disk_done += other.disk_done;
        self.woken_by_disk += other.woken_by_disk;
        self.sleeps += other.sleeps;
        self.disk_queue.add(&other.disk_queue);
        self.disk_wake.add(&other.disk_wake);
        self.done_wait.add(&other.done_wait);
        self.wake.add(&other.wake);
    }

    fn since(&self, earlier: &HandOffs) -> HandOffs {
        let less = |now: u64, then: u64| now.saturating_sub(then);
        HandOffs {
            rounds: less(self.rounds, earlier.rounds),
            sent: less(self.sent, earlier.sent),
            unsent: less(self.unsent, earlier.unsent),
            delivered: less(self.delivered, earlier.delivered),
            undelivered: less(self.undelivered, earlier.undelivered),
            woken_by_readers: less(self.woken_by_readers, earlier.woken_by_readers),
            disk_given: less(self.disk_given, earlier.disk_given),
            disk_woken: less(self.disk_woken, earlier.disk_woken),
            disk_done: less(self.disk_done, earlier.disk_done),
            woken_by_disk: less(self.woken_by_disk, earlier.woken_by_disk),
            sleeps: less(self.sleeps, earlier.sleeps),
            disk_queue: self.disk_queue.since(&earlier.disk_queue),
            disk_wake: self.disk_wake.since(&earlier.disk_wake),
            done_wait: self.done_wait.since(&earlier.done_wait),
            wake: self.wake.since(&earlier.wake),
        }
    }
}

/// What the partition's thread counts of its hand-offs. Only it writes
/// them.
#[derive(Default)]
pub(crate) struct PartCounts {
    pub(crate) rounds: AtomicU64,
    pub(crate) sent: AtomicU64,
    pub(crate) unsent: AtomicU64,
    /// As the inbox counted them when the partition last took from it.
    pub(crate) delivered: AtomicU64,
    pub(crate) undelivered: AtomicU64,
    pub(crate) disk_given: AtomicU64,
    pub(crate) disk_woken: AtomicU64,
    pub(crate) disk_done: AtomicU64,
    pub(crate) done_wait: AtomicTimes,
    pub(crate) wake: AtomicTimes,
    pub(crate) incarnation_changes: AtomicU64,
    pub(crate) incarnation_changes_auto: AtomicU64,
    pub(crate) incarnation_changes_operator: AtomicU64,
}

/// What the disk thread counts beside the calls of its store. Only it
/// writes them.
#[derive(Default)]
pub(crate) struct DiskSide {
    /// Reports that found the partition's thread asleep.
    pub(crate) woke: AtomicU64,
    pub(crate) queue: AtomicTimes,
    pub(crate) wake: AtomicTimes,
}

/// What whoever wakes the partition's thread writes once it has found the
/// thread asleep, which several threads may at once.
#[derive(Default)]
pub(crate) struct Wakers {
    /// Messages delivered that found the partition's thread asleep.
    pub(crate) readers_woke: AtomicU64,
    /// When the first of them found it asleep, in nanoseconds since the
    /// counters were made; 0 once the partition's thread has read it.
    woken_at: AtomicU64,
}

/// [`GroupStats`] as they are counted. The counters of each thread keep
/// off the lines of the others'.
pub(crate) struct AtomicGroupStats {
    /// Shared with the directories the store was given, which count into
    /// it.
    pub(crate) disk: Arc<AtomicDiskStats>,
    pub(crate) part: CachePadded<PartCounts>,
    pub(crate) disk_side: CachePadded<DiskSide>,
    pub(crate) wakers: CachePadded<Wakers>,
    /// What the times of the wake-ups are counted from.
    epoch: Instant,
}

impl AtomicGroupStats {
    pub(crate) fn new(disk: Arc<AtomicDiskStats>) -> AtomicGroupStats {
        AtomicGroupStats {
            disk,
            part: CachePadded::default(),
            disk_side: CachePadded::default(),
            wakers: CachePadded::default(),
            epoch: Instant::now(),
        }
    }

    /// Nanoseconds since the counters were made, never 0.
    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    /// The partition's thread is about to say that it sleeps: whoever
    /// finds it asleep from here on notes when.
    pub(crate) fn before_sleep(&self) {
        self.wakers.woken_at.store(0, Ordering::Relaxed);
    }

    /// A reader thread or the disk thread found the partition's thread
    /// asleep and is about to wake it. The first to say so is kept. The
    /// clock is read here, for a thread that is woken, and nowhere else on
    /// the way of a message or a report.
    pub(crate) fn found_asleep(&self) {
        let relaxed = Ordering::Relaxed;
        if self.wakers.woken_at.load(relaxed) == 0 {
            let now = self.now();
            let _ = self
                .wakers
                .woken_at
                .compare_exchange(0, now, relaxed, relaxed);
        }
    }

    /// The partition's thread runs again after a sleep: if a reader thread
    /// or the disk thread woke it, how long that took is kept.
    pub(crate) fn after_sleep(&self) {
        let at = self.wakers.woken_at.swap(0, Ordering::Relaxed);
        if at != 0 {
            self.part.wake.record(self.now().saturating_sub(at));
        }
    }

    /// The counters as they are, with `sleeps`, which the partition keeps
    /// with its other sleeps.
    pub(crate) fn load(&self, sleeps: u64) -> GroupStats {
        let relaxed = Ordering::Relaxed;
        let part = &self.part;
        GroupStats {
            disk: self.disk.load(),
            hand: HandOffs {
                rounds: part.rounds.load(relaxed),
                sent: part.sent.load(relaxed),
                unsent: part.unsent.load(relaxed),
                delivered: part.delivered.load(relaxed),
                undelivered: part.undelivered.load(relaxed),
                woken_by_readers: self.wakers.readers_woke.load(relaxed),
                disk_given: part.disk_given.load(relaxed),
                disk_woken: part.disk_woken.load(relaxed),
                disk_done: part.disk_done.load(relaxed),
                woken_by_disk: self.disk_side.woke.load(relaxed),
                sleeps,
                disk_queue: self.disk_side.queue.load(),
                disk_wake: self.disk_side.wake.load(),
                done_wait: part.done_wait.load(),
                wake: part.wake.load(),
            },
            incarnation_changes: part.incarnation_changes.load(relaxed),
            incarnation_changes_auto: part.incarnation_changes_auto.load(relaxed),
            incarnation_changes_operator: part.incarnation_changes_operator.load(relaxed),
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
    catch_up_damaged: AtomicU64,
    timers_fired: AtomicU64,
    timers_dropped: AtomicU64,
    gathers: AtomicU64,
    gather_timeouts: AtomicU64,
    misses: AtomicU64,
    direct_reads: AtomicU64,
    loads: AtomicU64,
    loads_dropped: AtomicU64,
    table_refusals: AtomicU64,
    evicted: AtomicU64,
    limit_breaches: AtomicU64,
    limit_rebuilds: AtomicU64,
    window_nanos: AtomicU64,
    timer_retries: AtomicU64,
    timers_stuck: AtomicU64,
    key_subscription_refusals: AtomicU64,
    timer_refusals: AtomicU64,
    publish_topic_mismatches: AtomicU64,
    parked: AtomicUsize,
    waiting: AtomicUsize,
    subscriptions: AtomicUsize,
    remembered: AtomicUsize,
    timers: AtomicUsize,
    max_timers: AtomicUsize,
    max_timer_bytes: AtomicUsize,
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
            catch_up_damaged,
            timers_fired,
            timers_dropped,
            gathers,
            gather_timeouts,
            misses,
            direct_reads,
            loads,
            loads_dropped,
            table_refusals,
            evicted,
            limit_breaches,
            limit_rebuilds,
            window_nanos,
            timer_retries,
            timers_stuck,
            key_subscription_refusals,
            timer_refusals,
            publish_topic_mismatches,
            parked,
            waiting,
            subscriptions,
            remembered,
            timers,
            max_timers,
            max_timer_bytes,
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
        self.catch_up_damaged.store(*catch_up_damaged, relaxed);
        self.timers_fired.store(*timers_fired, relaxed);
        self.timers_dropped.store(*timers_dropped, relaxed);
        self.gathers.store(*gathers, relaxed);
        self.gather_timeouts.store(*gather_timeouts, relaxed);
        self.misses.store(*misses, relaxed);
        self.direct_reads.store(*direct_reads, relaxed);
        self.loads.store(*loads, relaxed);
        self.loads_dropped.store(*loads_dropped, relaxed);
        self.table_refusals.store(*table_refusals, relaxed);
        self.evicted.store(*evicted, relaxed);
        self.limit_breaches.store(*limit_breaches, relaxed);
        self.limit_rebuilds.store(*limit_rebuilds, relaxed);
        self.window_nanos.store(*window_nanos, relaxed);
        self.timer_retries.store(*timer_retries, relaxed);
        self.timers_stuck.store(*timers_stuck, relaxed);
        self.key_subscription_refusals
            .store(*key_subscription_refusals, relaxed);
        self.timer_refusals.store(*timer_refusals, relaxed);
        self.publish_topic_mismatches
            .store(*publish_topic_mismatches, relaxed);
        self.parked.store(*parked, relaxed);
        self.waiting.store(*waiting, relaxed);
        self.subscriptions.store(*subscriptions, relaxed);
        self.remembered.store(*remembered, relaxed);
        self.timers.store(*timers, relaxed);
        self.max_timers.store(*max_timers, relaxed);
        self.max_timer_bytes.store(*max_timer_bytes, relaxed);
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
            catch_up_damaged: self.catch_up_damaged.load(relaxed),
            timers_fired: self.timers_fired.load(relaxed),
            timers_dropped: self.timers_dropped.load(relaxed),
            gathers: self.gathers.load(relaxed),
            gather_timeouts: self.gather_timeouts.load(relaxed),
            misses: self.misses.load(relaxed),
            direct_reads: self.direct_reads.load(relaxed),
            loads: self.loads.load(relaxed),
            loads_dropped: self.loads_dropped.load(relaxed),
            table_refusals: self.table_refusals.load(relaxed),
            evicted: self.evicted.load(relaxed),
            limit_breaches: self.limit_breaches.load(relaxed),
            limit_rebuilds: self.limit_rebuilds.load(relaxed),
            window_nanos: self.window_nanos.load(relaxed),
            timer_retries: self.timer_retries.load(relaxed),
            timers_stuck: self.timers_stuck.load(relaxed),
            key_subscription_refusals: self.key_subscription_refusals.load(relaxed),
            timer_refusals: self.timer_refusals.load(relaxed),
            publish_topic_mismatches: self.publish_topic_mismatches.load(relaxed),
            parked: self.parked.load(relaxed),
            waiting: self.waiting.load(relaxed),
            subscriptions: self.subscriptions.load(relaxed),
            remembered: self.remembered.load(relaxed),
            timers: self.timers.load(relaxed),
            max_timers: self.max_timers.load(relaxed),
            max_timer_bytes: self.max_timer_bytes.load(relaxed),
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
            catch_up_damaged: 34,
            timers_fired: 12,
            timers_dropped: 13,
            gathers: 20,
            gather_timeouts: 21,
            misses: 22,
            direct_reads: 23,
            loads: 24,
            loads_dropped: 25,
            table_refusals: 26,
            evicted: 27,
            limit_breaches: 29,
            limit_rebuilds: 30,
            window_nanos: 31,
            timer_retries: 32,
            timers_stuck: 33,
            key_subscription_refusals: 34,
            timer_refusals: 35,
            publish_topic_mismatches: 38,
            parked: 28,
            waiting: 14,
            subscriptions: 15,
            remembered: 16,
            timers: 17,
            max_timers: 36,
            max_timer_bytes: 37,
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
            lists: 0,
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
        let of = |disk: DiskStats| GroupStats {
            disk,
            hand: HandOffs::default(),
            ..GroupStats::default()
        };
        let before = of(a.load());
        let mut sum = before.clone();
        sum.add(&of(b.load()));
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

    #[test]
    fn listings_by_a_store_and_by_the_readers_of_its_log_are_counted_apart_and_add_up() {
        let tally = AtomicDiskStats::default();
        // The store lists as it opens, when no operation is under way, and
        // in an operation that is not an append.
        tally.call(DiskCall::List, 700);
        tally.begin(false);
        tally.call(DiskCall::List, 900);
        tally.end(1_000);
        for _ in 0..3 {
            tally.reader_listed();
        }
        let first = tally.load();
        assert_eq!(first.other_calls.lists, 2);
        assert_eq!(first.append_calls.lists, 0);
        assert_eq!(first.reader_lists, 3);
        assert_eq!(first.lists(), 5);
        // A listing waits for no device, and is no durable write.
        assert_eq!(first.other_calls.waits(), 0);
        assert_eq!(first.other_calls.durable_writes, 0);

        // A listing that an append makes is a step of it, timed like one.
        tally.begin(true);
        tally.call(DiskCall::List, 400);
        tally.end(500);
        tally.reader_listed();
        let second = tally.load();
        assert_eq!(second.append_calls.lists, 1);
        assert_eq!(steps(&second), [(DiskCall::List, 1, 1, 400)]);
        assert_eq!(second.lists(), 7);

        let of = |disk: DiskStats| GroupStats {
            disk,
            hand: HandOffs::default(),
            ..GroupStats::default()
        };
        let since = of(second.clone()).since(&of(first.clone()));
        assert_eq!(since.disk.append_calls.lists, 1);
        assert_eq!(since.disk.other_calls.lists, 0);
        assert_eq!(since.disk.reader_lists, 1);
        assert_eq!(since.disk.lists(), 2);
        let mut sum = of(first);
        sum.add(&of(second));
        assert_eq!(sum.disk.reader_lists, 7);
        assert_eq!(sum.disk.lists(), 12);
    }

    #[test]
    fn the_hand_offs_each_thread_counted_read_back_add_up_and_come_off() {
        let counts = AtomicGroupStats::new(Arc::new(AtomicDiskStats::default()));
        assert_eq!(counts.load(0), GroupStats::default());
        // The partition's thread.
        bump(&counts.part.rounds, 1);
        bump(&counts.part.sent, 2);
        bump(&counts.part.unsent, 3);
        counts.part.delivered.store(4, Ordering::Relaxed);
        counts.part.undelivered.store(5, Ordering::Relaxed);
        bump(&counts.part.disk_given, 6);
        bump(&counts.part.disk_woken, 7);
        bump(&counts.part.disk_done, 8);
        counts.part.done_wait.record(1_000);
        // The disk thread.
        bump(&counts.disk_side.woke, 9);
        counts.disk_side.queue.record(2_000);
        counts.disk_side.wake.record(3_000);
        // A reader thread.
        counts.wakers.readers_woke.fetch_add(10, Ordering::Relaxed);

        let one = counts.load(11);
        let hand = &one.hand;
        assert_eq!((hand.rounds, hand.sent, hand.unsent), (1, 2, 3));
        assert_eq!((hand.delivered, hand.undelivered), (4, 5));
        assert_eq!(
            (hand.disk_given, hand.disk_woken, hand.disk_done),
            (6, 7, 8)
        );
        assert_eq!((hand.woken_by_disk, hand.woken_by_readers), (9, 10));
        assert_eq!(hand.sleeps, 11);
        assert_eq!(hand.done_wait.nanos(), 1_000);
        assert_eq!(hand.disk_queue.nanos(), 2_000);
        assert_eq!(hand.disk_wake.nanos(), 3_000);
        assert_eq!(hand.wake.count(), 0);

        let mut two = one.clone();
        two.add(&one);
        assert_eq!((two.hand.rounds, two.hand.sleeps), (2, 22));
        assert_eq!(two.hand.disk_queue.count(), 2);
        assert_eq!(two.since(&one), one);
        assert_eq!(two.since(&two), GroupStats::default());
    }

    #[test]
    fn a_wake_up_is_timed_from_the_first_that_found_the_thread_asleep_and_only_once() {
        let counts = AtomicGroupStats::new(Arc::new(AtomicDiskStats::default()));
        // A sleep nobody of these cut short is not timed.
        counts.before_sleep();
        counts.after_sleep();
        assert_eq!(counts.load(0).hand.wake.count(), 0);

        counts.before_sleep();
        counts.found_asleep();
        let first = counts.wakers.woken_at.load(Ordering::Relaxed);
        assert!(first > 0);
        std::thread::sleep(std::time::Duration::from_millis(2));
        // A second that finds it asleep leaves the first's time.
        counts.found_asleep();
        assert_eq!(counts.wakers.woken_at.load(Ordering::Relaxed), first);
        counts.after_sleep();
        let woken = counts.load(0).hand.wake;
        assert_eq!(woken.count(), 1);
        assert!(woken.nanos() >= 2_000_000, "{woken:?}");
        // Read once: the next sleep starts with none.
        counts.after_sleep();
        assert_eq!(counts.load(0).hand.wake.count(), 1);
        // What a late waker leaves is cleared before the next sleep.
        counts.found_asleep();
        counts.before_sleep();
        counts.after_sleep();
        assert_eq!(counts.load(0).hand.wake.count(), 1);
    }
}
