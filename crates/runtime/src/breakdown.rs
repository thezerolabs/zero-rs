//! Feature-gated per-step request latency breakdown across the server and
//! runtime request path (`latency-breakdown` feature).
//!
//! All nine timestamps on a request come from one process-wide monotonic clock
//! ([`stamp_now`]), so intervals across edge threads, partition threads, and
//! partition residents compare cleanly without clock-epoch skew.
//!
//! When enabled, each [`EdgePort`](crate::EdgePort) pre-allocates a bounded
//! `InFlightStamps` table (`64 * 256` slots, roughly 1.5 MiB) so hot-path
//! stamping never allocates. Partition-side stamping currently covers the
//! standalone single-node `Partition` loop.

use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering, fence};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Instant;

use zr_base::CachePadded;
use zr_core::Nanos;

/// Number of consecutive intervals formed by the nine request stamps.
pub const STEP_COUNT: usize = 8;

/// Human-readable names of the eight consecutive intervals between the nine
/// request timestamps, in pipeline order.
pub const STEP_NAMES: [&str; STEP_COUNT] = [
    "read->decode",
    "decode->enqueue",
    "enqueue->dequeue_part",
    "dequeue_part->engine",
    "engine->reply_enqueue",
    "reply_enqueue->dequeue_edge",
    "dequeue_edge->encode",
    "encode->write",
];

/// Buckets per power of two (~3% resolution, matching `zr_base::Histogram`).
const SUB: u64 = 32;
const SUB_BITS: u32 = 5;
const BUCKETS: usize = ((64 - SUB_BITS as usize) + 1) * SUB as usize;

/// Number of cache-padded shards in [`InFlightStamps`]. Must be a power of two.
const SHARDS: usize = 64;

/// Maximum concurrent stamped requests held per shard (`64 * 256 = 16,384` per
/// edge port), allocated up front so hot-path stamping never allocates.
const SHARD_CAP: usize = 256;

/// Process-wide monotonic clock epoch shared by every edge and partition thread.
static EPOCH: OnceLock<Instant> = OnceLock::new();

/// Returns a monotonic timestamp in nanoseconds since the process-wide epoch,
/// shifted by `+1` so `0` unambiguously marks an unstamped field.
#[inline]
pub fn stamp_now() -> Nanos {
    let base = *EPOCH.get_or_init(Instant::now);
    u64::try_from(base.elapsed().as_nanos())
        .unwrap_or(u64::MAX)
        .saturating_add(1)
}

#[inline]
fn bucket(v: u64) -> usize {
    if v < SUB {
        return v as usize;
    }
    let e = 63 - v.leading_zeros();
    let sub = (v >> (e - SUB_BITS)) & (SUB - 1);
    ((e - SUB_BITS + 1) as u64 * SUB + sub) as usize
}

#[inline]
fn lower(i: usize) -> u64 {
    let i = i as u64;
    if i < SUB {
        return i;
    }
    let e = (i / SUB) as u32 + SUB_BITS - 1;
    let sub = i % SUB;
    (1u64 << e) | (sub << (e - SUB_BITS))
}

#[inline]
fn upper(i: usize) -> u64 {
    let i = i as u64;
    if i < SUB {
        return i;
    }
    let e = (i / SUB) as u32 + SUB_BITS - 1;
    let sub = i % SUB;
    let low = (1u64 << e) | (sub << (e - SUB_BITS));
    low + ((1u64 << (e - SUB_BITS)) - 1)
}

/// Nine monotonic nanosecond timestamps captured along one request's path from
/// socket read to socket write.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestStamps {
    /// Step 0: request bytes read from the socket (or shared-memory ring) on
    /// the edge.
    pub read: Nanos,
    /// Step 1: request frame and application command/query decoded on the edge.
    pub decode: Nanos,
    /// Step 2: request queued onto the partition's intake ring.
    pub enqueue: Nanos,
    /// Step 3: request dequeued on the partition thread.
    pub dequeue_partition: Nanos,
    /// Step 4: partition engine finished applying/answering and released the
    /// outcome.
    pub engine: Nanos,
    /// Step 5: reply outcome queued onto the edge's outcome ring.
    pub reply_enqueue: Nanos,
    /// Step 6: reply outcome dequeued on the edge thread.
    pub dequeue_edge: Nanos,
    /// Step 7: reply frame encoded into the connection's link buffer on the
    /// edge.
    pub encode: Nanos,
    /// Step 8: reply bytes written to the socket (or shared-memory ring) on the
    /// edge.
    pub write: Nanos,
}

impl RequestStamps {
    /// Returns all nine timestamps in pipeline order.
    #[inline]
    pub fn as_array(&self) -> [Nanos; 9] {
        [
            self.read,
            self.decode,
            self.enqueue,
            self.dequeue_partition,
            self.engine,
            self.reply_enqueue,
            self.dequeue_edge,
            self.encode,
            self.write,
        ]
    }

    /// Whether every one of the nine timestamps has been populated.
    #[inline]
    pub fn is_complete(&self) -> bool {
        self.as_array().iter().all(|&t| t != 0)
    }

    /// Whether all nine timestamps are non-zero and monotonically
    /// non-decreasing (`read <= decode <= ... <= write`).
    #[inline]
    pub fn is_monotonic(&self) -> bool {
        let arr = self.as_array();
        arr.iter().all(|&t| t != 0) && arr.windows(2).all(|w| w[0] <= w[1])
    }

    /// Returns the eight consecutive step durations in nanoseconds.
    #[inline]
    pub fn intervals(&self) -> [u64; STEP_COUNT] {
        [
            self.decode.saturating_sub(self.read),
            self.enqueue.saturating_sub(self.decode),
            self.dequeue_partition.saturating_sub(self.enqueue),
            self.engine.saturating_sub(self.dequeue_partition),
            self.reply_enqueue.saturating_sub(self.engine),
            self.dequeue_edge.saturating_sub(self.reply_enqueue),
            self.encode.saturating_sub(self.dequeue_edge),
            self.write.saturating_sub(self.encode),
        ]
    }

    /// Total request duration from `read` to `write` in nanoseconds.
    #[inline]
    pub fn total(&self) -> u64 {
        self.write.saturating_sub(self.read)
    }
}

/// Summary percentiles and mean (all in nanoseconds) for one step interval or
/// for total end-to-end latency.
#[derive(Copy, Clone, Debug, Default, PartialEq)]
pub struct StepLatency {
    /// Number of recorded samples.
    pub count: u64,
    /// Median (50th percentile) in nanoseconds, or `0` when empty.
    pub p50: u64,
    /// 95th percentile in nanoseconds, or `0` when empty.
    pub p95: u64,
    /// 99th percentile in nanoseconds, or `0` when empty.
    pub p99: u64,
    /// Maximum value in nanoseconds, or `0` when empty.
    pub max: u64,
    /// Arithmetic mean in nanoseconds, or `0.0` when empty.
    pub mean_ns: f64,
}

/// Fixed-memory log-linear nanosecond histogram supporting exact snapshot
/// subtraction ([`BreakdownHistogram::delta`]).
#[derive(Clone, PartialEq, Eq)]
pub struct BreakdownHistogram {
    counts: Box<[u64]>,
    total: u64,
    max: u64,
    sum: u128,
}

impl Default for BreakdownHistogram {
    fn default() -> BreakdownHistogram {
        BreakdownHistogram::new()
    }
}

impl fmt::Debug for BreakdownHistogram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.summary();
        f.debug_struct("BreakdownHistogram")
            .field("count", &s.count)
            .field("p50", &s.p50)
            .field("p95", &s.p95)
            .field("p99", &s.p99)
            .field("max", &s.max)
            .field("mean_ns", &s.mean_ns)
            .finish()
    }
}

impl BreakdownHistogram {
    /// Creates an empty histogram with fixed bucket storage allocated up front.
    pub fn new() -> BreakdownHistogram {
        BreakdownHistogram {
            counts: vec![0u64; BUCKETS].into_boxed_slice(),
            total: 0,
            max: 0,
            sum: 0,
        }
    }

    /// Records one nanosecond sample without allocating.
    #[inline]
    pub fn record(&mut self, value: u64) {
        self.counts[bucket(value)] += 1;
        self.total += 1;
        self.sum += u128::from(value);
        if value > self.max {
            self.max = value;
        }
    }

    /// Number of recorded samples.
    pub fn count(&self) -> u64 {
        self.total
    }

    /// Exact sum of all recorded values in nanoseconds.
    pub fn sum_nanos(&self) -> u128 {
        self.sum
    }

    /// Maximum recorded value in nanoseconds, or `0` when empty.
    pub fn max(&self) -> u64 {
        self.max
    }

    /// Arithmetic mean in nanoseconds, or `0.0` when empty.
    pub fn mean_ns(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.sum as f64 / self.total as f64
        }
    }

    /// Computes p50, p95, p99, max, count, and mean in a single pass over the
    /// buckets.
    pub fn summary(&self) -> StepLatency {
        if self.total == 0 {
            return StepLatency::default();
        }
        let rank = |q: f64| ((q * self.total as f64).ceil() as u64).clamp(1, self.total);
        let (r50, r95, r99) = (rank(0.50), rank(0.95), rank(0.99));
        let (mut p50, mut p95, mut p99) = (self.max, self.max, self.max);
        let (mut got50, mut got95) = (false, false);
        let mut seen = 0u64;
        for (i, &c) in self.counts.iter().enumerate() {
            if c == 0 {
                continue;
            }
            seen += c;
            let v = upper(i).min(self.max);
            if !got50 && seen >= r50 {
                p50 = v;
                got50 = true;
            }
            if !got95 && seen >= r95 {
                p95 = v;
                got95 = true;
            }
            if seen >= r99 {
                p99 = v;
                break;
            }
        }
        StepLatency {
            count: self.total,
            p50,
            p95,
            p99,
            max: self.max,
            mean_ns: self.mean_ns(),
        }
    }

    /// Merges all samples from `other` into `self`.
    pub fn merge(&mut self, other: &BreakdownHistogram) {
        for (a, b) in self.counts.iter_mut().zip(other.counts.iter()) {
            *a += b;
        }
        self.total += other.total;
        self.sum += other.sum;
        self.max = self.max.max(other.max);
    }

    /// Returns a histogram containing only the samples recorded between an
    /// `earlier` snapshot and `self`.
    pub fn delta(&self, earlier: &BreakdownHistogram) -> BreakdownHistogram {
        let mut out = BreakdownHistogram::new();
        let mut highest: Option<usize> = None;
        for (i, (&cur, &prev)) in self.counts.iter().zip(earlier.counts.iter()).enumerate() {
            let diff = cur.saturating_sub(prev);
            if diff != 0 {
                out.counts[i] = diff;
                out.total += diff;
                highest = Some(i);
            }
        }
        if out.total == 0 {
            return out;
        }
        out.sum = self.sum.saturating_sub(earlier.sum);
        out.max = if self.max > earlier.max {
            self.max
        } else {
            highest.map_or(0, |i| upper(i).min(self.max))
        };
        out
    }
}

/// Lock-free single-writer atomic backing for [`BreakdownHistogram`].
struct AtomicBreakdownHistogram {
    counts: Box<[AtomicU64]>,
    max: AtomicU64,
    sum_seq: AtomicU64,
    sum_lo: AtomicU64,
    sum_hi: AtomicU64,
}

impl Default for AtomicBreakdownHistogram {
    fn default() -> AtomicBreakdownHistogram {
        AtomicBreakdownHistogram::new()
    }
}

impl AtomicBreakdownHistogram {
    fn new() -> AtomicBreakdownHistogram {
        let counts: Box<[AtomicU64]> = (0..BUCKETS).map(|_| AtomicU64::new(0)).collect();
        AtomicBreakdownHistogram {
            counts,
            max: AtomicU64::new(0),
            sum_seq: AtomicU64::new(0),
            sum_lo: AtomicU64::new(0),
            sum_hi: AtomicU64::new(0),
        }
    }

    /// Records one nanosecond sample from the single owning thread. Never locks
    /// and never allocates.
    #[inline]
    fn record(&self, value: u64) {
        let relaxed = Ordering::Relaxed;
        if value > self.max.load(relaxed) {
            self.max.store(value, relaxed);
        }
        let lo = self.sum_lo.load(relaxed);
        let (next, carry) = lo.overflowing_add(value);
        if carry {
            let hi = self.sum_hi.load(relaxed);
            let s = self.sum_seq.load(relaxed);
            self.sum_seq.store(s.wrapping_add(1), relaxed);
            fence(Ordering::Release);
            self.sum_lo.store(next, relaxed);
            self.sum_hi.store(hi.wrapping_add(1), relaxed);
            self.sum_seq.store(s.wrapping_add(2), Ordering::Release);
        } else {
            self.sum_lo.store(next, relaxed);
        }
        let slot = &self.counts[bucket(value)];
        slot.store(slot.load(relaxed).wrapping_add(1), relaxed);
    }

    /// Merges all visible samples into `dst` without locking or allocating.
    fn merge_into(&self, dst: &mut BreakdownHistogram) {
        let relaxed = Ordering::Relaxed;
        let mut added = 0u64;
        let mut highest = 0usize;
        for (i, slot) in self.counts.iter().enumerate() {
            let c = slot.load(relaxed);
            if c != 0 {
                dst.counts[i] += c;
                added += c;
                highest = i;
            }
        }
        if added == 0 {
            return;
        }
        dst.total += added;
        let max = self.max.load(relaxed);
        let (lo, hi) = loop {
            let s1 = self.sum_seq.load(Ordering::Acquire);
            if s1 & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let lo = self.sum_lo.load(relaxed);
            let hi = self.sum_hi.load(relaxed);
            fence(Ordering::Acquire);
            let s2 = self.sum_seq.load(relaxed);
            if s1 == s2 {
                break (lo, hi);
            }
            std::hint::spin_loop();
        };
        dst.sum = dst
            .sum
            .wrapping_add((u128::from(hi) << 64) | u128::from(lo));
        dst.max = dst.max.max(max.max(lower(highest)));
    }
}

/// Aggregated per-step request latency breakdown across all eight intervals
/// between the nine request timestamps, plus total end-to-end latency.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatencyBreakdown {
    steps: [BreakdownHistogram; STEP_COUNT],
    total: BreakdownHistogram,
    monotone_violations: u64,
}

impl Default for LatencyBreakdown {
    fn default() -> LatencyBreakdown {
        LatencyBreakdown::new()
    }
}

impl LatencyBreakdown {
    /// Creates an empty breakdown collector.
    pub fn new() -> LatencyBreakdown {
        LatencyBreakdown {
            steps: std::array::from_fn(|_| BreakdownHistogram::new()),
            total: BreakdownHistogram::new(),
            monotone_violations: 0,
        }
    }

    /// Records one completed nine-stamp request sample. Incomplete samples
    /// (any stamp equal to `0`) are ignored.
    pub fn record(&mut self, stamps: RequestStamps) {
        if !stamps.is_complete() {
            return;
        }
        if !stamps.is_monotonic() {
            self.monotone_violations += 1;
        }
        let intervals = stamps.intervals();
        for (hist, &dur) in self.steps.iter_mut().zip(intervals.iter()) {
            hist.record(dur);
        }
        self.total.record(stamps.total());
    }

    /// Merges all samples from `other` into `self`.
    pub fn merge(&mut self, other: &LatencyBreakdown) {
        for (a, b) in self.steps.iter_mut().zip(other.steps.iter()) {
            a.merge(b);
        }
        self.total.merge(&other.total);
        self.monotone_violations += other.monotone_violations;
    }

    /// Returns a breakdown containing only samples recorded between `earlier`
    /// and `self`.
    pub fn delta(&self, earlier: &LatencyBreakdown) -> LatencyBreakdown {
        LatencyBreakdown {
            steps: std::array::from_fn(|i| self.steps[i].delta(&earlier.steps[i])),
            total: self.total.delta(&earlier.total),
            monotone_violations: self
                .monotone_violations
                .saturating_sub(earlier.monotone_violations),
        }
    }

    /// Total number of complete stamped requests recorded.
    pub fn count(&self) -> u64 {
        self.total.count()
    }

    /// Number of recorded samples where any timestamp moved backward relative
    /// to an earlier step (`0` on any monotonic clock).
    pub fn monotone_violations(&self) -> u64 {
        self.monotone_violations
    }

    /// Returns the histogram for step interval `index` (`0..STEP_COUNT`).
    pub fn step(&self, index: usize) -> &BreakdownHistogram {
        &self.steps[index]
    }

    /// Returns the total (`read -> write`) histogram.
    pub fn total(&self) -> &BreakdownHistogram {
        &self.total
    }

    /// Summary statistics for step interval `index` (`0..STEP_COUNT`).
    pub fn step_summary(&self, index: usize) -> StepLatency {
        self.steps[index].summary()
    }

    /// Summary statistics for total (`read -> write`) latency.
    pub fn total_summary(&self) -> StepLatency {
        self.total.summary()
    }

    /// Exact sum of nanosecond durations across all eight step intervals.
    pub fn step_sum_nanos(&self) -> u128 {
        self.steps.iter().map(BreakdownHistogram::sum_nanos).sum()
    }

    /// Exact sum of total (`read -> write`) nanosecond durations.
    pub fn total_nanos(&self) -> u128 {
        self.total.sum_nanos()
    }

    /// Formats an aligned table of all eight intervals plus total latency
    /// (p50, p95, p99, mean in microseconds, and percentage of total mean).
    pub fn format_table(&self) -> String {
        let mut out = String::new();
        let tot = self.total.summary();
        let denom = tot.mean_ns;
        let _ = writeln!(
            out,
            "  {:<28} {:>9} {:>9} {:>9} {:>9} {:>8}",
            "step", "p50 (us)", "p95 (us)", "p99 (us)", "mean (us)", "% total"
        );
        for (i, name) in STEP_NAMES.iter().enumerate() {
            let s = self.steps[i].summary();
            let pct = if denom > 0.0 {
                (s.mean_ns / denom) * 100.0
            } else {
                0.0
            };
            let _ = writeln!(
                out,
                "  {:<28} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>7.1}%",
                name,
                s.p50 as f64 / 1_000.0,
                s.p95 as f64 / 1_000.0,
                s.p99 as f64 / 1_000.0,
                s.mean_ns / 1_000.0,
                pct,
            );
        }
        let label = format!("total (n={})", tot.count);
        let tot_pct = if denom > 0.0 { 100.0 } else { 0.0 };
        let _ = write!(
            out,
            "  {:<28} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>7.1}%",
            label,
            tot.p50 as f64 / 1_000.0,
            tot.p95 as f64 / 1_000.0,
            tot.p99 as f64 / 1_000.0,
            tot.mean_ns / 1_000.0,
            tot_pct,
        );
        out
    }
}

impl fmt::Display for LatencyBreakdown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_table())
    }
}

/// Single-writer lock-free atomic breakdown collector owned by one edge thread
/// or partition resident and merged on demand by readers.
pub struct AtomicLatencyBreakdown {
    steps: [AtomicBreakdownHistogram; STEP_COUNT],
    total: AtomicBreakdownHistogram,
    monotone_violations: AtomicU64,
    count: AtomicU64,
}

impl Default for AtomicLatencyBreakdown {
    fn default() -> AtomicLatencyBreakdown {
        AtomicLatencyBreakdown::new()
    }
}

impl fmt::Debug for AtomicLatencyBreakdown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicLatencyBreakdown")
            .field("count", &self.count.load(Ordering::Relaxed))
            .finish()
    }
}

impl AtomicLatencyBreakdown {
    /// Creates an empty collector with fixed bucket storage allocated up front.
    pub fn new() -> AtomicLatencyBreakdown {
        AtomicLatencyBreakdown {
            steps: std::array::from_fn(|_| AtomicBreakdownHistogram::new()),
            total: AtomicBreakdownHistogram::new(),
            monotone_violations: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Records one completed nine-stamp sample from the single owning thread.
    /// Never locks and never allocates.
    #[inline]
    pub fn record(&self, stamps: RequestStamps) {
        if !stamps.is_complete() {
            return;
        }
        if !stamps.is_monotonic() {
            let prev = self.monotone_violations.load(Ordering::Relaxed);
            self.monotone_violations
                .store(prev.wrapping_add(1), Ordering::Relaxed);
        }
        let intervals = stamps.intervals();
        for (hist, &dur) in self.steps.iter().zip(intervals.iter()) {
            hist.record(dur);
        }
        self.total.record(stamps.total());
        let prev = self.count.load(Ordering::Relaxed);
        self.count.store(prev.wrapping_add(1), Ordering::Release);
    }

    /// Merges every visible sample into `dst`.
    ///
    /// Synchronizes with the single `Ordering::Release` store at the end of
    /// [`Self::record`], so once the owning thread is quiescent every completed
    /// sample has all eight step histograms, sums, and violation counts
    /// visible. Exact cross-step conservation
    /// (`step_sum_nanos() == total_nanos()`) requires a quiescent collector,
    /// since a live writer updates the nine histograms one at a time without
    /// blocking.
    pub fn merge_into(&self, dst: &mut LatencyBreakdown) {
        let _ = self.count.load(Ordering::Acquire);
        for (src, out) in self.steps.iter().zip(dst.steps.iter_mut()) {
            src.merge_into(out);
        }
        self.total.merge_into(&mut dst.total);
        dst.monotone_violations += self.monotone_violations.load(Ordering::Relaxed);
    }
}

#[derive(Copy, Clone)]
struct ShardEntry {
    generation: u16,
    conn: u64,
    request: u64,
    stamps: RequestStamps,
}

struct StampShard {
    entries: Vec<ShardEntry>,
}

impl StampShard {
    fn new() -> StampShard {
        StampShard {
            entries: Vec::with_capacity(SHARD_CAP),
        }
    }

    #[inline]
    fn find(&self, generation: u16, conn: u64, request: u64) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.generation == generation && e.conn == conn && e.request == request)
    }
}

#[inline]
fn shard_index(generation: u16, conn: u64, request: u64) -> usize {
    let mut x = request ^ conn.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (u64::from(generation) << 48);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    ((x ^ (x >> 31)) as usize) & (SHARDS - 1)
}

/// Bounded, sharded, zero-hot-path-allocation in-flight request stamp table
/// attached to one edge port while `latency-breakdown` is enabled.
///
/// Keyed by `(generation, conn, request)` so `Token`, `Stamped`, `Request`,
/// `EdgeEvent`, and `Conn` stay completely unchanged in layout.
pub(crate) struct InFlightStamps {
    shards: Box<[CachePadded<Mutex<StampShard>>]>,
}

impl InFlightStamps {
    /// Pre-allocates all 64 cache-padded shards up front.
    pub(crate) fn new() -> Box<InFlightStamps> {
        let shards: Box<[CachePadded<Mutex<StampShard>>]> = (0..SHARDS)
            .map(|_| CachePadded::new(Mutex::new(StampShard::new())))
            .collect();
        Box::new(InFlightStamps { shards })
    }

    /// Inserts initial edge-side stamps (`read`, `decode`, `enqueue`) for an
    /// in-flight request. Silently skips if the shard is already at its bounded
    /// capacity (`SHARD_CAP`).
    pub(crate) fn insert(
        &self,
        generation: u16,
        conn: u64,
        request: u64,
        read: Nanos,
        decode: Nanos,
        enqueue: Nanos,
    ) {
        let idx = shard_index(generation, conn, request);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let stamps = RequestStamps {
            read,
            decode,
            enqueue,
            ..RequestStamps::default()
        };
        if let Some(pos) = shard.find(generation, conn, request) {
            shard.entries[pos].stamps = stamps;
            return;
        }
        if shard.entries.len() < SHARD_CAP {
            shard.entries.push(ShardEntry {
                generation,
                conn,
                request,
                stamps,
            });
        }
    }

    /// Removes an entry whose enqueue failed before entering the partition ring.
    pub(crate) fn remove(&self, generation: u16, conn: u64, request: u64) {
        let idx = shard_index(generation, conn, request);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = shard.find(generation, conn, request) {
            shard.entries.swap_remove(pos);
        }
    }

    /// Records step 3 (`dequeue_partition`) on the partition thread (write-once
    /// so a later request reusing the same ids cannot overwrite an already
    /// dequeued stamp).
    pub(crate) fn stamp_dequeue_partition(
        &self,
        generation: u16,
        conn: u64,
        request: u64,
        now: Nanos,
    ) {
        let idx = shard_index(generation, conn, request);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = shard.find(generation, conn, request)
            && shard.entries[pos].stamps.dequeue_partition == 0
        {
            shard.entries[pos].stamps.dequeue_partition = now;
        }
    }

    /// Records step 4 (`engine`) and step 5 (`reply_enqueue`) on the partition
    /// thread in a single shard lookup immediately before pushing the outcome
    /// onto the edge's outcome ring. If `engine` is `0` (direct refusal without
    /// engine release), `reply_enqueue` is used for both.
    pub(crate) fn stamp_engine_and_reply_enqueue(
        &self,
        generation: u16,
        conn: u64,
        request: u64,
        engine: Nanos,
        reply_enqueue: Nanos,
    ) {
        let idx = shard_index(generation, conn, request);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = shard.find(generation, conn, request) {
            let stamps = &mut shard.entries[pos].stamps;
            stamps.engine = if engine != 0 { engine } else { reply_enqueue };
            stamps.reply_enqueue = reply_enqueue;
        }
    }

    /// Removes the entry on the edge thread upon dequeuing the answer and
    /// records step 6 (`dequeue_edge`).
    pub(crate) fn take_dequeue_edge(
        &self,
        generation: u16,
        conn: u64,
        request: u64,
        now: Nanos,
    ) -> Option<RequestStamps> {
        let idx = shard_index(generation, conn, request);
        let mut shard = self.shards[idx]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let pos = shard.find(generation, conn, request)?;
        let mut stamps = shard.entries.swap_remove(pos).stamps;
        stamps.dequeue_edge = now;
        Some(stamps)
    }

    /// Drops any leftover entries from `generation` when a reusable resident
    /// port returns to the runtime pool.
    pub(crate) fn clear_generation(&self, generation: u16) {
        for shard in self.shards.iter() {
            let mut guard = shard.lock().unwrap_or_else(PoisonError::into_inner);
            guard.entries.retain(|e| e.generation != generation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_stamps_preserve_exact_sum_and_zero_violations() {
        let mut bd = LatencyBreakdown::new();
        let s = RequestStamps {
            read: 100,
            decode: 140,
            enqueue: 165,
            dequeue_partition: 365,
            engine: 465,
            reply_enqueue: 480,
            dequeue_edge: 730,
            encode: 775,
            write: 900,
        };
        assert!(s.is_complete());
        assert!(s.is_monotonic());
        assert_eq!(s.intervals(), [40, 25, 200, 100, 15, 250, 45, 125]);
        assert_eq!(s.total(), 800);

        bd.record(s);
        assert_eq!(bd.count(), 1);
        assert_eq!(bd.monotone_violations(), 0);
        assert_eq!(bd.step_sum_nanos(), 800);
        assert_eq!(bd.total_nanos(), 800);
        for (i, expected) in [40u64, 25, 200, 100, 15, 250, 45, 125].iter().enumerate() {
            assert_eq!(bd.step_summary(i).count, 1);
            assert_eq!(bd.step_summary(i).mean_ns, *expected as f64);
        }
    }

    #[test]
    fn non_monotonic_stamps_are_counted_as_violations() {
        let mut bd = LatencyBreakdown::new();
        let bad = RequestStamps {
            read: 100,
            decode: 120,
            enqueue: 110,
            dequeue_partition: 200,
            engine: 250,
            reply_enqueue: 260,
            dequeue_edge: 300,
            encode: 320,
            write: 350,
        };
        assert!(bad.is_complete());
        assert!(!bad.is_monotonic());
        bd.record(bad);
        assert_eq!(bd.count(), 1);
        assert_eq!(bd.monotone_violations(), 1);
    }

    #[test]
    fn delta_isolates_second_window_exactly() {
        let atomic = AtomicLatencyBreakdown::new();
        let warm = RequestStamps {
            read: 1_000,
            decode: 2_000,
            enqueue: 3_000,
            dequeue_partition: 13_000,
            engine: 15_000,
            reply_enqueue: 16_000,
            dequeue_edge: 26_000,
            encode: 28_000,
            write: 31_000,
        };
        for _ in 0..5 {
            atomic.record(warm);
        }
        let mut before = LatencyBreakdown::new();
        atomic.merge_into(&mut before);

        let measured = RequestStamps {
            read: 10_000,
            decode: 10_100,
            enqueue: 10_200,
            dequeue_partition: 11_200,
            engine: 11_700,
            reply_enqueue: 11_800,
            dequeue_edge: 12_800,
            encode: 13_000,
            write: 13_500,
        };
        for _ in 0..10 {
            atomic.record(measured);
        }
        let mut after = LatencyBreakdown::new();
        atomic.merge_into(&mut after);

        let diff = after.delta(&before);
        assert_eq!(diff.count(), 10);
        assert_eq!(diff.monotone_violations(), 0);
        assert_eq!(diff.total_nanos(), 10 * 3_500);
        assert_eq!(diff.step_sum_nanos(), diff.total_nanos());
        let table = diff.format_table();
        assert!(table.contains("read->decode"), "{table}");
        assert!(table.contains("enqueue->dequeue_part"), "{table}");
        assert!(table.contains("reply_enqueue->dequeue_edge"), "{table}");
        assert!(table.contains("total (n=10)"), "{table}");
    }

    #[test]
    fn in_flight_stamps_round_trips_and_clears_generation() {
        let table = InFlightStamps::new();
        table.insert(1, 7, 42, 10, 20, 30);
        table.stamp_dequeue_partition(1, 7, 42, 40);
        table.stamp_engine_and_reply_enqueue(1, 7, 42, 50, 60);
        let taken = table.take_dequeue_edge(1, 7, 42, 70).unwrap();
        assert_eq!(taken.read, 10);
        assert_eq!(taken.decode, 20);
        assert_eq!(taken.enqueue, 30);
        assert_eq!(taken.dequeue_partition, 40);
        assert_eq!(taken.engine, 50);
        assert_eq!(taken.reply_enqueue, 60);
        assert_eq!(taken.dequeue_edge, 70);
        assert!(table.take_dequeue_edge(1, 7, 42, 80).is_none());

        table.insert(2, 1, 1, 1, 2, 3);
        table.insert(3, 1, 1, 1, 2, 3);
        table.clear_generation(2);
        assert!(table.take_dequeue_edge(2, 1, 1, 4).is_none());
        assert!(table.take_dequeue_edge(3, 1, 1, 4).is_some());
    }

    #[test]
    fn stamp_dequeue_partition_is_write_once() {
        let table = InFlightStamps::new();
        table.insert(1, 7, 42, 10, 20, 30);
        table.stamp_dequeue_partition(1, 7, 42, 40);
        table.stamp_dequeue_partition(1, 7, 42, 99);
        table.stamp_engine_and_reply_enqueue(1, 7, 42, 50, 60);
        let mut taken = table.take_dequeue_edge(1, 7, 42, 70).unwrap();
        taken.encode = 80;
        taken.write = 90;
        assert_eq!(taken.dequeue_partition, 40);
        assert!(taken.is_monotonic());
    }

    #[test]
    fn atomic_histogram_handles_sum_lo_carry_through_merge_and_delta() {
        let atomic = AtomicBreakdownHistogram::new();
        let first = u64::MAX - 25;
        let second = 100;
        atomic.record(first);
        assert_eq!(atomic.sum_seq.load(Ordering::Relaxed), 0);

        let mut before = BreakdownHistogram::new();
        atomic.merge_into(&mut before);
        assert_eq!(before.count(), 1);
        assert_eq!(before.sum_nanos(), u128::from(first));

        atomic.record(second);
        assert_eq!(atomic.sum_seq.load(Ordering::Relaxed), 2);

        let mut after = BreakdownHistogram::new();
        atomic.merge_into(&mut after);
        assert_eq!(after.count(), 2);
        assert_eq!(after.sum_nanos(), u128::from(first) + u128::from(second));

        let diff = after.delta(&before);
        assert_eq!(diff.count(), 1);
        assert_eq!(diff.sum_nanos(), u128::from(second));
    }
}
