//! A latency histogram with fixed memory and about 3% resolution.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

/// Buckets per power of two.
const SUB: u64 = 32;
const SUB_BITS: u32 = 5;
/// Values below `SUB` get a bucket each; above that, each power of two is
/// split into `SUB` buckets.
const BUCKETS: usize = ((64 - SUB_BITS as usize) + 1) * SUB as usize;

/// Percentiles and maximum read from a [`Histogram`], usually in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Latency {
    /// The number of values recorded.
    pub count: u64,
    /// The 50th percentile (median), or 0 when empty.
    pub p50: u64,
    /// The 99th percentile, or 0 when empty.
    pub p99: u64,
    /// The 99.9th percentile, or 0 when empty.
    pub p999: u64,
    /// The largest value recorded, or 0 when empty.
    pub max: u64,
}

/// Counts values (usually nanoseconds) in buckets whose width grows with the
/// value, so that any value up to `u64::MAX` is recorded to within about 3%.
///
/// Recording is a few instructions and never allocates.
#[derive(Clone, PartialEq, Eq)]
pub struct Histogram {
    counts: Box<[u64; BUCKETS]>,
    total: u64,
    max: u64,
    min: u64,
    sum: u128,
}

fn zero_buckets() -> Box<[u64; BUCKETS]> {
    vec![0u64; BUCKETS]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!("allocated BUCKETS entries"))
}

fn zero_atomic_buckets() -> Box<[AtomicU64; BUCKETS]> {
    let mut buckets = Vec::with_capacity(BUCKETS);
    buckets.resize_with(BUCKETS, || AtomicU64::new(0));
    buckets
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!("allocated BUCKETS entries"))
}

fn bucket(v: u64) -> usize {
    if v < SUB {
        return v as usize;
    }
    let e = 63 - v.leading_zeros();
    let sub = (v >> (e - SUB_BITS)) & (SUB - 1);
    ((e - SUB_BITS + 1) as u64 * SUB + sub) as usize
}

/// The smallest value that falls in bucket `i`.
fn lower(i: usize) -> u64 {
    let i = i as u64;
    if i < SUB {
        return i;
    }
    let e = (i / SUB) as u32 + SUB_BITS - 1;
    let sub = i % SUB;
    (1u64 << e) | (sub << (e - SUB_BITS))
}

/// The largest value that falls in bucket `i`.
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

impl fmt::Debug for Histogram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.summary();
        f.debug_struct("Histogram")
            .field("count", &s.count)
            .field("min", &self.min())
            .field("p50", &s.p50)
            .field("p99", &s.p99)
            .field("p999", &s.p999)
            .field("max", &s.max)
            .finish()
    }
}

impl Default for Histogram {
    fn default() -> Histogram {
        Histogram::new()
    }
}

impl Histogram {
    /// An empty histogram.
    pub fn new() -> Histogram {
        Histogram {
            counts: zero_buckets(),
            total: 0,
            max: 0,
            min: u64::MAX,
            sum: 0,
        }
    }

    /// Records one value.
    #[inline]
    pub fn record(&mut self, value: u64) {
        self.counts[bucket(value)] += 1;
        self.total += 1;
        self.sum += value as u128;
        if value > self.max {
            self.max = value;
        }
        if value < self.min {
            self.min = value;
        }
    }

    /// The number of values recorded.
    pub fn count(&self) -> u64 {
        self.total
    }

    /// The largest value recorded, or 0.
    pub fn max(&self) -> u64 {
        self.max
    }

    /// The smallest value recorded, or 0.
    pub fn min(&self) -> u64 {
        if self.total == 0 { 0 } else { self.min }
    }

    /// The mean of the values recorded, or 0.
    pub fn mean(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.sum as f64 / self.total as f64
        }
    }

    /// The value at or below which the fraction `q` (0 to 1) of the recorded
    /// values fall, to the histogram's resolution. Returns 0 when empty.
    pub fn quantile(&self, q: f64) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let q = q.clamp(0.0, 1.0);
        let rank = ((q * self.total as f64).ceil() as u64).clamp(1, self.total);
        let mut seen = 0;
        for (i, c) in self.counts.iter().enumerate() {
            seen += c;
            if seen >= rank {
                return upper(i).min(self.max);
            }
        }
        self.max
    }

    /// Returns p50, p99, p99.9, the maximum and the count in a single pass
    /// over the buckets. Returns all zeros when empty.
    pub fn summary(&self) -> Latency {
        if self.total == 0 {
            return Latency::default();
        }
        let rank = |q: f64| ((q * self.total as f64).ceil() as u64).clamp(1, self.total);
        let (r50, r99, r999) = (rank(0.5), rank(0.99), rank(0.999));
        let (mut p50, mut p99, mut p999) = (self.max, self.max, self.max);
        let (mut got50, mut got99) = (false, false);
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
            if !got99 && seen >= r99 {
                p99 = v;
                got99 = true;
            }
            if seen >= r999 {
                p999 = v;
                break;
            }
        }
        Latency {
            count: self.total,
            p50,
            p99,
            p999,
            max: self.max,
        }
    }

    /// Adds everything recorded in `other`.
    pub fn merge(&mut self, other: &Histogram) {
        for (a, b) in self.counts.iter_mut().zip(other.counts.iter()) {
            *a += b;
        }
        self.total += other.total;
        self.sum += other.sum;
        self.max = self.max.max(other.max);
        self.min = self.min.min(other.min);
    }

    /// Forgets everything recorded.
    pub fn clear(&mut self) {
        self.counts.fill(0);
        self.total = 0;
        self.max = 0;
        self.min = u64::MAX;
        self.sum = 0;
    }
}

/// A [`Histogram`] written by one thread and read from any thread without
/// locks or allocation on the recording path.
///
/// Only the owning thread may call [`AtomicHistogram::record`]: each counter
/// update uses a relaxed load and store rather than an atomic
/// read-modify-write, so concurrent writers would lose samples. Any thread may
/// read a consistent snapshot once it synchronises with the writer (for
/// instance by receiving a published answer); a snapshot taken concurrently
/// with recording sums its total from the bucket counts it observes.
pub struct AtomicHistogram {
    counts: Box<[AtomicU64; BUCKETS]>,
    total: AtomicU64,
    max: AtomicU64,
    min: AtomicU64,
    sum_lo: AtomicU64,
    sum_hi: AtomicU64,
}

impl Default for AtomicHistogram {
    fn default() -> AtomicHistogram {
        AtomicHistogram::new()
    }
}

impl fmt::Debug for AtomicHistogram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AtomicHistogram")
            .field(&self.summary())
            .finish()
    }
}

impl AtomicHistogram {
    /// An empty histogram with all bucket storage allocated up front.
    pub fn new() -> AtomicHistogram {
        AtomicHistogram {
            counts: zero_atomic_buckets(),
            total: AtomicU64::new(0),
            max: AtomicU64::new(0),
            min: AtomicU64::new(u64::MAX),
            sum_lo: AtomicU64::new(0),
            sum_hi: AtomicU64::new(0),
        }
    }

    /// Records one value. Must be called only by the thread that owns this
    /// histogram. Never locks and never allocates.
    #[inline]
    pub fn record(&self, value: u64) {
        let relaxed = Ordering::Relaxed;
        if value > self.max.load(relaxed) {
            self.max.store(value, relaxed);
        }
        if value < self.min.load(relaxed) {
            self.min.store(value, relaxed);
        }
        let lo = self.sum_lo.load(relaxed);
        let (next, carry) = lo.overflowing_add(value);
        self.sum_lo.store(next, relaxed);
        if carry {
            let hi = self.sum_hi.load(relaxed);
            self.sum_hi.store(hi.wrapping_add(1), relaxed);
        }
        let slot = &self.counts[bucket(value)];
        slot.store(slot.load(relaxed).wrapping_add(1), relaxed);
        let total = self.total.load(relaxed);
        self.total.store(total.wrapping_add(1), relaxed);
    }

    /// The number of values recorded so far.
    #[inline]
    pub fn count(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// Adds every sample currently visible in this histogram into `dst`,
    /// without allocating.
    pub fn merge_into(&self, dst: &mut Histogram) {
        let relaxed = Ordering::Relaxed;
        let mut added = 0u64;
        let mut lowest: Option<usize> = None;
        let mut highest = 0usize;
        for (i, slot) in self.counts.iter().enumerate() {
            let c = slot.load(relaxed);
            if c != 0 {
                dst.counts[i] += c;
                added += c;
                if lowest.is_none() {
                    lowest = Some(i);
                }
                highest = i;
            }
        }
        if added == 0 {
            return;
        }
        dst.total += added;
        let max = self.max.load(relaxed);
        let min = self.min.load(relaxed);
        let (mut hi, mut lo) = (0u64, 0u64);
        for _ in 0..4 {
            let h1 = self.sum_hi.load(relaxed);
            let l = self.sum_lo.load(relaxed);
            let h2 = self.sum_hi.load(relaxed);
            hi = h2;
            lo = l;
            if h1 == h2 {
                break;
            }
        }
        dst.sum = dst
            .sum
            .wrapping_add((u128::from(hi) << 64) | u128::from(lo));
        let high_low = lower(highest);
        let eff_max = max.max(high_low);
        dst.max = dst.max.max(eff_max);
        let low_idx = lowest.unwrap_or(0);
        let low_bound = upper(low_idx).min(eff_max);
        dst.min = dst.min.min(if min <= low_bound {
            min
        } else {
            lower(low_idx)
        });
    }

    /// Copies the samples currently visible in this histogram into a plain
    /// [`Histogram`].
    pub fn snapshot(&self) -> Histogram {
        let mut out = Histogram::new();
        self.merge_into(&mut out);
        out
    }

    /// Computes p50, p99, p99.9, the maximum and the count from a snapshot.
    pub fn summary(&self) -> Latency {
        self.snapshot().summary()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_lands_in_a_bucket_that_contains_it() {
        let mut prev = 0;
        for v in (0..4096u64).chain([u64::MAX, u64::MAX / 3, 1 << 40, (1 << 40) + 12345]) {
            let b = bucket(v);
            assert!(b < BUCKETS);
            assert!(lower(b) <= v, "value {v} below its bucket's lower bound");
            assert!(upper(b) >= v, "value {v} above its bucket's upper bound");
            if b > 0 {
                assert_eq!(upper(b - 1) + 1, lower(b), "gap before bucket {b}");
                assert!(upper(b - 1) < v, "value {v} fits the bucket below");
            }
            if v < 4096 {
                assert!(b >= prev);
                prev = b;
            }
        }
        assert_eq!(bucket(0), 0);
        assert_eq!(lower(0), 0);
        assert_eq!(bucket(u64::MAX), BUCKETS - 1);
        assert_eq!(upper(BUCKETS - 1), u64::MAX);
    }

    #[test]
    fn quantiles_are_within_resolution() {
        let mut h = Histogram::new();
        assert_eq!(h.summary(), Latency::default());
        for v in 1..=100_000u64 {
            h.record(v);
        }
        assert_eq!(h.count(), 100_000);
        assert_eq!(h.min(), 1);
        assert_eq!(h.max(), 100_000);
        assert!((h.mean() - 50_000.5).abs() < 1e-6);
        for (q, exact) in [(0.5, 50_000.0), (0.99, 99_000.0), (0.999, 99_900.0)] {
            let got = h.quantile(q) as f64;
            assert!((got - exact).abs() / exact < 0.04, "q{q}: {got} vs {exact}");
        }
        let s = h.summary();
        assert_eq!(s.count, 100_000);
        assert_eq!(s.p50, h.quantile(0.5));
        assert_eq!(s.p99, h.quantile(0.99));
        assert_eq!(s.p999, h.quantile(0.999));
        assert_eq!(s.max, h.max());
        assert_eq!(h.quantile(1.0), 100_000);
        assert_eq!(h.quantile(0.0), 1);
    }

    #[test]
    fn summary_matches_quantile_for_small_and_zero_samples() {
        for samples in [
            vec![],
            vec![0],
            vec![42],
            vec![0, 0, 0],
            vec![10, 10_000],
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            vec![u64::MAX, u64::MAX],
        ] {
            let mut h = Histogram::new();
            for v in &samples {
                h.record(*v);
            }
            assert_eq!(
                h.summary(),
                Latency {
                    count: samples.len() as u64,
                    p50: h.quantile(0.5),
                    p99: h.quantile(0.99),
                    p999: h.quantile(0.999),
                    max: h.max(),
                },
                "samples {samples:?}"
            );
        }
    }

    #[test]
    fn merge_and_clear() {
        let mut a = Histogram::new();
        let mut b = Histogram::new();
        a.record(10);
        b.record(1000);
        a.merge(&b);
        assert_eq!(a.count(), 2);
        assert_eq!(a.max(), 1000);
        assert_eq!(a.min(), 10);
        a.clear();
        assert_eq!(a.count(), 0);
        assert_eq!(a.quantile(0.5), 0);
        assert_eq!(a.min(), 0);
        assert_eq!(a.summary(), Latency::default());
    }

    #[test]
    fn atomic_histogram_matches_plain_and_merges_across_threads() {
        use std::sync::Arc;

        let a = Arc::new(AtomicHistogram::new());
        let b = Arc::new(AtomicHistogram::new());
        assert_eq!(a.count(), 0);
        assert_eq!(a.summary(), Latency::default());

        let (a_w, b_w) = (a.clone(), b.clone());
        let t1 = std::thread::spawn(move || {
            for v in [0u64, 1, 31, 32, 500, u64::MAX] {
                a_w.record(v);
            }
        });
        let t2 = std::thread::spawn(move || {
            for v in 1..=1_000u64 {
                b_w.record(v * 100);
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let mut expected = Histogram::new();
        for v in [0u64, 1, 31, 32, 500, u64::MAX] {
            expected.record(v);
        }
        assert_eq!(a.snapshot(), expected);
        assert_eq!(a.count(), 6);

        let mut expected_b = Histogram::new();
        for v in 1..=1_000u64 {
            expected_b.record(v * 100);
        }
        assert_eq!(b.snapshot(), expected_b);

        let mut merged = Histogram::new();
        a.merge_into(&mut merged);
        b.merge_into(&mut merged);
        expected.merge(&expected_b);
        assert_eq!(merged, expected);
        assert_eq!(merged.summary(), expected.summary());
    }
}
