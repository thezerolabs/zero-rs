//! Range deletions: canonical validation, coalescing, clipping, subtraction, span overlap checks,
//! and streaming single-file cuts.
//!
//! Every range deletion is half-open `[start, end)` within one table: `start` begins with its
//! two-byte big-endian table id, and `end` either belongs to the same table or is the two-byte id
//! of the immediately following table (`start < end`). Within a single table, canonical ranges are
//! strictly sorted and non-touching (`end_i < start_{i+1}`), matching the run file format. Ranges
//! from adjacent tables are never coalesced across a table boundary even when `end_i == start_{i+1}`.

use crate::block::Op;
use crate::format::{FileId, FormatError, KEY_MAX, Settings, table_of};
use crate::run::{Blocks, BuiltRun, Run, RunBuilder, RunError, RunSpec};

/// A half-open key range `[start, end)`, unbounded where either end is `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyRange {
    /// Inclusive lower bound, or unbounded below.
    pub start: Option<Vec<u8>>,
    /// Exclusive upper bound, or unbounded above.
    pub end: Option<Vec<u8>>,
}

impl KeyRange {
    /// The unbounded range covering all keys.
    pub fn all() -> KeyRange {
        KeyRange {
            start: None,
            end: None,
        }
    }

    /// A half-open range with the given optional bounds.
    pub fn new(start: Option<Vec<u8>>, end: Option<Vec<u8>>) -> KeyRange {
        KeyRange { start, end }
    }

    /// Whether `key` lies inside `[start, end)`.
    pub fn contains(&self, key: &[u8]) -> bool {
        self.start.as_deref().is_none_or(|s| key >= s)
            && self.end.as_deref().is_none_or(|e| key < e)
    }

    /// Whether the span `[first, last]` (or `[first, last)` when `last_exclusive` is true) shares
    /// at least one key position with this range.
    pub fn overlaps_span(&self, first: &[u8], last: &[u8], last_exclusive: bool) -> bool {
        let after_start = self
            .start
            .as_deref()
            .is_none_or(|s| last > s || (!last_exclusive && last == s));
        let before_end = self.end.as_deref().is_none_or(|e| first < e);
        after_start && before_end
    }

    /// Whether the span `[first, last]` (or `[first, last)` when `last_exclusive` is true) lies
    /// completely inside `[start, end)`.
    pub fn contains_span(&self, first: &[u8], last: &[u8], last_exclusive: bool) -> bool {
        let after_start = self.start.as_deref().is_none_or(|s| first >= s);
        let before_end = self
            .end
            .as_deref()
            .is_none_or(|e| last < e || (last_exclusive && last == e));
        after_start && before_end
    }

    /// Intersects `[s, e)` with this range, returning `None` if the result is empty.
    pub fn clip_pair(&self, s: &[u8], e: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let lo = match self.start.as_deref() {
            Some(lo) if lo > s => lo,
            _ => s,
        };
        let hi = match self.end.as_deref() {
            Some(hi) if hi < e => hi,
            _ => e,
        };
        (lo < hi).then(|| (lo.to_vec(), hi.to_vec()))
    }
}

/// Validates a single range deletion `[start, end)` and returns its table id.
pub fn validate_range(start: &[u8], end: &[u8]) -> Result<u16, FormatError> {
    let refused = |why| FormatError::Refused {
        what: "a range",
        why,
    };
    let table = table_of(start).ok_or_else(|| refused("it is shorter than a table's id"))?;
    if start.len() > KEY_MAX || end.len() > KEY_MAX {
        return Err(refused("a key is longer than the format's"));
    }
    if start >= end {
        return Err(refused("it does not end after it starts"));
    }
    let next = table.checked_add(1).map(u16::to_be_bytes);
    if table_of(end) != Some(table) && next.is_none_or(|n| end != n.as_slice()) {
        return Err(refused("it ends past its table"));
    }
    Ok(table)
}

/// Sorts and coalesces overlapping or touching ranges within the same table, dropping any empty
/// ranges (`start >= end`). Ranges from different tables are kept separate so no range crosses a
/// table boundary.
pub fn coalesce(mut ranges: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<(Vec<u8>, Vec<u8>)> {
    ranges.retain(|(s, e)| s < e);
    ranges.sort_unstable();
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        let t = table_of(&s);
        if let Some((ls, le)) = out.last_mut()
            && table_of(ls) == t
            && *le >= s
        {
            if e > *le {
                *le = e;
            }
            continue;
        }
        out.push((s, e));
    }
    out
}

/// Clips sorted ranges to `[start, end)` and returns them coalesced per table.
pub fn clip(
    ranges: &[(Vec<u8>, Vec<u8>)],
    start: Option<&[u8]>,
    end: Option<&[u8]>,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let kr = KeyRange {
        start: start.map(ToOwned::to_owned),
        end: end.map(ToOwned::to_owned),
    };
    let mut out = Vec::new();
    for (s, e) in ranges {
        if let Some(pair) = kr.clip_pair(s, e) {
            out.push(pair);
        }
    }
    coalesce(out)
}

/// Subtracts `erased` from `ranges`. Both inputs must be sorted and non-overlapping (as produced
/// by [`coalesce`]); the output preserves per-table validity and strict non-touching gaps.
pub fn subtract(
    ranges: &[(Vec<u8>, Vec<u8>)],
    erased: &[(Vec<u8>, Vec<u8>)],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    if ranges.is_empty() || erased.is_empty() {
        return ranges.to_vec();
    }
    let mut out = Vec::with_capacity(ranges.len());
    let mut j = 0usize;
    for (s, e) in ranges {
        if s >= e {
            continue;
        }
        while j < erased.len() && erased[j].1.as_slice() <= s.as_slice() {
            j += 1;
        }
        let mut cur = s.as_slice();
        let mut k = j;
        while k < erased.len() && erased[k].0.as_slice() < e.as_slice() {
            let (es, ee) = (erased[k].0.as_slice(), erased[k].1.as_slice());
            if es > cur {
                out.push((cur.to_vec(), es.to_vec()));
            }
            if ee >= e.as_slice() {
                cur = e.as_slice();
                break;
            }
            cur = ee;
            k += 1;
        }
        if cur < e.as_slice() {
            out.push((cur.to_vec(), e.clone()));
        }
    }
    out
}

/// Whether `key` is covered by any range in `sorted` (a coalesced slice of `[start, end)`).
pub fn covers(sorted: &[(Vec<u8>, Vec<u8>)], key: &[u8]) -> bool {
    let i = sorted.partition_point(|(s, _)| s.as_slice() <= key);
    i > 0 && key < sorted[i - 1].1.as_slice()
}

/// Whether two spans `[a_first, a_last]` / `[a_first, a_last)` and `[b_first, b_last]` /
/// `[b_first, b_last)` overlap.
pub fn spans_overlap(
    a_first: &[u8],
    a_last: &[u8],
    a_exclusive: bool,
    b_first: &[u8],
    b_last: &[u8],
    b_exclusive: bool,
) -> bool {
    let a_before_b = a_last < b_first || (a_exclusive && a_last == b_first);
    let b_before_a = b_last < a_first || (b_exclusive && b_last == a_first);
    !(a_before_b || b_before_a)
}

/// Whether a file span `[first, last]` (or `[first, last)` when `last_exclusive`) lies wholly
/// inside the union of `coalesced` range deletions (including contiguous ranges meeting at a table
/// boundary).
pub fn span_wholly_inside(
    first: &[u8],
    last: &[u8],
    last_exclusive: bool,
    coalesced: &[(Vec<u8>, Vec<u8>)],
) -> bool {
    if coalesced.is_empty() {
        return false;
    }
    let idx = coalesced.partition_point(|(s, _)| s.as_slice() <= first);
    if idx == 0 {
        return false;
    }
    let mut i = idx - 1;
    let mut covered_end = coalesced[i].1.as_slice();
    if first >= covered_end {
        return false;
    }
    while i + 1 < coalesced.len() && coalesced[i + 1].0.as_slice() == covered_end {
        i += 1;
        covered_end = coalesced[i].1.as_slice();
    }
    last < covered_end || (last_exclusive && last == covered_end)
}

/// Whether a file span `[first, last]` (or `[first, last)` when `last_exclusive`) overlaps any
/// range in `coalesced`.
pub fn span_overlaps_any(
    first: &[u8],
    last: &[u8],
    last_exclusive: bool,
    coalesced: &[(Vec<u8>, Vec<u8>)],
) -> bool {
    let i = coalesced.partition_point(|(_, e)| e.as_slice() <= first);
    coalesced
        .get(i)
        .is_some_and(|(s, e)| spans_overlap(first, last, last_exclusive, s, e, true))
}

/// Amortized O(1) forward cursor checking membership in a coalesced slice of range deletions for
/// keys visited in non-decreasing order.
#[derive(Clone, Copy, Debug)]
pub struct RangeCursor<'a> {
    ranges: &'a [(Vec<u8>, Vec<u8>)],
    idx: usize,
}

impl<'a> RangeCursor<'a> {
    /// A cursor starting at the beginning of `ranges`.
    pub fn new(ranges: &'a [(Vec<u8>, Vec<u8>)]) -> RangeCursor<'a> {
        RangeCursor { ranges, idx: 0 }
    }

    /// Whether `key` is covered by any range in `ranges`. Callers must advance `key` in
    /// non-decreasing order.
    pub fn covers(&mut self, key: &[u8]) -> bool {
        while self.idx < self.ranges.len() && self.ranges[self.idx].1.as_slice() <= key {
            self.idx += 1;
        }
        self.idx < self.ranges.len() && self.ranges[self.idx].0.as_slice() <= key
    }
}

/// How an existing file relates to a set of range deletions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EraseAction {
    /// No key or range deletion in the file overlaps the erasure; leave untouched.
    Keep,
    /// Every key and range deletion lies strictly inside the erasure; drop without rewriting.
    Drop,
    /// Part of the file overlaps the erasure; rewrite excluding the erased range(s).
    Cut,
}

/// Classifies a file span against coalesced `erased` ranges.
pub fn classify_span(
    first: &[u8],
    last: &[u8],
    last_exclusive: bool,
    erased: &[(Vec<u8>, Vec<u8>)],
) -> EraseAction {
    if !span_overlaps_any(first, last, last_exclusive, erased) {
        EraseAction::Keep
    } else if span_wholly_inside(first, last, last_exclusive, erased) {
        EraseAction::Drop
    } else {
        EraseAction::Cut
    }
}

/// Outcome of streaming-cutting one run file against a set of range deletions.
#[derive(Debug)]
pub struct CutOutcome {
    /// The surviving run file, or `None` if every point entry and range deletion was erased.
    pub built: Option<BuiltRun>,
    /// The surviving range deletions carried by `built` (empty when `built` is `None`).
    pub ranges: Vec<(Vec<u8>, Vec<u8>)>,
    /// Point entries read from the source file.
    pub entries_read: u64,
    /// Point entries dropped because they fell inside an erased range.
    pub entries_dropped: u64,
}

/// One run's contribution when resolving a single key: its optional point entry and whether a
/// range deletion in that same run covers the key.
pub(crate) type RunKeyInput<'a> = (Option<(Op, &'a [u8])>, bool);

/// Rewrites `run` (read via `blocks`) into a single new file `out_id` at `level`, removing every
/// point entry covered by `erased` and subtracting `erased` from `run`'s own range deletions.
///
/// Streams data blocks one at a time via [`Run::cursor`]. Returns `built: None` when nothing
/// survives.
#[allow(clippy::too_many_arguments)]
pub fn cut_run(
    run: &Run,
    blocks: &(impl Blocks + ?Sized),
    out_id: FileId,
    level: u8,
    last_level: bool,
    erased: &[(Vec<u8>, Vec<u8>)],
    settings: &Settings,
    capacity: usize,
) -> Result<CutOutcome, RunError> {
    let erased = coalesce(erased.to_vec());
    let surviving_ranges = subtract(run.ranges(), &erased);
    let footer = run.footer();
    let spec = RunSpec {
        id: out_id,
        level,
        last_level,
        last: true,
        first_position: footer.first_position,
        last_position: footer.last_position,
        inputs: vec![footer.id],
    };
    let mut builder = RunBuilder::with_capacity(spec, settings, capacity);
    let mut rc = RangeCursor::new(&erased);
    let mut entries_read = 0u64;
    let mut entries_dropped = 0u64;

    for item in run.cursor(blocks, &[])? {
        let entry = item?;
        entries_read += 1;
        if rc.covers(&entry.key) {
            entries_dropped += 1;
            continue;
        }
        builder.add(entry.op, &entry.key, &entry.value)?;
    }
    for (s, e) in &surviving_ranges {
        builder.add_range(s, e)?;
    }

    if builder.is_empty() {
        return Ok(CutOutcome {
            built: None,
            ranges: Vec::new(),
            entries_read,
            entries_dropped,
        });
    }
    let built = builder.finish()?;
    Ok(CutOutcome {
        built: Some(built),
        ranges: surviving_ranges,
        entries_read,
        entries_dropped,
    })
}

/// Folds a counter operand or base value slice into an accumulator of `lanes` little-endian `i128`
/// counters using wrapping addition.
pub(crate) fn fold_counter(acc: &mut [i128; 4], lanes: usize, bytes: &[u8]) {
    let mut tmp = [0i128; 4];
    zr_core::counter_lanes(bytes, &mut tmp[..lanes]);
    for i in 0..lanes {
        acc[i] = acc[i].wrapping_add(tmp[i]);
    }
}

/// Encodes `lanes` little-endian `i128` counter values to `lanes * 16` bytes.
pub(crate) fn encode_counter(acc: &[i128; 4], lanes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(lanes * 16);
    encode_counter_into(acc, lanes, &mut out);
    out
}

/// Encodes `lanes` little-endian `i128` counter values into `out`, clearing `out`
/// first without allocating when `out` already has capacity for `lanes * 16` bytes.
pub(crate) fn encode_counter_into(acc: &[i128; 4], lanes: usize, out: &mut Vec<u8>) {
    out.clear();
    for &v in &acc[..lanes] {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// Resolves a single key across input runs ordered from newest (`0`) to oldest (`len - 1`).
///
/// Within each run, a point entry is strictly newer than any range deletion in that same run
/// covering the key. Returns `(resolved_entry, cancelled_count)` where `cancelled_count` counts
/// point entries overwritten, deleted, killed by a range deletion, or folded into another entry
/// of the same key.
pub(crate) fn resolve_key(
    lanes: usize,
    drop_tombstones: bool,
    covered_by_retained_range: bool,
    runs: &[RunKeyInput<'_>],
) -> (Option<(Op, Vec<u8>)>, u64) {
    let total_entries = runs.iter().filter(|(e, _)| e.is_some()).count() as u64;
    let mut acc: Option<[i128; 4]> = None;
    let mut winner: Option<(Op, Vec<u8>)> = None;

    for &(entry, range_del) in runs {
        if let Some((op, val)) = entry {
            match op {
                Op::Put => {
                    if lanes > 0 {
                        if let Some(mut sum) = acc {
                            fold_counter(&mut sum, lanes, val);
                            winner = Some((Op::Put, encode_counter(&sum, lanes)));
                        } else {
                            winner = Some((Op::Put, val.to_vec()));
                        }
                    } else {
                        winner = Some((Op::Put, val.to_vec()));
                    }
                    acc = None;
                    break;
                }
                Op::Delete => {
                    if let Some(sum) = acc {
                        winner = Some((Op::Put, encode_counter(&sum, lanes)));
                        acc = None;
                    } else if !drop_tombstones && !covered_by_retained_range {
                        winner = Some((Op::Delete, Vec::new()));
                    }
                    break;
                }
                Op::Add => {
                    let sum = acc.get_or_insert([0i128; 4]);
                    if lanes > 0 {
                        fold_counter(sum, lanes, val);
                    }
                }
            }
        }
        if range_del {
            if let Some(sum) = acc {
                winner = Some((Op::Put, encode_counter(&sum, lanes)));
                acc = None;
            }
            break;
        }
    }

    if let Some(sum) = acc {
        let op = if drop_tombstones { Op::Put } else { Op::Add };
        winner = Some((op, encode_counter(&sum, lanes)));
    }

    let kept = u64::from(matches!(winner, Some((Op::Put | Op::Add, _))));
    // Every point entry that did not survive as a live value cancelled (overwritten, deleted,
    // dropped by a range deletion, or folded into a single counter entry).
    let cancelled = total_entries.saturating_sub(kept);
    (winner, cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(t: u16, n: u64) -> Vec<u8> {
        let mut v = t.to_be_bytes().to_vec();
        v.extend_from_slice(&n.to_be_bytes());
        v
    }

    #[test]
    fn coalesce_merges_within_table_only() {
        let t2 = 2u16.to_be_bytes().to_vec();
        let got = coalesce(vec![
            (k(1, 5), k(1, 10)),
            (k(1, 10), k(1, 20)),
            (k(1, 15), t2.clone()),
            (t2.clone(), k(2, 5)),
            (k(2, 10), k(2, 10)),
        ]);
        assert_eq!(got, vec![(k(1, 5), t2.clone()), (t2, k(2, 5))]);
    }

    #[test]
    fn subtract_preserves_gaps_and_splits_ranges() {
        let base = vec![(k(1, 0), k(1, 100)), (k(1, 200), k(1, 300))];
        let del = vec![
            (k(1, 10), k(1, 20)),
            (k(1, 50), k(1, 210)),
            (k(1, 290), k(1, 400)),
        ];
        assert_eq!(
            subtract(&base, &del),
            vec![
                (k(1, 0), k(1, 10)),
                (k(1, 20), k(1, 50)),
                (k(1, 210), k(1, 290)),
            ]
        );
    }

    #[test]
    fn span_wholly_inside_handles_adjacent_table_ranges_and_exclusivity() {
        let t2 = 2u16.to_be_bytes().to_vec();
        let t3 = 3u16.to_be_bytes().to_vec();
        let erased = vec![(k(1, 0), t2.clone()), (t2, t3.clone())];
        assert!(span_wholly_inside(&k(1, 5), &k(2, 99), false, &erased));
        assert!(span_wholly_inside(&k(1, 5), &t3, true, &erased));
        assert!(!span_wholly_inside(&k(1, 5), &t3, false, &erased));
        assert_eq!(
            classify_span(&k(1, 0), &k(1, 10), true, &[(k(1, 0), k(1, 10))]),
            EraseAction::Drop
        );
        assert_eq!(
            classify_span(&k(1, 0), &k(1, 10), false, &[(k(1, 0), k(1, 10))]),
            EraseAction::Cut
        );
    }

    #[test]
    fn resolve_key_orders_point_newer_than_same_run_range_delete() {
        let five = 5i128.to_le_bytes();
        let hundred = 100i128.to_le_bytes();
        // Run 0 has Add(5) AND a range deletion; run 1 has Put(100).
        // Add(5) is newer than run 0's range deletion, which kills run 1's Put(100).
        let (out, cancelled) = resolve_key(
            1,
            false,
            true,
            &[
                (Some((Op::Add, &five)), true),
                (Some((Op::Put, &hundred)), false),
            ],
        );
        assert_eq!(out, Some((Op::Put, five.to_vec())));
        assert_eq!(cancelled, 1);

        // Run 0 has Add(5), run 1 has Delete, run 2 has Add(100).
        let (out, cancelled) = resolve_key(
            1,
            false,
            false,
            &[
                (Some((Op::Add, &five)), false),
                (Some((Op::Delete, &[])), false),
                (Some((Op::Add, &hundred)), false),
            ],
        );
        assert_eq!(out, Some((Op::Put, five.to_vec())));
        assert_eq!(cancelled, 2);
    }
}
