//! Level sizing, deterministic merge selection, and manifest-only move checks.
//!
//! Level 0 triggers a merge once it holds at least `level0_runs` files (or
//! when forced by a hard-bound wait at `l0_stop`). Level 1 targets
//! `level0_runs * run_bytes` bytes (256 MiB at the defaults), and each deeper
//! level `i` (`1 <= i < MAX_LEVELS - 1`) targets `level_ratio` times the level
//! above it. The deepest level (`MAX_LEVELS - 1`) never triggers an outgoing
//! merge.
//!
//! A run whose closed key interval `[first_key, last_key]` overlaps no run in
//! `source + 1` may be promoted by updating the manifest alone (zero bytes
//! read or written), keeping any delete marks inside it. For level 0, a run
//! may be moved only when it also overlaps **no older** run in level 0;
//! otherwise it would land below an older version of the same keys and hide
//! newer writes or break level-1 disjointness.

use std::sync::Arc;

use super::manifest::MAX_LEVELS;
use super::version::LazyRun;

/// Default number of level-0 runs that triggers a merge into level 1.
pub const DEFAULT_LEVEL0_RUNS: usize = 4;

/// Default byte-size multiplier between consecutive levels `1..MAX_LEVELS`.
pub const DEFAULT_LEVEL_RATIO: u32 = 10;

/// Returns whether closed key intervals `[a_first, a_last]` and
/// `[b_first, b_last]` intersect.
#[inline]
pub(crate) fn keys_overlap(a_first: &[u8], a_last: &[u8], b_first: &[u8], b_last: &[u8]) -> bool {
    a_first <= b_last && b_first <= a_last
}

/// Returns whether a run overlaps any run in a disjoint key-sorted `level`.
pub(crate) fn overlaps_disjoint_level(level: &[Arc<LazyRun>], first: &[u8], last: &[u8]) -> bool {
    let idx = level.partition_point(|r| r.last_key() < first);
    level.get(idx).is_some_and(|r| r.first_key() <= last)
}

/// Collects every run in a disjoint key-sorted `level` whose key range
/// intersects `[first, last]`, preserving ascending key order.
pub(crate) fn collect_overlapping(
    level: &[Arc<LazyRun>],
    first: &[u8],
    last: &[u8],
) -> Vec<Arc<LazyRun>> {
    let start = level.partition_point(|r| r.last_key() < first);
    let mut out = Vec::new();
    for run in &level[start..] {
        if run.first_key() > last {
            break;
        }
        out.push(Arc::clone(run));
    }
    out
}

/// Returns whether level-0 run `l0[idx]` may move to level 1 by the manifest.
///
/// `l0` must be ordered oldest-first (strictly ascending run number), and `l1`
/// must hold strictly disjoint runs sorted by ascending key range.
///
/// Moving `l0[idx]` is valid iff it overlaps neither any **older** level-0 run
/// (`l0[..idx]`) nor any run in `l1`. Overlapping a *newer* level-0 run
/// (`l0[idx + 1..]`) remains valid because lookups search all of level 0
/// before level 1.
pub(crate) fn can_move_l0_run(l0: &[Arc<LazyRun>], l1: &[Arc<LazyRun>], idx: usize) -> bool {
    let Some(candidate) = l0.get(idx) else {
        return false;
    };
    let first = candidate.first_key();
    let last = candidate.last_key();
    for older in &l0[..idx] {
        if keys_overlap(first, last, older.first_key(), older.last_key()) {
            return false;
        }
    }
    !overlaps_disjoint_level(l1, first, last)
}

/// Returns whether any level strictly deeper than `level` contains at least
/// one run.
pub(crate) fn has_runs_below(levels: &[Vec<Arc<LazyRun>>], level: u8) -> bool {
    let next = usize::from(level).saturating_add(1);
    levels
        .get(next..)
        .is_some_and(|below| below.iter().any(|lvl| !lvl.is_empty()))
}

/// Returns the total on-disk bytes (`units * unit_bytes`) held by `level`.
pub(crate) fn level_bytes(level: &[Arc<LazyRun>]) -> u64 {
    level
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.disk_bytes()))
}

/// Sizing parameters governing when each level triggers a merge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LevelPolicy {
    pub level0_runs: usize,
    pub level_ratio: u32,
    pub run_bytes: u64,
}

impl LevelPolicy {
    /// Target maximum byte size for level `level` (`1 <= level < MAX_LEVELS - 1`).
    ///
    /// Returns `None` for level `0` (triggered by run count) and for levels at
    /// or past `MAX_LEVELS - 1` (the deepest level has no outgoing target).
    pub(crate) fn target_bytes(&self, level: u8) -> Option<u64> {
        if level == 0 || level >= MAX_LEVELS - 1 {
            return None;
        }
        let mut target = (self.level0_runs as u64).saturating_mul(self.run_bytes);
        for _ in 1..level {
            target = target.saturating_mul(u64::from(self.level_ratio));
        }
        Some(target.max(1))
    }

    /// Hard maximum byte size for level `level` (`1 <= level < MAX_LEVELS - 1`).
    ///
    /// Level 1 allows at least `l0_stop * run_bytes` (or `3 * target_bytes(1)`,
    /// whichever is larger) so a full level-0 flush can always land before
    /// forcing lower-level draining. Levels `2..MAX_LEVELS - 1` cap at
    /// `2 * target_bytes(level)`. Returns `None` for level `0` and for the
    /// unbounded bottommost level (`MAX_LEVELS - 1`).
    pub(crate) fn hard_bytes(&self, level: u8, l0_stop: usize) -> Option<u64> {
        let target = self.target_bytes(level)?;
        if level == 1 {
            let l0_floor = (l0_stop as u64).saturating_mul(self.run_bytes);
            Some(target.saturating_mul(3).max(l0_floor))
        } else {
            Some(target.saturating_mul(2))
        }
    }
}

/// One deterministic merge job selected from a fixed version of levels.
pub(crate) enum MergePlan {
    /// Promote one run from `source` to `target` (`source + 1`) by updating
    /// the manifest alone. Rewrites zero bytes and preserves all delete marks.
    Move {
        source: u8,
        target: u8,
        run: Arc<LazyRun>,
        /// Key used to advance the round-robin cursor when `source >= 1`.
        cursor_key: Option<Vec<u8>>,
    },
    /// Stream-merge `upper` (newest-first when `source == 0`, one run when
    /// `source >= 1`) with disjoint `lower` (ascending key order in
    /// `source + 1`) into new strictly disjoint runs at `source + 1`.
    Rewrite {
        source: u8,
        upper: Vec<Arc<LazyRun>>,
        lower: Vec<Arc<LazyRun>>,
        /// Whether delete marks may be dropped (true iff no level strictly
        /// deeper than `source + 1` holds any run).
        drop_deletes: bool,
        /// Key used to advance the round-robin cursor when `source >= 1`.
        cursor_key: Option<Vec<u8>>,
    },
}

/// Deterministic level-merge selector with per-level round-robin key cursors.
#[derive(Debug)]
pub(crate) struct LevelPicker {
    policy: LevelPolicy,
    l0_stop: usize,
    /// Last `last_key` picked per level `1..MAX_LEVELS`, updated only after
    /// the chosen job's manifest is durable so retries pick the same run.
    cursors: Vec<Option<Vec<u8>>>,
}

impl LevelPicker {
    /// Creates a new picker starting every round-robin cursor at the lowest key.
    pub(crate) fn new(policy: LevelPolicy, l0_stop: usize) -> Self {
        Self {
            policy,
            l0_stop,
            cursors: vec![None; usize::from(MAX_LEVELS)],
        }
    }

    /// Advances the round-robin cursor of `source` after a manifest commit.
    pub(crate) fn advance_cursor(&mut self, source: u8, cursor_key: Option<Vec<u8>>) {
        if source >= 1
            && let Some(slot) = self.cursors.get_mut(usize::from(source))
            && let Some(key) = cursor_key
        {
            *slot = Some(key);
        }
    }

    /// Returns the level in `1..MAX_LEVELS - 1` with the largest
    /// `bytes / hard_bytes` overflow ratio strictly above `1.0`, if any.
    fn find_over_hard(&self, levels: &[Vec<Arc<LazyRun>>], l0_stop: usize) -> Option<u8> {
        let mut best: Option<(u8, u64, u64)> = None;
        for level in 1..(MAX_LEVELS - 1) {
            let Some(runs) = levels.get(usize::from(level)) else {
                break;
            };
            if runs.is_empty() {
                continue;
            }
            let Some(hard) = self.policy.hard_bytes(level, l0_stop) else {
                continue;
            };
            let bytes = level_bytes(runs);
            if bytes <= hard {
                continue;
            }
            let better = match best {
                None => true,
                Some((_, best_bytes, best_hard)) => {
                    u128::from(bytes) * u128::from(best_hard)
                        > u128::from(best_bytes) * u128::from(hard)
                }
            };
            if better {
                best = Some((level, bytes, hard));
            }
        }
        best.map(|(level, _, _)| level)
    }

    /// Returns whether any level in `1..MAX_LEVELS - 1` exceeds its hard byte bound.
    pub(crate) fn has_lower_over_hard(&self, levels: &[Vec<Arc<LazyRun>>], l0_stop: usize) -> bool {
        self.find_over_hard(levels, l0_stop).is_some()
    }

    /// Selects a merge job from the level in `1..MAX_LEVELS - 1` most over its
    /// hard byte bound, or `None` when every lower level is within its bound.
    pub(crate) fn pick_over_hard(
        &self,
        levels: &[Vec<Arc<LazyRun>>],
        l0_stop: usize,
    ) -> Option<MergePlan> {
        let source = self.find_over_hard(levels, l0_stop)?;
        self.pick_lower(levels, source)
    }

    /// Selects the next single merge job for `levels`, or `None` if every
    /// level is within its target.
    ///
    /// When `force_l0` is `true` (used during blocking waits at `l0_stop`),
    /// any non-empty level 0 produces a level-0 -> level-1 plan regardless of
    /// `level0_runs`. Otherwise, zero-I/O level-0 trivial promotions run first,
    /// followed by any lower level over its hard byte bound before rewriting
    /// level-0 merges so sustained level-0 flushes cannot starve level 1+.
    pub(crate) fn pick(&self, levels: &[Vec<Arc<LazyRun>>], force_l0: bool) -> Option<MergePlan> {
        let l0 = levels.first()?;
        let l1 = levels.get(1)?;
        if force_l0 {
            if !l0.is_empty() {
                return self.pick_l0(levels, l0, l1);
            }
        } else {
            let l0_ready = !l0.is_empty() && l0.len() >= self.policy.level0_runs;
            if l0_ready && let Some(plan) = self.pick_l0_move(l0, l1) {
                return Some(plan);
            }
            if let Some(plan) = self.pick_over_hard(levels, self.l0_stop) {
                return Some(plan);
            }
            if l0_ready {
                return self.pick_l0_rewrite(levels, l0, l1);
            }
        }

        // Among levels `1..MAX_LEVELS - 1` strictly over target, pick the one
        // with the largest `bytes / target` ratio (ties broken by lower level).
        let mut best: Option<(u8, u64, u64)> = None;
        for level in 1..(MAX_LEVELS - 1) {
            let Some(runs) = levels.get(usize::from(level)) else {
                break;
            };
            if runs.is_empty() {
                continue;
            }
            let Some(target) = self.policy.target_bytes(level) else {
                continue;
            };
            let bytes = level_bytes(runs);
            if bytes <= target {
                continue;
            }
            let better = match best {
                None => true,
                Some((_, best_bytes, best_target)) => {
                    u128::from(bytes) * u128::from(best_target)
                        > u128::from(best_bytes) * u128::from(target)
                }
            };
            if better {
                best = Some((level, bytes, target));
            }
        }
        let (source, _, _) = best?;
        self.pick_lower(levels, source)
    }

    /// Estimates remaining merge work (in read-plus-write bytes) across the
    /// next job, returning `0` iff `self.pick(levels, false)` is `None`.
    pub(crate) fn estimate_owed(&self, levels: &[Vec<Arc<LazyRun>>], unit_bytes: u64) -> u64 {
        let Some(plan) = self.pick(levels, false) else {
            return 0;
        };
        match plan {
            MergePlan::Move { .. } => unit_bytes.max(1),
            MergePlan::Rewrite { upper, lower, .. } => {
                let input_bytes = level_bytes(&upper).saturating_add(level_bytes(&lower));
                input_bytes.saturating_mul(2).max(1)
            }
        }
    }

    fn pick_l0_move(&self, l0: &[Arc<LazyRun>], l1: &[Arc<LazyRun>]) -> Option<MergePlan> {
        // Check oldest-first for a run eligible for manifest-only promotion.
        for (idx, run) in l0.iter().enumerate() {
            if can_move_l0_run(l0, l1, idx) {
                return Some(MergePlan::Move {
                    source: 0,
                    target: 1,
                    run: Arc::clone(run),
                    cursor_key: None,
                });
            }
        }
        None
    }

    fn pick_l0_rewrite(
        &self,
        levels: &[Vec<Arc<LazyRun>>],
        l0: &[Arc<LazyRun>],
        l1: &[Arc<LazyRun>],
    ) -> Option<MergePlan> {
        // No single level-0 run can move cleanly: rewriting-merge all current
        // level-0 runs with every level-1 run overlapping their bounding range
        // so outputs remain strictly disjoint from all retained level-1 runs.
        let first_run = l0.first()?;
        let mut min_key = first_run.first_key();
        let mut max_key = first_run.last_key();
        for run in &l0[1..] {
            if run.first_key() < min_key {
                min_key = run.first_key();
            }
            if run.last_key() > max_key {
                max_key = run.last_key();
            }
        }
        let upper: Vec<Arc<LazyRun>> = l0.iter().rev().cloned().collect();
        let lower = collect_overlapping(l1, min_key, max_key);
        let drop_deletes = !has_runs_below(levels, 1);
        Some(MergePlan::Rewrite {
            source: 0,
            upper,
            lower,
            drop_deletes,
            cursor_key: None,
        })
    }

    fn pick_l0(
        &self,
        levels: &[Vec<Arc<LazyRun>>],
        l0: &[Arc<LazyRun>],
        l1: &[Arc<LazyRun>],
    ) -> Option<MergePlan> {
        self.pick_l0_move(l0, l1)
            .or_else(|| self.pick_l0_rewrite(levels, l0, l1))
    }

    fn pick_lower(&self, levels: &[Vec<Arc<LazyRun>>], source: u8) -> Option<MergePlan> {
        let target = source.checked_add(1)?;
        let src_runs = levels.get(usize::from(source))?;
        let dst_runs = levels.get(usize::from(target))?;
        if src_runs.is_empty() {
            return None;
        }
        let idx = match self
            .cursors
            .get(usize::from(source))
            .and_then(Option::as_ref)
        {
            Some(prev_last) => {
                let pos = src_runs.partition_point(|r| r.first_key() <= prev_last.as_slice());
                if pos < src_runs.len() { pos } else { 0 }
            }
            None => 0,
        };
        let picked = Arc::clone(src_runs.get(idx)?);
        let cursor_key = Some(picked.last_key().to_vec());
        let overlapping = collect_overlapping(dst_runs, picked.first_key(), picked.last_key());
        if overlapping.is_empty() {
            Some(MergePlan::Move {
                source,
                target,
                run: picked,
                cursor_key,
            })
        } else {
            let drop_deletes = !has_runs_below(levels, target);
            Some(MergePlan::Rewrite {
                source,
                upper: vec![picked],
                lower: overlapping,
                drop_deletes,
                cursor_key,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use zr_core::Lsn;
    use zr_io::{SimClock, SimDisk};

    use super::*;
    use crate::dview::cache::RunCaches;
    use crate::dview::manifest::run_header_crc;
    use crate::dview::run::{RunHeader, RunMeta};

    fn fake_run(
        dir: &Arc<dyn zr_io::Dir>,
        num: u64,
        _level: u8,
        units: u32,
        first: &[u8],
        last: &[u8],
    ) -> Arc<LazyRun> {
        let entries = if first == last { 1 } else { 2 };
        let mut header = RunHeader {
            run: num,
            entries,
            deletes: 0,
            units,
            top_unit: units - 1,
            top_units: 1,
            first_lsn: Lsn(1),
            last_lsn: Lsn(1),
            first_key_len: first.len() as u16,
            last_key_len: last.len() as u16,
            crc: 0,
        };
        header.crc = run_header_crc(&header);
        let meta = RunMeta {
            header,
            first_key: first.to_vec(),
            last_key: last.to_vec(),
        };
        Arc::new(LazyRun::new(
            Arc::clone(dir),
            meta,
            4096,
            [0u8; 16],
            Arc::new(RunCaches::new(0, 75, 0)),
        ))
    }

    fn empty_levels() -> Vec<Vec<Arc<LazyRun>>> {
        (0..usize::from(MAX_LEVELS)).map(|_| Vec::new()).collect()
    }

    #[test]
    fn l0_move_rejects_run_overlapping_older_l0_even_when_l1_is_empty() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let dir = disk.dir("v");
        let r1 = fake_run(&dir, 1, 0, 5, b"a", b"m");
        let r2 = fake_run(&dir, 2, 0, 5, b"d", b"z");
        let r3 = fake_run(&dir, 3, 0, 5, b"z1", b"z9");
        let l0 = vec![r1, r2, r3];
        let l1: Vec<Arc<LazyRun>> = Vec::new();

        // Oldest run has no older L0 sibling and L1 is empty -> allowed.
        assert!(can_move_l0_run(&l0, &l1, 0));
        // Newer overlapping run r2 overlaps older r1 -> MUST be forbidden.
        assert!(!can_move_l0_run(&l0, &l1, 1));
        // Disjoint newer run r3 overlaps neither r1 nor r2 -> allowed.
        assert!(can_move_l0_run(&l0, &l1, 2));

        // Once L1 holds a run overlapping r1, r1 and r2 are blocked while r3 may move.
        let l1_block = vec![fake_run(&dir, 10, 1, 5, b"a", b"b")];
        assert!(!can_move_l0_run(&l0, &l1_block, 0));
        assert!(!can_move_l0_run(&l0, &l1_block, 1));
        assert!(can_move_l0_run(&l0, &l1_block, 2));
    }

    #[test]
    fn l0_rewrite_merges_all_l0_and_overlapping_l1_when_no_move_fits() {
        let disk = SimDisk::new(2, SimClock::new(0));
        let dir = disk.dir("v");
        let mut levels = empty_levels();
        levels[0].push(fake_run(&dir, 2, 0, 5, b"b", b"d"));
        levels[0].push(fake_run(&dir, 3, 0, 5, b"c", b"g"));
        levels[1].push(fake_run(&dir, 1, 1, 5, b"a", b"c"));
        levels[1].push(fake_run(&dir, 4, 1, 5, b"e", b"f"));
        levels[1].push(fake_run(&dir, 5, 1, 5, b"x", b"z"));

        let picker = LevelPicker::new(
            LevelPolicy {
                level0_runs: 2,
                level_ratio: 2,
                run_bytes: 16384,
            },
            12,
        );
        match picker.pick(&levels, false) {
            Some(MergePlan::Rewrite {
                source,
                upper,
                lower,
                drop_deletes,
                ..
            }) => {
                assert_eq!(source, 0);
                assert_eq!(
                    upper.iter().map(|r| r.run()).collect::<Vec<_>>(),
                    vec![3, 2]
                );
                assert_eq!(
                    lower.iter().map(|r| r.run()).collect::<Vec<_>>(),
                    vec![1, 4]
                );
                assert!(drop_deletes, "no level > 1 has runs");
            }
            _ => panic!("expected L0->L1 rewrite"),
        }

        // Adding a run in level 3 disables dropping delete marks at level 1.
        levels[3].push(fake_run(&dir, 9, 3, 5, b"q", b"r"));
        match picker.pick(&levels, false) {
            Some(MergePlan::Rewrite { drop_deletes, .. }) => assert!(!drop_deletes),
            _ => panic!("expected L0->L1 rewrite"),
        }
    }

    #[test]
    fn lower_level_round_robin_wraps_and_scores_by_overflow_ratio() {
        let disk = SimDisk::new(3, SimClock::new(0));
        let dir = disk.dir("v");
        let mut levels = empty_levels();
        // L1 target = 2 * 16 KiB = 32 KiB (8 units). Put 3 runs of 5 units (60 KiB).
        levels[1].push(fake_run(&dir, 1, 1, 5, b"a", b"b"));
        levels[1].push(fake_run(&dir, 2, 1, 5, b"d", b"e"));
        levels[1].push(fake_run(&dir, 3, 1, 5, b"g", b"h"));

        let mut picker = LevelPicker::new(
            LevelPolicy {
                level0_runs: 2,
                level_ratio: 2,
                run_bytes: 16384,
            },
            12,
        );
        let mut picked_ids = Vec::new();
        for _ in 0..4 {
            match picker.pick(&levels, false) {
                Some(MergePlan::Move {
                    source: 1,
                    target: 2,
                    run,
                    cursor_key,
                }) => {
                    picked_ids.push(run.run());
                    picker.advance_cursor(1, cursor_key);
                }
                _ => panic!("expected L1->L2 move"),
            }
        }
        assert_eq!(picked_ids, vec![1, 2, 3, 1]);

        // L2 target = 64 KiB (16 units). Put 40 units (2.5x) vs L1's 15/8 (1.875x) -> L2 wins.
        levels[2].push(fake_run(&dir, 10, 2, 40, b"a", b"z"));
        match picker.pick(&levels, false) {
            Some(MergePlan::Move {
                source: 2,
                target: 3,
                run,
                ..
            }) => assert_eq!(run.run(), 10),
            _ => panic!("expected L2->L3 move with higher overflow ratio"),
        }
    }

    #[test]
    fn level_targets_match_defaults_and_saturate() {
        let defaults = LevelPolicy {
            level0_runs: DEFAULT_LEVEL0_RUNS,
            level_ratio: DEFAULT_LEVEL_RATIO,
            run_bytes: 64 << 20,
        };
        assert_eq!(defaults.target_bytes(0), None);
        assert_eq!(defaults.target_bytes(1), Some(256 << 20));
        assert_eq!(defaults.target_bytes(2), Some(2560 << 20));
        assert_eq!(defaults.target_bytes(MAX_LEVELS - 1), None);

        let huge = LevelPolicy {
            level0_runs: usize::MAX,
            level_ratio: u32::MAX,
            run_bytes: u64::MAX,
        };
        assert_eq!(huge.target_bytes(1), Some(u64::MAX));
        assert_eq!(huge.target_bytes(6), Some(u64::MAX));
        assert_eq!(huge.hard_bytes(1, usize::MAX), Some(u64::MAX));
        assert_eq!(huge.hard_bytes(6, usize::MAX), Some(u64::MAX));
        assert_eq!(defaults.hard_bytes(0, 12), None);
        assert_eq!(defaults.hard_bytes(1, 12), Some(3 * (256 << 20)));
        assert_eq!(defaults.hard_bytes(1, 20), Some(20 * (64 << 20)));
        assert_eq!(defaults.hard_bytes(2, 12), Some(2 * (2560 << 20)));
        assert_eq!(defaults.hard_bytes(MAX_LEVELS - 1, 12), None);
    }

    #[test]
    fn hard_bound_preempts_l0_rewrite_while_keeping_trivial_l0_moves() {
        let disk = SimDisk::new(4, SimClock::new(0));
        let dir = disk.dir("v");
        let mut levels = empty_levels();
        // L1 target = 2 * 16 KiB = 32 KiB; hard = max(96 KiB, 2 * 16 KiB) = 96 KiB (24 units).
        // Put 25 units (100 KiB) in L1 and two overlapping runs in L0.
        levels[0].push(fake_run(&dir, 1, 0, 2, b"b", b"c"));
        levels[0].push(fake_run(&dir, 2, 0, 2, b"b", b"d"));
        levels[1].push(fake_run(&dir, 10, 1, 25, b"a", b"e"));

        let picker = LevelPicker::new(
            LevelPolicy {
                level0_runs: 2,
                level_ratio: 2,
                run_bytes: 16384,
            },
            2,
        );
        assert!(picker.has_lower_over_hard(&levels, 2));
        match picker.pick(&levels, false) {
            Some(MergePlan::Move {
                source: 1,
                target: 2,
                run,
                ..
            }) => assert_eq!(run.run(), 10),
            _ => panic!("expected L1->L2 hard-bound move to preempt L0 rewrite"),
        }

        // A disjoint L0 run eligible for zero-I/O manifest move still runs first.
        levels[0].push(fake_run(&dir, 3, 0, 2, b"x", b"z"));
        match picker.pick(&levels, false) {
            Some(MergePlan::Move {
                source: 0,
                target: 1,
                run,
                ..
            }) => assert_eq!(run.run(), 3),
            _ => panic!("expected zero-I/O L0 move ahead of lower-level work"),
        }
    }
}
