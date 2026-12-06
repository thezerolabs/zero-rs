//! The fixed merge rule (version 1): lazy levelling with tiered upper levels, a levelled last
//! level swept in key-ordered pieces, per-table `appended` tiering through the last level, a
//! per-boundary work budget, and deterministic piece bounds.
//!
//! Every calculation here uses exact integer arithmetic (`u64` / `u128`) over metadata fixed by
//! the log and the store's recorded [`Settings`], so every replica chooses the exact same merges,
//! piece ranges, and file ids regardless of when local background jobs complete.

use std::collections::BTreeSet;

use crate::erase::{self, KeyRange};
use crate::format::{FormatError, INDEX_MAX, JOB_MAX, Settings, table_of};
use crate::levels::FileMeta;

/// The single merge rule version implemented by this release.
pub const RULE_VERSION: u32 = 1;

/// Default ratio `T` between consecutive levels.
pub const DEFAULT_TIER_RATIO: u8 = 6;

/// Default maximum bytes read by one merge piece (256 MiB).
pub const DEFAULT_PIECE_BYTES: u64 = 256 << 20;

/// Default target file cut size below level 0 (64 MiB).
pub const DEFAULT_FILE_BYTES: u64 = 64 << 20;

/// Per-boundary merge budget multiplier applied to the bytes flushed at that boundary.
pub const BUDGET_MULTIPLIER: u64 = 16;

/// Maximum number of merge or cut pieces chosen at a single boundary (job indices `1..=255`).
pub const MAX_PIECES_PER_BOUNDARY: u8 = JOB_MAX as u8;

/// Soft bound on estimated file cuts plus tables in a piece's key range so that no piece exceeds
/// [`MAX_FILES_PER_PIECE`] written files.
pub const FILE_CUT_LIMIT: u32 = 4_000;

/// Hard maximum number of written files per job (12-bit file index `0..=4095`).
pub const MAX_FILES_PER_PIECE: u32 = INDEX_MAX;

/// Checks that `version` is supported by this release.
pub fn check_version(version: u32) -> Result<(), FormatError> {
    if version != RULE_VERSION {
        return Err(FormatError::Version {
            what: "the merge rule",
            found: version,
        });
    }
    Ok(())
}

/// Target size at which output files below level 0 are cut: `settings.table_bytes`, capped at
/// [`DEFAULT_FILE_BYTES`] (64 MiB) and at least one block.
pub fn file_cut_bytes(settings: &Settings) -> u64 {
    settings
        .table_bytes
        .min(DEFAULT_FILE_BYTES)
        .max(u64::from(settings.block_size))
}

/// Number of tiered levels between level 0 and the last level:
/// `n = max(1, ceil(log_T(V / (T^2 * table_bytes))))`.
///
/// Computed with exact `u128` arithmetic so the result never varies across targets.
pub fn tiered_levels(last_level_bytes: u64, table_bytes: u64, tier_ratio: u8) -> u8 {
    let t = u128::from(tier_ratio.max(2));
    let tb = u128::from(table_bytes.max(1));
    let v = u128::from(last_level_bytes);
    let Some(base) = t.checked_mul(t).and_then(|tt| tt.checked_mul(tb)) else {
        return 1;
    };
    let mut n: u8 = 1;
    let Some(mut bound) = base.checked_mul(t) else {
        return 1;
    };
    while v > bound && n < u8::MAX - 2 {
        n += 1;
        match bound.checked_mul(t) {
            Some(next) => bound = next,
            None => break,
        }
    }
    n
}

/// Target bytes for each tiered level `1..=n` (index `0` is level 1, index `n - 1` is level `n`).
///
/// Targets are derived from the bottom (`V / T`, `V / T^2`, ...), floored at `T^l * table_bytes`
/// so an empty or growing store accumulates a full tier before triggering lower merges.
pub fn level_targets(last_level_bytes: u64, table_bytes: u64, tier_ratio: u8, n: u8) -> Vec<u64> {
    let n = n.max(1) as usize;
    let t = u128::from(tier_ratio.max(2));
    let tb = u128::from(table_bytes.max(1));
    let mut targets = vec![0u64; n];
    let mut from_bottom = u128::from(last_level_bytes);
    for l in (0..n).rev() {
        from_bottom /= t;
        let floor = t
            .checked_pow((l + 1) as u32)
            .and_then(|p| p.checked_mul(tb))
            .unwrap_or(u128::from(u64::MAX));
        targets[l] = from_bottom.max(floor).min(u128::from(u64::MAX)) as u64;
    }
    targets
}

/// Per-boundary input byte budget for regular merges: `16 * flushed_bytes`.
pub fn boundary_budget(flushed_bytes: u64) -> u64 {
    flushed_bytes.saturating_mul(BUDGET_MULTIPLIER)
}

/// Result of cutting the next key-ordered piece of a merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceCut {
    /// Exclusive upper bound of the piece, or `None` when this piece reaches the end of the merge.
    pub end: Option<Vec<u8>>,
    /// Estimated input bytes covered by this piece.
    pub estimated_bytes: u64,
    /// Estimated file-cut plus table count used against [`FILE_CUT_LIMIT`].
    pub estimated_files: u32,
}

/// Counts catalogue tables in `[start_table, end_table)` or `[start_table, end_table]` when
/// `end_inclusive` is true, given a sorted slice of distinct table ids.
fn count_tables(catalogue: &[u16], start_table: u16, end_key: Option<&[u8]>) -> u32 {
    let lo = catalogue.partition_point(|&t| t < start_table);
    let hi = match end_key {
        None => catalogue.len(),
        Some(k) => match table_of(k) {
            Some(t) if k.len() == 2 => catalogue.partition_point(|&id| id < t),
            Some(t) => catalogue.partition_point(|&id| id <= t),
            None => lo,
        },
    };
    hi.saturating_sub(lo) as u32
}

/// Estimated output file budget (`ceil(bytes / file_cut) + tables`) checked against
/// [`FILE_CUT_LIMIT`].
fn estimate_files(bytes: u64, file_cut: u64, tables: u32) -> u32 {
    let size_cuts = if bytes == 0 {
        0
    } else {
        bytes.div_ceil(file_cut.max(1)).min(u64::from(u32::MAX)) as u32
    };
    size_cuts.saturating_add(tables)
}

/// Deterministically chooses the exclusive upper key of the next piece starting at `start` over
/// `inputs`, respecting both `settings.piece_bytes` and [`FILE_CUT_LIMIT`].
///
/// The table count is taken from the catalogue (`settings.tables`) unioned with the input files'
/// recorded tables, so every replica produces identical piece boundaries from metadata alone.
pub fn cut_next_piece(inputs: &[&FileMeta], start: Option<&[u8]>, settings: &Settings) -> PieceCut {
    let active: Vec<&FileMeta> = inputs
        .iter()
        .copied()
        .filter(|f| {
            start.is_none_or(|s| {
                f.last_key.as_slice() > s || (!f.last_key_exclusive && f.last_key.as_slice() == s)
            })
        })
        .collect();
    if active.is_empty() {
        return PieceCut {
            end: None,
            estimated_bytes: 0,
            estimated_files: 0,
        };
    }

    let file_cut = file_cut_bytes(settings);
    let piece_bytes = settings.piece_bytes.max(u64::from(settings.block_size));

    let min_first = active
        .iter()
        .map(|f| f.first_key.as_slice())
        .min()
        .expect("non-empty");
    let effective_start = match start {
        Some(s) if s > min_first => s,
        _ => min_first,
    };
    let (max_last, max_excl) = active
        .iter()
        .map(|f| (f.last_key.as_slice(), f.last_key_exclusive))
        .max_by(|(ka, ea), (kb, eb)| ka.cmp(kb).then_with(|| eb.cmp(ea)))
        .expect("non-empty");

    let start_table = table_of(effective_start).unwrap_or(0);
    let max_table = active
        .iter()
        .filter_map(|f| f.tables.last().map(|t| t.table))
        .max()
        .or_else(|| table_of(max_last))
        .unwrap_or(start_table);

    let mut cat_set = BTreeSet::new();
    for t in &settings.tables {
        if t.id >= start_table && t.id <= max_table {
            cat_set.insert(t.id);
        }
    }
    for f in &active {
        for t in &f.tables {
            if t.table >= start_table && t.table <= max_table {
                cat_set.insert(t.table);
            }
        }
    }
    let catalogue: Vec<u16> = cat_set.into_iter().collect();

    // Collect deterministic (key, delta_bytes) points strictly above `start`. Include each
    // file's `first_key` with delta 0 so piece cuts land cleanly between disjoint files rather
    // than clipping the inclusive `last_key` of the preceding file.
    let mut raw: Vec<(&[u8], u64)> = Vec::new();
    let mut residual_at_start: u64 = 0;
    for f in &active {
        if start.is_none_or(|s| f.first_key.as_slice() > s) {
            raw.push((f.first_key.as_slice(), 0));
        }
        if f.cut_hints.is_empty() {
            if start.is_none_or(|s| f.last_key.as_slice() > s) {
                raw.push((f.last_key.as_slice(), f.len));
            } else {
                residual_at_start = residual_at_start.saturating_add(f.len);
            }
            continue;
        }
        let mut prev_cum = 0u64;
        let mut emitted = false;
        for h in &f.cut_hints {
            let delta = h.cumulative_bytes.saturating_sub(prev_cum);
            prev_cum = h.cumulative_bytes;
            if start.is_some_and(|s| h.key.as_slice() <= s) {
                continue;
            }
            raw.push((h.key.as_slice(), delta));
            emitted = true;
        }
        if !emitted && start.is_some_and(|s| !f.last_key_exclusive && f.last_key.as_slice() == s) {
            residual_at_start =
                residual_at_start.saturating_add(u64::from(settings.block_size).min(f.len));
        }
    }
    raw.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let mut points: Vec<(&[u8], u64)> = Vec::with_capacity(raw.len());
    for (key, delta) in raw {
        if let Some((last_k, last_d)) = points.last_mut()
            && *last_k == key
        {
            *last_d = last_d.saturating_add(delta);
        } else {
            points.push((key, delta));
        }
    }

    let total_bytes: u64 = points
        .iter()
        .fold(residual_at_start, |acc, &(_, d)| acc.saturating_add(d));
    let total_tables = catalogue.len() as u32;
    let total_files = estimate_files(total_bytes, file_cut, total_tables);
    if total_bytes <= piece_bytes && total_files <= FILE_CUT_LIMIT {
        return PieceCut {
            end: None,
            estimated_bytes: total_bytes,
            estimated_files: total_files,
        };
    }

    // Helper: if the catalogue alone spans more tables than allowed before `limit_key`, find the
    // highest table boundary `t.to_be_bytes()` strictly above `start` that stays within
    // `FILE_CUT_LIMIT` at byte count `bytes`.
    let table_cap_cut = |bytes: u64| -> Option<(Vec<u8>, u32)> {
        let size_cuts = estimate_files(bytes, file_cut, 0);
        let allowed_tables = FILE_CUT_LIMIT.saturating_sub(size_cuts).max(1) as usize;
        if catalogue.len() <= allowed_tables {
            return None;
        }
        let stop_table = catalogue[allowed_tables];
        let cut = stop_table.to_be_bytes().to_vec();
        if start.is_some_and(|s| cut.as_slice() <= s) {
            let next_idx = catalogue
                .iter()
                .position(|&t| start.is_none_or(|s| t.to_be_bytes().as_slice() > s))?;
            let cut = catalogue[next_idx].to_be_bytes().to_vec();
            let tc = count_tables(&catalogue, start_table, Some(&cut));
            return Some((cut, estimate_files(bytes, file_cut, tc)));
        }
        let tc = count_tables(&catalogue, start_table, Some(&cut));
        Some((cut, estimate_files(bytes, file_cut, tc)))
    };

    // A cut at `k` splits a file `f` if `f` has keys both strictly below `k` and at/above `k`.
    // When `prev_key` would split a file that is completely disjoint from every peer (e.g. growing
    // time-ordered runs), step back to the latest clean gap `prev_clean_key` so that file moves
    // down unwritten instead of being sliced in half.
    let crosses = |f: &&FileMeta, k: &[u8]| -> bool {
        f.first_key.as_slice() < k
            && (f.last_key.as_slice() > k || (!f.last_key_exclusive && f.last_key.as_slice() == k))
    };
    let is_clean_gap = |k: &[u8]| -> bool { !active.iter().any(|f| crosses(f, k)) };
    let splits_disjoint_file = |k: &[u8]| -> bool {
        active.iter().enumerate().any(|(i, f)| {
            crosses(f, k)
                && active
                    .iter()
                    .enumerate()
                    .all(|(j, g)| i == j || !f.overlaps_file(g))
        })
    };

    let mut acc_bytes = residual_at_start;
    let mut prev_key: Option<&[u8]> = None;
    let mut prev_bytes: u64 = residual_at_start;
    let mut prev_clean_key: Option<&[u8]> = None;
    let mut prev_clean_bytes: u64 = residual_at_start;

    let choose_prev = |pk: &[u8], pb: u64, pck: Option<&[u8]>, pcb: u64| {
        if let Some(ck) = pck
            && splits_disjoint_file(pk)
        {
            (ck.to_vec(), pcb)
        } else {
            (pk.to_vec(), pb)
        }
    };

    for (key, delta) in &points {
        let next_bytes = acc_bytes.saturating_add(*delta);
        let next_tables = count_tables(&catalogue, start_table, Some(key));
        let next_files = estimate_files(next_bytes, file_cut, next_tables);

        if next_files > FILE_CUT_LIMIT {
            // Try the exact table boundary before jumping past the limit.
            if let Some((t_cut, t_files)) = table_cap_cut(acc_bytes)
                && t_cut.as_slice() <= *key
                && prev_key.is_none_or(|pk| t_cut.as_slice() >= pk)
            {
                let cut_is_end =
                    t_cut.as_slice() > max_last || (max_excl && t_cut.as_slice() == max_last);
                if !cut_is_end {
                    let est_b = points
                        .iter()
                        .take_while(|(k, _)| *k < t_cut.as_slice())
                        .fold(residual_at_start, |a, &(_, d)| a.saturating_add(d));
                    return PieceCut {
                        end: Some(t_cut),
                        estimated_bytes: est_b,
                        estimated_files: t_files,
                    };
                }
            }
            if let Some(pk) = prev_key {
                let (ck, cb) = choose_prev(pk, prev_bytes, prev_clean_key, prev_clean_bytes);
                let tc = count_tables(&catalogue, start_table, Some(&ck));
                return PieceCut {
                    end: Some(ck),
                    estimated_bytes: cb,
                    estimated_files: estimate_files(cb, file_cut, tc),
                };
            }
        }

        if next_bytes > piece_bytes
            && let Some(pk) = prev_key
        {
            let (ck, cb) = choose_prev(pk, prev_bytes, prev_clean_key, prev_clean_bytes);
            let tc = count_tables(&catalogue, start_table, Some(&ck));
            return PieceCut {
                end: Some(ck),
                estimated_bytes: cb,
                estimated_files: estimate_files(cb, file_cut, tc),
            };
        }

        acc_bytes = next_bytes;
        // Avoid setting an empty leading cut (acc_bytes == 0) or a trailing cut equal to
        // `max_last` when `max_last` is exclusive (nothing lies at or above it).
        if acc_bytes > 0
            && (*key < max_last || (!max_excl && *key == max_last && acc_bytes > piece_bytes))
        {
            prev_key = Some(*key);
            prev_bytes = acc_bytes;
            if is_clean_gap(key) {
                prev_clean_key = Some(*key);
                prev_clean_bytes = acc_bytes;
            }
        }
    }

    if total_files > FILE_CUT_LIMIT
        && let Some((t_cut, t_files)) = table_cap_cut(total_bytes.min(piece_bytes))
        && (t_cut.as_slice() < max_last || (!max_excl && t_cut.as_slice() == max_last))
    {
        let est_b = points
            .iter()
            .take_while(|(k, _)| *k < t_cut.as_slice())
            .fold(residual_at_start, |a, &(_, d)| a.saturating_add(d));
        return PieceCut {
            end: Some(t_cut),
            estimated_bytes: est_b,
            estimated_files: t_files,
        };
    }

    PieceCut {
        end: None,
        estimated_bytes: total_bytes,
        estimated_files: total_files,
    }
}

/// Splits `inputs` of a merge piece over `range` into `(moved, to_merge)`.
///
/// An input file moves to `dst_level` without rewriting when:
/// 1. its entire key span lies inside `range`,
/// 2. it holds at most one table when `dst_level > 0`,
/// 3. when `bottommost` is true, it carries no point or range deletions that must be dropped,
/// 4. it does not overlap `erased`, and
/// 5. it does not overlap any other input file of the merge.
pub fn partition_moved_inputs(
    inputs: &[FileMeta],
    range: &KeyRange,
    dst_level: u8,
    bottommost: bool,
    erased: &[(Vec<u8>, Vec<u8>)],
) -> (Vec<FileMeta>, Vec<FileMeta>) {
    let mut moved = Vec::new();
    let mut to_merge = Vec::new();
    for (i, f) in inputs.iter().enumerate() {
        if !range.overlaps_span(&f.first_key, &f.last_key, f.last_key_exclusive) {
            continue;
        }
        let contained = range.contains_span(&f.first_key, &f.last_key, f.last_key_exclusive);
        let single_table = dst_level == 0 || f.tables.len() == 1;
        let clean_for_bottom = !bottommost || (f.counts.deletes == 0 && f.counts.ranges == 0);
        let not_erased =
            !erase::span_overlaps_any(&f.first_key, &f.last_key, f.last_key_exclusive, erased);
        let disjoint_from_peers = inputs
            .iter()
            .enumerate()
            .all(|(j, g)| i == j || !f.overlaps_file(g));
        if contained && single_table && clean_for_bottom && not_erased && disjoint_from_peers {
            moved.push(f.clone());
        } else {
            to_merge.push(f.clone());
        }
    }
    (moved, to_merge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::footer::{Counts, TableRange};
    use crate::format::{FileId, TableSettings};
    use crate::levels::CutHint;

    fn key(t: u16, n: u64) -> Vec<u8> {
        let mut v = t.to_be_bytes().to_vec();
        v.extend_from_slice(&n.to_be_bytes());
        v
    }

    fn dummy_file(
        b: u64,
        first: Vec<u8>,
        last: Vec<u8>,
        len: u64,
        hints: Vec<CutHint>,
    ) -> FileMeta {
        let t0 = table_of(&first).unwrap();
        let t1 = table_of(&last).unwrap();
        let mut tables = Vec::new();
        for t in t0..=t1 {
            tables.push(TableRange {
                table: t,
                entries: 1,
                ranges: 0,
                first_key: if t == t0 { first.clone() } else { key(t, 0) },
                last_key: if t == t1 { last.clone() } else { key(t, 0) },
            });
        }
        FileMeta {
            id: FileId::new(b, 0, 0).unwrap(),
            level: 0,
            written_level: 0,
            len,
            footer_hash: [0; 32],
            first_position: b,
            last_position: b,
            first_key: first,
            last_key: last,
            last_key_exclusive: false,
            counts: Counts {
                entries: tables.len() as u64,
                puts: tables.len() as u64,
                key_bytes: 10,
                value_bytes: len,
                ..Counts::default()
            },
            tables,
            ranges: Vec::new(),
            cut_hints: hints,
        }
    }

    #[test]
    fn tiered_levels_and_targets_match_reference_sizes() {
        let tb = 64u64 << 20;
        let hundred_gib = 100u64 << 30;
        assert_eq!(tiered_levels(0, tb, 6), 1);
        assert_eq!(tiered_levels(64 * tb, tb, 6), 1);
        assert_eq!(tiered_levels(hundred_gib, tb, 6), 3);
        let targets = level_targets(hundred_gib, tb, 6, 3);
        assert_eq!(targets.len(), 3);
        // ~474 MiB, ~2.78 GiB, ~16.7 GiB.
        assert_eq!(targets[2], hundred_gib / 6);
        assert_eq!(targets[1], hundred_gib / 36);
        assert_eq!(targets[0], hundred_gib / 216);
        assert!(targets[0] > 6 * tb);
    }

    #[test]
    fn cut_next_piece_respects_4000_table_catalogue_limit() {
        let settings = Settings {
            tables: (1..=5_000).map(TableSettings::records).collect(),
            ..Settings::default()
        };
        let f = dummy_file(1, key(1, 0), key(5_000, 0), 1024 * 1024, Vec::new());
        let cut1 = cut_next_piece(&[&f], None, &settings);
        let end1 = cut1.end.expect("5000 tables must split");
        assert!(cut1.estimated_files <= FILE_CUT_LIMIT);
        let cut2 = cut_next_piece(&[&f], Some(&end1), &settings);
        assert_eq!(cut2.end, None);
        assert!(cut2.estimated_files <= FILE_CUT_LIMIT);
    }

    #[test]
    fn cut_next_piece_splits_by_piece_bytes_using_hints() {
        let settings = Settings {
            block_size: 4096,
            table_bytes: 16 * 1024,
            piece_bytes: 32 * 1024,
            tables: vec![TableSettings::records(1)],
            ..Settings::default()
        };
        let hints: Vec<CutHint> = (1..=8)
            .map(|i| CutHint {
                key: key(1, i * 10),
                cumulative_bytes: i * 16 * 1024,
            })
            .collect();
        let f = dummy_file(1, key(1, 0), key(1, 80), 128 * 1024, hints);
        let mut start: Option<Vec<u8>> = None;
        let mut cuts = 0;
        loop {
            let c = cut_next_piece(&[&f], start.as_deref(), &settings);
            cuts += 1;
            assert!(c.estimated_bytes <= settings.piece_bytes);
            match c.end {
                Some(e) => {
                    assert!(start.as_deref().is_none_or(|s| e.as_slice() > s));
                    start = Some(e);
                }
                None => break,
            }
            assert!(cuts < 32, "must terminate");
        }
        assert!(cuts >= 4);
    }

    #[test]
    fn check_version_rejects_unknown_rule() {
        assert!(check_version(1).is_ok());
        assert!(matches!(
            check_version(2),
            Err(FormatError::Version { found: 2, .. })
        ));
    }
}
