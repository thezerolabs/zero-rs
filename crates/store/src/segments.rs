//! The store that keeps one replica's log in segments, with its superblock:
//! the work of [`BatchStore`](crate::batches::BatchStore) on files that are
//! made ahead and written in place. Both the simulated cluster and replicated
//! runtimes can run on it.
//!
//! The log is a row of files of one size, each named by a sequence number
//! ([`segment_file`]) and laid out in units of one size, the larger of 4096
//! bytes and what the device aligns to ([`Shape`]). The first unit of a
//! segment is its header. After it lie frames, each a batch padded to whole
//! units, and marks, each one unit that says how far the log reaches and
//! holds copies of the headers of the frames before it. The bytes and the
//! rule that reads them back at a start are in [`zr_wal::segments`]; this
//! module is the store that writes them.
//!
//! Every operation is a list of steps, and each step is made durable before
//! the next is issued: one write and a sync of its file, a change
//! of length and a sync, a removal and a sync of the directory.
//! [`SegmentStore::begin`] issues the first step and each
//! [`SegmentStore::step`] makes the one issued durable and issues the next,
//! so a simulator can let a crash fall between any two. A start runs the
//! steps its rule asks for through the same code. A segment-unit write, a
//! data sync, a change of length, a removal, a bulk park sync, or a
//! preparation of a file that fails is never tried again: the store reports
//! it and stops, and starting it again reads back what the files really
//! hold. The sole exception is a first failed directory sync for a single
//! parked batch (`ParkSyncSingle`), which records `park/doubt.mark` and
//! rewrites, syncs, and renames a fresh `.part` file once (counted in
//! `stats().retried`, D835).
//!
//! * An append is one write of a mark and the frame, then one write of the
//!   mark that covers the frame, and is answered when that mark is durable.
//!   A frame that does not fit the rest of its segment goes into the next,
//!   after a mark that ends the segment. The file of the next segment is
//!   prepared ahead, so that no file is made and no directory synced on the
//!   way of an append that finds it ready. A preparation that failed stops
//!   the store at the first operation that looks at it: the append that
//!   needs the file, or a cut that takes it away.
//! * A cut removes the files above it, highest first, shortens the segment
//!   it falls in to where the first frame cut away starts, writes a mark
//!   there, and makes the segment long again with zeros.
//! * A release hides the batches up to a position and removes the segments
//!   that hold nothing later, lowest first.
//! * A repair writes one frame again in the units it was found in, and
//!   nothing else: a write torn by a crash harms no other batch.
//!
//! No write but a repair, and a start's write of a segment header that was
//! lost, goes over a unit that holds a frame or a mark: every other write
//! lands on zeros that are durable.
//!
//! That a shortening, once synced, is whole and final, and that the bytes a
//! lengthening adds read as zero, is assumed of the file system.
//!
//! A reader finds a batch through an index the store keeps in memory, for
//! each segment its first position and the place of each frame, and never
//! lists the directory ([`SegmentReader`]).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use zr_cluster::{
    Boot, DiskDone, DiskOp, Found, FoundIncarnation, OpenReader, parse_incarnation_batch_body,
};
use zr_core::record::IncarnationBody;
use zr_core::{LogError, LogReader, Lsn};
use zr_io::{Dir, File};
use zr_wal::batch::{
    BatchHeader, BatchMark, batch_header_hash_for, batch_records, check_replica_batch_mark,
    decode_replica_batch_header_mark,
};
#[cfg(any(test, feature = "simulator"))]
use zr_wal::segments::scan_segment;
use zr_wal::segments::{
    Anchor, Classed, HeaderCopy, Item, ItemKind, Layout, MIN_SEGMENT_UNITS, MIN_UNIT, Mark,
    ReplicaSegment, Scanned, Step, check_replica_frame_with_mark, class_log_with,
    encode_replica_frame_with_mark, frame_fits, replica_frame_batch, scan_segment_lossy,
};
use zr_wal::{LogSecret, StoreKind, Superblock, SuperblockState};

use crate::batches::files::{record_for, write_part};
use crate::batches::mark::{BULK_MARK, DoubtMark, MARK, MarkPolicy};
use crate::batches::{
    BATCH_AT, DEFAULT_MAX_BATCH_BYTES, ReadFile, SECTOR, batch_file, batch_of,
    max_batch_file_bytes, part_file, part_of, read_bounded, refuse_legacy,
};
pub use crate::batches::{BootStats, Held, RECEIVED_SNAPSHOT, StoreStats};
use crate::snapshot::HEADER as SNAPSHOT_HEADER;
use crate::util::{parse_number, read_full, remove_if_present};
use crate::{DEFAULT_MAX_SNAPSHOT_BYTES, FileSnapshotStore};

use park::{PARK, Park, frame_of};

mod park;

/// The most units a segment may have: where a frame starts in its segment,
/// and how long it is, are kept in 16 bits each of the index readers use.
pub const MAX_SEGMENT_UNITS: u32 = u16::MAX as u32;

/// How many bytes of zeros one write of a zero-fill carries at most.
const FILL: usize = 1 << 18;

/// Largest reusable aligned write buffer kept between asynchronous writes.
const MAX_RETAINED_WRITE_BUF: usize = 4 << 20;

/// Default maximum number of appends queued, in flight, or awaiting a
/// completion mark in a [`SegmentStore`] append pipeline.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 32;

/// Default maximum number of contiguous batches coalesced into one frame write.
pub const DEFAULT_MAX_GROUP_BATCHES: usize = 32;

/// Default maximum unit-padded bytes held across the append pipeline.
pub const DEFAULT_MAX_IN_FLIGHT_BYTES: usize = 16 << 20;

/// Options controlling segment reuse, data-only asynchronous durable writes,
/// and append grouping on a [`SegmentStore`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SegmentConfig {
    /// Maximum number of released segments kept zero-filled in place
    /// ([`pool_file`]) for reuse as future segments without creating new files
    /// or freeing written-through extents. `0` removes released segments
    /// immediately.
    pub reuse_segments: usize,
    /// When `true`, writes segment frames and marks through
    /// [`File::begin_write_sync_from`] using buffers aligned to
    /// [`File::direct_mem_align`], enabling single-operation data-only durable
    /// writes (`O_DIRECT` + `RWF_DSYNC` where supported) and linked `fdatasync`
    /// pairs on `io_uring`.
    pub data_sync_writes: bool,
    /// Maximum number of appends simultaneously queued, in flight, or awaiting
    /// a completion mark in the grouped append pipeline. Must be at least `1`.
    pub max_in_flight: usize,
    /// Maximum number of contiguous batches coalesced into one frame write.
    /// Must be at least `1`; further capped per write by the number of header
    /// copies that fit in one mark unit of the store's [`Shape`].
    pub max_group_batches: usize,
    /// Maximum total unit-padded bytes held across queued, in-flight, and
    /// unmarked appends in the pipeline. Must be at least one unit of the
    /// store's [`Shape`].
    pub max_in_flight_bytes: usize,
}

impl Default for SegmentConfig {
    fn default() -> SegmentConfig {
        SegmentConfig {
            reuse_segments: 0,
            data_sync_writes: false,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            max_group_batches: DEFAULT_MAX_GROUP_BATCHES,
            max_in_flight_bytes: DEFAULT_MAX_IN_FLIGHT_BYTES,
        }
    }
}

impl SegmentConfig {
    /// Checks that every bound in `self` is valid for `shape`.
    pub fn validate(&self, shape: Shape) -> io::Result<()> {
        if self.max_in_flight == 0 {
            return Err(refuse("max_in_flight must be at least 1"));
        }
        if self.max_group_batches == 0 {
            return Err(refuse("max_group_batches must be at least 1"));
        }
        if self.max_in_flight_bytes < shape.unit() {
            return Err(refuse(format!(
                "max_in_flight_bytes ({}) must be at least one unit ({})",
                self.max_in_flight_bytes,
                shape.unit()
            )));
        }
        Ok(())
    }
}

/// The name of the file of the segment with sequence number `seq`.
pub fn segment_file(seq: u64) -> String {
    format!("{seq:020}.rseg")
}

/// The sequence number of the segment whose file is `name`, if it is the
/// file of a segment.
pub fn segment_of(name: &str) -> Option<u64> {
    parse_number(name.strip_suffix(".rseg")?)
}

/// The name of a pooled written-through segment file kept for reuse.
pub fn pool_file(seq: u64) -> String {
    format!("{seq:020}.rpool")
}

/// The sequence number of a pooled segment file whose name is `name`, if it is
/// one.
pub fn pool_of(name: &str) -> Option<u64> {
    parse_number(name.strip_suffix(".rpool")?)
}

/// Prefix of the zero-byte high-water tail marker stored in `meta`.
const TAIL_PREFIX: &str = "tail.";

fn tail_file(lsn: u64) -> String {
    format!("{TAIL_PREFIX}{lsn:020}")
}

fn tail_of(name: &str) -> Option<u64> {
    parse_number(
        name.strip_suffix("")
            .and_then(|s| s.strip_prefix(TAIL_PREFIX))?,
    )
}

fn read_tail_marker(meta: &dyn Dir) -> io::Result<(u64, bool)> {
    let mut best = 0u64;
    let mut present = false;
    for name in meta.list()? {
        if let Some(v) = tail_of(&name) {
            present = true;
            best = best.max(v);
        }
    }
    Ok((best, present))
}

/// Whether unit `u` of `scan` is known all-zero (including units past EOF).
fn scan_zero_at(scan: &Scanned, u: u32) -> bool {
    if u >= scan.units {
        return true;
    }
    if u == 0 {
        return scan.blank;
    }
    scan.items
        .iter()
        .any(|it| it.kind == ItemKind::Zero && it.at <= u && u < it.at.saturating_add(it.units))
}

/// Whether `scan` holds any non-zero item overlapping `[from, scan.units)`.
fn scan_has_nonzero_from(scan: &Scanned, from: u32) -> bool {
    scan.items
        .iter()
        .any(|it| it.kind != ItemKind::Zero && it.at.saturating_add(it.units) > from)
}

/// Clones `scans` with every item in `scans[seg]` from unit `from` onward
/// replaced by zeros. Returns `None` if a non-zero item crosses `from`.
fn zero_tail_clone(scans: &[Scanned], seg: usize, from: u32) -> Option<Vec<Scanned>> {
    let mut cloned = scans.to_vec();
    let target = cloned.get_mut(seg)?;
    let mut kept = Vec::with_capacity(target.items.len() + 1);
    for it in &target.items {
        let end = it.at.saturating_add(it.units);
        if end <= from {
            kept.push(it.clone());
        } else if it.at < from {
            if it.kind != ItemKind::Zero {
                return None;
            }
            kept.push(Item {
                at: it.at,
                units: from - it.at,
                kind: ItemKind::Zero,
            });
        }
    }
    if target.units > from {
        kept.push(Item {
            at: from,
            units: target.units - from,
            kind: ItemKind::Zero,
        });
    }
    target.items = kept;
    Some(cloned)
}

/// Ensures `steps` zeroes and syncs `seg` from `from` onward strictly before
/// writing any completion mark at or past `from`, unless `seg` is removed, and
/// drops redundant later fills covering a suffix of `from..` unless a shorten
/// intervenes.
fn ensure_fill_before_marks(steps: &mut Vec<Step>, seg: usize, from: u32) {
    if steps
        .iter()
        .any(|st| matches!(st, Step::Remove { seg: s } if *s == seg))
    {
        return;
    }
    let insert_at = steps
        .iter()
        .position(|st| matches!(st, Step::Marks { seg: s, at, .. } if *s == seg && *at >= from))
        .unwrap_or(steps.len());
    let keep_at = if let Some(pos) = steps[..insert_at]
        .iter()
        .position(|st| matches!(st, Step::Fill { seg: s, from: f } if *s == seg && *f <= from))
    {
        pos
    } else {
        steps.insert(insert_at, Step::Fill { seg, from });
        insert_at
    };
    let mut idx = 0;
    let mut shortened = false;
    steps.retain(|st| {
        let cur = idx;
        idx += 1;
        if cur <= keep_at {
            return true;
        }
        if matches!(st, Step::Shorten { seg: s, .. } if *s == seg) {
            shortened = true;
            return true;
        }
        shortened || !matches!(st, Step::Fill { seg: s, from: f } if *s == seg && *f >= from)
    });
}

/// Relaxes a withheld tail classification when on-disk items unmistakably show
/// a single unacknowledged multi-frame append wave torn by out-of-order block
/// flushing:
///
/// - **Whole head mark (`M_next` intact, `U` zero):** `M_next` bounds the wave
///   to `(m_at + 1)..uu`, nothing non-zero lies at or past `uu` or in any later
///   segment, an earlier frame inside the wave is zero or torn, and a later
///   frame inside the wave landed whole.
/// - **Missing or torn head mark (`M_next` all-zero or torn at `(us, uu)`):**
///   starting at or past `uu + 1` (after an optional zero/torn prefix of
///   missing earlier wave frames), `2..=layout.copies()` whole frames lie
///   directly adjacent (`next.at == prev.at + prev.units`, which no sequence
///   of single-frame writes produces because each single-frame write inserts a
///   mark unit) and hash-chain cleanly, with no mark or disconnected item
///   after a zero gap and nothing non-zero in any later segment.
///
/// Never drops any batch at or below `anchor.commit`, and leaves single-frame
/// logs and multi-fault gap states untouched (`recovering = true`).
fn relax_incomplete_grouped_wave(
    layout: Layout,
    segment_units: u32,
    scans: &[Scanned],
    anchor: &Anchor,
    expected_tail: u64,
    classed: Classed,
) -> Classed {
    if scans.is_empty() {
        return classed;
    }
    let unit = layout.unit() as u64;
    let size = u64::from(segment_units) * unit;
    let first_live = match scans.iter().position(|s| s.units > 0 && !s.is_zero()) {
        Some(i) => i,
        None => return classed,
    };
    let last_mark = scans.iter().enumerate().rev().find_map(|(si, scan)| {
        scan.items.iter().rev().find_map(|it| match &it.kind {
            ItemKind::Mark(m) => Some((si, it.at, m)),
            _ => None,
        })
    });
    let (ms, m_at, mark) = match last_mark {
        Some((si, at, m)) => (si, at, Some(m)),
        None => (first_live, 0, None),
    };
    if mark.is_some_and(|m| m.open) {
        return classed;
    }
    let closes = mark.is_some_and(|m| m.end >= size);
    let (us, uu) = match mark {
        Some(_) if closes => (ms + 1, 1),
        Some(m) => {
            if !m.end.is_multiple_of(unit) {
                return classed;
            }
            (ms, (m.end / unit) as u32)
        }
        None => (ms, 1),
    };

    // Case A: whole head mark `M_next` with `U` zero and a torn earlier frame
    // followed by a whole later frame strictly inside `(m_at + 1)..uu`.
    if mark.is_some()
        && !closes
        && uu > m_at.saturating_add(1)
        && uu <= scans[ms].units
        && scan_zero_at(&scans[ms], uu)
        && !scan_has_nonzero_from(&scans[ms], uu)
        && scans[ms + 1..].iter().all(Scanned::is_zero)
        && let Some(base_scans) = zero_tail_clone(scans, ms, m_at + 1)
        && let Ok(base_cls) = class_log_with(layout, segment_units, &base_scans, anchor)
        && base_cls.shown
        && !base_cls.open
    {
        let mut cur_pos = base_cls.last.unwrap_or(anchor.base);
        let mut cur_hash = base_cls.hash.or(anchor.base_hash);
        let mut cut_at = m_at + 1;
        for it in &scans[ms].items {
            if it.at < cut_at {
                continue;
            }
            if it.at >= uu {
                break;
            }
            match &it.kind {
                ItemKind::Frame {
                    header,
                    mark,
                    whole: true,
                } if it.at == cut_at
                    && it.at.saturating_add(it.units) <= uu
                    && cur_pos.checked_add(1) == Some(header.first.0)
                    && cur_hash.is_none_or(|h| h == header.parent) =>
                {
                    cut_at = it.at.saturating_add(it.units);
                    cur_pos = header.last().0;
                    cur_hash = Some(batch_header_hash_for(header, *mark));
                }
                _ => break,
            }
        }
        let has_mark_past = scans[ms]
            .items
            .iter()
            .any(|it| it.at >= cut_at && matches!(it.kind, ItemKind::Mark(_)));
        let has_whole_inside = scans[ms].items.iter().any(|it| {
            it.at >= cut_at
                && it.at.saturating_add(it.units) <= uu
                && matches!(it.kind, ItemKind::Frame { whole: true, .. })
        });
        if cut_at < uu
            && !has_mark_past
            && has_whole_inside
            && cur_pos.max(anchor.base) >= expected_tail
            && anchor.commit.is_none_or(|(c, _)| c <= cur_pos)
            && let Some(clean) = zero_tail_clone(scans, ms, cut_at)
            && let Ok(mut reclassed) = class_log_with(layout, segment_units, &clean, anchor)
            && reclassed.shown
            && !reclassed.open
            && anchor
                .commit
                .is_none_or(|(c, _)| reclassed.last.unwrap_or(anchor.base) >= c)
        {
            ensure_fill_before_marks(&mut reclassed.steps, ms, cut_at);
            return reclassed;
        }
    }

    // Case B: `M_next` at `(us, uu)` is all-zero or torn (not a whole mark or
    // whole frame), followed strictly past `uu` by 1..=copies whole frames of
    // a single unacknowledged grouped wave (with an adjacent pair or starting
    // at `uu + 2` behind a zero/torn first frame slot) with nothing whole or
    // marked after them and nothing non-zero in any later segment.
    if us >= scans.len()
        || scans[us].units <= uu.saturating_add(1)
        || !scans[us + 1..].iter().all(Scanned::is_zero)
    {
        return classed;
    }
    if scans[us]
        .items
        .iter()
        .any(|it| it.at >= uu && matches!(it.kind, ItemKind::Mark(_)))
    {
        return classed;
    }
    let m_slot_missing_or_torn = scan_zero_at(&scans[us], uu)
        || scans[us].items.iter().any(|it| {
            it.at <= uu
                && uu < it.at.saturating_add(it.units)
                && matches!(
                    it.kind,
                    ItemKind::Other | ItemKind::Frame { whole: false, .. }
                )
        });
    if !m_slot_missing_or_torn {
        return classed;
    }
    let Some(clean) = zero_tail_clone(scans, us, uu) else {
        return classed;
    };
    let Ok(mut reclassed) = class_log_with(layout, segment_units, &clean, anchor) else {
        return classed;
    };
    if !reclassed.shown || reclassed.open {
        return classed;
    }
    if mark.is_some() && !closes && uu > m_at.saturating_add(1) {
        let mut expect_unit = m_at.saturating_add(1);
        for it in &scans[ms].items {
            if it.at < m_at.saturating_add(1) {
                continue;
            }
            if it.at >= uu {
                break;
            }
            match it.kind {
                ItemKind::Frame { whole: true, .. }
                    if it.at == expect_unit
                        && reclassed
                            .batches
                            .iter()
                            .any(|b| b.seg == ms && b.at == it.at && b.intact) =>
                {
                    expect_unit = it.at.saturating_add(it.units);
                }
                _ => return classed,
            }
        }
        if expect_unit != uu {
            return classed;
        }
    }
    let cur_pos = reclassed.last.unwrap_or(anchor.base);
    let cur_hash = reclassed.hash.or(anchor.base_hash);
    if cur_pos.max(anchor.base) < expected_tail || anchor.commit.is_some_and(|(c, _)| c > cur_pos) {
        return classed;
    }
    if us > ms
        && let Some(sh) = scans[us].header
        && (sh.first.0 != cur_pos.saturating_add(1)
            || cur_hash.is_some_and(|h| h != sh.prev_chain_hash))
    {
        return classed;
    }
    let Some((last_whole_at, last_whole_end)) =
        scans[us].items.iter().rev().find_map(|it| match &it.kind {
            ItemKind::Frame { whole: true, .. } if it.at >= uu.saturating_add(1) => {
                Some((it.at, it.at.saturating_add(it.units)))
            }
            _ => None,
        })
    else {
        return classed;
    };
    let mut prev_end = uu.saturating_add(1);
    let mut prev_last = cur_pos;
    let mut prev_hash = cur_hash;
    let mut whole_count = 0usize;
    let mut missing_frames = 0usize;
    let mut saw_zero_after = false;
    let mut tail_end = last_whole_end;
    for it in &scans[us].items {
        if it.at.saturating_add(it.units) <= uu.saturating_add(1) {
            continue;
        }
        if it.at < last_whole_end {
            match &it.kind {
                ItemKind::Frame {
                    header,
                    mark,
                    whole: true,
                } if it.at >= prev_end => {
                    if it.at == prev_end {
                        if prev_last.checked_add(1) != Some(header.first.0)
                            || prev_hash.is_some_and(|h| h != header.parent)
                        {
                            return classed;
                        }
                    } else {
                        if header.first.0 <= prev_last.saturating_add(1) {
                            return classed;
                        }
                        missing_frames = missing_frames.saturating_add(1);
                    }
                    whole_count = whole_count.saturating_add(1);
                    prev_end = it.at.saturating_add(it.units);
                    prev_last = header.last().0;
                    prev_hash = Some(batch_header_hash_for(header, *mark));
                }
                ItemKind::Zero | ItemKind::Other | ItemKind::Frame { whole: false, .. }
                    if it.at.saturating_add(it.units) <= last_whole_at => {}
                _ => return classed,
            }
            continue;
        }
        match it.kind {
            ItemKind::Zero => saw_zero_after = true,
            ItemKind::Other | ItemKind::Frame { whole: false, .. }
                if !saw_zero_after && it.at == tail_end =>
            {
                tail_end = it.at.saturating_add(it.units);
            }
            _ => return classed,
        }
    }
    if whole_count >= 1
        && (2..=layout.copies()).contains(&whole_count.saturating_add(missing_frames))
    {
        ensure_fill_before_marks(&mut reclassed.steps, us, uu);
        return reclassed;
    }
    classed
}

/// Returns whether every byte in `0..len` of `file` reads as zero.
fn file_is_zero(file: &dyn File, len: u64) -> io::Result<bool> {
    let chunk = usize::try_from(len.min(FILL as u64)).unwrap_or(FILL);
    let mut buf = vec![0u8; chunk];
    let mut at = 0u64;
    while at < len {
        let want = (len - at).min(buf.len() as u64) as usize;
        if !read_full(file, at, &mut buf[..want])? {
            return Ok(false);
        }
        if buf[..want].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        at += want as u64;
    }
    Ok(true)
}

/// The units a start writes again and syncs before it acts on what it read
/// (D601): the frames of the write that the last whole mark heads, where
/// no later write was issued. That mark M is the last whole mark of the
/// last file that holds anything, and does not end its segment; the unit U
/// that M names as the end of its write is zero, or past the end of the
/// file; and a whole frame lies between them. The units are those from the
/// first unit after M that is not zero to the end of the last such unit
/// before U, as far as whole units of the file go. Returns the file, as an
/// index into `scans`, and the units `from..to`; `None` where there are no
/// such frames.
///
/// These are the frames point 2 of the rule keeps, U being zero, although
/// no mark vouches for them. When the sync of their write failed, the cache
/// can hold them while the disk does not, and a later sync with nothing new
/// written writes nothing (D34, D133): the start reads them from the cache
/// and would report them durable. Neither M nor the segment's header is
/// written again. M may be in doubt as well, but a crash that takes it
/// before the start's own mark after the frames is durable leaves U zero
/// after the mark before it, and the frames are not kept; one after that
/// leaves a unit that does not seal between frames, which the rule reads as
/// a lost mark. Written again, M could be torn with the frames by a crash
/// during the write. Where U is not zero, a later write was issued, which
/// happens only once M's write is durable.
fn tail_in_doubt(scans: &[Scanned], unit: u64, segment_units: u32) -> Option<(usize, u32, u32)> {
    let (si, scan) = scans.iter().enumerate().rev().find(|(_, s)| {
        s.header.is_some() || !s.blank || s.items.iter().any(|i| i.kind != ItemKind::Zero)
    })?;
    let (at, end) = scan.items.iter().rev().find_map(|i| match &i.kind {
        ItemKind::Mark(m) => Some((i.at, m.end / unit)),
        _ => None,
    })?;
    let u = u32::try_from(end).ok().filter(|u| *u < segment_units)?;
    let u_zero = scan
        .items
        .iter()
        .find(|i| i.at <= u && u < i.at.saturating_add(i.units))
        .is_none_or(|i| i.kind == ItemKind::Zero);
    if !u_zero {
        return None;
    }
    let between: Vec<&Item> = scan
        .items
        .iter()
        .filter(|i| i.at > at && i.at < u && i.kind != ItemKind::Zero)
        .collect();
    if !between
        .iter()
        .any(|i| matches!(i.kind, ItemKind::Frame { whole: true, .. }))
    {
        return None;
    }
    let from = between.first()?.at;
    let last = between.last()?;
    let whole = u32::try_from(scan.len / unit).unwrap_or(u32::MAX);
    let to = last.at.saturating_add(last.units).min(u).min(whole);
    (from < to).then_some((si, from, to))
}

/// Prepares `buf` so that `buf[from..]` begins on `mem_align` with room for
/// `len` additional bytes without reallocating, avoiding a staging copy when
/// writing past the page cache.
fn lead(buf: &mut zr_io::IoBuf, mem_align: usize, len: usize) -> usize {
    buf.clear();
    if mem_align <= 1 {
        return 0;
    }
    let need = len.saturating_add(mem_align);
    if buf.capacity() < need {
        buf.reserve(need);
    }
    let addr = buf.as_ptr().addr();
    let from = (mem_align - addr % mem_align) % mem_align;
    buf.resize(from, 0);
    from
}

/// What every segment of one replica's log shares, given by the caller
/// when the store starts and the same at every start: the size
/// of a unit, how many units a segment has, the secret the log's frames and
/// marks are sealed under, and the number of the cluster.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    layout: Layout,
    segment_units: u32,
    cluster_id: u64,
}

impl Shape {
    /// The shape with units of `unit` bytes, a power of two from 4096 to
    /// 65,536, and segments of `segment_units` units, from 6 to
    /// [`MAX_SEGMENT_UNITS`]. `None` for any other size.
    pub fn new(unit: u32, segment_units: u32, secret: LogSecret, cluster_id: u64) -> Option<Shape> {
        let layout = Layout::new(unit, secret)?;
        let fits = (MIN_SEGMENT_UNITS..=MAX_SEGMENT_UNITS).contains(&segment_units);
        fits.then_some(Shape {
            layout,
            segment_units,
            cluster_id,
        })
    }

    /// The size of a unit for files whose write unit, or the alignment
    /// their direct writes need, is `align` bytes ([`Dir::write_unit`]):
    /// the larger of 4096 and that, so that no write rewrites a unit it does
    /// not cover. It is fixed when the store is made; where it is more than
    /// 65,536, [`Shape::new`] makes no shape.
    pub fn unit_for(align: usize) -> u32 {
        u32::try_from(align).unwrap_or(u32::MAX).max(MIN_UNIT)
    }

    /// The size of a unit in bytes.
    pub fn unit(self) -> usize {
        self.layout.unit()
    }

    /// How many units a segment has.
    pub fn segment_units(self) -> u32 {
        self.segment_units
    }

    /// The layout of the log's frames and marks: the size of a unit, and
    /// the secret they are sealed under.
    #[cfg(any(test, feature = "simulator"))]
    #[doc(hidden)]
    pub fn layout(self) -> Layout {
        self.layout
    }

    /// The size of a segment in bytes.
    pub fn segment_bytes(self) -> u64 {
        self.at(self.segment_units)
    }

    /// The offset in bytes of unit `unit` of a segment.
    fn at(self, unit: u32) -> u64 {
        u64::from(unit) * self.layout.unit() as u64
    }
}

/// What only the store knows of its own work, for the report of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SegmentCounters {
    /// Writes that carried frames.
    pub frame_writes: u64,
    /// Batches in those writes.
    pub frames: u64,
    /// Marks that rode at the head of a write of frames.
    pub marks_at_head: u64,
    /// Marks written without a frame: the one that covers a frame, the one
    /// that ends a segment, those of a cut and those a start wrote.
    pub marks_alone: u64,
    /// Appends that found the file of the next segment not ready and
    /// waited for it.
    pub waited_for_segment: u64,
    /// Files prepared for a next segment.
    pub prepared: u64,
    /// The durable writes appends waited for, all of them together: two
    /// for a batch, and one more for each segment it ended.
    pub append_syncs: u64,
    /// The steps the start took before it reported: 0 when it found the
    /// log as a store that ran whole leaves it.
    pub start_steps: u64,
    /// Batches currently held in the park outside the segments.
    pub park_entries: u64,
    /// Total file bytes of the batches currently held in the park.
    pub park_bytes: u64,
    /// Appends completed since the oldest batch currently in the park
    /// entered it, or 0 when the park is empty.
    pub park_oldest_age: u64,
    /// Zero bytes written through to pre-fill new segments, refill shortened
    /// segments after a cut, or zero released segments in place for reuse.
    pub write_through_bytes: u64,
    /// Whole segment files zero-filled and synced (freshly prepared segments
    /// plus released segments zeroed in place for reuse).
    pub segments_zeroed: u64,
    /// Next segments prepared by renaming an already-zeroed pooled file
    /// instead of creating a new segment file.
    pub segments_reused: u64,
    /// Segment file writes made durable across appends, marks, repairs, cuts,
    /// and startup recovery steps.
    pub durable_writes: u64,
    /// Of `durable_writes`, those issued asynchronously on a file reporting
    /// `direct_align() > 1` with aligned offset and length (a single
    /// `O_DIRECT` + `RWF_DSYNC` write where supported).
    pub direct_writes: u64,
    /// File data-sync barriers completed on segment and pooled files
    /// (`file.sync()`, the data-sync half of non-direct asynchronous writes,
    /// and fresh segment preparation syncs).
    pub data_syncs: u64,
    /// Directory syncs completed on the log directory across removals, pool
    /// renames, and completed segment preparations or reuses.
    pub dir_syncs: u64,
    /// Directory syncs waited for on the append path because the next segment
    /// was not yet ready. Zero on steady-state appends.
    pub append_dir_syncs: u64,
    /// Batches written through the grouped append pipeline.
    pub grouped_batches: u64,
    /// Frame-carrying writes submitted and settled through the grouped append
    /// pipeline.
    pub groups_submitted: u64,
    /// Completion marks that rode at the head of a following frame-carrying
    /// write in the grouped pipeline instead of taking a separate write.
    pub shared_marks: u64,
    /// Largest number of batches coalesced into a single frame-carrying write.
    pub max_group_size: u64,
    /// Steps that returned waiting for an asynchronous write or background
    /// segment preparation to finish.
    pub step_waits: u64,
}

/// Where one batch lies in its segment.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Batch {
    first: u64,
    /// The unit its frame starts at.
    at: u32,
    /// The units its frame takes, or for a batch whose header is lost the
    /// units it was found in; 0 if they are not known.
    units: u32,
    /// What its header says; `None` once it is lost.
    header: Option<BatchHeader>,
    /// Control mark carried by the frame (`Plain`, `Group`, or `Incarnation`).
    mark: BatchMark,
}

/// One entry of a segment's index as a reader gets it.
struct Slot {
    first: u64,
    at: u32,
    units: u32,
}

/// The index of one segment that readers share: the first
/// position of each frame as a distance from the segment's, the unit it
/// starts at and the units it takes, 8 bytes for each. The store adds an
/// entry and then publishes the count; nothing in it is changed in place.
struct SegIndex {
    seq: u64,
    first: u64,
    slots: Box<[AtomicU64]>,
    end: AtomicUsize,
}

impl SegIndex {
    /// The index of segment `seq`, which starts at `first`, with `batches`
    /// in it and room for `room` entries in all.
    fn of(seq: u64, first: u64, batches: &[Batch], room: usize) -> Arc<SegIndex> {
        let slots = (0..room.max(batches.len()))
            .map(|_| AtomicU64::new(0))
            .collect();
        let index = SegIndex {
            seq,
            first,
            slots,
            end: AtomicUsize::new(0),
        };
        for batch in batches {
            index.push(batch);
        }
        Arc::new(index)
    }

    /// Adds the entry of `batch` after the others. Only the store calls
    /// it. Returns `false` if no room is left.
    fn push(&self, batch: &Batch) -> bool {
        let end = self.end.load(Ordering::Relaxed);
        let Some(slot) = self.slots.get(end) else {
            return false;
        };
        let distance = u32::try_from(batch.first.saturating_sub(self.first)).unwrap_or(u32::MAX);
        let entry = (u64::from(distance) << 32)
            | (u64::from(batch.at & 0xffff) << 16)
            | u64::from(batch.units & 0xffff);
        slot.store(entry, Ordering::Relaxed);
        self.end.store(end + 1, Ordering::Release);
        true
    }

    /// The entry of the last frame that starts at `lsn` or before it.
    fn find(&self, lsn: u64) -> Option<Slot> {
        let distance = lsn.checked_sub(self.first)?;
        let end = self.end.load(Ordering::Acquire).min(self.slots.len());
        let slots = &self.slots[..end];
        let after = slots.partition_point(|s| (s.load(Ordering::Relaxed) >> 32) <= distance);
        let entry = slots.get(after.checked_sub(1)?)?.load(Ordering::Relaxed);
        Some(Slot {
            first: self.first + (entry >> 32),
            at: ((entry >> 16) & 0xffff) as u32,
            units: (entry & 0xffff) as u32,
        })
    }
}

/// What the store and its readers share.
struct Shared {
    dir: Arc<dyn Dir>,
    layout: Layout,
    /// The byte length of each segment file.
    segment_bytes: u64,
    /// Maximum `.frame` file size read from the park into memory.
    max_file_bytes: u64,
    /// The first position a reader may ask for: the one after the last
    /// released.
    start: AtomicU64,
    /// The last position held in the segments (`0` when empty, `u64::MAX` when
    /// the last segment batch has no known end).
    seg_end: AtomicU64,
    /// The index of each segment, in order. The store takes the lock when
    /// a segment is added, removed or given a new index; a reader when it
    /// moves to another segment, or finds nothing where it looked.
    segs: Mutex<Vec<Arc<SegIndex>>>,
    /// The directory of the park.
    park: Arc<dyn Dir>,
    /// How many batches the park holds: a reader that finds nothing in the
    /// segments looks in the park only when it holds one.
    parked: AtomicUsize,
    /// The batches the park holds, given anew whenever that changes.
    park_view: Mutex<Arc<park::View>>,
}

impl Shared {
    fn segs(&self) -> MutexGuard<'_, Vec<Arc<SegIndex>>> {
        self.segs.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The batches the park holds now.
    fn park_view(&self) -> Arc<park::View> {
        let view = self.park_view.lock().unwrap_or_else(|e| e.into_inner());
        view.clone()
    }
}

/// One segment of the log, as the store knows it.
struct Seg {
    seq: u64,
    /// The first position in it.
    first: u64,
    batches: Vec<Batch>,
    index: Arc<SegIndex>,
}

/// The file prepared ahead for the next segment.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Spare {
    /// None was asked for.
    None,
    /// It is being made, either freshly zero-filled (`reused == false`) or
    /// renamed from an already-zeroed pooled segment (`reused == true`).
    Preparing { seq: u64, reused: bool },
    /// It is there: a whole segment of zeros, durable with its name.
    Ready(u64),
    /// It could not be made, and is not made again: the next look at it
    /// stops the store.
    Failed { seq: u64 },
}

impl Spare {
    /// The sequence number of the file, there or not.
    fn seq(self) -> Option<u64> {
        match self {
            Spare::None => None,
            Spare::Preparing { seq, .. } | Spare::Ready(seq) | Spare::Failed { seq } => Some(seq),
        }
    }
}

/// One change to the files of the log. Each is made durable before the
/// next is issued.
enum Io {
    /// One write, then a sync of the file.
    Write { seq: u64, at: u32, bytes: Vec<u8> },
    /// A change of length, then a sync of the file. The file prepared
    /// ahead (`spare`) may be missing.
    SetLen { seq: u64, units: u32, spare: bool },
    /// The file made a whole segment long and zeros written from unit
    /// `from` to its end, then a sync.
    Fill { seq: u64, from: u32 },
    /// A removal, then a sync of the directory.
    Unlink { seq: u64, spare: bool },
    /// The removals of the files of segments `seqs`, then one sync of the
    /// directory.
    Remove { seqs: Vec<u64> },
    /// Renames a released segment file `seq.rseg` to `seq.rpool`, then syncs
    /// the directory before any bytes are overwritten.
    PoolRename { seq: u64 },
    /// Overwrites `seq.rpool` with zeros in place (keeping its allocated
    /// extents intact when already full length), syncs the file, and enters
    /// `seq` into the ready pool.
    PoolZero { seq: u64 },
    /// Empties a leftover or excess pooled file `seq.rpool` and syncs it.
    PoolEmpty { seq: u64 },
    /// Removes pooled files `seqs` and syncs the directory once.
    PoolUnlink { seqs: Vec<u64> },
    /// The file of segment `seq`, prepared: waited for if it is being
    /// made, asked for if it is not. A preparation that failed fails it.
    Prepare { seq: u64 },
    /// Whatever is being prepared has come to an end. A preparation that
    /// failed fails it.
    Quiet,
    /// Writes a batch for `first` into `<first>.part` (`sector` at 0 and
    /// `frame` at `BATCH_AT`), then syncs the part, writes `doubt.mark` if
    /// `mark` or `bulk_mark` is set, and renames it to `<first>.frame`.
    ParkPart {
        first: u64,
        sector: [u8; SECTOR],
        frame: Bytes,
        mark: bool,
        bulk_mark: bool,
    },
    /// One sync of the park directory (bulk P3 or boot, never retried).
    ParkSync,
    /// Sync of the park directory for a single park write: clears `first` from
    /// `doubt.mark` on success, or marks W2 and retries once on failure.
    ParkSyncSingle {
        first: u64,
        sector: [u8; SECTOR],
        frame: Bytes,
        retried: bool,
    },
    /// The park's file of the batch at `first` emptied, then a sync of the
    /// file.
    ParkEmpty { first: u64 },
    /// The removals of the park's files of the batches at `firsts`, then
    /// one sync of the park.
    ParkUnlink { firsts: Vec<u64> },
    /// The park's file of the batch at `from` named for the batch at `to`,
    /// then a sync of the park. When `keep_mark` is true, `to` stays in
    /// `doubt.mark` after the sync (and `from` is removed once `to` is synced).
    ParkRename {
        from: u64,
        to: u64,
        mark: bool,
        keep_mark: bool,
    },
    /// Raises the durable `meta` tail marker to at least `lsn`.
    TailRaise(u64),
    /// Lowers the durable `meta` tail marker to at most `lsn` before cutting.
    TailLower(u64),
}

/// The files of the log and the steps taken on them.
struct Disk {
    dir: Arc<dyn Dir>,
    shape: Shape,
    /// The files open now: those of the operation under way, and the last
    /// segment's.
    files: BTreeMap<u64, Box<dyn File>>,
    spare: Spare,
    /// The preparation under way, while `spare` says there is one.
    preparing: Option<Box<dyn zr_io::Pending>>,
    /// Why the preparation failed, while `spare` says it did.
    failure: Option<io::Error>,
    counters: SegmentCounters,
    /// Whether each write is one write-and-sync in flight, polled
    /// (`SegmentStore::poll_writes` / `SegmentStore::enable_data_sync_writes`).
    polled: bool,
    /// The segment whose file has a write-and-sync in flight.
    in_flight: Option<u64>,
    /// Whether the asynchronous write currently in flight qualifies for a
    /// direct data-sync write (`direct_align() > 1` with aligned offset/len).
    in_flight_direct: bool,
    /// Reusable buffer handed to `File::begin_write_sync_from` and returned on
    /// completion so steady-state writes avoid reallocation and staging copies.
    write_buf: zr_io::IoBuf,
    /// Maximum number of zeroed released segments retained in `pool`.
    reuse_segments: usize,
    /// Sequence numbers of durable, full-length, all-zero `.rpool` files ready
    /// to be renamed onto the next segment sequence number.
    pool: VecDeque<u64>,
    /// Open handle to the `.rpool` file currently being zeroed or emptied
    /// between `issue` and `settle`, keeping write and sync on the same open
    /// file description.
    pool_file: Option<(u64, Box<dyn File>)>,
    /// Whether the active `Io::Prepare` had to wait on a segment not yet ready.
    waited_prepare: bool,
    /// The directory of the park.
    park: Arc<dyn Dir>,
    /// The park's files open now, by the first position of their batch.
    parked: BTreeMap<u64, Box<dyn File>>,
    /// The park's `.part` files open now, by the first position of their batch.
    parked_parts: BTreeMap<u64, Box<dyn File>>,
    /// The park's unsynced doubt mark.
    park_mark: DoubtMark,
    /// Which single-batch renames in the park are marked at W1.
    park_policy: MarkPolicy,
    /// Highest batch first seen in the park; lowered only by a completed cut.
    park_highest: Option<u64>,
    /// Metadata directory holding the superblock and the `tail.<lsn>` marker.
    meta: Arc<dyn Dir>,
    /// Highest tail position recorded by `tail.<lsn>` in `meta` (`0` if absent).
    tail_lsn: u64,
    /// Whether `tail.<tail_lsn>` currently exists in `meta`.
    tail_present: bool,
}

impl Disk {
    fn file(&mut self, seq: u64) -> io::Result<&mut Box<dyn File>> {
        match self.files.entry(seq) {
            Entry::Occupied(e) => Ok(e.into_mut()),
            Entry::Vacant(e) => Ok(e.insert(self.dir.open(&segment_file(seq))?)),
        }
    }

    /// Removes `park/doubt.mark` when the park holds no `.frame` or `.part`
    /// files.
    fn prune_empty_park_mark(&mut self) -> io::Result<()> {
        if !self.park_mark.existed() {
            return Ok(());
        }
        let has_files = self
            .park
            .list()?
            .iter()
            .any(|n| batch_of(n).is_some() || part_of(n).is_some());
        if !has_files {
            remove_if_present(&*self.park, MARK)?;
            self.park_mark.cleared();
        }
        Ok(())
    }

    /// Whether a single park write or relabel at `first` is marked at W1.
    fn should_mark_park(&self, append: bool, first: u64) -> bool {
        match self.park_policy {
            MarkPolicy::None => false,
            MarkPolicy::Every => true,
            MarkPolicy::BelowHighest => !append || self.park_highest.is_some_and(|hi| first <= hi),
        }
    }

    /// The park's file of the batch at `first`.
    fn parked(&mut self, first: u64) -> io::Result<&mut Box<dyn File>> {
        match self.parked.entry(first) {
            Entry::Occupied(e) => Ok(e.into_mut()),
            Entry::Vacant(e) => Ok(e.insert(self.park.open(&batch_file(first))?)),
        }
    }

    /// Starts making the file of segment `seq`, reusing an already-zeroed
    /// pooled segment file via rename when one is available.
    fn prepare(&mut self, seq: u64) {
        let target = segment_file(seq);
        if let Some(pool_seq) = self.pool.pop_front() {
            let handle = self.dir.begin_rename(&pool_file(pool_seq), &target);
            self.preparing = Some(handle);
            self.spare = Spare::Preparing { seq, reused: true };
        } else {
            let handle = self.dir.begin_prepare(&target, self.shape.segment_bytes());
            self.preparing = Some(handle);
            self.spare = Spare::Preparing { seq, reused: false };
        }
    }

    /// The error a look at a preparation that failed stops the store with.
    /// Segment preparations are never tried again: after a sync that failed,
    /// one that succeeds proves nothing of what the first left, and the next
    /// start, which syncs and reads back every file, is the only second try
    /// (unlike the single parked batch directory-sync rewrite, D835).
    fn failed(&self, seq: u64) -> io::Error {
        let why = self.failure.as_ref().map(|e| (e.kind(), e.to_string()));
        let (kind, why) = why.unwrap_or((io::ErrorKind::Other, String::new()));
        io::Error::new(
            kind,
            format!("the file of segment {seq} could not be prepared: {why}"),
        )
    }

    /// Looks whether the preparation under way has ended.
    fn poll_spare(&mut self) {
        let Spare::Preparing { seq, reused } = self.spare else {
            return;
        };
        let result = match self.preparing.as_mut() {
            Some(handle) => handle.poll(),
            None => Some(Err(io::Error::other("the preparation was lost"))),
        };
        match result {
            None => {}
            Some(Ok(())) => {
                self.preparing = None;
                self.counters.prepared += 1;
                self.counters.dir_syncs += 1;
                if reused {
                    self.counters.segments_reused += 1;
                } else {
                    self.counters.data_syncs += 1;
                    self.counters.segments_zeroed += 1;
                    self.counters.write_through_bytes = self
                        .counters
                        .write_through_bytes
                        .saturating_add(self.shape.segment_bytes());
                }
                self.spare = Spare::Ready(seq);
            }
            Some(Err(e)) => {
                self.preparing = None;
                self.failure = Some(e);
                self.spare = Spare::Failed { seq };
            }
        }
    }

    /// Lets the write in flight, or else the preparation under way, go on
    /// for a moment.
    fn wait(&mut self) {
        if let Some(seq) = self.in_flight
            && let Some(file) = self.files.get_mut(&seq)
        {
            file.wait_write_sync(Duration::from_micros(100));
        } else if let Some(handle) = self.preparing.as_mut() {
            handle.wait(Duration::from_micros(100));
        }
    }

    /// Issues a segment write at unit `at` using either aligned asynchronous
    /// data-sync writes (`self.polled`) or a synchronous buffered write.
    fn issue_write(&mut self, seq: u64, at: u32, bytes: &[u8]) -> io::Result<()> {
        let offset = self.shape.at(at);
        if self.polled {
            let mut buf = std::mem::take(&mut self.write_buf);
            let file = self.file(seq)?;
            let mem_align = file.direct_mem_align();
            let direct_align = file.direct_align();
            let direct = direct_align > 1
                && !bytes.is_empty()
                && bytes.len() <= (1 << 30)
                && offset.is_multiple_of(direct_align as u64)
                && bytes.len().is_multiple_of(direct_align);
            let from = lead(&mut buf, mem_align, bytes.len());
            buf.extend_from_slice(bytes);
            file.begin_write_sync_from(offset, buf, from, 0)?;
            self.in_flight = Some(seq);
            self.in_flight_direct = direct;
            Ok(())
        } else {
            self.file(seq)?.write_at(offset, bytes)
        }
    }

    /// Settles a segment write previously started by [`Disk::issue_write`].
    fn settle_write(&mut self, seq: u64) -> io::Result<bool> {
        if self.in_flight == Some(seq) {
            match self.file(seq)?.poll_write_sync() {
                None => Ok(false),
                Some((mut buf, result)) => {
                    self.in_flight = None;
                    let direct = self.in_flight_direct;
                    self.in_flight_direct = false;
                    if buf.capacity() <= MAX_RETAINED_WRITE_BUF {
                        buf.clear();
                        self.write_buf = buf;
                    }
                    result?;
                    self.counters.durable_writes += 1;
                    if direct {
                        self.counters.direct_writes += 1;
                    } else {
                        self.counters.data_syncs += 1;
                    }
                    Ok(true)
                }
            }
        } else {
            self.file(seq)?.sync()?;
            self.counters.durable_writes += 1;
            self.counters.data_syncs += 1;
            Ok(true)
        }
    }

    /// Issues `io`: its change reaches the cache.
    fn issue(&mut self, io: &Io) -> io::Result<()> {
        match io {
            Io::Write { seq, at, bytes } => self.issue_write(*seq, *at, bytes),
            Io::SetLen { seq, units, spare } => {
                let len = self.shape.at(*units);
                match self.file(*seq) {
                    Ok(file) => file.set_len(len),
                    Err(e) if *spare && e.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Io::Fill { seq, from } => {
                let size = self.shape.segment_bytes();
                let mut at = self.shape.at(*from);
                let file = self.file(*seq)?;
                file.set_len(size)?;
                let chunk =
                    usize::try_from(size.saturating_sub(at).min(FILL as u64)).unwrap_or(FILL);
                let zeros = vec![0u8; chunk];
                while at < size {
                    let n = (size - at).min(zeros.len() as u64) as usize;
                    file.write_at(at, &zeros[..n])?;
                    at += n as u64;
                }
                Ok(())
            }
            Io::Unlink { seq, spare } => {
                self.files.remove(seq);
                let name = segment_file(*seq);
                if *spare {
                    self.spare = Spare::None;
                    self.preparing = None;
                    remove_if_present(&*self.dir, &name)
                } else {
                    self.dir.remove(&name)
                }
            }
            Io::Remove { seqs } => {
                for seq in seqs {
                    self.files.remove(seq);
                    self.dir.remove(&segment_file(*seq))?;
                }
                Ok(())
            }
            Io::PoolRename { seq } => {
                self.files.remove(seq);
                self.dir.rename(&segment_file(*seq), &pool_file(*seq))
            }
            Io::PoolZero { seq } => {
                let size = self.shape.segment_bytes();
                let mut file = self.dir.open(&pool_file(*seq))?;
                if file.len()? != size {
                    file.set_len(size)?;
                }
                let chunk = usize::try_from(size.min(FILL as u64)).unwrap_or(FILL);
                let zeros = vec![0u8; chunk];
                let mut at = 0u64;
                while at < size {
                    let n = (size - at).min(zeros.len() as u64) as usize;
                    file.write_at(at, &zeros[..n])?;
                    at += n as u64;
                }
                self.pool_file = Some((*seq, file));
                Ok(())
            }
            Io::PoolEmpty { seq } => match self.dir.open(&pool_file(*seq)) {
                Ok(mut file) => {
                    file.set_len(0)?;
                    self.pool_file = Some((*seq, file));
                    Ok(())
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            },
            Io::PoolUnlink { seqs } => {
                for seq in seqs {
                    if self.pool_file.as_ref().is_some_and(|(s, _)| s == seq) {
                        self.pool_file = None;
                    }
                    remove_if_present(&*self.dir, &pool_file(*seq))?;
                }
                Ok(())
            }
            Io::Prepare { seq } => {
                self.poll_spare();
                match self.spare {
                    Spare::Ready(ready) if ready == *seq => {
                        self.waited_prepare = false;
                        Ok(())
                    }
                    Spare::Preparing { seq: making, .. } if making == *seq => {
                        self.counters.waited_for_segment += 1;
                        self.waited_prepare = true;
                        Ok(())
                    }
                    Spare::None => {
                        self.counters.waited_for_segment += 1;
                        self.waited_prepare = true;
                        self.prepare(*seq);
                        Ok(())
                    }
                    Spare::Failed { seq: failed } => {
                        self.waited_prepare = false;
                        Err(self.failed(failed))
                    }
                    _ => {
                        self.waited_prepare = false;
                        Err(io::Error::other(
                            "the file prepared is not the next segment's",
                        ))
                    }
                }
            }
            Io::Quiet => Ok(()),
            Io::ParkPart {
                first,
                sector,
                frame,
                ..
            } => {
                let file = write_part(&*self.park, *first, sector, frame)?;
                self.parked_parts.insert(*first, file);
                Ok(())
            }
            Io::ParkSync | Io::ParkSyncSingle { .. } => Ok(()),
            Io::ParkEmpty { first } => self.parked(*first)?.set_len(0),
            Io::ParkUnlink { firsts } => {
                for first in firsts {
                    self.parked.remove(first);
                    self.park.remove(&batch_file(*first))?;
                }
                self.prune_empty_park_mark()?;
                Ok(())
            }
            Io::ParkRename { from, to, mark, .. } => {
                self.parked.remove(from);
                self.parked.remove(to);
                let had_from = self.park_mark.contains(*from);
                if *mark {
                    self.park_mark.add_replacing(&*self.park, *from, *to)?;
                }
                if let Err(e) = self.park.rename(&batch_file(*from), &batch_file(*to)) {
                    if had_from && !self.park_mark.contains(*from) {
                        let _ = self.park_mark.add_replacing(&*self.park, *to, *from);
                    }
                    return Err(e);
                }
                self.park_highest = Some(self.park_highest.map_or(*to, |hi| hi.max(*to)));
                Ok(())
            }
            Io::TailRaise(_) | Io::TailLower(_) => Ok(()),
        }
    }

    /// Makes `io`, which was issued, durable. Returns `false` if it is
    /// waiting for a file that is still being prepared, or for its write
    /// in flight: nothing more was done, and it is to be called again.
    fn settle(&mut self, io: &Io) -> io::Result<bool> {
        match io {
            Io::Write { seq, .. } => self.settle_write(*seq),
            Io::Fill { seq, from } => {
                self.file(*seq)?.sync()?;
                self.counters.data_syncs += 1;
                let written = self
                    .shape
                    .segment_bytes()
                    .saturating_sub(self.shape.at(*from));
                self.counters.write_through_bytes =
                    self.counters.write_through_bytes.saturating_add(written);
                Ok(true)
            }
            Io::SetLen { seq, spare, .. } => match self.file(*seq) {
                Ok(file) => {
                    file.sync()?;
                    self.counters.data_syncs += 1;
                    Ok(true)
                }
                Err(e) if *spare && e.kind() == io::ErrorKind::NotFound => Ok(true),
                Err(e) => Err(e),
            },
            Io::Unlink { .. }
            | Io::Remove { .. }
            | Io::PoolRename { .. }
            | Io::PoolUnlink { .. } => {
                self.dir.sync()?;
                self.counters.dir_syncs += 1;
                Ok(true)
            }
            Io::PoolZero { seq } => {
                let size = self.shape.segment_bytes();
                let mut file = match self.pool_file.take() {
                    Some((open_seq, file)) if open_seq == *seq => file,
                    _ => self.dir.open(&pool_file(*seq))?,
                };
                file.sync()?;
                let zeroed = matches!(file_is_zero(&*file, size), Ok(true));
                drop(file);
                self.counters.data_syncs += 1;
                if zeroed {
                    self.counters.segments_zeroed += 1;
                    self.counters.write_through_bytes =
                        self.counters.write_through_bytes.saturating_add(size);
                    if !self.pool.contains(seq) {
                        self.pool.push_back(*seq);
                    }
                } else {
                    if let Ok(mut tainted) = self.dir.open(&pool_file(*seq))
                        && tainted.set_len(0).is_ok()
                    {
                        let _ = tainted.sync();
                    }
                    remove_if_present(&*self.dir, &pool_file(*seq))?;
                    self.dir.sync()?;
                }
                Ok(true)
            }
            Io::PoolEmpty { seq } => {
                if let Some((open_seq, mut file)) = self.pool_file.take()
                    && open_seq == *seq
                {
                    file.sync()?;
                    self.counters.data_syncs += 1;
                }
                Ok(true)
            }
            Io::Prepare { seq } => {
                self.poll_spare();
                match self.spare {
                    Spare::Ready(ready) if ready == *seq => {
                        if std::mem::take(&mut self.waited_prepare) {
                            self.counters.append_dir_syncs += 1;
                        }
                        Ok(true)
                    }
                    Spare::Preparing { .. } => Ok(false),
                    Spare::Failed { seq: failed } => {
                        self.waited_prepare = false;
                        Err(self.failed(failed))
                    }
                    _ => {
                        self.waited_prepare = false;
                        Err(io::Error::other(
                            "the file prepared is not the next segment's",
                        ))
                    }
                }
            }
            Io::Quiet => {
                self.poll_spare();
                match self.spare {
                    Spare::Preparing { .. } => Ok(false),
                    Spare::Failed { seq: failed } => Err(self.failed(failed)),
                    Spare::None | Spare::Ready(_) => Ok(true),
                }
            }
            Io::ParkPart {
                first,
                mark,
                bulk_mark,
                ..
            } => {
                let mut file = self.parked_parts.remove(first).ok_or_else(|| {
                    io::Error::other("park temporary file handle missing before sync")
                })?;
                file.sync()?;
                if *bulk_mark {
                    self.park_mark.add_bulk(&*self.park)?;
                } else if *mark {
                    self.park_mark.add(&*self.park, *first)?;
                }
                self.park.rename(&part_file(*first), &batch_file(*first))?;
                self.parked.insert(*first, file);
                self.park_highest = Some(self.park_highest.map_or(*first, |hi| hi.max(*first)));
                Ok(true)
            }
            Io::ParkEmpty { first } => {
                self.parked(*first)?.sync()?;
                Ok(true)
            }
            Io::ParkSync => {
                self.park.sync()?;
                self.park_mark.remove_best_effort(&*self.park, BULK_MARK);
                Ok(true)
            }
            Io::ParkUnlink { .. } => {
                self.park.sync()?;
                Ok(true)
            }
            Io::ParkSyncSingle { first, .. } => {
                self.park.sync()?;
                self.park_mark.remove_best_effort(&*self.park, *first);
                Ok(true)
            }
            Io::ParkRename {
                from,
                to,
                keep_mark,
                ..
            } => {
                self.park.sync()?;
                if *keep_mark {
                    if from != to {
                        self.park_mark.remove_best_effort(&*self.park, *from);
                    }
                } else {
                    self.park_mark.remove_best_effort(&*self.park, *to);
                }
                Ok(true)
            }
            Io::TailRaise(target) => {
                self.raise_tail_mark(*target)?;
                Ok(true)
            }
            Io::TailLower(target) => {
                if *target < self.tail_lsn {
                    self.lower_tail_mark(*target)?;
                }
                Ok(true)
            }
        }
    }

    /// Raises the zero-byte `tail.<lsn>` marker in `meta` by renaming the
    /// existing marker in place without listing or syncing `meta`, keeping
    /// steady-state appends at zero `dir_syncs` and zero `lists`.
    fn raise_tail_mark(&mut self, target: u64) -> io::Result<()> {
        if target <= self.tail_lsn {
            return Ok(());
        }
        let new_name = tail_file(target);
        if self.tail_present {
            let old_name = tail_file(self.tail_lsn);
            match self.meta.rename(&old_name, &new_name) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    drop(self.meta.create(&new_name)?);
                }
                Err(e) => return Err(e),
            }
        } else {
            drop(self.meta.create(&new_name)?);
        }
        self.tail_lsn = target;
        self.tail_present = true;
        Ok(())
    }

    /// Lowers the zero-byte `tail.<lsn>` marker in `meta` before cutting
    /// segments, removing stale markers and syncing `meta` durably.
    fn lower_tail_mark(&mut self, target: u64) -> io::Result<()> {
        if target >= self.tail_lsn && self.tail_present {
            return Ok(());
        }
        let target_name = tail_file(target);
        let existing = self.meta.list()?;
        let has_target = existing.iter().any(|name| name == &target_name);
        if !has_target {
            drop(self.meta.create(&target_name)?);
        }
        for name in existing {
            if tail_of(&name).is_some() && name != target_name {
                remove_if_present(&*self.meta, &name)?;
            }
        }
        self.meta.sync()?;
        self.tail_lsn = target;
        self.tail_present = true;
        Ok(())
    }

    /// Carries out `ios` in order, each durable before the next, as a
    /// start does. `done` counts the steps made durable. With `stop`, it
    /// returns `false` right after it issued the step of that number,
    /// before it made it durable, for a test to let a crash fall there.
    fn carry(&mut self, ios: &[Io], done: &mut u64, stop: Option<u64>) -> io::Result<bool> {
        for io in ios {
            self.issue(io)?;
            if stop == Some(*done) {
                return Ok(false);
            }
            while !self.settle(io)? {
                self.wait();
            }
            *done += 1;
        }
        Ok(true)
    }
}

/// Which operation wrote a batch appended to the segments.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum AppendAs {
    Append,
    Overwrite,
    Replace,
    Unpark,
}

/// Maximum bytes written by a single un-park write piece (or one unit when a
/// unit is larger).
const TIDY_CHUNK: usize = 64 * 1024;

/// One piece of un-park work: a write of at most [`TIDY_CHUNK`] bytes, a
/// sync, or a single file or directory step.
enum Piece {
    Prepare {
        seq: u64,
        issued: bool,
    },
    Quiet,
    Write {
        seq: u64,
        offset: u64,
        bytes: Vec<u8>,
    },
    SyncSeg {
        seq: u64,
        spare: bool,
        durable_write: bool,
        fill_bytes: u64,
    },
    SetLen {
        seq: u64,
        units: u32,
        spare: bool,
    },
    Fill {
        seq: u64,
        from: u32,
    },
    UnlinkSeg {
        seq: u64,
        spare: bool,
    },
    RemoveSegs {
        seqs: Vec<u64>,
    },
    SyncDir,
    ParkEmpty {
        first: u64,
    },
    ParkSyncFile {
        first: u64,
    },
    ParkUnlink {
        first: u64,
    },
    ParkSyncDir,
    TailRaise(u64),
    TailLower(u64),
}

/// One parked batch currently being moved back into the segments, piece by
/// piece, followed by the removal of its park copy.
struct Tidy {
    first: u64,
    pieces: VecDeque<Piece>,
    after: Option<After>,
    follow_append: Option<(u64, Bytes)>,
    drop_copy: bool,
}

/// Splits segment `ios` into individual un-park pieces so each write stays
/// within [`TIDY_CHUNK`] bytes and each sync is a piece of its own.
fn push_pieces(shape: Shape, ios: Vec<Io>, out: &mut VecDeque<Piece>) {
    let chunk_size = TIDY_CHUNK.max(shape.unit());
    for io in ios {
        match io {
            Io::Prepare { seq } => out.push_back(Piece::Prepare { seq, issued: false }),
            Io::Quiet => out.push_back(Piece::Quiet),
            Io::Write { seq, at, bytes } => {
                let mut offset = shape.at(at);
                for chunk in bytes.chunks(chunk_size) {
                    out.push_back(Piece::Write {
                        seq,
                        offset,
                        bytes: chunk.to_vec(),
                    });
                    offset += chunk.len() as u64;
                }
                out.push_back(Piece::SyncSeg {
                    seq,
                    spare: false,
                    durable_write: true,
                    fill_bytes: 0,
                });
            }
            Io::SetLen { seq, units, spare } => {
                out.push_back(Piece::SetLen { seq, units, spare });
                out.push_back(Piece::SyncSeg {
                    seq,
                    spare,
                    durable_write: false,
                    fill_bytes: 0,
                });
            }
            Io::Fill { seq, from } => {
                let fill_bytes = shape.segment_bytes().saturating_sub(shape.at(from));
                out.push_back(Piece::Fill { seq, from });
                out.push_back(Piece::SyncSeg {
                    seq,
                    spare: false,
                    durable_write: false,
                    fill_bytes,
                });
            }
            Io::Unlink { seq, spare } => {
                out.push_back(Piece::UnlinkSeg { seq, spare });
                out.push_back(Piece::SyncDir);
            }
            Io::Remove { seqs } => {
                out.push_back(Piece::RemoveSegs { seqs });
                out.push_back(Piece::SyncDir);
            }
            Io::TailRaise(lsn) => out.push_back(Piece::TailRaise(lsn)),
            Io::TailLower(lsn) => out.push_back(Piece::TailLower(lsn)),
            Io::PoolRename { .. }
            | Io::PoolZero { .. }
            | Io::PoolEmpty { .. }
            | Io::PoolUnlink { .. }
            | Io::ParkPart { .. }
            | Io::ParkSync
            | Io::ParkSyncSingle { .. }
            | Io::ParkEmpty { .. }
            | Io::ParkUnlink { .. }
            | Io::ParkRename { .. } => {}
        }
    }
}

/// Which operation wrote a batch file in the park.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ParkWrote {
    Appended,
    Replaced,
    Overwritten,
}

/// What a list of steps changes in what the store knows, once the last of
/// them is durable.
enum After {
    Nothing,
    Append {
        seq: u64,
        /// Whether the batch is the first of a new segment.
        fresh: bool,
        batch: Batch,
        /// Where the next write goes.
        tail: u32,
        /// The marks written without a frame.
        alone: u64,
        /// The durable writes the append waited for.
        writes: u64,
        /// Whether this append satisfied an append or an overwrite.
        kind: AppendAs,
    },
    ParkWrite {
        first: u64,
        header: BatchHeader,
        mark: BatchMark,
        intact: bool,
        bytes: u64,
        wrote: ParkWrote,
        split_rest: Option<u64>,
    },
    TrailHeaderless {
        seq: u64,
        fresh: bool,
        first: u64,
        at: u32,
        through: u64,
        hash: Option<u64>,
        tail: Option<u32>,
    },
    Repair {
        si: usize,
        bi: usize,
        header: BatchHeader,
        mark: BatchMark,
        units: u32,
        /// What is left of a batch without a header that the frame did not
        /// fill.
        rest: Option<Batch>,
        /// Whether the batch was the open end of the log.
        closes: bool,
        /// Whether the batch is the last of the log.
        ends: bool,
        /// Whether the frame is another batch written over one that could
        /// not be read, not a damaged batch written again.
        over: bool,
        /// Where the repair that closes the open end leaves the log's end.
        cleared: Option<Cleared>,
    },
}

/// Where the log ends once the repair that closes its open end has cleared
/// what followed the batch it writes.
struct Cleared {
    /// The unit of the last segment the next write goes to.
    tail: Option<u32>,
}

/// Follow-up work planned only once the current list of steps is durable.
enum Then {
    None,
    /// Publishes `parked` to readers before cutting the segments after
    /// `after`, subtracts `kept_from_segs` from the removal counter (since
    /// those batches moved to the park or are being overwritten), and then
    /// either appends `append` or removes `remove_park`.
    CutAfterPark {
        after: u64,
        parked: Vec<(u64, park::Parked)>,
        kept_from_segs: u64,
        remove_park: Vec<u64>,
        append: Option<(u64, Bytes, AppendAs, Option<u64>)>,
        trail: Option<(u64, u64, Option<u64>, Vec<u64>)>,
    },
    /// Appends a frame once the cut before it is durable, optionally dropping
    /// a temporary parked copy of `first` without counting it as removed or
    /// appending a trailing headerless placeholder run before dropping park
    /// copies.
    FollowAppend {
        first: u64,
        frame: Bytes,
        kind: AppendAs,
        drop_park: Option<u64>,
        trail: Option<(u64, u64, Option<u64>, Vec<u64>)>,
    },
    /// Writes a loose headerless placeholder unit and closed end marks for a
    /// short-split tail run, then drops temporary park entries without counting
    /// them as removed.
    TrailHeaderless {
        first: u64,
        through: u64,
        hash: Option<u64>,
        drop_park: Vec<u64>,
    },
    /// Drops `firsts` from the park index, empties them in order, and
    /// unlinks them. `count` records whether they count toward `stats.removed`.
    RemovePark {
        firsts: Vec<u64>,
        count: bool,
    },
    /// Cuts the segments after `after` once parked entries above `after` are
    /// durably removed, then removes any remaining `remove_park` entries (such
    /// as a headed parked copy that hid a damaged segment tail).
    CutSegments {
        after: u64,
        hidden_dup: bool,
        remove_park: Vec<u64>,
    },
}

enum Job {
    Steps {
        ios: Vec<Io>,
        /// The step issued and not yet durable.
        at: usize,
        after: After,
        then: Option<Box<Then>>,
    },
    Read {
        first: u64,
    },
    Superblock,
    SnapRead {
        lsn: u64,
        offset: u64,
        len: usize,
    },
    SnapWrite {
        offset: u64,
        bytes: Bytes,
    },
    SnapInstall {
        lsn: u64,
        len: u64,
        /// Whether what was received is synced and checked.
        checked: bool,
    },
    /// One piece of background un-park work.
    Tidy,
    /// Finishes the un-park entry currently under way, then runs `op`.
    FinishTidy {
        op: Option<DiskOp>,
    },
    /// Drains chaining parked entries at or below `after` whole, then
    /// removes parked entries above `after` highest first and cuts the
    /// segments.
    TruncatePark {
        after: u64,
    },
    /// A batch that does not take the place of the one it was to be
    /// written over: nothing is written.
    Unfit,
    Failed,
}

/// An operation under way, from [`SegmentStore::begin`] to the
/// [`SegmentStore::step`] that reports it done.
pub struct Pending {
    job: Job,
    waiting: bool,
}

impl Pending {
    /// Whether the last step did nothing because the file of the next
    /// segment is still being prepared: whoever steps it may wait a moment
    /// before the next step.
    pub fn waiting(&self) -> bool {
        self.waiting
    }
}

fn log_io(e: LogError) -> io::Error {
    match e {
        LogError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

/// The error for an operation the store cannot carry out as asked.
fn refuse(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.to_string())
}

/// Why a start was refused where the files of the log's directory may
/// rewrite more than a unit of the log at a write.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WriteUnitTooLarge {
    /// The write unit of the directory's files, in bytes.
    pub write_unit: usize,
    /// The log's unit, in bytes.
    pub unit: usize,
}

impl std::fmt::Display for WriteUnitTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the files of the log may rewrite {} bytes at a write, more than its unit of {} bytes",
            self.write_unit, self.unit
        )
    }
}

impl std::error::Error for WriteUnitTooLarge {}

/// The error for files a start does not take for this replica's log.
fn unsound(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

/// The mark in unit `at` of segment `seq` that says the log reaches
/// `through`, where its chain hash is `hash`, and that the next mark, if
/// one follows, lies at unit `end`.
fn mark(shape: Shape, seq: u64, at: u32, end: u32, through: u64, hash: u64, open: bool) -> Mark {
    Mark {
        through,
        hash,
        open,
        seq,
        at: shape.at(at),
        end: shape.at(end),
        copies: Vec::new(),
    }
}

/// What a start gives: the store, what it found and what it did about it.
type Started = (SegmentStore, Boot, BootStats);

/// The disk steps to write a segment tail into the park, and the park entries
/// to publish once those steps are durable.
type ParkedTail = (Vec<Io>, Vec<(u64, park::Parked)>);

/// Outcome of one step of the grouped append pipeline
/// ([`SegmentStore::step_appends`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppendStep {
    /// Batches completed or failed by this step, in strict log (FIFO) order:
    /// `(first_position, outcome)`.
    pub done: Vec<(u64, DiskDone)>,
    /// Whether the step is waiting on an in-flight asynchronous write or
    /// background segment preparation.
    pub waiting: bool,
    /// Whether any batch remains queued, in flight, or awaiting its covering
    /// completion mark.
    pub active: bool,
}

/// One validated batch waiting in the grouped append queue.
struct QueuedAppend {
    first: u64,
    header: BatchHeader,
    mark: BatchMark,
    units: u32,
    padded_bytes: usize,
    frame: Bytes,
}

/// A wave of contiguous frames written together inside a single segment.
struct Wave {
    seq: u64,
    /// Whether this wave started a new segment file not yet pushed to `segs`.
    fresh: bool,
    batches: Vec<Batch>,
    /// Unit immediately after the last frame of the wave, where its covering
    /// mark lies.
    after_frames: u32,
    /// Sum of `padded_bytes` across `batches`.
    padded_bytes: usize,
}

/// A single durable write issued by the grouped append pipeline.
struct GroupWrite {
    seq: u64,
    /// Previously durable wave covered by this write's mark, acknowledged once
    /// this write settles.
    covers: Option<Wave>,
    /// New wave of frames written after the mark, moving to `awaiting_mark`
    /// once this write settles.
    carries: Option<Wave>,
    /// Whether this write's mark closes its segment (`end = segment_units`).
    closes_segment: bool,
    /// Whether `covers` rode at the head of a frame-carrying write.
    shared_mark: bool,
}

/// The single disk operation currently issued by the grouped append pipeline.
enum GroupIo {
    /// Waiting for the next segment file `seq` to finish preparing.
    Prepare { seq: u64 },
    /// A durable write issued via `Disk::issue_write`.
    Write(Box<GroupWrite>),
}

/// Bounded queue and single-write pipeline for coalesced, mark-sharing appends.
#[derive(Default)]
struct AppendGroup {
    queue: VecDeque<QueuedAppend>,
    /// Durable frame wave waiting for its covering mark write.
    awaiting_mark: Option<Wave>,
    /// Single I/O currently issued and awaiting completion.
    in_flight: Option<GroupIo>,
    /// Total unit-padded bytes across `queue`, `awaiting_mark`, and `in_flight`.
    pending_bytes: usize,
    /// Total batch count across `queue`, `awaiting_mark`, and `in_flight`.
    pending_count: usize,
    /// Logical tail `(last_position, chain_hash)` of the newest batch accepted
    /// into the pipeline while any batch is pending.
    enqueued_tip: Option<(u64, u64)>,
}

impl AppendGroup {
    fn is_idle(&self) -> bool {
        self.queue.is_empty() && self.awaiting_mark.is_none() && self.in_flight.is_none()
    }
}

struct RetiredSegs {
    beyond: Vec<u64>,
    removed: Vec<Seg>,
    hidden: u64,
    leftovers: u64,
}

/// One replica's store, while the replica runs.
pub struct SegmentStore {
    disk: Disk,
    shared: Arc<Shared>,
    /// Active segment reuse, data-sync write, and grouping options.
    config: SegmentConfig,
    /// Bounded queue and pipeline for grouped appends.
    group: AppendGroup,
    /// Whether a standalone [`Pending`] operation returned by
    /// [`SegmentStore::begin`] or [`SegmentStore::begin_tidy`] has not yet
    /// completed through [`SegmentStore::step`].
    standalone_active: bool,
    /// The directory of the replica's snapshots, if it keeps any.
    snapshots: Option<Arc<dyn Dir>>,
    /// The file of the snapshot last read for a peer, checked whole when
    /// it was opened and kept open: a transfer then outlives the pruning
    /// of its snapshot, since a file removed stays readable through a
    /// handle opened before.
    sending: Option<(u64, Box<dyn File>)>,
    superblock: Superblock,
    stopped: bool,
    stop_error: Option<String>,
    stats: StoreStats,
    held: Vec<Held>,
    boot_incarnations: Vec<FoundIncarnation>,
    tracked: bool,
    /// The segments that hold the log, in order.
    segs: Vec<Seg>,
    /// The last position released: a batch that starts at or below it is
    /// hidden, whether its segment is still there or not.
    base: u64,
    /// Whether `superblock` holds a trusted state (from start or from a
    /// superblock write since).
    trusted_sb: bool,
    /// The chain hash at `base`, if known, used when un-parking into an
    /// empty set of segments.
    base_hash: Option<u64>,
    /// The last position of the log, `None` while no segment holds
    /// anything of it. When the log is open, the first position of its
    /// last batch.
    last: Option<u64>,
    /// The chain hash at `last`, if it is known.
    hash: Option<u64>,
    /// Whether the last batch has lost its header and nothing says where
    /// it ends: nothing can be appended until it is written again.
    open: bool,
    /// The unit of the last segment the next write goes to. `None` when
    /// the next write starts a segment.
    tail: Option<u32>,
    /// A sequence number above every one this store has seen, for a
    /// segment that follows none.
    fresh_from: u64,
    /// The files after the open end that hold anything, lowest first: no
    /// batch of theirs is in the index, and they stay until the repair that
    /// closes the end, or a cut, takes them.
    beyond: Vec<u64>,
    /// The batches kept outside the segments, above what they hold.
    park: Park,
    /// The parked batch currently being moved back into the segments.
    tidy: Option<Tidy>,
    /// Segment sequence numbers logically released whose files remain on disk
    /// until [`Self::flush_deferred_release`] or a subsequent normal release
    /// removes or recycles them.
    deferred_unlink_segs: Vec<u64>,
    /// Park entry start positions logically released whose files remain on disk
    /// until [`Self::flush_deferred_release`] or a subsequent normal release
    /// removes them.
    deferred_unlink_park: Vec<u64>,
}

fn default_max_batch_bytes(shape: Shape) -> usize {
    DEFAULT_MAX_BATCH_BYTES.min(shape.segment_bytes().min(usize::MAX as u64) as usize)
}

impl SegmentStore {
    /// Formats the superblock of a new replica: view 0 of the cluster and
    /// partition given, written once so that both copies are whole.
    /// `log` is the directory of its segments and `meta` that of
    /// its superblock. No segment is made: the first append makes one.
    ///
    /// A directory that holds a segment is refused, with nothing changed:
    /// a new replica's log is empty, and a start would take those files
    /// for it. They are removed by whoever knows they are not wanted.
    pub fn format(
        log: &dyn Dir,
        meta: Arc<dyn Dir>,
        cluster_id: u64,
        partition: u32,
    ) -> io::Result<()> {
        if log.list()?.iter().any(|name| segment_of(name).is_some()) {
            return Err(unsound(
                "a new replica's log directory holds segments: remove them if the log they hold is not wanted, then format again",
            ));
        }
        let state = SuperblockState {
            cluster_id,
            partition,
            ..SuperblockState::default()
        };
        Superblock::format(meta.clone(), &state, StoreKind::Segments).map_err(log_io)?;
        drop(meta.create(&tail_file(0))?);
        meta.sync()?;
        log.sync()
    }

    /// Whether `meta` holds a superblock: whether a replica was ever
    /// formatted there.
    pub fn formatted(meta: &dyn Dir) -> io::Result<bool> {
        Superblock::formatted(meta).map_err(log_io)
    }

    /// Opens the store as a replica starts, and says what it found.
    ///
    /// The directory is synced and listed once, and each file synced
    /// before it is read: a replica that started after its process died,
    /// with the machine still up, may find writes that were never synced,
    /// and acts on them. The rule for the end of the log is applied
    /// ([`zr_wal::segments::class_log_with`]) and what it asks for is done,
    /// each step durable before the next. Before the first step, the
    /// frames of the write that the last whole mark heads, where no later
    /// write was issued and the log does not end open, are written again
    /// with the bytes read and synced: after a sync that failed they may be
    /// in the cache and not on the disk, and a sync alone would not write
    /// them (D601). Then the segments that hold nothing above the base of
    /// a superblock that can be trusted are removed. Everything reported is
    /// durable when this returns, and the batches reported are those above
    /// that base. The park, where batches are kept outside the segments
    /// above what they hold, is read the same way after them, and its
    /// batches are reported after theirs.
    ///
    /// The body of a batch is read and checked only above the commit
    /// point of a superblock that can be trusted: one damaged below it is
    /// reported whole and found when it is read.
    ///
    /// A start is refused, with nothing changed, by files that no crash
    /// leaves behind, such as a gap in the sequence numbers, and by a
    /// segment whose header names another log, another size of unit or of
    /// segment, or another cluster. It is refused too, with nothing changed,
    /// where the log's directory says its files may rewrite more than a
    /// unit of the log at a write ([`Dir::write_unit`]): the error then
    /// holds a [`WriteUnitTooLarge`].
    pub fn boot(
        log: Arc<dyn Dir>,
        meta: Arc<dyn Dir>,
        shape: Shape,
    ) -> io::Result<(SegmentStore, Boot, BootStats)> {
        match Self::start(log, meta, shape, None)? {
            Some(started) => Ok(started),
            None => Err(io::Error::other("the start stopped before it was done")),
        }
    }

    /// Opens the store with explicit [`SegmentConfig`] options for segment
    /// reuse, aligned asynchronous data-sync writes, and bounded append
    /// grouping.
    ///
    /// Existing segment directories created without pooling open unchanged.
    /// Pre-existing `.rpool` files are adopted into the reuse pool up to
    /// `config.reuse_segments` only after verifying exact segment length and
    /// all-zero contents; partial, non-zero, duplicate, or excess `.rpool`
    /// files are emptied and removed durably before returning.
    pub fn boot_with_config(
        log: Arc<dyn Dir>,
        meta: Arc<dyn Dir>,
        shape: Shape,
        config: SegmentConfig,
    ) -> io::Result<(SegmentStore, Boot, BootStats)> {
        Self::boot_with_max_batch_bytes(log, meta, shape, config, default_max_batch_bytes(shape))
    }

    /// Opens the store with explicit [`SegmentConfig`] options and an explicit
    /// upper bound `max_batch_bytes` on parked batch frames read into memory.
    pub fn boot_with_max_batch_bytes(
        log: Arc<dyn Dir>,
        meta: Arc<dyn Dir>,
        shape: Shape,
        config: SegmentConfig,
        max_batch_bytes: usize,
    ) -> io::Result<(SegmentStore, Boot, BootStats)> {
        config.validate(shape)?;
        match Self::start_from(log, meta, shape, config, max_batch_bytes, None, false)? {
            Some(started) => Ok(started),
            None => Err(io::Error::other("the start stopped before it was done")),
        }
    }

    /// A start that returns `None` right after it issued its step number
    /// `stop`, before it made it durable.
    fn start(
        log: Arc<dyn Dir>,
        meta: Arc<dyn Dir>,
        shape: Shape,
        stop: Option<u64>,
    ) -> io::Result<Option<Started>> {
        Self::start_from(
            log,
            meta,
            shape,
            SegmentConfig::default(),
            default_max_batch_bytes(shape),
            stop,
            false,
        )
    }

    /// The start, which has marked the superblock as recovering itself if
    /// `marked`.
    fn start_from(
        log: Arc<dyn Dir>,
        meta: Arc<dyn Dir>,
        shape: Shape,
        config: SegmentConfig,
        max_batch_bytes: usize,
        stop: Option<u64>,
        marked: bool,
    ) -> io::Result<Option<Started>> {
        // The log's unit is fixed when it is made: where a write may rewrite
        // more, no append can keep out of the units of acknowledged batches,
        // and nothing is done.
        let write_unit = log.write_unit();
        if write_unit > shape.unit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                WriteUnitTooLarge {
                    write_unit,
                    unit: shape.unit(),
                },
            ));
        }
        match log.open_subdir(PARK) {
            Ok(Some(existing)) => refuse_legacy(&*existing)?,
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut stats = BootStats::default();
        let mut superblock = match Superblock::open_with_area(meta.clone()) {
            Ok(sb) => sb,
            Err(LogError::Io(e)) => return Err(e),
            Err(_) => {
                // Neither copy is whole: nothing in it can be used, and a
                // new one lets the replica write the view it recovers.
                stats.remade += 1;
                Superblock::remake(meta.clone()).map_err(log_io)?
            }
        };
        superblock.set_store(StoreKind::Segments);
        let trusted = superblock.trusted();
        if !trusted {
            stats.untrusted += 1;
        }
        let state = *superblock.state();
        if trusted && state.cluster_id != shape.cluster_id {
            return Err(unsound("the superblock is of another cluster"));
        }
        let mut park = log.subdir(PARK)?;
        if park.list()?.is_empty() && log.remove_empty_subdir(PARK).is_ok() {
            park = log.subdir(PARK)?;
        }
        let base = if trusted { state.base.0 } else { 0 };
        let layout = shape.layout;
        let unit = shape.unit();
        let n = shape.segment_units;

        // Sync the log directory so the park directory, if just made, is
        // durable.
        log.sync()?;
        let park_has_files = park::has_files(&*park)?;
        if park_has_files {
            park.sync()?;
        }
        // A superblock that is recovering says only where the log starts.
        // While the park holds any file, verify segment bodies from `base + 1`
        // so a torn un-park, gap-fill, or overwrite below `commit_lsn` cannot
        // pass as intact and cause the parked copy to be removed.
        let bodies_from = if !trusted {
            0
        } else if state.recovering || park_has_files {
            base.saturating_add(1)
        } else {
            state.commit_lsn.0.max(base).saturating_add(1)
        };
        let listed = log.list()?;
        let mut seqs: Vec<u64> = listed.iter().filter_map(|name| segment_of(name)).collect();
        seqs.sort_unstable();
        let mut pool_seqs: Vec<u64> = listed.iter().filter_map(|name| pool_of(name)).collect();
        pool_seqs.sort_unstable();
        let mut kept_pool: VecDeque<u64> = VecDeque::new();
        let mut drop_pool: Vec<(u64, bool)> = Vec::new();
        for &pseq in &pool_seqs {
            let duplicate = seqs.binary_search(&pseq).is_ok();
            let opened = log.open(&pool_file(pseq)).and_then(|file| {
                let len = file.len()?;
                Ok((file, len))
            });
            let (mut file, len) = match opened {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    // Never truncate a `.rpool` sharing a sequence number with a
                    // live `.rseg` in case both names refer to the same inode.
                    drop_pool.push((pseq, !duplicate));
                    continue;
                }
            };
            let eligible = !duplicate
                && kept_pool.len() < config.reuse_segments
                && len == shape.segment_bytes();
            if eligible {
                file.sync()?;
                if matches!(file_is_zero(&*file, len), Ok(true)) {
                    kept_pool.push_back(pseq);
                    continue;
                }
            }
            // Never truncate a `.rpool` sharing a sequence number with a live
            // `.rseg` in case both names refer to the same inode.
            drop_pool.push((pseq, len > 0 && !duplicate));
        }
        let mut scans = Vec::with_capacity(seqs.len());
        for &seq in &seqs {
            let mut file = log.open(&segment_file(seq))?;
            file.sync()?;
            let len = file.len()?;
            // Nothing is read of a file longer than a segment.
            if len > shape.segment_bytes() {
                return Err(unsound("a file is longer than a segment"));
            }
            let read = |at: u64, buf: &mut [u8]| -> io::Result<()> {
                if read_full(&*file, at, buf)? {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "a segment ended while it was read",
                    ))
                }
            };
            let scan = scan_segment_lossy(layout, n, seq, len, bodies_from, read);
            match scan.header {
                Some(h) if h.size != shape.segment_bytes() || h.cluster_id != shape.cluster_id => {
                    return Err(unsound(
                        "a segment is of another cluster, or of segments of another size",
                    ));
                }
                None if !scan.blank && len >= unit as u64 => {
                    let mut head = vec![0u8; unit];
                    if matches!(read_full(&*file, 0, &mut head), Ok(true))
                        && ReplicaSegment::foreign(&head, layout)
                    {
                        return Err(unsound("a segment is of another log"));
                    }
                }
                _ => {}
            }
            scans.push(scan);
        }
        // A release empties each segment before it removes it. One whose
        // removal failed is left empty, and one whose removal a failed sync
        // of the directory left in doubt can come back at a crash, empty,
        // below a gap that a later release left: the empty files before
        // the first that holds anything go first, and the log is what
        // follows them.
        let empty = scans.iter().take_while(|s| s.units == 0).count();
        let passed: Vec<u64> = scans.drain(..empty).map(|s| s.seq).collect();
        // A failed directory sync during release, truncate, or pool rename can
        // resurrect empty or all-zero `.rseg` files on the wrong side of a
        // sequence gap; sweep those before checking sequence contiguity while
        // keeping any contiguous prepared spare at `last_live + 1`.
        let is_blank = |s: &Scanned| s.units == 0 || s.is_zero();
        let mut pre_drop: Vec<(u64, bool)> = Vec::new();
        let mut post_drop: Vec<(u64, bool)> = Vec::new();
        if let Some(first_live) = scans.iter().position(|s| !is_blank(s)) {
            if let Some(gap) = (0..first_live)
                .rev()
                .find(|&i| scans[i].seq.checked_add(1) != Some(scans[i + 1].seq))
            {
                pre_drop = scans.drain(..=gap).map(|s| (s.seq, s.units > 0)).collect();
            }
            if let Some(last_live) = scans.iter().rposition(|s| !is_blank(s))
                && let Some(gap) = (last_live..scans.len().saturating_sub(1))
                    .find(|&i| scans[i].seq.checked_add(1) != Some(scans[i + 1].seq))
            {
                post_drop = scans
                    .drain((gap + 1)..)
                    .rev()
                    .map(|s| (s.seq, s.units > 0))
                    .collect();
            }
        } else if scans
            .windows(2)
            .any(|w| w[0].seq.checked_add(1) != Some(w[1].seq))
        {
            post_drop = scans
                .drain(..)
                .rev()
                .map(|s| (s.seq, s.units > 0))
                .collect();
        }
        // What the superblock says of the log, where it can be trusted: where
        // the log starts, and, unless it is recovering, the point it was
        // committed through.
        let anchor = Anchor {
            base,
            base_hash: trusted.then_some(state.base_chain_hash),
            commit: (trusted && !state.recovering)
                .then_some((state.commit_lsn.0, state.commit_chain_hash)),
        };
        let (expected_tail, tail_present) = read_tail_marker(&*meta)?;
        let mut classed = class_log_with(layout, n, &scans, &anchor).map_err(unsound)?;
        if trusted && !state.recovering && !classed.shown && !park_has_files {
            classed =
                relax_incomplete_grouped_wave(layout, n, &scans, &anchor, expected_tail, classed);
        }
        let mut actual_tail = classed.last.unwrap_or(base).max(base);
        if park_has_files && actual_tail < expected_tail {
            let max_park = park
                .list()?
                .iter()
                .filter_map(|name| batch_of(name))
                .filter(|&first| {
                    park.open(&batch_file(first))
                        .and_then(|f| f.len())
                        .is_ok_and(|len| len > 0)
                })
                .max();
            if let Some(first) = max_park
                && let Some(park_end) =
                    park::headed_end(&*park, first, max_batch_file_bytes(max_batch_bytes))?
            {
                actual_tail = actual_tail.max(park_end);
            }
        }
        if trusted
            && !state.recovering
            && classed.shown
            && !classed.open
            && actual_tail < expected_tail
        {
            classed.shown = false;
        }
        // If `base` advanced past a headed parked batch that hid an open
        // headerless segment tail, do not keep the relabelled phantom batch at
        // `base + 1`: restore the raw start and close it so `release(base)`
        // clears both the segment tail and the parked copy together.
        if park_has_files
            && base > 0
            && classed.open
            && let Some(last) = classed.batches.last_mut()
            && last.header.is_none()
            && last.first == base.saturating_add(1)
        {
            let raw = class_log_with(layout, n, &scans, &Anchor::default()).map_err(unsound)?;
            if raw.open
                && let Some(raw_last) = raw.batches.last()
                && raw_last.header.is_none()
                && raw_last.seg == last.seg
                && raw_last.at == last.at
                && raw_last.first <= base
            {
                let fixed = scans[..=last.seg].iter().enumerate().any(|(si, scan)| {
                    scan.header.is_some()
                        || scan.items.iter().any(|it| {
                            (si < last.seg || it.at < last.at)
                                && (matches!(&it.kind, ItemKind::Mark(m) if !m.open)
                                    || matches!(it.kind, ItemKind::Frame { .. }))
                        })
                });
                if fixed
                    && let Some(end) = park::headed_end(
                        &*park,
                        raw_last.first,
                        max_batch_file_bytes(max_batch_bytes),
                    )?
                {
                    last.first = raw_last.first;
                    classed.open = false;
                    classed.last = Some(end.min(base));
                }
            }
        }
        // Where the units do not show the last batch to be one batch, the
        // superblock is not reported, and the replica recovers. Left as it
        // is on disk, it would be trusted again by a start after the first
        // write of that recovery that closes the end of the log, beside a
        // log that may lack a batch the replica acknowledged. So it is
        // marked as recovering first, durably, before any step, as a
        // replica that recovers writes it, and the start begins again from
        // it: every start from here on reports the same.
        if trusted && !state.recovering && !classed.shown {
            if marked {
                return Err(io::Error::other(
                    "the superblock does not hold the state the start wrote",
                ));
            }
            let recovering = SuperblockState {
                cluster_id: state.cluster_id,
                partition: state.partition,
                commit_lsn: state.base,
                commit_chain_hash: state.base_chain_hash,
                base: state.base,
                base_chain_hash: state.base_chain_hash,
                recovering: true,
                read_only_fence: state.read_only_fence,
                ..SuperblockState::default()
            };
            superblock.write(&recovering).map_err(log_io)?;
            drop(superblock);
            let again = Self::start_from(log, meta, shape, config, max_batch_bytes, stop, true)?;
            return Ok(again.map(|(store, boot, mut stats)| {
                stats.untrusted += 1;
                (store, boot, stats)
            }));
        }

        let mut disk = Disk {
            dir: log.clone(),
            shape,
            files: BTreeMap::new(),
            spare: Spare::None,
            preparing: None,
            failure: None,
            counters: SegmentCounters::default(),
            // Keep startup recovery steps synchronous so callers on a simulated
            // clock never stall inside `boot_with_config`; enable polled async
            // writes once boot recovery is complete.
            polled: false,
            in_flight: None,
            in_flight_direct: false,
            write_buf: Vec::new(),
            reuse_segments: config.reuse_segments,
            pool: kept_pool,
            pool_file: None,
            waited_prepare: false,
            park: park.clone(),
            parked: BTreeMap::new(),
            parked_parts: BTreeMap::new(),
            park_mark: DoubtMark::default(),
            park_policy: MarkPolicy::Every,
            park_highest: None,
            meta,
            tail_lsn: expected_tail,
            tail_present,
        };
        // What the rule asks for, as steps.
        let mut ios: Vec<Io> =
            Vec::with_capacity(passed.len() + post_drop.len() * 2 + pre_drop.len() * 2);
        for &(seq, non_empty) in &post_drop {
            if non_empty {
                ios.push(Io::SetLen {
                    seq,
                    units: 0,
                    spare: false,
                });
            }
            ios.push(Io::Unlink { seq, spare: false });
        }
        for &seq in &passed {
            ios.push(Io::Unlink { seq, spare: false });
        }
        for &(seq, non_empty) in &pre_drop {
            if non_empty {
                ios.push(Io::SetLen {
                    seq,
                    units: 0,
                    spare: false,
                });
            }
            ios.push(Io::Unlink { seq, spare: false });
        }
        if !drop_pool.is_empty() {
            let mut drop_seqs = Vec::with_capacity(drop_pool.len());
            for (pseq, non_empty) in drop_pool {
                if non_empty {
                    ios.push(Io::PoolEmpty { seq: pseq });
                }
                drop_seqs.push(pseq);
            }
            ios.push(Io::PoolUnlink { seqs: drop_seqs });
        }
        // The frames of the write the last mark heads, which no mark vouches
        // for, are written again with the bytes just read, and synced,
        // before the rule's steps act on them and before any of them is
        // reported durable (D601). An open end is left as it is: the
        // start writes nothing there but a lost header, and the repair that
        // closes it looks at the units again.
        if !classed.open
            && let Some((si, from, to)) = tail_in_doubt(&scans, unit as u64, n)
        {
            let seq = scans[si].seq;
            let mut bytes = vec![0u8; (to - from) as usize * unit];
            match log.open(&segment_file(seq)) {
                Ok(file) if matches!(read_full(&*file, shape.at(from), &mut bytes), Ok(true)) => {
                    drop(file);
                    ios.push(Io::Write {
                        seq,
                        at: from,
                        bytes,
                    });
                }
                Ok(file) => {
                    let mut unit_buf = vec![0u8; unit];
                    let mut run_start: Option<u32> = None;
                    let mut run_bytes = Vec::new();
                    for u in from..to {
                        if matches!(read_full(&*file, shape.at(u), &mut unit_buf), Ok(true)) {
                            if run_start.is_none() {
                                run_start = Some(u);
                            }
                            run_bytes.extend_from_slice(&unit_buf);
                        } else {
                            if let Some(start) = run_start.take() {
                                ios.push(Io::Write {
                                    seq,
                                    at: start,
                                    bytes: std::mem::take(&mut run_bytes),
                                });
                            }
                            for kept in &mut classed.batches {
                                if kept.seg == si
                                    && kept.at <= u
                                    && u < kept.at.saturating_add(kept.units.max(1))
                                {
                                    kept.intact = false;
                                }
                            }
                        }
                    }
                    if let Some(start) = run_start.take() {
                        ios.push(Io::Write {
                            seq,
                            at: start,
                            bytes: run_bytes,
                        });
                    }
                }
                Err(_) => {
                    for kept in &mut classed.batches {
                        if kept.seg == si
                            && kept.at < to
                            && kept.at.saturating_add(kept.units.max(1)) > from
                        {
                            kept.intact = false;
                        }
                    }
                }
            }
        }
        let mut gone = vec![false; scans.len()];
        let mut heads: BTreeMap<usize, u64> = BTreeMap::new();
        for step in &classed.steps {
            match step {
                Step::Remove { seg } => {
                    let seq = scans[*seg].seq;
                    if scans[*seg].units > 0 {
                        ios.push(Io::SetLen {
                            seq,
                            units: 0,
                            spare: false,
                        });
                    }
                    ios.push(Io::Unlink { seq, spare: false });
                    gone[*seg] = true;
                }
                Step::Shorten { seg, units } => ios.push(Io::SetLen {
                    seq: scans[*seg].seq,
                    units: *units,
                    spare: false,
                }),
                Step::Marks { seg, at, marks } => {
                    let mut bytes = Vec::with_capacity(marks.len() * unit);
                    for mark in marks {
                        mark.encode(layout, &mut bytes);
                    }
                    stats.recorded += marks.len() as u64;
                    disk.counters.marks_alone += marks.len() as u64;
                    ios.push(Io::Write {
                        seq: scans[*seg].seq,
                        at: *at,
                        bytes,
                    });
                }
                Step::Fill { seg, from } => ios.push(Io::Fill {
                    seq: scans[*seg].seq,
                    from: *from,
                }),
                Step::Header {
                    seg,
                    first,
                    prev_chain_hash,
                } => {
                    let seq = scans[*seg].seq;
                    let mut bytes = Vec::with_capacity(unit);
                    ReplicaSegment {
                        seq,
                        first: Lsn(*first),
                        size: shape.segment_bytes(),
                        cluster_id: shape.cluster_id,
                        prev_chain_hash: *prev_chain_hash,
                    }
                    .encode(layout, &mut bytes);
                    heads.insert(*seg, *first);
                    ios.push(Io::Write { seq, at: 0, bytes });
                }
            }
        }
        let mut done = 0;
        if !disk.carry(&ios, &mut done, stop)? {
            return Ok(None);
        }
        disk.files.clear();

        // The segments that are left, each with its batches.
        let mut segs: Vec<Seg> = Vec::new();
        let mut next = 0;
        let mut floor = 0;
        for (i, scan) in scans.iter().enumerate() {
            if gone[i] || classed.prepared == Some(i) || classed.beyond.contains(&i) {
                continue;
            }
            let mut batches = Vec::new();
            while let Some(kept) = classed.batches.get(next).filter(|kept| kept.seg == i) {
                batches.push(Batch {
                    first: kept.first,
                    at: kept.at,
                    units: kept.units,
                    header: kept.header,
                    mark: kept.mark,
                });
                next += 1;
            }
            let said = scan
                .header
                .map(|h| h.first.0)
                .or_else(|| heads.get(&i).copied());
            let first = match (said, batches.first()) {
                (Some(said), Some(batch)) => said.min(batch.first),
                (Some(said), None) => said,
                (None, Some(batch)) => batch.first,
                (None, None) => floor,
            };
            let far = |b: &Batch| {
                b.first.saturating_sub(first) > u64::from(u32::MAX)
                    || b.at > MAX_SEGMENT_UNITS
                    || b.units > MAX_SEGMENT_UNITS
            };
            if batches.iter().any(far) {
                return Err(unsound(
                    "a batch lies too far from the start of its segment",
                ));
            }
            floor = batches.last().map_or(first, |b| b.first);
            let index = SegIndex::of(scan.seq, first, &batches, batches.len());
            segs.push(Seg {
                seq: scan.seq,
                first,
                batches,
                index,
            });
        }
        if next != classed.batches.len() {
            return Err(unsound("a batch lies in a file the log does not keep"));
        }
        // The last segment takes the appends: its index has room for them.
        if let Some(seg) = segs.last_mut() {
            seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n as usize);
        }
        let last_live = segs.last().map(|seg| seg.seq);
        let tail = classed
            .tail
            .filter(|(seg, _)| Some(scans[*seg].seq) == last_live)
            .map(|(_, at)| at);
        let (last, hash, open) = match last_live {
            Some(_) => (classed.last, classed.hash, classed.open),
            None => (None, None, false),
        };
        if let Some(seq) = classed.prepared.map(|i| scans[i].seq) {
            disk.spare = Spare::Ready(seq);
        }
        let shared = Arc::new(Shared {
            dir: log,
            layout,
            segment_bytes: u64::from(shape.segment_units()).saturating_mul(layout.unit() as u64),
            max_file_bytes: max_batch_file_bytes(max_batch_bytes),
            start: AtomicU64::new(1),
            seg_end: AtomicU64::new(0),
            segs: Mutex::new(Vec::new()),
            park,
            parked: AtomicUsize::new(0),
            park_view: Mutex::new(Arc::default()),
        });
        let max_seq = seqs.last().copied().unwrap_or(0);
        let max_pool = pool_seqs.last().copied().unwrap_or(0);
        let mut store = SegmentStore {
            disk,
            shared,
            config,
            group: AppendGroup::default(),
            standalone_active: false,
            snapshots: None,
            sending: None,
            superblock,
            stopped: false,
            stop_error: None,
            stats: StoreStats::default(),
            held: Vec::new(),
            boot_incarnations: Vec::new(),
            tracked: false,
            segs,
            base: 0,
            trusted_sb: trusted,
            base_hash: if trusted && base == 0 {
                Some(state.base_chain_hash)
            } else {
                Some(0)
            },
            last,
            hash,
            open,
            tail,
            fresh_from: max_seq.max(max_pool).saturating_add(1),
            beyond: classed.beyond.iter().map(|i| scans[*i].seq).collect(),
            park: Park::default(),
            tidy: None,
            deferred_unlink_segs: Vec::new(),
            deferred_unlink_park: Vec::new(),
        };
        store.publish();

        // What a release left behind when a crash cut it short.
        let (ios, _, leftovers) = store.release(base, false);
        stats.leftovers = leftovers;
        if !store.disk.carry(&ios, &mut done, stop)? {
            return Ok(None);
        }
        store.disk.files.clear();

        // The park, beside what the segments hold now.
        let tail_faulty = classed
            .batches
            .iter()
            .rev()
            .find(|kept| kept.first > store.base)
            .filter(|kept| !kept.intact)
            .map(|kept| kept.first);
        let ends = park::Ends {
            base: store.base,
            closed: match (store.last, store.open) {
                (Some(last), false) => last,
                (Some(last), true) => last.saturating_sub(1),
                (None, _) => 0,
            },
            open_at: store.last.filter(|_| store.open),
            tail_faulty,
        };
        let park_policy = store.disk.park_policy;
        let walked = park::walk(
            &*store.disk.park,
            &ends,
            true,
            park_policy,
            store.shared.max_file_bytes,
            |first| store.find(first).is_some(),
            |first| store.inside_headerless_seg(first),
        )?;
        store.disk.park_mark.seed(&walked.mark_read);
        if !store.disk.carry(&walked.ios, &mut done, stop)? {
            return Ok(None);
        }
        store.disk.parked.clear();
        store.disk.parked_parts.clear();
        let mut mark_read = walked.mark_read;
        mark_read.existed |= store.disk.park_mark.existed();
        if walked.park.entries.is_empty() && mark_read.existed {
            remove_if_present(&*store.disk.park, MARK)?;
            store.disk.park.sync()?;
            store.disk.park_mark.cleared();
        } else {
            store.disk.park_mark =
                DoubtMark::finish_boot(&*store.disk.park, mark_read, walked.remaining)?;
        }
        store.disk.park_highest = walked.park.entries.keys().next_back().copied();
        store.park = walked.park;
        store.publish_park();
        stats.leftovers += walked.leftovers;
        stats.empty += walked.empty;
        stats.dropped += walked.dropped;
        stats.in_doubt += walked.in_doubt;
        stats.uncopied += walked.uncopied;
        stats.marks_unread += walked.marks_unread;
        store.disk.counters.start_steps = done;

        let kept: BTreeSet<(usize, u32)> = classed.batches.iter().map(|b| (b.seg, b.at)).collect();
        for (i, scan) in scans.iter().enumerate() {
            let dropped = |item: &&zr_wal::segments::Item| {
                matches!(item.kind, ItemKind::Frame { .. }) && !kept.contains(&(i, item.at))
            };
            stats.dropped += scan.items.iter().filter(dropped).count() as u64;
        }
        let mut batches = Vec::new();
        // The segments' last batch, whose end nothing says, is not reported
        // where the park holds it with its header.
        let reported =
            |kept: &&zr_wal::segments::Kept| kept.first > base && Some(kept.first) != walked.hidden;
        let segments = classed.batches.iter().filter(reported).map(|kept| {
            (
                Found {
                    first: kept.first,
                    header: kept.header,
                    intact: kept.intact,
                    marked: kept.mark.is_group(),
                },
                kept.mark,
            )
        });
        let parked = store.park.entries.iter().map(|(first, parked)| {
            (
                Found {
                    first: *first,
                    header: parked.header,
                    intact: parked.intact,
                    marked: parked.mark.is_group(),
                },
                parked.mark,
            )
        });
        let mut inc_candidates: BTreeMap<u64, bool> = BTreeMap::new();
        for (found, mark) in segments.chain(parked) {
            if !found.intact {
                stats.faulty += 1;
            } else if let Some(h) = found.header {
                store.held.push(Held::Durable {
                    first: found.first,
                    hash: batch_header_hash_for(&h, mark),
                });
            }
            if mark.is_incarnation() {
                inc_candidates
                    .entry(found.first)
                    .and_modify(|intact| *intact |= found.intact)
                    .or_insert(found.intact);
            }
            batches.push(found);
        }
        for (first, intact) in inc_candidates {
            let body = store.read_incarnation_body(first, intact)?;
            store
                .boot_incarnations
                .push(FoundIncarnation { first, body });
        }
        // Where the units do not show the last batch to be one batch at its
        // own first position, the superblock is not reported.
        store.disk.pool_file = None;
        store.disk.polled = config.data_sync_writes;
        let sb_trusted = trusted && classed.shown;
        let area = trusted
            .then(|| store.superblock.area())
            .filter(|a| !a.is_empty())
            .map(Arc::from);
        let boot = Boot {
            superblock: sb_trusted.then_some(state),
            area,
            batches,
            repairs: true,
        };
        Ok(Some((store, boot, stats)))
    }

    /// Incarnation-marked batches found at boot above the superblock base,
    /// ready to pass directly to [`zr_cluster::Replica::new_with_incarnations`].
    pub fn boot_incarnations(&self) -> &[FoundIncarnation] {
        &self.boot_incarnations
    }

    /// Scans the live segment and park metadata read-only for every
    /// incarnation-marked batch starting above the current base and parses each
    /// intact incarnation entry body.
    pub fn scan_incarnations(&self) -> io::Result<Vec<FoundIncarnation>> {
        let mut seen: BTreeMap<u64, bool> = BTreeMap::new();
        for seg in &self.segs {
            for batch in &seg.batches {
                if batch.first > self.base && batch.mark.is_incarnation() {
                    seen.insert(batch.first, batch.header.is_some());
                }
            }
        }
        for (&first, parked) in &self.park.entries {
            if first > self.base && parked.mark.is_incarnation() {
                seen.entry(first)
                    .and_modify(|intact| *intact |= parked.intact)
                    .or_insert(parked.intact);
            }
        }
        let mut out = Vec::with_capacity(seen.len());
        for (first, intact) in seen {
            let body = self.read_incarnation_body(first, intact)?;
            out.push(FoundIncarnation { first, body });
        }
        Ok(out)
    }

    fn read_incarnation_body(
        &self,
        first: u64,
        intact: bool,
    ) -> io::Result<Option<IncarnationBody>> {
        if !intact {
            return Ok(None);
        }
        let found = self.find(first);
        let headed = found.is_some_and(|(si, bi)| self.segs[si].batches[bi].header.is_some());
        if self
            .park
            .entries
            .get(&first)
            .is_some_and(|p| !headed || p.intact)
        {
            match self.disk.park.open(&batch_file(first)) {
                Ok(file) => {
                    if let Ok(ReadFile::Bytes(bytes)) =
                        read_bounded(&*file, self.shared.max_file_bytes)
                    {
                        let frame = frame_of(&bytes);
                        return Ok(parse_incarnation_batch_body(frame)
                            .ok()
                            .map(|(_, _, body)| body));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => {}
            }
        }
        let Some((si, bi)) = found else {
            return Ok(None);
        };
        let shape = self.disk.shape;
        let batch = self.segs[si].batches[bi];
        let file = match self.disk.dir.open(&segment_file(self.segs[si].seq)) {
            Ok(file) => file,
            Err(_) => return Ok(None),
        };
        let mut frame = vec![0u8; batch.units as usize * shape.unit()];
        if frame.is_empty()
            || !matches!(read_full(&*file, shape.at(batch.at), &mut frame), Ok(true))
        {
            return Ok(None);
        }
        let Some(raw) = replica_frame_batch(&frame, shape.layout) else {
            return Ok(None);
        };
        Ok(parse_incarnation_batch_body(&raw)
            .ok()
            .map(|(_, _, body)| body))
    }

    /// Keeps the replica's snapshots in `dir`, where its standby saves
    /// them, so that the store can read them for peers and install one
    /// received from a peer. A snapshot left half received by a crash is
    /// removed. Without it the store has no snapshot to read and refuses
    /// one received.
    pub fn keep_snapshots(&mut self, dir: Arc<dyn Dir>) -> io::Result<()> {
        if dir.exists(RECEIVED_SNAPSHOT)? {
            dir.remove(RECEIVED_SNAPSHOT)?;
            dir.sync()?;
        }
        self.snapshots = Some(dir);
        Ok(())
    }

    /// Starts an operation: its first step reaches the cache. A store that
    /// has stopped fails it at its first step, and so does an operation
    /// the store cannot carry out as asked.
    pub fn begin(&mut self, op: DiskOp) -> Pending {
        if !self.tracked {
            self.held.clear();
        }
        let job = if self.stopped {
            Job::Failed
        } else {
            match self.job(op) {
                Ok(job) => job,
                Err(e) => {
                    self.record_stop_error(&e);
                    Job::Failed
                }
            }
        };
        if !matches!(job, Job::Failed) {
            self.standalone_active = true;
        }
        Pending {
            job,
            waiting: false,
        }
    }

    /// Starts one piece of un-park work (one write of at most 64 KiB, one
    /// sync, or one file removal), or returns `None` when nothing parked
    /// can move back to the segments.
    pub fn begin_tidy(&mut self) -> Option<Pending> {
        if self.stopped || !self.group.is_idle() || self.standalone_active {
            return None;
        }
        if self.tidy.is_none() {
            if !self.can_unpark_front(None) {
                return None;
            }
            match self.start_tidy_front() {
                Ok(true) => {}
                Ok(false) => return None,
                Err(e) => {
                    self.record_stop_error(&e);
                    return Some(Pending {
                        job: Job::Failed,
                        waiting: false,
                    });
                }
            }
        }
        self.standalone_active = true;
        Some(Pending {
            job: Job::Tidy,
            waiting: false,
        })
    }

    /// Takes the next step of `pending`: makes the step issued durable and
    /// issues the one after it. Returns its report once the last is
    /// durable. After a report of [`DiskDone::Failed`] the store has
    /// stopped.
    pub fn step(&mut self, pending: &mut Pending) -> Option<DiskDone> {
        pending.waiting = false;
        let done = if self.stopped {
            DiskDone::Failed
        } else if !self.group.is_idle() {
            self.stop_error.get_or_insert_with(|| {
                "cannot step standalone operation while grouped appends are pending".to_string()
            });
            DiskDone::Failed
        } else {
            match self.advance(pending) {
                Ok(None) => return None,
                Ok(Some(done)) => done,
                Err(e) => {
                    self.record_stop_error(&e);
                    DiskDone::Failed
                }
            }
        };
        self.standalone_active = false;
        if done == DiskDone::Failed {
            // Nothing of it is tried again.
            pending.job = Job::Failed;
            if !self.stopped {
                self.stats.failed += 1;
                self.stopped = true;
            }
        }
        Some(done)
    }

    fn record_stop_error(&mut self, err: &io::Error) {
        self.stop_error.get_or_insert_with(|| err.to_string());
    }

    /// Carries out `op` from start to end.
    pub fn run(&mut self, op: DiskOp) -> DiskDone {
        let mut pending = self.begin(op);
        loop {
            if let Some(done) = self.step(&mut pending) {
                return done;
            }
            if pending.waiting {
                self.disk.wait();
            }
        }
    }

    /// Whether the store has stopped after a failure.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// A description of the storage error that stopped the store, or `None`
    /// while the store is still running.
    pub fn failure_message(&self) -> Option<String> {
        self.stopped
            .then(|| {
                self.stop_error
                    .clone()
                    .or_else(|| self.disk.failure.as_ref().map(ToString::to_string))
            })
            .flatten()
    }

    /// Waits for the asynchronous write or background segment preparation
    /// currently in flight to make progress.
    pub fn wait_append(&mut self) {
        self.disk.wait();
    }

    /// What the store has done.
    pub fn stats(&self) -> &StoreStats {
        &self.stats
    }

    /// The generation of the superblock state held durable.
    pub fn superblock_generation(&self) -> u64 {
        self.superblock.generation()
    }

    /// The superblock state held durable.
    pub fn superblock_state(&self) -> &SuperblockState {
        self.superblock.state()
    }

    /// Explicitly persisted `ZRWV` wire-protocol version bounds in the
    /// superblock, or `None` when none has been written yet.
    pub fn stored_wire_versions(&self) -> Option<zr_wal::SuperblockWireVersions> {
        self.superblock.stored_wire_versions()
    }

    /// Stages updated wire-protocol version bounds for the next superblock
    /// write.
    pub fn set_wire_versions(
        &mut self,
        versions: zr_wal::SuperblockWireVersions,
    ) -> Result<(), LogError> {
        self.superblock.set_wire_versions(versions)
    }

    /// What only this kind of store counts.
    pub fn counters(&self) -> &SegmentCounters {
        &self.disk.counters
    }

    /// Keeps every change in which batches the store holds durable, from
    /// its start, until [`SegmentStore::take_held`] takes them. Without it
    /// the store keeps only those of the operation under way, so that a
    /// store nobody asks holds nothing that grows.
    pub fn track_held(&mut self) {
        self.tracked = true;
    }

    /// Active options for segment reuse, data-sync writes, and append grouping.
    pub fn config(&self) -> SegmentConfig {
        self.config
    }

    /// Enables asynchronous data-only durable writes via
    /// [`File::begin_write_sync_from`] with buffers aligned to
    /// [`File::direct_mem_align`].
    ///
    /// On Linux with `io_uring` and a direct-I/O directory, each aligned write
    /// becomes a single `O_DIRECT` + `RWF_DSYNC` write without a staging copy.
    /// On buffered `io_uring`, it uses a linked write and `fdatasync`. Without
    /// `io_uring` it submits write plus `fdatasync` on Linux and `F_FULLFSYNC`
    /// on macOS.
    pub fn enable_data_sync_writes(&mut self) {
        self.disk.polled = true;
        self.config.data_sync_writes = true;
    }

    /// Sets how many released segments are kept zero-filled in place (`.rpool`)
    /// for reuse by future segment rolls. Takes effect on subsequent releases.
    pub fn set_reuse_segments(&mut self, count: usize) {
        self.config.reuse_segments = count;
        self.disk.reuse_segments = count;
    }

    /// Number of durable, zero-filled pooled segment files ready for reuse.
    pub fn pooled_segments(&self) -> usize {
        self.disk.pool.len()
    }

    /// Begins preparing the next segment file ahead of the append path when no
    /// spare is currently prepared or being prepared.
    pub fn warm_spare(&mut self) {
        if !self.stopped
            && !self.standalone_active
            && self.disk.spare == Spare::None
            && self.group.is_idle()
        {
            let next = self.next_seq();
            self.fresh_from = self.fresh_from.max(next.saturating_add(1));
            self.disk.prepare(next);
        }
    }

    /// Polls any background segment preparation without blocking and returns
    /// whether a prepared spare segment is ready for immediate use.
    pub fn poll_spare(&mut self) -> bool {
        self.disk.poll_spare();
        matches!(self.disk.spare, Spare::Ready(_))
    }

    /// Whether a prepared spare segment is currently ready for immediate use.
    pub fn spare_ready(&self) -> bool {
        matches!(self.disk.spare, Spare::Ready(_))
    }

    /// Sequence numbers of active segments containing at least one batch with
    /// `first <= commit_floor` (excluding unwritten spares, `beyond`, and
    /// purely uncommitted tail segments above `commit_floor`).
    #[doc(hidden)]
    pub fn committed_segment_seqs(&self, commit_floor: u64) -> Vec<u64> {
        self.segs
            .iter()
            .filter(|seg| seg.batches.iter().any(|b| b.first <= commit_floor))
            .map(|seg| seg.seq)
            .collect()
    }

    /// Whether any grouped appends are queued, in flight, or awaiting their
    /// covering completion mark.
    pub fn has_pending_appends(&self) -> bool {
        !self.group.is_idle()
    }

    /// Number of batches currently queued, in flight, or awaiting their
    /// covering completion mark in the grouped append pipeline.
    pub fn pending_append_count(&self) -> usize {
        self.group.pending_count
    }

    /// Total unit-padded bytes currently held across queued, in-flight, and
    /// unmarked batches in the grouped append pipeline.
    pub fn pending_append_bytes(&self) -> usize {
        self.group.pending_bytes
    }

    #[cfg(any(test, feature = "simulator"))]
    #[doc(hidden)]
    /// From now on makes each write of the log durable as one
    /// write-and-sync in flight, which [`SegmentStore::step`] looks at and
    /// does not wait for: a step that finds it still in flight returns
    /// `None`, to be taken again later, and [`SegmentStore::run`] waits on
    /// it between steps. A write that never completes holds its operation,
    /// and every one after it, for as long as the store is kept. For a
    /// driver that takes each step as time passes, as the simulated
    /// cluster does, on a disk whose writes and syncs may hang.
    pub fn poll_writes(&mut self) {
        self.enable_data_sync_writes();
    }

    /// Validates and queues a batch for coalesced, mark-sharing writing through
    /// the grouped append pipeline ([`SegmentStore::step_appends`]).
    ///
    /// Does not issue disk I/O immediately so back-to-back callers can enqueue
    /// multiple waiting batches into a single durable write round. Returns
    /// [`io::ErrorKind::WouldBlock`] without stopping the store when
    /// `max_in_flight` or `max_in_flight_bytes` would be exceeded while older
    /// appends are still pending. Returns [`io::ErrorKind::InvalidInput`]
    /// without stopping the store when the batch is malformed, breaks position
    /// or chain order, exceeds a segment or `max_in_flight_bytes`, or cannot
    /// join the fast segment tail (open end, non-empty park, active un-park,
    /// or standalone operation).
    pub fn enqueue_append(&mut self, first: u64, frame: Bytes) -> io::Result<()> {
        if self.stopped {
            return Err(io::Error::other("the store has stopped"));
        }
        if self.standalone_active
            || (self.disk.in_flight.is_some() && self.group.in_flight.is_none())
        {
            return Err(refuse(
                "cannot enqueue a grouped append while a standalone operation is active",
            ));
        }
        let (prev_last, prev_hash) = self.expected_group_tip();
        let (header, mark, units, padded_bytes) =
            self.validate_group_append(first, &frame, prev_last, prev_hash)?;
        if padded_bytes > self.config.max_in_flight_bytes {
            return Err(refuse(
                "an append exceeds the configured max_in_flight_bytes budget",
            ));
        }
        let next_bytes = self.group.pending_bytes.checked_add(padded_bytes);
        if self.group.pending_count >= self.config.max_in_flight
            || next_bytes.is_none_or(|b| b > self.config.max_in_flight_bytes)
        {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "grouped append pipeline is at capacity",
            ));
        }
        self.group.queue.push_back(QueuedAppend {
            first,
            header,
            mark,
            units,
            padded_bytes,
            frame,
        });
        self.group.pending_count += 1;
        self.group.pending_bytes = self.group.pending_bytes.saturating_add(padded_bytes);
        self.group.enqueued_tip = Some((header.last().0, batch_header_hash_for(&header, mark)));
        Ok(())
    }

    /// Takes one step of the grouped append pipeline: settles the single
    /// operation currently in flight (if any), acknowledges any wave whose
    /// covering completion mark just became durable in strict log order, and
    /// issues the next coalesced write or segment preparation.
    ///
    /// A failed write, sync, or segment preparation is never retried: the store
    /// stops and returns [`DiskDone::Failed`] for every unacknowledged batch in
    /// input order. Callers must drain pending grouped appends before calling
    /// [`SegmentStore::begin`] or [`SegmentStore::run`].
    pub fn step_appends(&mut self) -> AppendStep {
        if !self.tracked {
            self.held.clear();
        }
        if self.stopped {
            let done = if self.group.is_idle() {
                Vec::new()
            } else {
                self.fail_group()
            };
            return AppendStep {
                done,
                waiting: false,
                active: false,
            };
        }
        let Some(current) = self.group.in_flight.take() else {
            if self.group.is_idle() {
                return AppendStep::default();
            }
            return match self.issue_next_group_io() {
                Ok(waiting) => {
                    if waiting {
                        self.disk.counters.step_waits += 1;
                    }
                    AppendStep {
                        done: Vec::new(),
                        waiting,
                        active: !self.group.is_idle(),
                    }
                }
                Err(e) => {
                    self.record_stop_error(&e);
                    AppendStep {
                        done: self.fail_group(),
                        waiting: false,
                        active: false,
                    }
                }
            };
        };
        match current {
            GroupIo::Prepare { seq } => match self.disk.settle(&Io::Prepare { seq }) {
                Ok(false) => {
                    self.group.in_flight = Some(GroupIo::Prepare { seq });
                    self.disk.counters.step_waits += 1;
                    AppendStep {
                        done: Vec::new(),
                        waiting: true,
                        active: true,
                    }
                }
                Ok(true) => match self.issue_next_group_io() {
                    Ok(waiting) => {
                        if waiting {
                            self.disk.counters.step_waits += 1;
                        }
                        AppendStep {
                            done: Vec::new(),
                            waiting,
                            active: !self.group.is_idle(),
                        }
                    }
                    Err(e) => {
                        self.record_stop_error(&e);
                        AppendStep {
                            done: self.fail_group(),
                            waiting: false,
                            active: false,
                        }
                    }
                },
                Err(e) => {
                    self.record_stop_error(&e);
                    AppendStep {
                        done: self.fail_group(),
                        waiting: false,
                        active: false,
                    }
                }
            },
            GroupIo::Write(write) => match self.disk.settle_write(write.seq) {
                Ok(false) => {
                    self.group.in_flight = Some(GroupIo::Write(write));
                    self.disk.counters.step_waits += 1;
                    AppendStep {
                        done: Vec::new(),
                        waiting: true,
                        active: true,
                    }
                }
                Err(e) => {
                    self.record_stop_error(&e);
                    self.group.in_flight = Some(GroupIo::Write(write));
                    AppendStep {
                        done: self.fail_group(),
                        waiting: false,
                        active: false,
                    }
                }
                Ok(true) => {
                    let GroupWrite {
                        covers,
                        carries,
                        closes_segment,
                        shared_mark,
                        ..
                    } = *write;
                    let counters = &mut self.disk.counters;
                    counters.append_syncs += 1;
                    if let Some(ref wave) = carries {
                        let k = wave.batches.len() as u64;
                        counters.frame_writes += 1;
                        counters.frames += k;
                        counters.marks_at_head += 1;
                        counters.groups_submitted += 1;
                        counters.grouped_batches += k;
                        counters.max_group_size = counters.max_group_size.max(k);
                        if shared_mark {
                            counters.shared_marks += 1;
                        }
                    } else {
                        counters.marks_alone += 1;
                    }
                    let mut done = Vec::new();
                    if let Some(done_wave) = covers {
                        if let Some(wave_last) = done_wave
                            .batches
                            .iter()
                            .filter_map(|b| b.header.map(|h| h.last().0))
                            .max()
                            && let Err(e) = self.disk.raise_tail_mark(wave_last)
                        {
                            self.record_stop_error(&e);
                            done.extend(
                                done_wave
                                    .batches
                                    .into_iter()
                                    .map(|b| (b.first, DiskDone::Failed)),
                            );
                            if let Some(new_wave) = carries {
                                done.extend(
                                    new_wave
                                        .batches
                                        .into_iter()
                                        .map(|b| (b.first, DiskDone::Failed)),
                                );
                            }
                            done.extend(self.fail_group());
                            return AppendStep {
                                done,
                                waiting: false,
                                active: false,
                            };
                        }
                        self.commit_wave(done_wave, closes_segment, &mut done);
                    } else if closes_segment {
                        self.tail = None;
                    }
                    if let Some(new_wave) = carries {
                        if new_wave.fresh {
                            self.disk.spare = Spare::None;
                            self.disk.preparing = None;
                            let next = new_wave.seq.saturating_add(1);
                            self.fresh_from = self.fresh_from.max(next.saturating_add(1));
                            self.disk.prepare(next);
                        }
                        self.group.awaiting_mark = Some(new_wave);
                    }
                    if self.group.is_idle() {
                        self.group.enqueued_tip = None;
                        self.retain_active_files();
                        return AppendStep {
                            done,
                            waiting: false,
                            active: false,
                        };
                    }
                    self.retain_active_files();
                    match self.issue_next_group_io() {
                        Ok(waiting) => {
                            if waiting {
                                self.disk.counters.step_waits += 1;
                            }
                            AppendStep {
                                done,
                                waiting,
                                active: !self.group.is_idle(),
                            }
                        }
                        Err(e) => {
                            self.record_stop_error(&e);
                            done.extend(self.fail_group());
                            AppendStep {
                                done,
                                waiting: false,
                                active: false,
                            }
                        }
                    }
                }
            },
        }
    }

    /// Drives the grouped append pipeline until every queued, in-flight, and
    /// unmarked batch has settled, returning outcomes in strict log order.
    pub fn flush_appends(&mut self) -> Vec<(u64, DiskDone)> {
        let mut out = Vec::new();
        loop {
            let step = self.step_appends();
            out.extend(step.done);
            if !step.active {
                return out;
            }
            if step.waiting {
                self.disk.wait();
            }
        }
    }

    /// Validates and appends all batches in `appends` using bounded coalesced
    /// writes and shared completion marks, returning each batch's outcome in
    /// strict input order. Any batches already pending from earlier
    /// [`SegmentStore::enqueue_append`] calls are drained ahead of `appends`
    /// and appear first in the returned list (including failure reports on a
    /// stopped store).
    ///
    /// Invalid inputs are rejected before changing store state or issuing disk
    /// writes. When `appends` exceeds `max_in_flight` or
    /// `max_in_flight_bytes`, batches stream into the pipeline as earlier waves
    /// become durable. On any storage failure, the store halts without retrying
    /// and reports [`DiskDone::Failed`] for every unacknowledged batch.
    pub fn run_append_group(
        &mut self,
        appends: Vec<(u64, Bytes)>,
    ) -> io::Result<Vec<(u64, DiskDone)>> {
        if self.stopped {
            let mut out = if self.group.is_idle() {
                Vec::with_capacity(appends.len())
            } else {
                self.fail_group()
            };
            out.extend(
                appends
                    .into_iter()
                    .map(|(first, _)| (first, DiskDone::Failed)),
            );
            return Ok(out);
        }
        if appends.is_empty() {
            return Ok(Vec::new());
        }
        if self.standalone_active
            || (self.disk.in_flight.is_some() && self.group.in_flight.is_none())
        {
            return Err(refuse(
                "cannot run a grouped append while a standalone operation is active",
            ));
        }
        let (mut prev_last, mut prev_hash) = self.expected_group_tip();
        for (first, frame) in &appends {
            let (header, mark, _, padded_bytes) =
                self.validate_group_append(*first, frame, prev_last, prev_hash)?;
            if padded_bytes > self.config.max_in_flight_bytes {
                return Err(refuse(
                    "an append exceeds the configured max_in_flight_bytes budget",
                ));
            }
            prev_last = Some(header.last().0);
            prev_hash = Some(batch_header_hash_for(&header, mark));
        }
        let mut iter = appends.into_iter().peekable();
        let mut out = Vec::new();
        loop {
            while !self.stopped
                && let Some((first, frame)) = iter.peek()
            {
                match self.enqueue_append(*first, frame.clone()) {
                    Ok(()) => {
                        let _ = iter.next();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            if self.stopped {
                out.extend(self.fail_group());
                for (first, _) in iter {
                    out.push((first, DiskDone::Failed));
                }
                return Ok(out);
            }
            let step = self.step_appends();
            out.extend(step.done);
            if self.stopped {
                for (first, _) in iter {
                    out.push((first, DiskDone::Failed));
                }
                return Ok(out);
            }
            if !step.active && iter.peek().is_none() {
                return Ok(out);
            }
            if step.waiting {
                self.disk.wait();
            }
        }
    }

    /// Returns `(prev_last, prev_hash)` that the next grouped append must
    /// continue from, mirroring [`SegmentStore::can_unpark_front`] so an empty
    /// or fully released log enforces `base + 1` and `base_hash`.
    fn expected_group_tip(&self) -> (Option<u64>, Option<u64>) {
        match self.group.enqueued_tip {
            Some((last, hash)) => (Some(last), Some(hash)),
            None => match self.last {
                Some(last) => (Some(last), self.hash),
                None => (Some(self.base), self.base_hash),
            },
        }
    }

    /// Validates one batch against `prev_last` and `prev_hash` for inclusion in
    /// the grouped append pipeline.
    fn validate_group_append(
        &self,
        first: u64,
        frame: &[u8],
        prev_last: Option<u64>,
        prev_hash: Option<u64>,
    ) -> io::Result<(BatchHeader, BatchMark, u32, usize)> {
        if self.open || !self.park.entries.is_empty() || self.tidy.is_some() {
            return Err(refuse(
                "grouped appends require a closed segment tail with no parked batches or active un-park",
            ));
        }
        let shape = self.disk.shape;
        let (header, mark) = decode_replica_batch_header_mark(frame).map_err(refuse)?;
        let ends = first.checked_add(u64::from(header.count)).is_some();
        if header.first.0 != first || first == 0 || !ends || frame.len() != header.len() {
            return Err(refuse("an append whose frame is not the batch it names"));
        }
        if prev_last.is_some_and(|last| last.checked_add(1) != Some(first)) {
            return Err(refuse("an append that does not follow the log"));
        }
        if prev_hash.is_some_and(|hash| header.parent != hash) {
            return Err(refuse(
                "an append whose parent hash does not continue the log",
            ));
        }
        let units = shape.layout.frame_units(header.len());
        if !frame_fits(1, units, shape.segment_units) {
            return Err(refuse("an append that does not fit a segment"));
        }
        let padded_bytes = (units as usize)
            .checked_mul(shape.unit())
            .ok_or_else(|| refuse("append frame size overflows memory"))?;
        Ok((header, mark, units, padded_bytes))
    }

    /// Pops contiguous queued batches fitting starting at unit `at` in a
    /// segment anchored at `seg_first` (or the first popped batch when `None`).
    fn drain_group_from_queue(&mut self, at: u32, seg_first: Option<u64>) -> Vec<QueuedAppend> {
        let shape = self.disk.shape;
        let n = shape.segment_units;
        let cap = self
            .config
            .max_group_batches
            .min(shape.layout.copies())
            .max(1);
        let mut taken = Vec::new();
        let mut total_units = 0u32;
        let mut base_first = seg_first;
        while taken.len() < cap
            && let Some(front) = self.group.queue.front()
        {
            let anchor = base_first.unwrap_or(front.first);
            let far = front.first.saturating_sub(anchor) > u64::from(u32::MAX);
            let Some(next_units) = total_units.checked_add(front.units) else {
                break;
            };
            if far || !frame_fits(at, next_units, n) {
                break;
            }
            if let Some(item) = self.group.queue.pop_front() {
                base_first = Some(anchor);
                total_units = next_units;
                taken.push(item);
            }
        }
        taken
    }

    /// Encodes the write buffer and `Wave` metadata for `taken`, headed by
    /// `head_mark` (and preceded by the segment header when `fresh`).
    fn build_wave_bytes(
        shape: Shape,
        seq: u64,
        at: u32,
        fresh: bool,
        head_mark: &Mark,
        taken: &[QueuedAppend],
    ) -> io::Result<(Vec<u8>, Wave)> {
        let layout = shape.layout;
        let total_units: u32 = taken
            .iter()
            .try_fold(0u32, |acc, q| acc.checked_add(q.units))
            .ok_or_else(|| refuse("grouped append wave overflows segment units"))?;
        let extra = if fresh { 2usize } else { 1usize };
        let cap_bytes = (total_units as usize)
            .checked_add(extra)
            .and_then(|u| u.checked_mul(shape.unit()))
            .ok_or_else(|| refuse("grouped append write buffer overflows memory"))?;
        let mut bytes = Vec::with_capacity(cap_bytes);
        let Some(first_item) = taken.first() else {
            return Err(io::Error::other("cannot encode an empty append wave"));
        };
        if fresh {
            ReplicaSegment {
                seq,
                first: Lsn(first_item.first),
                size: shape.segment_bytes(),
                cluster_id: shape.cluster_id,
                prev_chain_hash: first_item.header.parent,
            }
            .encode(layout, &mut bytes);
        }
        head_mark.encode(layout, &mut bytes);
        let mut frame_at = at + 1;
        let mut batches = Vec::with_capacity(taken.len());
        let mut padded_bytes = 0usize;
        for q in taken {
            encode_replica_frame_with_mark(&mut bytes, layout, &q.frame).map_err(refuse)?;
            batches.push(Batch {
                first: q.first,
                at: frame_at,
                units: q.units,
                header: Some(q.header),
                mark: q.mark,
            });
            frame_at += q.units;
            padded_bytes = padded_bytes.saturating_add(q.padded_bytes);
        }
        Ok((
            bytes,
            Wave {
                seq,
                fresh,
                batches,
                after_frames: frame_at,
                padded_bytes,
            },
        ))
    }

    /// Header copies for all headed batches in `wave`, in segment order.
    fn wave_copies(wave: &Wave) -> Vec<HeaderCopy> {
        wave.batches
            .iter()
            .filter_map(|b| {
                b.header.map(|header| HeaderCopy {
                    unit: b.at,
                    header,
                    mark: b.mark,
                })
            })
            .collect()
    }

    /// Returns `(last_position, chain_hash)` of the final batch in `wave`.
    fn wave_end(wave: &Wave) -> io::Result<(u64, u64)> {
        let Some(last) = wave.batches.last() else {
            return Err(io::Error::other("append wave is missing its last header"));
        };
        let Some(h) = last.header else {
            return Err(io::Error::other("append wave is missing its last header"));
        };
        Ok((h.last().0, batch_header_hash_for(&h, last.mark)))
    }

    /// Issues `write` at unit `at` and records it as `in_flight` even on error
    /// so `fail_group` fails every covered and carried batch in order.
    fn issue_group_write(&mut self, write: GroupWrite, at: u32, bytes: &[u8]) -> io::Result<bool> {
        let seq = write.seq;
        let res = self.disk.issue_write(seq, at, bytes);
        self.group.in_flight = Some(GroupIo::Write(Box::new(write)));
        res.map(|()| false)
    }

    /// Issues the next write or segment preparation for the grouped append
    /// pipeline. Returns `Ok(true)` when waiting for a background segment
    /// preparation.
    fn issue_next_group_io(&mut self) -> io::Result<bool> {
        let shape = self.disk.shape;
        let (layout, n) = (shape.layout, shape.segment_units);
        if let Some(prev) = self.group.awaiting_mark.take() {
            let (through, hash) = match Self::wave_end(&prev) {
                Ok(end) => end,
                Err(e) => {
                    self.group.awaiting_mark = Some(prev);
                    return Err(e);
                }
            };
            let copies = Self::wave_copies(&prev);
            let seq = prev.seq;
            let at = prev.after_frames;
            if let Some(front) = self.group.queue.front() {
                let seg_first = if prev.fresh {
                    prev.batches.first().map(|b| b.first)
                } else {
                    self.segs
                        .last()
                        .filter(|seg| seg.seq == seq)
                        .map(|seg| seg.first)
                };
                let Some(seg_first) = seg_first else {
                    self.group.awaiting_mark = Some(prev);
                    return Err(io::Error::other(
                        "active segment missing while chaining append wave",
                    ));
                };
                let far = front.first.saturating_sub(seg_first) > u64::from(u32::MAX);
                if !far && frame_fits(at, front.units, n) {
                    let taken = self.drain_group_from_queue(at, Some(seg_first));
                    let total_units: u32 = taken.iter().map(|q| q.units).sum();
                    let after_frames = at + 1 + total_units;
                    let mut head = mark(shape, seq, at, after_frames, through, hash, false);
                    head.copies = copies;
                    let (bytes, new_wave) =
                        match Self::build_wave_bytes(shape, seq, at, false, &head, &taken) {
                            Ok(built) => built,
                            Err(e) => {
                                for q in taken.into_iter().rev() {
                                    self.group.queue.push_front(q);
                                }
                                self.group.awaiting_mark = Some(prev);
                                return Err(e);
                            }
                        };
                    return self.issue_group_write(
                        GroupWrite {
                            seq,
                            covers: Some(prev),
                            carries: Some(new_wave),
                            closes_segment: false,
                            shared_mark: true,
                        },
                        at,
                        &bytes,
                    );
                }
                // Next queued batch rolls to a new segment: cover `prev` and
                // close `seq` in one durable mark write.
                let mut closing = mark(shape, seq, at, n, through, hash, false);
                closing.copies = copies;
                let mut bytes = Vec::with_capacity(shape.unit());
                closing.encode(layout, &mut bytes);
                return self.issue_group_write(
                    GroupWrite {
                        seq,
                        covers: Some(prev),
                        carries: None,
                        closes_segment: true,
                        shared_mark: false,
                    },
                    at,
                    &bytes,
                );
            }
            // Queue is empty: emit a standalone completion mark for `prev`.
            let mut covers = mark(shape, seq, at, at + 1, through, hash, false);
            covers.copies = copies;
            let mut bytes = Vec::with_capacity(shape.unit());
            covers.encode(layout, &mut bytes);
            return self.issue_group_write(
                GroupWrite {
                    seq,
                    covers: Some(prev),
                    carries: None,
                    closes_segment: false,
                    shared_mark: false,
                },
                at,
                &bytes,
            );
        }

        let Some((front_first, front_parent, front_units)) = self
            .group
            .queue
            .front()
            .map(|q| (q.first, q.header.parent, q.units))
        else {
            self.group.enqueued_tip = None;
            self.retain_active_files();
            return Ok(false);
        };
        if let Some((seq, seg_first, at)) = self
            .segs
            .last()
            .zip(self.tail)
            .map(|(seg, at)| (seg.seq, seg.first, at))
        {
            let far = front_first.saturating_sub(seg_first) > u64::from(u32::MAX);
            if far || !frame_fits(at, front_units, n) {
                let mut bytes = Vec::with_capacity(shape.unit());
                mark(shape, seq, at, n, front_first - 1, front_parent, false)
                    .encode(layout, &mut bytes);
                return self.issue_group_write(
                    GroupWrite {
                        seq,
                        covers: None,
                        carries: None,
                        closes_segment: true,
                        shared_mark: false,
                    },
                    at,
                    &bytes,
                );
            }
            let taken = self.drain_group_from_queue(at, Some(seg_first));
            let total_units: u32 = taken.iter().map(|q| q.units).sum();
            let after_frames = at + 1 + total_units;
            let head = mark(
                shape,
                seq,
                at,
                after_frames,
                front_first - 1,
                front_parent,
                false,
            );
            let (bytes, new_wave) =
                match Self::build_wave_bytes(shape, seq, at, false, &head, &taken) {
                    Ok(built) => built,
                    Err(e) => {
                        for q in taken.into_iter().rev() {
                            self.group.queue.push_front(q);
                        }
                        return Err(e);
                    }
                };
            return self.issue_group_write(
                GroupWrite {
                    seq,
                    covers: None,
                    carries: Some(new_wave),
                    closes_segment: false,
                    shared_mark: false,
                },
                at,
                &bytes,
            );
        }

        // Start a fresh segment file (zero wait / zero directory sync when
        // already prepared ahead or reused from the pool).
        let seq = self.next_seq();
        self.disk.poll_spare();
        match self.disk.spare {
            Spare::Ready(ready) if ready == seq => {
                let taken = self.drain_group_from_queue(1, None);
                let total_units: u32 = taken.iter().map(|q| q.units).sum();
                let after_frames = 2 + total_units;
                let head = mark(
                    shape,
                    seq,
                    1,
                    after_frames,
                    front_first - 1,
                    front_parent,
                    false,
                );
                let (bytes, new_wave) =
                    match Self::build_wave_bytes(shape, seq, 1, true, &head, &taken) {
                        Ok(built) => built,
                        Err(e) => {
                            for q in taken.into_iter().rev() {
                                self.group.queue.push_front(q);
                            }
                            return Err(e);
                        }
                    };
                self.issue_group_write(
                    GroupWrite {
                        seq,
                        covers: None,
                        carries: Some(new_wave),
                        closes_segment: false,
                        shared_mark: false,
                    },
                    0,
                    &bytes,
                )
            }
            Spare::Preparing { seq: making, .. } if making == seq => {
                self.disk.issue(&Io::Prepare { seq })?;
                self.group.in_flight = Some(GroupIo::Prepare { seq });
                Ok(true)
            }
            Spare::None => {
                self.disk.issue(&Io::Prepare { seq })?;
                self.group.in_flight = Some(GroupIo::Prepare { seq });
                Ok(true)
            }
            Spare::Failed { seq: failed } => Err(self.disk.failed(failed)),
            _ => Err(io::Error::other(
                "the file prepared is not the next segment's",
            )),
        }
    }

    /// Publishes and acknowledges a wave whose covering mark is now durable.
    fn commit_wave(&mut self, wave: Wave, closes_segment: bool, done: &mut Vec<(u64, DiskDone)>) {
        let n = self.disk.shape.segment_units as usize;
        let count = wave.batches.len();
        let mut list = wave.fresh;
        if wave.fresh
            && let Some(first_batch) = wave.batches.first()
        {
            self.segs.push(Seg {
                seq: wave.seq,
                first: first_batch.first,
                batches: Vec::new(),
                index: SegIndex::of(wave.seq, first_batch.first, &[], n),
            });
        }
        if let Some(seg) = self.segs.last_mut() {
            for &batch in &wave.batches {
                seg.batches.push(batch);
                if !seg.index.push(&batch) {
                    seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n);
                    list = true;
                }
            }
        }
        if list {
            self.publish();
        }
        for batch in &wave.batches {
            if let Some(header) = batch.header {
                let hash = batch_header_hash_for(&header, batch.mark);
                self.last = Some(header.last().0);
                self.hash = Some(hash);
                self.held.push(Held::Durable {
                    first: batch.first,
                    hash,
                });
            }
            done.push((batch.first, DiskDone::Done));
        }
        self.open = false;
        self.tail = if closes_segment {
            None
        } else {
            Some(wave.after_frames + 1)
        };
        self.publish_end();
        self.stats.appended += count as u64;
        if !self.park.entries.is_empty() {
            self.refresh_park_age();
        }
        self.group.pending_count = self.group.pending_count.saturating_sub(count);
        self.group.pending_bytes = self.group.pending_bytes.saturating_sub(wave.padded_bytes);
    }

    /// Halts the store after a storage failure in the grouped append pipeline
    /// without retrying and fails every unacknowledged batch in FIFO order.
    fn fail_group(&mut self) -> Vec<(u64, DiskDone)> {
        let mut out = Vec::with_capacity(self.group.pending_count);
        let in_flight = self.group.in_flight.take();
        let awaiting = self.group.awaiting_mark.take();
        match in_flight {
            Some(GroupIo::Write(write)) => {
                if let Some(covers) = write.covers {
                    out.extend(
                        covers
                            .batches
                            .into_iter()
                            .map(|b| (b.first, DiskDone::Failed)),
                    );
                }
                if let Some(wait) = awaiting {
                    out.extend(
                        wait.batches
                            .into_iter()
                            .map(|b| (b.first, DiskDone::Failed)),
                    );
                }
                if let Some(carries) = write.carries {
                    out.extend(
                        carries
                            .batches
                            .into_iter()
                            .map(|b| (b.first, DiskDone::Failed)),
                    );
                }
            }
            Some(GroupIo::Prepare { .. }) | None => {
                if let Some(wait) = awaiting {
                    out.extend(
                        wait.batches
                            .into_iter()
                            .map(|b| (b.first, DiskDone::Failed)),
                    );
                }
            }
        }
        for q in self.group.queue.drain(..) {
            out.push((q.first, DiskDone::Failed));
        }
        self.group.pending_count = 0;
        self.group.pending_bytes = 0;
        self.group.enqueued_tip = None;
        self.disk.in_flight = None;
        self.disk.in_flight_direct = false;
        self.disk.waited_prepare = false;
        if !self.stopped {
            self.stats.failed += 1;
            self.stopped = true;
        }
        out
    }

    /// Keeps open only the last published segment file and any segment still
    /// referenced by an active grouped append wave.
    fn retain_active_files(&mut self) {
        let last = self.segs.last().map(|seg| seg.seq);
        let awaiting = self.group.awaiting_mark.as_ref().map(|w| w.seq);
        let flying = match &self.group.in_flight {
            Some(GroupIo::Write(write)) => Some(write.seq),
            _ => None,
        };
        self.disk
            .files
            .retain(|seq, _| Some(*seq) == last || Some(*seq) == awaiting || Some(*seq) == flying);
    }

    /// The changes in which batches it holds durable since this was last
    /// called.
    pub fn take_held(&mut self) -> Vec<Held> {
        std::mem::take(&mut self.held)
    }

    /// A reader of the log this store keeps.
    pub fn reader(&self) -> SegmentReader {
        SegmentReader {
            shared: self.shared.clone(),
            cur: None,
            seen: None,
            frame: Vec::new(),
        }
    }

    /// Opens readers of the log this store keeps.
    pub fn opener(&self) -> OpenReader {
        let shared = self.shared.clone();
        Arc::new(move || {
            let reader = SegmentReader {
                shared: shared.clone(),
                cur: None,
                seen: None,
                frame: Vec::new(),
            };
            Ok(Box::new(reader) as Box<dyn LogReader>)
        })
    }

    /// Gives readers the list of segments as it is now.
    fn publish_end(&self) {
        let end = if self.open {
            u64::MAX
        } else {
            self.last.unwrap_or(0)
        };
        self.shared.seg_end.store(end, Ordering::Release);
    }

    fn publish(&self) {
        let list = self.segs.iter().map(|seg| seg.index.clone()).collect();
        *self.shared.segs() = list;
        self.publish_end();
    }

    /// Gives readers the park as it is now and refreshes the park counters.
    /// The count follows the view, so that a reader that finds it above zero
    /// finds the view it counts.
    fn publish_park(&mut self) {
        let view = Arc::new(self.park.view());
        *self
            .shared
            .park_view
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = view;
        let count = self.park.entries.len();
        self.shared.parked.store(count, Ordering::Release);
        let counters = &mut self.disk.counters;
        counters.park_entries = count as u64;
        counters.park_bytes = self.park.entries.values().map(|p| p.bytes).sum();
        counters.park_oldest_age = self
            .park
            .entries
            .values()
            .map(|p| p.since)
            .min()
            .map_or(0, |since| self.stats.appended.saturating_sub(since));
    }

    /// Refreshes only the age of the oldest parked entry after a segment
    /// append while the park is non-empty.
    fn refresh_park_age(&mut self) {
        self.disk.counters.park_oldest_age = self
            .park
            .entries
            .values()
            .map(|p| p.since)
            .min()
            .map_or(0, |since| self.stats.appended.saturating_sub(since));
    }

    /// The sequence number of the segment the next one to be made gets.
    fn next_seq(&self) -> u64 {
        let deferred_floor = self
            .deferred_unlink_segs
            .iter()
            .copied()
            .max()
            .map_or(0, |s| s.saturating_add(1));
        match (self.segs.last(), self.disk.spare.seq()) {
            (Some(seg), _) => seg.seq.saturating_add(1).max(deferred_floor),
            (None, Some(seq)) if seq >= deferred_floor => seq,
            _ => self.fresh_from.max(deferred_floor),
        }
    }

    /// Whether any logically released segment or park files are awaiting
    /// physical removal via [`Self::flush_deferred_release`].
    pub fn has_deferred_release(&self) -> bool {
        !self.deferred_unlink_segs.is_empty() || !self.deferred_unlink_park.is_empty()
    }

    /// Advances the store's logical release floor to `upto` without unlinking
    /// or renaming retired segment or park files on disk yet.
    ///
    /// Retired files remain intact until [`Self::flush_deferred_release`] (or a
    /// subsequent normal release) runs. Any segment rolled while deferred files
    /// remain pending is assigned a sequence number strictly above them so it
    /// never collides with deferred files on disk.
    pub fn defer_release(&mut self, upto: Lsn) -> io::Result<()> {
        if self.stopped {
            return Err(io::Error::other(
                self.stop_error
                    .clone()
                    .unwrap_or_else(|| "store is stopped".to_owned()),
            ));
        }
        let new_base = self.base.max(upto.0);
        let hidden_dup = self
            .last_seg_batch()
            .is_some_and(|b| b.first <= new_base && self.is_hidden_tail(b.first));
        self.held.push(Held::Below { upto: upto.0 });
        let retired = self.retire_logical(upto.0);
        for seq in retired
            .beyond
            .into_iter()
            .chain(retired.removed.iter().map(|seg| seg.seq))
        {
            self.fresh_from = self.fresh_from.max(seq.saturating_add(1));
            self.deferred_unlink_segs.push(seq);
        }
        let base = self.base;
        let mut park_hidden = 0u64;
        if !self.park.entries.is_empty() {
            let entries: Vec<(u64, park::Parked)> =
                self.park.entries.iter().map(|(&k, &v)| (k, v)).collect();
            let ends_of: Vec<Option<u64>> = (0..entries.len())
                .map(|i| match entries[i].1.header {
                    Some(h) => Some(h.last().0),
                    None => entries.get(i + 1).map(|(next, _)| next.saturating_sub(1)),
                })
                .collect();
            if self.base_hash.is_none() {
                self.base_hash = entries.iter().find_map(|(_, p)| {
                    p.header
                        .filter(|h| h.last().0 == base)
                        .map(|h| batch_header_hash_for(&h, p.mark))
                });
            }
            // Leave a headerless parked run spanning `base` in memory so a later
            // normal release can rename it instead of unlinking live positions.
            let span_from = entries
                .iter()
                .rposition(|(first, _)| *first <= base)
                .filter(|&i| {
                    entries[i].1.header.is_none() && ends_of[i].is_none_or(|end| end > base)
                })
                .map(|i| entries[i].0);
            let gone: Vec<u64> = self
                .park
                .entries
                .range(..=base)
                .map(|(&k, _)| k)
                .filter(|k| Some(*k) != span_from)
                .collect();
            if !gone.is_empty() {
                for &first in &gone {
                    self.park.entries.remove(&first);
                }
                self.deferred_unlink_park.extend(gone.iter().copied());
                self.publish_park();
                park_hidden = (gone.len() as u64).saturating_sub(u64::from(hidden_dup));
            }
        }
        self.stats.released += retired.hidden + park_hidden;
        Ok(())
    }

    /// Physically removes (or returns to the reuse pool, respecting
    /// [`SegmentConfig::reuse_segments`]) all segment and park files retired by
    /// earlier [`Self::defer_release`] calls and syncs their directories.
    pub fn flush_deferred_release(&mut self) -> io::Result<()> {
        if !self.has_deferred_release() {
            return Ok(());
        }
        if self.stopped {
            return Err(io::Error::other(
                self.stop_error
                    .clone()
                    .unwrap_or_else(|| "store is stopped".to_owned()),
            ));
        }
        let mut segs = std::mem::take(&mut self.deferred_unlink_segs);
        let mut park = std::mem::take(&mut self.deferred_unlink_park);
        segs.sort_unstable();
        segs.dedup();
        park.sort_unstable();
        park.dedup();
        let mut planned_pool = self.disk.pool.len();
        let mut ios = self.release_seg_ios(&segs, self.disk.reuse_segments > 0, &mut planned_pool);
        ios.extend(park::remove_ios(park));
        let mut done = 0u64;
        if let Err(err) = self.disk.carry(&ios, &mut done, None) {
            self.record_stop_error(&err);
            if !self.stopped {
                self.stats.failed += 1;
                self.stopped = true;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Whether `first`, which no batch the store holds starts at, lies
    /// inside one without a header that it has not released.
    fn inside_lost(&self, first: u64) -> bool {
        if first <= self.base {
            return false;
        }
        let mut batches = self.segs.iter().flat_map(|seg| &seg.batches);
        let mut before = None;
        let mut next = None;
        for batch in batches.by_ref() {
            if batch.first < first {
                before = Some(batch);
            } else {
                next = Some(batch.first);
                break;
            }
        }
        match (before, next) {
            (Some(b), _) if b.header.is_some() => false,
            (Some(_), Some(next)) => first < next,
            (Some(b), None) => {
                let hidden = self
                    .park
                    .entries
                    .get(&b.first)
                    .is_some_and(|p| p.header.is_some());
                !hidden && (self.open || self.last.is_some_and(|last| first <= last))
            }
            (None, _) => false,
        }
    }

    /// The batch that starts at `first`, if the store holds it and has not
    /// released it: its segment and its place among that segment's
    /// batches.
    fn find(&self, first: u64) -> Option<(usize, usize)> {
        if first <= self.base {
            return None;
        }
        let mut si = self.segs.partition_point(|seg| seg.first <= first);
        while si > 0 {
            si -= 1;
            match self.segs[si]
                .batches
                .binary_search_by_key(&first, |b| b.first)
            {
                Ok(bi) => return Some((si, bi)),
                // Every batch in it starts later: it is in a segment
                // before, if anywhere.
                Err(0) => {}
                Err(_) => return None,
            }
        }
        None
    }

    /// Whether `lsn` lies strictly after the start of the last unreleased
    /// segment batch at or before `lsn`, and that batch has lost its header.
    fn inside_headerless_seg(&self, lsn: u64) -> bool {
        if lsn <= self.base {
            return false;
        }
        self.segs
            .iter()
            .flat_map(|seg| seg.batches.iter())
            .rfind(|b| b.first > self.base && b.first <= lsn)
            .is_some_and(|b| b.first < lsn && b.header.is_none())
    }

    fn job(&mut self, op: DiskOp) -> io::Result<Job> {
        if !self.group.is_idle() {
            return Err(refuse(
                "cannot start another operation while grouped appends are pending",
            ));
        }
        if self.needs_finish_tidy(&op) {
            return Ok(Job::FinishTidy { op: Some(op) });
        }
        self.job_after_tidy(op)
    }

    /// Whether `op` must finish the un-park entry currently under way before
    /// starting. Read-only operations and appends going into the park above
    /// the entry under way leave un-park paused so appends pay no un-park
    /// work on their acknowledgement path.
    fn needs_finish_tidy(&self, op: &DiskOp) -> bool {
        let Some(tidy) = &self.tidy else {
            return false;
        };
        match op {
            DiskOp::Read { .. }
            | DiskOp::Superblock(_)
            | DiskOp::SuperblockWithArea(_, _)
            | DiskOp::SnapRead { .. }
            | DiskOp::SnapWrite { .. }
            | DiskOp::SnapInstall { .. } => false,
            DiskOp::Append { first, .. } => {
                let park_first = self.park.entries.first_key_value().map(|(&at, _)| at);
                let to_park = park_first.is_some_and(|pf| *first > pf) && *first != tidy.first;
                !to_park
            }
            DiskOp::Replace { .. }
            | DiskOp::Overwrite { .. }
            | DiskOp::Remove { .. }
            | DiskOp::Truncate { .. }
            | DiskOp::Release { .. } => true,
        }
    }

    /// Whether the park's lowest entry is intact with a header, starts at
    /// or below `max_first` (when given), and chains onto the segments' end
    /// (or replaces a hidden open tail, or starts at `base + 1` chaining
    /// onto `base_hash` when no segments remain).
    fn can_unpark_front(&self, max_first: Option<u64>) -> bool {
        let Some((&first, &parked)) = self.park.entries.first_key_value() else {
            return false;
        };
        if max_first.is_some_and(|max| first > max) || !parked.intact {
            return false;
        }
        let Some(header) = parked.header else {
            return false;
        };
        if self.open || self.is_hidden_tail(first) {
            let Some((si, bi)) = self
                .segs
                .iter()
                .enumerate()
                .rev()
                .find_map(|(si, seg)| seg.batches.len().checked_sub(1).map(|bi| (si, bi)))
            else {
                return false;
            };
            if self.segs[si].batches[bi].first != first {
                return false;
            }
            match self.batch_before(si, bi) {
                Some(prev) => prev
                    .header
                    .is_some_and(|ph| batch_header_hash_for(&ph, prev.mark) == header.parent),
                None => {
                    self.base.checked_add(1) == Some(first) && self.base_hash == Some(header.parent)
                }
            }
        } else {
            match self.last {
                Some(last) => {
                    last.checked_add(1) == Some(first) && self.hash == Some(header.parent)
                }
                None => {
                    self.base.checked_add(1) == Some(first) && self.base_hash == Some(header.parent)
                }
            }
        }
    }

    /// Reads the park's front entry and loads its segment write pieces into
    /// `self.tidy`. Does not issue any disk writes yet.
    fn start_tidy_front(&mut self) -> io::Result<bool> {
        let Some((&first, &parked)) = self.park.entries.first_key_value() else {
            return Ok(false);
        };
        let Some(header) = parked.header else {
            return Ok(false);
        };
        let raw = match self
            .disk
            .park
            .open(&batch_file(first))
            .and_then(|file| read_bounded(&*file, self.shared.max_file_bytes))
        {
            Ok(ReadFile::Bytes(raw)) => raw,
            Ok(ReadFile::TooLong(_)) | Err(_) => {
                if let Some(entry) = self.park.entries.get_mut(&first) {
                    entry.intact = false;
                }
                return Ok(false);
            }
        };
        let frame = frame_of(&raw);
        if check_replica_batch_mark(frame).ok() != Some((header, parked.mark)) {
            return Err(unsound("a parked batch failed its checks during un-park"));
        }
        let shape = self.disk.shape;
        let mut pieces = VecDeque::new();
        // Always cut an open or faulty hidden segment tail before appending the
        // parked replacement: writing in place ahead of an existing open end
        // mark would let a torn frame close the open end before finishing.
        let (after, follow_append) = if self.open || self.is_hidden_tail(first) {
            let cut_ios = self.plan_cut(first.saturating_sub(1));
            self.stats.removed = self.stats.removed.saturating_sub(1);
            push_pieces(shape, cut_ios, &mut pieces);
            (None, Some((first, Bytes::copy_from_slice(frame))))
        } else {
            let (ios, after) = self.plan_append_seg(first, frame, AppendAs::Unpark)?;
            push_pieces(shape, ios, &mut pieces);
            (Some(after), None)
        };
        self.tidy = Some(Tidy {
            first,
            pieces,
            after,
            follow_append,
            drop_copy: true,
        });
        Ok(true)
    }

    /// Executes one piece of `self.tidy`. Returns `false` when still waiting
    /// on a background segment preparation.
    fn step_tidy_piece(&mut self) -> io::Result<bool> {
        let Some(mut tidy) = self.tidy.take() else {
            return Ok(true);
        };
        if let Some(front) = tidy.pieces.front_mut() {
            match front {
                Piece::Prepare { seq, issued } => {
                    let seq = *seq;
                    if !*issued {
                        self.disk.issue(&Io::Prepare { seq })?;
                        *issued = true;
                    }
                    if !self.disk.settle(&Io::Prepare { seq })? {
                        self.tidy = Some(tidy);
                        return Ok(false);
                    }
                    tidy.pieces.pop_front();
                }
                Piece::Quiet => {
                    if !self.disk.settle(&Io::Quiet)? {
                        self.tidy = Some(tidy);
                        return Ok(false);
                    }
                    tidy.pieces.pop_front();
                }
                _ => {
                    let piece = tidy.pieces.pop_front().unwrap();
                    match piece {
                        Piece::Write { seq, offset, bytes } => {
                            self.disk.file(seq)?.write_at(offset, &bytes)?;
                        }
                        Piece::SyncSeg {
                            seq,
                            spare,
                            durable_write,
                            fill_bytes,
                        } => match self.disk.file(seq) {
                            Ok(file) => {
                                file.sync()?;
                                self.disk.counters.data_syncs += 1;
                                if durable_write {
                                    self.disk.counters.durable_writes += 1;
                                }
                                if fill_bytes > 0 {
                                    self.disk.counters.write_through_bytes = self
                                        .disk
                                        .counters
                                        .write_through_bytes
                                        .saturating_add(fill_bytes);
                                }
                            }
                            Err(e) if spare && e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e),
                        },
                        Piece::SetLen { seq, units, spare } => {
                            self.disk.issue(&Io::SetLen { seq, units, spare })?;
                        }
                        Piece::Fill { seq, from } => {
                            self.disk.issue(&Io::Fill { seq, from })?;
                        }
                        Piece::UnlinkSeg { seq, spare } => {
                            self.disk.issue(&Io::Unlink { seq, spare })?;
                        }
                        Piece::RemoveSegs { seqs } => {
                            self.disk.issue(&Io::Remove { seqs })?;
                        }
                        Piece::SyncDir => {
                            self.disk.dir.sync()?;
                            self.disk.counters.dir_syncs += 1;
                        }
                        Piece::ParkEmpty { first } => {
                            self.disk.parked(first)?.set_len(0)?;
                        }
                        Piece::ParkSyncFile { first } => {
                            self.disk.parked(first)?.sync()?;
                        }
                        Piece::ParkUnlink { first } => {
                            self.disk.parked.remove(&first);
                            self.disk.park.remove(&batch_file(first))?;
                            self.disk.prune_empty_park_mark()?;
                        }
                        Piece::ParkSyncDir => {
                            self.disk.park.sync()?;
                        }
                        Piece::TailRaise(lsn) => {
                            self.disk.raise_tail_mark(lsn)?;
                        }
                        Piece::TailLower(lsn) => {
                            if lsn < self.disk.tail_lsn {
                                self.disk.lower_tail_mark(lsn)?;
                            }
                        }
                        Piece::Prepare { .. } | Piece::Quiet => {}
                    }
                }
            }
        }
        if tidy.pieces.is_empty() {
            if let Some(after) = tidy.after.take() {
                self.finish(after);
            }
            if let Some((first, frame)) = tidy.follow_append.take() {
                let (ios, after) = self.plan_append_seg(first, &frame, AppendAs::Unpark)?;
                push_pieces(self.disk.shape, ios, &mut tidy.pieces);
                tidy.after = Some(after);
                self.tidy = Some(tidy);
            } else if tidy.drop_copy {
                tidy.drop_copy = false;
                // Segments now hold `first` durably and published; drop from
                // the park index before emptying its file.
                self.park.entries.remove(&tidy.first);
                self.publish_park();
                let first = tidy.first;
                tidy.pieces.push_back(Piece::ParkEmpty { first });
                tidy.pieces.push_back(Piece::ParkSyncFile { first });
                tidy.pieces.push_back(Piece::ParkUnlink { first });
                tidy.pieces.push_back(Piece::ParkSyncDir);
                self.tidy = Some(tidy);
            } else {
                self.disk.parked.clear();
            }
        } else {
            self.tidy = Some(tidy);
        }
        Ok(true)
    }

    fn job_after_tidy(&mut self, op: DiskOp) -> io::Result<Job> {
        let (ios, after, then) = match op {
            DiskOp::Append { first, frame } => self.plan_append(first, frame)?,
            // A repair is of the batch that is there: one shown to be
            // another cannot be carried out.
            DiskOp::Replace { first, frame } => self.plan_replace(first, frame)?,
            DiskOp::Overwrite { first, frame } => match self.plan_overwrite(first, frame)? {
                Some(plan) => plan,
                // The batch found there is shown to be another one:
                // nothing is written, and the store goes on.
                None => {
                    self.stats.unfit += 1;
                    return Ok(Job::Unfit);
                }
            },
            DiskOp::Truncate { after } => {
                self.held.push(Held::Above { after });
                if !self.park.entries.is_empty() {
                    return Ok(Job::TruncatePark { after });
                }
                (self.plan_cut(after), After::Nothing, Then::None)
            }
            DiskOp::Remove { first, last } => match self.plan_remove(first, last)? {
                Some(plan) => plan,
                None => {
                    self.stats.refused += 1;
                    return Ok(Job::Unfit);
                }
            },
            DiskOp::Release { upto } => {
                self.held.push(Held::Below { upto });
                let ios = self.plan_release(upto);
                (ios, After::Nothing, Then::None)
            }
            DiskOp::Read { first } => return Ok(Job::Read { first }),
            DiskOp::Superblock(state) => {
                self.superblock.begin_write(&state, None).map_err(log_io)?;
                return Ok(Job::Superblock);
            }
            DiskOp::SuperblockWithArea(state, area) => {
                self.superblock
                    .begin_write(&state, Some(&area))
                    .map_err(log_io)?;
                return Ok(Job::Superblock);
            }
            DiskOp::SnapRead { lsn, offset, len } => {
                return Ok(Job::SnapRead { lsn, offset, len });
            }
            DiskOp::SnapWrite { offset, bytes } => return Ok(Job::SnapWrite { offset, bytes }),
            DiskOp::SnapInstall { lsn, len } => {
                return Ok(Job::SnapInstall {
                    lsn,
                    len,
                    checked: false,
                });
            }
        };
        self.steps_job(ios, after, then)
    }

    /// Starts a list of steps and its follow-up, issuing the first real I/O
    /// step immediately so a caller sees it in flight right after `begin`.
    fn steps_job(&mut self, mut ios: Vec<Io>, mut after: After, mut then: Then) -> io::Result<Job> {
        while ios.is_empty() && !matches!(then, Then::None) {
            self.finish(after);
            match self.continue_with(then)? {
                Some((more, more_after, more_then)) => {
                    ios = more;
                    after = more_after;
                    then = more_then;
                }
                None => {
                    after = After::Nothing;
                    then = Then::None;
                    break;
                }
            }
        }
        if let Some(first) = ios.first() {
            self.disk.issue(first)?;
        }
        Ok(Job::Steps {
            ios,
            at: 0,
            after,
            then: (!matches!(then, Then::None)).then(|| Box::new(then)),
        })
    }

    /// Plans the next stage once the current list of steps is durable.
    fn continue_with(&mut self, then: Then) -> io::Result<Option<(Vec<Io>, After, Then)>> {
        match then {
            Then::None => Ok(None),
            Then::CutAfterPark {
                after,
                parked,
                kept_from_segs,
                remove_park,
                append,
                trail,
            } => {
                // A marked replacement parked alongside a non-empty tail can
                // drop its doubt mark now that the park directory sync settled.
                if let Some((_, _, _, Some(park_first))) = &append {
                    self.disk
                        .park_mark
                        .remove_best_effort(&*self.disk.park, *park_first);
                }
                // Publish parked batches before shrinking the segments' index,
                // so a reader always finds each kept batch in one or both.
                for (first, entry) in parked {
                    self.park.entries.insert(first, entry);
                }
                self.publish_park();
                let ios = self.plan_cut(after);
                self.stats.removed = self.stats.removed.saturating_sub(kept_from_segs);
                let next = if let Some((first, frame, kind, drop_park)) = append {
                    Then::FollowAppend {
                        first,
                        frame,
                        kind,
                        drop_park,
                        trail,
                    }
                } else if remove_park.is_empty() {
                    Then::None
                } else {
                    Then::RemovePark {
                        firsts: remove_park,
                        count: true,
                    }
                };
                Ok(Some((ios, After::Nothing, next)))
            }
            Then::FollowAppend {
                first,
                frame,
                kind,
                drop_park,
                trail,
            } => {
                let (ios, after) = self.plan_append_seg(first, &frame, kind)?;
                let next = if let Some((rest_first, through, hash, drop_park)) = trail {
                    Then::TrailHeaderless {
                        first: rest_first,
                        through,
                        hash,
                        drop_park,
                    }
                } else {
                    match drop_park {
                        Some(park_first) => Then::RemovePark {
                            firsts: vec![park_first],
                            count: false,
                        },
                        None => Then::None,
                    }
                };
                Ok(Some((ios, after, next)))
            }
            Then::TrailHeaderless {
                first,
                through,
                hash,
                drop_park,
            } => {
                let (ios, after) = self.plan_trail_headerless(first, through, hash);
                let next = if drop_park.is_empty() {
                    Then::None
                } else {
                    Then::RemovePark {
                        firsts: drop_park,
                        count: false,
                    }
                };
                Ok(Some((ios, after, next)))
            }
            Then::RemovePark { firsts, count } => {
                self.drop_park(&firsts, count);
                Ok(Some((park::remove_ios(firsts), After::Nothing, Then::None)))
            }
            Then::CutSegments {
                after,
                hidden_dup,
                remove_park,
            } => {
                self.disk.park_highest = self
                    .disk
                    .park_highest
                    .map(|hi| hi.min(after))
                    .filter(|&hi| hi > 0);
                let ios = self.plan_cut(after);
                if hidden_dup {
                    self.stats.removed = self.stats.removed.saturating_sub(1);
                }
                let next = if remove_park.is_empty() {
                    Then::None
                } else {
                    Then::RemovePark {
                        firsts: remove_park,
                        count: true,
                    }
                };
                Ok(Some((ios, After::Nothing, next)))
            }
        }
    }

    /// The last unreleased batch stored in the segments, skipping any trailing
    /// empty segment.
    fn last_seg_batch(&self) -> Option<Batch> {
        self.segs
            .iter()
            .rev()
            .find_map(|seg| seg.batches.last().copied())
            .filter(|b| b.first > self.base)
    }

    /// Whether `first` is the segments' last unreleased batch and is hidden by
    /// a headed copy in the park (either an open headerless tail or a faulty
    /// closed tail).
    fn is_hidden_tail(&self, first: u64) -> bool {
        self.last_seg_batch().is_some_and(|b| b.first == first)
            && self
                .park
                .entries
                .get(&first)
                .is_some_and(|p| p.header.is_some())
    }

    /// Releases through `upto` across both the segments and the park: a
    /// headerless parked run spanning the new base is renamed to `base + 1`
    /// first, and released park files are emptied lowest first before their
    /// names go.
    fn plan_release(&mut self, upto: u64) -> Vec<Io> {
        let new_base = self.base.max(upto);
        let hidden_dup = self
            .last_seg_batch()
            .is_some_and(|b| b.first <= new_base && self.is_hidden_tail(b.first));
        let mut deferred_segs = std::mem::take(&mut self.deferred_unlink_segs);
        let mut deferred_park = std::mem::take(&mut self.deferred_unlink_park);
        deferred_segs.sort_unstable();
        deferred_segs.dedup();
        let retired = self.retire_logical(upto);
        let hidden = retired.hidden;
        let can_pool = self.disk.reuse_segments > 0 && retired.beyond.is_empty();
        let mut planned_pool = self.disk.pool.len();
        let mut ios = Vec::new();
        if !deferred_segs.is_empty() {
            ios.extend(self.release_seg_ios(&deferred_segs, can_pool, &mut planned_pool));
        }
        if !retired.beyond.is_empty() {
            let seqs: Vec<u64> = retired
                .beyond
                .into_iter()
                .chain(retired.removed.iter().map(|seg| seg.seq))
                .collect();
            ios.extend(self.release_seg_ios(&seqs, false, &mut planned_pool));
        } else {
            let seqs: Vec<u64> = retired.removed.iter().map(|seg| seg.seq).collect();
            ios.extend(self.release_seg_ios(&seqs, can_pool, &mut planned_pool));
        }
        let base = self.base;
        if self.park.entries.is_empty() {
            if !deferred_park.is_empty() {
                deferred_park.sort_unstable();
                deferred_park.dedup();
                ios.extend(park::remove_ios(deferred_park));
            }
            self.stats.released += hidden;
            return ios;
        }
        let entries: Vec<(u64, park::Parked)> =
            self.park.entries.iter().map(|(&k, &v)| (k, v)).collect();
        let ends_of: Vec<Option<u64>> = (0..entries.len())
            .map(|i| match entries[i].1.header {
                Some(h) => Some(h.last().0),
                None => entries.get(i + 1).map(|(next, _)| next.saturating_sub(1)),
            })
            .collect();
        if self.base_hash.is_none() {
            self.base_hash = entries.iter().find_map(|(_, p)| {
                p.header
                    .filter(|h| h.last().0 == base)
                    .map(|h| batch_header_hash_for(&h, p.mark))
            });
        }
        let mut changed = false;
        if let Some(i) = entries.iter().rposition(|(first, _)| *first <= base)
            && entries[i].1.header.is_none()
            && ends_of[i].is_none_or(|end| end > base)
        {
            let from = entries[i].0;
            let to = base.saturating_add(1);
            let was_marked = self.disk.park_mark.contains(from) || self.disk.park_mark.contains(to);
            let mark = was_marked || self.disk.should_mark_park(true, to);
            ios.push(Io::ParkRename {
                from,
                to,
                mark,
                keep_mark: was_marked,
            });
            if let Some(parked) = self.park.entries.remove(&from) {
                self.park.entries.insert(to, parked);
                changed = true;
            }
        }
        let gone: Vec<u64> = self.park.entries.range(..=base).map(|(&k, _)| k).collect();
        let park_hidden = (gone.len() as u64).saturating_sub(u64::from(hidden_dup));
        if !gone.is_empty() {
            for first in &gone {
                self.park.entries.remove(first);
            }
            changed = true;
        }
        deferred_park.extend(gone);
        if !deferred_park.is_empty() {
            deferred_park.sort_unstable();
            deferred_park.dedup();
            ios.extend(park::remove_ios(deferred_park));
        }
        if changed {
            self.publish_park();
        }
        self.stats.released += hidden + park_hidden;
        ios
    }

    /// Removes `firsts` from the in-memory park index before their files are
    /// emptied, and optionally counts them as removed.
    fn drop_park(&mut self, firsts: &[u64], count: bool) {
        for first in firsts {
            self.park.entries.remove(first);
        }
        self.publish_park();
        if count {
            self.stats.removed += firsts.len() as u64;
        }
    }

    /// The last unreleased batch in the segments strictly before `(si, bi)`.
    fn batch_before(&self, si: usize, bi: usize) -> Option<Batch> {
        let before = match bi.checked_sub(1) {
            Some(prev) => Some(self.segs[si].batches[prev]),
            None => self.segs[..si]
                .iter()
                .rev()
                .find_map(|seg| seg.batches.last().copied()),
        };
        before.filter(|b| b.first > self.base)
    }

    /// Reads `batch` from segment `seq` and encodes its sector and frame for
    /// the park.
    fn read_for_park(
        &self,
        seq: u64,
        batch: Batch,
    ) -> io::Result<([u8; SECTOR], Bytes, park::Parked)> {
        let since = self.stats.appended;
        let Some(header) = batch.header else {
            return Ok((
                park::NO_HEADER,
                Bytes::new(),
                park::Parked {
                    header: None,
                    mark: BatchMark::Plain,
                    intact: false,
                    bytes: SECTOR as u64,
                    since,
                },
            ));
        };
        let sector = park::entry_sector(Some(&header), batch.mark);
        let shape = self.disk.shape;
        let file = match self.disk.dir.open(&segment_file(seq)) {
            Ok(file) => file,
            Err(_) => {
                return Ok((
                    sector,
                    Bytes::new(),
                    park::Parked {
                        header: Some(header),
                        mark: batch.mark,
                        intact: false,
                        bytes: SECTOR as u64,
                        since,
                    },
                ));
            }
        };
        let mut raw = vec![0u8; batch.units as usize * shape.unit()];
        if !raw.is_empty() && matches!(read_full(&*file, shape.at(batch.at), &mut raw), Ok(true)) {
            let extracted = replica_frame_batch(&raw, shape.layout);
            if let Some(frame) = extracted {
                if check_replica_batch_mark(&frame).is_ok_and(|p| p == (header, batch.mark)) {
                    let len = (SECTOR + frame.len()) as u64;
                    return Ok((
                        sector,
                        Bytes::from(frame),
                        park::Parked {
                            header: Some(header),
                            mark: batch.mark,
                            intact: true,
                            bytes: len,
                            since,
                        },
                    ));
                }
                let payload = if check_replica_batch_mark(&frame)
                    .is_ok_and(|(bh, _)| bh.first.0 == batch.first)
                {
                    Bytes::new()
                } else {
                    Bytes::from(frame)
                };
                let len = (SECTOR + payload.len()) as u64;
                return Ok((
                    sector,
                    payload,
                    park::Parked {
                        header: Some(header),
                        mark: batch.mark,
                        intact: false,
                        bytes: len,
                        since,
                    },
                ));
            }
            let payload =
                if check_replica_batch_mark(&raw).is_ok_and(|(bh, _)| bh.first.0 == batch.first) {
                    Bytes::new()
                } else {
                    Bytes::from(raw)
                };
            let len = (SECTOR + payload.len()) as u64;
            return Ok((
                sector,
                payload,
                park::Parked {
                    header: Some(header),
                    mark: batch.mark,
                    intact: false,
                    bytes: len,
                    since,
                },
            ));
        }
        Ok((
            sector,
            Bytes::new(),
            park::Parked {
                header: Some(header),
                mark: batch.mark,
                intact: false,
                bytes: SECTOR as u64,
                since,
            },
        ))
    }

    /// Plans writing `tail` into the park through temporary `.part` files and
    /// syncing each part, renaming to `.frame`, and syncing the park directory
    /// once. Skips any batch already held in the park with a header.
    fn park_tail(&self, tail: &[(u64, Batch)]) -> io::Result<ParkedTail> {
        let mut ios = Vec::with_capacity(tail.len() + 1);
        let mut parked = Vec::with_capacity(tail.len());
        for &(seq, batch) in tail {
            if self
                .park
                .entries
                .get(&batch.first)
                .is_some_and(|p| p.header.is_some())
            {
                continue;
            }
            let (sector, frame, entry) = self.read_for_park(seq, batch)?;
            let bulk_mark = ios.is_empty();
            ios.push(Io::ParkPart {
                first: batch.first,
                sector,
                frame,
                mark: false,
                bulk_mark,
            });
            parked.push((batch.first, entry));
        }
        if !ios.is_empty() {
            ios.push(Io::ParkSync);
        }
        Ok((ios, parked))
    }

    /// Removes every batch starting in `first..=last`, each whole. Entries
    /// in the segments after the range are parked durably before the cut,
    /// and every park file removed is emptied and synced lowest first before
    /// its name goes. Returns `None` without writing if cutting before a
    /// headerless batch in the middle would leave a headerless batch open.
    fn plan_remove(&mut self, first: u64, last: u64) -> io::Result<Option<(Vec<Io>, After, Then)>> {
        if first > last {
            self.held.push(Held::Between { first, last });
            return Ok(Some((Vec::new(), After::Nothing, Then::None)));
        }
        let seg_first = self.segs.iter().enumerate().find_map(|(si, seg)| {
            seg.batches
                .iter()
                .enumerate()
                .find(|(_, b)| b.first > self.base && (first..=last).contains(&b.first))
                .map(|(bi, _)| (si, bi))
        });
        let park_e: Vec<u64> = self
            .park
            .entries
            .range(first..=last)
            .map(|(&at, _)| at)
            .collect();
        let Some((si, bi)) = seg_first else {
            self.held.push(Held::Between { first, last });
            if park_e.is_empty() {
                return Ok(Some((Vec::new(), After::Nothing, Then::None)));
            }
            self.drop_park(&park_e, true);
            return Ok(Some((park::remove_ios(park_e), After::Nothing, Then::None)));
        };
        let cut = self.segs[si].batches[bi];
        let mut tail = Vec::new();
        for (sj, seg) in self.segs.iter().enumerate().skip(si) {
            let start = if sj == si { bi + 1 } else { 0 };
            for &batch in &seg.batches[start..] {
                if batch.first > last {
                    tail.push((seg.seq, batch));
                }
            }
        }
        if tail.is_empty() {
            self.held.push(Held::Between { first, last });
            let hidden_dup = self
                .last_seg_batch()
                .is_some_and(|b| park_e.contains(&b.first) && self.is_hidden_tail(b.first));
            let ios = self.plan_cut(cut.first.saturating_sub(1));
            if hidden_dup {
                self.stats.removed = self.stats.removed.saturating_sub(1);
            }
            let then = if park_e.is_empty() {
                Then::None
            } else {
                Then::RemovePark {
                    firsts: park_e,
                    count: true,
                }
            };
            return Ok(Some((ios, After::Nothing, then)));
        }
        if cut.header.is_none()
            && self
                .batch_before(si, bi)
                .is_some_and(|before| before.header.is_none())
        {
            return Ok(None);
        }
        self.held.push(Held::Between { first, last });
        let (ios, parked) = self.park_tail(&tail)?;
        let then = Then::CutAfterPark {
            after: cut.first.saturating_sub(1),
            parked,
            kept_from_segs: tail.len() as u64,
            remove_park: park_e,
            append: None,
            trail: None,
        };
        Ok(Some((ios, After::Nothing, then)))
    }

    /// Plans an append: at the segments' end it goes to the segments even
    /// while the park holds batches above them; before unreleased batches in
    /// the segments after a gap it parks those later batches and cuts first;
    /// past the park's first batch it goes to the park (written to a `.part`
    /// file and synced, renamed to `.frame` with `doubt.mark` according to the
    /// park's mark policy, and the park directory synced).
    fn plan_append(&mut self, first: u64, frame: Bytes) -> io::Result<(Vec<Io>, After, Then)> {
        if self.park.entries.is_empty()
            && !self.open
            && self
                .last
                .is_none_or(|last| last.checked_add(1) == Some(first))
        {
            let (ios, after) = self.plan_append_seg(first, &frame, AppendAs::Append)?;
            return Ok((ios, after, Then::None));
        }
        let shape = self.disk.shape;
        let (layout, n) = (shape.layout, shape.segment_units);
        let (header, batch_mark) = decode_replica_batch_header_mark(&frame).map_err(refuse)?;
        let ends = first.checked_add(u64::from(header.count)).is_some();
        if header.first.0 != first || first == 0 || !ends || frame.len() != header.len() {
            return Err(refuse("an append whose frame is not the batch it names"));
        }
        let units = layout.frame_units(header.len());
        if !frame_fits(1, units, n) {
            return Err(refuse("an append that does not fit a segment"));
        }
        if first > self.base
            && self.find(first).is_none()
            && let Some((si, bi)) = self.segs.iter().enumerate().find_map(|(si, seg)| {
                seg.batches
                    .iter()
                    .enumerate()
                    .find(|(_, b)| b.first > self.base && b.first > first)
                    .map(|(bi, _)| (si, bi))
            })
        {
            let follows_gap = match self.batch_before(si, bi) {
                None => self.base.checked_add(1) == Some(first),
                Some(prev) => prev
                    .header
                    .is_some_and(|h| h.last().0.checked_add(1) == Some(first)),
            };
            let next_first = self.segs[si].batches[bi].first;
            let last = header.last().0;
            if follows_gap && last < next_first && self.park.entries.range(..=last).next().is_none()
            {
                let mut tail = Vec::new();
                for (sj, seg) in self.segs.iter().enumerate().skip(si) {
                    let start = if sj == si { bi } else { 0 };
                    for &b in &seg.batches[start..] {
                        tail.push((seg.seq, b));
                    }
                }
                let (ios, parked) = self.park_tail(&tail)?;
                let then = Then::CutAfterPark {
                    after: first.saturating_sub(1),
                    parked,
                    kept_from_segs: tail.len() as u64,
                    remove_park: Vec::new(),
                    append: Some((first, frame, AppendAs::Append, None)),
                    trail: None,
                };
                return Ok((ios, After::Nothing, then));
            }
        }
        let Some((&park_first, _)) = self.park.entries.first_key_value() else {
            let (ios, after) = self.plan_append_seg(first, &frame, AppendAs::Append)?;
            return Ok((ios, after, Then::None));
        };
        let seg_end = self.last.unwrap_or(self.base);
        if !self.open && !self.is_hidden_tail(park_first) && seg_end.checked_add(1) == Some(first) {
            if header.last().0 >= park_first {
                return Err(refuse("an append that reaches into the park"));
            }
            let (ios, after) = self.plan_append_seg(first, &frame, AppendAs::Append)?;
            return Ok((ios, after, Then::None));
        }
        if first <= park_first || self.park.entries.contains_key(&first) {
            return Err(refuse("an append that does not follow the log"));
        }
        if let Some((_, prev)) = self.park.entries.range(..first).next_back()
            && let Some(prev_header) = prev.header
            && prev_header.last().0.checked_add(1) != Some(first)
        {
            return Err(refuse("an append that does not follow the park"));
        }
        if let Some((&next, _)) = self.park.entries.range((first + 1)..).next()
            && header.last().0 >= next
        {
            return Err(refuse("an append that overlaps a later parked batch"));
        }
        let intact = check_replica_batch_mark(&frame).is_ok_and(|p| p == (header, batch_mark));
        let sector = record_for(&frame);
        let mark = self.disk.should_mark_park(true, first);
        let bytes = BATCH_AT + frame.len() as u64;
        let ios = vec![
            Io::ParkPart {
                first,
                sector,
                frame: frame.clone(),
                mark,
                bulk_mark: false,
            },
            Io::ParkSyncSingle {
                first,
                sector,
                frame,
                retried: false,
            },
        ];
        let after = After::ParkWrite {
            first,
            header,
            mark: batch_mark,
            intact,
            bytes,
            wrote: ParkWrote::Appended,
            split_rest: None,
        };
        Ok((ios, after, Then::None))
    }

    /// Plans a `Replace` or `Overwrite` that fits in place, routing batches
    /// kept in the park (including a headed parked batch hiding an open
    /// segment tail) to the park.
    fn plan_replace_or_overwrite(
        &mut self,
        first: u64,
        frame: &[u8],
        over: bool,
    ) -> io::Result<Option<(Vec<Io>, After)>> {
        let seg_found = self.find(first);
        let seg_headed =
            seg_found.is_some_and(|(si, bi)| self.segs[si].batches[bi].header.is_some());
        if let Some(&parked) = self.park.entries.get(&first)
            && (!seg_headed || parked.intact)
        {
            return self.plan_park_repair(first, frame, parked, over);
        }
        self.plan_repair(first, frame, over)
    }

    /// Plans `Replace` or `Overwrite` on a parked file in place.
    fn plan_park_repair(
        &mut self,
        first: u64,
        frame: &[u8],
        parked: park::Parked,
        over: bool,
    ) -> io::Result<Option<(Vec<Io>, After)>> {
        let shape = self.disk.shape;
        let (layout, n) = (shape.layout, shape.segment_units);
        let (header, batch_mark) = decode_replica_batch_header_mark(frame).map_err(refuse)?;
        if header.first.0 != first || frame.len() != header.len() {
            return Err(refuse(
                "a repair that does not match the batch it is named for",
            ));
        }
        let units = layout.frame_units(header.len());
        if !frame_fits(1, units, n) {
            return Err(refuse("a repair that does not fit a segment"));
        }
        let next = self
            .park
            .entries
            .range((first + 1)..)
            .next()
            .map(|(&at, _)| at);
        let h_hash = batch_header_hash_for(&header, batch_mark);
        let fits = match parked.header {
            Some(known) => {
                h_hash == batch_header_hash_for(&known, parked.mark)
                    && header.last() == known.last()
            }
            None if over => next.is_none_or(|n| header.last().0.checked_add(1) == Some(n)),
            None => next.is_none_or(|n| header.last().0 < n),
        };
        if !fits {
            return Ok(None);
        }
        let intact = check_replica_batch_mark(frame).is_ok_and(|p| p == (header, batch_mark));
        self.held.push(Held::Writing {
            first,
            hash: h_hash,
        });
        let sector = record_for(frame);
        let bytes = Bytes::copy_from_slice(frame);
        let split_rest = (!over
            && parked.header.is_none()
            && next.is_some_and(|n| header.last().0.saturating_add(1) < n))
        .then(|| header.last().0 + 1);
        let ios = if let Some(rest_first) = split_rest {
            // Write the headerless remainder placeholder before replacing
            // `first` so no crash window leaves a gap at `rest_first`.
            vec![
                Io::ParkPart {
                    first: rest_first,
                    sector: park::NO_HEADER,
                    frame: Bytes::new(),
                    mark: false,
                    bulk_mark: true,
                },
                Io::ParkPart {
                    first,
                    sector,
                    frame: bytes,
                    mark: false,
                    bulk_mark: false,
                },
                Io::ParkSync,
            ]
        } else {
            let mark = self.disk.should_mark_park(false, first);
            vec![
                Io::ParkPart {
                    first,
                    sector,
                    frame: bytes.clone(),
                    mark,
                    bulk_mark: false,
                },
                Io::ParkSyncSingle {
                    first,
                    sector,
                    frame: bytes,
                    retried: false,
                },
            ]
        };
        let wrote = if over {
            ParkWrote::Overwritten
        } else {
            ParkWrote::Replaced
        };
        let after = After::ParkWrite {
            first,
            header,
            mark: batch_mark,
            intact,
            bytes: BATCH_AT + frame.len() as u64,
            wrote,
            split_rest,
        };
        Ok(Some((ios, after)))
    }

    /// Plans a `Replace`: in place when it fits its slot, or by parking the
    /// replacement (plus any remainder placeholder and tail batches), cutting,
    /// and re-appending to segments when a headerless slot is too small or
    /// spans multiple batches without room to split in place.
    fn plan_replace(&mut self, first: u64, frame: Bytes) -> io::Result<(Vec<Io>, After, Then)> {
        if let Some((ios, after)) = self.plan_replace_or_overwrite(first, &frame, false)? {
            return Ok((ios, after, Then::None));
        }
        let refuse_unfit = || refuse("a repair that does not fit the batch it is for");
        let Some((si, bi)) = self.find(first) else {
            return Err(refuse_unfit());
        };
        let batch = self.segs[si].batches[bi];
        if batch.header.is_some()
            || self.park.entries.contains_key(&first)
            || self
                .batch_before(si, bi)
                .is_some_and(|before| before.header.is_none())
        {
            return Err(refuse_unfit());
        }
        let shape = self.disk.shape;
        let (layout, n) = (shape.layout, shape.segment_units);
        let (header, batch_mark) = decode_replica_batch_header_mark(&frame).map_err(refuse)?;
        if header.first.0 != first || frame.len() != header.len() {
            return Err(refuse_unfit());
        }
        let units = layout.frame_units(header.len());
        if !frame_fits(1, units, n) {
            return Err(refuse("a repair that does not fit a segment"));
        }
        let next = self.segs[si]
            .batches
            .get(bi + 1)
            .or_else(|| {
                self.segs[si + 1..]
                    .iter()
                    .find_map(|seg| seg.batches.first())
            })
            .map(|b| b.first);
        let closes = next.is_none() && self.open;
        let end = match next {
            Some(next) => Some(next - 1),
            None if closes => None,
            None => self.last,
        };
        let last = header.last().0;
        let park_next = self
            .park
            .entries
            .range((first + 1)..)
            .next()
            .map(|(&at, _)| at);
        if end.is_some_and(|e| last > e) || park_next.is_some_and(|next| last >= next) {
            return Err(refuse_unfit());
        }
        let mut tail = Vec::new();
        for (sj, seg) in self.segs.iter().enumerate().skip(si) {
            let start = if sj == si { bi + 1 } else { 0 };
            for &b in &seg.batches[start..] {
                tail.push((seg.seq, b));
            }
        }
        let saved_hash = self.hash;
        if closes {
            self.held.push(Held::Above { after: last });
        }
        self.held.push(Held::Writing {
            first,
            hash: batch_header_hash_for(&header, batch_mark),
        });
        let intact = check_replica_batch_mark(&frame).is_ok_and(|p| p == (header, batch_mark));
        let sector = record_for(&frame);
        let since = self.stats.appended;
        let headed_parked = park::Parked {
            header: Some(header),
            mark: batch_mark,
            intact,
            bytes: BATCH_AT + frame.len() as u64,
            since,
        };
        if end.is_none_or(|e| last == e) {
            let mark = self.disk.should_mark_park(false, first);
            let mut ios = vec![Io::ParkPart {
                first,
                sector,
                frame: frame.clone(),
                mark,
                bulk_mark: false,
            }];
            let mut parked = vec![(first, headed_parked)];
            let (tail_ios, tail_parked) = self.park_tail(&tail)?;
            if tail_ios.is_empty() {
                ios.push(Io::ParkSyncSingle {
                    first,
                    sector,
                    frame: frame.clone(),
                    retried: false,
                });
            } else {
                ios.extend(tail_ios);
            }
            parked.extend(tail_parked);
            let then = Then::CutAfterPark {
                after: first.saturating_sub(1),
                parked,
                kept_from_segs: tail.len() as u64 + 1,
                remove_park: Vec::new(),
                append: Some((first, frame, AppendAs::Replace, Some(first))),
                trail: None,
            };
            return Ok((ios, After::Nothing, then));
        }
        let end = end.expect("checked above");
        let rest_first = last + 1;
        let mut ios = vec![
            Io::ParkPart {
                first,
                sector,
                frame: frame.clone(),
                mark: false,
                bulk_mark: true,
            },
            Io::ParkPart {
                first: rest_first,
                sector: park::NO_HEADER,
                frame: Bytes::new(),
                mark: false,
                bulk_mark: false,
            },
        ];
        let mut parked = vec![
            (first, headed_parked),
            (
                rest_first,
                park::Parked {
                    header: None,
                    mark: BatchMark::Plain,
                    intact: false,
                    bytes: SECTOR as u64,
                    since,
                },
            ),
        ];
        let (tail_ios, tail_parked) = self.park_tail(&tail)?;
        if tail_ios.is_empty() {
            ios.push(Io::ParkSync);
        } else {
            ios.extend(tail_ios);
        }
        parked.extend(tail_parked);
        let (drop_park, trail) = if next.is_some() || park_next.is_some() {
            (Some(first), None)
        } else {
            (
                None,
                Some((rest_first, end, saved_hash, vec![first, rest_first])),
            )
        };
        let then = Then::CutAfterPark {
            after: first.saturating_sub(1),
            parked,
            kept_from_segs: tail.len() as u64 + 1,
            remove_park: Vec::new(),
            append: Some((first, frame, AppendAs::Replace, drop_park)),
            trail,
        };
        Ok((ios, After::Nothing, then))
    }

    /// Writes a single non-zero loose unit followed by closed end marks naming
    /// `through` to represent the unrepaired tail of a short-split headerless
    /// run at the end of the log.
    fn plan_trail_headerless(
        &mut self,
        first: u64,
        through: u64,
        hash: Option<u64>,
    ) -> (Vec<Io>, After) {
        let shape = self.disk.shape;
        let layout = shape.layout;
        let n = shape.segment_units;
        let chain = hash.unwrap_or(0);
        let in_place = self
            .segs
            .last()
            .zip(self.tail)
            .filter(|(_, at)| at.saturating_add(3) <= n)
            .map(|(seg, at)| (seg.seq, at));
        if let Some((seq, at)) = in_place {
            let marks = n.saturating_sub(at + 1).min(2);
            let mut bytes = vec![0xffu8; shape.unit()];
            bytes.reserve(marks as usize * shape.unit());
            for pos in at + 1..at + 1 + marks {
                mark(shape, seq, pos, pos + 1, through, chain, false).encode(layout, &mut bytes);
            }
            if marks > 0 {
                self.disk.counters.marks_alone += u64::from(marks);
            }
            let tail = (at + 1 + marks < n).then_some(at + 1 + marks);
            let ios = vec![Io::Write { seq, at, bytes }, Io::TailRaise(through)];
            let after = After::TrailHeaderless {
                seq,
                fresh: false,
                first,
                at,
                through,
                hash,
                tail,
            };
            (ios, after)
        } else {
            let seq = self.next_seq();
            let marks = n.saturating_sub(2).min(2);
            let mut bytes = Vec::with_capacity((2 + marks as usize) * shape.unit());
            ReplicaSegment {
                seq,
                first: Lsn(first),
                size: shape.segment_bytes(),
                cluster_id: shape.cluster_id,
                prev_chain_hash: self.hash.unwrap_or(0),
            }
            .encode(layout, &mut bytes);
            bytes.resize(bytes.len() + shape.unit(), 0xffu8);
            for pos in 2..2 + marks {
                mark(shape, seq, pos, pos + 1, through, chain, false).encode(layout, &mut bytes);
            }
            if marks > 0 {
                self.disk.counters.marks_alone += u64::from(marks);
            }
            let tail = (2 + marks < n).then_some(2 + marks);
            let ios = vec![
                Io::Prepare { seq },
                Io::Write { seq, at: 0, bytes },
                Io::TailRaise(through),
            ];
            let after = After::TrailHeaderless {
                seq,
                fresh: true,
                first,
                at: 1,
                through,
                hash,
                tail,
            };
            (ios, after)
        }
    }

    /// Plans an `Overwrite`: in the park in place, in the segments in place
    /// when the replacement fits its slot, or by cutting (at the end) or
    /// parking later batches and cutting (in the middle) before appending
    /// when only unit space falls short.
    fn plan_overwrite(
        &mut self,
        first: u64,
        frame: Bytes,
    ) -> io::Result<Option<(Vec<Io>, After, Then)>> {
        if let Some((ios, after)) = self.plan_replace_or_overwrite(first, &frame, true)? {
            return Ok(Some((ios, after, Then::None)));
        }
        // Only a headerless segment batch can overflow its unit slot.
        let Some((si, bi)) = self.find(first) else {
            return Ok(None);
        };
        let batch = self.segs[si].batches[bi];
        if batch.header.is_some() || self.park.entries.contains_key(&first) {
            return Ok(None);
        }
        let shape = self.disk.shape;
        let (layout, n) = (shape.layout, shape.segment_units);
        let (header, batch_mark) = decode_replica_batch_header_mark(&frame).map_err(refuse)?;
        let units = layout.frame_units(header.len());
        let next = self.segs[si]
            .batches
            .get(bi + 1)
            .or_else(|| {
                self.segs[si + 1..]
                    .iter()
                    .find_map(|seg| seg.batches.first())
            })
            .map(|b| b.first);
        let closes = next.is_none() && self.open;
        let end = match next {
            Some(next) => Some(next - 1),
            None if closes => None,
            None => self.last,
        };
        let last = header.last().0;
        let park_next = self
            .park
            .entries
            .range((first + 1)..)
            .next()
            .map(|(&at, _)| at);
        // An overflowing overwrite cannot split leftover units in place, so
        // it must span the exact headerless run without dropping tail entries.
        if end.is_some_and(|end| last != end)
            || park_next.is_some_and(|next| {
                if end.is_some() {
                    last >= next
                } else {
                    last.checked_add(1) != Some(next)
                }
            })
        {
            return Ok(None);
        }
        if !frame_fits(1, units, n) {
            return Err(refuse("an overwrite that does not fit a segment"));
        }
        if self
            .batch_before(si, bi)
            .is_some_and(|before| before.header.is_none())
        {
            return Ok(None);
        }
        let mut tail = Vec::new();
        for (sj, seg) in self.segs.iter().enumerate().skip(si) {
            let start = if sj == si { bi + 1 } else { 0 };
            for &b in &seg.batches[start..] {
                tail.push((seg.seq, b));
            }
        }
        if closes {
            self.held.push(Held::Above { after: last });
        }
        self.held.push(Held::Writing {
            first,
            hash: batch_header_hash_for(&header, batch_mark),
        });
        // Park the replacement via a temporary part alongside any later
        // segment batches before cutting so no crash ever leaves a gap at
        // `first`.
        let intact = check_replica_batch_mark(&frame).is_ok_and(|p| p == (header, batch_mark));
        let sector = record_for(&frame);
        let mark = self.disk.should_mark_park(false, first);
        let mut ios = vec![Io::ParkPart {
            first,
            sector,
            frame: frame.clone(),
            mark,
            bulk_mark: false,
        }];
        let mut parked = vec![(
            first,
            park::Parked {
                header: Some(header),
                mark: batch_mark,
                intact,
                bytes: BATCH_AT + frame.len() as u64,
                since: self.stats.appended,
            },
        )];
        let (tail_ios, tail_parked) = self.park_tail(&tail)?;
        if tail_ios.is_empty() {
            ios.push(Io::ParkSyncSingle {
                first,
                sector,
                frame: frame.clone(),
                retried: false,
            });
        } else {
            ios.extend(tail_ios);
        }
        parked.extend(tail_parked);
        let then = Then::CutAfterPark {
            after: first.saturating_sub(1),
            parked,
            kept_from_segs: tail.len() as u64 + 1,
            remove_park: Vec::new(),
            append: Some((first, frame, AppendAs::Overwrite, Some(first))),
            trail: None,
        };
        Ok(Some((ios, After::Nothing, then)))
    }

    /// An append to the segments: the mark that ends the segment if the frame
    /// does not fit the rest of it; the file of the next segment, waited
    /// for if it is not ready; one write of the mark at its head and the
    /// frame, with the segment's header before them in a new segment; then
    /// the mark that covers the frame, alone.
    fn plan_append_seg(
        &mut self,
        first: u64,
        frame: &[u8],
        kind: AppendAs,
    ) -> io::Result<(Vec<Io>, After)> {
        let shape = self.disk.shape;
        let (layout, n) = (shape.layout, shape.segment_units);
        let (header, batch_mark) = decode_replica_batch_header_mark(frame).map_err(refuse)?;
        let units = layout.frame_units(header.len());
        let follows = self
            .last
            .is_none_or(|last| last.checked_add(1) == Some(first));
        let ends = first.checked_add(u64::from(header.count)).is_some();
        if header.first.0 != first || first == 0 || !ends {
            return Err(refuse("an append whose frame is not the batch it names"));
        }
        if self.open || !follows || !frame_fits(1, units, n) {
            return Err(refuse(
                "an append that does not follow the log, or does not fit a segment",
            ));
        }
        // The mark at the head of the write says where the log ended
        // before it: the position before the frame's first, and the chain
        // hash the frame names as its parent.
        let (before, parent) = (first - 1, header.parent);
        let mut ios = Vec::new();
        let mut alone = 1;
        let mut place = self
            .segs
            .last()
            .zip(self.tail)
            .map(|(seg, at)| (seg.seq, seg.first, at));
        if let Some((seq, seg_first, at)) = place {
            // A distance that does not fit the index starts a segment too.
            let far = first.saturating_sub(seg_first) > u64::from(u32::MAX);
            if far || !frame_fits(at, units, n) {
                let mut bytes = Vec::with_capacity(shape.unit());
                mark(shape, seq, at, n, before, parent, false).encode(layout, &mut bytes);
                ios.push(Io::Write { seq, at, bytes });
                alone += 1;
                place = None;
            }
        }
        let fresh = place.is_none();
        let (seq, at) = match place {
            Some((seq, _, at)) => (seq, at),
            None => (self.next_seq(), 1),
        };
        let frame_at = at + 1;
        let after_frame = frame_at + units;
        let mut bytes = Vec::with_capacity((units as usize + 2) * shape.unit());
        if fresh {
            ios.push(Io::Prepare { seq });
            ReplicaSegment {
                seq,
                first: Lsn(first),
                size: shape.segment_bytes(),
                cluster_id: shape.cluster_id,
                prev_chain_hash: parent,
            }
            .encode(layout, &mut bytes);
        }
        mark(shape, seq, at, after_frame, before, parent, false).encode(layout, &mut bytes);
        encode_replica_frame_with_mark(&mut bytes, layout, frame).map_err(refuse)?;
        ios.push(Io::Write {
            seq,
            at: if fresh { 0 } else { at },
            bytes,
        });
        let mut covers = mark(
            shape,
            seq,
            after_frame,
            after_frame + 1,
            header.last().0,
            batch_header_hash_for(&header, batch_mark),
            false,
        );
        covers.copies.push(HeaderCopy {
            unit: frame_at,
            header,
            mark: batch_mark,
        });
        let mut bytes = Vec::with_capacity(shape.unit());
        covers.encode(layout, &mut bytes);
        ios.push(Io::Write {
            seq,
            at: after_frame,
            bytes,
        });
        ios.push(Io::TailRaise(header.last().0));
        let writes = ios
            .iter()
            .filter(|io| matches!(io, Io::Write { .. }))
            .count() as u64;
        let batch = Batch {
            first,
            at: frame_at,
            units,
            header: Some(header),
            mark: batch_mark,
        };
        let after = After::Append {
            seq,
            fresh,
            batch,
            tail: after_frame + 1,
            alone,
            writes,
            kind,
        };
        Ok((ios, after))
    }

    /// The chain hash already known from the base or a trusted non-recovering
    /// superblock's commit point at `lsn`, if `lsn` names one of those ends.
    fn known_hash_at(&self, lsn: u64) -> Option<u64> {
        if lsn == self.base {
            return self.base_hash;
        }
        let sb = self.superblock.state();
        (self.trusted_sb && !sb.recovering && sb.commit_lsn.0 == lsn)
            .then_some(sb.commit_chain_hash)
    }

    /// Whether units `from..to` of segment `seq` hold at least one non-zero
    /// byte. Returns `false` if the segment file cannot be read.
    fn seg_has_nonzero(&self, seq: u64, from: u32, to: u32) -> bool {
        if from >= to {
            return false;
        }
        let Ok(file) = self.disk.dir.open(&segment_file(seq)) else {
            return false;
        };
        let shape = self.disk.shape;
        let mut buf = vec![0u8; shape.unit()];
        for unit in from..to {
            match read_full(&*file, shape.at(unit), &mut buf) {
                Ok(true) if buf.iter().any(|&b| b != 0) => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        false
    }

    /// When trimming the log's first batch (headerless, possibly anchored only
    /// by loose non-zero units ahead of the first whole item) shrinks its run
    /// or cuts away its cross-segment tail, durably writes a non-zero loose
    /// unit at `batch.at` if `batch.at..cut_at` is all zeros so restart recovery
    /// still retains the run.
    fn ensure_floored_stray(
        &self,
        kept_si: usize,
        kept_bi: usize,
        cut_at: u32,
        after: u64,
        ios: &mut Vec<Io>,
    ) {
        if after <= self.base || self.batch_before(kept_si, kept_bi).is_some() {
            return;
        }
        let batch = self.segs[kept_si].batches[kept_bi];
        let shrinks = batch.units == 0 || cut_at < batch.at.saturating_add(batch.units);
        if !shrinks {
            return;
        }
        let seq = self.segs[kept_si].seq;
        let end = cut_at.min(self.disk.shape.segment_units);
        if !self.seg_has_nonzero(seq, batch.at, end) {
            ios.push(Io::Write {
                seq,
                at: batch.at,
                bytes: vec![0xffu8; self.disk.shape.unit()],
            });
        }
    }

    /// Chooses the unit where a trimmed headerless batch's closing end marks
    /// begin, staying at `batch.at + batch.units` whenever two mark units fit
    /// and leaving at least one loose unit at `batch.at` otherwise.
    fn headerless_cut_at(batch: Batch, limit: u32, n: u32) -> u32 {
        let raw_end = if batch.units > 0 {
            batch.at.saturating_add(batch.units)
        } else {
            n
        }
        .min(limit);
        if raw_end.saturating_add(2) <= n {
            raw_end
        } else {
            n.saturating_sub(2)
                .max(batch.at.saturating_add(1))
                .min(limit)
                .min(n)
        }
    }

    /// Shortens segment `seq` to `at`, appends up to two end marks naming
    /// `through`, and fills the remainder of the segment with zeros.
    fn write_end_marks(
        &mut self,
        seq: u64,
        at: u32,
        through: u64,
        hash: Option<u64>,
        open: bool,
        ios: &mut Vec<Io>,
    ) -> Option<u32> {
        let shape = self.disk.shape;
        let n = shape.segment_units;
        ios.push(Io::SetLen {
            seq,
            units: at,
            spare: false,
        });
        let marks = n.saturating_sub(at).min(2);
        // The mark of an end that is open names the first position of
        // the batch that has no end, and no chain hash.
        let chain = if open { 0 } else { hash.unwrap_or(0) };
        let mut bytes = Vec::with_capacity(marks as usize * shape.unit());
        for pos in at..at + marks {
            mark(shape, seq, pos, pos + 1, through, chain, open).encode(shape.layout, &mut bytes);
        }
        if marks > 0 {
            self.disk.counters.marks_alone += u64::from(marks);
            ios.push(Io::Write { seq, at, bytes });
        }
        ios.push(Io::Fill {
            seq,
            from: at + marks,
        });
        (at + marks < n).then_some(at + marks)
    }

    /// Rewrites an adjacent segment as headerless with closed end marks at
    /// units `1..` when a trailing single-unit headerless run ends right at
    /// the last unit of the preceding segment.
    fn write_headerless_overflow_marks(
        &mut self,
        seq: u64,
        through: u64,
        hash: Option<u64>,
        ios: &mut Vec<Io>,
    ) {
        let shape = self.disk.shape;
        let n = shape.segment_units;
        let marks = n.saturating_sub(1).min(2);
        let chain = hash.unwrap_or(0);
        ios.push(Io::SetLen {
            seq,
            units: 0,
            spare: false,
        });
        let mut bytes = vec![0u8; shape.unit()];
        bytes.reserve(marks as usize * shape.unit());
        for pos in 1..1 + marks {
            mark(shape, seq, pos, pos + 1, through, chain, false).encode(shape.layout, &mut bytes);
        }
        if marks > 0 {
            self.disk.counters.marks_alone += u64::from(marks);
        }
        ios.push(Io::Write { seq, at: 0, bytes });
        ios.push(Io::Fill {
            seq,
            from: 1 + marks,
        });
    }

    /// A cut: the batches that start after `after` go. The file
    /// prepared ahead goes first unless it is still the next, then the
    /// segments that keep nothing, highest first, each emptied before it
    /// is removed; the segment that keeps a batch is shortened to where
    /// the first frame cut away starts (or right past a trimmed headerless
    /// run so no intact higher-position mark remains), a mark is written in
    /// two units, and the segment is made long again and filled with zeros.
    /// What the store knows changes at once, so that no reader is given a
    /// batch that is going.
    fn plan_cut(&mut self, after: u64) -> Vec<Io> {
        let found = self.segs.iter().enumerate().find_map(|(si, seg)| {
            let bi = seg.batches.partition_point(|b| b.first <= after);
            (bi < seg.batches.len()).then_some((si, bi))
        });
        let n = self.disk.shape.segment_units;
        let Some((si, bi)) = found else {
            if !self.open
                && self.last.is_some_and(|last| last > after)
                && let Some((si, bi, batch)) =
                    self.segs.iter().enumerate().rev().find_map(|(si, seg)| {
                        seg.batches
                            .last()
                            .copied()
                            .map(|b| (si, seg.batches.len() - 1, b))
                    })
                && batch.header.is_none()
                && batch.first <= after
            {
                let hash = self.known_hash_at(after);
                let cut_at = Self::headerless_cut_at(batch, n, n);
                let overflow_next = cut_at >= n && si + 1 < self.segs.len();
                let keep = if overflow_next { si + 2 } else { si + 1 };
                let mut ios = Vec::new();
                if self.park.entries.range((after + 1)..).next().is_none()
                    && after < self.disk.tail_lsn
                {
                    ios.push(Io::TailLower(after));
                }
                self.ensure_floored_stray(si, bi, cut_at, after, &mut ios);
                for seq in self.beyond.drain(..).rev() {
                    ios.push(Io::SetLen {
                        seq,
                        units: 0,
                        spare: false,
                    });
                    ios.push(Io::Unlink { seq, spare: false });
                }
                if keep != self.segs.len()
                    && let Some(seq) = self.disk.spare.seq()
                {
                    ios.push(Io::Quiet);
                    ios.push(Io::SetLen {
                        seq,
                        units: 0,
                        spare: true,
                    });
                    ios.push(Io::Unlink { seq, spare: true });
                }
                for seg in self.segs[keep..].iter().rev() {
                    ios.push(Io::SetLen {
                        seq: seg.seq,
                        units: 0,
                        spare: false,
                    });
                    ios.push(Io::Unlink {
                        seq: seg.seq,
                        spare: false,
                    });
                }
                self.segs.truncate(keep);
                let mut tail = None;
                if cut_at < n {
                    let seq = self.segs[si].seq;
                    tail = self.write_end_marks(seq, cut_at, after, hash, false, &mut ios);
                    let seg = &mut self.segs[si];
                    let new_units = cut_at.saturating_sub(batch.at);
                    if batch.units == 0 || new_units < batch.units {
                        seg.batches[bi].units = new_units;
                    }
                    seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n as usize);
                } else if overflow_next {
                    let seq = self.segs[si + 1].seq;
                    self.write_headerless_overflow_marks(seq, after, hash, &mut ios);
                    let seg = &mut self.segs[si + 1];
                    seg.first = after.saturating_add(1);
                    seg.batches.clear();
                    seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n as usize);
                }
                (self.last, self.hash, self.open, self.tail) = (Some(after), hash, false, tail);
                self.publish();
                let (more, _, _) = self.release(self.base, false);
                ios.extend(more);
                return ios;
            }
            if self.park.entries.range((after + 1)..).next().is_none() && after < self.disk.tail_lsn
            {
                return vec![Io::TailLower(after)];
            }
            return Vec::new();
        };
        let cut = self.segs[si].batches[bi];
        let stays = bi > 0;
        // The last batch kept, and the segments kept.
        let kept = match bi.checked_sub(1) {
            Some(before) => Some(self.segs[si].batches[before]),
            None => self.segs[..si]
                .iter()
                .rev()
                .find_map(|seg| seg.batches.last().copied()),
        };
        let base_keep = if stays {
            si + 1
        } else {
            self.segs[..si]
                .iter()
                .rposition(|seg| !seg.batches.is_empty())
                .map_or(0, |i| i + 1)
        };
        // Where a batch without a header ends is known only from what
        // follows it, unless `after` cuts strictly inside the unsplit run.
        let (last, hash, open) = match (kept, cut.header) {
            (None, _) => (None, None, false),
            (
                Some(Batch {
                    header: Some(h),
                    mark,
                    ..
                }),
                _,
            ) => (
                Some(h.last().0),
                Some(batch_header_hash_for(&h, mark)),
                false,
            ),
            (Some(_), Some(next)) if cut.first.saturating_sub(1) == after => {
                (Some(after), Some(next.parent), false)
            }
            (Some(_), Some(_)) => (Some(after), self.known_hash_at(after), false),
            (Some(_), None) if cut.first.saturating_sub(1) > after => {
                (Some(after), self.known_hash_at(after), false)
            }
            (Some(kept), None) => (Some(kept.first), None, true),
        };
        let trim_kept =
            kept.is_some_and(|k| k.header.is_none()) && cut.first.saturating_sub(1) > after;
        let (kept_cut, overflow_next, keep) = if trim_kept && let Some(kept_batch) = kept {
            let kept_si = if stays { si } else { base_keep - 1 };
            let limit = if stays { cut.at } else { n };
            let cut_at = Self::headerless_cut_at(kept_batch, limit, n);
            let overflow = !stays && cut_at >= n && kept_si + 1 < self.segs.len();
            let keep = if overflow { kept_si + 2 } else { base_keep };
            (Some((kept_si, cut_at)), overflow, keep)
        } else {
            (None, false, base_keep)
        };
        let mut ios = Vec::new();
        if self.park.entries.range((after + 1)..).next().is_none() && after < self.disk.tail_lsn {
            ios.push(Io::TailLower(after));
        }
        if let Some((kept_si, cut_at)) = kept_cut {
            let kept_bi = if stays {
                bi - 1
            } else {
                self.segs[kept_si].batches.len() - 1
            };
            self.ensure_floored_stray(kept_si, kept_bi, cut_at, after, &mut ios);
        }
        // The files after an open end go first, highest first: they follow
        // every segment.
        for seq in self.beyond.drain(..).rev() {
            ios.push(Io::SetLen {
                seq,
                units: 0,
                spare: false,
            });
            ios.push(Io::Unlink { seq, spare: false });
        }
        let keeps_spare = (stays || overflow_next) && keep == self.segs.len();
        if !keeps_spare && let Some(seq) = self.disk.spare.seq() {
            ios.push(Io::Quiet);
            ios.push(Io::SetLen {
                seq,
                units: 0,
                spare: true,
            });
            ios.push(Io::Unlink { seq, spare: true });
        }
        for seg in self.segs[keep..].iter().rev() {
            ios.push(Io::SetLen {
                seq: seg.seq,
                units: 0,
                spare: false,
            });
            ios.push(Io::Unlink {
                seq: seg.seq,
                spare: false,
            });
        }
        let mut removed: usize = self.segs[keep..].iter().map(|seg| seg.batches.len()).sum();
        self.segs.truncate(keep);
        let mut tail = None;
        if stays {
            let cut_at = kept_cut.map_or(cut.at, |(_, at)| at);
            let seq = self.segs[si].seq;
            tail = self.write_end_marks(seq, cut_at, last.unwrap_or(0), hash, open, &mut ios);
            let seg = &mut self.segs[si];
            removed += seg.batches.len() - bi;
            seg.batches.truncate(bi);
            if trim_kept {
                let kept_b = &mut seg.batches[bi - 1];
                let new_units = cut_at.saturating_sub(kept_b.at);
                if kept_b.units == 0 || new_units < kept_b.units {
                    kept_b.units = new_units;
                }
            }
            seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n as usize);
        } else if let Some((kept_si, cut_at)) = kept_cut {
            if cut_at < n {
                let seq = self.segs[kept_si].seq;
                tail = self.write_end_marks(seq, cut_at, last.unwrap_or(0), hash, open, &mut ios);
                let seg = &mut self.segs[kept_si];
                if let Some(kept_b) = seg.batches.last_mut() {
                    let new_units = cut_at.saturating_sub(kept_b.at);
                    if kept_b.units == 0 || new_units < kept_b.units {
                        kept_b.units = new_units;
                    }
                }
                seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n as usize);
            } else if overflow_next {
                let seq = self.segs[kept_si + 1].seq;
                self.write_headerless_overflow_marks(seq, last.unwrap_or(0), hash, &mut ios);
                let seg = &mut self.segs[kept_si + 1];
                seg.first = after.saturating_add(1);
                removed += seg.batches.len();
                seg.batches.clear();
                seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n as usize);
            }
        }
        (self.last, self.hash, self.open, self.tail) = (last, hash, open, tail);
        self.stats.removed += removed as u64;
        self.publish();
        // What is left may hold nothing above the last position released:
        // it goes as a release would have taken it.
        let (more, _, _) = self.release(self.base, false);
        ios.extend(more);
        ios
    }

    /// A release: the batches that start at `upto` or before it
    /// are hidden, and the segments that hold nothing later are emptied,
    /// lowest first, each with a sync of its own, and then all removed,
    /// with one sync of the directory, so that whatever a crash leaves is
    /// a whole log that starts later, and empty files before it that a
    /// start passes over. When no
    /// batch above the position released is left, every segment goes and
    /// the next append starts the log anew, at any position. The file
    /// prepared ahead stays.
    ///
    /// Returns the removals, how many batches it hid, and how many batches
    /// the segments it removes hold. A start and a cut call it too, with
    /// the position already released.
    fn retire_logical(&mut self, upto: u64) -> RetiredSegs {
        let old = self.base;
        let base = old.max(upto);
        if base > old {
            if self.trusted_sb && self.superblock.state().base.0 == base {
                self.base_hash = Some(self.superblock.state().base_chain_hash);
            } else {
                self.base_hash = self.segs.iter().flat_map(|seg| &seg.batches).find_map(|b| {
                    b.header
                        .filter(|h| h.last().0 == base)
                        .map(|h| batch_header_hash_for(&h, b.mark))
                });
            }
        }
        self.base = base;
        // Readers are turned away before anything goes or is recycled.
        self.shared
            .start
            .store(base.saturating_add(1), Ordering::SeqCst);
        let relabelled = self.relabel(base);
        let (mut hidden, mut above, mut any) = (0, false, false);
        for batch in self.segs.iter().flat_map(|seg| &seg.batches) {
            any = true;
            if batch.first > base {
                above = true;
            } else if batch.first > old {
                hidden += 1;
            }
        }
        // A log that ends before the position released, with or without a
        // batch in it, cannot take the batch after that position.
        let all = !above && (any || self.last.is_none_or(|last| last < base));
        let mut gone = if all {
            self.segs.len()
        } else {
            let held = |seg: &Seg| seg.batches.last().is_some_and(|b| b.first > base);
            self.segs.iter().position(held).unwrap_or(self.segs.len())
        };
        // A segment without a batch right before what is kept stays: the
        // log's last may be one, waiting for its first.
        while !all && gone > 0 && self.segs[gone - 1].batches.is_empty() {
            gone -= 1;
        }
        let removed: Vec<Seg> = self.segs.drain(..gone).collect();
        // Each is emptied before any goes, as a cut empties what it
        // removes: a removal that a failed sync of the directory leaves in
        // doubt can come back at a crash after later syncs succeeded, and
        // what comes back then holds nothing a start could take, before
        // the first segment kept. So one sync of the directory after all
        // the removals is enough. Where every segment goes, the files after
        // an open end are emptied first, highest first.
        let beyond: Vec<u64> = if all {
            self.beyond.drain(..).rev().collect()
        } else {
            Vec::new()
        };
        let leftovers = removed.iter().map(|seg| seg.batches.len() as u64).sum();
        if all {
            (self.last, self.hash, self.open, self.tail) = (None, None, false, None);
        }
        if gone > 0 || relabelled {
            self.publish();
        } else if all {
            self.publish_end();
        }
        RetiredSegs {
            beyond,
            removed,
            hidden,
            leftovers,
        }
    }

    fn release_seg_ios(
        &self,
        seg_seqs: &[u64],
        allow_pool: bool,
        planned_pool: &mut usize,
    ) -> Vec<Io> {
        let mut ios = Vec::new();
        if allow_pool && self.disk.reuse_segments > 0 {
            let mut unlink_seqs = Vec::new();
            for &seq in seg_seqs {
                if *planned_pool < self.disk.reuse_segments && !self.disk.pool.contains(&seq) {
                    // Rename lowest-first with a directory sync before zeroing
                    // in place so written-through extents remain allocated and
                    // every crash state leaves a contiguous `.rseg` suffix.
                    ios.push(Io::PoolRename { seq });
                    ios.push(Io::PoolZero { seq });
                    *planned_pool += 1;
                } else {
                    ios.push(Io::SetLen {
                        seq,
                        units: 0,
                        spare: false,
                    });
                    unlink_seqs.push(seq);
                }
            }
            if !unlink_seqs.is_empty() {
                ios.push(Io::Remove { seqs: unlink_seqs });
            }
        } else {
            ios.extend(seg_seqs.iter().map(|&seq| Io::SetLen {
                seq,
                units: 0,
                spare: false,
            }));
            if !seg_seqs.is_empty() {
                ios.push(Io::Remove {
                    seqs: seg_seqs.to_vec(),
                });
            }
        }
        ios
    }

    fn release(&mut self, upto: u64, allow_pool: bool) -> (Vec<Io>, u64, u64) {
        let retired = self.retire_logical(upto);
        let can_pool = allow_pool && retired.beyond.is_empty();
        let mut planned_pool = self.disk.pool.len();
        let seqs: Vec<u64> = retired
            .beyond
            .into_iter()
            .chain(retired.removed.iter().map(|seg| seg.seq))
            .collect();
        let ios = self.release_seg_ios(&seqs, can_pool, &mut planned_pool);
        (ios, retired.hidden, retired.leftovers)
    }

    /// A batch without a header that starts at or before `upto` and holds
    /// positions after it is kept from the position after it.
    /// Returns whether one was.
    fn relabel(&mut self, upto: u64) -> bool {
        let n = self.disk.shape.segment_units as usize;
        let count = self.segs.len();
        let places: Vec<(usize, usize)> = self
            .segs
            .iter()
            .enumerate()
            .flat_map(|(si, seg)| (0..seg.batches.len()).map(move |bi| (si, bi)))
            .collect();
        for (k, &(si, bi)) in places.iter().enumerate() {
            let batch = self.segs[si].batches[bi];
            if batch.header.is_some()
                || batch.first > upto
                || self
                    .park
                    .entries
                    .get(&batch.first)
                    .is_some_and(|p| p.header.is_some())
            {
                continue;
            }
            let last = k + 1 == places.len();
            let end = match places.get(k + 1) {
                Some(&(sj, bj)) => self.segs[sj].batches[bj].first - 1,
                None if self.open => u64::MAX,
                None => self.last.unwrap_or(0),
            };
            if end <= upto {
                continue;
            }
            let seg = &mut self.segs[si];
            seg.batches[bi].first = upto + 1;
            let room = if si + 1 == count {
                n
            } else {
                seg.batches.len()
            };
            seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, room);
            if last && self.open {
                self.last = Some(upto + 1);
            }
            return true;
        }
        false
    }

    /// A repair: the frame written in the units the batch was found in.
    /// For a batch whose header is known the frame must be that batch. For
    /// one whose header is lost it must fit the units and the positions the
    /// batch was found to take; if it ends before those positions do, what
    /// is left of the units is a batch without a header that starts after
    /// it.
    ///
    /// The marks of the batch are written again where they are not whole,
    /// as an append writes them, and no whole record is written over: the
    /// mark at the head of its write in the unit before the frame, in one
    /// write with it, then the mark that covers it in the unit after it.
    /// A repair of the open end of the log closes it: nothing after it is
    /// kept, the files after its file go, and its file is cleared after
    /// it as a start clears it. Whoever follows what the store holds is
    /// told that the batches after it are removed, as a cut tells it.
    /// Where the marks after the end name a later position than the
    /// batch's last, they are written again first, so that a crash before
    /// the frame leaves the log as the store knows it.
    ///
    /// `None` where the frame does not fit and what the store holds shows
    /// that the batch found there is another one: its header is known and
    /// is not this one, or its units and positions are known and this
    /// batch would need more units, reach past its positions, or fill its
    /// units and leave positions over. It is an error where nothing shows
    /// that: no batch starts at `first`, the frame is not a batch that
    /// starts there, or the store does not know where the batch lies.
    fn plan_repair(
        &mut self,
        first: u64,
        frame: &[u8],
        over: bool,
    ) -> io::Result<Option<(Vec<Io>, After)>> {
        let shape = self.disk.shape;
        let (layout, n) = (shape.layout, shape.segment_units);
        let mut encoded = Vec::new();
        let (header, batch_mark) =
            encode_replica_frame_with_mark(&mut encoded, layout, frame).map_err(refuse)?;
        let h_hash = batch_header_hash_for(&header, batch_mark);
        let units = layout.frame_units(header.len());
        let Some((si, bi)) = self.find(first) else {
            return Err(refuse("a repair of a batch the store does not hold"));
        };
        let batch = self.segs[si].batches[bi];
        // The first position of what follows the batch, if anything does.
        let next = self.segs[si]
            .batches
            .get(bi + 1)
            .or_else(|| {
                self.segs[si + 1..]
                    .iter()
                    .find_map(|seg| seg.batches.first())
            })
            .map(|b| b.first);
        let ends = next.is_none();
        let closes = ends && self.open;
        let last = header.last().0;
        let park_next = if ends {
            self.park
                .entries
                .range((first + 1)..)
                .next()
                .map(|(&at, _)| at)
        } else {
            None
        };
        let mut rest = None;
        let fits = match batch.header {
            Some(known) => {
                units == batch.units
                    && h_hash == batch_header_hash_for(&known, batch.mark)
                    && last == known.last().0
            }
            None => {
                let end = match next {
                    Some(next) => Some(next - 1),
                    None if closes => None,
                    None => self.last,
                };
                let short = end.is_some_and(|end| last < end);
                if short && units < batch.units {
                    rest = Some(Batch {
                        first: last + 1,
                        at: batch.at + units,
                        units: batch.units - units,
                        header: None,
                        mark: BatchMark::Plain,
                    });
                }
                let tail_room = rest.is_some()
                    || self.segs[si].batches.get(bi + 1).is_some()
                    || batch.at.saturating_add(units).saturating_add(2) <= n;
                batch.units != 0
                    && units <= batch.units
                    && tail_room
                    && end.is_none_or(|end| last <= end)
                    && park_next.is_none_or(|next| last < next)
                    && (!short || rest.is_some())
            }
        };
        if header.first.0 != first {
            return Err(refuse(
                "a repair that does not start at the batch it is for",
            ));
        }
        if !fits {
            return Ok(None);
        }
        let seq = self.segs[si].seq;
        let mut ios = Vec::new();
        // The marks after an open end name the first position of the last
        // batch, and a run whose frames lost their headers, with the marks
        // between them, starts before it. A batch that closes the log and
        // ends before that position would leave them naming positions
        // after it: a start would find the rest of the run a batch of its
        // own, or positions that no unit holds, and an append after them
        // one of a position the log holds. They are written first as the
        // marks of an end open at the batch's first position, the copies
        // they hold kept, so that a crash before the frame leaves the log
        // as the store knows it now; the frame then closes it.
        if closes && self.last.is_some_and(|end| end > last) {
            if si + 1 != self.segs.len() {
                return Err(refuse(
                    "an open end of the log in a segment before the last",
                ));
            }
            let from = batch.at + batch.units;
            let to = self.tail.unwrap_or(shape.segment_units);
            let room = to.saturating_sub(from) as usize * layout.copies();
            let mut copies: Vec<HeaderCopy> = self.segs[si].batches[..bi]
                .iter()
                .rev()
                .filter_map(|b| {
                    b.header.map(|header| HeaderCopy {
                        unit: b.at,
                        header,
                        mark: b.mark,
                    })
                })
                .take(room)
                .collect();
            // A mark holds its copies in the order of their frames.
            copies.reverse();
            let mut chunks = copies.chunks(layout.copies().max(1));
            let mut marks = Vec::with_capacity(to.saturating_sub(from) as usize * shape.unit());
            for at in from..to {
                let mut m = mark(shape, seq, at, at + 1, first, 0, true);
                if let Some(chunk) = chunks.next() {
                    m.copies = chunk.to_vec();
                }
                m.encode(layout, &mut marks);
            }
            if !marks.is_empty() {
                self.disk.counters.marks_alone += u64::from(to - from);
                ios.push(Io::Write {
                    seq,
                    at: from,
                    bytes: marks,
                });
            }
        }
        let at = batch.at;
        let cover = at + units;
        // The first write: the frame, with the mark at the head of its
        // write in the unit before it where that unit is no other batch's
        // and holds no whole record. The unit before the first of a
        // segment's is its header's.
        let head = at >= 2 && self.free(si, bi, at - 1) && !self.whole(seq, at - 1)?;
        let mut bytes = Vec::with_capacity(encoded.len() + shape.unit());
        if head {
            mark(shape, seq, at - 1, cover, first - 1, header.parent, false)
                .encode(layout, &mut bytes);
        }
        bytes.extend_from_slice(&encoded);
        ios.push(Io::Write {
            seq,
            at: if head { at - 1 } else { at },
            bytes,
        });
        let copy = HeaderCopy {
            unit: at,
            header,
            mark: batch_mark,
        };
        let covers = |at: u32| {
            let mut covers = mark(shape, seq, at, at + 1, last, h_hash, false);
            covers.copies.push(copy);
            let mut bytes = Vec::with_capacity(shape.unit());
            covers.encode(layout, &mut bytes);
            Io::Write { seq, at, bytes }
        };
        let mut cleared = None;
        if closes {
            // What follows the batch goes, whole frames that chain on among
            // it: the start reported none of it, so the replica appends next
            // at the batch's last position plus one. A whole frame after an
            // open end kept the superblock back, so the replica counts on
            // none of these batches. Removing a batch the store made
            // durable is said, as a cut says it. The files after the end's
            // go, highest first, each emptied first.
            self.held.push(Held::Above { after: last });
            for &file in self.beyond.iter().rev() {
                ios.push(Io::SetLen {
                    seq: file,
                    units: 0,
                    spare: false,
                });
                ios.push(Io::Unlink {
                    seq: file,
                    spare: false,
                });
            }
            // The file of the end is cleared after the batch: shortened
            // there, the marks of the end written, and filled with zeros.
            // The first mark holds the copy of its header; the second, the
            // copies of the headers of the file's batches before it too, as
            // the marks written again before the frame held them, the
            // latest where they do not all fit.
            let end = cover;
            let count = n.saturating_sub(end).min(2);
            let mut copies: Vec<HeaderCopy> = self.segs[si].batches[..bi]
                .iter()
                .rev()
                .filter_map(|b| {
                    b.header.map(|header| HeaderCopy {
                        unit: b.at,
                        header,
                        mark: b.mark,
                    })
                })
                .take(layout.copies().saturating_sub(1))
                .collect();
            // A mark holds its copies in the order of their frames.
            copies.reverse();
            copies.push(copy);
            let mut bytes = Vec::with_capacity(count as usize * shape.unit());
            for i in 0..count {
                let mut end_mark = mark(shape, seq, end + i, end + i + 1, last, h_hash, false);
                end_mark.copies = if i == 0 { vec![copy] } else { copies.clone() };
                end_mark.encode(layout, &mut bytes);
            }
            ios.push(Io::SetLen {
                seq,
                units: end,
                spare: false,
            });
            if count > 0 {
                self.disk.counters.marks_alone += u64::from(count);
                ios.push(Io::Write {
                    seq,
                    at: end,
                    bytes,
                });
            }
            let tail = end + count;
            ios.push(Io::Fill { seq, from: tail });
            cleared = Some(Cleared {
                tail: (tail < n).then_some(tail),
            });
        } else {
            // The second write, once the first is durable: the mark that
            // covers the frame, in the unit after it where that unit is no
            // other batch's and holds no whole record. What is left of the
            // batch then starts after it, if a unit is left for it.
            let room = rest.is_none_or(|r: Batch| r.units >= 2);
            if cover < n && room && self.free(si, bi, cover) && !self.whole(seq, cover)? {
                ios.push(covers(cover));
                if let Some(r) = rest.as_mut() {
                    r.at += 1;
                    r.units -= 1;
                }
            }
        }
        self.held.push(Held::Writing {
            first,
            hash: h_hash,
        });
        let after = After::Repair {
            si,
            bi,
            header,
            mark: batch_mark,
            units,
            rest,
            closes,
            ends,
            over,
            cleared,
        };
        Ok(Some((ios, after)))
    }

    /// Whether unit `unit` of segment `si` lies outside the units of every
    /// batch of it but its batch `bi`. A batch without a header whose units
    /// are not known reaches the next batch.
    fn free(&self, si: usize, bi: usize, unit: u32) -> bool {
        let batches = &self.segs[si].batches;
        batches.iter().enumerate().all(|(i, b)| {
            let end = match b.units {
                0 => batches.get(i + 1).map_or(u32::MAX, |next| next.at),
                units => b.at + units,
            };
            i == bi || unit < b.at || unit >= end
        })
    }

    /// Whether unit `unit` of segment `seq` holds a whole record: a mark,
    /// or the start of a frame whose header is whole.
    fn whole(&mut self, seq: u64, unit: u32) -> io::Result<bool> {
        let shape = self.disk.shape;
        let layout = shape.layout;
        let mut bytes = vec![0u8; shape.unit()];
        let file = match self.disk.file(seq) {
            Ok(file) => file,
            Err(_) => return Ok(false),
        };
        if !matches!(read_full(&**file, shape.at(unit), &mut bytes), Ok(true)) {
            return Ok(false);
        }
        Ok(Mark::decode(&bytes, layout, seq, shape.at(unit)).is_some()
            || check_replica_frame_with_mark(&bytes, layout).is_some())
    }

    /// Takes note of the end the repair that closed the open end left: the
    /// files after its file are gone, and the next write goes after the
    /// marks of the end.
    fn closed(&mut self, cleared: Cleared) {
        self.beyond.clear();
        self.tail = cleared.tail;
        self.publish();
    }

    /// Takes note of what a list of steps did, now that all are durable.
    fn finish(&mut self, after: After) {
        let n = self.disk.shape.segment_units as usize;
        match after {
            After::Nothing => {}
            After::Append {
                seq,
                fresh,
                batch,
                tail,
                alone,
                writes,
                kind,
            } => {
                let mut list = fresh;
                if fresh {
                    // The file prepared ahead is the segment now.
                    self.disk.spare = Spare::None;
                    self.disk.preparing = None;
                    self.fresh_from = self.fresh_from.max(seq.saturating_add(1));
                    self.segs.push(Seg {
                        seq,
                        first: batch.first,
                        batches: Vec::new(),
                        index: SegIndex::of(seq, batch.first, &[], n),
                    });
                }
                if let Some(seg) = self.segs.last_mut() {
                    seg.batches.push(batch);
                    if !seg.index.push(&batch) {
                        seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n);
                        list = true;
                    }
                }
                if list {
                    self.publish();
                }
                if let Some(header) = batch.header {
                    let h_hash = batch_header_hash_for(&header, batch.mark);
                    self.last = Some(header.last().0);
                    self.hash = Some(h_hash);
                    if kind != AppendAs::Unpark {
                        self.held.push(Held::Durable {
                            first: batch.first,
                            hash: h_hash,
                        });
                    }
                }
                self.open = false;
                self.tail = Some(tail);
                self.publish_end();
                match kind {
                    AppendAs::Append => {
                        self.stats.appended += 1;
                        if !self.park.entries.is_empty() {
                            self.refresh_park_age();
                        }
                    }
                    AppendAs::Overwrite => self.stats.overwritten += 1,
                    AppendAs::Replace => self.stats.replaced += 1,
                    AppendAs::Unpark => {}
                }
                let counters = &mut self.disk.counters;
                counters.frame_writes += 1;
                counters.frames += 1;
                counters.marks_at_head += 1;
                counters.marks_alone += alone;
                counters.append_syncs += writes;
                if fresh {
                    // The next segment is made ahead of need, and not
                    // waited for.
                    let next = seq.saturating_add(1);
                    self.fresh_from = self.fresh_from.max(next.saturating_add(1));
                    self.disk.prepare(next);
                }
            }
            After::ParkWrite {
                first,
                header,
                mark,
                intact,
                bytes,
                wrote,
                split_rest,
            } => {
                let since = match wrote {
                    ParkWrote::Appended => {
                        self.stats.appended += 1;
                        self.stats.appended
                    }
                    ParkWrote::Replaced => {
                        self.stats.replaced += 1;
                        self.park
                            .entries
                            .get(&first)
                            .map_or(self.stats.appended, |p| p.since)
                    }
                    ParkWrote::Overwritten => {
                        self.stats.overwritten += 1;
                        self.park
                            .entries
                            .get(&first)
                            .map_or(self.stats.appended, |p| p.since)
                    }
                };
                self.park.entries.insert(
                    first,
                    park::Parked {
                        header: Some(header),
                        mark,
                        intact,
                        bytes,
                        since,
                    },
                );
                if let Some(rest_first) = split_rest {
                    self.park.entries.insert(
                        rest_first,
                        park::Parked {
                            header: None,
                            mark: BatchMark::Plain,
                            intact: false,
                            bytes: SECTOR as u64,
                            since,
                        },
                    );
                }
                self.publish_park();
                self.held.push(Held::Durable {
                    first,
                    hash: batch_header_hash_for(&header, mark),
                });
            }
            After::TrailHeaderless {
                seq,
                fresh,
                first,
                at,
                through,
                hash,
                tail,
            } => {
                if fresh {
                    self.disk.spare = Spare::None;
                    self.disk.preparing = None;
                    self.fresh_from = self.fresh_from.max(seq.saturating_add(1));
                    self.segs.push(Seg {
                        seq,
                        first,
                        batches: Vec::new(),
                        index: SegIndex::of(seq, first, &[], n),
                    });
                }
                if let Some(seg) = self.segs.last_mut() {
                    seg.batches.push(Batch {
                        first,
                        at,
                        units: 1,
                        header: None,
                        mark: BatchMark::Plain,
                    });
                    seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, n);
                }
                (self.last, self.hash, self.open, self.tail) = (Some(through), hash, false, tail);
                self.publish();
                self.publish_end();
                if fresh {
                    let next = seq.saturating_add(1);
                    self.fresh_from = self.fresh_from.max(next.saturating_add(1));
                    self.disk.prepare(next);
                }
            }
            After::Repair {
                si,
                bi,
                header,
                mark,
                units,
                rest,
                closes,
                ends,
                over,
                cleared,
            } => {
                let count = self.segs.len();
                let mut list = false;
                if let Some(seg) = self.segs.get_mut(si)
                    && let Some(batch) = seg.batches.get_mut(bi)
                {
                    list = batch.units != units || rest.is_some();
                    batch.header = Some(header);
                    batch.mark = mark;
                    batch.units = units;
                    if let Some(rest) = rest {
                        seg.batches.insert(bi + 1, rest);
                    }
                    if list {
                        let room = if si + 1 == count {
                            n
                        } else {
                            seg.batches.len()
                        };
                        seg.index = SegIndex::of(seg.seq, seg.first, &seg.batches, room);
                    }
                }
                if list {
                    self.publish();
                }
                let h_hash = batch_header_hash_for(&header, mark);
                if closes {
                    self.last = Some(header.last().0);
                    self.hash = Some(h_hash);
                    self.open = false;
                    self.publish_end();
                } else if ends && rest.is_none() && self.last == Some(header.last().0) {
                    self.hash = Some(h_hash);
                }
                if over {
                    self.stats.overwritten += 1;
                } else {
                    self.stats.replaced += 1;
                }
                self.held.push(Held::Durable {
                    first: header.first.0,
                    hash: h_hash,
                });
                if let Some(cleared) = cleared {
                    self.closed(cleared);
                }
            }
        }
        // Only the last segment's file stays open between operations.
        let last = self.segs.last().map(|seg| seg.seq);
        self.disk.files.retain(|seq, _| Some(*seq) == last);
    }

    /// One step of the work under way. Returns the report once it is done.
    fn advance(&mut self, pending: &mut Pending) -> io::Result<Option<DiskDone>> {
        match &mut pending.job {
            Job::Failed => Ok(Some(DiskDone::Failed)),
            Job::Unfit => Ok(Some(DiskDone::Refused)),
            Job::Tidy => {
                if !self.step_tidy_piece()? {
                    pending.waiting = true;
                    self.disk.counters.step_waits += 1;
                    return Ok(None);
                }
                Ok(Some(DiskDone::Done))
            }
            Job::FinishTidy { op } => {
                if self.tidy.is_some() {
                    if !self.step_tidy_piece()? {
                        pending.waiting = true;
                        self.disk.counters.step_waits += 1;
                    }
                    return Ok(None);
                }
                let Some(next_op) = op.take() else {
                    return Ok(Some(DiskDone::Done));
                };
                match self.job_after_tidy(next_op)? {
                    Job::Failed => Ok(Some(DiskDone::Failed)),
                    Job::Unfit => Ok(Some(DiskDone::Refused)),
                    job => {
                        pending.job = job;
                        Ok(None)
                    }
                }
            }
            Job::TruncatePark { after } => {
                let after = *after;
                if self.tidy.is_some() {
                    if !self.step_tidy_piece()? {
                        pending.waiting = true;
                        self.disk.counters.step_waits += 1;
                    }
                    return Ok(None);
                }
                if self.can_unpark_front(Some(after)) && self.start_tidy_front()? {
                    return Ok(None);
                }
                let mut above: Vec<u64> = if after == u64::MAX {
                    Vec::new()
                } else {
                    self.park
                        .entries
                        .range((after + 1)..)
                        .map(|(&at, _)| at)
                        .collect()
                };
                // A headed parked copy hiding a damaged segment tail stays
                // until after `plan_cut(after)` so a crash in between never
                // exposes the damaged tail.
                let hidden = self
                    .last_seg_batch()
                    .map(|b| b.first)
                    .filter(|f| above.contains(f) && self.is_hidden_tail(*f));
                if let Some(h) = hidden {
                    above.retain(|&f| f != h);
                }
                let deferred: Vec<u64> = hidden.into_iter().collect();
                if !above.is_empty() {
                    // Highest first, so every crash leaves a prefix.
                    above.reverse();
                    self.drop_park(&above, true);
                    pending.job = self.steps_job(
                        park::remove_ios(above),
                        After::Nothing,
                        Then::CutSegments {
                            after,
                            hidden_dup: hidden.is_some(),
                            remove_park: deferred,
                        },
                    )?;
                    return Ok(None);
                }
                let cut_ios = self.plan_cut(after);
                if hidden.is_some() {
                    self.stats.removed = self.stats.removed.saturating_sub(1);
                }
                let then = if deferred.is_empty() {
                    Then::None
                } else {
                    Then::RemovePark {
                        firsts: deferred,
                        count: true,
                    }
                };
                if cut_ios.is_empty() && matches!(then, Then::None) {
                    self.disk.parked.clear();
                    return Ok(Some(DiskDone::Done));
                }
                pending.job = self.steps_job(cut_ios, After::Nothing, then)?;
                Ok(None)
            }
            Job::Steps {
                ios,
                at,
                after,
                then,
            } => {
                if let Some(io) = ios.get(*at) {
                    let settled = match self.disk.settle(io) {
                        Ok(done) => done,
                        Err(e) => {
                            if let Io::ParkSyncSingle {
                                first,
                                sector,
                                frame,
                                retried: false,
                            } = io
                            {
                                let (first, sector, frame) = (*first, *sector, frame.clone());
                                if !self.disk.park_mark.contains(first)
                                    && let Err(w2_err) =
                                        self.disk.park_mark.add(&*self.disk.park, first)
                                {
                                    if let Ok(file) = self.disk.parked(first)
                                        && file.set_len(0).is_ok()
                                    {
                                        let _ = file.sync();
                                    }
                                    return Err(w2_err);
                                }
                                self.stats.retried += 1;
                                let retry = vec![
                                    Io::ParkPart {
                                        first,
                                        sector,
                                        frame: frame.clone(),
                                        mark: false,
                                        bulk_mark: false,
                                    },
                                    Io::ParkSyncSingle {
                                        first,
                                        sector,
                                        frame,
                                        retried: true,
                                    },
                                ];
                                self.disk.issue(&retry[0])?;
                                *ios = retry;
                                *at = 0;
                                return Ok(None);
                            }
                            return Err(e);
                        }
                    };
                    if !settled {
                        pending.waiting = true;
                        self.disk.counters.step_waits += 1;
                        return Ok(None);
                    }
                    *at += 1;
                    if let Some(next) = ios.get(*at) {
                        self.disk.issue(next)?;
                        return Ok(None);
                    }
                }
                let mut done_after = std::mem::replace(after, After::Nothing);
                let mut next_then = then.take().map_or(Then::None, |boxed| *boxed);
                loop {
                    self.finish(done_after);
                    let Some((more, more_after, more_then)) = self.continue_with(next_then)? else {
                        self.disk.parked.clear();
                        return Ok(Some(DiskDone::Done));
                    };
                    if let Some(first) = more.first() {
                        self.disk.issue(first)?;
                        *ios = more;
                        *at = 0;
                        *after = more_after;
                        *then = (!matches!(more_then, Then::None)).then(|| Box::new(more_then));
                        return Ok(None);
                    }
                    done_after = more_after;
                    next_then = more_then;
                }
            }
            Job::Read { first } => {
                let first = *first;
                self.read(first).map(Some)
            }
            Job::Superblock => match self.superblock.write_step().map_err(log_io)? {
                None => Ok(None),
                Some(_) => {
                    self.trusted_sb = true;
                    let state = self.superblock.state();
                    if state.base.0 == self.base {
                        self.base_hash = Some(state.base_chain_hash);
                    }
                    self.stats.superblocks += 1;
                    Ok(Some(DiskDone::Done))
                }
            },
            Job::SnapRead { lsn, offset, len } => {
                let none = DiskDone::Chunk {
                    total: 0,
                    bytes: Bytes::new(),
                };
                let Some(dir) = &self.snapshots else {
                    return Ok(Some(none));
                };
                if self.sending.as_ref().is_none_or(|(at, _)| *at != *lsn) {
                    self.sending = None;
                    let file = match dir.open(&FileSnapshotStore::file_name(Lsn(*lsn))) {
                        Ok(file) => file,
                        Err(_) => return Ok(Some(none)),
                    };
                    // A damaged or unreadable snapshot is not sent: the peer
                    // would find it damaged and ask for it again, and again.
                    let Ok(total) = file.len() else {
                        return Ok(Some(none));
                    };
                    if !matches!(crate::snapshot::check_file(&*file, *lsn, total), Ok(true)) {
                        return Ok(Some(none));
                    }
                    self.sending = Some((*lsn, file));
                }
                let Some((_, file)) = &self.sending else {
                    return Ok(Some(none));
                };
                let Ok(total) = file.len() else {
                    self.sending = None;
                    return Ok(Some(none));
                };
                let n = total.saturating_sub(*offset).min(*len as u64) as usize;
                let mut bytes = vec![0u8; n];
                if !matches!(read_full(&**file, *offset, &mut bytes), Ok(true)) {
                    self.sending = None;
                    return Ok(Some(none));
                }
                self.stats.chunks_read += 1;
                Ok(Some(DiskDone::Chunk {
                    total,
                    bytes: Bytes::from(bytes),
                }))
            }
            Job::SnapWrite { offset, bytes } => {
                let Some(dir) = &self.snapshots else {
                    return Ok(Some(DiskDone::Refused));
                };
                let end = offset.checked_add(bytes.len() as u64);
                if end.is_none_or(|end| end > DEFAULT_MAX_SNAPSHOT_BYTES + SNAPSHOT_HEADER as u64) {
                    // Larger than a snapshot the store would read.
                    self.stats.refused += 1;
                    return Ok(Some(DiskDone::Refused));
                }
                let there = dir.exists(RECEIVED_SNAPSHOT)?;
                if there && *offset == 0 {
                    dir.remove(RECEIVED_SNAPSHOT)?;
                }
                let mut file = if there && *offset > 0 {
                    dir.open(RECEIVED_SNAPSHOT)?
                } else {
                    dir.create(RECEIVED_SNAPSHOT)?
                };
                file.write_at(*offset, bytes)?;
                self.stats.chunks_written += 1;
                Ok(Some(DiskDone::Done))
            }
            Job::SnapInstall { lsn, len, checked } => {
                let Some(dir) = self.snapshots.clone() else {
                    return Ok(Some(DiskDone::Refused));
                };
                if !*checked {
                    let mut file = match dir.open(RECEIVED_SNAPSHOT) {
                        Ok(file) => file,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            self.stats.refused += 1;
                            return Ok(Some(DiskDone::Refused));
                        }
                        Err(e) => return Err(e),
                    };
                    file.sync()?;
                    if file.len()? != *len || !crate::snapshot::check_file(&*file, *lsn, *len)? {
                        drop(file);
                        dir.remove(RECEIVED_SNAPSHOT)?;
                        self.stats.refused += 1;
                        return Ok(Some(DiskDone::Refused));
                    }
                    *checked = true;
                    return Ok(None);
                }
                let snap_lsn = Lsn(*lsn);
                let mark_name = FileSnapshotStore::mark_name(snap_lsn);
                if !dir.exists(&mark_name)? {
                    drop(dir.create(&mark_name)?);
                }
                dir.rename(RECEIVED_SNAPSHOT, &FileSnapshotStore::file_name(snap_lsn))?;
                for companion in [
                    "pending_erasures.bin",
                    "pending_erasures.bin.staged",
                    "pending_erasures.bin.tmp",
                ] {
                    if dir.exists(companion)? {
                        dir.remove(companion)?;
                    }
                }
                dir.sync()?;
                if dir.exists(&mark_name)? {
                    dir.remove(&mark_name)?;
                    dir.sync()?;
                }
                self.stats.installed += 1;
                Ok(Some(DiskDone::Done))
            }
        }
    }

    /// A read: one read of the frame's units. A whole frame is
    /// given back as the batch it was made from. One that fails its checks
    /// is given back as it lies, which no check of a batch passes, and one
    /// whose units are not known as nothing at all.
    fn read(&mut self, first: u64) -> io::Result<DiskDone> {
        self.stats.read += 1;
        let found = self.find(first);
        // A parked batch stands in for a headerless or faulty segment tail.
        let headed = found.is_some_and(|(si, bi)| self.segs[si].batches[bi].header.is_some());
        if self
            .park
            .entries
            .get(&first)
            .is_some_and(|p| !headed || p.intact)
        {
            match self.disk.park.open(&batch_file(first)) {
                Ok(file) => {
                    if let Ok(ReadFile::Bytes(bytes)) =
                        read_bounded(&*file, self.shared.max_file_bytes)
                    {
                        let frame = Bytes::copy_from_slice(frame_of(&bytes));
                        return Ok(DiskDone::Read(Some(frame)));
                    }
                    if found.is_none() {
                        return Ok(DiskDone::Read(Some(Bytes::new())));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => {
                    if found.is_none() {
                        return Ok(DiskDone::Read(Some(Bytes::new())));
                    }
                }
            }
        }
        let Some((si, bi)) = found else {
            // Inside a batch without a header a batch may start: the store
            // has no bytes it can vouch for, and does not say none starts
            // there.
            let inside = self.inside_lost(first) || self.park.inside_lost(first);
            return Ok(DiskDone::Read(inside.then(Bytes::new)));
        };
        let shape = self.disk.shape;
        let batch = self.segs[si].batches[bi];
        let file = match self.disk.dir.open(&segment_file(self.segs[si].seq)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(DiskDone::Read(None)),
            Err(_) => return Ok(DiskDone::Read(Some(Bytes::new()))),
        };
        let mut frame = vec![0u8; batch.units as usize * shape.unit()];
        if frame.is_empty()
            || !matches!(read_full(&*file, shape.at(batch.at), &mut frame), Ok(true))
        {
            return Ok(DiskDone::Read(Some(Bytes::new())));
        }
        let names = |b: &Vec<u8>| {
            decode_replica_batch_header_mark(b).is_ok_and(|(h, _)| h.first.0 == first)
        };
        let bytes = replica_frame_batch(&frame, shape.layout)
            .filter(names)
            .unwrap_or(frame);
        Ok(DiskDone::Read(Some(Bytes::from(bytes))))
    }
}

/// What a reader found where it looked for a position.
enum Got {
    /// The batch that holds it, read into the reader's buffer.
    Hit(BatchHeader),
    /// No batch there holds it.
    Nothing,
    /// The batch that starts at the position given could not be read.
    Bad(u64, &'static str),
}

type CurrentSegment = (Arc<SegIndex>, Option<Box<dyn File>>);

/// A reader of the log a [`SegmentStore`] keeps, read as it is on disk
/// now.
///
/// It finds a batch through the index the store keeps: the
/// segment by its first position, the frame by its entry, and the frame
/// with one read. It lists no directory, and takes the lock on the list of
/// segments only when it moves to another segment or finds nothing where
/// it looked.
///
/// It has no end of its own, and reads whatever the files hold, so it is
/// only of use behind the replica's read point
/// ([`Bounded`](zr_cluster::Bounded)), which keeps it to batches that are
/// committed, whole and written, and so no longer change. A position that
/// was released is [`LogError::OutOfRange`]. A batch it finds damaged is
/// [`LogError::Corrupt`], once it has looked at the list of segments again.
pub struct SegmentReader {
    shared: Arc<Shared>,
    /// The segment it is in: its index and its file (`None` when open failed).
    cur: Option<CurrentSegment>,
    /// The first and last positions of the batch read last from `cur`.
    seen: Option<(u64, u64)>,
    frame: Vec<u8>,
}

impl SegmentReader {
    /// Looks in the list for the segment that may hold `lsn`. Returns
    /// whether it is another than the one the reader was in.
    fn resolve(&mut self, lsn: u64) -> io::Result<bool> {
        let found = {
            let segs = self.shared.segs();
            let after = segs.partition_point(|seg| seg.first <= lsn);
            after.checked_sub(1).map(|i| segs[i].clone())
        };
        let same = match (&self.cur, &found) {
            (Some((have, _)), Some(index)) => Arc::ptr_eq(have, index),
            (None, None) => true,
            _ => false,
        };
        if same {
            return Ok(false);
        }
        self.seen = None;
        self.cur = None;
        if let Some(index) = found {
            match self.shared.dir.open(&segment_file(index.seq)) {
                Ok(file) => self.cur = Some((index, Some(file))),
                // Removed between the lookup and the open.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => self.cur = Some((index, None)),
            }
        }
        Ok(true)
    }

    /// Reads the batch that holds `lsn` from the segment the reader is in.
    fn attempt(&mut self, lsn: u64) -> io::Result<Got> {
        let layout = self.shared.layout;
        let Some((index, file)) = &self.cur else {
            return Ok(Got::Nothing);
        };
        let Some(slot) = index.find(lsn) else {
            return Ok(Got::Nothing);
        };
        // The batch read last ends before it: nothing to read again.
        if self
            .seen
            .is_some_and(|(first, last)| first == slot.first && last < lsn)
        {
            return Ok(Got::Nothing);
        }
        if slot.units == 0 {
            return Ok(Got::Bad(slot.first, "its header is lost"));
        }
        let Some(file) = file else {
            return Ok(Got::Bad(slot.first, "its segment cannot be opened"));
        };
        self.frame.resize(slot.units as usize * layout.unit(), 0);
        let offset = u64::from(slot.at) * layout.unit() as u64;
        match read_full(&**file, offset, &mut self.frame) {
            Ok(true) => {}
            Ok(false) => return Ok(Got::Bad(slot.first, "its segment ends before it does")),
            Err(_) => return Ok(Got::Bad(slot.first, "its segment cannot be read")),
        }
        match check_replica_frame_with_mark(&self.frame, layout) {
            Some((header, _)) if header.first.0 == slot.first => {
                self.seen = Some((slot.first, header.last().0));
                if header.last().0 < lsn {
                    Ok(Got::Nothing)
                } else {
                    Ok(Got::Hit(header))
                }
            }
            _ => Ok(Got::Bad(slot.first, "it fails its checks")),
        }
    }

    /// Reads the parked batch that holds `lsn` into the buffer.
    fn parked(&mut self, lsn: u64) -> io::Result<Got> {
        if self.shared.parked.load(Ordering::Acquire) == 0 {
            return Ok(Got::Nothing);
        }
        let view = self.shared.park_view();
        let Some((&first, &entry)) = view.range(..=lsn).next_back() else {
            return Ok(Got::Nothing);
        };
        if entry.last.is_some_and(|last| last < lsn) {
            return Ok(Got::Nothing);
        }
        let file = match self.shared.park.open(&batch_file(first)) {
            Ok(file) => file,
            // Gone since the view was given.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Got::Nothing),
            Err(_) => return Ok(Got::Bad(first, "cannot be opened in the park")),
        };
        let bytes = match read_bounded(&*file, self.shared.max_file_bytes) {
            Ok(ReadFile::Bytes(bytes)) => bytes,
            Ok(ReadFile::TooLong(_)) => {
                return Ok(Got::Bad(first, "exceeds maximum batch size in the park"));
            }
            Err(_) => return Ok(Got::Bad(first, "cannot be read in the park")),
        };
        let frame = frame_of(&bytes);
        match check_replica_batch_mark(frame) {
            Ok((header, _)) if header.first.0 == first => {
                self.frame.clear();
                self.frame.extend_from_slice(frame);
                Ok(Got::Hit(header))
            }
            _ => Ok(Got::Bad(first, "it fails its checks in the park")),
        }
    }

    /// Whether the park holds a batch with a known end at `first` that ends
    /// before `lsn`, standing in for an open batch of the segments whose
    /// header is lost.
    fn parked_ended(&self, first: u64, lsn: u64) -> bool {
        if self.shared.parked.load(Ordering::Acquire) == 0 {
            return false;
        }
        let view = self.shared.park_view();
        view.get(&first)
            .is_some_and(|entry| entry.last.is_some_and(|last| last < lsn))
    }

    /// Reads the batch that holds `lsn` into the buffer and returns what
    /// its header says, or `None` if the log holds no such batch.
    fn batch(&mut self, lsn: u64) -> Result<Option<BatchHeader>, LogError> {
        let mut looked = false;
        if self.cur.as_ref().is_none_or(|(index, _)| index.first > lsn) {
            self.resolve(lsn)?;
            looked = true;
        }
        let mut got = self.attempt(lsn)?;
        // Before it settles for less than a batch, it looks at the list
        // once: the batch may lie in another segment by now.
        if !looked && !matches!(got, Got::Hit(_)) && self.resolve(lsn)? {
            got = self.attempt(lsn)?;
        }
        // A parked batch with a header hides a damaged open tail of the
        // segments, so positions past that parked batch are not part of it.
        if let Got::Bad(first, _) = got
            && self.parked_ended(first, lsn)
        {
            got = Got::Nothing;
        }
        // Then in the park: a batch found there stands in for one of the
        // segments whose header is lost, and one that cannot be read there
        // is said only where the segments hold nothing.
        if !matches!(got, Got::Hit(_)) {
            match self.parked(lsn)? {
                Got::Nothing => {}
                Got::Bad(..) if !matches!(got, Got::Nothing) => {}
                there => got = there,
            }
            // Background un-park publishes the segment copy before dropping
            // and emptying the park copy: if the park raced past our first
            // segment probe, re-check the segments once.
            if !matches!(got, Got::Hit(_)) {
                self.resolve(lsn)?;
                let retry = self.attempt(lsn)?;
                if matches!(retry, Got::Hit(_)) {
                    got = retry;
                }
            }
        }
        let start = self.shared.start.load(Ordering::SeqCst);
        match got {
            // A reader that raced with release past `lsn` says so regardless
            // of whether its probe hit, missed, or read recycled bytes.
            Got::Hit(_) | Got::Nothing | Got::Bad(..) if lsn < start => {
                Err(LogError::OutOfRange(Lsn(lsn)))
            }
            Got::Hit(header) => Ok(Some(header)),
            Got::Nothing => Ok(None),
            // Probing past the released prefix against a cached, now-recycled
            // segment leaves `Bad(first, _)` for a released slot whose segment
            // has since been dropped from `cur` on refresh.
            Got::Bad(first, _)
                if first < start
                    && self
                        .cur
                        .as_ref()
                        .is_none_or(|(idx, _)| idx.find(lsn).is_none_or(|s| s.first != first)) =>
            {
                Ok(None)
            }
            Got::Bad(first, detail) => Err(LogError::Corrupt {
                lsn: Lsn(first),
                detail: format!("the batch cannot be read: {detail}"),
            }),
        }
    }
}

impl LogReader for SegmentReader {
    /// No end of its own: the read point is the end.
    fn last(&self) -> Lsn {
        Lsn(u64::MAX - 1)
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let mut at = from;
        let mut left = max;
        while left > 0 {
            if at.0 < self.shared.start.load(Ordering::Acquire) {
                return Err(LogError::OutOfRange(at));
            }
            let Some(header) = self.batch(at.0)? else {
                break;
            };
            let first = header.first.0;
            for (j, record) in batch_records(&self.frame[..header.len()]).enumerate() {
                let lsn = Lsn(first + j as u64);
                if lsn < at {
                    continue;
                }
                if left == 0 {
                    break;
                }
                visit(lsn, record)?;
                at = lsn.next();
                left -= 1;
            }
        }
        Ok(at)
    }

    /// The store keeps every batch until its replica removes it.
    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn first(&self) -> Option<Lsn> {
        Some(Lsn(self.shared.start.load(Ordering::Acquire)))
    }

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        if from == Lsn(u64::MAX) {
            return Some(0);
        }
        let seg_bytes = {
            let segs = self.shared.segs();
            let seg_end = self.shared.seg_end.load(Ordering::Acquire);
            if segs.is_empty() || from.0 > seg_end {
                0
            } else {
                let start = segs
                    .partition_point(|s| s.first <= from.0)
                    .saturating_sub(1);
                let count = (segs.len() - start) as u64;
                count.saturating_mul(self.shared.segment_bytes)
            }
        };
        let mut park_bytes = 0u64;
        if self.shared.parked.load(Ordering::Acquire) != 0 {
            let view = self.shared.park_view();
            let mut iter = view.iter().peekable();
            while let Some((_, &entry)) = iter.next() {
                let end = entry
                    .last
                    .or_else(|| iter.peek().map(|&(&next, _)| next.saturating_sub(1)));
                if end.is_none_or(|end| end >= from.0) {
                    park_bytes = park_bytes.saturating_add(entry.bytes);
                }
            }
        }
        Some(seg_bytes.saturating_add(park_bytes))
    }

    fn anchor(&mut self, at: Lsn) -> Result<Option<zr_core::LogAnchor>, LogError> {
        if at == Lsn::ZERO || at.0 < self.shared.start.load(Ordering::Acquire) {
            return Ok(None);
        }
        let header = match self.batch(at.0) {
            Ok(Some(header)) => header,
            Ok(None) | Err(LogError::OutOfRange(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        if header.count == 0 || at < header.first || at > header.last() {
            return Ok(None);
        }
        let mark = if let Some((_, mark)) =
            check_replica_frame_with_mark(&self.frame, self.shared.layout)
        {
            mark
        } else if let Ok((_, mark)) = check_replica_batch_mark(&self.frame) {
            mark
        } else {
            return Ok(None);
        };
        Ok(Some(zr_core::LogAnchor {
            first: header.first,
            count: header.count,
            chain_hash: batch_header_hash_for(&header, mark),
        }))
    }
}

#[cfg(any(test, feature = "simulator"))]
/// The bytes of a mark before its copies of headers, as
/// [`zr_wal::segments::Mark`] lays it out.
const MARK_HEAD: usize = 48;
#[cfg(any(test, feature = "simulator"))]
/// One copy of a header in a mark: the unit its frame starts at, in 4
/// bytes, then the header.
const MARK_COPY: usize = 4 + FRAME_HEADER;
#[cfg(any(test, feature = "simulator"))]
/// The bytes of a batch's header.
const FRAME_HEADER: usize = 48;

#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
/// What one part of a file of a segment is, as [`parts`] tells them apart.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PartKind {
    /// The header of the segment, in its first unit, whole or not.
    SegmentHeader,
    /// A mark, but for its copies of headers.
    Mark,
    /// The copy a mark holds of the header of the batch at `first`.
    HeaderCopy {
        /// The first position of the batch.
        first: u64,
    },
    /// The header of the frame of the batch at `first`.
    FrameHeader {
        /// The first position of the batch.
        first: u64,
    },
    /// The body of the frame of the batch at `first`: its records.
    Body {
        /// The first position of the batch.
        first: u64,
    },
    /// The zeros after the body of the frame of the batch at `first`, to
    /// the end of its last unit.
    Padding {
        /// The first position of the batch.
        first: u64,
    },
    /// Units of zeros after the last unit of the file that is not zero:
    /// where the writes still to come go. All of a file that holds nothing
    /// else.
    Free,
    /// Anything else: units that read as no header, mark or frame of this
    /// log, and zeros with something after them.
    Other,
}

#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
/// Where one part of a file of a segment lies, and what it is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// The offset of its first byte in the file.
    pub at: u64,
    /// How many bytes it takes.
    pub len: u64,
    /// What it is.
    pub kind: PartKind,
}

#[cfg(any(test, feature = "simulator"))]
#[doc(hidden)]
/// Where the parts of `bytes`, all of the file of segment `seq` of a log of
/// the shape `shape`, lie, in order, without gaps or overlaps.
///
/// A frame is found by its own header, or by the copy of it in a mark when
/// its own header no longer reads; one that neither tells of is not found.
/// Every body is taken as it is, whole or not. Nothing is read but `bytes`
/// and nothing is changed: it is for a test that aims damage at one kind of
/// part, and for a check that reads a log's frames from its files.
pub fn parts(shape: Shape, seq: u64, bytes: &[u8]) -> Vec<Part> {
    let layout = shape.layout;
    let read = |at: u64, buf: &mut [u8]| -> Result<(), std::convert::Infallible> {
        let from = usize::try_from(at).unwrap_or(usize::MAX).min(bytes.len());
        let to = from.saturating_add(buf.len()).min(bytes.len());
        buf[..to - from].copy_from_slice(&bytes[from..to]);
        buf[to - from..].fill(0);
        Ok(())
    };
    // Bodies are not read: every one is taken as whole.
    let len = bytes.len() as u64;
    let Ok(scan) = scan_segment(layout, shape.segment_units, seq, len, u64::MAX, read);
    let seg_bytes = shape.segment_bytes();
    // The frames the marks tell of, by the unit each starts at.
    let mut told: BTreeMap<u32, BatchHeader> = BTreeMap::new();
    for item in &scan.items {
        if let ItemKind::Mark(mark) = &item.kind {
            for copy in &mark.copies {
                told.entry(copy.unit).or_insert(copy.header);
            }
            if mark.end >= seg_bytes {
                break;
            }
        }
    }
    let mut out = Parts {
        list: Vec::new(),
        len,
        unit: shape.unit() as u64,
    };
    if scan.units > 0 {
        let kind = if scan.blank {
            PartKind::Free
        } else {
            PartKind::SegmentHeader
        };
        out.push(0, out.unit, kind);
    }
    // The first unit not yet told of.
    let mut next = 1u32;
    let mut closed = false;
    for item in &scan.items {
        let end = item.at + item.units;
        let mut at = item.at.max(next);
        if closed {
            if at < end {
                let kind = if matches!(item.kind, ItemKind::Zero) {
                    PartKind::Free
                } else {
                    PartKind::Other
                };
                out.push(out.at(at), out.at(end), kind);
                next = next.max(end);
            }
            continue;
        }
        while at < end {
            let own = at == item.at && matches!(item.kind, ItemKind::Frame { .. });
            if let (false, Some(h)) = (own, told.get(&at)) {
                at += out.frame(layout, at, h);
                continue;
            }
            match &item.kind {
                ItemKind::Frame { header, .. } if own => at += out.frame(layout, at, header),
                ItemKind::Mark(mark) => {
                    out.mark(at, mark);
                    if mark.end >= seg_bytes {
                        closed = true;
                    }
                    at += 1;
                    if closed {
                        break;
                    }
                }
                ItemKind::Zero => {
                    // Up to a frame a mark tells of that starts in them.
                    let stop = told.range(at + 1..end).next().map_or(end, |(&u, _)| u);
                    out.push(out.at(at), out.at(stop), PartKind::Free);
                    at = stop;
                }
                // A unit that reads as nothing, or what is left of a frame
                // past one a mark told of that started inside it.
                ItemKind::Frame { .. } | ItemKind::Other => {
                    out.push(out.at(at), out.at(at + 1), PartKind::Other);
                    at += 1;
                }
            }
        }
        next = next.max(at);
    }
    // Zeros with something after them are not where writes go.
    let mut list = out.list;
    let tail = list
        .iter()
        .rposition(|p| p.kind != PartKind::Free)
        .map_or(0, |k| k + 1);
    for part in &mut list[..tail] {
        if part.kind == PartKind::Free {
            part.kind = PartKind::Other;
        }
    }
    let mut merged: Vec<Part> = Vec::with_capacity(list.len());
    for part in list {
        match merged.last_mut() {
            Some(last) if last.kind == part.kind && last.at + last.len == part.at => {
                last.len += part.len;
            }
            _ => merged.push(part),
        }
    }
    merged
}

#[cfg(any(test, feature = "simulator"))]
/// The parts of one file as [`parts`] finds them.
struct Parts {
    list: Vec<Part>,
    /// The length of the file.
    len: u64,
    /// The size of a unit.
    unit: u64,
}

#[cfg(any(test, feature = "simulator"))]
impl Parts {
    /// The offset of unit `unit`.
    fn at(&self, unit: u32) -> u64 {
        u64::from(unit) * self.unit
    }

    /// Adds the part from `at` to `end`, as much of it as the file holds,
    /// joined to the one before it if that is of the same kind.
    fn push(&mut self, at: u64, end: u64, kind: PartKind) {
        let end = end.min(self.len);
        if at >= end {
            return;
        }
        match self.list.last_mut() {
            Some(last) if last.kind == kind && last.at + last.len == at => last.len += end - at,
            _ => self.list.push(Part {
                at,
                len: end - at,
                kind,
            }),
        }
    }

    /// Adds the parts of the frame at unit `at` whose header says `h`, and
    /// returns the units it takes.
    fn frame(&mut self, layout: Layout, at: u32, h: &BatchHeader) -> u32 {
        let first = h.first.0;
        let start = self.at(at);
        let units = layout.frame_units(h.len());
        let header_end = start + FRAME_HEADER as u64;
        let body_end = start + h.len() as u64;
        self.push(start, header_end, PartKind::FrameHeader { first });
        self.push(header_end, body_end, PartKind::Body { first });
        self.push(body_end, self.at(at + units), PartKind::Padding { first });
        units.max(1)
    }

    /// Adds the parts of `mark`, at unit `at`: the mark, and the copies of
    /// headers in it.
    fn mark(&mut self, at: u32, mark: &Mark) {
        let start = self.at(at);
        let mut from = start;
        for (i, copy) in mark.copies.iter().enumerate() {
            let copy_at = start + (MARK_HEAD + i * MARK_COPY + 4) as u64;
            let first = copy.header.first.0;
            self.push(from, copy_at, PartKind::Mark);
            self.push(
                copy_at,
                copy_at + FRAME_HEADER as u64,
                PartKind::HeaderCopy { first },
            );
            from = copy_at + FRAME_HEADER as u64;
        }
        self.push(from, self.at(at + 1), PartKind::Mark);
    }
}

/// The subdirectory name holding parked replica batch files beside `.rseg` segments.
pub const PARK_DIR: &str = park::PARK;

/// Verifies every format-4 replica log segment (`<seq>.rseg`) and any `park/`
/// subdirectory in `dir` strictly read-only.
///
/// Discovers the layout (unit size and secret) from the first intact segment
/// header, verifies every subsequent segment shares the same unit, secret, and
/// cluster id, validates all marks and frames (including bodies, padding, and
/// short reads), verifies parked `.frame` files, flags legacy `.batch` files,
/// leftover `.part` files, and damaged/non-empty `doubt.mark` in `park/`, and
/// checks position/chain continuity and `superblock` `base` / `commit_lsn`
/// consistency across segments and `park/`.
pub fn verify_segments(
    dir: &dyn Dir,
    superblock: Option<&SuperblockState>,
) -> io::Result<crate::util::ReplicaLogReport> {
    use crate::util::{ReplicaLogReport, StoreFinding};

    let mut report = ReplicaLogReport::default();
    let mut seqs: Vec<(u64, String)> = dir
        .list()?
        .into_iter()
        .filter_map(|name| segment_of(&name).map(|seq| (seq, name)))
        .collect();
    seqs.sort_unstable();

    let mut batches: BTreeMap<u64, (BatchHeader, BatchMark, String, u64)> = BTreeMap::new();

    if !seqs.is_empty() {
        let mut layout: Option<(Layout, u32, u64)> = None;
        for (seq, name) in &seqs {
            let Ok(file) = dir.open(name) else {
                continue;
            };
            let Ok(len) = file.len() else {
                continue;
            };
            if len < 64 {
                continue;
            }
            let mut head = [0u8; 64];
            if !matches!(crate::util::read_full(&*file, 0, &mut head), Ok(true))
                || head.iter().all(|&b| b == 0)
            {
                continue;
            }
            let unit = u32::from_le_bytes([head[56], head[57], head[58], head[59]]);
            if Layout::new(unit, LogSecret::PUBLIC).is_none() || len < u64::from(unit) {
                continue;
            }
            let mut first_unit = vec![0u8; unit as usize];
            if !matches!(crate::util::read_full(&*file, 0, &mut first_unit), Ok(true)) {
                continue;
            }
            if let Some((seg_hdr, u, secret)) = ReplicaSegment::inspect(&first_unit)
                && seg_hdr.seq == *seq
                && let Some(l) = Layout::new(u, secret)
            {
                let seg_units = (seg_hdr.size / u64::from(u)) as u32;
                layout = Some((l, seg_units, seg_hdr.cluster_id));
                break;
            }
        }

        if let Some((layout, seg_units, cluster_id)) = layout {
            if let Some(sb) = superblock
                && sb.cluster_id != 0
                && sb.cluster_id != cluster_id
            {
                report.findings.push(StoreFinding::new(
                    seqs[0].1.clone(),
                    0,
                    format!(
                        "replica segment cluster id {cluster_id} does not match superblock cluster id {}",
                        sb.cluster_id
                    ),
                ));
            }

            let seg_bytes = u64::from(seg_units) * layout.unit() as u64;
            let mut prev_seq: Option<u64> = None;
            for (seq, name) in &seqs {
                let seq = *seq;
                let file = match dir.open(name) {
                    Ok(file) => file,
                    Err(e) => {
                        report.files_checked += 1;
                        report.findings.push(StoreFinding::new(
                            name,
                            0,
                            format!("failed to open replica segment: {e}"),
                        ));
                        continue;
                    }
                };
                let len = match file.len() {
                    Ok(len) => len,
                    Err(e) => {
                        report.files_checked += 1;
                        report.findings.push(StoreFinding::new(
                            name,
                            0,
                            format!("failed to stat replica segment: {e}"),
                        ));
                        continue;
                    }
                };
                report.files_checked += 1;
                report.bytes_checked = report.bytes_checked.saturating_add(len);
                if len > seg_bytes {
                    report.findings.push(StoreFinding::new(
                        name,
                        seg_bytes,
                        format!("replica segment is {len} bytes, longer than expected {seg_bytes}"),
                    ));
                    continue;
                }
                let mut short_read: Option<u64> = None;
                let mut read_errors: Vec<(u64, String)> = Vec::new();
                let scanned = scan_segment_lossy(layout, seg_units, seq, len, 0, |at, dst| {
                    match crate::util::read_full(&*file, at, dst) {
                        Ok(true) => Ok(()),
                        Ok(false) => {
                            short_read.get_or_insert(at);
                            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"))
                        }
                        Err(e) => {
                            read_errors.push((at, e.to_string()));
                            Err(e)
                        }
                    }
                });
                if let Some(at) = short_read {
                    report.findings.push(StoreFinding::new(
                        name,
                        at,
                        format!("replica segment ended unexpectedly at offset {at}"),
                    ));
                    continue;
                }
                let header_unreadable = read_errors.iter().any(|(at, _)| *at == 0);
                for (at, err) in &read_errors {
                    report.findings.push(StoreFinding::new(
                        name,
                        *at,
                        format!("failed to read replica segment at offset {at}: {err}"),
                    ));
                }
                if scanned.is_zero() && read_errors.is_empty() {
                    continue;
                }
                match scanned.header {
                    None if header_unreadable => {}
                    None => {
                        report.findings.push(StoreFinding::new(
                            name,
                            0,
                            format!("replica segment {seq} has a missing or damaged header"),
                        ));
                    }
                    Some(ref hdr) => {
                        if hdr.cluster_id != cluster_id {
                            report.findings.push(StoreFinding::new(
                                name,
                                0,
                                format!(
                                    "replica segment {seq} belongs to cluster {}, expected {cluster_id}",
                                    hdr.cluster_id
                                ),
                            ));
                        }
                        if let Some(ps) = prev_seq
                            && ps.checked_add(1) != Some(seq)
                        {
                            report.findings.push(StoreFinding::new(
                                name,
                                0,
                                format!(
                                    "replica segment {} is missing before segment {seq}",
                                    ps.saturating_add(1)
                                ),
                            ));
                        }
                        prev_seq = Some(seq);
                    }
                }
                for item in &scanned.items {
                    let offset = u64::from(item.at) * layout.unit() as u64;
                    match &item.kind {
                        ItemKind::Zero | ItemKind::Mark(_) => {}
                        ItemKind::Frame {
                            header,
                            mark,
                            whole,
                        } => {
                            if !whole {
                                report.findings.push(StoreFinding::new(
                                    name,
                                    offset,
                                    format!(
                                        "replica batch frame at position {} fails body or padding check",
                                        header.first.0
                                    ),
                                ));
                            } else {
                                let Some(last) = header
                                    .count
                                    .checked_sub(1)
                                    .and_then(|d| header.first.0.checked_add(u64::from(d)))
                                    .map(Lsn)
                                else {
                                    report.findings.push(StoreFinding::new(
                                        name,
                                        offset,
                                        "replica batch frame position overflows",
                                    ));
                                    continue;
                                };
                                if report.first_lsn.is_none_or(|f| header.first < f) {
                                    report.first_lsn = Some(header.first);
                                }
                                if report.last_lsn.is_none_or(|l| last > l) {
                                    report.last_lsn = Some(last);
                                }
                                report.batches_checked += 1;
                                report.records_checked += u64::from(header.count);
                                if let Some((existing, existing_mark, _, _)) =
                                    batches.get(&header.first.0)
                                {
                                    if existing != header || existing_mark != mark {
                                        report.findings.push(StoreFinding::new(
                                            name,
                                            offset,
                                            format!(
                                                "duplicate conflicting replica batch frame at position {}",
                                                header.first.0
                                            ),
                                        ));
                                    }
                                } else {
                                    batches.insert(
                                        header.first.0,
                                        (*header, *mark, name.clone(), offset),
                                    );
                                }
                            }
                        }
                        ItemKind::Other => {
                            if !read_errors.iter().any(|(at, _)| *at == offset) {
                                report.findings.push(StoreFinding::new(
                                    name,
                                    offset,
                                    format!("unsealed non-zero unit at offset {offset}"),
                                ));
                            }
                        }
                    }
                }
            }
        } else {
            let mut buf = vec![0u8; 64 * 1024];
            for (_, name) in &seqs {
                let file = match dir.open(name) {
                    Ok(file) => file,
                    Err(e) => {
                        report.findings.push(StoreFinding::new(
                            name,
                            0,
                            format!("failed to open replica segment: {e}"),
                        ));
                        report.files_checked += 1;
                        continue;
                    }
                };
                let len = match file.len() {
                    Ok(len) => len,
                    Err(e) => {
                        report.findings.push(StoreFinding::new(
                            name,
                            0,
                            format!("failed to stat replica segment: {e}"),
                        ));
                        report.files_checked += 1;
                        continue;
                    }
                };
                let mut at = 0u64;
                while at < len {
                    let want = (len - at).min(buf.len() as u64) as usize;
                    match crate::util::read_full(&*file, at, &mut buf[..want]) {
                        Ok(true) => {}
                        Ok(false) => {
                            report.findings.push(StoreFinding::new(
                                name,
                                at,
                                format!("replica segment ended unexpectedly at offset {at}"),
                            ));
                            break;
                        }
                        Err(e) => {
                            report.findings.push(StoreFinding::new(
                                name,
                                at,
                                format!("failed to read replica segment at offset {at}: {e}"),
                            ));
                            break;
                        }
                    }
                    report.bytes_checked = report.bytes_checked.saturating_add(want as u64);
                    if let Some(pos) = buf[..want].iter().position(|&b| b != 0) {
                        report.findings.push(StoreFinding::new(
                            name,
                            at + pos as u64,
                            "replica segment has no valid format-4 header",
                        ));
                        break;
                    }
                    at += want as u64;
                }
                report.files_checked += 1;
            }
        }
    }

    // Verify `park/` subdirectory strictly read-only when present.
    let park_dir = match dir.open_subdir(park::PARK) {
        Ok(park_dir) => park_dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            report.findings.push(StoreFinding::new(
                park::PARK,
                0,
                format!("failed to open park directory: {e}"),
            ));
            None
        }
    };
    if let Some(park_dir) = park_dir {
        let mut entries = match park_dir.list() {
            Ok(entries) => entries,
            Err(e) => {
                report.findings.push(StoreFinding::new(
                    park::PARK,
                    0,
                    format!("failed to list park directory: {e}"),
                ));
                Vec::new()
            }
        };
        entries.sort_unstable();
        let mut buf = vec![0u8; 64 * 1024];
        for name in &entries {
            let rel = format!("{}/{name}", park::PARK);
            if crate::batches::legacy_batch_of(name).is_some() {
                report.findings.push(StoreFinding::new(
                    rel,
                    0,
                    "legacy layout-1 batch file is unsupported (expected .frame)",
                ));
            } else if crate::batches::part_of(name).is_some() {
                report.findings.push(StoreFinding::new(
                    rel,
                    0,
                    "leftover temporary batch staging file",
                ));
            } else if name == MARK {
                crate::batches::verify_doubt_mark(
                    &*park_dir,
                    &format!("{}/", park::PARK),
                    &mut report,
                )?;
            } else if let Some(first) = batch_of(name) {
                if let Some(sb) = superblock
                    && first <= sb.base.0
                {
                    report.findings.push(StoreFinding::new(
                        rel,
                        0,
                        format!(
                            "leftover released parked batch file at {first} at or below superblock base {}",
                            sb.base.0
                        ),
                    ));
                    continue;
                }
                let file = match park_dir.open(name) {
                    Ok(file) => file,
                    Err(e) => {
                        report.files_checked += 1;
                        report.findings.push(StoreFinding::new(
                            rel,
                            0,
                            format!("failed to open parked batch file: {e}"),
                        ));
                        continue;
                    }
                };
                report.files_checked += 1;
                let checked = match crate::batches::verify_one_batch_file(
                    &*file,
                    first,
                    &mut buf,
                    &mut report.bytes_checked,
                ) {
                    Ok(checked) => checked,
                    Err(e) => Err((0, format!("failed to read parked batch file: {e}"))),
                };
                match checked {
                    Ok((h, mark)) => {
                        let Some(last) = h
                            .count
                            .checked_sub(1)
                            .and_then(|d| h.first.0.checked_add(u64::from(d)))
                            .map(Lsn)
                        else {
                            report.findings.push(StoreFinding::new(
                                rel,
                                BATCH_AT,
                                "parked batch position overflows",
                            ));
                            continue;
                        };
                        if report.first_lsn.is_none_or(|f| h.first < f) {
                            report.first_lsn = Some(h.first);
                        }
                        if report.last_lsn.is_none_or(|l| last > l) {
                            report.last_lsn = Some(last);
                        }
                        report.batches_checked += 1;
                        report.records_checked += u64::from(h.count);
                        if let Some((existing, existing_mark, _, _)) = batches.get(&first) {
                            if existing != &h || *existing_mark != mark {
                                report.findings.push(StoreFinding::new(
                                    rel,
                                    BATCH_AT,
                                    format!("parked batch at {first} conflicts with segment batch"),
                                ));
                            }
                        } else {
                            batches.insert(first, (h, mark, rel, BATCH_AT));
                        }
                    }
                    Err((offset, detail)) => {
                        report.findings.push(StoreFinding::new(rel, offset, detail));
                    }
                }
            }
        }
    }

    // Check position/chain continuity and superblock base/commit consistency.
    if let Some(sb) = superblock {
        let base = sb.base.0;
        if !sb.recovering && sb.commit_lsn < sb.base {
            report.findings.push(StoreFinding::new(
                "superblock",
                0,
                format!(
                    "superblock commit position {} is below base {base}",
                    sb.commit_lsn.0
                ),
            ));
        }
        let mut expected_next = base.checked_add(1);
        let mut expected_parent = Some(sb.base_chain_hash);
        let mut commit_matched = sb.recovering || sb.commit_lsn == sb.base;
        let commit_target = (!sb.recovering && sb.commit_lsn > sb.base)
            .then_some((sb.commit_lsn.0, sb.commit_chain_hash));

        for (&first, (h, mark, file_label, off)) in &batches {
            let last = first + u64::from(h.count - 1);
            let hash = batch_header_hash_for(h, *mark);
            if first <= base {
                if last > base {
                    report.findings.push(StoreFinding::new(
                        file_label,
                        *off,
                        format!("batch {first}..={last} straddles superblock base {base}"),
                    ));
                } else if base > 0 && last == base && hash != sb.base_chain_hash {
                    report.findings.push(StoreFinding::new(
                        file_label,
                        *off,
                        format!(
                            "chain hash at base position {base} is {hash:016x}, superblock says {:016x}",
                            sb.base_chain_hash
                        ),
                    ));
                }
                continue;
            }
            if let Some(want_first) = expected_next
                && first != want_first
            {
                report.findings.push(StoreFinding::new(
                    file_label,
                    *off,
                    format!("batch starts at {first}, expected {want_first}"),
                ));
            } else if let Some(want_parent) = expected_parent
                && h.parent != want_parent
            {
                report.findings.push(StoreFinding::new(
                    file_label,
                    *off,
                    format!(
                        "batch at {first} breaks chain (expected {want_parent:016x}, found {:016x})",
                        h.parent
                    ),
                ));
            }
            if let Some((c_lsn, c_hash)) = commit_target
                && last == c_lsn
            {
                commit_matched = true;
                if hash != c_hash {
                    report.findings.push(StoreFinding::new(
                        file_label,
                        *off,
                        format!(
                            "chain hash at commit position {c_lsn} is {hash:016x}, superblock says {c_hash:016x}"
                        ),
                    ));
                }
            }
            expected_next = last.checked_add(1);
            expected_parent = Some(hash);
        }

        if let Some((c_lsn, _)) = commit_target
            && !commit_matched
        {
            let target_file = seqs
                .last()
                .map(|(_, n)| n.clone())
                .unwrap_or_else(|| segment_file(1));
            report.findings.push(StoreFinding::new(
                target_file,
                0,
                format!(
                    "replica log does not reach superblock commit position {c_lsn} (last found: {})",
                    report.last_lsn.map_or(0, |l| l.0)
                ),
            ));
        }
    } else {
        let mut expected_next: Option<u64> = None;
        let mut expected_parent: Option<u64> = None;
        for (&first, (h, mark, file_label, off)) in &batches {
            let last = first + u64::from(h.count - 1);
            if let Some(want_first) = expected_next
                && first != want_first
            {
                report.findings.push(StoreFinding::new(
                    file_label,
                    *off,
                    format!("batch starts at {first}, expected {want_first}"),
                ));
            } else if let Some(want_parent) = expected_parent
                && h.parent != want_parent
            {
                report.findings.push(StoreFinding::new(
                    file_label,
                    *off,
                    format!(
                        "batch at {first} breaks chain (expected {want_parent:016x}, found {:016x})",
                        h.parent
                    ),
                ));
            }
            expected_next = last.checked_add(1);
            expected_parent = Some(batch_header_hash_for(h, *mark));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::ops::{Range, RangeInclusive};

    use super::*;
    use zr_base::Rng;
    use zr_core::Records;
    use zr_io::{Faults, IoBuf, SimClock, SimDisk};
    use zr_wal::segments::{MAX_UNIT, check_replica_frame, encode_replica_frame};
    use zr_wal::{SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, check_batch, encode_batch};

    const LOG: &str = "log";
    const META: &str = "meta";
    const SNAP: &str = "snap";
    /// The size of a unit in these tests, in bytes.
    const UNIT: u64 = 4096;
    const SECRET: LogSecret = LogSecret::new(0x5ec2_e75e_c2e7_0002);

    fn shape(n: u32) -> Shape {
        Shape::new(UNIT as u32, n, SECRET, 9).unwrap()
    }

    /// A batch of one record.
    fn frame(first: u64, parent: u64, payload: &[u8]) -> (Bytes, u64) {
        batch(first, parent, &[payload])
    }

    /// A batch of one record for each payload.
    fn batch(first: u64, parent: u64, payloads: &[&[u8]]) -> (Bytes, u64) {
        let mut records = Records::new();
        for payload in payloads {
            records.push(payload);
        }
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(first), 1, parent, &records);
        (Bytes::from(out), hash)
    }

    fn formatted(seed: u64) -> SimDisk {
        let disk = SimDisk::new(seed, SimClock::new(0));
        SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        disk
    }

    /// Starts a store on segments of `n` units.
    fn boot_n(disk: &SimDisk, n: u32) -> Started {
        SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(n)).unwrap()
    }

    /// Corrupts both superblock files so the next start finds no whole copy
    /// and cannot trust the superblock.
    fn damage_superblock(disk: &SimDisk) {
        for name in [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME] {
            let mut sb = disk.dir(META).open(name).unwrap();
            sb.write_at(100, &[0xa5; 8]).unwrap();
            sb.sync().unwrap();
        }
    }

    /// Starts a store on segments of sixteen units, which hold four batches
    /// of one unit each.
    fn boot(disk: &SimDisk) -> Started {
        boot_n(disk, 16)
    }

    /// Appends `count` more batches of one record each after `frames`, each
    /// chained on the one before it.
    fn extend(store: &mut SegmentStore, frames: &mut Vec<Bytes>, count: u64, payload: &[u8]) {
        for _ in 0..count {
            let end = frames.last().map(|f| check_batch(f).unwrap());
            let (first, parent) = end.map_or((1, 0), |h| (h.last().0 + 1, h.hash()));
            let (f, _) = frame(first, parent, payload);
            let op = DiskOp::Append {
                first,
                frame: f.clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
            frames.push(f);
        }
    }

    /// Appends batches of one record each at 1, 2, ... and returns their
    /// frames.
    fn append(store: &mut SegmentStore, count: u64, payload: &[u8]) -> Vec<Bytes> {
        let mut frames = Vec::new();
        extend(store, &mut frames, count, payload);
        frames
    }

    /// The superblock of a replica that has committed and released
    /// everything up to the end of the batch `header`.
    fn released(header: &BatchHeader) -> SuperblockState {
        SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: header.last(),
            commit_chain_hash: header.hash(),
            base: header.last(),
            base_chain_hash: header.hash(),
            ..SuperblockState::default()
        }
    }

    /// Releases the first `count` of `frames` as a replica does: the
    /// superblock first, then the log.
    fn release(store: &mut SegmentStore, frames: &[Bytes], count: usize) {
        let header = check_batch(&frames[count - 1]).unwrap();
        let state = released(&header);
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        let upto = header.last().0;
        assert_eq!(store.run(DiskOp::Release { upto }), DiskDone::Done);
    }

    /// Where the batch that starts at `first` lies: its segment, the unit
    /// its frame starts at and the units it takes.
    fn place(store: &SegmentStore, first: u64) -> (u64, u32, u32) {
        let (si, bi) = store.find(first).expect("the store holds the batch");
        let batch = store.segs[si].batches[bi];
        (store.segs[si].seq, batch.at, batch.units)
    }

    /// Everything a store knows of its log, to tell whether a store that
    /// ran and one that started on what it left know the same.
    fn fingerprint(store: &SegmentStore) -> String {
        let segs: Vec<(u64, u64, &[Batch])> = store
            .segs
            .iter()
            .map(|seg| (seg.seq, seg.first, &seg.batches[..]))
            .collect();
        let rest = (store.tail, store.last, store.hash, store.open, store.base);
        format!("{:?}", (segs, rest, store.disk.spare.seq()))
    }

    /// What a start reported: the first position and the chain hash of
    /// each batch, 0 for one whose header is lost.
    fn report(found: &Boot) -> Vec<(u64, u64)> {
        let hash = |b: &Found| b.header.map_or(0, |h| h.hash());
        found.batches.iter().map(|b| (b.first, hash(b))).collect()
    }

    /// For each batch a start reported: its first position, whether its
    /// header is known and whether it is whole.
    fn found_as(found: &Boot) -> Vec<(u64, bool, bool)> {
        let one = |b: &Found| (b.first, b.header.is_some(), b.intact);
        found.batches.iter().map(one).collect()
    }

    /// What a start reports of a log that holds `frames`, all whole.
    fn want(frames: &[Bytes]) -> Vec<(u64, u64)> {
        let one = |f: &Bytes| check_batch(f).map(|h| (h.first.0, h.hash())).unwrap();
        frames.iter().map(one).collect()
    }

    /// What the store itself holds above the last position released, in
    /// the shape of a start's report.
    fn held(store: &SegmentStore) -> Vec<(u64, u64)> {
        store
            .segs
            .iter()
            .flat_map(|seg| &seg.batches)
            .filter(|b| b.first > store.base)
            .map(|b| (b.first, b.header.map_or(0, |h| h.hash())))
            .collect()
    }

    /// The records of `frames`, each with its position.
    fn records_of(frames: &[Bytes]) -> Vec<(u64, Vec<u8>)> {
        let mut records = Vec::new();
        for frame in frames {
            let first = check_batch(frame).unwrap().first.0;
            for (j, record) in batch_records(frame).enumerate() {
                records.push((first + j as u64, record.to_vec()));
            }
        }
        records
    }

    /// Records with their positions, as a read gives them.
    type Positioned = Vec<(u64, Vec<u8>)>;

    /// Reads up to `max` records from `from`: the records, and where the
    /// next read starts.
    fn read(
        reader: &mut SegmentReader,
        from: u64,
        max: usize,
    ) -> Result<(Positioned, u64), LogError> {
        let mut got = Vec::new();
        let next = reader.read(Lsn(from), max, &mut |lsn: Lsn, record: &[u8]| {
            got.push((lsn.0, record.to_vec()));
            Ok(())
        })?;
        Ok((got, next.0))
    }

    /// Starts a second store on what `store` left on the disk, with no
    /// crash between, and checks that it knows the same log and found
    /// nothing to do. Returns what it reports.
    fn agrees(disk: &SimDisk, n: u32, store: &SegmentStore) -> Boot {
        let (other, found, _) = boot_n(disk, n);
        assert_eq!(other.counters().start_steps, 0);
        assert_eq!(fingerprint(&other), fingerprint(store));
        found
    }

    #[test]
    fn what_a_store_ran_whole_survives_a_crash_and_reads_back() {
        let disk = formatted(1);
        assert!(SegmentStore::formatted(&*disk.dir(META)).unwrap());
        let (mut store, boot_found, _) = boot(&disk);
        assert!(boot_found.batches.is_empty());
        let frames = append(&mut store, 3, b"payload");
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(frames[1].clone()))
        );
        assert_eq!(store.run(DiskOp::Read { first: 9 }), DiskDone::Read(None));
        assert_eq!(store.stats().appended, 3);
        drop(store);
        disk.crash();
        let (_, found, stats) = boot(&disk);
        assert_eq!(found.batches.len(), 3);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats, BootStats::default());
    }

    /// The kinds of the parts of `bytes`, the file of segment 1, after a
    /// check that they follow each other from the start of the file to its
    /// end.
    fn kinds(bytes: &[u8]) -> Vec<PartKind> {
        let found = parts(shape(16), 1, bytes);
        let mut at = 0;
        for part in &found {
            assert_eq!(part.at, at, "{found:?}");
            assert!(part.len > 0, "{found:?}");
            at += part.len;
        }
        assert_eq!(at, bytes.len() as u64, "{found:?}");
        found.iter().map(|p| p.kind).collect()
    }

    /// The first part of `kind` in `bytes`, the file of segment 1.
    fn part(bytes: &[u8], kind: PartKind) -> Part {
        let found = parts(shape(16), 1, bytes);
        found
            .into_iter()
            .find(|p| p.kind == kind)
            .unwrap_or_else(|| panic!("no {kind:?}"))
    }

    #[test]
    fn the_parts_of_a_segment_are_told_apart_and_a_frame_is_found_by_its_copy_once_its_header_is_lost()
     {
        use PartKind as K;
        let disk = formatted(51);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 3, &[5u8; 300]);
        drop(store);
        let read = || disk.read_file(LOG, &segment_file(1)).unwrap();
        let bytes = read();
        // Each batch: the mark at the head of its write, its frame, and the
        // mark that covers it, which holds a copy of its header.
        let mut want = vec![K::SegmentHeader];
        for first in 1..=3 {
            want.extend([
                K::Mark,
                K::FrameHeader { first },
                K::Body { first },
                K::Padding { first },
                K::Mark,
                K::HeaderCopy { first },
            ]);
        }
        want.extend([K::Mark, K::Free]);
        // A mark that follows a mark is one part with it.
        want.dedup();
        assert_eq!(kinds(&bytes), want);
        for (k, frame) in frames.iter().enumerate() {
            let first = k as u64 + 1;
            let at = |kind| part(&bytes, kind).at as usize;
            let (header, copy) = (at(K::FrameHeader { first }), at(K::HeaderCopy { first }));
            // The copy is the header, sealed as the frame's is.
            assert_eq!(bytes[header..header + 48], bytes[copy..copy + 48]);
            let body = part(&bytes, K::Body { first });
            let len = body.at + body.len - header as u64;
            assert_eq!(len, frame.len() as u64);
            assert_eq!(bytes[header + 48..header + frame.len()], frame[48..]);
        }
        let free = part(&bytes, K::Free);
        assert_eq!(free.at + free.len, shape(16).segment_bytes());

        // The header of the second frame is lost: the copy still tells
        // where its parts lie.
        let header = part(&bytes, K::FrameHeader { first: 2 });
        assert!(disk.corrupt(LOG, &segment_file(1), header.at + 9, 0x20));
        assert_eq!(kinds(&read()), want);
        // And once the copy is lost too, with the mark that holds it,
        // nothing tells of it.
        let copy = part(&bytes, K::HeaderCopy { first: 2 });
        assert!(disk.corrupt(LOG, &segment_file(1), copy.at + 3, 0x01));
        let after = kinds(&read());
        assert!(!after.contains(&K::Body { first: 2 }), "{after:?}");
        assert!(after.contains(&K::Body { first: 3 }), "{after:?}");
        assert!(after.contains(&K::Other), "{after:?}");

        // A file of nothing but zeros is all free, and the segment made
        // ahead is such a file.
        assert_eq!(kinds(&[0u8; 3 * 4096]), [K::Free]);
        assert_eq!(kinds(&[]), Vec::<PartKind>::new());
    }

    #[test]
    fn a_disk_never_formatted_is_told_from_one_that_was() {
        let disk = SimDisk::new(2, SimClock::new(0));
        assert!(!SegmentStore::formatted(&*disk.dir(META)).unwrap());
    }

    #[test]
    fn a_format_refuses_a_directory_that_holds_segments_and_changes_nothing() {
        let disk = formatted(4);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 3, b"kept");
        drop(store);
        // The superblock is lost and the segments are not. A format makes
        // a new replica, whose log is empty: over these files it would
        // make them its log.
        let meta = disk.dir(META);
        meta.remove(SUPERBLOCK_NAME).unwrap();
        meta.sync().unwrap();
        assert!(SegmentStore::formatted(&*disk.dir(META)).unwrap());
        meta.remove(SUPERBLOCK_TWIN_NAME).unwrap();
        meta.sync().unwrap();
        let before = disk.dir(LOG).list().unwrap();
        assert!(!before.is_empty());
        let refused = SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        // It says what to do.
        let said = refused.to_string();
        assert!(
            said.contains("remove them") && said.contains("format again"),
            "{said}"
        );
        assert_eq!(disk.dir(LOG).list().unwrap(), before);
        assert!(!SegmentStore::formatted(&*disk.dir(META)).unwrap());
    }

    /// The first position of each batch a start reports.
    fn firsts(found: &Boot) -> Vec<u64> {
        found.batches.iter().map(|b| b.first).collect()
    }

    /// How a unit holding a record is lost.
    #[derive(Clone, Copy, Debug)]
    enum Loss {
        /// It rots: a bit of it flips, and it is neither what was written
        /// nor zero.
        Rot,
        /// It is gone: zero, as a write the drive reported durable and
        /// dropped leaves a unit that held nothing before.
        Gone,
    }

    /// Loses unit `unit` of segment `seq` as `loss` says.
    fn lose(disk: &SimDisk, seq: u64, unit: u64, loss: Loss) {
        match loss {
            Loss::Rot => {
                assert!(disk.corrupt(LOG, &segment_file(seq), unit * UNIT + 8, 0x01));
            }
            Loss::Gone => {
                let mut file = disk.dir(LOG).open(&segment_file(seq)).unwrap();
                file.write_at(unit * UNIT, &[0; UNIT as usize]).unwrap();
                file.sync().unwrap();
            }
        }
    }

    /// The bytes of segment `seq`.
    fn file_bytes(disk: &SimDisk, seq: u64) -> Vec<u8> {
        disk.read_file(LOG, &segment_file(seq)).unwrap()
    }

    #[test]
    fn a_segment_whose_removal_a_failed_directory_sync_left_in_doubt_never_stops_a_start() {
        let mut back = 0;
        for seed in 0..64 {
            let disk = formatted(300 + seed);
            // Three batches to a segment.
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 9, b"released");
            let header = |k: usize| check_batch(&frames[k]).unwrap();
            // The first segment goes and the sync of the directory fails:
            // whether the removal lasts is settled then, and no later sync
            // says anything of it.
            let state = released(&header(2));
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Release { upto: 3 }), DiskDone::Failed);
            drop(store);
            // The process starts again on the machine's cache, and the
            // second segment goes for good.
            disk.crash_process();
            let (mut store, found, _) = boot_n(&disk, 12);
            assert_eq!(firsts(&found), (4..=9).collect::<Vec<_>>(), "seed {seed}");
            let state = released(&header(5));
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            assert_eq!(store.run(DiskOp::Release { upto: 6 }), DiskDone::Done);
            drop(store);
            disk.crash();
            if disk.dir(LOG).exists(&segment_file(1)).unwrap() {
                back += 1;
            }
            // Whether its superblock can be trusted or not, the replica
            // starts, and takes nothing of what it released.
            if seed % 2 == 1 {
                damage_superblock(&disk);
            }
            let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(12));
            let (_, found, _) = started.unwrap_or_else(|e| panic!("seed {seed}: {e}"));
            assert_eq!(found.superblock.is_some(), seed % 2 == 0, "seed {seed}");
            assert_eq!(firsts(&found), vec![7, 8, 9], "seed {seed}");
        }
        assert!(back > 0, "no crash brought a removed segment back");
    }

    #[test]
    fn a_segment_whose_removal_failed_holds_nothing_a_start_takes_whether_the_superblock_is_trusted_or_not()
     {
        for trusted in [true, false] {
            let disk = formatted(400 + u64::from(trusted));
            // Three batches to a segment.
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 9, b"released");
            let header = |k: usize| check_batch(&frames[k]).unwrap();
            let state = released(&header(2));
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            assert_eq!(store.run(DiskOp::Release { upto: 3 }), DiskDone::Done);
            // The second segment's removal fails: the release stops there,
            // and its file stays.
            let state = released(&header(5));
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            disk.fail_next_removes_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Release { upto: 6 }), DiskDone::Failed);
            drop(store);
            disk.crash();
            assert!(disk.dir(LOG).exists(&segment_file(2)).unwrap());
            if !trusted {
                damage_superblock(&disk);
            }
            // A start that cannot trust its superblock knows nothing of the
            // release, and still takes nothing of the segment it removed.
            let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(12));
            let (_, found, _) = started.unwrap_or_else(|e| panic!("trusted {trusted}: {e}"));
            assert_eq!(found.superblock.is_some(), trusted);
            assert_eq!(firsts(&found), vec![7, 8, 9], "trusted {trusted}");
        }
    }

    /// The bytes of a segment's file outside the units `at..at + units`.
    fn outside(disk: &SimDisk, seq: u64, at: u32, units: u32) -> Vec<u8> {
        let mut file = disk.read_file(LOG, &segment_file(seq)).unwrap();
        let from = (u64::from(at) * UNIT) as usize;
        file.drain(from..from + (u64::from(units) * UNIT) as usize);
        file
    }

    /// Checks that a write went over durable data since the disk was asked
    /// to keep such writes, and that each one lies inside the units
    /// `at..at + units` of segment `seq`.
    fn only_over(disk: &SimDisk, seq: u64, at: u32, units: u32) {
        let from = u64::from(at) * UNIT;
        let to = from + u64::from(units) * UNIT;
        let rewrites = disk.take_rewrites();
        assert!(!rewrites.is_empty());
        for (dir, name, span) in rewrites {
            assert_eq!((dir.as_str(), name), (LOG, segment_file(seq)));
            assert!(
                from <= span.start && span.end <= to,
                "a write over {span:?}"
            );
        }
    }

    #[test]
    fn a_damaged_batch_written_again_is_whole_and_its_neighbours_are_untouched() {
        let disk = formatted(3);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 3, &[5u8; 700]);
        let (seq, at, units) = place(&store, 2);
        drop(store);
        let damaged = u64::from(at) * UNIT + 600;
        assert!(disk.corrupt(LOG, &segment_file(seq), damaged, 0x10));
        let before = outside(&disk, seq, at, units);
        let (mut store, found, stats) = boot(&disk);
        disk.record_rewrites();
        assert_eq!(stats.faulty, 1);
        assert!(!found.batches[1].intact);
        let op = DiskOp::Replace {
            first: 2,
            frame: frames[1].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, stats) = boot(&disk);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats.faulty, 0);
        assert_eq!(before, outside(&disk, seq, at, units));
        only_over(&disk, seq, at, units);
    }

    #[test]
    fn a_repair_torn_or_scrambled_by_a_crash_harms_no_other_batch_and_is_never_dropped() {
        for seed in 0..64 {
            let disk = formatted(100 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 3, &[6u8; 1500]);
            let (seq, at, units) = place(&store, 3);
            drop(store);
            // The last batch is damaged, and its repair is cut short by a
            // crash that tears every write it had not synced, scrambling
            // what it can.
            let damaged = u64::from(at) * UNIT + 900;
            assert!(disk.corrupt(LOG, &segment_file(seq), damaged, 0x01));
            let before = outside(&disk, seq, at, units);
            let (mut store, _, _) = boot(&disk);
            disk.record_rewrites();
            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                crash_scramble: (1, 1),
                ..Faults::default()
            });
            let mut pending = store.begin(DiskOp::Replace {
                first: 3,
                frame: frames[2].clone(),
            });
            if seed % 2 == 1 {
                // Or later: the frame is synced, which is all a repair
                // here is.
                assert_eq!(store.step(&mut pending), Some(DiskDone::Done));
            }
            drop(pending);
            drop(store);
            disk.crash();
            let (_, found, stats) = boot(&disk);
            assert_eq!(found.batches.len(), 3, "seed {seed}: a batch was dropped");
            assert!(found.batches[..2].iter().all(|b| b.intact));
            assert_eq!(found.batches[2].first, 3);
            if seed % 2 == 1 {
                assert!(found.batches[2].intact, "seed {seed}: a repair was lost");
            }
            assert_eq!(stats.dropped, 0);
            let after = outside(&disk, seq, at, units);
            assert_eq!(before, after, "seed {seed}: a neighbour changed");
            only_over(&disk, seq, at, units);
        }
    }

    #[test]
    fn a_failed_write_stops_the_store_and_what_follows_fails() {
        let disk = formatted(4);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 1, b"one");
        disk.fail_next_writes_in(LOG, 1);
        let (f, _) = frame(2, 0, b"two");
        assert_eq!(
            store.run(DiskOp::Append { first: 2, frame: f }),
            DiskDone::Failed
        );
        assert!(store.stopped());
        assert_eq!(store.run(DiskOp::Read { first: 1 }), DiskDone::Failed);
        assert_eq!(store.stats().failed, 1);
    }

    #[test]
    fn a_store_nobody_asks_keeps_no_record_of_what_it_holds() {
        let disk = formatted(5);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 50, b"x");
        assert!(store.take_held().len() <= 2);
        drop(store);

        let (mut store, _, _) = boot(&disk);
        store.track_held();
        let (f, _) = frame(51, 0, b"y");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 51,
                frame: f
            }),
            DiskDone::Done
        );
        // The fifty found at the start, then the one written.
        assert_eq!(store.take_held().len(), 51);
    }

    /// Saves a snapshot at `lsn` in the snapshot directory of `disk`, as a
    /// standby does, and returns the bytes of its file.
    fn saved(disk: &SimDisk, lsn: u64, payload: &[u8]) -> Vec<u8> {
        use zr_core::SnapshotStore;
        let mut snapshots = FileSnapshotStore::new(disk.dir(SNAP)).unwrap();
        snapshots.save(Lsn(lsn), payload).unwrap();
        disk.read_file(SNAP, &FileSnapshotStore::file_name(Lsn(lsn)))
            .unwrap()
    }

    fn none() -> DiskDone {
        DiskDone::Chunk {
            total: 0,
            bytes: Bytes::new(),
        }
    }

    #[test]
    fn a_release_cut_short_by_a_crash_leaves_files_the_next_start_removes() {
        let mut leftovers = 0;
        for seed in 0..32 {
            let disk = formatted(200 + seed);
            // Three batches to a segment: the first three fill one.
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 6, b"released");
            let hash = |k: usize| check_batch(&frames[k]).unwrap().hash();
            let state = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: hash(5),
                base: Lsn(3),
                base_chain_hash: hash(2),
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            // The segment goes, and the machine crashes before the
            // directory is synced: it may come back.
            let pending = store.begin(DiskOp::Release { upto: 3 });
            assert_eq!(store.stats().released, 3);
            drop(pending);
            drop(store);
            disk.crash();
            let (_, found, stats) = boot_n(&disk, 12);
            assert_eq!(found.superblock.map(|s| s.base), Some(Lsn(3)));
            let firsts: Vec<u64> = found.batches.iter().map(|b| b.first).collect();
            assert_eq!(firsts, vec![4, 5, 6], "seed {seed}");
            assert!(found.batches.iter().all(|b| b.intact));
            leftovers += stats.leftovers;
            // It is gone for good.
            disk.crash();
            let (_, found, stats) = boot_n(&disk, 12);
            assert_eq!(found.batches.len(), 3);
            assert_eq!(stats.leftovers, 0, "seed {seed}");
        }
        assert!(leftovers > 0, "no crash brought a removed segment back");
    }

    #[test]
    fn a_snapshot_is_read_for_a_peer_from_a_file_kept_open_even_once_pruned() {
        let disk = formatted(6);
        let payload: Vec<u8> = (0..3000u32).map(|k| (k * 7) as u8).collect();
        let file = saved(&disk, 10, &payload);
        let (mut store, _, _) = boot(&disk);
        let read = |store: &mut SegmentStore, lsn: u64, offset: u64| {
            store.run(DiskOp::SnapRead {
                lsn,
                offset,
                len: 1000,
            })
        };
        // Without the directory of its snapshots, it has none to give.
        assert_eq!(read(&mut store, 10, 0), none());
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        let mut got = Vec::new();
        let DiskDone::Chunk { total, bytes } = read(&mut store, 10, 0) else {
            panic!("a chunk");
        };
        assert_eq!(total, file.len() as u64);
        got.extend_from_slice(&bytes);
        // Two newer snapshots, and the one being sent is pruned.
        saved(&disk, 20, b"newer");
        saved(&disk, 30, b"newest");
        assert!(
            disk.read_file(SNAP, &FileSnapshotStore::file_name(Lsn(10)))
                .is_none()
        );
        while got.len() < file.len() {
            let DiskDone::Chunk { total, bytes } = read(&mut store, 10, got.len() as u64) else {
                panic!("a chunk");
            };
            assert_eq!(total, file.len() as u64);
            assert!(!bytes.is_empty());
            got.extend_from_slice(&bytes);
        }
        assert_eq!(got, file);
        assert_eq!(store.stats().chunks_read, 4);
        // Once it reads another, the pruned one is gone.
        assert_eq!(read(&mut store, 99, 0), none());
        assert_eq!(read(&mut store, 10, 0), none());
        // A damaged snapshot is not sent at all.
        let name = FileSnapshotStore::file_name(Lsn(30));
        assert!(disk.corrupt(SNAP, &name, 34, 0x01));
        assert_eq!(read(&mut store, 30, 0), none());
        assert_eq!(store.stats().chunks_read, 4);
    }

    #[test]
    fn a_snapshot_received_from_a_peer_is_installed_only_whole_and_as_named() {
        let source = formatted(7);
        let payload: Vec<u8> = (0..2000u32).map(|k| (k * 13) as u8).collect();
        let file = saved(&source, 40, &payload);
        let len = file.len() as u64;
        let disk = formatted(8);
        let (mut store, _, _) = boot(&disk);
        let one = DiskOp::SnapWrite {
            offset: 0,
            bytes: Bytes::from_static(b"x"),
        };
        // Without the directory of its snapshots, it refuses what it is
        // sent.
        assert_eq!(store.run(one), DiskDone::Refused);
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        let write = |store: &mut SegmentStore, bytes: &[u8]| {
            for (k, chunk) in bytes.chunks(300).enumerate() {
                let op = DiskOp::SnapWrite {
                    offset: k as u64 * 300,
                    bytes: Bytes::copy_from_slice(chunk),
                };
                assert_eq!(store.run(op), DiskDone::Done);
            }
        };
        let install = |store: &mut SegmentStore, lsn: u64, len: u64| {
            store.run(DiskOp::SnapInstall { lsn, len })
        };
        // Damaged on its way: the whole fails its check, and goes.
        let mut damaged = file.clone();
        damaged[1000] ^= 0x04;
        write(&mut store, &damaged);
        assert_eq!(install(&mut store, 40, len), DiskDone::Refused);
        assert!(!disk.dir(SNAP).exists(RECEIVED_SNAPSHOT).unwrap());
        // Whole, but not the snapshot named, or not all of it.
        write(&mut store, &file);
        assert_eq!(install(&mut store, 41, len), DiskDone::Refused);
        write(&mut store, &file);
        assert_eq!(install(&mut store, 40, len - 1), DiskDone::Refused);
        // Nothing was received at all.
        assert_eq!(install(&mut store, 40, len), DiskDone::Refused);
        // Larger than any snapshot the store would read.
        let far = DiskOp::SnapWrite {
            offset: DEFAULT_MAX_SNAPSHOT_BYTES + SNAPSHOT_HEADER as u64,
            bytes: Bytes::from_static(b"x"),
        };
        assert_eq!(store.run(far), DiskDone::Refused);
        assert_eq!(store.stats().refused, 5);
        // Whole and as named: it takes its place among the snapshots, and
        // outlives a crash.
        write(&mut store, &file);
        assert_eq!(install(&mut store, 40, len), DiskDone::Done);
        assert_eq!(store.stats().installed, 1);
        drop(store);
        disk.crash();
        {
            use zr_core::SnapshotStore;
            let mut snapshots = FileSnapshotStore::new(disk.dir(SNAP)).unwrap();
            assert_eq!(snapshots.latest().unwrap(), Some((Lsn(40), payload)));
        }
        // What a transfer cut short leaves behind goes at the next start.
        let (mut store, _, _) = boot(&disk);
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        write(&mut store, &file[..600]);
        drop(store);
        assert!(disk.dir(SNAP).exists(RECEIVED_SNAPSHOT).unwrap());
        let (mut store, _, _) = boot(&disk);
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        assert!(!disk.dir(SNAP).exists(RECEIVED_SNAPSHOT).unwrap());
    }

    #[test]
    fn a_shape_takes_the_larger_of_4096_bytes_and_what_the_device_aligns_to() {
        assert_eq!(Shape::unit_for(1), 4096);
        assert_eq!(Shape::unit_for(512), 4096);
        assert_eq!(Shape::unit_for(8192), 8192);
        assert!(Shape::new(5000, 12, SECRET, 9).is_none());
        assert!(Shape::new(4096, MIN_SEGMENT_UNITS - 1, SECRET, 9).is_none());
        assert!(Shape::new(4096, MAX_SEGMENT_UNITS + 1, SECRET, 9).is_none());
        let shape = Shape::new(8192, 12, SECRET, 9).unwrap();
        assert_eq!(shape.unit(), 8192);
        assert_eq!(shape.segment_units(), 12);
        assert_eq!(shape.segment_bytes(), 12 * 8192);
        assert_eq!(segment_of(&segment_file(7)), Some(7));
        assert_eq!(segment_of("00000000000000000007.batch"), None);
    }

    #[test]
    fn a_start_where_a_write_may_rewrite_more_than_a_unit_is_refused_and_writes_nothing() {
        // A unit is at least the write unit of the files it is made for,
        // and no unit is made for one over 64 KiB.
        for write_unit in [1, 512, 4096, 16384, 65536] {
            assert!(Shape::unit_for(write_unit) as usize >= write_unit);
            assert!(Shape::new(Shape::unit_for(write_unit), 12, SECRET, 9).is_some());
        }
        assert!(Shape::new(Shape::unit_for(1 << 17), 12, SECRET, 9).is_none());
        // The first start, with the write unit not known, goes on as it
        // always has.
        let disk = formatted(19);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 3, b"unit");
        drop(store);
        let log = file_bytes(&disk, 1);
        let meta = disk.read_file(META, SUPERBLOCK_NAME).unwrap();
        let stats = disk.stats();
        disk.set_write_unit(16384);
        let Err(e) = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(16)) else {
            panic!("a start went on where a write may rewrite four units");
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let why = e
            .get_ref()
            .and_then(|e| e.downcast_ref::<WriteUnitTooLarge>());
        assert_eq!(
            why,
            Some(&WriteUnitTooLarge {
                write_unit: 16384,
                unit: 4096
            })
        );
        let after = disk.stats();
        assert_eq!(
            (after.writes, after.syncs, after.dir_syncs),
            (stats.writes, stats.syncs, stats.dir_syncs)
        );
        assert_eq!(file_bytes(&disk, 1), log);
        assert_eq!(disk.read_file(META, SUPERBLOCK_NAME).unwrap(), meta);
        // At the unit and below it, the start goes on as before.
        for write_unit in [4096, 512] {
            disk.set_write_unit(write_unit);
            let (_, found, _) = boot(&disk);
            assert_eq!(report(&found), want(&frames));
        }
    }

    #[test]
    fn appends_fill_segment_after_segment_and_a_start_finds_what_the_store_knew() {
        let disk = formatted(11);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 8, b"roll");
        // A segment of twelve units holds three batches of one unit: after
        // its header, a mark, the frame and the mark that covers it for
        // each, and then no room for a fourth.
        assert_eq!(place(&store, 1), (1, 2, 1));
        assert_eq!(place(&store, 3), (1, 8, 1));
        assert_eq!(place(&store, 4), (2, 2, 1));
        assert_eq!(place(&store, 8), (3, 5, 1));
        let counters = store.counters().clone();
        assert_eq!(counters.frames, 8);
        assert_eq!(counters.frame_writes, 8);
        assert_eq!(counters.marks_at_head, 8);
        // One after each frame, and one to end each of the two segments
        // that filled.
        assert_eq!(counters.marks_alone, 10);
        assert_eq!(counters.append_syncs, 18);
        // Only the first segment was not made ahead.
        assert_eq!(counters.waited_for_segment, 1);
        assert_eq!(counters.prepared, 3);
        for (k, frame) in frames.iter().enumerate() {
            let first = k as u64 + 1;
            assert_eq!(
                store.run(DiskOp::Read { first }),
                DiskDone::Read(Some(frame.clone()))
            );
        }
        let knew = fingerprint(&store);
        drop(store);
        disk.crash();
        let (store, found, stats) = boot_n(&disk, 12);
        assert_eq!(stats, BootStats::default());
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(store.counters().start_steps, 0);
        assert_eq!(fingerprint(&store), knew);
    }

    #[test]
    fn a_cut_inside_a_segment_at_its_start_and_of_the_whole_log_each_leave_a_log_that_goes_on() {
        let disk = formatted(12);
        let (mut store, _, _) = boot_n(&disk, 12);
        let mut frames = append(&mut store, 8, b"cut");
        let names = |disk: &SimDisk| disk.dir(LOG).list().unwrap().len();
        // Inside the last segment: batch 8 goes, and two marks stand where
        // its frame did.
        assert_eq!(store.run(DiskOp::Truncate { after: 7 }), DiskDone::Done);
        assert_eq!(store.stats().removed, 1);
        frames.truncate(7);
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
        assert_eq!(store.run(DiskOp::Read { first: 8 }), DiskDone::Read(None));
        extend(&mut store, &mut frames, 1, b"again");
        assert_eq!(place(&store, 8), (3, 8, 1));
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
        // At the start of a segment: the segment goes whole, and the file
        // made ahead before it.
        assert_eq!(names(&disk), 4);
        assert_eq!(store.run(DiskOp::Truncate { after: 6 }), DiskDone::Done);
        assert_eq!(store.stats().removed, 3);
        assert_eq!(names(&disk), 2);
        frames.truncate(6);
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
        extend(&mut store, &mut frames, 2, b"third");
        assert_eq!(place(&store, 7), (3, 2, 1));
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
        // Into an earlier segment: the later ones go, and what is appended
        // next finds no room after the marks and starts the second anew.
        assert_eq!(store.run(DiskOp::Truncate { after: 2 }), DiskDone::Done);
        assert_eq!(names(&disk), 1);
        frames.truncate(2);
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
        extend(&mut store, &mut frames, 2, b"fourth");
        assert_eq!(place(&store, 3), (2, 2, 1));
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
        // Of everything: no file is left, and the log starts anew.
        assert_eq!(store.run(DiskOp::Truncate { after: 0 }), DiskDone::Done);
        assert_eq!(names(&disk), 0);
        frames.clear();
        assert!(agrees(&disk, 12, &store).batches.is_empty());
        extend(&mut store, &mut frames, 4, b"anew");
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
        drop(store);
        disk.crash();
        let (_, found, stats) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert_eq!(stats, BootStats::default());
    }

    #[test]
    fn a_release_of_several_segments_syncs_each_once_and_the_directory_once() {
        let disk = formatted(15);
        // Three batches to a segment: the first nine fill three.
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 10, b"release");
        let header = check_batch(&frames[8]).unwrap();
        let state = released(&header);
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        let before = disk.stats_in(LOG);
        assert_eq!(store.run(DiskOp::Release { upto: 9 }), DiskDone::Done);
        let after = disk.stats_in(LOG);
        // Each of the three emptied with a sync of its own, and all three
        // removed with one sync of the directory.
        assert_eq!(after.syncs - before.syncs, 3);
        assert_eq!(after.dir_syncs - before.dir_syncs, 1);
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames[9..]));
        drop(store);
        disk.crash();
        let (_, found, stats) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames[9..]));
        assert_eq!(stats.leftovers, 0);
    }

    #[test]
    fn a_release_hides_batches_at_once_and_removes_the_segments_that_hold_nothing_later() {
        let disk = formatted(13);
        let (mut store, _, _) = boot_n(&disk, 12);
        let mut frames = append(&mut store, 8, b"release");
        // Through 4: the first segment goes. The second stays for 5 and 6,
        // and 4 in it is hidden.
        release(&mut store, &frames, 4);
        assert_eq!(store.stats().released, 4);
        assert_eq!(disk.dir(LOG).list().unwrap().len(), 3);
        assert_eq!(store.run(DiskOp::Read { first: 4 }), DiskDone::Read(None));
        assert_eq!(
            store.run(DiskOp::Read { first: 5 }),
            DiskDone::Read(Some(frames[4].clone()))
        );
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames[4..]));
        // Through the end: every segment goes, and only the file made
        // ahead is left.
        release(&mut store, &frames, 8);
        assert_eq!(store.stats().released, 8);
        assert_eq!(disk.dir(LOG).list().unwrap(), vec![segment_file(4)]);
        assert!(agrees(&disk, 12, &store).batches.is_empty());
        // The log goes on from there, in that file.
        extend(&mut store, &mut frames, 2, b"on");
        assert_eq!(place(&store, 9), (4, 2, 1));
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames[8..]));
        drop(store);
        disk.crash();
        let (_, found, stats) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames[8..]));
        assert_eq!(stats, BootStats::default());
    }

    #[test]
    fn a_batch_that_does_not_follow_is_refused_until_the_log_is_released_whole() {
        let disk = formatted(14);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 2, b"gone");
        let (far, _) = frame(30, 7, b"far");
        let op = || DiskOp::Append {
            first: 30,
            frame: far.clone(),
        };
        // Refused, and the store stops as it does after a failed write.
        assert_eq!(store.run(op()), DiskDone::Failed);
        assert!(store.stopped());
        drop(store);
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        // A log released whole holds no position: it takes any.
        release(&mut store, &frames, 2);
        assert_eq!(store.run(op()), DiskDone::Done);
        let found = agrees(&disk, 12, &store);
        assert_eq!(found_as(&found), vec![(30, true, true)]);
    }

    #[test]
    fn a_segment_header_that_is_lost_is_written_again_at_a_start_and_nothing_else_is_written_over()
    {
        let disk = formatted(15);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 5, b"header");
        let knew = fingerprint(&store);
        drop(store);
        assert!(disk.corrupt(LOG, &segment_file(2), 10, 0x40));
        disk.record_rewrites();
        let (store, found, stats) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats, BootStats::default());
        assert_eq!(store.counters().start_steps, 1);
        assert_eq!(fingerprint(&store), knew);
        let rewrites = disk.take_rewrites();
        assert!(!rewrites.is_empty());
        for (dir, name, span) in rewrites {
            assert_eq!((dir.as_str(), name), (LOG, segment_file(2)));
            assert!(span.end <= UNIT, "a write over {span:?}");
        }
        drop(store);
        // The second start has nothing to do.
        let (store, _, _) = boot_n(&disk, 12);
        assert_eq!(store.counters().start_steps, 0);
        assert_eq!(fingerprint(&store), knew);
        assert!(disk.take_rewrites().is_empty());
    }

    #[test]
    fn a_lost_segment_header_written_again_after_a_run_the_file_before_left_loose_names_the_first_position_of_its_batch()
     {
        // Segments of eight units hold one batch each. The fourth batch
        // loses its header, the mark that covers it and the mark that ends
        // its segment: a run of units is left loose at the end of its file.
        // The fifth loses its header and the mark that covers it, and its
        // segment loses its header: only the mark at the head of the fifth
        // segment says where the fourth batch ends. The walk entered that
        // segment before the run ended, so the start writes no header
        // there; once both batches are written again, the next start
        // writes it with the fifth batch's position, and a start after
        // that has nothing to do.
        let disk = formatted(131);
        let (mut store, _, _) = boot_n(&disk, 8);
        let frames = append(&mut store, 6, b"loose");
        for first in 1..=6 {
            assert_eq!(place(&store, first), (first, 2, 1));
        }
        drop(store);
        for unit in [2, 3, 4] {
            assert!(disk.corrupt(LOG, &segment_file(4), unit * UNIT + 8, 0x01));
        }
        for unit in [2, 3] {
            assert!(disk.corrupt(LOG, &segment_file(5), unit * UNIT + 8, 0x01));
        }
        assert!(disk.corrupt(LOG, &segment_file(5), 10, 0x40));
        let in_its_header = |rewrites: &[(String, String, std::ops::Range<u64>)]| {
            rewrites
                .iter()
                .any(|(_, name, span)| *name == segment_file(5) && span.start < UNIT)
        };
        disk.record_rewrites();
        let (mut store, found, _) = boot_n(&disk, 8);
        let mut damaged: Vec<(u64, bool, bool)> = (1..=3).map(|k| (k, true, true)).collect();
        damaged.extend([(4, false, false), (5, false, false), (6, true, true)]);
        assert_eq!(found_as(&found), damaged);
        assert!(!in_its_header(&disk.take_rewrites()));
        for k in [3, 4] {
            let op = DiskOp::Replace {
                first: k as u64 + 1,
                frame: frames[k].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
        }
        drop(store);
        disk.take_rewrites();
        let (store, found, _) = boot_n(&disk, 8);
        assert!(in_its_header(&disk.take_rewrites()));
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
        let again = agrees(&disk, 8, &store);
        assert_eq!(report(&again), want(&frames));
    }

    #[test]
    fn a_first_segment_that_lost_its_header_and_its_first_batch_reports_that_batch_and_has_it_written_again()
     {
        let damaged = || {
            let disk = formatted(30);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 3, b"start");
            assert_eq!(place(&store, 1), (1, 2, 1));
            assert_eq!(place(&store, 2), (1, 5, 1));
            drop(store);
            // The header of the log's first segment, the mark at the head of
            // the first write, its frame and the mark that covers it: only
            // the superblock still says where the log starts, after 0.
            assert!(disk.corrupt(LOG, &segment_file(1), 2000, 0x01));
            for unit in 1..=3 {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            (disk, frames)
        };
        let (disk, frames) = damaged();
        let (mut store, found, _) = boot_n(&disk, 12);
        assert!(found.superblock.is_some());
        assert_eq!(
            found_as(&found),
            vec![(1, false, false), (2, true, true), (3, true, true)],
            "the start left out the batch at 1, which the store had answered"
        );
        let op = DiskOp::Replace {
            first: 1,
            frame: frames[0].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
        // The machine stops right after each step of the first start,
        // before the step is durable: the next start reports the same.
        for stop in 1.. {
            let (disk, _) = damaged();
            let first = SegmentStore::start(disk.dir(LOG), disk.dir(META), shape(12), Some(stop));
            if first.unwrap().is_some() {
                break;
            }
            disk.crash();
            let (_, found, _) = boot_n(&disk, 12);
            assert!(found.superblock.is_some(), "stop {stop}");
            assert_eq!(
                found_as(&found),
                vec![(1, false, false), (2, true, true), (3, true, true)],
                "stop {stop}"
            );
        }
    }

    #[test]
    fn a_first_file_that_lost_its_header_and_every_record_holds_the_positions_from_the_floor_to_the_next_files_first()
     {
        let damaged = || {
            let disk = formatted(60);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 5, b"start");
            assert_eq!(place(&store, 3), (1, 8, 1));
            assert_eq!(place(&store, 4), (2, 2, 1));
            drop(store);
            // The header of the log's first segment and every record in it
            // rot: no whole item lies before the second segment's header,
            // which says the log reaches 4 there. Only the superblock says
            // where the log starts, after 0.
            assert!(disk.corrupt(LOG, &segment_file(1), 2000, 0x01));
            for unit in 1..=10 {
                lose(&disk, 1, unit, Loss::Rot);
            }
            (disk, frames)
        };
        let want_found = vec![(1, false, false), (4, true, true), (5, true, true)];
        let (disk, frames) = damaged();
        for start in 0..2 {
            let (store, found, _) = boot_n(&disk, 12);
            assert!(found.superblock.is_some(), "start {start}");
            assert_eq!(
                found_as(&found),
                want_found,
                "start {start}: the batches at 1 to 3, which the store had answered, left out"
            );
            drop(store);
            disk.crash();
        }
        // The replica writes 1, 2 and 3 again from its peers.
        let (mut store, _, _) = boot_n(&disk, 12);
        for frame in &frames[..3] {
            let first = check_batch(frame).unwrap().first.0;
            let op = DiskOp::Replace {
                first,
                frame: frame.clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done, "the repair of {first}");
        }
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
        // The machine stops right after each step of the first start: the
        // next start reports the same.
        for stop in 1.. {
            let (disk, _) = damaged();
            let first = SegmentStore::start(disk.dir(LOG), disk.dir(META), shape(12), Some(stop));
            if first.unwrap().is_some() {
                break;
            }
            disk.crash();
            let (_, found, _) = boot_n(&disk, 12);
            assert!(found.superblock.is_some(), "stop {stop}");
            assert_eq!(found_as(&found), want_found, "stop {stop}");
        }
    }

    #[test]
    fn a_start_beside_a_superblock_it_cannot_trust_never_reports_a_log_that_starts_after_a_batch_it_held()
     {
        let disk = formatted(33);
        let (mut store, _, _) = boot_n(&disk, 12);
        append(&mut store, 3, b"start");
        drop(store);
        // The damage of the test before, and both copies of the superblock
        // damaged so it cannot be trusted: nothing says where the log starts.
        // A log that starts at 2 would be taken as one released through 1,
        // past the snapshot the replica restores from; one that is lost is
        // recovered from peers. The first start remakes generation 0, so the
        // second start cannot trust it either.
        assert!(disk.corrupt(LOG, &segment_file(1), 2000, 0x01));
        for unit in 1..=3 {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        damage_superblock(&disk);
        for start in 0..2 {
            let (_, found, _) = boot_n(&disk, 12);
            assert!(found.superblock.is_none(), "start {start}");
            assert!(
                found.batches.first().is_none_or(|b| b.first == 1),
                "start {start} reported a log that starts after a batch it held: {:?}",
                firsts(&found)
            );
        }
    }

    #[test]
    fn a_segment_that_lost_its_header_after_one_that_lost_its_last_batch_and_its_end_still_starts_and_reports_that_batch()
     {
        let damaged = || {
            let disk = formatted(31);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 5, b"across");
            assert_eq!(place(&store, 3), (1, 8, 1));
            assert_eq!(place(&store, 4), (2, 2, 1));
            drop(store);
            // In the first segment, the mark at the head of the write of 3,
            // its frame, the mark that covers it and the mark that ends the
            // segment; then the second segment's header. The mark at the
            // head of the second segment's first write still says that 3
            // ended there.
            for unit in 7..=10 {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            assert!(disk.corrupt(LOG, &segment_file(2), 2000, 0x01));
            (disk, frames)
        };
        let want_found = vec![
            (1, true, true),
            (2, true, true),
            (3, false, false),
            (4, true, true),
            (5, true, true),
        ];
        // The machine stops right after each step of a start, before the
        // step is durable: the next start reports the same.
        for stop in 1.. {
            let (disk, _) = damaged();
            let first = SegmentStore::start(disk.dir(LOG), disk.dir(META), shape(12), Some(stop));
            if first.unwrap().is_some() {
                break;
            }
            disk.crash();
            let (_, found, _) = boot_n(&disk, 12);
            assert_eq!(found_as(&found), want_found, "stop {stop}");
        }
        let (disk, frames) = damaged();
        let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(12));
        let (mut store, found, _) =
            started.unwrap_or_else(|e| panic!("the start was refused: {e}"));
        assert_eq!(found_as(&found), want_found);
        let op = DiskOp::Replace {
            first: 3,
            frame: frames[2].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_log_that_lost_every_mark_and_the_header_of_its_first_frame_keeps_what_its_commit_point_covers()
     {
        let disk = formatted(32);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 3, b"committed");
        let last = check_batch(&frames[2]).unwrap();
        let state = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: last.last(),
            commit_chain_hash: last.hash(),
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        assert_eq!(place(&store, 1), (1, 2, 1));
        assert_eq!(place(&store, 3), (1, 8, 1));
        drop(store);
        // Every mark of the segment, and the header of the first frame:
        // the frames of 2 and 3 are whole, and the superblock says the log
        // reached 3 and was committed there.
        for unit in [1, 2, 3, 4, 6, 7, 9] {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, _) = boot_n(&disk, 12);
        let commit = found.superblock.as_ref().map(|sb| sb.commit_lsn);
        assert_eq!(commit, Some(last.last()));
        assert_eq!(
            found_as(&found),
            vec![(1, false, false), (2, true, true), (3, true, true)],
            "the start dropped batches its superblock's commit point covers"
        );
        let op = DiskOp::Replace {
            first: 1,
            frame: frames[0].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_start_whose_writes_at_an_open_end_failed_leaves_the_next_start_the_same_open_batch() {
        // The frame of 2 and the mark that covers it: the log's end is open,
        // and a start keeps 2 as a batch without a header.
        let open = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 2, b"open");
            assert_eq!(place(&store, 2), (1, 5, 1));
            drop(store);
            for unit in [5, 6] {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            (disk, frames)
        };
        // A write of that start fails, then the machine stops. Its answer
        // does not matter: the next start must find the same log, whatever
        // part of the first one's work reached the disk.
        let (disk, mut frames) = open(34);
        disk.fail_next_writes_in(LOG, 1);
        drop(SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(12)));
        disk.fail_next_writes_in(LOG, 0);
        disk.crash();
        let before = file_bytes(&disk, 1);
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, false, false)],
            "the start dropped the open batch an earlier start kept"
        );
        // A start at an open end writes nothing: the file is as it was.
        assert_eq!(file_bytes(&disk, 1), before);
        let op = DiskOp::Replace {
            first: 2,
            frame: frames[1].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        extend(&mut store, &mut frames, 1, b"closed");
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
        // The machine stops right after each step that start issues, before
        // the step is durable.
        for stop in 1.. {
            let (disk, frames) = open(35);
            let first = SegmentStore::start(disk.dir(LOG), disk.dir(META), shape(12), Some(stop));
            if first.unwrap().is_some() {
                break;
            }
            disk.crash();
            let (mut store, found, _) = boot_n(&disk, 12);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false)],
                "stop {stop}: the start dropped the open batch an earlier start kept"
            );
            let op = DiskOp::Replace {
                first: 2,
                frame: frames[1].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done, "stop {stop}");
        }
    }

    #[test]
    fn a_last_write_that_lost_every_unit_below_a_trusted_commit_point_is_kept_as_an_open_batch() {
        let disk = formatted(36);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 3, b"committed");
        let last = check_batch(&frames[2]).unwrap();
        let state = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: last.last(),
            commit_chain_hash: last.hash(),
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        assert_eq!(place(&store, 3), (1, 8, 1));
        drop(store);
        // The whole write of 3: the mark at its head, its frame and the
        // mark that covers it. The mark that covers 2 is whole, and the
        // superblock says the log reached 3 and was committed there.
        for unit in [7, 8, 9] {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, true, true), (3, false, false)],
            "the start dropped the units of a batch its superblock's commit point covers"
        );
        let op = DiskOp::Replace {
            first: 3,
            frame: frames[2].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_whole_frame_at_a_trusted_commit_point_after_an_open_end_closes_that_end_and_is_kept() {
        let disk = formatted(37);
        let (mut store, _, _) = boot_n(&disk, 16);
        let frames = append(&mut store, 4, b"closing");
        let last = check_batch(&frames[3]).unwrap();
        let state = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: last.last(),
            commit_chain_hash: last.hash(),
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        assert_eq!(place(&store, 3), (1, 8, 1));
        assert_eq!(place(&store, 4), (1, 11, 1));
        drop(store);
        // The frame of 3, the mark that covers it, the mark at the head of
        // the write of 4 and the mark that covers 4: the frame of 4 is the
        // one whole item after the last whole mark, and its last position
        // and chain hash are the commit point's.
        for unit in [8, 9, 10, 12] {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, _) = boot_n(&disk, 16);
        assert_eq!(
            found_as(&found),
            vec![
                (1, true, true),
                (2, true, true),
                (3, false, false),
                (4, true, true)
            ],
            "the start cleared a whole frame its superblock's commit point covers"
        );
        let op = DiskOp::Replace {
            first: 3,
            frame: frames[2].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 16);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_start_that_reports_no_batch_takes_the_first_batch_after_its_base() {
        let disk = formatted(39);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 2, b"empty");
        assert_eq!(store.run(DiskOp::Truncate { after: 1 }), DiskDone::Done);
        drop(store);
        // The header of the first segment, and the whole write of 1: only
        // the marks of the cut, which say the log ends at 1, are whole.
        assert!(disk.corrupt(LOG, &segment_file(1), 2000, 0x01));
        for unit in 1..=3 {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, _) = boot_n(&disk, 12);
        let base = found.superblock.as_ref().map_or(0, |sb| sb.base.0);
        assert_eq!(base, 0);
        if found.batches.is_empty() {
            // A log reported empty is one whose next batch is the first
            // after the base.
            let op = DiskOp::Append {
                first: 1,
                frame: frames[0].clone(),
            };
            assert_eq!(
                store.run(op),
                DiskDone::Done,
                "the start reported no batch and refused the first one"
            );
        } else {
            assert_eq!(found_as(&found), vec![(1, false, false)]);
            let op = DiskOp::Replace {
                first: 1,
                frame: frames[0].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
        }
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames[..1]));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_read_inside_a_run_of_batches_that_lost_their_headers_never_says_no_batch_starts_there() {
        let disk = formatted(40);
        let (mut store, _, _) = boot_n(&disk, 16);
        append(&mut store, 4, b"run");
        assert_eq!(place(&store, 2), (1, 5, 1));
        assert_eq!(place(&store, 3), (1, 8, 1));
        drop(store);
        // The frames of 2 and 3 and every mark between them, the copies of
        // their headers included: the start holds 2 and 3 as one batch
        // without a header, and cannot tell where 3 starts.
        for unit in 5..=9 {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, _) = boot_n(&disk, 16);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, false, false), (4, true, true)]
        );
        // A batch may start there: the store must not say none does, nor
        // fail as if the disk had.
        let read = store.run(DiskOp::Read { first: 3 });
        assert!(
            matches!(read, DiskDone::Read(Some(_))),
            "the store said no batch starts where it cannot tell: {read:?}"
        );
        // It gives no bytes: none it has can be vouched for as 3's.
        assert_eq!(read, DiskDone::Read(Some(Bytes::new())));
        // Past the log's last position no batch starts.
        assert_eq!(store.run(DiskOp::Read { first: 5 }), DiskDone::Read(None));
    }

    /// The park's directory, as the simulated disk names it.
    const PARKED: &str = "log/park";

    /// Puts `bytes` into the park as the file of the batch at `first`,
    /// durable with its name.
    fn park_raw(disk: &SimDisk, first: u64, bytes: &[u8]) {
        let dir = disk.dir(PARKED);
        let mut file = dir.create(&crate::batches::batch_file(first)).unwrap();
        file.write_at(0, bytes).unwrap();
        file.sync().unwrap();
        dir.sync().unwrap();
    }

    /// Parks the batch at `first` as the store parks one: `frame` after its
    /// record, or, for a batch whose header is lost, the record that says
    /// so.
    fn park_at(disk: &SimDisk, first: u64, frame: Option<&[u8]>) {
        park_raw(disk, first, &park::entry(frame));
    }

    /// The bytes of the park's file of the batch at `first`, if it has one.
    fn parked_bytes(disk: &SimDisk, first: u64) -> Option<Vec<u8>> {
        disk.read_file(PARKED, &crate::batches::batch_file(first))
    }

    /// The superblock of a replica that has committed and released
    /// everything up to `base`, where the chain hash is `hash`.
    fn based(base: u64, hash: u64) -> SuperblockState {
        SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(base),
            commit_chain_hash: hash,
            base: Lsn(base),
            base_chain_hash: hash,
            ..SuperblockState::default()
        }
    }

    /// Starts a store on segments of sixteen units, stopped right after it
    /// issued its step number `stop`, before the step is durable. Returns
    /// whether it got through before that.
    fn started(disk: &SimDisk, stop: u64) -> bool {
        let start = SegmentStore::start(disk.dir(LOG), disk.dir(META), shape(16), Some(stop));
        start.unwrap().is_some()
    }

    /// A release whose base falls inside a parked batch without a header
    /// keeps the positions after the base. The superblock that sets the
    /// base is durable before the file is named again after it, and a crash
    /// between leaves the file under a name at or below the base: the start
    /// names it again before it removes what was released, so the log goes
    /// on from the position after the base. That holds with the segments
    /// released before or by the superblock alone, with the new name made
    /// and the sync that would keep it failed, and wherever a start is
    /// stopped.
    #[test]
    fn a_release_inside_a_parked_run_without_a_header_keeps_what_follows_the_base() {
        // Batches 1 to 4 in the segments; in the park, a run without a
        // header from 5 to 8 and a whole batch at 9; and the superblock of a
        // release through 6, with nothing done after it.
        let parked = |seed: u64, released: bool| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 4, b"segments");
            if released {
                release(&mut store, &frames, 4);
            }
            let (nine, _) = frame(9, 0x9, b"parked");
            park_at(&disk, 5, None);
            park_at(&disk, 9, Some(&nine));
            let op = DiskOp::Superblock(based(6, 0x6));
            assert_eq!(store.run(op), DiskDone::Done);
            drop(store);
            disk.crash();
            (disk, nine)
        };
        let reported = |found: &Boot| found_as(found) == vec![(7, false, false), (9, true, true)];
        for (seed, released) in [(1590, true), (1591, false)] {
            let (disk, nine) = parked(seed, released);
            let (mut store, found, _) = boot(&disk);
            assert!(reported(&found), "{released}: {:?}", found_as(&found));
            assert_eq!(parked_bytes(&disk, 5), None, "{released}");
            assert_eq!(parked_bytes(&disk, 7), Some(park::entry(None)));
            let empty = DiskDone::Read(Some(Bytes::new()));
            assert_eq!(store.run(DiskOp::Read { first: 7 }), empty);
            assert_eq!(store.run(DiskOp::Read { first: 8 }), empty);
            let whole = DiskDone::Read(Some(nine.clone()));
            assert_eq!(store.run(DiskOp::Read { first: 9 }), whole);
            drop(store);
            disk.crash();
            let (_, found, _) = boot(&disk);
            assert!(
                reported(&found),
                "{released}, again: {:?}",
                found_as(&found)
            );
        }
        // The new name made, and the sync of the park that would keep it
        // failed: a crash keeps either name.
        for seed in 1592..1600 {
            let (disk, _) = parked(seed, true);
            let dir = disk.dir(PARKED);
            let (from, to) = (crate::batches::batch_file(5), crate::batches::batch_file(7));
            dir.rename(&from, &to).unwrap();
            disk.fail_next_dir_syncs_in(PARKED, 1);
            assert!(dir.sync().is_err());
            disk.crash();
            let (_, found, _) = boot(&disk);
            assert!(reported(&found), "seed {seed}: {:?}", found_as(&found));
        }
        // The machine stops right after each step a start issues, before
        // the step is durable.
        for stop in 0.. {
            let (disk, _) = parked(1600, false);
            let through = started(&disk, stop);
            disk.crash();
            let (_, found, _) = boot(&disk);
            assert!(reported(&found), "stop {stop}: {:?}", found_as(&found));
            if through {
                break;
            }
        }
        // The run without a header is the park's last file, so nothing says
        // where it ends: it is named after the base all the same.
        let disk = formatted(1601);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 4, b"segments");
        park_at(&disk, 5, None);
        let op = DiskOp::Superblock(based(6, 0x6));
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        for _ in 0..2 {
            let (_, found, _) = boot(&disk);
            assert_eq!(found_as(&found), vec![(7, false, false)]);
            assert_eq!(parked_bytes(&disk, 5), None);
            assert_eq!(parked_bytes(&disk, 7), Some(park::entry(None)));
            disk.crash();
        }
    }

    /// A parked batch without a header that ends at or below the base was
    /// released, and a start removes it: it empties the file and syncs it
    /// before the name goes. Wherever the start is stopped, a crash that
    /// brings the name back once the file was emptied brings back no bytes,
    /// and no start reports the batch.
    #[test]
    fn a_released_parked_run_without_a_header_is_emptied_before_it_goes_and_never_comes_back() {
        // Batches 1 to 4 in the segments, released; in the park, a run
        // without a header from 5 to 6 and a whole batch at 7; and the
        // superblock of a release of 6.
        let parked = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 4, b"segments");
            release(&mut store, &frames, 4);
            let (seven, _) = frame(7, 0x7, b"parked");
            park_at(&disk, 5, None);
            park_at(&disk, 7, Some(&seven));
            let op = DiskOp::Superblock(based(6, 0x6));
            assert_eq!(store.run(op), DiskDone::Done);
            drop(store);
            disk.crash();
            disk
        };
        let mut emptied = false;
        for stop in 0.. {
            let disk = parked(1610);
            let through = started(&disk, stop);
            disk.crash();
            let left = parked_bytes(&disk, 5).map_or(0, |bytes| bytes.len());
            if emptied {
                assert_eq!(left, 0, "stop {stop}: the run's bytes came back");
            }
            emptied |= left == 0;
            let (_, found, _) = boot(&disk);
            assert_eq!(found_as(&found), vec![(7, true, true)], "stop {stop}");
            assert_eq!(parked_bytes(&disk, 5), None, "stop {stop}");
            if through {
                break;
            }
        }
        assert!(emptied, "no start removed the run");
    }

    /// Between the segments' end and the park's first batch no batch
    /// starts, and a read there finds none. Inside a parked batch without a
    /// header a batch may start, and a read there finds one with no bytes it
    /// can vouch for, as a read inside such a batch in the segments does. A
    /// parked batch is read whole, by the store and by a reader, which goes
    /// on from the segments into the park.
    #[test]
    fn a_read_in_the_gap_before_the_park_finds_nothing_and_inside_a_parked_run_finds_no_bytes() {
        let disk = formatted(1620);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 4, b"segments");
        drop(store);
        // Positions 5 and 6 are a gap; 7 and 8 one batch; 9 to 11 a run
        // without a header; 12 a batch.
        let (seven, _) = batch(7, 0x7, &[&b"seven"[..], &b"eight"[..]]);
        let (twelve, _) = frame(12, 0xc, b"twelve");
        park_at(&disk, 7, Some(&seven));
        park_at(&disk, 9, None);
        park_at(&disk, 12, Some(&twelve));
        disk.crash();
        let (mut store, found, _) = boot(&disk);
        let mut wanted: Vec<(u64, bool, bool)> = (1..=4).map(|first| (first, true, true)).collect();
        wanted.extend([(7, true, true), (9, false, false), (12, true, true)]);
        assert_eq!(found_as(&found), wanted);
        let empty = Some(Bytes::new());
        let reads = [
            (5, None),
            (6, None),
            (7, Some(seven.clone())),
            (8, None),
            (9, empty.clone()),
            (10, empty.clone()),
            (11, empty),
            (12, Some(twelve.clone())),
            (13, None),
        ];
        for (first, expected) in reads {
            let got = store.run(DiskOp::Read { first });
            assert_eq!(got, DiskDone::Read(expected), "a read at {first}");
        }
        let mut reader = store.reader();
        assert_eq!(read(&mut reader, 1, 100).unwrap(), (records_of(&frames), 5));
        assert_eq!(read(&mut reader, 5, 10).unwrap(), (Vec::new(), 5));
        let parked = records_of(&[seven, twelve]);
        assert_eq!(read(&mut reader, 7, 2).unwrap(), (parked[..2].to_vec(), 9));
        assert!(matches!(
            read(&mut reader, 9, 1),
            Err(LogError::Corrupt { lsn: Lsn(9), .. })
        ));
        assert_eq!(
            read(&mut reader, 12, 10).unwrap(),
            (parked[2..].to_vec(), 13)
        );
    }

    /// A start removes the park's copies of batches the segments hold, as
    /// a removal that a crash cut short before its cut leaves them: whole,
    /// torn, or the park's last file with neither its record nor the header
    /// of its frame left, which says nothing of where it ends. Each is
    /// emptied before its name goes, wherever the start is stopped. Where
    /// the segments end in a write torn at the first position of a parked
    /// batch, as a move back that a crash cut short leaves them, the parked
    /// batch is reported in its place, the segments are not written, and a
    /// read and a reader find the parked batch.
    #[test]
    fn a_start_removes_parked_copies_and_reports_a_parked_batch_over_a_torn_write_at_its_first() {
        // Copies of 4, torn and without its record, and of 5 and 6, whole,
        // below a parked batch at 8.
        let copies = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 6, b"segments");
            drop(store);
            let torn = [&[0; 512][..], &frames[3][..frames[3].len() - 1]].concat();
            park_raw(&disk, 4, &torn);
            park_at(&disk, 5, Some(&frames[4]));
            park_at(&disk, 6, Some(&frames[5]));
            let (eight, _) = frame(8, 0x8, b"parked");
            park_at(&disk, 8, Some(&eight));
            disk.crash();
            (disk, frames, eight)
        };
        let mut wanted: Vec<(u64, bool, bool)> = (1..=6).map(|first| (first, true, true)).collect();
        wanted.push((8, true, true));
        for stop in 0.. {
            let (disk, frames, eight) = copies(1630);
            let through = started(&disk, stop);
            disk.crash();
            let (mut store, found, _) = boot(&disk);
            assert_eq!(found_as(&found), wanted, "stop {stop}");
            for first in 4..=6 {
                assert_eq!(parked_bytes(&disk, first), None, "stop {stop}: {first}");
            }
            let got = store.run(DiskOp::Read { first: 5 });
            assert_eq!(got, DiskDone::Read(Some(frames[4].clone())), "stop {stop}");
            let got = store.run(DiskOp::Read { first: 8 });
            assert_eq!(got, DiskDone::Read(Some(eight)), "stop {stop}");
            if through {
                break;
            }
        }
        // The park's last file is a copy of 6 that lost its record and the
        // header of its frame.
        for stop in 0.. {
            let disk = formatted(1631);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 6, b"segments");
            drop(store);
            park_at(&disk, 5, Some(&frames[4]));
            let lost = [&[0x33; 512][..], &frames[5][..20]].concat();
            park_raw(&disk, 6, &lost);
            disk.crash();
            let through = started(&disk, stop);
            disk.crash();
            let (_, found, _) = boot(&disk);
            assert_eq!(report(&found), want(&frames), "stop {stop}");
            assert!(found.batches.iter().all(|b| b.intact), "stop {stop}");
            for first in 5..=6 {
                assert_eq!(parked_bytes(&disk, first), None, "stop {stop}: {first}");
            }
            if through {
                break;
            }
        }
        // The frame of 2 and the mark that covers it are lost: the segments
        // end in a batch without a header at 2, which the park holds whole.
        let disk = formatted(1632);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 2, b"moved back");
        assert_eq!(place(&store, 2), (1, 5, 1));
        drop(store);
        for unit in [5, 6] {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        park_at(&disk, 2, Some(&frames[1]));
        disk.crash();
        let before = file_bytes(&disk, 1);
        for _ in 0..2 {
            let (mut store, found, _) = boot_n(&disk, 12);
            assert_eq!(report(&found), want(&frames));
            assert!(found.batches.iter().all(|b| b.intact));
            let got = store.run(DiskOp::Read { first: 2 });
            assert_eq!(got, DiskDone::Read(Some(frames[1].clone())));
            let mut reader = store.reader();
            assert_eq!(read(&mut reader, 1, 2).unwrap(), (records_of(&frames), 3));
            drop(store);
            disk.crash();
        }
        assert_eq!(file_bytes(&disk, 1), before);
        assert_eq!(parked_bytes(&disk, 2), Some(park::entry(Some(&frames[1]))));
    }

    /// A parked frame that is whole under a zero header-copy sector is reported
    /// intact without rewriting its file in place (`recorded == 0`). A torn
    /// temporary `.part` file from an append cut short is removed and counted
    /// as dropped, wherever the start is stopped.
    #[test]
    fn a_start_records_a_whole_parked_frame_and_drops_a_torn_last_one_without_a_record() {
        let parked = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 4, b"segments");
            drop(store);
            let (seven, _) = frame(7, 0x7, b"unrecorded");
            let (nine, _) = frame(9, 0x9, b"torn");
            let raw_seven = [&[0; 512][..], &seven[..]].concat();
            park_raw(&disk, 7, &raw_seven);
            let dir = disk.dir(PARKED);
            let mut part = dir.create(&crate::batches::part_file(9)).unwrap();
            part.write_at(0, &[&[0; 512][..], &nine[..nine.len() - 1]].concat())
                .unwrap();
            part.sync().unwrap();
            drop(part);
            dir.sync().unwrap();
            disk.crash();
            (disk, seven, raw_seven)
        };
        let mut wanted: Vec<(u64, bool, bool)> = (1..=4).map(|first| (first, true, true)).collect();
        wanted.push((7, true, true));
        for stop in 0.. {
            let (disk, seven, raw_seven) = parked(1640);
            let through = started(&disk, stop);
            disk.crash();
            let (mut store, found, stats) = boot(&disk);
            assert_eq!(found_as(&found), wanted, "stop {stop}");
            assert_eq!(stats.recorded, 0, "stop {stop}");
            assert_eq!(parked_bytes(&disk, 7), Some(raw_seven), "stop {stop}");
            assert_eq!(parked_bytes(&disk, 9), None, "stop {stop}");
            assert!(
                !disk
                    .dir(PARKED)
                    .exists(&crate::batches::part_file(9))
                    .unwrap(),
                "stop {stop}"
            );
            let got = store.run(DiskOp::Read { first: 7 });
            assert_eq!(got, DiskDone::Read(Some(seven)), "stop {stop}");
            if through {
                break;
            }
        }
    }

    /// A parked batch that starts inside a batch of the segments and ends
    /// past them is a file no crash leaves: the start is refused, with
    /// nothing changed.
    #[test]
    fn a_parked_batch_that_starts_inside_a_batch_of_the_segments_and_ends_past_them_is_refused() {
        let disk = formatted(1650);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 2, b"segments");
        let parent = check_batch(&frames[1]).unwrap().hash();
        let (three, _) = batch(3, parent, &[&b"three"[..], &b"four"[..]]);
        let op = DiskOp::Append {
            first: 3,
            frame: three,
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        let (four, _) = batch(4, 0x4, &[&b"four"[..], &b"five"[..]]);
        park_at(&disk, 4, Some(&four));
        disk.crash();
        let before = file_bytes(&disk, 1);
        let refused = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(16));
        let kind = refused.err().map(|e| e.kind());
        assert_eq!(kind, Some(io::ErrorKind::InvalidData));
        assert_eq!(file_bytes(&disk, 1), before);
        assert_eq!(parked_bytes(&disk, 4), Some(park::entry(Some(&four))));
    }

    /// `Truncate` drains chaining parked entries at or below `after` whole,
    /// empties parked entries above `after` highest first (so every crash
    /// leaves a prefix and a failed sync never revives one), and cuts the
    /// segments only once the parked entries above `after` are durable-gone.
    #[test]
    fn a_truncate_drains_chaining_parked_batches_and_cuts_above_highest_first() {
        // Case 1: drain all chaining parked entries at the head (declare case).
        let disk = formatted(1660);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 6, b"drain");
        assert_eq!(
            store.run(DiskOp::Remove { first: 2, last: 2 }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: frames[1].clone(),
            }),
            DiskDone::Done
        );
        assert!(parked_bytes(&disk, 3).is_some());
        assert_eq!(store.run(DiskOp::Truncate { after: 6 }), DiskDone::Done);
        for first in 3..=6 {
            assert_eq!(parked_bytes(&disk, first), None);
        }
        assert_eq!(store.counters().park_entries, 0);
        assert_eq!(store.counters().park_bytes, 0);
        assert_eq!(store.counters().park_oldest_age, 0);
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));

        // Case 2: drain 3..=4 and truncate 5..=6 (highest first) across stops.
        let setup_mid = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 6, b"cut");
            assert_eq!(
                store.run(DiskOp::Remove { first: 2, last: 2 }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 2,
                    frame: frames[1].clone(),
                }),
                DiskDone::Done
            );
            drop(store);
            disk.crash();
            (disk, frames)
        };
        for stop in 0.. {
            let (disk, frames) = setup_mid(1711);
            let (mut store, _, _) = boot_n(&disk, 12);
            let mut pending = store.begin(DiskOp::Truncate { after: 4 });
            let mut finished = false;
            for _ in 0..stop {
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done, "stop {stop}");
                    finished = true;
                    break;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            drop(store);
            disk.crash();
            let (_, found, _) = boot_n(&disk, 12);
            let len = found.batches.len();
            assert!((4..=6).contains(&len), "stop {stop}: len {len}");
            assert_eq!(report(&found), want(&frames[..len]), "stop {stop}");
            if finished {
                assert_eq!(len, 4, "final stop {stop}");
                for first in 3..=6 {
                    assert_eq!(parked_bytes(&disk, first), None, "stop {stop}");
                }
                break;
            }
        }

        // Case 3: truncate below segments' end removes parked entries before
        // cutting segments, so every crash leaves a prefix.
        for stop in 0.. {
            let disk = formatted(1712);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 6, b"below");
            assert_eq!(
                store.run(DiskOp::Remove { first: 4, last: 4 }),
                DiskDone::Done
            );
            let mut pending = store.begin(DiskOp::Truncate { after: 2 });
            let mut finished = false;
            for _ in 0..stop {
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done, "stop {stop}");
                    finished = true;
                    break;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            drop(store);
            disk.crash();
            let (_, found, _) = boot_n(&disk, 12);
            let got: Vec<u64> = found.batches.iter().map(|b| b.first).collect();
            let valid = [
                vec![1, 2],
                vec![1, 2, 3],
                vec![1, 2, 3, 5],
                vec![1, 2, 3, 5, 6],
            ];
            assert!(valid.contains(&got), "stop {stop}: non-prefix {got:?}");
            if finished {
                assert_eq!(got, vec![1, 2]);
                assert_eq!(report(&found), want(&frames[..2]));
                break;
            }
        }

        // Case 4: failed park directory sync on Truncate never revives a batch.
        for seed in 1713..1717 {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 2, b"seg");
            drop(store);
            for at in [5, 6] {
                let (f, _) = frame(at, at, b"parked");
                park_at(&disk, at, Some(&f));
            }
            disk.crash();
            let (mut store, _, _) = boot(&disk);
            disk.fail_next_dir_syncs_in(PARKED, 1);
            assert_eq!(store.run(DiskOp::Truncate { after: 2 }), DiskDone::Failed);
            drop(store);
            disk.crash();
            let (_, b1, _) = boot(&disk);
            let seen: Vec<u64> = b1.batches.iter().map(|b| b.first).collect();
            assert_eq!(seen, vec![1, 2], "seed {seed}");
            disk.crash();
            let (_, b2, _) = boot(&disk);
            let again: Vec<u64> = b2.batches.iter().map(|b| b.first).collect();
            assert_eq!(again, seen, "seed {seed}");
        }
    }

    /// `Release` across segments and park removes released entries emptied
    /// lowest first, renames a headerless parked run spanning `upto` to
    /// `upto + 1`, and never revives a removed batch after a failed sync.
    #[test]
    fn a_release_across_segments_and_park_renames_a_spanning_run_and_empties_leftovers() {
        let setup = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 2, b"seg");
            drop(store);
            let (four, _) = frame(4, 0x4, b"four");
            let (nine, _) = frame(9, 0x9, b"nine");
            park_at(&disk, 4, Some(&four));
            park_at(&disk, 5, None);
            park_at(&disk, 9, Some(&nine));
            disk.crash();
            let (mut store, _, _) = boot(&disk);
            assert_eq!(store.run(DiskOp::Superblock(based(6, 0x6))), DiskDone::Done);
            (disk, store, nine)
        };
        for stop in 0.. {
            let (disk, mut store, nine) = setup(1718);
            let mut pending = store.begin(DiskOp::Release { upto: 6 });
            let mut finished = false;
            for _ in 0..stop {
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done, "stop {stop}");
                    finished = true;
                    break;
                }
            }
            drop(store);
            disk.crash();
            let (mut after, found, _) = boot(&disk);
            assert_eq!(
                found_as(&found),
                vec![(7, false, false), (9, true, true)],
                "stop {stop}"
            );
            assert_eq!(parked_bytes(&disk, 4), None, "stop {stop}");
            assert_eq!(parked_bytes(&disk, 5), None, "stop {stop}");
            assert_eq!(
                parked_bytes(&disk, 7),
                Some(park::entry(None)),
                "stop {stop}"
            );
            assert_eq!(
                after.run(DiskOp::Read { first: 9 }),
                DiskDone::Read(Some(nine)),
                "stop {stop}"
            );
            if finished {
                break;
            }
        }
        // Failed park directory sync on Release never revives emptied leftovers.
        let disk = formatted(1719);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 2, b"seg");
        drop(store);
        let (four, _) = frame(4, 0x4, b"four");
        let (seven, _) = frame(7, 0x7, b"seven");
        park_at(&disk, 4, Some(&four));
        park_at(&disk, 7, Some(&seven));
        disk.crash();
        let (mut store, _, _) = boot(&disk);
        assert_eq!(store.run(DiskOp::Superblock(based(5, 0x5))), DiskDone::Done);
        disk.fail_next_dir_syncs_in(PARKED, 1);
        assert_eq!(store.run(DiskOp::Release { upto: 5 }), DiskDone::Failed);
        drop(store);
        disk.crash();
        let (_, b1, _) = boot(&disk);
        assert_eq!(found_as(&b1), vec![(7, true, true)]);
        disk.crash();
        let (_, b2, _) = boot(&disk);
        assert_eq!(found_as(&b2), vec![(7, true, true)]);
    }

    /// The store's counters report the park's current entry count, total
    /// file bytes, and oldest entry age in appends, resetting to zero once
    /// drained.
    #[test]
    fn segment_counters_track_park_entries_bytes_and_oldest_age() {
        let disk = formatted(1720);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 4, b"gauge");
        assert_eq!(store.counters().park_entries, 0);
        assert_eq!(store.counters().park_bytes, 0);
        assert_eq!(store.counters().park_oldest_age, 0);
        assert_eq!(
            store.run(DiskOp::Remove { first: 2, last: 2 }),
            DiskDone::Done
        );
        let expected_bytes = (512 + frames[2].len() as u64) + (512 + frames[3].len() as u64);
        assert_eq!(store.counters().park_entries, 2);
        assert_eq!(store.counters().park_bytes, expected_bytes);
        assert_eq!(store.counters().park_oldest_age, 0);
        // Append batch 2 at the segments' end: age grows by 1.
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: frames[1].clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(store.counters().park_entries, 2);
        assert_eq!(store.counters().park_oldest_age, 1);
        // Append batch 5 into the park: entry count and bytes grow, oldest age grows to 2.
        let (five, _) = frame(5, check_batch(&frames[3]).unwrap().hash(), b"five");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 5,
                frame: five.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(store.counters().park_entries, 3);
        assert_eq!(
            store.counters().park_bytes,
            expected_bytes + 512 + five.len() as u64
        );
        assert_eq!(store.counters().park_oldest_age, 2);
        // Draining resets all three gauge fields to zero.
        assert_eq!(store.run(DiskOp::Truncate { after: 5 }), DiskDone::Done);
        assert_eq!(store.counters().park_entries, 0);
        assert_eq!(store.counters().park_bytes, 0);
        assert_eq!(store.counters().park_oldest_age, 0);
    }

    /// A parked run without a header that spans the base keeps its bytes
    /// when renamed onto the position after the base even if a torn `.part`
    /// write lay at that position.
    #[test]
    fn a_release_rename_in_the_park_over_a_torn_last_write_keeps_the_renamed_run() {
        let parked = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 4, b"segments");
            release(&mut store, &frames, 4);
            let (seven, _) = frame(7, 0x7, b"torn");
            park_at(&disk, 5, None);
            let dir = disk.dir(PARKED);
            let mut part = dir.create(&crate::batches::part_file(7)).unwrap();
            part.write_at(0, &[&[0; 512][..], &seven[..seven.len() - 1]].concat())
                .unwrap();
            part.sync().unwrap();
            drop(part);
            dir.sync().unwrap();
            let op = DiskOp::Superblock(based(6, 0x6));
            assert_eq!(store.run(op), DiskDone::Done);
            drop(store);
            disk.crash();
            disk
        };
        let empty = DiskDone::Read(Some(Bytes::new()));
        for stop in 0.. {
            let disk = parked(1665);
            let through = started(&disk, stop);
            disk.crash();
            let (mut store, found, _) = boot(&disk);
            assert_eq!(found_as(&found), vec![(7, false, false)], "stop {stop}");
            assert_eq!(parked_bytes(&disk, 5), None, "stop {stop}");
            assert_eq!(
                parked_bytes(&disk, 7),
                Some(park::entry(None)),
                "stop {stop}"
            );
            assert_eq!(store.run(DiskOp::Read { first: 7 }), empty, "stop {stop}");
            assert_eq!(store.run(DiskOp::Read { first: 8 }), empty, "stop {stop}");
            drop(store);
            disk.crash();
            let (_, again, _) = boot(&disk);
            assert_eq!(
                found_as(&again),
                vec![(7, false, false)],
                "stop {stop} again"
            );
            if through {
                break;
            }
        }
    }

    /// When a parked batch with a header stands in for the segments' open
    /// last batch, reads inside or past it answer none (not unknown bytes),
    /// and a reader stops cleanly at the gap after it and reports damage at
    /// a later headerless parked batch by that batch's own position.
    #[test]
    fn reads_and_readers_past_a_parked_batch_hiding_an_open_end_report_nothing_there() {
        let disk = formatted(1666);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 1, b"first");
        let parent = check_batch(&frames[0]).unwrap().hash();
        let (two, _) = batch(2, parent, &[&b"two"[..], &b"three"[..]]);
        let op = DiskOp::Append {
            first: 2,
            frame: two.clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        let (_, at, units) = place(&store, 2);
        drop(store);
        for unit in [at, at + units] {
            assert!(disk.corrupt(LOG, &segment_file(1), u64::from(unit) * UNIT + 8, 0x01));
        }
        park_at(&disk, 2, Some(&two));
        park_at(&disk, 5, None);
        disk.crash();
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, true, true), (5, false, false)]
        );
        let empty = Some(Bytes::new());
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(two.clone()))
        );
        assert_eq!(store.run(DiskOp::Read { first: 3 }), DiskDone::Read(None));
        assert_eq!(store.run(DiskOp::Read { first: 4 }), DiskDone::Read(None));
        assert_eq!(
            store.run(DiskOp::Read { first: 5 }),
            DiskDone::Read(empty.clone())
        );
        assert_eq!(store.run(DiskOp::Read { first: 6 }), DiskDone::Read(empty));
        let mut reader = store.reader();
        let mut expected = records_of(&frames);
        expected.extend(records_of(&[two]));
        assert_eq!(read(&mut reader, 1, 10).unwrap(), (expected, 4));
        assert_eq!(read(&mut reader, 4, 1).unwrap(), (Vec::new(), 4));
        assert!(matches!(
            read(&mut reader, 5, 1),
            Err(LogError::Corrupt { lsn: Lsn(5), .. })
        ));
    }

    /// A removal whose range contains the first position of no batch in the
    /// segments or in the park answers done from memory with no write and
    /// no sync.
    #[test]
    fn a_removal_where_no_batch_starts_in_segments_or_park_does_no_write_and_no_sync() {
        let disk = formatted(1670);
        let (mut store, _, _) = boot(&disk);
        let first = append(&mut store, 1, b"one");
        let parent = check_batch(&first[0]).unwrap().hash();
        let (two, _) = batch(2, parent, &[&b"two"[..], &b"three"[..]]);
        let op = DiskOp::Append {
            first: 2,
            frame: two.clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        let (six, _) = frame(6, 0x6, b"six");
        park_at(&disk, 6, Some(&six));
        disk.crash();
        let (mut store, _, _) = boot(&disk);
        store.track_held();
        let _ = store.take_held();
        let before = disk.stats();
        for (lo, hi) in [(3, 3), (4, 5), (7, 9), (5, 3)] {
            let op = DiskOp::Remove {
                first: lo,
                last: hi,
            };
            assert_eq!(store.run(op), DiskDone::Done, "{lo}..={hi}");
        }
        let after = disk.stats();
        assert_eq!(
            (after.writes, after.syncs, after.dir_syncs),
            (before.writes, before.syncs, before.dir_syncs)
        );
        assert_eq!(store.stats().removed, 0);
        let held = store.take_held();
        assert!(held.contains(&Held::Between { first: 7, last: 9 }));
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(two))
        );
        assert_eq!(
            store.run(DiskOp::Read { first: 6 }),
            DiskDone::Read(Some(six))
        );
    }

    /// A removal in the middle parks every batch after it (whole, faulty
    /// with a header known from a mark's copy, and without a header) before
    /// cutting the segments, so every stop after every step keeps every
    /// batch outside the range and leaves each removed batch whole or gone.
    #[test]
    fn a_removal_in_the_middle_parks_every_batch_after_it_at_every_stop() {
        let setup = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 7, b"middle");
            let (s5, a5, _) = place(&store, 5);
            let (s6, a6, u6) = place(&store, 6);
            drop(store);
            // Corrupt batch 5's frame header, keeping its covering mark's copy.
            assert!(disk.corrupt(LOG, &segment_file(s5), u64::from(a5) * UNIT + 8, 0x01));
            // Corrupt batch 6's frame and covering mark, leaving it headerless.
            for unit in [a6, a6 + u6] {
                assert!(disk.corrupt(LOG, &segment_file(s6), u64::from(unit) * UNIT + 8, 0x01));
            }
            disk.crash();
            (disk, frames)
        };
        let (check_disk, check_frames) = setup(1671);
        let (_, init, _) = boot_n(&check_disk, 12);
        assert_eq!(
            found_as(&init),
            vec![
                (1, true, true),
                (2, true, true),
                (3, true, true),
                (4, true, true),
                (5, true, false),
                (6, false, false),
                (7, true, true),
            ]
        );
        let h5 = check_batch(&check_frames[4]).unwrap();
        for stop in 0.. {
            let (disk, frames) = setup(1672);
            let (mut store, _, _) = boot_n(&disk, 12);
            let mut pending = store.begin(DiskOp::Remove { first: 2, last: 3 });
            let mut finished = false;
            for _ in 0..stop {
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done, "stop {stop}");
                    finished = true;
                    break;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            drop(store);
            disk.crash();
            let (mut after, found, _) = boot_n(&disk, 12);
            let kept: Vec<(u64, bool, bool)> = found_as(&found)
                .into_iter()
                .filter(|(first, _, _)| !matches!(first, 2 | 3))
                .collect();
            assert_eq!(
                kept,
                vec![
                    (1, true, true),
                    (4, true, true),
                    (5, true, false),
                    (6, false, false),
                    (7, true, true),
                ],
                "stop {stop}"
            );
            let f5 = found.batches.iter().find(|b| b.first == 5).unwrap();
            assert_eq!(f5.header, Some(h5), "stop {stop}");
            for b in found.batches.iter().filter(|b| matches!(b.first, 2 | 3)) {
                assert!(b.intact, "stop {stop}: partial removed batch {}", b.first);
                assert_eq!(
                    b.header.map(|h| h.hash()),
                    Some(check_batch(&frames[b.first as usize - 1]).unwrap().hash()),
                    "stop {stop}"
                );
            }
            if finished {
                assert_eq!(found_as(&found), kept, "final stop {stop}");
                assert_eq!(after.run(DiskOp::Read { first: 2 }), DiskDone::Read(None));
                assert_eq!(after.run(DiskOp::Read { first: 3 }), DiskDone::Read(None));
                assert_eq!(
                    after.run(DiskOp::Read { first: 4 }),
                    DiskDone::Read(Some(frames[3].clone()))
                );
                assert_eq!(
                    after.run(DiskOp::Read { first: 7 }),
                    DiskDone::Read(Some(frames[6].clone()))
                );
                break;
            }
        }
        // Tail removal with nothing after it cuts without parking, and
        // park-only removal empties lowest first and leaves neighbours intact.
        let disk = formatted(1673);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 5, b"tail");
        assert_eq!(
            store.run(DiskOp::Remove { first: 4, last: 5 }),
            DiskDone::Done
        );
        assert_eq!(store.stats().removed, 2);
        drop(store);
        let (seven, _) = frame(7, 0x7, b"seven");
        let (eight, _) = frame(8, 0x8, b"eight");
        let (nine, _) = frame(9, 0x9, b"nine");
        let (eleven, _) = frame(11, 0xb, b"eleven");
        for (at, bytes) in [(7, &seven), (8, &eight), (9, &nine), (11, &eleven)] {
            park_at(&disk, at, Some(bytes));
        }
        disk.crash();
        let (mut store, _, _) = boot(&disk);
        assert_eq!(
            store.run(DiskOp::Remove { first: 8, last: 10 }),
            DiskDone::Done
        );
        assert_eq!(store.stats().removed, 2);
        assert_eq!(parked_bytes(&disk, 8), None);
        assert_eq!(parked_bytes(&disk, 9), None);
        assert_eq!(
            store.run(DiskOp::Read { first: 3 }),
            DiskDone::Read(Some(frames[2].clone()))
        );
        assert_eq!(
            store.run(DiskOp::Read { first: 7 }),
            DiskDone::Read(Some(seven))
        );
        assert_eq!(
            store.run(DiskOp::Read { first: 11 }),
            DiskDone::Read(Some(eleven))
        );
    }

    /// A removal whose range includes the start of a headerless run that
    /// extends past `last` removes the whole run and keeps every later
    /// readable batch.
    #[test]
    fn a_removal_over_a_run_without_a_header_past_last_takes_the_run_whole() {
        let disk = formatted(1674);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 5, b"run");
        drop(store);
        for unit in 5..=9 {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        disk.crash();
        let (mut store, found, _) = boot(&disk);
        assert_eq!(
            found_as(&found),
            vec![
                (1, true, true),
                (2, false, false),
                (4, true, true),
                (5, true, true),
            ]
        );
        assert_eq!(
            store.run(DiskOp::Remove { first: 2, last: 2 }),
            DiskDone::Done
        );
        assert_eq!(store.run(DiskOp::Read { first: 2 }), DiskDone::Read(None));
        assert_eq!(store.run(DiskOp::Read { first: 3 }), DiskDone::Read(None));
        assert_eq!(
            store.run(DiskOp::Read { first: 4 }),
            DiskDone::Read(Some(frames[3].clone()))
        );
        drop(store);
        disk.crash();
        let (_, after, _) = boot(&disk);
        assert_eq!(
            report(&after),
            want(&[frames[0].clone(), frames[3].clone(), frames[4].clone()])
        );
    }

    /// A removal left in doubt by a failed write, file sync, or directory
    /// sync in either the segments or the park never brings a batch back
    /// once a start did not find it.
    #[test]
    fn a_removal_left_in_doubt_by_a_failed_sync_never_brings_a_batch_back() {
        for seed in 1675..1683 {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 12);
            append(&mut store, 5, b"seg");
            drop(store);
            let (seven, _) = frame(7, 0x7, b"seven");
            let (eight, _) = frame(8, 0x8, b"eight");
            let (ten, _) = frame(10, 0xa, b"ten");
            park_at(&disk, 7, Some(&seven));
            park_at(&disk, 8, Some(&eight));
            park_at(&disk, 10, Some(&ten));
            disk.crash();
            let (mut store, _, _) = boot_n(&disk, 12);
            match seed % 4 {
                0 => disk.fail_next_dir_syncs_in(PARKED, 1),
                1 => disk.fail_next_syncs_in(PARKED, 1),
                2 => disk.fail_next_dir_syncs_in(LOG, 1),
                _ => disk.fail_next_syncs_in(LOG, 1),
            }
            let _ = store.run(DiskOp::Remove { first: 2, last: 8 });
            drop(store);
            disk.crash();
            let (_, first_boot, _) = boot_n(&disk, 12);
            let seen: BTreeSet<u64> = first_boot.batches.iter().map(|b| b.first).collect();
            assert!(seen.contains(&1) && seen.contains(&10), "seed {seed}");
            disk.crash();
            let (_, second_boot, _) = boot_n(&disk, 12);
            let again: BTreeSet<u64> = second_boot.batches.iter().map(|b| b.first).collect();
            assert_eq!(again, seen, "seed {seed}: a removed batch came back");
        }
        // Park-only removal with a failed park directory sync after emptying.
        for seed in 1683..1691 {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 2, b"seg");
            drop(store);
            for at in [5, 6, 8] {
                let (f, _) = frame(at, at, b"parked");
                park_at(&disk, at, Some(&f));
            }
            disk.crash();
            let (mut store, _, _) = boot(&disk);
            disk.fail_next_dir_syncs_in(PARKED, 1);
            assert_eq!(
                store.run(DiskOp::Remove { first: 5, last: 6 }),
                DiskDone::Failed
            );
            assert!(store.stopped());
            drop(store);
            disk.crash();
            let (_, first_boot, _) = boot(&disk);
            let seen: Vec<u64> = first_boot.batches.iter().map(|b| b.first).collect();
            assert_eq!(seen, vec![1, 2, 8], "seed {seed}");
            disk.crash();
            let (_, second_boot, _) = boot(&disk);
            let again: Vec<u64> = second_boot.batches.iter().map(|b| b.first).collect();
            assert_eq!(again, seen, "seed {seed}");
        }
    }

    /// Throughout every step of a removal in the middle, readers find every
    /// kept batch in the segments or the park and never in neither.
    #[test]
    fn a_reader_during_a_removal_in_the_middle_always_finds_every_kept_batch() {
        let disk = formatted(1692);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 6, b"reader");
        let expected = records_of(&frames);
        let mut primed_low = store.reader();
        let mut primed_high = store.reader();
        assert_eq!(
            read(&mut primed_low, 1, 1).unwrap(),
            (expected[..1].to_vec(), 2)
        );
        assert_eq!(
            read(&mut primed_high, 5, 1).unwrap(),
            (expected[4..5].to_vec(), 6)
        );
        let mut pending = store.begin(DiskOp::Remove { first: 2, last: 3 });
        let check = |r: &mut SegmentReader, step: usize| {
            for pos in [1usize, 4, 5, 6] {
                let got = read(r, pos as u64, 1).unwrap_or_else(|e| {
                    panic!("step {step}, pos {pos}: {e:?}");
                });
                assert_eq!(
                    got,
                    (expected[pos - 1..pos].to_vec(), pos as u64 + 1),
                    "step {step}, pos {pos}"
                );
            }
        };
        for step in 0.. {
            check(&mut primed_low, step);
            check(&mut primed_high, step);
            let mut fresh = store.reader();
            check(&mut fresh, step);
            if let Some(done) = store.step(&mut pending) {
                assert_eq!(done, DiskDone::Done);
                break;
            }
            if pending.waiting() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        check(&mut primed_low, usize::MAX);
        check(&mut primed_high, usize::MAX);
    }

    /// A removal in the middle whose cut would leave a headerless batch
    /// open before the gap is refused with nothing written and the store
    /// kept running.
    #[test]
    fn a_removal_in_the_middle_that_would_leave_an_open_headerless_end_is_refused() {
        let disk = formatted(1693);
        let (mut store, _, _) = boot_n(&disk, 24);
        append(&mut store, 4, b"open");
        let (_, a2, u2) = place(&store, 2);
        let (_, a3, u3) = place(&store, 3);
        drop(store);
        for unit in [a2, a2 + u2, a3, a3 + u3] {
            assert!(disk.corrupt(LOG, &segment_file(1), u64::from(unit) * UNIT + 8, 0x01));
        }
        disk.crash();
        let (mut store, found, _) = boot_n(&disk, 24);
        assert_eq!(
            found_as(&found),
            vec![
                (1, true, true),
                (2, false, false),
                (3, false, false),
                (4, true, true),
            ]
        );
        let before = disk.stats();
        assert_eq!(
            store.run(DiskOp::Remove { first: 3, last: 3 }),
            DiskDone::Refused
        );
        assert!(!store.stopped());
        let after = disk.stats();
        assert_eq!(
            (after.writes, after.syncs, after.dir_syncs),
            (before.writes, before.syncs, before.dir_syncs)
        );
    }

    /// Appends at the segments' end go to the segments even while the park
    /// holds entries above them; appends above parked entries go to the
    /// park; skipping into the gap before the park or overlapping a parked
    /// entry fails; and `Replace` and `Overwrite` repair parked entries.
    #[test]
    fn writes_above_a_parked_entry_go_to_the_park_and_appends_at_the_end_go_to_the_segments() {
        let setup = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let seg = append(&mut store, 2, b"seg");
            drop(store);
            let (three, h3) = frame(3, check_batch(&seg[1]).unwrap().hash(), b"three");
            let (four, h4) = frame(4, h3, b"four");
            let (five, h5) = frame(5, h4, b"five");
            let (six, h6) = frame(6, h5, b"six");
            let (seven, h7) = frame(7, h6, b"seven");
            let (eight, h8) = frame(8, h7, b"eight");
            let (nine, _) = frame(9, h8, b"nine");
            let bh6 = check_batch(&six).unwrap();
            park_at(&disk, 5, Some(&five));
            park_raw(&disk, 6, &park::entry_for(Some(&bh6), b"damaged"));
            park_at(&disk, 7, None);
            disk.crash();
            (disk, seg, [three, four, five, six, seven, eight, nine])
        };
        // Skipping position 3 in the gap before the park fails.
        {
            let (disk, _, rest) = setup(1694);
            let (mut store, _, _) = boot(&disk);
            let op = DiskOp::Append {
                first: 4,
                frame: rest[1].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Failed);
            assert!(store.stopped());
        }
        // Overlapping parked batch 5 from the segments' end fails.
        {
            let (disk, _, rest) = setup(1695);
            let (mut store, _, _) = boot(&disk);
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 3,
                    frame: rest[0].clone(),
                }),
                DiskDone::Done
            );
            let (overlap, _) = batch(
                4,
                check_batch(&rest[0]).unwrap().hash(),
                &[&b"a"[..], &b"b"[..]],
            );
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 4,
                    frame: overlap,
                }),
                DiskDone::Failed
            );
            assert!(store.stopped());
        }
        // Gap fill at 3 -> segments; appends at 8 and 9 -> park; repairs of
        // parked 6 and 7 in place; wrong header / overlapping overwrite in
        // park refused without stopping the store.
        let (disk, seg, rest) = setup(1696);
        let [three, four, five, six, seven, eight, nine] = rest;
        let (mut store, _, _) = boot(&disk);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 3,
                frame: three.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(parked_bytes(&disk, 3), None);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 8,
                frame: eight.clone(),
            }),
            DiskDone::Done
        );
        assert!(parked_bytes(&disk, 8).is_some());
        assert_eq!(
            store.run(DiskOp::Append {
                first: 9,
                frame: nine.clone(),
            }),
            DiskDone::Done
        );
        assert!(parked_bytes(&disk, 9).is_some());
        // Replace parked faulty batch 6 with a mismatched batch fails; use
        // a separate check only for matching replace here, plus Overwrite
        // refusals that keep the store running.
        let (other_five, _) = frame(5, 0x55, b"other");
        assert_eq!(
            store.run(DiskOp::Overwrite {
                first: 5,
                frame: other_five,
            }),
            DiskDone::Refused
        );
        assert!(!store.stopped());
        let (wide_seven, _) = batch(
            7,
            check_batch(&six).unwrap().hash(),
            &[&b"seven"[..], &b"eight"[..]],
        );
        assert_eq!(
            store.run(DiskOp::Overwrite {
                first: 7,
                frame: wide_seven,
            }),
            DiskDone::Refused
        );
        assert!(!store.stopped());
        assert_eq!(
            store.run(DiskOp::Replace {
                first: 6,
                frame: six.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Overwrite {
                first: 7,
                frame: seven.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: 4,
                frame: four.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(parked_bytes(&disk, 4), None);
        drop(store);
        disk.crash();
        let (mut store, found, _) = boot(&disk);
        let mut all = seg;
        all.extend([three, four, five, six, seven, eight, nine]);
        assert_eq!(report(&found), want(&all));
        assert!(found.batches.iter().all(|b| b.intact));
        let mut reader = store.reader();
        assert_eq!(read(&mut reader, 1, 20).unwrap(), (records_of(&all), 10));
        // Crash right after the park append's first sync (before its record
        // and directory sync): the next start either drops it cleanly or
        // records the whole frame.
        let (ten, _) = frame(10, check_batch(&all[8]).unwrap().hash(), b"ten");
        let mut pending = store.begin(DiskOp::Append {
            first: 10,
            frame: ten.clone(),
        });
        assert!(store.step(&mut pending).is_none());
        drop(store);
        disk.crash();
        let (_, after, _) = boot(&disk);
        let mut with_ten = all.clone();
        with_ten.push(ten);
        assert!(report(&after) == want(&all) || report(&after) == want(&with_ten));
        assert!(after.batches.iter().all(|b| b.intact));
        // With no segments left after releasing through base 4 and batch 7
        // parked, appending at 6 is refused while appending at base + 1 (5)
        // succeeds in the segments.
        let disk = formatted(1697);
        let (mut store, _, _) = boot(&disk);
        let first_four = append(&mut store, 4, b"base");
        let h4 = check_batch(&first_four[3]).unwrap().hash();
        release(&mut store, &first_four, 4);
        drop(store);
        let (five, _) = frame(5, h4, b"five");
        let (six, _) = frame(6, 0x6, b"six");
        let (seven, _) = frame(7, 0x7, b"seven");
        park_at(&disk, 7, Some(&seven));
        disk.crash();
        {
            let (mut store, _, _) = boot(&disk);
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 6,
                    frame: six,
                }),
                DiskDone::Failed
            );
            assert!(store.stopped());
        }
        let (mut store, _, _) = boot(&disk);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 5,
                frame: five.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(parked_bytes(&disk, 5), None);
        assert_eq!(
            store.run(DiskOp::Read { first: 5 }),
            DiskDone::Read(Some(five))
        );
    }

    /// An overwrite of a headerless batch whose replacement needs more
    /// units than the old slot held succeeds (by cutting at the end or
    /// parking later batches in the middle), keeps every later batch across
    /// crashes at every step, and still refuses a frame reaching into the
    /// next batch.
    #[test]
    fn an_overwrite_that_needs_more_units_cuts_or_parks_and_keeps_later_batches() {
        let setup_mid = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 5, b"mid");
            let (s2, a2, u2) = place(&store, 2);
            drop(store);
            for unit in [a2, a2 + u2] {
                assert!(disk.corrupt(LOG, &segment_file(s2), u64::from(unit) * UNIT + 8, 0x01));
            }
            disk.crash();
            (disk, frames)
        };
        // A frame reaching into batch 3 is still refused with nothing changed.
        {
            let (disk, frames) = setup_mid(1698);
            let (mut store, _, _) = boot_n(&disk, 12);
            let parent = check_batch(&frames[0]).unwrap().hash();
            let (wide, _) = batch(2, parent, &[&b"a"[..], &b"b"[..]]);
            assert_eq!(
                store.run(DiskOp::Overwrite {
                    first: 2,
                    frame: wide,
                }),
                DiskDone::Refused
            );
            assert!(!store.stopped());
        }
        // A frame of 3 units written over a 1-unit headerless batch in the
        // middle parks batches 3..=5, cuts before 2, and appends the larger 2.
        for stop in 0.. {
            let (disk, frames) = setup_mid(1699);
            let (mut store, _, _) = boot_n(&disk, 12);
            let parent = check_batch(&frames[0]).unwrap().hash();
            let (big, big_hash) = frame(2, parent, &[8u8; 9000]);
            let mut pending = store.begin(DiskOp::Overwrite {
                first: 2,
                frame: big.clone(),
            });
            let mut finished = false;
            for _ in 0..stop {
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done, "stop {stop}");
                    assert_eq!(store.stats().overwritten, 1, "stop {stop}");
                    finished = true;
                    break;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            drop(store);
            disk.crash();
            let (mut after, found, _) = boot_n(&disk, 12);
            let neighbours: Vec<(u64, bool, bool)> = found_as(&found)
                .into_iter()
                .filter(|(first, _, _)| *first != 2)
                .collect();
            assert_eq!(
                neighbours,
                vec![
                    (1, true, true),
                    (3, true, true),
                    (4, true, true),
                    (5, true, true),
                ],
                "stop {stop}"
            );
            if let Some(b2) = found.batches.iter().find(|b| b.first == 2) {
                assert!(
                    b2.header.is_none() || (b2.intact && b2.header.unwrap().hash() == big_hash),
                    "stop {stop}: unexpected batch 2 {b2:?}"
                );
            }
            if finished {
                let mut expected = vec![frames[0].clone(), big.clone()];
                expected.extend_from_slice(&frames[2..]);
                assert_eq!(report(&found), want(&expected), "final stop {stop}");
                assert!(found.batches.iter().all(|b| b.intact));
                assert_eq!(
                    after.run(DiskOp::Read { first: 2 }),
                    DiskDone::Read(Some(big))
                );
                let mut reader = after.reader();
                assert_eq!(
                    read(&mut reader, 1, 10).unwrap(),
                    (records_of(&expected), 6)
                );
                break;
            }
        }
        // A frame larger than an entire segment still fails.
        {
            let (disk, frames) = setup_mid(1700);
            let (mut store, _, _) = boot_n(&disk, 12);
            let parent = check_batch(&frames[0]).unwrap().hash();
            let (huge, _) = frame(2, parent, &[7u8; 40_000]);
            assert_eq!(
                store.run(DiskOp::Overwrite {
                    first: 2,
                    frame: huge,
                }),
                DiskDone::Failed
            );
            assert!(store.stopped());
        }
    }

    /// Runs `store.begin_tidy()` pieces until none remain and returns how
    /// many pieces ran.
    fn drain_tidy(store: &mut SegmentStore) -> usize {
        let mut pieces = 0;
        while let Some(mut pending) = store.begin_tidy() {
            loop {
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done, "tidy piece {pieces}");
                    break;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            pieces += 1;
        }
        pieces
    }

    /// Parked batches stay parked while a gap, a parent mismatch, or damage
    /// blocks them, and move back into the segments once filled or repaired,
    /// without double-counting client appends.
    #[test]
    fn parked_batches_move_back_entry_by_entry_once_they_chain_onto_the_segments() {
        let disk = formatted(1701);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 6, b"drain");
        assert_eq!(
            store.run(DiskOp::Remove { first: 2, last: 3 }),
            DiskDone::Done
        );
        assert!(store.begin_tidy().is_none());
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: frames[1].clone(),
            }),
            DiskDone::Done
        );
        assert!(store.begin_tidy().is_none());
        assert_eq!(
            store.run(DiskOp::Append {
                first: 3,
                frame: frames[2].clone(),
            }),
            DiskDone::Done
        );
        let appended_before = store.stats().appended;
        let pieces = drain_tidy(&mut store);
        assert!(pieces > 0);
        assert_eq!(store.stats().appended, appended_before);
        for first in 4..=6 {
            assert_eq!(parked_bytes(&disk, first), None, "copy {first} left");
        }
        let found = agrees(&disk, 12, &store);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));

        // A faulty parked batch blocks the run behind it until repaired, and
        // a non-chaining parked batch never moves back.
        let disk = formatted(1702);
        let (mut store, _, _) = boot(&disk);
        let seg = append(&mut store, 2, b"head");
        drop(store);
        let h2 = check_batch(&seg[1]).unwrap().hash();
        let (three, h3) = frame(3, h2, b"three");
        let (four, _) = frame(4, h3, b"four");
        let bh3 = check_batch(&three).unwrap();
        park_raw(&disk, 3, &park::entry_for(Some(&bh3), b"corrupt"));
        park_at(&disk, 4, Some(&four));
        disk.crash();
        let (mut store, _, _) = boot(&disk);
        assert!(store.begin_tidy().is_none());
        assert_eq!(
            store.run(DiskOp::Replace {
                first: 3,
                frame: three.clone(),
            }),
            DiskDone::Done
        );
        assert!(drain_tidy(&mut store) > 0);
        let mut all = seg;
        all.extend([three, four]);
        assert_eq!(report(&agrees(&disk, 16, &store)), want(&all));

        let disk = formatted(1703);
        let (mut store, _, _) = boot(&disk);
        let seg = append(&mut store, 2, b"head");
        drop(store);
        let h2 = check_batch(&seg[1]).unwrap().hash();
        let (wrong, _) = frame(3, h2 ^ 1, b"wrong");
        park_at(&disk, 3, Some(&wrong));
        disk.crash();
        let (mut store, _, _) = boot(&disk);
        assert!(store.begin_tidy().is_none());
        assert!(parked_bytes(&disk, 3).is_some());
    }

    /// Appends do no un-park work even while parked entries can go back, a
    /// parked batch larger than 64 KiB moves in write pieces of at most
    /// 64 KiB interleaved with park appends, and readers see every batch
    /// throughout every piece.
    #[test]
    fn appends_do_no_unpark_work_and_large_unpark_writes_split_into_64_kib_pieces() {
        let disk = formatted(1704);
        let (mut store, _, _) = boot_n(&disk, 64);
        let first_two = append(&mut store, 2, b"small");
        let h2 = check_batch(&first_two[1]).unwrap().hash();
        let (big, h3) = frame(3, h2, &[0xabu8; 140_000]);
        let (four, h4) = frame(4, h3, b"four");
        let (five, h5) = frame(5, h4, b"five");
        let (six, _) = frame(6, h5, b"six");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 3,
                frame: big.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: 4,
                frame: four.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Remove { first: 2, last: 2 }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: first_two[1].clone(),
            }),
            DiskDone::Done
        );
        // Appending 5 goes to the park with no un-park work.
        assert_eq!(
            store.run(DiskOp::Append {
                first: 5,
                frame: five.clone(),
            }),
            DiskDone::Done
        );
        assert!(parked_bytes(&disk, 3).is_some());
        assert!(parked_bytes(&disk, 4).is_some());
        assert!(parked_bytes(&disk, 5).is_some());
        // One piece of 3 starts, then Append 6 goes to the park without
        // finishing 3.
        let mut p0 = store.begin_tidy().unwrap();
        while store.step(&mut p0).is_none() {
            if p0.waiting() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(parked_bytes(&disk, 3).is_some());
        assert_eq!(
            store.run(DiskOp::Append {
                first: 6,
                frame: six.clone(),
            }),
            DiskDone::Done
        );
        assert!(parked_bytes(&disk, 3).is_some());
        assert!(parked_bytes(&disk, 6).is_some());

        let mut all = first_two;
        all.extend([big, four, five, six]);
        let expected = records_of(&all);
        let mut reader = store.reader();
        let mut pieces_for_3 = 1usize;
        let mut total_pieces = 1usize;
        while let Some(mut pending) = store.begin_tidy() {
            let had_3 = parked_bytes(&disk, 3).is_some();
            loop {
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done, "piece {total_pieces}");
                    break;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            total_pieces += 1;
            if had_3 {
                pieces_for_3 += 1;
            }
            assert_eq!(
                read(&mut reader, 1, 10).unwrap(),
                (expected.clone(), 7),
                "reader at piece {total_pieces}"
            );
        }
        // 140 KiB batch + head mark takes >= 3 write pieces of <= 64 KiB,
        // plus frame sync, cover mark write, cover mark sync, and empty,
        // sync, and unlink before the file disappears from disk.
        assert!(
            pieces_for_3 >= 9,
            "expected chunked pieces for 140 KiB entry, got {pieces_for_3}"
        );
        for first in 3..=6 {
            assert_eq!(parked_bytes(&disk, first), None);
        }
        assert_eq!(report(&agrees(&disk, 64, &store)), want(&all));
    }

    /// A crash after every single piece of an un-park run (across segments,
    /// over a hidden open tail, or on a failed park directory sync) always
    /// reports every batch whole and exactly once.
    #[test]
    fn a_crash_at_every_piece_of_an_unpark_run_keeps_every_batch_whole_and_once() {
        let setup = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 5, b"unpark");
            assert_eq!(
                store.run(DiskOp::Remove { first: 2, last: 2 }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 2,
                    frame: frames[1].clone(),
                }),
                DiskDone::Done
            );
            drop(store);
            disk.crash();
            (disk, frames)
        };
        for stop in 0.. {
            let (disk, frames) = setup(1705);
            let (mut store, _, _) = boot_n(&disk, 12);
            let mut ran = 0usize;
            let mut drained = false;
            while ran < stop {
                let Some(mut pending) = store.begin_tidy() else {
                    drained = true;
                    break;
                };
                loop {
                    if let Some(done) = store.step(&mut pending) {
                        assert_eq!(done, DiskDone::Done, "stop {stop} piece {ran}");
                        break;
                    }
                    if pending.waiting() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                ran += 1;
            }
            if ran == stop && store.begin_tidy().is_none() {
                drained = true;
            }
            drop(store);
            disk.crash();
            let (_, found, _) = boot_n(&disk, 12);
            assert_eq!(report(&found), want(&frames), "stop {stop}");
            assert!(found.batches.iter().all(|b| b.intact), "stop {stop}");
            if drained {
                for first in 3..=5 {
                    assert_eq!(parked_bytes(&disk, first), None, "stop {stop}");
                }
                break;
            }
        }
        // Hidden open tail at 2 with whole parked 2 and 3: tidy closes the
        // open tail and moves both out of the park.
        let disk = formatted(1706);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 2, b"open");
        let h2 = check_batch(&frames[1]).unwrap().hash();
        let (three, _) = frame(3, h2, b"three");
        let (_, a2, u2) = place(&store, 2);
        drop(store);
        for unit in [a2, a2 + u2] {
            assert!(disk.corrupt(LOG, &segment_file(1), u64::from(unit) * UNIT + 8, 0x01));
        }
        park_at(&disk, 2, Some(&frames[1]));
        park_at(&disk, 3, Some(&three));
        disk.crash();
        let (mut store, _, _) = boot_n(&disk, 12);
        assert!(drain_tidy(&mut store) > 0);
        assert_eq!(parked_bytes(&disk, 2), None);
        assert_eq!(parked_bytes(&disk, 3), None);
        let mut wanted = frames;
        wanted.push(three);
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&wanted));

        // Failed park directory sync when unlinking an un-parked copy.
        let (disk, frames) = setup(1707);
        let (mut store, _, _) = boot_n(&disk, 12);
        disk.fail_next_dir_syncs_in(PARKED, 1);
        let mut saw_fail = false;
        while let Some(mut pending) = store.begin_tidy() {
            let done = loop {
                if let Some(d) = store.step(&mut pending) {
                    break d;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            };
            if done == DiskDone::Failed {
                saw_fail = true;
                break;
            }
        }
        assert!(saw_fail && store.stopped());
        drop(store);
        disk.crash();
        let (_, b1, _) = boot_n(&disk, 12);
        assert_eq!(report(&b1), want(&frames));
        assert!(b1.batches.iter().all(|b| b.intact));
        disk.crash();
        let (_, b2, _) = boot_n(&disk, 12);
        assert_eq!(report(&b2), want(&frames));
        assert!(b2.batches.iter().all(|b| b.intact));
    }

    /// With no segments left after releasing through `base`, un-park moves
    /// the park's front entry only when it starts at `base + 1` and chains
    /// onto the superblock's `base_chain_hash`.
    #[test]
    fn an_unpark_with_no_segments_left_checks_the_base_and_its_chain_hash() {
        let setup = |seed: u64, first: u64, flip_parent: bool| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 4, b"released");
            let h4 = check_batch(&frames[3]).unwrap().hash();
            release(&mut store, &frames, 4);
            drop(store);
            let parent = if flip_parent { h4 ^ 1 } else { h4 };
            let (entry, _) = frame(first, parent, b"after");
            park_at(&disk, first, Some(&entry));
            disk.crash();
            (disk, entry)
        };
        // Position past base + 1 cannot go back.
        let (disk, _) = setup(1708, 6, false);
        let (mut store, _, _) = boot(&disk);
        assert!(store.begin_tidy().is_none());
        // Position base + 1 with wrong parent hash cannot go back.
        let (disk, _) = setup(1709, 5, true);
        let (mut store, _, _) = boot(&disk);
        assert!(store.begin_tidy().is_none());
        // Position base + 1 chaining onto base_chain_hash goes back cleanly.
        let (disk, five) = setup(1710, 5, false);
        let (mut store, _, _) = boot(&disk);
        assert!(drain_tidy(&mut store) > 0);
        assert_eq!(parked_bytes(&disk, 5), None);
        assert_eq!(report(&agrees(&disk, 16, &store)), want(&[five]));
    }

    #[test]
    fn a_whole_frame_written_where_another_batch_lies_is_damage_and_not_a_log_a_crash_cannot_leave()
    {
        let disk = formatted(41);
        let (mut store, _, _) = boot_n(&disk, 16);
        let frames = append(&mut store, 5, b"misplaced");
        assert_eq!(place(&store, 3), (1, 8, 1));
        assert_eq!(place(&store, 5), (2, 2, 1));
        drop(store);
        // The unit that holds the frame of 5, as the store wrote it, lands
        // over the frame of 3 too, as a write the disk put in two places
        // would.
        let mut unit = vec![0; UNIT as usize];
        let from = disk.dir(LOG).open(&segment_file(2)).unwrap();
        assert!(read_full(&*from, 2 * UNIT, &mut unit).unwrap());
        drop(from);
        let mut file = disk.dir(LOG).open(&segment_file(1)).unwrap();
        file.write_at(8 * UNIT, &unit).unwrap();
        file.sync().unwrap();
        drop(file);
        let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(16));
        let (mut store, found, _) =
            started.unwrap_or_else(|e| panic!("the start was refused: {e}"));
        assert_eq!(firsts(&found), vec![1, 2, 3, 4, 5]);
        let intact: Vec<bool> = found.batches.iter().map(|b| b.intact).collect();
        assert_eq!(intact, vec![true, true, false, true, true]);
        let op = DiskOp::Replace {
            first: 3,
            frame: frames[2].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 16);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_log_that_lost_every_mark_keeps_the_whole_frames_that_chain_on_past_its_commit_point() {
        let disk = formatted(42);
        let (mut store, _, _) = boot(&disk);
        let mut frames = append(&mut store, 3, b"committed");
        let last = check_batch(&frames[2]).unwrap();
        let state = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: last.last(),
            commit_chain_hash: last.hash(),
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        // 4 and 5 are answered after the superblock is written: it says the
        // log reached 3, and the log reaches 5.
        extend(&mut store, &mut frames, 2, b"answered");
        assert_eq!(place(&store, 3), (1, 8, 1));
        assert_eq!(place(&store, 4), (1, 11, 1));
        assert_eq!(place(&store, 5), (2, 2, 1));
        drop(store);
        // Every mark, the one that ends the first segment among them, and
        // the header of the first frame: the frames of 2 to 5 are whole.
        for unit in [1, 2, 3, 4, 6, 7, 9, 10, 12, 13] {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        for unit in [1, 3] {
            assert!(disk.corrupt(LOG, &segment_file(2), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, _) = boot(&disk);
        assert_eq!(
            found_as(&found),
            vec![
                (1, false, false),
                (2, true, true),
                (3, true, true),
                (4, true, true),
                (5, true, true)
            ],
            "the start dropped whole frames that chain on past its superblock's commit point"
        );
        let op = DiskOp::Replace {
            first: 1,
            frame: frames[0].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_last_write_past_the_commit_point_that_lost_every_unit_ends_the_log_open_and_the_start_writes_nothing()
     {
        let disk = formatted(43);
        let (mut store, _, _) = boot(&disk);
        let mut frames = append(&mut store, 3, b"committed");
        let last = check_batch(&frames[2]).unwrap();
        let state = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: last.last(),
            commit_chain_hash: last.hash(),
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        extend(&mut store, &mut frames, 1, b"answered");
        assert_eq!(place(&store, 4), (1, 11, 1));
        drop(store);
        // Every mark and the header of the first frame, as in the test
        // before, and the frame of 4: the units of the last write hold
        // nothing whole.
        for unit in [1, 2, 3, 4, 6, 7, 9, 10, 11, 12] {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let bytes = || {
            let file = disk.dir(LOG).open(&segment_file(1)).unwrap();
            let mut bytes = vec![0; file.len().unwrap() as usize];
            assert!(read_full(&*file, 0, &mut bytes).unwrap());
            bytes
        };
        let before = bytes();
        let open = vec![
            (1, false, false),
            (2, true, true),
            (3, true, true),
            (4, false, false),
        ];
        let (store, found, _) = boot(&disk);
        assert_eq!(
            found_as(&found),
            open,
            "the start dropped the last write, which lies past its superblock's commit point"
        );
        assert!(store.open);
        assert_eq!(store.counters().start_steps, 0);
        assert!(bytes() == before, "the start wrote at an open end");
        drop(store);
        disk.crash();
        let (mut store, found, _) = boot(&disk);
        assert_eq!(found_as(&found), open);
        assert!(bytes() == before, "the second start wrote at an open end");
        // Written again, the batches close the log.
        for k in [3, 0] {
            let op = DiskOp::Replace {
                first: k as u64 + 1,
                frame: frames[k].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
        }
        assert!(!store.open);
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_run_of_frames_whose_headers_are_lost_across_a_trusted_base_is_kept_from_the_position_after_the_base()
     {
        let disk = formatted(44);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 5, b"run");
        assert_eq!(place(&store, 2), (1, 5, 1));
        assert_eq!(place(&store, 4), (1, 11, 1));
        assert_eq!(place(&store, 5), (2, 2, 1));
        drop(store);
        // The frames of 2, 3 and 4 and the marks among them. The mark that
        // ends the first segment says the run ends at 4.
        for unit in 5..=12 {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, _) = boot(&disk);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, false, false), (5, true, true)]
        );
        // The replica releases through 2, inside the run: the superblock
        // first, then the log.
        release(&mut store, &frames, 2);
        let fifth = check_batch(&frames[4]).unwrap().hash();
        assert_eq!(
            held(&store),
            vec![(3, 0), (5, fifth)],
            "the release dropped the positions after it that the run holds"
        );
        drop(store);
        disk.crash();
        let (mut store, found, _) = boot(&disk);
        assert_eq!(
            found_as(&found),
            vec![(3, false, false), (5, true, true)],
            "the start dropped the positions after its base that the run holds"
        );
        for k in [2, 3] {
            let op = DiskOp::Replace {
                first: k as u64 + 1,
                frame: frames[k].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
        }
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(report(&found), want(&frames[2..]));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_segment_that_lost_its_header_and_holds_batches_on_both_sides_of_a_trusted_base_reports_what_follows_the_base()
     {
        // Nine batches, four to a segment; the superblock says the replica
        // released through 6, in the second segment. With `leftover` the
        // release stopped before it removed the first segment, wholly
        // released, and that segment lost its header too.
        let layout = |seed: u64, leftover: bool| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 9, b"floor");
            assert_eq!(place(&store, 5), (2, 2, 1));
            assert_eq!(place(&store, 6), (2, 5, 1));
            assert_eq!(place(&store, 9), (3, 2, 1));
            let base = check_batch(&frames[5]).unwrap();
            assert_eq!(
                store.run(DiskOp::Superblock(released(&base))),
                DiskDone::Done
            );
            if !leftover {
                let op = DiskOp::Release {
                    upto: base.last().0,
                };
                assert_eq!(store.run(op), DiskDone::Done);
            }
            drop(store);
            // The second segment's header and its units up to the frame of
            // 6: the first whole item there is that frame, at the base.
            assert!(disk.corrupt(LOG, &segment_file(2), 2000, 0x01));
            for unit in 1..=4 {
                assert!(disk.corrupt(LOG, &segment_file(2), unit * UNIT + 8, 0x01));
            }
            if leftover {
                assert!(disk.corrupt(LOG, &segment_file(1), 2000, 0x01));
            }
            (disk, frames)
        };
        for (seed, leftover) in [(45, false), (46, true)] {
            let (disk, frames) = layout(seed, leftover);
            for start in 0..2 {
                let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(16));
                let (_, found, _) = started.unwrap_or_else(|e| {
                    panic!("leftover {leftover}, start {start}: the start was refused: {e}")
                });
                assert_eq!(
                    report(&found),
                    want(&frames[6..]),
                    "leftover {leftover}, start {start}"
                );
            }
        }
    }

    #[test]
    fn an_open_mark_after_units_that_lost_the_segment_header_ends_the_log_open_and_the_start_writes_nothing()
     {
        let twelve = shape(12);
        // An earlier start found 3 open and wrote the marks of an open end
        // at 10 and 11; then the segment's header, every unit before those
        // marks and the second of them were lost. The superblock is the
        // one the store was made with: base 0.
        let layout = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 12);
            append(&mut store, 3, b"open");
            assert_eq!(place(&store, 3), (1, 8, 1));
            drop(store);
            let mut marks = Vec::new();
            for at in [10, 11] {
                mark(twelve, 1, at, at + 1, 3, 0, true).encode(twelve.layout, &mut marks);
            }
            let mut file = disk.dir(LOG).open(&segment_file(1)).unwrap();
            file.write_at(10 * UNIT, &marks).unwrap();
            file.sync().unwrap();
            drop(file);
            assert!(disk.corrupt(LOG, &segment_file(1), 2000, 0x01));
            for unit in (1..=9).chain([11]) {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            disk
        };
        let disk = layout(47);
        let bytes = || {
            let file = disk.dir(LOG).open(&segment_file(1)).unwrap();
            let mut bytes = vec![0; file.len().unwrap() as usize];
            assert!(read_full(&*file, 0, &mut bytes).unwrap());
            bytes
        };
        let before = bytes();
        let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), twelve);
        let (store, found, _) = started.unwrap_or_else(|e| panic!("the start was refused: {e}"));
        assert_eq!(found_as(&found), vec![(1, false, false)]);
        // The batch from 1 holds the open batch at 3 that the mark names
        // and the run before it: the last batch is not reported by itself
        // at its own first position, so the superblock is not reported.
        assert!(found.superblock.is_none(), "the superblock was reported");
        assert!(store.open);
        // Nothing after the segment's header is written.
        let head = UNIT as usize;
        assert!(
            bytes()[head..] == before[head..],
            "the start wrote at an open end"
        );
        drop(store);
        disk.crash();
        let after = bytes();
        let (store, again, _) = boot_n(&disk, 12);
        assert_eq!(report(&again), report(&found));
        assert!(
            again.superblock.is_none(),
            "the second start reported the superblock"
        );
        assert_eq!(store.counters().start_steps, 0);
        assert!(bytes() == after, "the second start wrote at an open end");
        drop(store);
        // The machine stops right after each step the start issues.
        for stop in 1.. {
            let disk = layout(48);
            let first = SegmentStore::start(disk.dir(LOG), disk.dir(META), twelve, Some(stop));
            let first = first.unwrap_or_else(|e| panic!("stop {stop}: the start was refused: {e}"));
            if first.is_some() {
                break;
            }
            disk.crash();
            let (_, found, _) = boot_n(&disk, 12);
            assert_eq!(found_as(&found), vec![(1, false, false)], "stop {stop}");
            let none = found.superblock.is_none();
            assert!(none, "stop {stop}: the superblock was reported");
        }
    }

    #[test]
    fn an_open_mark_at_or_below_a_trusted_base_with_a_loose_unit_after_it_starts_the_same_at_every_stop()
     {
        let twelve = shape(12);
        // The layout of the test before, on a replica that released through
        // 3, the first position the open mark names: the superblock says
        // so, and the store has not yet removed anything.
        let layout = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 3, b"released");
            assert_eq!(place(&store, 3), (1, 8, 1));
            let base = check_batch(&frames[2]).unwrap();
            assert_eq!(
                store.run(DiskOp::Superblock(released(&base))),
                DiskDone::Done
            );
            drop(store);
            let mut marks = Vec::new();
            for at in [10, 11] {
                mark(twelve, 1, at, at + 1, 3, 0, true).encode(twelve.layout, &mut marks);
            }
            let mut file = disk.dir(LOG).open(&segment_file(1)).unwrap();
            file.write_at(10 * UNIT, &marks).unwrap();
            file.sync().unwrap();
            drop(file);
            assert!(disk.corrupt(LOG, &segment_file(1), 2000, 0x01));
            for unit in (1..=9).chain([11]) {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            (disk, base)
        };
        // Nothing lies above the base, and the log goes on after it.
        let goes_on = |disk: &SimDisk, base: &BatchHeader, why: &str| {
            let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), twelve);
            let (mut store, found, _) =
                started.unwrap_or_else(|e| panic!("{why}: the start was refused: {e}"));
            assert_eq!(firsts(&found), Vec::<u64>::new(), "{why}");
            assert!(!store.open, "{why}");
            let (next, _) = frame(4, base.hash(), b"next");
            let op = DiskOp::Append {
                first: 4,
                frame: next.clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done, "{why}");
            drop(store);
            disk.crash();
            let (_, found, _) = boot_n(disk, 12);
            assert_eq!(report(&found), want(&[next]), "{why}");
        };
        let (disk, base) = layout(49);
        goes_on(&disk, &base, "a start");
        // A write of that start fails, then the machine stops.
        let (disk, base) = layout(50);
        disk.fail_next_writes_in(LOG, 1);
        drop(SegmentStore::boot(disk.dir(LOG), disk.dir(META), twelve));
        disk.fail_next_writes_in(LOG, 0);
        disk.crash();
        goes_on(&disk, &base, "after a failed write");
        // The machine stops right after each step the start issues.
        for stop in 1.. {
            let (disk, base) = layout(52);
            let first = SegmentStore::start(disk.dir(LOG), disk.dir(META), twelve, Some(stop));
            let first = first.unwrap_or_else(|e| panic!("stop {stop}: the start was refused: {e}"));
            if first.is_some() {
                break;
            }
            disk.crash();
            goes_on(&disk, &base, &format!("stop {stop}"));
        }
    }

    /// A disk on which `appended` batches of one record each were
    /// appended, and a byte of each unit in `lost` was flipped, so that
    /// none of them can be read. Its superblock can be trusted, and keeps
    /// the commit point a view started with, 1. The frames appended.
    fn lost_units(appended: u64, lost: &RangeInclusive<u64>) -> (SimDisk, Vec<Bytes>) {
        let disk = formatted(17);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, appended, b"run");
        assert_eq!(place(&store, 2), (1, 5, 1));
        assert_eq!(
            store.run(DiskOp::Superblock(viewed(&frames))),
            DiskDone::Done
        );
        drop(store);
        for unit in lost.clone() {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        (disk, frames)
    }

    /// The superblock of a view that started with the commit point at 1,
    /// the first of `frames`.
    fn viewed(frames: &[Bytes]) -> SuperblockState {
        SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: check_batch(&frames[0]).unwrap().hash(),
            ..SuperblockState::default()
        }
    }

    #[test]
    fn a_start_reports_no_superblock_where_the_end_of_the_log_may_hold_more_batches_than_it_finds()
    {
        // 2's frame is at unit 5, the mark at the head of its write at 4
        // and the mark that covers it at 6; 3's frame at 8, its marks at 7
        // and 9. Each case: how many batches were appended, the units
        // lost, what each start finds, whether the log is open at its end,
        // and whether the superblock is reported.
        let (t, f) = (true, false);
        let cases = [
            // 2 and 3 are the log's last, and every mark after the one at
            // the head of 2's write is lost: nothing says where 2 ends, or
            // that 3 is there at all.
            (3, 5..=9u64, vec![(1, t, t), (2, f, f)], t, f),
            // The mark that covers 3 is left, with its copy of 3's header:
            // 3 is found by itself, and the log ends with it.
            (3, 5..=8, vec![(1, t, t), (2, f, f), (3, t, f)], f, t),
            // 2 is the log's last, lost with the mark that covers it: the
            // units it may take hold one frame.
            (2, 5..=6, vec![(1, t, t), (2, f, f)], t, t),
            // With the mark at the head of 2's write lost too, nothing in the
            // segment after the mark that covers 1 says a frame was written
            // there, so the log ends at 1; `meta/tail.00000000000000000003`
            // records that 2 and 3 were answered, so the superblock is withheld.
            (3, 4..=9, vec![(1, t, t)], f, f),
        ];
        for (appended, lost, found_then, open, reported) in cases.clone() {
            let (disk, frames) = lost_units(appended, &lost);
            for start in 0..2 {
                let (store, found, _) = boot(&disk);
                let what = format!("units {lost:?}, start {start}");
                assert_eq!(found_as(&found), found_then, "{what}");
                assert_eq!(store.open, open, "{what}");
                let trusted = found.superblock.filter(|sb| !sb.recovering);
                assert_eq!(trusted.is_some(), reported, "{what}");
                if reported {
                    assert_eq!(trusted, Some(viewed(&frames)), "{what}");
                }
            }
        }
        // Had the append after 1 been cut short before raising `meta/tail`,
        // `meta/tail` stays at 1 and the superblock is reported.
        {
            let (disk, frames) = lost_units(3, &(4..=9));
            let meta = disk.dir(META);
            meta.rename(&tail_file(3), &tail_file(1)).unwrap();
            meta.sync().unwrap();
            for start in 0..2 {
                let (store, found, _) = boot(&disk);
                assert_eq!(found_as(&found), vec![(1, t, t)], "unraised start {start}");
                assert!(!store.open, "unraised start {start}");
                let trusted = found.superblock.filter(|sb| !sb.recovering);
                assert_eq!(trusted, Some(viewed(&frames)), "unraised start {start}");
            }
        }
        // A start stopped after any of its steps, and the start after it,
        // report the same.
        for stop in 0.. {
            let (disk, _) = lost_units(3, &(5..=9));
            let done = SegmentStore::start(disk.dir(LOG), disk.dir(META), shape(16), Some(stop))
                .unwrap()
                .is_some();
            disk.crash();
            let (_, found, _) = boot(&disk);
            assert_eq!(found_as(&found), cases[0].2, "stopped after step {stop}");
            assert!(
                found.superblock.is_none_or(|sb| sb.recovering),
                "stopped after step {stop}"
            );
            if done {
                break;
            }
        }
    }

    #[test]
    fn a_superblock_a_start_did_not_report_is_not_trusted_again_once_the_end_of_the_log_is_written_over()
     {
        // As in the first case above: 2 and 3 were answered, and the end
        // of the log may hold both. A start reports no superblock, and the
        // replica recovers: the first write of its recovery is 2, from a
        // peer, over the open end. The machine stops before the replica
        // writes a superblock. The start after that must not trust the
        // superblock it did not report before: the log it finds lacks 3,
        // which the replica acknowledged.
        let (disk, frames) = lost_units(3, &(5..=9));
        let (mut store, found, _) = boot(&disk);
        assert!(found.superblock.is_none_or(|sb| sb.recovering));
        let op = DiskOp::Replace {
            first: 2,
            frame: frames[1].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(found_as(&found)[..2], [(1, true, true), (2, true, true)]);
        assert!(
            found.superblock.is_none_or(|sb| sb.recovering),
            "the start trusts the superblock beside {:?}",
            found_as(&found)
        );
    }

    #[test]
    fn the_last_batch_a_start_reports_is_one_batch_at_its_own_first_position_or_the_start_reports_no_superblock()
     {
        // Four batches of one unit fill a segment of sixteen: the marks at
        // the head of their writes at 1, 4, 7 and 10, their frames at 2, 5, 8
        // and 11, the marks that cover them at 3, 6, 9 and 12. The fourth
        // append is cut short by a crash after each of its steps, or runs
        // whole; then units at the tail rot. Every start, and every start
        // after a crash at each step of the one before it, must keep the
        // store's contract with the replica: every batch answered is
        // reported, the last batch reported is one batch at its own first
        // position, and a start that cannot show both reports no superblock.

        /// The log after a crash of `kind` once `stop` steps of the fourth
        /// append were taken, with the units `damage` names for the number
        /// of batches answered lost as it says; the batches answered, and
        /// the fourth.
        fn layout(
            seed: u64,
            stop: usize,
            kind: usize,
            damage: &dyn Fn(usize) -> Vec<(u64, Loss)>,
        ) -> (SimDisk, Vec<Bytes>, Bytes) {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let mut answered = append(&mut store, 3, b"answered");
            assert_eq!(place(&store, 3), (1, 8, 1));
            let parent = check_batch(&answered[2]).unwrap().hash();
            let (fourth, _) = frame(4, parent, b"last");
            let op = DiskOp::Append {
                first: 4,
                frame: fourth.clone(),
            };
            let mut pending = store.begin(op);
            for _ in 0..stop {
                match store.step(&mut pending) {
                    Some(done) => {
                        assert_eq!(done, DiskDone::Done);
                        answered.push(fourth.clone());
                        break;
                    }
                    None if pending.waiting() => store.disk.wait(),
                    None => {}
                }
            }
            drop(store);
            disk.set_faults(faults(kind));
            if kind == PROCESS {
                disk.crash_process();
            } else {
                disk.crash();
            }
            disk.set_faults(Faults::default());
            for (unit, loss) in damage(answered.len()) {
                lose(&disk, 1, unit, loss);
            }
            (disk, answered, fourth)
        }

        /// What a start did against the contract, or `None` if it kept to
        /// it. With `alone` the start can show that its last batch is one
        /// batch, and must report its superblock.
        fn judge(
            disk: &SimDisk,
            answered: &[Bytes],
            fourth: &Bytes,
            alone: bool,
        ) -> Option<String> {
            let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(16));
            let found = match started {
                Ok((_, found, _)) => found,
                Err(e) => return Some(format!("the start was refused: {e}")),
            };
            let headers: Vec<BatchHeader> = answered
                .iter()
                .chain([fourth])
                .map(|f| check_batch(f).unwrap())
                .collect();
            let want: Vec<u64> = headers[..answered.len()]
                .iter()
                .map(|h| h.first.0)
                .collect();
            let got = firsts(&found);
            // The fourth write, never answered, may be kept whole.
            let kept = answered.len() == 3 && got == [1, 2, 3, 4];
            let own = |b: &Found| b.header.is_none_or(|h| headers.contains(&h));
            let keeps = (got == want || kept) && found.batches.iter().all(own);
            let ok = match found.superblock {
                None => !alone,
                Some(_) => keeps,
            };
            let superblock = match found.superblock {
                Some(_) => "reported",
                None => "not reported",
            };
            (!ok).then(|| format!("{:?}, the superblock {superblock}", found_as(&found)))
        }

        /// Whether the fourth append, never answered, left its frame whole
        /// at its own unit after a third batch that lost its header and the
        /// copy of it. The units are then those of the last case below, a
        /// whole frame after an open end, where the fourth was answered and
        /// both its marks were lost; a mark read back as zeros is a loss the
        /// store counts, so no start can tell the two apart, and none can
        /// show that the third is the last batch answered.
        fn stray(disk: &SimDisk, answered: &[Bytes]) -> bool {
            let bytes = file_bytes(disk, 1);
            let layout = shape(16).layout;
            let unit = |u: u64| &bytes[(u * UNIT) as usize..((u + 1) * UNIT) as usize];
            let fourth = check_replica_frame(unit(11), layout).is_some_and(|h| h.first.0 == 4);
            let header = check_replica_frame(unit(8), layout).is_some();
            let copy =
                Mark::decode(unit(9), layout, 1, 9 * UNIT).is_some_and(|m| !m.copies.is_empty());
            answered.len() == 3 && fourth && !header && !copy
        }

        /// One case, then a crash after each step of its start and a start
        /// after that. Whether the fourth batch was answered.
        fn case(
            failures: &mut Vec<String>,
            told: &str,
            seed: u64,
            stop: usize,
            kind: usize,
            damage: &dyn Fn(usize) -> Vec<(u64, Loss)>,
            alone: bool,
        ) -> bool {
            let (disk, answered, fourth) = layout(seed, stop, kind, damage);
            let alone = alone && !stray(&disk, &answered);
            if let Some(what) = judge(&disk, &answered, &fourth, alone) {
                failures.push(format!("{told}: {what}"));
            }
            for at in 1.. {
                let (disk, answered, fourth) = layout(seed, stop, kind, damage);
                let log = disk.dir(LOG);
                match SegmentStore::start(log, disk.dir(META), shape(16), Some(at)) {
                    Ok(Some(_)) => break,
                    Ok(None) => {}
                    Err(e) => {
                        failures.push(format!("{told}, a start cut after step {at}: refused: {e}"));
                        break;
                    }
                }
                disk.crash();
                if let Some(what) = judge(&disk, &answered, &fourth, alone) {
                    failures.push(format!(
                        "{told}, after a crash at step {at} of a start: {what}"
                    ));
                }
            }
            answered.len() == 4
        }

        let mut failures = Vec::new();
        // First the case the contract is about. The frame of the third
        // batch, the mark that covers it and the whole write of the fourth
        // rot: only the mark at the head of the third write says where a
        // batch starts, and nothing says that the fourth is not part of the
        // third. The start cannot show that its last batch is one batch.
        let merged = |_: usize| -> Vec<(u64, Loss)> {
            [8, 9, 10, 11, 12].map(|unit| (unit, Loss::Rot)).to_vec()
        };
        let told = "the third and the fourth as one run";
        case(&mut failures, told, 0x1a57, usize::MAX, 0, &merged, false);
        let mut cases = 1;
        // Then the headers of the last one, two or three batches answered:
        // the frames' alone, the copies in the marks that cover them whole;
        // or the frames' and those marks', the marks at the head of each
        // write whole. Each batch keeps a record of where it starts, so the
        // start can show that its last batch is one batch.
        for covers in [false, true] {
            let lost = if covers {
                "the headers and their copies"
            } else {
                "the headers"
            };
            for depth in 1..=3 {
                let rot = move |n: usize| {
                    let mut units = Vec::new();
                    for b in n + 1 - depth..=n {
                        let at = 2 + 3 * (b as u64 - 1);
                        units.push((at, Loss::Rot));
                        if covers {
                            units.push((at + 1, Loss::Rot));
                        }
                    }
                    units
                };
                for (kind, crash) in KINDS.iter().enumerate() {
                    for stop in 0.. {
                        cases += 1;
                        let seed = 0x1a57_0000 + cases;
                        let told = format!(
                            "{lost} of the last {depth}, {crash} after {stop} steps of the fourth append"
                        );
                        if case(&mut failures, &told, seed, stop, kind, &rot, true) {
                            break;
                        }
                    }
                }
            }
        }
        // Then any other loss of records of the last one, two or three
        // batches answered that leaves each its header, the copy of it, or
        // the mark at the head of its write, and no loss at all. A batch's
        // records lie at these units past 3 for each batch before it: the
        // mark at the head of its write, its frame, the mark that covers it.
        const HEAD: u64 = 1;
        const FRAME: u64 = 2;
        const COVERS: u64 = 3;
        use Loss::{Gone, Rot};
        // What is lost, the records lost of each batch, and how many of the
        // last batches lose them.
        type Set<'a> = (&'a str, &'a [(u64, Loss)], usize);
        let sets: [Set<'_>; 8] = [
            ("nothing", &[], 1),
            ("the marks at the head", &[(HEAD, Rot)], 3),
            ("the copies", &[(COVERS, Rot)], 3),
            (
                "the marks at the head and the headers",
                &[(HEAD, Rot), (FRAME, Rot)],
                3,
            ),
            (
                "the marks at the head and the copies",
                &[(HEAD, Rot), (COVERS, Rot)],
                3,
            ),
            ("the first writes, lost", &[(HEAD, Gone), (FRAME, Gone)], 3),
            ("the covering marks, lost", &[(COVERS, Gone)], 3),
            (
                "the covering marks, lost, and the marks at the head",
                &[(COVERS, Gone), (HEAD, Rot)],
                3,
            ),
        ];
        for (lost, set, depths) in sets {
            for depth in 1..=depths {
                let damage = move |n: usize| {
                    let mut units = Vec::new();
                    for b in n + 1 - depth..=n {
                        for (at, loss) in set {
                            units.push((at + 3 * (b as u64 - 1), *loss));
                        }
                    }
                    units
                };
                for (kind, crash) in KINDS.iter().enumerate() {
                    for stop in 0.. {
                        cases += 1;
                        let seed = 0x1a57_0000 + cases;
                        let told = format!(
                            "{lost} of the last {depth}, {crash} after {stop} steps of the fourth append"
                        );
                        if case(&mut failures, &told, seed, stop, kind, &damage, true) {
                            break;
                        }
                    }
                }
            }
        }
        // Last, a whole frame the start cannot take: the header of the
        // third batch and its copy rot, and both marks of the fourth, whose
        // frame stays whole. The third is open, so nothing shows that the
        // fourth follows it, and the fourth was answered.
        let after_open =
            |_: usize| -> Vec<(u64, Loss)> { [8, 9, 10, 12].map(|unit| (unit, Rot)).to_vec() };
        let told = "a whole fourth frame after the third, open";
        case(
            &mut failures,
            told,
            0x1a58,
            usize::MAX,
            0,
            &after_open,
            false,
        );
        cases += 1;
        assert!(
            failures.is_empty(),
            "{} of {cases} cases broke the contract:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    #[test]
    fn a_whole_frame_in_a_later_file_after_an_open_end_withholds_the_superblock_and_the_start_writes_nothing()
     {
        // Three batches to a segment: the fourth goes to the second file,
        // after the mark that closes the first. The header of the third and
        // its copy rot, so the log ends open at 3; the mark that closes the
        // first file and both marks of the fourth rot too, and the fourth's
        // frame stays whole. The fourth was answered, and nothing shows that
        // it follows the third.
        let disk = formatted(51);
        let (mut store, _, _) = boot_n(&disk, 12);
        append(&mut store, 4, b"answered");
        assert_eq!(place(&store, 3), (1, 8, 1));
        assert_eq!(place(&store, 4), (2, 2, 1));
        drop(store);
        for unit in [8, 9, 10] {
            lose(&disk, 1, unit, Loss::Rot);
        }
        for unit in [1, 3] {
            lose(&disk, 2, unit, Loss::Rot);
        }
        let before = (file_bytes(&disk, 1), file_bytes(&disk, 2));
        for start in 0..2 {
            let (store, found, _) = boot_n(&disk, 12);
            assert!(
                found.superblock.is_none() || firsts(&found) == [1, 2, 3, 4],
                "start {start}: the superblock reported, and the fourth batch, answered, not: {:?}",
                found_as(&found)
            );
            assert!(
                file_bytes(&disk, 1) == before.0,
                "start {start} wrote in the first file"
            );
            assert!(
                disk.read_file(LOG, &segment_file(2)).as_ref() == Some(&before.1),
                "start {start} changed or removed the file that holds the fourth frame"
            );
            drop(store);
            disk.crash();
        }
    }

    #[test]
    fn a_torn_append_whose_frame_landed_whole_after_an_open_end_withholds_the_superblock_and_the_start_writes_nothing()
     {
        // Four batches in a segment of sixteen. The header of the third and
        // its copy rot, so the log ends open at 3. The fourth's write was
        // torn by a crash: its frame landed whole, the mark at the head of
        // it did not, and the mark that covers it was never written. Both
        // marks read as zeros, as they would had the fourth been answered
        // and lost them: nothing shows that the third is the last batch
        // answered.
        let disk = formatted(53);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 4, b"torn");
        assert_eq!(place(&store, 4), (1, 11, 1));
        drop(store);
        for unit in [8, 9] {
            lose(&disk, 1, unit, Loss::Rot);
        }
        for unit in [10, 12] {
            lose(&disk, 1, unit, Loss::Gone);
        }
        let before = file_bytes(&disk, 1);
        for start in 0..2 {
            let (store, found, _) = boot(&disk);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, true, true), (3, false, false)],
                "start {start}"
            );
            assert!(found.superblock.is_none(), "start {start}");
            assert_eq!(store.counters().start_steps, 0, "start {start}");
            assert!(file_bytes(&disk, 1) == before, "start {start} wrote");
            drop(store);
            disk.crash();
        }
    }

    #[test]
    fn a_whole_frame_that_cannot_be_the_next_append_after_a_closed_end_withholds_the_superblock_at_every_start_and_stop()
     {
        // Four batches in a segment of sixteen. The third lost all three of
        // its records; the fourth lost both its marks, and its frame is
        // whole. The second, whole, ends what a start can show, and the
        // fourth cannot be the next append after it: it starts at 4, not at
        // 3. An append starts only once the one before it is answered, so
        // the units show that a batch answered is missing.
        let layout = || {
            let disk = formatted(52);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 4, b"answered");
            assert_eq!(place(&store, 4), (1, 11, 1));
            drop(store);
            for unit in [7, 8, 9, 10, 12] {
                lose(&disk, 1, unit, Loss::Rot);
            }
            disk
        };
        let disk = layout();
        let before = file_bytes(&disk, 1);
        for start in 0..2 {
            let (store, found, _) = boot(&disk);
            assert!(
                found.superblock.is_none(),
                "start {start} reported the superblock: {:?}",
                found_as(&found)
            );
            assert!(
                file_bytes(&disk, 1) == before,
                "start {start} wrote past the end it could show"
            );
            drop(store);
            disk.crash();
        }
        for at in 1.. {
            let disk = layout();
            let log = disk.dir(LOG);
            if SegmentStore::start(log, disk.dir(META), shape(16), Some(at))
                .unwrap()
                .is_some()
            {
                break;
            }
            disk.crash();
            let (_, found, _) = boot(&disk);
            assert!(
                found.superblock.is_none(),
                "after a stop at step {at} of a start, the next reported the superblock: {:?}",
                found_as(&found)
            );
        }
    }

    #[test]
    fn a_whole_frame_that_chains_on_in_the_file_after_a_lost_closing_mark_is_kept() {
        // Three batches to a segment, the fourth in the second file. The
        // mark that closes the first file is lost, rotten or gone, and so
        // are both marks of the fourth. Its frame and the second file's
        // header are whole, and it chains on the third, whose records are
        // all whole.
        for loss in [Loss::Rot, Loss::Gone] {
            let disk = formatted(53);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 4, b"answered");
            assert_eq!(place(&store, 4), (2, 2, 1));
            drop(store);
            lose(&disk, 1, 10, loss);
            lose(&disk, 2, 1, Loss::Rot);
            lose(&disk, 2, 3, loss);
            for start in 0..2 {
                let (store, found, _) = boot_n(&disk, 12);
                assert_eq!(
                    report(&found),
                    want(&frames),
                    "{loss:?}, start {start}: the fourth batch, answered, was dropped"
                );
                assert!(found.superblock.is_some());
                drop(store);
                disk.crash();
            }
        }
    }

    #[test]
    fn a_frame_and_the_marks_before_and_after_it_lie_in_units_of_their_own_and_no_write_touches_a_sector_that_holds_data()
     {
        // An answered batch leaves three records: the mark at the head of
        // its write, its frame, and the mark written once the frame is
        // durable, which holds a copy of the frame's header. Each lies in
        // units of its own, from a unit's start, and a unit is at least
        // 4 KiB: so no two share a sector of 512 bytes or a block of 4 KiB,
        // and a write, which covers whole units, touches no sector that
        // holds data written before it. So in a segment the store goes on
        // in, in one it begins after the mark that closes the one before,
        // for frames of one unit and of several.
        let empty = frame(1, 0, b"").0.len();
        for unit in [MIN_UNIT, 16 * 1024, MAX_UNIT] {
            let u = unit as usize;
            let shape = Shape::new(unit, 32, SECRET, 9).unwrap();
            let disk = formatted(0x5ec7_0000 + u64::from(unit));
            disk.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            let (mut store, _, _) =
                SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape).unwrap();
            store.poll_writes();
            // Frames of a few bytes, of about a unit, of a little more than
            // a unit, and of three units.
            let lengths = [8, u - empty, u - empty + 1, 2 * u + 8];
            let (mut first, mut parent) = (1, 0);
            for i in 0..16 {
                let (f, hash) = frame(first, parent, &vec![0x5a; lengths[i % 4]]);
                assert_eq!(
                    store.run(DiskOp::Append { first, frame: f }),
                    DiskDone::Done
                );
                (first, parent) = (first + 1, hash);
            }
            let risked = disk.stats_in(LOG).rewritten_sectors;
            assert_eq!(
                risked, 0,
                "unit {unit}: a write touched a sector that held data"
            );
            let layout = shape.layout();
            let mut began = 0;
            for first in 1..=16 {
                let (seq, at, units) = place(&store, first);
                let bytes = file_bytes(&disk, seq);
                let span = |from: u32, to: u32| &bytes[from as usize * u..to as usize * u];
                if at == 2 {
                    began += 1;
                    let header = ReplicaSegment::decode(span(0, 1), layout);
                    assert_eq!(header.expect("the segment's header").first, Lsn(first));
                }
                let head = Mark::decode(span(at - 1, at), layout, seq, shape.at(at - 1));
                let head = head.expect("the mark at the head of the write");
                assert_eq!((head.through, head.end), (first - 1, shape.at(at + units)));
                let header = check_replica_frame(span(at, at + units), layout).expect("the frame");
                assert_eq!(header.first.0, first);
                let covering = at + units;
                let covers = Mark::decode(
                    span(covering, covering + 1),
                    layout,
                    seq,
                    shape.at(covering),
                );
                let covers = covers.expect("the mark that covers the frame");
                assert_eq!(
                    covers.copies,
                    vec![HeaderCopy {
                        unit: at,
                        header,
                        mark: BatchMark::Plain,
                    }]
                );
                let records = [
                    shape.at(at - 1)..shape.at(at),
                    shape.at(at)..shape.at(covering),
                    shape.at(covering)..shape.at(covering + 1),
                ];
                for size in [512, 4096] {
                    for pair in records.windows(2) {
                        assert!(
                            (pair[0].end - 1) / size < pair[1].start / size,
                            "unit {unit}, batch {first}: two records share a block of {size} bytes"
                        );
                    }
                }
            }
            assert!(
                began >= 2,
                "unit {unit}: the appends began no segment after the first"
            );
        }
    }

    #[test]
    fn an_answered_last_batch_is_dropped_only_where_its_records_read_as_an_append_a_crash_cut_short()
     {
        // Four batches answered, the fourth's records at units 10 (the mark
        // at the head of its write), 11 (its frame) and 12 (the mark that
        // covers it). Losses short of these leave the fourth reported. These
        // leave what a torn append leaves, and the start clears the fourth
        // as one: the fault a replica counts as having never received the
        // batch.
        fn after(seed: u64, damage: &dyn Fn(&SimDisk)) -> (Vec<u64>, bool) {
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 4, b"answered");
            assert_eq!(place(&store, 4), (1, 11, 1));
            drop(store);
            disk.crash();
            damage(&disk);
            let (_, found, _) = boot(&disk);
            let (_, again, _) = boot(&disk);
            assert_eq!(
                firsts(&again),
                firsts(&found),
                "a second start reports otherwise"
            );
            (firsts(&found), found.superblock.is_some())
        }
        // Three damaged sectors, one in each record.
        let all = after(57, &|disk| {
            for unit in [10, 11, 12] {
                lose(disk, 1, unit, Loss::Rot);
            }
        });
        assert_eq!(all, (vec![1, 2, 3], true));
        // The covering mark's write lost, and one bit of the frame's body
        // rotten: its header and the mark at its head are whole, and still
        // nothing tells the frame from the torn first write of an append
        // never answered.
        let lost = after(58, &|disk| {
            lose(disk, 1, 12, Loss::Gone);
            assert!(disk.corrupt(LOG, &segment_file(1), 11 * UNIT + 52, 0x01));
        });
        assert_eq!(lost, (vec![1, 2, 3], true));
        // The covering mark's write gone astray, over the frame it covers:
        // its own unit keeps its zeros, and the frame is damaged. One write
        // fault.
        let astray = after(59, &|disk| {
            let bytes = file_bytes(disk, 1);
            let mark = &bytes[12 * UNIT as usize..13 * UNIT as usize];
            let mut file = disk.dir(LOG).open(&segment_file(1)).unwrap();
            file.write_at(11 * UNIT, mark).unwrap();
            file.write_at(12 * UNIT, &[0; UNIT as usize]).unwrap();
            file.sync().unwrap();
        });
        assert_eq!(astray, (vec![1, 2, 3], true));
    }

    #[test]
    fn a_torn_next_append_whose_frame_landed_whole_and_whose_head_mark_did_not_is_cleared_and_the_superblock_reported()
     {
        // A torn write leaves some of its sectors new and some old, so the
        // first write of an append never answered can leave its frame whole
        // and the unit of its head mark as it was. That frame is the next
        // append: it starts after the last batch and chains on it. With no
        // damage, every start reports the superblock and every batch
        // answered: in a segment the append went on in, and in one it began.
        for (n, seq, head, covers) in [(16, 1, 10, 12), (12, 2, 1, 3)] {
            let disk = formatted(54);
            let (mut store, _, _) = boot_n(&disk, n);
            let frames = append(&mut store, 4, b"next");
            assert_eq!(place(&store, 4).0, seq);
            drop(store);
            lose(&disk, seq, head, Loss::Gone);
            lose(&disk, seq, covers, Loss::Gone);
            for start in 0..2 {
                let (store, found, _) = boot_n(&disk, n);
                let got = report(&found);
                assert!(
                    got == want(&frames[..3]) || got == want(&frames),
                    "segments of {n}, start {start}: {:?}",
                    found_as(&found)
                );
                assert!(
                    found.superblock.is_some(),
                    "segments of {n}, start {start}: no superblock after a crash and no damage"
                );
                drop(store);
                disk.crash();
            }
        }
    }

    #[test]
    fn a_first_file_that_lost_only_its_header_beside_an_untrusted_superblock_reports_from_the_mark_at_its_head()
     {
        // Three batches to a segment, the first segment released. The
        // second file, now the first, loses its header. With one superblock
        // copy damaged the start stays trusted; with both damaged it remakes
        // generation 0 and stays untrusted across restarts, reading the log
        // start from the mark at the head of its first write.
        for both in [false, true] {
            let disk = formatted(55);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 6, b"released");
            release(&mut store, &frames, 3);
            drop(store);
            lose(&disk, 2, 0, Loss::Rot);
            if both {
                damage_superblock(&disk);
            } else {
                let mut sb = disk.dir(META).open(SUPERBLOCK_NAME).unwrap();
                sb.write_at(100, &[0xa5; 8]).unwrap();
                sb.sync().unwrap();
            }
            for start in 0..2 {
                let (store, found, _) = boot_n(&disk, 12);
                assert_eq!(
                    found.superblock.is_none(),
                    both,
                    "both {both}, start {start}: the superblock was trusted or not"
                );
                assert_eq!(
                    report(&found),
                    want(&frames[3..]),
                    "both {both}, start {start}"
                );
                drop(store);
                disk.crash();
            }
        }
    }

    #[test]
    fn a_repaired_last_batch_has_its_frame_and_both_its_marks_whole() {
        // Four batches in a segment of sixteen, the fourth's records at 10
        // (the mark at the head of its write), 11 (its frame) and 12 (the
        // mark that covers it). A start finds the fourth with one of its
        // marks rotten as well as its frame, and the replica writes it
        // again. After that all three of its records are whole, each in its
        // own unit, so that losing them takes as many faults as it did once
        // the append was answered.
        for lost in [[10, 11], [11, 12]] {
            let disk = formatted(56);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 4, b"repaired");
            drop(store);
            for unit in lost {
                lose(&disk, 1, unit, Loss::Rot);
            }
            let (mut store, found, _) = boot(&disk);
            assert_eq!(firsts(&found), [1, 2, 3, 4], "{lost:?}");
            let op = DiskOp::Replace {
                first: 4,
                frame: frames[3].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done, "{lost:?}");
            drop(store);
            disk.crash();
            let shape = shape(16);
            let layout = shape.layout();
            let bytes = file_bytes(&disk, 1);
            let unit =
                |u: u32| &bytes[u as usize * UNIT as usize..(u as usize + 1) * UNIT as usize];
            let head = Mark::decode(unit(10), layout, 1, shape.at(10));
            let head =
                head.unwrap_or_else(|| panic!("{lost:?}: the mark at the head is not whole"));
            assert_eq!((head.through, head.end), (3, shape.at(12)), "{lost:?}");
            let header = check_replica_frame(unit(11), layout).expect("the frame");
            let covers = Mark::decode(unit(12), layout, 1, shape.at(12));
            let covers =
                covers.unwrap_or_else(|| panic!("{lost:?}: the covering mark is not whole"));
            assert_eq!(
                covers.copies,
                vec![HeaderCopy {
                    unit: 11,
                    header,
                    mark: BatchMark::Plain,
                }],
                "{lost:?}"
            );
            let (_, found, _) = boot(&disk);
            assert_eq!(report(&found), want(&frames), "{lost:?}");
        }
    }

    #[test]
    fn a_repair_that_closes_the_open_end_clears_what_follows_it_in_later_files_and_the_next_append_follows_it()
     {
        // Three batches to a segment: 1, 2 and 3 in the first, after them
        // the mark that closes it, then 4 and 5 in the second.
        let disk = formatted(57);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 5, b"onward");
        assert_eq!(place(&store, 3), (1, 8, 1));
        assert_eq!(place(&store, 4), (2, 2, 1));
        assert_eq!(place(&store, 5), (2, 5, 1));
        drop(store);
        // 3's frame and the marks after it in the first segment rot, and
        // so do the second's header and all its marks: the log ends open
        // at 3, and 4 and 5 lie whole in a file that says nothing of where
        // it starts.
        for unit in [8, 9, 10] {
            lose(&disk, 1, unit, Loss::Rot);
        }
        for unit in [0, 1, 3, 4, 6] {
            lose(&disk, 2, unit, Loss::Rot);
        }
        let (store, found, _) = boot_n(&disk, 12);
        assert_eq!(firsts(&found), [1, 2, 3]);
        assert!(found.superblock.is_none());
        assert_eq!(store.counters().start_steps, 0);
        drop(store);
        // The second file stays, and a second start writes nothing.
        let bytes = (file_bytes(&disk, 1), file_bytes(&disk, 2));
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(firsts(&found), [1, 2, 3]);
        assert_eq!((file_bytes(&disk, 1), file_bytes(&disk, 2)), bytes);
        // 3 written again closes the end. The replica knows the log up to 3
        // and appends 4 next, so 4 and 5, which chain on, go with the file
        // they lie in, and the log ends after 3.
        let op = DiskOp::Replace {
            first: 3,
            frame: frames[2].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        assert!(disk.read_file(LOG, &segment_file(2)).is_none());
        let found = agrees(&disk, 12, &store);
        assert_eq!(report(&found), want(&frames[..3]));
        assert!(found.batches.iter().all(|b| b.intact));
        let mut reader = store.reader();
        assert_eq!(
            read(&mut reader, 1, 9).unwrap(),
            (records_of(&frames[..3]), 4)
        );
        // The next append follows 3: the replica's 4, which the primary
        // sends again.
        let op = DiskOp::Append {
            first: 4,
            frame: frames[3].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames[..4]));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn an_answered_batch_after_an_open_end_is_reported_or_the_superblock_withheld_and_a_repair_that_removes_it_says_so()
     {
        // Three batches to a segment: the fourth, and the fifth where there
        // is one, lie in the second file. Every batch was answered, and the
        // superblock says the group committed 2. The frame of 3 and the
        // marks after it in the first file rot, and so does the header of
        // the second, so the log ends open at 3. After that end lie, in one
        // shape, the frames of 4 and 5 whole, every mark of theirs rotted;
        // in the other, 4 alone, its frame rotted and the mark that covers
        // it whole. A start reports what lies there, or does not report the
        // superblock: the replica then counts on nothing it does not hold
        // and takes its log from its peers. A repair that closes the end
        // and removes what lies after it says so, as a cut does, for
        // whoever follows what the store holds.
        for (count, rotted) in [(5, &[0, 1, 3, 4, 6][..]), (4, &[0, 1, 2][..])] {
            let disk = formatted(60 + count);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, count, b"answered");
            let two = check_batch(&frames[1]).unwrap();
            let state = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: two.last(),
                commit_chain_hash: two.hash(),
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            assert_eq!(place(&store, 3), (1, 8, 1));
            assert_eq!(place(&store, 4), (2, 2, 1));
            let found = agrees(&disk, 12, &store);
            assert!(found.superblock.is_some(), "{count} batches");
            drop(store);
            for unit in [8, 9, 10] {
                lose(&disk, 1, unit, Loss::Rot);
            }
            for &unit in rotted {
                lose(&disk, 2, unit, Loss::Rot);
            }
            let answered: Vec<u64> = (1..=count).collect();
            let (mut store, found, _) = boot_n(&disk, 12);
            assert!(
                found.superblock.is_none() || firsts(&found) == answered,
                "{count} batches: the superblock reported, and answered batches after 3 not: {:?}",
                found_as(&found)
            );
            if firsts(&found) == answered {
                continue;
            }
            assert_eq!(firsts(&found), [1, 2, 3], "{count} batches");
            store.track_held();
            let op = DiskOp::Replace {
                first: 3,
                frame: frames[2].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
            let held = store.take_held();
            let found = agrees(&disk, 12, &store);
            assert_eq!(report(&found), want(&frames[..3]), "{count} batches");
            assert!(
                held.contains(&Held::Above { after: 3 }),
                "{count} batches: the repair that closed the end at 3 removed answered batches after it and did not say so: {held:?}"
            );
        }
    }

    #[test]
    fn units_after_the_mark_that_closes_a_segment_never_hold_what_the_next_segment_lost() {
        let disk = formatted(58);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 5, b"closed");
        assert_eq!(place(&store, 4), (2, 2, 1));
        assert_eq!(place(&store, 5), (2, 5, 1));
        drop(store);
        // The unit after the mark that closes the first segment rots, and
        // so do the second segment's header and the three units of 4's
        // write: 4's positions are held by those three units, and by no
        // unit of the first segment.
        lose(&disk, 1, 11, Loss::Rot);
        assert!(disk.corrupt(LOG, &segment_file(2), 2000, 0x01));
        for unit in 1..=3 {
            lose(&disk, 2, unit, Loss::Rot);
        }
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(
            found_as(&found),
            vec![
                (1, true, true),
                (2, true, true),
                (3, true, true),
                (4, false, false),
                (5, true, true)
            ]
        );
        assert_eq!(place(&store, 4), (2, 1, 3));
        let op = DiskOp::Replace {
            first: 4,
            frame: frames[3].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        let found = agrees(&disk, 12, &store);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn beside_a_superblock_it_cannot_trust_a_released_log_whose_first_file_lost_its_header_starts_after_its_first_mark()
     {
        let disk = formatted(59);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 9, b"released");
        let state = released(&check_batch(&frames[2]).unwrap());
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        assert_eq!(store.run(DiskOp::Release { upto: 3 }), DiskDone::Done);
        assert_eq!(place(&store, 4), (2, 2, 1));
        drop(store);
        // The superblock cannot be trusted, and the first file left has lost
        // its header alone: the mark at the head of its first write says
        // the log reached 3 before it.
        damage_superblock(&disk);
        assert!(disk.corrupt(LOG, &segment_file(2), 2000, 0x01));
        let (store, found, _) = boot_n(&disk, 12);
        assert!(found.superblock.is_none());
        assert_eq!(firsts(&found), (4..=9).collect::<Vec<_>>());
        assert!(found.batches.iter().all(|b| b.intact));
        drop(store);
        // The next start finds the same.
        let (_, found, _) = boot_n(&disk, 12);
        assert_eq!(firsts(&found), (4..=9).collect::<Vec<_>>());
    }

    #[test]
    fn a_frame_whose_header_is_lost_is_known_by_the_copy_in_the_mark_after_it_and_written_again() {
        let disk = formatted(16);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 3, b"copy");
        let (seq, at, _) = place(&store, 2);
        drop(store);
        let damaged = u64::from(at) * UNIT + 8;
        assert!(disk.corrupt(LOG, &segment_file(seq), damaged, 0x01));
        let (mut store, found, stats) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, true, false), (3, true, true)]
        );
        assert_eq!(stats.faulty, 1);
        assert_eq!(store.counters().start_steps, 0);
        // What lies there is given as it is, and passes no check.
        let DiskDone::Read(Some(bytes)) = store.run(DiskOp::Read { first: 2 }) else {
            panic!("a read");
        };
        assert!(check_batch(&bytes).is_err());
        let op = DiskOp::Replace {
            first: 2,
            frame: frames[1].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        assert_eq!(store.stats().replaced, 1);
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(frames[1].clone()))
        );
        drop(store);
        disk.crash();
        let (_, found, stats) = boot_n(&disk, 12);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats, BootStats::default());
    }

    #[test]
    fn a_run_of_frames_whose_headers_are_lost_is_one_batch_until_each_is_written_again() {
        let disk = formatted(17);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 4, b"run");
        assert_eq!(place(&store, 2), (1, 5, 1));
        assert_eq!(place(&store, 3), (1, 8, 1));
        drop(store);
        // The frames of 2 and 3 lose their headers, and so do the marks
        // around them: nothing says where one ends and the next starts.
        for unit in 5..=9 {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, stats) = boot(&disk);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, false, false), (4, true, true)]
        );
        assert_eq!(stats.faulty, 1);
        assert_eq!(place(&store, 2), (1, 5, 5));
        assert_eq!(
            store.run(DiskOp::Read { first: 3 }),
            DiskDone::Read(Some(Bytes::new()))
        );
        let mut reader = store.reader();
        assert!(matches!(
            read(&mut reader, 1, 9),
            Err(LogError::Corrupt { lsn: Lsn(2), .. })
        ));
        // 2 written again, with the mark that covers it in the unit after
        // it: what is left of the units after that mark is a batch that
        // starts at 3.
        let op = |k: usize| DiskOp::Replace {
            first: k as u64 + 1,
            frame: frames[k].clone(),
        };
        assert_eq!(store.run(op(1)), DiskDone::Done);
        assert_eq!(place(&store, 2), (1, 5, 1));
        assert_eq!(place(&store, 3), (1, 7, 3));
        let found = agrees(&disk, 16, &store);
        assert_eq!(
            found_as(&found),
            vec![
                (1, true, true),
                (2, true, true),
                (3, false, false),
                (4, true, true)
            ]
        );
        // 3 written again, where the units that were left start.
        assert_eq!(store.run(op(2)), DiskDone::Done);
        assert_eq!(place(&store, 3), (1, 7, 1));
        let found = agrees(&disk, 16, &store);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(read(&mut reader, 1, 9).unwrap(), (records_of(&frames), 5));
    }

    #[test]
    fn another_batch_is_written_over_a_run_whose_headers_are_lost_where_it_fits_and_refused_where_not()
     {
        let disk = formatted(117);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 4, b"run");
        drop(store);
        for unit in 5..=9 {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let (mut store, found, _) = boot(&disk);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, false, false), (4, true, true)]
        );
        let parent = check_batch(&frames[0]).unwrap().hash();
        // A batch that reaches into the batch after the run does not take
        // its place. Nothing is written, and the store goes on.
        let (long, _) = batch(2, parent, &[b"a", b"b", b"c"]);
        let op = DiskOp::Overwrite {
            first: 2,
            frame: long,
        };
        assert_eq!(store.run(op), DiskDone::Refused);
        assert_eq!(store.stats().unfit, 1);
        assert!(!store.stopped());
        assert_eq!(place(&store, 2), (1, 5, 5));
        agrees(&disk, 16, &store);
        // Another batch of the first position of the run does, with the
        // mark that covers it in the unit after it: what is left of the
        // units after that mark is a batch that starts after it.
        let (other, hash) = frame(2, parent, b"other");
        let op = DiskOp::Overwrite {
            first: 2,
            frame: other.clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        assert_eq!(store.stats().overwritten, 1);
        assert_eq!(store.stats().replaced, 0);
        assert_eq!(place(&store, 2), (1, 5, 1));
        assert_eq!(place(&store, 3), (1, 7, 3));
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(other))
        );
        let found = agrees(&disk, 16, &store);
        assert_eq!(
            found_as(&found),
            vec![
                (1, true, true),
                (2, true, true),
                (3, false, false),
                (4, true, true)
            ]
        );
        assert_eq!(found.batches[1].header.map(|h| h.hash()), Some(hash));
    }

    #[test]
    fn a_batch_to_be_written_over_one_fails_where_nothing_shows_what_the_batch_there_is() {
        // No batch starts at the position, or the batch to write starts
        // elsewhere than it is said to: nothing shows that the batch there
        // is another one, and nothing can be written. The store fails, as
        // for any operation it cannot carry out, and a start finds what it
        // found before.
        for elsewhere in [false, true] {
            let disk = formatted(119 + u64::from(elsewhere));
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 4, b"run");
            drop(store);
            for unit in 5..=9 {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            let run = vec![(1, true, true), (2, false, false), (4, true, true)];
            let (mut store, found, _) = boot(&disk);
            assert_eq!(found_as(&found), run);
            let first = if elsewhere { 2 } else { 3 };
            let op = DiskOp::Overwrite {
                first,
                frame: frames[2].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Failed);
            assert!(store.stopped());
            assert_eq!(store.stats().unfit, 0);
            drop(store);
            let (_, found, _) = boot(&disk);
            assert_eq!(found_as(&found), run);
        }
    }

    #[test]
    fn the_open_end_of_a_log_is_written_over_with_a_smaller_equal_or_larger_batch() {
        for (i, payload_len) in [5usize, 5000, 9000].into_iter().enumerate() {
            let disk = formatted(121 + i as u64);
            let (mut store, _, _) = boot_n(&disk, 12);
            let mut frames = append(&mut store, 1, b"first");
            let parent = check_batch(&frames[0]).unwrap().hash();
            // The last batch takes two units. Its header and the mark
            // after it are lost: the log is open there.
            let (two, _) = frame(2, parent, &[7; 5000]);
            let op = DiskOp::Append {
                first: 2,
                frame: two.clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
            assert_eq!(place(&store, 2), (1, 5, 2));
            drop(store);
            for unit in [5, 7] {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            let (mut store, found, _) = boot_n(&disk, 12);
            assert_eq!(found_as(&found), vec![(1, true, true), (2, false, false)]);
            assert!(store.open);
            assert_eq!(place(&store, 2), (1, 5, 2));
            // A batch of fewer, the same, or more units (cut and appended
            // when it needs more units than the slot held) closes the log,
            // and the log goes on.
            let payload = vec![9u8; payload_len];
            let over = if payload_len == 5000 {
                two.clone()
            } else {
                frame(2, parent, &payload).0
            };
            let op = DiskOp::Overwrite {
                first: 2,
                frame: over.clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done, "len {payload_len}");
            assert_eq!(store.stats().overwritten, 1, "len {payload_len}");
            assert!(!store.open, "len {payload_len}");
            frames.push(over);
            assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
            extend(&mut store, &mut frames, 2, b"closed");
            let found = agrees(&disk, 12, &store);
            assert_eq!(report(&found), want(&frames));
            assert!(found.batches.iter().all(|b| b.intact));
        }
    }

    #[test]
    fn a_batch_that_closes_an_open_end_before_the_position_its_marks_name_closes_it_on_the_disk_too()
     {
        // Where the log's end is open, the marks after it name the first
        // position of its last batch: a cut that keeps a batch without a
        // header, and takes the one without a header after it, writes
        // them. When the frames of two batches and the marks between them
        // are lost, one run of units holds both, and it starts before that
        // position. A batch of the run's first position, written over it,
        // ends before that position and closes the log: a start that
        // follows finds the log the store knows, with nothing after the
        // batch, and the log goes on. The marks of the end keep the copies
        // of the headers before it.
        for over in [false, true] {
            let disk = formatted(125 + u64::from(over));
            let (mut store, _, _) = boot_n(&disk, 24);
            let mut frames = append(&mut store, 4, b"run");
            let parent = check_batch(&frames[3]).unwrap().hash();
            let (long, parent) = frame(5, parent, &[7; 5000]);
            let op = DiskOp::Append {
                first: 5,
                frame: long,
            };
            assert_eq!(store.run(op), DiskDone::Done);
            let (sixth, _) = frame(6, parent, b"sixth");
            let op = DiskOp::Append {
                first: 6,
                frame: sixth,
            };
            assert_eq!(store.run(op), DiskDone::Done);
            assert_eq!(place(&store, 4), (1, 11, 1));
            assert_eq!(place(&store, 5), (1, 14, 2));
            assert_eq!(place(&store, 6), (1, 18, 1));
            drop(store);
            // The last two batches lose their headers and the marks that
            // cover them. The mark at the head of the last says where the
            // one before it ends, and the end is open at 6.
            for unit in [14, 16, 18, 19] {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            let (mut store, found, _) = boot_n(&disk, 24);
            let whole = vec![(1, true, true), (2, true, true), (3, true, true)];
            let mut open = whole.clone();
            open.extend([(4, true, true), (5, false, false), (6, false, false)]);
            assert_eq!(found_as(&found), open);
            assert!(store.open);
            // The cut keeps 5, whose end nothing after it says once 6 is
            // gone: its marks leave the end open at 5.
            assert_eq!(store.run(DiskOp::Truncate { after: 5 }), DiskDone::Done);
            assert!(store.open);
            assert_eq!(store.last, Some(5));
            drop(store);
            // The batch before it loses its header, the mark that covers
            // it and the marks at the head of the two after it: one run
            // from 4.
            for unit in [11, 12, 13, 17] {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            let (mut store, found, _) = boot_n(&disk, 24);
            let mut run = whole.clone();
            run.push((4, false, false));
            assert_eq!(found_as(&found), run);
            assert!(store.open);
            assert_eq!(store.last, Some(5));
            let parent = check_batch(&frames[2]).unwrap().hash();
            let (other, _) = frame(4, parent, b"other");
            let op = if over {
                DiskOp::Overwrite {
                    first: 4,
                    frame: other.clone(),
                }
            } else {
                DiskOp::Replace {
                    first: 4,
                    frame: other.clone(),
                }
            };
            assert_eq!(store.run(op), DiskDone::Done);
            assert!(!store.open);
            assert_eq!(store.last, Some(4));
            frames.truncate(3);
            frames.push(other);
            assert_eq!(report(&agrees(&disk, 24, &store)), want(&frames));
            extend(&mut store, &mut frames, 2, b"closed");
            let found = agrees(&disk, 24, &store);
            assert_eq!(report(&found), want(&frames));
            assert!(found.batches.iter().all(|b| b.intact));
            drop(store);
            // The third batch loses its header and the mark that covers
            // it: the marks written again still tell its header.
            for unit in [8, 9] {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            let (_, found, _) = boot_n(&disk, 24);
            assert_eq!(report(&found), want(&frames));
            assert_eq!(found_as(&found)[2], (3, true, false));
        }
    }

    #[test]
    fn a_log_whose_last_frame_lost_its_header_and_its_mark_is_open_until_it_is_written_again() {
        let disk = formatted(18);
        let (mut store, _, _) = boot_n(&disk, 12);
        let mut frames = append(&mut store, 2, b"open");
        assert_eq!(place(&store, 2), (1, 5, 1));
        drop(store);
        for unit in [5, 6] {
            assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
        }
        let before = file_bytes(&disk, 1);
        let (mut store, found, stats) = boot_n(&disk, 12);
        assert_eq!(found_as(&found), vec![(1, true, true), (2, false, false)]);
        // The start writes nothing at an end that is open: every later
        // start reads the same units and keeps the same batch.
        assert_eq!(stats.recorded, 0);
        assert_eq!(store.counters().start_steps, 0);
        assert_eq!(file_bytes(&disk, 1), before);
        assert!(store.open);
        // Nothing is appended to a log whose end is not known.
        let (third, _) = frame(3, 0, b"three");
        let op = DiskOp::Append {
            first: 3,
            frame: third,
        };
        assert_eq!(store.run(op), DiskDone::Failed);
        assert!(store.stopped());
        drop(store);
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(found_as(&found), vec![(1, true, true), (2, false, false)]);
        assert_eq!(store.counters().start_steps, 0);
        // Written again, the batch closes the log, and the log goes on.
        let op = DiskOp::Replace {
            first: 2,
            frame: frames[1].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        assert!(!store.open);
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
        extend(&mut store, &mut frames, 2, b"closed");
        let found = agrees(&disk, 12, &store);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn bits_flipped_in_the_zeros_of_a_segment_made_ahead_never_stop_a_start() {
        for open in [false, true] {
            let disk = formatted(19);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 4, b"ahead");
            assert_eq!(place(&store, 4), (2, 2, 1));
            drop(store);
            let ahead = segment_file(3);
            assert!(disk.dir(LOG).exists(&ahead).unwrap());
            if open {
                // The last frame loses its header and the mark that
                // covers it: the log's end is open.
                for unit in [2, 3] {
                    assert!(disk.corrupt(LOG, &segment_file(2), unit * UNIT + 8, 0x01));
                }
            }
            // Two units of the file made ahead, which holds nothing of
            // the log, rot.
            for unit in [3, 7] {
                assert!(disk.corrupt(LOG, &ahead, unit * UNIT + 100, 0x01));
            }
            let started = SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape(12));
            let (_, found, _) = started.unwrap_or_else(|e| panic!("open {open}: {e}"));
            if open {
                let whole = [(1, true, true), (2, true, true), (3, true, true)];
                let mut want_open = whole.to_vec();
                want_open.push((4, false, false));
                assert_eq!(found_as(&found), want_open, "open {open}");
            } else {
                assert_eq!(report(&found), want(&frames), "open {open}");
            }
        }
    }

    #[test]
    fn a_file_that_cannot_be_made_for_a_segment_stops_the_store_and_is_not_made_again() {
        // The file of the first segment fails: the append that needs it
        // fails, the store stops, and nothing is left behind.
        let stage = Stage::new(19, 12, false);
        let (mut store, _, _) = stage.boot();
        stage.disk.fail_next_creates_in(LOG, 1);
        let (f, _) = frame(1, 0, b"never");
        let op = || DiskOp::Append {
            first: 1,
            frame: f.clone(),
        };
        assert_eq!(store.run(op()), DiskDone::Failed);
        assert!(store.stopped());
        assert_eq!(store.stats().failed, 1);
        assert_eq!(stage.prepared(1), 1);
        assert!(stage.disk.dir(LOG).list().unwrap().is_empty());
        // A new start is the second try.
        drop(store);
        let (mut store, found, _) = stage.boot();
        assert!(found.batches.is_empty());
        assert_eq!(store.run(op()), DiskDone::Done);
        assert_eq!(stage.prepared(1), 2);
    }

    #[test]
    fn a_file_made_ahead_whose_preparation_failed_stops_the_store_at_the_append_that_needs_it() {
        // The append that starts the second segment asks for the file of
        // the third. The sync of the directory that makes it fails once,
        // and would not fail again: on a directory that makes the file at
        // once it fails on the way of that append, on one that makes it in
        // the background while the append that needs it waits.
        for slow in [false, true] {
            let stage = Stage::new(51 + u64::from(slow), 12, slow);
            let (mut store, _, _) = stage.boot();
            let mut frames = append(&mut store, 3, b"made");
            if !slow {
                stage.disk.fail_next_dir_syncs_in(LOG, 1);
            }
            extend(&mut store, &mut frames, 1, b"ahead");
            if slow {
                stage.disk.fail_next_dir_syncs_in(LOG, 1);
            }
            // Appends that do not need the file do not look at it.
            extend(&mut store, &mut frames, 2, b"ahead");
            assert_eq!(place(&store, 6), (2, 8, 1), "slow {slow}");
            let end = check_batch(&frames[5]).unwrap();
            let (seventh, _) = frame(7, end.hash(), b"seven");
            let op = || DiskOp::Append {
                first: 7,
                frame: seventh.clone(),
            };
            assert_eq!(store.run(op()), DiskDone::Failed, "slow {slow}");
            assert!(store.stopped());
            assert_eq!(store.stats().failed, 1);
            let quiet = stage.disk.stats_in(LOG);
            assert_eq!(quiet.failed_dir_syncs, 1, "slow {slow}");
            // The file was asked for once, and is not made again: what
            // follows fails, and none of it reaches the disk.
            assert_eq!(stage.prepared(3), 1, "slow {slow}");
            assert_eq!(store.run(op()), DiskDone::Failed);
            assert_eq!(stage.disk.stats_in(LOG), quiet, "slow {slow}");
            assert_eq!(stage.prepared(3), 1, "slow {slow}");
            // A new start, the only second try, finds every batch that was
            // answered, and the log goes on.
            drop(store);
            let (mut store, found, _) = stage.boot();
            assert_eq!(report(&found), want(&frames), "slow {slow}");
            assert!(found.batches.iter().all(|b| b.intact));
            assert_eq!(store.run(op()), DiskDone::Done, "slow {slow}");
            frames.push(seventh.clone());
            assert_eq!(report(&agrees(&stage.disk, 12, &store)), want(&frames));
        }
    }

    #[test]
    fn a_cut_that_takes_away_a_file_whose_preparation_failed_stops_the_store_and_changes_nothing() {
        // The file of the third segment, asked for on the way of the
        // append that starts the second, fails at the sync of the
        // directory. A cut back into the first segment looks at it before
        // it takes it away.
        let stage = Stage::new(53, 12, false);
        let (mut store, _, _) = stage.boot();
        let mut frames = append(&mut store, 3, b"made");
        stage.disk.fail_next_dir_syncs_in(LOG, 1);
        extend(&mut store, &mut frames, 1, b"ahead");
        assert_eq!(place(&store, 4), (2, 2, 1));
        let quiet = stage.disk.stats_in(LOG);
        assert_eq!(quiet.failed_dir_syncs, 1);
        assert_eq!(store.run(DiskOp::Truncate { after: 2 }), DiskDone::Failed);
        assert!(store.stopped());
        assert_eq!(store.stats().failed, 1);
        // Nothing of the cut reached the disk, and nothing was made again.
        assert_eq!(stage.disk.stats_in(LOG), quiet);
        assert_eq!(stage.prepared(3), 1);
        // A new start finds every batch that was answered.
        drop(store);
        let (_, found, _) = stage.boot();
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
    }

    #[test]
    fn a_file_longer_than_a_segment_is_refused_at_a_start_before_any_of_it_is_read() {
        let stage = Stage::new(54, 12, false);
        let (mut store, _, _) = stage.boot();
        append(&mut store, 2, b"long");
        drop(store);
        // The file of the first segment, one unit longer than a segment.
        let mut file = stage.disk.dir(LOG).open(&segment_file(1)).unwrap();
        file.set_len(13 * UNIT).unwrap();
        file.sync().unwrap();
        drop(file);
        let before = stage.reads();
        let refused = match SegmentStore::boot(stage.log(), stage.disk.dir(META), stage.shape()) {
            Ok(_) => panic!("a start took a file longer than a segment"),
            Err(e) => e,
        };
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        assert!(refused.to_string().contains("longer than a segment"));
        assert_eq!(stage.reads(), before, "the start read the file");
    }

    #[test]
    fn a_full_disk_takes_what_fits_the_segment_made_ahead_and_stops_the_store_at_the_next() {
        let disk = formatted(28);
        let (mut store, _, _) = boot_n(&disk, 12);
        let mut frames = append(&mut store, 3, b"room");
        // The first segment is full and the file of the second is made.
        // Then the disk has no room for more.
        disk.set_room(Some(0));
        // Writing into a file made ahead needs none.
        extend(&mut store, &mut frames, 3, b"none");
        assert_eq!(place(&store, 6), (2, 8, 1));
        // The file of the third segment could not be made, and the append
        // that needs it stops the store without trying again.
        let end = check_batch(&frames[5]).unwrap();
        let (seventh, _) = frame(7, end.hash(), b"seven");
        let op = || DiskOp::Append {
            first: 7,
            frame: seventh.clone(),
        };
        assert_eq!(store.run(op()), DiskDone::Failed);
        assert!(store.stopped());
        assert_eq!(disk.stats_in(LOG).no_room, 1);
        // With room again, a new start finds the log whole, and it goes on.
        drop(store);
        disk.set_room(None);
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(store.run(op()), DiskDone::Done);
        frames.push(seventh.clone());
        assert_eq!(report(&agrees(&disk, 12, &store)), want(&frames));
    }

    #[test]
    fn a_failed_sync_change_of_length_removal_or_sync_of_the_directory_stops_the_store_for_good() {
        for fault in 0..4 {
            let disk = formatted(40 + fault);
            let (mut store, _, _) = boot_n(&disk, 12);
            let frames = append(&mut store, 5, b"fail");
            let end = check_batch(&frames[4]).unwrap();
            let (sixth, _) = frame(6, end.hash(), b"six");
            // With each, what a new start may find afterwards: the first
            // batch, and the last at the least and at the most.
            let (op, from, to) = match fault {
                0 => {
                    // The frame may be in the file all the same.
                    disk.fail_next_syncs_in(LOG, 1);
                    let op = DiskOp::Append {
                        first: 6,
                        frame: sixth.clone(),
                    };
                    (op, 1, (5, 6))
                }
                1 => {
                    disk.fail_next_set_lens_in(LOG, 1);
                    (DiskOp::Truncate { after: 4 }, 1, (5, 5))
                }
                2 => {
                    disk.fail_next_removes_in(LOG, 1);
                    (DiskOp::Truncate { after: 3 }, 1, (5, 5))
                }
                _ => {
                    let state = released(&check_batch(&frames[2]).unwrap());
                    assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
                    disk.fail_next_dir_syncs_in(LOG, 1);
                    (DiskOp::Release { upto: 3 }, 4, (5, 5))
                }
            };
            assert_eq!(store.run(op), DiskDone::Failed, "fault {fault}");
            assert!(store.stopped());
            assert_eq!(store.stats().failed, 1);
            // Nothing is tried again: what follows fails, and none of it
            // reaches the disk.
            let quiet = disk.stats_in(LOG);
            assert_eq!(store.run(DiskOp::Truncate { after: 1 }), DiskDone::Failed);
            let op = DiskOp::Append {
                first: 6,
                frame: sixth,
            };
            assert_eq!(store.run(op), DiskDone::Failed);
            assert_eq!(disk.stats_in(LOG), quiet, "fault {fault}");
            assert_eq!(store.stats().failed, 1);
            // A new start reads back what the files hold: a log that is
            // whole.
            drop(store);
            let (_, found, _) = boot_n(&disk, 12);
            assert!(
                found.batches.iter().all(|b| b.intact && b.header.is_some()),
                "fault {fault}"
            );
            let firsts: Vec<u64> = found.batches.iter().map(|b| b.first).collect();
            let last = firsts.last().copied().unwrap_or(0);
            assert!(
                (from..=last).eq(firsts.iter().copied()) && to.0 <= last && last <= to.1,
                "fault {fault}: the log holds {firsts:?}"
            );
        }
    }

    /// What a store did to the directory of its log, as the tests count
    /// it.
    struct Seen {
        /// The size of a unit, in bytes.
        unit: u64,
        /// Reads of the files.
        reads: AtomicU64,
        /// Listings of the directory.
        lists: AtomicU64,
        /// Writes and changes of length that are not whole units.
        ragged: AtomicU64,
        /// The files the store asked to be made ahead, by name, in order.
        prepared: Mutex<Vec<String>>,
    }

    /// The directory of the log as these tests hand it to a store. It
    /// counts what the store does, and when it is `slow` it makes a file
    /// ahead in steps, as a directory that works in the background does,
    /// where the simulated one makes it at once: the file with its length,
    /// then at one poll each the sync of the file, the sync of the
    /// directory and the answer.
    struct Probe {
        inner: Arc<dyn Dir>,
        seen: Arc<Seen>,
        slow: bool,
    }

    impl Probe {
        fn counted(&self, inner: Box<dyn File>) -> Box<dyn File> {
            let seen = self.seen.clone();
            Box::new(Counted { inner, seen })
        }
    }

    impl Dir for Probe {
        fn list(&self) -> io::Result<Vec<String>> {
            self.seen.lists.fetch_add(1, Ordering::Relaxed);
            self.inner.list()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(self.counted(self.inner.open(name)?))
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(self.counted(self.inner.create(name)?))
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn sync(&self) -> io::Result<()> {
            self.inner.sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            self.inner.subdir(name)
        }

        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            self.inner.open_subdir(name)
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.seen.prepared.lock().unwrap().push(name.to_string());
            if !self.slow {
                return self.inner.begin_prepare(name, len);
            }
            let mut file = match self.inner.create(name) {
                Ok(file) => file,
                Err(e) => return Box::new(zr_io::Ready(Some(Err(e)))),
            };
            if let Err(e) = file.set_len(len) {
                let _ = self.inner.remove(name);
                return Box::new(zr_io::Ready(Some(Err(e))));
            }
            let dir = self.inner.clone();
            Box::new(Slow {
                dir,
                file,
                polls: 0,
            })
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.inner.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
    }

    /// A file being made ahead by a [`Probe`] that is slow.
    struct Slow {
        dir: Arc<dyn Dir>,
        file: Box<dyn File>,
        polls: u32,
    }

    impl zr_io::Pending for Slow {
        fn poll(&mut self) -> Option<io::Result<()>> {
            self.polls += 1;
            match self.polls {
                1 => self.file.sync().err().map(Err),
                2 => self.dir.sync().err().map(Err),
                _ => Some(Ok(())),
            }
        }

        fn wait(&mut self, _timeout: Duration) {}
    }

    /// A file of a [`Probe`].
    struct Counted {
        inner: Box<dyn File>,
        seen: Arc<Seen>,
    }

    impl Counted {
        fn whole(&self, bytes: u64) {
            if !bytes.is_multiple_of(self.seen.unit) {
                self.seen.ragged.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    impl File for Counted {
        fn len(&self) -> io::Result<u64> {
            self.inner.len()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.seen.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.whole(offset);
            self.whole(data.len() as u64);
            self.inner.write_at(offset, data)
        }

        fn sync(&mut self) -> io::Result<()> {
            self.inner.sync()
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.whole(len);
            self.inner.set_len(len)
        }

        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
            self.inner.begin_write_sync(offset, buf)
        }

        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            self.inner.poll_write_sync()
        }
    }

    /// A simulated disk with a replica formatted on it, and the directory
    /// of its log behind a [`Probe`].
    struct Stage {
        disk: SimDisk,
        seen: Arc<Seen>,
        unit: u32,
        n: u32,
        slow: bool,
    }

    impl Stage {
        fn new(seed: u64, n: u32, slow: bool) -> Stage {
            Stage::sized(seed, UNIT as u32, n, slow)
        }

        fn sized(seed: u64, unit: u32, n: u32, slow: bool) -> Stage {
            let disk = formatted(seed);
            disk.record_rewrites();
            let seen = Arc::new(Seen {
                unit: u64::from(unit),
                reads: AtomicU64::new(0),
                lists: AtomicU64::new(0),
                ragged: AtomicU64::new(0),
                prepared: Mutex::new(Vec::new()),
            });
            Stage {
                disk,
                seen,
                unit,
                n,
                slow,
            }
        }

        fn log(&self) -> Arc<dyn Dir> {
            Arc::new(Probe {
                inner: self.disk.dir(LOG),
                seen: self.seen.clone(),
                slow: self.slow,
            })
        }

        fn shape(&self) -> Shape {
            Shape::new(self.unit, self.n, SECRET, 9).unwrap()
        }

        fn boot(&self) -> Started {
            SegmentStore::boot(self.log(), self.disk.dir(META), self.shape()).unwrap()
        }

        /// A start that stops right after it issued its step number
        /// `stop`: `None` if it did, and the store if it had fewer steps
        /// to take.
        fn boot_until(&self, stop: u64) -> Option<Started> {
            SegmentStore::start(self.log(), self.disk.dir(META), self.shape(), Some(stop)).unwrap()
        }

        fn reads(&self) -> u64 {
            self.seen.reads.load(Ordering::Relaxed)
        }

        /// How many times the store asked for the file of segment `seq`
        /// to be made ahead.
        fn prepared(&self, seq: u64) -> usize {
            let name = segment_file(seq);
            let asked = self.seen.prepared.lock().unwrap();
            asked.iter().filter(|asked| **asked == name).count()
        }

        /// The writes that went over durable data in the directory of the
        /// log since this was last asked: the file and the bytes.
        fn rewrites(&self) -> Vec<(String, Range<u64>)> {
            let log = |(dir, name, span): (String, String, Range<u64>)| {
                (dir == LOG).then_some((name, span))
            };
            self.disk
                .take_rewrites()
                .into_iter()
                .filter_map(log)
                .collect()
        }
    }

    #[test]
    fn an_append_waits_for_the_file_of_its_segment_while_it_is_being_made() {
        let stage = Stage::new(21, 12, true);
        let (mut store, _, _) = stage.boot();
        let (f, _) = frame(1, 0, b"slow");
        let mut pending = store.begin(DiskOp::Append { first: 1, frame: f });
        let mut waits = Vec::new();
        let done = loop {
            let done = store.step(&mut pending);
            waits.push(pending.waiting());
            if let Some(done) = done {
                break done;
            }
        };
        assert_eq!(done, DiskDone::Done);
        // Two steps find the file not made yet and do nothing. Then the
        // write, the mark that covers it, the tail marker, and the answer.
        assert_eq!(waits, vec![true, true, false, false, false, false]);
        assert_eq!(store.counters().waited_for_segment, 1);
        // A crash while the next file is being made leaves a log that
        // starts and goes on, whatever became of that file.
        drop(store);
        stage.disk.crash();
        let (mut store, found, _) = stage.boot();
        let (first, _) = frame(1, 0, b"slow");
        let mut frames = vec![first];
        assert_eq!(report(&found), want(&frames));
        extend(&mut store, &mut frames, 7, b"on");
        drop(store);
        stage.disk.crash();
        let (_, found, _) = stage.boot();
        assert_eq!(report(&found), want(&frames));
    }

    #[test]
    fn an_append_is_two_durable_writes_and_one_more_for_each_segment_it_ends() {
        let stage = Stage::new(24, 12, true);
        let (mut store, _, _) = stage.boot();
        let mut frames = Vec::new();
        extend(&mut store, &mut frames, 1, b"first");
        // What one more append costs: writes, syncs of files and syncs of
        // the directory as the disk counts them, then the durable writes
        // and the waits for a file as the store counts them.
        let cost = |store: &mut SegmentStore, frames: &mut Vec<Bytes>| {
            let (disk, counters) = (stage.disk.stats_in(LOG), store.counters().clone());
            extend(store, frames, 1, b"next");
            let (now, after) = (stage.disk.stats_in(LOG), store.counters().clone());
            (
                now.writes - disk.writes,
                now.syncs - disk.syncs,
                now.dir_syncs - disk.dir_syncs,
                after.append_syncs - counters.append_syncs,
                after.waited_for_segment - counters.waited_for_segment,
            )
        };
        // Inside a segment: the mark and the frame, then the mark that
        // covers it.
        assert_eq!(cost(&mut store, &mut frames), (2, 2, 0, 2, 0));
        assert_eq!(cost(&mut store, &mut frames), (2, 2, 0, 2, 0));
        // The file of the next segment comes ready in the background.
        while matches!(store.disk.spare, Spare::Preparing { .. }) {
            store.disk.poll_spare();
        }
        assert_eq!(store.disk.spare, Spare::Ready(2));
        // Into the next segment: one more write, for the mark that ends
        // the one before. No file is made on the way, and the directory is
        // not synced.
        assert_eq!(cost(&mut store, &mut frames), (3, 3, 0, 3, 0));
        assert_eq!(place(&store, 4), (2, 2, 1));
        assert_eq!(cost(&mut store, &mut frames), (2, 2, 0, 2, 0));
        assert_eq!(cost(&mut store, &mut frames), (2, 2, 0, 2, 0));
        // Found not ready, the file is waited for: its sync and the sync
        // of the directory fall on the way of the append.
        assert_eq!(cost(&mut store, &mut frames), (3, 4, 1, 3, 1));
        assert_eq!(place(&store, 7), (3, 2, 1));
    }

    #[test]
    fn a_reader_finds_batches_through_the_index_and_lists_no_directory() {
        let stage = Stage::new(22, 12, false);
        let (mut store, _, _) = stage.boot();
        let mut frames = append(&mut store, 8, b"read");
        let end = check_batch(&frames[7]).unwrap();
        let payloads: [&[u8]; 3] = [b"nine", b"ten", b"eleven"];
        let (three, _) = batch(9, end.hash(), &payloads);
        let op = DiskOp::Append {
            first: 9,
            frame: three.clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        frames.push(three);
        let all = records_of(&frames);
        let mut reader = store.reader();
        assert_eq!(reader.last(), Lsn(u64::MAX - 1));
        // Everything, across three segments.
        assert_eq!(read(&mut reader, 1, usize::MAX).unwrap(), (all.clone(), 12));
        // No more than asked for, and from the middle of a batch.
        assert_eq!(read(&mut reader, 1, 3).unwrap(), (all[..3].to_vec(), 4));
        assert_eq!(read(&mut reader, 10, 1).unwrap(), (all[9..10].to_vec(), 11));
        // Nothing after the end, until there is.
        assert_eq!(read(&mut reader, 12, 5).unwrap(), (Vec::new(), 12));
        extend(&mut store, &mut frames, 1, b"twelve");
        let all = records_of(&frames);
        assert_eq!(read(&mut reader, 11, 5).unwrap(), (all[10..].to_vec(), 13));
        // A reader opened as the replica opens one reads the same.
        let open = store.opener();
        let mut other = (open.as_ref())().unwrap();
        let mut got = Vec::new();
        let next = other
            .read(Lsn(1), usize::MAX, &mut |lsn: Lsn, record: &[u8]| {
                got.push((lsn.0, record.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!((got, next), (all.clone(), Lsn(13)));
        other.release_before(Lsn(5)).unwrap();
        // Released: out of range at once, whatever segment the reader was
        // in, and whether the batch's segment is gone or not.
        release(&mut store, &frames, 4);
        assert!(matches!(
            read(&mut reader, 2, 5),
            Err(LogError::OutOfRange(Lsn(2)))
        ));
        assert!(matches!(
            read(&mut reader, 4, 5),
            Err(LogError::OutOfRange(Lsn(4)))
        ));
        assert_eq!(
            read(&mut reader, 5, usize::MAX).unwrap(),
            (all[4..].to_vec(), 13)
        );
        // A cut, and other batches in the place of those it took: the
        // reader gives what the log holds now.
        assert_eq!(store.run(DiskOp::Truncate { after: 6 }), DiskDone::Done);
        frames.truncate(6);
        let all = records_of(&frames);
        assert_eq!(
            read(&mut reader, 5, usize::MAX).unwrap(),
            (all[4..].to_vec(), 7)
        );
        extend(&mut store, &mut frames, 3, b"other");
        let all = records_of(&frames);
        assert_eq!(
            read(&mut reader, 5, usize::MAX).unwrap(),
            (all[4..].to_vec(), 10)
        );
        // Damage: the batch is named, and what lies before it was given.
        let (seq, at, _) = place(&store, 6);
        let damaged = u64::from(at) * UNIT + 55;
        assert!(stage.disk.corrupt(LOG, &segment_file(seq), damaged, 0x20));
        let mut got = Vec::new();
        let failed = reader.read(Lsn(5), usize::MAX, &mut |lsn: Lsn, _: &[u8]| {
            got.push(lsn.0);
            Ok(())
        });
        assert!(matches!(failed, Err(LogError::Corrupt { lsn: Lsn(6), .. })));
        assert_eq!(got, vec![5]);
        // The start listed the directory once, and nothing has since.
        assert_eq!(stage.seen.lists.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_start_is_refused_by_files_that_are_not_of_this_log_and_changes_none_of_them() {
        let disk = formatted(23);
        let (mut store, _, _) = boot_n(&disk, 12);
        let frames = append(&mut store, 8, b"mine");
        drop(store);
        let names = disk.dir(LOG).list().unwrap();
        let files = |disk: &SimDisk| -> Vec<Option<Vec<u8>>> {
            names.iter().map(|n| disk.read_file(LOG, n)).collect()
        };
        let before = files(&disk);
        let refused = |shape: Option<Shape>| {
            let shape = shape.expect("a shape");
            match SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape) {
                Ok(_) => panic!("the start was not refused"),
                Err(e) => e.kind(),
            }
        };
        let not_this = io::ErrorKind::InvalidData;
        // Sealed under another secret.
        assert_eq!(
            refused(Shape::new(4096, 12, LogSecret::new(77), 9)),
            not_this
        );
        // Segments of another size.
        assert_eq!(refused(Shape::new(4096, 16, SECRET, 9)), not_this);
        // Another cluster's.
        assert_eq!(refused(Shape::new(4096, 12, SECRET, 10)), not_this);
        assert_eq!(before, files(&disk));
        let (store, found, _) = boot_n(&disk, 12);
        assert_eq!(report(&found), want(&frames));
        drop(store);
        // A segment is missing from the middle of the log.
        disk.dir(LOG).remove(&segment_file(2)).unwrap();
        assert_eq!(refused(Shape::new(4096, 12, SECRET, 9)), not_this);
    }

    #[test]
    fn a_start_reads_no_more_for_what_was_released() {
        // Each time three segments are left and the file made ahead, with
        // nine batches above the position released.
        let reads = |count: u64, gone: usize| {
            let stage = Stage::new(25, 16, false);
            let (mut store, _, _) = stage.boot();
            let frames = append(&mut store, count, b"kept");
            release(&mut store, &frames, gone);
            drop(store);
            let before = stage.reads();
            let (_, found, _) = stage.boot();
            assert_eq!(found.batches.len(), count as usize - gone);
            assert_eq!(stage.disk.dir(LOG).list().unwrap().len(), 4);
            stage.reads() - before
        };
        let (few, many) = (reads(39, 30), reads(199, 190));
        assert!(few > 0);
        assert_eq!(few, many);
    }

    #[test]
    fn a_start_reads_no_body_at_or_below_the_commit_point_and_a_read_finds_the_damage() {
        let start = |committed: usize| {
            let stage = Stage::new(30, 12, false);
            let (mut store, _, _) = stage.boot();
            // Frames of two units: a body that is not read is a unit that
            // is not read.
            let frames = append(&mut store, 3, &[9u8; 5000]);
            let header = check_batch(&frames[committed - 1]).unwrap();
            let state = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: header.last(),
                commit_chain_hash: header.hash(),
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            let (seq, at, _) = place(&store, 2);
            drop(store);
            let damaged = u64::from(at) * UNIT + 600;
            assert!(stage.disk.corrupt(LOG, &segment_file(seq), damaged, 0x10));
            let before = stage.reads();
            let (mut store, found, stats) = stage.boot();
            let reads = stage.reads() - before;
            assert_eq!(found.batches.len(), 3);
            // Whatever the start says of it, a read finds it.
            let DiskDone::Read(Some(bytes)) = store.run(DiskOp::Read { first: 2 }) else {
                panic!("a read");
            };
            assert!(check_batch(&bytes).is_err());
            let mut reader = store.reader();
            assert!(matches!(
                read(&mut reader, 1, 9),
                Err(LogError::Corrupt { lsn: Lsn(2), .. })
            ));
            (stats.faulty, found.batches[1].intact, reads)
        };
        // Committed through 3: the damaged body of 2 is not read, and 2 is
        // reported whole.
        let (faulty, intact, few) = start(3);
        assert_eq!((faulty, intact), (0, true));
        // Committed through 1: it is read, and found.
        let (faulty, intact, more) = start(1);
        assert_eq!((faulty, intact), (1, false));
        assert!(few < more, "{few} reads against {more}");
    }

    #[test]
    fn every_write_is_whole_units_of_the_size_the_store_was_made_with() {
        for unit in [4096, 8192] {
            let stage = Stage::sized(27, unit, 8, false);
            let (mut store, _, _) = stage.boot();
            let mut frames = Vec::new();
            extend(&mut store, &mut frames, 3, &[3u8; 100]);
            extend(&mut store, &mut frames, 2, &[4u8; 9000]);
            assert_eq!(store.run(DiskOp::Truncate { after: 4 }), DiskDone::Done);
            frames.truncate(4);
            release(&mut store, &frames, 1);
            let op = DiskOp::Replace {
                first: 3,
                frame: frames[2].clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
            drop(store);
            stage.disk.crash();
            let (_, found, _) = stage.boot();
            assert_eq!(report(&found), want(&frames[1..]));
            assert_eq!(stage.seen.ragged.load(Ordering::Relaxed), 0, "unit {unit}");
        }
    }

    /// One act of a history.
    #[derive(Clone, Debug)]
    enum Act {
        /// A batch appended.
        Append(Bytes),
        /// Everything after a position cut away.
        Cut(u64),
        /// The superblock written with a later base, and the log released
        /// up to it.
        Release(SuperblockState),
        /// The body of a batch damaged, and the batch written again.
        Repair(u64, Bytes),
        /// The store stopped and started, with no crash.
        Restart,
    }

    impl Act {
        fn tell(&self) -> String {
            match self {
                Act::Append(frame) => {
                    let header = check_batch(frame).unwrap();
                    format!("append {}..={}", header.first.0, header.last().0)
                }
                Act::Cut(after) => format!("cut after {after}"),
                Act::Release(state) => format!("release through {}", state.base.0),
                Act::Repair(first, _) => format!("damage and repair {first}"),
                Act::Restart => "restart".to_string(),
            }
        }
    }

    /// What the log holds above its base, as the test knows it.
    #[derive(Clone, Debug)]
    struct Truth {
        /// The last position released, and the chain hash there.
        base: (u64, u64),
        batches: Vec<(BatchHeader, Bytes)>,
    }

    impl Truth {
        /// Where the log ends: the position, and the chain hash there.
        fn end(&self) -> (u64, u64) {
            let end = |(h, _): &(BatchHeader, Bytes)| (h.last().0, h.hash());
            self.batches.last().map_or(self.base, end)
        }

        /// What a start must report of it.
        fn report(&self) -> Vec<(u64, u64)> {
            let one = |(h, _): &(BatchHeader, Bytes)| (h.first.0, h.hash());
            self.batches.iter().map(one).collect()
        }

        fn records(&self) -> Vec<(u64, Vec<u8>)> {
            let frames: Vec<Bytes> = self.batches.iter().map(|(_, f)| f.clone()).collect();
            records_of(&frames)
        }
    }

    /// A batch of one to three records whose frame takes one to three
    /// units, after a log that ends at `end`.
    fn some_batch(rng: &mut Rng, end: (u64, u64)) -> (BatchHeader, Bytes) {
        let bytes = match rng.below(3) {
            0 => 200 + rng.below(3000),
            1 => 4200 + rng.below(3000),
            _ => 8300 + rng.below(3000),
        } as usize;
        let count = 1 + rng.below(3) as usize;
        let fill = 1 + rng.below(255) as u8;
        let mut records = Records::new();
        for _ in 0..count {
            records.push(&vec![fill; bytes / count]);
        }
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(end.0 + 1), 1, end.1, &records);
        let header = check_batch(&out).unwrap();
        assert_eq!(header.hash(), hash);
        (header, Bytes::from(out))
    }

    /// A history of `len` acts, drawn from `seed`, and what the log holds
    /// before the first act and after each.
    fn history(seed: u64, len: usize) -> (Vec<Act>, Vec<Truth>) {
        let mut rng = Rng::new(seed);
        let mut truth = Truth {
            base: (0, 0),
            batches: Vec::new(),
        };
        let mut acts = Vec::new();
        let mut truths = vec![truth.clone()];
        // What the last cut took, while the log still ends where it cut.
        let mut cut: Vec<(BatchHeader, Bytes)> = Vec::new();
        for k in 0..len {
            let held = truth.batches.len() as u64;
            let roll = if held == 0 || k < 2 { 0 } else { rng.below(12) };
            let act = match roll {
                0..=5 => {
                    // Now and then the batches a cut took come again, the
                    // same bytes after the same end.
                    let (header, frame) = if !cut.is_empty() && rng.chance(1, 2) {
                        cut.remove(0)
                    } else {
                        cut.clear();
                        some_batch(&mut rng, truth.end())
                    };
                    truth.batches.push((header, frame.clone()));
                    Act::Append(frame)
                }
                6 | 7 => {
                    cut = truth.batches.split_off(rng.below(held) as usize);
                    Act::Cut(truth.end().0)
                }
                8 => {
                    let gone = 1 + rng.below(held) as usize;
                    let header = truth.batches[gone - 1].0;
                    truth.base = (header.last().0, header.hash());
                    truth.batches = truth.batches.split_off(gone);
                    Act::Release(released(&header))
                }
                9 | 10 => {
                    let (header, frame) = truth.batches[rng.below(held) as usize].clone();
                    Act::Repair(header.first.0, frame)
                }
                _ => Act::Restart,
            };
            acts.push(act);
            truths.push(truth.clone());
        }
        (acts, truths)
    }

    /// Where a history is stopped for a crash: the act, and how many of
    /// its steps were taken. No step at all is the act begun, its first
    /// change in the cache; all of them is the act answered.
    type Stop = (usize, u64);

    /// The crashes: what becomes of the writes that were not synced.
    const KINDS: [&str; 6] = [
        "a crash that loses every write not synced",
        "a crash that keeps every write",
        "a crash that tears every write not synced, in sectors",
        "a crash that tears every write not synced, in blocks of 4 KiB",
        "a crash that keeps, loses or tears each write by chance",
        "a crash of the process alone",
    ];
    /// Which of [`KINDS`] leaves the machine and its cache up.
    const PROCESS: usize = 5;

    fn faults(kind: usize) -> Faults {
        let (never, always) = ((0, 1), (1, 1));
        match kind {
            0 => Faults {
                crash_keep: never,
                crash_tear: never,
                ..Faults::default()
            },
            1 => Faults {
                crash_keep: always,
                ..Faults::default()
            },
            2 => Faults {
                crash_keep: never,
                crash_tear: always,
                ..Faults::default()
            },
            3 => Faults {
                crash_keep: never,
                crash_tear: always,
                crash_tear_block: always,
                ..Faults::default()
            },
            _ => Faults {
                crash_tear_block: (1, 2),
                ..Faults::default()
            },
        }
    }

    /// What an act may write over, of what is durable.
    enum Over {
        /// Nothing.
        Nothing,
        /// The header of a segment, at a start.
        Headers,
        /// The units of the batch a repair is for: the file and the bytes.
        Units(String, Range<u64>),
    }

    /// How much the histories covered.
    #[derive(Default)]
    struct Tally {
        /// Places a crash fell: a step of an act of a history.
        points: u64,
        /// Starts after a crash that were checked.
        starts: u64,
        /// Of those, starts after a crash that fell in a start.
        cut_short: u64,
    }

    /// A history, and what the test knows of it.
    struct Case {
        acts: Vec<Act>,
        /// What the log holds before the first act and after each.
        truths: Vec<Truth>,
        /// How many steps each act takes when nothing stops it.
        steps: Vec<u64>,
        n: u32,
        slow: bool,
    }

    impl Case {
        fn told(&self) -> Vec<String> {
            self.acts.iter().map(Act::tell).collect()
        }

        /// Plays the history on a new disk, up to `stop` if one is given.
        /// With `checks`, everything the test knows is checked after each
        /// act. Returns the disk, the store as it stands, and how many
        /// steps each act played whole took.
        fn play(
            &self,
            seed: u64,
            stop: Option<Stop>,
            checks: bool,
        ) -> (Stage, SegmentStore, Vec<u64>) {
            let stage = Stage::new(seed, self.n, self.slow);
            let (mut store, found, _) = stage.boot();
            assert!(found.batches.is_empty());
            let mut reader = store.reader();
            let mut steps = Vec::new();
            for (i, act) in self.acts.iter().enumerate() {
                stage.rewrites();
                let mut over = Over::Nothing;
                let op = match act {
                    Act::Append(frame) => DiskOp::Append {
                        first: check_batch(frame).unwrap().first.0,
                        frame: frame.clone(),
                    },
                    Act::Cut(after) => DiskOp::Truncate { after: *after },
                    Act::Release(state) => {
                        // Never cut short here: a crash that tears blocks
                        // could take both copies of the superblock.
                        assert_eq!(store.run(DiskOp::Superblock(*state)), DiskDone::Done);
                        DiskOp::Release { upto: state.base.0 }
                    }
                    Act::Repair(first, frame) => {
                        let (seq, at, units) = place(&store, *first);
                        let name = segment_file(seq);
                        let from = u64::from(at) * UNIT;
                        assert!(stage.disk.corrupt(LOG, &name, from + 60, 0x04));
                        over = Over::Units(name, from..from + u64::from(units) * UNIT);
                        DiskOp::Replace {
                            first: *first,
                            frame: frame.clone(),
                        }
                    }
                    Act::Restart => {
                        if stop == Some((i, 0)) {
                            return (stage, store, steps);
                        }
                        drop(store);
                        (store, _, _) = stage.boot();
                        reader = store.reader();
                        steps.push(0);
                        if checks {
                            self.check_act(&stage, &store, &mut reader, i, Over::Headers);
                        }
                        continue;
                    }
                };
                let mut pending = store.begin(op);
                let mut taken = 0;
                let done = loop {
                    if stop == Some((i, taken)) {
                        return (stage, store, steps);
                    }
                    let done = store.step(&mut pending);
                    taken += 1;
                    match done {
                        Some(done) => break done,
                        None if pending.waiting() => store.disk.wait(),
                        None => {}
                    }
                };
                assert_eq!(done, DiskDone::Done, "act {i} of {:?}", self.told());
                if stop == Some((i, taken)) {
                    return (stage, store, steps);
                }
                steps.push(taken);
                if checks {
                    self.check_act(&stage, &store, &mut reader, i, over);
                }
            }
            (stage, store, steps)
        }

        /// After act `i` ran whole: it wrote over nothing but what `over`
        /// allows, the store and its readers hold what the test knows, and
        /// a second store started on the same files finds the same and
        /// has nothing to do.
        fn check_act(
            &self,
            stage: &Stage,
            store: &SegmentStore,
            reader: &mut SegmentReader,
            i: usize,
            over: Over,
        ) {
            let told = format!("after act {i} of {:?}", self.told());
            for (name, span) in stage.rewrites() {
                let allowed = match &over {
                    Over::Nothing => false,
                    Over::Headers => span.end <= UNIT,
                    Over::Units(file, units) => {
                        name == *file && units.start <= span.start && span.end <= units.end
                    }
                };
                assert!(allowed, "{told}: a write went over {span:?} of {name}");
            }
            let truth = &self.truths[i + 1];
            assert_eq!(held(store), truth.report(), "{told}: the store");
            let records = truth.records();
            let from = truth.base.0 + 1;
            let kept_open = read(reader, from, usize::MAX).unwrap().0;
            assert_eq!(kept_open, records, "{told}: a reader kept open");
            let new = read(&mut store.reader(), from, usize::MAX).unwrap().0;
            assert_eq!(new, records, "{told}: a new reader");
            if truth.base.0 > 0 {
                let below = read(reader, truth.base.0, 1);
                assert!(
                    matches!(below, Err(LogError::OutOfRange(_))),
                    "{told}: a read of what was released"
                );
            }
            let (other, found, _) = stage.boot();
            assert_eq!(report(&found), truth.report(), "{told}: a start");
            assert!(found.batches.iter().all(|b| b.intact), "{told}");
            assert_eq!(other.counters().start_steps, 0, "{told}");
            assert_eq!(fingerprint(&other), fingerprint(store), "{told}");
            assert!(stage.rewrites().is_empty(), "{told}: a start wrote");
        }

        /// Plays the history to `stop` and crashes there.
        fn crashed(&self, seed: u64, stop: Stop, kind: usize) -> Stage {
            let (stage, store, _) = self.play(seed, Some(stop), false);
            stage.disk.set_faults(faults(kind));
            drop(store);
            if kind == PROCESS {
                stage.disk.crash_process();
            } else {
                stage.disk.crash();
            }
            stage
        }

        /// Checks what a start reported after a crash at `stop` against
        /// what the act that was cut short allows: nothing answered is
        /// lost, and nothing is reported that is not whole.
        fn legal(&self, stop: Stop, found: &Boot, told: &str) {
            let (i, k) = stop;
            let answered = k == self.steps[i];
            let before = self.truths[i].report();
            let after = self.truths[i + 1].report();
            let got = report(found);
            let ok = match &self.acts[i] {
                Act::Append(_) => got == after || (!answered && got == before),
                // A cut may have gone any part of its way.
                Act::Cut(_) if answered => got == after,
                Act::Cut(_) => got.len() >= after.len() && before.starts_with(&got),
                // The superblock was durable before the release began.
                Act::Release(_) => got == after,
                Act::Repair(..) | Act::Restart => got == before,
            };
            assert!(
                ok,
                "{told}: a start reports {got:?}; the log held {before:?} before the act and \
                 {after:?} after it"
            );
            let mending = match &self.acts[i] {
                Act::Repair(first, _) if !answered => Some(*first),
                _ => None,
            };
            for batch in &found.batches {
                assert!(
                    batch.intact || Some(batch.first) == mending,
                    "{told}: the batch at {} is reported damaged",
                    batch.first
                );
            }
        }

        /// Starts on what a crash left and checks the start: what it
        /// reports is legal, it wrote over nothing but a segment's header,
        /// a second start finds the same with nothing to do, another crash
        /// takes nothing of it, and a batch appended after it is taken and
        /// kept. Returns how many steps the start took.
        fn starts_whole(&self, stage: &Stage, stop: Stop, told: &str) -> u64 {
            stage.rewrites();
            let (store, found, _) = stage.boot();
            for (name, span) in stage.rewrites() {
                assert!(
                    span.end <= UNIT,
                    "{told}: the start wrote over {span:?} of {name}"
                );
            }
            self.legal(stop, &found, told);
            let reported = report(&found);
            let knew = fingerprint(&store);
            let steps = store.counters().start_steps;
            drop(store);
            let (store, again, _) = stage.boot();
            assert_eq!(report(&again), reported, "{told}: a second start");
            assert_eq!(store.counters().start_steps, 0, "{told}: a second start");
            assert_eq!(fingerprint(&store), knew, "{told}: a second start");
            drop(store);
            stage.disk.crash();
            let (mut store, third, _) = stage.boot();
            assert_eq!(report(&third), reported, "{told}: after one more crash");
            assert_eq!(fingerprint(&store), knew, "{told}: after one more crash");
            // The log goes on from what was reported, as the replica has
            // it: after the last batch, or after the base.
            let base = third
                .superblock
                .map_or((0, 0), |s| (s.base.0, s.base_chain_hash));
            let last = third.batches.last().and_then(|b| b.header);
            let end = last.map_or(base, |h| (h.last().0, h.hash()));
            let (next, hash) = frame(end.0 + 1, end.1, &[0xa5; 300]);
            let op = DiskOp::Append {
                first: end.0 + 1,
                frame: next,
            };
            assert_eq!(store.run(op), DiskDone::Done, "{told}: the log goes on");
            drop(store);
            stage.disk.crash();
            let (_, fourth, _) = stage.boot();
            let mut longer = reported;
            longer.push((end.0 + 1, hash));
            assert_eq!(report(&fourth), longer, "{told}: a batch answered later");
            steps
        }

        /// A crash at `stop`, a start after it, and a crash at every step
        /// of that start with a start after each.
        fn check(&self, seed: u64, stop: Stop, kind: usize, tally: &mut Tally) {
            let told = format!(
                "{} after {} steps of act {} of {:?}, on segments of {} units{}, seed {seed:#x}",
                KINDS[kind],
                stop.1,
                stop.0,
                self.told(),
                self.n,
                if self.slow { " made slowly" } else { "" },
            );
            let stage = self.crashed(seed, stop, kind);
            let steps = self.starts_whole(&stage, stop, &told);
            tally.starts += 1;
            for cut in 0..steps {
                let stage = self.crashed(seed, stop, kind);
                let told = format!("{told}, and a crash after {cut} steps of the start");
                assert!(
                    stage.boot_until(cut).is_none(),
                    "{told}: the start was done"
                );
                stage.disk.crash();
                self.starts_whole(&stage, stop, &told);
                tally.starts += 1;
                tally.cut_short += 1;
            }
        }
    }

    fn scale(name: &str, default: u64) -> u64 {
        let set = std::env::var(name).ok().and_then(|text| text.parse().ok());
        set.unwrap_or(default)
    }

    /// The three properties of the design, on the store and the simulated
    /// disk: a crash at every step of every operation of a history, with
    /// writes lost, kept, torn in sectors and torn in blocks, and of the
    /// process alone; a start after each; and a crash at every step of
    /// that start, with a start after it.
    ///
    /// `ZR_SEGMENT_STORE_HISTORIES`, `ZR_SEGMENT_STORE_ACTS` and
    /// `ZR_SEGMENT_STORE_SEED` set how many histories are drawn, how long
    /// each is, and from what.
    #[test]
    fn a_crash_at_any_step_of_any_operation_or_of_the_start_after_it_leaves_a_whole_log() {
        let histories = scale("ZR_SEGMENT_STORE_HISTORIES", 12);
        let len = scale("ZR_SEGMENT_STORE_ACTS", 9) as usize;
        let seed = scale("ZR_SEGMENT_STORE_SEED", 0x5e9_5701e);
        let mut tally = Tally::default();
        for h in 0..histories {
            let seed = seed.wrapping_add(h);
            let (acts, truths) = history(seed, len);
            let mut case = Case {
                acts,
                truths,
                steps: Vec::new(),
                // Three batches of one unit to a segment, or four.
                n: if h % 2 == 0 { 12 } else { 16 },
                // Every other pair makes the files of its segments slowly.
                slow: h % 4 >= 2,
            };
            // Whole first, with every check after every act: that also
            // gives the steps each act takes.
            let (stage, store, steps) = case.play(seed, None, true);
            let ragged = stage.seen.ragged.load(Ordering::Relaxed);
            assert_eq!(ragged, 0, "writes that are not whole units");
            drop(store);
            case.steps = steps;
            for (i, taken) in case.steps.iter().enumerate() {
                for k in 0..=*taken {
                    tally.points += 1;
                    for kind in 0..KINDS.len() {
                        // The disk draws what a crash does from its seed:
                        // another for each place and kind.
                        let salt = (i as u64) * 1000 + k * 10 + kind as u64;
                        let seed = seed.wrapping_mul(1_000_003).wrapping_add(salt);
                        case.check(seed, (i, k), kind, &mut tally);
                    }
                }
            }
        }
        println!(
            "segment store: {histories} histories of {len} acts, {} places for a crash, {} \
             starts after a crash checked, {} of them after a crash in a start",
            tally.points, tally.starts, tally.cut_short
        );
        assert!(tally.starts >= tally.points * KINDS.len() as u64);
        if histories >= 8 {
            assert!(tally.cut_short > 0, "no start had a step to cut short");
        }
    }

    #[test]
    fn a_store_that_lost_the_first_name_but_holds_a_whole_twin_stays_formatted_and_trusted() {
        let disk = formatted(1325);
        let (mut store, _, _) = boot(&disk);
        let state = SuperblockState {
            cluster_id: 9,
            view: 4,
            voted_view: 5,
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        drop(store);

        // Single-copy corruption stays trusted and repairs the damaged copy.
        assert!(disk.corrupt(META, SUPERBLOCK_NAME, 100, 0x01));
        assert!(SegmentStore::formatted(&*disk.dir(META)).unwrap());
        let (store, found, stats) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
        assert_eq!(stats.untrusted, 0);
        drop(store);

        // Removing the first name alone keeps the store formatted and trusted.
        let meta = disk.dir(META);
        meta.remove(SUPERBLOCK_NAME).unwrap();
        meta.sync().unwrap();
        assert!(SegmentStore::formatted(&*meta).unwrap());
        let (store, found, stats) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
        assert_eq!(stats.untrusted, 0);
        drop(store);
        assert!(meta.exists(SUPERBLOCK_NAME).unwrap());

        // Losing the twin next still trusts the recreated first file.
        meta.remove(SUPERBLOCK_TWIN_NAME).unwrap();
        meta.sync().unwrap();
        let (_, found, stats) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
        assert_eq!(stats.untrusted, 0);
    }

    #[test]
    fn a_superblock_write_runs_one_call_per_phase() {
        let disk = formatted(1326);
        let (mut store, _, _) = boot(&disk);
        let vote = SuperblockState {
            cluster_id: 9,
            view: 2,
            voted_view: 2,
            ..SuperblockState::default()
        };
        let before = disk.stats_in(META);
        let mut pending = store.begin(DiskOp::Superblock(vote));
        let mut phases = 0;
        let mut saw_unsynced = false;
        loop {
            phases += 1;
            let done = store.step(&mut pending);
            let s = disk.stats_in(META);
            if s.writes - before.writes > s.syncs - before.syncs {
                saw_unsynced = true;
            }
            if let Some(done) = done {
                assert_eq!(done, DiskDone::Done);
                break;
            }
        }
        assert_eq!(phases, 6);
        assert!(saw_unsynced);

        let commit = SuperblockState {
            commit_lsn: Lsn(7),
            commit_chain_hash: 0x77,
            ..vote
        };
        let mut pending = store.begin(DiskOp::Superblock(commit));
        let mut phases = 0;
        loop {
            phases += 1;
            if let Some(done) = store.step(&mut pending) {
                assert_eq!(done, DiskDone::Done);
                break;
            }
        }
        assert_eq!(phases, 7);
    }

    #[test]
    fn segment_reader_held_bytes_matches_segment_count() {
        let disk = formatted(913);
        let (mut store, _, _) = boot(&disk);
        let reader = store.reader();
        let seg_bytes = 16 * UNIT;
        assert_eq!(reader.held_bytes(Lsn(1)), Some(0));
        assert_eq!(reader.held_bytes(Lsn(u64::MAX)), Some(0));

        // Sixteen-unit segments hold four 1-unit batches each, so 9 batches span 3 segments.
        let mut frames = Vec::new();
        extend(&mut store, &mut frames, 9, &[0x44; 64]);
        assert_eq!(reader.held_bytes(Lsn(1)), Some(3 * seg_bytes));
        assert_eq!(reader.held_bytes(Lsn(4)), Some(3 * seg_bytes));
        assert_eq!(reader.held_bytes(Lsn(5)), Some(2 * seg_bytes));
        assert_eq!(reader.held_bytes(Lsn(8)), Some(2 * seg_bytes));
        assert_eq!(reader.held_bytes(Lsn(9)), Some(seg_bytes));
        assert_eq!(reader.held_bytes(Lsn(10)), Some(0));
        assert_eq!(reader.held_bytes(Lsn(u64::MAX)), Some(0));

        // Releasing through 4 drops the first segment.
        release(&mut store, &frames, 4);
        assert_eq!(reader.first(), Some(Lsn(5)));
        assert_eq!(reader.held_bytes(Lsn(1)), Some(2 * seg_bytes));
        assert_eq!(reader.held_bytes(Lsn(5)), Some(2 * seg_bytes));
        assert_eq!(reader.held_bytes(Lsn(9)), Some(seg_bytes));
        assert_eq!(reader.held_bytes(Lsn(10)), Some(0));

        // Parked batches above the segments are included when at or past `from`.
        let (f11, _) = frame(11, 0x11, b"parked-eleven");
        drop(store);
        park_at(&disk, 11, Some(&f11));
        let (store, _, _) = boot(&disk);
        let reader = store.reader();
        let park_len = BATCH_AT + f11.len() as u64;
        assert_eq!(reader.held_bytes(Lsn(9)), Some(seg_bytes + park_len));
        assert_eq!(reader.held_bytes(Lsn(10)), Some(park_len));
        assert_eq!(reader.held_bytes(Lsn(11)), Some(park_len));
        assert_eq!(reader.held_bytes(Lsn(12)), Some(0));
    }

    #[test]
    fn a_truncate_inside_an_unsplit_headerless_run_caps_the_end_so_repairs_and_appends_succeed() {
        let setup_single = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 32);
            let (f1, h1) = frame(1, 0, b"one");
            let (f23, h3) = batch(2, h1, &[&b"two"[..], &b"three"[..]]);
            let (f45, h5) = batch(4, h3, &[&b"four"[..], &b"five"[..]]);
            let (f6, _) = frame(6, h5, b"six");
            for (first, bytes) in [(1, &f1), (2, &f23), (4, &f45), (6, &f6)] {
                assert_eq!(
                    store.run(DiskOp::Append {
                        first,
                        frame: bytes.clone(),
                    }),
                    DiskDone::Done
                );
            }
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(3),
                commit_chain_hash: h3,
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
            let (seq, a2, _) = place(&store, 2);
            let (seq6, a6, _) = place(&store, 6);
            assert_eq!(seq, seq6);
            drop(store);
            // Lose the headers and every mark between batch 2 and batch 6,
            // merging positions 2..=5 into one headerless run spanning commit 3.
            for unit in a2..a6 {
                assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(unit) * UNIT + 8, 0x01));
            }
            let (store, found, _) = boot_n(&disk, 32);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (6, true, true)]
            );
            assert_eq!(found.superblock, Some(sb));
            (disk, store, f1, f23, h3, sb)
        };

        // Case 1: Truncate inside the unsplit run, then Replace 2..=3, then Append 4.
        {
            let (disk, mut store, f1, f23, h3, sb) = setup_single(1401);
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            assert_eq!(store.hash, Some(h3));
            assert_eq!(
                store.run(DiskOp::Read { first: 3 }),
                DiskDone::Read(Some(Bytes::new()))
            );
            assert_eq!(store.run(DiskOp::Read { first: 4 }), DiskDone::Read(None));
            assert_eq!(
                store.run(DiskOp::Replace {
                    first: 2,
                    frame: f23.clone(),
                }),
                DiskDone::Done
            );
            let (f4_new, _) = batch(4, h3, &[&b"four-new"[..], &b"five-new"[..]]);
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 4,
                    frame: f4_new.clone(),
                }),
                DiskDone::Done
            );
            drop(store);
            let (_, found, _) = boot_n(&disk, 32);
            assert_eq!(found.superblock, Some(sb));
            assert_eq!(report(&found), want(&[f1, f23, f4_new]));
        }

        // Case 2: Append 4 arrives after Truncate { after: 3 } before Replace 2..=3.
        {
            let (disk, mut store, f1, f23, h3, sb) = setup_single(1402);
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            let (f4_new, _) = frame(4, h3, b"four-new");
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 4,
                    frame: f4_new.clone(),
                }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Replace {
                    first: 2,
                    frame: f23.clone(),
                }),
                DiskDone::Done
            );
            drop(store);
            let (_, found, _) = boot_n(&disk, 32);
            assert_eq!(found.superblock, Some(sb));
            assert_eq!(report(&found), want(&[f1, f23, f4_new]));
        }

        // Case 3: Multi-batch committed prefix 2 and 3 inside run 2..=5, plus
        // restart after Truncate and a second Truncate inside the trailing run.
        {
            let disk = formatted(1403);
            let (mut store, _, _) = boot_n(&disk, 32);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, b"two");
            let (f3, h3) = frame(3, h2, b"three");
            let (f45, h5) = batch(4, h3, &[&b"four"[..], &b"five"[..]]);
            let (f6, _) = frame(6, h5, b"six");
            for (first, bytes) in [(1, &f1), (2, &f2), (3, &f3), (4, &f45), (6, &f6)] {
                assert_eq!(
                    store.run(DiskOp::Append {
                        first,
                        frame: bytes.clone(),
                    }),
                    DiskDone::Done
                );
            }
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(3),
                commit_chain_hash: h3,
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
            let (seq, a2, _) = place(&store, 2);
            let (seq6, a6, _) = place(&store, 6);
            assert_eq!(seq, seq6);
            drop(store);
            for unit in a2..a6 {
                assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(unit) * UNIT + 8, 0x01));
            }
            let (mut store, found, _) = boot_n(&disk, 32);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (6, true, true)]
            );
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            drop(store);

            let (mut store, found, _) = boot_n(&disk, 32);
            assert_eq!(found_as(&found), vec![(1, true, true), (2, false, false)]);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            assert_eq!(
                store.run(DiskOp::Replace {
                    first: 2,
                    frame: f2.clone(),
                }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Replace {
                    first: 3,
                    frame: f3.clone(),
                }),
                DiskDone::Done
            );
            let (f4_new, _) = frame(4, h3, b"four-new");
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 4,
                    frame: f4_new.clone(),
                }),
                DiskDone::Done
            );
            drop(store);
            let (_, found, _) = boot_n(&disk, 32);
            assert_eq!(report(&found), want(&[f1, f2, f3, f4_new]));
        }

        // Case 4: Truncate strictly inside an already-trailing closed headerless run.
        {
            let (disk, mut store, f1, _, _, _) = setup_single(1404);
            let h1 = check_batch(&f1).unwrap().hash();
            let (f2, h2) = frame(2, h1, b"two-only");
            assert_eq!(store.run(DiskOp::Truncate { after: 5 }), DiskDone::Done);
            assert_eq!(store.last, Some(5));
            assert!(!store.open);
            assert_eq!(store.run(DiskOp::Truncate { after: 2 }), DiskDone::Done);
            assert_eq!(store.last, Some(2));
            assert!(!store.open);
            assert_eq!(
                store.run(DiskOp::Replace {
                    first: 2,
                    frame: f2.clone(),
                }),
                DiskDone::Done
            );
            let (f3_new, _) = frame(3, h2, b"three-new");
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 3,
                    frame: f3_new.clone(),
                }),
                DiskDone::Done
            );
            drop(store);
            let (_, found, _) = boot_n(&disk, 32);
            assert_eq!(report(&found), want(&[f1, f2, f3_new]));
        }
    }

    #[test]
    fn a_start_keeps_an_intact_parked_copy_over_a_torn_committed_segment_tail() {
        let disk = formatted(1410);
        let (mut store, _, _) = boot_n(&disk, 64);
        let (f1, h1) = frame(1, 0, b"one");
        // Multi-unit frame spanning > 1 unit so unit 0 holds a valid header
        // while a later unit can be torn below `commit_lsn`.
        let payload = vec![0x42u8; UNIT as usize * 3];
        let (f2, h2) = frame(2, h1, &payload);
        let (f3, h3) = frame(3, h2, b"three");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: f1.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: f2.clone(),
            }),
            DiskDone::Done
        );
        let sb = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(3),
            commit_chain_hash: h3,
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
        let (seq, a2, u2) = place(&store, 2);
        assert!(u2 >= 3);
        drop(store);

        // Park an intact copy of 2, then corrupt a body unit of 2 in the
        // segment (leaving unit 0's header intact below `commit_lsn = 3`).
        park_at(&disk, 2, Some(&f2));
        assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2 + 2) * UNIT + 32, 0xff));
        disk.crash();

        let (mut store, found, _) = boot_n(&disk, 64);
        assert_eq!(report(&found), want(&[f1.clone(), f2.clone()]));
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(f2.clone()))
        );
        assert!(parked_bytes(&disk, 2).is_some());
        let mut reader = store.reader();
        assert_eq!(reader.batch(2).unwrap().unwrap().first.0, 2);
        assert_eq!(&reader.frame[..], &f2[..]);

        // Appending 3 while 2 is a hidden faulty tail routes to the park cleanly.
        assert_eq!(
            store.run(DiskOp::Append {
                first: 3,
                frame: f3.clone(),
            }),
            DiskDone::Done
        );
        assert!(drain_tidy(&mut store) > 0);
        assert_eq!(parked_bytes(&disk, 2), None);
        assert_eq!(parked_bytes(&disk, 3), None);
        drop(store);
        let (_, found, _) = boot_n(&disk, 64);
        assert_eq!(report(&found), want(&[f1, f2, f3]));
    }

    #[test]
    fn a_crash_during_hidden_open_tail_unpark_never_drops_the_parked_copy() {
        // Use a payload exceeding TIDY_CHUNK (64 KiB) so un-parking writes
        // unit 0 in an earlier piece than the final unit.
        let big = vec![0x77u8; TIDY_CHUNK + UNIT as usize * 2];
        let setup = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 64);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, &big);
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 1,
                    frame: f1.clone(),
                }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 2,
                    frame: f2.clone(),
                }),
                DiskDone::Done
            );
            let (seq, a2, u2) = place(&store, 2);
            drop(store);
            // Corrupt 2's header and covering mark so segments end with an
            // open headerless tail at 2, while the park holds intact 2.
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2) * UNIT + 8, 0x01));
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2 + u2) * UNIT + 8, 0x01));
            park_at(&disk, 2, Some(&f2));
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(2),
                commit_chain_hash: h2,
                ..SuperblockState::default()
            };
            let mut s = Superblock::open(disk.dir(META)).unwrap();
            s.write(&sb).unwrap();
            drop(s);
            disk.crash();
            (disk, f1, f2)
        };

        for stop in 0.. {
            let (disk, f1, f2) = setup(1420);
            let (mut store, found, _) = boot_n(&disk, 64);
            assert_eq!(
                report(&found),
                want(&[f1.clone(), f2.clone()]),
                "stop {stop}"
            );
            let mut ran = 0usize;
            let mut drained = false;
            while ran < stop {
                let Some(mut pending) = store.begin_tidy() else {
                    drained = true;
                    break;
                };
                loop {
                    if let Some(done) = store.step(&mut pending) {
                        assert_eq!(done, DiskDone::Done, "stop {stop} piece {ran}");
                        break;
                    }
                    if pending.waiting() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                ran += 1;
            }
            if ran == stop && store.begin_tidy().is_none() {
                drained = true;
            }
            drop(store);
            disk.crash();
            let (_, found, _) = boot_n(&disk, 64);
            assert_eq!(report(&found), want(&[f1, f2]), "stop {stop}");
            if drained {
                assert_eq!(parked_bytes(&disk, 2), None, "stop {stop}");
                break;
            }
        }
    }

    #[test]
    fn a_torn_unrecorded_gap_append_in_the_park_is_dropped() {
        let disk = formatted(1430);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 2, b"seg");
        let h2 = check_batch(&frames[1]).unwrap().hash();
        let (f4, _) = frame(4, h2, b"gap-torn");
        let (f6, _) = frame(6, 0x66, b"later-intact");
        drop(store);
        let dir = disk.dir(PARKED);
        let mut part = dir.create(&crate::batches::part_file(4)).unwrap();
        part.write_at(0, &[&[0; 512][..], &f4[..f4.len() - 1]].concat())
            .unwrap();
        part.sync().unwrap();
        dir.sync().unwrap();
        park_at(&disk, 6, Some(&f6));
        disk.crash();

        let (_, found, stats) = boot(&disk);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, true, true), (6, true, true)]
        );
        assert_eq!(stats.dropped, 1);
        assert_eq!(stats.faulty, 0);
        assert_eq!(parked_bytes(&disk, 4), None);
        assert!(parked_bytes(&disk, 6).is_some());
    }

    #[test]
    fn releasing_across_a_headed_parked_batch_hiding_an_open_tail_leaves_no_phantom_batch() {
        let setup = |seed: u64| {
            let disk = formatted(seed);
            let (mut store, _, _) = boot_n(&disk, 16);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = batch(2, h1, &[&b"two"[..], &b"three"[..]]);
            let (f4, _) = frame(4, h2, b"four");
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 1,
                    frame: f1.clone(),
                }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 2,
                    frame: f2.clone(),
                }),
                DiskDone::Done
            );
            let (seq, a2, u2) = place(&store, 2);
            drop(store);
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2) * UNIT + 8, 0x01));
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2 + u2) * UNIT + 8, 0x01));
            park_at(&disk, 2, Some(&f2));
            park_at(&disk, 4, Some(&f4));
            disk.crash();
            (disk, h2, f4)
        };

        // In-memory release across hidden open tail at 2 (2..=3), also with a
        // trailing empty segment entry present.
        {
            let (disk, h2, f4) = setup(1440);
            let (mut store, found, _) = boot_n(&disk, 16);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, true, true), (4, true, true)]
            );
            assert_eq!(store.run(DiskOp::Superblock(based(3, h2))), DiskDone::Done);
            assert_eq!(store.run(DiskOp::Release { upto: 3 }), DiskDone::Done);
            assert_eq!(store.stats().released, 2);
            assert!(!store.open);
            assert_eq!(store.last, None);
            assert_eq!(parked_bytes(&disk, 2), None);
            assert!(parked_bytes(&disk, 4).is_some());
            assert!(drain_tidy(&mut store) > 0);
            drop(store);
            let (_, found, _) = boot_n(&disk, 16);
            assert_eq!(report(&found), want(&[f4]));
        }

        // Crash after advancing superblock base to 3 before Release ran.
        {
            let (disk, h2, f4) = setup(1441);
            let (mut store, _, _) = boot_n(&disk, 16);
            assert_eq!(store.run(DiskOp::Superblock(based(3, h2))), DiskDone::Done);
            drop(store);
            disk.crash();
            let (_, found, _) = boot_n(&disk, 16);
            assert_eq!(report(&found), want(&[f4]));
            assert_eq!(parked_bytes(&disk, 2), None);
        }

        // Empty trailing segment still counts a hidden tail only once on release.
        {
            let (disk, h2, f4) = setup(1442);
            let (mut store, _, _) = boot_n(&disk, 16);
            let next_seq = store.fresh_from;
            store.fresh_from += 1;
            let _ = disk.dir(LOG).create(&segment_file(next_seq)).unwrap();
            disk.dir(LOG).sync().unwrap();
            store.segs.push(Seg {
                seq: next_seq,
                first: 4,
                batches: Vec::new(),
                index: SegIndex::of(next_seq, 4, &[], 16),
            });
            assert_eq!(store.run(DiskOp::Superblock(based(3, h2))), DiskDone::Done);
            assert_eq!(store.run(DiskOp::Release { upto: 3 }), DiskDone::Done);
            assert_eq!(store.stats().released, 2);
            assert_eq!(parked_bytes(&disk, 2), None);
            drop(store);
            let (_, found, _) = boot_n(&disk, 16);
            assert_eq!(report(&found), want(&[f4]));
        }
    }

    #[test]
    fn a_reader_retries_segments_when_unpark_removes_a_parked_copy_mid_lookup() {
        let disk = formatted(1450);
        let (mut store, _, _) = boot_n(&disk, 16);
        let frames = append(&mut store, 4, b"read");
        assert_eq!(
            store.run(DiskOp::Remove { first: 2, last: 2 }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: frames[1].clone(),
            }),
            DiskDone::Done
        );
        let check_lsn = |r: &mut SegmentReader, lsn: u64| {
            let mut got = Vec::new();
            let next = r
                .read(Lsn(lsn), 1, &mut |at, bytes| {
                    assert_eq!(at, Lsn(lsn));
                    got.push(bytes.to_vec());
                    Ok(())
                })
                .expect("reader saw error during tidy");
            assert_eq!(next, Lsn(lsn + 1), "reader missed batch {lsn}");
            assert_eq!(got, vec![b"read".to_vec()], "lsn {lsn}");
        };
        let mut reader = store.reader();
        while let Some(mut pending) = store.begin_tidy() {
            loop {
                for lsn in 1..=4u64 {
                    check_lsn(&mut reader, lsn);
                }
                if let Some(done) = store.step(&mut pending) {
                    assert_eq!(done, DiskDone::Done);
                    break;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        // A reader whose cached segment stopped before batch 3 still reads 3
        // once un-park publishes it into the segments.
        let mut stale = store.reader();
        check_lsn(&mut stale, 1);
        check_lsn(&mut stale, 3);
        // Concurrent readers during un-park see zero misses or corrupt errors.
        assert_eq!(
            store.run(DiskOp::Remove { first: 2, last: 2 }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: frames[1].clone(),
            }),
            DiskDone::Done
        );
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = done.clone();
        let mut bg = store.reader();
        let handle = std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                for lsn in 1..=4u64 {
                    check_lsn(&mut bg, lsn);
                }
            }
        });
        assert!(drain_tidy(&mut store) > 0);
        done.store(true, std::sync::atomic::Ordering::Release);
        handle.join().unwrap();
    }

    #[test]
    fn an_overflowing_overwrite_rejects_short_runs_and_keeps_the_batch_across_every_crash() {
        // Case 1: short overflowing overwrite of a multi-position headerless
        // run (2..=4) is refused without dropping 3..=4.
        {
            let disk = formatted(1460);
            let (mut store, _, _) = boot_n(&disk, 32);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, b"two");
            let (f3, h3) = frame(3, h2, b"three");
            let (f4, h4) = frame(4, h3, b"four");
            let (f5, _) = frame(5, h4, b"five");
            for (first, f) in [(1, &f1), (2, &f2), (3, &f3), (4, &f4), (5, &f5)] {
                assert_eq!(
                    store.run(DiskOp::Append {
                        first,
                        frame: f.clone(),
                    }),
                    DiskDone::Done
                );
            }
            let (seq, a2, _) = place(&store, 2);
            let (_, a5, _) = place(&store, 5);
            drop(store);
            for unit in a2..a5 {
                assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(unit) * UNIT + 8, 0x01));
            }
            let (mut store, found, _) = boot_n(&disk, 32);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (5, true, true)]
            );
            let big_short = vec![0x99u8; UNIT as usize * 8];
            let (over2, _) = frame(2, h1, &big_short);
            assert_eq!(
                store.run(DiskOp::Overwrite {
                    first: 2,
                    frame: over2,
                }),
                DiskDone::Refused
            );
            drop(store);
            let (_, found, _) = boot_n(&disk, 32);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (5, true, true)]
            );
        }

        // Case 2: full overflowing overwrite in the middle and at the open tail
        // never leaves a gap at `first` across any crash point.
        for with_tail in [false, true] {
            let big = vec![0x55u8; UNIT as usize * 4];
            let setup = || {
                let disk = formatted(if with_tail { 1462 } else { 1461 });
                let (mut store, _, _) = boot_n(&disk, 32);
                let (f1, h1) = frame(1, 0, b"one");
                let (f2, h2) = frame(2, h1, b"two");
                let (f3, _) = frame(3, h2, b"three");
                assert_eq!(
                    store.run(DiskOp::Append {
                        first: 1,
                        frame: f1.clone(),
                    }),
                    DiskDone::Done
                );
                assert_eq!(
                    store.run(DiskOp::Append {
                        first: 2,
                        frame: f2.clone(),
                    }),
                    DiskDone::Done
                );
                if with_tail {
                    assert_eq!(
                        store.run(DiskOp::Append {
                            first: 3,
                            frame: f3.clone(),
                        }),
                        DiskDone::Done
                    );
                }
                let (seq, a2, u2) = place(&store, 2);
                drop(store);
                assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2) * UNIT + 8, 0x01));
                assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2 + u2) * UNIT + 8, 0x01));
                disk.crash();
                let (over2, _) = frame(2, h1, &big);
                (disk, f1, over2, f3)
            };
            for stop in 0.. {
                let (disk, f1, over2, f3) = setup();
                let (mut store, _, _) = boot_n(&disk, 32);
                let mut pending = store.begin(DiskOp::Overwrite {
                    first: 2,
                    frame: over2.clone(),
                });
                let mut done = false;
                for _ in 0..stop {
                    if let Some(res) = store.step(&mut pending) {
                        assert_eq!(res, DiskDone::Done);
                        done = true;
                        break;
                    }
                    if pending.waiting() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                drop(store);
                disk.crash();
                let (_, found, _) = boot_n(&disk, 32);
                assert!(
                    found.batches.iter().any(|b| b.first == 2),
                    "with_tail={with_tail} stop={stop}: batch 2 disappeared: {:?}",
                    found_as(&found)
                );
                if with_tail {
                    assert!(
                        found.batches.iter().any(|b| b.first == 3 && b.intact),
                        "with_tail={with_tail} stop={stop}: batch 3 lost"
                    );
                }
                if done {
                    let expected = if with_tail {
                        vec![f1, over2, f3]
                    } else {
                        vec![f1, over2]
                    };
                    assert_eq!(report(&found), want(&expected));
                    assert_eq!(parked_bytes(&disk, 2), None);
                    break;
                }
            }
        }
    }

    #[test]
    fn truncating_a_hidden_open_tail_cuts_the_segment_before_emptying_the_parked_copy() {
        let setup = || {
            let disk = formatted(1470);
            let (mut store, _, _) = boot_n(&disk, 16);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, b"two");
            let (f3, _) = frame(3, h2, b"three");
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 1,
                    frame: f1.clone(),
                }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 2,
                    frame: f2.clone(),
                }),
                DiskDone::Done
            );
            let (seq, a2, u2) = place(&store, 2);
            drop(store);
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2) * UNIT + 8, 0x01));
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2 + u2) * UNIT + 8, 0x01));
            park_at(&disk, 2, Some(&f2));
            park_at(&disk, 3, Some(&f3));
            disk.crash();
            disk
        };

        for stop in 0.. {
            let disk = setup();
            let (mut store, _, _) = boot_n(&disk, 16);
            let mut pending = store.begin(DiskOp::Truncate { after: 1 });
            let mut done = false;
            for _ in 0..stop {
                if let Some(res) = store.step(&mut pending) {
                    assert_eq!(res, DiskDone::Done);
                    done = true;
                    break;
                }
                if pending.waiting() {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            drop(store);
            disk.crash();
            let (_, found, _) = boot_n(&disk, 16);
            let got = found_as(&found);
            assert!(
                got == vec![(1, true, true)]
                    || got == vec![(1, true, true), (2, true, true)]
                    || got == vec![(1, true, true), (2, true, true), (3, true, true)],
                "stop {stop}: damaged open tail exposed: {got:?}"
            );
            if done {
                assert_eq!(got, vec![(1, true, true)]);
                assert_eq!(parked_bytes(&disk, 2), None);
                assert_eq!(parked_bytes(&disk, 3), None);
                break;
            }
        }
    }

    #[test]
    fn a_segment_store_reports_repairs_true_on_empty_and_non_empty_logs() {
        let disk = formatted(1480);
        let (mut store, found, _) = boot(&disk);
        assert!(found.repairs);
        append(&mut store, 3, b"seg");
        drop(store);
        let (_, found, _) = boot(&disk);
        assert!(found.repairs);
    }

    #[test]
    fn an_append_into_a_leading_segment_gap_parks_later_batches_and_unparks_cleanly() {
        let disk = formatted(1481);
        // 8-unit segments hold one batch each so releasing through 2 deletes
        // segments 1 and 2 on disk, leaving only batches 3..=5.
        let (mut store, _, _) = boot_n(&disk, 8);
        let frames = append(&mut store, 5, b"gap");
        // Release through 2 so segments hold 3..=5, then reset superblock base
        // back to 0 (lower-base superblock beside a later log).
        release(&mut store, &frames, 2);
        drop(store);
        let mut sb = Superblock::open(disk.dir(META)).unwrap();
        sb.write(&SuperblockState {
            cluster_id: 9,
            recovering: true,
            ..SuperblockState::default()
        })
        .unwrap();
        drop(sb);
        let (mut store, found, _) = boot_n(&disk, 8);
        assert_eq!(
            found_as(&found),
            vec![(3, true, true), (4, true, true), (5, true, true)]
        );
        // Appending 1 into the leading gap parks 3..=5 and writes 1 to segments.
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: frames[0].clone(),
            }),
            DiskDone::Done
        );
        assert!(parked_bytes(&disk, 3).is_some());
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: frames[1].clone(),
            }),
            DiskDone::Done
        );
        assert!(drain_tidy(&mut store) > 0);
        for first in 3..=5 {
            assert_eq!(parked_bytes(&disk, first), None);
        }
        drop(store);
        let (_, found, _) = boot_n(&disk, 8);
        assert_eq!(report(&found), want(&frames));
    }

    #[test]
    fn a_last_batch_replace_or_overwrite_cut_short_keeps_the_last_batch_single_or_withholds_superblock()
     {
        for over in [false, true] {
            let setup = || {
                let disk = formatted(if over { 1483 } else { 1482 });
                let (mut store, _, _) = boot_n(&disk, 16);
                let (f1, h1) = frame(1, 0, b"one");
                let (f2, h2) = frame(2, h1, b"two");
                let (f3, h3) = frame(3, h2, b"three");
                for (first, f) in [(1, &f1), (2, &f2), (3, &f3)] {
                    assert_eq!(
                        store.run(DiskOp::Append {
                            first,
                            frame: f.clone(),
                        }),
                        DiskDone::Done
                    );
                }
                let sb = SuperblockState {
                    cluster_id: 9,
                    view: 1,
                    voted_view: 1,
                    commit_lsn: Lsn(if over { 2 } else { 3 }),
                    commit_chain_hash: if over { h2 } else { h3 },
                    ..SuperblockState::default()
                };
                assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
                let (seq, a3, u3) = place(&store, 3);
                drop(store);
                // Damage header of last batch 3 (and its covering mark for Overwrite).
                assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a3) * UNIT + 8, 0x01));
                if over {
                    assert!(disk.corrupt(
                        LOG,
                        &segment_file(seq),
                        u64::from(a3 + u3) * UNIT + 8,
                        0x01
                    ));
                }
                disk.crash();
                let replacement = if over {
                    frame(3, h2, &vec![0x33u8; UNIT as usize * 3]).0
                } else {
                    f3
                };
                (disk, replacement)
            };
            for stop in 0.. {
                let (disk, replacement) = setup();
                let (mut store, _, _) = boot_n(&disk, 16);
                let op = if over {
                    DiskOp::Overwrite {
                        first: 3,
                        frame: replacement.clone(),
                    }
                } else {
                    DiskOp::Replace {
                        first: 3,
                        frame: replacement.clone(),
                    }
                };
                let mut pending = store.begin(op);
                let mut done = false;
                for _ in 0..stop {
                    if let Some(res) = store.step(&mut pending) {
                        assert_eq!(res, DiskDone::Done);
                        done = true;
                        break;
                    }
                    if pending.waiting() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                drop(store);
                disk.crash();
                let (_, found, _) = boot_n(&disk, 16);
                let last_single = found.batches.last().is_some_and(|b| b.first == 3);
                let withheld =
                    found.superblock.is_none() || found.superblock.is_some_and(|s| s.recovering);
                assert!(
                    last_single || withheld,
                    "over={over} stop={stop}: trusted sb without single last batch: {found:?}"
                );
                if done {
                    assert!(
                        found
                            .batches
                            .last()
                            .is_some_and(|b| b.first == 3 && b.intact)
                    );
                    break;
                }
            }
        }
    }

    #[test]
    fn a_truncate_inside_a_headerless_run_wipes_intact_higher_marks_across_layouts() {
        // Case 1: same-segment headerless run 2..=5 followed by an intact head
        // mark naming through = 5 before batch 6.
        {
            let disk = formatted(1490);
            let (mut store, _, _) = boot_n(&disk, 32);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, b"two");
            let (f3, h3) = frame(3, h2, b"three");
            let (f45, h5) = batch(4, h3, &[&b"four"[..], &b"five"[..]]);
            let (f6, _) = frame(6, h5, b"six");
            for (first, bytes) in [(1, &f1), (2, &f2), (3, &f3), (4, &f45), (6, &f6)] {
                assert_eq!(
                    store.run(DiskOp::Append {
                        first,
                        frame: bytes.clone(),
                    }),
                    DiskDone::Done
                );
            }
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(3),
                commit_chain_hash: h3,
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
            let (seq, a2, _) = place(&store, 2);
            let (seq6, a6, _) = place(&store, 6);
            assert_eq!(seq, seq6);
            drop(store);
            // Leave batch 6's head mark at `a6 - 1` (through = 5, no copies) intact.
            for unit in a2..a6 - 1 {
                assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(unit) * UNIT + 8, 0x01));
            }
            let (mut store, found, _) = boot_n(&disk, 32);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (6, true, true)]
            );
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            drop(store);

            let (mut store, found, _) = boot_n(&disk, 32);
            assert_eq!(found_as(&found), vec![(1, true, true), (2, false, false)]);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            let (f4_new, _) = frame(4, h3, b"four-new");
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 4,
                    frame: f4_new.clone(),
                }),
                DiskDone::Done
            );
            drop(store);

            let (mut store, found, _) = boot_n(&disk, 32);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (4, true, true)]
            );
            assert_eq!(store.last, Some(4));
            assert_eq!(
                store.run(DiskOp::Replace {
                    first: 2,
                    frame: f2.clone(),
                }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Replace {
                    first: 3,
                    frame: f3.clone(),
                }),
                DiskDone::Done
            );
            drop(store);
            let (_, found, _) = boot_n(&disk, 32);
            assert_eq!(report(&found), want(&[f1, f2, f3, f4_new]));
        }

        // Case 2: cross-segment headerless run 2..=5 in segment 1 followed by
        // an intact closing mark (through = 5) while batch 6 starts segment 2.
        {
            let disk = formatted(1491);
            let n = 16u32;
            let (mut store, _, _) = boot_n(&disk, n);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, b"two");
            let (f3, h3) = frame(3, h2, b"three");
            let (f45, h5) = batch(4, h3, &[&b"four"[..], &b"five"[..]]);
            let (f6, _) = frame(6, h5, &vec![0x66u8; UNIT as usize * 2]);
            for (first, bytes) in [(1, &f1), (2, &f2), (3, &f3), (4, &f45), (6, &f6)] {
                assert_eq!(
                    store.run(DiskOp::Append {
                        first,
                        frame: bytes.clone(),
                    }),
                    DiskDone::Done
                );
            }
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(3),
                commit_chain_hash: h3,
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
            let (seq1, a2, _) = place(&store, 2);
            let (seq45, a45, u45) = place(&store, 4);
            let (seq6, _, _) = place(&store, 6);
            assert_eq!(seq1, seq45);
            assert_ne!(seq1, seq6);
            let closing_at = a45 + u45 + 1;
            assert!(closing_at < n);
            drop(store);
            // Corrupt 2..=5 and their covering marks, leaving the closing mark
            // (through = 5, no copies) at `closing_at` intact.
            for unit in a2..closing_at {
                assert!(disk.corrupt(LOG, &segment_file(seq1), u64::from(unit) * UNIT + 8, 0x01));
            }
            let (mut store, found, _) = boot_n(&disk, n);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (6, true, true)]
            );
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            drop(store);

            let (mut store, found, _) = boot_n(&disk, n);
            assert_eq!(found_as(&found), vec![(1, true, true), (2, false, false)]);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            let (f4_new, _) = frame(4, h3, &vec![0x44u8; UNIT as usize * 2]);
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 4,
                    frame: f4_new.clone(),
                }),
                DiskDone::Done
            );
            drop(store);

            let (_, found, _) = boot_n(&disk, n);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (4, true, true)]
            );
        }

        // Case 3: trailing closed cross-segment split headerless run (units == 0)
        // closed by an intact mark (through = 5) in segment 2 with no later batch.
        {
            let disk = formatted(1492);
            let n = 11u32;
            let shape = Shape::new(UNIT as u32, n, SECRET, 9).unwrap();
            let (mut store, _, _) = boot_n(&disk, n);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, b"two");
            let (f3, h3) = frame(3, h2, b"three");
            let (f45, h5) = batch(4, h3, &[&b"four"[..], &b"five"[..]]);
            for (first, bytes) in [(1, &f1), (2, &f2), (3, &f3), (4, &f45)] {
                assert_eq!(
                    store.run(DiskOp::Append {
                        first,
                        frame: bytes.clone(),
                    }),
                    DiskDone::Done
                );
            }
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(3),
                commit_chain_hash: h3,
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
            let (seq1, a2, _) = place(&store, 2);
            let (seq3, _, _) = place(&store, 3);
            let (seq45, a45, u45) = place(&store, 4);
            assert_ne!(seq1, seq3);
            assert_eq!(seq3, seq45);
            let mark_at = a45 + u45 + 1;
            assert!(mark_at < n);
            drop(store);
            // Corrupt from batch 2 through the end of segment 1 (including its
            // closing mark), segment 2's header, and batches 3..=5 in segment 2,
            // leaving a closed mark (through = 5, no copies) at `mark_at`.
            for unit in a2..n {
                let mut f = disk.dir(LOG).open(&segment_file(seq1)).unwrap();
                f.write_at(u64::from(unit) * UNIT, &[0x5au8; UNIT as usize])
                    .unwrap();
                f.sync().unwrap();
            }
            {
                let mut f = disk.dir(LOG).open(&segment_file(seq3)).unwrap();
                for unit in 0..mark_at {
                    f.write_at(u64::from(unit) * UNIT, &[0x5bu8; UNIT as usize])
                        .unwrap();
                }
                let mut encoded = Vec::new();
                mark(shape, seq3, mark_at, mark_at + 1, 5, h5, false)
                    .encode(shape.layout, &mut encoded);
                f.write_at(u64::from(mark_at) * UNIT, &encoded).unwrap();
                f.sync().unwrap();
            }
            let (mut store, found, _) = boot_n(&disk, n);
            assert_eq!(found_as(&found), vec![(1, true, true), (2, false, false)]);
            assert_eq!(store.segs[0].batches[1].units, 0);
            assert_eq!(store.last, Some(5));
            assert!(!store.open);
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            drop(store);

            let (mut store, found, _) = boot_n(&disk, n);
            assert_eq!(found_as(&found), vec![(1, true, true), (2, false, false)]);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            let (f4_new, _) = frame(4, h3, b"four-new");
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 4,
                    frame: f4_new,
                }),
                DiskDone::Done
            );
            drop(store);

            let (_, found, _) = boot_n(&disk, n);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (4, true, true)]
            );
        }
    }

    /// Wraps a log directory so its `park` subdirectory succeeds on its initial
    /// pre-walk `sync()` at boot and then arms `fail_next_dir_syncs_in` for the
    /// subsequent post-walk `Io::ParkSync`.
    struct ArmParkSyncFail {
        inner: Arc<dyn Dir>,
        disk: SimDisk,
        is_park: bool,
        armed: std::sync::atomic::AtomicBool,
    }

    impl ArmParkSyncFail {
        fn wrap_log(disk: &SimDisk) -> Arc<dyn Dir> {
            Arc::new(Self {
                inner: disk.dir(LOG),
                disk: disk.clone(),
                is_park: false,
                armed: std::sync::atomic::AtomicBool::new(false),
            })
        }
    }

    impl Dir for ArmParkSyncFail {
        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.inner.open(name)
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.inner.create(name)
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn sync(&self) -> io::Result<()> {
            let res = self.inner.sync();
            if self.is_park && res.is_ok() && !self.armed.swap(true, Ordering::SeqCst) {
                self.disk.fail_next_dir_syncs_in(PARKED, 8);
            }
            res
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            let sub = self.inner.subdir(name)?;
            if !self.is_park && name == PARK {
                Ok(Arc::new(Self {
                    inner: sub,
                    disk: self.disk.clone(),
                    is_park: true,
                    armed: std::sync::atomic::AtomicBool::new(false),
                }))
            } else {
                Ok(sub)
            }
        }

        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            self.inner.open_subdir(name)
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.inner.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> io::Result<Option<zr_io::DirLock>> {
            self.inner.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
    }

    #[test]
    fn a_boot_relabel_copy_of_a_marked_park_entry_marks_the_new_name_before_rename() {
        use crate::batches::mark::{MARK_COPY_B, encode_mark_sector, read_mark};
        use zr_io::Faults;

        let mut forgotten = 0u64;
        for seed in 0..32u64 {
            let disk = formatted(1500 + seed);
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: 0x6,
                base: Lsn(6),
                base_chain_hash: 0x6,
                ..SuperblockState::default()
            };
            let mut s = Superblock::open(disk.dir(META)).unwrap();
            s.write(&sb).unwrap();
            drop(s);

            park_at(&disk, 5, None);
            let park = disk.dir(PARKED);
            let set: BTreeSet<u64> = [5].into_iter().collect();
            let sector = encode_mark_sector(&set);
            let mut mf = park.create(MARK).unwrap();
            mf.write_at(0, &sector).unwrap();
            mf.write_at(MARK_COPY_B, &sector).unwrap();
            mf.sync().unwrap();
            drop(mf);
            park.sync().unwrap();

            let shape = Shape::new(UNIT as u32, 16, SECRET, 9).unwrap();
            let res = SegmentStore::boot(ArmParkSyncFail::wrap_log(&disk), disk.dir(META), shape);
            disk.fail_next_dir_syncs_in(PARKED, 0);
            assert!(
                res.is_err(),
                "seed {seed}: boot must fail on dir sync error"
            );
            assert!(
                parked_bytes(&disk, 7).is_some(),
                "seed {seed}: relabelled 7.frame should exist in cache"
            );
            let mr = read_mark(&*disk.dir(PARKED)).unwrap();
            assert!(
                mr.set.contains(&7),
                "seed {seed}: 7 must be marked in doubt.mark before dir sync: {:?}",
                mr.set
            );
            let lost = !disk.durable_names(PARKED).contains(&batch_file(7));
            forgotten += u64::from(lost);

            disk.crash_process();
            let (_, after_death, stats) = boot_n(&disk, 16);
            assert_eq!(found_as(&after_death), vec![(7, false, false)]);
            assert_eq!(parked_bytes(&disk, 5), None);
            assert!(
                stats.in_doubt >= 1,
                "seed {seed}: restart must re-copy marked 7.frame"
            );
            assert!(
                disk.durable_names(PARKED).contains(&batch_file(7)),
                "seed {seed}: 7.frame must be durable after restart"
            );
            assert!(
                !read_mark(&*disk.dir(PARKED)).unwrap().set.contains(&7),
                "seed {seed}: 7 must be cleared after successful sync"
            );

            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                crash_scramble: (1, 2),
                ..Faults::default()
            });
            disk.crash();
            disk.set_faults(Faults::default());
            let (_, after_crash, _) = boot_n(&disk, 16);
            assert_eq!(
                after_crash.batches, after_death.batches,
                "seed {seed}: 7.frame must survive power cut"
            );
        }
        assert!(
            forgotten > 0,
            "expected at least one seed to forget 7.frame"
        );

        // Also confirm a relabel candidate dropped or rejected by `ends` is not
        // copied to `after.frame`.
        let disk = formatted(1599);
        park_at(&disk, 5, None);
        let park = disk.dir(PARKED);
        let set: BTreeSet<u64> = [5].into_iter().collect();
        let sector = encode_mark_sector(&set);
        let mut mf = park.create(MARK).unwrap();
        mf.write_at(0, &sector).unwrap();
        mf.write_at(MARK_COPY_B, &sector).unwrap();
        mf.sync().unwrap();
        drop(mf);
        park.sync().unwrap();
        let ends = park::Ends {
            base: 6,
            closed: 6,
            open_at: Some(7),
            tail_faulty: None,
        };
        let walked = park::walk(
            &*park,
            &ends,
            true,
            MarkPolicy::Every,
            max_batch_file_bytes(DEFAULT_MAX_BATCH_BYTES),
            |_| false,
            |_| false,
        )
        .unwrap();
        assert!(walked.park.entries.is_empty());
        assert_eq!(parked_bytes(&disk, 7), None);
        let bad_ends = park::Ends {
            base: 6,
            closed: 8,
            open_at: None,
            tail_faulty: None,
        };
        assert!(
            park::walk(
                &*park,
                &bad_ends,
                true,
                MarkPolicy::Every,
                max_batch_file_bytes(DEFAULT_MAX_BATCH_BYTES),
                |_| false,
                |_| false,
            )
            .is_err()
        );
        assert_eq!(parked_bytes(&disk, 7), None);
    }

    #[test]
    fn a_no_room_boot_relabel_of_a_marked_entry_keeps_its_mark_even_above_highest_and_at_cap() {
        use crate::batches::mark::{MARK_CAP, MARK_COPY_B, encode_mark_sector, read_mark};

        // Subcase 1: single marked entry `5` relabelled to `7 > highest (5)`
        // under `MarkPolicy::BelowHighest` when `copy_into_part` hits no_room.
        {
            let disk = formatted(1600);
            park_at(&disk, 5, None);
            let park = disk.dir(PARKED);
            let set: BTreeSet<u64> = [5].into_iter().collect();
            let sector = encode_mark_sector(&set);
            let mut mf = park.create(MARK).unwrap();
            mf.write_at(0, &sector).unwrap();
            mf.write_at(MARK_COPY_B, &sector).unwrap();
            mf.sync().unwrap();
            drop(mf);
            park.sync().unwrap();

            disk.set_room(Some(0));
            let ends = park::Ends {
                base: 6,
                closed: 6,
                open_at: None,
                tail_faulty: None,
            };
            let walked = park::walk(
                &*park,
                &ends,
                true,
                MarkPolicy::BelowHighest,
                max_batch_file_bytes(DEFAULT_MAX_BATCH_BYTES),
                |_| false,
                |_| false,
            )
            .unwrap();
            assert_eq!(walked.uncopied, 1);
            assert!(walked.remaining.contains(&7));
            assert!(!walked.remaining.contains(&5));
            let shape = Shape::new(UNIT as u32, 16, SECRET, 9).unwrap();
            let mut runner = Disk {
                dir: disk.dir(LOG),
                shape,
                files: BTreeMap::new(),
                spare: Spare::None,
                preparing: None,
                failure: None,
                counters: SegmentCounters::default(),
                polled: false,
                in_flight: None,
                in_flight_direct: false,
                write_buf: Vec::new(),
                reuse_segments: 0,
                pool: VecDeque::new(),
                pool_file: None,
                waited_prepare: false,
                park: park.clone(),
                parked: BTreeMap::new(),
                parked_parts: BTreeMap::new(),
                park_mark: DoubtMark::default(),
                park_policy: MarkPolicy::BelowHighest,
                park_highest: None,
                meta: disk.dir(META),
                tail_lsn: 0,
                tail_present: false,
            };
            runner.park_mark.seed(&walked.mark_read);
            let mut done = 0;
            assert!(runner.carry(&walked.ios, &mut done, None).unwrap());
            disk.set_room(None);
            // Even before `finish_boot`, `settle` must have kept `7` marked!
            let mr = read_mark(&*park).unwrap();
            assert!(
                mr.set.contains(&7),
                "7 lost its mark on settle: {:?}",
                mr.set
            );
            assert!(
                !mr.set.contains(&5),
                "5 should be cleared after rename sync"
            );
            assert!(parked_bytes(&disk, 7).is_some());
            assert_eq!(parked_bytes(&disk, 5), None);
        }

        // Subcase 2: `doubt.mark` is already at MARK_CAP (62 entries including
        // `from = 5`), relabelling `5 -> 7` under no_room swaps `5` for `7`
        // without failing with StorageFull.
        {
            let disk = formatted(1601);
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: 0x6,
                base: Lsn(6),
                base_chain_hash: 0x6,
                ..SuperblockState::default()
            };
            let mut s = Superblock::open(disk.dir(META)).unwrap();
            s.write(&sb).unwrap();
            drop(s);

            park_at(&disk, 5, None);
            let mut set = BTreeSet::new();
            set.insert(5);
            for k in 10..(10 + (MARK_CAP - 1) as u64) {
                park_at(&disk, k, None);
                set.insert(k);
            }
            assert_eq!(set.len(), MARK_CAP);
            let park = disk.dir(PARKED);
            let sector = encode_mark_sector(&set);
            let mut mf = park.create(MARK).unwrap();
            mf.write_at(0, &sector).unwrap();
            mf.write_at(MARK_COPY_B, &sector).unwrap();
            mf.sync().unwrap();
            drop(mf);
            park.sync().unwrap();

            disk.set_room(Some(0));
            let (_, found, stats) = boot_n(&disk, 16);
            disk.set_room(None);
            assert_eq!(found.batches.first().map(|b| b.first), Some(7));
            assert!(stats.uncopied >= 1);
            let mr = read_mark(&*park).unwrap();
            assert_eq!(mr.set.len(), MARK_CAP);
            assert!(mr.set.contains(&7));
            assert!(!mr.set.contains(&5));
        }
    }

    #[test]
    fn an_overflowing_overwrite_marks_its_parked_replacement_and_survives_dir_sync_failure() {
        use crate::batches::mark::read_mark;
        use zr_io::Faults;

        let big = vec![0x55u8; UNIT as usize * 4];
        let mut forgotten = 0u64;
        for seed in 0..32u64 {
            let disk = formatted(1620 + seed);
            let (mut store, _, _) = boot_n(&disk, 32);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, _) = frame(2, h1, b"two");
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 1,
                    frame: f1.clone(),
                }),
                DiskDone::Done
            );
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 2,
                    frame: f2,
                }),
                DiskDone::Done
            );
            let (seq, a2, u2) = place(&store, 2);
            drop(store);
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2) * UNIT + 8, 0x01));
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2 + u2) * UNIT + 8, 0x01));
            disk.crash();

            let (over2, _) = frame(2, h1, &big);
            let (mut store, _, _) = boot_n(&disk, 32);
            disk.fail_next_dir_syncs_in(PARKED, 8);
            let done = store.run(DiskOp::Overwrite {
                first: 2,
                frame: over2.clone(),
            });
            disk.fail_next_dir_syncs_in(PARKED, 0);
            drop(store);
            assert_eq!(done, DiskDone::Failed, "seed {seed}: overwrite must fail");
            assert!(
                read_mark(&*disk.dir(PARKED)).unwrap().set.contains(&2),
                "seed {seed}: parked replacement 2 must be recorded in doubt.mark"
            );
            let lost = !disk.durable_names(PARKED).contains(&batch_file(2));
            forgotten += u64::from(lost);

            disk.crash_process();
            let (mut store, after_death, stats) = boot_n(&disk, 32);
            assert_eq!(report(&after_death), want(&[f1.clone(), over2.clone()]));
            if lost {
                assert!(
                    stats.in_doubt >= 1,
                    "seed {seed}: forgotten replacement 2 must be copied at restart"
                );
            }
            assert!(disk.durable_names(PARKED).contains(&batch_file(2)));
            // Run tidy partway (after cutting the open segment copy) and power-cut.
            for _ in 0..4 {
                let Some(mut pending) = store.begin_tidy() else {
                    break;
                };
                while store.step(&mut pending).is_none() {
                    if pending.waiting() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }
            drop(store);
            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                crash_scramble: (1, 2),
                ..Faults::default()
            });
            disk.crash();
            disk.set_faults(Faults::default());
            let (_, after_crash, _) = boot_n(&disk, 32);
            assert_eq!(
                report(&after_crash),
                want(&[f1, over2]),
                "seed {seed}: replacement 2 lost on power cut during un-park"
            );
        }
        assert!(
            forgotten > 0,
            "expected at least one seed to forget 2.frame"
        );

        // Non-empty tail: replacement mark is cleared once the bulk park sync
        // settles rather than leaking into doubt.mark.
        {
            let disk = formatted(1699);
            let (mut store, _, _) = boot_n(&disk, 32);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, b"two");
            let (f3, _) = frame(3, h2, b"three");
            for (first, bytes) in [(1, &f1), (2, &f2), (3, &f3)] {
                assert_eq!(
                    store.run(DiskOp::Append {
                        first,
                        frame: bytes.clone(),
                    }),
                    DiskDone::Done
                );
            }
            let (seq, a2, u2) = place(&store, 2);
            drop(store);
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2) * UNIT + 8, 0x01));
            assert!(disk.corrupt(LOG, &segment_file(seq), u64::from(a2 + u2) * UNIT + 8, 0x01));
            disk.crash();
            let (over2, _) = frame(2, h1, &big);
            let (mut store, _, _) = boot_n(&disk, 32);
            assert_eq!(
                store.run(DiskOp::Overwrite {
                    first: 2,
                    frame: over2,
                }),
                DiskDone::Done
            );
            assert!(
                !read_mark(&*disk.dir(PARKED)).unwrap().set.contains(&2),
                "replacement 2 must not leak in doubt.mark after overwrite settles"
            );
            assert!(!store.disk.park_mark.contains(2));
        }
    }

    #[test]
    fn an_unanchored_open_tail_in_a_later_segment_is_not_dropped_by_a_leftover_park_file() {
        let disk = formatted(1700);
        let n = 16u32;
        let shape = Shape::new(UNIT as u32, n, SECRET, 9).unwrap();
        let sb = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(4),
            commit_chain_hash: 0x4,
            base: Lsn(4),
            base_chain_hash: 0x4,
            ..SuperblockState::default()
        };
        let mut s = Superblock::open(disk.dir(META)).unwrap();
        s.write(&sb).unwrap();
        drop(s);

        let log = disk.dir(LOG);
        // Segment 1: full-sized and headerless with only an unanchored closing
        // open mark (`open = true, end = n * UNIT`), so it is neither drained
        // as an empty file nor opens `walk.loose` in segment 0, leaving the
        // open tail in segment 1 (`last.seg == 1`) with no valid anchor before it.
        let mut seg1 = log.create(&segment_file(1)).unwrap();
        seg1.set_len(u64::from(n) * UNIT).unwrap();
        let mut unanchored_open = Vec::new();
        mark(shape, 1, 1, n, 3, 0, true).encode(shape.layout, &mut unanchored_open);
        seg1.write_at(UNIT, &unanchored_open).unwrap();
        seg1.sync().unwrap();
        drop(seg1);
        // Segment 2: headerless, loose non-zero bytes at unit 1, open mark for
        // position 5 at unit 2 (no header, frame, or closed mark before `(1, 1)`).
        let mut seg2 = log.create(&segment_file(2)).unwrap();
        seg2.set_len(u64::from(n) * UNIT).unwrap();
        seg2.write_at(UNIT, &[0x77u8; UNIT as usize]).unwrap();
        let mut open_mark = Vec::new();
        mark(shape, 2, 2, 3, 5, 0, true).encode(shape.layout, &mut open_mark);
        seg2.write_at(2 * UNIT, &open_mark).unwrap();
        seg2.sync().unwrap();
        drop(seg2);
        log.sync().unwrap();

        // Leftover headed parked file named `1` (ending at `2 <= base = 4`).
        let (f12, _) = batch(1, 0, &[&b"old1"[..], &b"old2"[..]]);
        park_at(&disk, 1, Some(&f12));
        disk.crash();

        let (store, found, _) = boot_n(&disk, n);
        assert_eq!(
            found_as(&found),
            vec![(5, false, false)],
            "unanchored open tail at 5 in segment 2 must not be closed by leftover 1.frame"
        );
        let (si, bi) = store.find(5).expect("batch 5 must reside in segment 2");
        assert_eq!(si, 1);
        assert_eq!(bi, 0);
        assert_eq!(store.segs[si].seq, 2);
    }

    #[test]
    fn a_relabel_crash_between_cap_mark_swap_and_rename_recovers_with_only_target_marked() {
        use crate::batches::mark::{MARK_CAP, MARK_COPY_B, encode_mark_sector, read_mark};
        use zr_io::Faults;

        // Subcase 1: `doubt.mark` is at MARK_CAP holding `after = 7` (not `from = 5`),
        // as left by a crash right after `add_replacing(5, 7)` before `rename`.
        // Under `no_room`, boot must still preserve `7` in `doubt.mark`.
        {
            let disk = formatted(1701);
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: 0x6,
                base: Lsn(6),
                base_chain_hash: 0x6,
                ..SuperblockState::default()
            };
            let mut s = Superblock::open(disk.dir(META)).unwrap();
            s.write(&sb).unwrap();
            drop(s);

            park_at(&disk, 5, None);
            let mut set = BTreeSet::new();
            set.insert(7);
            for k in 10..(10 + (MARK_CAP - 1) as u64) {
                park_at(&disk, k, None);
                set.insert(k);
            }
            assert_eq!(set.len(), MARK_CAP);
            let park = disk.dir(PARKED);
            let sector = encode_mark_sector(&set);
            let mut mf = park.create(MARK).unwrap();
            mf.write_at(0, &sector).unwrap();
            mf.write_at(MARK_COPY_B, &sector).unwrap();
            mf.sync().unwrap();
            drop(mf);
            park.sync().unwrap();

            disk.set_room(Some(0));
            let (_, found, stats) = boot_n(&disk, 16);
            disk.set_room(None);
            assert_eq!(found.batches.first().map(|b| b.first), Some(7));
            assert!(stats.uncopied >= 1);
            let mr = read_mark(&*park).unwrap();
            assert_eq!(mr.set.len(), MARK_CAP);
            assert!(mr.set.contains(&7));
            assert!(!mr.set.contains(&5));
        }

        // Subcase 2: with room available and only `after = 7` in `doubt.mark`,
        // boot copies `5.frame` to `7.frame`, keeps `7` marked on dir-sync error,
        // and recovers durably across process restart and power cut.
        let mut forgotten = 0u64;
        for seed in 0..32u64 {
            let disk = formatted(1710 + seed);
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: 0x6,
                base: Lsn(6),
                base_chain_hash: 0x6,
                ..SuperblockState::default()
            };
            let mut s = Superblock::open(disk.dir(META)).unwrap();
            s.write(&sb).unwrap();
            drop(s);

            park_at(&disk, 5, None);
            let park = disk.dir(PARKED);
            let set: BTreeSet<u64> = [7].into_iter().collect();
            let sector = encode_mark_sector(&set);
            let mut mf = park.create(MARK).unwrap();
            mf.write_at(0, &sector).unwrap();
            mf.write_at(MARK_COPY_B, &sector).unwrap();
            mf.sync().unwrap();
            drop(mf);
            park.sync().unwrap();

            let shape = Shape::new(UNIT as u32, 16, SECRET, 9).unwrap();
            assert!(
                SegmentStore::boot(ArmParkSyncFail::wrap_log(&disk), disk.dir(META), shape)
                    .is_err()
            );
            disk.fail_next_dir_syncs_in(PARKED, 0);
            assert!(parked_bytes(&disk, 7).is_some());
            assert!(read_mark(&*park).unwrap().set.contains(&7));
            forgotten += u64::from(!disk.durable_names(PARKED).contains(&batch_file(7)));

            disk.crash_process();
            let (_, after_death, stats) = boot_n(&disk, 16);
            assert_eq!(found_as(&after_death), vec![(7, false, false)]);
            assert!(stats.in_doubt >= 1);
            assert!(disk.durable_names(PARKED).contains(&batch_file(7)));

            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                crash_scramble: (1, 2),
                ..Faults::default()
            });
            disk.crash();
            disk.set_faults(Faults::default());
            let (_, after_crash, _) = boot_n(&disk, 16);
            assert_eq!(after_crash.batches, after_death.batches);
        }
        assert!(
            forgotten > 0,
            "expected at least one seed to forget 7.frame"
        );

        // Subcase 3: runtime Release relabel keeps `to = 7` marked when only `7`
        // is already present in `park_mark`.
        {
            let disk = formatted(1750);
            park_at(&disk, 5, None);
            let (mut store, _, _) = boot_n(&disk, 16);
            store.disk.park_mark.add(&*store.disk.park, 7).unwrap();
            let sb = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: 0x6,
                base: Lsn(6),
                base_chain_hash: 0x6,
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
            assert_eq!(store.run(DiskOp::Release { upto: 6 }), DiskDone::Done);
            assert!(store.disk.park_mark.contains(7));
            assert!(read_mark(&*disk.dir(PARKED)).unwrap().set.contains(&7));
            assert!(parked_bytes(&disk, 7).is_some());
            assert_eq!(parked_bytes(&disk, 5), None);
        }
    }

    #[test]
    fn a_floored_zero_prefixed_headerless_run_keeps_a_nonzero_unit_when_trimmed() {
        let n = 12u32;
        let shape = Shape::new(UNIT as u32, n, SECRET, 9).unwrap();

        // Subcase 1: single-segment zero-prefixed run whose only non-zero unit
        // sits at `n - 1`, cut strictly inside before a valid next segment.
        {
            let disk = formatted(1760);
            let meta = disk.dir(META);
            meta.remove(SUPERBLOCK_NAME).unwrap();
            meta.remove(SUPERBLOCK_TWIN_NAME).unwrap();
            meta.sync().unwrap();

            let h5 = 0x5555u64;
            let (f6, h6) = frame(6, h5, b"six");
            let log = disk.dir(LOG);
            let mut seg1 = log.create(&segment_file(1)).unwrap();
            seg1.set_len(u64::from(n) * UNIT).unwrap();
            seg1.write_at(0, &[0x55u8; UNIT as usize]).unwrap();
            seg1.write_at(u64::from(n - 1) * UNIT, &[0x77u8; UNIT as usize])
                .unwrap();
            seg1.sync().unwrap();
            drop(seg1);

            let mut seg2 = log.create(&segment_file(2)).unwrap();
            seg2.set_len(u64::from(n) * UNIT).unwrap();
            let mut buf = Vec::new();
            ReplicaSegment {
                seq: 2,
                first: Lsn(6),
                size: shape.segment_bytes(),
                cluster_id: shape.cluster_id,
                prev_chain_hash: h5,
            }
            .encode(shape.layout, &mut buf);
            mark(shape, 2, 1, 3, 5, h5, false).encode(shape.layout, &mut buf);
            encode_replica_frame(&mut buf, shape.layout, &f6).unwrap();
            mark(shape, 2, 3, 4, 6, h6, false).encode(shape.layout, &mut buf);
            seg2.write_at(0, &buf).unwrap();
            seg2.sync().unwrap();
            drop(seg2);
            log.sync().unwrap();

            let (mut store, found, _) = boot_n(&disk, n);
            assert_eq!(found_as(&found), vec![(1, false, false), (6, true, true)]);
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            drop(store);

            let (store, found, _) = boot_n(&disk, n);
            assert_eq!(found_as(&found), vec![(1, false, false)]);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
        }

        // Subcase 2: cross-segment split run where segment 1 units `1..n` are
        // all zeros and the sole non-zero loose unit lies in segment 2.
        {
            let disk = formatted(1761);
            let meta = disk.dir(META);
            meta.remove(SUPERBLOCK_NAME).unwrap();
            meta.remove(SUPERBLOCK_TWIN_NAME).unwrap();
            meta.sync().unwrap();

            let log = disk.dir(LOG);
            let mut seg1 = log.create(&segment_file(1)).unwrap();
            seg1.set_len(u64::from(n) * UNIT).unwrap();
            seg1.write_at(0, &[0x55u8; UNIT as usize]).unwrap();
            seg1.sync().unwrap();
            drop(seg1);

            let mut seg2 = log.create(&segment_file(2)).unwrap();
            seg2.set_len(u64::from(n) * UNIT).unwrap();
            seg2.write_at(0, &[0x56u8; UNIT as usize]).unwrap();
            seg2.write_at(UNIT, &[0x77u8; UNIT as usize]).unwrap();
            let mut m = Vec::new();
            mark(shape, 2, 2, 3, 5, 0x5555, false).encode(shape.layout, &mut m);
            seg2.write_at(2 * UNIT, &m).unwrap();
            seg2.sync().unwrap();
            drop(seg2);
            log.sync().unwrap();

            let (mut store, found, _) = boot_n(&disk, n);
            assert_eq!(found_as(&found), vec![(1, false, false)]);
            assert_eq!(store.segs[0].batches[0].units, 0);
            assert_eq!(store.last, Some(5));
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
            drop(store);

            let (store, found, _) = boot_n(&disk, n);
            assert_eq!(found_as(&found), vec![(1, false, false)]);
            assert_eq!(store.last, Some(3));
            assert!(!store.open);
        }
    }

    #[test]
    fn an_overflow_next_headerless_cut_keeps_segment_first_sorted_for_find_and_reader() {
        let disk = formatted(1770);
        let n = 12u32;
        let shape = Shape::new(UNIT as u32, n, SECRET, 9).unwrap();
        let (mut store, _, _) = boot_n(&disk, n);
        let (f1, h1) = frame(1, 0, b"one");
        let h3 = 0x3333u64;
        let h5 = 0x5555u64;
        let (f6, h6) = frame(6, h5, b"six");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: f1.clone(),
            }),
            DiskDone::Done
        );
        let sb = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(3),
            commit_chain_hash: h3,
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
        drop(store);

        let log = disk.dir(LOG);
        {
            let mut seg1 = log.open(&segment_file(1)).unwrap();
            for u in 4..n - 1 {
                let mut m = Vec::new();
                mark(shape, 1, u, u + 1, 1, h1, false).encode(shape.layout, &mut m);
                seg1.write_at(u64::from(u) * UNIT, &m).unwrap();
            }
            seg1.write_at(u64::from(n - 1) * UNIT, &[0x5au8; UNIT as usize])
                .unwrap();
            seg1.sync().unwrap();
        }
        {
            let mut seg2 = if log.exists(&segment_file(2)).unwrap() {
                log.open(&segment_file(2)).unwrap()
            } else {
                log.create(&segment_file(2)).unwrap()
            };
            seg2.set_len(u64::from(n) * UNIT).unwrap();
            seg2.write_at(0, &[0x5bu8; UNIT as usize]).unwrap();
            seg2.write_at(UNIT, &[0x5bu8; UNIT as usize]).unwrap();
            let mut buf = Vec::new();
            mark(shape, 2, 2, 3, 5, h5, false).encode(shape.layout, &mut buf);
            mark(shape, 2, 3, 5, 5, h5, false).encode(shape.layout, &mut buf);
            encode_replica_frame(&mut buf, shape.layout, &f6).unwrap();
            mark(shape, 2, 5, 6, 6, h6, false).encode(shape.layout, &mut buf);
            seg2.write_at(2 * UNIT, &buf).unwrap();
            seg2.sync().unwrap();
        }
        log.sync().unwrap();

        let (mut store, found, _) = boot_n(&disk, n);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, false, false), (6, true, true)]
        );
        assert_eq!(store.segs[0].batches[1].at, n - 1);
        assert_eq!(store.segs[0].batches[1].units, 0);
        assert_eq!(store.segs[1].first, 6);

        assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
        assert_eq!(store.segs.len(), 2);
        assert!(store.segs[1].batches.is_empty());
        assert_eq!(store.segs[1].first, 4);
        assert!(store.segs[0].first <= store.segs[1].first);

        let (f4_new, _) = frame(4, h3, b"four-new");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 4,
                frame: f4_new.clone(),
            }),
            DiskDone::Done
        );
        assert_eq!(store.segs.len(), 3);
        assert!(store.segs.windows(2).all(|w| w[0].first <= w[1].first));
        assert_eq!(store.find(2), Some((0, 1)));
        assert_eq!(store.find(4), Some((2, 0)));
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(Bytes::new()))
        );
        assert_eq!(
            store.run(DiskOp::Read { first: 4 }),
            DiskDone::Read(Some(f4_new.clone()))
        );
        let mut reader = store.reader();
        assert_eq!(reader.batch(1).unwrap().unwrap().first.0, 1);
        assert_eq!(
            replica_frame_batch(&reader.frame, shape.layout).as_deref(),
            Some(&f1[..])
        );
        assert_eq!(reader.batch(4).unwrap().unwrap().first.0, 4);
        assert_eq!(
            replica_frame_batch(&reader.frame, shape.layout).as_deref(),
            Some(&f4_new[..])
        );
        drop(store);

        let (store, found, _) = boot_n(&disk, n);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, false, false), (4, true, true)]
        );
        assert_eq!(store.last, Some(4));
    }

    #[test]
    fn defer_release_keeps_old_segments_until_flush_and_avoids_seq_collision() {
        let disk = formatted(1771);
        let (mut store, _, _) = boot_n(&disk, 64);
        let shape = store.disk.shape;
        let mut prev_hash = 0u64;
        for i in 1..=10u64 {
            let payload = format!("batch-{i}");
            let (f, h) = frame(i, prev_hash, payload.as_bytes());
            prev_hash = h;
            assert_eq!(
                store.run(DiskOp::Append { first: i, frame: f }),
                DiskDone::Done
            );
        }
        let old_seqs: Vec<u64> = store.segs.iter().map(|s| s.seq).collect();
        let old_segs: Vec<String> = old_seqs.iter().map(|&seq| segment_file(seq)).collect();
        assert!(!old_segs.is_empty());

        store.defer_release(Lsn(100)).unwrap();
        assert!(store.has_deferred_release());
        assert_eq!(store.base, 100);
        assert_eq!(store.last, None);
        let after_defer: Vec<String> = disk
            .dir(LOG)
            .list()
            .unwrap()
            .into_iter()
            .filter(|name| segment_of(name).is_some())
            .collect();
        for name in &old_segs {
            assert!(
                after_defer.contains(name),
                "deferred segment {name} was removed early: {after_defer:?}"
            );
        }

        let (f101, _) = frame(101, 0, b"after-defer");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 101,
                frame: f101.clone(),
            }),
            DiskDone::Done
        );
        let with_new: Vec<String> = disk
            .dir(LOG)
            .list()
            .unwrap()
            .into_iter()
            .filter(|name| segment_of(name).is_some())
            .collect();
        for name in &old_segs {
            assert!(with_new.contains(name), "old segment {name} overwritten");
        }
        assert!(
            store
                .segs
                .iter()
                .all(|seg| old_seqs.iter().all(|&old| seg.seq > old)),
            "expected fresh segment seq strictly above deferred {old_seqs:?}, got {:?}",
            store.segs.iter().map(|s| s.seq).collect::<Vec<_>>()
        );

        store.flush_deferred_release().unwrap();
        assert!(!store.has_deferred_release());
        let after_flush: Vec<String> = disk
            .dir(LOG)
            .list()
            .unwrap()
            .into_iter()
            .filter(|name| segment_of(name).is_some())
            .collect();
        for name in &old_segs {
            assert!(
                !after_flush.contains(name),
                "deferred segment {name} still present after flush: {after_flush:?}"
            );
        }
        assert_eq!(
            store.run(DiskOp::Read { first: 101 }),
            DiskDone::Read(Some(f101.clone()))
        );
        let mut reader = store.reader();
        assert_eq!(reader.batch(101).unwrap().unwrap().first.0, 101);
        assert_eq!(
            replica_frame_batch(&reader.frame, shape.layout).as_deref(),
            Some(&f101[..])
        );
    }

    #[test]
    fn short_split_headerless_replace_and_tail_edge_repair_survive_every_crash() {
        // 1. Short-split headerless Replace (units == batch.units with last < end)
        // routes through park/<first>.frame + park/<rest_first>.frame before
        // CutAfterPark; stopping after every step and rebooting must succeed.
        let mut saw_park_split = false;
        for stop in 0.. {
            let disk = formatted(1781);
            let (mut store, _, _) = boot_n(&disk, 16);
            let (f1, h1) = frame(1, 0, b"one");
            let (f2, h2) = frame(2, h1, b"two");
            let (f3, h3) = frame(3, h2, b"three");
            let (f4, _) = frame(4, h3, b"four");
            for (first, f) in [(1, f1), (2, f2), (3, f3), (4, f4)] {
                assert_eq!(
                    store.run(DiskOp::Append { first, frame: f }),
                    DiskDone::Done
                );
            }
            drop(store);
            // Corrupt batch 2 and batch 3 frames/marks so [2..=3] forms a
            // single headerless run spanning units 5..=9 (5 units).
            for unit in 5..=9 {
                assert!(disk.corrupt(LOG, &segment_file(1), unit * UNIT + 8, 0x01));
            }
            let (mut store, found, _) = boot_n(&disk, 16);
            assert_eq!(
                found_as(&found),
                vec![(1, true, true), (2, false, false), (4, true, true)]
            );
            assert_eq!(place(&store, 2), (1, 5, 5));
            // 5-unit frame for batch 2 fills all 5 units while leaving batch 3
            // uncovered, forcing plan_replace's short-split park path.
            let big = vec![0x5au8; 4 * UNIT as usize + 128];
            let (f2_big, _) = frame(2, h1, &big);
            assert_eq!(store.disk.shape.layout.frame_units(f2_big.len()), 5);
            let mut pending = store.begin(DiskOp::Replace {
                first: 2,
                frame: f2_big,
            });
            let mut done = false;
            for _ in 0..stop {
                if store.step(&mut pending).is_some() {
                    done = true;
                    break;
                }
            }
            if parked_bytes(&disk, 3).is_some() {
                saw_park_split = true;
            }
            drop(store);
            disk.crash();
            let (_, rebooted, _) = boot_n(&disk, 16);
            assert!(rebooted.batches.iter().any(|b| b.first == 1 && b.intact));
            if done {
                break;
            }
        }
        assert!(
            saw_park_split,
            "expected to observe park/3.frame split placeholder"
        );

        // 2. Replacing a segment-ending headerless run whose frame would leave
        // fewer than 2 units for closing marks routes out of place instead of
        // placing an unmarkable tail frame, and booting a 1-unit tail margin
        // clamps closing marks cleanly.
        let disk = formatted(1782);
        let (mut store, _, _) = boot_n(&disk, 12);
        let (f1, h1) = frame(1, 0, b"one");
        let (f2, h2) = frame(2, h1, b"two");
        for (first, f) in [(1, f1), (2, f2)] {
            assert_eq!(
                store.run(DiskOp::Append { first, frame: f }),
                DiskDone::Done
            );
        }
        let seq = store.segs[0].seq;
        let shape = store.disk.shape;
        drop(store);
        {
            let mut file = disk.dir(LOG).open(&segment_file(seq)).unwrap();
            let mut head = Vec::with_capacity(UNIT as usize);
            mark(shape, seq, 7, 11, 2, h2, false).encode(shape.layout, &mut head);
            file.write_at(7 * UNIT, &head).unwrap();
            file.write_at(8 * UNIT, &vec![0xffu8; 4 * UNIT as usize])
                .unwrap();
            file.sync().unwrap();
        }
        let (mut store, found, _) = boot_n(&disk, 12);
        assert_eq!(
            found_as(&found),
            vec![(1, true, true), (2, true, true), (3, false, false)]
        );
        assert_eq!(place(&store, 3), (seq, 8, 3));
        let big3 = vec![0x33u8; 2 * UNIT as usize + 128];
        let (f3_big, _) = frame(3, h2, &big3);
        assert_eq!(shape.layout.frame_units(f3_big.len()), 3);
        assert_eq!(
            store.run(DiskOp::Replace {
                first: 3,
                frame: f3_big,
            }),
            DiskDone::Done
        );
        assert_eq!(place(&store, 3).0, seq + 1);
        drop(store);
        disk.crash();
        let (_, rebooted, _) = boot_n(&disk, 12);
        assert_eq!(
            found_as(&rebooted),
            vec![(1, true, true), (2, true, true), (3, true, true)]
        );

        // Directly verify class_log_with clamps end marks to 1 when ke == n - 1.
        let disk = formatted(1783);
        let (mut store, _, _) = boot_n(&disk, 12);
        let (f1, h1) = frame(1, 0, b"one");
        let (f2, h2) = frame(2, h1, b"two");
        let big3 = vec![0x44u8; 6 * UNIT as usize + 128];
        let (f3, _) = frame(3, h2, &big3);
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: f1
            }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Append {
                first: 2,
                frame: f2
            }),
            DiskDone::Done
        );
        let seq = store.segs[0].seq;
        let shape = store.disk.shape;
        drop(store);
        {
            let mut file = disk.dir(LOG).open(&segment_file(seq)).unwrap();
            let mut encoded = Vec::new();
            encode_replica_frame_with_mark(&mut encoded, shape.layout, &f3).unwrap();
            assert_eq!(encoded.len(), 7 * UNIT as usize);
            // Frame spans units 4..11 (ke = 11 == n - 1), leaving unit 11 dirty.
            file.write_at(4 * UNIT, &encoded).unwrap();
            file.write_at(11 * UNIT, &vec![0xffu8; UNIT as usize])
                .unwrap();
            file.sync().unwrap();
        }
        let (_, _, _) = boot_n(&disk, 12);
    }
}
