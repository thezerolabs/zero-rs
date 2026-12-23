//! The journal: every commit, in order, kept until the store behind the
//! table holds it durably.
//!
//! # Files
//!
//! The journal lives in `journal/` under the view's directory, in segments
//! of one size named by a number of twenty digits and `.jseg`, from 1 up. A
//! segment is made whole, of zeros and durable, before it is used, and the
//! next one is made ahead while the current one fills. Its layout is that of
//! a segment of a replica's log ([`zr_wal::segments`]): units of 4096 bytes
//! (of the write unit of the directory's files, where that is larger, D501),
//! the first of which is the segment's header.
//!
//! * The header carries the segment's number and size, the size of a unit
//!   and the secret, and the epoch of the journal in the field a replica
//!   uses for its cluster. It is written alone and synced before anything
//!   else goes into the segment.
//! * A record is one frame: a batch header whose first position is the
//!   record's number, whose view is the epoch, whose count is 1 and whose
//!   parent is the chain hash of the record before, or 0 where the journal
//!   was opened with that record gone; then the record's length and the
//!   record, and zeros to the end of the unit.
//! * A mark is one unit that says that every record up to the one it names
//!   had been written and synced when it was written.
//!
//! # Writing
//!
//! A commit is one write, a mark that vouches for the record before and
//! then the commit's own record, followed by one sync. Every write goes
//! after everything the segment holds: no unit that holds anything is
//! written a second time, and no zeros are written. What a crash tears is
//! therefore never anything written before, and a unit that reads as zero
//! was never written.
//!
//! Opening writes too, when the last record has no mark after it that
//! vouches for it. Such a record may be one whose sync failed, or never
//! ran: it reads whole from the cache and may still be lost. Before
//! anything is acknowledged on top of it, opening writes it a second time,
//! after everything the journal holds, syncs, and then writes a mark that
//! vouches for it. It writes nothing over the record itself: a crash while
//! opening can harm the copy and nothing else.
//!
//! # Letting go
//!
//! A segment whose every record the store behind the table holds is
//! removed. The store behind keeps the number of the last record it holds,
//! and a journal that holds nothing under a store that holds records of it
//! reads as a journal that was lost. So the segment that stays must hold
//! something no crash can take, and what a segment held when the journal
//! was opened does not count: it may be what a write that failed, or one
//! that was never synced, left in the cache. A segment is therefore
//! removed only once the segment that takes the writes holds something
//! that was written there and synced since the journal was opened: a
//! record, or the last record written again. Where there is neither, a
//! mark is written there first and synced, for this alone. It names the
//! record the store behind holds everything up to, and so vouches for
//! nothing the journal answers for.
//!
//! # Reading
//!
//! Opening reads every segment and walks what lies on its units in order.
//! The store behind the table says which record it holds everything up to;
//! the journal answers for the records after that one, and nothing at or
//! before it is ever damage. A whole record is kept when it follows the last
//! one kept and names its chain hash; the first record the journal answers
//! for is kept with a chain of 0 too, since a crash can bring back a segment
//! whose removal was not synced, after an opening that found it gone wrote
//! that record. A unit that is nothing, and a record whose body fails, is
//! passed over as a write a crash cut short, unless something written later
//! shows that it was more than that: a mark that vouches for a record that
//! is not there, or a record further on. That is damage, and it is reported
//! with its place, never cut away.

use std::collections::VecDeque;
use std::io;
use std::mem;
use std::sync::Arc;
use std::time::Duration;

use zr_base::crc32c;
use zr_core::{Lsn, Records, StoreError};
use zr_io::{Dir, File, MAX_WRITE_UNIT, Pending};
use zr_wal::batch::BATCH_HEADER;
use zr_wal::segments::{
    Item, ItemKind, Layout, MIN_SEGMENT_UNITS, Mark, ReplicaSegment, check_replica_frame,
    encode_replica_frame, scan_segment,
};
use zr_wal::{BatchHeader, LogSecret, encode_batch};

use super::back::{BackError, Damage, FoundBy};
use crate::segments::Shape;
use crate::util::{parse_number, read_full, remove_if_present, zeroed};

/// The directory of the journal, under the view's.
const JOURNAL_DIR: &str = "journal";
/// What the name of a segment's file ends with.
const SEGMENT_SUFFIX: &str = ".jseg";
/// The largest segment there is.
const MAX_SEGMENT_BYTES: u64 = 1 << 40;
/// The most that is read ahead of the unit asked for while a segment is
/// read at open.
const READ_AHEAD: usize = 1 << 20;
/// A buffer one large record grew past this is given back after the
/// record.
const KEEP_BUFFER: usize = 1 << 20;
/// How long a commit that needs the next segment lets its making go on
/// between two looks at it.
const PREPARE_WAIT: Duration = Duration::from_micros(100);

/// The name of the file of segment `seq`.
fn segment_name(seq: u64) -> String {
    format!("{seq:020}{SEGMENT_SUFFIX}")
}

/// Relative display path of segment `seq` under the view directory.
pub(crate) fn segment_display_name(seq: u64) -> String {
    format!("{JOURNAL_DIR}/{}", segment_name(seq))
}

/// The number of the segment a file of this name holds, if it is one.
fn parse_segment_name(name: &str) -> Option<u64> {
    parse_number(name.strip_suffix(SEGMENT_SUFFIX)?).filter(|seq| *seq > 0)
}

/// The bytes of the batch that holds a record of `payload` bytes.
fn batch_len(payload: usize) -> usize {
    BATCH_HEADER + 4 + payload
}

/// What a journal is opened with.
pub(crate) struct JournalSettings {
    /// The secret its frames and marks are sealed under.
    pub secret: u64,
    /// The life of the view its records belong to.
    pub epoch: u64,
    /// The size of a segment.
    pub segment_bytes: u64,
    /// The largest record a commit may write.
    pub max_batch_bytes: usize,
}

/// Why a record was not written.
#[derive(Debug)]
pub(crate) enum AppendError {
    /// Nothing was written and the journal is as it was: the next record
    /// may be written.
    Refused(StoreError),
    /// A write or a sync failed. What the journal holds is in doubt until
    /// it is opened again, and it must not be written before that.
    Failed(StoreError),
}

/// A segment the journal holds.
#[derive(Clone, Copy, Debug)]
struct Segment {
    seq: u64,
    /// The highest number of a record in it, 0 if it has none.
    last: u64,
    /// The unit after everything it holds: where the next write goes.
    tail: u32,
}

/// The segment after the current one.
enum Ahead {
    /// Not begun.
    None,
    /// Its file is being made.
    Making(Box<dyn Pending>),
    /// Its file is made and durable, and holds nothing yet: its header is
    /// written by a step or an open, or by the commit that needs the
    /// segment where none came first.
    Made,
    /// Its file is made and its header is durable.
    Ready(Box<dyn File>),
}

/// The journal of one view, open for writing.
pub(crate) struct Journal {
    dir: Arc<dyn Dir>,
    layout: Layout,
    epoch: u64,
    segment_bytes: u64,
    segment_units: u32,
    /// The segment that takes the writes, and its file.
    current: Segment,
    file: Box<dyn File>,
    /// The segments before it that are still held, oldest first.
    behind: VecDeque<Segment>,
    ahead: Ahead,
    /// The number of the last record.
    last: u64,
    /// Its chain hash; 0 before the first record, and where the record is
    /// one the store behind holds and the journal no longer does.
    hash: u64,
    /// The units taken since the journal was opened, with those it still
    /// held once the open had let go of what the store behind holds.
    written: u64,
    /// Whether the current segment holds something that was written and
    /// synced since the journal was opened. Until it does, no crash may
    /// find it the only segment: all it is known to hold durably is its
    /// header, and a journal of a header alone is one that holds nothing.
    anchored: bool,
    /// Whether the journal directory already contained segment files when opened.
    had_segments: bool,
    records: Records,
    plain: Vec<u8>,
    out: Vec<u8>,
}

/// Validates journal segment sizing against `view`'s write unit without touching disk.
pub(crate) fn check_settings(view: &dyn Dir, settings: &JournalSettings) -> Result<(), StoreError> {
    check_settings_with_unit(view.write_unit(), settings)
}

/// Validates journal segment sizing against an explicit `unit_bytes` without
/// touching disk.
pub(crate) fn check_settings_with_unit(
    unit_bytes: usize,
    settings: &JournalSettings,
) -> Result<(), StoreError> {
    let layout = layout_for(unit_bytes, LogSecret::new(settings.secret))?;
    let _ = segment_units(layout, settings.segment_bytes, settings.max_batch_bytes)?;
    Ok(())
}

/// Compact tail fingerprint recorded by a clean offline journal check and
/// re-verified before clearing a damage mark so commits appended or segments
/// altered after the check invalidate the proof with O(1) reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct JournalTailFingerprint {
    /// Whether the `journal/` subdirectory existed during the check.
    pub has_dir: bool,
    /// Number of `.jseg` files observed.
    pub segment_count: u64,
    /// Highest `.jseg` sequence number observed (`0` if none).
    pub max_segment: u64,
    /// Chained CRC-32C over sorted `(seq, len)` pairs of all `.jseg` files.
    pub segments_crc: u32,
    /// Unit size used to hash the tail unit (`0` if no headed segment).
    pub unit_bytes: u32,
    /// Highest headed/non-zero segment number (`0` if none).
    pub tail_segment: u64,
    /// Highest non-zero unit index inside `tail_segment` (`0` if only header).
    pub tail_unit: u32,
    /// CRC-32C of `tail_unit` inside `tail_segment` (`0` if `tail_segment == 0`).
    pub tail_crc: u32,
    /// Chained CRC-32C over unit `0` (and unit `1` if present) of every segment
    /// strictly after `tail_segment` (pre-headed or pre-prepared spare segments).
    pub trailing_crc: u32,
}

fn fold_segment_entry(acc: u32, seq: u64, len: u64) -> u32 {
    let mut buf = [0u8; 20];
    buf[0..4].copy_from_slice(&acc.to_le_bytes());
    buf[4..12].copy_from_slice(&seq.to_le_bytes());
    buf[12..20].copy_from_slice(&len.to_le_bytes());
    crc32c(&buf)
}

fn fold_u32(acc: u32, seq: u64, unit_idx: u32, unit_crc: u32) -> u32 {
    let mut buf = [0u8; 20];
    buf[0..4].copy_from_slice(&acc.to_le_bytes());
    buf[4..12].copy_from_slice(&seq.to_le_bytes());
    buf[12..16].copy_from_slice(&unit_idx.to_le_bytes());
    buf[16..20].copy_from_slice(&unit_crc.to_le_bytes());
    crc32c(&buf)
}

/// Counts accumulated while verifying the view's journal read-only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct JournalCheckCounts {
    /// Segment files opened and scanned.
    pub segments_read: u64,
    /// Valid journal records verified after the manifest's journal mark.
    pub records_read: u64,
    /// Actual bytes read from journal segment files.
    pub bytes_read: u64,
    /// Highest valid journal sequence observed (at least `after`).
    pub last_seq: u64,
    /// Highest valid checkpoint observed across manifest and replayed records.
    pub last_checkpoint: Lsn,
    /// Tail fingerprint populated when `check_journal` finishes clean in `Strict` mode.
    pub fingerprint: JournalTailFingerprint,
}

/// Tail handling policy for [`check_journal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JournalCheckMode {
    /// Offline check of a stopped view: any corrupt or torn trailing unit is damage.
    Strict,
    /// Online check beside a writer: records at or below `durable_seq` were already
    /// synced and must be intact; bytes strictly after `durable_seq` may be in flight.
    Online { durable_seq: u64 },
}

/// Failure produced by [`check_journal`].
#[derive(Debug)]
pub(crate) enum JournalCheckError {
    /// A segment returned `NotFound` when opened (may race with concurrent release online).
    SegmentVanished(u64),
    /// A storage I/O or configuration error (not corruption).
    Store(StoreError),
    /// Verified journal corruption with its location and reason.
    Damage(Damage, &'static str),
}

impl From<io::Error> for JournalCheckError {
    fn from(e: io::Error) -> Self {
        Self::Store(StoreError::Io(e))
    }
}

impl From<StoreError> for JournalCheckError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

/// Parameters for a read-only full verification of `journal/`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct JournalCheckParams {
    /// Fixed unit size from the manifest.
    pub unit_bytes: usize,
    /// 64-bit journal secret from the manifest.
    pub secret: u64,
    /// Journal epoch from the manifest.
    pub epoch: u64,
    /// Last journal sequence already covered by the manifest.
    pub after: u64,
    /// Expected segment size in bytes if known from config; otherwise discovered
    /// from the first headed segment and checked equal across all segments.
    pub expected_segment_bytes: Option<u64>,
    /// Strict (offline) or concurrent-safe (online) tail verification.
    pub mode: JournalCheckMode,
}

/// Reads and verifies every segment in `view/journal/` without creating,
/// modifying, or removing any directory or file.
pub(crate) fn check_journal(
    view: &dyn Dir,
    params: JournalCheckParams,
    counts: &mut JournalCheckCounts,
    validate: &mut dyn FnMut(u64, &[u8]) -> Option<Lsn>,
) -> Result<(), JournalCheckError> {
    let Some(dir) = view.open_subdir(JOURNAL_DIR)? else {
        if params.after > 0 {
            return Err(JournalCheckError::Damage(
                damage_at(0, 0, 0, 0),
                "journal directory is missing while manifest covers journal records",
            ));
        }
        counts.fingerprint = JournalTailFingerprint {
            has_dir: false,
            ..JournalTailFingerprint::default()
        };
        return Ok(());
    };
    let mut numbers: Vec<u64> = dir
        .list()?
        .iter()
        .filter_map(|name| parse_segment_name(name.as_str()))
        .collect();
    numbers.sort_unstable();
    if numbers.is_empty() {
        if params.after > 0 {
            return Err(JournalCheckError::Damage(
                damage_at(0, 0, 0, 0),
                "journal has no segments while manifest covers journal records",
            ));
        }
        counts.fingerprint = JournalTailFingerprint {
            has_dir: true,
            ..JournalTailFingerprint::default()
        };
        return Ok(());
    }
    let layout = layout_for(params.unit_bytes, LogSecret::new(params.secret))?;
    let unit = layout.unit();
    let unit_u64 = unit as u64;
    let mut inferred_seg_bytes = params.expected_segment_bytes;
    let mut walk = Walk {
        epoch: params.epoch,
        after: params.after,
        kept: None,
        hash: 0,
        suspect: None,
        vouched: false,
    };
    let mut frame = Vec::new();
    let mut head = zeroed(unit)?;
    let mut tail_unit_buf = Vec::new();
    let mut holding = 0u64;
    let mut last_seg = 0u64;
    let mut stopped_at_durable = false;
    let mut fp = JournalTailFingerprint {
        has_dir: true,
        segment_count: numbers.len() as u64,
        max_segment: *numbers.last().unwrap_or(&0),
        unit_bytes: unit as u32,
        ..JournalTailFingerprint::default()
    };

    for seq in numbers {
        if stopped_at_durable {
            break;
        }
        if let JournalCheckMode::Online { durable_seq } = params.mode
            && walk.top() >= durable_seq
            && (holding > 0 || (params.after == 0 && counts.segments_read > 0))
        {
            stopped_at_durable = true;
            break;
        }
        last_seg = seq;
        let file = match dir.open(&segment_name(seq)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(JournalCheckError::SegmentVanished(seq));
            }
            Err(e) => return Err(JournalCheckError::Store(StoreError::Io(e))),
        };
        let len = file.len()?;
        if len > MAX_SEGMENT_BYTES {
            return Err(JournalCheckError::Damage(
                damage_at(seq, 0, 0, 0),
                "journal segment exceeds maximum allowed size",
            ));
        }
        fp.segments_crc = fold_segment_entry(fp.segments_crc, seq, len);
        let mut window = Window {
            file: &*file,
            len,
            start: 0,
            held: Vec::new(),
            bytes_read: 0,
        };
        let mut nonzero_bad_head = false;
        let mut head_crc = 0u32;
        if len >= unit_u64 {
            window.read(0, &mut head)?;
            head_crc = crc32c(&head);
            if ReplicaSegment::foreign(&head, layout) {
                counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                return Err(JournalCheckError::Damage(
                    damage_at(seq, 0, 0, 0),
                    "journal segment header does not match manifest secret or unit size",
                ));
            }
            if let Some(hdr) = ReplicaSegment::decode(&head, layout) {
                if hdr.seq != seq {
                    counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                    return Err(JournalCheckError::Damage(
                        damage_at(seq, 0, 0, 0),
                        "journal segment header sequence does not match file name",
                    ));
                }
                let valid_size = hdr.size.is_multiple_of(unit_u64)
                    && hdr.size >= u64::from(MIN_SEGMENT_UNITS).saturating_mul(unit_u64)
                    && hdr.size <= MAX_SEGMENT_BYTES
                    && u32::try_from(hdr.size / unit_u64).is_ok();
                if !valid_size {
                    counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                    return Err(JournalCheckError::Damage(
                        damage_at(seq, 0, 0, 0),
                        "journal segment header declares an invalid segment size",
                    ));
                }
                if let Some(expected) = inferred_seg_bytes {
                    if hdr.size != expected {
                        counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                        return Err(JournalCheckError::Damage(
                            damage_at(seq, 0, 0, 0),
                            "journal segment size disagrees with other segments",
                        ));
                    }
                } else {
                    inferred_seg_bytes = Some(hdr.size);
                }
                if hdr.cluster_id != params.epoch {
                    counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                    return Err(JournalCheckError::Damage(
                        damage_at(seq, 0, 0, 0),
                        "journal segment epoch does not match manifest epoch",
                    ));
                }
                if len != hdr.size {
                    counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                    return Err(JournalCheckError::Damage(
                        damage_at(seq, 0, 0, 0),
                        "journal segment file length does not match its header",
                    ));
                }
            } else if head.iter().any(|&b| b != 0) {
                nonzero_bad_head = true;
            }
        } else if len > 0 {
            let short = len as usize;
            window.read(0, &mut head[..short])?;
            head_crc = crc32c(&head[..short]);
            if head[..short].iter().any(|&b| b != 0) {
                if matches!(
                    params.mode,
                    JournalCheckMode::Online { durable_seq } if walk.top() >= durable_seq
                ) {
                    counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                    stopped_at_durable = true;
                    break;
                }
                counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                return Err(JournalCheckError::Damage(
                    damage_at(seq, 0, 0, 0),
                    "truncated journal segment header contains nonzero bytes",
                ));
            }
        }

        let scan_units = inferred_seg_bytes
            .and_then(|b| u32::try_from(b / unit_u64).ok())
            .unwrap_or_else(|| len.div_ceil(unit_u64).min(u64::from(u32::MAX)) as u32);
        let scanned = scan_segment(layout, scan_units, seq, len, u64::MAX, |offset, out| {
            window.read(offset, out)
        })?;
        if scanned.header.is_none() {
            if matches!(
                params.mode,
                JournalCheckMode::Online { durable_seq } if walk.top() >= durable_seq
            ) {
                counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                counts.segments_read = counts.segments_read.saturating_add(1);
                if holding > 0 || params.after == 0 {
                    stopped_at_durable = true;
                    break;
                }
                continue;
            }
            let mut has_other = false;
            let mut top: Option<u64> = None;
            for item in &scanned.items {
                match &item.kind {
                    ItemKind::Zero => {}
                    ItemKind::Other => has_other = true,
                    ItemKind::Mark(mark) => top = top.max(Some(mark.through)),
                    ItemKind::Frame { header, .. } => top = top.max(Some(header.first.0)),
                }
            }
            let bad = nonzero_bad_head
                || match top {
                    None => has_other,
                    Some(t) => t > params.after,
                };
            counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
            if bad {
                return Err(JournalCheckError::Damage(
                    damage_at(seq, 0, 0, 0),
                    "journal segment header is missing or corrupt",
                ));
            }
            if matches!(params.mode, JournalCheckMode::Strict) && len > 0 {
                fp.trailing_crc = fold_u32(fp.trailing_crc, seq, 0, head_crc);
                if len >= unit_u64.saturating_mul(2) {
                    if tail_unit_buf.len() != unit {
                        tail_unit_buf = zeroed(unit)?;
                    }
                    window.read(unit_u64, &mut tail_unit_buf)?;
                    fp.trailing_crc = fold_u32(fp.trailing_crc, seq, 1, crc32c(&tail_unit_buf));
                }
            }
            counts.segments_read = counts.segments_read.saturating_add(1);
            continue;
        }

        let mut seg_holds = false;
        let mut seg_last_nonzero: u32 = 0;
        for item in &scanned.items {
            if let JournalCheckMode::Online { durable_seq } = params.mode {
                let past_durable = match &item.kind {
                    ItemKind::Zero => false,
                    ItemKind::Other => walk.top() >= durable_seq,
                    ItemKind::Mark(mark) => mark.through > durable_seq,
                    ItemKind::Frame { header, .. } => header.first.0 > durable_seq,
                };
                if past_durable {
                    stopped_at_durable = true;
                    break;
                }
            }
            let (mut whole, mut found) = (true, 0);
            if let ItemKind::Frame { header, .. } = &item.kind {
                let frame_len = (item.units as usize).checked_mul(unit).ok_or_else(|| {
                    JournalCheckError::Damage(
                        damage_at(seq, item.at, 0, 0),
                        "journal frame length overflows memory",
                    )
                })?;
                if frame.capacity() < frame_len {
                    frame = zeroed(frame_len)?;
                } else {
                    frame.resize(frame_len, 0);
                }
                window.read(u64::from(item.at) * unit_u64, &mut frame)?;
                whole = check_replica_frame(&frame, layout).as_ref() == Some(header);
                if !whole {
                    found = usize::try_from(header.body_len)
                        .ok()
                        .and_then(|n| BATCH_HEADER.checked_add(n))
                        .and_then(|end| frame.get(BATCH_HEADER..end))
                        .map_or(0, crc32c);
                }
            }
            let kept = match walk.item(seq, item, whole, found) {
                Ok(k) => k,
                Err(BackError::Damage(d)) => {
                    counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                    return Err(JournalCheckError::Damage(
                        d,
                        "journal record or mark failed verification",
                    ));
                }
                Err(BackError::Store(e)) => return Err(JournalCheckError::Store(e)),
            };
            if let ItemKind::Frame { header, .. } = &item.kind
                && kept
                && header.first.0 > params.after
            {
                let parsed = usize::try_from(header.body_len)
                    .ok()
                    .and_then(|n| BATCH_HEADER.checked_add(n))
                    .and_then(|end| frame.get(BATCH_HEADER + 4..end))
                    .and_then(|record| validate(header.first.0, record));
                match parsed {
                    Some(at) if at >= counts.last_checkpoint => {
                        counts.last_checkpoint = at;
                        counts.records_read = counts.records_read.saturating_add(1);
                    }
                    _ => {
                        counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
                        return Err(JournalCheckError::Damage(
                            damage_at(seq, item.at, 0, 0),
                            "journal record payload is corrupt or checkpoint regressed",
                        ));
                    }
                }
            }
            if !matches!(item.kind, ItemKind::Zero) {
                seg_holds = true;
                let end_unit = item.at.saturating_add(item.units.saturating_sub(1));
                seg_last_nonzero = seg_last_nonzero.max(end_unit);
            }
            if let JournalCheckMode::Online { durable_seq } = params.mode
                && walk.top() >= durable_seq
                && (seg_holds || holding > 0 || params.after == 0)
            {
                stopped_at_durable = true;
                break;
            }
        }
        if frame.capacity() > KEEP_BUFFER {
            frame = Vec::new();
        }
        if matches!(params.mode, JournalCheckMode::Strict) {
            if seg_holds || fp.tail_segment == 0 {
                fp.tail_segment = seq;
                fp.tail_unit = seg_last_nonzero;
                fp.trailing_crc = 0;
                if seg_last_nonzero == 0 {
                    fp.tail_crc = head_crc;
                } else {
                    if tail_unit_buf.len() != unit {
                        tail_unit_buf = zeroed(unit)?;
                    }
                    window.read(u64::from(seg_last_nonzero) * unit_u64, &mut tail_unit_buf)?;
                    fp.tail_crc = crc32c(&tail_unit_buf);
                }
            } else {
                fp.trailing_crc = fold_u32(fp.trailing_crc, seq, 0, head_crc);
                if len >= unit_u64.saturating_mul(2) {
                    if tail_unit_buf.len() != unit {
                        tail_unit_buf = zeroed(unit)?;
                    }
                    window.read(unit_u64, &mut tail_unit_buf)?;
                    fp.trailing_crc = fold_u32(fp.trailing_crc, seq, 1, crc32c(&tail_unit_buf));
                }
            }
        }
        if seg_holds {
            holding = holding.saturating_add(1);
        }
        counts.bytes_read = counts.bytes_read.saturating_add(window.bytes_read);
        counts.segments_read = counts.segments_read.saturating_add(1);
        counts.last_seq = walk.top();
    }

    if holding == 0 && params.after > 0 && !stopped_at_durable {
        return Err(JournalCheckError::Damage(
            damage_at(0, 0, 0, 0),
            "journal holds no records while manifest covers journal records",
        ));
    }
    match params.mode {
        JournalCheckMode::Strict => {
            if let Some(dmg) = walk.suspect {
                return Err(JournalCheckError::Damage(
                    dmg,
                    "journal tail contains a corrupt or torn record",
                ));
            }
            counts.fingerprint = fp;
        }
        JournalCheckMode::Online { durable_seq } => {
            if walk.top() < durable_seq {
                let dmg = walk.suspect.unwrap_or_else(|| damage_at(last_seg, 0, 0, 0));
                return Err(JournalCheckError::Damage(
                    dmg,
                    "journal is missing or corrupt before committed sequence",
                ));
            }
        }
    }
    Ok(())
}

/// Re-verifies in bounded reads that `view/journal/` still matches `fp`
/// recorded during an offline full check (same segment set and lengths,
/// unchanged last non-zero unit, next unit still all zero, and unchanged
/// leading units of any trailing pre-headed or spare segments).
pub(crate) fn matches_tail_fingerprint(
    view: &dyn Dir,
    fp: &JournalTailFingerprint,
) -> Result<bool, StoreError> {
    let Some(dir) = view.open_subdir(JOURNAL_DIR)? else {
        return Ok(!fp.has_dir);
    };
    if !fp.has_dir {
        return Ok(false);
    }
    let mut numbers: Vec<u64> = dir
        .list()?
        .iter()
        .filter_map(|name| parse_segment_name(name.as_str()))
        .collect();
    numbers.sort_unstable();
    if numbers.len() as u64 != fp.segment_count {
        return Ok(false);
    }
    if numbers.last().copied().unwrap_or(0) != fp.max_segment {
        return Ok(false);
    }
    let unit = fp.unit_bytes as usize;
    let unit_u64 = u64::from(fp.unit_bytes);
    let mut buf = Vec::new();
    let mut acc = 0u32;
    let mut trailing = 0u32;
    for &seq in &numbers {
        let file = match dir.open(&segment_name(seq)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(StoreError::Io(e)),
        };
        let len = file.len()?;
        acc = fold_segment_entry(acc, seq, len);
        if unit > 0 && seq == fp.tail_segment && fp.tail_segment > 0 {
            let off = u64::from(fp.tail_unit).saturating_mul(unit_u64);
            if off.saturating_add(unit_u64) > len {
                return Ok(false);
            }
            if buf.len() != unit {
                buf = zeroed(unit)?;
            }
            if !read_full(&*file, off, &mut buf)? || crc32c(&buf) != fp.tail_crc {
                return Ok(false);
            }
            let next_off = off.saturating_add(unit_u64);
            if next_off.saturating_add(unit_u64) <= len
                && (!read_full(&*file, next_off, &mut buf)? || buf.iter().any(|&b| b != 0))
            {
                return Ok(false);
            }
        } else if unit > 0 && seq > fp.tail_segment && len > 0 {
            let take = len.min(unit_u64) as usize;
            if buf.len() < take {
                buf = zeroed(unit.max(take))?;
            }
            if !read_full(&*file, 0, &mut buf[..take])? {
                return Ok(false);
            }
            trailing = fold_u32(trailing, seq, 0, crc32c(&buf[..take]));
            if len >= unit_u64.saturating_mul(2) {
                if buf.len() != unit {
                    buf = zeroed(unit)?;
                }
                if !read_full(&*file, unit_u64, &mut buf)? {
                    return Ok(false);
                }
                trailing = fold_u32(trailing, seq, 1, crc32c(&buf));
            }
        }
    }
    Ok(acc == fp.segments_crc && trailing == fp.trailing_crc)
}

/// Scans `view/journal/` headers and returns the highest journal epoch recorded
/// in any readable segment header, or `0` if none exist. Propagates real I/O
/// errors (other than `NotFound`).
pub(crate) fn max_epoch_in_journal(view: &dyn Dir) -> Result<u64, StoreError> {
    let Some(dir) = view.open_subdir(JOURNAL_DIR)? else {
        return Ok(0);
    };
    let mut max_epoch = 0u64;
    let mut buf = Vec::new();
    for name in dir.list()? {
        if parse_segment_name(&name).is_none() {
            continue;
        }
        let file = match dir.open(&name) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(StoreError::Io(e)),
        };
        let len = file.len()?;
        if len == 0 {
            continue;
        }
        let take = len.min(MAX_WRITE_UNIT as u64) as usize;
        if buf.len() < take {
            buf = zeroed(take)?;
        }
        if read_full(&*file, 0, &mut buf[..take])?
            && let Some((hdr, named_unit, _)) = ReplicaSegment::inspect(&buf[..take])
            && len >= u64::from(named_unit)
        {
            max_epoch = max_epoch.max(hdr.cluster_id);
        }
    }
    Ok(max_epoch)
}

/// Replaces `view/journal/` with a fresh prepared segment `1` sealed under
/// `settings.epoch` (step 2 of restore).
///
/// Safe to re-run after a crash at any point: removes existing `.jseg` files
/// highest-first, syncs `journal/`, prepares segment `1` filled with durable
/// zeros, writes and syncs its epoch header, and syncs `journal/`.
pub(crate) fn reset_for_restore(
    view: &dyn Dir,
    unit_bytes: usize,
    settings: &JournalSettings,
) -> Result<(), StoreError> {
    if settings.epoch == 0 {
        return Err(StoreError::Invalid(
            "restore journal epoch must be nonzero".into(),
        ));
    }
    let layout = layout_for(unit_bytes, LogSecret::new(settings.secret))?;
    let _ = segment_units(layout, settings.segment_bytes, settings.max_batch_bytes)?;
    let dir = view.subdir(JOURNAL_DIR)?;
    view.sync()?;

    let mut existing: Vec<String> = dir
        .list()?
        .into_iter()
        .filter(|name| name.ends_with(SEGMENT_SUFFIX))
        .collect();
    existing.sort();
    let had_existing = !existing.is_empty();
    for name in existing.into_iter().rev() {
        remove_if_present(&*dir, &name)?;
    }
    if had_existing {
        dir.sync()?;
    }

    let first = segment_name(1);
    let mut making = dir.begin_prepare(&first, settings.segment_bytes);
    let made = loop {
        match making.poll() {
            Some(done) => break done,
            None => making.wait(PREPARE_WAIT),
        }
    };
    made?;
    let mut file = dir.open(&first)?;
    let mut out = Vec::new();
    write_header(
        &mut *file,
        layout,
        1,
        (settings.segment_bytes, settings.epoch),
        &mut out,
    )?;
    drop(file);
    dir.sync()?;
    Ok(())
}

/// The layout of a journal whose segments are files of a directory with
/// the write unit `unit` ([`Dir::write_unit`]): units of that size, and of
/// 4096 bytes at least, so that no write goes into a unit that holds what
/// was acknowledged before it (D501).
fn layout_for(unit: usize, secret: LogSecret) -> Result<Layout, StoreError> {
    Layout::new(Shape::unit_for(unit), secret).ok_or_else(|| {
        StoreError::Invalid(format!(
            "the files of the journal's directory have a write unit of {unit} bytes, which no \
             unit of a journal can be"
        ))
    })
}

/// The units of a segment of `segment_bytes`, or why a journal cannot have
/// such segments.
fn segment_units(
    layout: Layout,
    segment_bytes: u64,
    max_batch_bytes: usize,
) -> Result<u32, StoreError> {
    let unit = layout.unit() as u64;
    let units = segment_bytes / unit;
    if !segment_bytes.is_multiple_of(unit)
        || units < u64::from(MIN_SEGMENT_UNITS)
        || segment_bytes > MAX_SEGMENT_BYTES
    {
        return Err(StoreError::Invalid(format!(
            "journal_segment_bytes of {segment_bytes} is not a whole number of units of {unit} \
             bytes, at least {MIN_SEGMENT_UNITS} of them and at most {MAX_SEGMENT_BYTES} bytes"
        )));
    }
    // The largest record takes a write of its own in a segment of its own:
    // the header, the mark at the head of the write, and the record.
    let needed = (2 + u64::from(layout.frame_units(batch_len(max_batch_bytes)))) * unit;
    if segment_bytes < needed {
        return Err(StoreError::Invalid(format!(
            "journal_segment_bytes of {segment_bytes} cannot hold a batch of max_batch_bytes \
             ({max_batch_bytes}): a segment must be of {needed} bytes or more"
        )));
    }
    Ok(units as u32)
}

/// Damage found in segment `file` at unit `unit`.
fn damage_at(file: u64, unit: u32, expected: u32, found: u32) -> Damage {
    Damage {
        found_by: FoundBy::Journal,
        file,
        unit: u64::from(unit),
        first: Lsn(0),
        last: Lsn(0),
        expected,
        found,
    }
}

/// Writes the header of segment `seq` and syncs it.
fn write_header(
    file: &mut dyn File,
    layout: Layout,
    seq: u64,
    settings: (u64, u64),
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let (segment_bytes, epoch) = settings;
    out.clear();
    // The position and the chain hash a replica keeps here mean nothing in
    // a journal; a header whose position is 0 is not read as one.
    let header = ReplicaSegment {
        seq,
        first: Lsn(1),
        size: segment_bytes,
        cluster_id: epoch,
        prev_chain_hash: 0,
    };
    header.encode(layout, out);
    file.write_at(0, out)?;
    file.sync()
}

/// Fills `out` from `offset` of `file`, or fails.
fn read_exact(file: &dyn File, offset: u64, out: &mut [u8]) -> io::Result<()> {
    if read_full(file, offset, out)? {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "a segment of the journal ended before its length",
    ))
}

/// A file read in order through a buffer, so that a walk over its units
/// does not make a call for each.
struct Window<'a> {
    file: &'a dyn File,
    len: u64,
    /// The offset of the first byte held.
    start: u64,
    held: Vec<u8>,
    /// Cumulative bytes actually read from `file`.
    bytes_read: u64,
}

impl Window<'_> {
    fn read(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let want = out.len() as u64;
        let within = offset >= self.start && offset + want <= self.start + self.held.len() as u64;
        if !within {
            if out.len() >= READ_AHEAD {
                read_exact(self.file, offset, out)?;
                self.bytes_read = self.bytes_read.saturating_add(want);
                return Ok(());
            }
            let ahead = self.len.saturating_sub(offset).min(READ_AHEAD as u64);
            if ahead < want {
                read_exact(self.file, offset, out)?;
                self.bytes_read = self.bytes_read.saturating_add(want);
                return Ok(());
            }
            self.held.clear();
            self.held.resize(ahead as usize, 0);
            self.start = offset;
            if let Err(e) = read_exact(self.file, offset, &mut self.held) {
                self.held.clear();
                return Err(e);
            }
            self.bytes_read = self.bytes_read.saturating_add(ahead);
        }
        let from = (offset - self.start) as usize;
        out.copy_from_slice(&self.held[from..from + out.len()]);
        Ok(())
    }
}

/// What opening has made of the journal so far, as it walks what the
/// segments hold in the order it was written.
struct Walk {
    epoch: u64,
    /// The record the store behind holds everything up to.
    after: u64,
    /// The header of the last record kept.
    kept: Option<BatchHeader>,
    /// The chain hash of the last record kept.
    hash: u64,
    /// The first thing after the last record kept that is not whole. It is
    /// where damage is reported, once something later shows that it was
    /// not a write cut short.
    suspect: Option<Damage>,
    /// Whether a mark after the last record kept vouches for it: the record
    /// had been written and synced when that mark was written.
    vouched: bool,
}

impl Walk {
    /// The number of the last record kept.
    fn pos(&self) -> Option<u64> {
        self.kept.map(|header| header.first.0)
    }

    /// The last record that is known to have been written: the last kept,
    /// or the one the store behind holds.
    fn top(&self) -> u64 {
        self.pos().unwrap_or(0).max(self.after)
    }

    /// Notes something that is not whole.
    fn doubt(&mut self, file: u64, unit: u32, expected: u32, found: u32) {
        if self.suspect.is_none() {
            self.suspect = Some(damage_at(file, unit, expected, found));
        }
    }

    /// What is found at `unit` of segment `file` cannot have been left by
    /// the journal's own writes and a crash.
    fn broken(&mut self, file: u64, unit: u32) -> Result<bool, BackError> {
        let damage = self.suspect.take();
        Err(BackError::Damage(
            damage.unwrap_or_else(|| damage_at(file, unit, 0, 0)),
        ))
    }

    /// Takes the next thing a segment holds. `whole` says, of a frame,
    /// whether it passes its checks, and `found` the checksum of its body
    /// as read. Returns whether it is a record that is kept.
    fn item(&mut self, file: u64, item: &Item, whole: bool, found: u32) -> Result<bool, BackError> {
        match &item.kind {
            ItemKind::Zero => Ok(false),
            ItemKind::Other => {
                self.doubt(file, item.at, 0, 0);
                Ok(false)
            }
            ItemKind::Mark(mark) => {
                // A mark is written only after the sync of what it vouches
                // for has returned, so the record it names was there.
                let past = mark.through > self.top();
                let other = self.kept.is_some_and(|kept| {
                    mark.through == kept.first.0
                        && mark.through > self.after
                        && mark.hash != self.hash
                });
                if past || other {
                    return self.broken(file, item.at);
                }
                if !mark.open && self.pos() == Some(mark.through) && mark.hash == self.hash {
                    self.vouched = true;
                }
                Ok(false)
            }
            ItemKind::Frame { header, .. } => self.frame(file, item.at, header, whole, found),
        }
    }

    fn frame(
        &mut self,
        file: u64,
        unit: u32,
        header: &BatchHeader,
        whole: bool,
        found: u32,
    ) -> Result<bool, BackError> {
        let seq = header.first.0;
        if header.view != self.epoch || header.count != 1 {
            return self.broken(file, unit);
        }
        if !whole {
            // The next record, or the last one written again, cut short by
            // a crash; or a record the store behind holds. A record further
            // on was written after others that are not here.
            if seq > self.top().saturating_add(1) {
                return self.broken(file, unit);
            }
            self.doubt(file, unit, header.body_crc, found);
            return Ok(false);
        }
        let pos = self.pos();
        let next = pos.is_some_and(|pos| pos.checked_add(1) == Some(seq));
        let keep = if next && header.parent == self.hash {
            true
        } else if self.kept.as_ref() == Some(header) {
            // The last record, written again.
            false
        } else if seq <= self.after {
            // A record the store behind holds: the chain up to it is not
            // the journal's to answer for. It is where the chain is taken
            // up, unless a later one already was.
            pos.is_none_or(|pos| seq > pos)
        } else if seq.checked_sub(1) == Some(self.after)
            && ((pos.is_none_or(|pos| pos < self.after) && (self.after > 0 || header.parent == 0))
                || (pos == Some(self.after) && header.parent == 0))
        {
            // The first record the journal answers for, where the one
            // before it is gone from the journal, or was when it was
            // written: an opening that finds that record gone starts the
            // chain again at 0, and a crash can bring back the segment that
            // held it, since its removal is not synced.
            true
        } else {
            return self.broken(file, unit);
        };
        if keep {
            self.kept = Some(*header);
            self.hash = header.hash();
            self.suspect = None;
            self.vouched = false;
        }
        Ok(keep)
    }
}

/// What opening found a file of the journal to be.
enum Found {
    /// A segment with its header that holds something.
    Holds(Segment),
    /// A file with nothing the journal needs: a segment whose making did
    /// not finish, one made ahead and never written, or one without a
    /// header whose every record the store behind holds. A segment with its
    /// header and any record holds something.
    Spare,
}

/// The reading of the journal's files at open.
struct Reading<'a> {
    layout: Layout,
    segment_units: u32,
    settings: &'a JournalSettings,
    walk: Walk,
    /// The frame in hand.
    frame: Vec<u8>,
    /// The frame of the last record kept that the journal answers for.
    last: Vec<u8>,
}

impl Journal {
    /// Opens the journal of the view kept in `view`, making it if the view
    /// has none.
    ///
    /// `after` is the record the store behind the table holds everything
    /// up to. `replay` is given each record after it that is kept, in
    /// order, with its number; it returns false for a record it cannot
    /// read, which is then damage.
    pub(crate) fn open(
        view: &dyn Dir,
        settings: &JournalSettings,
        after: u64,
        unit_bytes: Option<usize>,
        replay: &mut dyn FnMut(u64, &[u8]) -> bool,
    ) -> Result<Journal, BackError> {
        let dir = view.subdir(JOURNAL_DIR)?;
        // Whether the directory was made just now, or by an open that died
        // before this line, cannot be told: its name is made durable every
        // time, before anything in it is relied on.
        view.sync()?;
        let mut numbers: Vec<u64> = dir
            .list()?
            .iter()
            .filter_map(|name| parse_segment_name(name.as_str()))
            .collect();
        numbers.sort_unstable();
        let had_segments = !numbers.is_empty();
        let secret = LogSecret::new(settings.secret);
        if !had_segments {
            return Journal::start(dir, settings, after, unit_bytes, false);
        }
        let unit = unit_bytes.unwrap_or_else(|| dir.write_unit());
        let layout = layout_for(unit, secret)?;
        let units = segment_units(layout, settings.segment_bytes, settings.max_batch_bytes)?;

        let mut reading = Reading {
            layout,
            segment_units: units,
            settings,
            walk: Walk {
                epoch: settings.epoch,
                after,
                kept: None,
                hash: 0,
                suspect: None,
                vouched: false,
            },
            frame: Vec::new(),
            last: Vec::new(),
        };
        let mut holding: Vec<Segment> = Vec::new();
        let mut spare: Vec<u64> = Vec::new();
        let last_seq = numbers.last().copied();
        for seq in numbers {
            let file = dir.open(&segment_name(seq))?;
            let is_last = Some(seq) == last_seq;
            let has_earlier = !holding.is_empty();
            match reading.segment(&*file, seq, is_last, has_earlier, replay)? {
                Found::Holds(segment) => holding.push(segment),
                Found::Spare => spare.push(seq),
            }
        }
        let walk = reading.walk;
        if holding.is_empty() && after > 0 {
            // The store behind holds records of this journal, and no
            // segment that holds anything is left of it.
            return Err(BackError::Damage(damage_at(0, 0, 0, 0)));
        }

        // Nothing is removed before the whole journal has been read and
        // found sound.
        for seq in &spare {
            dir.remove(&segment_name(*seq))?;
        }
        let Some(current) = holding.pop() else {
            if !spare.is_empty() {
                dir.sync()?;
            }
            return Journal::start(dir, settings, after, unit_bytes, had_segments);
        };
        let pos = walk.pos().unwrap_or(0);
        let (last, hash) = if pos >= after {
            (pos, walk.hash)
        } else {
            (after, 0)
        };
        let mut journal = Journal {
            file: dir.open(&segment_name(current.seq))?,
            dir,
            layout,
            epoch: settings.epoch,
            segment_bytes: settings.segment_bytes,
            segment_units: units,
            current,
            behind: holding.into(),
            ahead: Ahead::None,
            last,
            hash,
            written: 0,
            anchored: false,
            had_segments: true,
            records: Records::new(),
            plain: Vec::new(),
            out: Vec::new(),
        };
        // Room is made before more is taken. The segment that stays may
        // hold nothing durable yet, the last record included: the release
        // sees to that itself, before it removes anything.
        let oldest = |journal: &Journal| journal.behind.front().map(|segment| segment.seq);
        let before = oldest(&journal);
        journal.release(after)?;
        if !spare.is_empty() || oldest(&journal) != before {
            journal.dir.sync()?;
        }
        // What the journal holds once it has let go of what the store
        // behind holds is what it counts from: a count that took in the
        // segments let go of would hand on a table of a few commits.
        journal.written = journal.held_units();
        if pos > after && !walk.vouched {
            journal.restate(&reading.last)?;
        }
        journal.tend(true)?;
        Ok(journal)
    }

    /// Starts a journal that holds nothing: makes its first segment.
    fn start(
        dir: Arc<dyn Dir>,
        settings: &JournalSettings,
        after: u64,
        unit_bytes: Option<usize>,
        had_segments: bool,
    ) -> Result<Journal, BackError> {
        if after > 0 {
            // The store behind holds records of a journal, and there is no
            // journal: the records after those are gone with it.
            return Err(BackError::Damage(damage_at(0, 0, 0, 0)));
        }
        let secret = LogSecret::new(settings.secret);
        // Settings the directory's unit does not take are refused before
        // anything is made.
        let unit = unit_bytes.unwrap_or_else(|| dir.write_unit());
        let layout = layout_for(unit, secret)?;
        let units = segment_units(layout, settings.segment_bytes, settings.max_batch_bytes)?;
        let name = segment_name(1);
        remove_if_present(&*dir, &name)?;
        let mut making = dir.begin_prepare(&name, settings.segment_bytes);
        let made = loop {
            match making.poll() {
                Some(made) => break made,
                None => making.wait(PREPARE_WAIT),
            }
        };
        made?;
        let mut file = dir.open(&name)?;
        let mut out = Vec::new();
        write_header(
            &mut *file,
            layout,
            1,
            (settings.segment_bytes, settings.epoch),
            &mut out,
        )?;
        Ok(Journal {
            dir,
            layout,
            epoch: settings.epoch,
            segment_bytes: settings.segment_bytes,
            segment_units: units,
            current: Segment {
                seq: 1,
                last: 0,
                tail: 1,
            },
            file,
            behind: VecDeque::new(),
            ahead: Ahead::None,
            last: 0,
            hash: 0,
            written: 1,
            anchored: false,
            had_segments,
            records: Records::new(),
            plain: Vec::new(),
            out,
        })
    }

    /// The number of the last record: 0 before the first.
    pub(crate) fn last(&self) -> u64 {
        self.last
    }

    /// Whether existing segment files were found in `journal/` when opened.
    pub(crate) fn had_segments(&self) -> bool {
        self.had_segments
    }

    /// The bytes of the segments held, up to the end of what each holds.
    pub(crate) fn bytes(&self) -> u64 {
        self.held_units() * self.layout.unit() as u64
    }

    /// The units of the segments held, up to the end of what each holds.
    fn held_units(&self) -> u64 {
        let behind: u64 = self.behind.iter().map(|s| u64::from(s.tail)).sum();
        behind + u64::from(self.current.tail)
    }

    /// The bytes the journal has taken since it was opened, with those it
    /// still held once the open had let go of what the store behind holds.
    /// It only grows: the difference between two readings is what was
    /// written between them.
    pub(crate) fn written_bytes(&self) -> u64 {
        self.written * self.layout.unit() as u64
    }

    /// The bytes the journal takes for a record of `payload` bytes.
    pub(crate) fn record_bytes(&self, payload: usize) -> u64 {
        let units = 1 + u64::from(self.layout.frame_units(batch_len(payload)));
        units * self.layout.unit() as u64
    }

    /// Writes the next record, whose bytes `fill` appends, and syncs it.
    /// Returns its number.
    pub(crate) fn append(&mut self, fill: impl FnOnce(&mut Vec<u8>)) -> Result<u64, AppendError> {
        let seq = self.last + 1;
        self.records.clear();
        self.records.push_with(fill);
        self.plain.clear();
        let hash = encode_batch(
            &mut self.plain,
            Lsn(seq),
            self.epoch,
            self.hash,
            &self.records,
        );
        let frame_units = self.layout.frame_units(self.plain.len());
        let written = self.write(seq, hash, 1 + frame_units);
        if self.records.byte_len() > KEEP_BUFFER {
            self.records = Records::new();
            self.plain = Vec::new();
            self.out = Vec::new();
        }
        written.map(|()| seq)
    }

    /// Writes the mark and the frame of record `seq`, which is in
    /// `self.plain`, as one write of `units` units, and syncs it.
    fn write(&mut self, seq: u64, hash: u64, units: u32) -> Result<(), AppendError> {
        self.room(units)?;
        let unit = self.layout.unit() as u64;
        let at = u64::from(self.current.tail) * unit;
        self.out.clear();
        let mark = Mark {
            through: self.last,
            hash: self.hash,
            open: false,
            seq: self.current.seq,
            at,
            end: at + u64::from(units) * unit,
            copies: Vec::new(),
        };
        mark.encode(self.layout, &mut self.out);
        if let Err(e) = encode_replica_frame(&mut self.out, self.layout, &self.plain) {
            return Err(AppendError::Refused(StoreError::Invalid(e.0.into())));
        }
        self.file
            .write_at(at, &self.out)
            .and_then(|()| self.file.sync())
            .map_err(|e| AppendError::Failed(e.into()))?;
        self.current.tail += units;
        self.current.last = seq;
        self.written += u64::from(units);
        self.anchored = true;
        self.last = seq;
        self.hash = hash;
        Ok(())
    }

    /// Writes the last record a second time, `frame` being its frame as it
    /// was read, and then a mark that vouches for it; each is synced before
    /// this returns.
    ///
    /// The record was read whole, which does not say that it is durable: a
    /// sync that failed, or a crash of the process before the sync, leaves
    /// a write in the cache that a crash of the machine can still take.
    /// The copy goes after everything the journal holds, so nothing that
    /// was ever acknowledged is written over, and a walk that no longer
    /// finds the record where it was keeps the copy in its place.
    fn restate(&mut self, frame: &[u8]) -> Result<(), BackError> {
        let unit = self.layout.unit();
        let units = (frame.len() / unit) as u32;
        // Room for both before either is written: the mark is not to lie
        // in another segment than the copy it speaks for.
        self.room(units + 1).map_err(|e| match e {
            AppendError::Refused(e) | AppendError::Failed(e) => BackError::Store(e),
        })?;
        let at = u64::from(self.current.tail) * unit as u64;
        self.file.write_at(at, frame)?;
        self.file.sync()?;
        self.current.tail += units;
        self.current.last = self.current.last.max(self.last);
        self.written += u64::from(units);
        self.anchored = true;

        // The mark only now: it says the sync above returned.
        let at = u64::from(self.current.tail) * unit as u64;
        self.out.clear();
        let mark = Mark {
            through: self.last,
            hash: self.hash,
            open: false,
            seq: self.current.seq,
            at,
            end: at + unit as u64,
            copies: Vec::new(),
        };
        mark.encode(self.layout, &mut self.out);
        self.file.write_at(at, &self.out)?;
        self.file.sync()?;
        self.current.tail += 1;
        self.written += 1;
        Ok(())
    }

    /// Makes sure the current segment has `units` free units after what it
    /// holds, going on to the next segment if it has not.
    fn room(&mut self, units: u32) -> Result<(), AppendError> {
        let segment = u64::from(self.segment_units);
        if u64::from(self.current.tail) + u64::from(units) <= segment {
            return Ok(());
        }
        if 1 + u64::from(units) > segment {
            return Err(AppendError::Refused(StoreError::Invalid(format!(
                "a record of {units} units does not fit a segment of the journal, of {segment} units"
            ))));
        }
        let file = loop {
            if let Err(full) = self.advance(true, true).map_err(AppendError::Failed)? {
                // No room on the disk for the segment: nothing was written.
                return Err(AppendError::Refused(StoreError::Io(full)));
            }
            match mem::replace(&mut self.ahead, Ahead::None) {
                Ahead::Ready(file) => break file,
                Ahead::Making(mut making) => {
                    making.wait(PREPARE_WAIT);
                    self.ahead = Ahead::Making(making);
                }
                // Not met after an advance that begins and finishes; kept
                // as it is all the same.
                state @ (Ahead::None | Ahead::Made) => self.ahead = state,
            }
        };
        self.behind.push_back(self.current);
        self.current = Segment {
            seq: self.current.seq + 1,
            last: 0,
            tail: 1,
        };
        self.file = file;
        self.written += 1;
        self.anchored = false;
        Ok(())
    }

    /// Takes the making of the next segment one step on without waiting:
    /// begins it if `begin` says so, and, if `finish` does, writes the
    /// segment's header and syncs it once its file is there. The inner
    /// error is a disk with no room for the segment, after which nothing
    /// of it is left and it may be begun again; any other failure is the
    /// outer one.
    fn advance(&mut self, begin: bool, finish: bool) -> Result<io::Result<()>, StoreError> {
        let seq = self.current.seq + 1;
        match mem::replace(&mut self.ahead, Ahead::None) {
            Ahead::Ready(file) => self.ahead = Ahead::Ready(file),
            Ahead::None => {
                if begin {
                    let name = segment_name(seq);
                    remove_if_present(&*self.dir, &name)?;
                    self.ahead = Ahead::Making(self.dir.begin_prepare(&name, self.segment_bytes));
                }
            }
            Ahead::Making(mut making) => match making.poll() {
                None => self.ahead = Ahead::Making(making),
                Some(Err(e)) if e.kind() == io::ErrorKind::StorageFull => return Ok(Err(e)),
                Some(Err(e)) => return Err(e.into()),
                Some(Ok(())) => {
                    self.ahead = Ahead::Made;
                    return self.advance(begin, finish);
                }
            },
            Ahead::Made => {
                if !finish {
                    self.ahead = Ahead::Made;
                    return Ok(Ok(()));
                }
                let mut file = self.dir.open(&segment_name(seq))?;
                write_header(
                    &mut *file,
                    self.layout,
                    seq,
                    (self.segment_bytes, self.epoch),
                    &mut self.out,
                )?;
                self.ahead = Ahead::Ready(file);
            }
        }
        Ok(Ok(()))
    }

    /// Looks after the segment made ahead: begins it once the current one
    /// is half full, and sees when its file is there. It never waits.
    ///
    /// With `finish` it also writes the header of a segment whose file is
    /// there, and syncs it: a step or an open passes it, so that the commit
    /// that goes on to the segment writes and syncs its own record alone.
    /// After a commit it is not passed, and the commit writes nothing more
    /// than its record. Only where no step came between the making of the
    /// file and the commit that needs it does that commit write the header.
    pub(crate) fn tend(&mut self, finish: bool) -> Result<(), StoreError> {
        let due = u64::from(self.current.tail) * 2 >= u64::from(self.segment_units);
        // A disk with no room is met again by the commit that needs the
        // segment, which is refused.
        let _no_room = self.advance(due, finish)?;
        Ok(())
    }

    /// Lets go of the segments whose every record is numbered `through` or
    /// lower, oldest first. `through` is a record the store behind the
    /// table holds everything up to, durably. The current segment is never
    /// let go of.
    ///
    /// Before the first is removed, the current segment holds something
    /// that was written and synced since the journal was opened: where no
    /// record was, a mark is written for it here. If that mark needs a new
    /// segment and the disk has no room for one, nothing is let go of and
    /// nothing is written: a later call does it.
    ///
    /// A failed write or sync leaves what the journal holds in doubt, as
    /// one of [`Journal::append`] does: the journal must not be written
    /// before it is opened again.
    pub(crate) fn release(&mut self, through: u64) -> Result<(), StoreError> {
        if self
            .behind
            .front()
            .is_none_or(|oldest| oldest.last > through)
        {
            return Ok(());
        }
        if !self.anchored && !self.anchor(through)? {
            return Ok(());
        }
        while let Some(oldest) = self.behind.front() {
            if oldest.last > through {
                break;
            }
            self.dir.remove(&segment_name(oldest.seq))?;
            self.behind.pop_front();
        }
        Ok(())
    }

    /// Writes a mark after everything the current segment holds and syncs
    /// it, so that the segment holds something no crash can take. Returns
    /// false, with nothing written, if the mark needs a new segment and
    /// the disk has no room for one.
    ///
    /// What the segment held when the journal was opened is not known to
    /// be durable, and a sync now would not make it so: a sync says
    /// nothing of a write that an earlier sync failed on.
    ///
    /// The mark names `through`, a record the store behind the table
    /// holds, and not the journal's last record, which may not be durable
    /// yet when an open lets go of segments. A mark for a record the store
    /// behind holds is never read as damage, whatever becomes of the
    /// journal's records around it.
    fn anchor(&mut self, through: u64) -> Result<bool, StoreError> {
        match self.room(1) {
            Ok(()) => {}
            Err(AppendError::Refused(_)) => return Ok(false),
            Err(AppendError::Failed(e)) => return Err(e),
        }
        let unit = self.layout.unit() as u64;
        let at = u64::from(self.current.tail) * unit;
        let through = through.min(self.last);
        self.out.clear();
        let mark = Mark {
            through,
            // The chain hash is kept for the last record alone.
            hash: if through == self.last { self.hash } else { 0 },
            open: false,
            seq: self.current.seq,
            at,
            end: at + unit,
            copies: Vec::new(),
        };
        mark.encode(self.layout, &mut self.out);
        self.file.write_at(at, &self.out)?;
        self.file.sync()?;
        self.current.tail += 1;
        self.written += 1;
        self.anchored = true;
        Ok(true)
    }
}

impl Reading<'_> {
    /// Reads the file of segment `seq` and walks what it holds.
    fn segment(
        &mut self,
        file: &dyn File,
        seq: u64,
        is_last: bool,
        has_earlier: bool,
        replay: &mut dyn FnMut(u64, &[u8]) -> bool,
    ) -> Result<Found, BackError> {
        let layout = self.layout;
        let unit = layout.unit();
        let len = file.len()?;
        let mut window = Window {
            file,
            len,
            start: 0,
            held: Vec::new(),
            bytes_read: 0,
        };
        if len >= unit as u64 {
            let mut head = vec![0u8; unit];
            window.read(0, &mut head)?;
            if ReplicaSegment::foreign(&head, layout) {
                return Err(StoreError::Invalid(format!(
                    "segment {seq} of the journal was written under another secret or with \
                     another size of unit"
                ))
                .into());
            }
        }
        // Bodies are checked below, as each frame is read for its record.
        let scanned = scan_segment(
            layout,
            self.segment_units,
            seq,
            len,
            u64::MAX,
            |offset, out| window.read(offset, out),
        )?;

        let Some(header) = scanned.header else {
            // No header of this journal. A file with nothing in it is a
            // segment whose making did not finish. One that holds something
            // had a header, which was durable before anything else went in.
            let mut holds = false;
            let mut top = None;
            for item in &scanned.items {
                match &item.kind {
                    ItemKind::Zero => {}
                    ItemKind::Other => holds = true,
                    ItemKind::Mark(mark) => top = top.max(Some(mark.through)),
                    ItemKind::Frame { header, .. } => top = top.max(Some(header.first.0)),
                }
            }
            let unfinished_spare = is_last && (has_earlier || self.walk.after == 0);
            return match top {
                None if !holds || unfinished_spare => Ok(Found::Spare),
                // Everything in it is the store's behind by now.
                Some(top) if top <= self.walk.after => Ok(Found::Spare),
                _ => Err(BackError::Damage(damage_at(seq, 0, 0, 0))),
            };
        };
        if header.size != self.settings.segment_bytes {
            return Err(StoreError::Invalid(format!(
                "the journal has segments of {} bytes and journal_segment_bytes is {}",
                header.size, self.settings.segment_bytes
            ))
            .into());
        }
        if header.cluster_id != self.settings.epoch || len != self.settings.segment_bytes {
            return Err(BackError::Damage(damage_at(seq, 0, 0, 0)));
        }

        let mut segment = Segment {
            seq,
            last: 0,
            tail: 1,
        };
        let mut holds = false;
        for item in &scanned.items {
            let (mut whole, mut found) = (true, 0);
            if let ItemKind::Frame { header, .. } = &item.kind {
                self.frame.clear();
                self.frame.resize(item.units as usize * unit, 0);
                window.read(u64::from(item.at) * unit as u64, &mut self.frame)?;
                whole = check_replica_frame(&self.frame, layout).as_ref() == Some(header);
                if !whole {
                    let end = BATCH_HEADER + header.body_len as usize;
                    found = self.frame.get(BATCH_HEADER..end).map_or(0, crc32c);
                }
            }
            let kept = self.walk.item(seq, item, whole, found)?;
            if let ItemKind::Frame { header, .. } = &item.kind {
                segment.last = segment.last.max(header.first.0);
                if kept && header.first.0 > self.walk.after {
                    // A frame that is kept passed its checks: its body is
                    // one record behind its length.
                    let end = BATCH_HEADER + header.body_len as usize;
                    let read = self
                        .frame
                        .get(BATCH_HEADER + 4..end)
                        .is_some_and(|record| replay(header.first.0, record));
                    if !read {
                        return Err(BackError::Damage(damage_at(seq, item.at, 0, 0)));
                    }
                    // The last record so far: its frame stays in hand, in
                    // case opening has to write it again.
                    mem::swap(&mut self.frame, &mut self.last);
                }
            }
            if !matches!(item.kind, ItemKind::Zero) {
                holds = true;
                segment.tail = item.at + item.units;
            }
        }
        if holds {
            Ok(Found::Holds(segment))
        } else {
            // Its header is there and nothing else. Whether that header is
            // durable cannot be told, so nothing is written after it.
            Ok(Found::Spare)
        }
    }
}

#[cfg(test)]
mod tests {
    use zr_io::{Faults, SimClock, SimDisk};
    use zr_testkit::stores::{IoSteps, StepKind};
    use zr_wal::segments::MIN_UNIT;

    use super::*;

    const VIEW: &str = "view";
    const FILES: &str = "view/journal";
    const MAX_BATCH: usize = 64 << 10;
    const UNIT: u64 = MIN_UNIT as u64;

    /// A journal with the smallest segments its largest record allows: the
    /// header, one mark and the record, 19 units.
    fn smallest() -> JournalSettings {
        let units = 2 + batch_len(MAX_BATCH).div_ceil(UNIT as usize) as u64;
        JournalSettings {
            secret: 0x6a6f_7572_6e61_6c21,
            epoch: 1,
            segment_bytes: units * UNIT,
            max_batch_bytes: MAX_BATCH,
        }
    }

    /// The bytes of record `seq` of a run: a few bytes, a unit to the last
    /// byte, several units, and every fifth the largest record there is.
    fn payload(seq: u64) -> Vec<u8> {
        let len = match seq % 5 {
            0 => MAX_BATCH,
            1 => 9,
            2 => 5000,
            3 => UNIT as usize - batch_len(0),
            _ => 12_000,
        };
        (0..len)
            .map(|i| (seq as usize * 31 + i * 7) as u8)
            .collect()
    }

    /// The units the write of a record of `len` bytes takes: its mark and
    /// its frame.
    fn write_units(len: usize) -> u64 {
        1 + batch_len(len).div_ceil(UNIT as usize) as u64
    }

    type Replayed = Vec<(u64, Vec<u8>)>;

    /// Opens the journal under `view` and gathers what it replays.
    fn open_after(
        view: &dyn Dir,
        settings: &JournalSettings,
        after: u64,
    ) -> Result<(Journal, Replayed), BackError> {
        let mut replayed = Replayed::new();
        let journal = Journal::open(view, settings, after, None, &mut |seq, record| {
            replayed.push((seq, record.to_vec()));
            true
        })?;
        Ok((journal, replayed))
    }

    fn append(journal: &mut Journal, bytes: &[u8]) -> Result<u64, AppendError> {
        journal.append(|out| out.extend_from_slice(bytes))
    }

    /// The records numbered `from` to `to` of a run.
    fn records(from: u64, to: u64) -> Replayed {
        (from..=to).map(|seq| (seq, payload(seq))).collect()
    }

    const RECORDS: u64 = 14;

    /// How far a run of commits got.
    #[derive(Debug, Default)]
    struct Ran {
        /// The last record whose append returned.
        acked: u64,
        /// The record whose append was under way when the run ended.
        in_flight: Option<u64>,
        /// The record the store behind held everything up to.
        through: u64,
    }

    /// Opens a journal under `view` and appends [`RECORDS`] records to it,
    /// as a store does: after every fourth the store behind is taken to
    /// hold all but the last two, and the journal lets go of what it can.
    /// Stops at the first call that fails.
    fn run(view: &dyn Dir) -> Ran {
        let mut ran = Ran::default();
        let Ok((mut journal, replayed)) = open_after(view, &smallest(), 0) else {
            return ran;
        };
        assert!(replayed.is_empty());
        for seq in 1..=RECORDS {
            ran.in_flight = Some(seq);
            match append(&mut journal, &payload(seq)) {
                Ok(number) => assert_eq!(number, seq),
                Err(_) => return ran,
            }
            ran.in_flight = None;
            ran.acked = seq;
            if seq % 4 == 0 {
                ran.through = seq - 2;
                if journal.release(ran.through).is_err() {
                    return ran;
                }
            }
            if journal.tend(true).is_err() {
                return ran;
            }
        }
        ran
    }

    /// The ways a crash treats what was not synced.
    fn crashes() -> Vec<(&'static str, Faults)> {
        let lose = Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        };
        let tear = Faults {
            crash_tear: (1, 1),
            ..lose.clone()
        };
        vec![
            ("a mix", Faults::default()),
            (
                "keeping",
                Faults {
                    crash_keep: (1, 1),
                    ..Faults::default()
                },
            ),
            (
                "tearing in blocks",
                Faults {
                    crash_tear_block: (1, 1),
                    crash_scramble: (1, 1),
                    ..tear.clone()
                },
            ),
            (
                "losing names",
                Faults {
                    crash_lose_dir: (1, 2),
                    ..Faults::default()
                },
            ),
            (
                "of the process alone",
                Faults {
                    crash_keep_cache: (1, 1),
                    ..Faults::default()
                },
            ),
            ("tearing", tear),
            ("losing", lose),
        ]
    }

    #[test]
    fn a_journal_gives_back_what_was_appended_and_lets_go_of_what_is_released() {
        let disk = SimDisk::new(1, SimClock::new(0));
        let settings = smallest();
        let (mut journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert!(replayed.is_empty());
        assert_eq!(journal.last(), 0);
        assert_eq!(journal.bytes(), UNIT);
        for seq in 1..=30 {
            let bytes = payload(seq);
            assert_eq!(
                journal.record_bytes(bytes.len()),
                write_units(bytes.len()) * UNIT
            );
            let before = journal.written_bytes();
            assert_eq!(append(&mut journal, &bytes).expect("append"), seq);
            assert!(journal.written_bytes() - before >= write_units(bytes.len()) * UNIT);
            journal.tend(true).expect("tend");
        }
        let held = journal.bytes();
        assert!(
            held > 6 * settings.segment_bytes,
            "the run was meant to fill segments"
        );
        drop(journal);

        let (journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert!(replayed == records(1, 30));
        assert_eq!(journal.last(), 30);
        // Record 30 had no mark after it: the open wrote it a second time
        // and then a mark for it. It is the largest record there is, so
        // the two take a segment of their own.
        assert_eq!(journal.bytes(), held + settings.segment_bytes);
        drop(journal);
        // An open that finds nothing new writes nothing.
        let (mut journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert!(replayed == records(1, 30));
        assert_eq!(journal.last(), 30);
        assert_eq!(journal.bytes(), held + settings.segment_bytes);
        // This journal has written nothing yet, and its segment is full:
        // the release goes on to the next one and puts a mark there before
        // it removes anything.
        journal.release(22).expect("release");
        assert!(
            journal.bytes() < held / 2,
            "segments behind record 22 are let go of"
        );
        assert_eq!(append(&mut journal, &payload(31)).expect("append"), 31);
        drop(journal);

        let (journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 22).expect("open");
        assert!(replayed == records(23, 31));
        assert_eq!(journal.last(), 31);
        drop(journal);
        // The store behind may hold more than the journal was told to let
        // go of: what it holds is not replayed.
        let (journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 31).expect("open");
        assert!(replayed.is_empty());
        assert_eq!(journal.last(), 31);
    }

    /// A disk on which a crash takes everything that was not synced.
    fn losing(seed: u64) -> SimDisk {
        let disk = SimDisk::new(seed, SimClock::new(0));
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        disk
    }

    #[test]
    fn a_release_before_anything_was_written_writes_and_syncs_a_mark_before_it_removes() {
        let disk = losing(3);
        let settings = smallest();
        let (mut journal, _) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        // Records 1 to 4 fill 12 units of segment 1, record 5 all of
        // segment 2, and records 6 to 9 12 units of segment 3.
        for seq in 1..=9 {
            assert_eq!(append(&mut journal, &payload(seq)).expect("append"), seq);
            journal.tend(true).expect("tend");
        }
        assert_eq!(journal.bytes(), (12 + 19 + 12) * UNIT);
        drop(journal);
        // This open writes record 9 again, in 3 units, and a mark for it.
        let (journal, _) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert_eq!(journal.bytes(), (12 + 19 + 16) * UNIT);
        drop(journal);

        // This one finds nothing to write. What its segment holds it read
        // from the cache, which says nothing of the disk.
        let steps = IoSteps::new();
        let view = steps.wrap(disk.dir(VIEW));
        let (mut journal, replayed) = open_after(&*view, &settings, 0).expect("open");
        assert!(replayed == records(1, 9));
        assert!(!steps.trace().contains(&StepKind::Write));
        let opened = steps.count() as usize;
        // Nothing to let go of: nothing is written.
        journal.release(3).expect("release");
        assert_eq!(steps.count() as usize, opened);
        // Segments 1 and 2 go, after a mark in segment 3 that is synced.
        journal.release(5).expect("release");
        assert_eq!(
            steps.trace()[opened..],
            [
                StepKind::Write,
                StepKind::FileSync,
                StepKind::Remove,
                StepKind::Remove
            ]
        );
        assert_eq!(journal.bytes(), 17 * UNIT);
        // A record that was appended and synced does as well as a mark:
        // segment 3 goes with no write before it.
        assert_eq!(append(&mut journal, &payload(10)).expect("append"), 10);
        let appended = steps.count() as usize;
        journal.release(9).expect("release");
        assert_eq!(steps.trace()[appended..], [StepKind::Remove]);
        drop(journal);

        disk.crash();
        let (journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 9).expect("open");
        assert!(replayed == records(10, 10));
        assert_eq!(journal.last(), 10);
    }

    #[test]
    fn a_write_that_failed_in_a_new_segment_never_leaves_that_segment_the_only_one() {
        let settings = smallest();
        let mut left_a_part = 0;
        for seed in 0..16 {
            let what = format!("seed {seed}");
            let disk = losing(seed);
            let (mut journal, _) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
            for seq in 1..=4 {
                assert_eq!(append(&mut journal, &payload(seq)).expect("append"), seq);
                journal.tend(true).expect("tend");
            }
            // Segment 2 is there, with its header, before the fault.
            journal.tend(true).expect("tend");
            let second = disk.read_file(FILES, &segment_name(2)).expect("segment 2");
            assert!(second[..UNIT as usize].iter().any(|byte| *byte != 0));
            // Record 5 goes to segment 2, and its write fails part of the
            // way through.
            disk.fail_next_writes(1);
            match append(&mut journal, &payload(5)) {
                Err(AppendError::Failed(_)) => {}
                other => panic!("{what}: {other:?}"),
            }
            drop(journal);
            let second = disk.read_file(FILES, &segment_name(2)).expect("segment 2");
            let part = second[UNIT as usize..].iter().any(|byte| *byte != 0);
            left_a_part += u32::from(part);

            // The store behind holds the four records before. The machine
            // stayed up: the open reads what the write left, from the
            // cache, and lets go of segment 1. A write that left all of
            // the record but zeros left the record: it is shown.
            let (journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 4)
                .unwrap_or_else(|e| panic!("{what}: the open after the failed write: {e:?}"));
            let shown = journal.last();
            assert!(shown == 4 || shown == 5, "{what}: {shown}");
            assert!(replayed == records(5, shown), "{what}");
            let files = disk.dir(FILES).list().expect("list");
            assert_eq!(
                files.contains(&segment_name(1)),
                !part,
                "{what}: a part of the write was left: {part}, and the journal holds {files:?}"
            );
            drop(journal);

            // Now the machine goes down. What stays is a journal, not the
            // header of one, and it holds what the open showed.
            disk.crash();
            let (mut journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 4)
                .unwrap_or_else(|e| panic!("{what}: the open after the crash: {e:?}"));
            assert!(replayed == records(5, shown), "{what}");
            assert_eq!(journal.last(), shown, "{what}");
            let next = shown + 1;
            assert_eq!(append(&mut journal, &payload(next)).expect("append"), next);
            drop(journal);
            disk.crash();
            let (journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 4)
                .unwrap_or_else(|e| panic!("{what}: the open after the second crash: {e:?}"));
            assert!(replayed == records(5, next), "{what}");
            assert_eq!(journal.last(), next, "{what}");
        }
        assert!(left_a_part > 0, "no failed write left a part of itself");
    }

    #[test]
    fn a_release_whose_mark_finds_no_room_on_the_disk_lets_go_of_nothing_until_there_is_room() {
        let disk = losing(5);
        let settings = smallest();
        let (mut journal, _) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        for seq in 1..=5 {
            assert_eq!(append(&mut journal, &payload(seq)).expect("append"), seq);
        }
        drop(journal);
        // This open writes record 5 again: the copy and its mark fill
        // segment 3. It also makes the file of segment 4, which the next
        // open would remove, making room: it is removed here instead.
        let (journal, _) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert_eq!(journal.bytes(), (12 + 19 + 19) * UNIT);
        drop(journal);
        disk.dir(FILES).remove(&segment_name(4)).expect("remove");
        disk.set_room(Some(0));

        // This open writes nothing, and its segment is full: the mark a
        // release needs has to go to the next segment, for which the disk
        // has no room.
        let (mut journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert!(replayed == records(1, 5));
        let held = journal.bytes();
        journal
            .release(5)
            .expect("a release with no room for its mark");
        assert_eq!(journal.bytes(), held);
        let files = disk.dir(FILES).list().expect("list");
        for seq in 1..=3 {
            assert!(files.contains(&segment_name(seq)), "{files:?}");
        }

        // With room, the mark goes into segment 4, and the three segments
        // before it, whose every record the store behind holds, go.
        disk.set_room(None);
        journal.release(5).expect("release");
        assert_eq!(journal.bytes(), 2 * UNIT);
        drop(journal);
        disk.crash();
        let (mut journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 5).expect("open");
        assert!(replayed.is_empty());
        assert_eq!(journal.last(), 5);
        assert_eq!(append(&mut journal, &payload(6)).expect("append"), 6);
    }

    #[test]
    fn a_crash_at_any_step_of_a_run_of_commits_keeps_every_acknowledged_record() {
        let settings = smallest();
        let total = {
            let disk = SimDisk::new(0, SimClock::new(0));
            let steps = IoSteps::new();
            let ran = run(&*steps.wrap(disk.dir(VIEW)));
            assert_eq!(ran.acked, RECORDS, "the run with no crash");
            steps.count()
        };
        assert!(total > 3 * RECORDS, "{total} steps");
        let mut in_doubt_kept = 0;
        let mut in_doubt_gone = 0;
        for (kind, (name, faults)) in crashes().into_iter().enumerate() {
            for step in 1..=total {
                let what = format!("a crash {name} at step {step} of {total}");
                let disk = SimDisk::new(step * 16 + kind as u64, SimClock::new(0));
                disk.set_faults(faults.clone());
                disk.record_rewrites();
                let crash = disk.clone();
                let steps = IoSteps::crash_at(step, move || crash.crash());
                let ran = run(&*steps.wrap(disk.dir(VIEW)));
                assert!(steps.crashed(), "{what}");

                let (mut journal, replayed) =
                    match open_after(&*disk.dir(VIEW), &settings, ran.through) {
                        Ok(opened) => opened,
                        Err(e) => panic!("{what}: the journal did not open after {ran:?}: {e:?}"),
                    };
                let mut expected = records(ran.through + 1, ran.acked);
                if replayed.len() > expected.len()
                    && let Some(seq) = ran.in_flight
                {
                    // The record under way was whole on the disk: it may
                    // be kept, and then it is the next one.
                    expected.push((seq, payload(seq)));
                    in_doubt_kept += 1;
                } else if ran.in_flight.is_some() {
                    in_doubt_gone += 1;
                }
                assert!(
                    replayed == expected,
                    "{what}: after {ran:?} the journal gave back records {:?}",
                    replayed.iter().map(|(seq, _)| *seq).collect::<Vec<_>>()
                );
                let last = expected.last().map_or(ran.through, |(seq, _)| *seq);
                assert_eq!(journal.last(), last, "{what}");

                // What a crash left after the last record does not keep
                // the journal from going on.
                let next = payload(last + 1);
                assert_eq!(
                    append(&mut journal, &next).expect("append"),
                    last + 1,
                    "{what}"
                );
                drop(journal);
                expected.push((last + 1, next));
                let (_, replayed) = open_after(&*disk.dir(VIEW), &settings, ran.through)
                    .unwrap_or_else(|e| panic!("{what}: the second open after {ran:?}: {e:?}"));
                assert!(replayed == expected, "{what}: after the second open");
                // No unit that held anything was written a second time.
                assert_eq!(disk.take_rewrites(), [], "{what}");
            }
        }
        assert!(
            in_doubt_kept > 0,
            "no crash left the record under way whole"
        );
        assert!(in_doubt_gone > 0, "no crash took the record under way");
    }

    /// A journal of six records of a few bytes each in one segment, closed.
    /// Record `k` is in units `2k` (its frame) after its mark in `2k - 1`.
    fn six_records(disk: &SimDisk) -> JournalSettings {
        let settings = smallest();
        let (mut journal, _) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        for seq in 1..=6 {
            assert_eq!(append(&mut journal, &[seq as u8; 40]).expect("append"), seq);
        }
        settings
    }

    /// Flips a bit in the body of the frame at `unit` of segment 1.
    fn rot(disk: &SimDisk, unit: u64) {
        let offset = unit * UNIT + BATCH_HEADER as u64 + 9;
        assert!(disk.corrupt(FILES, &segment_name(1), offset, 0x10));
    }

    #[test]
    fn a_record_that_fails_under_a_mark_that_vouches_for_it_is_damage_and_nothing_is_cut() {
        for record in 1..=5u64 {
            let disk = SimDisk::new(record, SimClock::new(0));
            let settings = six_records(&disk);
            rot(&disk, 2 * record);
            let before = disk
                .read_file(FILES, &segment_name(1))
                .expect("the segment");
            match open_after(&*disk.dir(VIEW), &settings, 0) {
                Err(BackError::Damage(damage)) => {
                    assert_eq!((damage.file, damage.unit), (1, 2 * record), "{damage:?}");
                    assert_ne!(damage.expected, damage.found, "{damage:?}");
                }
                Err(e) => panic!("record {record}: {e:?}"),
                Ok((journal, replayed)) => panic!(
                    "record {record} of 6 fails its checksum under the mark that vouches for it, \
                     and the journal opened with {} records, the last one {}",
                    replayed.len(),
                    journal.last()
                ),
            }
            let after = disk
                .read_file(FILES, &segment_name(1))
                .expect("the segment");
            assert!(
                before == after,
                "record {record}: the open changed the segment"
            );
            assert_eq!(disk.dir(FILES).list().expect("list"), vec![segment_name(1)]);
        }
    }

    #[test]
    fn a_record_that_fails_before_a_later_record_is_damage_even_with_no_mark_left() {
        let disk = SimDisk::new(7, SimClock::new(0));
        let settings = six_records(&disk);
        // Record 3, and the mark after it, which says that it was written.
        rot(&disk, 6);
        assert!(disk.corrupt(FILES, &segment_name(1), 7 * UNIT + 20, 0x01));
        match open_after(&*disk.dir(VIEW), &settings, 0) {
            Err(BackError::Damage(damage)) => {
                assert_eq!((damage.file, damage.unit), (1, 6), "{damage:?}");
            }
            Err(e) => panic!("{e:?}"),
            Ok((journal, _)) => panic!(
                "record 3 of 6 fails and record 4 follows it, and the journal opened with {} \
                 records",
                journal.last()
            ),
        }
    }

    #[test]
    fn a_record_the_store_behind_holds_may_fail_and_is_not_damage() {
        let disk = SimDisk::new(8, SimClock::new(0));
        let settings = six_records(&disk);
        rot(&disk, 4);
        let (journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 3).expect("open");
        assert_eq!(journal.last(), 6);
        let numbers: Vec<u64> = replayed.iter().map(|(seq, _)| *seq).collect();
        assert_eq!(numbers, [4, 5, 6]);
    }

    #[test]
    fn the_last_record_failing_with_no_mark_after_it_reads_as_a_write_cut_short() {
        let disk = SimDisk::new(9, SimClock::new(0));
        let settings = six_records(&disk);
        rot(&disk, 12);
        let (mut journal, replayed) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert_eq!(replayed.len(), 5);
        assert_eq!(journal.last(), 5);
        // The next record goes after what is left of the one that failed.
        assert_eq!(append(&mut journal, b"again").expect("append"), 6);
        drop(journal);
        let (_, replayed) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert_eq!(replayed.len(), 6);
        assert_eq!(replayed[5], (6, b"again".to_vec()));
    }

    #[test]
    fn a_journal_whose_records_are_gone_while_the_store_behind_names_one_is_damage() {
        let disk = SimDisk::new(10, SimClock::new(0));
        let settings = smallest();
        match open_after(&*disk.dir(VIEW), &settings, 4) {
            Err(BackError::Damage(_)) => {}
            Err(e) => panic!("{e:?}"),
            Ok(_) => panic!("a journal with no record opened after record 4"),
        }
        assert!(disk.dir(FILES).list().expect("list").is_empty());
    }

    #[test]
    fn a_journal_is_not_opened_under_another_secret_or_another_size_of_segment() {
        let disk = SimDisk::new(11, SimClock::new(0));
        let settings = six_records(&disk);
        let other = JournalSettings {
            secret: settings.secret + 1,
            ..smallest()
        };
        let refused = open_after(&*disk.dir(VIEW), &other, 0).err();
        assert!(
            matches!(refused, Some(BackError::Store(StoreError::Invalid(_)))),
            "{refused:?}"
        );
        let larger = JournalSettings {
            segment_bytes: settings.segment_bytes + UNIT,
            ..smallest()
        };
        let refused = open_after(&*disk.dir(VIEW), &larger, 0).err();
        assert!(
            matches!(refused, Some(BackError::Store(StoreError::Invalid(_)))),
            "{refused:?}"
        );
        let (_, replayed) = open_after(&*disk.dir(VIEW), &settings, 0).expect("open");
        assert_eq!(replayed.len(), 6);
    }

    #[test]
    fn spare_only_journal_still_reports_had_segments() {
        let disk = SimDisk::new(12, SimClock::new(0));
        let jdir = disk.dir(VIEW).subdir(JOURNAL_DIR).expect("subdir");
        let mut spare = jdir.create(&segment_name(1)).expect("create");
        spare
            .write_at(0, &vec![0u8; smallest().segment_bytes as usize])
            .expect("write");
        spare.sync().expect("sync");
        drop(spare);
        jdir.sync().expect("jdir sync");
        disk.dir(VIEW).sync().expect("view sync");

        let (journal, replayed) = open_after(&*disk.dir(VIEW), &smallest(), 0).expect("open");
        assert!(replayed.is_empty());
        assert!(journal.had_segments());
    }
}
