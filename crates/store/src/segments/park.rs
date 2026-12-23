//! The park: the batches of a replica's log that the segment store keeps
//! outside its segments, above their end, each in a file of its own in the
//! batch store's layout, in a directory inside the log's.
//!
//! The segments stay one run of positions, written only at their end.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use zr_io::Dir;
use zr_wal::batch::{BatchHeader, BatchMark};

use super::{Io, unsound};
#[cfg(test)]
use crate::batches::files::record_for;
use crate::batches::files::{
    classify_frame, copy_into_part, probe_persist_record, probe_unreadable_frame, sector_of,
};
use crate::batches::mark::{BULK_MARK, DoubtMark, MARK, MARK_CAP, MarkPolicy, MarkRead, read_mark};
use crate::batches::{
    BATCH_AT, ReadFile, SECTOR, SPARE_MARK, batch_file, batch_of, part_file, part_of, read_bounded,
};
use crate::util::{no_room, remove_if_present};

/// The name of the park's directory inside the log's directory.
pub(super) const PARK: &str = "park";

/// The first sector of a parked batch whose header is lost: matches the batch
/// store's unknown-header copy sector.
pub(super) const NO_HEADER: [u8; SECTOR] = SPARE_MARK;

/// The bytes of the file of a parked batch: its header copy, then `frame`; or,
/// for a batch whose header is lost, [`NO_HEADER`] alone. Only tests call this
/// shorthand.
#[cfg(test)]
pub(super) fn entry(frame: Option<&[u8]>) -> Vec<u8> {
    match frame {
        Some(frame) => {
            let mut bytes = record_for(frame).to_vec();
            bytes.extend_from_slice(frame);
            bytes
        }
        None => NO_HEADER.to_vec(),
    }
}

/// The bytes of a parked file for a batch moved from the segments: where its
/// header is known (from the frame or from a mark's copy), its encoded
/// header as the first sector followed by `frame`; otherwise [`NO_HEADER`]
/// alone.
#[cfg(test)]
pub(super) fn entry_for(header: Option<&BatchHeader>, frame: &[u8]) -> Vec<u8> {
    let sector = header.map_or(NO_HEADER, |h| sector_of(h, BatchMark::Plain));
    let mut bytes = Vec::with_capacity(SECTOR + frame.len());
    bytes.extend_from_slice(&sector);
    if header.is_some() {
        bytes.extend_from_slice(frame);
    }
    bytes
}

/// Steps that remove `firsts` from the park: each emptied and synced in the
/// order given, then all unlinked and the park directory synced once.
pub(super) fn remove_ios(firsts: Vec<u64>) -> Vec<Io> {
    if firsts.is_empty() {
        return Vec::new();
    }
    let mut ios = Vec::with_capacity(firsts.len() + 1);
    for &first in &firsts {
        ios.push(Io::ParkEmpty { first });
    }
    ios.push(Io::ParkUnlink { firsts });
    ios
}

/// The frame a file of the park holds, after its header-copy sector.
pub(super) fn frame_of(bytes: &[u8]) -> &[u8] {
    bytes.get(BATCH_AT as usize..).unwrap_or_default()
}

/// A batch the park holds, as the store knows it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct Parked {
    /// Its header, `None` where it is lost.
    pub(super) header: Option<BatchHeader>,
    /// Control mark carried by the frame (`Plain`, `Group`, or `Incarnation`).
    pub(super) mark: BatchMark,
    /// Whether it passed its checks.
    pub(super) intact: bool,
    /// Size of its file in the park, in bytes.
    pub(super) bytes: u64,
    /// Value of `StoreStats::appended` when this entry entered the park.
    pub(super) since: u64,
}

/// One parked batch as a reader sees it: its last position when its header is
/// known, and its file size in bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) struct ViewEntry {
    pub(super) last: Option<u64>,
    pub(super) bytes: u64,
}

/// What a reader is given of the park: the first position of each parked
/// batch, with its last position where its header says it and its file size.
pub(super) type View = BTreeMap<u64, ViewEntry>;

/// The batches the park holds, by their first positions. None overlaps
/// the segments: each lies above the end of what they hold.
#[derive(Debug, Default)]
pub(super) struct Park {
    pub(super) entries: BTreeMap<u64, Parked>,
}

impl Park {
    /// Whether `lsn`, which no parked batch starts at, lies inside one
    /// whose header is lost: a batch may start there, and the store has no
    /// bytes it can vouch for. Such a batch reaches to the next one parked,
    /// and past the last without end.
    pub(super) fn inside_lost(&self, lsn: u64) -> bool {
        let before = self.entries.range(..lsn).next_back();
        before.is_some_and(|(_, parked)| parked.header.is_none())
    }

    /// What a reader is given of it.
    pub(super) fn view(&self) -> View {
        self.entries
            .iter()
            .map(|(first, parked)| {
                (
                    *first,
                    ViewEntry {
                        last: parked.header.map(|h| h.last().0),
                        bytes: parked.bytes,
                    },
                )
            })
            .collect()
    }
}

/// Where the segments stand once a start has done their steps.
pub(super) struct Ends {
    /// The last position released.
    pub(super) base: u64,
    /// The last position the segments hold whole: before their last batch
    /// where nothing says where that one ends, 0 where they hold nothing.
    pub(super) closed: u64,
    /// The first position of the segments' last batch, where nothing says
    /// where it ends.
    pub(super) open_at: Option<u64>,
    /// The first position of the segments' last unreleased batch when that
    /// batch failed its checks (so an intact parked copy at the same position
    /// must stay rather than be removed as a copy).
    pub(super) tail_faulty: Option<u64>,
}

/// Whether `dir` holds any batch file, including empty files left by a crash.
pub(super) fn has_files(dir: &dyn Dir) -> io::Result<bool> {
    Ok(dir.list()?.iter().any(|name| batch_of(name).is_some()))
}

/// If `dir` holds a batch file named `first` with an intact header (from a
/// whole frame or persist record), returns the last position that header names.
pub(super) fn headed_end(
    dir: &dyn Dir,
    first: u64,
    max_file_bytes: u64,
) -> io::Result<Option<u64>> {
    let name = batch_file(first);
    let file = match dir.open(&name) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Ok(None),
    };
    let bytes = match read_bounded(&*file, max_file_bytes) {
        Ok(ReadFile::Bytes(bytes)) => bytes,
        Ok(ReadFile::TooLong(_)) => {
            let (header, _) = probe_persist_record(&*file, first);
            return Ok(header.map(|h| h.last().0));
        }
        Err(_) => {
            drop(file);
            let (header, _) = probe_unreadable_frame(dir, first, &name);
            return Ok(header.map(|h| h.last().0));
        }
    };
    if bytes.is_empty() {
        return Ok(None);
    }
    let (header, _, _) = classify_frame(first, &bytes);
    Ok(header.map(|h| h.last().0))
}

/// What a start does about the park, and what the park holds after.
#[derive(Default)]
pub(super) struct Walked {
    /// The steps, each durable before the next.
    pub(super) ios: Vec<Io>,
    /// What the park holds once they are.
    pub(super) park: Park,
    /// The first position of the segments' last batch, whose end nothing
    /// says, where the park holds a batch with its header: the parked one
    /// is the one reported and read, and nothing is written.
    pub(super) hidden: Option<u64>,
    /// Files named at or below the base, removed.
    pub(super) leftovers: u64,
    /// Files without a byte, removed.
    pub(super) empty: u64,
    /// Temporary `.part` files without a matching `.frame`, removed.
    pub(super) dropped: u64,
    /// Marked entries copied into fresh parts to make their names durable.
    pub(super) in_doubt: u64,
    /// Marked entries whose copy was refused for want of room.
    pub(super) uncopied: u64,
    /// Whether `park/doubt.mark` existed with no whole copy.
    pub(super) marks_unread: u64,
    /// Doubt mark read before scanning `.frame` files.
    pub(super) mark_read: MarkRead,
    /// Entries still remaining in doubt after the start's copies.
    pub(super) remaining: BTreeSet<u64>,
}

/// One file of the park, as a start reads it.
struct Entry {
    first: u64,
    header: Option<BatchHeader>,
    mark: BatchMark,
    intact: bool,
    bytes: u64,
    /// Whether this entry is renamed from an earlier position in `walked.ios`.
    relabelled: bool,
}

/// Reads the park in `dir` as a start does, beside segments that stand at
/// `ends` and hold a batch at each first position `holds` says, and says
/// what to do about it.
///
/// Every `<first>.part` is removed (counted as dropped when no `.frame` of the
/// same first exists), every empty `.frame` is removed before reading, and the
/// park's `doubt.mark` is read once before any `.frame` is read. Every
/// remaining `.frame` is classified without modifying it, and marked entries
/// kept after filtering are copied into fresh parts (including the last when
/// `copy_last` is true).
pub(super) fn walk(
    dir: &dyn Dir,
    ends: &Ends,
    copy_last: bool,
    policy: MarkPolicy,
    max_file_bytes: u64,
    holds: impl Fn(u64) -> bool,
    inside_headerless: impl Fn(u64) -> bool,
) -> io::Result<Walked> {
    let mut walked = Walked::default();
    let listed = dir.list()?;
    let mut parts: Vec<(u64, String)> = Vec::new();
    let mut firsts: Vec<u64> = Vec::new();
    let mut has_mark = false;
    for name in listed {
        if let Some(first) = part_of(&name) {
            parts.push((first, name));
        } else if let Some(first) = batch_of(&name) {
            firsts.push(first);
        } else if name == MARK {
            has_mark = true;
        }
    }
    if parts.is_empty() && firsts.is_empty() && !has_mark {
        return Ok(walked);
    }
    parts.sort_unstable();
    firsts.sort_unstable();
    let frame_firsts: BTreeSet<u64> = firsts.iter().copied().collect();
    for (first, name) in parts {
        dir.remove(&name)?;
        if !frame_firsts.contains(&first) {
            walked.dropped += 1;
        }
    }
    let mut non_empty = Vec::with_capacity(firsts.len());
    for first in firsts {
        let name = batch_file(first);
        match dir.open(&name).and_then(|f| f.len()) {
            Ok(0) => {
                dir.remove(&name)?;
                walked.empty += 1;
            }
            Ok(_) => non_empty.push(first),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => non_empty.push(first),
        }
    }
    let mut mark_read = read_mark(dir)?;
    if mark_read.unread {
        walked.marks_unread += 1;
    }
    let all_in_doubt = mark_read.set.contains(&BULK_MARK);
    let mut entries = Vec::with_capacity(non_empty.len());
    let mut unreadable: BTreeSet<u64> = BTreeSet::new();
    for first in non_empty {
        let name = batch_file(first);
        match dir.open(&name) {
            Ok(file) => match read_bounded(&*file, max_file_bytes) {
                Ok(ReadFile::Bytes(bytes)) if bytes.is_empty() => {
                    drop(file);
                    dir.remove(&name)?;
                    walked.empty += 1;
                }
                Ok(ReadFile::Bytes(bytes)) => {
                    let (header, intact, mark) = classify_frame(first, &bytes);
                    entries.push(Entry {
                        first,
                        header,
                        mark,
                        intact,
                        bytes: bytes.len() as u64,
                        relabelled: false,
                    });
                }
                Ok(ReadFile::TooLong(len)) => {
                    let (header, mark) = probe_persist_record(&*file, first);
                    unreadable.insert(first);
                    entries.push(Entry {
                        first,
                        header,
                        mark,
                        intact: false,
                        bytes: len,
                        relabelled: false,
                    });
                }
                Err(_) => {
                    let bytes = file.len().unwrap_or(0);
                    drop(file);
                    let (header, mark) = probe_unreadable_frame(dir, first, &name);
                    unreadable.insert(first);
                    entries.push(Entry {
                        first,
                        header,
                        mark,
                        intact: false,
                        bytes,
                        relabelled: false,
                    });
                }
            },
            Err(_) => {
                let (header, mark) = probe_unreadable_frame(dir, first, &name);
                let bytes = dir.open(&name).and_then(|f| f.len()).unwrap_or(0);
                unreadable.insert(first);
                entries.push(Entry {
                    first,
                    header,
                    mark,
                    intact: false,
                    bytes,
                    relabelled: false,
                });
            }
        }
    }
    let highest = entries.last().map(|e| e.first);
    // Where each ends: its header says, or else the next file's name, or
    // nothing past the last.
    let ends_of: Vec<Option<u64>> = (0..entries.len())
        .map(|i| match entries[i].header {
            Some(h) => Some(h.last().0),
            None => entries.get(i + 1).map(|next| next.first.saturating_sub(1)),
        })
        .collect();
    let base = ends.base;
    let after = base.saturating_add(1);
    let relabel_idx = (base < u64::MAX)
        .then(|| entries.iter().rposition(|e| e.first <= base))
        .flatten()
        .filter(|&i| entries[i].header.is_none() && ends_of[i].is_none_or(|end| end > base));
    let relabelled_from = relabel_idx.map(|i| entries[i].first);
    if let Some(i) = relabel_idx {
        entries[i].first = after;
        entries[i].relabelled = true;
    }
    let held = base.max(ends.closed);
    let mut gone = Vec::new();
    let mut kept = Vec::with_capacity(entries.len());
    for (entry, end) in entries.into_iter().zip(ends_of) {
        let first = entry.first;
        let copy = if first <= base {
            walked.leftovers += 1;
            true
        } else if ends.open_at == Some(first) {
            if entry.header.is_some() {
                walked.hidden = Some(first);
            }
            entry.header.is_none()
        } else if ends.tail_faulty == Some(first) && entry.intact {
            walked.hidden = Some(first);
            false
        } else if end.is_some_and(|end| end <= held) {
            true
        } else if first <= held {
            let split_remainder =
                !entry.relabelled && entry.header.is_none() && inside_headerless(first);
            if !holds(first) && !split_remainder {
                return Err(unsound(
                    "a parked batch starts inside a batch the segments hold and ends past them",
                ));
            }
            true
        } else {
            false
        };
        if copy {
            let disk_first = if entry.relabelled {
                relabelled_from.unwrap_or(first)
            } else {
                first
            };
            gone.push(disk_first);
        } else {
            kept.push(entry);
        }
    }
    let mut relabelled_copied_from: Option<u64> = None;
    let mut relabelled_uncopied = false;
    let mut relabel_kept = false;
    if let Some(from) = relabelled_from
        && let Some(entry) = kept.iter_mut().find(|e| e.relabelled)
    {
        relabel_kept = true;
        if all_in_doubt || mark_read.set.contains(&from) || mark_read.set.contains(&after) {
            let bytes = if unreadable.contains(&from) {
                Vec::new()
            } else {
                match dir
                    .open(&batch_file(from))
                    .and_then(|f| read_bounded(&*f, max_file_bytes))
                {
                    Ok(ReadFile::Bytes(bytes)) => bytes,
                    Ok(ReadFile::TooLong(_)) | Err(_) => {
                        entry.intact = false;
                        Vec::new()
                    }
                }
            };
            match copy_into_part(dir, after, None, BatchMark::Plain, &bytes) {
                Ok(copied_len) => {
                    let mut dm = DoubtMark::default();
                    dm.seed(&mark_read);
                    let had_from = dm.contains(from);
                    if let Err(e) = dm.add_replacing(dir, from, after) {
                        let _ = remove_if_present(dir, &part_file(after));
                        return Err(e);
                    }
                    if let Err(e) = dir.rename(&part_file(after), &batch_file(after)) {
                        if had_from && !dm.contains(from) {
                            let _ = dm.add_replacing(dir, after, from);
                        }
                        let _ = remove_if_present(dir, &part_file(after));
                        return Err(e);
                    }
                    mark_read.set = dm.set().clone();
                    mark_read.existed = true;
                    mark_read.needs_rewrite = true;
                    walked.ios.push(Io::ParkSync);
                    entry.bytes = copied_len;
                    relabelled_copied_from = Some(from);
                    walked.in_doubt += 1;
                }
                Err(e) if no_room(&e) => {
                    walked.ios.push(Io::ParkRename {
                        from,
                        to: after,
                        mark: true,
                        keep_mark: true,
                    });
                    entry.intact = false;
                    relabelled_uncopied = true;
                    walked.uncopied += 1;
                }
                Err(e) => return Err(e),
            }
        } else {
            let mark = match policy {
                MarkPolicy::Every => true,
                MarkPolicy::BelowHighest => highest.is_some_and(|hi| after <= hi),
                MarkPolicy::None => false,
            };
            walked.ios.push(Io::ParkRename {
                from,
                to: after,
                mark,
                keep_mark: false,
            });
        }
    }
    let kept_firsts: BTreeSet<u64> = kept.iter().map(|e| e.first).collect();
    let relabel_settled = relabel_kept && !relabelled_uncopied;
    let mut remaining: BTreeSet<u64> = if all_in_doubt {
        kept_firsts
            .iter()
            .copied()
            .filter(|f| Some(*f) != relabelled_from && !(relabel_settled && *f == after))
            .collect()
    } else {
        mark_read
            .set
            .iter()
            .copied()
            .filter(|f| {
                *f != BULK_MARK
                    && kept_firsts.contains(f)
                    && Some(*f) != relabelled_from
                    && !(relabel_settled && *f == after)
            })
            .collect()
    };
    if relabelled_uncopied && kept_firsts.contains(&after) {
        remaining.insert(after);
    }
    let last_first = kept.last().map(|e| e.first);
    for entry in &mut kept {
        if entry.relabelled || !remaining.contains(&entry.first) {
            continue;
        }
        if !copy_last && Some(entry.first) == last_first {
            continue;
        }
        let name = batch_file(entry.first);
        let bytes_opt = if unreadable.contains(&entry.first) {
            None
        } else {
            match dir.open(&name) {
                Ok(file) => match read_bounded(&*file, max_file_bytes) {
                    Ok(ReadFile::Bytes(bytes)) => {
                        let (header, intact, mark) = classify_frame(entry.first, &bytes);
                        entry.header = header;
                        entry.mark = mark;
                        entry.intact = intact;
                        Some(bytes)
                    }
                    Ok(ReadFile::TooLong(_)) => {
                        let (header, mark) = probe_persist_record(&*file, entry.first);
                        entry.header = header;
                        entry.mark = mark;
                        entry.intact = false;
                        None
                    }
                    Err(_) => {
                        drop(file);
                        let (header, mark) = probe_unreadable_frame(dir, entry.first, &name);
                        entry.header = header;
                        entry.mark = mark;
                        entry.intact = false;
                        None
                    }
                },
                Err(_) => {
                    let (header, mark) = probe_unreadable_frame(dir, entry.first, &name);
                    entry.header = header;
                    entry.mark = mark;
                    entry.intact = false;
                    None
                }
            }
        };
        let copy_bytes = bytes_opt.as_deref().unwrap_or(&[]);
        match copy_into_part(
            dir,
            entry.first,
            entry.header.as_ref(),
            entry.mark,
            copy_bytes,
        ) {
            Ok(copied_len) => {
                dir.rename(&part_file(entry.first), &name)?;
                entry.bytes = copied_len;
                remaining.remove(&entry.first);
                walked.in_doubt += 1;
            }
            Err(e) if no_room(&e) => {
                entry.intact = false;
                walked.uncopied += 1;
            }
            Err(e) => return Err(e),
        }
    }
    if remaining.len() > MARK_CAP {
        remaining = BTreeSet::from([BULK_MARK]);
    }
    if let Some(from) = relabelled_copied_from
        && from != after
    {
        gone.push(from);
    }
    gone.sort_unstable();
    walked
        .ios
        .extend(gone.iter().map(|&first| Io::ParkEmpty { first }));
    if !gone.is_empty() {
        walked.ios.push(Io::ParkUnlink { firsts: gone });
    }
    if !matches!(
        walked.ios.last(),
        Some(Io::ParkSync | Io::ParkUnlink { .. } | Io::ParkRename { .. })
    ) {
        walked.ios.push(Io::ParkSync);
    }
    for entry in kept {
        let parked = Parked {
            header: entry.header,
            mark: entry.mark,
            intact: entry.intact,
            bytes: entry.bytes,
            since: 0,
        };
        walked.park.entries.insert(entry.first, parked);
    }
    walked.mark_read = mark_read;
    walked.remaining = remaining;
    Ok(walked)
}

/// The first sector of a parked entry with optional known header and mark.
pub(super) fn entry_sector(header: Option<&BatchHeader>, mark: BatchMark) -> [u8; SECTOR] {
    header.map_or(NO_HEADER, |h| sector_of(h, mark))
}
