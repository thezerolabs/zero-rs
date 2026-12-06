//! The park: the batches of a replica's log that the segment store keeps
//! outside its segments, above their end, each in a file of its own in the
//! batch store's layout, in a directory inside the log's.
//!
//! The segments stay one run of positions, written only at their end.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use zr_io::Dir;
use zr_wal::batch::BatchHeader;

use super::{Io, unsound};
#[cfg(test)]
use crate::batches::files::record_for;
use crate::batches::files::{classify_frame, sector_of};
use crate::batches::{BATCH_AT, SECTOR, SPARE_MARK, batch_file, batch_of, part_of, read_all};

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
    let sector = header.map_or(NO_HEADER, sector_of);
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
    /// Whether it passed its checks.
    pub(super) intact: bool,
    /// Size of its file in the park, in bytes.
    pub(super) bytes: u64,
    /// Value of `StoreStats::appended` when this entry entered the park.
    pub(super) since: u64,
}

/// What a reader is given of the park: the first position of each parked
/// batch, with its last where its header says it.
pub(super) type View = BTreeMap<u64, Option<u64>>;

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
        let last = |parked: &Parked| parked.header.map(|h| h.last().0);
        self.entries
            .iter()
            .map(|(first, parked)| (*first, last(parked)))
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
}

/// One file of the park, as a start reads it.
struct Entry {
    first: u64,
    header: Option<BatchHeader>,
    intact: bool,
    bytes: u64,
}

/// Reads the park in `dir` as a start does, beside segments that stand at
/// `ends` and hold a batch at each first position `holds` says, and says
/// what to do about it.
///
/// Every `<first>.part` is removed (counted as dropped when no `.frame` of the
/// same first exists), and every empty `.frame` is removed before reading.
/// Every remaining `.frame` is classified without modifying it. A batch
/// without a header reaches to the next file, and past the last without end.
/// Then:
///
/// - The last file named at or below the base, if it has no header and
///   reaches past the base, is named again after the base: a release whose
///   base fell inside it keeps what follows.
/// - Files named at or below the base are what a release left.
/// - A file whose batch the segments hold is a copy a crash left: one
///   that ends at or below the end of what they hold whole, one that starts
///   where they hold a batch, and one without a header at the first
///   position of their last batch, whose end nothing says. One with a
///   header there is kept, in that batch's place.
/// - A file that starts inside what the segments hold, where they hold no
///   batch, is one no crash leaves: the start is refused.
///
/// What goes is emptied, lowest first, and synced, before the names go:
/// a removal a crash undid leaves files without a byte, and those are
/// removed before any end is judged.
pub(super) fn walk(dir: &dyn Dir, ends: &Ends, holds: impl Fn(u64) -> bool) -> io::Result<Walked> {
    let mut walked = Walked::default();
    let listed = dir.list()?;
    let mut parts: Vec<(u64, String)> = Vec::new();
    let mut firsts: Vec<u64> = Vec::new();
    for name in listed {
        if let Some(first) = part_of(&name) {
            parts.push((first, name));
        } else if let Some(first) = batch_of(&name) {
            firsts.push(first);
        }
    }
    if parts.is_empty() && firsts.is_empty() {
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
    let mut entries = Vec::with_capacity(firsts.len());
    let mut zero = Vec::new();
    for first in firsts {
        let name = batch_file(first);
        let file = dir.open(&name)?;
        let len = file.len()?;
        if len == 0 {
            drop(file);
            zero.push(first);
            continue;
        }
        let bytes = read_all(&*file)?;
        drop(file);
        if bytes.is_empty() {
            zero.push(first);
            continue;
        }
        let (header, intact) = classify_frame(first, &bytes);
        entries.push(Entry {
            first,
            header,
            intact,
            bytes: bytes.len() as u64,
        });
    }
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
    if let Some(i) = entries.iter().rposition(|e| e.first <= base)
        && entries[i].header.is_none()
        && ends_of[i].is_none_or(|end| end > base)
    {
        walked.ios.push(Io::ParkRename {
            from: entries[i].first,
            to: after,
        });
        // The new name takes the place of an empty file there.
        zero.retain(|first| *first != after);
        entries[i].first = after;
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
        } else if end.is_some_and(|end| end <= held) {
            true
        } else if first <= held {
            if !holds(first) {
                return Err(unsound(
                    "a parked batch starts inside a batch the segments hold and ends past them",
                ));
            }
            true
        } else {
            false
        };
        if copy {
            gone.push(first);
        } else {
            kept.push(entry);
        }
    }
    gone.sort_unstable();
    walked
        .ios
        .extend(gone.iter().map(|&first| Io::ParkEmpty { first }));
    walked.empty = zero.len() as u64;
    let mut unlinked = zero;
    unlinked.extend_from_slice(&gone);
    if !unlinked.is_empty() {
        unlinked.sort_unstable();
        walked.ios.push(Io::ParkUnlink { firsts: unlinked });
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
            intact: entry.intact,
            bytes: entry.bytes,
            since: 0,
        };
        walked.park.entries.insert(entry.first, parked);
    }
    Ok(walked)
}

/// The first sector of a parked entry with optional known header.
pub(super) fn entry_sector(header: Option<&BatchHeader>) -> [u8; SECTOR] {
    header.map_or(NO_HEADER, sector_of)
}
