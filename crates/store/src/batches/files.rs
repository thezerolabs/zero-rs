//! The files of batches in one directory, in the batch store's layout: a
//! file per batch, written to `<first:020>.part`, synced, and renamed to
//! `<first:020>.frame`, with the batch at [`BATCH_AT`] and a copy of its
//! header in the sector before it.
//!
//! [`BatchStore`](super::BatchStore) keeps its log so. The start's walk of
//! the files, and the writes, cuts, releases and reads of batches, are
//! here, over the one directory they are given; the superblock and the
//! snapshots stay the store's.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use zr_cluster::{DiskDone, Found, FoundIncarnation, parse_incarnation_batch_body};
use zr_core::record::IncarnationBody;
use zr_io::{Dir, File};
use zr_wal::batch::{
    BATCH_HEADER, BatchHeader, BatchMark, batch_header_hash_for, check_replica_batch_mark,
    decode_replica_batch_header_mark, encode_batch_header_with_mark,
};

use crate::util::{no_room, remove_if_present};

use super::mark::{DoubtMark, MarkPolicy, read_mark};
use super::{
    BATCH_AT, BootStats, Held, SECTOR, SPARE, SPARE_MARK, StoreStats, batch_file, batch_of,
    part_file, part_of, read_all,
};

/// The bytes of zeros the spare is made with at each write.
const SPARE_CHUNK: usize = 64 * 1024;

/// What the header-copy sector of a file holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Record {
    /// Zeros: no header copy was written or it was lost.
    Zero,
    /// The header of the batch the file is for, and its [`BatchMark`].
    Whole(BatchHeader, BatchMark),
    /// Something else: written and damaged since.
    Damaged,
}

/// What the header-copy sector of the file of the batch at `first` holds,
/// given the file's bytes.
pub(crate) fn record_of(bytes: &[u8], first: u64) -> Record {
    let sector = &bytes[..bytes.len().min(SECTOR)];
    if sector.iter().all(|b| *b == 0) {
        return Record::Zero;
    }
    if sector.len() == SECTOR
        && sector[BATCH_HEADER..].iter().all(|b| *b == 0)
        && let Ok((h, mark)) = decode_replica_batch_header_mark(&sector[..BATCH_HEADER])
        && h.first.0 == first
    {
        return Record::Whole(h, mark);
    }
    Record::Damaged
}

/// The sector that holds a copy of `frame`'s header, followed by zeros.
pub(crate) fn record_for(frame: &[u8]) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    let n = frame.len().min(BATCH_HEADER);
    sector[..n].copy_from_slice(&frame[..n]);
    sector
}

/// The sector that holds the encoded `header` and `mark`, followed by zeros.
pub(crate) fn sector_of(header: &BatchHeader, mark: BatchMark) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    sector[..BATCH_HEADER].copy_from_slice(&encode_batch_header_with_mark(header, mark));
    sector
}

/// Classifies the non-empty bytes of a `.frame` file for `first` into
/// `(header, intact, mark)` under the agreement rule. A first sector equal to
/// [`SPARE_MARK`] always reads as faulty with an unknown header.
pub(crate) fn classify_frame(first: u64, bytes: &[u8]) -> (Option<BatchHeader>, bool, BatchMark) {
    if bytes.get(..SECTOR) == Some(&SPARE_MARK[..]) {
        return (None, false, BatchMark::Plain);
    }
    let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]);
    let record = record_of(bytes, first);
    match check_replica_batch_mark(frame) {
        Ok((h, mark)) if h.first.0 == first => match record {
            Record::Whole(r, rm) if r != h || rm != mark => (Some(r), false, rm),
            _ => (Some(h), true, mark),
        },
        _ => {
            let (header, mark) = match record {
                Record::Whole(h, rm) => (Some(h), rm),
                Record::Zero | Record::Damaged => decode_replica_batch_header_mark(frame)
                    .ok()
                    .filter(|(h, _)| h.first.0 == first)
                    .map_or((None, BatchMark::Plain), |(h, m)| (Some(h), m)),
            };
            (header, false, mark)
        }
    }
}

/// Probes the persist record sector (`0..SECTOR`) and frame header
/// (`BATCH_AT..BATCH_AT + BATCH_HEADER`) of an unreadable `.frame` file to
/// recover its header and control mark whenever either range stays readable.
pub(crate) fn probe_unreadable_frame(
    dir: &dyn Dir,
    first: u64,
    name: &str,
) -> (Option<BatchHeader>, BatchMark) {
    let Ok(file) = dir.open(name) else {
        return (None, BatchMark::Plain);
    };
    let mut sector = [0u8; SECTOR];
    if matches!(crate::util::read_full(&*file, 0, &mut sector), Ok(true)) {
        if sector == SPARE_MARK {
            return (None, BatchMark::Plain);
        }
        if let Record::Whole(h, rm) = record_of(&sector, first) {
            return (Some(h), rm);
        }
    }
    let mut frame_hdr = [0u8; BATCH_HEADER];
    if matches!(
        crate::util::read_full(&*file, BATCH_AT, &mut frame_hdr),
        Ok(true)
    ) && let Ok((h, m)) = decode_replica_batch_header_mark(&frame_hdr)
        && h.first.0 == first
    {
        return (Some(h), m);
    }
    (None, BatchMark::Plain)
}

/// Creates `<first:020>.part`, sets its length to `512 + frame.len()`, and
/// writes `sector` at offset 0 and `frame` at [`BATCH_AT`].
pub(crate) fn write_part(
    dir: &dyn Dir,
    first: u64,
    sector: &[u8; SECTOR],
    frame: &[u8],
) -> io::Result<Box<dyn File>> {
    let mut file = dir.create(&part_file(first))?;
    file.set_len((SECTOR + frame.len()) as u64)?;
    file.write_at(0, sector)?;
    if !frame.is_empty() {
        file.write_at(BATCH_AT, frame)?;
    }
    Ok(file)
}

/// Writes a copy of a batch file's bytes into `file` with the record of
/// `header` (or [`SPARE_MARK`] when no header is known) and the frame at
/// [`BATCH_AT`], returning the written length.
pub(crate) fn copy_frame(
    file: &mut dyn File,
    header: Option<&BatchHeader>,
    mark: BatchMark,
    bytes: &[u8],
) -> io::Result<u64> {
    let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]);
    let len = (SECTOR + frame.len()) as u64;
    let sector0 = header.map_or(SPARE_MARK, |h| sector_of(h, mark));
    file.set_len(len)?;
    file.write_at(0, &sector0)?;
    if !frame.is_empty() {
        file.write_at(BATCH_AT, frame)?;
    }
    file.sync()?;
    file.write_at(0, &sector0)?;
    file.sync()?;
    Ok(len)
}

/// Copies a marked batch file into a fresh `<first:020>.part`, removing the
/// part if any step fails.
pub(crate) fn copy_into_part(
    dir: &dyn Dir,
    first: u64,
    header: Option<&BatchHeader>,
    mark: BatchMark,
    bytes: &[u8],
) -> io::Result<u64> {
    let part_name = part_file(first);
    let mut part = dir.create(&part_name)?;
    match copy_frame(&mut *part, header, mark, bytes) {
        Ok(len) => {
            drop(part);
            Ok(len)
        }
        Err(e) => {
            drop(part);
            let _ = remove_if_present(dir, &part_name);
            Err(e)
        }
    }
}

/// The chain hash of the batch in `frame`, if it has a header.
fn hash_of(frame: &[u8]) -> Option<(u64, u64)> {
    decode_replica_batch_header_mark(frame)
        .ok()
        .map(|(h, mark)| (h.first.0, batch_header_hash_for(&h, mark)))
}

/// Writes a copy of `bytes` into the spare file and returns `(previous_len,
/// written_len)`. Fails with a `no_room` error when the disk has no room.
fn copy_into_spare(
    log: &dyn Dir,
    header: Option<&BatchHeader>,
    mark: BatchMark,
    bytes: &[u8],
) -> io::Result<(u64, u64)> {
    let had = match log.open(SPARE) {
        Ok(f) => f.len().unwrap_or(0),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    remove_if_present(log, SPARE)?;
    let mut spare = log.create(SPARE)?;
    match copy_frame(&mut *spare, header, mark, bytes) {
        Ok(len) => Ok((had, len)),
        Err(e) => {
            drop(spare);
            let _ = remove_if_present(log, SPARE);
            if had > 0 {
                let _ = make_spare(log, had);
            }
            Err(e)
        }
    }
}

/// Makes the spare anew: `len` bytes of zeros, synced, or as many of them
/// as the disk has room for.
fn make_spare(log: &dyn Dir, len: u64) -> io::Result<()> {
    let mut spare = log.create(SPARE)?;
    let zeros = vec![0u8; len.min(SPARE_CHUNK as u64) as usize];
    let mut at = 0;
    while at < len {
        let n = (len - at).min(zeros.len() as u64);
        match spare.write_at(at, &zeros[..n as usize]) {
            Ok(()) => at += n,
            Err(e) if no_room(&e) => break,
            Err(e) => return Err(e),
        }
    }
    match spare.sync() {
        Err(e) if no_room(&e) => Ok(()),
        done => done,
    }
}

/// The error for an operation the store cannot carry out as asked.
fn refuse(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.to_string())
}

/// What a write of a batch is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wrote {
    /// A batch in a new file.
    Appended,
    /// A damaged batch, again.
    Replaced,
    /// Another batch over one that could not be read.
    Overwritten,
}

/// Current phase of a single batch write, including its optional retry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteStage {
    /// Part written in cache; next step syncs part, writes W1 if needed, and
    /// renames to `.frame`.
    SyncAndRename,
    /// Renamed to `.frame`; next step syncs directory and clears mark (or
    /// retries once on failure).
    SyncDir,
}

/// The work on the files of an operation under way.
pub(crate) enum FileJob {
    /// An append, a replace or an overwrite through `<first>.part`.
    Write {
        first: u64,
        frame: Bytes,
        file: Box<dyn File>,
        wrote: Wrote,
        stage: WriteStage,
        retried: bool,
    },
    /// A batch that does not take the place of the one it was to be
    /// written over: nothing is written.
    Unfit,
    /// A cut: the files of the batches after it, highest first, each
    /// emptied and synced in a phase of its own (`emptied` of them so far),
    /// then all removed, and the directory synced once.
    Truncate {
        after: u64,
        names: Vec<String>,
        emptied: usize,
    },
    /// A removal: the files of the batches that start in its range, lowest
    /// first, each emptied and synced in a phase of its own, then all
    /// removed, and the directory synced once.
    Remove { names: Vec<String>, emptied: usize },
    /// A read of the batch whose file is named by `first`.
    Read { first: u64 },
    /// The files of released batches: removed in one phase, and the
    /// directory synced in the next.
    Release { names: Vec<String> },
}

/// The files of batches in one directory.
pub(crate) struct BatchFiles {
    dir: Arc<dyn Dir>,
    policy: MarkPolicy,
    mark: DoubtMark,
    /// Highest batch first seen at boot or renamed since; lowered only by a
    /// completed `Truncate`.
    highest: Option<u64>,
}

impl BatchFiles {
    /// The files of batches in `dir`, marking renames according to `policy`.
    pub(crate) fn new(dir: Arc<dyn Dir>, policy: MarkPolicy) -> BatchFiles {
        BatchFiles {
            dir,
            policy,
            mark: DoubtMark::default(),
            highest: None,
        }
    }

    fn should_mark(&self, wrote: Wrote, first: u64) -> bool {
        match self.policy {
            MarkPolicy::None => false,
            MarkPolicy::Every => true,
            MarkPolicy::BelowHighest => {
                wrote != Wrote::Appended || self.highest.is_some_and(|hi| first <= hi)
            }
        }
    }

    /// The start's walk of the files: removes every `<first>.part` (counting
    /// those without a matching `.frame` as dropped), removes leftovers at or
    /// below `base`, removes empty `.frame` files, reads the doubt mark, reads
    /// and classifies every remaining `.frame` without writing to it, copies
    /// marked batches into fresh parts and the last batch through the spare,
    /// touches and removes the name after it, syncs the directory, and updates
    /// the doubt mark.
    pub(crate) fn boot(
        &mut self,
        listed: Vec<String>,
        base: u64,
        stats: &mut BootStats,
    ) -> io::Result<(Vec<Found>, Vec<Held>, Vec<FoundIncarnation>)> {
        let log = &*self.dir;
        let mut parts: Vec<(u64, String)> = Vec::new();
        let mut names: Vec<(u64, String)> = Vec::new();
        for name in listed {
            if let Some(first) = part_of(&name) {
                parts.push((first, name));
            } else if let Some(first) = batch_of(&name) {
                names.push((first, name));
            }
        }
        parts.sort_unstable();
        names.sort_unstable();
        let frame_firsts: BTreeSet<u64> = names.iter().map(|(first, _)| *first).collect();
        for (first, name) in parts {
            log.remove(&name)?;
            if !frame_firsts.contains(&first) {
                stats.dropped += 1;
            }
        }
        // Batches released before a crash cut the removal of their files
        // short: the superblock that released them is durable.
        let kept = names.partition_point(|(first, _)| *first <= base);
        for (_, name) in names.drain(..kept) {
            log.remove(&name)?;
            stats.leftovers += 1;
        }
        // Remove empty `.frame` files before reading so none is chosen as the
        // last batch.
        let mut non_empty = Vec::with_capacity(names.len());
        for (first, name) in names {
            match log.open(&name).and_then(|file| file.len()) {
                Ok(0) => {
                    log.remove(&name)?;
                    stats.empty += 1;
                }
                Ok(_) => non_empty.push((first, name)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => non_empty.push((first, name)),
            }
        }
        // Read the doubt mark once right after removing empty files and before
        // reading any `.frame`.
        let mark_read = read_mark(log)?;
        if mark_read.unread {
            stats.marks_unread += 1;
        }
        let mut entries = Vec::with_capacity(non_empty.len());
        let mut marks = Vec::with_capacity(non_empty.len());
        let mut inc_bodies: BTreeMap<u64, Option<IncarnationBody>> = BTreeMap::new();
        let mut present = BTreeSet::new();
        let mut longest = 0u64;
        let mut last_bytes: Option<Option<Vec<u8>>> = None;
        let total = non_empty.len();
        for (i, (first, name)) in non_empty.into_iter().enumerate() {
            let read = log.open(&name).and_then(|file| read_all(&*file));
            let (bytes_opt, header, intact, mark) = match read {
                Ok(bytes) if bytes.is_empty() => {
                    log.remove(&name)?;
                    stats.empty += 1;
                    continue;
                }
                Ok(bytes) => {
                    longest = longest.max(bytes.len() as u64);
                    let (header, intact, mark) = classify_frame(first, &bytes);
                    (Some(bytes), header, intact, mark)
                }
                Err(_) => {
                    let (header, mark) = probe_unreadable_frame(log, first, &name);
                    (None, header, false, mark)
                }
            };
            if mark.is_incarnation() {
                let body = intact
                    .then(|| {
                        bytes_opt
                            .as_deref()
                            .and_then(|b| b.get(BATCH_AT as usize..))
                    })
                    .flatten()
                    .and_then(|frame| parse_incarnation_batch_body(frame).ok())
                    .map(|(_, _, body)| body);
                inc_bodies.insert(first, body);
            }
            present.insert(first);
            entries.push(Found {
                first,
                header,
                intact,
                marked: mark.is_group(),
            });
            marks.push(mark);
            if i + 1 == total {
                last_bytes = Some(bytes_opt);
            }
        }
        // Drop entries naming no `.frame` read in this start.
        let mut remaining: BTreeSet<u64> = mark_read
            .set
            .iter()
            .copied()
            .filter(|f| present.contains(f))
            .collect();
        // Copy marked batches other than the last, in ascending order, into
        // fresh parts so a failed directory sync cannot swap another batch
        // into place through the spare.
        let last_first = entries.last().map(|e| e.first);
        for (entry, entry_mark) in entries.iter_mut().zip(marks.iter_mut()) {
            if Some(entry.first) == last_first || !remaining.contains(&entry.first) {
                continue;
            }
            let name = batch_file(entry.first);
            let bytes_opt = match log.open(&name).and_then(|file| read_all(&*file)) {
                Ok(bytes) => {
                    let (header, intact, mark) = classify_frame(entry.first, &bytes);
                    entry.header = header;
                    entry.intact = intact;
                    entry.marked = mark.is_group();
                    *entry_mark = mark;
                    if mark.is_incarnation() {
                        let body = intact
                            .then(|| bytes.get(BATCH_AT as usize..))
                            .flatten()
                            .and_then(|frame| parse_incarnation_batch_body(frame).ok())
                            .map(|(_, _, body)| body);
                        inc_bodies.insert(entry.first, body);
                    } else {
                        inc_bodies.remove(&entry.first);
                    }
                    Some(bytes)
                }
                Err(_) => {
                    let (header, mark) = probe_unreadable_frame(log, entry.first, &name);
                    entry.header = header;
                    entry.intact = false;
                    entry.marked = mark.is_group();
                    *entry_mark = mark;
                    if mark.is_incarnation() {
                        inc_bodies.insert(entry.first, None);
                    } else {
                        inc_bodies.remove(&entry.first);
                    }
                    None
                }
            };
            let copy_bytes = bytes_opt.as_deref().unwrap_or(&[]);
            match copy_into_part(
                log,
                entry.first,
                entry.header.as_ref(),
                *entry_mark,
                copy_bytes,
            ) {
                Ok(copied_len) => {
                    log.rename(&part_file(entry.first), &name)?;
                    longest = longest.max(copied_len);
                    remaining.remove(&entry.first);
                    stats.in_doubt += 1;
                }
                Err(e) if no_room(&e) => {
                    entry.intact = false;
                    stats.uncopied += 1;
                }
                Err(e) => return Err(e),
            }
        }
        let mut copied_unmarked_tail: Option<u64> = None;
        if let (Some(last), Some(last_mark)) = (entries.last_mut(), marks.last_mut()) {
            let name = batch_file(last.first);
            let last_marked = remaining.contains(&last.first);
            let bytes_opt = match last_bytes {
                Some(cached) => cached,
                None => match log.open(&name).and_then(|file| read_all(&*file)) {
                    Ok(bytes) => Some(bytes),
                    Err(_) => {
                        let (header, mark) = probe_unreadable_frame(log, last.first, &name);
                        last.header = header;
                        last.intact = false;
                        last.marked = mark.is_group();
                        *last_mark = mark;
                        None
                    }
                },
            };
            let copy_bytes = bytes_opt.as_deref().unwrap_or(&[]);
            match copy_into_spare(log, last.header.as_ref(), *last_mark, copy_bytes) {
                Ok((had, copied_len)) => {
                    log.rename(SPARE, &name)?;
                    longest = longest.max(copied_len);
                    if last_marked {
                        remaining.remove(&last.first);
                        stats.in_doubt += 1;
                    } else {
                        copied_unmarked_tail = Some(last.first);
                    }
                    make_spare(log, had.max(longest))?;
                }
                Err(e) if no_room(&e) => {
                    stats.uncopied += 1;
                    if last_marked {
                        last.intact = false;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // Where the batch after the last one reported starts, if that is
        // known: after the base, in a log that holds no batch.
        let next = match entries.last() {
            Some(Found {
                header: Some(h), ..
            }) => Some(h.last().0.saturating_add(1)),
            Some(_) => None,
            None => Some(base.saturating_add(1)),
        };
        if let Some(gone) = next.map(batch_file)
            && !log.exists(&gone)?
        {
            drop(log.create(&gone)?);
            log.remove(&gone)?;
        }
        if let Err(e) = log.sync() {
            if let Some(tail_first) = copied_unmarked_tail {
                let mut dm = DoubtMark::default();
                dm.seed(&mark_read);
                let _ = dm.add(log, tail_first);
            }
            return Err(e);
        }
        self.mark = DoubtMark::finish_boot(log, mark_read, remaining)?;
        self.highest = entries.last().map(|e| e.first);
        let mut held = Vec::new();
        let mut incarnations = Vec::new();
        for (found, &mark) in entries.iter().zip(&marks) {
            if found.intact {
                if let Some(h) = found.header {
                    held.push(Held::Durable {
                        first: found.first,
                        hash: batch_header_hash_for(&h, mark),
                    });
                }
            } else {
                stats.faulty += 1;
            }
            if mark.is_incarnation() {
                incarnations.push(FoundIncarnation {
                    first: found.first,
                    body: if found.intact {
                        inc_bodies.get(&found.first).copied().flatten()
                    } else {
                        None
                    },
                });
            }
        }
        Ok((entries, held, incarnations))
    }

    /// Scans the directory read-only for every incarnation-marked `.frame`
    /// starting above `base` and parses each intact incarnation entry body.
    pub(crate) fn scan_incarnations(&self, base: u64) -> io::Result<Vec<FoundIncarnation>> {
        let mut names: Vec<(u64, String)> = self
            .dir
            .list()?
            .into_iter()
            .filter_map(|name| {
                batch_of(&name)
                    .filter(|&first| first > base)
                    .map(|f| (f, name))
            })
            .collect();
        names.sort_unstable();
        let mut out = Vec::new();
        for (first, name) in names {
            let file = match self.dir.open(&name) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    let (_, mark) = probe_unreadable_frame(&*self.dir, first, &name);
                    if mark.is_incarnation() {
                        out.push(FoundIncarnation { first, body: None });
                    }
                    continue;
                }
            };
            let bytes = match read_all(&*file) {
                Ok(bytes) => bytes,
                Err(_) => {
                    drop(file);
                    let (_, mark) = probe_unreadable_frame(&*self.dir, first, &name);
                    if mark.is_incarnation() {
                        out.push(FoundIncarnation { first, body: None });
                    }
                    continue;
                }
            };
            if bytes.is_empty() {
                continue;
            }
            let (_, intact, mark) = classify_frame(first, &bytes);
            if mark.is_incarnation() {
                let body = intact
                    .then(|| bytes.get(BATCH_AT as usize..))
                    .flatten()
                    .and_then(|frame| parse_incarnation_batch_body(frame).ok())
                    .map(|(_, _, body)| body);
                out.push(FoundIncarnation { first, body });
            }
        }
        Ok(out)
    }

    /// Starts an append of `frame` at `first`, in a new `.part` file.
    pub(crate) fn append(&self, first: u64, frame: Bytes) -> io::Result<FileJob> {
        if self.dir.exists(&batch_file(first))? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a batch file already exists at this position",
            ));
        }
        let file = write_part(&*self.dir, first, &record_for(&frame), &frame)?;
        Ok(FileJob::Write {
            first,
            frame,
            file,
            wrote: Wrote::Appended,
            stage: WriteStage::SyncAndRename,
            retried: false,
        })
    }

    /// Starts writing a damaged batch again with `frame`, in a new `.part` file.
    pub(crate) fn replace(
        &self,
        first: u64,
        frame: Bytes,
        held: &mut Vec<Held>,
    ) -> io::Result<FileJob> {
        if !self.dir.exists(&batch_file(first))? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no batch file exists at this position",
            ));
        }
        if let Some((_, hash)) = hash_of(&frame) {
            held.push(Held::Writing { first, hash });
        }
        let file = write_part(&*self.dir, first, &record_for(&frame), &frame)?;
        Ok(FileJob::Write {
            first,
            frame,
            file,
            wrote: Wrote::Replaced,
            stage: WriteStage::SyncAndRename,
            retried: false,
        })
    }

    /// Starts writing `frame` over a batch that cannot be read, where it
    /// takes exactly that batch's place; elsewhere nothing is written.
    pub(crate) fn overwrite(
        &self,
        first: u64,
        frame: Bytes,
        held: &mut Vec<Held>,
        stats: &mut StoreStats,
    ) -> io::Result<FileJob> {
        if !self.takes_the_place(first, &frame)? {
            stats.unfit += 1;
            return Ok(FileJob::Unfit);
        }
        if let Some((_, hash)) = hash_of(&frame) {
            held.push(Held::Writing { first, hash });
        }
        let file = write_part(&*self.dir, first, &record_for(&frame), &frame)?;
        Ok(FileJob::Write {
            first,
            frame,
            file,
            wrote: Wrote::Overwritten,
            stage: WriteStage::SyncAndRename,
            retried: false,
        })
    }

    /// Starts a cut of the batches after `after`.
    pub(crate) fn truncate(&self, after: u64, held: &mut Vec<Held>) -> io::Result<FileJob> {
        held.push(Held::Above { after });
        let mut left: Vec<(u64, String)> = self
            .dir
            .list()?
            .into_iter()
            .filter_map(|name| batch_of(&name).map(|first| (first, name)))
            .filter(|(first, _)| *first > after)
            .collect();
        // Emptied from the highest down, so that whatever a crash
        // keeps, the batches left have no gap; and only then
        // removed, so that a crash or a failed sync of the
        // directory that undoes a removal brings back an empty
        // file, which a start removes.
        left.sort_unstable_by(|a, b| b.cmp(a));
        Ok(FileJob::Truncate {
            after,
            names: left.into_iter().map(|(_, name)| name).collect(),
            emptied: 0,
        })
    }

    /// Starts the removal of the batches that start at a position from
    /// `first` to `last`.
    pub(crate) fn remove(
        &self,
        first: u64,
        last: u64,
        held: &mut Vec<Held>,
    ) -> io::Result<FileJob> {
        held.push(Held::Between { first, last });
        let mut names: Vec<(u64, String)> = self
            .dir
            .list()?
            .into_iter()
            .filter_map(|name| batch_of(&name).map(|at| (at, name)))
            .filter(|(at, _)| (first..=last).contains(at))
            .collect();
        // Emptied from the lowest up, then removed: a file that a crash or
        // a failed sync of the directory leaves is empty, and a start takes
        // out every empty file wherever it lies.
        names.sort_unstable();
        Ok(FileJob::Remove {
            names: names.into_iter().map(|(_, name)| name).collect(),
            emptied: 0,
        })
    }

    /// Starts the removal of the files of the batches that start at or
    /// before `upto`.
    pub(crate) fn release(&self, upto: u64, held: &mut Vec<Held>) -> io::Result<FileJob> {
        held.push(Held::Below { upto });
        let mut names: Vec<(u64, String)> = self
            .dir
            .list()?
            .into_iter()
            .filter_map(|name| batch_of(&name).map(|first| (first, name)))
            .filter(|(first, _)| *first <= upto)
            .collect();
        names.sort_unstable();
        Ok(FileJob::Release {
            names: names.into_iter().map(|(_, name)| name).collect(),
        })
    }

    /// Whether the batch in `frame` takes exactly the place of the batch
    /// whose file is named by `first`: the next file, if there is one, is
    /// named by the position after the batch's last. A file named by a
    /// position inside the batch, or one that leaves positions between,
    /// shows that the batch which was written there held other positions.
    /// It is an error, as for any operation the store cannot carry out, if
    /// no file is named by `first` or the batch does not start there:
    /// nothing then shows what the batch there is.
    fn takes_the_place(&self, first: u64, frame: &[u8]) -> io::Result<bool> {
        let (header, _) = decode_replica_batch_header_mark(frame).map_err(refuse)?;
        if header.first.0 != first {
            return Err(refuse(
                "a batch that does not start where it is to be written",
            ));
        }
        let mut found = false;
        let mut next = None;
        for at in self.dir.list()?.iter().filter_map(|name| batch_of(name)) {
            if at == first {
                found = true;
            } else if at > first && next.is_none_or(|n| at < n) {
                next = Some(at);
            }
        }
        if !found {
            return Err(refuse("a batch to write over one the store does not hold"));
        }
        Ok(next.is_none_or(|n| n == header.last().0 + 1))
    }

    /// One phase of the work under way on the files. Returns the report
    /// once it is done.
    pub(crate) fn phase(
        &mut self,
        job: &mut FileJob,
        phase: u32,
        held: &mut Vec<Held>,
        stats: &mut StoreStats,
    ) -> io::Result<Option<DiskDone>> {
        match job {
            FileJob::Unfit => Ok(Some(DiskDone::Refused)),
            FileJob::Write {
                first,
                frame,
                file,
                wrote,
                stage,
                retried,
            } => match *stage {
                WriteStage::SyncAndRename => {
                    file.sync()?;
                    if !*retried && self.should_mark(*wrote, *first) {
                        // Invariant: W1 completes in the cache before rename is asked for.
                        self.mark.add(&*self.dir, *first)?;
                    }
                    self.dir.rename(&part_file(*first), &batch_file(*first))?;
                    self.highest = Some(self.highest.map_or(*first, |hi| hi.max(*first)));
                    *stage = WriteStage::SyncDir;
                    Ok(None)
                }
                WriteStage::SyncDir => match self.dir.sync() {
                    Ok(()) => {
                        self.mark.remove_best_effort(&*self.dir, *first);
                        match *wrote {
                            Wrote::Appended => stats.appended += 1,
                            Wrote::Replaced => stats.replaced += 1,
                            Wrote::Overwritten => stats.overwritten += 1,
                        }
                        if let Some((at, hash)) = hash_of(frame) {
                            held.push(Held::Durable { first: at, hash });
                        }
                        Ok(Some(DiskDone::Done))
                    }
                    Err(e) => {
                        if *retried {
                            return Err(e);
                        }
                        if !self.mark.contains(*first)
                            && let Err(w2_err) = self.mark.add(&*self.dir, *first)
                        {
                            // A tail append whose mark write fails is emptied
                            // and synced before stopping so every later start
                            // removes it.
                            if file.set_len(0).is_ok() {
                                let _ = file.sync();
                            }
                            return Err(w2_err);
                        }
                        stats.retried += 1;
                        *file = write_part(&*self.dir, *first, &record_for(frame), frame)?;
                        *retried = true;
                        *stage = WriteStage::SyncAndRename;
                        Ok(None)
                    }
                },
            },
            FileJob::Truncate {
                after,
                names,
                emptied,
            } => {
                if let Some(name) = names.get(*emptied) {
                    let mut file = self.dir.open(name)?;
                    file.set_len(0)?;
                    file.sync()?;
                    *emptied += 1;
                    return Ok(None);
                }
                if names.is_empty() {
                    self.highest = self.highest.map(|hi| hi.min(*after)).filter(|&hi| hi > 0);
                    return Ok(Some(DiskDone::Done));
                }
                for name in names.iter() {
                    self.dir.remove(name)?;
                }
                self.dir.sync()?;
                self.highest = self.highest.map(|hi| hi.min(*after)).filter(|&hi| hi > 0);
                stats.removed += names.len() as u64;
                Ok(Some(DiskDone::Done))
            }
            FileJob::Remove { names, emptied } => {
                if let Some(name) = names.get(*emptied) {
                    let mut file = self.dir.open(name)?;
                    file.set_len(0)?;
                    file.sync()?;
                    *emptied += 1;
                    return Ok(None);
                }
                if names.is_empty() {
                    return Ok(Some(DiskDone::Done));
                }
                for name in names.iter() {
                    self.dir.remove(name)?;
                }
                self.dir.sync()?;
                stats.removed += names.len() as u64;
                Ok(Some(DiskDone::Done))
            }
            FileJob::Read { first } => {
                stats.read += 1;
                let bytes = match self.dir.open(&batch_file(*first)) {
                    Ok(file) => match read_all(&*file) {
                        Ok(bytes) => {
                            let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]);
                            Some(Bytes::copy_from_slice(frame))
                        }
                        Err(_) => Some(Bytes::new()),
                    },
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(_) => Some(Bytes::new()),
                };
                Ok(Some(DiskDone::Read(bytes)))
            }
            FileJob::Release { names } => {
                if phase == 1 {
                    // Lowest first. Removals a crash undoes are leftovers
                    // the next start removes: the superblock says where
                    // the log starts.
                    for name in names.iter() {
                        match self.dir.remove(name) {
                            Ok(()) => stats.released += 1,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e),
                        }
                    }
                    return Ok(None);
                }
                self.dir.sync()?;
                Ok(Some(DiskDone::Done))
            }
        }
    }
}
