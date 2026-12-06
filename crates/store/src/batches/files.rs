//! The files of batches in one directory, in the batch store's layout: a
//! file per batch, named by the batch's first position, the batch at
//! [`BATCH_AT`] and its persist record in the sector before it.
//!
//! [`BatchStore`](super::BatchStore) keeps its log so. The start's walk of
//! the files, and the writes, cuts, releases and reads of batches, are
//! here, over the one directory they are given; the superblock and the
//! snapshots stay the store's.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use zr_cluster::{DiskDone, Found};
use zr_io::{Dir, File};
use zr_wal::batch::{BATCH_HEADER, BatchHeader, check_batch, decode_batch_header};

use crate::util::no_room;

use super::{
    BATCH_AT, BootStats, Held, SECTOR, SPARE, SPARE_MARK, StoreStats, batch_file, batch_of,
    read_all,
};

/// The bytes of zeros the spare is made with at each write.
const SPARE_CHUNK: usize = 64 * 1024;

/// What the persist record of a file holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Record {
    /// Zeros: it was never written.
    Zero,
    /// The header of the batch the file is for.
    Whole(BatchHeader),
    /// Something else: written and damaged since.
    Damaged,
}

/// What the persist record of the file of the batch at `first` holds,
/// given the file's bytes.
pub(crate) fn record_of(bytes: &[u8], first: u64) -> Record {
    let sector = &bytes[..bytes.len().min(SECTOR)];
    if sector.iter().all(|b| *b == 0) {
        return Record::Zero;
    }
    if sector.len() == SECTOR
        && sector[BATCH_HEADER..].iter().all(|b| *b == 0)
        && let Ok(h) = decode_batch_header(&sector[..BATCH_HEADER])
        && h.first.0 == first
    {
        return Record::Whole(h);
    }
    Record::Damaged
}

/// The sector that records `frame` as complete: its header, then zeros.
pub(crate) fn record_for(frame: &[u8]) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    let n = frame.len().min(BATCH_HEADER);
    sector[..n].copy_from_slice(&frame[..n]);
    sector
}

/// The chain hash of the batch in `frame`, if it has a header.
fn hash_of(frame: &[u8]) -> Option<(u64, u64)> {
    decode_batch_header(frame)
        .ok()
        .map(|h| (h.first.0, h.hash()))
}

/// Writes `bytes`, all of the file of a batch, into the spare as an append
/// writes a batch, each step synced: the length, with a first sector that
/// is no persist record; then the record; then the batch. Returns the
/// length the spare had, none if there was no spare. Fails with an error
/// that says there is no room (`no_room`) if the disk has none for it.
fn copy_into_spare(log: &dyn Dir, bytes: &[u8]) -> io::Result<u64> {
    let mut spare = if log.exists(SPARE)? {
        log.open(SPARE)?
    } else {
        log.create(SPARE)?
    };
    let had = spare.len()?;
    let head = bytes.len().min(SECTOR);
    spare.set_len(bytes.len() as u64)?;
    spare.write_at(0, &SPARE_MARK[..head])?;
    spare.sync()?;
    spare.write_at(0, &bytes[..head])?;
    spare.sync()?;
    if bytes.len() > head {
        spare.write_at(BATCH_AT, &bytes[head..])?;
        spare.sync()?;
    }
    Ok(had)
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

/// The work on the files of an operation under way.
pub(crate) enum FileJob {
    /// An append, a replace or an overwrite: the batch is in the cache,
    /// and the record follows once it is durable.
    Write {
        frame: Bytes,
        file: Box<dyn File>,
        wrote: Wrote,
    },
    /// A batch that does not take the place of the one it was to be
    /// written over: nothing is written.
    Unfit,
    /// A cut: the files of the batches after it, highest first, each
    /// emptied and synced in a phase of its own (`emptied` of them so far),
    /// then all removed, and the directory synced once.
    Truncate { names: Vec<String>, emptied: usize },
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
}

impl BatchFiles {
    /// The files of batches in `dir`.
    pub(crate) fn new(dir: Arc<dyn Dir>) -> BatchFiles {
        BatchFiles { dir }
    }

    /// The start's walk of the files, as
    /// [`BatchStore::boot`](super::BatchStore::boot) tells it: the files
    /// of batches at or below `base` are removed, and so is every file
    /// found empty and the file of an append that never completed; a whole
    /// batch without a whole persist record has it written; the file of the
    /// last batch is copied over itself through the spare; the name after
    /// the last batch is made and removed; and the directory is synced.
    /// Returns the batches found, in order, and the whole ones as held.
    pub(crate) fn boot(
        &self,
        base: u64,
        stats: &mut BootStats,
    ) -> io::Result<(Vec<Found>, Vec<Held>)> {
        let log = &*self.dir;
        let mut names: Vec<(u64, String)> = log
            .list()?
            .into_iter()
            .filter_map(|name| batch_of(&name).map(|first| (first, name)))
            .collect();
        names.sort_unstable();
        // Batches released before a crash cut the removal of their files
        // short: the superblock that released them is durable.
        let kept = names.partition_point(|(first, _)| *first <= base);
        for (_, name) in names.drain(..kept) {
            log.remove(&name)?;
            stats.leftovers += 1;
        }
        let mut batches = Vec::with_capacity(names.len());
        let mut held = Vec::new();
        // The last file that is not empty: the file of an append that
        // never completed is told from that of a damaged batch only there.
        let mut last = None;
        for (i, (_, name)) in names.iter().enumerate().rev() {
            if log.open(name)?.len()? > 0 {
                last = Some(i);
                break;
            }
        }
        // The name of the file of the last batch reported, and the length
        // of the longest file of a batch found.
        let mut last_name = None;
        let mut longest = 0;
        for (i, (first, name)) in names.iter().enumerate() {
            let mut file = log.open(name)?;
            let bytes = read_all(&*file)?;
            if bytes.is_empty() {
                // Emptied by a cut whose removal of it a crash undid, or
                // made by an append whose first write never reached the
                // disk: it holds no batch.
                drop(file);
                log.remove(name)?;
                stats.empty += 1;
                continue;
            }
            longest = longest.max(bytes.len() as u64);
            let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]);
            let record = record_of(&bytes, *first);
            match check_batch(frame) {
                Ok(h) if h.first.0 == *first => {
                    if record != Record::Whole(h) {
                        file.write_at(0, &record_for(frame))?;
                        stats.recorded += 1;
                    }
                    held.push(Held::Durable {
                        first: *first,
                        hash: h.hash(),
                    });
                    batches.push(Found {
                        first: *first,
                        header: Some(h),
                        intact: true,
                    });
                }
                _ => {
                    let header = match record {
                        Record::Zero if Some(i) == last => {
                            // An append that never completed: never reported,
                            // so never acknowledged.
                            drop(file);
                            log.remove(name)?;
                            stats.dropped += 1;
                            continue;
                        }
                        Record::Whole(h) => Some(h),
                        Record::Zero | Record::Damaged => decode_batch_header(frame)
                            .ok()
                            .filter(|h| h.first.0 == *first),
                    };
                    stats.faulty += 1;
                    batches.push(Found {
                        first: *first,
                        header,
                        intact: false,
                    });
                }
            }
            file.sync()?;
            last_name = Some(name);
        }
        if let Some(name) = last_name {
            let bytes = read_all(&*log.open(name)?)?;
            match copy_into_spare(log, &bytes) {
                Ok(had) => {
                    log.rename(SPARE, name)?;
                    make_spare(log, had.max(longest))?;
                }
                Err(e) if no_room(&e) => stats.uncopied += 1,
                Err(e) => return Err(e),
            }
        }
        // Where the batch after the last one reported starts, if that is
        // known: after the base, in a log that holds no batch.
        let next = match batches.last() {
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
        log.sync()?;
        Ok((batches, held))
    }

    /// Starts an append of `frame` at `first`, in a new file.
    pub(crate) fn append(&self, first: u64, frame: Bytes) -> io::Result<FileJob> {
        let mut file = self.dir.create(&batch_file(first))?;
        file.write_at(BATCH_AT, &frame)?;
        Ok(FileJob::Write {
            frame,
            file,
            wrote: Wrote::Appended,
        })
    }

    /// Starts writing a damaged batch again with `frame`, in its own file.
    pub(crate) fn replace(
        &self,
        first: u64,
        frame: Bytes,
        held: &mut Vec<Held>,
    ) -> io::Result<FileJob> {
        if let Some((_, hash)) = hash_of(&frame) {
            held.push(Held::Writing { first, hash });
        }
        let mut file = self.dir.open(&batch_file(first))?;
        file.write_at(BATCH_AT, &frame)?;
        file.set_len(BATCH_AT + frame.len() as u64)?;
        Ok(FileJob::Write {
            frame,
            file,
            wrote: Wrote::Replaced,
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
        let mut file = self.dir.open(&batch_file(first))?;
        file.write_at(BATCH_AT, &frame)?;
        file.set_len(BATCH_AT + frame.len() as u64)?;
        Ok(FileJob::Write {
            frame,
            file,
            wrote: Wrote::Overwritten,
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
        let header = decode_batch_header(frame).map_err(refuse)?;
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
        &self,
        job: &mut FileJob,
        phase: u32,
        held: &mut Vec<Held>,
        stats: &mut StoreStats,
    ) -> io::Result<Option<DiskDone>> {
        match job {
            FileJob::Unfit => Ok(Some(DiskDone::Refused)),
            FileJob::Write { frame, file, wrote } => {
                if phase == 1 {
                    file.sync()?;
                    file.write_at(0, &record_for(frame))?;
                    return Ok(None);
                }
                file.sync()?;
                match *wrote {
                    Wrote::Appended => {
                        self.dir.sync()?;
                        stats.appended += 1;
                    }
                    Wrote::Replaced => stats.replaced += 1,
                    Wrote::Overwritten => stats.overwritten += 1,
                }
                if let Some((first, hash)) = hash_of(frame) {
                    held.push(Held::Durable { first, hash });
                }
                Ok(Some(DiskDone::Done))
            }
            FileJob::Truncate { names, emptied } | FileJob::Remove { names, emptied } => {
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
                    Ok(file) => {
                        let bytes = read_all(&*file)?;
                        let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]);
                        Some(Bytes::copy_from_slice(frame))
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e),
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
