//! Snapshots kept as files, one file per snapshot.
//!
//! # Files
//!
//! A snapshot taken at position `P` is the file `snap-<P>.snap`, where `<P>`
//! is the position as twenty decimal digits, padded with zeros, so that the
//! names sort in the order of the positions. While a snapshot is being
//! written it is called `snap-<P>.tmp`. While its name is in doubt, the
//! empty file `snap-<P>.unsynced` stands beside it as a mark (see "A name
//! in doubt" below). The store touches no other file in its directory.
//!
//! # Format
//!
//! All numbers are little-endian. A snapshot file is a 32-byte header
//! followed by the snapshot's bytes.
//!
//! | Bytes  | Field                                           |
//! |--------|-------------------------------------------------|
//! | 0..4   | magic, the ASCII letters `ZRSS`                 |
//! | 4..8   | format version, `1`                             |
//! | 8..16  | position the snapshot was taken at              |
//! | 16..24 | payload length in bytes                         |
//! | 24..28 | CRC-32C of the payload                          |
//! | 28..32 | CRC-32C of bytes 0..28                          |
//! | 32..   | payload                                         |
//!
//! The file is exactly `32 + payload length` bytes long.
//!
//! # Saving
//!
//! `save` writes the temporary file, syncs it, makes the mark, renames the
//! temporary file to its final name and syncs the directory. Then it
//! removes the mark and syncs the directory once more. Only then does it
//! remove the snapshots beyond the number to keep (see "The number kept"
//! below), oldest first. A crash at
//! any moment therefore leaves the previous newest snapshot or the new one,
//! never neither. Removing old snapshots is best effort: one that could not
//! be removed is tried again after the next save.
//!
//! # The number kept
//!
//! A snapshot counts toward the number kept only when the store has saved
//! it, or read it back whole with `latest` or `check`, since it was opened.
//! So the files listed when the store is opened count only once they are
//! read. When a save has older snapshots to remove, it first reads back,
//! newest first, the newest it holds that it has not read, until as many
//! count as it keeps; one that is damaged is removed and does not count.
//! It then removes the snapshots below the oldest of those, and no others.
//! A file that decayed where it lies while no process had the store open
//! thus never makes room for a new snapshot at the cost of the one below
//! it, which may be the only one left to start from.
//!
//! A file told from its header alone to be one this store cannot read (a
//! format version it does not know, a size over its limit) is left where
//! it is and does not count either. Each save with snapshots to remove
//! reads its header again while fewer snapshots than the store keeps count
//! above it; once as many count above it, it goes with the snapshots below
//! them.
//!
//! When every file reads back whole, the same snapshots go as when each
//! counted unread. What this costs is the reading: after the store is
//! opened, its first save with snapshots to remove reads back, whole, at
//! most `keep - 1` snapshots that are whole and each damaged one it meets
//! on the way, fewer when `latest` or `check` has read them; the saves
//! after it read no snapshot whole, only the header of a file this store
//! cannot read, as above.
//!
//! # A name in doubt
//!
//! A directory sync that fails leaves the changes it covered in doubt: each
//! may have reached the disk or not, and a later sync that succeeds says
//! nothing about them. The store that saw the failure stops. The machine's
//! cache goes on showing the new file all the same, so a process that
//! starts afterwards finds it in the listing whether or not the disk has
//! its name, and a log released behind such a snapshot would be lost with
//! it at the next crash of the machine. A sync of the directory when the
//! store is opened does not settle it (DX11700).
//!
//! So the store does not go by the listing alone. The mark is made before
//! the snapshot gets its name, and it is removed only after a directory
//! sync has succeeded with the name in place. A snapshot listed with its
//! mark is in doubt: it is not held, and it does not count among the
//! snapshots kept. When it is the newest that reads back intact, `latest`
//! writes it again under the same name, syncing the file and the directory
//! as `save` does, before it returns it: a name made anew, which a sync
//! that succeeds does cover. A snapshot listed without a mark has a name
//! that a sync covered, or is listed after a crash of the machine, when
//! only what the disk has is listed.
//!
//! A mark can outlive the doubt, when the machine crashes or the process
//! dies between the two directory syncs of a save. That costs one writing
//! of the snapshot again and no more. A snapshot in doubt that is not the
//! newest stays, to fall back on, until as many snapshots as the store
//! keeps count above it. A mark whose snapshot is gone is removed when
//! the store is opened.
//!
//! # Reading
//!
//! `latest` tries the files from the newest position down and returns the
//! first that is intact. A file is damaged when it is shorter than a header,
//! its magic or header checksum is wrong, the position in its header is not
//! the one in its name, its length does not match its header, or its payload
//! fails its checksum.
//!
//! A damaged file is skipped and no longer held: it does not stand in the
//! way of a save at a lower position, and it does not count among the
//! snapshots kept, so it cannot push out the one fallen back to. When an
//! intact snapshot is found, the damaged files skipped on the way are
//! removed and the directory is synced. This is best effort, as removing
//! old snapshots is: a file that stays, or that a crash brings back, is
//! found damaged again when it is next read. When no file is intact, none
//! is removed, so that a person can still look at them.
//!
//! Two things are not treated as damage, because skipping past a snapshot
//! that may be good is worse than stopping: a header that checks out but
//! carries a version this code does not know, and a payload longer than the
//! store's size limit. For those `latest` returns [`StoreError::Corrupt`].
//!
//! # Checking
//!
//! `latest` stops at the first snapshot that reads back intact, so it never
//! reads the ones below it, and a save only writes. A snapshot that decays
//! where it lies would be found out only when it is needed, and the log is
//! released up to the snapshot before the newest one on the strength of it.
//! `check` reads one snapshot back, in pieces of at most a mebibyte, and
//! says whether it is whole; a replica asks it of a snapshot before it lets
//! the log go up to it (DX11704). One that is whole counts among the
//! snapshots kept from then on. One that fails is no longer held: it does
//! not count among the snapshots kept, so the next save does not remove the
//! snapshot before it to make room for it. Its file is removed while
//! another snapshot that counts reaches the log's start (holds the record
//! before it), as the files of damaged snapshots that `latest` passes over
//! are removed once it finds an intact one, so that a store opened later
//! does not list it either. While none does, the file stays: the log may be
//! released up to it already, and a start that finds no whole snapshot
//! reaching its log is then told which one the disk damaged (`latest_for`),
//! and not only of a gap. It goes as soon as a snapshot that counts reaches
//! the log's start, by a save, a check or `latest`, so the files kept so do
//! not pile up while the store runs: none outlasts the next save of a
//! replica that reads the log, whose snapshots are all at or past the
//! record before its start. That removal is best effort: a file that could
//! not be removed, that a crash brings back, or that stayed, is listed when
//! the store is next opened and fails again when it is next read.
//!
//! The log's start, as far as the store knows it, is where `latest_for`
//! was last told the log begins, moved just past each snapshot that `check`
//! has said is whole since: whoever asked may then let the log go up to it.
//! A store that `latest_for` has not told takes any snapshot that counts to
//! reach the log.
//!
//! # Failures
//!
//! When any storage operation of a `save` fails, the store stops: that call
//! and every later `save`, `latest` and `check` return an error, and the
//! store does not touch the disk again. `latest` stops the store in the
//! same way when it cannot write a snapshot in doubt again, and `check`
//! when it cannot read the snapshot it was asked about. Opening the store
//! again starts from what the directory shows and its marks say. Opening
//! removes temporary files left behind and syncs the directory, so every
//! snapshot `latest` can return is durable.

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

use zr_base::crc32c;
use zr_core::{Lsn, SnapshotStore, StoreError};
use zr_io::Dir;

use crate::util::{le_u32, le_u64, parse_number, read_full, remove_if_present, stopped, zeroed};

/// The number of snapshots [`FileSnapshotStore::new`] keeps.
pub const DEFAULT_KEEP: usize = 2;

/// The largest snapshot a store accepts or reads unless told otherwise:
/// 16 GiB.
pub const DEFAULT_MAX_SNAPSHOT_BYTES: u64 = 1 << 34;

const MAGIC: [u8; 4] = *b"ZRSS";
const VERSION: u32 = 1;
pub(crate) const HEADER: usize = 32;

/// What a file name in the directory is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    Snapshot,
    Temp,
    /// The mark of a snapshot whose name is in doubt.
    Mark,
}

fn snapshot_name(lsn: u64) -> String {
    format!("snap-{lsn:020}.snap")
}

fn temp_name(lsn: u64) -> String {
    format!("snap-{lsn:020}.tmp")
}

pub(crate) fn mark_name(lsn: u64) -> String {
    format!("snap-{lsn:020}.unsynced")
}

/// The position and kind of a file name the store owns, or `None` for any
/// other name.
fn parse_name(name: &str) -> Option<(u64, Kind)> {
    let rest = name.strip_prefix("snap-")?;
    let (digits, kind) = if let Some(digits) = rest.strip_suffix(".snap") {
        (digits, Kind::Snapshot)
    } else if let Some(digits) = rest.strip_suffix(".unsynced") {
        (digits, Kind::Mark)
    } else {
        (rest.strip_suffix(".tmp")?, Kind::Temp)
    };
    Some((parse_number(digits)?, kind))
}

fn header(lsn: u64, payload: &[u8]) -> [u8; HEADER] {
    let mut header = [0u8; HEADER];
    header[0..4].copy_from_slice(&MAGIC);
    header[4..8].copy_from_slice(&VERSION.to_le_bytes());
    header[8..16].copy_from_slice(&lsn.to_le_bytes());
    header[16..24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    header[24..28].copy_from_slice(&crc32c(payload).to_le_bytes());
    let crc = crc32c(&header[..28]);
    header[28..32].copy_from_slice(&crc.to_le_bytes());
    header
}

/// Whether the first `len` bytes of `file` are a whole snapshot file taken
/// at `lsn`, as [`FileSnapshotStore`] writes one: its header and payload
/// pass their checksums. It reads the payload a piece at a time, so a
/// snapshot of any size is checked in bounded memory. A replica checks a
/// snapshot it received from a peer this way before it keeps it.
pub(crate) fn check_file(file: &dyn zr_io::File, lsn: u64, len: u64) -> io::Result<bool> {
    let mut header = [0u8; HEADER];
    if len < HEADER as u64 || file.len()? < len || !read_full(file, 0, &mut header)? {
        return Ok(false);
    }
    if header[0..4] != MAGIC
        || le_u32(&header, 28) != crc32c(&header[..28])
        || le_u32(&header, 4) != VERSION
        || le_u64(&header, 8) != lsn
        || le_u64(&header, 16) != len - HEADER as u64
    {
        return Ok(false);
    }
    let mut crc = 0u32;
    let mut at = HEADER as u64;
    let mut buf = vec![0u8; (len - at).min(1 << 20) as usize];
    while at < len {
        let n = (len - at).min(buf.len() as u64) as usize;
        if !read_full(file, at, &mut buf[..n])? {
            return Ok(false);
        }
        crc = zr_base::crc::crc32c_append(crc, &buf[..n]);
        at += n as u64;
    }
    Ok(crc == le_u32(&header, 24))
}

/// A snapshot file whose header has been read and found in order. Its
/// payload has not been read yet.
struct Opened {
    file: Box<dyn zr_io::File>,
    /// The length of the whole file.
    len: u64,
    /// The length of the payload, and the checksum the header gives for it.
    payload_len: u64,
    payload_crc: u32,
}

/// Opens the snapshot at `lsn` in `dir` and reads its header. `None` means
/// the file is damaged or gone.
fn open_at(dir: &dyn Dir, lsn: u64, max_bytes: u64) -> Result<Option<Opened>, StoreError> {
    let name = snapshot_name(lsn);
    let file = match dir.open(&name) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let len = file.len()?;
    let mut header = [0u8; HEADER];
    if len < HEADER as u64 || !read_full(&*file, 0, &mut header)? {
        return Ok(None);
    }
    if header[0..4] != MAGIC || le_u32(&header, 28) != crc32c(&header[..28]) {
        return Ok(None);
    }
    let version = le_u32(&header, 4);
    if version != VERSION {
        return Err(StoreError::Corrupt(format!(
            "snapshot file {name} has format version {version}; this code reads version \
             {VERSION}"
        )));
    }
    let payload_len = le_u64(&header, 16);
    if le_u64(&header, 8) != lsn || payload_len != len - HEADER as u64 {
        return Ok(None);
    }
    if payload_len > max_bytes {
        return Err(StoreError::Corrupt(format!(
            "snapshot file {name} holds {payload_len} bytes, over the limit of {} bytes",
            max_bytes
        )));
    }
    Ok(Some(Opened {
        file,
        len,
        payload_len,
        payload_crc: le_u32(&header, 24),
    }))
}

/// Reads the snapshot at `lsn` in `dir`. `None` means the file is damaged or
/// gone.
fn read(dir: &dyn Dir, lsn: u64, max_bytes: u64) -> Result<Option<Vec<u8>>, StoreError> {
    let Some(opened) = open_at(dir, lsn, max_bytes)? else {
        return Ok(None);
    };
    let Ok(size) = usize::try_from(opened.payload_len) else {
        return Err(StoreError::Corrupt(format!(
            "snapshot file {} holds {} bytes, more than this machine can address",
            snapshot_name(lsn),
            opened.payload_len
        )));
    };
    let mut bytes = zeroed(size)?;
    if !read_full(&*opened.file, HEADER as u64, &mut bytes)? {
        return Ok(None);
    }
    if crc32c(&bytes) != opened.payload_crc {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// A [`SnapshotStore`] that keeps each snapshot as a file in a directory.
///
/// The module documentation describes the files, their format and what a
/// crash or a damaged file leads to.
pub struct FileSnapshotStore {
    dir: Arc<dyn Dir>,
    keep: usize,
    max_bytes: u64,
    /// The positions of the snapshot files in the directory whose names are
    /// not in doubt.
    held: BTreeSet<u64>,
    /// The positions among `held` of the snapshots this store saved, or read
    /// back whole, since it was opened. Only these count toward the number
    /// kept.
    counted: BTreeSet<u64>,
    /// The positions of the snapshot files listed with their mark: nothing
    /// says whether the disk has their names.
    in_doubt: BTreeSet<u64>,
    /// The positions of the files that failed a check and stayed, for a
    /// start to name, because no snapshot that counts reached the log's
    /// start. None is held. They go once one does.
    kept: BTreeSet<u64>,
    /// The furthest the log may begin, once a start has said where it
    /// begins (`latest_for`): there, or just past the newest snapshot that
    /// a check has said is whole since, whichever is further, since whoever
    /// asked may let the log go up to that one. `None` while no start has
    /// said: any snapshot that counts is then taken to reach the log.
    log_start: Option<Lsn>,
    failed: bool,
}

impl FileSnapshotStore {
    /// Opens the store in `dir`, keeping the newest [`DEFAULT_KEEP`]
    /// snapshots.
    pub fn new(dir: Arc<dyn Dir>) -> Result<FileSnapshotStore, StoreError> {
        FileSnapshotStore::open(dir, DEFAULT_KEEP)
    }

    /// Opens the store in `dir`, keeping the newest `keep` snapshots that it
    /// has saved or read back whole (see "The number kept" in the module
    /// documentation).
    ///
    /// `keep` must be at least 1; zero is [`StoreError::Invalid`]. Keeping
    /// more than one lets `latest` fall back to an older snapshot when the
    /// newest is damaged. Temporary files left by a crash are removed, as
    /// are marks whose snapshot is gone, and the directory is synced.
    /// Snapshots are not read here, and none is removed. One listed with
    /// its mark is not held: see [`FileSnapshotStore::in_doubt`].
    pub fn open(dir: Arc<dyn Dir>, keep: usize) -> Result<FileSnapshotStore, StoreError> {
        if keep == 0 {
            return Err(StoreError::Invalid(
                "a snapshot store must keep at least one snapshot".into(),
            ));
        }
        let mut held = BTreeSet::new();
        let mut marks = Vec::new();
        for name in dir.list()? {
            match parse_name(&name) {
                Some((lsn, Kind::Snapshot)) => {
                    held.insert(lsn);
                }
                Some((lsn, Kind::Mark)) => marks.push(lsn),
                Some((_, Kind::Temp)) => remove_if_present(&*dir, &name)?,
                None => {}
            }
        }
        let mut in_doubt = BTreeSet::new();
        for lsn in marks {
            if held.remove(&lsn) {
                in_doubt.insert(lsn);
            } else {
                remove_if_present(&*dir, &mark_name(lsn))?;
            }
        }
        // This sync covers what is still waiting for one, such as the name
        // of a snapshot whose save was cut short before its own sync. It
        // says nothing about a name that a failed sync left in doubt, which
        // is what the marks are for.
        dir.sync()?;
        Ok(FileSnapshotStore {
            dir,
            keep,
            max_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
            held,
            counted: BTreeSet::new(),
            in_doubt,
            kept: BTreeSet::new(),
            log_start: None,
            failed: false,
        })
    }

    /// Sets the largest snapshot, in bytes, the store accepts in `save` and
    /// reads in `latest`. The default is [`DEFAULT_MAX_SNAPSHOT_BYTES`].
    pub fn set_max_bytes(&mut self, max: u64) {
        self.max_bytes = max;
    }

    /// The largest snapshot, in bytes, the store accepts and reads.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// The number of snapshots the store keeps.
    pub fn keep(&self) -> usize {
        self.keep
    }

    /// The positions of the snapshots held, oldest first: the snapshot files
    /// in the directory whose names are not in doubt, less those `latest`
    /// or `check` found damaged. A file that has not been read is listed
    /// whether or not it is intact, so a position listed here says that a
    /// file is there, not that it reads back: `check` says that, and which
    /// of these count toward the number kept is told in "The number kept"
    /// in the module documentation.
    pub fn held(&self) -> Vec<Lsn> {
        self.held.iter().map(|&lsn| Lsn(lsn)).collect()
    }

    /// The positions of the snapshot files whose names are in doubt, oldest
    /// first: those listed with their mark when the store was opened, less
    /// those written again or found damaged since. Nothing says whether the
    /// disk has their names, so none of them is held, and no log may be
    /// released behind one.
    pub fn in_doubt(&self) -> Vec<Lsn> {
        self.in_doubt.iter().map(|&lsn| Lsn(lsn)).collect()
    }

    /// The name of the file that holds the snapshot taken at `lsn`.
    pub fn file_name(lsn: Lsn) -> String {
        snapshot_name(lsn.0)
    }

    /// The name of the doubt mark for the snapshot taken at `lsn`.
    pub(crate) fn mark_name(lsn: Lsn) -> String {
        mark_name(lsn.0)
    }

    /// Every snapshot in `dir` that reads back intact, oldest first, each
    /// with the position it was taken at.
    ///
    /// This reads the files without opening a store, and changes nothing in
    /// the directory: damaged and temporary files stay where they are. A
    /// check or a tool can use it on a directory that a store is using. A
    /// file that `latest` would report as [`StoreError::Corrupt`] is
    /// reported here too, with the size limit at
    /// [`DEFAULT_MAX_SNAPSHOT_BYTES`]. Every snapshot read is held in memory
    /// at once.
    pub fn read_intact(dir: &dyn Dir) -> Result<Vec<(Lsn, Vec<u8>)>, StoreError> {
        let mut positions: Vec<u64> = dir
            .list()?
            .iter()
            .filter_map(|name| match parse_name(name) {
                Some((lsn, Kind::Snapshot)) => Some(lsn),
                _ => None,
            })
            .collect();
        positions.sort_unstable();
        let mut intact = Vec::new();
        for lsn in positions {
            if let Some(bytes) = read(dir, lsn, DEFAULT_MAX_SNAPSHOT_BYTES)? {
                intact.push((Lsn(lsn), bytes));
            }
        }
        Ok(intact)
    }

    /// Whether a storage operation has failed, so that the store refuses
    /// every further call until it is opened again.
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Writes the snapshot under its temporary name, makes it durable and
    /// gives it its final name, with its mark beside it from before it has
    /// the name until a directory sync has succeeded with the name in
    /// place.
    fn write(&self, lsn: u64, bytes: &[u8]) -> io::Result<()> {
        let temp = temp_name(lsn);
        let mut file = self.dir.create(&temp)?;
        file.write_at(0, &header(lsn, bytes))?;
        if !bytes.is_empty() {
            file.write_at(HEADER as u64, bytes)?;
        }
        file.sync()?;
        drop(file);
        // The mark is there already when a snapshot in doubt is written
        // again.
        let mark = mark_name(lsn);
        if !self.dir.exists(&mark)? {
            drop(self.dir.create(&mark)?);
        }
        self.dir.rename(&temp, &snapshot_name(lsn))?;
        self.dir.sync()?;
        // The name is durable. The mark goes, and the second sync keeps a
        // crash of the machine from bringing it back.
        self.dir.remove(&mark)?;
        self.dir.sync()
    }

    /// Reads the snapshot held at `lsn` back, a piece at a time, and says
    /// whether it is whole. One that is whole counts toward the number kept
    /// from then on. One that is not is no longer held, and its file is
    /// removed as far as that succeeds, if another snapshot that counts
    /// reaches the log's start; if none does, it is kept until one does. A
    /// save has just counted the one it wrote, at or past the record before
    /// the log's start, so `prune` always removes it.
    fn read_back(&mut self, lsn: u64) -> Result<bool, StoreError> {
        let whole = match open_at(&*self.dir, lsn, self.max_bytes)? {
            Some(opened) => check_file(&*opened.file, lsn, opened.len)?,
            None => false,
        };
        if whole {
            self.counted.insert(lsn);
            self.let_kept_go();
            return Ok(true);
        }
        self.held.remove(&lsn);
        self.counted.remove(&lsn);
        // With no other snapshot known to be whole that reaches the log's
        // start, this file may be all that shows what the log was released
        // behind: it stays, as the damaged files `latest` passes over stay
        // until it finds an intact one, and goes when one reaches it.
        // Otherwise it goes, best effort, as those do. A file that is not
        // removed, or that a crash brings back, is listed when the store is
        // next opened and fails again when it is next read.
        if !self.one_reaches() {
            self.kept.insert(lsn);
        } else if remove_if_present(&*self.dir, &snapshot_name(lsn)).is_ok() {
            let _ = self.dir.sync();
        }
        Ok(false)
    }

    /// Whether a snapshot that counts reaches the log's start, as far as the
    /// store knows it, so that a file that failed its check shows nothing a
    /// start would need: a start finds that one, or one newer, whole, or
    /// is told of it as damage.
    fn one_reaches(&self) -> bool {
        let first = self.log_start.unwrap_or(Lsn(1));
        self.counted.last().is_some_and(|&lsn| reaches(lsn, first))
    }

    /// Removes the files kept after failed checks, once a snapshot that
    /// counts reaches the log's start: they show nothing a start would need
    /// from then on. Best effort, and without a sync of its own: one that
    /// stays is tried again the next time, a crash that brings one back
    /// costs a file that is listed when the store is next opened and fails
    /// again when it is next read, and the next save syncs the directory
    /// anyway.
    fn let_kept_go(&mut self) {
        if self.kept.is_empty() || !self.one_reaches() {
            return;
        }
        let dir = &*self.dir;
        self.kept
            .retain(|&lsn| remove_if_present(dir, &snapshot_name(lsn)).is_err());
    }

    /// Removes the snapshots, and the files in doubt, below the oldest of
    /// the newest `keep` snapshots that count, so that as many snapshots
    /// saved or read back whole as are kept stand above each one removed.
    /// The newest held that have not been read since the store was opened
    /// are read back first, as many as that takes. A failure leaves the rest
    /// for the next save.
    fn prune(&mut self) {
        // With nothing, held or in doubt, below the oldest of the newest
        // `keep` held, nothing could go, and nothing is read.
        let Some(&lowest) = self.held.iter().rev().nth(self.keep - 1) else {
            return;
        };
        if self.held.first() == Some(&lowest)
            && self.in_doubt.first().is_none_or(|&lsn| lsn > lowest)
        {
            return;
        }
        let newest_first: Vec<u64> = self.held.iter().rev().copied().collect();
        let mut counting = 0;
        for lsn in newest_first {
            if counting == self.keep {
                break;
            }
            if !self.counted.contains(&lsn) {
                match self.read_back(lsn) {
                    Ok(true) => {}
                    // Damaged, and gone; or told from its header alone to
                    // be one this store cannot read, and left where it is.
                    // Neither counts.
                    Ok(false) | Err(StoreError::Corrupt(_)) => continue,
                    // Best effort, as removing is: the next save reads it
                    // again.
                    Err(_) => return,
                }
            }
            counting += 1;
        }
        let Some(&floor) = self.counted.iter().rev().nth(self.keep - 1) else {
            return;
        };
        while let Some(&oldest) = self.held.first()
            && oldest < floor
        {
            if remove_if_present(&*self.dir, &snapshot_name(oldest)).is_err() {
                return;
            }
            self.held.remove(&oldest);
            self.counted.remove(&oldest);
        }
        while let Some(&lsn) = self.in_doubt.first()
            && lsn < floor
        {
            if remove_in_doubt(&*self.dir, lsn).is_err() {
                return;
            }
            self.in_doubt.remove(&lsn);
        }
    }
}

/// Removes the snapshot file at `lsn` and then its mark. In that order: a
/// file left without its mark would be taken for one whose name is durable.
fn remove_in_doubt(dir: &dyn Dir, lsn: u64) -> io::Result<()> {
    remove_if_present(dir, &snapshot_name(lsn))?;
    remove_if_present(dir, &mark_name(lsn))
}

impl SnapshotStore for FileSnapshotStore {
    /// Saves a snapshot taken at `lsn` and returns once it is durable.
    ///
    /// The snapshots beyond the number kept go after it, best effort. That
    /// can read back older snapshots the store has not read since it was
    /// opened (see "The number kept" in the module documentation); what
    /// such a reading finds does not fail the save.
    ///
    /// A position below the newest snapshot held is [`StoreError::Invalid`],
    /// as is a snapshot over the size limit; neither stops the store. Saving
    /// again at the newest position replaces that snapshot atomically.
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        if self.failed {
            return Err(stopped("snapshot"));
        }
        if let Some(&newest) = self.held.last()
            && lsn.0 < newest
        {
            return Err(StoreError::Invalid(format!(
                "a snapshot at {lsn} is older than the newest one held, at {newest}"
            )));
        }
        if bytes.len() as u64 > self.max_bytes {
            return Err(StoreError::Invalid(format!(
                "a snapshot of {} bytes is over the limit of {} bytes",
                bytes.len(),
                self.max_bytes
            )));
        }
        // A file kept at this position is replaced by the new snapshot, and
        // must not be removed as the kept one later.
        self.kept.remove(&lsn.0);
        if let Err(e) = self.write(lsn.0, bytes) {
            self.failed = true;
            return Err(e.into());
        }
        self.in_doubt.remove(&lsn.0);
        self.held.insert(lsn.0);
        // Written and synced by this store: it counts toward the number kept.
        self.counted.insert(lsn.0);
        self.prune();
        self.let_kept_go();
        Ok(())
    }

    /// The newest snapshot that reads back intact, falling back to older
    /// ones past damaged files. `None` if no file is intact.
    ///
    /// The damaged files passed on the way are no longer held, and when an
    /// intact snapshot is found they are removed. The one returned counts
    /// toward the number kept from then on.
    ///
    /// A snapshot whose name is in doubt is written again before it is
    /// returned, and is held from then on: whoever starts from what this
    /// returns may let the log go behind it. If that writing fails, the
    /// store stops as after a failed save.
    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        self.latest_reaching(None)
    }

    /// What [`SnapshotStore::latest`] returns, or [`StoreError::Corrupt`]
    /// when the snapshots it passed over as damaged leave records before
    /// `first` in no whole snapshot (see [`SnapshotStore::latest_for`]).
    /// Then nothing is changed: the damaged files stay where they are, so
    /// that the next start finds the same damage and says the same.
    ///
    /// The store takes `first` for where the log begins from then on, for
    /// what it does with the file of a snapshot that fails a check (see
    /// "Checking" in the module documentation).
    fn latest_for(&mut self, first: Lsn) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        self.latest_reaching(Some(first))
    }

    /// Reads the snapshot held at `lsn` back, a piece at a time, and says
    /// whether it is whole.
    ///
    /// One that is whole counts toward the number kept from then on, and
    /// once a start has said where the log begins, the log may begin just
    /// past it from then on, as far as the store knows.
    ///
    /// One that is damaged or gone is no longer held from then on: it does
    /// not count among the snapshots kept, so the next save does not remove
    /// the one before it to make room, and `latest` does not try it. Its
    /// file is removed, as far as that succeeds, while another snapshot
    /// that counts reaches the log's start, so that a store opened later
    /// does not list it either; while none does, the file stays, for a
    /// start whose log no longer holds what it covered to name, until one
    /// does (see "Checking" in the module documentation). A position at
    /// which no snapshot is held, one whose name is in doubt among them,
    /// gets `Ok(false)`, and nothing is read or removed.
    ///
    /// The two things `latest` reports and does not take for damage, a
    /// version this code does not know and a payload over the size limit,
    /// are [`StoreError::Corrupt`] here too, and the snapshot stays held. If
    /// the file cannot be read, the store stops as after a failed save.
    fn check(&mut self, lsn: Lsn) -> Result<bool, StoreError> {
        if self.failed {
            return Err(stopped("snapshot"));
        }
        if !self.held.contains(&lsn.0) {
            return Ok(false);
        }
        match self.read_back(lsn.0) {
            // Told from the header alone, and the same at every asking.
            Err(e @ StoreError::Corrupt(_)) => Err(e),
            Err(e) => {
                // Whoever asked asks again each time it tries to save. A
                // store that went on would read the file again each time.
                self.failed = true;
                Err(e)
            }
            Ok(true) => {
                // Whoever asked may let the log go up to it now.
                if let Some(start) = &mut self.log_start {
                    *start = (*start).max(Lsn(lsn.0.saturating_add(1)));
                }
                Ok(true)
            }
            Ok(false) => Ok(false),
        }
    }
}

/// Whether a snapshot taken at `lsn` reaches a log that begins at `first`:
/// whether it holds the record before `first`, and with it every record the
/// log no longer holds. The one rule by which a start finds what it lacks
/// (`lacking`) and by which a file that failed its check stays for a start
/// to name.
fn reaches(lsn: u64, first: Lsn) -> bool {
    lsn >= first.0.saturating_sub(1)
}

/// What records a start lacks when the snapshots that reached them were
/// found damaged: `None` unless `damaged` (positions, newest first) holds
/// one that reached the record before `first` and `found` does not. The
/// text names every damaged snapshot and the records lacking.
fn lacking(first: Lsn, found: Option<Lsn>, damaged: &[u64]) -> Option<String> {
    let reached = found.map_or(0, |lsn| lsn.0);
    let needed = first.0.saturating_sub(1);
    if reaches(reached, first) || !damaged.iter().any(|&lsn| reaches(lsn, first)) {
        return None;
    }
    let named: Vec<String> = damaged
        .iter()
        .rev()
        .map(|lsn| format!("the snapshot at {lsn}"))
        .collect();
    let older = match found {
        Some(lsn) => format!(", and the newest that does is at {lsn}"),
        None => ", and none does".to_string(),
    };
    Some(format!(
        "records {} to {} are in no snapshot that reads back whole and no longer in the log, which begins at record {first}: {} {} not read back whole{older}",
        reached + 1,
        needed,
        named.join(" and "),
        if named.len() == 1 { "does" } else { "do" },
    ))
}

impl FileSnapshotStore {
    /// What `latest` returns, and, with `first`, what `latest_for` returns.
    fn latest_reaching(
        &mut self,
        first: Option<Lsn>,
    ) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        if self.failed {
            return Err(stopped("snapshot"));
        }
        if let Some(first) = first {
            self.log_start = Some(self.log_start.map_or(first, |start| start.max(first)));
        }
        let mut damaged = Vec::new();
        let mut found = None;
        let listed: Vec<u64> = self.held.union(&self.in_doubt).copied().collect();
        for &lsn in listed.iter().rev() {
            if let Some(bytes) = read(&*self.dir, lsn, self.max_bytes)? {
                found = Some((Lsn(lsn), bytes));
                break;
            }
            damaged.push(lsn);
        }
        if let Some(first) = first
            && let Some(why) = lacking(first, found.as_ref().map(|(lsn, _)| *lsn), &damaged)
        {
            return Err(StoreError::Corrupt(why));
        }
        // Each damaged file, with whether it had its mark.
        let mut gone = Vec::new();
        for &lsn in &damaged {
            self.held.remove(&lsn);
            self.counted.remove(&lsn);
            gone.push((lsn, self.in_doubt.remove(&lsn)));
        }
        if let Some((lsn, bytes)) = &found
            && self.in_doubt.contains(&lsn.0)
        {
            if let Err(e) = self.write(lsn.0, bytes) {
                self.failed = true;
                return Err(e.into());
            }
            self.in_doubt.remove(&lsn.0);
            self.held.insert(lsn.0);
        }
        if let Some((lsn, _)) = &found {
            // Read back whole, and held: one in doubt was written again.
            self.counted.insert(lsn.0);
            self.let_kept_go();
        }
        if found.is_some() {
            // Best effort, as pruning is. A file that is not removed, or
            // that a crash brings back, is found damaged again the next
            // time, and the next save syncs the directory anyway.
            let mut removed = false;
            for (lsn, marked) in gone {
                let done = if marked {
                    remove_in_doubt(&*self.dir, lsn)
                } else {
                    remove_if_present(&*self.dir, &snapshot_name(lsn))
                };
                removed |= done.is_ok();
            }
            if removed {
                let _ = self.dir.sync();
            }
        }
        Ok(found)
    }
}

/// Summary produced by [`verify_snapshots`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SnapshotReport {
    /// Number of `snap-<P>.snap` files checked.
    pub snapshots_checked: u64,
    /// Total bytes read and checked.
    pub bytes_checked: u64,
    /// Sorted list of positions of intact snapshot files.
    pub positions: Vec<u64>,
    /// Highest intact snapshot position, if any.
    pub latest: Option<Lsn>,
    /// Findings detected; empty means the snapshot directory is clean.
    pub findings: Vec<crate::util::StoreFinding>,
}

impl SnapshotReport {
    /// Returns `true` when no damage or anomaly was found.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Verifies every snapshot file in `dir` strictly read-only in bounded memory.
///
/// Checks the 32-byte header, header CRC-32C, format version, header position
/// against the file name, exact file length, payload size limit, and full
/// streamed payload CRC-32C. Flags leftover `.tmp`, `.unsynced`, and
/// `received.part` files.
pub fn verify_snapshots(dir: &dyn Dir) -> io::Result<SnapshotReport> {
    use crate::util::StoreFinding;

    let mut report = SnapshotReport::default();
    let mut names = dir.list()?;
    names.sort_unstable();
    let mut buf = vec![0u8; 64 * 1024];

    for name in names {
        if name == crate::batches::RECEIVED_SNAPSHOT {
            report.findings.push(StoreFinding::new(
                name,
                0,
                "leftover incomplete received snapshot file",
            ));
            continue;
        }
        let Some((lsn, kind)) = parse_name(&name) else {
            continue;
        };
        match kind {
            Kind::Temp => {
                report.findings.push(StoreFinding::new(
                    name,
                    0,
                    "leftover temporary snapshot file",
                ));
            }
            Kind::Mark => {
                report.findings.push(StoreFinding::new(
                    name,
                    0,
                    "unsynced snapshot mark file is present",
                ));
            }
            Kind::Snapshot => {
                report.snapshots_checked += 1;
                match verify_one_snapshot(dir, &name, lsn, &mut buf, &mut report.bytes_checked)? {
                    Ok(()) => report.positions.push(lsn),
                    Err((offset, detail)) => {
                        report
                            .findings
                            .push(StoreFinding::new(name, offset, detail));
                    }
                }
            }
        }
    }
    report.positions.sort_unstable();
    report.latest = report.positions.last().copied().map(Lsn);
    Ok(report)
}

/// Returns `(position, filename)` for the newest intact snapshot in `dir` that
/// has no `.unsynced` mark beside it, strictly read-only in bounded memory.
pub fn latest_intact_snapshot(dir: &dyn Dir) -> io::Result<Option<(Lsn, String)>> {
    let names = dir.list()?;
    let mut marks = BTreeSet::new();
    let mut snaps = Vec::new();
    for name in names {
        let Some((lsn, kind)) = parse_name(&name) else {
            continue;
        };
        match kind {
            Kind::Mark => {
                marks.insert(lsn);
            }
            Kind::Snapshot => snaps.push((lsn, name)),
            Kind::Temp => {}
        }
    }
    snaps.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
    let mut buf = vec![0u8; 64 * 1024];
    for (lsn, name) in snaps {
        if marks.contains(&lsn) {
            continue;
        }
        let mut counted = 0u64;
        match verify_one_snapshot(dir, &name, lsn, &mut buf, &mut counted) {
            Ok(Ok(())) => return Ok(Some((Lsn(lsn), name))),
            Ok(Err(_)) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

fn verify_one_snapshot(
    dir: &dyn Dir,
    name: &str,
    lsn: u64,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<Result<(), (u64, String)>> {
    let file = dir.open(name)?;
    let len = file.len()?;
    if len < HEADER as u64 {
        return Ok(Err((
            0,
            format!("snapshot file is shorter than its {HEADER}-byte header ({len} bytes)"),
        )));
    }
    let mut hdr = [0u8; HEADER];
    if !read_full(&*file, 0, &mut hdr)? {
        return Ok(Err((
            0,
            "snapshot file ended inside its header".to_string(),
        )));
    }
    *bytes_checked += HEADER as u64;
    if hdr[0..4] != MAGIC {
        return Ok(Err((0, "snapshot header has wrong magic".to_string())));
    }
    let stored_hcrc = le_u32(&hdr, 28);
    let found_hcrc = crc32c(&hdr[..28]);
    if stored_hcrc != found_hcrc {
        return Ok(Err((
            0,
            format!(
                "snapshot header fails its checksum (expected {stored_hcrc:08x}, found {found_hcrc:08x})"
            ),
        )));
    }
    let version = le_u32(&hdr, 4);
    if version != VERSION {
        return Ok(Err((
            4,
            format!("snapshot format version {version}; this code reads version {VERSION}"),
        )));
    }
    let hdr_lsn = le_u64(&hdr, 8);
    if hdr_lsn != lsn {
        return Ok(Err((
            8,
            format!("snapshot header names position {hdr_lsn}, filename says {lsn}"),
        )));
    }
    let payload_len = le_u64(&hdr, 16);
    if payload_len != len - HEADER as u64 {
        return Ok(Err((
            16,
            format!(
                "snapshot header declares {payload_len} payload bytes, file holds {}",
                len - HEADER as u64
            ),
        )));
    }
    if payload_len > DEFAULT_MAX_SNAPSHOT_BYTES {
        return Ok(Err((
            16,
            format!(
                "snapshot payload is {payload_len} bytes, over the limit of {DEFAULT_MAX_SNAPSHOT_BYTES}"
            ),
        )));
    }
    let stored_pcrc = le_u32(&hdr, 24);
    let mut crc = 0u32;
    let mut at = HEADER as u64;
    while at < len {
        let want = (len - at).min(buf.len() as u64) as usize;
        if !read_full(&*file, at, &mut buf[..want])? {
            return Ok(Err((
                at,
                format!("snapshot file ended unexpectedly at offset {at}"),
            )));
        }
        crc = zr_base::crc::crc32c_append(crc, &buf[..want]);
        *bytes_checked += want as u64;
        at += want as u64;
    }
    if crc != stored_pcrc {
        return Ok(Err((
            HEADER as u64,
            format!(
                "snapshot payload fails its checksum (expected {stored_pcrc:08x}, found {crc:08x})"
            ),
        )));
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_io::{SimClock, SimDisk};

    fn disk() -> SimDisk {
        SimDisk::new(11, SimClock::new(0))
    }

    fn names(dir: &Arc<dyn Dir>) -> Vec<String> {
        let mut names = dir.list().unwrap();
        names.sort();
        names
    }

    #[test]
    fn names_sort_by_position_and_parse_back() {
        assert_eq!(snapshot_name(42), "snap-00000000000000000042.snap");
        assert_eq!(temp_name(42), "snap-00000000000000000042.tmp");
        assert!(snapshot_name(9) < snapshot_name(10));
        assert!(snapshot_name(u64::MAX - 1) < snapshot_name(u64::MAX));
        assert_eq!(mark_name(42), "snap-00000000000000000042.unsynced");
        for lsn in [0, 1, 42, u64::MAX] {
            assert_eq!(parse_name(&snapshot_name(lsn)), Some((lsn, Kind::Snapshot)));
            assert_eq!(parse_name(&temp_name(lsn)), Some((lsn, Kind::Temp)));
            assert_eq!(parse_name(&mark_name(lsn)), Some((lsn, Kind::Mark)));
        }
        for other in [
            "",
            "snap-",
            "snap-42.snap",
            "snap-00000000000000000042",
            "snap-00000000000000000042.snap.bak",
            "snap-0000000000000000004x.snap",
            "snap-99999999999999999999.snap",
            "view-00000000000000000042.snap",
            "notes.txt",
        ] {
            assert_eq!(parse_name(other), None, "{other:?}");
        }
    }

    #[test]
    fn the_header_is_laid_out_as_documented() {
        let header = header(0x0102_0304_0506_0708, b"abc");
        assert_eq!(&header[0..4], b"ZRSS");
        assert_eq!(header[4..8], [1, 0, 0, 0]);
        assert_eq!(header[8..16], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(header[16..24], [3, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(header[24..28], crc32c(b"abc").to_le_bytes());
        assert_eq!(header[28..32], crc32c(&header[..28]).to_le_bytes());
    }

    #[test]
    fn keeping_no_snapshot_is_refused() {
        let disk = disk();
        assert!(matches!(
            FileSnapshotStore::open(disk.dir("s"), 0),
            Err(StoreError::Invalid(_))
        ));
        assert_eq!(FileSnapshotStore::new(disk.dir("s")).unwrap().keep(), 2);
    }

    #[test]
    fn only_the_newest_snapshots_are_kept() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        for lsn in [5u64, 9, 12, 30] {
            store
                .save(Lsn(lsn), format!("at {lsn}").as_bytes())
                .unwrap();
        }
        assert_eq!(store.held(), vec![Lsn(12), Lsn(30)]);
        assert_eq!(names(&dir), vec![snapshot_name(12), snapshot_name(30)]);
        assert_eq!(store.latest().unwrap(), Some((Lsn(30), b"at 30".to_vec())));
    }

    #[test]
    fn a_save_reads_back_the_snapshots_not_read_since_opening_before_it_removes_one_below_them() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 3).unwrap();
        for lsn in [10u64, 20, 30] {
            store
                .save(Lsn(lsn), format!("at {lsn}").as_bytes())
                .unwrap();
        }
        drop(store);
        assert!(disk.corrupt("s", &snapshot_name(20), 34, 0x08));

        // The save reads 30, then 20, which is damaged and goes, then 10:
        // three count, so nothing below them is left to remove.
        let mut store = FileSnapshotStore::open(dir.clone(), 3).unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(20), Lsn(30)]);
        store.save(Lsn(40), b"at 40").unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(30), Lsn(40)]);
        assert_eq!(
            names(&dir),
            vec![snapshot_name(10), snapshot_name(30), snapshot_name(40)]
        );
        // All three count now, so the next save reads nothing back and
        // removes the oldest.
        store.save(Lsn(50), b"at 50").unwrap();
        assert_eq!(store.held(), vec![Lsn(30), Lsn(40), Lsn(50)]);
        drop(store);

        // When every file reads back whole, the oldest goes as it would if
        // each had counted unread.
        let mut store = FileSnapshotStore::open(dir.clone(), 3).unwrap();
        store.save(Lsn(60), b"at 60").unwrap();
        assert_eq!(store.held(), vec![Lsn(40), Lsn(50), Lsn(60)]);
        assert_eq!(
            names(&dir),
            vec![snapshot_name(40), snapshot_name(50), snapshot_name(60)]
        );
        assert_eq!(
            FileSnapshotStore::read_intact(&*dir).unwrap(),
            Vec::from([40u64, 50, 60].map(|lsn| (Lsn(lsn), format!("at {lsn}").into_bytes())))
        );
    }

    #[test]
    fn a_snapshot_read_back_by_latest_or_check_is_not_read_again_to_count() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        for lsn in [10u64, 20, 30] {
            store
                .save(Lsn(lsn), format!("at {lsn}").as_bytes())
                .unwrap();
        }
        drop(store);

        // `latest` read the one at 30 whole. It decays afterwards, and the
        // save counts it all the same without reading it again: 20 goes.
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        assert_eq!(store.latest().unwrap(), Some((Lsn(30), b"at 30".to_vec())));
        assert!(disk.corrupt("s", &snapshot_name(30), 34, 0x08));
        store.save(Lsn(40), b"at 40").unwrap();
        assert_eq!(store.held(), vec![Lsn(30), Lsn(40)]);
        drop(store);

        // The same for one that `check` found whole.
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        assert!(store.check(Lsn(40)).unwrap());
        assert!(disk.corrupt("s", &snapshot_name(40), 34, 0x08));
        store.save(Lsn(50), b"at 50").unwrap();
        assert_eq!(store.held(), vec![Lsn(40), Lsn(50)]);
        assert_eq!(names(&dir), vec![snapshot_name(40), snapshot_name(50)]);
    }

    #[test]
    fn an_older_position_is_refused_and_the_same_one_replaces() {
        let disk = disk();
        let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
        store.save(Lsn(10), b"ten").unwrap();
        assert!(matches!(
            store.save(Lsn(9), b"nine"),
            Err(StoreError::Invalid(_))
        ));
        assert!(!store.is_failed());
        assert_eq!(store.latest().unwrap(), Some((Lsn(10), b"ten".to_vec())));
        store.save(Lsn(10), b"ten again").unwrap();
        assert_eq!(
            store.latest().unwrap(),
            Some((Lsn(10), b"ten again".to_vec()))
        );
        assert_eq!(store.held(), vec![Lsn(10)]);
    }

    #[test]
    fn a_snapshot_over_the_limit_is_refused() {
        let disk = disk();
        let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
        assert_eq!(store.max_bytes(), DEFAULT_MAX_SNAPSHOT_BYTES);
        store.set_max_bytes(4);
        store.save(Lsn(1), b"four").unwrap();
        assert!(matches!(
            store.save(Lsn(2), b"fiver"),
            Err(StoreError::Invalid(_))
        ));
        assert!(!store.is_failed());
        assert_eq!(store.latest().unwrap(), Some((Lsn(1), b"four".to_vec())));
        // A stored snapshot over a lowered limit is reported, not skipped.
        store.set_max_bytes(3);
        assert!(matches!(store.latest(), Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn opening_removes_temporary_files_and_leaves_other_files_alone() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        store.save(Lsn(3), b"three").unwrap();
        drop(store);
        drop(dir.create(&temp_name(7)).unwrap());
        drop(dir.create("unrelated.txt").unwrap());
        drop(dir.create("snap-7.snap").unwrap());
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        assert_eq!(
            names(&dir),
            vec![
                snapshot_name(3),
                "snap-7.snap".to_string(),
                "unrelated.txt".to_string()
            ]
        );
        assert_eq!(store.held(), vec![Lsn(3)]);
        assert_eq!(store.latest().unwrap(), Some((Lsn(3), b"three".to_vec())));
    }

    #[test]
    fn an_unknown_version_is_reported_and_not_skipped() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        store.save(Lsn(1), b"one").unwrap();
        store.save(Lsn(2), b"two").unwrap();
        let mut newer = header(2, b"two");
        newer[4..8].copy_from_slice(&2u32.to_le_bytes());
        let crc = crc32c(&newer[..28]);
        newer[28..32].copy_from_slice(&crc.to_le_bytes());
        dir.open(&snapshot_name(2))
            .unwrap()
            .write_at(0, &newer)
            .unwrap();
        assert!(matches!(store.latest(), Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn a_file_under_the_wrong_name_is_skipped() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        store.save(Lsn(1), b"one").unwrap();
        store.save(Lsn(2), b"two").unwrap();
        drop(store);
        dir.rename(&snapshot_name(2), &snapshot_name(8)).unwrap();
        let mut store = FileSnapshotStore::new(dir).unwrap();
        assert_eq!(store.held(), vec![Lsn(1), Lsn(8)]);
        assert_eq!(store.latest().unwrap(), Some((Lsn(1), b"one".to_vec())));
    }

    /// Saves at 10 and 20, damages the one at 20 and opens the store again,
    /// which falls back to the one at 10.
    fn fallen_back(disk: &SimDisk) -> FileSnapshotStore {
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        store.save(Lsn(10), b"ten").unwrap();
        store.save(Lsn(20), b"twenty").unwrap();
        drop(store);
        assert!(disk.corrupt("s", &snapshot_name(20), 34, 0x08));
        let mut store = FileSnapshotStore::open(dir, 2).unwrap();
        assert_eq!(store.latest().unwrap(), Some((Lsn(10), b"ten".to_vec())));
        store
    }

    #[test]
    fn after_falling_back_past_a_damaged_snapshot_a_save_below_it_is_taken() {
        let disk = disk();
        let mut store = fallen_back(&disk);
        // The damaged file is gone, and its removal is durable.
        assert_eq!(store.held(), vec![Lsn(10)]);
        assert_eq!(disk.durable_names("s"), vec![snapshot_name(10)]);
        // A replica restored from 10 saves before it gets as far as 20.
        store.save(Lsn(15), b"fifteen").unwrap();
        assert_eq!(
            store.latest().unwrap(),
            Some((Lsn(15), b"fifteen".to_vec()))
        );
        assert_eq!(store.held(), vec![Lsn(10), Lsn(15)]);
        disk.crash();
        let mut store = FileSnapshotStore::open(disk.dir("s"), 2).unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(15)]);
        assert_eq!(
            store.latest().unwrap(),
            Some((Lsn(15), b"fifteen".to_vec()))
        );
    }

    #[test]
    fn a_damaged_snapshot_does_not_push_out_the_one_it_fell_back_to() {
        let disk = disk();
        let mut store = fallen_back(&disk);
        store.save(Lsn(30), b"thirty").unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(30)]);
        drop(store);
        // The new snapshot turns out damaged too: the one before it is still
        // there to fall back on.
        assert!(disk.corrupt("s", &snapshot_name(30), 3, 0x20));
        let mut store = FileSnapshotStore::open(disk.dir("s"), 2).unwrap();
        assert_eq!(store.latest().unwrap(), Some((Lsn(10), b"ten".to_vec())));
    }

    #[test]
    fn when_no_snapshot_is_intact_the_files_stay_but_do_not_stand_in_the_way() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        store.save(Lsn(10), b"ten").unwrap();
        store.save(Lsn(20), b"twenty").unwrap();
        drop(store);
        assert!(disk.corrupt("s", &snapshot_name(10), 34, 0x08));
        assert!(disk.corrupt("s", &snapshot_name(20), 34, 0x08));
        let mut store = FileSnapshotStore::open(dir, 2).unwrap();
        assert_eq!(store.latest().unwrap(), None);
        // Nothing is left to fall back on, so the files are kept for a
        // person to look at. They are no longer counted.
        assert_eq!(store.held(), vec![]);
        assert_eq!(
            disk.durable_names("s"),
            vec![snapshot_name(10), snapshot_name(20)]
        );
        // A state rebuilt from the whole log is saved below them.
        store.save(Lsn(5), b"five").unwrap();
        assert_eq!(store.latest().unwrap(), Some((Lsn(5), b"five".to_vec())));
        assert_eq!(store.held(), vec![Lsn(5)]);
        drop(store);
        // Once there is an intact snapshot to fall back on, they go.
        let mut store = FileSnapshotStore::open(disk.dir("s"), 2).unwrap();
        assert_eq!(store.held(), vec![Lsn(5), Lsn(10), Lsn(20)]);
        assert_eq!(store.latest().unwrap(), Some((Lsn(5), b"five".to_vec())));
        assert_eq!(store.held(), vec![Lsn(5)]);
        assert_eq!(disk.durable_names("s"), vec![snapshot_name(5)]);
    }

    #[test]
    fn the_intact_snapshots_are_read_without_opening_a_store() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 3).unwrap();
        store.save(Lsn(1), b"one").unwrap();
        store.save(Lsn(2), b"two").unwrap();
        store.save(Lsn(3), b"three").unwrap();
        assert_eq!(FileSnapshotStore::file_name(Lsn(2)), snapshot_name(2));
        assert!(disk.corrupt("s", &snapshot_name(2), 33, 0x01));
        drop(dir.create(&temp_name(4)).unwrap());
        drop(dir.create("unrelated.txt").unwrap());
        let before = (names(&dir), disk.durable_names("s"), disk.stats());
        assert_eq!(
            FileSnapshotStore::read_intact(&*dir).unwrap(),
            vec![(Lsn(1), b"one".to_vec()), (Lsn(3), b"three".to_vec())]
        );
        // The damaged and the temporary file are still there, and nothing
        // was written or synced.
        assert_eq!((names(&dir), disk.durable_names("s"), disk.stats()), before);
        assert_eq!(store.held(), vec![Lsn(1), Lsn(2), Lsn(3)]);

        // A version this code does not know is reported, as `latest` does.
        let mut newer = header(3, b"three");
        newer[4..8].copy_from_slice(&2u32.to_le_bytes());
        let crc = crc32c(&newer[..28]);
        newer[28..32].copy_from_slice(&crc.to_le_bytes());
        dir.open(&snapshot_name(3))
            .unwrap()
            .write_at(0, &newer)
            .unwrap();
        assert!(matches!(
            FileSnapshotStore::read_intact(&*dir),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn a_failed_save_stops_the_store() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        store.save(Lsn(1), b"one").unwrap();
        disk.fail_next_syncs(1);
        assert!(matches!(store.save(Lsn(2), b"two"), Err(StoreError::Io(_))));
        assert!(store.is_failed());
        let before = disk.stats();
        assert!(matches!(
            store.save(Lsn(3), b"three"),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(store.latest(), Err(StoreError::Io(_))));
        assert_eq!(
            disk.stats(),
            before,
            "a stopped store leaves the disk alone"
        );
        drop(store);
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        assert_eq!(store.latest().unwrap(), Some((Lsn(1), b"one".to_vec())));
        assert_eq!(names(&dir), vec![snapshot_name(1)]);
    }

    /// Saves at 10, then at 20 with the directory sync of that save
    /// failing, and opens the store again in a new process on a machine
    /// that stayed up: the cache still shows the file at 20, and nothing
    /// says whether the disk has its name.
    fn opened_again_after_a_failed_directory_sync(seed: u64) -> (SimDisk, FileSnapshotStore) {
        let disk = after_a_failed_directory_sync(seed);
        disk.crash_process();
        let store = FileSnapshotStore::new(disk.dir("s")).unwrap();
        (disk, store)
    }

    /// Saves at 10, then at 20 with the directory sync of that save
    /// failing, which stops the store.
    fn after_a_failed_directory_sync(seed: u64) -> SimDisk {
        let disk = SimDisk::new(seed, SimClock::new(0));
        let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
        store.save(Lsn(10), b"ten").unwrap();
        disk.fail_next_dir_syncs_in("s", 1);
        assert!(matches!(
            store.save(Lsn(20), b"twenty"),
            Err(StoreError::Io(_))
        ));
        assert!(store.is_failed());
        assert_eq!(disk.stats().failed_dir_syncs, 1);
        disk
    }

    #[test]
    fn a_snapshot_whose_directory_sync_failed_is_not_held_after_the_store_is_opened_again() {
        for seed in 0..50 {
            let (_, store) = opened_again_after_a_failed_directory_sync(seed);
            assert_eq!(store.held(), vec![Lsn(10)], "seed {seed}");
        }
    }

    #[test]
    fn what_latest_returns_after_a_failed_directory_sync_is_there_after_a_crash() {
        for seed in 0..50 {
            let (disk, mut store) = opened_again_after_a_failed_directory_sync(seed);
            // The file reads back whole, so the store may start from it.
            // Whoever starts from it lets the log go behind it later.
            let found = store.latest().unwrap();
            assert_eq!(found, Some((Lsn(20), b"twenty".to_vec())), "seed {seed}");
            assert_eq!(store.held(), vec![Lsn(10), Lsn(20)], "seed {seed}");
            drop(store);
            disk.crash();
            let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
            assert_eq!(store.latest().unwrap(), found, "seed {seed}");
        }
    }

    #[test]
    fn a_save_leaves_no_mark_and_syncs_the_directory_twice() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        let before = disk.stats().dir_syncs;
        store.save(Lsn(7), b"seven").unwrap();
        assert_eq!(disk.stats().dir_syncs, before + 2);
        assert_eq!(names(&dir), vec![snapshot_name(7)]);
        assert_eq!(disk.durable_names("s"), vec![snapshot_name(7)]);
        assert_eq!(store.held(), vec![Lsn(7)]);
        assert_eq!(store.in_doubt(), vec![]);
    }

    #[test]
    fn a_snapshot_in_doubt_is_listed_with_its_mark_and_written_again_by_latest() {
        for seed in 0..50 {
            let (disk, mut store) = opened_again_after_a_failed_directory_sync(seed);
            let dir = disk.dir("s");
            assert_eq!(store.in_doubt(), vec![Lsn(20)], "seed {seed}");
            assert_eq!(
                names(&dir),
                vec![snapshot_name(10), snapshot_name(20), mark_name(20)],
                "seed {seed}"
            );
            assert_eq!(
                store.latest().unwrap(),
                Some((Lsn(20), b"twenty".to_vec())),
                "seed {seed}"
            );
            assert_eq!(store.in_doubt(), vec![], "seed {seed}");
            assert_eq!(names(&dir), vec![snapshot_name(10), snapshot_name(20)]);
            // Whatever the failed sync left on the disk, it has the name
            // now and neither the mark nor a temporary file.
            assert_eq!(
                disk.durable_names("s"),
                vec![snapshot_name(10), snapshot_name(20)],
                "seed {seed}"
            );
        }
    }

    #[test]
    fn after_a_failed_directory_sync_and_a_crash_what_latest_returns_stays() {
        let (mut kept, mut lost) = (0, 0);
        for seed in 0..100 {
            let disk = after_a_failed_directory_sync(seed);
            disk.crash();
            let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
            let found = store.latest().unwrap();
            match found.as_ref().map(|(lsn, _)| lsn.0) {
                Some(20) => kept += 1,
                Some(10) => lost += 1,
                other => panic!("seed {seed}: the store holds {other:?}"),
            }
            assert_eq!(store.in_doubt(), vec![], "seed {seed}");
            drop(store);
            disk.crash();
            let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
            assert_eq!(store.latest().unwrap(), found, "seed {seed}");
            assert_eq!(temp_or_mark(&disk), Vec::<String>::new(), "seed {seed}");
        }
        assert!(
            kept > 5 && lost > 5,
            "the snapshot in doubt was kept {kept} times and lost {lost} times"
        );
    }

    /// The names in the directory that are not those of snapshots.
    fn temp_or_mark(disk: &SimDisk) -> Vec<String> {
        let mut names = names(&disk.dir("s"));
        names.retain(|name| !name.ends_with(".snap"));
        names
    }

    #[test]
    fn a_snapshot_in_doubt_that_cannot_be_written_again_stops_the_store() {
        let (disk, mut store) = opened_again_after_a_failed_directory_sync(3);
        disk.fail_next_syncs(1);
        assert!(matches!(store.latest(), Err(StoreError::Io(_))));
        assert!(store.is_failed());
        let before = disk.stats();
        assert!(matches!(store.latest(), Err(StoreError::Io(_))));
        assert_eq!(disk.stats(), before);
        drop(store);
        // Opened again it is in doubt as it was, and the next time it is
        // written.
        let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
        assert_eq!(store.held(), vec![Lsn(10)]);
        assert_eq!(store.in_doubt(), vec![Lsn(20)]);
        assert_eq!(store.latest().unwrap(), Some((Lsn(20), b"twenty".to_vec())));
        assert_eq!(store.held(), vec![Lsn(10), Lsn(20)]);
    }

    #[test]
    fn a_damaged_snapshot_in_doubt_is_passed_over_and_goes_with_its_mark() {
        let (disk, mut store) = opened_again_after_a_failed_directory_sync(5);
        assert!(disk.corrupt("s", &snapshot_name(20), 34, 0x08));
        assert_eq!(store.latest().unwrap(), Some((Lsn(10), b"ten".to_vec())));
        assert_eq!(store.held(), vec![Lsn(10)]);
        assert_eq!(store.in_doubt(), vec![]);
        assert_eq!(names(&disk.dir("s")), vec![snapshot_name(10)]);
    }

    #[test]
    fn a_snapshot_in_doubt_is_not_counted_and_goes_once_enough_are_held_above_it() {
        let (disk, mut store) = opened_again_after_a_failed_directory_sync(7);
        let dir = disk.dir("s");
        // It does not stand in the way of a save below it, as a damaged
        // file does not.
        store.save(Lsn(15), b"fifteen").unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(15)]);
        assert_eq!(store.in_doubt(), vec![Lsn(20)]);
        // It is not one of the two kept, and it stays while one of them is
        // below it.
        store.save(Lsn(30), b"thirty").unwrap();
        assert_eq!(store.held(), vec![Lsn(15), Lsn(30)]);
        assert_eq!(store.in_doubt(), vec![Lsn(20)]);
        store.save(Lsn(40), b"forty").unwrap();
        assert_eq!(store.held(), vec![Lsn(30), Lsn(40)]);
        assert_eq!(store.in_doubt(), vec![]);
        assert_eq!(names(&dir), vec![snapshot_name(30), snapshot_name(40)]);
    }

    #[test]
    fn saving_at_the_position_of_a_snapshot_in_doubt_replaces_it_and_it_is_held() {
        let (disk, mut store) = opened_again_after_a_failed_directory_sync(9);
        store.save(Lsn(20), b"twenty again").unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(20)]);
        assert_eq!(store.in_doubt(), vec![]);
        assert_eq!(
            names(&disk.dir("s")),
            vec![snapshot_name(10), snapshot_name(20)]
        );
        drop(store);
        disk.crash();
        let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
        assert_eq!(
            store.latest().unwrap(),
            Some((Lsn(20), b"twenty again".to_vec()))
        );
    }

    #[test]
    fn a_mark_whose_snapshot_is_gone_is_removed_when_the_store_is_opened() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        store.save(Lsn(3), b"three").unwrap();
        drop(store);
        drop(dir.create(&mark_name(9)).unwrap());
        let store = FileSnapshotStore::new(dir.clone()).unwrap();
        assert_eq!(store.held(), vec![Lsn(3)]);
        assert_eq!(store.in_doubt(), vec![]);
        assert_eq!(names(&dir), vec![snapshot_name(3)]);
        assert_eq!(disk.durable_names("s"), vec![snapshot_name(3)]);
    }

    #[test]
    fn a_check_reads_a_snapshot_back_and_one_that_fails_is_no_longer_held() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        store.save(Lsn(10), b"ten").unwrap();
        store.save(Lsn(20), b"twenty").unwrap();
        assert!(store.check(Lsn(10)).unwrap());
        assert!(store.check(Lsn(20)).unwrap());
        assert_eq!(store.held(), vec![Lsn(10), Lsn(20)]);

        // The one at 20 decays where it lies.
        assert!(disk.corrupt("s", &snapshot_name(20), 34, 0x08));
        assert!(!store.check(Lsn(20)).unwrap());
        assert_eq!(store.held(), vec![Lsn(10)]);
        assert_eq!(
            (names(&dir), disk.durable_names("s")),
            (vec![snapshot_name(10)], vec![snapshot_name(10)]),
            "its file goes, and stays gone after a crash"
        );
        // Asked again, it is not one the store holds.
        let before = disk.stats();
        assert!(!store.check(Lsn(20)).unwrap());
        assert_eq!(disk.stats(), before);
        assert!(!store.is_failed());

        // It does not count among the two kept: the next save leaves the
        // one at 10, the last that read back, to fall back on.
        store.save(Lsn(30), b"thirty").unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(30)]);
        assert!(names(&dir).contains(&snapshot_name(10)));
        assert_eq!(store.latest().unwrap(), Some((Lsn(30), b"thirty".to_vec())));
    }

    #[test]
    fn a_snapshot_that_failed_its_check_is_not_counted_by_a_store_opened_later() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        store.save(Lsn(10), b"ten").unwrap();
        store.save(Lsn(20), b"twenty").unwrap();
        assert!(disk.corrupt("s", &snapshot_name(20), 34, 0x08));
        assert!(!store.check(Lsn(20)).unwrap());
        store.save(Lsn(30), b"thirty").unwrap();
        drop(store);

        // A new process does not list the one that failed.
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(30)]);

        // The next one decays as well. The save after it still leaves the
        // one at 10, the last that read back: a file at 20 would have been
        // counted, and the one at 10 removed to make room.
        assert!(disk.corrupt("s", &snapshot_name(30), 34, 0x08));
        assert!(!store.check(Lsn(30)).unwrap());
        store.save(Lsn(40), b"forty").unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(40)]);

        // And when that one decays too, there is still one to start from.
        assert!(disk.corrupt("s", &snapshot_name(40), 34, 0x08));
        drop(store);
        let mut store = FileSnapshotStore::open(dir, 2).unwrap();
        assert_eq!(store.latest().unwrap(), Some((Lsn(10), b"ten".to_vec())));
    }

    #[test]
    fn a_snapshot_damaged_in_any_way_fails_its_check() {
        for damage in 0..5 {
            let disk = disk();
            let dir = disk.dir("s");
            let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
            store.save(Lsn(10), b"ten").unwrap();
            store.save(Lsn(20), b"twenty").unwrap();
            let name = snapshot_name(10);
            match damage {
                // Its magic, the position in its header, its payload.
                0 => assert!(disk.corrupt("s", &name, 3, 0x20)),
                1 => assert!(disk.corrupt("s", &name, 9, 0x01)),
                2 => assert!(disk.corrupt("s", &name, HEADER as u64 + 2, 0x40)),
                // Cut short, and gone.
                3 => {
                    let mut file = dir.open(&name).unwrap();
                    file.set_len(HEADER as u64 + 1).unwrap();
                }
                _ => dir.remove(&name).unwrap(),
            }
            assert!(!store.check(Lsn(10)).unwrap(), "damage {damage}");
            assert_eq!(store.held(), vec![Lsn(20)], "damage {damage}");
            assert!(store.check(Lsn(20)).unwrap(), "damage {damage}");
            assert!(!store.is_failed(), "damage {damage}");
        }
    }

    #[test]
    fn a_check_reads_a_large_snapshot_in_pieces() {
        let disk = disk();
        let mut store = FileSnapshotStore::new(disk.dir("s")).unwrap();
        let large = vec![7u8; (2 << 20) + 5];
        store.save(Lsn(1), &large).unwrap();
        assert!(store.check(Lsn(1)).unwrap());
        // One bit in its last piece.
        let at = (HEADER + large.len() - 2) as u64;
        assert!(disk.corrupt("s", &snapshot_name(1), at, 0x01));
        assert!(!store.check(Lsn(1)).unwrap());
        assert_eq!(store.held(), vec![]);
    }

    #[test]
    fn a_snapshot_that_is_not_held_does_not_pass_a_check() {
        let (disk, mut store) = opened_again_after_a_failed_directory_sync(0);
        let listed = (store.held(), store.in_doubt());
        assert_eq!(listed, (vec![Lsn(10)], vec![Lsn(20)]));
        let before = disk.stats();
        assert!(!store.check(Lsn(20)).unwrap(), "its name is in doubt");
        assert!(!store.check(Lsn(15)).unwrap(), "never saved");
        assert_eq!(disk.stats(), before);
        assert_eq!((store.held(), store.in_doubt()), listed);
        assert!(store.check(Lsn(10)).unwrap());
    }

    #[test]
    fn a_check_reports_what_latest_reports_and_the_snapshot_stays_held() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        store.save(Lsn(1), b"one").unwrap();
        store.save(Lsn(2), b"two").unwrap();
        // A version this code does not know.
        let mut newer = header(1, b"one");
        newer[4..8].copy_from_slice(&2u32.to_le_bytes());
        let crc = crc32c(&newer[..28]);
        newer[28..32].copy_from_slice(&crc.to_le_bytes());
        dir.open(&snapshot_name(1))
            .unwrap()
            .write_at(0, &newer)
            .unwrap();
        assert!(matches!(store.check(Lsn(1)), Err(StoreError::Corrupt(_))));
        // A payload over the limit.
        store.set_max_bytes(2);
        assert!(matches!(store.check(Lsn(2)), Err(StoreError::Corrupt(_))));
        assert_eq!(store.held(), vec![Lsn(1), Lsn(2)]);
        assert!(!store.is_failed());
        store.set_max_bytes(DEFAULT_MAX_SNAPSHOT_BYTES);
        assert!(store.check(Lsn(2)).unwrap());
    }

    #[test]
    fn a_check_that_cannot_read_the_snapshot_stops_the_store() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::new(dir.clone()).unwrap();
        store.save(Lsn(1), b"one").unwrap();
        store.save(Lsn(2), b"two").unwrap();
        disk.fail_next_reads_in("s", 1);
        assert!(matches!(store.check(Lsn(1)), Err(StoreError::Io(_))));
        assert!(store.is_failed());
        assert_eq!(disk.stats().failed_reads, 1);
        assert_eq!(store.held(), vec![Lsn(1), Lsn(2)]);
        // Asked again, it does not read again.
        let before = disk.stats();
        assert!(matches!(store.check(Lsn(1)), Err(StoreError::Io(_))));
        assert!(matches!(store.check(Lsn(2)), Err(StoreError::Io(_))));
        assert_eq!(
            disk.stats(),
            before,
            "a stopped store leaves the disk alone"
        );
        drop(store);
        let mut store = FileSnapshotStore::new(dir).unwrap();
        assert_eq!(store.held(), vec![Lsn(1), Lsn(2)]);
        assert!(store.check(Lsn(1)).unwrap());
    }

    #[test]
    fn a_save_after_the_store_is_opened_again_leaves_a_snapshot_below_it_that_reads_back() {
        let disk = disk();
        let dir = disk.dir("s");
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        store.save(Lsn(10), b"ten").unwrap();
        store.save(Lsn(20), b"twenty").unwrap();
        drop(store);
        // The newer decays where it lies, and a new process opens the store:
        // nothing has read either file since.
        assert!(disk.corrupt("s", &snapshot_name(20), 34, 0x08));
        let mut store = FileSnapshotStore::open(dir.clone(), 2).unwrap();
        assert_eq!(store.held(), vec![Lsn(10), Lsn(20)]);
        store.save(Lsn(30), b"thirty").unwrap();
        // The one at 10, the last that read back before the save, is still
        // there to fall back on: the damaged file did not make room for the
        // new one at its cost.
        assert_eq!(
            FileSnapshotStore::read_intact(&*dir).unwrap(),
            vec![(Lsn(10), b"ten".to_vec()), (Lsn(30), b"thirty".to_vec())]
        );
        // So when the new one decays too, there is still one to start from.
        assert!(disk.corrupt("s", &snapshot_name(30), 34, 0x08));
        drop(store);
        let mut store = FileSnapshotStore::open(dir, 2).unwrap();
        assert_eq!(store.latest().unwrap(), Some((Lsn(10), b"ten".to_vec())));
    }

    #[test]
    fn a_snapshot_refused_by_its_header_is_read_again_at_each_save_until_enough_count_above_it() {
        let disk = disk();
        // Three snapshots, the newest over the limit of the store opened
        // next, whose first save leaves it and does not count it: the one
        // at 10 stays below the three that count.
        let opened_again = |name: &str| {
            let dir = disk.dir(name);
            let mut store = FileSnapshotStore::open(dir.clone(), 3).unwrap();
            store.save(Lsn(10), b"ten").unwrap();
            store.save(Lsn(20), b"twenty").unwrap();
            store.save(Lsn(30), &[3; 100]).unwrap();
            drop(store);
            let mut store = FileSnapshotStore::open(dir.clone(), 3).unwrap();
            store.set_max_bytes(50);
            store.save(Lsn(40), b"forty").unwrap();
            assert_eq!(names(&dir), [10, 20, 30, 40].map(snapshot_name));
            (dir, store)
        };
        // While fewer than three count above it, it stays and still does
        // not count; once three do, it goes with the one below it.
        let (dir, mut store) = opened_again("s");
        store.save(Lsn(50), b"fifty").unwrap();
        assert_eq!(names(&dir), [20, 30, 40, 50].map(snapshot_name));
        store.save(Lsn(60), b"sixty").unwrap();
        assert_eq!(names(&dir), [40, 50, 60].map(snapshot_name));
        // The next save reads its header again: under a limit it is not
        // over, it reads back whole and counts, and the two below it go.
        let (dir, mut store) = opened_again("t");
        store.set_max_bytes(DEFAULT_MAX_SNAPSHOT_BYTES);
        store.save(Lsn(50), b"fifty").unwrap();
        assert_eq!(names(&dir), [30, 40, 50].map(snapshot_name));
    }
}
