//! The seam between the front of the store (the journal and the table in
//! memory) and the store that stands behind them.
//!
//! The front takes every commit: it writes the journal, changes the table
//! and answers. When the table is full it is frozen and handed over with
//! [`Back::install`], together with the view's position and the number of
//! the last journal record it holds. The back makes the set its own in one
//! atomic durable step, by work the front asks for a slice at a time
//! ([`Back::step`]); once [`Back::position`] names the set, the front lets
//! go of the frozen table and of the journal behind it. Nothing in the seam
//! speaks of files, pages or runs: runs of sorted blocks, a tree of pages
//! and a map kept in memory stand behind it alike. Nor does it speak of
//! views: a back is an ordered store of keys and values that belongs to a
//! partition and has a name.

use std::ops::Bound;
use std::sync::Arc;

use zr_core::{Lsn, PartitionId, StoreError};
use zr_io::Dir;

use super::manifest::MAX_LEVELS;
use super::run::RunCheckCounts;
use super::table::{Change, Table};
use crate::util::le_u64;

/// A place in the journal: a record of one life of the view.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct JournalMark {
    /// The life of the view: 1 when it is made, one more each time it is
    /// put back from a backup, so that a record of an older life is told
    /// from a newer one with the same number.
    pub epoch: u64,
    /// The number of the record, from 1; 0 before the first.
    pub seq: u64,
}

/// The size of a [`JournalMark`] where a store keeps one.
pub(crate) const JOURNAL_MARK_BYTES: usize = 16;

impl JournalMark {
    /// The mark as a store keeps it beside its position: the epoch and
    /// then the number of the record, 8 bytes each, little-endian. The
    /// encoding is fixed: what one version of a store wrote, every later
    /// one reads.
    pub(crate) fn to_bytes(self) -> [u8; JOURNAL_MARK_BYTES] {
        let mut bytes = [0; JOURNAL_MARK_BYTES];
        bytes[..8].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[8..].copy_from_slice(&self.seq.to_le_bytes());
        bytes
    }

    /// The mark that `bytes` hold. Every 16 bytes are a mark.
    pub(crate) fn from_bytes(bytes: [u8; JOURNAL_MARK_BYTES]) -> JournalMark {
        JournalMark {
            epoch: le_u64(&bytes, 0),
            seq: le_u64(&bytes, 8),
        }
    }
}

/// What a store is, which the back records when the store is made and
/// checks at every open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The partition the store belongs to.
    pub partition: PartitionId,
    /// Its name: for a view, the name of the projection that fills it.
    pub name: String,
    /// The application's version of what fills it; empty is not compared.
    pub app_version: String,
    /// The cluster the store belongs to, 0 outside a replica group.
    pub cluster: u64,
    /// What the owner declares of itself, a bit each. Recorded, and never
    /// compared: an open records the value it is given.
    pub declared: u8,
}

/// The work a back performed during a step and what it still owes afterward.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Owed {
    /// Estimated work still owed in bytes; 0 when nothing is owed.
    pub bytes: u64,
    /// Exact bytes of work (read plus written) performed in this step.
    pub spent: u64,
}

/// Figures of a back, for health and for measurements.
///
/// The count of entries and their size are estimates. A back that keeps
/// what it holds in several sorted files counts a key once for each file
/// that has an entry for it, a delete mark included, until a merge brings
/// them together; to count exactly it would have to read everything.
/// Nothing is to be decided by them but how full a store is. A position is
/// not a figure: [`Back::position`] is exact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BackStats {
    /// The entries it holds durably; an estimate.
    pub entries: u64,
    /// Their size, an entry counting as 8 bytes, its key and its value; an
    /// estimate.
    pub bytes: u64,
    /// The sets of changes it has made durable since it was opened.
    pub installs: u64,
    /// Number of durable runs currently held in each level (`0..MAX_LEVELS`).
    pub level_runs: [u64; MAX_LEVELS as usize],
    /// Total on-disk bytes held by durable runs in each level (`0..MAX_LEVELS`).
    pub level_bytes: [u64; MAX_LEVELS as usize],
    /// Completed rewriting merge jobs since open.
    pub merges: u64,
    /// Completed manifest-only level promotions since open.
    pub moves: u64,
    /// Cumulative run bytes read by merge jobs since open.
    pub work_read_bytes: u64,
    /// Cumulative run bytes written by flushes and merges since open.
    pub work_written_bytes: u64,
    /// Estimated work bytes currently owed by the back.
    pub owed_bytes: u64,
    /// Exact bytes currently held in the block cache across both shares.
    pub cache_bytes: u64,
    /// Exact bytes currently held in the metadata cache share (top, filter, index).
    pub cache_meta_bytes: u64,
    /// Exact bytes currently held in the data cache share.
    pub cache_data_bytes: u64,
    /// Highest total block cache bytes observed since open.
    pub peak_cache_bytes: u64,
    /// Block cache lookups satisfied without disk I/O.
    pub cache_hits: u64,
    /// Block cache lookups that missed and read from disk.
    pub cache_misses: u64,
    /// Metadata blocks evicted for capacity by other metadata blocks.
    pub cache_meta_evictions: u64,
    /// Data blocks evicted for capacity by data blocks or metadata reclamation.
    pub cache_data_evictions: u64,
    /// Blocks not admitted because caching is disabled or the block exceeded its share.
    pub cache_bypasses: u64,
    /// Per-run point-lookup probes rejected as absent by a Bloom filter.
    pub filter_rejects: u64,
    /// Point lookups that performed more than one sorted-run disk read.
    pub multi_read_lookups: u64,
    /// Open sorted-run file handles currently retained in the handle cache.
    pub open_files: u64,
    /// Open sorted-run file handles evicted to stay within `open_files`.
    pub open_file_evictions: u64,
}

/// The batch of the log that holds a position: where a backup taken at
/// that position stands in the log's chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogAnchor {
    /// The position of the batch's first record.
    pub first: Lsn,
    /// How many records it holds.
    pub count: u32,
    /// Its chain hash.
    pub chain_hash: u64,
}

impl LogAnchor {
    /// Returns `true` when this anchor describes a non-empty batch containing
    /// `position`.
    #[inline]
    pub fn contains(&self, position: Lsn) -> bool {
        position
            .0
            .checked_sub(self.first.0)
            .is_some_and(|delta| delta < u64::from(self.count))
    }
}

/// Where a backup stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BackupInfo {
    /// Every change up to this position is in the backup.
    pub position: Lsn,
    /// Every journal record up to this one is in the backup.
    pub mark: JournalMark,
    /// Manifest generation recorded by the backup (`0` for non-manifest backs).
    pub generation: u64,
    /// Number of sorted run files included in the backup (`0` for non-run backs).
    pub runs: u64,
}

/// What found damage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FoundBy {
    /// The journal, read at open.
    Journal,
    /// The back, at its own open.
    Open,
    /// A lookup of a key.
    Lookup,
    /// A scan.
    Scan,
    /// The back's own work: making a set of changes its own, a merge.
    Step,
    /// A check of everything the back holds.
    Check,
    /// A backup, which found the back's mark of the journal naming a
    /// record the journal never held.
    Backup,
}

impl FoundBy {
    /// The words for it in an error's text.
    pub(crate) fn words(self) -> &'static str {
        match self {
            FoundBy::Journal => "the reading of the journal",
            FoundBy::Open => "the opening of the store behind the journal",
            FoundBy::Lookup => "a lookup",
            FoundBy::Scan => "a scan",
            FoundBy::Step => "the work of the store behind the journal",
            FoundBy::Check => "a check",
            FoundBy::Backup => "a backup",
        }
    }
}

/// Damage: stored data that fails its checks where a torn write cannot be
/// the cause. It says where, so that the front can record it before it
/// answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Damage {
    /// What found it.
    pub found_by: FoundBy,
    /// The file: for the journal, the number of the segment. For a backup,
    /// the record of the journal the back's mark names.
    pub file: u64,
    /// The unit of the file where it was found. For a backup, the epoch the
    /// back's mark names.
    pub unit: u64,
    /// The first position of the changes the file holds, where it is known.
    /// A file may hold changes from a wide span of positions: one that
    /// many sets were merged into holds all of theirs. The two positions
    /// say which changes are in doubt, not where in the file the damage
    /// lies; the unit says that.
    pub first: Lsn,
    /// The last position of the changes the file holds; 0 where the two
    /// are not known.
    pub last: Lsn,
    /// The checksum that was expected, where one was compared.
    pub expected: u32,
    /// The checksum that was found; equal to the one expected where none
    /// was compared.
    pub found: u32,
}

/// An error of the back or of the journal.
#[derive(Debug)]
pub(crate) enum BackError {
    /// The call failed and nothing is known to be damaged.
    Store(StoreError),
    /// Stored data is damaged, here.
    Damage(Damage),
}

impl From<StoreError> for BackError {
    fn from(e: StoreError) -> BackError {
        BackError::Store(e)
    }
}

impl From<std::io::Error> for BackError {
    fn from(e: std::io::Error) -> BackError {
        BackError::Store(StoreError::Io(e))
    }
}

/// A key and what a back holds for it: a value, or `None` for a delete
/// mark.
pub(crate) type Entry<'a> = (&'a [u8], Option<&'a [u8]>);

/// The changes of a range of keys, in key order.
pub(crate) trait ChangeIter {
    /// The next key and what the back holds for it, or `None` at the end.
    /// Both are good until the next call.
    fn next(&mut self) -> Result<Option<Entry<'_>>, BackError>;
}

/// What stands behind the journal and the table: an ordered store of keys
/// and values.
pub(crate) trait Back: Send {
    /// What a back of this kind needs to be opened, beside the directory
    /// and the identity.
    type Settings
    where
        Self: Sized;

    /// Opens the back kept in `dir`, making it if it is not there. Checks
    /// what it recorded when it was made against `identity`, and reads no
    /// data.
    fn open(
        dir: Arc<dyn Dir>,
        identity: &Identity,
        settings: &Self::Settings,
    ) -> Result<Self, BackError>
    where
        Self: Sized;

    /// Every change up to this position, and every journal record up to
    /// this mark, is in the back, durably.
    ///
    /// It may move between any two calls, not only in [`Back::step`] or
    /// [`Back::wait`]: a back may make a set durable by work of its own on
    /// another thread. The front looks at it before it hands a set on, lets
    /// go of the set it names, and never hands a set on while one is owed.
    fn position(&self) -> (Lsn, JournalMark);

    /// Takes a sorted set of changes that ends at `upto` and at journal
    /// record `mark`. The back holds all of it and names both as its
    /// position in one atomic durable step, or none of it. The work is done
    /// by [`Back::step`]. Refused, with nothing taken, while
    /// [`Back::ready`] is false.
    fn install(
        &mut self,
        changes: Arc<Table>,
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<(), BackError>;

    /// Does at most `budget` bytes of the work that is owed and says what
    /// is still owed. Never waits for a sync of its own.
    ///
    /// A write or a sync of the back's own that fails is returned from the
    /// call that saw it and never tried again: the back has stopped, it
    /// refuses every later `install`, `step` and `wait`, and its position
    /// stays the last one it made durable before.
    fn step(&mut self, budget: u64) -> Result<Owed, BackError>;

    /// Whether [`Back::install`] would take a set now: false while an
    /// install is owed or while the back is at a bound of its own. Like
    /// [`Back::position`], it may change between any two calls. The front
    /// hands a set on only when this is true and no set is owed, which it
    /// knows by `position`, not by this.
    fn ready(&self) -> bool;

    /// Does owed work, waiting where it must, until [`Back::ready`] is
    /// true and [`Back::position`] names the set that was owed. The front
    /// calls it only at its own hard bound. It may report no room on the
    /// disk only when it has left the back able to be asked again, and it
    /// may have made the owed set durable before it did.
    fn wait(&mut self) -> Result<(), BackError>;

    /// The back as it is now, for readers. Later steps do not change what
    /// it shows.
    fn version(&self) -> Arc<dyn BackVersion>;

    /// Puts a consistent set of what the back holds durably into `to` and
    /// syncs it, and says where the set stands. `anchor` is the log's batch
    /// at that position, where the caller has it. A backup that fails
    /// leaves the back as it was, and nothing of what it wrote in `to`
    /// reads as a backup: what `to` held before is as it was. Retrying into
    /// a `to` that holds a partial/failed attempt overwrites it once whole;
    /// manifest-backed stores refuse to overwrite an already-complete backup
    /// of a different generation so an interrupted copy cannot clobber the
    /// prior backup's `BACKUP` record.
    fn backup(&self, to: &dyn Dir, anchor: Option<LogAnchor>) -> Result<BackupInfo, BackError>;

    /// Links a consistent set of the back's durable files into
    /// `backup-<generation>/` inside the view's own directory, writes and
    /// syncs the `BACKUP` record carrying `replica` and `anchor`, then links
    /// and syncs the manifest and clears older complete backups.
    fn backup_linked(
        &self,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupInfo, BackError> {
        let _ = (replica, anchor);
        Err(StoreError::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "this backend does not support hard-linked backups",
        ))
        .into())
    }

    /// Copies a consistent set of the back's durable files into `to` along
    /// with a `BACKUP` record carrying `replica` and `anchor`.
    fn backup_copy(
        &self,
        to: &dyn Dir,
        replica: u64,
        anchor: Option<LogAnchor>,
    ) -> Result<BackupInfo, BackError> {
        let _ = replica;
        self.backup(to, anchor)
    }

    /// Current durable manifest generation, if this back keeps manifests on disk.
    fn manifest_generation(&self) -> Option<u64> {
        None
    }

    /// Figures for health and for measurements.
    fn stats(&self) -> BackStats;

    /// Removes retired files whose versions are no longer held by any reader.
    fn reap(&mut self) -> Result<(), BackError> {
        Ok(())
    }

    /// Whether the back has stopped after an unrecoverable write or sync failure.
    fn is_stopped(&self) -> bool {
        false
    }

    /// Whether [`Back::open`] initialized a brand-new empty store in `dir`.
    fn created_fresh(&self) -> bool {
        false
    }

    /// Fixed on-disk unit size recorded by the back, if any.
    ///
    /// Used when opening the journal so a store created with a larger write
    /// unit can be reopened on a directory whose write unit is smaller.
    fn unit_bytes(&self) -> Option<usize> {
        None
    }
}

/// A back as it was at one moment.
pub(crate) trait BackVersion: Send + Sync {
    /// Every change up to this position is in it.
    fn position(&self) -> Lsn;

    /// What it holds for `key`. A back that is the last word on a key
    /// never answers with a delete mark.
    fn get(&self, key: &[u8]) -> Result<Option<Change>, BackError>;

    /// The changes with keys between `from` and `to`, in key order.
    fn range(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Box<dyn ChangeIter + '_>;

    /// The number of parts [`BackVersion::check`] goes over.
    fn parts(&self) -> usize;

    /// Reads all of part `part` and checks it; says where the first
    /// damage is.
    fn check(&self, part: usize) -> Result<(), BackError>;

    /// Reads and verifies all of part `part` outside any cache, accumulating
    /// exact read counts into `counts` even if an error is encountered partway
    /// through.
    fn check_counted(&self, part: usize, counts: &mut RunCheckCounts) -> Result<(), BackError> {
        let _ = counts;
        self.check(part)
    }

    /// Display file name and numeric file identifier of `part` for check reports.
    fn part_file(&self, part: usize) -> (String, u64) {
        (format!("part-{part}"), part as u64 + 1)
    }

    /// Manifest generation that produced this version, if manifest-backed.
    fn manifest_generation(&self) -> Option<u64> {
        None
    }

    /// Journal mark recorded by this version's manifest, if manifest-backed.
    fn journal_mark(&self) -> Option<JournalMark> {
        None
    }

    /// On-disk storage unit size in bytes recorded by this version, if any.
    fn unit_bytes(&self) -> Option<usize> {
        None
    }

    /// Journal secret (64-bit) recorded by this version's manifest, if any.
    fn journal_secret(&self) -> Option<u64> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_journal_mark_is_kept_as_its_epoch_and_then_its_record_number_in_sixteen_bytes() {
        let mark = JournalMark {
            epoch: 0x0102_0304_0506_0708,
            seq: 0x1112_1314_1516_1718,
        };
        assert_eq!(
            mark.to_bytes(),
            [
                0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13,
                0x12, 0x11
            ]
        );
        for mark in [
            mark,
            JournalMark { epoch: 1, seq: 0 },
            JournalMark {
                epoch: u64::MAX,
                seq: u64::MAX,
            },
        ] {
            assert_eq!(JournalMark::from_bytes(mark.to_bytes()), mark);
        }
    }
}
