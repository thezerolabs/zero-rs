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
//! and a map kept in memory stand behind it alike.

use std::ops::Bound;
use std::sync::Arc;

use zr_core::{Lsn, PartitionId, StoreError};
use zr_io::Dir;

use super::mem_back::MemBackDisk;
use super::table::{Change, Table};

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

/// What a view is, which the back records when the view is made and checks
/// at every open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The partition the view belongs to.
    pub partition: PartitionId,
    /// The name of the projection that fills it.
    pub projection: String,
    /// The application's version of the projection; empty is not compared.
    pub app_version: String,
    /// The cluster the view belongs to, 0 outside a replica group.
    pub cluster: u64,
    /// The declaration that the projection reads the view only through its
    /// step. Recorded, and not compared at open.
    pub reads_only_through_step: bool,
}

/// What the back needs of the store's settings.
#[derive(Clone, Debug)]
pub(crate) struct BackSettings {
    /// The secret of the view, which the back keeps from the moment the
    /// view is made.
    pub secret: u64,
    /// For a back kept in memory: where its durable half lives.
    pub memory: MemBackDisk,
}

/// The work a back still owes after a step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Owed {
    /// In bytes; 0 when nothing is owed.
    pub bytes: u64,
}

/// Figures of a back, for health and for measurements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BackStats {
    /// The entries it holds durably.
    pub entries: u64,
    /// Their size, an entry counting as 8 bytes, its key and its value.
    pub bytes: u64,
    /// The sets of changes it has made durable since it was opened.
    pub installs: u64,
}

/// The batch of the log that holds a position: where a backup taken at
/// that position stands in the log's chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LogAnchor {
    /// The position of the batch's first record.
    pub first: Lsn,
    /// How many records it holds.
    pub count: u32,
    /// Its chain hash.
    pub chain_hash: u64,
}

/// Where a backup stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BackupInfo {
    /// Every change up to this position is in the backup.
    pub position: Lsn,
    /// Every journal record up to this one is in the backup.
    pub mark: JournalMark,
}

/// What found damage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FoundBy {
    /// The journal, read at open.
    Journal,
}

impl FoundBy {
    /// The words for it in an error's text.
    pub(crate) fn words(self) -> &'static str {
        match self {
            FoundBy::Journal => "the reading of the journal",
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
    /// The file: for the journal, the number of the segment.
    pub file: u64,
    /// The unit of the file where it was found.
    pub unit: u64,
    /// The first position of the changes the file holds, where it is known.
    pub first: Lsn,
    /// The last position of the changes the file holds, where it is known.
    pub last: Lsn,
    /// The checksum that was expected, where one was compared.
    pub expected: u32,
    /// The checksum that was found, where one was compared.
    pub found: u32,
}

impl Damage {
    /// The text of the error for this damage.
    pub(crate) fn text(&self) -> String {
        format!(
            "the view is damaged: {} found it in file {} at unit {} (changes from position {} to {}; checksum {:08x} expected, {:08x} found); repair is the operator's",
            self.found_by.words(),
            self.file,
            self.unit,
            self.first,
            self.last,
            self.expected,
            self.found,
        )
    }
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
    /// Opens the back kept in `dir`, making it if it is not there. Checks
    /// what it recorded when the view was made against `identity` and the
    /// secret, and reads no data.
    fn open(
        dir: Arc<dyn Dir>,
        identity: &Identity,
        settings: &BackSettings,
    ) -> Result<Self, BackError>
    where
        Self: Sized;

    /// Every change up to this position, and every journal record up to
    /// this mark, is in the back, durably.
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
    fn step(&mut self, budget: u64) -> Result<Owed, BackError>;

    /// Whether [`Back::install`] would take a set now: false while an
    /// install is owed or while the back is at a bound of its own.
    fn ready(&self) -> bool;

    /// Does owed work, waiting where it must, until [`Back::ready`] is
    /// true. The front calls it only at its own hard bound.
    fn wait(&mut self) -> Result<(), BackError>;

    /// The back as it is now, for readers. Later steps do not change what
    /// it shows.
    fn version(&self) -> Arc<dyn BackVersion>;

    /// Puts a consistent set of what the back holds durably into `to` and
    /// syncs it, and says where the set stands. `anchor` is the log's batch
    /// at that position, where the caller has it.
    fn backup(&self, to: &dyn Dir, anchor: Option<LogAnchor>) -> Result<BackupInfo, BackError>;

    /// Figures for health and for measurements.
    fn stats(&self) -> BackStats;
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
}
