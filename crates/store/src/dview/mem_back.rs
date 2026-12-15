//! A back kept in memory, for the tests of the front.
//!
//! What it holds durably lives in a [`MemBackDisk`], which a test keeps
//! while it drops the store and opens it again, as a disk keeps its files
//! across a crash. A set of changes handed to the back lives in the back
//! itself until its steps have made it durable, so a store dropped before
//! that loses the set and keeps the journal that holds it.

use std::collections::BTreeMap;
use std::fmt;
use std::mem;
use std::ops::Bound;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use zr_base::crc32c;
use zr_core::{Lsn, StoreError};
use zr_io::Dir;

use super::back::{
    Back, BackError, BackStats, BackVersion, BackupInfo, ChangeIter, Damage, Entry, FoundBy,
    Identity, JOURNAL_MARK_BYTES, JournalMark, LogAnchor, Owed,
};
use super::table::{Change, Table, entry_size};
use super::under_test::BackUnderTest;
use super::{DiskViewConfig, DiskViewStore};
use crate::util::{le_u32, le_u64, read_full};

/// The name of the one file a backup of a back kept in memory is.
const BACKUP_NAME: &str = "back";
/// The name a backup is written under before it is given its own.
const BACKUP_TMP: &str = "back.tmp";
const BACKUP_MAGIC: [u8; 4] = *b"ZRVM";
/// The bytes of a backup before its entries: the magic, the position, the
/// journal mark, the anchor and the number of entries.
const BACKUP_FIXED: usize = 4 + 8 + JOURNAL_MARK_BYTES + 20 + 8;

type Entries = BTreeMap<Vec<u8>, Vec<u8>>;

/// What a back kept in memory is opened with.
pub(crate) struct MemBackSettings {
    /// The secret the journal in front of the back is sealed under, which
    /// the back keeps from the moment it is made.
    pub secret: u64,
    /// Where its durable half lives.
    pub disk: MemBackDisk,
}

/// What was recorded when the back was made.
#[derive(Debug)]
struct Made {
    identity: Identity,
    secret: u64,
}

#[derive(Debug)]
struct Durable {
    made: Option<Made>,
    entries: Arc<Entries>,
    /// The sum of the sizes of the entries.
    bytes: u64,
    position: Lsn,
    /// The journal mark that goes with the position, in the bytes a store
    /// on disk keeps it in.
    mark: [u8; JOURNAL_MARK_BYTES],
    /// The calls of `step` an install takes to become durable.
    steps: u32,
    /// While set, steps do nothing.
    held: bool,
    /// The calls of `wait` that are blocked.
    waiting: u32,
    /// The key whose entry reads as damaged, if one does.
    spoiled: Option<Vec<u8>>,
    /// Whether opening finds damage.
    spoiled_open: bool,
    /// Whether the next step that would make a set of changes durable
    /// fails, and if so whether the set reaches the disk all the same.
    failing: Option<bool>,
    /// Whether the next wait reports no room once it has made the set it
    /// owes durable.
    full_after_wait: bool,
    /// The bytes the next backup writes before it fails, if it is to.
    failing_backup: Option<usize>,
    /// Whether the next backup says it stands at a record of the journal
    /// it does not hold.
    misplaced_backup: bool,
}

impl Durable {
    /// The journal mark that goes with the position.
    fn mark(&self) -> JournalMark {
        JournalMark::from_bytes(self.mark)
    }

    /// The damage whoever reads the entry of `key` finds, or, with no key,
    /// whoever reads everything: an error if an entry is spoiled and it is
    /// that one. It is reported as a block of a file would be, in file 1,
    /// at the unit that is the entry's place among the keys.
    fn damage(&self, key: Option<&[u8]>, found_by: FoundBy) -> Result<(), BackError> {
        let Some(spoiled) = self.spoiled.as_deref() else {
            return Ok(());
        };
        if key.is_some_and(|key| key != spoiled) {
            return Ok(());
        }
        let below = (Bound::Unbounded, Bound::Excluded(spoiled));
        let unit = self.entries.range::<[u8], _>(below).count() as u64;
        let expected = self.entries.get(spoiled).map_or(0, |value| crc32c(value));
        Err(BackError::Damage(Damage {
            found_by,
            file: 1,
            unit,
            first: Lsn(0),
            last: self.position,
            expected,
            found: !expected,
        }))
    }
}

/// The durable half of a back kept in memory: what a store over it finds
/// again when it is opened after a crash.
///
/// It stands in for the store on disk behind the journal while that store
/// is not built, so that the front (the journal, the table in memory, the
/// bounds, open and the readers) can be tested against crashes. A test
/// makes one, opens a [`DiskViewStore`](super::DiskViewStore) over it, and
/// keeps it while it crashes the disk and opens the store again. Changes
/// that reached it before the crash are there; a set of changes that was
/// handed over and not yet made durable is gone, as it would be on a disk.
///
/// Clones share the same memory.
#[derive(Clone)]
pub struct MemBackDisk {
    inner: Arc<(Mutex<Durable>, Condvar)>,
}

impl fmt::Debug for MemBackDisk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemBackDisk").finish_non_exhaustive()
    }
}

impl Default for MemBackDisk {
    fn default() -> MemBackDisk {
        MemBackDisk::new()
    }
}

impl MemBackDisk {
    /// An empty one. A set of changes handed to a back over it becomes
    /// durable at the first step after it.
    pub fn new() -> MemBackDisk {
        MemBackDisk::taking(1)
    }

    /// An empty one over which a set of changes becomes durable at the
    /// `steps`-th step after it was handed over; at the first if `steps`
    /// is 0.
    pub fn taking(steps: u32) -> MemBackDisk {
        let durable = Durable {
            made: None,
            entries: Arc::new(Entries::new()),
            bytes: 0,
            position: Lsn(0),
            mark: JournalMark { epoch: 0, seq: 0 }.to_bytes(),
            steps: steps.max(1),
            held: false,
            waiting: 0,
            spoiled: None,
            spoiled_open: false,
            failing: None,
            full_after_wait: false,
            failing_backup: None,
            misplaced_backup: false,
        };
        MemBackDisk {
            inner: Arc::new((Mutex::new(durable), Condvar::new())),
        }
    }

    /// The journal secret the back recorded when it was made, if it was.
    pub(crate) fn made_secret(&self) -> Option<u64> {
        self.lock().made.as_ref().map(|made| made.secret)
    }

    fn lock(&self) -> MutexGuard<'_, Durable> {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Returns once the back is not held.
    fn wait_released(&self) {
        let mut durable = self.lock();
        durable.waiting += 1;
        while durable.held {
            durable = self
                .inner
                .1
                .wait(durable)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        durable.waiting -= 1;
    }
}

impl BackUnderTest for MemBackDisk {
    fn taking(steps: u32) -> MemBackDisk {
        MemBackDisk::taking(steps)
    }

    fn open_store(
        &self,
        dir: Arc<dyn Dir>,
        config: DiskViewConfig,
    ) -> Result<DiskViewStore, StoreError> {
        DiskViewStore::open(dir, config, self)
    }

    fn hold(&self) {
        self.lock().held = true;
    }

    fn release(&self) {
        self.lock().held = false;
        self.inner.1.notify_all();
    }

    fn waiting(&self) -> bool {
        self.lock().waiting > 0
    }

    fn position(&self) -> Lsn {
        self.lock().position
    }

    fn spoil(&self, key: &[u8]) {
        self.lock().spoiled = Some(key.to_vec());
    }

    fn spoil_open(&self) {
        self.lock().spoiled_open = true;
    }

    fn fail_next_step(&self, kept: bool) {
        self.lock().failing = Some(kept);
    }

    fn full_after_wait(&self) {
        self.lock().full_after_wait = true;
    }

    fn fail_backup_after(&self, bytes: usize) {
        self.lock().failing_backup = Some(bytes);
    }

    fn misplace_next_backup(&self) {
        self.lock().misplaced_backup = true;
    }

    fn backup_in(to: &dyn Dir) -> Option<Lsn> {
        let file = to.open(BACKUP_NAME).ok()?;
        let len = usize::try_from(file.len().ok()?).ok()?;
        let mut bytes = vec![0u8; len];
        if !read_full(&*file, 0, &mut bytes).ok()? || len < BACKUP_FIXED + 4 {
            return None;
        }
        let (body, crc) = bytes.split_at(len - 4);
        let whole = body[..4] == BACKUP_MAGIC && le_u32(crc, 0) == crc32c(body);
        whole.then(|| Lsn(le_u64(body, 4)))
    }
}

/// A set of changes handed over and not yet durable.
struct Pending {
    changes: Arc<Table>,
    upto: Lsn,
    mark: JournalMark,
    steps_left: u32,
}

/// The back kept in memory.
pub(crate) struct MemBack {
    disk: MemBackDisk,
    pending: Option<Pending>,
    version: Arc<MemVersion>,
    /// The last position this back made durable, or found when it was
    /// opened.
    position: (Lsn, JournalMark),
    /// Whether a step failed as a sync does: nothing is tried again.
    stopped: bool,
    installs: u64,
}

impl MemBack {
    /// What is durable, as readers see it.
    fn durable_version(disk: &MemBackDisk, durable: &Durable) -> Arc<MemVersion> {
        Arc::new(MemVersion {
            disk: disk.clone(),
            entries: Arc::clone(&durable.entries),
            position: durable.position,
        })
    }
}

impl MemBack {
    /// The entries, the position and the mark change together: the one
    /// atomic step of an install.
    fn make_durable(durable: &mut Durable, pending: &Pending) {
        let mut entries = Entries::clone(&durable.entries);
        let mut bytes = durable.bytes;
        for (key, change) in pending.changes.range(Bound::Unbounded) {
            let old = match change {
                Change::Put(value) => {
                    bytes += entry_size(key.len(), value.len());
                    entries.insert(key.to_vec(), value.clone())
                }
                Change::Delete => entries.remove(key),
            };
            if let Some(old) = old {
                bytes -= entry_size(key.len(), old.len());
            }
        }
        durable.entries = Arc::new(entries);
        durable.bytes = bytes;
        durable.position = pending.upto;
        durable.mark = pending.mark.to_bytes();
    }

    /// Refuses every call that would do work once the back has stopped.
    fn refuse_stopped(&self) -> Result<(), BackError> {
        if self.stopped {
            return Err(StoreError::Io(std::io::Error::other(
                "the back kept in memory stopped after a sync that failed and must be opened \
                 again",
            ))
            .into());
        }
        Ok(())
    }
}

impl Back for MemBack {
    type Settings = MemBackSettings;

    /// The directory is not used: the back is in `settings.disk`.
    fn open(
        _dir: Arc<dyn Dir>,
        identity: &Identity,
        settings: &MemBackSettings,
    ) -> Result<MemBack, BackError> {
        let disk = settings.disk.clone();
        let (version, position) = {
            let mut durable = disk.lock();
            if durable.spoiled_open {
                return Err(BackError::Damage(Damage {
                    found_by: FoundBy::Open,
                    file: 0,
                    unit: 0,
                    first: Lsn(0),
                    last: durable.position,
                    expected: 0,
                    found: 0,
                }));
            }
            match &mut durable.made {
                None => {
                    durable.made = Some(Made {
                        identity: identity.clone(),
                        secret: settings.secret,
                    });
                    durable.mark = JournalMark { epoch: 1, seq: 0 }.to_bytes();
                }
                Some(made) => {
                    let was = &made.identity;
                    let same = was.partition == identity.partition
                        && was.name == identity.name
                        && was.cluster == identity.cluster
                        && (was.app_version.is_empty()
                            || identity.app_version.is_empty()
                            || was.app_version == identity.app_version);
                    if !same {
                        return Err(StoreError::Invalid(format!(
                            "the store was made as {was:?} and is opened as {identity:?}"
                        ))
                        .into());
                    }
                    if made.secret != settings.secret {
                        return Err(StoreError::Invalid(
                            "the store was made with another journal secret".into(),
                        )
                        .into());
                    }
                    // What the owner declares of itself may change.
                    made.identity.declared = identity.declared;
                }
            }
            (
                MemBack::durable_version(&disk, &durable),
                (durable.position, durable.mark()),
            )
        };
        Ok(MemBack {
            disk,
            pending: None,
            version,
            position,
            stopped: false,
            installs: 0,
        })
    }

    fn position(&self) -> (Lsn, JournalMark) {
        self.position
    }

    fn install(
        &mut self,
        changes: Arc<Table>,
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<(), BackError> {
        self.refuse_stopped()?;
        if self.pending.is_some() {
            return Err(StoreError::Invalid(
                "the back was handed a set of changes while it owes the one before".into(),
            )
            .into());
        }
        let durable = self.disk.lock();
        let epoch = durable.mark().epoch;
        if mark.epoch != epoch {
            return Err(StoreError::Invalid(format!(
                "the back was handed changes of epoch {} of the journal and is in epoch {epoch}",
                mark.epoch
            ))
            .into());
        }
        self.pending = Some(Pending {
            changes,
            upto,
            mark,
            steps_left: durable.steps,
        });
        Ok(())
    }

    fn step(&mut self, _budget: u64) -> Result<Owed, BackError> {
        self.refuse_stopped()?;
        let Some(pending) = &mut self.pending else {
            return Ok(Owed::default());
        };
        let mut durable = self.disk.lock();
        if !durable.held {
            pending.steps_left = pending.steps_left.saturating_sub(1);
        }
        if durable.held || pending.steps_left > 0 {
            return Ok(Owed {
                bytes: pending.changes.bytes(),
                spent: 0,
            });
        }
        // Making the set its own reads what the back holds.
        durable.damage(None, FoundBy::Step)?;
        if let Some(kept) = durable.failing.take() {
            // A sync that failed: the set may have reached the disk or
            // not, and this back does not find out. It keeps the position
            // it had and does nothing more.
            if kept {
                MemBack::make_durable(&mut durable, pending);
            }
            self.stopped = true;
            return Err(StoreError::Io(std::io::Error::other(
                "a sync of the back kept in memory was made to fail",
            ))
            .into());
        }
        MemBack::make_durable(&mut durable, pending);
        self.version = MemBack::durable_version(&self.disk, &durable);
        self.position = (pending.upto, pending.mark);
        drop(durable);
        self.installs += 1;
        self.pending = None;
        Ok(Owed::default())
    }

    fn ready(&self) -> bool {
        self.pending.is_none() && !self.stopped
    }

    fn wait(&mut self) -> Result<(), BackError> {
        self.refuse_stopped()?;
        while self.pending.is_some() {
            self.disk.wait_released();
            self.step(u64::MAX)?;
        }
        if mem::take(&mut self.disk.lock().full_after_wait) {
            return Err(StoreError::Full(
                "the back kept in memory was made to find no room after it made its set durable"
                    .into(),
            )
            .into());
        }
        Ok(())
    }

    fn version(&self) -> Arc<dyn BackVersion> {
        Arc::clone(&self.version) as Arc<dyn BackVersion>
    }

    /// One file, `back`, written whole as `back.tmp`, synced and renamed:
    /// the magic `ZRVM`, the position, the journal mark in its 16 bytes
    /// (the epoch and the number of the record), the anchor in 20 bytes
    /// (its three fields, zeros where there is none), the number of
    /// entries, each entry as the lengths of its key and value
    /// and then both, and the CRC-32C of all of it.
    fn backup(&self, to: &dyn Dir, anchor: Option<LogAnchor>) -> Result<BackupInfo, BackError> {
        let (bytes, info) = {
            let durable = self.disk.lock();
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&BACKUP_MAGIC);
            bytes.extend_from_slice(&durable.position.0.to_le_bytes());
            bytes.extend_from_slice(&durable.mark);
            let anchor = anchor.unwrap_or(LogAnchor {
                first: Lsn(0),
                count: 0,
                chain_hash: 0,
            });
            bytes.extend_from_slice(&anchor.first.0.to_le_bytes());
            bytes.extend_from_slice(&anchor.count.to_le_bytes());
            bytes.extend_from_slice(&anchor.chain_hash.to_le_bytes());
            bytes.extend_from_slice(&(durable.entries.len() as u64).to_le_bytes());
            for (key, value) in durable.entries.iter() {
                bytes.extend_from_slice(&(key.len() as u32).to_le_bytes());
                bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
                bytes.extend_from_slice(key);
                bytes.extend_from_slice(value);
            }
            let crc = crc32c(&bytes);
            bytes.extend_from_slice(&crc.to_le_bytes());
            let info = BackupInfo {
                position: durable.position,
                mark: durable.mark(),
                generation: 0,
                runs: 0,
            };
            (bytes, info)
        };
        let (failing, misplaced) = {
            let mut durable = self.disk.lock();
            (
                durable.failing_backup.take(),
                mem::take(&mut durable.misplaced_backup),
            )
        };
        let info = if misplaced {
            BackupInfo {
                mark: JournalMark {
                    seq: info.mark.seq + 1_000_000,
                    ..info.mark
                },
                ..info
            }
        } else {
            info
        };
        // A backup is written whole under another name and only then given
        // its own: what a backup that failed left is never read as one, and
        // the next backup into the same directory replaces it.
        if to.exists(BACKUP_TMP)? {
            to.remove(BACKUP_TMP)?;
        }
        let mut file = to.create(BACKUP_TMP)?;
        if let Some(written) = failing {
            file.write_at(0, &bytes[..written.min(bytes.len())])?;
            return Err(StoreError::Io(std::io::Error::other(
                "a write of a backup of the back kept in memory was made to fail part of the way \
                 through",
            ))
            .into());
        }
        file.write_at(0, &bytes)?;
        file.sync()?;
        drop(file);
        to.rename(BACKUP_TMP, BACKUP_NAME)?;
        to.sync()?;
        Ok(info)
    }

    fn stats(&self) -> BackStats {
        let durable = self.disk.lock();
        BackStats {
            entries: durable.entries.len() as u64,
            bytes: durable.bytes,
            installs: self.installs,
            owed_bytes: self.pending.as_ref().map_or(0, |p| p.changes.bytes()),
            ..BackStats::default()
        }
    }

    fn is_stopped(&self) -> bool {
        self.stopped
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        upto: Lsn,
        mark: JournalMark,
    ) -> Result<bool, BackError> {
        self.refuse_stopped()?;
        if self.pending.is_some() {
            return Err(StoreError::Invalid(
                "the back was asked to replace its contents while it owes a set of changes".into(),
            )
            .into());
        }
        let mut durable = self.disk.lock();
        durable.damage(None, FoundBy::Step)?;
        if let Some(kept) = durable.failing.take() {
            if kept {
                let mut next = Entries::new();
                let mut bytes = 0u64;
                for (k, v) in entries {
                    let prev = next.insert(k.clone(), v.clone());
                    if let Some(old) = prev {
                        bytes = bytes.saturating_sub(super::table::entry_size(k.len(), old.len()));
                    }
                    bytes = bytes.saturating_add(super::table::entry_size(k.len(), v.len()));
                }
                durable.entries = Arc::new(next);
                durable.bytes = bytes;
                durable.position = upto;
                durable.mark = mark.to_bytes();
            }
            self.stopped = true;
            return Err(StoreError::Io(std::io::Error::other(
                "a sync of the back kept in memory was made to fail",
            ))
            .into());
        }
        let mut next = Entries::new();
        let mut bytes = 0u64;
        for (k, v) in entries {
            let prev = next.insert(k.clone(), v.clone());
            if let Some(old) = prev {
                bytes = bytes.saturating_sub(super::table::entry_size(k.len(), old.len()));
            }
            bytes = bytes.saturating_add(super::table::entry_size(k.len(), v.len()));
        }
        durable.entries = Arc::new(next);
        durable.bytes = bytes;
        durable.position = upto;
        durable.mark = mark.to_bytes();
        self.version = MemBack::durable_version(&self.disk, &durable);
        self.position = (upto, mark);
        drop(durable);
        self.installs += 1;
        Ok(true)
    }
}

/// What a back kept in memory held durably at one moment.
struct MemVersion {
    disk: MemBackDisk,
    entries: Arc<Entries>,
    position: Lsn,
}

impl BackVersion for MemVersion {
    fn position(&self) -> Lsn {
        self.position
    }

    fn get(&self, key: &[u8]) -> Result<Option<Change>, BackError> {
        self.disk.lock().damage(Some(key), FoundBy::Lookup)?;
        Ok(self
            .entries
            .get(key)
            .map(|value| Change::Put(value.clone())))
    }

    fn range(&self, from: Bound<&[u8]>, to: Bound<&[u8]>) -> Box<dyn ChangeIter + '_> {
        // A map refuses a range that ends before it begins.
        let empty = match (from, to) {
            (Bound::Included(a), Bound::Included(b)) => a > b,
            (Bound::Included(a) | Bound::Excluded(a), Bound::Excluded(b))
            | (Bound::Excluded(a), Bound::Included(b)) => a >= b,
            _ => false,
        };
        let inner = (!empty).then(|| self.entries.range::<[u8], _>((from, to)));
        Box::new(MemIter {
            inner,
            disk: &self.disk,
        })
    }

    fn parts(&self) -> usize {
        1
    }

    fn check(&self, _part: usize) -> Result<(), BackError> {
        self.disk.lock().damage(None, FoundBy::Check)
    }
}

struct MemIter<'a> {
    inner: Option<std::collections::btree_map::Range<'a, Vec<u8>, Vec<u8>>>,
    disk: &'a MemBackDisk,
}

impl ChangeIter for MemIter<'_> {
    fn next(&mut self) -> Result<Option<Entry<'_>>, BackError> {
        let Some((key, value)) = self.inner.as_mut().and_then(Iterator::next) else {
            return Ok(None);
        };
        self.disk.lock().damage(Some(key), FoundBy::Scan)?;
        Ok(Some((&key[..], Some(&value[..]))))
    }
}
