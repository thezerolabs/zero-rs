//! The snapshots of a world: files of the real snapshot store on the
//! simulated disk.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_core::{Lsn, SnapshotStore, StoreError};
use zr_io::SimDisk;
use zr_store::FileSnapshotStore;

#[derive(Default)]
struct Counts {
    saved: AtomicU64,
    failed: AtomicU64,
}

/// The snapshot files of a world, and what can be done to them.
///
/// The replica saves its snapshots with the [`FileSnapshotStore`] that runs
/// in production, in the directory [`SNAP_DIR`](crate::SNAP_DIR) of the
/// world's disk (under the world's own directory, for a world made with
/// [`World::on_disk`](crate::World::on_disk)), and each recovery opens the
/// store there again. A crash does to those files
/// what it does to the log: a removal that was not synced can come back.
///
/// What else can go wrong is switched on by hand: a save can be made to
/// fail, and the newest snapshot can be lost or damaged, so that a recovery
/// has to start from the one before it.
///
/// Clones look at the same files.
#[derive(Clone)]
pub struct SnapshotFiles {
    disk: SimDisk,
    /// The directory of the disk the files are in.
    dir: String,
    counts: Arc<Counts>,
}

impl SnapshotFiles {
    pub(crate) fn new(disk: SimDisk, dir: String) -> SnapshotFiles {
        SnapshotFiles {
            disk,
            dir,
            counts: Arc::default(),
        }
    }

    /// Opens the store, as a process does when it starts, with its saves
    /// counted.
    pub(crate) fn open(&self) -> Result<Box<dyn SnapshotStore>, StoreError> {
        let store = FileSnapshotStore::new(self.disk.dir(&self.dir))?;
        Ok(Box::new(Counted {
            store,
            counts: self.counts.clone(),
        }))
    }

    /// Opens the store together with the snapshot positions currently held on
    /// disk (oldest first).
    pub(crate) fn open_with_held(&self) -> Result<(Box<dyn SnapshotStore>, Vec<Lsn>), StoreError> {
        let store = FileSnapshotStore::new(self.disk.dir(&self.dir))?;
        let held = store.held();
        Ok((
            Box::new(Counted {
                store,
                counts: self.counts.clone(),
            }),
            held,
        ))
    }

    /// Makes the next `n` saves that reach the disk fail at the sync of
    /// their file. The store stops after such a failure, as it does after
    /// any, and refuses every save until a recovery opens it again.
    pub fn fail_next_saves(&self, n: u32) {
        self.disk.fail_next_syncs_in(&self.dir, n);
    }

    /// Removes the file of the newest snapshot that reads back intact, as
    /// if it had gone missing, and syncs the directory so that a crash does
    /// not bring it back. Returns the position it was taken at.
    ///
    /// The log is kept only from the snapshot before the newest one, so this
    /// is survivable once between two saves, and only if recovery follows
    /// before the running replica saves again. Use it right before a crash or
    /// a restart.
    pub fn lose_newest(&self) -> Option<Lsn> {
        let (lsn, _) = self.intact().ok()?.pop()?;
        let dir = self.disk.dir(&self.dir);
        // The simulator's own doing, which the disk's faults leave alone.
        self.disk.undisturbed(|| {
            dir.remove(&FileSnapshotStore::file_name(lsn)).ok()?;
            dir.sync().ok()
        })?;
        Some(lsn)
    }

    /// Removes the listed snapshot files from this store and syncs the
    /// directory. Used when a replica discards stale snapshots that lie past a
    /// committed incarnation boundary while leaving valid older snapshots
    /// intact.
    pub(crate) fn remove_lsns(&self, lsns: &[Lsn]) {
        if lsns.is_empty() {
            return;
        }
        let dir = self.disk.dir(&self.dir);
        self.disk.undisturbed(|| {
            for &lsn in lsns {
                let _ = dir.remove(&FileSnapshotStore::file_name(lsn));
            }
            let _ = dir.sync();
        });
    }

    /// Saves raw snapshot bytes at `lsn` directly into this store, for
    /// directed tests that plant a snapshot past an incarnation boundary.
    pub(crate) fn save_raw(&self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        let mut store = self.open()?;
        store.save(lsn, bytes)
    }

    /// Flips one bit in the middle of the file of the newest snapshot that
    /// reads back intact, so that it no longer does. Returns the position it
    /// was taken at. The same caution applies as for
    /// [`SnapshotFiles::lose_newest`].
    pub fn damage_newest(&self) -> Option<Lsn> {
        let (lsn, _) = self.intact().ok()?.pop()?;
        let name = FileSnapshotStore::file_name(lsn);
        let len = self.disk.read_file(&self.dir, &name)?.len() as u64;
        self.disk
            .corrupt(&self.dir, &name, len / 2, 0x10)
            .then_some(lsn)
    }

    /// The snapshots whose files read back intact, oldest first, each with
    /// the position it was taken at. This includes an old one that a crash
    /// brought back. Nothing on the disk is changed.
    pub fn intact(&self) -> Result<Vec<(Lsn, Vec<u8>)>, StoreError> {
        let dir = self.disk.dir(&self.dir);
        self.disk
            .undisturbed(|| FileSnapshotStore::read_intact(&*dir))
    }

    /// The number of saves that succeeded.
    pub fn saved(&self) -> u64 {
        self.counts.saved.load(Ordering::Relaxed)
    }

    /// The number of saves that failed at the disk and stopped the store. A
    /// save refused because the store had stopped already is not counted.
    pub fn failed(&self) -> u64 {
        self.counts.failed.load(Ordering::Relaxed)
    }
}

/// The real store, with its saves counted.
struct Counted {
    store: FileSnapshotStore,
    counts: Arc<Counts>,
}

impl SnapshotStore for Counted {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        let stopped = self.store.is_failed();
        let saved = self.store.save(lsn, bytes);
        let count = match &saved {
            Ok(()) => Some(&self.counts.saved),
            Err(_) if !stopped && self.store.is_failed() => Some(&self.counts.failed),
            Err(_) => None,
        };
        if let Some(count) = count {
            count.fetch_add(1, Ordering::Relaxed);
        }
        saved
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        self.store.latest()
    }

    // Passed on, so that a start names the snapshots the disk damaged when
    // they leave records in neither a snapshot nor the log.
    fn latest_for(&mut self, first: Lsn) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        self.store.latest_for(first)
    }

    // Passed on, so that a world's replica has a snapshot read back before
    // the log is released up to it, as it does in production.
    fn check(&mut self, lsn: Lsn) -> Result<bool, StoreError> {
        self.store.check(lsn)
    }
}
