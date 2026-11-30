//! Snapshots kept on the simulated side.

use std::io;
use std::sync::{Arc, Mutex};

use zr_base::crc32c;
use zr_core::{Lsn, SnapshotStore, StoreError};

use crate::tap::lock;

/// How many intact snapshots the store keeps.
const KEPT: usize = 2;

struct Kept {
    lsn: Lsn,
    bytes: Vec<u8>,
    /// The checksum taken when it was saved.
    crc: u32,
}

impl Kept {
    fn intact(&self) -> bool {
        crc32c(&self.bytes) == self.crc
    }
}

#[derive(Default)]
struct Inner {
    /// Oldest first.
    kept: Vec<Kept>,
    fail_saves: u32,
    saved: u64,
    failed: u64,
}

/// A snapshot store in memory that keeps the two newest snapshots.
///
/// A snapshot counts as saved only once `save` has returned: a save that
/// fails leaves nothing behind, and a crash of the simulated disk never
/// takes a saved snapshot away. What can go wrong is switched on by hand: a
/// save can be made to fail, and the newest snapshot can be lost or damaged
/// so that recovery has to start from the one before it.
///
/// Clones share the same store, which is how a snapshot outlives the engine
/// that took it.
#[derive(Clone, Default)]
pub struct SimSnapshots {
    inner: Arc<Mutex<Inner>>,
}

impl SimSnapshots {
    /// An empty store.
    pub fn new() -> SimSnapshots {
        SimSnapshots::default()
    }

    /// Makes the next `n` saves fail.
    pub fn fail_next_saves(&self, n: u32) {
        lock(&self.inner).fail_saves = n;
    }

    /// Removes the newest snapshot, as if its file had gone missing. Returns
    /// the position it was taken at.
    ///
    /// The log is kept only from the snapshot before the newest one, so this
    /// is survivable once between two saves, and only if recovery follows
    /// before the running replica saves again. Use it right before a crash or
    /// a restart.
    pub fn lose_newest(&self) -> Option<Lsn> {
        lock(&self.inner).kept.pop().map(|k| k.lsn)
    }

    /// Flips one bit in the newest snapshot, so that it no longer reads back
    /// intact. Returns the position it was taken at. The same caution
    /// applies as for [`SimSnapshots::lose_newest`].
    pub fn damage_newest(&self) -> Option<Lsn> {
        let mut inner = lock(&self.inner);
        let newest = inner.kept.last_mut()?;
        let middle = newest.bytes.len() / 2;
        match newest.bytes.get_mut(middle) {
            Some(byte) => *byte ^= 0x10,
            // An empty snapshot has no byte to flip; its checksum is spoiled
            // instead.
            None => newest.crc ^= 1,
        }
        Some(newest.lsn)
    }

    /// The snapshots that read back intact, oldest first, each with the
    /// position it was taken at.
    pub fn intact(&self) -> Vec<(Lsn, Vec<u8>)> {
        let inner = lock(&self.inner);
        inner
            .kept
            .iter()
            .filter(|k| k.intact())
            .map(|k| (k.lsn, k.bytes.clone()))
            .collect()
    }

    /// The number of saves that succeeded.
    pub fn saved(&self) -> u64 {
        lock(&self.inner).saved
    }

    /// The number of saves that failed.
    pub fn failed(&self) -> u64 {
        lock(&self.inner).failed
    }
}

impl SnapshotStore for SimSnapshots {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        let mut inner = lock(&self.inner);
        if inner.fail_saves > 0 {
            inner.fail_saves -= 1;
            inner.failed += 1;
            return Err(StoreError::Io(io::Error::other(
                "simulated snapshot failure",
            )));
        }
        // A damaged snapshot is of no use, and must not push out the intact
        // one before it.
        inner.kept.retain(Kept::intact);
        inner.kept.push(Kept {
            lsn,
            bytes: bytes.to_vec(),
            crc: crc32c(bytes),
        });
        let extra = inner.kept.len().saturating_sub(KEPT);
        inner.kept.drain(..extra);
        inner.saved += 1;
        Ok(())
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        let mut inner = lock(&self.inner);
        // What does not read back intact is thrown away, as a store on disk
        // would remove a file that fails its checksum.
        inner.kept.retain(Kept::intact);
        Ok(inner.kept.last().map(|k| (k.lsn, k.bytes.clone())))
    }
}
