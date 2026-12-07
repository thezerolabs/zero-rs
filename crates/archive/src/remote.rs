//! Optional second-copy backend abstraction (such as an object store) and an
//! in-memory implementation for deterministic tests.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use zr_core::{Lsn, PartitionId};

use crate::error::ArchiveError;
use crate::format::{Digest, hex_digest};

/// Content- and position-addressed key naming one immutable segment in a
/// [`SecondCopy`] store.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecondCopyKey {
    /// Partition identifier.
    pub partition: PartitionId,
    /// First record [`Lsn`] in the segment.
    pub first_lsn: Lsn,
    /// SHA-256 digest of the closed segment.
    pub digest: Digest,
}

impl SecondCopyKey {
    /// Formats the canonical object name:
    /// `p{partition:06}/seg-{first_lsn:020}-{digest_hex}.zra`.
    pub fn object_name(&self) -> String {
        format!(
            "p{:06}/seg-{:020}-{}.zra",
            self.partition,
            self.first_lsn.0,
            hex_digest(&self.digest)
        )
    }
}

/// External immutable store holding verified second copies of closed segments.
///
/// Because every replica produces byte-identical segments with identical
/// SHA-256 digests, [`SecondCopy::put`] may be called idempotently by any
/// member for the same [`SecondCopyKey`].
pub trait SecondCopy: Send + Sync {
    /// Stores the complete bytes of a closed segment under `key`.
    fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError>;

    /// Reads back the complete bytes stored under `key`.
    fn get(&self, key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError>;

    /// Returns `true` if an object is currently stored under `key`.
    fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError>;
}

/// Thread-safe in-memory [`SecondCopy`] store keyed by
/// [`SecondCopyKey::object_name`].
#[derive(Debug, Default)]
pub struct MemSecondCopy {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MemSecondCopy {
    /// Creates an empty in-memory second copy store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored segment objects.
    pub fn len(&self) -> usize {
        self.lock_unpoisoned().len()
    }

    /// Returns `true` when no segments are stored.
    pub fn is_empty(&self) -> bool {
        self.lock_unpoisoned().is_empty()
    }

    /// Returns the total byte count across all stored objects.
    pub fn total_bytes(&self) -> u64 {
        self.lock_unpoisoned()
            .values()
            .fold(0u64, |acc, v| acc.saturating_add(v.len() as u64))
    }

    /// Removes the object stored under `key`, returning `true` if it existed.
    pub fn remove(&self, key: &SecondCopyKey) -> bool {
        self.lock_unpoisoned().remove(&key.object_name()).is_some()
    }

    fn lock(&self) -> Result<MutexGuard<'_, BTreeMap<String, Vec<u8>>>, ArchiveError> {
        self.objects
            .lock()
            .map_err(|_| ArchiveError::SecondCopy("in-memory second copy lock poisoned".into()))
    }

    fn lock_unpoisoned(&self) -> MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        match self.objects.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl SecondCopy for MemSecondCopy {
    fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError> {
        let mut map = self.lock()?;
        map.insert(key.object_name(), bytes.to_vec());
        Ok(())
    }

    fn get(&self, key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
        let name = key.object_name();
        let map = self.lock()?;
        map.get(&name)
            .cloned()
            .ok_or_else(|| ArchiveError::SecondCopy(format!("object not found: {name}")))
    }

    fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError> {
        let map = self.lock()?;
        Ok(map.contains_key(&key.object_name()))
    }
}
