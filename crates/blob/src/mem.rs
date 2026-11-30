//! An in-memory blob store, for tests and for running without a disk.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use sha2::{Digest, Sha256};
use zr_core::{BlobRef, BlobStore, BlobWriteId, StoreError};

use crate::file::{BlobConfig, MAX_BLOB_BYTES};

struct Blobs {
    config: BlobConfig,
    stored: HashMap<BlobRef, Vec<u8>>,
    writes: BTreeMap<u64, Vec<u8>>,
    next_id: u64,
}

/// A [`BlobStore`] that keeps its blobs in memory.
///
/// It is a handle onto shared state: a clone refers to the same store. A
/// test can hand one clone to the code under test and keep another to look
/// at what was stored, and handing out a new clone stands for opening the
/// same store again. Writes in progress belong to the shared state too, so
/// they are not abandoned when a clone is dropped.
///
/// It follows the rules of the file-backed store: the same limits apply,
/// and a write that would pass the size limit is refused and abandoned.
#[derive(Clone)]
pub struct MemBlobStore {
    state: Arc<Mutex<Blobs>>,
}

impl Default for MemBlobStore {
    fn default() -> MemBlobStore {
        MemBlobStore::new()
    }
}

impl MemBlobStore {
    /// An empty store with the default [`BlobConfig`].
    pub fn new() -> MemBlobStore {
        MemBlobStore::build(BlobConfig::default())
    }

    /// An empty store with the given limits. The limits must be ones
    /// [`FileBlobStore::open`](crate::FileBlobStore::open) accepts, or this
    /// returns [`StoreError::Invalid`].
    pub fn with_config(config: BlobConfig) -> Result<MemBlobStore, StoreError> {
        config.check()?;
        Ok(MemBlobStore::build(config))
    }

    fn build(config: BlobConfig) -> MemBlobStore {
        MemBlobStore {
            state: Arc::new(Mutex::new(Blobs {
                config,
                stored: HashMap::new(),
                writes: BTreeMap::new(),
                next_id: 1,
            })),
        }
    }

    /// The number of blobs stored.
    pub fn len(&self) -> usize {
        self.lock().stored.len()
    }

    /// Whether no blob is stored.
    pub fn is_empty(&self) -> bool {
        self.lock().stored.is_empty()
    }

    /// The names of the blobs stored, in no particular order.
    pub fn refs(&self) -> Vec<BlobRef> {
        self.lock().stored.keys().copied().collect()
    }

    /// The whole content of a stored blob.
    pub fn get(&self, blob: &BlobRef) -> Option<Vec<u8>> {
        self.lock().stored.get(blob).cloned()
    }

    /// The number of writes begun and neither finished nor aborted.
    pub fn open_writes(&self) -> usize {
        self.lock().writes.len()
    }

    fn lock(&self) -> MutexGuard<'_, Blobs> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn unknown(id: BlobWriteId) -> StoreError {
    StoreError::Invalid(format!("no blob write {} is in progress", id.0))
}

impl BlobStore for MemBlobStore {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        let mut state = self.lock();
        if state.writes.len() >= state.config.max_open_writes {
            return Err(StoreError::Invalid(format!(
                "{} blob writes are already in progress, the limit",
                state.writes.len()
            )));
        }
        let id = state.next_id;
        state.next_id += 1;
        state.writes.insert(id, Vec::new());
        Ok(BlobWriteId(id))
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        let mut state = self.lock();
        let max = state.config.max_blob.min(MAX_BLOB_BYTES);
        let Some(content) = state.writes.get_mut(&id.0) else {
            return Err(unknown(id));
        };
        if content.len() as u64 + data.len() as u64 > max {
            state.writes.remove(&id.0);
            return Err(StoreError::Invalid(format!(
                "the blob would pass the limit of {max} bytes; the write is abandoned"
            )));
        }
        content.extend_from_slice(data);
        Ok(())
    }

    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        let mut state = self.lock();
        let Some(content) = state.writes.remove(&id.0) else {
            return Err(unknown(id));
        };
        let blob = BlobRef {
            hash: Sha256::digest(&content).into(),
            len: content.len() as u64,
        };
        state.stored.entry(blob).or_insert(content);
        Ok(blob)
    }

    fn abort(&mut self, id: BlobWriteId) {
        self.lock().writes.remove(&id.0);
    }

    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        Ok(self.lock().stored.contains_key(blob))
    }

    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        let state = self.lock();
        let Some(content) = state.stored.get(blob) else {
            return Err(StoreError::NotFound);
        };
        let start = offset.min(content.len() as u64) as usize;
        let n = buf.len().min(content.len() - start);
        buf[..n].copy_from_slice(&content[start..start + n]);
        Ok(n)
    }

    /// A clone, unless the store has as many clones as it allows writes in
    /// progress: then `None`, as the file-backed store does, so that each
    /// handle can have a write in progress at the same time.
    fn share(&self) -> Option<Box<dyn BlobStore>> {
        let state = self.lock();
        if Arc::strong_count(&self.state) >= state.config.max_open_writes {
            return None;
        }
        Some(Box::new(self.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_the_store() {
        let mut store = MemBlobStore::new();
        let watcher = store.clone();
        assert!(watcher.is_empty());
        let id = store.begin().unwrap();
        store.write(id, b"hello ").unwrap();
        assert_eq!(watcher.open_writes(), 1);
        // A second handle can carry on with the same write.
        let mut other = watcher.clone();
        other.write(id, b"world").unwrap();
        let blob = other.finish(id).unwrap();
        assert_eq!(blob.len, 11);
        assert_eq!(watcher.len(), 1);
        assert_eq!(watcher.refs(), vec![blob]);
        assert_eq!(watcher.get(&blob), Some(b"hello world".to_vec()));
        assert_eq!(watcher.open_writes(), 0);
        let mut buf = [0u8; 5];
        assert_eq!(store.read(&blob, 6, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"world");
        assert_eq!(store.read(&blob, 11, &mut buf).unwrap(), 0);
    }

    #[test]
    fn limits_are_enforced() {
        let config = BlobConfig {
            max_blob: 8,
            max_open_writes: 2,
        };
        let mut store = MemBlobStore::with_config(config).unwrap();
        let first = store.begin().unwrap();
        let second = store.begin().unwrap();
        assert!(matches!(store.begin(), Err(StoreError::Invalid(_))));
        store.write(first, b"12345678").unwrap();
        assert!(matches!(
            store.write(second, b"123456789"),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(store.finish(second), Err(StoreError::Invalid(_))));
        assert_eq!(store.open_writes(), 1);
        assert_eq!(store.finish(first).unwrap().len, 8);
        assert!(
            MemBlobStore::with_config(BlobConfig {
                max_blob: 8,
                max_open_writes: 0,
            })
            .is_err()
        );
    }

    #[test]
    fn a_store_gives_as_many_handles_as_writes_it_allows_at_once() {
        let config = BlobConfig {
            max_blob: 8,
            max_open_writes: 2,
        };
        let store = MemBlobStore::with_config(config).unwrap();
        let mut other = store.share().expect("a second handle");
        assert!(
            store.share().is_none(),
            "two handles for two writes at once"
        );
        let id = other.begin().unwrap();
        other.write(id, b"abc").unwrap();
        let blob = other.finish(id).unwrap();
        assert_eq!(store.get(&blob), Some(b"abc".to_vec()));
        drop(other);
        assert!(
            store.share().is_some(),
            "a dropped handle makes room for another"
        );
    }

    #[test]
    fn an_unknown_blob_is_not_found() {
        let store = MemBlobStore::new();
        let blob = BlobRef {
            hash: [1; 32],
            len: 4,
        };
        assert!(!store.contains(&blob).unwrap());
        assert!(matches!(
            store.read(&blob, 0, &mut [0u8; 4]),
            Err(StoreError::NotFound)
        ));
    }
}
