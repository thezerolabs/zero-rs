//! In-memory snapshot and view stores, for tests and for running without a
//! disk.
//!
//! Both are handles onto shared state: a clone refers to the same store. A
//! test can hand one clone to the code under test and keep another to look
//! at what was stored, and handing out a new clone stands for opening the
//! same store again. Nothing here survives the process.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{Lsn, SnapshotStore, StoreError, ViewBatch, ViewReader, ViewStore};

use crate::snapshot::DEFAULT_KEEP;

struct Snapshots {
    keep: usize,
    held: BTreeMap<u64, Vec<u8>>,
    saves: u64,
}

/// A [`SnapshotStore`] that keeps its snapshots in memory.
///
/// Clones share the same snapshots. It follows the rules of the file-backed
/// store: a position below the newest snapshot held is refused, the same
/// position replaces, and only the newest few snapshots are kept.
#[derive(Clone)]
pub struct MemSnapshotStore {
    state: Arc<Mutex<Snapshots>>,
}

impl Default for MemSnapshotStore {
    fn default() -> MemSnapshotStore {
        MemSnapshotStore::new()
    }
}

impl MemSnapshotStore {
    /// An empty store that keeps the newest two snapshots.
    pub fn new() -> MemSnapshotStore {
        MemSnapshotStore::with_keep(DEFAULT_KEEP)
    }

    /// An empty store that keeps the newest `keep` snapshots. A `keep` of
    /// zero is treated as one.
    pub fn with_keep(keep: usize) -> MemSnapshotStore {
        MemSnapshotStore {
            state: Arc::new(Mutex::new(Snapshots {
                keep: keep.max(1),
                held: BTreeMap::new(),
                saves: 0,
            })),
        }
    }

    /// The positions of the snapshots held, oldest first.
    pub fn held(&self) -> Vec<Lsn> {
        self.lock().held.keys().map(|&lsn| Lsn(lsn)).collect()
    }

    /// The snapshot held at `lsn`, if any.
    pub fn get(&self, lsn: Lsn) -> Option<Vec<u8>> {
        self.lock().held.get(&lsn.0).cloned()
    }

    /// The number of saves that have succeeded.
    pub fn saves(&self) -> u64 {
        self.lock().saves
    }

    fn lock(&self) -> MutexGuard<'_, Snapshots> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl SnapshotStore for MemSnapshotStore {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        let mut state = self.lock();
        if let Some((&newest, _)) = state.held.last_key_value()
            && lsn.0 < newest
        {
            return Err(StoreError::Invalid(format!(
                "a snapshot at {lsn} is older than the newest one held, at {newest}"
            )));
        }
        state.held.insert(lsn.0, bytes.to_vec());
        state.saves += 1;
        while state.held.len() > state.keep {
            state.held.pop_first();
        }
        Ok(())
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        let state = self.lock();
        Ok(state
            .held
            .last_key_value()
            .map(|(&lsn, bytes)| (Lsn(lsn), bytes.clone())))
    }
}

#[derive(Default)]
struct View {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: u64,
    commits: u64,
}

/// A [`ViewStore`] that keeps its entries in memory.
///
/// Clones share the same entries. A commit applies its puts, then its
/// deletes, then moves the checkpoint, all under one lock, so no reader
/// sees part of a batch. A checkpoint below the current one is refused.
#[derive(Clone, Default)]
pub struct MemViewStore {
    state: Arc<Mutex<View>>,
}

impl MemViewStore {
    /// An empty store with checkpoint zero.
    pub fn new() -> MemViewStore {
        MemViewStore::default()
    }

    /// A copy of every entry, in key order.
    pub fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let state = self.lock();
        state
            .entries
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether the view has no entries.
    pub fn is_empty(&self) -> bool {
        self.lock().entries.is_empty()
    }

    /// The number of commits that have succeeded, empty ones included.
    pub fn commits(&self) -> u64 {
        self.lock().commits
    }

    fn lock(&self) -> MutexGuard<'_, View> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl ViewStore for MemViewStore {
    fn checkpoint(&self) -> Lsn {
        Lsn(self.lock().checkpoint)
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        let mut state = self.lock();
        if checkpoint.0 < state.checkpoint {
            return Err(StoreError::Invalid(format!(
                "a commit at checkpoint {checkpoint} is behind the current checkpoint {}",
                state.checkpoint
            )));
        }
        for (key, value) in &batch.puts {
            state.entries.insert(key.clone(), value.clone());
        }
        for key in &batch.deletes {
            state.entries.remove(key);
        }
        state.checkpoint = checkpoint.0;
        state.commits += 1;
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.lock().entries.get(key).cloned())
    }

    /// Visits the entries with `prefix` as they were when the scan began.
    /// The entries are copied out first, so `visit` may use the store.
    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        let found: Vec<(Vec<u8>, Vec<u8>)> = {
            let state = self.lock();
            let from = (Bound::Included(prefix), Bound::Unbounded);
            let found: Vec<(Vec<u8>, Vec<u8>)> = state
                .entries
                .range::<[u8], _>(from)
                .take_while(|(key, _)| key.starts_with(prefix))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            #[cfg(test)]
            holds::record(
                found.len(),
                found
                    .iter()
                    .map(|(key, value)| key.len() + value.len())
                    .sum(),
            );
            found
        };
        for (key, value) in &found {
            if !visit(key, value) {
                break;
            }
        }
        Ok(())
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        Some(Arc::new(MemViewReader(self.clone())))
    }
}

/// Reads a [`MemViewStore`] from other threads. It is a clone of the store,
/// and a commit holds the store's lock only while it changes the map.
struct MemViewReader(MemViewStore);

impl ViewReader for MemViewReader {
    fn checkpoint(&self) -> Lsn {
        ViewStore::checkpoint(&self.0)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        ViewStore::get(&self.0, key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        ViewStore::scan(&self.0, prefix, visit)
    }
}

/// What a scan copied each time it held the store's lock, kept for the tests
/// of the thread that scanned.
#[cfg(test)]
mod holds {
    use std::cell::RefCell;

    /// The entries copied in one hold of the lock, and the bytes of their
    /// keys and values.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct Hold {
        pub(super) entries: usize,
        pub(super) bytes: usize,
    }

    thread_local! {
        static HOLDS: RefCell<Vec<Hold>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record(entries: usize, bytes: usize) {
        HOLDS.with_borrow_mut(|holds| holds.push(Hold { entries, bytes }));
    }

    /// The holds recorded on this thread since the last call.
    pub(super) fn take() -> Vec<Hold> {
        HOLDS.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_clones_share_the_store() {
        let mut store = MemSnapshotStore::new();
        let watcher = store.clone();
        assert_eq!(store.latest().unwrap(), None);
        store.save(Lsn(4), b"four").unwrap();
        store.save(Lsn(9), b"nine").unwrap();
        store.save(Lsn(12), b"twelve").unwrap();
        assert_eq!(watcher.held(), vec![Lsn(9), Lsn(12)]);
        assert_eq!(watcher.get(Lsn(9)), Some(b"nine".to_vec()));
        assert_eq!(watcher.get(Lsn(4)), None);
        assert_eq!(watcher.saves(), 3);
        let mut reopened = watcher.clone();
        assert_eq!(
            reopened.latest().unwrap(),
            Some((Lsn(12), b"twelve".to_vec()))
        );
    }

    #[test]
    fn snapshot_positions_do_not_go_back() {
        let mut store = MemSnapshotStore::with_keep(0);
        store.save(Lsn(5), b"five").unwrap();
        assert!(matches!(
            store.save(Lsn(4), b"four"),
            Err(StoreError::Invalid(_))
        ));
        store.save(Lsn(5), b"five again").unwrap();
        assert_eq!(store.held(), vec![Lsn(5)]);
        assert_eq!(
            store.latest().unwrap(),
            Some((Lsn(5), b"five again".to_vec()))
        );
        store.save(Lsn(6), b"six").unwrap();
        assert_eq!(store.held(), vec![Lsn(6)], "a keep of zero keeps one");
    }

    #[test]
    fn view_clones_share_the_store() {
        let mut store = MemViewStore::new();
        let watcher = store.clone();
        assert!(watcher.is_empty());
        let mut batch = ViewBatch::new();
        batch.put("a", "1");
        batch.put("b", "2");
        batch.put("b", "3");
        batch.put("c", "4");
        batch.delete("c");
        store.commit(&batch, Lsn(7)).unwrap();
        assert_eq!(watcher.checkpoint(), Lsn(7));
        assert_eq!(watcher.len(), 2);
        assert_eq!(watcher.commits(), 1);
        assert_eq!(
            watcher.entries(),
            vec![
                (b"a".to_vec(), b"1".to_vec()),
                (b"b".to_vec(), b"3".to_vec())
            ]
        );
        assert!(matches!(
            store.commit(&ViewBatch::new(), Lsn(6)),
            Err(StoreError::Invalid(_))
        ));
        assert_eq!(watcher.commits(), 1);
    }

    #[test]
    fn a_view_scan_may_use_the_store() {
        let mut store = MemViewStore::new();
        let mut batch = ViewBatch::new();
        batch.put("p/1", "one");
        batch.put("p/2", "two");
        batch.put("q", "other");
        store.commit(&batch, Lsn(1)).unwrap();
        let mut seen = Vec::new();
        store
            .scan(b"p/", &mut |key, value| {
                assert_eq!(store.get(key).unwrap().as_deref(), Some(value));
                seen.push(key.to_vec());
                true
            })
            .unwrap();
        assert_eq!(seen, vec![b"p/1".to_vec(), b"p/2".to_vec()]);
    }

    #[test]
    fn a_scan_copies_one_page_at_most_each_time_it_holds_the_lock() {
        const PAGE: usize = 64 * 1024;
        let key = |i: u64| {
            let mut key = b"p/".to_vec();
            key.extend_from_slice(&i.to_be_bytes());
            key.resize(32, b'k');
            key
        };
        // 100,000 entries under one prefix, of the sizes of a view's load:
        // a key of 32 bytes and a value of 200. Three of them are larger
        // than a page, and there are entries on either side of the prefix.
        let mut store = MemViewStore::new();
        let mut batch = ViewBatch::new();
        batch.put("o", "before the prefix");
        batch.put("q", "after it");
        for i in 0..100_000 {
            batch.put(key(i), vec![b'v'; 200]);
        }
        let large = [0, 50_000, 99_999];
        for i in large {
            batch.put(key(i), vec![b'l'; PAGE + 1]);
        }
        store.commit(&batch, Lsn(1)).unwrap();

        holds::take();
        let mut visited = 0u64;
        store
            .scan(b"p/", &mut |found, value| {
                assert_eq!(found, key(visited), "keys in order, each once");
                let size = if large.contains(&visited) {
                    PAGE + 1
                } else {
                    200
                };
                assert_eq!(value.len(), size);
                visited += 1;
                true
            })
            .unwrap();
        let holds = holds::take();
        assert_eq!(visited, 100_000);
        assert_eq!(
            holds.iter().map(|hold| hold.entries).sum::<usize>(),
            100_000,
            "each entry is copied once"
        );
        let most = holds.iter().map(|hold| hold.entries).max().unwrap_or(0);
        for hold in &holds {
            assert!(
                hold.entries == 1 || hold.bytes + 8 * hold.entries <= PAGE,
                "a hold of the lock copied {} entries of {} bytes: more than a page \
                 ({} holds, the largest of {most} entries)",
                hold.entries,
                hold.bytes,
                holds.len()
            );
        }
        // Each entry larger than a page is copied alone.
        assert_eq!(
            holds.iter().filter(|hold| hold.bytes > PAGE).count(),
            large.len()
        );
    }
}
