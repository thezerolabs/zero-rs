//! What a commit of the file-backed view store costs in bytes written,
//! counted on a simulated disk.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zero_rs_store::{FileViewStore, ViewConfig};
use zr_core::{Lsn, ViewBatch, ViewStore};
use zr_io::{Dir, File, IoBuf, Pending, SimClock, SimDisk};

/// A directory that adds up the bytes written to its files.
struct Counting {
    inner: Arc<dyn Dir>,
    written: Arc<AtomicU64>,
}

impl Counting {
    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(CountingFile {
            inner,
            written: self.written.clone(),
        })
    }
}

impl Dir for Counting {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(Counting {
            inner: self.inner.subdir(name)?,
            written: self.written.clone(),
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

struct CountingFile {
    inner: Box<dyn File>,
    written: Arc<AtomicU64>,
}

impl File for CountingFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.written.fetch_add(data.len() as u64, Ordering::SeqCst);
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.written.fetch_add(buf.len() as u64, Ordering::SeqCst);
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }
}

fn key(index: u64) -> Vec<u8> {
    format!("entry/{index:08}").into_bytes()
}

fn value(index: u64, round: u64) -> Vec<u8> {
    let mut value = vec![(index % 251) as u8; 1000];
    value[..8].copy_from_slice(&round.to_le_bytes());
    value
}

fn read_back(store: &FileViewStore) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut entries = BTreeMap::new();
    store
        .scan(b"", &mut |key, value| {
            entries.insert(key.to_vec(), value.to_vec());
            true
        })
        .expect("scan");
    entries
}

#[test]
fn a_commit_at_the_compaction_threshold_writes_less_than_the_live_entries() {
    const ENTRIES: u64 = 3072;
    let disk = SimDisk::new(77, SimClock::new(0));
    let written = Arc::new(AtomicU64::new(0));
    let dir = || -> Arc<dyn Dir> {
        Arc::new(Counting {
            inner: disk.dir("view"),
            written: written.clone(),
        })
    };

    // About 3 MiB of entries, gathered in a journal that is never compacted.
    let gathering = ViewConfig {
        compact_min_bytes: u64::MAX,
        ..ViewConfig::default()
    };
    let mut model = BTreeMap::new();
    let mut checkpoint = 0;
    let mut store = FileViewStore::open(dir(), gathering).expect("open");
    for first in (0..ENTRIES).step_by(64) {
        let mut batch = ViewBatch::new();
        for index in first..first + 64 {
            batch.put(key(index), value(index, 0));
            model.insert(key(index), value(index, 0));
        }
        checkpoint += 1;
        store.commit(&batch, Lsn(checkpoint)).expect("commit");
    }
    drop(store);

    // Opened so that the journal is due for compaction at once: its records
    // take more bytes than the entries do.
    let compacting = ViewConfig {
        compact_min_bytes: 1,
        compact_ratio: 1,
        ..ViewConfig::default()
    };
    let mut store = FileViewStore::open(dir(), compacting.clone()).expect("open again");
    assert_eq!(store.generation(), 0);
    let live = store.live_bytes();
    assert!(store.journal_bytes() >= live);
    for round in 1..=64u64 {
        // One entry is put again each time, so the entries stay as large as
        // they are.
        let index = round * 37 % ENTRIES;
        let mut batch = ViewBatch::new();
        batch.put(key(index), value(index, round));
        model.insert(key(index), value(index, round));
        checkpoint += 1;
        let before = written.load(Ordering::SeqCst);
        store.commit(&batch, Lsn(checkpoint)).expect("commit");
        let wrote = written.load(Ordering::SeqCst) - before;
        assert!(
            wrote < live,
            "commit {round} wrote {wrote} bytes, and the live entries take {live}"
        );
        assert_eq!(store.live_bytes(), live);
        if store.generation() > 0 {
            break;
        }
    }
    assert_eq!(
        store.generation(),
        1,
        "the journal was compacted in the course of those commits"
    );
    assert!(store.journal_bytes() < live);
    assert!(
        read_back(&store) == model,
        "the entries after the compaction"
    );
    drop(store);
    let store = FileViewStore::open(dir(), compacting).expect("open after the compaction");
    assert_eq!(store.generation(), 1);
    assert_eq!(store.checkpoint(), Lsn(checkpoint));
    assert!(
        read_back(&store) == model,
        "the entries after opening again"
    );
}
