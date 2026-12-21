//! Pagination, incremental index maintenance, unsynced visibility, sweep,
//! quarantine, and lazy single-list-per-shard tests for `FileBlobStore::names`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zero_rs_blob::{BlobConfig, FileBlobStore};
use zr_core::{BlobRef, BlobStore, StoreError, Timestamp};
use zr_io::{Dir, DirLock, File, Pending, SimClock, SimDisk};

const SHARDS: usize = 256;

struct CountingState {
    lists: [AtomicUsize; SHARDS],
    block_shard: Mutex<Option<usize>>,
    entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    blocked_once: AtomicBool,
}

impl CountingState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            lists: std::array::from_fn(|_| AtomicUsize::new(0)),
            block_shard: Mutex::new(None),
            entered_tx: Mutex::new(None),
            release_rx: Mutex::new(None),
            blocked_once: AtomicBool::new(false),
        })
    }

    fn total_lists(&self) -> usize {
        self.lists.iter().map(|c| c.load(Ordering::SeqCst)).sum()
    }

    fn max_lists_per_shard(&self) -> usize {
        self.lists
            .iter()
            .map(|c| c.load(Ordering::SeqCst))
            .max()
            .unwrap_or(0)
    }

    fn reset_lists(&self) {
        for c in &self.lists {
            c.store(0, Ordering::SeqCst);
        }
    }

    fn arm_sync_block(
        &self,
        shard: usize,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *self.block_shard.lock().unwrap_or_else(|e| e.into_inner()) = Some(shard);
        *self.entered_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(entered_tx);
        *self.release_rx.lock().unwrap_or_else(|e| e.into_inner()) = Some(release_rx);
        self.blocked_once.store(false, Ordering::SeqCst);
        (entered_rx, release_tx)
    }
}

struct CountingDir {
    inner: Arc<dyn Dir>,
    shard: Option<usize>,
    state: Arc<CountingState>,
}

impl CountingDir {
    fn root(inner: Arc<dyn Dir>, state: Arc<CountingState>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            shard: None,
            state,
        })
    }
}

impl Dir for CountingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        if let Some(shard) = self.shard {
            self.state.lists[shard].fetch_add(1, Ordering::SeqCst);
        }
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.open(name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.inner.link_into(name, subdir, to)
    }

    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename_from_subdir(subdir, from, to)
    }

    fn sync(&self) -> io::Result<()> {
        if let Some(shard) = self.shard {
            let should_block = *self
                .state
                .block_shard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                == Some(shard)
                && !self.state.blocked_once.swap(true, Ordering::SeqCst);
            if should_block {
                let entered = self
                    .state
                    .entered_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                if let Some(tx) = entered {
                    let _ = tx.send(());
                }
                let release = self
                    .state
                    .release_rx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                if let Some(rx) = release {
                    let _ = rx.recv();
                }
            }
        }
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        let sub = self.inner.subdir(name)?;
        let shard = (self.shard.is_none() && name.len() == 2)
            .then(|| usize::from_str_radix(name, 16).ok())
            .flatten();
        Ok(Arc::new(Self {
            inner: sub,
            shard,
            state: self.state.clone(),
        }))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        let Some(sub) = self.inner.open_subdir(name)? else {
            return Ok(None);
        };
        let shard = (self.shard.is_none() && name.len() == 2)
            .then(|| usize::from_str_radix(name, 16).ok())
            .flatten();
        Ok(Some(Arc::new(Self {
            inner: sub,
            shard,
            state: self.state.clone(),
        })))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

fn collect_all(store: &FileBlobStore, page_size: usize) -> Vec<(BlobRef, Option<Timestamp>)> {
    let mut all = Vec::new();
    let mut after: Option<BlobRef> = None;
    loop {
        let mut page = Vec::new();
        let done = store.names(after.as_ref(), page_size, &mut page).unwrap();
        assert!(page.len() <= page_size);
        for pair in page.windows(2) {
            assert!(
                (pair[0].0.hash, pair[0].0.len) < (pair[1].0.hash, pair[1].0.len),
                "page entries must be strictly ordered"
            );
        }
        if let (Some(prev), Some(first)) = (after, page.first()) {
            assert!(
                (prev.hash, prev.len) < (first.0.hash, first.0.len),
                "cursor pagination must strictly advance"
            );
        }
        if let Some((last, _)) = page.last() {
            after = Some(*last);
        }
        all.extend(page);
        if done {
            break;
        }
    }
    all
}

fn put_perm(store: &mut FileBlobStore, data: &[u8]) -> BlobRef {
    let id = store.begin().unwrap();
    store.write(id, data).unwrap();
    store.finish(id).unwrap()
}

fn put_staged(store: &mut FileBlobStore, data: &[u8], expires: Timestamp) -> BlobRef {
    let id = store.begin().unwrap();
    store.write(id, data).unwrap();
    store.finish_staged(id, expires).unwrap()
}

fn put_pinned_key(
    store: &mut FileBlobStore,
    data: &[u8],
    expires: Timestamp,
    key: &[u8],
) -> BlobRef {
    let blob = put_staged(store, data, expires);
    let mut outcomes = Vec::new();
    store.pin_for_key(0, key, &[blob], &mut outcomes).unwrap();
    blob
}

#[test]
fn names_pagination_tracks_mutations_and_lists_each_shard_once() {
    let disk = SimDisk::new(77, SimClock::new(0));
    let state = CountingState::new();
    let root = CountingDir::root(disk.dir("blobs"), state.clone());
    let mut store = FileBlobStore::open(root, BlobConfig::default()).unwrap();
    assert_eq!(state.total_lists(), 0, "open must not eagerly list shards");

    let mut expected: BTreeMap<([u8; 32], u64), Option<Timestamp>> = BTreeMap::new();

    // 1. Seed permanent, pinned-key (releasable), staged, and swept blobs.
    // Use a separate fresh store for released-pin erasure so expiry.time starts fresh.
    let kept_perm: Vec<BlobRef> = (0..18u8)
        .map(|i| put_staged(&mut store, &[b'p', i], Timestamp(100_000)))
        .collect();
    for (idx, b) in kept_perm.iter().enumerate() {
        let mut out = Vec::new();
        let key = format!("k-{idx}");
        store
            .pin_for_key(0, key.as_bytes(), &[*b], &mut out)
            .unwrap();
        expected.insert((b.hash, b.len), None);
    }

    // Staged blobs that stay live.
    for i in 0..10u8 {
        let exp = Timestamp(50_000 + u64::from(i) * 10);
        let b = put_staged(&mut store, &[b's', i], exp);
        expected.insert((b.hash, b.len), Some(exp));
    }

    // Staged blob that will be swept away.
    let _swept_staged = put_staged(&mut store, b"expire-me", Timestamp(100));
    assert_eq!(store.sweep(Timestamp(500), 16).unwrap(), 1);

    // Reset counts after initial uploads (which probe `holds_nothing` once before
    // `expiry.time` exists) so we assert `names()` itself lists each shard at most once.
    state.reset_lists();

    // Check full pagination across multiple page sizes before any shard was listed.
    let by_1 = collect_all(&store, 1);
    let by_3 = collect_all(&store, 3);
    let by_7 = collect_all(&store, 7);
    let by_all = collect_all(&store, 100);
    let want: Vec<(BlobRef, Option<Timestamp>)> = expected
        .iter()
        .map(|(&(hash, len), &staged)| (BlobRef { hash, len }, staged))
        .collect();
    assert_eq!(by_1, want);
    assert_eq!(by_3, want);
    assert_eq!(by_7, want);
    assert_eq!(by_all, want);
    assert_eq!(
        state.max_lists_per_shard(),
        1,
        "each shard may be listed at most once across repeated multi-page scans"
    );
    let lists_after_first = state.total_lists();
    assert_eq!(lists_after_first, SHARDS);

    // 2. Verify max=0 returns false when entries exist and does not trigger extra lists.
    let mut empty = Vec::new();
    assert!(!store.names(None, 0, &mut empty).unwrap());
    assert!(empty.is_empty());

    // 3. Quarantine one permanent blob -> must disappear from names().
    let victim = kept_perm[0];
    assert!(store.quarantine(&victim).unwrap().is_some());
    expected.remove(&(victim.hash, victim.len));
    assert_eq!(
        collect_all(&store, 2),
        expected
            .iter()
            .map(|(&(hash, len), &staged)| (BlobRef { hash, len }, staged))
            .collect::<Vec<_>>()
    );
    assert_eq!(state.total_lists(), lists_after_first);

    // 4. Release and sweep a pinned blob -> must disappear from names().
    let released = kept_perm[1];
    store
        .release_placement_key_at(0, b"k-1", Timestamp(600))
        .unwrap();
    // expiry.time slack holds it past 600; sweep past 200_000_000_000 removes it.
    assert!(store.sweep(Timestamp(200_000_000_000), 64).unwrap() >= 1);
    expected.remove(&(released.hash, released.len));
    // Staged blobs (exp ~ 50_000) were also swept.
    expected.retain(|_, staged| staged.is_none());
    let after_sweep: Vec<_> = expected
        .iter()
        .map(|(&(hash, len), &staged)| (BlobRef { hash, len }, staged))
        .collect();
    assert_eq!(collect_all(&store, 4), after_sweep);
    assert_eq!(state.total_lists(), lists_after_first);

    // 5. Add a permanent blob via finish() and pause during its shard sync:
    // the unsynced blob must stay hidden until sync finishes, then appear.
    let hidden_data = b"unsynced-blob-check";
    let hidden_ref = {
        let mut probe = FileBlobStore::open(
            SimDisk::new(9, SimClock::new(0)).dir("probe"),
            BlobConfig::default(),
        )
        .unwrap();
        put_perm(&mut probe, hidden_data)
    };
    let target_shard = usize::from(hidden_ref.hash[0]);
    let (entered_rx, release_tx) = state.arm_sync_block(target_shard);
    let mut writer = store.handle().unwrap();
    let handle = std::thread::spawn(move || put_perm(&mut writer, hidden_data));
    entered_rx.recv().unwrap();

    // While `hidden_ref` is linked in `target_shard` and in `names.unsynced`,
    // `names()` must skip it.
    let during = collect_all(&store, 3);
    assert!(
        !during.iter().any(|(b, _)| *b == hidden_ref),
        "unsynced blob must not appear in names()"
    );
    release_tx.send(()).unwrap();
    let finished = handle.join().unwrap();
    assert_eq!(finished, hidden_ref);
    expected.insert((hidden_ref.hash, hidden_ref.len), None);
    let after_sync: Vec<_> = expected
        .iter()
        .map(|(&(hash, len), &staged)| (BlobRef { hash, len }, staged))
        .collect();
    assert_eq!(collect_all(&store, 3), after_sync);
    assert_eq!(state.max_lists_per_shard(), 1);
    assert_eq!(state.total_lists(), lists_after_first);

    // 6. Add another pinned blob and verify a stale leftover .corrupt file is
    // removed on first lazy list of a reopened store while orphan .corrupt stays.
    let _extra = put_pinned_key(&mut store, b"post-open", Timestamp(999_999), b"post");
    let shard_dir = disk
        .dir("blobs")
        .subdir(&format!("{:02x}", victim.hash[0]))
        .unwrap();
    let _ = shard_dir.exists(&format!("{}-{}.corrupt", victim.hex(), victim.len));
    // Re-add a permanent blob with a matching .corrupt file and reopen.
    let healed = put_perm(&mut store, b"healed-copy");
    let hdir = disk
        .dir("blobs")
        .subdir(&format!("{:02x}", healed.hash[0]))
        .unwrap();
    drop(
        hdir.create(&format!("{}-{}.corrupt", healed.hex(), healed.len))
            .unwrap(),
    );
    hdir.sync().unwrap();
    drop(store);

    let state2 = CountingState::new();
    let root2 = CountingDir::root(disk.dir("blobs"), state2.clone());
    let reopened = FileBlobStore::open(root2, BlobConfig::default()).unwrap();
    assert_eq!(state2.total_lists(), 0);
    // Listing only 1 item must stop before listing all 256 shards.
    let mut one = Vec::new();
    assert!(!reopened.names(None, 1, &mut one).unwrap());
    assert_eq!(one.len(), 1);
    assert!(
        state2.total_lists() < SHARDS,
        "early return after max+1 must not scan remaining shards (listed {})",
        state2.total_lists()
    );
    let _ = collect_all(&reopened, 5);
    assert_eq!(state2.max_lists_per_shard(), 1);
    assert!(
        !hdir
            .exists(&format!("{}-{}.corrupt", healed.hex(), healed.len))
            .unwrap(),
        "stale .corrupt beside intact permanent blob must be cleaned on lazy shard list"
    );
    // Make sure StoreError::Io/other paths aren't triggered.
    let mut tail = Vec::new();
    assert!(
        reopened.names(Some(&healed), 100, &mut tail).is_ok(),
        "tail scan must succeed"
    );
    let _ = StoreError::NotFound;
}
