//! Conformance suites for the storage interfaces beside the log.
//!
//! [`check_snapshot_store`], [`check_view_store`], [`check_blob_store`],
//! [`check_staging_blob_store`] and [`check_tenant_keyed_blob_store`] each
//! take a function that opens the store under test, and panic with a
//! message naming the rule that was broken. Every call to that function must
//! open the same underlying store again, as a restart would. A suite drops
//! the instance it holds before it asks for the next one, and expects the
//! store to be empty when it starts.
//!
//! [`IoSteps`] is for the tests that go further than an interface can. It
//! wraps a directory, counts the operations that change it, and at a chosen
//! count can stop everything (which stands for a crash), fail that one
//! operation, or call back into the test. That lets a test interrupt a store
//! in the middle of any call and then look at what a restart finds.
//!
//! [`CommitHook`] does the same for a view store at the level of its
//! commits: it calls back into the test just before or just after a chosen
//! commit, so that something else can commit to the view at exactly that
//! point.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use zr_base::Rng;
use zr_core::{
    BlobPin, BlobRef, BlobStore, BlobWriteId, Lsn, SnapshotStore, StoreError, Submitted, Timestamp,
    ViewBatch, ViewReader, ViewStore,
};
use zr_io::{Dir, File, IoBuf, Pending, Ready};

/// The SHA-256 of the empty string, as 64 hex digits.
pub const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The SHA-256 of the three bytes `abc`, as 64 hex digits.
pub const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// `len` bytes that depend only on `seed`.
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    Rng::new(seed).fill(&mut bytes);
    bytes
}

/// A short description of a byte string for a failure message.
fn describe(bytes: &[u8]) -> String {
    let shown = &bytes[..bytes.len().min(16)];
    let more = if bytes.len() > shown.len() {
        ", ..."
    } else {
        ""
    };
    format!("{} bytes {shown:02x?}{more}", bytes.len())
}

fn describe_snapshot(snapshot: &Option<(Lsn, Vec<u8>)>) -> String {
    match snapshot {
        Some((lsn, bytes)) => format!("a snapshot at {lsn} of {}", describe(bytes)),
        None => "no snapshot".to_string(),
    }
}

fn expect_latest(store: &mut dyn SnapshotStore, expected: Option<(u64, &[u8])>, rule: &str) {
    let expected = expected.map(|(lsn, bytes)| (Lsn(lsn), bytes.to_vec()));
    // Asked twice: reading a snapshot must not change what the store holds.
    for _ in 0..2 {
        let got = match store.latest() {
            Ok(got) => got,
            Err(e) => panic!("snapshot store: {rule}: latest() failed: {e}"),
        };
        if got != expected {
            panic!(
                "snapshot store: {rule}: expected {}, got {}",
                describe_snapshot(&expected),
                describe_snapshot(&got)
            );
        }
    }
}

fn save(store: &mut dyn SnapshotStore, lsn: u64, bytes: &[u8]) {
    if let Err(e) = store.save(Lsn(lsn), bytes) {
        panic!(
            "snapshot store: saving {} at {lsn} failed: {e}",
            describe(bytes)
        );
    }
}

/// Checks an implementation of [`SnapshotStore`].
///
/// Each call to `open` must open the same underlying store again, as after a
/// restart. The store must be empty at the start.
///
/// Checked: an empty store has no snapshot; a saved snapshot is the latest;
/// a newer one replaces an older one; snapshots survive reopening; an empty
/// snapshot is told apart from no snapshot; a snapshot of a few megabytes
/// comes back byte for byte.
pub fn check_snapshot_store(open: &mut dyn FnMut() -> Box<dyn SnapshotStore>) {
    let mut store = open();
    expect_latest(&mut *store, None, "an empty store has no snapshot");

    save(&mut *store, 10, b"first");
    expect_latest(
        &mut *store,
        Some((10, b"first")),
        "the snapshot just saved is the latest",
    );

    save(&mut *store, 20, b"second");
    expect_latest(
        &mut *store,
        Some((20, b"second")),
        "a newer snapshot replaces an older one",
    );

    drop(store);
    let mut store = open();
    expect_latest(
        &mut *store,
        Some((20, b"second")),
        "a snapshot survives reopening",
    );

    save(&mut *store, 30, b"");
    expect_latest(
        &mut *store,
        Some((30, b"")),
        "an empty snapshot is a snapshot",
    );
    drop(store);
    let mut store = open();
    expect_latest(
        &mut *store,
        Some((30, b"")),
        "an empty snapshot survives reopening and is not taken for no snapshot",
    );

    let large = pattern(3 * 1024 * 1024 + 17, 0x5eed);
    save(&mut *store, 40, &large);
    expect_latest(
        &mut *store,
        Some((40, &large)),
        "a large snapshot reads back byte for byte",
    );
    drop(store);
    let mut store = open();
    expect_latest(
        &mut *store,
        Some((40, &large)),
        "a large snapshot survives reopening",
    );

    // Enough saves in a row to pass any retention limit several times.
    let mut last = Vec::new();
    for i in 0..8u64 {
        last = pattern(100 + 37 * i as usize, 100 + i);
        save(&mut *store, 41 + i, &last);
        expect_latest(
            &mut *store,
            Some((41 + i, &last)),
            "each save in a series becomes the latest",
        );
    }
    drop(store);
    let mut store = open();
    expect_latest(
        &mut *store,
        Some((48, &last)),
        "the last of a series of saves survives reopening",
    );
}

type Entries = BTreeMap<Vec<u8>, Vec<u8>>;

/// What a view store should hold, kept beside the store under test.
struct ViewModel {
    entries: Entries,
    checkpoint: u64,
}

impl ViewModel {
    fn apply(&mut self, batch: &ViewBatch, checkpoint: u64) {
        for (key, value) in &batch.puts {
            self.entries.insert(key.clone(), value.clone());
        }
        for key in &batch.deletes {
            self.entries.remove(key);
        }
        self.checkpoint = checkpoint;
    }
}

fn scan_all(store: &dyn ViewStore, prefix: &[u8], rule: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut found = Vec::new();
    let result = store.scan(prefix, &mut |key, value| {
        found.push((key.to_vec(), value.to_vec()));
        true
    });
    if let Err(e) = result {
        panic!(
            "view store: {rule}: scan of {} failed: {e}",
            describe(prefix)
        );
    }
    found
}

/// Compares everything the store holds with the model.
fn expect_view(store: &dyn ViewStore, model: &ViewModel, rule: &str) {
    let checkpoint = store.checkpoint();
    if checkpoint != Lsn(model.checkpoint) {
        panic!(
            "view store: {rule}: the checkpoint is {checkpoint}, expected {}",
            model.checkpoint
        );
    }
    let found = scan_all(store, b"", rule);
    let expected: Vec<(Vec<u8>, Vec<u8>)> = model
        .entries
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if found.len() != expected.len() {
        panic!(
            "view store: {rule}: a scan of everything found {} entries, expected {}",
            found.len(),
            expected.len()
        );
    }
    for (i, (got, want)) in found.iter().zip(&expected).enumerate() {
        if got != want {
            panic!(
                "view store: {rule}: entry {i} of a scan of everything is key {} with value {}, \
                 expected key {} with value {}",
                describe(&got.0),
                describe(&got.1),
                describe(&want.0),
                describe(&want.1)
            );
        }
    }
    for (key, value) in &model.entries {
        match store.get(key) {
            Ok(Some(got)) if got == *value => {}
            Ok(got) => panic!(
                "view store: {rule}: get of key {} returned {}, expected {}",
                describe(key),
                got.map_or("nothing".to_string(), |v| describe(&v)),
                describe(value)
            ),
            Err(e) => panic!(
                "view store: {rule}: get of key {} failed: {e}",
                describe(key)
            ),
        }
    }
}

fn expect_absent(store: &dyn ViewStore, key: &[u8], rule: &str) {
    match store.get(key) {
        Ok(None) => {}
        Ok(Some(value)) => panic!(
            "view store: {rule}: key {} should be absent but has value {}",
            describe(key),
            describe(&value)
        ),
        Err(e) => panic!(
            "view store: {rule}: get of key {} failed: {e}",
            describe(key)
        ),
    }
}

fn commit(
    store: &mut dyn ViewStore,
    model: &mut ViewModel,
    batch: &ViewBatch,
    checkpoint: u64,
    rule: &str,
) {
    let before = store.commit_count();
    if let Err(e) = store.commit(batch, Lsn(checkpoint)) {
        panic!("view store: {rule}: commit at {checkpoint} failed: {e}");
    }
    match (before, store.commit_count()) {
        (None, None) => {}
        (Some(before), Some(after)) if before.checked_add(1) == Some(after) => {}
        (before, after) => panic!(
            "view store: a store that counts its commits raises the count by one with each \
             commit: the count was {before:?} before a commit at {checkpoint} and {after:?} after it"
        ),
    }
    model.apply(batch, checkpoint);
    expect_view(store, model, rule);
}

/// Checks that a scan of `prefix` returns exactly the model's entries with
/// that prefix, in key order.
fn expect_scan(store: &dyn ViewStore, model: &ViewModel, prefix: &[u8]) {
    let rule = "a scan visits exactly the entries with the prefix, in key order";
    let found = scan_all(store, prefix, rule);
    let expected: Vec<(Vec<u8>, Vec<u8>)> = model
        .entries
        .iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if found != expected {
        let keys = |entries: &[(Vec<u8>, Vec<u8>)]| {
            entries
                .iter()
                .map(|(k, _)| describe(k))
                .collect::<Vec<_>>()
                .join("; ")
        };
        panic!(
            "view store: {rule}: a scan of prefix {} visited keys [{}], expected [{}]",
            describe(prefix),
            keys(&found),
            keys(&expected)
        );
    }
}

/// A store under test and the reader it gave out when it was opened, if it
/// has one. Every read is made through both, and they must agree.
struct Agreed {
    store: Box<dyn ViewStore>,
    reader: Option<Arc<dyn ViewReader>>,
}

impl Agreed {
    fn open(open: &mut dyn FnMut() -> Box<dyn ViewStore>) -> Agreed {
        let store = open();
        let reader = store.reader();
        Agreed { store, reader }
    }
}

fn disagree(what: &str, store: String, reader: String) -> ! {
    panic!(
        "view store: a reader agrees with its store at every read: {what} gave {store} from the \
         store and {reader} from the reader it gave out when it was opened"
    )
}

impl ViewStore for Agreed {
    fn checkpoint(&self) -> Lsn {
        let checkpoint = self.store.checkpoint();
        if let Some(reader) = &self.reader
            && reader.checkpoint() != checkpoint
        {
            disagree(
                "the checkpoint",
                checkpoint.to_string(),
                reader.checkpoint().to_string(),
            );
        }
        checkpoint
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        self.store.commit(batch, checkpoint)
    }

    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        self.store.submit(batch, checkpoint)
    }

    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        self.store.poll_durable()
    }

    fn wait_durable(&mut self, timeout: Duration) {
        self.store.wait_durable(timeout);
    }

    fn commit_count(&self) -> Option<u64> {
        self.store.commit_count()
    }

    fn commit_if_count(
        &mut self,
        batch: &ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<bool, StoreError> {
        self.store.commit_if_count(batch, checkpoint, count)
    }

    fn submit_if_count(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<Option<Submitted>, StoreError> {
        self.store.submit_if_count(batch, checkpoint, count)
    }

    fn set_catching_up(&mut self, catching_up: bool) -> Result<(), StoreError> {
        self.store.set_catching_up(catching_up)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let got = self.store.get(key);
        if let Some(reader) = &self.reader {
            let read = reader.get(key);
            let show = |result: &Result<Option<Vec<u8>>, StoreError>| match result {
                Ok(Some(value)) => describe(value),
                Ok(None) => "nothing".to_string(),
                Err(e) => format!("an error ({e})"),
            };
            let same = match (&got, &read) {
                (Ok(a), Ok(b)) => a == b,
                (Err(_), Err(_)) => true,
                _ => false,
            };
            if !same {
                disagree(
                    &format!("get of key {}", describe(key)),
                    show(&got),
                    show(&read),
                );
            }
        }
        got
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        if let Some(reader) = &self.reader {
            let mut from_store = Vec::new();
            let mut from_reader = Vec::new();
            let scanned = self.store.scan(prefix, &mut |key, value| {
                from_store.push((key.to_vec(), value.to_vec()));
                true
            });
            let read = reader.scan(prefix, &mut |key, value| {
                from_reader.push((key.to_vec(), value.to_vec()));
                true
            });
            if scanned.is_ok() != read.is_ok() || from_store != from_reader {
                disagree(
                    &format!("a scan of prefix {}", describe(prefix)),
                    format!("{} entries", from_store.len()),
                    format!("{} entries", from_reader.len()),
                );
            }
        }
        self.store.scan(prefix, visit)
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        self.reader.clone()
    }

    fn damage(&self) -> Option<String> {
        self.store.damage()
    }

    fn pin(&self) -> Option<Lsn> {
        self.store.pin()
    }

    fn marks_cleared(&self) -> u64 {
        self.store.marks_cleared()
    }

    fn isolates_behind(&self) -> bool {
        self.store.isolates_behind()
    }

    fn is_durable(&self) -> bool {
        self.store.is_durable()
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        self.store.replace_all(entries, checkpoint)
    }

    fn serve(
        &mut self,
        anchor: &mut dyn FnMut(Lsn) -> Option<zr_core::LogAnchor>,
    ) -> Result<(), StoreError> {
        self.store.serve(anchor)
    }

    fn step(&mut self) -> Result<u64, StoreError> {
        self.store.step()
    }
}

/// A view store that passes everything on to the store inside it, and
/// calls a hook of the test's at one chosen commit made through it: just
/// before the commit goes on to the store inside, or just after it comes
/// back. A test has something else commit to the same view in the hook, at
/// exactly that point: between a view follower's projection and its commit,
/// say, or between its commit and what it does next while it still holds
/// the store.
///
/// Commits are numbered from 1, those made through [`ViewStore::commit`],
/// [`ViewStore::commit_if_count`], [`ViewStore::submit`] and
/// [`ViewStore::submit_if_count`] alike, whether or not they write. The hook
/// is called once.
pub struct CommitHook {
    inner: Box<dyn ViewStore>,
    /// The commits made through this store so far.
    made: u64,
    /// The commit at which the hook is called.
    at: u64,
    /// Whether the hook is called after that commit, rather than before.
    after: bool,
    hook: Option<Box<dyn FnOnce() + Send>>,
}

impl CommitHook {
    /// Calls `hook` just before commit `commit`, which then goes on to
    /// `inner`.
    pub fn before(
        inner: Box<dyn ViewStore>,
        commit: u64,
        hook: impl FnOnce() + Send + 'static,
    ) -> CommitHook {
        CommitHook {
            inner,
            made: 0,
            at: commit,
            after: false,
            hook: Some(Box::new(hook)),
        }
    }

    /// Calls `hook` just after commit `commit` has come back from `inner`,
    /// whatever it returned.
    pub fn after(
        inner: Box<dyn ViewStore>,
        commit: u64,
        hook: impl FnOnce() + Send + 'static,
    ) -> CommitHook {
        CommitHook {
            after: true,
            ..CommitHook::before(inner, commit, hook)
        }
    }

    /// The commits made through this store so far.
    pub fn made(&self) -> u64 {
        self.made
    }

    /// Counts a commit, and calls the hook if this is its place: `after`
    /// says which side of the commit the caller stands on.
    fn arrive(&mut self, after: bool) {
        if !after {
            self.made += 1;
        }
        if self.made == self.at
            && after == self.after
            && let Some(hook) = self.hook.take()
        {
            hook();
        }
    }
}

impl ViewStore for CommitHook {
    fn checkpoint(&self) -> Lsn {
        self.inner.checkpoint()
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        self.arrive(false);
        let done = self.inner.commit(batch, checkpoint);
        self.arrive(true);
        done
    }

    fn commit_if_count(
        &mut self,
        batch: &ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<bool, StoreError> {
        self.arrive(false);
        let done = self.inner.commit_if_count(batch, checkpoint, count);
        self.arrive(true);
        done
    }

    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        self.arrive(false);
        let done = self.inner.submit(batch, checkpoint);
        self.arrive(true);
        done
    }

    fn submit_if_count(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<Option<Submitted>, StoreError> {
        self.arrive(false);
        let done = self.inner.submit_if_count(batch, checkpoint, count);
        self.arrive(true);
        done
    }

    fn set_catching_up(&mut self, catching_up: bool) -> Result<(), StoreError> {
        self.inner.set_catching_up(catching_up)
    }

    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        self.inner.poll_durable()
    }

    fn wait_durable(&mut self, timeout: Duration) {
        self.inner.wait_durable(timeout);
    }

    fn commit_count(&self) -> Option<u64> {
        self.inner.commit_count()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.inner.scan(prefix, visit)
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        self.inner.reader()
    }

    fn damage(&self) -> Option<String> {
        self.inner.damage()
    }

    fn pin(&self) -> Option<Lsn> {
        self.inner.pin()
    }

    fn marks_cleared(&self) -> u64 {
        self.inner.marks_cleared()
    }

    fn isolates_behind(&self) -> bool {
        self.inner.isolates_behind()
    }

    fn is_durable(&self) -> bool {
        self.inner.is_durable()
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        self.inner.replace_all(entries, checkpoint)
    }

    fn serve(
        &mut self,
        anchor: &mut dyn FnMut(Lsn) -> Option<zr_core::LogAnchor>,
    ) -> Result<(), StoreError> {
        self.inner.serve(anchor)
    }

    fn step(&mut self) -> Result<u64, StoreError> {
        self.inner.step()
    }
}

/// Checks an implementation of [`ViewStore`].
///
/// Each call to `open` must open the same underlying store again, as after a
/// restart. The store must be empty at the start.
///
/// Checked: an empty store has checkpoint zero and no entries; a committed
/// batch reads back; a later put for a key wins, within a batch and across
/// batches; the deletes of a batch apply after its puts; the checkpoint
/// moves with each batch, may stay where it is, and never goes back; a
/// refused commit changes nothing; a scan visits the entries with a prefix
/// in key order and stops when told to; everything survives reopening. A
/// store that gives out a [`ViewReader`] is read through the one it gave out
/// when it was opened as well, at every read, and the two must agree. A
/// store that counts its commits ([`ViewStore::commit_count`]) raises the
/// count by one with each commit the suite makes. A commit made only at a
/// count of commits ([`ViewStore::commit_if_count`]) is made at the store's
/// count and at no other, where it changes nothing; a store that does not
/// count its commits makes it whatever the count.
pub fn check_view_store(open: &mut dyn FnMut() -> Box<dyn ViewStore>) {
    let mut store = Agreed::open(open);
    let mut model = ViewModel {
        entries: Entries::new(),
        checkpoint: 0,
    };
    expect_view(
        &store,
        &model,
        "an empty store has checkpoint zero and no entries",
    );
    expect_absent(&store, b"missing", "an empty store has no entries");

    let mut batch = ViewBatch::new();
    batch.put("a", "1");
    batch.put("b", "2");
    batch.put("c", "3");
    batch.put("", "the empty key");
    batch.put("empty value", "");
    commit(
        &mut store,
        &mut model,
        &batch,
        5,
        "a committed batch reads back",
    );
    match store.get(b"empty value") {
        Ok(Some(value)) if value.is_empty() => {}
        other => panic!(
            "view store: an empty value is a value, not an absent key: get returned {other:?}"
        ),
    }

    let mut batch = ViewBatch::new();
    batch.put("k", "old");
    batch.put("k", "new");
    commit(
        &mut store,
        &mut model,
        &batch,
        6,
        "a later put for a key wins within a batch",
    );

    let mut batch = ViewBatch::new();
    batch.put("a", "changed");
    commit(
        &mut store,
        &mut model,
        &batch,
        7,
        "a later put for a key wins across batches",
    );

    let mut batch = ViewBatch::new();
    batch.put("gone", "x");
    batch.delete("gone");
    batch.put("b", "updated");
    batch.delete("b");
    batch.delete("never there");
    commit(
        &mut store,
        &mut model,
        &batch,
        8,
        "the deletes of a batch apply after its puts",
    );
    expect_absent(
        &store,
        b"gone",
        "the deletes of a batch apply after its puts",
    );
    expect_absent(&store, b"b", "the deletes of a batch apply after its puts");

    commit(
        &mut store,
        &mut model,
        &ViewBatch::new(),
        9,
        "an empty batch moves the checkpoint and nothing else",
    );
    commit(
        &mut store,
        &mut model,
        &ViewBatch::new(),
        9,
        "an empty batch at the current checkpoint is accepted and changes nothing",
    );

    let mut batch = ViewBatch::new();
    batch.put("back", "wards");
    batch.delete("a");
    if store.commit(&batch, Lsn(3)).is_ok() {
        panic!("view store: a commit whose checkpoint is behind the current one must be refused");
    }
    expect_view(&store, &model, "a refused commit changes nothing");

    let mut batch = ViewBatch::new();
    batch.put("only", "at the count");
    batch.delete("k");
    let count = store.commit_count();
    if let Some(count) = count {
        match store.commit_if_count(&batch, Lsn(9), count.wrapping_add(1)) {
            Ok(false) => {}
            Ok(true) => panic!(
                "view store: a commit made only at a count of commits other than the store's is \
                 not made: it was made at count {}, the store's being {count}",
                count.wrapping_add(1)
            ),
            Err(e) => panic!(
                "view store: a commit made only at a count of commits other than the store's \
                 returns that it was not made: it failed: {e}"
            ),
        }
        if store.commit_count() != Some(count) {
            panic!(
                "view store: a commit that was not made leaves the count of commits as it was: it \
                 went from {count} to {:?}",
                store.commit_count()
            );
        }
        expect_view(
            &store,
            &model,
            "a commit made only at a count of commits other than the store's changes nothing",
        );
        if store.commit_if_count(&batch, Lsn(3), count).is_ok() {
            panic!(
                "view store: a commit whose checkpoint is behind the current one must be refused, \
                 at the store's count of commits as well"
            );
        }
        expect_view(&store, &model, "a refused commit changes nothing");
    }
    match store.commit_if_count(&batch, Lsn(9), count.unwrap_or(0)) {
        Ok(true) => {}
        Ok(false) => panic!(
            "view store: a commit made only at the store's count of commits is made, and a store \
             that does not count them makes it whatever the count: it was not made, the count \
             being {count:?}"
        ),
        Err(e) => {
            panic!("view store: a commit made only at the store's count of commits failed: {e}")
        }
    }
    let after = store.commit_count();
    if after != count.and_then(|count| count.checked_add(1)) {
        panic!(
            "view store: a commit made only at the store's count of commits raises the count by \
             one: it went from {count:?} to {after:?}"
        );
    }
    model.apply(&batch, 9);
    expect_view(
        &store,
        &model,
        "a commit made only at the store's count of commits reads back",
    );

    let mut batch = ViewBatch::new();
    for key in [
        &b"use"[..],
        b"user/1",
        b"user/10",
        b"user/2",
        b"users",
        b"v",
        &[0x00],
        &[0x00, 0x00],
        &[0xfe, 0xff],
        &[0xff],
        &[0xff, 0x00],
        &[0xff, 0xff],
        &[0xff, 0xff, 0xff],
    ] {
        batch.put(key, [b"value of ", key].concat());
    }
    commit(
        &mut store,
        &mut model,
        &batch,
        10,
        "keys of any bytes are kept",
    );
    for prefix in [
        &b""[..],
        b"u",
        b"use",
        b"user/",
        b"user/1",
        b"user/10",
        b"user/100",
        b"users/",
        b"zzz",
        &[0x00],
        &[0xfe],
        &[0xff],
        &[0xff, 0xff],
        &[0xff, 0xff, 0xff, 0xff],
    ] {
        expect_scan(&store, &model, prefix);
    }

    for stop_after in [1usize, 2] {
        let mut visited = Vec::new();
        let result = store.scan(b"user/", &mut |key, _| {
            visited.push(key.to_vec());
            visited.len() < stop_after
        });
        if let Err(e) = result {
            panic!("view store: a scan that stops early failed: {e}");
        }
        let expected: Vec<Vec<u8>> = model
            .entries
            .keys()
            .filter(|k| k.starts_with(b"user/"))
            .take(stop_after)
            .cloned()
            .collect();
        if visited != expected {
            panic!(
                "view store: a scan stops when the visitor returns false: after asking to stop \
                 at entry {stop_after} it had visited {} entries",
                visited.len()
            );
        }
    }

    drop(store);
    let mut store = Agreed::open(open);
    expect_view(&store, &model, "everything survives reopening");

    // One batch with many entries and one large value.
    let mut rng = Rng::new(0x51e5);
    let mut batch = ViewBatch::new();
    for i in 0..500u32 {
        let value = pattern(rng.below(300) as usize, 1000 + i as u64);
        batch.put(format!("bulk/{i:05}"), value);
    }
    batch.put("bulk/large", pattern(300 * 1024, 77));
    commit(
        &mut store,
        &mut model,
        &batch,
        20,
        "a large batch reads back",
    );

    // Many small batches, overwriting and deleting what earlier ones wrote.
    let mut checkpoint = 20;
    for round in 0..200u32 {
        let mut batch = ViewBatch::new();
        for _ in 0..1 + rng.below(3) {
            let key = format!("small/{:03}", rng.below(60));
            batch.put(key, pattern(rng.below(120) as usize, round as u64));
        }
        if rng.chance(1, 3) {
            batch.delete(format!("small/{:03}", rng.below(60)));
        }
        if rng.chance(1, 20) {
            batch.delete(format!("bulk/{:05}", rng.below(500)));
        }
        checkpoint += rng.below(3);
        if let Err(e) = store.commit(&batch, Lsn(checkpoint)) {
            panic!("view store: small commit {round} at {checkpoint} failed: {e}");
        }
        model.apply(&batch, checkpoint);
        if round % 40 == 39 {
            expect_view(&store, &model, "a series of small batches reads back");
        }
    }
    expect_view(&store, &model, "a series of small batches reads back");
    expect_scan(&store, &model, b"small/0");
    expect_scan(&store, &model, b"bulk/0049");

    drop(store);
    let mut store = Agreed::open(open);
    expect_view(
        &store,
        &model,
        "a large batch and a series of small ones survive reopening",
    );

    let mut batch = ViewBatch::new();
    batch.put("after", "reopening");
    batch.delete("bulk/large");
    commit(
        &mut store,
        &mut model,
        &batch,
        checkpoint + 1,
        "a reopened store takes new batches",
    );
    drop(store);
    let store = Agreed::open(open);
    expect_view(
        &store,
        &model,
        "a batch committed after reopening survives the next reopening",
    );
}

fn blob_ref(hex: &str, len: u64) -> BlobRef {
    match BlobRef::from_hex(hex, len) {
        Some(blob) => blob,
        None => panic!("blob store suite: {hex:?} is not 64 hex digits"),
    }
}

fn expect_contains(store: &dyn BlobStore, blob: &BlobRef, expected: bool, rule: &str) {
    match store.contains(blob) {
        Ok(got) if got == expected => {}
        Ok(got) => panic!("blob store: {rule}: contains({blob}) returned {got}"),
        Err(e) => panic!("blob store: {rule}: contains({blob}) failed: {e}"),
    }
}

/// Reads `len` bytes of a blob from `offset`, asking with buffers of `step`
/// bytes, and checks the rules a read must keep along the way.
fn read_range(
    store: &dyn BlobStore,
    blob: &BlobRef,
    offset: u64,
    len: usize,
    step: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut buf = vec![0u8; step.max(1)];
    while out.len() < len {
        let want = buf.len().min(len - out.len());
        let at = offset + out.len() as u64;
        let n = match store.read(blob, at, &mut buf[..want]) {
            Ok(n) => n,
            Err(e) => panic!("blob store: reading {blob} at {at} failed: {e}"),
        };
        if n > want {
            panic!("blob store: a read of {want} bytes of {blob} at {at} claims {n} bytes");
        }
        if n == 0 {
            if at < blob.len {
                panic!(
                    "blob store: a read of {blob} at {at} returned 0 before the end at {}",
                    blob.len
                );
            }
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

fn expect_content(store: &dyn BlobStore, blob: &BlobRef, content: &[u8], rule: &str) {
    expect_contains(store, blob, true, rule);
    if blob.len != content.len() as u64 {
        panic!(
            "blob store: {rule}: {blob} has length {}, the content has {}",
            blob.len,
            content.len()
        );
    }
    for step in [1 << 20, 4096, 1000] {
        let got = read_range(store, blob, 0, content.len() + 10, step);
        if got != content {
            panic!(
                "blob store: {rule}: {blob} read back in pieces of {step} bytes as {}, expected {}",
                describe(&got),
                describe(content)
            );
        }
    }
    let mut rng = Rng::new(content.len() as u64 ^ 0xb10b);
    for _ in 0..40 {
        let offset = rng.below(content.len() as u64 + 1);
        let len = 1 + rng.below(9000) as usize;
        let got = read_range(store, blob, offset, len, len);
        let end = content.len().min(offset as usize + len);
        if got != content[offset as usize..end] {
            panic!(
                "blob store: {rule}: a read of {len} bytes of {blob} at {offset} returned {}",
                describe(&got)
            );
        }
    }
    let mut buf = [0u8; 64];
    for offset in [blob.len, blob.len + 1, blob.len + (1 << 40)] {
        match store.read(blob, offset, &mut buf) {
            Ok(0) => {}
            Ok(n) => panic!(
                "blob store: reading past the end returns 0: a read of {blob} at {offset} \
                 returned {n} bytes"
            ),
            Err(e) => panic!(
                "blob store: reading past the end returns 0: a read of {blob} at {offset} \
                 failed: {e}"
            ),
        }
    }
}

/// Writes `content` in the given piece sizes (the rest in one last piece) and
/// finishes the blob.
fn store_blob(store: &mut dyn BlobStore, content: &[u8], pieces: &[usize]) -> BlobRef {
    let id = match store.begin() {
        Ok(id) => id,
        Err(e) => panic!("blob store: begin failed: {e}"),
    };
    let mut rest = content;
    let mut sizes = pieces.iter().copied();
    while !rest.is_empty() {
        let take = sizes.next().unwrap_or(rest.len()).min(rest.len());
        let (piece, tail) = rest.split_at(take);
        if let Err(e) = store.write(id, piece) {
            panic!("blob store: writing {} bytes failed: {e}", piece.len());
        }
        rest = tail;
    }
    match store.finish(id) {
        Ok(blob) => blob,
        Err(e) => panic!(
            "blob store: finishing a blob of {} bytes failed: {e}",
            content.len()
        ),
    }
}

/// Checks two handles onto one store, `one` and the `other` it gave: what one
/// stores the other reads, writes in progress on both at once do not mix,
/// and the same content written through both at once gets one name. Returns
/// the blobs stored, with their content.
fn check_shared(one: &mut dyn BlobStore, other: &mut dyn BlobStore) -> Vec<(BlobRef, Vec<u8>)> {
    let near = b"stored through a second handle".to_vec();
    let near_ref = store_blob(other, &near, &[6]);
    expect_content(
        one,
        &near_ref,
        &near,
        "what one handle stores, another reads",
    );

    // Four writes in progress at once, two on each handle: two of different
    // content, and two of the same.
    let same = pattern(150_000, 0x5a5e);
    let contents = [
        pattern(70_000, 0x0e1),
        pattern(90_000, 0x0e2),
        same.clone(),
        same,
    ];
    let handles: [&mut dyn BlobStore; 2] = [one, other];
    let mut ids: Vec<BlobWriteId> = Vec::new();
    for index in 0..contents.len() {
        match handles[index % 2].begin() {
            Ok(id) => ids.push(id),
            Err(e) => panic!("blob store: begin on one of two handles failed: {e}"),
        }
    }
    for start in (0..150_000).step_by(40_000) {
        for (index, content) in contents.iter().enumerate() {
            let piece = &content[start.min(content.len())..(start + 40_000).min(content.len())];
            if let Err(e) = handles[index % 2].write(ids[index], piece) {
                panic!("blob store: a write on one of two handles failed: {e}");
            }
        }
    }
    let mut refs = vec![near_ref; contents.len()];
    for index in [3, 0, 2, 1] {
        refs[index] = match handles[index % 2].finish(ids[index]) {
            Ok(blob) => blob,
            Err(e) => panic!("blob store: a finish on one of two handles failed: {e}"),
        };
    }
    if refs[2] != refs[3] {
        panic!(
            "blob store: the same content written through two handles at once gets one name: \
             got {} and {}",
            refs[2], refs[3]
        );
    }
    for (index, content) in contents.iter().enumerate() {
        for handle in &handles {
            expect_content(
                &**handle,
                &refs[index],
                content,
                "writes in progress on two handles at once do not mix",
            );
        }
    }
    let mut stored = vec![(near_ref, near)];
    stored.extend(refs.into_iter().zip(contents));
    stored
}

/// Checks an implementation of [`BlobStore`].
///
/// Each call to `open` must open the same underlying store again, as after a
/// restart. The store must be empty at the start, and must accept blobs of at
/// least a megabyte and four writes in progress at once.
///
/// Checked: an unknown blob is not contained and cannot be read; an aborted
/// write leaves nothing; a blob written in pieces reads back at any offset;
/// reading at or past the end returns 0; the name is the SHA-256 and the
/// length of the content (against [`SHA256_EMPTY`] and [`SHA256_ABC`]); the
/// same content gives the same name however it is written, and different
/// content a different one; writes in progress do not mix; a finished or
/// aborted write cannot be used again; everything survives reopening. If
/// the store gives a second handle ([`BlobStore::share`]): what one handle
/// stores the other reads, writes in progress on both at once do not mix,
/// and the same content written through both at once gets one name.
pub fn check_blob_store(open: &mut dyn FnMut() -> Box<dyn BlobStore>) {
    let empty = blob_ref(SHA256_EMPTY, 0);
    let abc = blob_ref(SHA256_ABC, 3);
    let unknown = BlobRef {
        hash: [0x5a; 32],
        len: 9,
    };

    let mut store = open();
    for blob in [&empty, &abc, &unknown] {
        expect_contains(&*store, blob, false, "an empty store holds no blob");
    }
    let mut buf = [0u8; 16];
    if let Ok(n) = store.read(&unknown, 0, &mut buf) {
        panic!("blob store: reading a blob the store does not hold must fail, it returned {n}");
    }

    // An aborted write, of content whose name is known.
    let id = store
        .begin()
        .unwrap_or_else(|e| panic!("blob store: begin failed: {e}"));
    for piece in [&b"a"[..], b"bc"] {
        if let Err(e) = store.write(id, piece) {
            panic!("blob store: write failed: {e}");
        }
    }
    store.abort(id);
    expect_contains(&*store, &abc, false, "an aborted write leaves nothing");
    if store.write(id, b"more").is_ok() {
        panic!("blob store: a write to an aborted blob must fail");
    }
    if store.finish(id).is_ok() {
        panic!("blob store: finishing an aborted blob must fail");
    }
    store.abort(id);
    expect_contains(&*store, &abc, false, "an aborted write leaves nothing");

    let got = store_blob(&mut *store, b"", &[]);
    if got != empty {
        panic!(
            "blob store: the name is the SHA-256 and length of the content: the empty blob is \
             named {got}, expected {empty}"
        );
    }
    expect_content(&*store, &empty, b"", "the empty blob is stored");

    let got = store_blob(&mut *store, b"abc", &[1, 2]);
    if got != abc {
        panic!(
            "blob store: the name is the SHA-256 and length of the content: \"abc\" is named \
             {got}, expected {abc}"
        );
    }
    expect_content(&*store, &abc, b"abc", "a blob written in pieces reads back");
    if read_range(&*store, &abc, 1, 2, 2) != b"bc" || read_range(&*store, &abc, 2, 5, 5) != b"c" {
        panic!("blob store: a read at an offset returns the bytes from that offset on");
    }

    let again = store_blob(&mut *store, b"abc", &[]);
    if again != abc {
        panic!("blob store: the same content twice gives the same name: got {again} and {abc}");
    }
    expect_content(
        &*store,
        &abc,
        b"abc",
        "a blob stored twice still reads back",
    );

    let large = pattern(300_000 + 7, 0xb10b);
    let large_ref = store_blob(&mut *store, &large, &[1, 999, 65_536, 100_000]);
    if large_ref.len != large.len() as u64 {
        panic!(
            "blob store: the name carries the length: a blob of {} bytes is named {large_ref}",
            large.len()
        );
    }
    expect_content(&*store, &large_ref, &large, "a large blob reads back");
    let again = store_blob(&mut *store, &large, &[70_000, 70_000, 70_000]);
    if again != large_ref {
        panic!(
            "blob store: the same content gives the same name however it is written: got \
             {again} and {large_ref}"
        );
    }
    let mut changed = large.clone();
    changed[150_000] ^= 1;
    let changed_ref = store_blob(&mut *store, &changed, &[4096]);
    if changed_ref.hash == large_ref.hash || changed_ref.len != large_ref.len {
        panic!(
            "blob store: different content of the same length gets a different hash and the \
             same length: got {changed_ref} and {large_ref}"
        );
    }
    expect_content(
        &*store,
        &changed_ref,
        &changed,
        "a second large blob reads back",
    );
    expect_content(
        &*store,
        &large_ref,
        &large,
        "the first large blob is unchanged",
    );

    // Two writes in progress at once.
    let left = store
        .begin()
        .unwrap_or_else(|e| panic!("blob store: begin failed: {e}"));
    let right = store
        .begin()
        .unwrap_or_else(|e| panic!("blob store: begin failed: {e}"));
    if left == right {
        panic!("blob store: two writes in progress must have different ids");
    }
    for (id, piece) in [
        (left, &b"left"[..]),
        (right, b"right-hand"),
        (left, b" side"),
    ] {
        if let Err(e) = store.write(id, piece) {
            panic!("blob store: write to one of two blobs in progress failed: {e}");
        }
    }
    let right_ref = store
        .finish(right)
        .unwrap_or_else(|e| panic!("blob store: finish failed: {e}"));
    let left_ref = store
        .finish(left)
        .unwrap_or_else(|e| panic!("blob store: finish failed: {e}"));
    expect_content(
        &*store,
        &left_ref,
        b"left side",
        "writes in progress do not mix",
    );
    expect_content(
        &*store,
        &right_ref,
        b"right-hand",
        "writes in progress do not mix",
    );
    if store.finish(left).is_ok() {
        panic!("blob store: finishing a blob twice must fail");
    }
    if store.write(left, b"late").is_ok() {
        panic!("blob store: a write to a finished blob must fail");
    }
    expect_contains(&*store, &unknown, false, "an unknown blob is not contained");

    let shared = match store.share() {
        Some(mut other) => check_shared(&mut *store, &mut *other),
        None => Vec::new(),
    };

    drop(store);
    let mut store = open();
    for (blob, content) in &shared {
        expect_content(
            &*store,
            blob,
            content,
            "a blob stored through a second handle survives reopening",
        );
    }
    expect_content(&*store, &empty, b"", "the empty blob survives reopening");
    expect_content(&*store, &abc, b"abc", "a small blob survives reopening");
    expect_content(
        &*store,
        &large_ref,
        &large,
        "a large blob survives reopening",
    );
    expect_content(
        &*store,
        &changed_ref,
        &changed,
        "a large blob survives reopening",
    );
    expect_content(
        &*store,
        &left_ref,
        b"left side",
        "a blob survives reopening",
    );
    expect_content(
        &*store,
        &right_ref,
        b"right-hand",
        "a blob survives reopening",
    );
    expect_contains(&*store, &unknown, false, "an unknown blob is not contained");

    let late = pattern(70_000, 0x1a7e);
    let late_ref = store_blob(&mut *store, &late, &[10, 60_000]);
    expect_content(
        &*store,
        &late_ref,
        &late,
        "a reopened store takes new blobs",
    );
    drop(store);
    let store = open();
    expect_content(
        &*store,
        &late_ref,
        &late,
        "a blob stored after reopening survives the next reopening",
    );
    expect_content(
        &*store,
        &abc,
        b"abc",
        "a small blob survives a second reopening",
    );
}

/// Writes `content` for `tenant` in one piece and finishes it as a staged
/// blob until `expires`.
fn stage_blob(store: &mut dyn BlobStore, tenant: &[u8], content: &[u8], expires: u64) -> BlobRef {
    let id = match store.begin_for(tenant) {
        Ok(id) => id,
        Err(e) => panic!("blob store: begin failed: {e}"),
    };
    if let Err(e) = store.write(id, content) {
        panic!("blob store: writing {} bytes failed: {e}", content.len());
    }
    match store.finish_staged(id, Timestamp(expires)) {
        Ok(blob) => blob,
        Err(e) => panic!(
            "blob store: staging a blob of {} bytes failed: {e}",
            content.len()
        ),
    }
}

fn sweep_blobs(store: &mut dyn BlobStore, before: u64, max: usize) -> usize {
    match store.sweep(Timestamp(before), max) {
        Ok(removed) if removed <= max => removed,
        Ok(removed) => panic!(
            "blob store: a sweep removes no more than it is asked to: asked for {max}, it \
             removed {removed}"
        ),
        Err(e) => panic!("blob store: a sweep failed: {e}"),
    }
}

fn pin_blobs(store: &mut dyn BlobStore, blobs: &[BlobRef]) -> Vec<BlobPin> {
    let mut out = vec![BlobPin::Missing];
    if let Err(e) = store.pin(blobs, &mut out) {
        panic!("blob store: pinning {} blobs failed: {e}", blobs.len());
    }
    if out.len() != blobs.len() + 1 || out[0] != BlobPin::Missing {
        panic!(
            "blob store: pinning pushes one outcome for each blob after what `out` held: \
             {} blobs left {out:?}",
            blobs.len()
        );
    }
    out.remove(0);
    out
}

fn expect_pinned(store: &dyn BlobStore, partition: u32, expected: u64, rule: &str) {
    match store.pinned(partition) {
        Ok(got) if got == Lsn(expected) => {}
        Ok(got) => panic!(
            "blob store: {rule}: the pinned position of partition {partition} is {got}, \
             expected {expected}"
        ),
        Err(e) => panic!("blob store: {rule}: reading the pinned position failed: {e}"),
    }
}

fn expect_swept(store: &dyn BlobStore, expected: u64, rule: &str) {
    match store.swept() {
        Ok(got) if got == Timestamp(expected) => {}
        Ok(got) => panic!(
            "blob store: {rule}: the time recorded for sweeps is {}, expected {expected}",
            got.0
        ),
        Err(e) => panic!("blob store: {rule}: reading the time recorded for sweeps failed: {e}"),
    }
}

/// Checks the staging of an implementation of [`BlobStore`] that stages.
///
/// Each call to `open` must open the same underlying store again, as after a
/// restart, which may also be a crash. The store must be empty at the start
/// and name blobs by their content, as without tenant keying.
///
/// Checked: the store says it stages; a staged blob gets the name a
/// finished one would and reads back, also after reopening; staging a blob
/// kept for good leaves it kept for good; staging a staged blob again keeps
/// the later expiry; pinning reports a staged blob as pinned, one kept for
/// good as kept and an unknown one as missing, in order, keeps a pinned
/// blob for good, also after reopening, and reports kept when done again; a
/// sweep removes the staged blobs whose expiry is before the time it is
/// given and no other, and no more than it is asked to, and a sweep after
/// reopening removes what an earlier one removed; a sweep that removes
/// blobs records the latest time it was given, which never goes back and
/// survives reopening; the pinned position is kept for each partition and
/// survives reopening; keeping every staged blob for good keeps each one
/// it reports, so that no sweep removes them, also after reopening.
pub fn check_staging_blob_store(open: &mut dyn FnMut() -> Box<dyn BlobStore>) {
    let abc = blob_ref(SHA256_ABC, 3);
    let unknown = BlobRef {
        hash: [0x5a; 32],
        len: 9,
    };
    let mut store = open();
    if !store.stages() {
        panic!("blob store: a store checked for staging must say that it stages");
    }
    expect_pinned(&*store, 0, 0, "an empty store has pinned nothing");
    expect_swept(&*store, 0, "a store that has swept nothing records no time");

    let got = stage_blob(&mut *store, b"", b"abc", 1_000);
    if got != abc {
        panic!(
            "blob store: a staged blob gets the name a finished one would: \"abc\" is named \
             {got}, expected {abc}"
        );
    }
    expect_content(&*store, &abc, b"abc", "a staged blob reads back");
    let large = pattern(150_000, 0x57a6);
    let large_ref = stage_blob(&mut *store, b"", &large, 2_000);
    expect_content(
        &*store,
        &large_ref,
        &large,
        "a large staged blob reads back",
    );
    let kept = store_blob(&mut *store, b"kept for good", &[]);
    let again = stage_blob(&mut *store, b"", b"kept for good", 10);
    if again != kept {
        panic!("blob store: staging a blob kept for good gives its name: got {again} and {kept}");
    }
    let pinned_content = pattern(1000, 0x9147);
    let pinned = stage_blob(&mut *store, b"", &pinned_content, 500);
    for expires in [3_000, 1_500] {
        let again = stage_blob(&mut *store, b"", b"abc", expires);
        if again != abc {
            panic!("blob store: staging the same content again gives the same name: got {again}");
        }
    }

    let got = pin_blobs(&mut *store, &[pinned, kept, unknown]);
    if got != [BlobPin::Pinned, BlobPin::Kept, BlobPin::Missing] {
        panic!(
            "blob store: pinning a staged blob, one kept for good and an unknown one reports \
             them pinned, kept and missing: got {got:?}"
        );
    }
    let got = pin_blobs(&mut *store, &[pinned]);
    if got != [BlobPin::Kept] {
        panic!("blob store: pinning a pinned blob again reports it kept: got {got:?}");
    }
    expect_content(
        &*store,
        &pinned,
        &pinned_content,
        "a pinned blob reads back",
    );

    for (partition, lsn) in [(0, 5), (1, 7), (0, 6)] {
        if let Err(e) = store.save_pinned(partition, Lsn(lsn)) {
            panic!("blob store: saving the pinned position failed: {e}");
        }
    }
    expect_pinned(&*store, 0, 6, "the last position saved is the one read");
    expect_pinned(&*store, 1, 7, "each partition has a position of its own");
    expect_pinned(&*store, 2, 0, "a partition never saved has pinned nothing");

    drop(store);
    let mut store = open();
    expect_content(&*store, &abc, b"abc", "a staged blob survives reopening");
    expect_content(
        &*store,
        &large_ref,
        &large,
        "a large staged blob survives reopening",
    );
    expect_content(
        &*store,
        &pinned,
        &pinned_content,
        "a pinned blob survives reopening",
    );
    expect_content(
        &*store,
        &kept,
        b"kept for good",
        "a blob kept for good survives reopening",
    );
    expect_pinned(&*store, 0, 6, "the pinned position survives reopening");
    expect_pinned(&*store, 1, 7, "the pinned position survives reopening");

    let removed = sweep_blobs(&mut *store, 2_000, 10);
    if removed != 0 {
        panic!(
            "blob store: a sweep removes only blobs whose expiry is before the time it is \
             given: a sweep before 2000 removed {removed}"
        );
    }
    expect_content(
        &*store,
        &large_ref,
        &large,
        "a sweep leaves a blob that has not expired",
    );
    let removed = sweep_blobs(&mut *store, 2_001, 10);
    if removed != 1 {
        panic!("blob store: a sweep removes the one blob that expired: it removed {removed}");
    }
    expect_swept(
        &*store,
        2_001,
        "a sweep that removes a blob records its time",
    );
    expect_contains(&*store, &large_ref, false, "a swept blob is gone");
    let mut buf = [0u8; 16];
    if let Ok(n) = store.read(&large_ref, 0, &mut buf) {
        panic!("blob store: reading a swept blob must fail, it returned {n}");
    }
    expect_content(
        &*store,
        &abc,
        b"abc",
        "a blob staged again keeps the later expiry",
    );
    if sweep_blobs(&mut *store, 3_001, 10) != 1 {
        panic!("blob store: a sweep removes the blob staged until the later expiry once it passes");
    }
    expect_swept(&*store, 3_001, "a later sweep records its later time");
    expect_contains(&*store, &abc, false, "a swept blob is gone");
    let mut small = Vec::new();
    for at in 0..5u64 {
        small.push(stage_blob(&mut *store, b"", &at.to_le_bytes(), 100 + at));
    }
    for expected in [2, 2, 1, 0] {
        let removed = sweep_blobs(&mut *store, 200, 2);
        if removed != expected {
            panic!(
                "blob store: sweeps of at most 2 blobs, of 5 expired, remove 2, 2, 1 and then \
                 none: one removed {removed}, expected {expected}"
            );
        }
    }
    expect_swept(
        &*store,
        3_001,
        "the time recorded for sweeps never goes back",
    );
    expect_content(
        &*store,
        &pinned,
        &pinned_content,
        "a sweep leaves a pinned blob",
    );
    expect_content(
        &*store,
        &kept,
        b"kept for good",
        "a sweep leaves a blob kept for good",
    );

    drop(store);
    let mut store = open();
    expect_swept(
        &*store,
        3_001,
        "the time recorded for sweeps survives reopening",
    );
    // A crash may undo a removal; a later sweep does it again.
    sweep_blobs(&mut *store, 3_001, 100);
    for blob in small.iter().chain([&abc, &large_ref]) {
        expect_contains(&*store, blob, false, "a swept blob stays gone");
    }
    expect_content(
        &*store,
        &pinned,
        &pinned_content,
        "a pinned blob survives reopening after sweeps",
    );
    expect_content(
        &*store,
        &kept,
        b"kept for good",
        "a blob kept for good survives reopening after sweeps",
    );

    let first = stage_blob(&mut *store, b"", b"kept with the rest", 100);
    let second_content = pattern(70_000, 0x4b33);
    let second = stage_blob(&mut *store, b"", &second_content, 100);
    match store.keep_staged() {
        Ok(2) => {}
        Ok(n) => panic!("blob store: keeping the two staged blobs for good kept {n}"),
        Err(e) => panic!("blob store: keeping the staged blobs for good failed: {e}"),
    }
    drop(store);
    let mut store = open();
    let removed = sweep_blobs(&mut *store, u64::MAX, 100);
    if removed != 0 {
        panic!("blob store: a sweep leaves the blobs kept with keep_staged: it removed {removed}");
    }
    let got = pin_blobs(&mut *store, &[first, second]);
    if got != [BlobPin::Kept, BlobPin::Kept] {
        panic!("blob store: blobs kept with keep_staged are kept for good: got {got:?}");
    }
    expect_content(
        &*store,
        &first,
        b"kept with the rest",
        "a blob kept with keep_staged reads back after reopening",
    );
    expect_content(
        &*store,
        &second,
        &second_content,
        "a blob kept with keep_staged reads back after reopening",
    );
}

/// Writes `content` for `tenant` in one piece and finishes it.
fn put(store: &mut dyn BlobStore, tenant: &[u8], content: &[u8]) -> BlobRef {
    let id = match store.begin_for(tenant) {
        Ok(id) => id,
        Err(e) => panic!("blob store: begin failed: {e}"),
    };
    if let Err(e) = store.write(id, content) {
        panic!("blob store: writing {} bytes failed: {e}", content.len());
    }
    match store.finish(id) {
        Ok(blob) => blob,
        Err(e) => panic!("blob store: finish failed: {e}"),
    }
}

/// Checks an implementation of [`BlobStore`] that keeps blobs apart by
/// tenant.
///
/// Each call to `open` must open the same underlying store again, as after a
/// restart. The store must be empty at the start.
///
/// Checked: the same content stored for two tenants gets two names, neither
/// of them the SHA-256 of the content, and within one tenant it gets one;
/// each tenant reads what it stored; a name of one tenant is not held for
/// another, nor for the empty tenant, and reading it there fails as reading
/// a name never stored does; the SHA-256 name of the content is held for no
/// tenant; a staged blob, if the store stages, is kept apart in the same
/// way; all of it survives reopening.
pub fn check_tenant_keyed_blob_store(open: &mut dyn FnMut() -> Box<dyn BlobStore>) {
    let abc = blob_ref(SHA256_ABC, 3);
    let content = pattern(70_000, 0x7e4a);
    let mut store = open();
    let a = put(&mut *store, b"tenant-a", b"abc");
    let b = put(&mut *store, b"tenant-b", b"abc");
    let none = put(&mut *store, b"", b"abc");
    let big = put(&mut *store, b"tenant-a", &content);
    if a == b || a == none || b == none || [a, b, none].contains(&abc) {
        panic!(
            "blob store: the same content gets a name of its own in each tenant, and not its \
             SHA-256: got {a}, {b} and {none}"
        );
    }
    if a.len != 3 || big.len != content.len() as u64 {
        panic!("blob store: a name carries the length of the content: got {a} and {big}");
    }
    let again = put(&mut *store, b"tenant-a", b"abc");
    if again != a {
        panic!("blob store: within a tenant the same content has one name: got {again} and {a}");
    }
    let staged = if store.stages() {
        Some(stage_blob(&mut *store, b"tenant-a", b"staged", u64::MAX))
    } else {
        None
    };
    for round in 0..2 {
        let rule = if round == 0 { "" } else { ", after reopening" };
        let mut owned = vec![
            (&b"tenant-a"[..], a, &b"abc"[..]),
            (b"tenant-b", b, b"abc"),
            (b"", none, b"abc"),
            (b"tenant-a", big, &content),
        ];
        if let Some(staged) = staged {
            owned.push((b"tenant-a", staged, b"staged"));
        }
        for (tenant, blob, bytes) in &owned {
            match store.contains_for(tenant, blob) {
                Ok(true) => {}
                other => panic!(
                    "blob store: a tenant holds what it stored{rule}: contains_for({blob}) \
                     returned {other:?}"
                ),
            }
            let mut buf = vec![0u8; bytes.len() + 10];
            match store.read_for(tenant, blob, 0, &mut buf) {
                Ok(n) if buf[..n] == **bytes => {}
                Ok(n) => panic!(
                    "blob store: a tenant reads what it stored{rule}: {blob} read back as {}",
                    describe(&buf[..n])
                ),
                Err(e) => panic!("blob store: a tenant reads what it stored{rule}: {e}"),
            }
        }
        let mut foreign = vec![
            (&b"tenant-b"[..], a),
            (b"", a),
            (b"tenant-a", b),
            (b"tenant-a", none),
            (b"tenant-b", big),
            (b"tenant-a", abc),
            (b"tenant-b", abc),
            (b"", abc),
        ];
        if let Some(staged) = staged {
            foreign.push((b"tenant-b", staged));
        }
        for (tenant, blob) in foreign {
            match store.contains_for(tenant, &blob) {
                Ok(false) => {}
                other => panic!(
                    "blob store: a name is held only for its tenant{rule}: contains_for({:?}, \
                     {blob}) returned {other:?}",
                    String::from_utf8_lossy(tenant)
                ),
            }
            match store.read_for(tenant, &blob, 0, &mut [0u8; 16]) {
                Err(StoreError::NotFound) => {}
                other => panic!(
                    "blob store: reading another tenant's name is not found, as a name never \
                     stored is{rule}: read_for({:?}, {blob}) returned {other:?}",
                    String::from_utf8_lossy(tenant)
                ),
            }
        }
        drop(store);
        store = open();
    }
}

/// What kind of operation a step counted by [`IoSteps`] was.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// `Dir::create`.
    Create,
    /// `Dir::remove`.
    Remove,
    /// `Dir::rename`.
    Rename,
    /// `Dir::link_into`.
    Link,
    /// `Dir::sync`.
    DirSync,
    /// `Dir::subdir`.
    Subdir,
    /// `Dir::begin_prepare`.
    Prepare,
    /// `File::write_at`.
    Write,
    /// `File::sync`.
    FileSync,
    /// `File::set_len`.
    SetLen,
    /// `File::begin_write_sync`.
    WriteSync,
    /// `Dir::begin_sync`.
    BeginDirSync,
}

enum Plan {
    /// Count and do nothing else.
    Count,
    /// At the step: run the hook, then refuse that operation and every later
    /// one.
    Crash,
    /// At the step: refuse that one operation.
    Fail,
    /// At the step: run the hook, then let the operation through.
    Call,
}

struct StepState {
    count: u64,
    trace: Vec<StepKind>,
    stopped: bool,
    at: u64,
    plan: Plan,
    hook: Option<Box<dyn FnMut() + Send>>,
}

/// Counts the operations that change storage, made through the directories
/// it wraps, and can interfere at a chosen one.
///
/// A step is one call of `Dir::create`, `remove`, `rename`, `link_into`,
/// `sync`, `subdir`, `begin_prepare` or `begin_sync`, or of
/// `File::write_at`, `sync`, `set_len` or `begin_write_sync`, on a wrapped
/// directory or on a file or directory obtained from one. Steps are numbered from 1. Calls that only
/// read are not counted.
///
/// Clones share the same count. A typical crash test runs a scenario once
/// under [`IoSteps::new`] to learn how many steps it takes, then runs it
/// again from the same starting point under [`IoSteps::crash_at`] with a
/// step picked from that range.
#[derive(Clone)]
pub struct IoSteps {
    state: Arc<Mutex<StepState>>,
}

impl Default for IoSteps {
    fn default() -> IoSteps {
        IoSteps::new()
    }
}

impl IoSteps {
    fn with(plan: Plan, at: u64, hook: Option<Box<dyn FnMut() + Send>>) -> IoSteps {
        IoSteps {
            state: Arc::new(Mutex::new(StepState {
                count: 0,
                trace: Vec::new(),
                stopped: false,
                at,
                plan,
                hook,
            })),
        }
    }

    /// Only counts.
    pub fn new() -> IoSteps {
        IoSteps::with(Plan::Count, 0, None)
    }

    /// Stands for a crash just before step `step` takes effect: when that
    /// step is reached, `crash` is called (a test passes `SimDisk::crash`
    /// here), and that operation and every later one through the wrapped
    /// directories and their files, reads included, fails. The store under
    /// test is left like a process that has died: it can no longer see or
    /// change the disk.
    pub fn crash_at(step: u64, crash: impl FnMut() + Send + 'static) -> IoSteps {
        IoSteps::with(Plan::Crash, step, Some(Box::new(crash)))
    }

    /// Makes step `step` fail with an error, without the operation reaching
    /// the directory underneath. Every other operation goes through.
    pub fn fail_at(step: u64) -> IoSteps {
        IoSteps::with(Plan::Fail, step, None)
    }

    /// Calls `hook` just before step `step`, which then goes through. A test
    /// uses this to arm a fault of the disk underneath, such as
    /// `SimDisk::fail_next_syncs`, for exactly that operation.
    pub fn call_at(step: u64, hook: impl FnMut() + Send + 'static) -> IoSteps {
        IoSteps::with(Plan::Call, step, Some(Box::new(hook)))
    }

    /// Wraps `dir` so that operations through it are counted.
    pub fn wrap(&self, dir: Arc<dyn Dir>) -> Arc<dyn Dir> {
        Arc::new(StepDir {
            inner: dir,
            steps: self.clone(),
        })
    }

    /// The number of steps attempted so far, including one that was refused.
    pub fn count(&self) -> u64 {
        self.lock().count
    }

    /// The kind of every step so far, in order: `trace()[0]` is step 1.
    pub fn trace(&self) -> Vec<StepKind> {
        self.lock().trace.clone()
    }

    /// Whether the step given to [`IoSteps::crash_at`] has been reached.
    pub fn crashed(&self) -> bool {
        self.lock().stopped
    }

    fn lock(&self) -> MutexGuard<'_, StepState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn refused() -> io::Error {
        io::Error::other("the simulated process has crashed")
    }

    /// Records a step and decides its fate.
    fn step(&self, kind: StepKind) -> io::Result<()> {
        let mut state = self.lock();
        if state.stopped {
            return Err(IoSteps::refused());
        }
        state.count += 1;
        state.trace.push(kind);
        if state.count != state.at {
            return Ok(());
        }
        match state.plan {
            Plan::Count => Ok(()),
            Plan::Fail => Err(io::Error::other(format!(
                "injected failure of step {} ({kind:?})",
                state.count
            ))),
            Plan::Crash => {
                state.stopped = true;
                let hook = state.hook.take();
                drop(state);
                if let Some(mut hook) = hook {
                    hook();
                }
                Err(IoSteps::refused())
            }
            Plan::Call => {
                let hook = state.hook.take();
                drop(state);
                if let Some(mut hook) = hook {
                    hook();
                }
                Ok(())
            }
        }
    }

    /// Lets a read through unless the crash has happened.
    fn read(&self) -> io::Result<()> {
        if self.lock().stopped {
            return Err(IoSteps::refused());
        }
        Ok(())
    }
}

struct StepDir {
    inner: Arc<dyn Dir>,
    steps: IoSteps,
}

impl StepDir {
    fn file(&self, file: Box<dyn File>) -> Box<dyn File> {
        Box::new(StepFile {
            inner: file,
            steps: self.steps.clone(),
        })
    }
}

impl Dir for StepDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.steps.read()?;
        self.inner.list()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.steps.read()?;
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.steps.read()?;
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.steps.step(StepKind::Create)?;
        Ok(self.file(self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.steps.step(StepKind::Remove)?;
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.steps.step(StepKind::Rename)?;
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.steps.step(StepKind::Link)?;
        self.inner.link_into(name, subdir, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.steps.step(StepKind::DirSync)?;
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.steps.step(StepKind::Subdir)?;
        Ok(self.steps.wrap(self.inner.subdir(name)?))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        self.steps.read()?;
        Ok(self.inner.open_subdir(name)?.map(|d| self.steps.wrap(d)))
    }

    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.steps.step(StepKind::Remove)?;
        self.inner.remove_empty_subdir(name)
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.steps.read()?;
        self.inner.list_subdirs()
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        match self.steps.step(StepKind::Prepare) {
            Ok(()) => self.inner.begin_prepare(name, len),
            Err(e) => Box::new(Ready(Some(Err(e)))),
        }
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

    fn begin_sync(&self) -> Box<dyn Pending> {
        match self.steps.step(StepKind::BeginDirSync) {
            Ok(()) => self.inner.begin_sync(),
            Err(e) => Box::new(Ready(Some(Err(e)))),
        }
    }
}

struct StepFile {
    inner: Box<dyn File>,
    steps: IoSteps,
}

impl File for StepFile {
    fn len(&self) -> io::Result<u64> {
        self.steps.read()?;
        self.inner.len()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.steps.read()?;
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.steps.step(StepKind::Write)?;
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.steps.step(StepKind::FileSync)?;
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.steps.step(StepKind::SetLen)?;
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.steps.step(StepKind::WriteSync)?;
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        if self.steps.read().is_err() {
            return None;
        }
        self.inner.poll_write_sync()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use zr_io::{SimClock, SimDisk};

    fn disk() -> SimDisk {
        SimDisk::new(7, SimClock::new(0))
    }

    #[test]
    fn steps_are_counted_and_traced() {
        let disk = disk();
        let steps = IoSteps::new();
        let dir = steps.wrap(disk.dir("d"));
        let mut file = dir.create("a").unwrap();
        file.write_at(0, b"hello").unwrap();
        file.set_len(3).unwrap();
        file.sync().unwrap();
        assert_eq!(file.len().unwrap(), 3);
        dir.rename("a", "b").unwrap();
        dir.sync().unwrap();
        assert!(dir.exists("b").unwrap());
        assert_eq!(dir.list().unwrap(), vec!["b".to_string()]);
        let sub = dir.subdir("inner").unwrap();
        drop(sub.create("c").unwrap());
        dir.link_into("b", "inner", "d").unwrap();
        assert!(sub.exists("d").unwrap());
        dir.remove("b").unwrap();
        assert_eq!(
            steps.trace(),
            vec![
                StepKind::Create,
                StepKind::Write,
                StepKind::SetLen,
                StepKind::FileSync,
                StepKind::Rename,
                StepKind::DirSync,
                StepKind::Subdir,
                StepKind::Create,
                StepKind::Link,
                StepKind::Remove,
            ]
        );
        assert_eq!(steps.count(), 10);
        assert!(!steps.crashed());
    }

    #[test]
    fn a_crash_stops_everything_from_the_chosen_step_on() {
        let disk = disk();
        let crashes = Arc::new(AtomicU32::new(0));
        let steps = IoSteps::crash_at(3, {
            let disk = disk.clone();
            let crashes = crashes.clone();
            move || {
                crashes.fetch_add(1, Ordering::SeqCst);
                disk.crash();
            }
        });
        let dir = steps.wrap(disk.dir("d"));
        let mut file = dir.create("a").unwrap();
        file.write_at(0, b"x").unwrap();
        assert!(file.sync().is_err(), "the third step is the crash");
        assert!(steps.crashed());
        assert_eq!(crashes.load(Ordering::SeqCst), 1);
        assert!(file.write_at(0, b"y").is_err());
        assert!(file.len().is_err());
        assert!(dir.create("b").is_err());
        assert!(dir.list().is_err());
        assert!(dir.sync().is_err());
        assert_eq!(steps.count(), 3, "nothing is counted after the crash");
        assert_eq!(crashes.load(Ordering::SeqCst), 1, "the hook runs once");
        assert!(
            !disk.dir("d").exists("b").unwrap(),
            "nothing reached the disk after the crash"
        );
    }

    #[test]
    fn a_directory_sync_begun_is_a_step_of_its_own_and_one_struck_by_a_crash_is_refused() {
        let disk = disk();
        let steps = IoSteps::new();
        let dir = steps.wrap(disk.dir("d"));
        drop(dir.create("a").unwrap());
        drop(dir.begin_sync());
        assert_eq!(
            steps.trace(),
            vec![StepKind::Create, StepKind::BeginDirSync]
        );
        let steps = IoSteps::crash_at(2, {
            let disk = disk.clone();
            move || disk.crash()
        });
        let dir = steps.wrap(disk.dir("e"));
        drop(dir.create("a").unwrap());
        let mut sync = dir.begin_sync();
        assert!(sync.poll().expect("refused at once").is_err());
        assert!(sync.poll().is_none(), "told once");
        assert!(steps.crashed());
        assert_eq!(
            steps.trace(),
            vec![StepKind::Create, StepKind::BeginDirSync]
        );
    }

    #[test]
    fn a_failed_step_does_not_reach_the_disk_and_later_ones_do() {
        let disk = disk();
        let steps = IoSteps::fail_at(2);
        let dir = steps.wrap(disk.dir("d"));
        drop(dir.create("a").unwrap());
        assert!(dir.rename("a", "b").is_err());
        assert!(dir.exists("a").unwrap(), "the failed rename did not happen");
        dir.rename("a", "c").unwrap();
        assert!(dir.exists("c").unwrap());
        assert_eq!(steps.count(), 3);
    }

    #[test]
    fn a_hook_runs_just_before_its_step() {
        let disk = disk();
        let steps = IoSteps::call_at(3, {
            let disk = disk.clone();
            move || disk.fail_next_syncs(1)
        });
        let dir = steps.wrap(disk.dir("d"));
        let mut file = dir.create("a").unwrap();
        file.write_at(0, b"x").unwrap();
        assert!(
            file.sync().is_err(),
            "the disk fails the sync the hook armed"
        );
        file.sync().unwrap();
        assert_eq!(disk.stats().failed_syncs, 1);
        assert_eq!(steps.count(), 4);
    }
}
