//! The store in memory: every table a tree in memory, its checkpoint
//! written whole inside the kernel's part of the state.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use zr_core::record::{get_var, put_var};
use zr_core::{
    Lsn, StateStore, StateVersion, StateWrite, StoreError, TableId, TableSpec, counter_add,
    decode_tables, encode_tables,
};

use crate::ledger::Ledger;
use crate::tree::Tree;
use crate::version::Version;

/// What a checkpoint of the store in memory starts with.
const MAGIC: &[u8; 8] = b"ZRMEMST1";

/// The log's room the store in memory needs: `max_batches` at least this
/// many times `snapshot_every`, since the log is kept back to the checkpoint
/// before the newest and the store has no merges.
pub const LOG_ROOM_FACTOR: u64 = 2;

/// The device's write rate taken when none is stated, in bytes a second.
pub const DEVICE_RATE_ASSUMED: u64 = 1_000_000_000;

/// Checks the log's room against how often the store in memory writes its
/// checkpoint, at start. `max_batches` counts batches and `snapshot_every`
/// records; a stretch of n records takes at most n batches, so the
/// comparison is safe.
///
/// The text of a refusal names both settings and the value that fits.
pub fn check_log_room(max_batches: u64, snapshot_every: u64) -> Result<(), String> {
    if snapshot_every == 0 {
        return Err(
            "an application with tables needs snapshots: snapshot_every is 0, and \
                    without a checkpoint the log could never be released"
                .to_string(),
        );
    }
    let need = snapshot_every.saturating_mul(LOG_ROOM_FACTOR);
    if max_batches >= need {
        return Ok(());
    }
    Err(format!(
        "the log's room is too small for the store in memory: max_batches is {max_batches} and \
         must be at least {LOG_ROOM_FACTOR} x snapshot_every ({snapshot_every}), so set \
         max_batches to {need} or more, or snapshot_every to {} or less",
        max_batches / LOG_ROOM_FACTOR
    ))
}

/// Checks the bound of the store in memory: it writes the whole state at
/// every checkpoint, so the state's bytes times the records a second,
/// divided by `snapshot_every`, must stay under a tenth of the device's
/// write rate. Returns the warning when it does not.
///
/// `device_rate` is the stated rate in bytes a second, if one is stated;
/// otherwise [`DEVICE_RATE_ASSUMED`] is taken, and the warning says which.
pub fn checkpoint_bound(
    state_bytes: u64,
    records_per_sec: f64,
    snapshot_every: u64,
    device_rate: Option<u64>,
) -> Option<String> {
    if snapshot_every == 0 || records_per_sec <= 0.0 {
        return None;
    }
    let (rate, source) = match device_rate {
        Some(rate) => (rate.max(1), "the stated device_rate"),
        None => (
            DEVICE_RATE_ASSUMED,
            "assumed, since no device_rate is stated",
        ),
    };
    let written = state_bytes as f64 * records_per_sec / snapshot_every as f64;
    if written <= rate as f64 / 10.0 {
        return None;
    }
    let fits = (state_bytes as f64 * records_per_sec * 10.0 / rate as f64).ceil() as u64;
    Some(format!(
        "the store in memory writes its whole state, {state_bytes} bytes, every snapshot_every \
         ({snapshot_every}) records; at {records_per_sec:.0} records a second that is \
         {written:.0} bytes a second, over a tenth of the device's write rate of {rate} bytes a \
         second ({source}). Raise snapshot_every to {fits} or more, with max_batches to \
         {LOG_ROOM_FACTOR} times that"
    ))
}

/// The newest version, where readers find it and wait for a position.
struct Slot {
    newest: Mutex<Arc<Version>>,
    published: Condvar,
    /// The highest position a reader waits for.
    wanted: AtomicU64,
    /// The wakes of readers, for the tests.
    #[cfg(test)]
    wakes: AtomicU64,
}

/// A handle on the newest version a store published, for other threads:
/// to take it, or to wait until one holds a position.
#[derive(Clone)]
pub struct Watch {
    slot: Arc<Slot>,
}

impl Watch {
    /// The newest version published.
    pub fn latest(&self) -> Arc<Version> {
        self.slot
            .newest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Waits until a version at `at` or past it is published, for at most
    /// `timeout`. At the timeout, returns the newest version as the error.
    pub fn wait(&self, at: Lsn, timeout: Duration) -> Result<Arc<Version>, Arc<Version>> {
        let deadline = Instant::now() + timeout;
        let mut newest = self.slot.newest.lock().unwrap_or_else(|e| e.into_inner());
        if newest.at >= at {
            return Ok(newest.clone());
        }
        self.slot.wanted.fetch_max(at.0, Ordering::AcqRel);
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(newest.clone());
            }
            newest = self
                .slot
                .published
                .wait_timeout(newest, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
            if newest.at >= at {
                return Ok(newest.clone());
            }
        }
    }
}

/// The store of a partition's tables, in memory.
///
/// Its checkpoint is every table written whole, which the standby saves
/// inside its own part of the state through
/// [`SnapshotStore`](zr_core::SnapshotStore), as a snapshot is saved
/// today. [`check_log_room`] and [`checkpoint_bound`] say where that stops
/// being enough.
pub struct MemStore {
    specs: Vec<TableSpec>,
    recorded: Option<Vec<TableSpec>>,
    ids: Arc<[TableId]>,
    lanes: Vec<usize>,
    trees: Vec<Tree>,
    position: Lsn,
    changed: bool,
    newest: Arc<Version>,
    slot: Arc<Slot>,
    /// What the versions published keep that the newest does not.
    ledger: Ledger,
    /// A version published while a reader held the slot, to place at the
    /// next step.
    pending: bool,
    scratch: Vec<u8>,
}

impl MemStore {
    /// An empty store of `tables` at position zero.
    pub fn new(tables: &[TableSpec]) -> MemStore {
        let mut specs = tables.to_vec();
        specs.sort_by_key(|spec| spec.id);
        let ids: Arc<[TableId]> = specs.iter().map(|spec| spec.id).collect();
        let lanes = specs.iter().map(TableSpec::lanes).collect();
        let trees = vec![Tree::default(); specs.len()];
        let mut ledger = Ledger::default();
        let newest = Arc::new(Version {
            at: Lsn(0),
            ids: ids.clone(),
            trees: trees.clone().into_boxed_slice(),
            stamp: ledger.now(),
            figures: ledger.figures(),
        });
        ledger.settle(&newest);
        let slot = Arc::new(Slot {
            newest: Mutex::new(newest.clone()),
            published: Condvar::new(),
            wanted: AtomicU64::new(0),
            #[cfg(test)]
            wakes: AtomicU64::new(0),
        });
        MemStore {
            specs,
            recorded: None,
            ids,
            lanes,
            trees,
            position: Lsn(0),
            changed: false,
            newest,
            slot,
            ledger,
            pending: false,
            scratch: Vec::new(),
        }
    }

    /// A handle on its newest version, for other threads.
    pub fn watch(&self) -> Watch {
        Watch {
            slot: self.slot.clone(),
        }
    }

    /// The newest version published, as its own type.
    pub fn newest(&self) -> &Arc<Version> {
        &self.newest
    }

    /// The bytes of the keys and values it holds.
    pub fn bytes(&self) -> usize {
        self.trees.iter().map(Tree::bytes).sum()
    }

    fn at(&self, table: TableId) -> usize {
        match self.ids.binary_search(&table) {
            Ok(at) => at,
            Err(_) => panic!("table {table} is not declared"),
        }
    }

    /// Places the newest version where readers find it, unless one holds
    /// the slot; the standby never waits for it.
    ///
    /// The version it takes the place of goes after the lock is let go, so
    /// that a reader taking the newest never waits on the drop of the nodes
    /// written since. Readers are woken only when one waits for a position
    /// that version did not hold: a reader says what it waits for under the
    /// lock before it waits, so the lock taken here orders that before the
    /// look at it, and no wake is lost.
    fn place(&mut self) {
        match self.slot.newest.try_lock() {
            Ok(mut newest) => {
                #[cfg(test)]
                tally::LOCKED.set(true);
                let before = std::mem::replace(&mut *newest, self.newest.clone());
                #[cfg(test)]
                tally::LOCKED.set(false);
                drop(newest);
                self.pending = false;
                if self.slot.wanted.load(Ordering::Acquire) > before.at.0 {
                    #[cfg(test)]
                    self.slot.wakes.fetch_add(1, Ordering::Relaxed);
                    self.slot.published.notify_all();
                }
                drop(before);
            }
            Err(_) => self.pending = true,
        }
    }
}

impl StateWrite for MemStore {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        let at = self.at(table);
        assert!(
            self.lanes[at] == 0,
            "table {table} holds counters: it takes add, not put"
        );
        self.trees[at].put(key, value, &mut self.ledger);
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        let at = self.at(table);
        self.trees[at].delete(key, &mut self.ledger);
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        let at = self.at(table);
        self.trees[at].delete_range(from, to, &mut self.ledger);
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        let at = self.at(table);
        let width = self.lanes[at];
        assert!(
            width > 0,
            "table {table} holds records: it takes put, not add"
        );
        self.scratch.clear();
        if let Some(old) = self.trees[at].get(key) {
            self.scratch.extend_from_slice(old);
        }
        counter_add(&mut self.scratch, width, lanes);
        self.trees[at].put(key, &self.scratch, &mut self.ledger);
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        self.trees[self.at(table)].get(key)
    }

    fn boundary(&mut self) {}
}

impl StateStore for MemStore {
    fn tables(&self) -> &[TableSpec] {
        &self.specs
    }

    fn recorded(&self) -> Option<&[TableSpec]> {
        self.recorded.as_deref()
    }

    fn position(&self) -> Lsn {
        self.position
    }

    fn record(&mut self, lsn: Lsn) -> Option<&mut dyn StateWrite> {
        if lsn <= self.position {
            return None;
        }
        self.position = lsn;
        self.changed = true;
        Some(self)
    }

    fn publish(&mut self) -> Option<Arc<dyn StateVersion>> {
        if !self.changed {
            return None;
        }
        self.changed = false;
        self.newest = Arc::new(Version {
            at: self.position,
            ids: self.ids.clone(),
            trees: self.trees.clone().into_boxed_slice(),
            stamp: self.ledger.now(),
            figures: self.ledger.figures(),
        });
        // Counted once the store and the slot hold it in place of the one
        // before, so that one counts as alive only if another holds it.
        self.place();
        self.ledger.settle(&self.newest);
        Some(self.newest.clone())
    }

    fn version(&self) -> Arc<dyn StateVersion> {
        self.newest.clone()
    }

    fn wanted(&self) -> bool {
        self.slot.wanted.load(Ordering::Acquire) > self.newest.at.0
            && self.position > self.newest.at
    }

    fn checkpoint_bytes(&self) -> u64 {
        self.bytes() as u64
    }

    fn step(&mut self) -> Result<bool, StoreError> {
        if self.pending {
            self.place();
            return Ok(!self.pending);
        }
        Ok(false)
    }

    fn must_wait(&self) -> bool {
        false
    }

    fn checkpoint(&mut self, out: &mut Vec<u8>) -> Result<(), StoreError> {
        out.extend_from_slice(MAGIC);
        encode_tables(&self.specs, out);
        for tree in &self.trees {
            put_var(out, tree.len() as u64);
            tree.range(zr_core::KeyRange::all(), usize::MAX, &mut |k, v| {
                put_var(out, k.len() as u64);
                out.extend_from_slice(k);
                put_var(out, v.len() as u64);
                out.extend_from_slice(v);
            });
        }
        Ok(())
    }

    fn restore(&mut self, at: Lsn, bytes: &[u8]) -> Result<usize, StoreError> {
        let bad = || StoreError::Corrupt("the checkpoint of the tables is cut short".into());
        if bytes.get(..MAGIC.len()) != Some(&MAGIC[..]) {
            return Err(StoreError::Corrupt(
                "not a checkpoint of the store in memory".into(),
            ));
        }
        let mut pos = MAGIC.len();
        let (recorded, took) =
            decode_tables(&bytes[pos..]).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        pos += took;
        let var = |pos: &mut usize| -> Result<usize, StoreError> {
            let (v, took) = get_var(bytes.get(*pos..).ok_or_else(bad)?).ok_or_else(bad)?;
            *pos += took;
            usize::try_from(v).map_err(|_| bad())
        };
        let mut trees = vec![Tree::default(); self.specs.len()];
        for spec in &recorded {
            let slot = self.ids.binary_search(&spec.id).ok();
            let count = var(&mut pos)?;
            for _ in 0..count {
                let klen = var(&mut pos)?;
                let key = bytes.get(pos..pos + klen).ok_or_else(bad)?;
                pos += klen;
                let vlen = var(&mut pos)?;
                let value = bytes.get(pos..pos + vlen).ok_or_else(bad)?;
                pos += vlen;
                if let Some(slot) = slot {
                    trees[slot].put(key, value, &mut self.ledger);
                }
            }
        }
        // What the versions published before hold of the trees let go, they
        // alone keep now.
        for tree in std::mem::replace(&mut self.trees, trees) {
            tree.let_go(&mut self.ledger);
        }
        self.recorded = Some(recorded);
        self.position = at;
        self.changed = true;
        self.publish();
        Ok(pos)
    }
}

/// What the tests count of versions: those dropped, and of them those
/// dropped while the slot's lock was held, on this thread.
#[cfg(test)]
pub(crate) mod tally {
    use std::cell::Cell;

    thread_local! {
        /// Whether this thread holds the slot's lock.
        pub(super) static LOCKED: Cell<bool> = const { Cell::new(false) };
        static DROPPED: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
    }

    pub(crate) fn dropped() {
        let (all, locked) = DROPPED.get();
        DROPPED.set((all + 1, locked + u64::from(LOCKED.get())));
    }

    /// The versions dropped since it was last taken, and of them those
    /// dropped under the slot's lock.
    pub(super) fn take() -> (u64, u64) {
        DROPPED.replace((0, 0))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::thread;

    use zr_core::{KeyRange, check_tables};

    use super::*;

    const A: TableId = TableId(1);
    const C: TableId = TableId(2);

    fn tables() -> Vec<TableSpec> {
        vec![
            TableSpec::records(A, "accounts"),
            TableSpec::counters(C, "balances", 2).point_only(),
        ]
    }

    #[test]
    fn log_room_in_memory_is_checked_with_factor_two() {
        // The ledger of the design: a checkpoint every million records.
        let refused = check_log_room(1 << 20, 1_000_000).unwrap_err();
        assert!(refused.contains("max_batches is 1048576"), "{refused}");
        assert!(refused.contains("snapshot_every (1000000)"), "{refused}");
        assert!(refused.contains("2000000 or more"), "{refused}");
        assert_eq!(check_log_room(1 << 21, 1_000_000), Ok(()));
        assert_eq!(check_log_room(2_000_000, 1_000_000), Ok(()));
        assert!(check_log_room(1_999_999, 1_000_000).is_err());
        // The defaults of today fit.
        assert_eq!(check_log_room(1 << 20, 100_000), Ok(()));
        assert!(check_log_room(1 << 20, 0).is_err());
    }

    #[test]
    fn the_bound_of_the_store_in_memory_says_which_rate() {
        // 1 GiB at 100,000 records a second, every 100,000 records: 1 GiB a
        // second written, over a tenth of 1 GB/s.
        let warned = checkpoint_bound(1 << 30, 100_000.0, 100_000, None).unwrap();
        assert!(warned.contains("assumed"), "{warned}");
        assert!(warned.contains("1073741824"), "{warned}");
        let stated = checkpoint_bound(1 << 30, 100_000.0, 100_000, Some(4_000_000_000)).unwrap();
        assert!(stated.contains("the stated device_rate"), "{stated}");
        // A million records between checkpoints is within it.
        assert_eq!(checkpoint_bound(1 << 30, 100_000.0, 1_100_000, None), None);
        assert_eq!(checkpoint_bound(1 << 30, 0.0, 100_000, None), None);
    }

    #[test]
    fn a_record_is_applied_once() {
        let mut store = MemStore::new(&tables());
        store.record(Lsn(1)).unwrap().add(C, b"a", &[5, 1]);
        store.record(Lsn(2)).unwrap().add(C, b"a", &[5, 1]);
        assert!(store.record(Lsn(2)).is_none());
        assert!(store.record(Lsn(1)).is_none());
        let mut lanes = [0i128; 2];
        zr_core::counter_lanes(store.named(C, b"a").unwrap(), &mut lanes);
        assert_eq!(lanes, [10, 2]);
        assert_eq!(store.position(), Lsn(2));
    }

    #[test]
    fn a_checkpoint_reads_back_and_records_its_tables() {
        let mut store = MemStore::new(&tables());
        {
            let w = store.record(Lsn(3)).unwrap();
            for n in 0..500u32 {
                w.put(
                    A,
                    format!("k{n:04}").as_bytes(),
                    &vec![n as u8; (n % 50) as usize],
                );
            }
            w.add(C, b"x", &[-7, 9]);
            w.delete_range(A, b"k0100", b"k0200");
        }
        let mut out = Vec::new();
        store.checkpoint(&mut out).unwrap();
        out.extend_from_slice(b"after");

        let mut back = MemStore::new(&tables());
        let took = back.restore(Lsn(3), &out).unwrap();
        assert_eq!(&out[took..], b"after");
        assert_eq!(back.position(), Lsn(3));
        assert_eq!(back.recorded(), Some(&tables()[..]));
        assert_eq!(check_tables(&tables(), back.recorded(), true), Ok(()));
        let (a, b) = (store.newest().clone(), back.newest().clone());
        assert_eq!(b.position(), Lsn(3));
        assert_eq!(a.len(A), 0, "nothing published before the checkpoint");
        assert_eq!(b.len(A), 400);
        assert_eq!(b.get(A, b"k0099"), Some(&vec![99u8; 49][..]));
        assert_eq!(b.get(A, b"k0150"), None);
        assert!(b.get(C, b"x").is_some());
        for cut in 0..took {
            assert!(
                MemStore::new(&tables())
                    .restore(Lsn(3), &out[..cut])
                    .is_err()
            );
        }
    }

    #[test]
    fn a_version_does_not_change_after_it_is_published() {
        let mut store = MemStore::new(&tables());
        store.record(Lsn(1)).unwrap().put(A, b"k", b"1");
        let one = store.publish().unwrap();
        assert!(store.publish().is_none(), "nothing changed");
        store.record(Lsn(2)).unwrap().put(A, b"k", b"2");
        store.record(Lsn(3)).unwrap().delete(A, b"k");
        let three = store.publish().unwrap();
        let mut out = Vec::new();
        assert!(one.get(A, b"k", &mut out).unwrap());
        assert_eq!(out, b"1");
        assert_eq!(one.position(), Lsn(1));
        assert_eq!(three.get_in_memory(A, b"k"), Ok(None));
        let mut seen = 0;
        assert!(
            one.range(A, KeyRange::all(), 10, &mut |_, _| seen += 1)
                .unwrap()
        );
        assert_eq!(seen, 1);
    }

    #[test]
    fn a_reader_waits_for_its_position() {
        let mut store = MemStore::new(&tables());
        let watch = store.watch();
        let waiter = thread::spawn(move || watch.wait(Lsn(5), Duration::from_secs(20)));
        let mut lsn = 0;
        while !waiter.is_finished() {
            lsn += 1;
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(A, b"k", &lsn.to_le_bytes());
            if store.wanted() || lsn % 3 == 0 {
                store.publish();
            }
            store.step().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        let version = match waiter.join().unwrap() {
            Ok(version) => version,
            Err(_) => panic!("published in time"),
        };
        assert!(version.position() >= Lsn(5));
        let late = store
            .watch()
            .wait(Lsn(lsn + 100), Duration::from_millis(10));
        assert!(
            late.is_err(),
            "a position not reached is told at the timeout"
        );
    }

    /// A publish wakes readers only when one waits for a position the
    /// version before it did not hold: with none waiting, it makes no call
    /// to wake them.
    #[test]
    fn a_publish_with_no_reader_waiting_wakes_no_one() {
        let mut store = MemStore::new(&tables());
        let watch = store.watch();
        for lsn in 1..=1000 {
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(A, b"k", &lsn.to_le_bytes());
            store.publish();
        }
        assert_eq!(watch.latest().position(), Lsn(1000));
        assert_eq!(store.slot.wakes.load(Ordering::Relaxed), 0);
    }

    /// The version a publish takes the place of is let go after the slot's
    /// lock: a reader taking the newest never waits on a drop of the nodes
    /// the writes since copied.
    #[test]
    fn a_publish_lets_the_version_before_go_outside_the_lock() {
        let mut store = MemStore::new(&tables());
        tally::take();
        for lsn in 1..=100 {
            store
                .record(Lsn(lsn))
                .unwrap()
                .put(A, b"k", &lsn.to_le_bytes());
            drop(store.publish());
        }
        let (dropped, locked) = tally::take();
        assert!(dropped >= 99, "{dropped} versions dropped");
        assert_eq!(locked, 0, "{locked} of {dropped} dropped under the lock");
    }

    #[test]
    #[should_panic(expected = "takes add, not put")]
    fn a_put_on_counters_is_a_fault() {
        let mut store = MemStore::new(&tables());
        store.record(Lsn(1)).unwrap().put(C, b"k", b"v");
    }

    /// One pass of [`store_write_cost`]: `n` writes through the trait
    /// object, each a value of `value` bytes, into a table warmed with
    /// `warm` records of 32 bytes, a version published every `every` writes
    /// (never if 0). The writes put new keys, or with `over` the warm
    /// records' own keys again, in their order. Returns the nanoseconds of
    /// a write, all told; of those the nanoseconds spent publishing, which
    /// drops the versions no one holds; and the nanoseconds of a read of
    /// each key written, afterwards.
    fn write_pass(warm: u64, n: u64, value: usize, every: u64, over: bool) -> (f64, f64, f64) {
        let mut store = MemStore::new(&tables());
        let mut rng = zr_base::Rng::new(7);
        let keys: Vec<[u8; 16]> = (0..warm.max(n))
            .map(|_| {
                let mut k = [0u8; 16];
                rng.fill(&mut k);
                k
            })
            .collect();
        let warm_value = [7u8; 32];
        for (i, k) in keys.iter().take(warm as usize).enumerate() {
            let w = store.record(Lsn(i as u64 + 1)).unwrap();
            w.put(A, k, &warm_value);
        }
        store.publish();
        // A new key is the first half of a warm one, which no warm key is.
        let width = if over { 16 } else { 8 };
        let value = vec![9u8; value];
        let mut publishing = Duration::ZERO;
        let start = Instant::now();
        for (i, k) in keys.iter().take(n as usize).enumerate() {
            let lsn = Lsn(warm + i as u64 + 1);
            let w: &mut dyn StateWrite = store.record(lsn).unwrap();
            w.put(A, &k[..width], &value);
            if every > 0 && i as u64 % every == every - 1 {
                let at = Instant::now();
                store.publish();
                publishing += at.elapsed();
            }
        }
        let took = start.elapsed().as_nanos() as f64;
        let start = Instant::now();
        let mut found = 0;
        for k in keys.iter().take(n as usize) {
            found += usize::from(store.named(A, &k[..width]).is_some());
        }
        let read = start.elapsed().as_nanos() as f64;
        assert_eq!(found, n as usize);
        (
            took / n as f64,
            publishing.as_nanos() as f64 / n as f64,
            read / n as f64,
        )
    }

    /// The standby's cost of one write through the trait object, with a
    /// version published every thousand writes as the standby publishes
    /// every 2 ms at 500,000 a second: a million writes into a table of a
    /// million records, of new keys and of the records' own keys again.
    /// Reported by the timing turn in `ZR_TABLES_ROUNDS` rounds (T: at most
    /// 400 ns); here it is only printed, once, with what it is made of: a
    /// read of each key, the same writes never published, into an empty
    /// table, with values of 16 bytes, and into a table small enough for
    /// the caches.
    #[test]
    fn store_write_cost() {
        let long = std::env::var_os("ZR_TABLES_TIMING").is_some() && !cfg!(debug_assertions);
        let n: u64 = if cfg!(debug_assertions) {
            50_000
        } else {
            1_000_000
        };
        let rounds: usize = if long {
            std::env::var("ZR_TABLES_ROUNDS")
                .ok()
                .and_then(|r| r.parse().ok())
                .unwrap_or(8)
                .max(1)
        } else {
            1
        };
        let median = |mut v: Vec<f64>| {
            v.sort_by(f64::total_cmp);
            let m = (v[(v.len() - 1) / 2] + v[v.len() / 2]) / 2.0;
            (m, v[0], v[v.len() - 1])
        };
        let (mut inserts, mut overwrites, mut reads) = (Vec::new(), Vec::new(), Vec::new());
        for round in 0..rounds {
            // The two kinds of write take turns going first.
            let mut kinds = [false, true];
            kinds.rotate_left(round % 2);
            for over in kinds {
                let (each, publishing, read) = write_pass(n, n, 32, 1000, over);
                let kind = if over { "overwrites" } else { "new keys" };
                println!(
                    "store_write_cost, round {round}, {kind}: {each:.0} ns a write over {n} \
                     writes, {publishing:.0} ns of it publishing; then {read:.0} ns a read"
                );
                if over {
                    overwrites.push(each);
                } else {
                    inserts.push(each);
                    reads.push(read);
                }
            }
        }
        let (each, low, high) = median(inserts);
        let (over, over_low, over_high) = median(overwrites);
        let (read, _, _) = median(reads);
        println!(
            "store_write_cost: {each:.0} ns a write of a new key ({low:.0} to {high:.0}), \
             {over:.0} ns an overwrite ({over_low:.0} to {over_high:.0}), at the median of \
             {rounds} rounds of {n} writes into {n} records; a read of each key written \
             {read:.0} ns"
        );
        let (bare, _, _) = write_pass(n, n, 32, 0, false);
        let (fresh, _, _) = write_pass(0, n, 32, 0, false);
        let (short, short_publishing, _) = write_pass(n, n, 16, 1000, false);
        let small = n / 16;
        let (cached, cached_publishing, _) = write_pass(small, small, 32, 1000, false);
        println!(
            "store_write_cost, its parts (new keys, one pass each): never published {bare:.0} \
             ns; into an empty table, never published {fresh:.0} ns; values of 16 bytes \
             {short:.0} ns ({short_publishing:.0} publishing); a table of {small} records \
             {cached:.0} ns ({cached_publishing:.0} publishing)"
        );
        assert!(each < 1_000_000.0 && over < 1_000_000.0);
    }

    /// The checkpoint of the store in memory, whole, into the buffer a
    /// snapshot takes it in. Reported by the timing turn at 1 GiB, in a
    /// release build with `ZR_TABLES_TIMING` set; else at 16 MiB, and only
    /// printed.
    #[test]
    fn a_checkpoint_of_the_store_in_memory() {
        let gib = std::env::var_os("ZR_TABLES_TIMING").is_some() && !cfg!(debug_assertions);
        let target: usize = if gib { 1 << 30 } else { 16 << 20 };
        let mut store = MemStore::new(&tables());
        let mut rng = zr_base::Rng::new(9);
        let value = [7u8; 1000];
        let mut lsn = 0;
        while store.bytes() < target {
            lsn += 1;
            let w = store.record(Lsn(lsn)).unwrap();
            for _ in 0..64 {
                let mut k = [0u8; 16];
                rng.fill(&mut k);
                w.put(A, &k, &value);
            }
        }
        store.publish();
        let mut out = Vec::new();
        let start = Instant::now();
        store.checkpoint(&mut out).unwrap();
        let took = start.elapsed().as_secs_f64();
        println!(
            "timing: a checkpoint of the store in memory, {} MiB held: {took:.3} s, {} MiB \
             written, {:.0} MiB/s",
            store.bytes() >> 20,
            out.len() >> 20,
            out.len() as f64 / f64::from(1 << 20) / took
        );
        assert!(out.len() >= target / 2);
    }

    /// What a publish is made of, a thousand writes of records already
    /// there before each, into a table of a million records (with
    /// `ZR_TABLES_TIMING` in a release build, else of 20,000): the whole
    /// publish; the same with the version before held elsewhere, so that
    /// the publish does not drop it, and that drop timed apart; and the
    /// wake of readers and the slot's lock with no one waiting. Printed.
    #[test]
    fn the_parts_of_a_publish() {
        let long = std::env::var_os("ZR_TABLES_TIMING").is_some() && !cfg!(debug_assertions);
        let (warm, rounds): (u64, u64) = if long { (1_000_000, 400) } else { (20_000, 20) };
        let mut store = MemStore::new(&tables());
        let mut rng = zr_base::Rng::new(12);
        let keys: Vec<[u8; 16]> = (0..warm)
            .map(|_| {
                let mut k = [0u8; 16];
                rng.fill(&mut k);
                k
            })
            .collect();
        for (i, k) in keys.iter().enumerate() {
            store
                .record(Lsn(i as u64 + 1))
                .unwrap()
                .put(A, k, &[7u8; 32]);
        }
        store.publish();
        let mut lsn = warm;
        let (mut whole, mut held_off, mut dropped) =
            (Duration::ZERO, Duration::ZERO, Duration::ZERO);
        for round in 0..rounds {
            for _ in 0..1000 {
                lsn += 1;
                let k = &keys[rng.below(warm) as usize];
                store
                    .record(Lsn(lsn))
                    .unwrap()
                    .put(A, k, &lsn.to_le_bytes());
            }
            if round % 2 == 0 {
                let start = Instant::now();
                store.publish();
                whole += start.elapsed();
            } else {
                let before = store.newest().clone();
                let start = Instant::now();
                store.publish();
                held_off += start.elapsed();
                let start = Instant::now();
                drop(before);
                dropped += start.elapsed();
            }
        }
        let half = (rounds / 2) as f64;
        let us = |d: Duration| d.as_secs_f64() * 1e6 / half;
        let n = 100_000;
        let start = Instant::now();
        for _ in 0..n {
            store.slot.published.notify_all();
        }
        let wake = start.elapsed().as_nanos() as f64 / f64::from(n);
        let start = Instant::now();
        for _ in 0..n {
            drop(std::hint::black_box(store.slot.newest.try_lock()));
        }
        let lock = start.elapsed().as_nanos() as f64 / f64::from(n);
        println!(
            "parts of a publish, a table of {warm} records, 1000 writes before each: the whole \
             {:.1} us; with the version before held elsewhere {:.1} us, and its drop then {:.1} \
             us; a wake of readers with no one waiting {wake:.0} ns; the slot's lock taken and \
             let go {lock:.0} ns",
            us(whole),
            us(held_off),
            us(dropped)
        );
    }

    /// What holding an older version costs beyond a newer one is what a
    /// walk of the versions' trees finds: the nodes and long values that
    /// the versions alive from the older up to the newer, that one left
    /// out, hold, and that neither the newer nor a version after it holds.
    /// A version is published at every write, to one row, to ten, and to
    /// rows spread over the table, with values short and long, deletes and
    /// deletes of ranges, while versions are held and let go.
    #[test]
    fn what_an_older_version_keeps_beyond_a_newer_one_is_what_a_walk_of_their_trees_finds() {
        const ROWS: u64 = 5_000;
        let key = |n: u64| format!("k{n:05}").into_bytes();
        for (rows, seed) in [(1, 31), (10, 32), (ROWS, 33)] {
            let mut rng = zr_base::Rng::new(seed);
            let mut store = MemStore::new(&tables());
            let mut lsn = 0;
            for n in 0..ROWS {
                lsn += 1;
                let len = if n % 2 == 0 { 32 } else { 100 };
                store
                    .record(Lsn(lsn))
                    .unwrap()
                    .put(A, &key(n), &vec![b'a'; len]);
            }
            drop(store.publish());
            let mut held = vec![store.newest().clone()];
            let mut pairs = 0;
            for step in 1..=2_000u64 {
                lsn += 1;
                let n = rng.below(rows);
                let write = store.record(Lsn(lsn)).unwrap();
                match rng.below(20) {
                    0 | 1 => write.delete(A, &key(n)),
                    2 => write.delete_range(A, &key(n), &key(n + 1 + rng.below(20))),
                    _ => {
                        // Short values and long ones, past what a leaf holds
                        // in its own bytes.
                        let len = if rng.chance(1, 3) {
                            100 + rng.below(200)
                        } else {
                            rng.below(40)
                        };
                        write.put(A, &key(n), &vec![step as u8; len as usize]);
                    }
                }
                drop(store.publish());
                // Looked at before a version is held or let go, so that the
                // versions alive are those the publish counted.
                if step % 100 == 0 {
                    pairs += kept_as_walked(&held, store.newest());
                }
                if rng.chance(1, 8) {
                    held.push(store.newest().clone());
                }
                if held.len() > 1 && rng.chance(1, 10) {
                    held.remove(rng.below(held.len() as u64) as usize);
                }
            }
            assert!(pairs > 100, "{pairs} pairs looked at");
        }
    }

    /// Checks what each version alive keeps beyond each older one, and
    /// from the position after it, against a walk of their trees. Returns
    /// how many pairs it checked.
    fn kept_as_walked(held: &[Arc<Version>], newest: &Arc<Version>) -> usize {
        let mut live: Vec<&Arc<Version>> = held.iter().chain([newest]).collect();
        live.sort_by_key(|version| version.position());
        live.dedup_by_key(|version| version.position());
        // Each allocation, with its bytes, under the newest version alive
        // that holds it: it counts for a pair exactly when that version is
        // from the older up to the newer, that one left out.
        let mut holder = HashMap::<usize, (u64, usize)>::new();
        for (at, version) in live.iter().enumerate() {
            for tree in version.trees.iter() {
                for (address, bytes) in crate::tree::allocations(tree) {
                    holder.insert(address, (bytes, at));
                }
            }
        }
        let mut under = vec![0u64; live.len()];
        for (bytes, at) in holder.into_values() {
            under[at] += bytes;
        }
        let mut pairs = 0;
        for (b, newer) in live.iter().enumerate() {
            for (a, older) in live[..=b].iter().enumerate() {
                let walked: u64 = under[a..b].iter().sum();
                assert_eq!(
                    newer.kept(older.position()),
                    walked,
                    "{} beyond {}",
                    older.position().0,
                    newer.position().0
                );
                let after: u64 = under[(a + 1).min(b)..b].iter().sum();
                assert_eq!(newer.kept(Lsn(older.position().0 + 1)), after);
                pairs += 1;
            }
        }
        let all: u64 = under[..live.len() - 1].iter().sum();
        assert_eq!(newest.kept(Lsn(0)), all);
        pairs
    }
}
