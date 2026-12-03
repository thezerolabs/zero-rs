//! The store in memory: every table a tree in memory, its checkpoint
//! written whole inside the kernel's part of the state.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use zr_base::SmallBytes;
use zr_core::record::{get_var, put_var};
use zr_core::{
    Lsn, StateStore, StateVersion, StateWrite, StoreError, TableId, TableKind, TableSpec,
    counter_add, decode_tables, encode_tables,
};

use crate::tree::Tree;
use crate::version::Version;

/// What a checkpoint of the store in memory starts with.
const MAGIC: &[u8; 8] = b"ZRMEMST1";

/// The log's room the store in memory needs: `max_batches` at least this
/// many times `snapshot_every`, since the log is kept back to the checkpoint
/// before the newest and the store has no merges.
pub const LOG_ROOM_FACTOR: u64 = 1;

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
        let newest = Arc::new(Version {
            at: Lsn(0),
            ids: ids.clone(),
            trees: trees.clone().into_boxed_slice(),
        });
        let slot = Arc::new(Slot {
            newest: Mutex::new(newest.clone()),
            published: Condvar::new(),
            wanted: AtomicU64::new(0),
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
    fn place(&mut self) {
        match self.slot.newest.try_lock() {
            Ok(mut newest) => {
                *newest = self.newest.clone();
                drop(newest);
                self.pending = false;
                self.slot.published.notify_all();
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
        self.trees[at].put(key, SmallBytes::copy_from_slice(value));
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        let at = self.at(table);
        self.trees[at].delete(key);
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        let at = self.at(table);
        self.trees[at].delete_range(from, to);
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
        self.trees[at].put(key, SmallBytes::copy_from_slice(&self.scratch));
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
        });
        self.place();
        Some(self.newest.clone())
    }

    fn version(&self) -> Arc<dyn StateVersion> {
        self.newest.clone()
    }

    fn wanted(&self) -> bool {
        self.slot.wanted.load(Ordering::Acquire) > self.newest.at.0
            && self.position > self.newest.at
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
        let mut var = |pos: &mut usize| -> Result<usize, StoreError> {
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
                    trees[slot].put(key, SmallBytes::copy_from_slice(value));
                }
            }
        }
        self.trees = trees;
        self.recorded = Some(recorded);
        self.position = at;
        self.changed = true;
        self.publish();
        Ok(pos)
    }
}

#[cfg(test)]
mod tests {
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
        assert!(refused.contains("max_batches (1048576)"), "{refused}");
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

    #[test]
    #[should_panic(expected = "takes add, not put")]
    fn a_put_on_counters_is_a_fault() {
        let mut store = MemStore::new(&tables());
        store.record(Lsn(1)).unwrap().put(C, b"k", b"v");
    }

    /// The standby's cost of one write through the trait object, with a
    /// version published every thousand writes as the standby publishes
    /// every 2 ms at 500,000 a second. Reported by the timing turn (T:
    /// at most 400 ns); here it is only printed.
    #[test]
    fn store_write_cost() {
        let mut store = MemStore::new(&tables());
        let mut rng = zr_base::Rng::new(7);
        let n: u64 = if cfg!(debug_assertions) {
            50_000
        } else {
            1_000_000
        };
        let keys: Vec<[u8; 16]> = (0..n)
            .map(|_| {
                let mut k = [0u8; 16];
                rng.fill(&mut k);
                k
            })
            .collect();
        let value = [7u8; 32];
        // Warm: the table holds a million records before the count.
        for (i, k) in keys.iter().enumerate() {
            let w = store.record(Lsn(i as u64 + 1)).unwrap();
            w.put(A, k, &value);
        }
        store.publish();
        let start = Instant::now();
        for (i, k) in keys.iter().enumerate() {
            let lsn = Lsn(n + i as u64 + 1);
            let w: &mut dyn StateWrite = store.record(lsn).unwrap();
            w.put(A, &k[..8], &value);
            if i % 1000 == 999 {
                store.publish();
            }
        }
        let each = start.elapsed().as_nanos() as f64 / n as f64;
        println!("store_write_cost: {each:.0} ns a write over {n} writes");
        assert!(each < 1_000_000.0);
    }
}
