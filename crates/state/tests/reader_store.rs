//! Readers over the kernel's versions of a store: a reader on a backup
//! sees, at each position it reaches, what a reader on the primary saw
//! there, and every read through a view of the store's versions answers as
//! a map of the same records does.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;
use std::time::Duration;

use zero_rs_state::{
    Behind, ExpiredReason, MemStore, Page, ReadError, Reader, ReaderSettings, Readers,
    TablesVersion, View,
};
use zr_base::Rng;
use zr_core::{
    KeyRange, Lsn, NotLoaded, StateStore, StateVersion, StoreError, TableId, TableKind, TableSpec,
};
use zr_io::{Clock, SimClock};

const ITEMS: TableId = TableId(1);
const COUNTS: TableId = TableId(2);
/// A table the store does not hold.
const NONE: TableId = TableId(9);

fn tables() -> Vec<TableSpec> {
    vec![
        TableSpec::records(ITEMS, "items"),
        TableSpec::counters(COUNTS, "counts", 2),
    ]
}

/// The records and counters of a store, kept in maps.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct Reference {
    items: BTreeMap<Vec<u8>, Vec<u8>>,
    counts: BTreeMap<Vec<u8>, [i128; 2]>,
}

/// One record of the log: what it does to the tables.
#[derive(Clone, Debug)]
enum Change {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
    Clear(Vec<u8>, Vec<u8>),
    Add(Vec<u8>, [i128; 2]),
}

fn key(n: u64) -> Vec<u8> {
    format!("k{n:04}").into_bytes()
}

/// A log of `records` changes over 200 keys, from `seed`.
fn log(seed: u64, records: usize) -> Vec<Change> {
    let mut rng = Rng::new(seed);
    (0..records)
        .map(|at| match rng.below(20) {
            0..=11 => {
                let len = rng.below(40) as usize;
                let value = format!("v{at}-{}", "x".repeat(len)).into_bytes();
                Change::Put(key(rng.below(200)), value)
            }
            12..=14 => Change::Delete(key(rng.below(200))),
            15 => {
                let from = rng.below(200);
                Change::Clear(key(from), key(from + rng.below(8)))
            }
            _ => Change::Add(
                key(rng.below(50)),
                [rng.below(100) as i128 - 50, rng.below(3) as i128],
            ),
        })
        .collect()
}

impl Reference {
    fn apply(&mut self, change: &Change) {
        match change {
            Change::Put(key, value) => {
                self.items.insert(key.clone(), value.clone());
            }
            Change::Delete(key) => {
                self.items.remove(key);
            }
            Change::Clear(from, to) => {
                self.items.retain(|key, _| key < from || key >= to);
            }
            Change::Add(key, lanes) => {
                let counter = self.counts.entry(key.clone()).or_default();
                for (lane, add) in counter.iter_mut().zip(lanes) {
                    *lane = lane.wrapping_add(*add);
                }
            }
        }
    }
}

fn apply(store: &mut MemStore, lsn: Lsn, change: &Change) {
    let write = store.record(lsn).expect("each record is newer");
    match change {
        Change::Put(key, value) => write.put(ITEMS, key, value),
        Change::Delete(key) => write.delete(ITEMS, key),
        Change::Clear(from, to) => write.delete_range(ITEMS, from, to),
        Change::Add(key, lanes) => write.add(COUNTS, key, lanes),
    }
}

/// A store, the readers its versions are published to, and one reader.
struct Node {
    store: MemStore,
    readers: Readers,
    reader: Reader,
    kinds: Arc<[(TableId, TableKind)]>,
    clock: SimClock,
}

impl Node {
    fn new(clock: &SimClock) -> Node {
        Node::with(clock, ReaderSettings::default())
    }

    fn with(clock: &SimClock, settings: ReaderSettings) -> Node {
        let tables = tables();
        let readers = Readers::new(settings, Arc::new(clock.clone()));
        let reader = readers.reader();
        Node {
            store: MemStore::new(&tables),
            readers,
            reader,
            kinds: TablesVersion::kinds(&tables),
            clock: clock.clone(),
        }
    }

    /// Applies the record at `lsn` and publishes the version it makes.
    fn apply(&mut self, lsn: Lsn, change: &Change) -> Lsn {
        self.apply_all(lsn, std::slice::from_ref(change))
    }

    /// Applies `changes` as the records from `first` on, and publishes the
    /// one version they make, as a step of the store does. Returns the
    /// position of the last.
    fn apply_all(&mut self, first: Lsn, changes: &[Change]) -> Lsn {
        let mut lsn = first;
        for (n, change) in changes.iter().enumerate() {
            lsn = Lsn(first.0 + n as u64);
            apply(&mut self.store, lsn, change);
        }
        let version = self.store.publish().expect("a record changed the store");
        let read = Arc::new(TablesVersion::new(version, self.kinds.clone()));
        assert!(self.readers.publish(read, self.clock.now()).is_ok());
        lsn
    }
}

/// Every record and counter a view reads, by full scans in pages of
/// `size` and a count of each counter the scan of its table finds.
fn read_all(view: &View, size: usize) -> Reference {
    let mut read = Reference::default();
    let mut page = Page::new(size, 1 << 10);
    for table in [ITEMS, COUNTS] {
        let mut after: Option<Vec<u8>> = None;
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages < 10_000, "a scan of table {table} never ended");
            let done = view
                .scan(table, KeyRange::all(), after.as_deref(), &mut page)
                .unwrap();
            for (key, value) in page.iter() {
                if table == ITEMS {
                    read.items.insert(key.to_vec(), value.to_vec());
                } else {
                    let mut lanes = [0i128; 2];
                    assert!(view.count(COUNTS, key, &mut lanes).unwrap());
                    assert_eq!(value.len(), 32, "a counter of two lanes");
                    read.counts.insert(key.to_vec(), lanes);
                }
            }
            if done {
                break;
            }
            after = Some(page.last_key().expect("a page short of the end").to_vec());
        }
    }
    read
}

#[test]
fn reader_on_a_backup() {
    // The backup's store applies the primary's records, some behind it; a
    // reader on each node. At each position the backup reaches, its view
    // reads what the primary's view read at that position, and a wait for
    // the primary's position is told how far the backup has come.
    let clock = SimClock::new(0);
    let mut primary = Node::new(&clock);
    let mut backup = Node::new(&clock);
    let changes = log(7, 600);
    let mut at_primary: BTreeMap<Lsn, Reference> = BTreeMap::new();
    let mut lag = Rng::new(11);
    let mut applied = 0usize;
    let mut compared = 0;
    for (n, change) in changes.iter().enumerate() {
        let lsn = primary.apply(Lsn(n as u64 + 1), change);
        let view = primary.reader.view().unwrap();
        assert_eq!(view.position(), lsn);
        at_primary.insert(lsn, read_all(&view, 7));
        // The backup catches up some of the way.
        let to = (n + 1).saturating_sub(lag.below(12) as usize);
        while applied < to {
            backup.apply(Lsn(applied as u64 + 1), &changes[applied]);
            applied += 1;
        }
        if applied == 0 {
            continue;
        }
        let reached = Lsn(applied as u64);
        match backup.reader.wait(lsn, Duration::ZERO) {
            Ok(view) => {
                assert_eq!(view.position(), lsn);
                assert_eq!(reached, lsn);
            }
            Err(told) => assert_eq!(told, ReadError::Behind(Behind { reached })),
        }
        let view = backup.reader.view().unwrap();
        assert_eq!(view.position(), reached);
        assert_eq!(read_all(&view, 5), at_primary[&reached], "at {reached}");
        compared += 1;
    }
    assert!(compared > 500);
    // Caught up, the backup's wait for the primary's position is met.
    while applied < changes.len() {
        backup.apply(Lsn(applied as u64 + 1), &changes[applied]);
        applied += 1;
    }
    let last = Lsn(changes.len() as u64);
    let view = backup.reader.wait(last, Duration::ZERO).unwrap();
    assert_eq!(read_all(&view, 64), at_primary[&last]);
}

/// The records of `range` in the reference, in the range's order.
fn expected(reference: &Reference, range: KeyRange<'_>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let empty = match (range.start(), range.end()) {
        (Bound::Included(from), Bound::Included(to)) => from > to,
        (
            Bound::Included(from) | Bound::Excluded(from),
            Bound::Included(to) | Bound::Excluded(to),
        ) => from >= to,
        _ => false,
    };
    if empty {
        return Vec::new();
    }
    let bounds = (
        range.start().map(<[u8]>::to_vec),
        range.end().map(<[u8]>::to_vec),
    );
    let mut records: Vec<_> = reference
        .items
        .range(bounds)
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if range.is_reverse() {
        records.reverse();
    }
    records
}

/// Reads `range` in pages of `size` records and `bytes` bytes, from
/// `after`, to its end.
fn stream(
    view: &View,
    range: KeyRange<'_>,
    after: Option<&[u8]>,
    size: usize,
    bytes: usize,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut page = Page::new(size, bytes);
    let mut cursor = after.map(<[u8]>::to_vec);
    let mut records = Vec::new();
    for _ in 0..10_000 {
        let done = view
            .scan(ITEMS, range, cursor.as_deref(), &mut page)
            .unwrap();
        assert!(
            page.len() <= size.max(1),
            "a page of {size} held {}",
            page.len()
        );
        records.extend(page.iter().map(|(k, v)| (k.to_vec(), v.to_vec())));
        if done {
            return records;
        }
        cursor = Some(page.last_key().expect("a page short of the end").to_vec());
    }
    panic!("a stream of {range:?} never ended");
}

/// A random bound among the keys and just past them.
fn bound(rng: &mut Rng, keys: &mut Vec<Vec<u8>>) -> Bound<usize> {
    keys.push(key(rng.below(210)));
    let at = keys.len() - 1;
    match rng.below(3) {
        0 => Bound::Unbounded,
        1 => Bound::Included(at),
        _ => Bound::Excluded(at),
    }
}

fn resolve(keys: &[Vec<u8>], bound: Bound<usize>) -> Bound<&[u8]> {
    bound.map(|at| keys[at].as_slice())
}

#[test]
fn the_kernels_versions_read_as_a_map_of_the_same_records_does() {
    let clock = SimClock::new(0);
    let mut node = Node::new(&clock);
    let mut reference = Reference::default();
    let mut rng = Rng::new(3);
    let mut out = Vec::new();
    let mut splits = Vec::new();
    for (n, change) in log(5, 400).iter().enumerate() {
        node.apply(Lsn(n as u64 + 1), change);
        reference.apply(change);
        if n % 10 != 9 {
            continue;
        }
        let view = node.reader.view().unwrap();
        // Records and counters by key, those held and some not.
        for _ in 0..20 {
            let key = key(rng.below(210));
            let found = view.get(ITEMS, &key, &mut out).unwrap();
            assert_eq!(
                found.then_some(out.as_slice()),
                reference.items.get(&key).map(Vec::as_slice)
            );
            let mut lanes = [7i128; 2];
            let found = view.count(COUNTS, &key, &mut lanes).unwrap();
            let want = reference.counts.get(&key).copied();
            assert_eq!(found, want.is_some(), "counter {key:?}");
            assert_eq!(lanes, want.unwrap_or_default(), "counter {key:?}");
        }
        // Ranges of every kind of bound, both ways, in pages of any size,
        // from the start or from a key inside, before or past the range.
        for _ in 0..12 {
            let mut keys = Vec::new();
            let (start, end) = (bound(&mut rng, &mut keys), bound(&mut rng, &mut keys));
            let after = rng.below(3) == 0;
            keys.push(key(rng.below(210)));
            let range = KeyRange::new(resolve(&keys, start), resolve(&keys, end));
            let range = if rng.below(2) == 0 {
                range.rev()
            } else {
                range
            };
            let size = 1 + rng.below(9) as usize;
            let bytes = [1, 24, 80, 1 << 12][rng.below(4) as usize];
            let from = after.then(|| keys[keys.len() - 1].as_slice());
            let want: Vec<_> = expected(&reference, range)
                .into_iter()
                .filter(|(key, _)| match from {
                    None => true,
                    Some(from) if range.is_reverse() => key.as_slice() < from,
                    Some(from) => key.as_slice() > from,
                })
                .collect();
            let read = stream(&view, range, from, size, bytes);
            assert_eq!(
                read, want,
                "{range:?} after {from:?} in pages of {size} and {bytes} bytes"
            );
            // Its estimate is the walk of it, and its splits cut it into
            // runs of like size, each key once, in order.
            let estimate = view.estimate(ITEMS, range).unwrap();
            let all = expected(&reference, range);
            assert_eq!(estimate.rows, all.len() as u64);
            let size_of: u64 = all.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
            assert_eq!(estimate.bytes, size_of);
            let parts = 1 + rng.below(5) as usize;
            view.splits(ITEMS, range, parts, &mut splits).unwrap();
            let mut ordered: Vec<Vec<u8>> = all.into_iter().map(|(k, _)| k).collect();
            ordered.sort();
            assert!(
                splits.len() < parts.max(1),
                "{} splits of {parts} parts",
                splits.len()
            );
            assert!(
                splits.windows(2).all(|pair| pair[0] < pair[1]),
                "{splits:?}"
            );
            for split in &splits {
                let at = ordered
                    .binary_search(split)
                    .expect("each split is a key of the range");
                assert!(at > 0, "a split at the range's first key");
            }
            if ordered.len() >= parts {
                assert_eq!(
                    splits.len(),
                    parts - 1,
                    "{parts} parts of {} keys",
                    ordered.len()
                );
            }
        }
    }
}

#[test]
fn a_table_not_held_or_of_another_kind_is_refused() {
    let clock = SimClock::new(0);
    let mut node = Node::new(&clock);
    node.apply(Lsn(1), &Change::Put(key(1), b"one".to_vec()));
    let view = node.reader.view().unwrap();
    let mut out = Vec::new();
    let mut lanes = [0i128; 2];
    let mut page = Page::new(4, 64);
    let mut splits = Vec::new();
    assert_eq!(
        view.get(COUNTS, &key(1), &mut out),
        Err(ReadError::Table(COUNTS))
    );
    assert_eq!(
        view.count(ITEMS, &key(1), &mut lanes),
        Err(ReadError::Table(ITEMS))
    );
    assert_eq!(
        view.get(NONE, &key(1), &mut out),
        Err(ReadError::Table(NONE))
    );
    assert_eq!(
        view.count(NONE, &key(1), &mut lanes),
        Err(ReadError::Table(NONE))
    );
    assert_eq!(
        view.scan(NONE, KeyRange::all(), None, &mut page),
        Err(ReadError::Table(NONE))
    );
    assert_eq!(
        view.splits(NONE, KeyRange::all(), 2, &mut splits),
        Err(ReadError::Table(NONE))
    );
    assert_eq!(
        view.estimate(NONE, KeyRange::all()),
        Err(ReadError::Table(NONE))
    );
    // The table of counters may be scanned, its values as the store keeps
    // them.
    assert_eq!(
        view.scan(COUNTS, KeyRange::all(), None, &mut page),
        Ok(true)
    );
    assert!(page.is_empty());
    assert!(view.get(ITEMS, &key(1), &mut out).unwrap());
    assert_eq!(out, b"one");
}

#[test]
fn views_of_two_versions_each_read_their_own_position() {
    // Two versions of one store, each held by a view: each reads its own
    // position, after the store has moved on and after the other is gone.
    let clock = SimClock::new(0);
    let mut node = Node::new(&clock);
    node.apply(Lsn(1), &Change::Put(key(1), b"first".to_vec()));
    let first = node.reader.view().unwrap();
    node.apply(Lsn(2), &Change::Put(key(1), b"second".to_vec()));
    let second = node.reader.view().unwrap();
    let mut out = Vec::new();
    assert!(first.get(ITEMS, &key(1), &mut out).unwrap());
    assert_eq!(out, b"first");
    drop(first);
    assert!(second.get(ITEMS, &key(1), &mut out).unwrap());
    assert_eq!(out, b"second");
    // The store itself is not held by the views: a version is.
    let version: Arc<dyn StateVersion> = node.store.newest().clone();
    assert_eq!(version.position(), Lsn(2));
    assert_eq!(StateStore::position(&node.store), Lsn(2));
}

#[test]
fn a_view_of_the_store_is_revoked_once_what_its_version_keeps_beyond_the_newest_is_past_the_budget()
{
    // Two thousand records of 100 bytes, each in a buffer of its own: a
    // view of them, then writes after it. The store counts what the view's
    // version keeps that the newest does not; the view is revoked by the
    // budget at the first publish after which that is past the budget, and
    // not before.
    const BUDGET: u64 = 64 << 10;
    let clock = SimClock::new(0);
    let mut settings = ReaderSettings::default();
    settings.view_bytes = BUDGET;
    let mut node = Node::with(&clock, settings);
    let load: Vec<Change> = (0..2_000)
        .map(|n| Change::Put(key(n), vec![b'a'; 100]))
        .collect();
    let mut lsn = node.apply_all(Lsn(1), &load);
    let held = node.reader.view().unwrap();
    let kept = |node: &Node| node.store.newest().kept(held.position());
    assert_eq!(kept(&node), 0, "the newest version is the view's");
    let mut out = Vec::new();

    // Ten records in one step: the leaves and paths they copy, and the ten
    // values let go, are far below the budget.
    let step: Vec<Change> = (0..10)
        .map(|n| Change::Put(key(n * 200), vec![b'b'; 100]))
        .collect();
    lsn = node.apply_all(Lsn(lsn.0 + 1), &step);
    let stats = node.readers.stats();
    assert_eq!(stats.revoked_budget, 0, "{stats:?}");
    let counted = kept(&node);
    assert!(counted > 10 * 100 && counted <= BUDGET / 2, "{counted}");
    assert_eq!(stats.held_bytes, counted, "{stats:?}");
    assert!(held.get(ITEMS, &key(0), &mut out).unwrap());
    assert_eq!(out, vec![b'a'; 100], "the view reads its own version");

    // Then one record a step, each a publish, over every row in turn: what
    // the view's version keeps grows with each leaf and value written for
    // the first time since, until it passes the budget.
    let mut steps = 0;
    loop {
        steps += 1;
        assert!(steps < 2_000, "the budget never revoked the view");
        let change = Change::Put(key((steps * 37) % 2_000), vec![b'c'; 100]);
        lsn = node.apply(Lsn(lsn.0 + 1), &change);
        let counted = kept(&node);
        let stats = node.readers.stats();
        if counted <= BUDGET {
            assert_eq!(
                stats.revoked_budget, 0,
                "revoked under the budget: {stats:?}"
            );
            assert_eq!(stats.held_bytes, counted, "{stats:?}");
            assert!(held.get(ITEMS, &key(0), &mut out).is_ok());
            continue;
        }
        assert_eq!(stats.revoked_budget, 1, "{stats:?}");
        match held.get(ITEMS, &key(0), &mut out) {
            Err(ReadError::Expired(expired)) => {
                assert_eq!(expired.reason, ExpiredReason::Budget);
                assert_eq!(expired.position, held.position());
            }
            other => panic!("a view past the budget read: {other:?}"),
        }
        break;
    }
    // A view of the newest version reads on.
    let newest = node.reader.view().unwrap();
    assert_eq!(newest.position(), lsn);
    assert!(newest.get(ITEMS, &key(0), &mut out).unwrap());
    assert_eq!(out, vec![b'b'; 100]);
    println!("revoked by the budget after {steps} steps of one record");
}

#[test]
fn a_scan_view_over_one_row_written_again_and_again_keeps_only_what_it_alone_holds() {
    // Two thousand records of 100 bytes, published as the newest checkpoint
    // and held by a scan view; then one row written three thousand times, a
    // publish each. Each write copies the row's leaf and the path to it,
    // and lets the row's value go, which the view's version shares only the
    // first time: what it keeps beyond the newest stays about one path and
    // one value, far below the budget, and the view reads on. A count of
    // everything the writes copied since the view would pass the budget
    // within a hundred and thirty writes, a leaf being over 500 bytes.
    const BUDGET: u64 = 64 << 10;
    let clock = SimClock::new(0);
    let mut settings = ReaderSettings::default();
    settings.view_bytes = BUDGET;
    let mut node = Node::with(&clock, settings);
    let load: Vec<Change> = (0..2_000)
        .map(|n| Change::Put(key(n), vec![b'a'; 100]))
        .collect();
    let mut lsn = node.apply_all(Lsn(1), &load);
    let loaded: Arc<dyn StateVersion> = node.store.newest().clone();
    let read = Arc::new(TablesVersion::new(loaded, node.kinds.clone()));
    assert!(node.readers.publish_checkpoint(read, clock.now()).is_ok());
    let scan = node.reader.checkpoint_view(false).unwrap();
    assert_eq!(scan.position(), lsn);

    for n in 0..3_000u64 {
        let value = format!("{n:0100}").into_bytes();
        lsn = node.apply(Lsn(lsn.0 + 1), &Change::Put(key(0), value));
    }
    let stats = node.readers.stats();
    assert_eq!(stats.revoked_budget, 0, "{stats:?}");
    let kept = node.store.newest().kept(scan.position());
    assert_eq!(stats.held_bytes, kept, "{stats:?}");
    assert!(kept > 100 && kept <= BUDGET / 8, "{kept}");

    // The view reads its own version, the row as it was loaded.
    let mut page = Page::new(16, 1 << 12);
    assert!(!scan.scan(ITEMS, KeyRange::all(), None, &mut page).unwrap());
    let (first, value) = page.iter().next().expect("a page of the rows");
    assert_eq!(first, key(0).as_slice());
    assert_eq!(value, vec![b'a'; 100].as_slice());
    let mut out = Vec::new();
    assert!(scan.get(ITEMS, &key(1_999), &mut out).unwrap());
    assert_eq!(out, vec![b'a'; 100]);
    println!("a scan view over one row written 3000 times keeps {kept} bytes");
}

/// A version of the store none of whose pages are loaded: every read from
/// memory is refused, and each read of the disk is counted, or fails as a
/// damaged disk does.
struct Cold {
    inner: Arc<dyn StateVersion>,
    disk: std::sync::atomic::AtomicUsize,
    damaged: bool,
}

impl StateVersion for Cold {
    fn position(&self) -> Lsn {
        self.inner.position()
    }

    fn kept(&self, older: Lsn) -> u64 {
        self.inner.kept(older)
    }

    fn get_in_memory(&self, _table: TableId, _key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        Err(NotLoaded)
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError> {
        self.disk.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self.damaged {
            return Err(StoreError::Corrupt("a page failed its checksum".into()));
        }
        self.inner.get(table, key, out)
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        self.inner.range(table, range, limit, visit)
    }
}

#[test]
fn a_read_of_a_page_not_loaded_reads_the_disk_and_tells_a_damaged_one() {
    let mut store = MemStore::new(&tables());
    let mut lsn = 0;
    let mut reference = Reference::default();
    for change in log(3, 400) {
        lsn += 1;
        apply(&mut store, Lsn(lsn), &change);
        reference.apply(&change);
    }
    let version = store.publish().expect("the store changed");
    let kinds = TablesVersion::kinds(&tables());
    let cold = |damaged: bool| {
        Arc::new(Cold {
            inner: version.clone(),
            disk: std::sync::atomic::AtomicUsize::new(0),
            damaged,
        })
    };

    // Every record and counter is read as it is in memory, each from the
    // disk.
    let sound = cold(false);
    let readers = Readers::new(ReaderSettings::default(), Arc::new(SimClock::new(0)));
    let read = Arc::new(TablesVersion::new(sound.clone(), kinds.clone()));
    assert!(readers.publish(read, 0).is_ok());
    let view = readers.reader().view().unwrap();
    let mut out = Vec::new();
    let mut reads = 0;
    for n in 0..210 {
        let found = view.get(ITEMS, &key(n), &mut out).unwrap();
        assert_eq!(found.then_some(&out), reference.items.get(&key(n)), "{n}");
        let mut lanes = [7i128; 2];
        let found = view.count(COUNTS, &key(n), &mut lanes).unwrap();
        let counter = reference.counts.get(&key(n));
        assert_eq!(found, counter.is_some(), "{n}");
        assert_eq!(lanes, counter.copied().unwrap_or_default(), "{n}");
        reads += 2;
    }
    assert_eq!(sound.disk.load(std::sync::atomic::Ordering::Relaxed), reads);
    assert_eq!(read_all(&view, 7), reference);

    // A damaged page is told as a failed read, not as a record missing.
    let damaged = cold(true);
    let readers = Readers::new(ReaderSettings::default(), Arc::new(SimClock::new(0)));
    let read = Arc::new(TablesVersion::new(damaged.clone(), kinds));
    assert!(readers.publish(read, 0).is_ok());
    let view = readers.reader().view().unwrap();
    let present = reference.items.keys().next().expect("a record").clone();
    for result in [
        view.get(ITEMS, &present, &mut out),
        view.get(ITEMS, b"absent", &mut out),
        view.count(COUNTS, &key(0), &mut [0i128; 2]),
    ] {
        match result {
            Err(ReadError::Failed(why)) => assert!(why.contains("checksum"), "{why}"),
            other => panic!("a damaged page read as {other:?}"),
        }
    }
}
