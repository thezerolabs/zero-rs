//! What taking a view and reading through it allocate: nothing, over a
//! version of the test's own and over the kernel's versions of the store in
//! memory.
//!
//! This binary counts allocations through its global allocator, so it holds
//! a single test: another running beside it would move the count.

use std::sync::Arc;

use zero_rs_state::{
    Estimate, MemStore, Page, ReadError, ReaderSettings, Readers, Snapshot, TablesVersion,
};
use zr_base::alloc::Counting;
use zr_core::{KeyRange, Lsn, StateStore, TableId, TableSpec};
use zr_io::{Clock, SimClock};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// A version whose records are kept in key order in one list.
struct Sorted {
    position: Lsn,
    records: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Sorted {
    fn find(&self, key: &[u8]) -> Result<usize, usize> {
        self.records
            .binary_search_by(|(at, _)| at.as_slice().cmp(key))
    }
}

impl Snapshot for Sorted {
    fn position(&self) -> Lsn {
        self.position
    }

    fn kept(&self, _older: Lsn) -> u64 {
        0
    }

    fn get(&self, _table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
        out.clear();
        match self.find(key) {
            Ok(index) => {
                out.extend_from_slice(&self.records[index].1);
                Ok(true)
            }
            Err(_) => Ok(false),
        }
    }

    fn count(&self, _table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, ReadError> {
        lanes.fill(0);
        Ok(self.find(key).is_ok())
    }

    fn scan(
        &self,
        _table: TableId,
        range: KeyRange<'_>,
        after: Option<&[u8]>,
        page: &mut Page,
    ) -> Result<bool, ReadError> {
        let start = match after {
            Some(after) => self.find(after).map_or_else(|at| at, |at| at + 1),
            None => 0,
        };
        for (key, value) in &self.records[start..] {
            if !range.contains(key) {
                continue;
            }
            if !page.push(key, value) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn splits(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        out.clear();
        Ok(())
    }

    fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        Ok(Estimate {
            rows: self.records.len() as u64,
            bytes: 0,
        })
    }
}

fn sorted(position: u64) -> Arc<dyn Snapshot> {
    Arc::new(Sorted {
        position: Lsn(position),
        records: (0..64u64)
            .map(|n| {
                (
                    format!("key{n:04}").into_bytes(),
                    format!("value{n:04}@{position}").into_bytes(),
                )
            })
            .collect(),
    })
}

/// Reads the whole table through `view` in pages, keeping the stream's
/// last key in `cursor`. Returns the records read.
fn scan_all(view: &zero_rs_state::View, page: &mut Page, cursor: &mut Vec<u8>) -> usize {
    let mut records = 0;
    let mut first = true;
    loop {
        let after = (!first).then_some(cursor.as_slice());
        let done = view.scan(TableId(1), KeyRange::all(), after, page).unwrap();
        first = false;
        records += page.len();
        cursor.clear();
        cursor.extend_from_slice(page.last_key().unwrap_or_default());
        if done {
            return records;
        }
    }
}

#[test]
fn taking_a_view_and_reading_through_it_allocates_nothing() {
    let clock = SimClock::new(0);
    let readers = Readers::new(ReaderSettings::default(), Arc::new(clock.clone()));
    let reader = readers.reader();
    let versions: Vec<_> = (1..=4).map(sorted).collect();
    let mut out = Vec::with_capacity(64);
    let mut lanes = [0i128; 2];
    let mut page = Page::new(16, 1 << 12);
    let mut cursor = Vec::with_capacity(64);
    let table = TableId(1);
    let key = b"key0007".as_slice();

    // Warm: every buffer has held its largest value once.
    assert!(readers.publish(versions[0].clone(), clock.now()).is_ok());
    let view = reader.view().unwrap();
    assert!(view.get(table, key, &mut out).unwrap());
    assert_eq!(scan_all(&view, &mut page, &mut cursor), 64);
    drop(view);

    ALLOCATOR.start();
    for version in &versions[1..] {
        // A publish, then a new hold claiming a slot, then the same hold
        // taken again, a clone, and reads through each.
        assert!(readers.publish(version.clone(), clock.now()).is_ok());
        let view = reader.view().unwrap();
        let again = reader.view().unwrap();
        let clone = again.clone();
        assert_eq!(view.position(), version.position());
        assert!(view.get(table, key, &mut out).unwrap());
        assert!(clone.count(table, key, &mut lanes).unwrap());
        assert_eq!(scan_all(&again, &mut page, &mut cursor), 64);
        assert_eq!(clone.estimate(table, KeyRange::all()).unwrap().rows, 64);
        drop((view, again, clone));
    }
    let allocations = ALLOCATOR.stop();
    assert_eq!(allocations, 0, "taking views and reading allocated");
    // Each hold is kept, its views gone, until the next publish lets it
    // go; the newest one's is kept still.
    let stats = readers.stats();
    assert_eq!((stats.made, stats.handed_back, stats.holds), (4, 3, 1));

    // The same through the kernel's versions of the store in memory, made
    // before the count starts: the publisher makes one for each version.
    let counts = TableId(2);
    let tables = [
        TableSpec::records(table, "items"),
        TableSpec::counters(counts, "counts", 2),
    ];
    let kinds = TablesVersion::kinds(&tables);
    let mut store = MemStore::new(&tables);
    let mut lsn = 0;
    let versions: Vec<Arc<dyn Snapshot>> = (1..=4u64)
        .map(|round| {
            for n in 0..64u64 {
                lsn += 1;
                let write = store.record(Lsn(lsn)).expect("a new position");
                let key = format!("key{n:04}").into_bytes();
                write.put(table, &key, format!("value{n:04}@{round}").as_bytes());
                write.add(counts, &key, &[1, n as i128]);
            }
            let version = store.publish().expect("the store changed");
            Arc::new(TablesVersion::new(version, kinds.clone())) as Arc<dyn Snapshot>
        })
        .collect();
    let readers = Readers::new(ReaderSettings::default(), Arc::new(clock.clone()));
    let reader = readers.reader();
    assert!(readers.publish(versions[0].clone(), clock.now()).is_ok());
    let view = reader.view().unwrap();
    assert!(view.get(table, key, &mut out).unwrap());
    assert_eq!(scan_all(&view, &mut page, &mut cursor), 64);
    drop(view);

    ALLOCATOR.start();
    for (round, version) in versions[1..].iter().enumerate() {
        assert!(readers.publish(version.clone(), clock.now()).is_ok());
        let view = reader.view().unwrap();
        let again = reader.view().unwrap();
        let clone = again.clone();
        assert!(view.get(table, key, &mut out).unwrap());
        assert!(clone.count(counts, key, &mut lanes).unwrap());
        assert_eq!(lanes, [round as i128 + 2, 7 * (round as i128 + 2)]);
        assert_eq!(scan_all(&again, &mut page, &mut cursor), 64);
        assert_eq!(clone.estimate(table, KeyRange::all()).unwrap().rows, 64);
        drop((view, again, clone));
    }
    let allocations = ALLOCATOR.stop();
    assert_eq!(allocations, 0, "reading the kernel's versions allocated");
}
