//! A store held in plain ordered maps, for an application's own unit tests.
//!
//! [`MapStore`] reads and writes an application's tables as the engine and
//! the store do, with nothing ever out of memory: `decide` and `query` read
//! it through [`StateRead`], and `apply` writes it through [`StateWrite`].
//! It checks the faults the engine checks (a table not declared, a range
//! read of a table read by key only or of counters, a count of records) and
//! panics on them the same way. It does not check the limits of one record,
//! nor that `apply` reads only what its fact named ahead.
//!
//! ```
//! use zr_core::{StateRead, StateWrite, TableId, TableSpec};
//! use zero_rs_testkit::state::MapStore;
//!
//! let mut store = MapStore::new(&[TableSpec::records(TableId(1), "items")]);
//! store.put(TableId(1), b"a", b"1");
//! assert_eq!(store.get(TableId(1), b"a").unwrap(), Some(&b"1"[..]));
//! ```
//!
//! [`MapStore::decide`] and [`MapStore::apply`] run an application's
//! `decide` and `apply` against it with a context built from a few values,
//! and [`TimerLog`] keeps the timers `apply` sets.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Bound;

use zr_core::{
    App, ApplyCtx, DecideCtx, KeyRange, Lsn, NotLoaded, StateRead, StateWrite, TableId, TableKind,
    TableSpec, Timer, TimerOps, Timestamp, limits,
};

/// Where a record is: its position, its time and its routing key, as
/// `apply` sees them in its context.
#[derive(Clone, Copy, Debug)]
pub struct At<'a> {
    /// The record's position.
    pub lsn: Lsn,
    /// The time stamped on it.
    pub time: Timestamp,
    /// The routing key of its command.
    pub key: &'a [u8],
}

/// What [`MapStore::decide`] gives back: the result of `decide` and the
/// facts it pushed.
pub type Decided<A> = (
    Result<<A as App>::Reply, <A as App>::Rejection>,
    Vec<<A as App>::Fact>,
);

/// One declared table and what it holds.
#[derive(Clone, PartialEq, Eq)]
struct MapTable {
    spec: TableSpec,
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    counters: BTreeMap<Vec<u8>, Vec<i128>>,
}

/// An application's tables held in ordered maps, read and written as the
/// engine reads and writes them, with everything in memory.
#[derive(Clone, PartialEq, Eq)]
pub struct MapStore {
    /// By id.
    tables: Vec<MapTable>,
}

impl fmt::Debug for MapStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for t in &self.tables {
            for (k, v) in &t.records {
                map.entry(&(t.spec.id.0, String::from_utf8_lossy(k)), v);
            }
            for (k, v) in &t.counters {
                map.entry(&(t.spec.id.0, String::from_utf8_lossy(k)), v);
            }
        }
        map.finish()
    }
}

/// Whether the keys between two bounds are none, which `BTreeMap::range`
/// refuses to be asked.
fn is_empty_range(start: Bound<&[u8]>, end: Bound<&[u8]>) -> bool {
    match (start, end) {
        (Bound::Included(s), Bound::Included(e)) => s > e,
        (Bound::Included(s), Bound::Excluded(e))
        | (Bound::Excluded(s), Bound::Included(e))
        | (Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
        _ => false,
    }
}

impl MapStore {
    /// An empty store of `tables`.
    pub fn new(tables: &[TableSpec]) -> MapStore {
        let mut tables: Vec<MapTable> = tables
            .iter()
            .map(|spec| MapTable {
                spec: spec.clone(),
                records: BTreeMap::new(),
                counters: BTreeMap::new(),
            })
            .collect();
        tables.sort_by_key(|t| t.spec.id);
        MapStore { tables }
    }

    /// An empty store of the tables `app` declares.
    pub fn for_app<A: App>(app: &A) -> MapStore {
        MapStore::new(app.tables())
    }

    fn table(&self, table: TableId) -> &MapTable {
        match self.tables.binary_search_by_key(&table, |t| t.spec.id) {
            Ok(at) => &self.tables[at],
            Err(_) => panic!("table {table} was not declared"),
        }
    }

    fn table_mut(&mut self, table: TableId) -> &mut MapTable {
        match self.tables.binary_search_by_key(&table, |t| t.spec.id) {
            Ok(at) => &mut self.tables[at],
            Err(_) => panic!("table {table} was not declared"),
        }
    }

    /// The tables, as declared.
    pub fn specs(&self) -> impl Iterator<Item = &TableSpec> {
        self.tables.iter().map(|t| &t.spec)
    }

    /// The record under `key` of a table of records.
    pub fn value(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        self.table(table).records.get(key).map(Vec::as_slice)
    }

    /// The numbers of the counter under `key`, if it exists.
    pub fn counter(&self, table: TableId, key: &[u8]) -> Option<&[i128]> {
        self.table(table).counters.get(key).map(Vec::as_slice)
    }

    /// The records of a table, in the order of their keys.
    pub fn records(&self, table: TableId) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.table(table)
            .records
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
    }

    /// The counters of a table, in the order of their keys.
    pub fn counters(&self, table: TableId) -> impl Iterator<Item = (&[u8], &[i128])> {
        self.table(table)
            .counters
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
    }

    /// How many records and counters the store holds, in all its tables.
    pub fn len(&self) -> usize {
        self.tables
            .iter()
            .map(|t| t.records.len() + t.counters.len())
            .sum()
    }

    /// Whether the store holds nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Runs `app`'s `decide` for `command` against this store, with `ctx`
    /// given the store. Returns its result and the facts it pushed.
    pub fn decide<'a, A: App>(
        &'a self,
        app: &A,
        state: &A::State,
        command: &A::Command,
        ctx: DecideCtx<'a>,
    ) -> Decided<A> {
        let ctx = ctx.with_store(self);
        let mut facts = Vec::new();
        let result = app.decide(state, command, &ctx, &mut facts);
        (result, facts)
    }

    /// Applies `facts` in order, as the record `at`, writing this store and
    /// setting timers in `timers`.
    pub fn apply<A: App>(
        &mut self,
        app: &A,
        state: &mut A::State,
        facts: &[A::Fact],
        at: At<'_>,
        timers: &mut dyn TimerOps,
    ) {
        for fact in facts {
            let mut ctx = ApplyCtx::new(at.lsn, at.time, at.key, false, timers).with_store(self);
            app.apply(state, fact, &mut ctx);
        }
    }
}

impl StateRead for MapStore {
    fn get(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        let t = self.table(table);
        assert!(
            matches!(t.spec.kind, TableKind::Records),
            "table {table} holds counters: it is read with count"
        );
        Ok(t.records.get(key).map(Vec::as_slice))
    }

    fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, NotLoaded> {
        let t = self.table(table);
        assert!(
            matches!(t.spec.kind, TableKind::Counters { .. }),
            "table {table} holds records: it has no count"
        );
        lanes.fill(0);
        match t.counters.get(key) {
            Some(held) => {
                for (lane, v) in lanes.iter_mut().zip(held) {
                    *lane = *v;
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, NotLoaded> {
        let t = self.table(table);
        assert!(
            matches!(t.spec.kind, TableKind::Records) && !t.spec.point_only,
            "table {table} is read by key only: it has no range read"
        );
        let (start, end) = (range.start(), range.end());
        if is_empty_range(start, end) {
            return Ok(true);
        }
        let mut left = limit.min(limits::RANGE_RECORDS);
        let found = || t.records.range::<[u8], _>((start, end));
        let mut step = |(k, v): (&Vec<u8>, &Vec<u8>)| {
            if left == 0 {
                return false;
            }
            left -= 1;
            visit(k, v);
            true
        };
        let whole = if range.is_reverse() {
            found().rev().all(&mut step)
        } else {
            found().all(&mut step)
        };
        Ok(whole)
    }

    fn want(&self, table: TableId, _key: &[u8]) {
        let _ = self.table(table);
    }
}

impl StateWrite for MapStore {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        let t = self.table_mut(table);
        assert!(
            matches!(t.spec.kind, TableKind::Records),
            "table {table} holds counters: it is written with add"
        );
        t.records.insert(key.to_vec(), value.to_vec());
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        let t = self.table_mut(table);
        t.records.remove(key);
        t.counters.remove(key);
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        let t = self.table_mut(table);
        if from >= to {
            return;
        }
        let range = (Bound::Included(from), Bound::Excluded(to));
        let gone: Vec<Vec<u8>> = t
            .records
            .range::<[u8], _>(range)
            .map(|(k, _)| k.clone())
            .chain(t.counters.range::<[u8], _>(range).map(|(k, _)| k.clone()))
            .collect();
        for k in gone {
            t.records.remove(&k);
            t.counters.remove(&k);
        }
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        let t = self.table_mut(table);
        let held = match t.spec.kind {
            TableKind::Counters { lanes } => usize::from(lanes),
            _ => panic!("table {table} holds no counters: it has no add"),
        };
        let counter = t
            .counters
            .entry(key.to_vec())
            .or_insert_with(|| vec![0; held]);
        for (lane, v) in counter.iter_mut().zip(lanes) {
            *lane = lane.wrapping_add(*v);
        }
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        let t = self.table(table);
        assert!(
            t.spec.read_by_apply,
            "table {table} is not read by apply: it has no named record"
        );
        t.records.get(key).map(Vec::as_slice)
    }

    fn boundary(&mut self) {}
}

/// The timers an application's `apply` set and cancelled, by id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TimerLog {
    /// The timers set and not cancelled, by id.
    pub set: BTreeMap<u64, Timer>,
}

impl TimerOps for TimerLog {
    fn set(&mut self, timer: Timer) {
        self.set.insert(timer.id, timer);
    }

    fn cancel(&mut self, id: u64) -> bool {
        self.set.remove(&id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: TableId = TableId(1);
    const P: TableId = TableId(2);
    const C: TableId = TableId(3);

    fn store() -> MapStore {
        MapStore::new(&[
            TableSpec::records(R, "records").read_by_apply(),
            TableSpec::records(P, "points").point_only(),
            TableSpec::counters(C, "counters", 2),
        ])
    }

    #[test]
    fn reads_what_was_written() {
        let mut s = store();
        s.put(R, b"b", b"2");
        s.put(R, b"a", b"1");
        s.put(R, b"c", b"3");
        s.add(C, b"n", &[5, 7]);
        s.add(C, b"n", &[1]);
        assert_eq!(s.get(R, b"a").unwrap(), Some(&b"1"[..]));
        assert_eq!(s.named(R, b"c"), Some(&b"3"[..]));
        let mut lanes = [0i128; 3];
        assert!(s.count(C, b"n", &mut lanes).unwrap());
        assert_eq!(lanes, [6, 7, 0]);
        assert!(!s.count(C, b"m", &mut lanes).unwrap());
        assert_eq!(lanes, [0, 0, 0]);
        let mut seen = Vec::new();
        let whole = s
            .range(R, KeyRange::all().rev(), 2, &mut |k, _| {
                seen.push(k.to_vec())
            })
            .unwrap();
        assert!(!whole);
        assert_eq!(seen, vec![b"c".to_vec(), b"b".to_vec()]);
        let mut n = 0;
        assert!(s.range(R, KeyRange::all(), 3, &mut |_, _| n += 1).unwrap());
        assert_eq!(n, 3);
        assert!(
            s.range(R, KeyRange::between(b"c", b"a"), 9, &mut |_, _| n += 1)
                .unwrap()
        );
        s.delete_range(R, b"a", b"c");
        assert_eq!(s.records(R).count(), 1);
        s.delete(C, b"n");
        assert_eq!(s.len(), 1);
    }

    #[test]
    #[should_panic(expected = "read by key only")]
    fn a_range_read_of_a_point_table_panics() {
        let s = store();
        let _ = s.range(P, KeyRange::all(), 1, &mut |_, _| {});
    }

    #[test]
    #[should_panic(expected = "was not declared")]
    fn an_undeclared_table_panics() {
        let mut s = store();
        s.put(TableId(9), b"k", b"v");
    }

    #[test]
    fn timers_are_kept_by_id() {
        let mut log = TimerLog::default();
        let timer = |id| Timer {
            id,
            due: Timestamp(5),
            key: b"k".to_vec(),
            payload: Vec::new(),
        };
        log.set(timer(1));
        log.set(timer(2));
        assert!(log.cancel(1));
        assert!(!log.cancel(1));
        assert_eq!(log.set.len(), 1);
    }
}
