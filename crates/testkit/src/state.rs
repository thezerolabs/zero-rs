//! A store held in plain ordered maps, for an application's own unit tests.
//!
//! [`MapStore`] reads and writes an application's tables as the engine and
//! the store do, with nothing ever out of memory: `decide` and `query` read
//! it through [`StateRead`], and `apply` writes it through [`StateWrite`].
//! It checks the faults the engine checks (a table not declared, a range
//! read of a table read by key only or of counters, a count of records),
//! the limits of one record, and that `apply` reads only what its facts named
//! ahead in `apply_reads`. [`MapStore::try_apply`] returns a [`Refusal`] on a
//! limit breach and rolls back the store's tables; [`MapStore::apply`]
//! delegates to it and panics with the refusal's detail.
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
    App, ApplyCtx, DecideCtx, KeyRange, Lsn, NotLoaded, ReadSet, Refusal, RefusalCode, StateRead,
    StateWrite, TableId, TableKind, TableSpec, Timer, TimerOps, Timestamp, limits,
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
    /// setting timers in `timers`. Checks `apply_reads` limits, `named`
    /// membership, and per-record write limits identically to the engine;
    /// panics with the refusal detail on a limit breach.
    pub fn apply<A: App>(
        &mut self,
        app: &A,
        state: &mut A::State,
        facts: &[A::Fact],
        at: At<'_>,
        timers: &mut dyn TimerOps,
    ) {
        if let Err(refusal) = self.try_apply(app, state, facts, at, timers) {
            panic!("{}", refusal.detail);
        }
    }

    /// Applies `facts` in order, as the record `at`, checking `apply_reads`
    /// limits, `named` membership, and per-record write limits identically to
    /// the engine. On a limit breach, rolls back this store's tables and
    /// returns [`RefusalCode::TooLarge`]. Panics on contract violations such
    /// as reading an unnamed key through `named` or touching an undeclared
    /// table.
    pub fn try_apply<A: App>(
        &mut self,
        app: &A,
        state: &mut A::State,
        facts: &[A::Fact],
        at: At<'_>,
        timers: &mut dyn TimerOps,
    ) -> Result<(), Refusal> {
        let mut named = ReadSet::new();
        if let Some(breach) = check_names(app, facts, &mut named) {
            return Err(Refusal::new(RefusalCode::TooLarge, breach.detail()));
        }
        let before = self.tables.clone();
        let mut tally = Tally::default();
        for fact in facts {
            let mut writer = CountedMapWriter {
                inner: self,
                tally: &mut tally,
                named: &named,
            };
            let mut ctx =
                ApplyCtx::new(at.lsn, at.time, at.key, false, timers).with_store(&mut writer);
            app.apply(state, fact, &mut ctx);
        }
        if let Some(breach) = tally.breach {
            self.tables = before;
            return Err(Refusal::new(RefusalCode::TooLarge, breach.detail()));
        }
        Ok(())
    }
}

/// The limit a record broke, the count that broke it, and the most it allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Breach {
    limit: &'static str,
    count: usize,
    most: usize,
}

impl Breach {
    fn detail(&self) -> String {
        format!(
            "the record breaks its limit of {}: {} where the most is {}",
            self.limit, self.count, self.most
        )
    }
}

/// Counts of one record's writes against the engine's per-record limits.
#[derive(Default)]
struct Tally {
    bytes: usize,
    entries: usize,
    ranges: usize,
    breach: Option<Breach>,
}

impl Tally {
    fn mark(&mut self, limit: &'static str, count: usize, most: usize) -> bool {
        self.breach = Some(Breach { limit, count, most });
        false
    }

    fn take(&mut self, key: usize, value: usize, entries: usize, ranges: usize) -> bool {
        if self.breach.is_some() {
            return false;
        }
        if key > limits::KEY_BYTES {
            return self.mark("key bytes", key, limits::KEY_BYTES);
        }
        if value > limits::VALUE_BYTES {
            return self.mark("value bytes", value, limits::VALUE_BYTES);
        }
        self.entries += entries;
        if self.entries > limits::RECORD_ENTRIES {
            return self.mark("entries", self.entries, limits::RECORD_ENTRIES);
        }
        self.ranges += ranges;
        if self.ranges > limits::RECORD_RANGE_DELETIONS {
            return self.mark(
                "range deletions",
                self.ranges,
                limits::RECORD_RANGE_DELETIONS,
            );
        }
        if ranges == 0 {
            self.bytes += key + value;
            if self.bytes > limits::RECORD_BYTES {
                return self.mark("bytes", self.bytes, limits::RECORD_BYTES);
            }
        }
        true
    }
}

/// Checks what a record's facts name for `apply` to read against
/// [`limits::FACT_NAMED`] and [`limits::RECORD_NAMED`].
fn check_names<A: App>(app: &A, facts: &[A::Fact], named: &mut ReadSet) -> Option<Breach> {
    named.clear();
    for fact in facts {
        let before = named.len();
        app.apply_reads(fact, named);
        let n = named.len() - before;
        if n > limits::FACT_NAMED {
            return Some(Breach {
                limit: "keys named by a fact",
                count: n,
                most: limits::FACT_NAMED,
            });
        }
    }
    if named.len() <= limits::RECORD_NAMED {
        return None;
    }
    let mut seen: [(TableId, &[u8]); limits::RECORD_NAMED + 1] =
        [(TableId(0), &[]); limits::RECORD_NAMED + 1];
    let mut distinct = 0;
    for (table, key) in named.keys() {
        if seen[..distinct].contains(&(table, key)) {
            continue;
        }
        seen[distinct] = (table, key);
        distinct += 1;
        if distinct > limits::RECORD_NAMED {
            return Some(Breach {
                limit: "keys named by a record",
                count: distinct,
                most: limits::RECORD_NAMED,
            });
        }
    }
    None
}

/// Writer wrapper matching the engine's `Counted` checks for [`MapStore`].
struct CountedMapWriter<'a> {
    inner: &'a mut MapStore,
    tally: &'a mut Tally,
    named: &'a ReadSet,
}

impl StateWrite for CountedMapWriter<'_> {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        if self.tally.take(key.len(), value.len(), 1, 0) {
            self.inner.put(table, key, value);
        }
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        if self.tally.take(key.len(), 0, 1, 0) {
            self.inner.delete(table, key);
        }
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        if self.tally.take(from.len().max(to.len()), 0, 0, 1) {
            self.inner.delete_range(table, from, to);
        }
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        let width = self
            .inner
            .tables
            .iter()
            .find(|t| t.spec.id == table)
            .map_or(lanes.len(), |t| t.spec.lanes());
        if self.tally.take(key.len(), 16 * width, 1, 0) {
            self.inner.add(table, key, lanes);
        }
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        if !self.named.keys().any(|(t, k)| t == table && k == key) {
            panic!(
                "apply read a record of table {table} through named that its fact did not name \
                 in apply_reads"
            );
        }
        self.inner.named(table, key)
    }

    fn boundary(&mut self) {
        self.inner.boundary();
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
        let timer = |id| Timer::new(id, Timestamp(5), b"k".to_vec(), Vec::new());
        log.set(timer(1));
        log.set(timer(2));
        assert!(log.cancel(1));
        assert!(!log.cancel(1));
        assert_eq!(log.set.len(), 1);
    }

    enum TestFact {
        ReadNamed(Vec<u8>),
        Put(Vec<u8>, Vec<u8>),
        NameKeys(Vec<Vec<u8>>),
    }

    struct TestApp {
        tables: Vec<TableSpec>,
    }

    impl App for TestApp {
        type State = ();
        type Command = ();
        type Reply = ();
        type Rejection = ();
        type Fact = TestFact;
        type Query = ();
        type Answer = ();

        fn init(&self, _: zr_core::PartitionId) -> Self::State {}

        fn tables(&self) -> &[TableSpec] {
            &self.tables
        }

        fn decide(
            &self,
            _: &Self::State,
            _: &Self::Command,
            _: &DecideCtx<'_>,
            _: &mut Vec<Self::Fact>,
        ) -> Result<Self::Reply, Self::Rejection> {
            Ok(())
        }

        fn apply_reads(&self, fact: &Self::Fact, reads: &mut ReadSet) {
            if let TestFact::NameKeys(keys) = fact {
                for key in keys {
                    reads.key(R, key);
                }
            }
        }

        fn apply(&self, _: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
            match fact {
                TestFact::ReadNamed(key) => {
                    let _ = ctx.store.named(R, key);
                }
                TestFact::Put(key, value) => {
                    ctx.store.put(R, key, value);
                }
                TestFact::NameKeys(_) => {}
            }
        }

        fn query(&self, _: &Self::State, _: &Self::Query, _: &zr_core::QueryCtx<'_>) {}

        fn encode_fact(&self, _: &Self::Fact, _: &zr_core::CodecCtx<'_>, _: &mut Vec<u8>) {}

        fn decode_fact(
            &self,
            _: &[u8],
            _: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<Self::Fact>, zr_core::CodecError> {
            Ok(zr_core::DecodeOutcome::Value(
                TestFact::NameKeys(Vec::new()),
            ))
        }

        fn encode_reply(&self, _: &Self::Reply, _: &zr_core::CodecCtx<'_>, _: &mut Vec<u8>) {}

        fn decode_reply(
            &self,
            _: &[u8],
            _: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<Self::Reply>, zr_core::CodecError> {
            Ok(zr_core::DecodeOutcome::Value(()))
        }
    }

    fn test_app() -> TestApp {
        TestApp {
            tables: vec![TableSpec::records(R, "records").read_by_apply()],
        }
    }

    fn at_one() -> At<'static> {
        At {
            lsn: Lsn(1),
            time: Timestamp(1),
            key: b"k",
        }
    }

    #[test]
    #[should_panic(
        expected = "apply read a record of table 1 through named that its fact did not name in apply_reads"
    )]
    fn apply_panics_when_named_key_was_not_declared_in_apply_reads() {
        let app = test_app();
        let mut s = MapStore::for_app(&app);
        let mut timers = TimerLog::default();
        s.apply(
            &app,
            &mut (),
            &[TestFact::ReadNamed(b"missing".to_vec())],
            at_one(),
            &mut timers,
        );
    }

    #[test]
    fn try_apply_rejects_oversized_value_and_rolls_back_store() {
        let app = test_app();
        let mut s = MapStore::for_app(&app);
        s.put(R, b"existing", b"ok");
        let before = s.clone();
        let mut timers = TimerLog::default();
        let facts = [
            TestFact::Put(b"first".to_vec(), b"value".to_vec()),
            TestFact::Put(b"big".to_vec(), vec![0u8; limits::VALUE_BYTES + 1]),
        ];
        let err = s
            .try_apply(&app, &mut (), &facts, at_one(), &mut timers)
            .expect_err("oversized value must be refused");
        assert_eq!(err.code, RefusalCode::TooLarge);
        assert!(
            err.detail
                .contains("the record breaks its limit of value bytes"),
            "unexpected detail: {}",
            err.detail
        );
        assert_eq!(s, before);
    }

    #[test]
    #[should_panic(expected = "the record breaks its limit of value bytes")]
    fn apply_panics_on_oversized_value() {
        let app = test_app();
        let mut s = MapStore::for_app(&app);
        let mut timers = TimerLog::default();
        s.apply(
            &app,
            &mut (),
            &[TestFact::Put(
                b"big".to_vec(),
                vec![0u8; limits::VALUE_BYTES + 1],
            )],
            at_one(),
            &mut timers,
        );
    }

    #[test]
    fn try_apply_enforces_fact_and_record_named_limits() {
        let app = test_app();
        let mut s = MapStore::for_app(&app);
        let mut timers = TimerLog::default();

        let too_many_per_fact: Vec<Vec<u8>> =
            (0..=limits::FACT_NAMED).map(|i| vec![i as u8]).collect();
        let err = s
            .try_apply(
                &app,
                &mut (),
                &[TestFact::NameKeys(too_many_per_fact)],
                at_one(),
                &mut timers,
            )
            .expect_err("exceeding FACT_NAMED must be refused");
        assert_eq!(err.code, RefusalCode::TooLarge);
        assert!(
            err.detail.contains("keys named by a fact"),
            "{}",
            err.detail
        );

        let mut facts = Vec::new();
        for batch in 0..=limits::RECORD_NAMED / limits::FACT_NAMED {
            let keys: Vec<Vec<u8>> = (0..limits::FACT_NAMED)
                .map(|j| format!("k{}", batch * limits::FACT_NAMED + j).into_bytes())
                .collect();
            facts.push(TestFact::NameKeys(keys));
        }
        let err = s
            .try_apply(&app, &mut (), &facts, at_one(), &mut timers)
            .expect_err("exceeding RECORD_NAMED distinct keys must be refused");
        assert_eq!(err.code, RefusalCode::TooLarge);
        assert!(
            err.detail.contains("keys named by a record"),
            "{}",
            err.detail
        );
    }
}
