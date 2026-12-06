//! A store for the readers' tests: tables of records kept in ordered maps,
//! versions that share the maps they did not change, and a scan that can be
//! parked in the middle of a page.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use zero_rs_state::{Estimate, Page, ReadError, Reader, ReaderSettings, Readers, Snapshot};
use zr_core::{KeyRange, Lsn, Nanos, TableId};
use zr_io::{Clock, SimClock};

/// The table every test reads.
pub const TABLE: TableId = TableId(1);

/// The table of counters.
pub const COUNTERS: TableId = TableId(2);

/// The key under which the standby writes, last before each publish, the
/// position it has reached, so that a read of it names the version read.
pub const AT: &[u8] = b"at";

type Table = BTreeMap<Vec<u8>, Vec<u8>>;

/// A scan parks at the gate before it puts its record number `after` in,
/// until the test opens the gate.
pub struct Gate {
    after: usize,
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}

impl Gate {
    /// A gate at the record number `after` of a scan.
    pub fn after(after: usize) -> Arc<Gate> {
        Arc::new(Gate {
            after,
            state: Mutex::new((false, false)),
            changed: Condvar::new(),
        })
    }

    fn park(&self) {
        let mut state = self.state.lock().unwrap();
        state.0 = true;
        self.changed.notify_all();
        while !state.1 {
            state = self.changed.wait(state).unwrap();
        }
    }

    /// Waits until a scan has parked.
    pub fn wait_parked(&self) {
        let mut state = self.state.lock().unwrap();
        while !state.0 {
            state = self.changed.wait(state).unwrap();
        }
    }

    /// Lets every parked scan go on, and every later one pass.
    pub fn open(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
}

/// One version of the test store.
pub struct MapVersion {
    position: Lsn,
    replaced: u64,
    /// The position and the count of each version published, oldest first.
    history: Arc<Mutex<Vec<(Lsn, u64)>>>,
    tables: BTreeMap<u16, Arc<Table>>,
    gate: Option<Arc<Gate>>,
    reads: Arc<AtomicUsize>,
    dropped: Arc<AtomicUsize>,
}

impl Drop for MapVersion {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

impl MapVersion {
    fn table(&self, table: TableId) -> Result<&Table, ReadError> {
        self.tables
            .get(&table.0)
            .map(|records| &**records)
            .ok_or(ReadError::Table(table))
    }
}

impl Snapshot for MapVersion {
    fn position(&self) -> Lsn {
        self.position
    }

    fn kept(&self, older: Lsn) -> u64 {
        // The test store's count is the bound the store in memory once
        // kept: what it stopped sharing since the older version.
        let history = self.history.lock().unwrap();
        let at = history.partition_point(|&(position, _)| position < older);
        history
            .get(at)
            .map_or(0, |&(_, replaced)| self.replaced.saturating_sub(replaced))
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        out.clear();
        match self.table(table)?.get(key) {
            Some(value) => {
                out.extend_from_slice(value);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, ReadError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        lanes.fill(0);
        match self.table(table)?.get(key) {
            Some(value) => {
                for (lane, bytes) in lanes.iter_mut().zip(value.as_chunks::<16>().0) {
                    *lane = i128::from_le_bytes(*bytes);
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn scan(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        after: Option<&[u8]>,
        page: &mut Page,
    ) -> Result<bool, ReadError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let records = self.table(table)?;
        let (mut low, mut high) = (range.start(), range.end());
        if let Some(after) = after {
            if range.is_reverse() {
                high = Bound::Excluded(after);
            } else {
                low = Bound::Excluded(after);
            }
        }
        let mut put = 0;
        let mut visit = |key: &[u8], value: &[u8]| {
            if !range.contains(key) {
                return true;
            }
            if let Some(gate) = &self.gate
                && put == gate.after
            {
                gate.park();
            }
            put += 1;
            page.push(key, value)
        };
        let mut run = records.range::<[u8], _>((low, high));
        let done = if range.is_reverse() {
            run.rev()
                .all(|(key, value)| visit(key.as_slice(), value.as_slice()))
        } else {
            run.all(|(key, value)| visit(key.as_slice(), value.as_slice()))
        };
        Ok(done)
    }

    fn splits(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        out.clear();
        let keys: Vec<&Vec<u8>> = self
            .table(table)?
            .range::<[u8], _>((range.start(), range.end()))
            .map(|(key, _)| key)
            .collect();
        let parts = parts.max(1);
        for part in 1..parts {
            let index = part * keys.len() / parts;
            if index > 0 && out.last() != Some(keys[index]) {
                out.push(keys[index].clone());
            }
        }
        Ok(())
    }

    fn estimate(&self, table: TableId, range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        let mut estimate = Estimate::default();
        for (key, value) in self
            .table(table)?
            .range::<[u8], _>((range.start(), range.end()))
        {
            estimate.rows += 1;
            estimate.bytes += (key.len() + value.len()) as u64;
        }
        Ok(estimate)
    }
}

/// The writer of the test store: it changes its tables and publishes
/// versions, as the standby does.
pub struct Standby {
    position: u64,
    replaced: u64,
    history: Arc<Mutex<Vec<(Lsn, u64)>>>,
    tables: BTreeMap<u16, Arc<Table>>,
    /// The gate the versions published from now on park their scans at.
    pub gate: Option<Arc<Gate>>,
    /// The reads made of every version.
    pub reads: Arc<AtomicUsize>,
    versions: Vec<(Lsn, Arc<AtomicUsize>)>,
}

impl Standby {
    fn new() -> Standby {
        let mut tables = BTreeMap::new();
        tables.insert(TABLE.0, Arc::new(Table::new()));
        tables.insert(COUNTERS.0, Arc::new(Table::new()));
        Standby {
            position: 0,
            replaced: 0,
            history: Arc::default(),
            tables,
            gate: None,
            reads: Arc::new(AtomicUsize::new(0)),
            versions: Vec::new(),
        }
    }

    /// The position of the last record applied.
    pub fn position(&self) -> Lsn {
        Lsn(self.position)
    }

    /// The bytes the store has stopped sharing with older versions.
    pub fn replaced(&self) -> u64 {
        self.replaced
    }

    fn table(&mut self, table: TableId) -> &mut Table {
        let shared = self.tables.get_mut(&table.0).unwrap();
        if Arc::strong_count(shared) > 1 {
            // The map is copied on its first change after a publish: the
            // older versions keep the old one.
            self.replaced += shared
                .iter()
                .map(|(key, value)| (key.len() + value.len()) as u64)
                .sum::<u64>();
        }
        Arc::make_mut(shared)
    }

    /// Applies one record that puts `value` under `key`.
    pub fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        self.position += 1;
        self.table(table).insert(key.to_vec(), value.to_vec());
    }

    /// Applies one record that adds `lanes` to the counter under `key`.
    pub fn add(&mut self, key: &[u8], lanes: &[i128]) {
        self.position += 1;
        let counter = self.table(COUNTERS).entry(key.to_vec()).or_default();
        counter.resize(lanes.len() * 16, 0);
        for (bytes, lane) in counter.as_chunks_mut::<16>().0.iter_mut().zip(lanes) {
            *bytes = i128::from_le_bytes(*bytes)
                .wrapping_add(*lane)
                .to_le_bytes();
        }
    }

    /// Puts records `range` with values at the position each is written,
    /// then the position under [`AT`].
    pub fn fill(&mut self, range: std::ops::Range<u64>) {
        for n in range {
            let at = self.position + 1;
            self.put(TABLE, &key(n), &value(n, at));
        }
        self.mark();
    }

    /// Puts the position the record itself takes under [`AT`].
    pub fn mark(&mut self) {
        let at = self.position + 1;
        self.put(TABLE, AT, &at.to_le_bytes());
    }

    /// A copy of the table's records as they stand now.
    pub fn records(&self) -> Table {
        (*self.tables[&TABLE.0]).clone()
    }

    fn version(&mut self) -> Arc<MapVersion> {
        let dropped = Arc::new(AtomicUsize::new(0));
        self.versions.push((Lsn(self.position), dropped.clone()));
        self.history
            .lock()
            .unwrap()
            .push((Lsn(self.position), self.replaced));
        Arc::new(MapVersion {
            position: Lsn(self.position),
            replaced: self.replaced,
            history: self.history.clone(),
            tables: self.tables.clone(),
            gate: self.gate.clone(),
            reads: self.reads.clone(),
            dropped,
        })
    }

    /// Publishes the version as the store stands now, trying again while
    /// the slot is busy.
    pub fn publish(&mut self, readers: &Readers, now: Nanos) -> Lsn {
        let mut version: Arc<dyn Snapshot> = self.version();
        while let Err(back) = readers.publish(version, now) {
            version = back;
            std::thread::yield_now();
        }
        Lsn(self.position)
    }

    /// Publishes the version as the store stands now as its newest
    /// checkpoint.
    pub fn publish_checkpoint(&mut self, readers: &Readers, now: Nanos) -> Lsn {
        let mut version: Arc<dyn Snapshot> = self.version();
        while let Err(back) = readers.publish_checkpoint(version, now) {
            version = back;
            std::thread::yield_now();
        }
        Lsn(self.position)
    }

    /// How many times the versions published at `position` were dropped.
    pub fn drops(&self, position: Lsn) -> usize {
        self.versions
            .iter()
            .filter(|(at, _)| *at == position)
            .map(|(_, dropped)| dropped.load(Ordering::SeqCst))
            .sum()
    }

    /// The number of versions published, and how many of them were dropped
    /// once, and how many more than once.
    pub fn dropped(&self) -> (usize, usize, usize) {
        let once = self
            .versions
            .iter()
            .filter(|(_, dropped)| dropped.load(Ordering::SeqCst) == 1)
            .count();
        let more = self
            .versions
            .iter()
            .filter(|(_, dropped)| dropped.load(Ordering::SeqCst) > 1)
            .count();
        (self.versions.len(), once, more)
    }
}

/// The key of record `n`, in key order.
pub fn key(n: u64) -> Vec<u8> {
    format!("key{n:08}").into_bytes()
}

/// The value written under record `n` at position `at`.
pub fn value(n: u64, at: u64) -> Vec<u8> {
    format!("value{n:08}@{at:08}").into_bytes()
}

/// A standby, its readers on a clock that moves when told, and one reader.
pub struct World {
    pub clock: SimClock,
    pub readers: Arc<Readers>,
    pub reader: Reader,
    pub standby: Standby,
}

/// How long a view of the newest version is kept in these tests.
pub const VIEW_HOLD: Duration = Duration::from_secs(1);

/// How long a view of a checkpoint is kept in these tests.
pub const SCAN_HOLD: Duration = Duration::from_secs(10);

/// How long an export is kept in these tests.
pub const EXPORT_HOLD: Duration = Duration::from_secs(100);

impl World {
    /// The settings of [`World::new`]: the holds above, the default budget
    /// and check, and `slots` slots.
    pub fn settings(slots: usize) -> ReaderSettings {
        let mut settings = ReaderSettings::default();
        settings.view_hold = VIEW_HOLD;
        settings.scan_hold = SCAN_HOLD;
        settings.export_hold = EXPORT_HOLD;
        settings.slots = slots;
        settings
    }

    /// A world with the settings of [`World::settings`] and 16 slots.
    pub fn new() -> World {
        World::with(World::settings(16))
    }

    /// A world with these settings.
    pub fn with(settings: ReaderSettings) -> World {
        let clock = SimClock::new(0);
        let readers = Arc::new(Readers::new(settings, Arc::new(clock.clone())));
        let reader = readers.reader();
        World {
            clock,
            readers,
            reader,
            standby: Standby::new(),
        }
    }

    /// The time on the clock.
    pub fn now(&self) -> Nanos {
        self.clock.now()
    }

    /// Moves the clock on by `by`.
    pub fn advance(&self, by: Duration) {
        self.clock.advance(by.as_nanos() as u64);
    }

    /// Publishes the store as it stands now.
    pub fn publish(&mut self) -> Lsn {
        let now = self.now();
        self.standby.publish(&self.readers, now)
    }

    /// Publishes the store as it stands now as its newest checkpoint.
    pub fn publish_checkpoint(&mut self) -> Lsn {
        let now = self.now();
        self.standby.publish_checkpoint(&self.readers, now)
    }

    /// The store's housekeeping step, now. Returns the holds it revoked.
    pub fn housekeep(&self) -> usize {
        self.readers.housekeep(self.now())
    }
}
