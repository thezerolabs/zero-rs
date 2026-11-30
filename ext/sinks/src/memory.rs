//! A sink that keeps what it is given in memory, for tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zr_core::{Committed, Lsn, PartitionId, Sink, SinkError, Timestamp};

/// The number of records a [`MemorySink`] keeps unless told otherwise.
pub const DEFAULT_MAX_RECORDS: usize = 65_536;

/// The most partitions a [`MemorySink`] keeps positions for.
pub const MAX_PARTITIONS: usize = 65_536;

/// One committed record as a [`MemorySink`] keeps it: a copy that owns its
/// bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The partition the record is in.
    pub partition: PartitionId,
    /// The record's position.
    pub lsn: Lsn,
    /// The time stamped on the record.
    pub at: Timestamp,
    /// The routing key of the command that caused it.
    pub key: Vec<u8>,
    /// The record's facts, each as the application encoded it.
    pub facts: Vec<Vec<u8>>,
}

impl Record {
    fn of(record: &Committed<'_>) -> Record {
        Record {
            partition: record.partition,
            lsn: record.lsn,
            at: record.at,
            key: record.key.to_vec(),
            facts: record.facts.iter().map(|fact| fact.to_vec()).collect(),
        }
    }
}

/// Everything behind a sink and its handles.
#[derive(Debug)]
struct Store {
    records: Vec<Record>,
    positions: BTreeMap<PartitionId, Lsn>,
    max_records: usize,
    fail_next: u64,
    deliveries: u64,
    failures: u64,
    repeats: u64,
}

/// A sink that keeps the records it is given in memory.
///
/// It is for tests of whatever feeds a sink. A [`MemoryHandle`] taken from
/// the sink before it is handed over reads what was delivered, and can tell
/// the sink to fail its next deliveries.
///
/// A record at or below its partition's position has been seen before; it
/// is counted in [`MemoryHandle::repeats`] and not kept again, so the
/// records kept are each partition's records once and in order.
///
/// The sink keeps at most the number of records it was made for. A delivery
/// that does not fit fails as a whole and keeps nothing;
/// [`MemoryHandle::take`] makes room.
///
/// Clones of a sink deliver into the same store, so one can be given to
/// the follower of each partition, and a clone can stand in for the sink of
/// a process that was started again.
#[derive(Clone, Debug)]
pub struct MemorySink {
    name: Arc<str>,
    store: Arc<Mutex<Store>>,
}

/// Reads and steers a [`MemorySink`] from outside.
#[derive(Clone, Debug)]
pub struct MemoryHandle {
    store: Arc<Mutex<Store>>,
}

impl MemorySink {
    /// A sink named `memory` that keeps up to [`DEFAULT_MAX_RECORDS`]
    /// records.
    pub fn new() -> MemorySink {
        MemorySink::with_capacity(DEFAULT_MAX_RECORDS)
    }

    /// A sink named `memory` that keeps up to `max_records` records.
    pub fn with_capacity(max_records: usize) -> MemorySink {
        MemorySink {
            name: Arc::from("memory"),
            store: Arc::new(Mutex::new(Store {
                records: Vec::new(),
                positions: BTreeMap::new(),
                max_records,
                fail_next: 0,
                deliveries: 0,
                failures: 0,
                repeats: 0,
            })),
        }
    }

    /// The same sink under another name.
    pub fn named(mut self, name: &str) -> MemorySink {
        self.name = Arc::from(name);
        self
    }

    /// A handle that reads what this sink is given.
    pub fn handle(&self) -> MemoryHandle {
        MemoryHandle {
            store: Arc::clone(&self.store),
        }
    }
}

impl Default for MemorySink {
    fn default() -> MemorySink {
        MemorySink::new()
    }
}

/// Locks the store. No code that can panic runs while it is locked, so a
/// poisoned lock still guards a store in good order.
fn lock(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Sink for MemorySink {
    fn name(&self) -> &str {
        &self.name
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(lock(&self.store).position(partition))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut store = lock(&self.store);
        let result = store.deliver(batch);
        match result {
            Ok(()) => store.deliveries += 1,
            Err(_) => store.failures += 1,
        }
        result
    }
}

impl Store {
    fn position(&self, partition: PartitionId) -> Lsn {
        self.positions.get(&partition).copied().unwrap_or(Lsn::ZERO)
    }

    /// Keeps the new records of a batch, or none of them.
    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        if self.fail_next > 0 {
            self.fail_next -= 1;
            return Err(SinkError("the memory sink was told to fail".to_string()));
        }
        let kept = self.records.len();
        // Each position moved, with what it was, in case the batch does not
        // fit and has to be taken back.
        let mut moved: Vec<(PartitionId, Option<Lsn>)> = Vec::new();
        let mut repeats = 0;
        let mut refused = None;
        for record in batch {
            if record.lsn <= self.position(record.partition) {
                repeats += 1;
                continue;
            }
            if self.records.len() >= self.max_records {
                refused = Some(format!(
                    "the memory sink is full: it keeps {} records",
                    self.max_records
                ));
                break;
            }
            if self.positions.len() >= MAX_PARTITIONS
                && !self.positions.contains_key(&record.partition)
            {
                refused = Some(format!(
                    "the memory sink keeps positions for at most {MAX_PARTITIONS} partitions"
                ));
                break;
            }
            let was = self.positions.insert(record.partition, record.lsn);
            moved.push((record.partition, was));
            self.records.push(Record::of(record));
        }
        if let Some(why) = refused {
            self.records.truncate(kept);
            for (partition, was) in moved.into_iter().rev() {
                match was {
                    Some(lsn) => self.positions.insert(partition, lsn),
                    None => self.positions.remove(&partition),
                };
            }
            return Err(SinkError(why));
        }
        self.repeats += repeats;
        Ok(())
    }
}

impl MemoryHandle {
    /// A copy of every record kept, in the order they were delivered.
    pub fn records(&self) -> Vec<Record> {
        lock(&self.store).records.clone()
    }

    /// Takes every record kept out of the sink, which makes room for as
    /// many again. Positions stay where they are.
    pub fn take(&self) -> Vec<Record> {
        std::mem::take(&mut lock(&self.store).records)
    }

    /// The number of records kept.
    pub fn len(&self) -> usize {
        lock(&self.store).records.len()
    }

    /// Whether no record is kept.
    pub fn is_empty(&self) -> bool {
        lock(&self.store).records.is_empty()
    }

    /// The last position delivered for `partition`, or zero.
    pub fn position(&self, partition: PartitionId) -> Lsn {
        lock(&self.store).position(partition)
    }

    /// Makes the next `deliveries` calls to [`Sink::deliver`] fail. A
    /// failed delivery keeps nothing and moves no position. Calling this
    /// again replaces the count; zero ends the failures.
    pub fn fail_next(&self, deliveries: u64) {
        lock(&self.store).fail_next = deliveries;
    }

    /// The number of deliveries that succeeded.
    pub fn deliveries(&self) -> u64 {
        lock(&self.store).deliveries
    }

    /// The number of deliveries that failed, whether told to or for lack of
    /// room.
    pub fn failures(&self) -> u64 {
        lock(&self.store).failures
    }

    /// The number of records that were delivered again after the sink had
    /// them, and not kept a second time.
    pub fn repeats(&self) -> u64 {
        lock(&self.store).repeats
    }
}
