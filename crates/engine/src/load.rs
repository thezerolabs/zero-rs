//! Loads: what the engine asks of the store for data its table does not
//! hold, and the tags that tell the edge what it holds.
//!
//! The engine does no reading of its own beyond the direct read of a
//! version's tables in memory. It hands out jobs; whoever runs them (the
//! runtime's loader threads, the simulator's steps) runs each against the
//! newest version it holds and hands it back, and the engine installs what
//! came by the rule of its table: only if nothing is resident for the key
//! and the version is at or above R.

use std::ops::Bound;
use std::sync::atomic::{AtomicU8, Ordering};

use zr_core::{KeyRange, Lsn, StateVersion, TableId, TableSpec, limits};

/// The most bytes of records one range load brings, beyond its first
/// record. A range cut here is installed up to where it was cut, and a read
/// past that misses again and loads from there.
const RANGE_LOAD_BYTES: usize = 4 << 20;

/// The value of a span that holds no record.
const ABSENT: u32 = u32::MAX;

/// The slot of a hint: a load asked ahead of a command, which no request
/// waits on.
pub(crate) const HINT: u32 = u32::MAX;

/// The entry at one end of a range load: its key and its record, if it has
/// one; `None` for the table's start or end.
pub(crate) type EndEntry<'a> = Option<(&'a [u8], Option<&'a [u8]>)>;

/// A bound as a job keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Edge {
    Open,
    In,
    Out,
}

/// What a job reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    Key,
    Range { reverse: bool, limit: usize },
}

/// One load: what to read and, once run, what was read.
///
/// **Not stable.** The runtime and the simulator run jobs; an application
/// never sees one.
#[doc(hidden)]
pub struct LoadJob {
    /// Its slot in the engine's pool.
    pub(crate) slot: u32,
    /// The parked request that asked for it, and that request's turn of
    /// asking, so a job that comes back after its request left is known.
    pub(crate) owner: u32,
    pub(crate) turn: u32,
    /// The next job held by the same request.
    pub(crate) next: u32,
    pub(crate) table: TableId,
    pub(crate) shape: Shape,
    /// The key, or the range's start and end.
    pub(crate) start: (Edge, Vec<u8>),
    pub(crate) end: (Edge, Vec<u8>),
    /// Whether it has been run, and whether the store failed it.
    pub(crate) ran: bool,
    pub(crate) failed: bool,
    /// The position of the version it was read from.
    pub(crate) x: Lsn,
    /// The table's count of evictions when it was last installed: while the
    /// count is the same, what it brought is still in the table.
    pub(crate) evicted: u64,
    /// What was read: for a key, one span; for a range, the entry at its
    /// low end if `low`, the records in key order, and the entry at its high
    /// end if `high`. A span is the key's place and length in `bytes`, and
    /// the value's, or [`ABSENT`].
    pub(crate) spans: Vec<(u32, u32, u32, u32)>,
    pub(crate) bytes: Vec<u8>,
    pub(crate) low: bool,
    pub(crate) high: bool,
}

/// The bound that leaves out an end already read.
fn inner(edge: Edge, key: &[u8]) -> Bound<&[u8]> {
    match edge {
        Edge::Open => Bound::Unbounded,
        _ => Bound::Excluded(key),
    }
}

/// The bound that takes in the far end.
fn outer(edge: Edge, key: &[u8]) -> Bound<&[u8]> {
    match edge {
        Edge::Open => Bound::Unbounded,
        _ => Bound::Included(key),
    }
}

pub(crate) fn edge(b: Bound<&[u8]>, out: &mut Vec<u8>) -> Edge {
    out.clear();
    match b {
        Bound::Unbounded => Edge::Open,
        Bound::Included(k) => {
            out.extend_from_slice(k);
            Edge::In
        }
        Bound::Excluded(k) => {
            out.extend_from_slice(k);
            Edge::Out
        }
    }
}

impl LoadJob {
    /// A load of the record under `key`, asked ahead of a command for a key
    /// the engine's table does not hold. Handed to [`Engine::loaded`] once
    /// run, it is installed by the rule of the table at the start of the
    /// next turn, like any load, and then handed back by
    /// [`Engine::spent`] to be asked again. No request waits on it.
    ///
    /// [`Engine::loaded`]: crate::Engine::loaded
    /// [`Engine::spent`]: crate::Engine::spent
    #[doc(hidden)]
    pub fn hint(table: TableId, key: &[u8]) -> LoadJob {
        let mut job = LoadJob::new(HINT);
        job.ask_key(table, key);
        job
    }

    /// Asks a hint handed back by [`Engine::spent`] for another key.
    ///
    /// [`Engine::spent`]: crate::Engine::spent
    #[doc(hidden)]
    pub fn rehint(&mut self, table: TableId, key: &[u8]) {
        self.ask_key(table, key);
    }

    /// Whether this load is a hint asked ahead of a command, rather than a
    /// load from an engine's pool.
    #[doc(hidden)]
    pub fn is_hint(&self) -> bool {
        self.slot == HINT
    }

    /// The position of the version it was last run against.
    #[doc(hidden)]
    pub fn read_at(&self) -> Lsn {
        self.x
    }

    pub(crate) fn new(slot: u32) -> LoadJob {
        LoadJob {
            slot,
            owner: u32::MAX,
            turn: 0,
            next: u32::MAX,
            table: TableId(0),
            shape: Shape::Key,
            start: (Edge::Open, Vec::with_capacity(limits::KEY_BYTES)),
            end: (Edge::Open, Vec::with_capacity(limits::KEY_BYTES)),
            ran: false,
            failed: false,
            x: Lsn::ZERO,
            evicted: 0,
            spans: Vec::new(),
            bytes: Vec::new(),
            low: false,
            high: false,
        }
    }

    /// Bytes it holds, counted against the bound of parked bytes.
    pub(crate) fn held(&self) -> usize {
        self.bytes.capacity() + self.spans.capacity() * 16 + 2 * limits::KEY_BYTES
    }

    fn clear(&mut self) {
        self.ran = false;
        self.failed = false;
        self.spans.clear();
        self.bytes.clear();
        self.low = false;
        self.high = false;
    }

    /// Asks for the record under `key`.
    pub(crate) fn ask_key(&mut self, table: TableId, key: &[u8]) {
        self.clear();
        self.table = table;
        self.shape = Shape::Key;
        self.start.0 = edge(Bound::Included(key), &mut self.start.1);
        self.end.0 = Edge::Open;
        self.end.1.clear();
    }

    /// Asks for the records of `range`, at most `limit` of them.
    pub(crate) fn ask_range(&mut self, table: TableId, range: KeyRange<'_>, limit: usize) {
        self.clear();
        self.table = table;
        self.shape = Shape::Range {
            reverse: range.is_reverse(),
            limit: limit.clamp(1, limits::RANGE_RECORDS),
        };
        self.start.0 = edge(range.start(), &mut self.start.1);
        self.end.0 = edge(range.end(), &mut self.end.1);
    }

    /// Reads what it asks for from `version`, on whatever thread runs loads.
    pub fn run(&mut self, version: &dyn StateVersion) {
        self.spans.clear();
        self.bytes.clear();
        self.low = false;
        self.high = false;
        self.x = version.position();
        let start = std::mem::take(&mut self.start.1);
        let end = std::mem::take(&mut self.end.1);
        let result = match self.shape {
            Shape::Key => self.get(version, &start),
            Shape::Range { reverse, limit } => {
                self.read_range(version, reverse, limit, &start, &end)
            }
        };
        self.start.1 = start;
        self.end.1 = end;
        self.failed = result.is_err();
        self.ran = true;
    }

    /// Reads the record under `key` into a span.
    fn get(&mut self, version: &dyn StateVersion, key: &[u8]) -> Result<(), zr_core::StoreError> {
        let k = self.bytes.len();
        self.bytes.extend_from_slice(key);
        let v = self.bytes.len();
        let found = version.get(self.table, key, &mut self.bytes)?;
        let vlen = if found {
            (self.bytes.len() - v) as u32
        } else {
            ABSENT
        };
        self.spans
            .push((k as u32, key.len() as u32, v as u32, vlen));
        Ok(())
    }

    /// A range is read with the entries at both its ends, so that every gap
    /// from one to the other lies between two entries and is known once the
    /// table has them: the bound at the end the read starts from, then up to
    /// `limit` + 1 records, the last of which is the far end when the read
    /// was cut, or else the bound at the far end.
    fn read_range(
        &mut self,
        version: &dyn StateVersion,
        reverse: bool,
        limit: usize,
        start: &[u8],
        end: &[u8],
    ) -> Result<(), zr_core::StoreError> {
        let table = self.table;
        let (near_edge, near, far_edge, far) = if reverse {
            (self.end.0, end, self.start.0, start)
        } else {
            (self.start.0, start, self.end.0, end)
        };
        // The entry at the near end.
        if near_edge != Edge::Open {
            self.get(version, near)?;
        }
        // A range with nothing between its ends reads only the far end.
        let empty = near_edge != Edge::Open
            && far_edge != Edge::Open
            && if reverse { near <= far } else { near >= far };
        if empty {
            if near != far {
                self.get(version, far)?;
            }
            self.low = true;
            self.high = true;
            if reverse {
                self.spans.reverse();
            }
            if self.spans.len() == 1 {
                // One entry is both ends.
                let s = self.spans[0];
                self.spans.push(s);
            }
            return Ok(());
        }
        // The records past it, up to and with the far end.
        let range = if reverse {
            KeyRange::new(outer(far_edge, far), inner(near_edge, near)).rev()
        } else {
            KeyRange::new(inner(near_edge, near), outer(far_edge, far))
        };
        let first = self.spans.len();
        let mut taken = 0usize;
        let mut cut = false;
        let mut spans = std::mem::take(&mut self.spans);
        let mut bytes = std::mem::take(&mut self.bytes);
        let done = version.range(table, range, limit + 1, &mut |k, v| {
            if cut {
                return;
            }
            let at = bytes.len() as u32;
            bytes.extend_from_slice(k);
            let vat = bytes.len() as u32;
            bytes.extend_from_slice(v);
            spans.push((at, k.len() as u32, vat, v.len() as u32));
            taken += k.len() + v.len();
            if taken > RANGE_LOAD_BYTES {
                cut = true;
            }
        });
        self.spans = spans;
        self.bytes = bytes;
        let done = done? && !cut && self.spans.len() - first <= limit;
        if done {
            // Read to the far end: the bound there is an entry, a record if
            // the last one read is it.
            if far_edge != Edge::Open {
                let last_is_far = self.spans.len() > first && {
                    let (k, klen, _, _) = self.spans[self.spans.len() - 1];
                    &self.bytes[k as usize..(k + klen) as usize] == far
                };
                if !last_is_far {
                    self.get(version, far)?;
                }
                self.set_far(reverse);
            }
        } else {
            // Cut: the last record read is the far end.
            self.set_far(reverse);
        }
        if near_edge != Edge::Open {
            self.set_near(reverse);
        }
        if reverse {
            self.spans.reverse();
        }
        Ok(())
    }

    fn set_far(&mut self, reverse: bool) {
        if reverse {
            self.low = true;
        } else {
            self.high = true;
        }
    }

    fn set_near(&mut self, reverse: bool) {
        if reverse {
            self.high = true;
        } else {
            self.low = true;
        }
    }

    fn span(&self, s: (u32, u32, u32, u32)) -> (&[u8], Option<&[u8]>) {
        let key = &self.bytes[s.0 as usize..(s.0 + s.1) as usize];
        let value = (s.3 != ABSENT).then(|| &self.bytes[s.2 as usize..(s.2 + s.3) as usize]);
        (key, value)
    }

    /// What a key load read.
    pub(crate) fn key_result(&self) -> (&[u8], Option<&[u8]>) {
        self.span(self.spans[0])
    }

    /// What a range load read: its low entry, its records in key order and
    /// its high entry. A low or high end that was not read is the table's
    /// start or end.
    pub(crate) fn range_result(
        &self,
    ) -> (
        EndEntry<'_>,
        impl Iterator<Item = (&[u8], &[u8])>,
        EndEntry<'_>,
    ) {
        let n = self.spans.len();
        let lo = usize::from(self.low);
        let hi = n - usize::from(self.high);
        let low = self.low.then(|| self.span(self.spans[0]));
        let high = self.high.then(|| self.span(self.spans[n - 1]));
        let records = self.spans[lo..hi.max(lo)]
            .iter()
            .filter_map(|s| match self.span(*s) {
                (k, Some(v)) => Some((k, v)),
                (_, None) => None,
            });
        (low, records, high)
    }

    /// The key a key load asks for.
    pub(crate) fn key(&self) -> &[u8] {
        &self.start.1
    }
}

/// The tags that tell which keys the engine holds: one byte for each slot of
/// a hash of table and key. The partition thread sets a tag when it installs
/// an entry and clears it when it evicts one; the edge reads them to send
/// hints ahead of a command. A wrong answer either way costs a wasted load
/// or a command set aside, never correctness.
///
/// **Not stable**, as [`LoadJob`] is not.
#[doc(hidden)]
pub struct Residency {
    tables: Vec<TableId>,
    tags: Box<[AtomicU8]>,
    mask: usize,
}

impl Residency {
    pub(crate) fn new(mut tables: Vec<TableId>, slots: usize) -> Residency {
        tables.sort();
        let n = slots.next_power_of_two().max(1024);
        Residency {
            tables,
            tags: (0..n).map(|_| AtomicU8::new(0)).collect(),
            mask: n - 1,
        }
    }

    /// Tags sized for an engine whose tables are `specs` and whose table
    /// budget is `state_table_bytes`, shared across the engines a replica
    /// builds over time.
    #[doc(hidden)]
    pub fn for_config(specs: &[TableSpec], state_table_bytes: usize) -> Residency {
        let slots = 2 * crate::table::Table::entry_slots(state_table_bytes);
        Residency::new(specs.iter().map(|s| s.id).collect(), slots)
    }

    pub(crate) fn slot(&self, hash: u32) -> &AtomicU8 {
        &self.tags[hash as usize & self.mask]
    }

    /// Clears every tag, for a table emptied or an engine dropped.
    #[doc(hidden)]
    pub fn clear(&self) {
        for tag in &self.tags {
            tag.store(0, Ordering::Relaxed);
        }
    }

    /// Whether the engine is likely to hold `key` of `table`. An undeclared
    /// table holds nothing.
    pub fn holds(&self, table: TableId, key: &[u8]) -> bool {
        match self.tables.binary_search(&table) {
            Ok(kind) => {
                let h = crate::table::entry_hash(kind, key);
                self.slot(h).load(Ordering::Relaxed) != 0
            }
            Err(_) => false,
        }
    }
}
