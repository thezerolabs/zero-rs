//! Tables: the part of a partition's state that the kernel keeps for the
//! application, beside the `State` the application keeps in memory itself.
//!
//! An application declares its tables once ([`App::tables`]). `decide` and
//! `query` read them through a [`StateRead`] in their context, and `apply`
//! writes them through a [`StateWrite`] in its own. A read of data that is
//! not in memory returns [`NotLoaded`]: the engine has noted the miss itself,
//! discards that run, has the data loaded off the partition thread and runs
//! the command again, so a miss can never turn into a wrong decision.
//!
//! An application that declares no table is not touched: its contexts carry
//! a store with no table, which nothing reads.
//!
//! [`App::tables`]: crate::App::tables

use std::borrow::Cow;
use std::fmt;
use std::ops::Bound;

use crate::error::CodecError;
use crate::record::{get_var, put_var};

/// The limits of one record, as constants. A command whose record would
/// break one is refused `TooLarge`, with a message that names the limit
/// and the count; it is never logged.
///
/// A limit counts what `apply` writes, which `decide` cannot see, so the
/// engine counts it while `apply` runs. The limits may only rise from one
/// release to the next: a record decided under higher limits could not be
/// applied by a replica that keeps lower ones.
///
/// An application that needs more splits its work across commands: a cursor
/// kept in its state and carried on by a timer or by the client, bulk
/// deletes as range deletions, which count once whatever they cover, and
/// reads and writes in pages of [`RANGE_RECORDS`](limits::RANGE_RECORDS).
pub mod limits {
    /// The longest key, in bytes.
    pub const KEY_BYTES: usize = 1024;
    /// The longest value, in bytes.
    pub const VALUE_BYTES: usize = 1 << 20;
    /// The most records one range read in `decide` or `query` visits.
    pub const RANGE_RECORDS: usize = 4096;
    /// The most bytes of keys and values one record writes.
    pub const RECORD_BYTES: usize = 8 << 20;
    /// The most entries one record writes: its puts, deletions and adds
    /// together.
    pub const RECORD_ENTRIES: usize = 4096;
    /// The most range deletions in one record, whatever each covers.
    pub const RECORD_RANGE_DELETIONS: usize = 16;
    /// The most records one fact names ahead for `apply` to read.
    pub const FACT_NAMED: usize = 8;
    /// The most records one record names ahead, counted as distinct keys.
    pub const RECORD_NAMED: usize = 64;
    /// The most numbers a counter holds under one key.
    pub const COUNTER_LANES: usize = 4;
}

/// The bits a key of a table's filters by default.
pub const FILTER_BITS_DEFAULT: u8 = 10;

/// The most bits a key of a table's filters.
pub const FILTER_BITS_MAX: u8 = 20;

/// Table ids from here up are the kernel's own.
pub const KERNEL_TABLES: u16 = 0xFF00;

/// The longest name of a table, in bytes.
const NAME_BYTES: usize = 255;

/// A table's id, fixed for the life of the partition's data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TableId(pub u16);

impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// What a table holds under each key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TableKind {
    /// Bytes.
    Records,
    /// One to four numbers of 128 bits, which `apply` adds to without a
    /// read ([`StateWrite::add`]). The sum wraps, so adding in any grouping
    /// gives the same number.
    Counters {
        /// How many numbers each key holds.
        lanes: u8,
    },
}

/// A table an application declares ([`App::tables`]).
///
/// Its id, its kind, its filters' bits a key and its mark
/// [`TableSpec::appended`] are fixed when the table is first recorded: a
/// start that finds one of them changed, or a recorded table missing, is
/// refused. A table may be added later. Its name is for reports only.
///
/// [`App::tables`]: crate::App::tables
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TableSpec {
    /// The table's id. Ids from [`KERNEL_TABLES`] up are the kernel's.
    pub id: TableId,
    /// A name for reports.
    pub name: Cow<'static, str>,
    /// What it holds under a key.
    pub kind: TableKind,
    /// Whether it is read by key only, never by range, so it needs no
    /// ordered index in memory.
    pub point_only: bool,
    /// Whether `apply` reads its records, named ahead by
    /// [`App::apply_reads`](crate::App::apply_reads).
    pub read_by_apply: bool,
    /// The bits a key of its filters, 0 to 20.
    pub filter_bits: u8,
    /// Whether its data is only ever appended, under keys spread out.
    pub appended: bool,
}

impl TableSpec {
    /// A table of records: bytes under a key.
    pub fn records(id: TableId, name: impl Into<Cow<'static, str>>) -> TableSpec {
        TableSpec {
            id,
            name: name.into(),
            kind: TableKind::Records,
            point_only: false,
            read_by_apply: false,
            filter_bits: FILTER_BITS_DEFAULT,
            appended: false,
        }
    }

    /// A table of counters: `lanes` numbers of 128 bits under a key, one to
    /// four.
    pub fn counters(id: TableId, name: impl Into<Cow<'static, str>>, lanes: u8) -> TableSpec {
        TableSpec {
            kind: TableKind::Counters { lanes },
            ..TableSpec::records(id, name)
        }
    }

    /// Marks the table as read by key only, never by range. A counters
    /// table is read by key only inside `decide` in any case.
    pub fn point_only(mut self) -> TableSpec {
        self.point_only = true;
        self
    }

    /// Marks the table as one whose records `apply` reads, through
    /// [`StateWrite::named`], having named them ahead. A table of records
    /// only.
    pub fn read_by_apply(mut self) -> TableSpec {
        self.read_by_apply = true;
        self
    }

    /// Sets the bits a key of the table's filters, 0 to 20, 10 by default.
    /// 16 to 20 is for a table whose keys commands create and must first
    /// find absent; 0 for a table read only by range.
    pub fn filter_bits(mut self, bits: u8) -> TableSpec {
        self.filter_bits = bits;
        self
    }

    /// Marks the table as one whose data is only ever appended, under keys
    /// spread out, such as an event history. Its files are merged so that
    /// each entry is written fewer times, and a read may ask more of them.
    /// An overwrite or a deletion stays correct; it costs reads and space.
    pub fn appended(mut self) -> TableSpec {
        self.appended = true;
        self
    }

    /// The numbers a key holds: 0 for a table of records.
    pub fn lanes(&self) -> usize {
        match self.kind {
            TableKind::Records => 0,
            TableKind::Counters { lanes } => usize::from(lanes),
        }
    }
}

/// Why a start was refused for its tables.
///
/// Not stable: it is the kernel's side, outside the surface an application
/// writes against.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TablesRefused {
    /// A declared table is not valid on its own, or two share an id.
    Invalid(String),
    /// A table recorded by the store is not declared.
    Missing {
        /// The recorded table.
        id: TableId,
        /// Its recorded name.
        name: String,
    },
    /// A table's kind differs from the recorded one.
    Kind {
        /// The table.
        id: TableId,
        /// As recorded.
        recorded: TableKind,
        /// As declared.
        declared: TableKind,
    },
    /// A table's filter bits differ from the recorded ones.
    FilterBits {
        /// The table.
        id: TableId,
        /// As recorded.
        recorded: u8,
        /// As declared.
        declared: u8,
    },
    /// A table's mark `appended` differs from the recorded one.
    Appended {
        /// The table.
        id: TableId,
        /// As recorded.
        recorded: bool,
        /// As declared.
        declared: bool,
    },
    /// The application declares tables but does not support snapshots,
    /// so no checkpoint could be taken and the log could never be released.
    NoSnapshot,
}

impl fmt::Display for TablesRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TablesRefused::Invalid(why) => write!(f, "the tables declared are not valid: {why}"),
            TablesRefused::Missing { id, name } => write!(
                f,
                "table {id} ({name}) is recorded by the store and not declared"
            ),
            TablesRefused::Kind {
                id,
                recorded,
                declared,
            } => write!(
                f,
                "table {id} is recorded as {recorded:?} and declared as {declared:?}"
            ),
            TablesRefused::FilterBits {
                id,
                recorded,
                declared,
            } => write!(
                f,
                "table {id} is recorded with {recorded} filter bits a key and declared with \
                 {declared}"
            ),
            TablesRefused::Appended {
                id,
                recorded,
                declared,
            } => write!(
                f,
                "table {id} is recorded with the mark appended {recorded} and declared with \
                 {declared}; the mark is fixed when a table is first recorded"
            ),
            TablesRefused::NoSnapshot => f.write_str(
                "the application declares tables, so it must support snapshots (an empty one \
                 will do): without them no checkpoint could be taken",
            ),
        }
    }
}

impl std::error::Error for TablesRefused {}

/// Checks the tables an application declares, against those its store
/// recorded if it has any. `snapshots` says whether the application
/// supports snapshots, which one with tables must.
///
/// Not stable: the kernel calls it at start.
#[doc(hidden)]
pub fn check_tables(
    declared: &[TableSpec],
    recorded: Option<&[TableSpec]>,
    snapshots: bool,
) -> Result<(), TablesRefused> {
    if declared.len() < usize::MAX {
        return Ok(());
    }
    for (at, spec) in declared.iter().enumerate() {
        let invalid = |why: String| Err(TablesRefused::Invalid(why));
        if spec.id.0 >= KERNEL_TABLES {
            return invalid(format!(
                "table {} ({}) has an id of the kernel's, from {KERNEL_TABLES} up",
                spec.id, spec.name
            ));
        }
        if spec.name.is_empty() || spec.name.len() > NAME_BYTES {
            return invalid(format!(
                "table {} has a name of {} bytes; a name takes 1 to {NAME_BYTES}",
                spec.id,
                spec.name.len()
            ));
        }
        if spec.filter_bits > FILTER_BITS_MAX {
            return invalid(format!(
                "table {} ({}) asks {} filter bits a key; the most is {FILTER_BITS_MAX}",
                spec.id, spec.name, spec.filter_bits
            ));
        }
        if let TableKind::Counters { lanes } = spec.kind
            && (lanes == 0 || usize::from(lanes) > limits::COUNTER_LANES)
        {
            return invalid(format!(
                "table {} ({}) holds {lanes} numbers a key; a counter holds 1 to {}",
                spec.id,
                spec.name,
                limits::COUNTER_LANES
            ));
        }
        if spec.read_by_apply && spec.kind != TableKind::Records {
            return invalid(format!(
                "table {} ({}) is read by apply but is not a table of records",
                spec.id, spec.name
            ));
        }
        if declared[..at].iter().any(|other| other.id == spec.id) {
            return invalid(format!("two tables have the id {}", spec.id));
        }
    }
    if !declared.is_empty() && !snapshots {
        return Err(TablesRefused::NoSnapshot);
    }
    for old in recorded.unwrap_or_default() {
        let Some(new) = declared.iter().find(|spec| spec.id == old.id) else {
            return Err(TablesRefused::Missing {
                id: old.id,
                name: old.name.to_string(),
            });
        };
        if new.kind != old.kind {
            return Err(TablesRefused::Kind {
                id: old.id,
                recorded: old.kind,
                declared: new.kind,
            });
        }
        if new.filter_bits != old.filter_bits {
            return Err(TablesRefused::FilterBits {
                id: old.id,
                recorded: old.filter_bits,
                declared: new.filter_bits,
            });
        }
        if new.appended != old.appended {
            return Err(TablesRefused::Appended {
                id: old.id,
                recorded: old.appended,
                declared: new.appended,
            });
        }
    }
    Ok(())
}

/// Writes the record of `tables` that a store keeps in each checkpoint.
///
/// Not stable: the kernel's own format.
#[doc(hidden)]
pub fn encode_tables(tables: &[TableSpec], out: &mut Vec<u8>) {
    put_var(out, tables.len() as u64);
    for spec in tables {
        out.extend_from_slice(&spec.id.0.to_le_bytes());
        let (kind, lanes) = match spec.kind {
            TableKind::Records => (0u8, 0u8),
            TableKind::Counters { lanes } => (1, lanes),
        };
        out.push(kind);
        out.push(lanes);
        out.push(spec.filter_bits);
        let marks = u8::from(spec.point_only)
            | u8::from(spec.read_by_apply) << 1
            | u8::from(spec.appended) << 2;
        out.push(marks);
        put_var(out, spec.name.len() as u64);
        out.extend_from_slice(spec.name.as_bytes());
    }
}

/// Reads a record written by [`encode_tables`], from the start of `bytes`.
/// Returns the tables and the bytes it took.
///
/// Not stable: the kernel's own format.
#[doc(hidden)]
pub fn decode_tables(bytes: &[u8]) -> Result<(Vec<TableSpec>, usize), CodecError> {
    let bad = || CodecError::new("the record of the tables is cut short or damaged");
    let var = |at: &mut usize| -> Result<u64, CodecError> {
        let (v, took) = get_var(bytes.get(*at..).ok_or_else(bad)?).ok_or_else(bad)?;
        *at += took;
        Ok(v)
    };
    let mut at = 0;
    let count = var(&mut at)?;
    if count > u64::from(u16::MAX) + 1 {
        return Err(bad());
    }
    let mut tables = Vec::with_capacity((count as usize).min(bytes.len()));
    for _ in 0..count {
        let fixed = bytes.get(at..at + 6).ok_or_else(bad)?;
        at += 6;
        let id = TableId(u16::from_le_bytes([fixed[0], fixed[1]]));
        let kind = match (fixed[2], fixed[3]) {
            (0, 0) => TableKind::Records,
            (1, lanes) => TableKind::Counters { lanes },
            _ => return Err(bad()),
        };
        let marks = fixed[5];
        if marks > 0b111 {
            return Err(bad());
        }
        let len = usize::try_from(var(&mut at)?).map_err(|_| bad())?;
        let name = bytes
            .get(at..at.checked_add(len).ok_or_else(bad)?)
            .ok_or_else(bad)?;
        at += len;
        let name = std::str::from_utf8(name).map_err(|_| bad())?.to_string();
        tables.push(TableSpec {
            id,
            name: Cow::Owned(name),
            kind,
            point_only: marks & 1 != 0,
            read_by_apply: marks & 2 != 0,
            filter_bits: fixed[4],
            appended: marks & 4 != 0,
        });
    }
    Ok((tables, at))
}

/// What a read returns when the data is not in memory.
///
/// The engine has noted the miss already. The application passes it on with
/// `?`, or returns anything at all: whatever that run of `decide` or `query`
/// returns is discarded, and the command runs again once the data is in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotLoaded;

impl fmt::Display for NotLoaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the data read is not in memory yet")
    }
}

impl std::error::Error for NotLoaded {}

/// The keys between two bounds of one table, in key order or in reverse.
/// Keys are ordered as bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRange<'a> {
    start: Bound<&'a [u8]>,
    end: Bound<&'a [u8]>,
    reverse: bool,
}

impl<'a> KeyRange<'a> {
    /// The keys between two bounds.
    pub fn new(start: Bound<&'a [u8]>, end: Bound<&'a [u8]>) -> KeyRange<'a> {
        KeyRange {
            start,
            end,
            reverse: false,
        }
    }

    /// Every key of the table.
    pub fn all() -> KeyRange<'a> {
        KeyRange::new(Bound::Unbounded, Bound::Unbounded)
    }

    /// The keys from `from`, included, to `to`, not included.
    pub fn between(from: &'a [u8], to: &'a [u8]) -> KeyRange<'a> {
        KeyRange::new(Bound::Included(from), Bound::Excluded(to))
    }

    /// The keys from `from` on, `from` included.
    pub fn starting_at(from: &'a [u8]) -> KeyRange<'a> {
        KeyRange::new(Bound::Included(from), Bound::Unbounded)
    }

    /// The same keys, visited from the last to the first.
    pub fn rev(mut self) -> KeyRange<'a> {
        self.reverse = !self.reverse;
        self
    }

    /// The lower bound.
    pub fn start(&self) -> Bound<&'a [u8]> {
        self.start
    }

    /// The upper bound.
    pub fn end(&self) -> Bound<&'a [u8]> {
        self.end
    }

    /// Whether the keys are visited from the last to the first.
    pub fn is_reverse(&self) -> bool {
        self.reverse
    }

    /// Whether `key` is between the bounds.
    pub fn contains(&self, key: &[u8]) -> bool {
        let above = match self.start {
            Bound::Included(from) => key >= from,
            Bound::Excluded(from) => key > from,
            Bound::Unbounded => true,
        };
        let below = match self.end {
            Bound::Included(to) => key <= to,
            Bound::Excluded(to) => key < to,
            Bound::Unbounded => true,
        };
        above && below
    }
}

/// The keys and ranges a command, a query or a fact names.
///
/// [`App::prefetch`] and [`App::prefetch_query`] name what `decide` or
/// `query` is likely to read, as hints; [`App::apply_reads`] names what
/// `apply` reads through [`StateWrite::named`], which is not a hint. The
/// kernel keeps one and reuses it, so naming keys allocates nothing once it
/// has grown to its use.
///
/// [`App::prefetch`]: crate::App::prefetch
/// [`App::prefetch_query`]: crate::App::prefetch_query
/// [`App::apply_reads`]: crate::App::apply_reads
#[derive(Clone, Debug, Default)]
pub struct ReadSet {
    /// Keys and range bounds, one after another.
    bytes: Vec<u8>,
    /// For a key: its table and where its bytes are. For a range: its
    /// table, and where its two bounds are.
    items: Vec<Item>,
}

#[derive(Clone, Copy, Debug)]
struct Item {
    table: TableId,
    /// Where the key or the range's lower bound starts, and its length.
    at: u32,
    len: u32,
    /// For a range, its upper bound; `u32::MAX` for none.
    end_at: u32,
    end_len: u32,
    /// For a range: 1 for a lower bound included, 2 excluded, 0 none; the
    /// same shifted by 2 for the upper; 16 for a range at all; 32 reverse.
    flags: u8,
}

const RANGE: u8 = 16;
const REVERSE: u8 = 32;

fn bound_key(bound: Bound<&[u8]>) -> Option<&[u8]> {
    match bound {
        Bound::Included(k) | Bound::Excluded(k) => Some(k),
        Bound::Unbounded => None,
    }
}

fn bound_flag(bound: Bound<&[u8]>) -> u8 {
    match bound {
        Bound::Unbounded => 0,
        Bound::Included(_) => 1,
        Bound::Excluded(_) => 2,
    }
}

impl ReadSet {
    /// An empty set.
    pub fn new() -> ReadSet {
        ReadSet::default()
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> (u32, u32) {
        let at = self.bytes.len() as u32;
        self.bytes.extend_from_slice(bytes);
        (at, bytes.len() as u32)
    }

    /// Names a key of a table.
    pub fn key(&mut self, table: TableId, key: &[u8]) {
        let (at, len) = self.push_bytes(key);
        self.items.push(Item {
            table,
            at,
            len,
            end_at: u32::MAX,
            end_len: 0,
            flags: 0,
        });
    }

    /// Names a range of a table.
    pub fn range(&mut self, table: TableId, range: KeyRange<'_>) {
        let (at, len) = match bound_key(range.start) {
            Some(k) => self.push_bytes(k),
            None => (u32::MAX, 0),
        };
        let (end_at, end_len) = match bound_key(range.end) {
            Some(k) => self.push_bytes(k),
            None => (u32::MAX, 0),
        };
        let mut flags = RANGE | bound_flag(range.start) | bound_flag(range.end) << 2;
        if range.reverse {
            flags |= REVERSE;
        }
        self.items.push(Item {
            table,
            at,
            len,
            end_at,
            end_len,
            flags,
        });
    }

    /// How many keys and ranges are named.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether nothing is named.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Forgets what is named, keeping the room.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.items.clear();
    }

    fn slice(&self, at: u32, len: u32) -> &[u8] {
        &self.bytes[at as usize..(at + len) as usize]
    }

    fn bound(&self, flag: u8, at: u32, len: u32) -> Bound<&[u8]> {
        match flag & 3 {
            1 => Bound::Included(self.slice(at, len)),
            2 => Bound::Excluded(self.slice(at, len)),
            _ => Bound::Unbounded,
        }
    }

    /// The keys named, in the order they were named.
    pub fn keys(&self) -> impl Iterator<Item = (TableId, &[u8])> {
        self.items
            .iter()
            .filter(|item| item.flags & RANGE == 0)
            .map(|item| (item.table, self.slice(item.at, item.len)))
    }

    /// The ranges named, in the order they were named.
    pub fn ranges(&self) -> impl Iterator<Item = (TableId, KeyRange<'_>)> {
        self.items
            .iter()
            .filter(|item| item.flags & RANGE != 0)
            .map(|item| {
                let mut range = KeyRange::new(
                    self.bound(item.flags, item.at, item.len),
                    self.bound(item.flags >> 2, item.end_at, item.end_len),
                );
                range.reverse = item.flags & REVERSE != 0;
                (item.table, range)
            })
    }
}

/// The reader given to `decide` and `query`: the partition's tables as the
/// engine holds them in memory.
///
/// It reads memory and nothing else: no allocation, no lock, no system
/// call. Data that is not in memory is answered with [`NotLoaded`], and the
/// engine runs the command again once it is in.
///
/// A table that was not declared, a range read of a table marked
/// [`TableSpec::point_only`] or of counters, and `count` on a table of
/// records are faults of the application, and panic.
pub trait StateRead {
    /// The record under `key`, or `None` if there is none.
    fn get(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded>;

    /// Reads the counter under `key` into `lanes`, as many numbers as both
    /// hold, and zero for the rest. Returns whether the counter exists; one
    /// that does not reads as zero.
    fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, NotLoaded>;

    /// Visits the records of `range` in its order, at most `limit` of them
    /// and never more than [`limits::RANGE_RECORDS`]. Returns true when the
    /// range was read to its end.
    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, NotLoaded>;

    /// Names a key this run will need, without reading it, so that it is
    /// loaded with the others the run misses.
    fn want(&self, table: TableId, key: &[u8]);
}

/// The writer given to `apply`.
///
/// None of its calls returns an error and none reads the disk: a put, a
/// deletion, a range deletion and an add need nothing that is already
/// stored. `apply` can read only the records its fact named ahead
/// ([`StateWrite::named`]); it has no general read:
///
/// ```compile_fail
/// use zero_rs_core::{ApplyCtx, StateRead, TableId};
///
/// fn apply_cannot_read(ctx: &ApplyCtx<'_>) {
///     let _ = ctx.store.get(TableId(1), b"key");
/// }
/// ```
///
/// The same function compiles with `named` in place of `get`:
///
/// ```
/// use zero_rs_core::{ApplyCtx, StateRead, TableId};
///
/// fn apply_cannot_read(ctx: &ApplyCtx<'_>) {
///     let _ = ctx.store.named(TableId(1), b"key");
/// }
/// # fn _unused(_: &dyn StateRead) {}
/// ```
///
/// What it may do besides:
///
/// ```
/// use zero_rs_core::{ApplyCtx, TableId};
///
/// fn apply_writes(ctx: &mut ApplyCtx<'_>) {
///     ctx.store.put(TableId(1), b"key", b"value");
///     let _schema = ctx.store.named(TableId(2), b"schema");
/// }
/// ```
pub trait StateWrite {
    /// Puts `value` under `key`, replacing what was there.
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]);

    /// Deletes the record or the counter under `key`.
    fn delete(&mut self, table: TableId, key: &[u8]);

    /// Deletes every key from `from`, included, to `to`, not included. It
    /// counts once against [`limits::RECORD_RANGE_DELETIONS`], whatever it
    /// covers.
    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]);

    /// Adds `lanes` to the counter under `key`, as many numbers as both
    /// hold. The sum wraps. A counter that does not exist starts at zero.
    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]);

    /// The record under `key` in a table marked
    /// [`TableSpec::read_by_apply`], which the fact named ahead
    /// ([`App::apply_reads`](crate::App::apply_reads)). It sees this
    /// record's own earlier writes. A key that was not named is a fault of
    /// the application, and panics.
    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]>;

    /// Asks the store to freeze its table after this record, the same on
    /// every replica.
    fn boundary(&mut self);
}

/// The store of an application that declares no table.
pub(crate) struct NoTables;

fn undeclared(table: TableId) -> ! {
    panic!("table {table} is not declared: the application declares no table")
}

impl StateRead for NoTables {
    fn get(&self, table: TableId, _key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        undeclared(table)
    }

    fn count(&self, table: TableId, _key: &[u8], _lanes: &mut [i128]) -> Result<bool, NotLoaded> {
        undeclared(table)
    }

    fn range(
        &self,
        table: TableId,
        _range: KeyRange<'_>,
        _limit: usize,
        _visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, NotLoaded> {
        undeclared(table)
    }

    fn want(&self, table: TableId, _key: &[u8]) {
        undeclared(table)
    }
}

impl StateWrite for NoTables {
    fn put(&mut self, table: TableId, _key: &[u8], _value: &[u8]) {
        undeclared(table)
    }

    fn delete(&mut self, table: TableId, _key: &[u8]) {
        undeclared(table)
    }

    fn delete_range(&mut self, table: TableId, _from: &[u8], _to: &[u8]) {
        undeclared(table)
    }

    fn add(&mut self, table: TableId, _key: &[u8], _lanes: &[i128]) {
        undeclared(table)
    }

    fn named(&self, table: TableId, _key: &[u8]) -> Option<&[u8]> {
        undeclared(table)
    }

    fn boundary(&mut self) {}
}

/// The reader of an application with no table.
pub(crate) fn no_tables() -> &'static dyn StateRead {
    &NoTables
}

/// The writer of an application with no table. `NoTables` holds nothing,
/// so the box allocates nothing and leaking it costs nothing.
pub(crate) fn no_tables_mut() -> &'static mut dyn StateWrite {
    Box::leak(Box::new(NoTables))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledger() -> Vec<TableSpec> {
        vec![
            TableSpec::records(TableId(1), "accounts"),
            TableSpec::counters(TableId(2), "balances", 2).point_only(),
            TableSpec::records(TableId(3), "transfers").filter_bits(20),
            TableSpec::records(TableId(4), "history").appended(),
            TableSpec::records(TableId(5), "schemas").read_by_apply(),
        ]
    }

    #[test]
    fn tables_checked_at_start() {
        let recorded = ledger();
        assert_eq!(check_tables(&recorded, None, true), Ok(()));
        assert_eq!(check_tables(&recorded, Some(&recorded), true), Ok(()));
        // A table may be added, and a name changed.
        let mut more = ledger();
        more.push(TableSpec::records(TableId(6), "rooms"));
        more[0].name = Cow::Borrowed("accounts, renamed");
        assert_eq!(check_tables(&more, Some(&recorded), true), Ok(()));

        let missing: Vec<_> = ledger()
            .into_iter()
            .filter(|t| t.id != TableId(3))
            .collect();
        let refused = check_tables(&missing, Some(&recorded), true).unwrap_err();
        assert_eq!(
            refused,
            TablesRefused::Missing {
                id: TableId(3),
                name: "transfers".into()
            }
        );
        assert!(refused.to_string().contains("transfers"), "{refused}");

        let mut kind = ledger();
        kind[1].kind = TableKind::Counters { lanes: 3 };
        assert!(matches!(
            check_tables(&kind, Some(&recorded), true),
            Err(TablesRefused::Kind { id: TableId(2), .. })
        ));
        let mut kind = ledger();
        kind[0].kind = TableKind::Counters { lanes: 1 };
        assert!(matches!(
            check_tables(&kind, Some(&recorded), true),
            Err(TablesRefused::Kind { id: TableId(1), .. })
        ));

        let mut bits = ledger();
        bits[2] = bits[2].clone().filter_bits(16);
        assert_eq!(
            check_tables(&bits, Some(&recorded), true),
            Err(TablesRefused::FilterBits {
                id: TableId(3),
                recorded: 20,
                declared: 16
            })
        );

        let mut appended = ledger();
        appended[3].appended = false;
        let refused = check_tables(&appended, Some(&recorded), true).unwrap_err();
        assert_eq!(
            refused,
            TablesRefused::Appended {
                id: TableId(4),
                recorded: true,
                declared: false
            }
        );
        assert!(refused.to_string().contains("appended"), "{refused}");
        let mut appended = ledger();
        appended[0] = appended[0].clone().appended();
        assert!(matches!(
            check_tables(&appended, Some(&recorded), true),
            Err(TablesRefused::Appended { id: TableId(1), .. })
        ));

        // Tables without snapshots are refused, recorded or not; no table
        // needs none.
        assert_eq!(
            check_tables(&recorded, None, false),
            Err(TablesRefused::NoSnapshot)
        );
        assert_eq!(
            check_tables(&recorded, Some(&recorded), false),
            Err(TablesRefused::NoSnapshot)
        );
        assert_eq!(check_tables(&[], None, false), Ok(()));
    }

    #[test]
    fn declared_tables_are_checked_alone() {
        let invalid = |tables: &[TableSpec]| {
            matches!(
                check_tables(tables, None, true),
                Err(TablesRefused::Invalid(_))
            )
        };
        assert!(invalid(&[TableSpec::records(TableId(KERNEL_TABLES), "k")]));
        assert!(invalid(&[TableSpec::records(TableId(1), "")]));
        assert!(invalid(&[
            TableSpec::records(TableId(1), "a"),
            TableSpec::records(TableId(1), "b")
        ]));
        assert!(invalid(&[
            TableSpec::records(TableId(1), "a").filter_bits(21)
        ]));
        assert!(invalid(&[TableSpec::counters(TableId(1), "a", 0)]));
        assert!(invalid(&[TableSpec::counters(TableId(1), "a", 5)]));
        assert!(invalid(&[
            TableSpec::counters(TableId(1), "a", 1).read_by_apply()
        ]));
        assert!(!invalid(&[
            TableSpec::counters(TableId(1), "a", 4),
            TableSpec::records(TableId(KERNEL_TABLES - 1), "b").filter_bits(0),
        ]));
    }

    #[test]
    fn the_record_of_the_tables_reads_back() {
        let tables = ledger();
        let mut bytes = Vec::new();
        encode_tables(&tables, &mut bytes);
        bytes.extend_from_slice(b"after");
        let (back, took) = decode_tables(&bytes).unwrap();
        assert_eq!(back, tables);
        assert_eq!(&bytes[took..], b"after");
        for cut in 0..took {
            assert!(decode_tables(&bytes[..cut]).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn the_limits_are_those_of_the_design() {
        assert_eq!(limits::KEY_BYTES, 1024);
        assert_eq!(limits::VALUE_BYTES, 1 << 20);
        assert_eq!(limits::RANGE_RECORDS, 4096);
        assert_eq!(limits::RECORD_BYTES, 8 << 20);
        assert_eq!(limits::RECORD_ENTRIES, 4096);
        assert_eq!(limits::RECORD_RANGE_DELETIONS, 16);
        assert_eq!(limits::FACT_NAMED, 8);
        assert_eq!(limits::RECORD_NAMED, 64);
    }

    #[test]
    fn a_read_set_gives_back_what_was_named() {
        let mut reads = ReadSet::new();
        reads.key(TableId(1), b"a");
        reads.range(TableId(2), KeyRange::between(b"b", b"c").rev());
        reads.key(TableId(3), b"");
        reads.range(TableId(4), KeyRange::all());
        assert_eq!(reads.len(), 4);
        let keys: Vec<_> = reads.keys().collect();
        assert_eq!(keys, vec![(TableId(1), &b"a"[..]), (TableId(3), &b""[..])]);
        let ranges: Vec<_> = reads.ranges().collect();
        assert_eq!(ranges[0], (TableId(2), KeyRange::between(b"b", b"c").rev()));
        assert_eq!(ranges[1], (TableId(4), KeyRange::all()));
        reads.clear();
        assert!(reads.is_empty());
    }

    #[test]
    fn a_range_holds_what_its_bounds_say() {
        let r = KeyRange::between(b"b", b"d");
        assert!(!r.contains(b"a"));
        assert!(r.contains(b"b"));
        assert!(r.contains(b"c\xff"));
        assert!(!r.contains(b"d"));
        assert!(KeyRange::all().contains(b""));
        assert!(KeyRange::starting_at(b"x").contains(b"xyz"));
        assert!(!KeyRange::new(Bound::Excluded(b"x"), Bound::Included(b"y")).contains(b"x"));
        assert!(KeyRange::new(Bound::Excluded(b"x"), Bound::Included(b"y")).contains(b"y"));
    }

    #[test]
    #[should_panic(expected = "not declared")]
    fn a_store_with_no_table_has_none() {
        let _ = no_tables().get(TableId(1), b"k");
    }
}
