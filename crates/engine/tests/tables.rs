//! The engine's table, its loads and the requests it sets aside, driven as
//! the runtime drives them: a standby follows the log into a store in
//! memory and publishes versions, the engine takes them, and loads run
//! against them, on the engine's thread or on a loader's.
//!
//! Beside the store every test keeps a reference: the same records applied
//! to plain ordered maps. A version is given to the engine through a
//! wrapper that keeps in memory as much of it as the test says, and notes
//! every read beyond that as a read of the disk, by the thread that made
//! it.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, ThreadId};
use std::time::Duration;

use zr_base::Rng;
use zr_core::{
    Admit, App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, KeyRange, Log,
    LogReader, Lsn, NotLoaded, PartitionId, QueryCtx, ReadSet, Refusal, RefusalCode, SnapshotCtx,
    StateRead, StateStore, StateVersion, StateWrite, StoreError, TableId, TableSpec, Timer,
    Timestamp, counter_add, counter_lanes, hash64, limits,
};
use zr_state::MemStore;
use zr_testkit::MemLog;

use zero_rs_engine::{Caller, Core, Engine, EngineConfig, LoadJob, Outcome};

// ---- the application

/// Records, which `apply` may read through `named`.
const R: TableId = TableId(1);
/// Records read by key only.
const P: TableId = TableId(2);
/// Counters of one lane.
const C: TableId = TableId(3);

const MISSED: &str = "missed";

#[derive(Clone, Debug)]
enum Cmd {
    /// Puts a record of R, blind.
    Put(Vec<u8>, Vec<u8>),
    /// Deletes a record of R, blind.
    Del(Vec<u8>),
    /// Reads a record of R and puts it back with a tag at its end.
    Append(Vec<u8>, u8),
    /// Adds to a counter, blind.
    Add(Vec<u8>, i128),
    /// Adds one, `n` times, to `keys` counters in turn, blind.
    Adds { keys: u32, n: u32 },
    /// Puts `n` records of P of `len` bytes, from key `from` on, blind.
    Fill { from: u32, n: u32, len: u32 },
    /// A fact whose `apply` reads a record of R through `named`, notes what
    /// it saw in the state, and puts it into P.
    Copy(Vec<u8>, Vec<u8>),
    /// A fill, then a copy of `key`, in one record.
    FillThenCopy {
        from: u32,
        n: u32,
        len: u32,
        key: Vec<u8>,
    },
    /// Deletes `n` ranges of R, from `[b'r', tag, i, 0]` to
    /// `[b'r', tag, i, 9]`.
    Clear { tag: u8, n: u8 },
    /// A record of about `n` bytes that writes nothing.
    Pad(u32),
    /// Reads a record of R, then makes a record of about `n` bytes.
    ReadPad(Vec<u8>, u32),
    /// Reads every one of the records of R, then puts the sum of their
    /// lengths into P.
    Sum(Vec<Vec<u8>>),
    /// Puts, deletes, deletes a range, adds and sets a timer, under `tag`,
    /// then reads its own put through `named`; with `over`, then writes
    /// one entry more than a record may.
    Mix { tag: u8, over: bool },
    /// Sets timer `id` for `due`, under the routing key `key`.
    SetTimer { id: u64, due: u64, key: Vec<u8> },
    /// Cancels timer `id`.
    Cancel(u64),
    /// `facts` facts, each naming `each` records of R for `apply` to read,
    /// none named twice.
    Names { facts: u8, each: u8 },
    /// Records these facts, as they are.
    Facts(Vec<Fact>),
}

impl Cmd {
    fn kind(&self) -> &'static str {
        match self {
            Cmd::Put(..) => "put",
            Cmd::Del(..) => "del",
            Cmd::Append(..) => "append",
            Cmd::Add(..) => "add",
            Cmd::Adds { .. } => "adds",
            Cmd::Fill { .. } => "fill",
            Cmd::Copy(..) => "copy",
            Cmd::FillThenCopy { .. } => "fill then copy",
            Cmd::Clear { .. } => "clear",
            Cmd::Pad(..) => "pad",
            Cmd::ReadPad(..) => "read pad",
            Cmd::Sum(..) => "sum",
            Cmd::Mix { .. } => "mix",
            Cmd::SetTimer { .. } => "set timer",
            Cmd::Cancel(..) => "cancel",
            Cmd::Names { .. } => "names",
            Cmd::Facts(..) => "facts",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Fact {
    Put(Vec<u8>, Vec<u8>),
    Del(Vec<u8>),
    Add(Vec<u8>, i128),
    Adds {
        keys: u32,
        n: u32,
    },
    Fill {
        from: u32,
        n: u32,
        len: u32,
    },
    Copy(Vec<u8>, Vec<u8>),
    Clear {
        tag: u8,
        n: u8,
    },
    Pad(Vec<u8>),
    PutP(Vec<u8>, Vec<u8>),
    Mix(u8),
    SetTimer {
        id: u64,
        due: u64,
        key: Vec<u8>,
    },
    Cancel(u64),
    /// Names records of R from `from` on, `n` of them, for `apply`.
    Names {
        from: u32,
        n: u8,
    },
}

#[derive(Clone, Debug)]
enum Q {
    Get(TableId, Vec<u8>),
    Count(Vec<u8>),
    /// The records of R from the first key, included, to the second, not.
    Scan(Vec<u8>, Vec<u8>),
}

#[derive(Clone, Debug, PartialEq)]
enum Answer {
    /// The run missed; the engine never lets this out.
    Missed,
    Value(Option<Vec<u8>>),
    Count(i128),
    Rows(Vec<(Vec<u8>, Vec<u8>)>),
}

/// What each copy saw through `named`, with its record's position.
type Seen = Vec<(u64, Option<Vec<u8>>)>;

struct Shelf {
    tables: Vec<TableSpec>,
    /// Runs of `decide`, by the kind of command.
    runs: Mutex<HashMap<&'static str, u64>>,
    /// Whether a copy names the record its `apply` reads. One that does
    /// not is at fault, and its `apply` panics.
    names_copies: bool,
}

impl Shelf {
    /// The application at fault: a copy reads through `named` a record
    /// its fact did not name.
    fn unnamed() -> Shelf {
        Shelf {
            names_copies: false,
            ..Shelf::new()
        }
    }

    fn new() -> Shelf {
        Shelf {
            tables: vec![
                TableSpec::records(R, "records").read_by_apply(),
                TableSpec::records(P, "points").point_only(),
                TableSpec::counters(C, "counts", 1),
            ],
            runs: Mutex::new(HashMap::new()),
            names_copies: true,
        }
    }

    /// Runs of `decide` for commands of one kind, or of every kind for "".
    fn runs(&self, kind: &str) -> u64 {
        let runs = self.runs.lock().unwrap();
        if kind.is_empty() {
            runs.values().sum()
        } else {
            runs.get(kind).copied().unwrap_or(0)
        }
    }
}

fn point(i: u32) -> Vec<u8> {
    let mut key = vec![b'p'];
    key.extend_from_slice(&i.to_be_bytes());
    key
}

fn counter(i: u32) -> Vec<u8> {
    let mut key = vec![b'c'];
    key.extend_from_slice(&i.to_be_bytes());
    key
}

fn record(i: u32) -> Vec<u8> {
    let mut key = vec![b'k'];
    key.extend_from_slice(&i.to_be_bytes());
    key
}

/// The keys of R that the ranges of [`Cmd::Clear`] cover: `i` from 0 to 31.
fn cleared(i: u8) -> Vec<u8> {
    vec![b'r', i % 4, i / 4, 5]
}

/// The keys of R a [`Cmd::Mix`] writes: `mixed(tag, 3)` lies in the range
/// it deletes.
fn mixed(tag: u8, i: u8) -> Vec<u8> {
    vec![b'm', tag, i, 5]
}

fn filled(i: u32, len: u32) -> Vec<u8> {
    vec![i as u8; len as usize]
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_word(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn put_word(out: &mut Vec<u8>, word: u32) {
    out.extend_from_slice(&word.to_le_bytes());
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.0.len() < n {
            return Err(CodecError::new("a fact ends early"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    fn byte(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    fn word(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, CodecError> {
        let n = self.word()? as usize;
        Ok(self.take(n)?.to_vec())
    }
}

impl App for Shelf {
    type Command = Cmd;
    type Query = Q;
    type Fact = Fact;
    type Reply = ();
    type Answer = Answer;
    type Rejection = String;
    type State = Seen;

    fn init(&self, _partition: PartitionId) -> Seen {
        Vec::new()
    }

    fn decide(
        &self,
        _state: &Seen,
        command: &Cmd,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<(), String> {
        *self.runs.lock().unwrap().entry(command.kind()).or_default() += 1;
        let missed = |_: NotLoaded| MISSED.to_string();
        match command {
            Cmd::Put(key, value) => facts.push(Fact::Put(key.clone(), value.clone())),
            Cmd::Del(key) => facts.push(Fact::Del(key.clone())),
            Cmd::Append(key, tag) => {
                let mut value = ctx
                    .store
                    .get(R, key)
                    .map_err(missed)?
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default();
                value.push(*tag);
                facts.push(Fact::Put(key.clone(), value));
            }
            Cmd::Add(key, n) => facts.push(Fact::Add(key.clone(), *n)),
            Cmd::Adds { keys, n } => facts.push(Fact::Adds { keys: *keys, n: *n }),
            Cmd::Fill { from, n, len } => facts.push(Fact::Fill {
                from: *from,
                n: *n,
                len: *len,
            }),
            Cmd::Copy(from, to) => facts.push(Fact::Copy(from.clone(), to.clone())),
            Cmd::FillThenCopy { from, n, len, key } => {
                facts.push(Fact::Fill {
                    from: *from,
                    n: *n,
                    len: *len,
                });
                facts.push(Fact::Copy(key.clone(), b"copy".to_vec()));
            }
            Cmd::Clear { tag, n } => facts.push(Fact::Clear { tag: *tag, n: *n }),
            Cmd::Pad(n) => facts.push(Fact::Pad(vec![7; *n as usize])),
            Cmd::ReadPad(key, n) => {
                ctx.store.get(R, key).map_err(missed)?;
                facts.push(Fact::Pad(vec![7; *n as usize]));
            }
            Cmd::Sum(keys) => {
                // Every key is read before a miss is answered, so that one
                // run names them all.
                let mut sum = 0u64;
                let mut short = false;
                for key in keys {
                    match ctx.store.get(R, key) {
                        Ok(value) => sum += value.map_or(0, |v| v.len() as u64),
                        Err(NotLoaded) => short = true,
                    }
                }
                if short {
                    return Err(MISSED.to_string());
                }
                facts.push(Fact::PutP(b"sum".to_vec(), sum.to_le_bytes().to_vec()));
            }
            Cmd::Mix { tag, over } => {
                facts.push(Fact::Mix(*tag));
                if *over {
                    facts.push(Fact::Fill {
                        from: 2_000_000 + u32::from(*tag) * 5_000,
                        n: limits::RECORD_ENTRIES as u32,
                        len: 1,
                    });
                }
            }
            Cmd::SetTimer { id, due, key } => facts.push(Fact::SetTimer {
                id: *id,
                due: *due,
                key: key.clone(),
            }),
            Cmd::Cancel(id) => facts.push(Fact::Cancel(*id)),
            Cmd::Names { facts: n, each } => {
                for i in 0..u32::from(*n) {
                    facts.push(Fact::Names {
                        from: i * u32::from(*each),
                        n: *each,
                    });
                }
            }
            Cmd::Facts(list) => facts.extend(list.iter().cloned()),
        }
        Ok(())
    }

    fn apply(&self, state: &mut Seen, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        let lsn = ctx.lsn.0;
        let store = &mut *ctx.store;
        match fact {
            Fact::Put(key, value) => store.put(R, key, value),
            Fact::Del(key) => store.delete(R, key),
            Fact::Add(key, n) => store.add(C, key, &[*n]),
            Fact::Adds { keys, n } => {
                for i in 0..*n {
                    store.add(C, &counter(i % keys), &[1]);
                }
            }
            Fact::Fill { from, n, len } => {
                for i in *from..*from + *n {
                    store.put(P, &point(i), &filled(i, *len));
                }
            }
            Fact::Copy(from, to) => {
                let seen = store.named(R, from).map(<[u8]>::to_vec);
                store.put(P, to, seen.as_deref().unwrap_or(b"-"));
                state.push((lsn, seen));
            }
            Fact::Clear { tag, n } => {
                for i in 0..*n {
                    store.delete_range(R, &[b'r', *tag, i, 0], &[b'r', *tag, i, 9]);
                }
            }
            Fact::Pad(_) | Fact::Names { .. } => {}
            Fact::PutP(key, value) => store.put(P, key, value),
            Fact::Mix(tag) => {
                store.put(R, &mixed(*tag, 1), b"new");
                store.delete(R, &mixed(*tag, 2));
                store.delete_range(R, &[b'm', *tag, 3, 0], &[b'm', *tag, 3, 9]);
                store.add(C, &mixed(*tag, 4), &[5]);
                ctx.timers.set(Timer::new(
                    1_000 + u64::from(*tag),
                    Timestamp(u64::MAX / 2),
                    mixed(*tag, 1),
                    Vec::new(),
                ));
                let seen = store.named(R, &mixed(*tag, 1)).map(<[u8]>::to_vec);
                state.push((lsn, seen));
            }
            Fact::SetTimer { id, due, key } => {
                ctx.timers
                    .set(Timer::new(*id, Timestamp(*due), key.clone(), Vec::new()));
            }
            Fact::Cancel(id) => {
                ctx.timers.cancel(*id);
            }
        }
    }

    fn snapshot(&self, state: &Seen, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&(state.len() as u32).to_le_bytes());
        for (n, value) in state {
            out.extend_from_slice(&n.to_le_bytes());
            match value {
                Some(value) => {
                    out.push(1);
                    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
                    out.extend_from_slice(value);
                }
                None => out.push(0),
            }
        }
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<Seen, CodecError> {
        let mut r = Cursor(bytes);
        let mut seen = Vec::new();
        for _ in 0..r.word()? {
            let n = u64::from_le_bytes(r.array()?);
            let value = match r.take(1)?[0] {
                0 => None,
                _ => Some(r.bytes()?),
            };
            seen.push((n, value));
        }
        if !r.0.is_empty() {
            return Err(CodecError::new("a state with bytes left over"));
        }
        Ok(seen)
    }

    fn query(&self, _state: &Seen, query: &Q, ctx: &QueryCtx<'_>) -> Answer {
        let found = match query {
            Q::Get(table, key) => ctx
                .store
                .get(*table, key)
                .map(|value| Answer::Value(value.map(<[u8]>::to_vec))),
            Q::Count(key) => {
                let mut lanes = [0i128; 1];
                let read = ctx.store.count(C, key, &mut lanes);
                read.map(|_| Answer::Count(lanes[0]))
            }
            Q::Scan(from, to) => {
                let mut rows = Vec::new();
                let read = ctx.store.range(
                    R,
                    KeyRange::between(from, to),
                    limits::RANGE_RECORDS,
                    &mut |k, v| rows.push((k.to_vec(), v.to_vec())),
                );
                read.map(|_| Answer::Rows(rows))
            }
        };
        found.unwrap_or(Answer::Missed)
    }

    fn tables(&self) -> &[TableSpec] {
        &self.tables
    }

    /// A subscribe to a key of R's shape reads that record first.
    fn admit(
        &self,
        _state: &Seen,
        key: &[u8],
        _caller: &[u8],
        _after: Option<Lsn>,
        store: &dyn StateRead,
    ) -> Admit {
        if key.first() == Some(&b'k') {
            let _ = store.get(R, key);
        }
        Admit::Yes
    }

    fn apply_reads(&self, fact: &Fact, reads: &mut ReadSet) {
        match fact {
            Fact::Copy(from, _) => {
                if self.names_copies {
                    reads.key(R, from);
                }
            }
            Fact::Mix(tag) => reads.key(R, &mixed(*tag, 1)),
            Fact::Names { from, n } => {
                for i in *from..*from + u32::from(*n) {
                    reads.key(R, &record(i));
                }
            }
            _ => {}
        }
    }

    /// A timer's command appends 9 to the record of R under the timer's
    /// key; for a key of P's shape it puts 9 there, blind; for one of
    /// [`breaking_timer`]'s it writes one entry more than a record may.
    fn on_timer(&self, _state: &Seen, timer: &Timer) -> Option<Cmd> {
        Some(match timer.key.first() {
            Some(&b'p') => Cmd::Put(timer.key.clone(), vec![9]),
            Some(&b'f') => Cmd::Fill {
                from: 3_000_000 + timer.id as u32 * 10_000,
                n: limits::RECORD_ENTRIES as u32 + 1,
                len: 1,
            },
            _ => Cmd::Append(timer.key.clone(), 9),
        })
    }

    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            Fact::Put(key, value) => {
                out.push(1);
                put_bytes(out, key);
                put_bytes(out, value);
            }
            Fact::Del(key) => {
                out.push(2);
                put_bytes(out, key);
            }
            Fact::Add(key, n) => {
                out.push(3);
                put_bytes(out, key);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Fact::Adds { keys, n } => {
                out.push(4);
                put_word(out, *keys);
                put_word(out, *n);
            }
            Fact::Fill { from, n, len } => {
                out.push(5);
                put_word(out, *from);
                put_word(out, *n);
                put_word(out, *len);
            }
            Fact::Copy(from, to) => {
                out.push(6);
                put_bytes(out, from);
                put_bytes(out, to);
            }
            Fact::Clear { tag, n } => out.extend_from_slice(&[7, *tag, *n]),
            Fact::Pad(pad) => {
                out.push(8);
                put_bytes(out, pad);
            }
            Fact::PutP(key, value) => {
                out.push(9);
                put_bytes(out, key);
                put_bytes(out, value);
            }
            Fact::Mix(tag) => out.extend_from_slice(&[10, *tag]),
            Fact::SetTimer { id, due, key } => {
                out.push(11);
                out.extend_from_slice(&id.to_le_bytes());
                out.extend_from_slice(&due.to_le_bytes());
                put_bytes(out, key);
            }
            Fact::Cancel(id) => {
                out.push(12);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Fact::Names { from, n } => {
                out.push(13);
                put_word(out, *from);
                out.push(*n);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        let mut c = Cursor(bytes);
        let fact = match c.byte()? {
            1 => Fact::Put(c.bytes()?, c.bytes()?),
            2 => Fact::Del(c.bytes()?),
            3 => Fact::Add(c.bytes()?, i128::from_le_bytes(c.array()?)),
            4 => Fact::Adds {
                keys: c.word()?,
                n: c.word()?,
            },
            5 => Fact::Fill {
                from: c.word()?,
                n: c.word()?,
                len: c.word()?,
            },
            6 => Fact::Copy(c.bytes()?, c.bytes()?),
            7 => Fact::Clear {
                tag: c.byte()?,
                n: c.byte()?,
            },
            8 => Fact::Pad(c.bytes()?),
            9 => Fact::PutP(c.bytes()?, c.bytes()?),
            10 => Fact::Mix(c.byte()?),
            11 => Fact::SetTimer {
                id: u64::from_le_bytes(c.array()?),
                due: u64::from_le_bytes(c.array()?),
                key: c.bytes()?,
            },
            12 => Fact::Cancel(u64::from_le_bytes(c.array()?)),
            13 => Fact::Names {
                from: c.word()?,
                n: c.byte()?,
            },
            _ => return Err(CodecError::new("an unknown fact")),
        };
        if !c.0.is_empty() {
            return Err(CodecError::new("bytes after a fact"));
        }
        Ok(DecodeOutcome::Value(fact))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

// ---- the reference

/// The tables as plain ordered maps.
#[derive(Default)]
struct Model {
    tables: BTreeMap<TableId, BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl Model {
    fn get(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        self.tables.get(&table)?.get(key).map(Vec::as_slice)
    }

    fn count(&self, key: &[u8]) -> i128 {
        let mut lanes = [0i128; 1];
        if let Some(bytes) = self.get(C, key) {
            counter_lanes(bytes, &mut lanes);
        }
        lanes[0]
    }

    fn rows(&self, from: &[u8], to: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.tables.get(&R).map_or_else(Vec::new, |t| {
            t.iter()
                .filter(|(k, _)| k.as_slice() >= from && k.as_slice() < to)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
    }
}

impl StateWrite for Model {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        self.tables
            .entry(table)
            .or_default()
            .insert(key.to_vec(), value.to_vec());
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        if let Some(t) = self.tables.get_mut(&table) {
            t.remove(key);
        }
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        if let Some(t) = self.tables.get_mut(&table) {
            t.retain(|k, _| k.as_slice() < from || k.as_slice() >= to);
        }
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        let bytes = self
            .tables
            .entry(table)
            .or_default()
            .entry(key.to_vec())
            .or_default();
        counter_add(bytes, 1, lanes);
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        self.get(table, key)
    }

    fn boundary(&mut self) {}
}

// ---- versions, as a store with a disk gives them

/// The reads of a store's tables beyond memory, by the thread that made
/// them.
#[derive(Default)]
struct Disk {
    reads: Mutex<HashMap<ThreadId, u64>>,
}

impl Disk {
    fn note(&self) {
        *self
            .reads
            .lock()
            .unwrap()
            .entry(thread::current().id())
            .or_default() += 1;
    }

    fn by(&self, thread: ThreadId) -> u64 {
        self.reads
            .lock()
            .unwrap()
            .get(&thread)
            .copied()
            .unwrap_or(0)
    }

    fn total(&self) -> u64 {
        self.reads.lock().unwrap().values().sum()
    }
}

/// How much of a version is in memory.
#[derive(Clone, Copy, Debug)]
enum Mode {
    /// All of it: the engine's direct read answers every miss of a key.
    Warm,
    /// None of it: every miss is loaded.
    Cold,
    /// The keys whose hash, with the seed, is even.
    Mixed(u64),
}

/// A version whose `get_in_memory` answers only for what the mode keeps in
/// memory; every other read is noted as one of the disk.
struct Paged {
    inner: Arc<dyn StateVersion>,
    mode: Mode,
    disk: Arc<Disk>,
}

impl StateVersion for Paged {
    fn position(&self) -> Lsn {
        self.inner.position()
    }

    fn kept(&self, older: Lsn) -> u64 {
        self.inner.kept(older)
    }

    fn get_in_memory(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        let warm = match self.mode {
            Mode::Warm => true,
            Mode::Cold => false,
            Mode::Mixed(seed) => (hash64(key) ^ seed) & 1 == 0,
        };
        if warm {
            self.inner.get_in_memory(table, key)
        } else {
            Err(NotLoaded)
        }
    }

    fn get(&self, table: TableId, key: &[u8], out: &mut Vec<u8>) -> Result<bool, StoreError> {
        self.disk.note();
        self.inner.get(table, key, out)
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        self.disk.note();
        self.inner.range(table, range, limit, visit)
    }
}

// ---- the rig

type E = Engine<Shelf, u64, ()>;

/// The smallest engine's table, and small tables of idempotency.
fn small() -> EngineConfig {
    EngineConfig {
        state_table_bytes: 0,
        pin_bytes: 0,
        idem_entries: 1024,
        idem_bytes: 1 << 20,
        ..EngineConfig::default()
    }
}

/// An engine built at the head of its log, its standby and the reference.
struct Rig {
    app: Arc<Shelf>,
    log: MemLog,
    e: E,
    standby: Core<Shelf>,
    store: MemStore,
    reference: Core<Shelf>,
    model: Model,
    reader: Box<dyn LogReader>,
    /// The next position the standby reads.
    from: Lsn,
    /// Whether the standby follows the log at each turn.
    follows: bool,
    mode: Mode,
    disk: Arc<Disk>,
    /// The newest version published, as the engine and loads are given it.
    newest: Arc<dyn StateVersion>,
    /// The answer to each request, by its token.
    out: HashMap<u64, Outcome<Shelf>>,
    token: u64,
    cfg: EngineConfig,
    /// Loads the engine asked for, taken and not run yet.
    kept: Vec<LoadJob>,
}

impl Rig {
    fn new(cfg: EngineConfig, mode: Mode) -> Rig {
        Rig::open(MemLog::new(), cfg, mode)
    }

    fn open(log: MemLog, cfg: EngineConfig, mode: Mode) -> Rig {
        Rig::open_with(Shelf::new(), log, cfg, mode)
    }

    fn open_with(app: Shelf, log: MemLog, cfg: EngineConfig, mode: Mode) -> Rig {
        let app = Arc::new(app);
        let e = E::open(
            Arc::clone(&app),
            (),
            Box::new(log.reopen()),
            None,
            cfg.clone(),
        )
        .expect("the engine opens");
        let store = MemStore::new(app.tables());
        let disk = Arc::new(Disk::default());
        let newest: Arc<dyn StateVersion> = Arc::new(Paged {
            inner: store.version(),
            mode,
            disk: Arc::clone(&disk),
        });
        let reader = log.reader().expect("a reader of the log");
        let mut rig = Rig {
            standby: Core::new(Arc::clone(&app), 0, 1024, 1 << 20),
            reference: Core::new(Arc::clone(&app), 0, 1024, 1 << 20),
            app,
            log,
            e,
            store,
            model: Model::default(),
            reader,
            from: Lsn(1),
            follows: true,
            mode,
            disk,
            newest,
            out: HashMap::new(),
            token: 0,
            cfg,
            kept: Vec::new(),
        };
        rig.e.take_version(Arc::clone(&rig.newest));
        rig
    }

    /// Moves the engine's clock to `secs` seconds.
    fn at(&mut self, secs: u64) {
        self.e.set_time(Timestamp(secs * SECOND));
    }

    fn send_idem(&mut self, key: &[u8], idem: u128, command: Cmd) -> u64 {
        self.token += 1;
        self.e
            .command(self.token, &Caller::key(key), Some(IdemKey(idem)), command);
        self.token
    }

    /// A copy of the partition at `at`, as its standby holds it: the log
    /// applied again from its start.
    fn copy_at(&self, at: Lsn) -> Core<Shelf> {
        let mut core = Core::new(Arc::clone(&self.app), 0, 1024, 1 << 20);
        let mut model = Model::default();
        if at > Lsn::ZERO {
            let mut reader = self.log.reader().expect("a reader of the log");
            reader
                .read(Lsn(1), at.0 as usize, &mut |lsn, payload| {
                    core.apply_record_to(lsn, payload, &mut model)
                        .expect("the copy applies it");
                    Ok(())
                })
                .expect("the log reads");
        }
        assert_eq!(core.applied(), at);
        core
    }

    /// Gives the engine, when it asks after a breach, a copy of the standby
    /// at the position it names, once the standby has applied it.
    fn give_state(&mut self) -> bool {
        let Some(at) = self.e.wants_state() else {
            return false;
        };
        if self.from <= at {
            return false;
        }
        let core = self.copy_at(at);
        self.e.rebuild(core).expect("the engine takes the copy");
        // A copy at the start of the log holds a store of its own, whole in
        // memory, and the engine takes its version. The rig's engine reads
        // the standby's version in the rig's mode instead, as it would
        // from a store that pages.
        if self.newest.position() >= at {
            self.e.take_version(Arc::clone(&self.newest));
        }
        true
    }

    /// A new engine in place of the one that stepped down, as a new
    /// primary's: built from a copy of the standby at the head of the log,
    /// and given the newest version.
    fn reopen(&mut self) {
        if self.follow() > 0 {
            self.publish();
        }
        let core = self.copy_at(self.log.last());
        self.e = E::from_core(core, (), Box::new(self.log.reopen()), self.cfg.clone())
            .expect("the engine opens");
        self.e.take_version(Arc::clone(&self.newest));
        self.kept.clear();
    }

    fn send(&mut self, key: &[u8], command: Cmd) -> u64 {
        self.send_as(&Caller::key(key), command)
    }

    fn send_as(&mut self, caller: &Caller<'_>, command: Cmd) -> u64 {
        self.token += 1;
        self.e.command(self.token, caller, None, command);
        self.token
    }

    fn ask(&mut self, key: &[u8], query: Q) -> u64 {
        self.token += 1;
        self.e.query(self.token, &Caller::key(key), None, query);
        self.token
    }

    fn drain(&mut self) {
        while let Some((token, outcome)) = self.e.next_outcome() {
            if outcome.is_answer() {
                let earlier = self.out.insert(token, outcome);
                assert!(earlier.is_none(), "request {token} was answered twice");
            }
        }
    }

    /// The standby applies up to `max` records the log holds durable, and
    /// the reference with it. Returns how many.
    fn follow_upto(&mut self, max: usize) -> usize {
        if !self.follows {
            return 0;
        }
        let Rig {
            reader,
            standby,
            store,
            reference,
            model,
            from,
            ..
        } = self;
        let mut n = 0;
        *from = reader
            .read(*from, max, &mut |lsn, payload| {
                let writer = store.record(lsn).expect("a record not applied yet");
                standby
                    .apply_record_to(lsn, payload, writer)
                    .expect("the standby applies it");
                reference
                    .apply_record_to(lsn, payload, &mut *model)
                    .expect("the reference applies it");
                n += 1;
                Ok(())
            })
            .expect("the log reads");
        n
    }

    fn follow(&mut self) -> usize {
        self.follow_upto(usize::MAX)
    }

    fn paged(&self, version: Arc<dyn StateVersion>) -> Arc<dyn StateVersion> {
        Arc::new(Paged {
            inner: version,
            mode: self.mode,
            disk: Arc::clone(&self.disk),
        })
    }

    /// The standby publishes, and the engine is given the version.
    fn publish(&mut self) -> bool {
        let Some(version) = self.store.publish() else {
            return false;
        };
        self.newest = self.paged(version);
        self.e.take_version(Arc::clone(&self.newest));
        true
    }

    /// Runs every load asked, on this thread, against the newest version,
    /// those kept back first.
    fn pump(&mut self) -> usize {
        let mut n = 0;
        for mut job in std::mem::take(&mut self.kept) {
            job.run(&*self.newest);
            self.e.loaded(job);
            n += 1;
        }
        while let Some(mut job) = self.e.next_load() {
            job.run(&*self.newest);
            self.e.loaded(job);
            n += 1;
        }
        n
    }

    fn turn(&mut self) {
        self.e.tick();
        self.drain();
        if self.follow() > 0 {
            self.publish();
        }
        self.give_state();
        self.pump();
    }

    /// Ticks the engine alone until it is idle: its batches durable, and
    /// what it set aside waiting for a load or a version.
    fn flush(&mut self) {
        for _ in 0..1_000 {
            self.e.tick();
            self.drain();
            if self.e.is_idle() {
                return;
            }
        }
        panic!("the engine never became idle: {:?}", self.e.stats());
    }

    /// Ticks the engine alone until it is idle, as [`Rig::flush`] does,
    /// the loads it asks for taken and kept back, not run.
    fn quiet(&mut self) {
        for _ in 0..1_000 {
            self.e.tick();
            self.drain();
            while let Some(job) = self.e.next_load() {
                self.kept.push(job);
            }
            if self.e.is_idle() {
                return;
            }
        }
        panic!("the engine never became idle: {:?}", self.e.stats());
    }

    /// Ticks the engine, the standby following and publishing, until the
    /// engine has taken back its state after a breach and is idle; no load
    /// is run.
    fn flush_breach(&mut self) {
        for _ in 0..1_000 {
            self.e.tick();
            self.drain();
            while let Some(job) = self.e.next_load() {
                self.kept.push(job);
            }
            if self.follow() > 0 {
                self.publish();
            }
            self.give_state();
            if self.e.is_idle() && self.e.wants_state().is_none() {
                return;
            }
        }
        panic!("the engine never took back its state: {:?}", self.e.stats());
    }

    /// Turns until nothing is left to do: no request set aside, every
    /// record durable, and applied and published if the standby follows,
    /// and no copy of the state wanted.
    fn settle(&mut self) {
        for _ in 0..100_000 {
            self.turn();
            let caught_up = !self.follows || self.from == self.e.durable().next();
            if self.e.is_idle()
                && self.e.stats().parked == 0
                && caught_up
                && self.e.wants_state().is_none()
            {
                return;
            }
        }
        panic!("the engine never settled: {:?}", self.e.stats());
    }

    fn accepted(&self, token: u64) -> bool {
        matches!(self.out.get(&token), Some(Outcome::Accepted { .. }))
    }

    fn refusal(&self, token: u64) -> Option<&Refusal> {
        self.out.get(&token).and_then(Outcome::refusal)
    }

    fn answer(&mut self, key: &[u8], query: Q) -> Answer {
        let token = self.ask(key, query);
        self.settle();
        match self.out.remove(&token) {
            Some(Outcome::Answer { answer, .. }) => answer,
            other => panic!("no answer: {other:?}"),
        }
    }

    fn value(&mut self, table: TableId, key: &[u8]) -> Option<Vec<u8>> {
        match self.answer(key, Q::Get(table, key.to_vec())) {
            Answer::Value(value) => value,
            other => panic!("not a value: {other:?}"),
        }
    }

    fn count(&mut self, key: &[u8]) -> i128 {
        match self.answer(key, Q::Count(key.to_vec())) {
            Answer::Count(n) => n,
            other => panic!("not a count: {other:?}"),
        }
    }

    fn rows(&mut self, from: &[u8], to: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        match self.answer(from, Q::Scan(from.to_vec(), to.to_vec())) {
            Answer::Rows(rows) => rows,
            other => panic!("not rows: {other:?}"),
        }
    }

    /// Every fact saw the same named records on the engine, on the standby
    /// and in the reference.
    fn same_state(&self) {
        assert_eq!(
            self.standby.state(),
            self.reference.state(),
            "the standby and the reference"
        );
        assert_eq!(
            self.e.state(),
            self.reference.state(),
            "the engine and the reference"
        );
    }
}

/// Sends a command that reads a record of R no version holds in memory.
fn cold(rig: &mut Rig, i: u32, principal: &[u8], tenant: &[u8]) -> u64 {
    let key = record(i);
    let caller = Caller::new(&key, principal, tenant);
    rig.send_as(&caller, Cmd::Append(key.clone(), 1))
}

fn refused_at(rig: &mut Rig, token: u64, bound: &str) {
    rig.drain();
    let refusal = rig
        .refusal(token)
        .unwrap_or_else(|| panic!("request {token} was not refused: {:?}", rig.out.get(&token)));
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(
        refusal.detail,
        format!("the partition is at its bound {bound}")
    );
}

// ---- counters and loads

const ADDS: usize = 5;

/// Counters added blind while loads arrive at every position between the
/// first operand and the last, operands dropped as R passes them, and a
/// count asked first after the drop. No add asks for a load: an engine
/// that did would read the store at each one.
#[test]
fn blind_adds_are_counted_once() {
    for r in 0..=ADDS {
        for x in r..=ADDS {
            for r2 in x..=ADDS {
                adds_counted_once(Mode::Cold, r, x, r2);
            }
        }
        for r2 in r..=ADDS {
            adds_counted_once(Mode::Warm, r, r, r2);
        }
    }
}

/// Adds 1, 2, 4 and on to one counter; the engine takes the version at `r`,
/// the count's load reads the version at `x`, and the engine is given the
/// version at `r2` before it installs that load. Warm, the count is read
/// directly from the version at `r`.
fn adds_counted_once(mode: Mode, r: usize, x: usize, r2: usize) {
    let what = format!("{mode:?}, R at {r}, read at {x}, R at {r2} before the install");
    let mut rig = Rig::new(small(), mode);
    rig.follows = false;
    let key = counter(0);
    for i in 0..ADDS {
        let t = rig.send(&key, Cmd::Add(key.clone(), 1 << i));
        rig.flush();
        assert!(rig.accepted(t), "{what}");
    }
    assert_eq!(rig.e.stats().loads, 0, "an add asked for a load: {what}");
    assert_eq!(rig.disk.total(), 0, "an add read the store: {what}");
    // The standby applies the records one at a time, publishing after each.
    rig.follows = true;
    let mut versions = vec![Arc::clone(&rig.newest)];
    for _ in 0..ADDS {
        assert_eq!(rig.follow_upto(1), 1);
        let version = rig.store.publish().expect("a version");
        versions.push(rig.paged(version));
    }
    rig.e.take_version(Arc::clone(&versions[r]));
    rig.flush();
    let t = rig.ask(&key, Q::Count(key.clone()));
    if let Mode::Cold = mode {
        let mut job = rig.e.next_load().expect("the count asks for a load");
        assert!(rig.e.next_load().is_none(), "one load: {what}");
        job.run(&*versions[x]);
        rig.e.loaded(job);
    }
    rig.e.take_version(Arc::clone(&versions[r2]));
    rig.flush();
    let all = (1i128 << ADDS) - 1;
    match rig.out.remove(&t) {
        Some(Outcome::Answer {
            answer: Answer::Count(n),
            ..
        }) => assert_eq!(n, all, "{what}"),
        other => panic!("{what}: {other:?}"),
    }
    let loads = u64::from(matches!(mode, Mode::Cold));
    assert_eq!(rig.e.stats().loads, loads, "{what}");
    assert_eq!(rig.disk.total(), loads, "{what}");
    // The counter is whole now: a later add is counted in place.
    let t = rig.send(&key, Cmd::Add(key.clone(), 1 << ADDS));
    rig.flush();
    assert!(rig.accepted(t), "{what}");
    assert_eq!(rig.count(&key), (1 << (ADDS + 1)) - 1, "{what}");
    assert_eq!(rig.e.stats().loads, loads, "{what}");
}

/// 64 readers wait on positions of the store, so the standby publishes
/// after nearly every record, while commands miss: the loads that come back
/// read below R are under 1% of the loads, because the engine installs the
/// loads that came in before it takes a newer version.
#[test]
fn loads_are_not_dropped_under_many_waits() {
    let mut rig = Rig::new(small(), Mode::Cold);
    let watch = rig.store.watch();
    let stop = Arc::new(AtomicBool::new(false));
    let waiters: Vec<_> = (0..64)
        .map(|_| {
            let (watch, stop) = (watch.clone(), Arc::clone(&stop));
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let at = watch.latest().position().next();
                    let _ = watch.wait(at, Duration::from_millis(5));
                }
            })
        })
        .collect();
    let mut rng = Rng::new(11);
    let (mut published, mut for_waiters) = (0u64, 0u64);
    for i in 0..2_000u64 {
        for _ in 0..8 {
            let key = record(rng.below(1 << 20) as u32);
            rig.send(&key, Cmd::Append(key.clone(), 1));
        }
        rig.e.tick();
        rig.drain();
        // The loader runs what was asked against the newest version, while
        // the standby follows and publishes when its waiters want it.
        rig.pump();
        if rig.follow() > 0 {
            let wanted = rig.store.wanted();
            if (wanted || i % 8 == 0) && rig.publish() {
                published += 1;
                for_waiters += u64::from(wanted);
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    for waiter in waiters {
        waiter.join().unwrap();
    }
    rig.settle();
    let s = rig.e.stats();
    assert!(s.loads >= 10_000, "{s:?}");
    assert!(
        for_waiters >= 100,
        "the waiters made the standby publish {for_waiters} of {published} times"
    );
    assert!(
        s.loads_dropped * 100 < s.loads,
        "{} of {} loads dropped",
        s.loads_dropped,
        s.loads
    );
    assert_eq!(s.table_refusals, 0, "{s:?}");
}

// ---- named records

/// What a record names stays in memory from the check before `decide`
/// until its last fact is applied: a record whose first fact's writes take
/// the room made for it, and whose second fact names a key.
#[test]
fn named_is_not_evicted_within_its_record() {
    let mut rig = Rig::new(small(), Mode::Cold);
    let key = b"named".to_vec();
    let t = rig.send(&key, Cmd::Put(key.clone(), b"kept".to_vec()));
    rig.settle();
    assert!(rig.accepted(t));
    // The table is filled past its size with clean entries.
    for i in 0..8 {
        let t = rig.send(
            b"fill",
            Cmd::Fill {
                from: i * 4096,
                n: 4096,
                len: 16,
            },
        );
        rig.settle();
        assert!(rig.accepted(t));
    }
    assert!(rig.e.stats().evicted > 0);
    // One record's writes but one, of 2,000 bytes each.
    let t = rig.send(
        &key,
        Cmd::FillThenCopy {
            from: 1 << 20,
            n: limits::RECORD_ENTRIES as u32 - 1,
            len: 2_000,
            key: key.clone(),
        },
    );
    rig.settle();
    assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    let durable = rig.e.durable().0;
    assert_eq!(
        rig.e.state().last(),
        Some(&(durable, Some(b"kept".to_vec())))
    );
    rig.same_state();
}

/// The standby's named read is never older than its own last write to the
/// key: each copy follows a put of the same key, with fills between that
/// make the engine evict, and versions published rarely.
#[test]
fn named_on_a_standby_is_never_older_than_its_writes() {
    let mut rig = Rig::new(small(), Mode::Cold);
    let key = b"named".to_vec();
    let mut want = Vec::new();
    for i in 0..200u32 {
        let value = i.to_be_bytes().to_vec();
        rig.send(&key, Cmd::Put(key.clone(), value.clone()));
        rig.send(
            b"fill",
            Cmd::Fill {
                from: i * 256,
                n: 256,
                len: 16,
            },
        );
        rig.send(&key, Cmd::Copy(key.clone(), b"seen".to_vec()));
        want.push(Some(value));
        for _ in 0..3 {
            rig.e.tick();
            rig.drain();
            rig.pump();
        }
        rig.follow();
        if i % 16 == 15 {
            rig.publish();
        }
    }
    rig.settle();
    let seen: Vec<_> = rig.standby.state().iter().map(|(_, v)| v.clone()).collect();
    assert_eq!(seen, want, "the standby's named reads");
    assert!(rig.e.stats().evicted > 0);
    rig.same_state();
}

/// One log, the smallest table the engine allows filled past its size
/// every few dozen commands, keys in memory or not by the seed, versions
/// published at random: every fact's named record is the reference's on
/// the engine and on the standby.
#[test]
fn named_agrees_on_engine_and_standby_under_eviction() {
    for seed in 0..4 {
        let mut rig = Rig::new(small(), Mode::Mixed(seed));
        let mut rng = Rng::new(seed);
        let mut from = 0u32;
        for step in 0..1_500u32 {
            let key = cleared(rng.below(32) as u8);
            let command = match rng.below(8) {
                0 | 1 => Cmd::Put(key.clone(), vec![step as u8; 1 + rng.below(64) as usize]),
                2 => Cmd::Del(key.clone()),
                3 => Cmd::Append(key.clone(), step as u8),
                4 | 5 => Cmd::Copy(key.clone(), point(step)),
                6 => Cmd::Clear {
                    tag: rng.below(4) as u8,
                    n: 1 + rng.below(8) as u8,
                },
                _ => {
                    from = (from + 2048) % (1 << 16);
                    Cmd::Fill {
                        from,
                        n: 2048,
                        len: 16,
                    }
                }
            };
            let route = match &command {
                Cmd::Clear { .. } | Cmd::Fill { .. } => b"bulk".to_vec(),
                _ => key,
            };
            rig.send(&route, command);
            // The engine, the loader and the standby, in an order the seed
            // picks.
            if rng.chance(1, 2) {
                rig.e.tick();
                rig.drain();
            }
            if rng.chance(1, 2) {
                rig.pump();
            }
            if rng.chance(1, 3) {
                rig.follow();
            }
            if rng.chance(1, 4) {
                rig.publish();
            }
        }
        rig.settle();
        let s = rig.e.stats();
        assert!(
            s.evicted > 0 && s.loads > 0 && s.direct_reads > 0,
            "seed {seed}: {s:?}"
        );
        assert!(rig.reference.state().len() > 200, "seed {seed}");
        rig.same_state();
    }
}

// ---- the batch, and requests set aside

/// A request set aside whose record fits an empty batch but not what is
/// left of the batch being built loses one run to it, and no more: it then
/// waits for the batch to go, and is decided in its next run.
#[test]
fn a_parked_command_loses_at_most_one_run_to_the_batch() {
    let mut rig = Rig::open(MemLog::with_max_batch(64 << 10), small(), Mode::Cold);
    // One batch is in flight and held, so the next is built behind it.
    rig.log.hold(true);
    let first = rig.send(b"a", Cmd::Pad(16));
    rig.e.tick();
    assert!(rig.e.is_appending());
    // About 27 KB of the next batch is taken.
    let pads: Vec<u64> = (0..3u8)
        .map(|i| rig.send(&[b'b', i], Cmd::Pad(9_000)))
        .collect();
    let key = record(1);
    let t = rig.send(&key, Cmd::ReadPad(key.clone(), 40 << 10));
    assert_eq!(rig.app.runs("read pad"), 1, "its first run misses");
    for _ in 0..20 {
        rig.pump();
        rig.e.tick();
        rig.drain();
    }
    assert_eq!(
        rig.app.runs("read pad"),
        2,
        "one run lost to the batch, and none while the batch has no room"
    );
    assert!(!rig.out.contains_key(&t), "it is still set aside");
    rig.log.hold(false);
    rig.settle();
    assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    assert_eq!(rig.app.runs("read pad"), 3);
    assert!(rig.accepted(first));
    assert!(pads.iter().all(|&p| rig.accepted(p)));
}

/// The head of a chain whose loads are in, while the batch being built has
/// no room, keeps its place and its count of runs: it does not run, is not
/// refused, and the chain is decided in order once the batch goes.
#[test]
fn decided_while_the_batch_is_full_stays_parked() {
    let mut rig = Rig::open(MemLog::with_max_batch(64 << 10), small(), Mode::Cold);
    rig.log.hold(true);
    let first = rig.send(b"a", Cmd::Pad(16));
    rig.e.tick();
    assert!(rig.e.is_appending());
    let key = record(1);
    let chain: Vec<u64> = (1..=3)
        .map(|tag| rig.send(&key, Cmd::Append(key.clone(), tag)))
        .collect();
    assert_eq!(rig.e.stats().parked, 3);
    let mut i = 0u32;
    while rig.e.can_accept() {
        rig.send(&i.to_be_bytes(), Cmd::Pad(4_000));
        i += 1;
    }
    let runs = rig.app.runs("append");
    assert_eq!(runs, 1, "the head missed once");
    for _ in 0..20 {
        rig.pump();
        rig.e.tick();
        rig.drain();
    }
    assert_eq!(
        rig.app.runs("append"),
        runs,
        "no run while the batch is full"
    );
    for t in &chain {
        assert!(!rig.out.contains_key(t), "set aside, not refused");
    }
    rig.log.hold(false);
    rig.settle();
    assert!(rig.accepted(first));
    for &t in &chain {
        assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    }
    assert_eq!(rig.app.runs("append"), runs + 3, "each decided in one run");
    assert_eq!(rig.value(R, &key), Some(vec![1, 2, 3]));
}

/// Each bound on requests set aside refuses the new request, with its name,
/// and never one already set aside.
#[test]
fn bounds_refuse_the_new_command() {
    // Requests set aside in the partition.
    let mut rig = Rig::new(
        EngineConfig {
            parked_commands_max: 4,
            ..small()
        },
        Mode::Cold,
    );
    let parked: Vec<u64> = (0..4).map(|i| cold(&mut rig, i, b"", b"")).collect();
    assert_eq!(rig.e.stats().parked, 4);
    let fresh = cold(&mut rig, 4, b"", b"");
    refused_at(&mut rig, fresh, "parked_commands_max");
    let behind = cold(&mut rig, 0, b"", b"");
    refused_at(&mut rig, behind, "parked_commands_max");
    rig.settle();
    assert!(parked.iter().all(|&t| rig.accepted(t)));

    // For one tenant; another tenant's request is set aside.
    let mut rig = Rig::new(
        EngineConfig {
            parked_per_tenant: 2,
            ..small()
        },
        Mode::Cold,
    );
    let mut parked: Vec<u64> = (0..2).map(|i| cold(&mut rig, i, b"", b"t1")).collect();
    let over = cold(&mut rig, 2, b"", b"t1");
    refused_at(&mut rig, over, "parked_per_tenant");
    parked.push(cold(&mut rig, 3, b"", b"t2"));
    assert_eq!(rig.e.stats().parked, 3);
    rig.settle();
    assert!(parked.iter().all(|&t| rig.accepted(t)));

    // Their bytes.
    let mut rig = Rig::new(
        EngineConfig {
            parked_commands_bytes: 200_000,
            ..small()
        },
        Mode::Cold,
    );
    let principal = vec![1u8; 60_000];
    let parked: Vec<u64> = (0..3).map(|i| cold(&mut rig, i, &principal, b"")).collect();
    let over = cold(&mut rig, 3, &principal, b"");
    refused_at(&mut rig, over, "parked_commands_bytes");
    rig.settle();
    assert!(parked.iter().all(|&t| rig.accepted(t)));

    // Loads in flight: a request that needs more than are free.
    let mut rig = Rig::new(
        EngineConfig {
            loads_max: 2,
            ..small()
        },
        Mode::Cold,
    );
    let parked: Vec<u64> = (0..2).map(|i| cold(&mut rig, i, b"", b"")).collect();
    let over = cold(&mut rig, 2, b"", b"");
    refused_at(&mut rig, over, "loads_max");
    rig.settle();
    assert!(parked.iter().all(|&t| rig.accepted(t)));
    let keys: Vec<Vec<u8>> = (10..13).map(record).collect();
    let t = rig.send(b"sum", Cmd::Sum(keys));
    refused_at(&mut rig, t, "loads_max");
}

/// One key's commands are decided in the order they arrived, with misses,
/// loads, versions and evictions in an order the seed picks.
#[test]
fn order_per_key_kept() {
    // Room for a dozen fills above the newest version: the table's bounds
    // are other tests', and here every command is taken.
    let cfg = EngineConfig {
        state_table_bytes: 8 << 20,
        pin_bytes: 16 << 20,
        ..small()
    };
    for seed in 0..8 {
        let mut rig = Rig::new(cfg.clone(), Mode::Mixed(seed));
        let mut rng = Rng::new(seed);
        let keys: Vec<Vec<u8>> = (0..6).map(record).collect();
        let mut sent: Vec<Vec<(u64, u8)>> = vec![Vec::new(); keys.len()];
        let mut from = 0u32;
        for _ in 0..600 {
            let k = rng.below(keys.len() as u64) as usize;
            let tag = (sent[k].len() % 250) as u8 + 1;
            let t = rig.send(&keys[k], Cmd::Append(keys[k].clone(), tag));
            sent[k].push((t, tag));
            if rng.chance(1, 8) {
                from = (from + 2048) % (1 << 16);
                rig.send(
                    b"fill",
                    Cmd::Fill {
                        from,
                        n: 2048,
                        len: 16,
                    },
                );
            }
            if rng.chance(1, 2) {
                rig.e.tick();
                rig.drain();
            }
            if rng.chance(1, 3) {
                rig.pump();
            }
            if rng.chance(1, 4) {
                rig.follow();
                rig.publish();
            }
        }
        rig.settle();
        let s = rig.e.stats();
        assert!(s.misses > 0 && s.evicted > 0, "seed {seed}: {s:?}");
        for (key, sent) in keys.iter().zip(&sent) {
            let want: Vec<u8> = sent
                .iter()
                .filter(|(t, _)| rig.accepted(*t))
                .map(|&(_, tag)| tag)
                .collect();
            let refused: Vec<_> = sent
                .iter()
                .filter(|(t, _)| !rig.accepted(*t))
                .map(|(t, _)| rig.out.get(t))
                .collect();
            assert!(
                refused.is_empty(),
                "seed {seed}: every one accepted: {refused:?}"
            );
            assert_eq!(rig.value(R, key), Some(want), "seed {seed}");
        }
    }
}

// ---- reads

/// The direct read and the loader give the same answer for every key at
/// one version: two engines take the same commands, one with every version
/// in memory and one with none, and every key read after the table was
/// emptied agrees with the other engine and with the reference.
#[test]
fn direct_read_agrees_with_loader() {
    let mut rng = Rng::new(5);
    let mut stream = Vec::new();
    for step in 0..2_000u32 {
        let key = cleared(rng.below(32) as u8);
        let command = match rng.below(6) {
            0 | 1 => Cmd::Put(key.clone(), vec![step as u8; 1 + rng.below(32) as usize]),
            2 => Cmd::Del(key.clone()),
            3 => Cmd::Add(counter(rng.below(64) as u32), i128::from(step)),
            4 => Cmd::Clear {
                tag: rng.below(4) as u8,
                n: 1 + rng.below(8) as u8,
            },
            _ => Cmd::Fill {
                from: rng.below(256) as u32 * 16,
                n: 16,
                len: 1 + rng.below(64) as u32,
            },
        };
        stream.push((key, command));
    }
    let mut warm = Rig::new(small(), Mode::Warm);
    let mut cold = Rig::new(small(), Mode::Cold);
    for rig in [&mut warm, &mut cold] {
        for (key, command) in &stream {
            rig.send(key, command.clone());
            rig.turn();
        }
        // Everything is evicted, so the reads below go to the store.
        for i in 0..8 {
            rig.send(
                b"evict",
                Cmd::Fill {
                    from: (1 << 24) + i * 4096,
                    n: 4096,
                    len: 8,
                },
            );
            rig.settle();
        }
        assert_eq!(rig.e.durable(), Lsn(stream.len() as u64 + 8));
    }
    for i in 0..32 {
        let key = cleared(i);
        let a = warm.value(R, &key);
        assert_eq!(a, cold.value(R, &key), "record {key:?}");
        assert_eq!(a.as_deref(), warm.model.get(R, &key), "record {key:?}");
    }
    for i in 0..64 {
        let key = counter(i);
        let a = warm.count(&key);
        assert_eq!(a, cold.count(&key), "counter {i}");
        assert_eq!(a, warm.model.count(&key), "counter {i}");
    }
    for i in (0..256 * 16).step_by(7) {
        let key = point(i);
        let a = warm.value(P, &key);
        assert_eq!(a, cold.value(P, &key), "point {i}");
        assert_eq!(a.as_deref(), warm.model.get(P, &key), "point {i}");
    }
    let (w, c) = (warm.e.stats(), cold.e.stats());
    assert!(w.direct_reads > 0 && w.loads == 0, "{w:?}");
    assert!(c.loads > 0 && c.direct_reads == 0, "{c:?}");
    // A range is always loaded.
    let rows = warm.rows(b"r", b"s");
    assert_eq!(rows, cold.rows(b"r", b"s"));
    assert_eq!(rows, warm.model.rows(b"r", b"s"));
    assert!(warm.e.stats().loads > 0);
}

/// Runs a load on the loader's thread, and hands back what it ran.
fn loader_turn(
    rig: &mut Rig,
    to_loader: &Sender<LoadJob>,
    back: &Receiver<LoadJob>,
    shared: &Mutex<Arc<dyn StateVersion>>,
    out: &mut usize,
) {
    while let Ok(job) = back.try_recv() {
        rig.e.loaded(job);
        *out -= 1;
    }
    rig.e.tick();
    rig.drain();
    while let Some(job) = rig.e.next_load() {
        to_loader.send(job).expect("the loader runs");
        *out += 1;
    }
    if rig.follow() > 0 && rig.publish() {
        *shared.lock().unwrap() = Arc::clone(&rig.newest);
    }
}

/// The engine's thread never reads beyond memory: every read of the disk
/// comes from the loader's thread, while the engine's direct reads and the
/// loader answer its misses.
#[test]
fn partition_thread_never_reads_the_disk() {
    let mut rig = Rig::new(small(), Mode::Mixed(9));
    let (to_loader, jobs) = mpsc::channel::<LoadJob>();
    let (done, back) = mpsc::channel::<LoadJob>();
    let shared = Arc::new(Mutex::new(Arc::clone(&rig.newest)));
    let loader = {
        let shared = Arc::clone(&shared);
        thread::spawn(move || {
            for mut job in jobs {
                let version = Arc::clone(&*shared.lock().unwrap());
                job.run(&*version);
                if done.send(job).is_err() {
                    break;
                }
            }
            thread::current().id()
        })
    };
    let mut rng = Rng::new(9);
    let mut out = 0usize;
    for i in 0..3_000u32 {
        let key = record(rng.below(256) as u32);
        match rng.below(5) {
            0 => {
                rig.send(&key, Cmd::Append(key.clone(), i as u8));
            }
            1 => {
                rig.ask(&key, Q::Get(R, key.clone()));
            }
            2 => {
                rig.ask(&key, Q::Scan(key.clone(), b"l".to_vec()));
            }
            3 => {
                let key = counter(rng.below(64) as u32);
                rig.ask(&key, Q::Count(key.clone()));
                rig.send(&key, Cmd::Add(key.clone(), 1));
            }
            _ => {
                let from = rng.below(1 << 16) as u32;
                rig.send(
                    b"fill",
                    Cmd::Fill {
                        from,
                        n: 1024,
                        len: 16,
                    },
                );
            }
        }
        loader_turn(&mut rig, &to_loader, &back, &shared, &mut out);
    }
    let mut settled = false;
    for _ in 0..100_000 {
        loader_turn(&mut rig, &to_loader, &back, &shared, &mut out);
        let caught_up = rig.from == rig.e.durable().next();
        if out == 0 && rig.e.is_idle() && rig.e.stats().parked == 0 && caught_up {
            settled = true;
            break;
        }
        if out > 0
            && let Ok(job) = back.recv_timeout(Duration::from_millis(1))
        {
            rig.e.loaded(job);
            out -= 1;
        }
    }
    assert!(settled, "never settled: {:?}", rig.e.stats());
    drop(to_loader);
    let loader = loader.join().unwrap();
    assert_eq!(rig.out.len() as u64, rig.token, "every request answered");
    assert_eq!(
        rig.disk.by(thread::current().id()),
        0,
        "the engine's thread read the disk"
    );
    assert!(rig.disk.by(loader) > 0);
    let s = rig.e.stats();
    assert!(s.loads > 0 && s.direct_reads > 0 && s.evicted > 0, "{s:?}");
}

// ---- at the limit

/// Sends commands made by `make`, with R held where it is, until one is
/// refused: the refusal names `bound`, and `decide` never ran for it.
/// Returns how many were accepted before.
fn until_refused(rig: &mut Rig, bound: &str, mut make: impl FnMut(u32) -> (Vec<u8>, Cmd)) -> u32 {
    for i in 0..64 {
        let (key, command) = make(i);
        let runs = rig.app.runs("");
        let t = rig.send(&key, command);
        rig.flush();
        if rig.accepted(t) {
            continue;
        }
        assert_eq!(
            rig.app.runs(""),
            runs,
            "decide ran for a command refused at {bound}"
        );
        refused_at(rig, t, bound);
        return i;
    }
    panic!("no command was refused at {bound}");
}

/// The standby follows and publishes, so R passes the engine's writes:
/// commands flow again. While the hand moves the pinned blocks left at the
/// ring's tail within its budget a few may still be refused, for the room.
fn flows_again(rig: &mut Rig, mut make: impl FnMut(u32) -> (Vec<u8>, Cmd)) {
    rig.follows = true;
    rig.settle();
    let mut i = 1_000;
    let mut refused = 0;
    loop {
        let (key, command) = make(i);
        i += 1;
        let t = rig.send(&key, command);
        rig.settle();
        if rig.accepted(t) {
            break;
        }
        refused_at(rig, t, "state_table_bytes");
        refused += 1;
        assert!(refused < 64, "commands do not flow again");
    }
    for _ in 0..4 {
        let (key, command) = make(i);
        i += 1;
        let t = rig.send(&key, command);
        rig.settle();
        assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    }
}

/// Every limit of the engine's table is reached, and each refuses a new
/// command, naming what is full, before `decide` is called. The standby
/// does not follow, so R stays where it is and the engine's writes stay
/// pinned; once it follows, commands flow again.
#[test]
fn every_limit_refuses() {
    // The engine's pinned bytes.
    let mut rig = Rig::new(small(), Mode::Cold);
    rig.follows = false;
    let fill = |i: u32| {
        let command = Cmd::Fill {
            from: i * 2_000,
            n: 2_000,
            len: 4_000,
        };
        (b"fill".to_vec(), command)
    };
    assert_eq!(until_refused(&mut rig, "pin_bytes", fill), 2);
    flows_again(&mut rig, fill);

    // The ring of operands, two records' operands at its least: adds to
    // counters no version was read for.
    let mut rig = Rig::new(small(), Mode::Cold);
    rig.follows = false;
    let adds = |_: u32| {
        let command = Cmd::Adds {
            keys: 4,
            n: limits::RECORD_ENTRIES as u32,
        };
        (b"adds".to_vec(), command)
    };
    assert_eq!(until_refused(&mut rig, "the ring of operands", adds), 2);
    flows_again(&mut rig, adds);

    // The list of pinned ranges.
    let mut rig = Rig::new(
        EngineConfig {
            range_slots: 0,
            ..small()
        },
        Mode::Cold,
    );
    rig.follows = false;
    let clear = |i: u32| {
        let command = Cmd::Clear {
            tag: i as u8,
            n: limits::RECORD_RANGE_DELETIONS as u8,
        };
        (b"clear".to_vec(), command)
    };
    assert_eq!(
        until_refused(&mut rig, "the list of pinned ranges", clear),
        2
    );
    flows_again(&mut rig, clear);

    // A table whose entries are all pinned.
    let mut rig = Rig::new(
        EngineConfig {
            pin_bytes: 64 << 20,
            ..small()
        },
        Mode::Cold,
    );
    rig.follows = false;
    let entries = |i: u32| {
        let command = Cmd::Fill {
            from: i * 4096,
            n: 4096,
            len: 16,
        };
        (b"fill".to_vec(), command)
    };
    assert_eq!(until_refused(&mut rig, "state_table_bytes", entries), 4);
    flows_again(&mut rig, entries);

    // A table with clean entries evicts, and never refuses.
    let mut rig = Rig::new(small(), Mode::Cold);
    for i in 0..40 {
        let (key, command) = entries(i);
        let t = rig.send(&key, command);
        rig.settle();
        assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    }
    let s = rig.e.stats();
    assert_eq!(s.table_refusals, 0, "{s:?}");
    assert!(s.evicted >= 40 * 4096 - 16_384, "{s:?}");

    // A bound on requests set aside.
    let mut rig = Rig::new(
        EngineConfig {
            parked_commands_max: 2,
            ..small()
        },
        Mode::Cold,
    );
    let parked = [cold(&mut rig, 0, b"", b""), cold(&mut rig, 1, b"", b"")];
    let t = cold(&mut rig, 2, b"", b"");
    refused_at(&mut rig, t, "parked_commands_max");
    rig.settle();
    assert!(parked.iter().all(|&t| rig.accepted(t)));
}

// ---- the limits of one record

const SECOND: u64 = 1_000_000_000;

/// A command whose record writes one entry more than a record may, distinct
/// for each `i`.
fn breaking(i: u32) -> Cmd {
    Cmd::Fill {
        from: 1_000_000 + i * 10_000,
        n: limits::RECORD_ENTRIES as u32 + 1,
        len: 1,
    }
}

/// The request was refused `TooLarge`, naming `limit` and `count`.
#[track_caller]
fn too_large(rig: &mut Rig, token: u64, limit: &str, count: usize) {
    rig.drain();
    let refusal = rig
        .refusal(token)
        .unwrap_or_else(|| panic!("request {token} was not refused: {:?}", rig.out.get(&token)));
    assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
    let count = format!(": {count} ");
    assert!(
        refusal.detail.contains(limit) && refusal.detail.contains(&count),
        "{refusal:?}"
    );
}

/// Each limit of a record, broken by one command: each is refused
/// `TooLarge`, naming the limit and the count, and nothing of it is
/// logged. A record whose `apply` broke a limit builds the engine again
/// from a copy of its standby; one whose facts name too much is refused
/// before anything is touched. The engine and the standby agree with the
/// reference after.
#[test]
fn each_limit_of_a_record_is_refused() {
    let big = |n: usize| vec![1u8; n];
    let cases: Vec<(Cmd, &str, usize, u64)> = vec![
        (
            Cmd::Put(big(limits::KEY_BYTES + 1), b"v".to_vec()),
            "key bytes",
            limits::KEY_BYTES + 1,
            1,
        ),
        (
            Cmd::Put(b"k".to_vec(), big(limits::VALUE_BYTES + 1)),
            "value bytes",
            limits::VALUE_BYTES + 1,
            1,
        ),
        (
            Cmd::Fill {
                from: 0,
                n: 8,
                len: limits::VALUE_BYTES as u32,
            },
            "of bytes",
            8 * (limits::VALUE_BYTES + 5),
            1,
        ),
        (breaking(0), "entries", limits::RECORD_ENTRIES + 1, 1),
        (
            Cmd::Clear {
                tag: 1,
                n: limits::RECORD_RANGE_DELETIONS as u8 + 1,
            },
            "range deletions",
            limits::RECORD_RANGE_DELETIONS + 1,
            1,
        ),
        (
            Cmd::Names {
                facts: 1,
                each: limits::FACT_NAMED as u8 + 1,
            },
            "keys named by a fact",
            limits::FACT_NAMED + 1,
            0,
        ),
        (
            Cmd::Names {
                facts: (limits::RECORD_NAMED / limits::FACT_NAMED) as u8 + 1,
                each: limits::FACT_NAMED as u8,
            },
            "keys named by a record",
            limits::RECORD_NAMED + 1,
            0,
        ),
    ];
    for (i, (command, limit, count, rebuilds)) in cases.into_iter().enumerate() {
        let mut rig = Rig::new(small(), Mode::Warm);
        let good = rig.send(b"a", Cmd::Put(b"a".to_vec(), b"1".to_vec()));
        rig.settle();
        assert!(rig.accepted(good));
        let records = rig.e.stats().records;
        let t = rig.send(b"b", command);
        rig.settle();
        too_large(&mut rig, t, limit, count);
        let s = rig.e.stats();
        assert_eq!(s.records, records, "case {i}: a record was logged");
        assert_eq!(
            (s.limit_breaches, s.limit_rebuilds),
            (1, rebuilds),
            "case {i}: {s:?}"
        );
        let t = rig.send(b"a", Cmd::Append(b"a".to_vec(), 2));
        rig.settle();
        assert!(rig.accepted(t), "case {i}: {:?}", rig.out.get(&t));
        assert_eq!(rig.value(R, b"a"), Some(vec![b'1', 2]), "case {i}");
        rig.same_state();
    }
}

/// Each limit of one record alone, on an empty table with nothing in
/// memory: a record at the limit is decided by the engine and applied the
/// same by the standby; one past it is refused, naming the limit, and
/// nothing of it is logged. Adds are entries like any other, with no limit
/// of their own, and the keys a record names are counted once each
/// (DX28222).
#[test]
fn every_limit_on_an_empty_table() {
    let big = |n: usize| vec![1u8; n];
    let entries = limits::RECORD_ENTRIES as u32;
    let ranges = limits::RECORD_RANGE_DELETIONS as u8;
    let each = limits::FACT_NAMED as u8;
    let facts = (limits::RECORD_NAMED / limits::FACT_NAMED) as u32;
    // Every key a record may name, each named twice.
    let twice = (0..2 * facts)
        .map(|i| Fact::Names {
            from: (i % facts) * u32::from(each),
            n: each,
        })
        .collect();
    let value = limits::VALUE_BYTES as u32;
    // The limit, a command at it and a record it wrote, if any, and a
    // command past it with the count its refusal names.
    type Case = (&'static str, Cmd, Option<(TableId, Vec<u8>)>, Cmd, usize);
    let cases: Vec<Case> = vec![
        (
            "key bytes",
            Cmd::Put(big(limits::KEY_BYTES), b"v".to_vec()),
            Some((R, big(limits::KEY_BYTES))),
            Cmd::Put(big(limits::KEY_BYTES + 1), b"v".to_vec()),
            limits::KEY_BYTES + 1,
        ),
        (
            "value bytes",
            Cmd::Fill {
                from: 0,
                n: 1,
                len: value,
            },
            Some((P, point(0))),
            Cmd::Fill {
                from: 0,
                n: 1,
                len: value + 1,
            },
            limits::VALUE_BYTES + 1,
        ),
        (
            "bytes",
            // Eight records of five bytes of key and the rest of a MiB.
            Cmd::Fill {
                from: 0,
                n: 8,
                len: value - 5,
            },
            Some((P, point(7))),
            Cmd::Fill {
                from: 0,
                n: 8,
                len: value - 4,
            },
            8 * (limits::VALUE_BYTES + 1),
        ),
        (
            "entries",
            Cmd::Fill {
                from: 0,
                n: entries,
                len: 1,
            },
            Some((P, point(entries - 1))),
            Cmd::Fill {
                from: 0,
                n: entries + 1,
                len: 1,
            },
            limits::RECORD_ENTRIES + 1,
        ),
        (
            "entries",
            Cmd::Adds {
                keys: entries,
                n: entries,
            },
            Some((C, counter(entries - 1))),
            Cmd::Adds {
                keys: entries,
                n: entries + 1,
            },
            limits::RECORD_ENTRIES + 1,
        ),
        (
            "range deletions",
            Cmd::Clear { tag: 1, n: ranges },
            None,
            Cmd::Clear {
                tag: 1,
                n: ranges + 1,
            },
            limits::RECORD_RANGE_DELETIONS + 1,
        ),
        (
            "keys named by a fact",
            Cmd::Names { facts: 1, each },
            None,
            Cmd::Names {
                facts: 1,
                each: each + 1,
            },
            limits::FACT_NAMED + 1,
        ),
        (
            "keys named by a record",
            Cmd::Facts(twice),
            None,
            Cmd::Names {
                facts: facts as u8 + 1,
                each,
            },
            limits::RECORD_NAMED + 1,
        ),
    ];
    for (i, (limit, at, wrote, past, count)) in cases.into_iter().enumerate() {
        let mut rig = Rig::new(small(), Mode::Cold);
        let t = rig.send(b"a", at);
        rig.settle();
        assert!(rig.accepted(t), "case {i}, {limit}: {:?}", rig.out.get(&t));
        let s = rig.e.stats();
        assert_eq!((s.records, s.limit_breaches), (1, 0), "case {i}: {s:?}");
        if let Some((table, key)) = wrote {
            let seen = rig.value(table, &key);
            assert!(seen.is_some(), "case {i}: nothing under the key written");
            assert_eq!(seen.as_deref(), rig.model.get(table, &key), "case {i}");
        }
        rig.same_state();

        let t = rig.send(b"b", past);
        rig.settle();
        too_large(&mut rig, t, limit, count);
        let s = rig.e.stats();
        assert_eq!((s.records, s.limit_breaches), (1, 1), "case {i}: {s:?}");
        rig.same_state();
    }
}

/// A record at every limit of one record at once, on an engine whose table
/// and lists are the smallest and hold nothing: 4,096 entries, puts and
/// adds, of exactly 8 MiB of keys and values, among them a key and a value
/// at their longest, beside 16 range deletions and 64 keys named. The room
/// the engine keeps for a record before `decide` holds it: it is decided
/// and applied, nothing is refused, and the standby applies it the same.
#[test]
fn largest_legal_record_fits_the_reserve() {
    let key = vec![1u8; limits::KEY_BYTES];
    // Counters added to, each five bytes of key and sixteen of its lane.
    let adds = 96usize;
    let fixed = (limits::KEY_BYTES + 1) + (5 + limits::VALUE_BYTES) + adds * (5 + 16);
    // The other entries: points of five bytes of key, their values sharing
    // what is left of the bytes, one byte longer for the first `longer`.
    let n = limits::RECORD_ENTRIES - 2 - adds;
    let left = limits::RECORD_BYTES - fixed - 5 * n;
    let (len, longer) = (left / n, left % n);
    let entries = 2 + longer + (n - longer) + adds;
    let bytes = fixed + longer * (5 + len + 1) + (n - longer) * (5 + len);
    assert_eq!(
        (entries, bytes),
        (limits::RECORD_ENTRIES, limits::RECORD_BYTES)
    );
    let mut facts = vec![
        Fact::Put(key.clone(), b"k".to_vec()),
        Fact::Fill {
            from: 0,
            n: 1,
            len: limits::VALUE_BYTES as u32,
        },
        Fact::Fill {
            from: 1,
            n: longer as u32,
            len: len as u32 + 1,
        },
        Fact::Fill {
            from: 1 + longer as u32,
            n: (n - longer) as u32,
            len: len as u32,
        },
        Fact::Adds {
            keys: adds as u32,
            n: adds as u32,
        },
        Fact::Clear {
            tag: 1,
            n: limits::RECORD_RANGE_DELETIONS as u8,
        },
    ];
    let each = limits::FACT_NAMED as u32;
    facts.extend(
        (0..(limits::RECORD_NAMED as u32 / each)).map(|i| Fact::Names {
            from: i * each,
            n: each as u8,
        }),
    );

    let cfg = EngineConfig {
        range_slots: 0,
        ..small()
    };
    let mut rig = Rig::new(cfg, Mode::Cold);
    let t = rig.send(b"most", Cmd::Facts(facts));
    rig.settle();
    assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    let s = rig.e.stats();
    assert_eq!(
        (s.records, s.limit_breaches, s.table_refusals),
        (1, 0, 0),
        "{s:?}"
    );
    assert_eq!(rig.value(R, &key), Some(b"k".to_vec()));
    let longest = rig.value(P, &point(0)).map(|v| v.len());
    assert_eq!(longest, Some(limits::VALUE_BYTES));
    let last = rig.value(P, &point(n as u32)).map(|v| v.len());
    assert_eq!(last, Some(len));
    assert_eq!(rig.count(&counter(adds as u32 - 1)), 1);
    rig.same_state();
}

/// What a panic said.
fn said(payload: Box<dyn Any + Send>) -> String {
    match payload.downcast::<String>() {
        Ok(text) => *text,
        Err(payload) => payload
            .downcast_ref::<&str>()
            .map(|text| (*text).to_string())
            .unwrap_or_default(),
    }
}

/// `named` answers only for a key the record's facts named, the same on
/// the engine and on a standby, whatever either holds: an `apply` that
/// reads another key panics on both, though the key is in the engine's
/// table and in the standby's store (DX28360).
#[test]
fn named_only_what_was_named() {
    // The engine: the key is its own write, in its table; the copy's fact
    // does not name it.
    let mut rig = Rig::open_with(Shelf::unnamed(), MemLog::new(), small(), Mode::Warm);
    let t = rig.send(b"a", Cmd::Put(b"a".to_vec(), b"1".to_vec()));
    rig.settle();
    assert!(rig.accepted(t));
    let on_engine = catch_unwind(AssertUnwindSafe(|| {
        rig.send(b"a", Cmd::Copy(b"a".to_vec(), b"to".to_vec()));
        rig.settle();
    }))
    .expect_err("the engine's apply read a key its fact did not name");
    let on_engine = said(on_engine);
    assert!(on_engine.contains("did not name"), "{on_engine}");

    // A standby: the record is logged by an engine whose application names
    // the key, and applied by a copy whose application does not.
    let mut rig = Rig::new(small(), Mode::Warm);
    let copy = Cmd::Copy(b"a".to_vec(), b"to".to_vec());
    for command in [Cmd::Put(b"a".to_vec(), b"1".to_vec()), copy] {
        let t = rig.send(b"a", command);
        rig.settle();
        assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    }
    rig.same_state();
    let mut standby = Core::new(Arc::new(Shelf::unnamed()), 0, 1024, 1 << 20);
    let mut store = MemStore::new(rig.app.tables());
    let mut reader = rig.log.reader().expect("a reader of the log");
    let on_standby = catch_unwind(AssertUnwindSafe(|| {
        reader.read(Lsn(1), usize::MAX, &mut |lsn, payload| {
            let writer = store.record(lsn).expect("a record not applied yet");
            standby
                .apply_record_to(lsn, payload, writer)
                .expect("the standby applies it");
            Ok(())
        })
    }))
    .expect_err("the standby's apply read a key its fact did not name");
    assert_eq!(said(on_standby), on_engine);
}

/// A command refused for a limit, sent again: refused at once from the
/// partition's ring, by its idempotency key before `decide`, or by its
/// facts before `apply`, with no second breach, no rebuild and no wait for
/// the standby. A minute later the ring has forgotten it.
#[test]
fn a_repeat_of_a_broken_command_does_not_rebuild_the_engine() {
    let mut rig = Rig::new(small(), Mode::Warm);
    rig.at(1);
    let t = rig.send(b"b", breaking(0));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    let s = rig.e.stats();
    assert_eq!((s.limit_breaches, s.limit_rebuilds), (1, 1), "{s:?}");

    // Without a key: decided again, refused before `apply`.
    let t = rig.send(b"b", breaking(0));
    rig.flush();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    let s = rig.e.stats();
    assert_eq!((s.limit_breaches, s.limit_rebuilds), (1, 1), "{s:?}");
    assert!(rig.e.wants_state().is_none());

    // With a key: refused before `decide`.
    let t = rig.send_idem(b"c", 7, breaking(1));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    let runs = rig.app.runs("fill");
    let breaches = rig.e.stats().limit_breaches;
    let t = rig.send_idem(b"c", 7, breaking(1));
    rig.flush();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    assert_eq!(rig.app.runs("fill"), runs, "decide ran for the repeat");
    let s = rig.e.stats();
    assert_eq!((s.limit_breaches, s.limit_rebuilds), (breaches, 1), "{s:?}");

    // After a minute the ring has forgotten it.
    rig.at(200);
    let t = rig.send(b"b", breaking(0));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    assert_eq!(rig.e.stats().limit_breaches, breaches + 1);
    rig.same_state();
}

/// Distinct breaking commands within a minute of each other: the first
/// builds the engine again, its table cold; each later one takes back the
/// state alone, so the table stays warm. A breach a minute after the last
/// builds it again.
#[test]
fn many_breaking_commands_cost_one_rebuild() {
    let mut rig = Rig::new(small(), Mode::Cold);
    rig.at(1);
    let t = rig.send(b"a", Cmd::Put(b"a".to_vec(), b"1".to_vec()));
    rig.settle();
    assert!(rig.accepted(t));
    let t = rig.send(b"b", breaking(0));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    assert_eq!(rig.e.stats().limit_rebuilds, 1);
    // The table was made again: `a` is loaded.
    let loads = rig.e.stats().loads;
    assert_eq!(rig.value(R, b"a"), Some(b"1".to_vec()));
    assert!(rig.e.stats().loads > loads);

    for i in 1..5u32 {
        rig.at(1 + 30 * u64::from(i));
        let t = rig.send(b"b", breaking(i));
        rig.settle();
        too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
        let s = rig.e.stats();
        assert_eq!(
            (s.limit_breaches, s.limit_rebuilds),
            (u64::from(i) + 1, 1),
            "{s:?}"
        );
        // Warm: no load for `a`.
        let loads = rig.e.stats().loads;
        assert_eq!(rig.value(R, b"a"), Some(b"1".to_vec()));
        assert_eq!(rig.e.stats().loads, loads, "the table went cold");
        rig.same_state();
    }

    rig.at(1 + 30 * 4 + 61);
    let t = rig.send(b"b", breaking(9));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    assert_eq!(rig.e.stats().limit_rebuilds, 2);
    rig.same_state();
}

/// The system records an engine watches are handed out across a breach
/// that builds the engine again from a copy of its standby: the one
/// written before the breach and not yet taken, and the one written after.
#[test]
fn the_system_records_watched_outlive_a_rebuild() {
    let mut rig = Rig::new(small(), Mode::Warm);
    rig.at(1);
    rig.e.watch_system();
    let end = Timestamp(1_000 * SECOND);
    let before = rig.e.system(1, &[(b"before", end)]).expect("written");
    rig.settle();
    let t = rig.send(b"b", breaking(0));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    assert_eq!(rig.e.stats().limit_rebuilds, 1);
    let after = rig.e.system(1, &[(b"after", end)]).expect("written");
    rig.settle();
    let taken: Vec<Lsn> = std::iter::from_fn(|| rig.e.next_system())
        .map(|s| s.lsn)
        .collect();
    assert_eq!(taken, [before, after]);
    rig.same_state();
}

/// A breach outside the window refuses what is set aside `Overloaded`; one
/// inside it keeps it set aside, and it is decided once its load comes in.
#[test]
fn a_breach_inside_the_window_keeps_parked_commands() {
    let mut rig = Rig::new(small(), Mode::Cold);
    rig.at(1);
    let parked = cold(&mut rig, 1, b"", b"");
    rig.quiet();
    assert_eq!(rig.e.stats().parked, 1);
    let t = rig.send(b"b", breaking(0));
    rig.flush_breach();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    let refusal = rig.refusal(parked).expect("the parked command is refused");
    assert_eq!(refusal.code, RefusalCode::Overloaded, "{refusal:?}");
    rig.settle();

    rig.at(10);
    let parked = cold(&mut rig, 2, b"", b"");
    rig.quiet();
    assert_eq!(
        rig.e.stats().parked,
        1,
        "the command was not set aside: {:?}, {:?}",
        rig.out.get(&parked),
        rig.e.stats()
    );
    let t = rig.send(b"b", breaking(1));
    rig.flush_breach();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    assert!(!rig.out.contains_key(&parked), "{:?}", rig.out.get(&parked));
    assert_eq!(rig.e.stats().parked, 1);
    rig.settle();
    assert!(rig.accepted(parked), "{:?}", rig.out.get(&parked));
    assert_eq!(rig.e.stats().limit_rebuilds, 1);
    rig.same_state();
}

/// Inside the window a record's writes are held aside until its `apply`
/// returns: a breaking record's put, deletion, range deletion, add and
/// timer are seen nowhere after; the same record under the limits is seen
/// whole, and its read of its own put saw it.
#[test]
fn the_overlay_shows_nothing_until_apply_returns() {
    let mut rig = Rig::new(small(), Mode::Warm);
    rig.at(1);
    let seed = [
        Cmd::Put(mixed(1, 1), b"old1".to_vec()),
        Cmd::Put(mixed(1, 2), b"old2".to_vec()),
        Cmd::Put(mixed(1, 3), b"old3".to_vec()),
        Cmd::Add(mixed(1, 4), 1),
    ];
    for command in seed {
        let t = rig.send(b"m", command);
        rig.settle();
        assert!(rig.accepted(t));
    }
    // A breach opens the window.
    let t = rig.send(b"b", breaking(0));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);

    rig.at(5);
    let timers = rig.e.stats().timers;
    let seen = rig.e.state().len();
    let t = rig.send(b"m", Cmd::Mix { tag: 1, over: true });
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    assert_eq!(rig.value(R, &mixed(1, 1)), Some(b"old1".to_vec()));
    assert_eq!(rig.value(R, &mixed(1, 2)), Some(b"old2".to_vec()));
    assert_eq!(
        rig.rows(&[b'm', 1, 3, 0], &[b'm', 1, 3, 9]),
        vec![(mixed(1, 3), b"old3".to_vec())]
    );
    assert_eq!(rig.count(&mixed(1, 4)), 1);
    assert_eq!(rig.e.stats().timers, timers);
    assert_eq!(rig.e.state().len(), seen);
    assert_eq!(rig.e.stats().limit_rebuilds, 1);
    rig.same_state();

    let t = rig.send(
        b"m",
        Cmd::Mix {
            tag: 1,
            over: false,
        },
    );
    rig.settle();
    assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    assert_eq!(rig.value(R, &mixed(1, 1)), Some(b"new".to_vec()));
    assert_eq!(rig.value(R, &mixed(1, 2)), None);
    assert!(rig.rows(&[b'm', 1, 3, 0], &[b'm', 1, 3, 9]).is_empty());
    assert_eq!(rig.count(&mixed(1, 4)), 6);
    assert_eq!(rig.e.stats().timers, timers + 1);
    assert_eq!(
        rig.e.state().last().map(|(_, seen)| seen.clone()),
        Some(Some(b"new".to_vec())),
        "the record's read did not see its own put"
    );
    rig.same_state();
}

/// Two tenants' breaking commands 50 s apart keep the window open for
/// 110 s: the engine counts the time in the window and each breach under
/// its tenant.
#[test]
fn the_overlay_window_is_counted_by_tenant() {
    let mut rig = Rig::new(small(), Mode::Warm);
    rig.at(100);
    let one = Caller::new(b"b", b"p", b"one");
    let t = rig.send_as(&one, breaking(0));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    rig.at(150);
    let two = Caller::new(b"b", b"p", b"two");
    let t = rig.send_as(&two, breaking(1));
    rig.settle();
    too_large(&mut rig, t, "entries", limits::RECORD_ENTRIES + 1);
    rig.at(200);
    rig.settle();
    assert_eq!(rig.e.stats().window_nanos, 100 * SECOND);
    rig.at(300);
    rig.settle();
    assert_eq!(
        rig.e.stats().window_nanos,
        110 * SECOND,
        "the window closes a minute after the last breach"
    );
    let mut by_tenant = rig.e.window_breaches();
    by_tenant.sort();
    assert_eq!(by_tenant, vec![(b"one".to_vec(), 1), (b"two".to_vec(), 1)]);
    assert_eq!(rig.e.stats().limit_rebuilds, 1);
}

// ---- idempotency at a chain

/// A chain on routing key `key`: a command that misses at its head, `depth`
/// commands behind it. No load runs, so the chain stays.
fn chain(rig: &mut Rig, key: &[u8], depth: usize) -> Vec<u64> {
    let mut tokens = vec![rig.send(key, Cmd::Append(record(77), 1))];
    for i in 0..depth {
        tokens.push(rig.send(key, Cmd::Put(point(i as u32), b"x".to_vec())));
    }
    rig.quiet();
    assert_eq!(rig.e.stats().parked, depth + 1);
    tokens
}

fn duplicate_at(rig: &Rig, token: u64) -> Option<Lsn> {
    match rig.out.get(&token) {
        Some(Outcome::Accepted {
            position,
            duplicate: true,
            ..
        }) => Some(position.lsn),
        _ => None,
    }
}

#[track_caller]
fn first_at(rig: &Rig, token: u64) -> Lsn {
    match rig.out.get(&token) {
        Some(Outcome::Accepted {
            position,
            duplicate: false,
            ..
        }) => position.lsn,
        other => panic!("request {token}: {other:?}"),
    }
}

/// A command decided and durable, then a chain 64 deep on its key: its
/// repeat is answered in the call that brings it, ahead of the chain.
#[test]
fn a_repeat_of_a_durable_command_is_answered_at_once_past_a_chain() {
    let mut rig = Rig::new(small(), Mode::Cold);
    let first = rig.send_idem(b"k", 1, Cmd::Put(b"k".to_vec(), b"1".to_vec()));
    rig.settle();
    let lsn = first_at(&rig, first);
    let parked = chain(&mut rig, b"k", 63);
    let repeat = rig.send_idem(b"k", 1, Cmd::Put(b"k".to_vec(), b"1".to_vec()));
    rig.drain();
    assert_eq!(
        duplicate_at(&rig, repeat),
        Some(lsn),
        "{:?}",
        rig.out.get(&repeat)
    );
    assert!(parked.iter().all(|t| !rig.out.contains_key(t)));
    rig.settle();
    assert!(parked.iter().all(|&t| rig.accepted(t)));
}

/// A command decided but not durable, then a chain on its key: its repeat
/// does not wait behind the chain, and its reply comes out only once the
/// first record is durable.
#[test]
fn a_repeat_of_an_undurable_command_past_a_chain_waits_for_durability() {
    let mut rig = Rig::new(small(), Mode::Cold);
    rig.log.hold(true);
    let first = rig.send_idem(b"k", 1, Cmd::Put(b"k".to_vec(), b"1".to_vec()));
    rig.e.tick();
    rig.drain();
    assert!(!rig.out.contains_key(&first));
    let head = rig.send(b"k", Cmd::Append(record(77), 1));
    for _ in 0..4 {
        rig.e.tick();
    }
    let repeat = rig.send_idem(b"k", 1, Cmd::Put(b"k".to_vec(), b"1".to_vec()));
    for _ in 0..4 {
        rig.e.tick();
    }
    rig.drain();
    assert_eq!(rig.e.stats().parked, 1, "the repeat joined the chain");
    assert!(
        !rig.out.contains_key(&repeat),
        "the stored reply came out before its record was durable"
    );
    rig.log.hold(false);
    rig.quiet();
    let lsn = first_at(&rig, first);
    assert_eq!(
        duplicate_at(&rig, repeat),
        Some(lsn),
        "{:?}",
        rig.out.get(&repeat)
    );
    assert!(!rig.out.contains_key(&head), "the chain is still waiting");
    rig.settle();
    assert!(rig.accepted(head));
}

/// A retry of a command that is still set aside finds no entry, waits
/// behind it, and gets its reply: the log holds one record of it.
#[test]
fn a_retry_of_a_parked_command_waits_for_it() {
    let mut rig = Rig::new(small(), Mode::Cold);
    let first = rig.send_idem(b"k", 1, Cmd::Append(record(5), 1));
    rig.quiet();
    assert_eq!(rig.e.stats().parked, 1);
    let retry = rig.send_idem(b"k", 1, Cmd::Append(record(5), 1));
    rig.quiet();
    assert_eq!(
        rig.e.stats().parked,
        2,
        "the retry waits behind its command"
    );
    assert!(!rig.out.contains_key(&retry));
    let records = rig.e.stats().records;
    rig.settle();
    let lsn = first_at(&rig, first);
    assert_eq!(
        duplicate_at(&rig, retry),
        Some(lsn),
        "{:?}",
        rig.out.get(&retry)
    );
    assert_eq!(rig.e.stats().records, records + 1);
    assert_eq!(rig.value(R, &record(5)), Some(vec![1]));
}

/// A repeat of a command that waits in the middle of a chain: it waits
/// behind it, gets its reply, and is not decided again.
#[test]
fn a_repeat_waits_behind_a_chain() {
    let mut rig = Rig::new(small(), Mode::Cold);
    let head = rig.send(b"k", Cmd::Append(record(77), 1));
    let first = rig.send_idem(b"k", 1, Cmd::Append(record(5), 1));
    let behind = rig.send(b"k", Cmd::Put(b"z".to_vec(), b"1".to_vec()));
    let repeat = rig.send_idem(b"k", 1, Cmd::Append(record(5), 1));
    rig.quiet();
    assert_eq!(rig.e.stats().parked, 4);
    rig.settle();
    for t in [head, behind] {
        assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    }
    let lsn = first_at(&rig, first);
    assert_eq!(
        duplicate_at(&rig, repeat),
        Some(lsn),
        "{:?}",
        rig.out.get(&repeat)
    );
    assert_eq!(rig.value(R, &record(5)), Some(vec![1]), "decided twice");
}

/// Retries sent while the first copy may be set aside, on a stream where
/// loads come in at random: each gets the first copy's position, and the
/// log holds one record for each key.
#[test]
fn retry_waits_behind_first_copy() {
    let mut rig = Rig::new(small(), Mode::Mixed(5));
    let mut rng = Rng::new(17);
    let mut firsts = Vec::new();
    let mut retries = Vec::new();
    let records = rig.e.stats().records;
    for i in 0..64u32 {
        let idem = 100 + u128::from(i);
        let key = record(i);
        firsts.push(rig.send_idem(&key, idem, Cmd::Append(key.clone(), 3)));
        for _ in 0..rng.below(3) + 1 {
            retries.push((i, rig.send_idem(&key, idem, Cmd::Append(key.clone(), 3))));
        }
        if rng.below(4) == 0 {
            rig.turn();
        }
    }
    rig.settle();
    for (i, &first) in firsts.iter().enumerate() {
        let lsn = first_at(&rig, first);
        for &(j, retry) in &retries {
            if j == i as u32 {
                assert_eq!(duplicate_at(&rig, retry), Some(lsn), "key {i}");
            }
        }
        assert_eq!(rig.value(R, &record(i as u32)), Some(vec![3]), "key {i}");
    }
    assert_eq!(rig.e.stats().records, records + 64);
}

// ---- leaving

/// How the engine leaves, how that is done to it, and the code its
/// requests set aside are refused with.
type Leaving = (&'static str, fn(&mut Rig), RefusalCode);

/// Requests set aside when the engine steps down or stops: each is
/// answered once, as an inbox request is. A shutdown in order waits for
/// them.
#[test]
fn parked_answered_once_on_leaving() {
    let ends: [Leaving; 2] = [
        (
            "step-down",
            |rig| rig.e.step_down(Some(2)),
            RefusalCode::NotLeader,
        ),
        (
            "stop",
            |rig| rig.e.halt("the test stops it"),
            RefusalCode::Stopped,
        ),
    ];
    for (name, end, code) in ends {
        let mut rig = Rig::new(small(), Mode::Cold);
        let mut parked: Vec<u64> = (0..8).map(|i| cold(&mut rig, i, b"", b"")).collect();
        parked.push(rig.ask(&record(30), Q::Get(R, record(30))));
        rig.quiet();
        assert_eq!(rig.e.stats().parked, 9, "{name}");
        end(&mut rig);
        rig.drain();
        for t in &parked {
            let refusal = rig
                .refusal(*t)
                .unwrap_or_else(|| panic!("{name}: {t} {:?}", rig.out.get(t)));
            assert_eq!(refusal.code, code, "{name}");
        }
        assert_eq!(rig.e.stats().parked, 0, "{name}");
        // Loads handed back after the end answer nothing again: `drain`
        // fails on a second answer.
        for _ in 0..4 {
            rig.e.tick();
            rig.pump();
            rig.drain();
        }
    }

    let mut rig = Rig::new(small(), Mode::Cold);
    let parked: Vec<u64> = (0..8).map(|i| cold(&mut rig, i, b"", b"")).collect();
    rig.quiet();
    assert!(rig.e.close().is_err(), "closed with requests set aside");
    rig.settle();
    assert!(parked.iter().all(|&t| rig.accepted(t)));
    rig.e.close().expect("closes once idle");
}

// ---- timers set aside

fn set_timer(rig: &mut Rig, id: u64, due_secs: u64, key: Vec<u8>) {
    let t = rig.send(
        b"timers",
        Cmd::SetTimer {
            id,
            due: due_secs * SECOND,
            key,
        },
    );
    rig.settle();
    assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
}

/// Commands set aside for their loads wait a minute before they are
/// refused, so that a test may move the clock.
fn patient() -> EngineConfig {
    EngineConfig {
        load_wait_ms: 60_000,
        ..small()
    }
}

/// A timer's command set aside for a load; the timer is cancelled; the load
/// comes in: no record of the timer's command is written.
#[test]
fn timer_cancelled_while_parked_does_not_fire() {
    let mut rig = Rig::new(patient(), Mode::Cold);
    rig.at(1);
    set_timer(&mut rig, 1, 2, record(1));
    rig.at(3);
    rig.quiet();
    assert_eq!(rig.e.stats().parked, 1);
    let t = rig.send(b"timers", Cmd::Cancel(1));
    rig.quiet();
    assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    rig.settle();
    assert_eq!(rig.value(R, &record(1)), None);
    assert_eq!(rig.e.stats().timers, 0);
    rig.same_state();
}

/// The same, with the timer set again under its id for later: the old
/// command is dropped, and the new timer fires at its own time.
#[test]
fn timer_set_again_while_parked_is_kept() {
    let mut rig = Rig::new(patient(), Mode::Cold);
    rig.at(1);
    set_timer(&mut rig, 1, 2, record(1));
    rig.at(3);
    rig.quiet();
    assert_eq!(rig.e.stats().parked, 1);
    let again = Cmd::SetTimer {
        id: 1,
        due: 10 * SECOND,
        key: record(1),
    };
    let t = rig.send(b"timers", again);
    rig.quiet();
    assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    rig.settle();
    assert_eq!(
        rig.value(R, &record(1)),
        None,
        "the old command was decided"
    );
    assert_eq!(rig.e.stats().timers, 1, "the new timer was lost");
    rig.at(11);
    rig.settle();
    assert_eq!(rig.value(R, &record(1)), Some(vec![9]));
    assert_eq!(rig.e.stats().timers, 0);
    rig.same_state();
}

/// The same, with the timer set again for a time already past: it fires
/// once its new command is decided, and the old one never is.
#[test]
fn a_timer_set_again_while_parked_fires_when_due() {
    let mut rig = Rig::new(patient(), Mode::Cold);
    rig.at(1);
    set_timer(&mut rig, 1, 2, record(1));
    rig.at(3);
    rig.quiet();
    assert_eq!(rig.e.stats().parked, 1);
    let again = Cmd::SetTimer {
        id: 1,
        due: 2 * SECOND,
        key: record(1),
    };
    let t = rig.send(b"timers", again);
    rig.quiet();
    assert!(rig.accepted(t), "{:?}", rig.out.get(&t));
    rig.settle();
    assert_eq!(
        rig.value(R, &record(1)),
        Some(vec![9]),
        "fired once, and once only"
    );
    assert_eq!(rig.e.stats().timers, 0);
    rig.same_state();
}

/// A timer's command set aside and 100 timers due after it: all 100 fire
/// while it waits.
#[test]
fn a_parked_timer_does_not_hide_later_timers() {
    let mut rig = Rig::new(patient(), Mode::Cold);
    rig.at(1);
    set_timer(&mut rig, 1, 2, record(1));
    for i in 0..100u32 {
        // A blind timer: its command puts without reading.
        set_timer(&mut rig, 10 + u64::from(i), 3, point(i));
    }
    rig.at(4);
    rig.quiet();
    assert_eq!(rig.e.stats().parked, 1);
    assert_eq!(rig.e.stats().timers_fired, 100);
    rig.settle();
    assert_eq!(rig.e.stats().timers_fired, 101);
    assert_eq!(rig.value(R, &record(1)), Some(vec![9]));
    assert_eq!(rig.value(R, &point(99)), Some(vec![9]));
    rig.same_state();
}

/// A timer's command that cannot be set aside at a bound is dropped and
/// its timer tried again after `timer_retry_ms`, counted; and one set aside
/// when the engine steps down fires on the next engine.
#[test]
fn timer_set_aside_is_not_lost() {
    let mut rig = Rig::new(
        EngineConfig {
            parked_commands_max: 1,
            ..patient()
        },
        Mode::Cold,
    );
    rig.at(1);
    set_timer(&mut rig, 1, 2, record(1));
    let parked = cold(&mut rig, 9, b"", b"");
    rig.quiet();
    rig.at(3);
    rig.quiet();
    assert!(rig.e.stats().timer_retries >= 1, "{:?}", rig.e.stats());
    assert_eq!(rig.e.stats().timers, 1);
    rig.settle();
    assert!(rig.accepted(parked));
    rig.at(4);
    rig.settle();
    assert_eq!(rig.value(R, &record(1)), Some(vec![9]));
    assert_eq!(rig.e.stats().timers, 0);
    rig.same_state();

    // Across a change of view.
    let mut rig = Rig::new(patient(), Mode::Cold);
    rig.at(1);
    set_timer(&mut rig, 2, 2, record(2));
    rig.at(3);
    rig.quiet();
    assert_eq!(rig.e.stats().parked, 1);
    rig.e.step_down(None);
    rig.drain();
    rig.reopen();
    rig.at(4);
    rig.settle();
    assert_eq!(rig.value(R, &record(2)), Some(vec![9]));
    rig.same_state();
}

/// A timer whose command is dropped at a bound 100 times in a row is named
/// by its id, and no longer once it fires.
#[test]
fn a_timer_retried_100_times_in_a_row_is_named() {
    let mut rig = Rig::new(
        EngineConfig {
            parked_commands_max: 1,
            ..patient()
        },
        Mode::Cold,
    );
    rig.at(1);
    set_timer(&mut rig, 4, 2, record(4));
    let parked = cold(&mut rig, 9, b"", b"");
    rig.quiet();
    for ms in 0..2_000 {
        rig.e.set_time(Timestamp(3 * SECOND + ms * 1_000_000));
        rig.e.tick();
        rig.drain();
    }
    let s = rig.e.stats();
    assert!(s.timer_retries >= 100, "{s:?}");
    assert_eq!(s.timers_stuck, 1, "{s:?}");
    assert_eq!(rig.e.stuck_timers(), vec![4]);
    rig.settle();
    assert!(rig.accepted(parked));
    rig.at(6);
    rig.settle();
    assert_eq!(rig.value(R, &record(4)), Some(vec![9]));
    assert!(rig.e.stuck_timers().is_empty());
}

/// The key of a timer whose command breaks a limit of one record.
fn breaking_timer(i: u8) -> Vec<u8> {
    vec![b'f', i]
}

/// A due timer whose command breaks a limit of one record is recorded as
/// fired with nothing else, counted as dropped. Once the engine has taken
/// its state again from the standby the timer is gone, the engine asks for
/// no other copy, the timer due after it fires and the command set aside
/// is answered. Opened again from its log instead, the engine finds the
/// timer gone too.
#[test]
fn a_timer_whose_command_breaks_a_limit_fires_once() {
    for reopen in [false, true] {
        let mut rig = Rig::new(patient(), Mode::Cold);
        rig.at(1);
        set_timer(&mut rig, 1, 2, breaking_timer(1));
        set_timer(&mut rig, 2, 3, point(7));
        let parked = cold(&mut rig, 1, b"", b"");
        rig.quiet();
        assert_eq!(rig.e.stats().parked, 1);
        assert_eq!(rig.e.stats().timers, 2);

        rig.at(4);
        if reopen {
            // The engine goes once the batch with the timer's record is
            // durable, before it is given a copy.
            for _ in 0..1_000 {
                rig.e.tick();
                rig.drain();
                if rig.e.wants_state().is_some() {
                    break;
                }
            }
            assert!(rig.e.wants_state().is_some(), "{:?}", rig.e.stats());
            rig.reopen();
        } else {
            rig.flush_breach();
            assert!(
                rig.out.contains_key(&parked),
                "the command set aside was not answered"
            );
        }
        let s = rig.e.stats();
        if !reopen {
            assert_eq!(
                (s.limit_breaches, s.timers_dropped, s.limit_rebuilds),
                (1, 1, 1),
                "{s:?}"
            );
        }
        for _ in 0..20 {
            rig.turn();
            assert!(rig.e.wants_state().is_none(), "{:?}", rig.e.stats());
        }
        rig.settle();
        let s = rig.e.stats();
        assert_eq!(s.timers, 0, "{s:?}");
        assert_eq!(s.limit_breaches, if reopen { 0 } else { 1 }, "{s:?}");
        assert_eq!(
            rig.value(R, &point(7)),
            Some(vec![9]),
            "the second timer fired"
        );
        assert_eq!(
            rig.value(P, &point(3_010_000)),
            None,
            "nothing of the fill was kept"
        );
        rig.same_state();
    }
}

/// A breaking timer firing inside the 60s overlay breach window takes back
/// only the state (`Wait::State`, not `Wait::Rebuild`), keeps warmed keys
/// resident, holds timers due behind it until the state copy arrives, and
/// leaves every timer applied once across settle and reopen.
#[test]
fn a_timer_whose_command_breaks_a_limit_inside_the_window_copies_only_state_and_releases_timers_behind_it()
 {
    let mut rig = Rig::new(patient(), Mode::Cold);
    rig.at(1);
    let warm_put = rig.send(b"a", Cmd::Put(b"a".to_vec(), b"1".to_vec()));
    rig.settle();
    assert!(rig.accepted(warm_put));
    set_timer(&mut rig, 1, 10, breaking_timer(1));
    set_timer(&mut rig, 2, 10, point(7));
    set_timer(&mut rig, 3, 11, point(8));

    // Open the 60s overlay breach window with an ordinary breaking command.
    let first_break = rig.send(b"b", breaking(0));
    rig.settle();
    too_large(&mut rig, first_break, "entries", limits::RECORD_ENTRIES + 1);
    let s = rig.e.stats();
    assert_eq!((s.limit_breaches, s.limit_rebuilds), (1, 1), "{s:?}");
    let fill_runs_before = rig.app.runs("fill");

    // Re-warm key `a` after the initial rebuild.
    assert_eq!(rig.value(R, b"a"), Some(b"1".to_vec()));

    // Fire breaking timer 1 and due timer 2 together inside the 60s window.
    rig.at(10);
    for _ in 0..1_000 {
        rig.e.tick();
        rig.drain();
        if rig.e.wants_state().is_some() {
            break;
        }
    }
    assert!(rig.e.wants_state().is_some(), "{:?}", rig.e.stats());
    let s = rig.e.stats();
    assert_eq!(
        s.limit_rebuilds, 1,
        "expected Wait::State, not Wait::Rebuild: {s:?}"
    );
    assert_eq!(s.limit_breaches, 2, "{s:?}");
    assert_eq!(s.timers_dropped, 1, "{s:?}");
    assert_eq!(s.timers, 2, "timers 2 and 3 must still be held: {s:?}");

    // Settle through t=10 (timer 2) and t=11 (timer 3); key `a` stays warm.
    let loads_before = rig.e.stats().loads;
    rig.settle();
    assert_eq!(rig.value(R, b"a"), Some(b"1".to_vec()));
    assert_eq!(
        rig.e.stats().loads,
        loads_before,
        "Wait::State must keep warmed table entries resident"
    );
    rig.at(11);
    rig.settle();

    let s = rig.e.stats();
    assert_eq!(s.limit_rebuilds, 1, "{s:?}");
    assert_eq!(s.limit_breaches, 2, "{s:?}");
    assert_eq!(s.timers_dropped, 1, "{s:?}");
    assert_eq!(s.timers, 0, "{s:?}");
    assert_eq!(
        rig.app.runs("fill") - fill_runs_before,
        1,
        "breaking timer 1 must fire once"
    );
    assert_eq!(rig.value(P, &point(3_010_000)), None);
    assert_eq!(rig.value(R, &point(7)), Some(vec![9]));
    assert_eq!(rig.value(R, &point(8)), Some(vec![9]));
    rig.same_state();

    // Reopen from the log: timer 1 does not replay and timers 2 and 3 stay applied once.
    rig.reopen();
    rig.at(12);
    rig.settle();
    let s = rig.e.stats();
    assert_eq!(s.timers, 0, "{s:?}");
    assert_eq!(s.limit_breaches, 0, "{s:?}");
    assert_eq!(rig.value(P, &point(3_010_000)), None);
    assert_eq!(rig.value(R, &point(7)), Some(vec![9]));
    assert_eq!(rig.value(R, &point(8)), Some(vec![9]));
    rig.same_state();
}

// ---- subscribes set aside

/// Where a subscribe waits in its key's chain.
#[derive(Clone, Copy, Debug)]
enum Place {
    /// First, for the rows its `admit` reads.
    First,
    /// First, with a command behind it.
    FirstOfTwo,
    /// Behind a command that waits for its rows.
    Behind,
    /// Between two commands, the first waiting for its rows.
    Between,
    /// Behind a command, with a subscription of the same token in place.
    BehindItsOwn,
}

/// Ticks the engine until it is idle, with what comes out kept in `seen`
/// and the loads it asks for kept back, not run.
fn ticks(rig: &mut Rig, seen: &mut Vec<(u64, Outcome<Shelf>)>) {
    for _ in 0..1_000 {
        rig.e.tick();
        while let Some(item) = rig.e.next_outcome() {
            seen.push(item);
        }
        while let Some(job) = rig.e.next_load() {
            rig.kept.push(job);
        }
        if rig.e.is_idle() {
            return;
        }
    }
    panic!("the engine never became idle: {:?}", rig.e.stats());
}

/// Runs the loads asked and ticks until nothing is set aside.
fn loads_in(rig: &mut Rig, seen: &mut Vec<(u64, Outcome<Shelf>)>) {
    for _ in 0..100 {
        rig.pump();
        ticks(rig, seen);
        if rig.e.stats().parked == 0 {
            return;
        }
    }
    panic!("requests are still set aside: {:?}", rig.e.stats());
}

/// Sends a command routed by `key` that appends `tag` to `record`, and
/// returns its token.
fn append(rig: &mut Rig, key: &[u8], record: Vec<u8>, tag: u8) -> u64 {
    rig.token += 1;
    rig.e
        .command(rig.token, &Caller::key(key), None, Cmd::Append(record, tag));
    rig.token
}

/// A subscribe set aside, for the rows its `admit` reads or behind a
/// command of its key, is ended by an unsubscribe or a drop that comes
/// meanwhile. It is refused `NotFound` at once and never put to `admit`,
/// and the unsubscribe is answered after it; once the rows come in, no
/// subscription is left, and the commands of its chain run.
#[test]
fn an_end_while_a_subscribe_is_set_aside_cancels_it() {
    let places = [
        Place::First,
        Place::FirstOfTwo,
        Place::Behind,
        Place::Between,
        Place::BehindItsOwn,
    ];
    for dropped in [false, true] {
        for place in places {
            let mut rig = Rig::new(patient(), Mode::Cold);
            rig.at(1);
            let key = record(1);
            let sub = 1_000;
            let mut seen = Vec::new();
            let mut commands = Vec::new();
            match place {
                Place::Behind | Place::Between => {
                    commands.push(append(&mut rig, &key, key.clone(), 1));
                }
                Place::BehindItsOwn => {
                    rig.e.subscribe_as(sub, b"alice", &key, None);
                    loads_in(&mut rig, &mut seen);
                    assert!(
                        matches!(seen[..], [(1_000, Outcome::Subscribed { .. })]),
                        "{seen:?}"
                    );
                    assert_eq!(rig.e.stats().subscriptions, 1);
                    // Its own record is in; this one waits for another.
                    commands.push(append(&mut rig, &key, record(2), 1));
                }
                Place::First | Place::FirstOfTwo => {}
            }
            rig.e.subscribe_as(sub, b"alice", &key, None);
            if let Place::FirstOfTwo | Place::Between = place {
                commands.push(append(&mut rig, &key, key.clone(), 2));
            }
            ticks(&mut rig, &mut seen);
            let before = seen.len();
            assert_eq!(before, usize::from(matches!(place, Place::BehindItsOwn)));
            assert_eq!(rig.e.stats().parked, 1 + commands.len(), "{place:?}");

            if dropped {
                assert!(rig.e.drop_subscription(&sub, &key), "{place:?}");
            } else {
                rig.e.unsubscribe(sub, &key);
            }
            ticks(&mut rig, &mut seen);
            let ended = {
                let answers: Vec<&Outcome<Shelf>> = seen[before..]
                    .iter()
                    .filter(|(token, _)| *token == sub)
                    .map(|(_, outcome)| outcome)
                    .collect();
                let refused = matches!(
                    answers.first(),
                    Some(Outcome::Refused(r)) if r.code == RefusalCode::NotFound
                );
                assert!(refused, "{place:?}, drop {dropped}: {answers:?}");
                if dropped {
                    assert_eq!(answers.len(), 1, "{place:?}: {answers:?}");
                } else {
                    assert!(
                        matches!(answers[1..], [Outcome::Unsubscribed]),
                        "{place:?}: {answers:?}"
                    );
                }
                assert_eq!(rig.e.stats().parked, commands.len(), "{place:?}");
                assert_eq!(rig.e.stats().subscriptions, 0, "{place:?}");
                answers.len()
            };

            // The rows come in: what is left of the chain runs, and nothing
            // subscribes.
            loads_in(&mut rig, &mut seen);
            assert_eq!(rig.e.stats().subscriptions, 0, "{place:?}, drop {dropped}");
            for token in &commands {
                assert!(
                    seen.iter()
                        .any(|(t, o)| t == token && matches!(o, Outcome::Accepted { .. })),
                    "{place:?}: {seen:?}"
                );
            }
            let after: Vec<&Outcome<Shelf>> = seen[before..]
                .iter()
                .filter(|(token, _)| *token == sub)
                .map(|(_, outcome)| outcome)
                .collect();
            assert_eq!(after.len(), ended, "{place:?}: {after:?}");
        }
    }
}

// ---- the standby that waits

/// The standby stops applying, so R stays where it is: the engine refuses
/// at `pin_bytes`, each refusal in the call that brings the command, with
/// no run of `decide`; once the standby goes on, commands flow again.
#[test]
fn refuses_when_the_standby_waits() {
    let mut rig = Rig::new(small(), Mode::Cold);
    rig.follows = false;
    let fill = |i: u32| {
        let command = Cmd::Fill {
            from: i * 2_000,
            n: 2_000,
            len: 4_000,
        };
        (b"fill".to_vec(), command)
    };
    assert_eq!(until_refused(&mut rig, "pin_bytes", fill), 2);
    for i in 0..16 {
        let (key, command) = fill(100 + i);
        let runs = rig.app.runs("");
        let t = rig.send(&key, command);
        refused_at(&mut rig, t, "pin_bytes");
        assert_eq!(rig.app.runs(""), runs);
    }
    flows_again(&mut rig, fill);
}

// ---- the standby's store and a start at the head

/// The standby writes through the store it holds, and its snapshot carries
/// the store's checkpoint. An engine opened from that snapshot below the
/// head is brought to the head through the store before it decides, with
/// an empty table and the tables at the head: a single node starts at the
/// head of its log, as a promotion would (DX28066). A copy made for an
/// engine holds the tables at its position, and is not saved.
#[test]
fn a_single_node_starts_at_the_head_through_its_store() {
    let mut rig = Rig::new(small(), Mode::Cold);
    for i in 0..40u32 {
        let key = record(i);
        let t = rig.send(&key, Cmd::Put(key.clone(), vec![i as u8; 3]));
        rig.settle();
        assert!(rig.accepted(t));
    }
    let last = rig.log.last();
    let mid = Lsn(last.0 / 2);
    let mut standby = Core::new(Arc::clone(&rig.app), 0, 1024, 1 << 20);
    let mut reader = rig.log.reader().expect("a reader of the log");
    reader
        .read(Lsn(1), mid.0 as usize, &mut |lsn, payload| {
            standby
                .apply_record(lsn, payload)
                .expect("the standby applies it");
            Ok(())
        })
        .expect("the log reads");
    let mut bytes = Vec::new();
    assert!(standby.snapshot(&mut bytes));
    let restored = Core::restore(Arc::clone(&rig.app), 0, 1024, 1 << 20, mid, &bytes)
        .expect("the snapshot restores with its tables");
    let copy = restored
        .duplicate()
        .expect("copied")
        .expect("the copy holds the tables at its position");
    let version = copy.tables_version().expect("a version");
    assert_eq!(version.position(), mid);
    assert_eq!(
        version.get_in_memory(R, &record(0)).expect("in memory"),
        Some(&[0u8; 3][..])
    );
    assert!(
        !copy.snapshot(&mut Vec::new()),
        "a copy that holds no store is not saved"
    );

    rig.e = E::open(
        Arc::clone(&rig.app),
        (),
        Box::new(rig.log.reopen()),
        Some((mid, &bytes[..])),
        rig.cfg.clone(),
    )
    .expect("the engine opens at the head");
    assert_eq!(rig.e.assigned(), last);
    rig.e.take_version(Arc::clone(&rig.newest));
    rig.kept.clear();
    // Keys written below the snapshot and above it read as written.
    for i in [0, 39] {
        assert_eq!(rig.value(R, &record(i)), Some(vec![i as u8; 3]));
    }
    let key = record(39);
    let t = rig.send(&key, Cmd::Append(key.clone(), 1));
    rig.settle();
    assert!(rig.accepted(t));
    rig.same_state();
}
