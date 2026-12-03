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

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, ThreadId};
use std::time::Duration;

use zr_base::Rng;
use zr_core::{
    App, ApplyCtx, CodecError, DecideCtx, KeyRange, Log, LogReader, Lsn, NotLoaded, PartitionId,
    QueryCtx, ReadSet, Refusal, RefusalCode, StateStore, StateVersion, StateWrite, StoreError,
    TableId, TableSpec, counter_add, counter_lanes, hash64, limits,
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
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Fact {
    Put(Vec<u8>, Vec<u8>),
    Del(Vec<u8>),
    Add(Vec<u8>, i128),
    Adds { keys: u32, n: u32 },
    Fill { from: u32, n: u32, len: u32 },
    Copy(Vec<u8>, Vec<u8>),
    Clear { tag: u8, n: u8 },
    Pad(Vec<u8>),
    PutP(Vec<u8>, Vec<u8>),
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
}

impl Shelf {
    fn new() -> Shelf {
        Shelf {
            tables: vec![
                TableSpec::records(R, "records").read_by_apply(),
                TableSpec::records(P, "points").point_only(),
                TableSpec::counters(C, "counts", 1),
            ],
            runs: Mutex::new(HashMap::new()),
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
            Fact::Pad(_) => {}
            Fact::PutP(key, value) => store.put(P, key, value),
        }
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

    fn apply_reads(&self, fact: &Fact, reads: &mut ReadSet) {
        if let Fact::Copy(from, _) = fact {
            reads.key(R, from);
        }
    }

    fn encode_fact(&self, fact: &Fact, out: &mut Vec<u8>) {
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
        }
    }

    fn decode_fact(&self, bytes: &[u8]) -> Result<Fact, CodecError> {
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
            _ => return Err(CodecError::new("an unknown fact")),
        };
        if !c.0.is_empty() {
            return Err(CodecError::new("bytes after a fact"));
        }
        Ok(fact)
    }

    fn encode_reply(&self, _reply: &(), _out: &mut Vec<u8>) {}

    fn decode_reply(&self, _bytes: &[u8]) -> Result<(), CodecError> {
        Ok(())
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
}

impl Rig {
    fn new(cfg: EngineConfig, mode: Mode) -> Rig {
        Rig::open(MemLog::new(), cfg, mode)
    }

    fn open(log: MemLog, cfg: EngineConfig, mode: Mode) -> Rig {
        let app = Arc::new(Shelf::new());
        let e = E::open(Arc::clone(&app), (), Box::new(log.reopen()), None, cfg)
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
        };
        rig.e.take_version(Arc::clone(&rig.newest));
        rig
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

    /// Runs every load asked, on this thread, against the newest version.
    fn pump(&mut self) -> usize {
        let mut n = 0;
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

    /// Turns until nothing is left to do: no request set aside, every
    /// record durable, and applied and published if the standby follows.
    fn settle(&mut self) {
        for _ in 0..100_000 {
            self.turn();
            let caught_up = !self.follows || self.from == self.e.durable().next();
            if self.e.is_idle() && self.e.stats().parked == 0 && caught_up {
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
    let caller = Caller {
        key: &key,
        principal,
        tenant,
    };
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
