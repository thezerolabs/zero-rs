//! Warm table-writing commands allocate zero bytes on the partition thread:
//! no heap allocation and no byte requested across `Put`, `Add`, `Bump`,
//! `Delete`, `DeleteRange`, `CopyTag`, `Five`, and `take_version` at batch
//! sizes `[1, 8, 64]` with `DEPTH = 256`, cycling more than 256 keys through
//! a capacity-256 table cache backed by a pre-allocated `Ring` log and fixed
//! stack keys/values (`Copy`).
//!
//! Uses a per-thread counting global allocator mirroring `command_allocs.rs`,
//! checking its own counter first against a known `Vec::with_capacity(100)`
//! allocation and a cold engine.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, KeyRange, Log, LogError,
    LogReader, Lsn, NotLoaded, PartitionId, QueryCtx, ReadSet, Records, StateVersion, StoreError,
    TableId, TableSpec, Timestamp,
};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
}

struct PerThread;

fn count(size: usize) {
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            ALLOCATIONS.with(|n| n.set(n.get() + 1));
            BYTES.with(|n| n.set(n.get() + size as u64));
        }
    });
}

// SAFETY: every call delegates unchanged to System; thread-local counters never allocate.
unsafe impl GlobalAlloc for PerThread {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: forwarded to System.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: forwarded to System.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        // SAFETY: forwarded to System.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded to System.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: PerThread = PerThread;

fn start() {
    ALLOCATIONS.with(|n| n.set(0));
    BYTES.with(|n| n.set(0));
    COUNTING.with(|on| on.set(true));
}

fn stop() -> (u64, u64) {
    COUNTING.with(|on| on.set(false));
    (ALLOCATIONS.with(Cell::get), BYTES.with(Cell::get))
}

const ITEMS: TableId = TableId(1);
const TAGS: TableId = TableId(2);
const COUNTS: TableId = TableId(3);

const KEY_LEN: usize = 16;
const VAL_LEN: usize = 32;

const RING_SLOTS: usize = 256;
const RING_SLOT_CAP: usize = 512;

const DEPTH: usize = 256;
const KEYS: u64 = 384; // > 256 to exercise clock eviction on capacity-256 table caches
const WARM: u64 = 20_480;
const COUNTED: u64 = 64_000;

fn key_bytes(tag: u8, i: u64) -> [u8; KEY_LEN] {
    let mut out = [0u8; KEY_LEN];
    out[0] = tag;
    out[8..16].copy_from_slice(&i.to_be_bytes());
    out
}

fn val_bytes(i: u64) -> [u8; VAL_LEN] {
    let mut out = [0u8; VAL_LEN];
    out[0..8].copy_from_slice(&i.to_le_bytes());
    out
}

#[derive(Clone, Copy, Debug)]
enum Cmd {
    Put([u8; KEY_LEN], [u8; VAL_LEN]),
    Add([u8; KEY_LEN], i64),
    Bump([u8; KEY_LEN]),
    Delete([u8; KEY_LEN]),
    DeleteRange([u8; KEY_LEN], [u8; KEY_LEN]),
    CopyTag([u8; KEY_LEN], [u8; KEY_LEN]),
    Five([u8; KEY_LEN], [u8; KEY_LEN], [u8; KEY_LEN]),
}

#[derive(Clone, Copy, Debug)]
enum Fact {
    PutItem([u8; KEY_LEN], [u8; VAL_LEN]),
    PutTag([u8; KEY_LEN], [u8; VAL_LEN]),
    AddCount([u8; KEY_LEN], i64),
    DelItem([u8; KEY_LEN]),
    DelRange([u8; KEY_LEN], [u8; KEY_LEN]),
    CopyItemToTag([u8; KEY_LEN], [u8; KEY_LEN]),
}

struct FixedShelf {
    tables: [TableSpec; 3],
}

impl FixedShelf {
    fn new() -> FixedShelf {
        FixedShelf {
            tables: [
                TableSpec::records(ITEMS, "items").read_by_apply(),
                TableSpec::records(TAGS, "tags").point_only(),
                TableSpec::counters(COUNTS, "counts", 1).read_by_apply(),
            ],
        }
    }
}

fn number(v: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    let n = v.len().min(8);
    b[..n].copy_from_slice(&v[..n]);
    u64::from_le_bytes(b)
}

impl App for FixedShelf {
    type Command = Cmd;
    type Query = ();
    type Fact = Fact;
    type Reply = u64;
    type Answer = ();
    type Rejection = &'static str;
    type State = u64;

    fn tables(&self) -> &[TableSpec] {
        &self.tables
    }

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn prefetch(&self, command: &Cmd, _key: &[u8], reads: &mut ReadSet) {
        match command {
            Cmd::Bump(item) => reads.key(ITEMS, item),
            Cmd::Five(item, counter, _) => {
                reads.key(ITEMS, item);
                reads.key(COUNTS, counter);
            }
            _ => {}
        }
    }

    fn apply_reads(&self, fact: &Fact, reads: &mut ReadSet) {
        if let Fact::CopyItemToTag(item, _) = fact {
            reads.key(ITEMS, item);
        }
    }

    fn decide(
        &self,
        _state: &u64,
        command: &Cmd,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<u64, &'static str> {
        let store = ctx.store;
        match *command {
            Cmd::Put(k, v) => {
                facts.push(Fact::PutItem(k, v));
                Ok(0)
            }
            Cmd::Add(c, n) => {
                facts.push(Fact::AddCount(c, n));
                Ok(0)
            }
            Cmd::Bump(item) => {
                let n = match store.get(ITEMS, &item) {
                    Ok(Some(v)) => number(v),
                    Ok(None) => 0,
                    Err(NotLoaded) => return Err("missed"),
                };
                facts.push(Fact::PutItem(item, val_bytes(n.wrapping_add(1))));
                Ok(n)
            }
            Cmd::Delete(item) => {
                facts.push(Fact::DelItem(item));
                Ok(0)
            }
            Cmd::DeleteRange(from, to) => {
                facts.push(Fact::DelRange(from, to));
                Ok(0)
            }
            Cmd::CopyTag(item, tag) => {
                facts.push(Fact::CopyItemToTag(item, tag));
                Ok(0)
            }
            Cmd::Five(item, counter, tag) => {
                let n = match store.get(ITEMS, &item) {
                    Ok(Some(v)) => number(v),
                    Ok(None) => 0,
                    Err(NotLoaded) => return Err("missed"),
                };
                let mut lanes = [0i128; 1];
                if store.count(COUNTS, &counter, &mut lanes).is_err() {
                    return Err("missed");
                }
                facts.push(Fact::PutItem(item, val_bytes(n.wrapping_add(1))));
                facts.push(Fact::AddCount(counter, 1));
                facts.push(Fact::PutTag(tag, val_bytes(n ^ (lanes[0] as u64))));
                Ok(n)
            }
        }
    }

    fn apply(&self, state: &mut u64, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        *state += 1;
        let store = &mut *ctx.store;
        match *fact {
            Fact::PutItem(k, v) => store.put(ITEMS, &k, &v),
            Fact::PutTag(k, v) => store.put(TAGS, &k, &v),
            Fact::AddCount(k, n) => store.add(COUNTS, &k, &[i128::from(n)]),
            Fact::DelItem(k) => store.delete(ITEMS, &k),
            Fact::DelRange(from, to) => store.delete_range(ITEMS, &from, &to),
            Fact::CopyItemToTag(item, tag) => {
                let mut buf = [0u8; VAL_LEN];
                if let Some(seen) = store.named(ITEMS, &item) {
                    let n = seen.len().min(VAL_LEN);
                    buf[..n].copy_from_slice(&seen[..n]);
                }
                store.put(TAGS, &tag, &buf);
            }
        }
    }

    fn query(&self, _state: &u64, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn encode_fact(&self, fact: &Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match *fact {
            Fact::PutItem(k, v) => {
                out.push(1);
                out.extend_from_slice(&k);
                out.extend_from_slice(&v);
            }
            Fact::PutTag(k, v) => {
                out.push(2);
                out.extend_from_slice(&k);
                out.extend_from_slice(&v);
            }
            Fact::AddCount(k, n) => {
                out.push(3);
                out.extend_from_slice(&k);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Fact::DelItem(k) => {
                out.push(4);
                out.extend_from_slice(&k);
            }
            Fact::DelRange(from, to) => {
                out.push(5);
                out.extend_from_slice(&from);
                out.extend_from_slice(&to);
            }
            Fact::CopyItemToTag(item, tag) => {
                out.push(6);
                out.extend_from_slice(&item);
                out.extend_from_slice(&tag);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("empty fact"))?;
        match tag {
            1 if rest.len() == KEY_LEN + VAL_LEN => {
                let mut k = [0u8; KEY_LEN];
                let mut v = [0u8; VAL_LEN];
                k.copy_from_slice(&rest[..KEY_LEN]);
                v.copy_from_slice(&rest[KEY_LEN..]);
                Ok(DecodeOutcome::Value(Fact::PutItem(k, v)))
            }
            2 if rest.len() == KEY_LEN + VAL_LEN => {
                let mut k = [0u8; KEY_LEN];
                let mut v = [0u8; VAL_LEN];
                k.copy_from_slice(&rest[..KEY_LEN]);
                v.copy_from_slice(&rest[KEY_LEN..]);
                Ok(DecodeOutcome::Value(Fact::PutTag(k, v)))
            }
            3 if rest.len() == KEY_LEN + 8 => {
                let mut k = [0u8; KEY_LEN];
                let mut n = [0u8; 8];
                k.copy_from_slice(&rest[..KEY_LEN]);
                n.copy_from_slice(&rest[KEY_LEN..]);
                Ok(DecodeOutcome::Value(Fact::AddCount(
                    k,
                    i64::from_le_bytes(n),
                )))
            }
            4 if rest.len() == KEY_LEN => {
                let mut k = [0u8; KEY_LEN];
                k.copy_from_slice(rest);
                Ok(DecodeOutcome::Value(Fact::DelItem(k)))
            }
            5 if rest.len() == 2 * KEY_LEN => {
                let mut a = [0u8; KEY_LEN];
                let mut b = [0u8; KEY_LEN];
                a.copy_from_slice(&rest[..KEY_LEN]);
                b.copy_from_slice(&rest[KEY_LEN..]);
                Ok(DecodeOutcome::Value(Fact::DelRange(a, b)))
            }
            6 if rest.len() == 2 * KEY_LEN => {
                let mut a = [0u8; KEY_LEN];
                let mut b = [0u8; KEY_LEN];
                a.copy_from_slice(&rest[..KEY_LEN]);
                b.copy_from_slice(&rest[KEY_LEN..]);
                Ok(DecodeOutcome::Value(Fact::CopyItemToTag(a, b)))
            }
            _ => Err(CodecError::new("bad fact")),
        }
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let raw: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad reply len"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(raw)))
    }
}

struct Ring {
    slots: Vec<Vec<u8>>,
    lens: Vec<usize>,
    last: u64,
    flying: Option<u64>,
}

impl Ring {
    fn new() -> Ring {
        Ring {
            slots: (0..RING_SLOTS).map(|_| vec![0u8; RING_SLOT_CAP]).collect(),
            lens: vec![0; RING_SLOTS],
            last: 0,
            flying: None,
        }
    }
}

impl Log for Ring {
    fn last(&self) -> Lsn {
        Lsn(self.last)
    }

    fn first(&self) -> Lsn {
        Lsn(self
            .last
            .saturating_sub(RING_SLOTS as u64)
            .saturating_add(1)
            .max(1))
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.flying.is_some() {
            return Err(LogError::Busy);
        }
        for i in 0..records.len() {
            let rec = records.get(i);
            let slot = ((self.last + 1 + i as u64) as usize) % RING_SLOTS;
            let len = rec.len().min(RING_SLOT_CAP);
            self.slots[slot][..len].copy_from_slice(&rec[..len]);
            self.lens[slot] = len;
        }
        self.last += records.len() as u64;
        self.flying = Some(self.last);
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.flying.take().map(|l| Ok(Lsn(l)))
    }

    fn replay(
        &mut self,
        _from: Lsn,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        Ok(())
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(NullReader))
    }
}

struct NullReader;

impl LogReader for NullReader {
    fn last(&self) -> Lsn {
        Lsn(0)
    }

    fn read(
        &mut self,
        from: Lsn,
        _max: usize,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        Ok(from)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

struct EmptyVersion(Lsn);

impl StateVersion for EmptyVersion {
    fn position(&self) -> Lsn {
        self.0
    }

    fn kept(&self, _older: Lsn) -> u64 {
        0
    }

    fn get_in_memory(&self, _table: TableId, _key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        Ok(None)
    }

    fn get(&self, _table: TableId, _key: &[u8], _out: &mut Vec<u8>) -> Result<bool, StoreError> {
        Ok(false)
    }

    fn range(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _limit: usize,
        _visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, StoreError> {
        Ok(true)
    }
}

#[derive(Clone, Copy)]
enum Arm {
    Put,
    Add,
    Bump,
    Delete,
    DeleteRange,
    CopyTag,
    Five,
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Arm::Put => "Put",
            Arm::Add => "Add",
            Arm::Bump => "Bump",
            Arm::Delete => "Delete",
            Arm::DeleteRange => "DeleteRange",
            Arm::CopyTag => "CopyTag",
            Arm::Five => "Five",
        }
    }

    fn make(self, i: u64) -> ([u8; KEY_LEN], Cmd) {
        let k = i % KEYS;
        let item = key_bytes(b'i', k);
        let tag = key_bytes(b't', k);
        let count = key_bytes(b'c', k);
        let cmd = match self {
            Arm::Put => Cmd::Put(item, val_bytes(i)),
            Arm::Add => Cmd::Add(count, 1),
            Arm::Bump => Cmd::Bump(item),
            Arm::Delete => Cmd::Delete(item),
            Arm::DeleteRange => Cmd::DeleteRange(item, key_bytes(b'i', k + 1)),
            Arm::CopyTag => Cmd::CopyTag(item, tag),
            Arm::Five => Cmd::Five(item, count, tag),
        };
        (item, cmd)
    }
}

fn measure_arm(arm: Arm, batch: usize, warm: u64, counted: u64) -> (u64, u64) {
    // Keep cache compact so >256 keys exercise clock eviction cleanly.
    let cfg = EngineConfig {
        state_table_bytes: 256 * 256,
        ..EngineConfig::default()
    };
    let mut e: Engine<FixedShelf, u64, ()> = Engine::open(
        Arc::new(FixedShelf::new()),
        (),
        Box::new(Ring::new()),
        None,
        cfg,
    )
    .expect("open FixedShelf engine");
    e.set_time(Timestamp(1));

    // Pre-allocate monotonic standby versions outside the measured section so
    // `take_version` unpins ranges/writes cleanly without allocating on the hot path.
    let ver_step: u64 = 512;
    let total_vers = ((warm + counted) / ver_step + 4) as usize;
    let versions: Vec<Arc<dyn StateVersion>> = (1..=total_vers as u64)
        .map(|k| Arc::new(EmptyVersion(Lsn(k * ver_step))) as Arc<dyn StateVersion>)
        .collect();
    let mut ver_idx = 0usize;

    let mut token = 0u64;
    let mut run = |e: &mut Engine<FixedShelf, u64, ()>, total: u64| {
        let mut done = 0u64;
        let mut since_ver = 0u64;
        let mut on_way = 0usize;
        while done < total {
            let target = batch.min(DEPTH).min((total - done) as usize);
            while on_way < target {
                let (key, cmd) = arm.make(token);
                e.command(token, &Caller::key(&key), None, cmd);
                token += 1;
                on_way += 1;
            }
            loop {
                e.tick();
                while let Some(mut job) = e.next_load() {
                    job.run(&*versions[0]);
                    e.loaded(job);
                }
                while let Some((_, outcome)) = e.next_outcome() {
                    if outcome.is_answer() {
                        assert!(
                            matches!(outcome, Outcome::Accepted { .. }),
                            "{} batch {batch}: unexpected outcome {outcome:?}",
                            arm.name()
                        );
                        on_way -= 1;
                        done += 1;
                        since_ver += 1;
                    }
                }
                if since_ver >= ver_step && ver_idx < versions.len() {
                    since_ver = 0;
                    let _ = e.take_version(Arc::clone(&versions[ver_idx]));
                    let _ = e.retired();
                    ver_idx += 1;
                }
                if e.is_idle() && on_way == 0 {
                    break;
                }
            }
        }
        assert_eq!(done, total);
    };

    run(&mut e, warm);
    start();
    run(&mut e, counted);
    stop()
}

#[test]
fn warm_table_commands_allocate_nothing_on_partition_thread() {
    // Self-check 1: counter detects a known 100-byte allocation.
    start();
    drop(std::hint::black_box(Vec::<u8>::with_capacity(100)));
    assert_eq!(stop(), (1, 100), "per-thread counter sees known allocation");

    // Self-check 2: counter detects allocations on a cold engine.
    let cold = measure_arm(Arm::Put, 64, 0, 1_024);
    assert!(
        cold.0 > 0 && cold.1 > 0,
        "cold engine must allocate: {cold:?}"
    );
    println!(
        "table_allocs cold Put batch 64: {} allocs, {} bytes",
        cold.0, cold.1
    );

    let arms = [
        Arm::Put,
        Arm::Add,
        Arm::Bump,
        Arm::Delete,
        Arm::DeleteRange,
        Arm::CopyTag,
        Arm::Five,
    ];
    for batch in [1usize, 8, 64] {
        for arm in arms {
            let (allocs, bytes) = measure_arm(arm, batch, WARM, COUNTED);
            println!(
                "table_allocs {} batch {batch}: {allocs} allocs, {bytes} bytes ({COUNTED} cmds)",
                arm.name()
            );
            assert_eq!(
                (allocs, bytes),
                (0, 0),
                "{} batch {batch}: warm table command must allocate zero bytes",
                arm.name()
            );
        }
    }
}
