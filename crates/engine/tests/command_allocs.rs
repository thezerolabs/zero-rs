//! A warm command allocates nothing on the engine's path: no heap
//! allocation and no byte asked for, from offering the command to taking its
//! outcome, at batches of 1, 8 and 64. The engine runs alone: deposits with
//! no idempotency key, one of 10,000 keys each, offered a batch at a time,
//! the engine ticked until idle and every outcome taken, on a log that keeps
//! nothing and ends each append at the next poll.
//!
//! The engine allocated nothing here either before it encoded each fact into
//! a buffer of its own and wrote each record in place in the batch, so this
//! test shows no allocation taken away: it guards against one added. That it
//! fails when one is added was checked by planting one small allocation
//! where each record is written. It checks its own counter first: a known
//! allocation is counted, and so are a cold engine's.
//!
//! The allocator here counts the bytes each allocation asks for, which the
//! workspace's `Counting` does not: it keeps the bytes in use, which a
//! buffer used again leaves as they were. It counts on the thread that turned
//! counting on, and this file holds one test.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zero_rs_engine::{Caller, Engine, EngineConfig};
use zr_core::{Log, LogError, LogReader, Lsn, Records, Timestamp};
use zr_testkit::ledger::{Command, Ledger};

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
}

/// The system allocator, counting the allocations made on a thread while it
/// counts, and the bytes they ask for; a reallocation counts as one, for its
/// new size.
struct PerThread;

fn count(size: usize) {
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            ALLOCATIONS.with(|n| n.set(n.get() + 1));
            BYTES.with(|n| n.set(n.get() + size as u64));
        }
    });
}

// SAFETY: every call is passed on to the system allocator unchanged, and the
// counters beside it never allocate.
unsafe impl GlobalAlloc for PerThread {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(layout.size());
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size);
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: PerThread = PerThread;

/// Starts counting on this thread, from zero.
fn start() {
    ALLOCATIONS.with(|n| n.set(0));
    BYTES.with(|n| n.set(0));
    COUNTING.with(|on| on.set(true));
}

/// Stops counting on this thread; returns the allocations and their bytes.
fn stop() -> (u64, u64) {
    COUNTING.with(|on| on.set(false));
    (ALLOCATIONS.with(Cell::get), BYTES.with(Cell::get))
}

/// A log that keeps nothing, ends each append at the next poll, and counts
/// the records and their bytes.
struct NullLog {
    last: u64,
    flying: Option<u64>,
    records: Arc<AtomicU64>,
    bytes: Arc<AtomicU64>,
}

impl Log for NullLog {
    fn last(&self) -> Lsn {
        Lsn(self.last)
    }
    fn first(&self) -> Lsn {
        Lsn(1)
    }
    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.flying.is_some() {
            return Err(LogError::Busy);
        }
        self.last += records.len() as u64;
        self.flying = Some(self.last);
        self.records
            .fetch_add(records.len() as u64, Ordering::Relaxed);
        self.bytes
            .fetch_add(records.byte_len() as u64, Ordering::Relaxed);
        Ok(())
    }
    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.flying.take().map(|last| Ok(Lsn(last)))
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

/// Commands warmed up before the count: every key twice.
const WARM: u64 = 20_480;
/// Commands counted at each batch size.
const COUNTED: u64 = 64_000;

/// What `counted` commands offered `batch` at a time cost, after `warm`: the
/// allocations, the bytes they asked for, and the records and their bytes
/// handed to the log.
fn count_at(batch: usize, warm: u64, counted: u64) -> [u64; 4] {
    let records = Arc::new(AtomicU64::new(0));
    let bytes = Arc::new(AtomicU64::new(0));
    let log = NullLog {
        last: 0,
        flying: None,
        records: Arc::clone(&records),
        bytes: Arc::clone(&bytes),
    };
    let mut e: Engine<Ledger, u64, ()> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log),
        None,
        EngineConfig::default(),
    )
    .expect("the engine opens");
    e.set_time(Timestamp(1));
    let keys: Vec<Vec<u8>> = (0..10_000u32).map(|i| i.to_le_bytes().to_vec()).collect();
    let (mut k, mut token) = (0usize, 0u64);
    let mut run = |e: &mut Engine<Ledger, u64, ()>, total: u64| {
        let mut done = 0u64;
        while done < total {
            for _ in 0..batch {
                e.command(token, &Caller::key(&keys[k]), None, Command::Deposit(1));
                token += 1;
                k = (k + 1) % keys.len();
            }
            loop {
                while e.next_outcome().is_some() {
                    done += 1;
                }
                if e.is_idle() {
                    break;
                }
                e.tick();
            }
        }
        assert_eq!(done, total, "every command has its outcome");
    };
    run(&mut e, warm);
    let (records_before, bytes_before) = (
        records.load(Ordering::Relaxed),
        bytes.load(Ordering::Relaxed),
    );
    start();
    run(&mut e, counted);
    let (allocations, asked) = stop();
    [
        allocations,
        asked,
        records.load(Ordering::Relaxed) - records_before,
        bytes.load(Ordering::Relaxed) - bytes_before,
    ]
}

#[test]
fn a_warm_command_allocates_nothing_on_the_engine_path() {
    // The counter counts: one block of 100 bytes is one allocation of 100.
    start();
    drop(std::hint::black_box(Vec::<u8>::with_capacity(100)));
    assert_eq!(stop(), (1, 100), "the counter sees a known allocation");
    // And it sees the engine allocate while it is cold.
    let [cold, _, _, _] = count_at(64, 0, 1_024);
    assert!(
        cold > 0,
        "a cold engine allocates as it takes its first keys"
    );
    println!("alloc count cold, batch 64: {cold} allocations for the first 1024 commands");
    for batch in [1usize, 8, 64] {
        let [allocations, bytes, records, record_bytes] = count_at(batch, WARM, COUNTED);
        println!(
            "alloc count batch {batch}: {allocations} allocations, {bytes} bytes for {COUNTED} commands; \
             {records} records of {record_bytes} bytes"
        );
        assert_eq!(
            records, COUNTED,
            "batch {batch}: each command is one record"
        );
        assert_eq!(
            (allocations, bytes),
            (0, 0),
            "batch {batch}: a warm command allocates nothing, and asks for no bytes"
        );
    }
}
