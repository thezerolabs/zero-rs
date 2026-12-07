//! What a reply near the engine's bound on a buffer's room costs in
//! allocations: the engine keeps the buffer each reply is encoded into warm,
//! with up to 1 MiB of room from one command to the next, so a run of
//! replies near that bound allocates nothing after the first, and a reply
//! over it costs one allocation and gives its room back to the bound.
//!
//! Each command here has an idempotency key, so its reply is encoded and
//! written into its record. The idempotency table is given 1 KiB, too little
//! to remember any of these replies: it allocates a box for each reply it
//! remembers, and that box is not what these tests count. The log keeps
//! nothing and ends each append at the next poll, and the application
//! decides no facts, so what a command can allocate is in the engine's own
//! buffers.
//!
//! The allocator here counts, on the thread that turned counting on, the
//! calls that ask for memory (an allocation, or a reallocation to a larger
//! size) apart from the reallocations to a smaller size, which give memory
//! back, and keeps the largest size such a shrink left.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Log, LogError,
    LogReader, Lsn, PartitionId, QueryCtx, Records, Timestamp,
};
use zr_seal::envelope::{HEADER_LEN, TAG_LEN};
use zr_seal::{Algorithm, KeyRing, Sealed};

/// The most room the engine keeps in the buffer each reply is encoded into,
/// from one command to the next.
const BOUND: usize = 1 << 20;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static GROWN: Cell<u64> = const { Cell::new(0) };
    static SHRUNK: Cell<u64> = const { Cell::new(0) };
    static SHRUNK_TO: Cell<usize> = const { Cell::new(0) };
}

/// The system allocator, counting on a thread while it counts.
struct PerThread;

fn grown() {
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            GROWN.with(|n| n.set(n.get() + 1));
        }
    });
}

fn shrunk(size: usize) {
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            SHRUNK.with(|n| n.set(n.get() + 1));
            SHRUNK_TO.with(|n| n.set(n.get().max(size)));
        }
    });
}

// SAFETY: every call is passed on to the system allocator unchanged, and the
// counters beside it never allocate.
unsafe impl GlobalAlloc for PerThread {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grown();
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        grown();
        // SAFETY: the caller's guarantees are passed on.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size > layout.size() {
            grown();
        } else {
            shrunk(new_size);
        }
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

/// What was counted: the calls that asked for memory, the reallocations to a
/// smaller size, and the largest size one of those left.
#[derive(Debug, PartialEq, Eq)]
struct Counted {
    grown: u64,
    shrunk: u64,
    shrunk_to: usize,
}

/// Starts counting on this thread, from zero.
fn start() {
    GROWN.with(|n| n.set(0));
    SHRUNK.with(|n| n.set(0));
    SHRUNK_TO.with(|n| n.set(0));
    COUNTING.with(|on| on.set(true));
}

/// Stops counting on this thread, and says what was counted.
fn stop() -> Counted {
    COUNTING.with(|on| on.set(false));
    Counted {
        grown: GROWN.with(Cell::get),
        shrunk: SHRUNK.with(Cell::get),
        shrunk_to: SHRUNK_TO.with(Cell::get),
    }
}

/// An application whose reply to the command `n` is `n` bytes, written in
/// one piece, and which decides no facts.
#[derive(Debug)]
struct Echo;

impl App for Echo {
    type Command = usize;
    type Query = ();
    type Fact = u64;
    type Reply = usize;
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        n: &usize,
        _ctx: &DecideCtx<'_>,
        _facts: &mut Vec<u64>,
    ) -> Result<usize, ()> {
        Ok(*n)
    }

    fn apply(&self, _state: &mut (), _fact: &u64, _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("not eight bytes"))
    }

    fn encode_reply(&self, n: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.resize(out.len() + n, b'r');
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<usize>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.len()))
    }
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

/// An engine of `app` on a [`NullLog`], with an idempotency table too small
/// to remember any reply here, and the log's counters of records and bytes.
fn engine<A: App<Command = usize, Reply = usize>>(
    app: A,
) -> (Engine<A, u64, ()>, Arc<AtomicU64>, Arc<AtomicU64>) {
    let records = Arc::new(AtomicU64::new(0));
    let bytes = Arc::new(AtomicU64::new(0));
    let log = NullLog {
        last: 0,
        flying: None,
        records: Arc::clone(&records),
        bytes: Arc::clone(&bytes),
    };
    let cfg = EngineConfig {
        idem_bytes: 1024,
        ..EngineConfig::default()
    };
    let mut e =
        Engine::open(Arc::new(app), (), Box::new(log), None, cfg).expect("the engine opens");
    e.set_time(Timestamp(1));
    (e, records, bytes)
}

/// Offers the command `n` with the idempotency key `token`, runs the engine
/// until it is idle, and checks that the command was accepted with its
/// reply.
fn command<A: App<Command = usize, Reply = usize>>(
    e: &mut Engine<A, u64, ()>,
    token: u64,
    n: usize,
) {
    e.command(
        token,
        &Caller::key(b"k"),
        Some(IdemKey(u128::from(token))),
        n,
    );
    let mut outcomes = 0;
    loop {
        while let Some((t, outcome)) = e.next_outcome() {
            assert_eq!(t, token);
            match outcome {
                Outcome::Accepted {
                    reply,
                    duplicate: false,
                    ..
                } => assert_eq!(reply, n),
                _ => panic!("command {token} of {n} bytes was not accepted afresh"),
            }
            outcomes += 1;
        }
        if e.is_idle() {
            break;
        }
        e.tick();
    }
    assert_eq!(outcomes, 1, "command {token} has its outcome");
}

/// A run of 100 sealed replies, each between half the bound and the bound
/// as the sealing wrapper writes it, header and tag included, makes no
/// allocation after the first. The first is the longest of the run so that
/// the batch being built has room for every record after it; it leaves the
/// buffer for the reply at the bound, as the sealing wrapper's room for its
/// header and tag takes that buffer over the bound and the engine gives the
/// room over the bound back. A control after the first, keyed replies too
/// long for the idempotency table and far under the bound, shows that the
/// keyed path itself allocates nothing.
#[test]
fn a_run_of_sealed_replies_near_the_bound_allocates_nothing_after_the_first() {
    let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &[0x42; 32]).unwrap();
    let sealed = Sealed::seeded_by_os(Echo, keys).expect("the nonces are seeded");
    let (mut e, records, bytes) = engine(sealed);
    let overhead = HEADER_LEN + TAG_LEN;
    // The sealed lengths: the bound first, then 99 spread over the rest of
    // the range above half the bound.
    let lengths: Vec<usize> = std::iter::once(BOUND)
        .chain(
            (1..100u64)
                .map(|i| BOUND / 2 + 1 + ((i * 2_654_435_761) % (BOUND as u64 / 2)) as usize),
        )
        .collect();
    assert!(lengths.iter().all(|&l| l > BOUND / 2 && l <= BOUND));
    assert_eq!(lengths.iter().max(), Some(&lengths[0]));

    start();
    command(&mut e, 1, lengths[0] - overhead);
    let first = stop();
    println!(
        "alloc count, the first sealed reply of {} bytes: {first:?}",
        lengths[0]
    );

    // The control: one keyed reply of 4 KiB uncounted, then three counted.
    command(&mut e, 1001, 4096);
    for token in 1002..1005 {
        start();
        command(&mut e, token, 4096);
        let counted = stop();
        assert_eq!(
            counted,
            Counted {
                grown: 0,
                shrunk: 0,
                shrunk_to: 0
            },
            "the control: keyed reply {token} of 4096 bytes"
        );
    }

    let (records_before, bytes_before) = (
        records.load(Ordering::Relaxed),
        bytes.load(Ordering::Relaxed),
    );
    for (i, &length) in lengths.iter().enumerate().skip(1) {
        start();
        command(&mut e, i as u64 + 1, length - overhead);
        let counted = stop();
        assert_eq!(
            counted,
            Counted {
                grown: 0,
                shrunk: 0,
                shrunk_to: 0
            },
            "sealed reply {} of {length} bytes",
            i + 1
        );
    }
    // Each of the 99 was written into its record, sealed.
    assert_eq!(records.load(Ordering::Relaxed) - records_before, 99);
    let written = bytes.load(Ordering::Relaxed) - bytes_before;
    let replies: usize = lengths[1..].iter().sum();
    assert!(
        written >= replies as u64,
        "{written} bytes written for {replies} bytes of replies"
    );
}

/// A reply over the bound, from an encoder that writes it in one piece,
/// costs one allocation, as the buffer grows to hold it, and one
/// reallocation that gives the room over the bound back; the reply after it,
/// at the bound, finds its room and allocates nothing.
#[test]
fn a_reply_over_the_bound_costs_one_allocation_and_keeps_the_bound() {
    let (mut e, records, _) = engine(Echo);
    let over = BOUND + BOUND / 2;
    // Warm: the batch being built takes room for a record over the bound,
    // and the buffer for the reply room for one at it.
    command(&mut e, 1, over);
    command(&mut e, 2, BOUND);

    start();
    command(&mut e, 3, over);
    command(&mut e, 4, BOUND);
    let counted = stop();
    println!("alloc count, a reply of {over} bytes then one of {BOUND}: {counted:?}");
    assert_eq!(records.load(Ordering::Relaxed), 4, "each reply was written");
    assert!(
        counted.grown <= 1 && counted.shrunk <= 1 && counted.shrunk_to <= BOUND,
        "a reply over the bound and the one after it cost {counted:?}"
    );
}
