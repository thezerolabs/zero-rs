//! Allocation accounting on the partition commit path when a [`WalObserver`] is
//! installed (#278).
//!
//! Committing a batch of `N` records on a warm [`Engine`] with a
//! [`BoundedObserverTap`] shares one refcounted `Bytes` copy of the batch buffer
//! across every record, key, fact slice, and unsealed payload, rather than
//! copying each fact, routing key, and record separately on the partition
//! thread. When the bounded tap is full or lagged, `WalObserver::try_drop_if_full`
//! drops before building or decrypting [`CommittedDelta`], so neither per-record
//! `Vec<Bytes>` headers nor `Sealed` AEAD plaintexts are allocated.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zero_rs_engine::{BoundedObserverTap, Caller, Engine, EngineConfig, Outcome};
use zr_base::alloc::Counting;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Log, LogError, LogReader, Lsn,
    PartitionId, Promise, QueryCtx, Records, Timestamp,
};
use zr_seal::{Algorithm, KeyRing, Sealed};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

#[derive(Copy, Clone, Debug)]
struct EmitCmd {
    fact_count: usize,
}

#[derive(Copy, Clone, Debug)]
struct FixedFact([u8; 32]);

#[derive(Copy, Clone, Debug)]
struct MultiFactApp;

impl App for MultiFactApp {
    type State = u64;
    type Command = EmitCmd;
    type Fact = FixedFact;
    type Reply = u64;
    type Query = ();
    type Answer = u64;
    type Rejection = ();

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        state: &u64,
        cmd: &EmitCmd,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<FixedFact>,
    ) -> Result<u64, ()> {
        for idx in 0..cmd.fact_count {
            let mut buf = [0xA5u8; 32];
            buf[0] = idx as u8;
            facts.push(FixedFact(buf));
        }
        Ok(*state + cmd.fact_count as u64)
    }

    fn apply(&self, state: &mut u64, _fact: &FixedFact, _ctx: &mut ApplyCtx<'_>) {
        *state += 1;
    }

    fn query(&self, state: &u64, (): &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn encode_fact(&self, fact: &FixedFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.0);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<FixedFact>, CodecError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CodecError::new("expected 32-byte fact"))?;
        Ok(DecodeOutcome::Value(FixedFact(arr)))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("expected 8-byte reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }
}

struct NullLog {
    last: u64,
    flying: Option<u64>,
    records: Arc<AtomicU64>,
}

impl NullLog {
    fn new() -> NullLog {
        NullLog {
            last: 0,
            flying: None,
            records: Arc::new(AtomicU64::new(0)),
        }
    }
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
        Lsn::ZERO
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

fn commit_batch<A: App<Command = EmitCmd>>(
    engine: &mut Engine<A, u64, ()>,
    key: &[u8],
    batch_len: usize,
    fact_count: usize,
    now_ns: &mut u64,
) {
    *now_ns += 1_000_000;
    engine.set_time(Timestamp(*now_ns));
    let caller = Caller::key(key);
    for tok in 0..batch_len as u64 {
        engine.command_with(tok, &caller, None, EmitCmd { fact_count }, Promise::Durable);
    }
    for _ in 0..8 {
        engine.tick();
        while let Some((_tok, outcome)) = engine.next_outcome() {
            assert!(matches!(outcome, Outcome::Accepted { .. }));
        }
        if engine.is_idle() {
            return;
        }
    }
    panic!("engine did not settle after batch");
}

#[test]
fn observer_commit_path_shares_batch_bytes_and_skips_delta_allocations_when_lagged() {
    const BATCH: usize = 16;
    const KEY_48: [u8; 48] = [b'k'; 48];

    let cfg = EngineConfig::default();
    let mut engine: Engine<MultiFactApp, u64, ()> = Engine::open(
        Arc::new(MultiFactApp),
        (),
        Box::new(NullLog::new()),
        None,
        cfg.clone(),
    )
    .unwrap();
    let mut now_ns = 1_700_000_000_000_000_000u64;
    // Warm all internal engine buffers without an observer and verify zero warm-path allocations.
    for _ in 0..2 {
        commit_batch(&mut engine, &KEY_48, BATCH, 4, &mut now_ns);
    }
    ALLOCATOR.start_here();
    commit_batch(&mut engine, &KEY_48, BATCH, 4, &mut now_ns);
    let allocs_no_observer = ALLOCATOR.stop();
    assert_eq!(
        allocs_no_observer, 0,
        "warm commit path without observer must perform zero heap allocations"
    );

    let tap = Arc::new(BoundedObserverTap::new(64));
    engine.set_observer(Some(tap.clone()));

    // Warm all internal engine and tap ring buffers.
    for _ in 0..3 {
        commit_batch(&mut engine, &KEY_48, BATCH, 4, &mut now_ns);
        while tap.poll().is_some() {}
    }

    // 1. Measure 16-command batch with 1 fact per command.
    ALLOCATOR.start_here();
    commit_batch(&mut engine, &KEY_48, BATCH, 1, &mut now_ns);
    let allocs_1_fact = ALLOCATOR.stop();
    let mut drained_1 = 0usize;
    while tap.poll().is_some() {
        drained_1 += 1;
    }
    assert_eq!(drained_1, BATCH);

    // 2. Measure 16-command batch with 4 facts per command (64 facts, 2 KiB fact bytes + 768 B keys).
    // Zero-copy slicing into the shared batch `Bytes` means fact bytes, routing keys, and record
    // payloads never allocate separately: 4x more facts allocate the exact same count as 1 fact
    // (`Bytes::copy_from_slice` batch buffer + refcount header <= 2, plus `BATCH` `Vec<Bytes>`
    // headers = 18, vs 112 before #278).
    ALLOCATOR.start_here();
    commit_batch(&mut engine, &KEY_48, BATCH, 4, &mut now_ns);
    let allocs_4_facts = ALLOCATOR.stop();
    let mut drained_4 = 0usize;
    while tap.poll().is_some() {
        drained_4 += 1;
    }
    assert_eq!(drained_4, BATCH);

    assert_eq!(
        allocs_4_facts, allocs_1_fact,
        "multi-fact records must not allocate per fact on the live commit path (1-fact={allocs_1_fact}, 4-fact={allocs_4_facts})"
    );
    assert!(
        allocs_4_facts <= 2 + BATCH as u64,
        "expected at most 1 shared batch Bytes (<= 2 allocs) + {BATCH} Vec<Bytes> allocations, got {allocs_4_facts}"
    );

    // 3. Fill a small tap on a `Sealed<MultiFactApp>` engine so it is lagged, warm the lag entry,
    // and verify that committing a 16-command, 64-fact encrypted batch skips both `Vec<Bytes>`
    // allocation and AEAD decryption on the partition thread (`<= 2` shared batch Bytes allocs).
    let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &[0x33; 32]).unwrap();
    let sealed = Arc::new(Sealed::seeded_by_os(MultiFactApp, ring).unwrap());
    let mut sealed_engine: Engine<Sealed<MultiFactApp>, u64, ()> =
        Engine::open(sealed, (), Box::new(NullLog::new()), None, cfg).unwrap();
    let full_tap = Arc::new(BoundedObserverTap::new(2));
    sealed_engine.set_observer(Some(full_tap.clone()));

    // Warm buffers and latch lag on `full_tap` (do NOT drain `full_tap`).
    for _ in 0..2 {
        commit_batch(&mut sealed_engine, &KEY_48, BATCH, 4, &mut now_ns);
    }
    assert!(full_tap.stats().lagged);

    ALLOCATOR.start_here();
    commit_batch(&mut sealed_engine, &KEY_48, BATCH, 4, &mut now_ns);
    let allocs_sealed_lagged = ALLOCATOR.stop();
    assert!(
        allocs_sealed_lagged <= 2,
        "lagged observer on Sealed<App> must skip delta construction and AEAD decryption on commit path, got {allocs_sealed_lagged} allocations"
    );
}
