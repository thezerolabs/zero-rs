//! Allocation accounting on the partition commit path when a [`WalObserver`] is
//! installed (#273, #278).
//!
//! Committing a batch of `N` records on a warm [`Engine`] with a
//! [`BoundedObserverTap`] (or [`observer_channel`]) shares one refcounted
//! `Bytes` copy of the batch buffer across every record and pushes raw slices
//! over an exclusive lock-free per-partition SPSC producer, deferring
//! `Vec<Bytes>` construction and `Sealed` AEAD decryption to consumer `poll()`.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use zero_rs_engine::{BoundedObserverTap, Caller, Engine, EngineConfig, Outcome, observer_channel};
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
fn observer_commit_path_performs_zero_per_record_allocations_across_batch_sizes_and_partitions() {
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
    // Warm internal engine buffers without an observer and verify zero warm-path allocations.
    for _ in 0..2 {
        commit_batch(&mut engine, &KEY_48, 64, 4, &mut now_ns);
    }
    ALLOCATOR.start_here();
    commit_batch(&mut engine, &KEY_48, 16, 4, &mut now_ns);
    let allocs_no_observer = ALLOCATOR.stop();
    assert_eq!(
        allocs_no_observer, 0,
        "warm commit path without observer must perform zero heap allocations"
    );

    let tap = Arc::new(BoundedObserverTap::new(256));
    engine.set_observer(Some(tap.clone()));

    // Warm engine, batch-Bytes, and lock-free SPSC ring buffers at max batch size.
    for _ in 0..3 {
        commit_batch(&mut engine, &KEY_48, 64, 4, &mut now_ns);
        while tap.poll().is_some() {}
    }

    // 1. Single-partition: batch sizes 16 and 64 with 1 and 4 facts per record must
    //    allocate at most the single shared batch `Bytes` (`<= 2` allocations total).
    for batch_len in [16usize, 64] {
        for fact_count in [1usize, 4] {
            ALLOCATOR.start_here();
            commit_batch(&mut engine, &KEY_48, batch_len, fact_count, &mut now_ns);
            let allocs = ALLOCATOR.stop();
            let mut drained = 0usize;
            while tap.poll().is_some() {
                drained += 1;
            }
            assert_eq!(drained, batch_len);
            assert!(
                allocs <= 2,
                "expected <= 2 total heap allocations per batch (0 per record) for batch={batch_len}, facts={fact_count}, got {allocs}"
            );
        }
    }

    // 2. Direct `observer_channel` sender installed on Engine shares the same zero
    //    per-record allocation path.
    let (tx, mut rx) = observer_channel(256);
    engine.set_observer_sender(Some(tx));
    for _ in 0..2 {
        commit_batch(&mut engine, &KEY_48, 64, 4, &mut now_ns);
        while rx.poll().is_some() {}
    }
    ALLOCATOR.start_here();
    commit_batch(&mut engine, &KEY_48, 64, 4, &mut now_ns);
    let allocs_channel = ALLOCATOR.stop();
    let mut channel_drained = 0usize;
    while rx.poll().is_some() {
        channel_drained += 1;
    }
    assert_eq!(channel_drained, 64);
    assert!(
        allocs_channel <= 2,
        "observer_channel on Engine must perform <= 2 allocations per batch, got {allocs_channel}"
    );
    engine.set_observer(None);

    // 3. Multi-partition tap with an active concurrent consumer draining other shards.
    let mp_tap = Arc::new(BoundedObserverTap::new(1024));
    let mut engines: Vec<Engine<MultiFactApp, u64, ()>> = (0..4u32)
        .map(|partition| {
            let p_cfg = EngineConfig {
                partition,
                ..cfg.clone()
            };
            let mut e = Engine::open(
                Arc::new(MultiFactApp),
                (),
                Box::new(NullLog::new()),
                None,
                p_cfg,
            )
            .unwrap();
            e.set_observer(Some(mp_tap.clone()));
            e
        })
        .collect();
    for e in &mut engines {
        for _ in 0..2 {
            commit_batch(e, &KEY_48, 64, 4, &mut now_ns);
        }
    }
    while mp_tap.poll().is_some() {}

    let stop = Arc::new(AtomicBool::new(false));
    let consumer_stop = Arc::clone(&stop);
    let consumer_tap = Arc::clone(&mp_tap);
    let consumer_handle = std::thread::spawn(move || {
        let mut seen = 0usize;
        while !consumer_stop.load(Ordering::Acquire) {
            if consumer_tap.poll().is_some() {
                seen += 1;
            } else {
                std::thread::yield_now();
            }
        }
        while consumer_tap.poll().is_some() {
            seen += 1;
        }
        seen
    });

    for batch_len in [16usize, 64] {
        for fact_count in [1usize, 4] {
            for e in &mut engines {
                // Measure on the calling thread only (consumer runs on its own thread).
                ALLOCATOR.start_here();
                commit_batch(e, &KEY_48, batch_len, fact_count, &mut now_ns);
                let allocs = ALLOCATOR.stop();
                assert!(
                    allocs <= 2,
                    "multi-partition commit path with active consumer allocated {allocs} (> 2) for batch={batch_len}, facts={fact_count}"
                );
            }
        }
    }
    stop.store(true, Ordering::Release);
    let mp_seen = consumer_handle.join().unwrap();
    assert_eq!(mp_seen, 4 * (16 + 16 + 64 + 64));

    // 4. `Sealed<MultiFactApp>` with both live and lagged taps skips per-record
    //    `Vec<Bytes>` allocation and AEAD decryption on the commit thread (`<= 2` allocs).
    let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &[0x33; 32]).unwrap();
    let sealed = Arc::new(Sealed::seeded_by_os(MultiFactApp, ring).unwrap());
    let mut sealed_engine: Engine<Sealed<MultiFactApp>, u64, ()> =
        Engine::open(sealed, (), Box::new(NullLog::new()), None, cfg).unwrap();
    let sealed_tap = Arc::new(BoundedObserverTap::new(256));
    sealed_engine.set_observer(Some(sealed_tap.clone()));
    for _ in 0..2 {
        commit_batch(&mut sealed_engine, &KEY_48, 64, 4, &mut now_ns);
        while sealed_tap.poll().is_some() {}
    }
    ALLOCATOR.start_here();
    commit_batch(&mut sealed_engine, &KEY_48, 64, 4, &mut now_ns);
    let allocs_sealed_live = ALLOCATOR.stop();
    let mut sealed_drained = 0usize;
    while sealed_tap.poll().is_some() {
        sealed_drained += 1;
    }
    assert_eq!(sealed_drained, 64);
    assert!(
        allocs_sealed_live <= 2,
        "live observer on Sealed<App> must defer AEAD decryption to consumer poll(), got {allocs_sealed_live} allocations"
    );

    let full_tap = Arc::new(BoundedObserverTap::new(2));
    sealed_engine.set_observer(Some(full_tap.clone()));
    for _ in 0..2 {
        commit_batch(&mut sealed_engine, &KEY_48, 16, 4, &mut now_ns);
    }
    assert!(full_tap.stats().lagged);
    ALLOCATOR.start_here();
    commit_batch(&mut sealed_engine, &KEY_48, 16, 4, &mut now_ns);
    let allocs_sealed_lagged = ALLOCATOR.stop();
    assert!(
        allocs_sealed_lagged <= 2,
        "lagged observer on Sealed<App> must skip delta construction and AEAD decryption on commit path, got {allocs_sealed_lagged} allocations"
    );
}
