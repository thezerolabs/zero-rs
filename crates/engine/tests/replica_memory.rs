//! What a replica keeps in memory between snapshots.
//!
//! This binary counts the bytes in use through its global allocator, so it
//! holds a single test: another running beside it would move the count.

use std::sync::{Arc, Mutex};

use zr_base::alloc::Counting;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Log, Lsn, PartitionId, QueryCtx,
    SnapshotCtx, SnapshotStore, StoreError,
};
use zr_testkit::MemLog;

use zero_rs_engine::{Caller, Core, Engine, EngineConfig, Follower, Replica};

#[global_allocator]
static ALLOCATOR: Counting = Counting::keeping_bytes();

/// The size of the state, and so of each snapshot.
const STATE: usize = 16 << 20;

/// An application whose state is one large buffer. A command sets its first
/// byte.
#[derive(Debug)]
struct Big;

impl App for Big {
    type Command = u8;
    type Query = ();
    type Fact = u8;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = Vec<u8>;

    fn init(&self, _partition: PartitionId) -> Vec<u8> {
        vec![7; STATE]
    }

    fn decide(
        &self,
        _state: &Vec<u8>,
        command: &u8,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u8>,
    ) -> Result<(), ()> {
        facts.push(*command);
        Ok(())
    }

    fn apply(&self, state: &mut Vec<u8>, fact: &u8, _ctx: &mut ApplyCtx<'_>) {
        state[0] = *fact;
    }

    fn query(&self, _state: &Vec<u8>, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn encode_fact(&self, fact: &u8, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.push(*fact);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u8>, CodecError> {
        match bytes {
            [fact] => Ok(DecodeOutcome::Value(*fact)),
            _ => Err(CodecError::new("not one byte")),
        }
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }

    fn snapshot(&self, state: &Vec<u8>, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(state);
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<Vec<u8>, CodecError> {
        Ok(bytes.to_vec())
    }
}

/// A store that keeps only the position and the size of what it is given,
/// so that it holds no copy of its own.
#[derive(Clone, Default)]
struct Sizes(Arc<Mutex<Vec<(Lsn, usize)>>>);

impl SnapshotStore for Sizes {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.lock().unwrap().push((lsn, bytes.len()));
        Ok(())
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        Ok(None)
    }
}

#[test]
fn a_replica_keeps_no_copy_of_its_state_once_a_snapshot_is_saved() {
    let log = MemLog::new();
    let cfg = EngineConfig::default();
    let mut engine: Engine<Big, u64> =
        Engine::open(Arc::new(Big), (), Box::new(log.reopen()), None, cfg.clone()).unwrap();
    let store = Sizes::default();
    let core = Core::new(Arc::new(Big), 0, cfg.idem_entries, cfg.idem_bytes);
    let mut replica = Replica::new(
        core,
        log.reopen().reader().unwrap(),
        Box::new(store.clone()),
        0,
    );

    for round in 1..=3u8 {
        engine.command(u64::from(round), &Caller::key(b"k"), None, round);
        for _ in 0..1000 {
            engine.tick();
            while engine.next_outcome().is_some() {}
            if engine.is_idle() {
                break;
            }
        }
        assert!(engine.is_idle(), "the engine never became idle");
        while replica.step().unwrap() {}
        assert_eq!(replica.core().state()[0], round);

        let before = ALLOCATOR.bytes();
        assert!(replica.save().unwrap());
        let after = ALLOCATOR.bytes();
        assert!(
            after < before + STATE / 4,
            "round {round}: the replica holds {} more bytes after saving a snapshot of {STATE} \
             bytes",
            after.saturating_sub(before)
        );
    }
    let saved = store.0.lock().unwrap();
    assert_eq!(saved.len(), 3);
    assert!(saved.iter().all(|&(_, len)| len > STATE));
    assert_eq!(saved.last().unwrap().0, log.reopen().last());
}
