//! Context propagation across every `App` codec and snapshot site, end-to-end
//! `Sealed` version-2 operation through the engine and followers, snapshot copy
//! refusal across partitions and positions, and `DecodeOutcome::Erased` handling.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use zr_base::crc32c;
use zr_blob::MemBlobStore;
use zr_core::{
    App, ApplyCtx, BlobRef, BlobStore, CodecCtx, CodecError, Committed, DecideCtx, DecodeOutcome,
    IdemKey, Log, Lsn, PartitionId, Position, Projection, Publish, QueryCtx, RefusalCode, Sink,
    SinkError, SnapshotCtx, Timestamp, ViewBatch,
};
use zr_seal::{Algorithm, KeyRing, Kind, OpeningSink, Sealed};
use zr_store::{MemSnapshotStore, MemViewStore};
use zr_testkit::MemLog;

use zero_rs_engine::{
    BlobPinFollower, BlobPins, Caller, CatchUpFollower, CaughtUp, Core, Delivery, Engine,
    EngineConfig, EngineError, Follower, Outcome, Replica, SharedBlobStore, SharedView,
    SinkFollower, ViewFollower, view_checkpoint, view_get,
};

const KEY_1: [u8; 32] = [0x11; 32];
const KEY_2: [u8; 32] = [0x22; 32];

#[derive(Clone, Debug, PartialEq, Eq)]
enum SiteCall {
    EncodeFact(PartitionId, Vec<u8>, Position),
    DecodeFact(PartitionId, Vec<u8>, Position),
    EncodeReply(PartitionId, Vec<u8>, Position),
    DecodeReply(PartitionId, Vec<u8>, Position),
    Snapshot(PartitionId, Position),
    Restore(PartitionId, Position),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    amount: u64,
    blob: BlobRef,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TrackState {
    partition: PartitionId,
    totals: BTreeMap<Vec<u8>, u64>,
}

/// Application that tracks every `CodecCtx` and `SnapshotCtx` handed to it,
/// names blobs on every fact, publishes every fact, and supports snapshots.
#[derive(Clone, Default)]
struct ContextApp {
    calls: Arc<Mutex<Vec<SiteCall>>>,
}

impl ContextApp {
    fn take_calls(&self) -> Vec<SiteCall> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl App for ContextApp {
    type Command = Entry;
    type Query = ();
    type Fact = Entry;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();
    type State = TrackState;

    const TRACKS_BLOBS: bool = true;

    fn init(&self, partition: PartitionId) -> TrackState {
        TrackState {
            partition,
            totals: BTreeMap::new(),
        }
    }

    fn decide(
        &self,
        state: &TrackState,
        command: &Entry,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Entry>,
    ) -> Result<u64, ()> {
        let next = state.totals.get(ctx.key).copied().unwrap_or(0) + command.amount;
        facts.push(command.clone());
        Ok(next)
    }

    fn apply(&self, state: &mut TrackState, fact: &Entry, ctx: &mut ApplyCtx<'_>) {
        *state.totals.entry(ctx.key.to_vec()).or_default() += fact.amount;
    }

    fn query(&self, state: &TrackState, _query: &(), ctx: &QueryCtx<'_>) -> u64 {
        state.totals.get(ctx.key).copied().unwrap_or(0)
    }

    fn publish(&self, key: &[u8], fact: &Entry, out: &mut Publish<'_>) {
        out.push(key, &fact.amount.to_le_bytes());
    }

    fn blob_refs(&self, fact: &Entry, out: &mut Vec<BlobRef>) {
        out.push(fact.blob);
    }

    fn encode_fact(&self, fact: &Entry, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.calls.lock().unwrap().push(SiteCall::EncodeFact(
            ctx.partition,
            ctx.key.to_vec(),
            ctx.position,
        ));
        out.extend_from_slice(&fact.amount.to_le_bytes());
        out.extend_from_slice(&fact.blob.hash);
        out.extend_from_slice(&fact.blob.len.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Entry>, CodecError> {
        self.calls.lock().unwrap().push(SiteCall::DecodeFact(
            ctx.partition,
            ctx.key.to_vec(),
            ctx.position,
        ));
        if bytes.len() != 48 {
            return Err(CodecError::new("expected 48-byte entry fact"));
        }
        let amount = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let hash: [u8; 32] = bytes[8..40].try_into().unwrap();
        let len = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
        Ok(DecodeOutcome::Value(Entry {
            amount,
            blob: BlobRef { hash, len },
        }))
    }

    fn encode_reply(&self, reply: &u64, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.calls.lock().unwrap().push(SiteCall::EncodeReply(
            ctx.partition,
            ctx.key.to_vec(),
            ctx.position,
        ));
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        self.calls.lock().unwrap().push(SiteCall::DecodeReply(
            ctx.partition,
            ctx.key.to_vec(),
            ctx.position,
        ));
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("expected 8-byte reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn snapshot(&self, state: &TrackState, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push(SiteCall::Snapshot(ctx.partition, ctx.position));
        out.extend_from_slice(&state.partition.to_le_bytes());
        out.extend_from_slice(&(state.totals.len() as u32).to_le_bytes());
        for (k, v) in &state.totals {
            out.extend_from_slice(&(k.len() as u32).to_le_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&v.to_le_bytes());
        }
        true
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<TrackState, CodecError> {
        self.calls
            .lock()
            .unwrap()
            .push(SiteCall::Restore(ctx.partition, ctx.position));
        if bytes.len() < 8 {
            return Err(CodecError::new("truncated snapshot"));
        }
        let partition = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        if partition != ctx.partition {
            return Err(CodecError::new("snapshot partition mismatch"));
        }
        let count = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        let mut at = 8usize;
        let mut totals = BTreeMap::new();
        for _ in 0..count {
            let klen = u32::from_le_bytes(
                bytes
                    .get(at..at + 4)
                    .ok_or_else(|| CodecError::new("truncated key len"))?
                    .try_into()
                    .unwrap(),
            ) as usize;
            at += 4;
            let key = bytes
                .get(at..at + klen)
                .ok_or_else(|| CodecError::new("truncated key"))?
                .to_vec();
            at += klen;
            let val = u64::from_le_bytes(
                bytes
                    .get(at..at + 8)
                    .ok_or_else(|| CodecError::new("truncated value"))?
                    .try_into()
                    .unwrap(),
            );
            at += 8;
            totals.insert(key, val);
        }
        if at != bytes.len() {
            return Err(CodecError::new("trailing snapshot bytes"));
        }
        Ok(TrackState { partition, totals })
    }
}

struct LatestAmount;

impl<A: App<Fact = Entry>> Projection<A> for LatestAmount {
    fn name(&self) -> &str {
        "latest"
    }

    fn project(
        &mut self,
        _lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        fact: &Entry,
        out: &mut ViewBatch,
    ) {
        out.put(key.to_vec(), fact.amount.to_le_bytes().to_vec());
    }
}

type SinkRecord = (PartitionId, Lsn, Vec<u8>, Vec<Vec<u8>>);

#[derive(Clone, Default)]
struct RecordingSink {
    records: Arc<Mutex<Vec<SinkRecord>>>,
}

impl Sink for RecordingSink {
    fn name(&self) -> &str {
        "recording"
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        let recs = self.records.lock().unwrap();
        Ok(recs
            .iter()
            .rev()
            .find(|(p, _, _, _)| *p == partition)
            .map_or(Lsn::ZERO, |(_, lsn, _, _)| *lsn))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut recs = self.records.lock().unwrap();
        for r in batch {
            recs.push((
                r.partition,
                r.lsn,
                r.key.to_vec(),
                r.facts.iter().map(|f| f.to_vec()).collect(),
            ));
        }
        Ok(())
    }
}

fn settle<A: App>(e: &mut Engine<A, u64, ()>) -> Vec<(u64, Outcome<A>)> {
    let mut out = Vec::new();
    for _ in 0..1_000 {
        e.tick();
        while let Some(item) = e.next_outcome() {
            out.push(item);
        }
        if e.is_idle() {
            return out;
        }
    }
    panic!("engine never became idle");
}

fn stage_blob(store: &mut MemBlobStore, payload: &[u8]) -> BlobRef {
    let id = store.begin().unwrap();
    store.write(id, payload).unwrap();
    store.finish_staged(id, Timestamp(10_000)).unwrap()
}

fn shared_blob_store(store: &MemBlobStore) -> SharedBlobStore {
    Arc::new(Mutex::new(Box::new(store.clone()) as Box<dyn BlobStore>))
}

fn patch_zrsnap_partition(mut bytes: Vec<u8>, partition: PartitionId) -> Vec<u8> {
    bytes[8..12].copy_from_slice(&partition.to_le_bytes());
    let end = bytes.len() - 4;
    let crc = crc32c(&bytes[..end]);
    bytes[end..].copy_from_slice(&crc.to_le_bytes());
    bytes
}

fn patch_zrsnap_lsn(mut bytes: Vec<u8>, lsn: u64) -> Vec<u8> {
    bytes[12..20].copy_from_slice(&lsn.to_le_bytes());
    let end = bytes.len() - 4;
    let crc = crc32c(&bytes[..end]);
    bytes[end..].copy_from_slice(&crc.to_le_bytes());
    bytes
}

fn replace_zrsnap_app_bytes(bytes: &[u8], new_app: &[u8]) -> Vec<u8> {
    let old_len = u64::from_le_bytes(bytes[28..36].try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(bytes.len() - old_len + new_app.len());
    out.extend_from_slice(&bytes[..28]);
    out.extend_from_slice(&(new_app.len() as u64).to_le_bytes());
    out.extend_from_slice(new_app);
    out.extend_from_slice(&bytes[36 + old_len..bytes.len() - 4]);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

#[test]
fn every_decode_site_supplies_exact_partition_key_and_position() {
    const PART: PartitionId = 7;

    let app = Arc::new(ContextApp::default());
    let log = MemLog::new();
    let mut blobs = MemBlobStore::new();
    let b1 = stage_blob(&mut blobs, b"blob-one");
    let b2 = stage_blob(&mut blobs, b"blob-two");
    let b3 = stage_blob(&mut blobs, b"blob-three");

    let cfg = EngineConfig {
        partition: PART,
        ..EngineConfig::default()
    };
    let mut e: Engine<ContextApp, u64, ()> = Engine::open(
        Arc::clone(&app),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .unwrap();
    e.set_time(Timestamp(100));

    let items: [(&[u8], IdemKey, Entry); 3] = [
        (
            b"alice",
            IdemKey(1),
            Entry {
                amount: 10,
                blob: b1,
            },
        ),
        (
            b"bob",
            IdemKey(2),
            Entry {
                amount: 20,
                blob: b2,
            },
        ),
        (
            b"carol",
            IdemKey(3),
            Entry {
                amount: 30,
                blob: b3,
            },
        ),
    ];

    for (idx, (key, idem, entry)) in items.iter().enumerate() {
        e.command(
            idx as u64 + 1,
            &Caller::key(key),
            Some(*idem),
            entry.clone(),
        );
        let outs = settle(&mut e);
        assert_eq!(outs.len(), 1);
        assert!(matches!(
            outs[0].1,
            Outcome::Accepted {
                position: Position {
                    partition: PART,
                    lsn,
                },
                duplicate: false,
                ..
            } if lsn == Lsn(idx as u64 + 1)
        ));
    }

    // 1. Live encoding sites (encode_reply + encode_fact) saw exact (PART, key, (PART, lsn)).
    let encode_calls = app.take_calls();
    for (idx, (key, _, _)) in items.iter().enumerate() {
        let pos = Position {
            partition: PART,
            lsn: Lsn(idx as u64 + 1),
        };
        assert!(
            encode_calls.contains(&SiteCall::EncodeReply(PART, key.to_vec(), pos)),
            "missing EncodeReply at {pos:?}: {encode_calls:?}"
        );
        assert!(
            encode_calls.contains(&SiteCall::EncodeFact(PART, key.to_vec(), pos)),
            "missing EncodeFact at {pos:?}: {encode_calls:?}"
        );
    }

    // 2. Engine repeat reply decode site saw exact (PART, key, (PART, lsn)).
    for (idx, (key, idem, entry)) in items.iter().enumerate() {
        e.command(
            100 + idx as u64,
            &Caller::key(key),
            Some(*idem),
            entry.clone(),
        );
        let outs = settle(&mut e);
        assert!(matches!(
            outs[0].1,
            Outcome::Accepted {
                reply,
                position: Position {
                    partition: PART,
                    lsn,
                },
                duplicate: true,
            } if reply == entry.amount && lsn == Lsn(idx as u64 + 1)
        ));
    }
    let repeat_calls = app.take_calls();
    assert_eq!(
        repeat_calls,
        vec![
            SiteCall::DecodeReply(
                PART,
                b"alice".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(1)
                }
            ),
            SiteCall::DecodeReply(
                PART,
                b"bob".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(2)
                }
            ),
            SiteCall::DecodeReply(
                PART,
                b"carol".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(3)
                }
            ),
        ]
    );

    // 3. Standby Replica decode_fact + snapshot sites.
    let snaps = MemSnapshotStore::new();
    let core = Core::new(Arc::clone(&app), PART, cfg.idem_entries, cfg.idem_bytes);
    let mut replica = Replica::new(
        core,
        log.reopen().reader().unwrap(),
        Box::new(snaps.clone()),
        3,
    );
    while replica.step().unwrap() {}
    let replica_calls = app.take_calls();
    assert_eq!(
        replica_calls,
        vec![
            SiteCall::DecodeFact(
                PART,
                b"alice".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(1)
                }
            ),
            SiteCall::DecodeFact(
                PART,
                b"bob".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(2)
                }
            ),
            SiteCall::DecodeFact(
                PART,
                b"carol".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(3)
                }
            ),
            SiteCall::Snapshot(
                PART,
                Position {
                    partition: PART,
                    lsn: Lsn(3)
                }
            ),
        ]
    );

    // 4. Core::restore site.
    let snap_bytes = snaps.get(Lsn(3)).expect("snapshot at lsn 3 saved");
    let restored = Core::restore(
        Arc::clone(&app),
        PART,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(3),
        &snap_bytes,
    )
    .unwrap();
    assert_eq!(restored.applied(), Lsn(3));
    assert_eq!(
        app.take_calls(),
        vec![SiteCall::Restore(
            PART,
            Position {
                partition: PART,
                lsn: Lsn(3),
            }
        )]
    );

    // 5. Cold Engine::open replay (Core::apply_record).
    let _reopened: Engine<ContextApp, u64, ()> =
        Engine::open(Arc::clone(&app), (), Box::new(log.reopen()), None, cfg).unwrap();
    assert_eq!(
        app.take_calls(),
        vec![
            SiteCall::DecodeFact(
                PART,
                b"alice".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(1)
                }
            ),
            SiteCall::DecodeFact(
                PART,
                b"bob".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(2)
                }
            ),
            SiteCall::DecodeFact(
                PART,
                b"carol".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(3)
                }
            ),
        ]
    );

    // 6. ViewFollower decode_fact site.
    let view = SharedView::new(Box::new(MemViewStore::new()));
    let mut vf = ViewFollower::new(
        Arc::clone(&app),
        PART,
        Box::new(LatestAmount),
        view.clone(),
        log.reopen().reader().unwrap(),
    );
    while vf.step().unwrap() {}
    assert_eq!(view_checkpoint(&view), Lsn(3));
    assert_eq!(
        view_get(&view, b"bob").unwrap(),
        Some(20u64.to_le_bytes().to_vec())
    );
    assert_eq!(
        app.take_calls(),
        vec![
            SiteCall::DecodeFact(
                PART,
                b"alice".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(1)
                }
            ),
            SiteCall::DecodeFact(
                PART,
                b"bob".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(2)
                }
            ),
            SiteCall::DecodeFact(
                PART,
                b"carol".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(3)
                }
            ),
        ]
    );

    // 7. CatchUpFollower decode_fact site.
    let mut cf: CatchUpFollower<u64> = CatchUpFollower::new(vec![e.reader().unwrap()]);
    e.subscribe_after(
        900,
        b"bob",
        Position {
            partition: PART,
            lsn: Lsn::ZERO,
        },
    );
    let sub_out = settle(&mut e);
    assert!(
        sub_out
            .iter()
            .any(|(tok, o)| *tok == 900 && matches!(o, Outcome::Subscribed { .. })),
        "expected Subscribed outcome, got {sub_out:?}"
    );
    let mut pushed = Vec::new();
    for _ in 0..100 {
        e.tick();
        while e.next_outcome().is_some() {}
        while let Some(part) = e.take_catch_up() {
            cf.add(part);
        }
        while cf.step(app.as_ref(), &mut |tok, key, place, body| {
            pushed.push((*tok, key.to_vec(), place.lsn(), body.to_vec()));
            Delivery::Taken
        }) {}
        while let Some((id, through, how)) = cf.take_done() {
            assert_eq!(how, CaughtUp::Done);
            e.caught_up(id, through, how);
        }
        if e.is_idle() && cf.is_empty() {
            break;
        }
    }
    assert_eq!(
        pushed,
        vec![(900, b"bob".to_vec(), Lsn(2), 20u64.to_le_bytes().to_vec())]
    );
    assert_eq!(
        app.take_calls(),
        vec![SiteCall::DecodeFact(
            PART,
            b"bob".to_vec(),
            Position {
                partition: PART,
                lsn: Lsn(2),
            }
        )]
    );

    // 8. BlobPinFollower decode_fact site.
    let pins = Arc::new(BlobPins::new(PART + 1));
    let mut pf = BlobPinFollower::new(
        Arc::clone(&app),
        PART,
        shared_blob_store(&blobs),
        log.reopen().reader().unwrap(),
        Arc::clone(&pins),
        log.reopen().first(),
    )
    .unwrap();
    while pf.step().unwrap() {}
    assert!(blobs.staged_blobs().is_empty(), "all 3 blobs pinned");
    assert_eq!(
        app.take_calls(),
        vec![
            SiteCall::DecodeFact(
                PART,
                b"alice".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(1)
                }
            ),
            SiteCall::DecodeFact(
                PART,
                b"bob".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(2)
                }
            ),
            SiteCall::DecodeFact(
                PART,
                b"carol".to_vec(),
                Position {
                    partition: PART,
                    lsn: Lsn(3)
                }
            ),
        ]
    );
}

#[test]
fn sealed_app_end_to_end_across_engine_followers_and_snapshot_copy_refusal() {
    const PART: PartitionId = 5;

    let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_1).unwrap();
    let sealed = Arc::new(Sealed::seeded_by_os(ContextApp::default(), keys.clone()).unwrap());
    let log = MemLog::new();
    let mut blobs = MemBlobStore::new();
    let b1 = stage_blob(&mut blobs, b"sealed-blob-1");
    let b2 = stage_blob(&mut blobs, b"sealed-blob-2");
    let b3 = stage_blob(&mut blobs, b"sealed-blob-3");

    let cfg = EngineConfig {
        partition: PART,
        ..EngineConfig::default()
    };
    let mut e: Engine<Sealed<ContextApp>, u64, ()> = Engine::open(
        Arc::clone(&sealed),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .unwrap();
    e.set_time(Timestamp(500));

    let cmds = [
        (
            b"alice".as_slice(),
            IdemKey(11),
            Entry {
                amount: 5,
                blob: b1,
            },
        ),
        (
            b"bob".as_slice(),
            IdemKey(12),
            Entry {
                amount: 9,
                blob: b2,
            },
        ),
        (
            b"alice".as_slice(),
            IdemKey(13),
            Entry {
                amount: 4,
                blob: b3,
            },
        ),
    ];
    for (idx, (key, idem, entry)) in cmds.iter().enumerate() {
        e.command(
            idx as u64 + 1,
            &Caller::key(key),
            Some(*idem),
            entry.clone(),
        );
        let outs = settle(&mut e);
        assert!(matches!(
            outs[0].1,
            Outcome::Accepted {
                duplicate: false,
                ..
            }
        ));
    }

    // Repeat command 1: sealed v2 reply opens with exact context.
    e.command(
        99,
        &Caller::key(b"alice"),
        Some(IdemKey(11)),
        cmds[0].2.clone(),
    );
    let repeat_out = settle(&mut e);
    assert!(matches!(
        repeat_out[0].1,
        Outcome::Accepted {
            reply: 5,
            duplicate: true,
            ..
        }
    ));

    // Replica builds a real ZRSNAP with a version-2 sealed inner snapshot.
    let snaps = MemSnapshotStore::new();
    let core = Core::new(Arc::clone(&sealed), PART, cfg.idem_entries, cfg.idem_bytes);
    let mut replica = Replica::new(
        core,
        log.reopen().reader().unwrap(),
        Box::new(snaps.clone()),
        3,
    );
    while replica.step().unwrap() {}
    let snap = snaps.get(Lsn(3)).expect("sealed snapshot at lsn 3");

    // Valid restore at (PART, 3) succeeds.
    let restored = Core::restore(
        Arc::clone(&sealed),
        PART,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(3),
        &snap,
    )
    .unwrap();
    assert_eq!(restored.applied(), Lsn(3));

    // Cross-partition copy fails at Sealed's AEAD authentication before reaching
    // the wrapped app's restore, even when outer ZRSNAP partition + CRC are patched.
    let _ = sealed.inner().take_calls();
    let wrong_part = patch_zrsnap_partition(snap.clone(), PART + 1);
    let err = Core::restore(
        Arc::clone(&sealed),
        PART + 1,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(3),
        &wrong_part,
    )
    .err()
    .expect("cross-partition snapshot copy must fail");
    assert!(
        matches!(
            err,
            EngineError::Snapshot(ref msg)
                if msg.contains("sealed bytes failed authentication")
                    && !msg.contains("snapshot partition mismatch")
        ),
        "expected AEAD authentication failure, got {err:?}"
    );
    assert!(
        sealed.inner().take_calls().is_empty(),
        "inner app restore must not be called when AEAD authentication fails"
    );

    // Cross-position copy fails at Sealed's AEAD authentication even when outer
    // ZRSNAP lsn + CRC are patched.
    let wrong_lsn = patch_zrsnap_lsn(snap.clone(), 4);
    let err = Core::restore(
        Arc::clone(&sealed),
        PART,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(4),
        &wrong_lsn,
    )
    .err()
    .expect("cross-position snapshot copy must fail");
    assert!(
        matches!(
            err,
            EngineError::Snapshot(ref msg) if msg.contains("sealed bytes failed authentication")
        ),
        "expected AEAD authentication failure, got {err:?}"
    );
    assert!(
        sealed.inner().take_calls().is_empty(),
        "inner app restore must not be called when AEAD authentication fails"
    );

    // Legacy version-1 inner snapshot inside ZRSNAP still restores cleanly.
    let mut plain_state = TrackState {
        partition: PART,
        totals: BTreeMap::new(),
    };
    plain_state.totals.insert(b"alice".to_vec(), 9);
    plain_state.totals.insert(b"bob".to_vec(), 9);
    let mut plain_snap = Vec::new();
    assert!(sealed.inner().snapshot(
        &plain_state,
        SnapshotCtx::new(
            PART,
            Position {
                partition: PART,
                lsn: Lsn(3)
            }
        ),
        &mut plain_snap,
    ));
    let mut v1_inner = Vec::new();
    sealed
        .seal(Kind::Snapshot, &plain_snap, &mut v1_inner)
        .unwrap();
    let v1_zrsnap = replace_zrsnap_app_bytes(&snap, &v1_inner);
    let restored_v1 = Core::restore(
        Arc::clone(&sealed),
        PART,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(3),
        &v1_zrsnap,
    )
    .unwrap();
    assert_eq!(restored_v1.applied(), Lsn(3));

    // Cold Engine::open replay succeeds over version-2 sealed log records.
    let _reopened: Engine<Sealed<ContextApp>, u64, ()> =
        Engine::open(Arc::clone(&sealed), (), Box::new(log.reopen()), None, cfg).unwrap();

    // ViewFollower succeeds over version-2 sealed log records.
    let view = SharedView::new(Box::new(MemViewStore::new()));
    let mut vf = ViewFollower::new(
        Arc::clone(&sealed),
        PART,
        Box::new(LatestAmount),
        view.clone(),
        log.reopen().reader().unwrap(),
    );
    while vf.step().unwrap() {}
    assert_eq!(view_checkpoint(&view), Lsn(3));
    assert_eq!(
        view_get(&view, b"alice").unwrap(),
        Some(4u64.to_le_bytes().to_vec())
    );

    // CatchUpFollower succeeds over version-2 sealed log records.
    let mut cf: CatchUpFollower<u64> = CatchUpFollower::new(vec![e.reader().unwrap()]);
    e.subscribe_after(
        500,
        b"alice",
        Position {
            partition: PART,
            lsn: Lsn::ZERO,
        },
    );
    let sub_out = settle(&mut e);
    assert!(
        sub_out
            .iter()
            .any(|(tok, o)| *tok == 500 && matches!(o, Outcome::Subscribed { .. })),
        "expected Subscribed outcome, got {sub_out:?}"
    );
    let mut got = Vec::new();
    for _ in 0..100 {
        e.tick();
        while e.next_outcome().is_some() {}
        while let Some(part) = e.take_catch_up() {
            cf.add(part);
        }
        while cf.step(sealed.as_ref(), &mut |_, _, place, body| {
            got.push((
                place.lsn(),
                u64::from_le_bytes(body.as_ref().try_into().unwrap()),
            ));
            Delivery::Taken
        }) {}
        while let Some((id, through, how)) = cf.take_done() {
            assert_eq!(how, CaughtUp::Done);
            e.caught_up(id, through, how);
        }
        if e.is_idle() && cf.is_empty() {
            break;
        }
    }
    assert_eq!(got, vec![(Lsn(1), 5), (Lsn(3), 4)]);

    // BlobPinFollower succeeds and pins all 3 blobs from version-2 sealed facts.
    let pins = Arc::new(BlobPins::new(PART + 1));
    let mut pf = BlobPinFollower::new(
        Arc::clone(&sealed),
        PART,
        shared_blob_store(&blobs),
        log.reopen().reader().unwrap(),
        Arc::clone(&pins),
        log.reopen().first(),
    )
    .unwrap();
    while pf.step().unwrap() {}
    assert!(blobs.staged_blobs().is_empty());

    // SinkFollower wrapping OpeningSink opens all 3 version-2 sealed facts to plaintext.
    let rec = RecordingSink::default();
    let opening = OpeningSink::new(rec.clone(), keys);
    let mut sf = SinkFollower::new(PART, Box::new(opening), log.reopen().reader().unwrap());
    while sf.step().unwrap() {}
    let exported = rec.records.lock().unwrap();
    assert_eq!(exported.len(), 3);
    for (idx, (key, _, entry)) in cmds.iter().enumerate() {
        let mut expected_plain = Vec::new();
        sealed.inner().encode_fact(
            entry,
            &CodecCtx::new(
                PART,
                key,
                Position {
                    partition: PART,
                    lsn: Lsn(idx as u64 + 1),
                },
            ),
            &mut expected_plain,
        );
        assert_eq!(exported[idx].0, PART);
        assert_eq!(exported[idx].1, Lsn(idx as u64 + 1));
        assert_eq!(exported[idx].2, *key);
        assert_eq!(exported[idx].3, vec![expected_plain]);
    }
}

#[test]
fn erased_decode_outcome_produces_structured_engine_errors_at_every_site() {
    const PART: PartitionId = 5;

    let mut ring = KeyRing::new(1, Algorithm::Aes256Gcm, &KEY_1).unwrap();
    let sealed_k1 = Arc::new(Sealed::seeded_by_os(ContextApp::default(), ring.clone()).unwrap());
    let log = MemLog::new();
    let mut blobs = MemBlobStore::new();
    let b1 = stage_blob(&mut blobs, b"erased-blob");

    let cfg = EngineConfig {
        partition: PART,
        ..EngineConfig::default()
    };
    let mut e1: Engine<Sealed<ContextApp>, u64, ()> = Engine::open(
        Arc::clone(&sealed_k1),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .unwrap();
    e1.set_time(Timestamp(10));
    e1.command(
        1,
        &Caller::key(b"alice"),
        Some(IdemKey(77)),
        Entry {
            amount: 15,
            blob: b1,
        },
    );
    let outs = settle(&mut e1);
    assert!(matches!(outs[0].1, Outcome::Accepted { reply: 15, .. }));

    // Rotate to key 2 (keeping key 1) and take a snapshot sealed with key 2
    // whose remembered idempotency entry still holds the key-1 sealed reply.
    ring.rotate(2, Algorithm::ChaCha20Poly1305, &KEY_2).unwrap();
    let sealed_k2 = Arc::new(Sealed::seeded_by_os(ContextApp::default(), ring.clone()).unwrap());
    let snaps = MemSnapshotStore::new();
    let core = Core::new(
        Arc::clone(&sealed_k2),
        PART,
        cfg.idem_entries,
        cfg.idem_bytes,
    );
    let mut replica = Replica::new(
        core,
        log.reopen().reader().unwrap(),
        Box::new(snaps.clone()),
        1,
    );
    while replica.step().unwrap() {}
    let k2_snap = snaps.get(Lsn(1)).expect("key-2 snapshot at lsn 1");

    // Tombstone key 1 at q = (PART, 10) > lsn 1 (valid future erasure: Rule 2 & 3).
    let mut bad_ring = ring.clone();
    let q = Position {
        partition: PART,
        lsn: Lsn(10),
    };
    ring.tombstone(1, q).unwrap();
    let erased_app = Arc::new(Sealed::seeded_by_os(ContextApp::default(), ring).unwrap());

    // 1. Core::apply_record (replay) skips the erased fact (Rule 2), preserves the
    //    idempotency entry, and records pending erasure at q = Lsn(10) (Rule 3).
    let replayed = Engine::<Sealed<ContextApp>, u64, ()>::open(
        Arc::clone(&erased_app),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .expect("valid future erasure skips fact on replay");
    assert_eq!(
        replayed.core().state().totals.get(b"alice".as_slice()),
        None
    );
    assert_eq!(replayed.core().remembered(), 1);
    assert_eq!(replayed.core().pending_erasures().next_due(), Some(Lsn(10)));

    // 2. Engine repeat reply returns Outcome::ReplyErased { position }.
    let mut e2: Engine<Sealed<ContextApp>, u64, ()> = Engine::open(
        Arc::clone(&erased_app),
        (),
        Box::new(log.reopen()),
        Some((Lsn(1), &k2_snap)),
        cfg.clone(),
    )
    .unwrap();
    e2.set_time(Timestamp(20));
    e2.command(
        2,
        &Caller::key(b"alice"),
        Some(IdemKey(77)),
        Entry {
            amount: 15,
            blob: b1,
        },
    );
    let repeat_out = settle(&mut e2);
    assert_eq!(
        repeat_out[0].1,
        Outcome::ReplyErased {
            position: Position {
                partition: PART,
                lsn: Lsn(1),
            },
        }
    );

    // 3. ViewFollower skips the erased fact cleanly without projecting it.
    let view = SharedView::new(Box::new(MemViewStore::new()));
    let mut vf = ViewFollower::new(
        Arc::clone(&erased_app),
        PART,
        Box::new(LatestAmount),
        view.clone(),
        log.reopen().reader().unwrap(),
    );
    while vf.step().unwrap() {}
    // No view changes occurred (the sole fact was erased) and 1 < slack (4096),
    // so the follower advances its read cursor without forcing an empty commit.
    assert_eq!(vf.lag_from(), Lsn(1));
    assert_eq!(view_checkpoint(&view), Lsn::ZERO);
    assert_eq!(view_get(&view, b"alice").unwrap(), None);

    // 4. BlobPinFollower skips the erased fact without pinning its blob.
    let pins = Arc::new(BlobPins::new(PART + 1));
    let mut pf = BlobPinFollower::new(
        Arc::clone(&erased_app),
        PART,
        shared_blob_store(&blobs),
        log.reopen().reader().unwrap(),
        pins,
        log.reopen().first(),
    )
    .unwrap();
    while pf.step().unwrap() {}
    assert_eq!(pf.pinned_to(), Lsn(1));
    assert_eq!(blobs.staged_blobs().len(), 1);

    // 5. CatchUpFollower skips the erased fact and finishes CaughtUp::Done.
    let mut cf: CatchUpFollower<u64> = CatchUpFollower::new(vec![e2.reader().unwrap()]);
    e2.subscribe_after(
        800,
        b"alice",
        Position {
            partition: PART,
            lsn: Lsn::ZERO,
        },
    );
    let sub_out = settle(&mut e2);
    assert!(
        sub_out
            .iter()
            .any(|(tok, o)| *tok == 800 && matches!(o, Outcome::Subscribed { .. })),
        "expected Subscribed outcome, got {sub_out:?}"
    );
    while let Some(part) = e2.take_catch_up() {
        cf.add(part);
    }
    let mut delivered = 0usize;
    while cf.step(erased_app.as_ref(), &mut |_, _, _, _| {
        delivered += 1;
        Delivery::Taken
    }) {}
    assert_eq!(delivered, 0);
    let (_, _, how) = cf.take_done().expect("catch-up finished cleanly");
    assert_eq!(how, CaughtUp::Done);
    assert!(cf.take_damage().is_none());

    // 6. Rule 4: invalid erasure (q <= p, here q == (PART, 1)) stops every site.
    bad_ring
        .tombstone(
            1,
            Position {
                partition: PART,
                lsn: Lsn(1),
            },
        )
        .unwrap();
    let bad_app = Arc::new(Sealed::seeded_by_os(ContextApp::default(), bad_ring).unwrap());
    let err = Engine::<Sealed<ContextApp>, u64, ()>::open(
        Arc::clone(&bad_app),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .err()
    .expect("q <= p must fail replay");
    assert!(
        matches!(err, EngineError::Record { lsn: Lsn(1), .. }),
        "{err:?}"
    );

    let mut e3: Engine<Sealed<ContextApp>, u64, ()> = Engine::open(
        Arc::clone(&bad_app),
        (),
        Box::new(log.reopen()),
        Some((Lsn(1), &k2_snap)),
        cfg,
    )
    .unwrap();
    e3.set_time(Timestamp(20));
    e3.command(
        3,
        &Caller::key(b"alice"),
        Some(IdemKey(77)),
        Entry {
            amount: 15,
            blob: b1,
        },
    );
    let bad_repeat = settle(&mut e3);
    assert!(
        matches!(&bad_repeat[0].1, Outcome::Refused(r) if r.code == RefusalCode::Internal),
        "expected Internal refusal for invalid erasure reply, got {:?}",
        bad_repeat[0].1
    );

    let bad_view = SharedView::new(Box::new(MemViewStore::new()));
    let mut bad_vf = ViewFollower::new(
        Arc::clone(&bad_app),
        PART,
        Box::new(LatestAmount),
        bad_view,
        log.reopen().reader().unwrap(),
    );
    assert!(matches!(
        bad_vf.step().unwrap_err(),
        EngineError::Record { lsn: Lsn(1), .. }
    ));

    let bad_pins = Arc::new(BlobPins::new(PART + 1));
    let mut bad_pf = BlobPinFollower::new(
        Arc::clone(&bad_app),
        PART,
        shared_blob_store(&blobs),
        log.reopen().reader().unwrap(),
        bad_pins,
        log.reopen().first(),
    )
    .unwrap();
    assert!(matches!(
        bad_pf.step().unwrap_err(),
        EngineError::Record { lsn: Lsn(1), .. }
    ));

    let mut bad_cf: CatchUpFollower<u64> = CatchUpFollower::new(vec![e3.reader().unwrap()]);
    e3.subscribe_after(
        801,
        b"alice",
        Position {
            partition: PART,
            lsn: Lsn::ZERO,
        },
    );
    let _ = settle(&mut e3);
    while let Some(part) = e3.take_catch_up() {
        bad_cf.add(part);
    }
    while bad_cf.step(bad_app.as_ref(), &mut |_, _, _, _| Delivery::Taken) {}
    let (_, _, bad_how) = bad_cf.take_done().expect("catch-up stopped on damage");
    assert_eq!(bad_how, CaughtUp::Damaged(Lsn(1)));
    assert!(bad_cf.take_damage().is_some());
}
