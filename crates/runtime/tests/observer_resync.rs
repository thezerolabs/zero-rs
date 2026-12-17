//! Integration tests for observer WAL retention clamping, state-version resync
//! recovery after log truncation, and non-wedging skips over erased or
//! undecryptable catch-up records (#285).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use zero_rs_runtime::{
    BoundedObserverTap, DecryptOutcome, DirStorage, Handle, ObserverCatchUp, ObserverCatchUpDriver,
    ObserverConfig, ObserverEvent, ObserverWorker, Outcome, PayloadDecryptor, Runtime, WalObserver,
};
use zr_base::NamespaceId;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, KeyRange, Lsn, PartitionId,
    QueryCtx, SnapshotCtx, TableId, TableSpec,
};
use zr_io::{Faults, SimClock, SimDisk};

const KV_TABLE: TableId = TableId(1);

#[derive(Clone, Debug)]
struct PutCmd {
    value: Vec<u8>,
}

#[derive(Clone, Debug)]
struct PutFact {
    value: Vec<u8>,
}

#[derive(Clone)]
struct TableKvApp {
    specs: Vec<TableSpec>,
}

impl TableKvApp {
    fn new() -> TableKvApp {
        TableKvApp {
            specs: vec![TableSpec::records(KV_TABLE, "kv").read_by_apply()],
        }
    }
}

impl App for TableKvApp {
    type State = BTreeMap<Vec<u8>, Vec<u8>>;
    type Command = PutCmd;
    type Fact = PutFact;
    type Reply = usize;
    type Query = ();
    type Answer = Option<Vec<u8>>;
    type Rejection = &'static str;

    fn tables(&self) -> &[TableSpec] {
        &self.specs
    }

    fn init(&self, _partition: PartitionId) -> Self::State {
        BTreeMap::new()
    }

    fn decide(
        &self,
        _state: &Self::State,
        cmd: &Self::Command,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        facts.push(PutFact {
            value: cmd.value.clone(),
        });
        Ok(cmd.value.len())
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        state.insert(ctx.key.to_vec(), fact.value.clone());
        ctx.store.put(KV_TABLE, ctx.key, &fact.value);
    }

    fn query(&self, state: &Self::State, (): &(), ctx: &QueryCtx<'_>) -> Self::Answer {
        state.get(ctx.key).cloned()
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.value);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        Ok(DecodeOutcome::Value(PutFact {
            value: bytes.to_vec(),
        }))
    }

    fn encode_reply(&self, reply: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&(*reply as u64).to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<usize>, CodecError> {
        if bytes.len() != 8 {
            return Err(CodecError::new("bad reply len"));
        }
        Ok(DecodeOutcome::Value(
            u64::from_le_bytes(bytes.try_into().unwrap()) as usize,
        ))
    }

    fn snapshot(&self, state: &Self::State, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&(state.len() as u32).to_le_bytes());
        for (k, v) in state {
            out.extend_from_slice(&(k.len() as u32).to_le_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&(v.len() as u32).to_le_bytes());
            out.extend_from_slice(v);
        }
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        if bytes.len() < 4 {
            return Err(CodecError::new("short snapshot"));
        }
        let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
        let mut pos = 4usize;
        let mut map = BTreeMap::new();
        for _ in 0..count {
            if pos + 4 > bytes.len() {
                return Err(CodecError::new("short key len"));
            }
            let klen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + klen + 4 > bytes.len() {
                return Err(CodecError::new("short val len"));
            }
            let k = bytes[pos..pos + klen].to_vec();
            pos += klen;
            let vlen = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + vlen > bytes.len() {
                return Err(CodecError::new("short val"));
            }
            let v = bytes[pos..pos + vlen].to_vec();
            pos += vlen;
            map.insert(k, v);
        }
        Ok(map)
    }
}

struct BootstrappingDownstream {
    handle: Handle<TableKvApp>,
    materialized: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    bootstrapped_at: Mutex<Option<u64>>,
    cursors: Mutex<Vec<u64>>,
    resyncs: Mutex<Vec<(u64, u64, Option<u64>)>>,
}

impl WalObserver for BootstrappingDownstream {
    fn on_event(&self, event: ObserverEvent) {
        match event {
            ObserverEvent::Delta(d) => {
                let boot_at = *self
                    .bootstrapped_at
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if boot_at.is_none_or(|sc| d.cursor > sc)
                    && let Some(val) = d.facts.first()
                {
                    self.materialized
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(d.key.to_vec(), val.to_vec());
                }
                self.cursors
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(d.cursor);
            }
            ObserverEvent::ObserverLagged { .. } => {}
            ObserverEvent::ResyncRequired {
                partition,
                missed_from_cursor,
                first_available_cursor,
                state_cursor,
            } => {
                self.resyncs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((missed_from_cursor, first_available_cursor, state_cursor));
                if let Some(version) = self.handle.state_version(partition) {
                    let pos = version.position().0;
                    let mut map = BTreeMap::new();
                    version
                        .range(KV_TABLE, KeyRange::all(), usize::MAX, &mut |k, v| {
                            map.insert(k.to_vec(), v.to_vec());
                        })
                        .expect("bootstrap state_version scan");
                    *self
                        .materialized
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = map;
                    *self
                        .bootstrapped_at
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(pos);
                }
            }
            _ => {}
        }
    }
}

#[test]
fn observer_pin_clamps_wal_release_within_bound_and_resyncs_from_state_version_once_bound_exceeded()
{
    let disk = SimDisk::new(28501, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let tap = Arc::new(BoundedObserverTap::new(2));
    let rt = Runtime::builder(TableKvApp::new())
        .partitions(1)
        .observer(tap.clone())
        .observer_pin_bytes(65_536)
        .storage(DirStorage::new(disk.dir("node")).segment_size(4096))
        .configure(|c| {
            c.snapshot_every = 4;
        })
        .start()
        .unwrap();
    let h = rt.handle();

    let downstream = Arc::new(BootstrappingDownstream {
        handle: h.clone(),
        materialized: Mutex::new(BTreeMap::new()),
        bootstrapped_at: Mutex::new(None),
        cursors: Mutex::new(Vec::new()),
        resyncs: Mutex::new(Vec::new()),
    });
    // Register the driver (and its per-partition ObserverCursorPin) BEFORE stalling.
    let driver = h
        .observer_driver(
            tap.clone(),
            downstream.clone(),
            ObserverConfig {
                catch_up_batch_size: 8,
                poll_interval: Duration::from_millis(2),
                ..ObserverConfig::default()
            },
        )
        .unwrap();

    let mut expected = BTreeMap::new();
    // Phase 1: Commit 10 small records (~2 WAL segments < 16 KiB `observer_pin_bytes`).
    // Even though `snapshot_every = 4` takes snapshots at 4 and 8, the registered
    // observer pin must hold WAL segment 1 from being released!
    for i in 1..=10u64 {
        let key = format!("k-{i:03}");
        let value = vec![(i & 0xff) as u8; 128];
        expected.insert(key.clone().into_bytes(), value.clone());
        assert!(matches!(
            h.command(key, PutCmd { value }).wait(),
            Outcome::Accepted { .. }
        ));
    }
    let settle_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < settle_deadline {
        if rt.health().follower_lag.iter().all(|f| f.records == 0) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        h.log_reader(0).unwrap().first(),
        Some(Lsn(1)),
        "registered observer cursor pin within observer_pin_bytes must clamp WAL release"
    );
    assert!(
        rt.health().view_pin_notes.is_empty(),
        "no observer pin alert should fire while within observer_pin_bytes"
    );

    // Phase 2: Commit 30 larger records (512 bytes each -> > 16 KiB) while the observer
    // remains stalled, exceeding `observer_pin_bytes` so WAL release drops the pin,
    // alerts in `Health::view_pin_notes`, and trims early segments.
    for i in 11..=40u64 {
        let key = format!("k-{i:03}");
        let value = vec![(i & 0xff) as u8; 512];
        expected.insert(key.clone().into_bytes(), value.clone());
        assert!(matches!(
            h.command(key, PutCmd { value }).wait(),
            Outcome::Accepted { .. }
        ));
    }
    let release_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < release_deadline {
        if h.log_reader(0)
            .unwrap()
            .first()
            .is_some_and(|first| first.0 > 3)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        h.log_reader(0)
            .unwrap()
            .first()
            .is_some_and(|first| first.0 > 3),
        "WAL must release past missed_from_cursor=3 once observer_pin_bytes is exceeded"
    );
    let pin_notes = rt.health().view_pin_notes;
    assert!(
        pin_notes.iter().any(|(p, who, note)| *p == 0
            && who == "observer"
            && note.contains("observer_pin_bytes")),
        "expected observer pin drop alert in Health::view_pin_notes, got {pin_notes:?}"
    );

    // Phase 3: Start the ObserverWorker — it must emit ResyncRequired, bootstrap from
    // StateVersion, replay any remaining WAL suffix, and resume live delivery!
    let worker = ObserverWorker::spawn("obs-285-resync", driver).unwrap();

    let catchup_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < catchup_deadline {
        if !downstream.resyncs.lock().unwrap().is_empty()
            && *downstream.materialized.lock().unwrap() == expected
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let resyncs = downstream.resyncs.lock().unwrap().clone();
    assert!(
        !resyncs.is_empty(),
        "expected at least 1 ResyncRequired event: {resyncs:?}"
    );
    assert_eq!(
        resyncs[0].0, 3,
        "first resync must start from missed_from=3: {resyncs:?}"
    );
    for &(missed_from, first_avail, state_cur) in &resyncs {
        assert!(
            first_avail > missed_from,
            "first_avail {first_avail} must exceed missed_from {missed_from}: {resyncs:?}"
        );
        assert!(
            state_cur.is_some_and(|sc| sc + 1 >= first_avail),
            "state_cursor {state_cur:?} must cover released prefix below {first_avail}: {resyncs:?}"
        );
    }
    assert_eq!(*downstream.materialized.lock().unwrap(), expected);

    // Phase 4: Commit live updates (including overwrites) and verify live delivery resumes
    // and the downstream materialized map matches all 42 keys!
    for (key, value) in [
        ("k-002", b"updated-2".to_vec()),
        ("k-041", b"fresh-41".to_vec()),
        ("k-042", b"fresh-42".to_vec()),
    ] {
        expected.insert(key.as_bytes().to_vec(), value.clone());
        assert!(matches!(
            h.command(key, PutCmd { value }).wait(),
            Outcome::Accepted { .. }
        ));
    }

    let live_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < live_deadline {
        if *downstream.materialized.lock().unwrap() == expected
            && rt.health().view_pin_notes.is_empty()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*downstream.materialized.lock().unwrap(), expected);
    assert!(
        rt.health().view_pin_notes.is_empty(),
        "observer pin drop alert must clear once observer resyncs and catches up"
    );

    worker.shutdown();
    rt.shutdown();
}

struct SelectiveDecryptor;

impl PayloadDecryptor for SelectiveDecryptor {
    fn decrypt(
        &self,
        cursor: u64,
        _namespace_id: NamespaceId,
        _key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        if ciphertext.starts_with(b"BAD!") {
            return Err(format!("corrupt ciphertext at cursor {cursor}"));
        }
        Ok(ciphertext.to_vec())
    }

    fn decrypt_outcome(
        &self,
        cursor: u64,
        namespace_id: NamespaceId,
        key: &[u8],
        ciphertext: &[u8],
    ) -> Result<DecryptOutcome, String> {
        if ciphertext.starts_with(b"ZRE1") || ciphertext.starts_with(b"TOMBSTONE:") {
            return Ok(DecryptOutcome::Erased);
        }
        self.decrypt(cursor, namespace_id, key, ciphertext)
            .map(DecryptOutcome::Plaintext)
    }
}

#[derive(Default)]
struct CursorCollector {
    cursors: Mutex<Vec<u64>>,
}

impl WalObserver for CursorCollector {
    fn on_event(&self, event: ObserverEvent) {
        if let ObserverEvent::Delta(d) = event {
            self.cursors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(d.cursor);
        }
    }
}

#[test]
fn observer_catch_up_skips_erased_and_undecryptable_records_without_wedging_worker() {
    let disk = SimDisk::new(28502, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let tap = Arc::new(BoundedObserverTap::new(2));
    let rt = Runtime::builder(TableKvApp::new())
        .partitions(1)
        .observer(tap.clone())
        .storage(DirStorage::new(disk.dir("node")))
        .start()
        .unwrap();
    let h = rt.handle();

    // Commit 8 records overflowing the 2-slot tap (`1, 2` live in ring; `3..=8` caught up):
    // - cursor 4: `ZRE1...` erased fact -> silently skipped
    // - cursor 6: `BAD!...` undecryptable fact -> valid prefix (3, 5) delivered first,
    //   cursor 6 skipped in 1 step with diagnostic recorded in `worker.last_error()`
    // - cursor 7: `TOMBSTONE:...` scope-erased fact -> silently skipped
    // - cursor 8: normal plaintext -> delivered!
    let payloads: [&[u8]; 8] = [
        b"v1",
        b"v2",
        b"v3",
        b"ZRE1erased",
        b"v5",
        b"BAD!cipher",
        b"TOMBSTONE:scope-a",
        b"v8",
    ];
    for (idx, body) in payloads.iter().enumerate() {
        let i = idx + 1;
        assert!(matches!(
            h.command(
                format!("key-{i}"),
                PutCmd {
                    value: body.to_vec()
                }
            )
            .wait(),
            Outcome::Accepted { .. }
        ));
    }

    let reader = h
        .observer_catch_up(0)
        .unwrap()
        .with_decryptor(Arc::new(SelectiveDecryptor));
    let collector = Arc::new(CursorCollector::default());
    let driver = ObserverCatchUpDriver::with_partitions(
        tap.clone(),
        [(0, Box::new(reader) as Box<dyn ObserverCatchUp + Send>)],
        collector.clone(),
        ObserverConfig {
            catch_up_batch_size: 16,
            poll_interval: Duration::from_millis(2),
            ..ObserverConfig::default()
        },
    );
    let worker = ObserverWorker::spawn("obs-285-decrypt", driver).unwrap();

    // Commit live records 9 and 10 and verify catch-up + live delivery complete without wedging.
    let wait_catchup = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_catchup {
        if collector.cursors.lock().unwrap().contains(&8) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    for i in [9u64, 10] {
        assert!(matches!(
            h.command(
                format!("key-{i}"),
                PutCmd {
                    value: format!("v{i}").into_bytes()
                }
            )
            .wait(),
            Outcome::Accepted { .. }
        ));
    }
    let wait_live = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_live {
        if collector.cursors.lock().unwrap().contains(&10) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let err = worker
        .last_error()
        .expect("diagnostic recorded for skipped cursor 6");
    assert!(
        err.contains("corrupt ciphertext at cursor 6"),
        "unexpected worker.last_error(): {err}"
    );
    assert_eq!(
        *collector.cursors.lock().unwrap(),
        vec![1, 2, 3, 5, 8, 9, 10],
        "valid records before and after erased/undecryptable records plus live records must arrive in strict order"
    );

    worker.shutdown();
    rt.shutdown();
}

#[test]
fn live_and_catch_up_deliver_identical_deltas_across_decryptor_system_and_stamp_records() {
    use bytes::Bytes;
    use zero_rs_runtime::{CommittedDelta, StateCatchUpReader, catch_up_all};
    use zr_core::{Promise, Timestamp};
    use zr_engine::{Caller, Engine, EngineConfig};
    use zr_wal::{Wal, WalConfig};

    #[derive(Clone)]
    struct XorMaskedApp(u8);

    impl App for XorMaskedApp {
        type State = Vec<Vec<u8>>;
        type Command = Vec<Vec<u8>>;
        type Fact = Vec<u8>;
        type Reply = usize;
        type Query = ();
        type Answer = usize;
        type Rejection = &'static str;

        fn init(&self, _partition: PartitionId) -> Self::State {
            Vec::new()
        }

        fn decide(
            &self,
            _state: &Self::State,
            cmd: &Self::Command,
            _ctx: &DecideCtx<'_>,
            facts: &mut Vec<Self::Fact>,
        ) -> Result<Self::Reply, Self::Rejection> {
            facts.extend(cmd.iter().cloned());
            Ok(cmd.len())
        }

        fn apply(&self, state: &mut Self::State, fact: &Self::Fact, _ctx: &mut ApplyCtx<'_>) {
            state.push(fact.clone());
        }

        fn query(&self, state: &Self::State, (): &(), _ctx: &QueryCtx<'_>) -> Self::Answer {
            state.len()
        }

        fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend(fact.iter().map(|b| b ^ self.0));
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
            Ok(DecodeOutcome::Value(
                bytes.iter().map(|b| b ^ self.0).collect(),
            ))
        }

        fn encode_reply(&self, reply: &usize, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&(*reply as u64).to_le_bytes());
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            _ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<usize>, CodecError> {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("bad reply len"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(arr) as usize))
        }
    }

    struct XorDecryptor(u8);
    impl PayloadDecryptor for XorDecryptor {
        fn decrypt(
            &self,
            _cursor: u64,
            _namespace_id: NamespaceId,
            _key: &[u8],
            ciphertext: &[u8],
        ) -> Result<Vec<u8>, String> {
            Ok(ciphertext.iter().map(|b| b ^ self.0).collect())
        }
    }

    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(27401, clock.clone());
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let wal = Wal::open(disk.dir("wal"), WalConfig::default()).unwrap();
    let partition: PartitionId = 3;
    let default_ns = NamespaceId::new(99);
    let decryptor: Arc<dyn PayloadDecryptor> = Arc::new(XorDecryptor(0x5A));

    let cfg = EngineConfig {
        partition,
        ..EngineConfig::default()
    };
    let mut engine: Engine<XorMaskedApp, u64, ()> =
        Engine::open(Arc::new(XorMaskedApp(0x5A)), (), Box::new(wal), None, cfg).unwrap();
    let tap = Arc::new(BoundedObserverTap::new(32));
    engine.set_observer(Some(tap.clone()));
    engine.set_observer_decryptor(Some(decryptor.clone()));
    engine.set_observer_default_namespace(default_ns);

    let drive = |engine: &mut Engine<XorMaskedApp, u64, ()>, t_ns: u64| {
        engine.set_time(Timestamp(t_ns));
        for _ in 0..32 {
            engine.tick();
            while engine.next_outcome().is_some() {}
            if engine.is_idle() {
                break;
            }
        }
    };

    // 1. Single-fact command at Lsn(1) (non-enveloped -> exercises fallback HLC node == partition == 3).
    engine.set_time(Timestamp(1_700_000_001_000_000_000));
    engine.command_with(
        1,
        &Caller::key(b"acct-1"),
        None,
        vec![b"deposit:100".to_vec()],
        Promise::Durable,
    );
    drive(&mut engine, 1_700_000_001_000_000_000);

    // 2. System record at Lsn(2) -> omitted by both live and catch-up.
    engine.set_time(Timestamp(1_700_000_002_000_000_000));
    let sys_lsn = engine
        .system(7, &[(b"revoked-token", Timestamp(u64::MAX))])
        .unwrap();
    assert_eq!(sys_lsn, Lsn(2));
    drive(&mut engine, 1_700_000_002_000_000_000);

    // 3. Empty idle stamp record at Lsn(3) -> omitted by both live and catch-up.
    engine.set_time(Timestamp(1_700_000_003_000_000_000));
    let stamp_lsn = engine.stamp().unwrap();
    assert_eq!(stamp_lsn, Lsn(3));
    drive(&mut engine, 1_700_000_003_000_000_000);

    // 4. Multi-fact command at Lsn(4) -> exercises decrypted multi-fact concatenation in `payload`.
    engine.set_time(Timestamp(1_700_000_004_000_000_000));
    engine.command_with(
        2,
        &Caller::key(b"acct-2"),
        None,
        vec![b"debit:40".to_vec(), b"credit:40".to_vec()],
        Promise::Durable,
    );
    drive(&mut engine, 1_700_000_004_000_000_000);

    let mut live_deltas: Vec<CommittedDelta> = Vec::new();
    while let Some(ev) = tap.poll() {
        match ev {
            ObserverEvent::Delta(d) => live_deltas.push(d),
            other => panic!("unexpected live event: {other:?}"),
        }
    }
    assert_eq!(live_deltas.len(), 2);
    assert_eq!(live_deltas[0].cursor, 1);
    assert_eq!(live_deltas[0].hlc_ts.node_id, u64::from(partition));
    assert_eq!(
        live_deltas[0].facts,
        vec![Bytes::from_static(b"deposit:100")]
    );
    assert_eq!(live_deltas[0].payload, Bytes::from_static(b"deposit:100"));
    assert_eq!(live_deltas[1].cursor, 4);
    assert_eq!(
        live_deltas[1].facts,
        vec![
            Bytes::from_static(b"debit:40"),
            Bytes::from_static(b"credit:40"),
        ]
    );
    assert_eq!(
        live_deltas[1].payload,
        Bytes::from_static(b"debit:40credit:40")
    );

    let mut reader = StateCatchUpReader::new(engine.reader().unwrap())
        .with_partition(partition)
        .with_default_namespace(default_ns)
        .with_decryptor(decryptor);
    let mut caught_up_deltas: Vec<CommittedDelta> = Vec::new();
    let next = catch_up_all(&mut reader, 1, Some(4), 16, |d| caught_up_deltas.push(d)).unwrap();
    assert_eq!(next, 5);
    assert_eq!(
        live_deltas, caught_up_deltas,
        "live and caught-up delta streams over the same log range must match identically"
    );
}

#[test]
fn sealed_runtime_observer_delivers_plaintext_facts_across_live_and_catch_up() {
    use zr_core::Position;
    use zr_core::record::RecordView;
    use zr_seal::{Algorithm, KeyRing, Sealed};

    #[derive(Default)]
    struct PlaintextCollector {
        by_key: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
        deltas_seen: Mutex<usize>,
    }

    impl WalObserver for PlaintextCollector {
        fn on_event(&self, event: ObserverEvent) {
            if let ObserverEvent::Delta(d) = event {
                assert_eq!(d.facts.len(), 1, "expected 1 fact per delta");
                assert_eq!(
                    d.payload, d.facts[0],
                    "single-fact decrypted payload must equal plaintext fact bytes"
                );
                let ctx = CodecCtx::new(
                    d.partition,
                    &d.key,
                    Position {
                        partition: d.partition,
                        lsn: Lsn(d.cursor),
                    },
                );
                let decoded = TableKvApp::new()
                    .decode_fact(&d.facts[0], &ctx)
                    .expect("observer fact bytes must decode directly via inner unsealed App");
                let DecodeOutcome::Value(fact) = decoded else {
                    panic!("expected plaintext DecodeOutcome::Value");
                };
                self.by_key
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(d.key.to_vec(), fact.value);
                *self
                    .deltas_seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) += 1;
            }
        }
    }

    let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &[0x42; 32]).unwrap();
    let sealed_app = Sealed::seeded_by_os(TableKvApp::new(), ring).unwrap();
    let tap = Arc::new(BoundedObserverTap::new(4));
    let rt = Runtime::builder(sealed_app)
        .partitions(2)
        .memory()
        .observer(tap.clone())
        .start()
        .unwrap();
    let h = rt.handle();
    let collector = Arc::new(PlaintextCollector::default());
    let mut driver = h
        .observer_driver(
            tap.clone(),
            collector.clone(),
            ObserverConfig {
                ring_capacity: 4,
                catch_up_batch_size: 4,
                ..ObserverConfig::default()
            },
        )
        .unwrap();

    let mut expected = BTreeMap::new();
    // Commit 24 records across 2 partitions while the capacity-4 tap is not being drained,
    // so the first 4 deltas stay in the live ring and the remaining 20 overflow into catch-up.
    for i in 1..=24u64 {
        let key = format!("sealed-key-{i:03}");
        let plain = format!("plaintext-fact-payload-{i:03}").into_bytes();
        expected.insert(key.clone().into_bytes(), plain.clone());
        assert!(matches!(
            h.command(key, PutCmd { value: plain }).wait(),
            Outcome::Accepted { .. }
        ));
    }

    // Verify raw WAL records on disk/memory actually store AEAD-sealed ciphertext, not plaintext!
    let mut raw_checked = 0usize;
    for part in 0..2u32 {
        let mut reader = h.log_reader(part).unwrap();
        let last = reader.last();
        let mut from = Lsn(1);
        while from <= last {
            let next = reader
                .read(from, 65_536, &mut |_lsn, raw_rec| {
                    let view = RecordView::parse(raw_rec).expect("valid raw WAL record");
                    if view.body.is_some()
                        || view.system.is_some()
                        || view.incarnation.is_some()
                        || view.fact_count() == 0
                    {
                        return Ok(());
                    }
                    let expected_plain = expected
                        .get(view.key)
                        .expect("record key must exist in expected map");
                    let raw_fact = view.facts().next().unwrap();
                    assert_ne!(
                        raw_fact,
                        expected_plain.as_slice(),
                        "WAL must store sealed ciphertext, not plaintext"
                    );
                    assert!(
                        raw_fact.len() >= expected_plain.len() + zr_seal::envelope::OVERHEAD,
                        "sealed WAL fact must carry v2 AEAD envelope overhead ({} vs {})",
                        raw_fact.len(),
                        expected_plain.len()
                    );
                    raw_checked += 1;
                    Ok(())
                })
                .unwrap();
            if next <= from {
                break;
            }
            from = next;
        }
    }
    assert_eq!(raw_checked, 24);

    let stats1 = driver.drain_until_idle(128).unwrap();
    assert!(
        stats1.live_deltas > 0,
        "expected live deltas from Sealed<App>, got {stats1:?}"
    );
    assert!(
        stats1.catch_up_deltas > 0 && stats1.lag_events > 0,
        "expected overflow catch-up deltas from Sealed<App>, got {stats1:?}"
    );
    assert_eq!(*collector.by_key.lock().unwrap(), expected);

    // Commit 4 more records after catch-up completes to verify live resumption also delivers plaintext.
    for i in 25..=28u64 {
        let key = format!("sealed-key-{i:03}");
        let plain = format!("plaintext-fact-payload-{i:03}").into_bytes();
        expected.insert(key.clone().into_bytes(), plain.clone());
        assert!(matches!(
            h.command(key, PutCmd { value: plain }).wait(),
            Outcome::Accepted { .. }
        ));
    }
    let stats2 = driver.drain_until_idle(64).unwrap();
    assert_eq!(stats2.live_deltas, 4);
    assert_eq!(*collector.deltas_seen.lock().unwrap(), 28);
    assert_eq!(*collector.by_key.lock().unwrap(), expected);

    rt.shutdown();
}

#[test]
fn sealed_runtime_observer_stalls_past_tap_and_log_trimming_resyncs_from_state_and_recovers_decrypted()
 {
    use zr_core::Position;
    use zr_core::record::RecordView;
    use zr_seal::{Algorithm, KeyRing, KeyRingPayloadDecryptor, Sealed};

    struct SealedBootstrappingDownstream<A: App> {
        handle: zero_rs_runtime::Handle<A>,
        materialized: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
        bootstrapped_at: Mutex<Option<u64>>,
        cursors: Mutex<Vec<u64>>,
        resyncs: Mutex<Vec<(u64, u64, Option<u64>)>>,
    }

    impl<A: App> WalObserver for SealedBootstrappingDownstream<A> {
        fn on_event(&self, event: ObserverEvent) {
            match event {
                ObserverEvent::Delta(d) => {
                    let ctx = CodecCtx::new(
                        d.partition,
                        &d.key,
                        Position {
                            partition: d.partition,
                            lsn: Lsn(d.cursor),
                        },
                    );
                    let decoded = TableKvApp::new()
                        .decode_fact(&d.facts[0], &ctx)
                        .expect("delta fact must already be decrypted plaintext");
                    let DecodeOutcome::Value(fact) = decoded else {
                        panic!("expected plaintext DecodeOutcome::Value");
                    };
                    let boot_at = *self
                        .bootstrapped_at
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if boot_at.is_none_or(|sc| d.cursor > sc) {
                        self.materialized
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(d.key.to_vec(), fact.value);
                    }
                    self.cursors
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(d.cursor);
                }
                ObserverEvent::ResyncRequired {
                    partition,
                    missed_from_cursor,
                    first_available_cursor,
                    state_cursor,
                } => {
                    self.resyncs
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push((missed_from_cursor, first_available_cursor, state_cursor));
                    if let Some(version) = self.handle.state_version(partition) {
                        let pos = version.position().0;
                        let mut map = BTreeMap::new();
                        version
                            .range(KV_TABLE, KeyRange::all(), usize::MAX, &mut |k, v| {
                                map.insert(k.to_vec(), v.to_vec());
                            })
                            .expect("bootstrap state_version scan on Sealed<TableKvApp>");
                        *self
                            .materialized
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = map;
                        *self
                            .bootstrapped_at
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(pos);
                    }
                }
                _ => {}
            }
        }
    }

    let disk = SimDisk::new(27701, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &[0x7A; 32]).unwrap();
    let decryptor_ring = KeyRing::new(1, Algorithm::Aes256Gcm, &[0x7A; 32]).unwrap();
    let decryptor = Arc::new(KeyRingPayloadDecryptor::for_partition(decryptor_ring, 0));
    let sealed_app = Sealed::seeded_by_os(TableKvApp::new(), ring).unwrap();

    let tap = Arc::new(BoundedObserverTap::new(2));
    let rt = Runtime::builder(sealed_app)
        .partitions(1)
        .observer(tap.clone())
        .observer_decryptor(decryptor)
        .observer_pin_bytes(16_384)
        .storage(DirStorage::new(disk.dir("sealed-node")).segment_size(4096))
        .configure(|c| {
            c.snapshot_every = 4;
        })
        .start()
        .unwrap();
    let h = rt.handle();

    let downstream = Arc::new(SealedBootstrappingDownstream {
        handle: h.clone(),
        materialized: Mutex::new(BTreeMap::new()),
        bootstrapped_at: Mutex::new(None),
        cursors: Mutex::new(Vec::new()),
        resyncs: Mutex::new(Vec::new()),
    });

    // Register per-partition catch-up reader + pin BEFORE stalling, without spawning
    // the worker yet, so the tap overflows AND WAL segment release trims past cursor 3.
    let driver = rt
        .observer_driver(
            tap.clone(),
            downstream.clone(),
            ObserverConfig {
                ring_capacity: 2,
                catch_up_batch_size: 8,
                poll_interval: Duration::from_millis(2),
                ..ObserverConfig::default()
            },
        )
        .unwrap();

    let mut expected = BTreeMap::new();
    for i in 1..=40u64 {
        let key = format!("sk-{i:03}");
        let value = vec![(i & 0xff) as u8; 512];
        expected.insert(key.clone().into_bytes(), value.clone());
        assert!(matches!(
            h.command(key, PutCmd { value }).wait(),
            Outcome::Accepted { .. }
        ));
    }

    let release_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < release_deadline {
        if rt
            .log_reader(0)
            .unwrap()
            .first()
            .is_some_and(|first| first.0 > 3)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let first_retained = rt.log_reader(0).unwrap().first().unwrap();
    assert!(
        first_retained.0 > 3,
        "WAL must trim past missed_from_cursor=3 once observer_pin_bytes is exceeded (first={first_retained})"
    );

    // Confirm retained WAL records on disk are AEAD-sealed ciphertext.
    // Retry if a concurrent WAL segment trim advances `first()` between
    // `first()` and `read()`.
    let mut raw_reader = rt.log_reader(0).unwrap();
    let mut saw_sealed_record = false;
    for _ in 0..8 {
        let first_now = raw_reader.first().unwrap();
        assert!(
            first_now.0 > 3,
            "WAL must trim past missed_from_cursor=3 once observer_pin_bytes is exceeded (first={first_now})"
        );
        match raw_reader.read(first_now, 65_536, &mut |_lsn, raw_rec| {
            let view = RecordView::parse(raw_rec).unwrap();
            if view.fact_count() > 0 {
                let raw_fact = view.facts().next().unwrap();
                let plain = expected.get(view.key).unwrap();
                assert_ne!(raw_fact, plain.as_slice());
                saw_sealed_record = true;
            }
            Ok(())
        }) {
            Ok(_) => break,
            Err(zr_core::LogError::OutOfRange(_)) => continue,
            Err(err) => panic!("unexpected WAL read error: {err}"),
        }
    }
    assert!(saw_sealed_record);

    // Spawn worker to recover across StateVersion bootstrap + KeyRingPayloadDecryptor WAL tail replay.
    let worker = ObserverWorker::spawn("obs-277-sealed", driver).unwrap();
    let catchup_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < catchup_deadline {
        if !downstream.resyncs.lock().unwrap().is_empty()
            && *downstream.materialized.lock().unwrap() == expected
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !downstream.resyncs.lock().unwrap().is_empty(),
        "expected ResyncRequired after WAL trimming"
    );
    assert_eq!(*downstream.materialized.lock().unwrap(), expected);

    // Commit live updates (including an overwrite of a trimmed key) and verify decrypted live delivery
    // with strictly increasing cursors (no duplicate delivery).
    for (key, value) in [
        ("sk-002", b"overwritten-2".to_vec()),
        ("sk-041", b"live-41".to_vec()),
        ("sk-042", b"live-42".to_vec()),
    ] {
        expected.insert(key.as_bytes().to_vec(), value.clone());
        assert!(matches!(
            h.command(key, PutCmd { value }).wait(),
            Outcome::Accepted { .. }
        ));
    }
    let live_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < live_deadline {
        if *downstream.materialized.lock().unwrap() == expected {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*downstream.materialized.lock().unwrap(), expected);

    let cursors = downstream.cursors.lock().unwrap().clone();
    for pair in cursors.windows(2) {
        assert!(
            pair[0] < pair[1],
            "delivered cursors must be strictly increasing without duplicates: {cursors:?}"
        );
    }

    worker.shutdown();
    rt.shutdown();

    // Also exercise Builder::observer_worker as an owned product ObserverWorker path.
    #[derive(Default)]
    struct OwnedWorkerCollector(Mutex<BTreeMap<Vec<u8>, Vec<u8>>>);
    impl WalObserver for OwnedWorkerCollector {
        fn on_event(&self, event: ObserverEvent) {
            if let ObserverEvent::Delta(d) = event {
                let ctx = CodecCtx::new(
                    d.partition,
                    &d.key,
                    Position {
                        partition: d.partition,
                        lsn: Lsn(d.cursor),
                    },
                );
                let DecodeOutcome::Value(fact) =
                    TableKvApp::new().decode_fact(&d.facts[0], &ctx).unwrap()
                else {
                    panic!("expected plaintext fact");
                };
                self.0.lock().unwrap().insert(d.key.to_vec(), fact.value);
            }
        }
    }

    let owned_collector = Arc::new(OwnedWorkerCollector::default());
    let ring2 = KeyRing::new(1, Algorithm::Aes256Gcm, &[0x5B; 32]).unwrap();
    let rt2 = Runtime::builder(Sealed::seeded_by_os(TableKvApp::new(), ring2).unwrap())
        .partitions(2)
        .memory()
        .observer_worker(
            owned_collector.clone(),
            ObserverConfig {
                ring_capacity: 2,
                catch_up_batch_size: 4,
                poll_interval: Duration::from_millis(2),
                ..ObserverConfig::default()
            },
        )
        .start()
        .unwrap();
    let mut expected2 = BTreeMap::new();
    for i in 1..=16u64 {
        let key = format!("ow-{i:02}");
        let value = format!("val-{i:02}").into_bytes();
        expected2.insert(key.clone().into_bytes(), value.clone());
        assert!(matches!(
            rt2.handle().command(key, PutCmd { value }).wait(),
            Outcome::Accepted { .. }
        ));
    }
    let ow_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < ow_deadline {
        if *owned_collector.0.lock().unwrap() == expected2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*owned_collector.0.lock().unwrap(), expected2);
    rt2.shutdown();
}

#[test]
fn causal_envelopes_persist_across_restart_past_4096_commands_and_match_live_and_caught_up_deltas()
{
    use zero_rs_runtime::{CausalCommand, CausalEnvelope, CommittedDelta, EdgeEvent, Origin};
    use zr_base::{HlcTimestamp, NamespaceId, NodeId};
    use zr_engine::{Caller, Engine, EngineConfig};
    use zr_wal::{Wal, WalConfig, has_envelope_magic};

    #[derive(Default)]
    struct LiveDeltaMap(Mutex<BTreeMap<u64, CommittedDelta>>);
    impl WalObserver for LiveDeltaMap {
        fn on_event(&self, event: ObserverEvent) {
            if let ObserverEvent::Delta(d) = event {
                self.0.lock().unwrap().insert(d.cursor, d);
            }
        }
    }

    let disk = SimDisk::new(31001, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let live_map = Arc::new(LiveDeltaMap::default());

    let rt = Runtime::builder(TableKvApp::new())
        .partitions(1)
        .observer(live_map.clone())
        .storage(DirStorage::new(disk.dir("causal-rt")).segment_size(65_536))
        .configure(|c| {
            // Snapshot periodically while observer_pin_bytes holds WAL segments so
            // restart replays after a snapshot and still retains earlier causal records.
            c.snapshot_every = 512;
            c.observer_pin_bytes = 64 * 1024 * 1024;
        })
        .start()
        .unwrap();
    let _pin = rt.handle().register_observer_pin(0).unwrap();
    let h = rt.handle();
    let mut port = rt.edge(|| {}).unwrap();

    let total_causal = 4_120u64;
    let mut expected_envs = BTreeMap::new();
    for seq in 1..=total_causal {
        let ns = NamespaceId::new(10_000 + u128::from(seq % 17));
        let env = CausalEnvelope {
            schema_ver: 1,
            namespace_id: ns,
            hlc_ts: HlcTimestamp::new(1_700_000_000_000 + seq * 10, (seq % 7) as u32, 42),
            origin_node: NodeId::new(0xABCD_0000 + u128::from(seq % 5)),
            origin_seq: seq,
            idempotency_key: {
                let mut k = [0u8; 32];
                k[..8].copy_from_slice(&seq.to_be_bytes());
                k
            },
            base_cursor: (seq > 1).then_some(seq - 1),
        };
        let key = format!("ck-{seq:04}");
        let value = format!("cv-{seq:04}").into_bytes();
        let lsn = if seq == 2 {
            // Exercise EdgePort::command_causal as well as Handle::command_causal.
            port.command_causal(
                1,
                seq,
                Origin::new(key.as_str(), "alice", "acme"),
                None,
                CausalCommand::new(env, PutCmd { value }),
                None,
            )
            .unwrap();
            port.flush();
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut got = None;
            while Instant::now() < deadline {
                if let Some(ev) = port.poll() {
                    match ev {
                        EdgeEvent::Outcome {
                            outcome: Outcome::Accepted { position, .. },
                            ..
                        } => {
                            got = Some(position.lsn);
                            break;
                        }
                        _ => panic!("unexpected EdgePort outcome"),
                    }
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            got.expect("timed out waiting for EdgePort::command_causal")
        } else {
            match h
                .command_causal(
                    Origin::new(key.as_str(), "alice", "acme"),
                    None,
                    CausalCommand::new(env, PutCmd { value }),
                    None,
                )
                .wait()
            {
                Outcome::Accepted { position, .. } => position.lsn,
                other => panic!("unexpected Handle::command_causal outcome: {other:?}"),
            }
        };
        expected_envs.insert(lsn.0, env);
    }

    // Also commit one ordinary un-enveloped command and confirm its WAL record stays
    // raw v1/v2 without `ZREN` envelope magic.
    let plain_lsn = match h
        .command(
            "plain-key",
            PutCmd {
                value: b"plain".to_vec(),
            },
        )
        .wait()
    {
        Outcome::Accepted { position, .. } => position.lsn,
        other => panic!("unexpected plain command outcome: {other:?}"),
    };
    let mut plain_checked = false;
    let _ = rt
        .log_reader(0)
        .unwrap()
        .read(plain_lsn, 4096, &mut |lsn, raw| {
            if lsn == plain_lsn {
                assert!(
                    !has_envelope_magic(raw),
                    "ordinary Engine::command record must remain un-enveloped"
                );
                plain_checked = true;
                return Err(zr_core::LogError::Stopped);
            }
            Ok(())
        });
    assert!(plain_checked);
    assert_eq!(rt.envelope_at(0, plain_lsn), None);

    // Check aged-out Lsn(1), EdgePort Lsn(2), mid Lsn(2050), and tail Lsn(4120) before restart.
    for probe in [1u64, 2, 2_050, total_causal] {
        let want_env = expected_envs[&probe];
        assert_eq!(
            rt.envelope_at(0, Lsn(probe)),
            Some(want_env),
            "Runtime::envelope_at before restart mismatch at LSN {probe}"
        );
        let live_delta = live_map.0.lock().unwrap().get(&probe).cloned().unwrap();
        assert_eq!(live_delta.envelope, Some(want_env));
        assert_eq!(live_delta.namespace_id, want_env.namespace_id);
        assert_eq!(live_delta.hlc_ts, want_env.hlc_ts);
    }

    drop(port);
    rt.shutdown();

    // Restart Runtime on the same storage directory and verify envelope_at + StateCatchUpReader
    // match every live delta's envelope, namespace_id, and hlc_ts!
    let rt_reopened = Runtime::builder(TableKvApp::new())
        .partitions(1)
        .storage(DirStorage::new(disk.dir("causal-rt")).segment_size(65_536))
        .configure(|c| {
            c.snapshot_every = 512;
        })
        .start()
        .unwrap();

    for probe in [1u64, 2, 512, 2_050, 4_119, total_causal] {
        let want_env = expected_envs[&probe];
        assert_eq!(
            rt_reopened.envelope_at(0, Lsn(probe)),
            Some(want_env),
            "Runtime::envelope_at after restart mismatch at LSN {probe}"
        );
    }

    let mut catch_up = rt_reopened
        .observer_catch_up(0)
        .unwrap()
        .with_default_namespace(NamespaceId::new(999_999));
    let mut caught_up = BTreeMap::new();
    let _ = zr_engine::catch_up_all(&mut catch_up, 1, Some(total_causal), 128, |d| {
        caught_up.insert(d.cursor, d);
    })
    .unwrap();
    assert_eq!(caught_up.len() as u64, total_causal);
    for (&cursor, &want_env) in &expected_envs {
        let caught = &caught_up[&cursor];
        let live = &live_map.0.lock().unwrap()[&cursor];
        assert_eq!(caught.envelope, Some(want_env));
        assert_eq!(caught.namespace_id, want_env.namespace_id);
        assert_eq!(caught.hlc_ts, want_env.hlc_ts);
        assert_eq!(
            caught, live,
            "caught-up delta diverged from live delta at {cursor}"
        );
    }
    rt_reopened.shutdown();

    // Also verify standalone Engine::open + Engine::envelope_at past 4,096 records and across restart.
    let wal = Wal::open(
        disk.dir("standalone-causal-wal"),
        WalConfig {
            segment_size: 65_536,
            ..WalConfig::default()
        },
    )
    .unwrap();
    let mut eng = Engine::open(
        Arc::new(zr_testkit::ledger::Ledger),
        (),
        Box::new(wal),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let mut standalone_envs = BTreeMap::new();
    for seq in 1..=4_105u64 {
        let env = CausalEnvelope {
            schema_ver: 1,
            namespace_id: NamespaceId::new(700 + u128::from(seq % 11)),
            hlc_ts: HlcTimestamp::new(5_000_000 + seq, 0, 7),
            origin_node: NodeId::new(7),
            origin_seq: seq,
            idempotency_key: [0u8; 32],
            base_cursor: None,
        };
        eng.set_time(zr_core::Timestamp(1_000_000 + seq));
        eng.command_causal(
            seq,
            &Caller::key(b"acct"),
            None,
            CausalCommand::new(env, zr_testkit::ledger::Command::Deposit(1)),
            zr_core::Promise::Durable,
        );
        for _ in 0..32 {
            eng.tick();
            while eng.next_outcome().is_some() {}
            if eng.is_idle() {
                break;
            }
        }
        standalone_envs.insert(seq, env);
    }
    // Lsn(1) has aged out of the 4,096-entry in-memory EnvelopeHistory, so envelope_at(Lsn(1))
    // exercises the WAL fallback directly!
    assert_eq!(eng.envelope_at(Lsn(1)), Some(standalone_envs[&1]));
    assert_eq!(eng.envelope_at(Lsn(4_105)), Some(standalone_envs[&4_105]));
    drop(eng);

    let wal2 = Wal::open(
        disk.dir("standalone-causal-wal"),
        WalConfig {
            segment_size: 65_536,
            ..WalConfig::default()
        },
    )
    .unwrap();
    let eng2: Engine<zr_testkit::ledger::Ledger, u64> = Engine::open(
        Arc::new(zr_testkit::ledger::Ledger),
        (),
        Box::new(wal2),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    assert_eq!(eng2.last_envelope(), Some(standalone_envs[&4_105]));
    assert_eq!(eng2.envelope_at(Lsn(1)), Some(standalone_envs[&1]));
    assert_eq!(eng2.envelope_at(Lsn(2_048)), Some(standalone_envs[&2_048]));
    assert_eq!(eng2.envelope_at(Lsn(4_105)), Some(standalone_envs[&4_105]));
}
