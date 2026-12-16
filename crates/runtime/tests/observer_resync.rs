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
