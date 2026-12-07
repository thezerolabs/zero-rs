//! System records in the engine: entries the system keeps beside a
//! partition's state, by kind and key, each with the time it ends. A system
//! record goes into the batch being built with the commands, takes its
//! position, and reaches the partition's system table; the application
//! never sees it. An entry ends by the time stamped on a later system
//! record, never by a clock. Replay and snapshots (version 4) rebuild the
//! table, and every reader of the log passes over the record.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use zr_core::record::RecordView;
use zr_core::{
    Committed, Log, Lsn, PartitionId, Projection, RefusalCode, Sink, SinkError, SnapshotStore,
    StoreError, Timestamp, ViewBatch, ViewStore,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Fact, Ledger};

use zero_rs_engine::{
    Caller, Core, Engine, EngineConfig, Follower, Replica, SYSTEM_ENTRIES_MAX, SharedView,
    SinkFollower, SystemApplied, ViewFollower,
};

type E = Engine<Ledger, u64>;

/// An entry of a system record: its key and its end.
type Entry<'a> = (&'a [u8], Timestamp);

/// The time an engine of these tests is first given.
const START: u64 = 1_000_000_000;

fn open(log: &MemLog) -> E {
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.set_time(Timestamp(START));
    e
}

fn settle(e: &mut E) {
    for _ in 0..10_000 {
        e.tick();
        while e.next_outcome().is_some() {}
        if e.is_idle() {
            return;
        }
    }
    panic!("the engine never became idle");
}

fn deposit(e: &mut E, token: u64, amount: u64) {
    e.command(token, &Caller::key(b"a"), None, Command::Deposit(amount));
}

fn t(at: u64) -> Timestamp {
    Timestamp(START + at)
}

fn applied(lsn: u64, at: u64, kind: u8, entries: &[(&[u8], u64)]) -> SystemApplied {
    SystemApplied {
        lsn: Lsn(lsn),
        at: t(at),
        kind,
        entries: entries
            .iter()
            .map(|(k, e)| (k.to_vec(), Timestamp(*e)))
            .collect(),
    }
}

/// The entries the partition holds, by kind and key.
fn table(core: &Core<Ledger>) -> Vec<(u8, Vec<u8>, Timestamp)> {
    core.system()
        .entries()
        .map(|(kind, key, end)| (kind, key.to_vec(), end))
        .collect()
}

#[test]
fn a_system_record_goes_into_the_batch_with_the_commands_and_is_handed_out_once_durable() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.watch_system();
    log.hold(true);
    deposit(&mut e, 1, 5);
    let end = START + 1_000;
    assert_eq!(e.system(1, &[(b"id-1", Timestamp(end))]), Ok(Lsn(2)));
    deposit(&mut e, 2, 7);
    e.tick();
    // Nothing is durable yet, and nothing is handed out.
    assert_eq!(log.appends(), 0);
    assert_eq!(e.next_system(), None);
    log.hold(false);
    settle(&mut e);
    // The three records went in one append.
    assert_eq!(log.appends(), 1);
    assert_eq!(e.durable(), Lsn(3));
    assert_eq!(e.next_system(), Some(applied(2, 0, 1, &[(b"id-1", end)])));
    assert_eq!(e.next_system(), None);

    let payloads = log.payloads();
    assert_eq!(payloads.len(), 3);
    let view = RecordView::parse(&payloads[1]).unwrap();
    let body = view.system.expect("the second record is a system record");
    assert_eq!(body.kind(), 1);
    assert!(view.key.is_empty() && view.fact_count() == 0 && view.body.is_none());
    // The application saw the two deposits only.
    assert_eq!(e.core().state().balance(b"a"), 12);
    assert_eq!(table(e.core()), vec![(1, b"id-1".to_vec(), Timestamp(end))]);
}

#[test]
fn nothing_is_handed_out_before_watch_system_and_replay_hands_out_nothing() {
    let log = MemLog::new();
    let mut e = open(&log);
    assert_eq!(e.system(1, &[(b"x", t(50))]), Ok(Lsn(1)));
    settle(&mut e);
    assert_eq!(e.next_system(), None);
    drop(e);
    let mut e = open(&log);
    e.watch_system();
    settle(&mut e);
    assert_eq!(e.next_system(), None);
    // What replay rebuilt is in the table.
    assert_eq!(table(e.core()), vec![(1, b"x".to_vec(), t(50))]);
}

#[test]
fn replay_rebuilds_the_table_and_the_application_never_sees_a_system_record() {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, 3);
    e.system(1, &[(b"a", t(100)), (b"b", t(200))]).unwrap();
    e.system(2, &[(&7u32.to_le_bytes(), Timestamp(u64::MAX))])
        .unwrap();
    e.set_time(t(10));
    e.system(1, &[(b"a", Timestamp(0))]).unwrap();
    deposit(&mut e, 2, 4);
    settle(&mut e);
    let before = table(e.core());
    assert_eq!(
        before,
        vec![
            (1, b"b".to_vec(), t(200)),
            (2, 7u32.to_le_bytes().to_vec(), Timestamp(u64::MAX))
        ]
    );
    drop(e);
    let e = open(&log);
    assert_eq!(table(e.core()), before);
    assert_eq!(e.core().state().balance(b"a"), 7);
    assert_eq!(e.core().applied(), Lsn(5));
}

#[test]
fn an_entry_ends_at_the_time_of_a_later_system_record_never_by_a_clock() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.system(1, &[(b"a", t(10))]).unwrap();
    // A record of its kind stamped before its end leaves it.
    e.set_time(t(9));
    e.system(1, &[(b"b", t(30))]).unwrap();
    assert_eq!(e.core().system().get(1, b"a"), Some(t(10)));
    // Commands stamped after its end leave it held: only a system record
    // of its kind drops what has ended.
    e.set_time(t(20));
    deposit(&mut e, 1, 1);
    settle(&mut e);
    assert_eq!(e.core().system().get(1, b"a"), Some(t(10)));
    // A record of another kind leaves it too.
    e.system(2, &[(b"z", t(100))]).unwrap();
    assert_eq!(e.core().system().get(1, b"a"), Some(t(10)));
    // One of its kind stamped after its end drops it, and keeps the rest.
    e.system(1, &[(b"c", t(40))]).unwrap();
    settle(&mut e);
    assert_eq!(e.core().system().get(1, b"a"), None);
    assert_eq!(e.core().system().get(1, b"b"), Some(t(30)));
    // And so does replay, which reads the times off the records.
    drop(e);
    let e = open(&log);
    assert_eq!(table(e.core()).len(), 3);
    assert_eq!(e.core().system().get(1, b"a"), None);

    // Stamped at its end exactly, a record drops it too: an entry is in
    // force while its end is later than the time.
    let log = MemLog::new();
    let mut e = open(&log);
    e.system(1, &[(b"a", t(10))]).unwrap();
    e.set_time(t(10));
    e.system(1, &[(b"b", t(30))]).unwrap();
    assert_eq!(e.core().system().get(1, b"a"), None);
    settle(&mut e);
}

#[test]
fn an_end_of_zero_removes_the_key_and_a_put_keeps_the_later_end() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.system(1, &[(b"k", t(50))]).unwrap();
    e.system(1, &[(b"k", t(40))]).unwrap();
    assert_eq!(e.core().system().get(1, b"k"), Some(t(50)));
    e.system(1, &[(b"k", t(90))]).unwrap();
    assert_eq!(e.core().system().get(1, b"k"), Some(t(90)));
    e.system(1, &[(b"k", Timestamp(0))]).unwrap();
    assert_eq!(e.core().system().get(1, b"k"), None);
    // An entry that has ended already when written adds nothing.
    e.set_time(t(100));
    e.system(1, &[(b"old", t(100))]).unwrap();
    assert_eq!(e.core().system().get(1, b"old"), None);
    settle(&mut e);
}

#[test]
fn a_kind_holds_at_most_16384_entries_in_force_judged_after_what_has_ended_is_dropped() {
    let log = MemLog::new();
    let mut e = open(&log);
    // The first half ends at 100, the second never.
    let keys: Vec<[u8; 4]> = (0..SYSTEM_ENTRIES_MAX as u32)
        .map(u32::to_le_bytes)
        .collect();
    for (i, chunk) in keys.chunks(64).enumerate() {
        let end = if i * 64 < SYSTEM_ENTRIES_MAX / 2 {
            t(100)
        } else {
            Timestamp(u64::MAX)
        };
        let entries: Vec<(&[u8], Timestamp)> = chunk.iter().map(|k| (&k[..], end)).collect();
        loop {
            match e.system(1, &entries) {
                Ok(_) => break,
                Err(r) if r.code == RefusalCode::Overloaded => settle(&mut e),
                Err(r) => panic!("refused: {}", r.detail),
            }
        }
    }
    settle(&mut e);
    let assigned = e.assigned();
    let more = 99_999u32.to_le_bytes();
    let refused = e.system(1, &[(&more, Timestamp(u64::MAX))]).unwrap_err();
    assert_eq!(refused.code, RefusalCode::TooLarge);
    assert!(
        refused.detail.contains("more than 16384 entries of kind 1"),
        "{}",
        refused.detail
    );
    assert_eq!(e.assigned(), assigned, "a refused record took a position");
    // Putting a key held again, or removing one, fits; so does another kind.
    assert!(e.system(1, &[(&keys[0], t(200))]).is_ok());
    assert!(e.system(2, &[(&more, Timestamp(u64::MAX))]).is_ok());
    // Once the time passes the end of the first half, there is room.
    e.set_time(t(100));
    assert!(e.system(1, &[(&more, Timestamp(u64::MAX))]).is_ok());
    settle(&mut e);
    let held = e
        .core()
        .system()
        .entries()
        .filter(|(k, _, _)| *k == 1)
        .count();
    assert_eq!(held, SYSTEM_ENTRIES_MAX / 2 + 2);
}

#[test]
fn a_refused_system_record_changes_nothing() {
    let log = MemLog::new();
    let mut e = open(&log);
    let long = [0u8; 65];
    let cases: [(u8, &[Entry<'_>]); 3] = [
        (0, &[(b"k", Timestamp(1))]),
        (1, &[]),
        (1, &[(&long, Timestamp(1))]),
    ];
    for (kind, entries) in cases {
        let refused = e.system(kind, entries).unwrap_err();
        assert_eq!(refused.code, RefusalCode::BadMessage);
    }
    settle(&mut e);
    assert_eq!(e.assigned(), Lsn(0));
    assert_eq!(log.appends(), 0);
    assert!(e.core().system().is_empty());
}

#[test]
fn the_snapshot_keeps_the_entries_in_force_in_version_4_and_none_leaves_it_as_before() {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, 2);
    settle(&mut e);
    let mut plain = Vec::new();
    assert!(e.core().snapshot(&mut plain));
    assert_eq!(&plain[..8], b"ZRSNAP\0\x02", "no entry: written as before");

    e.system(1, &[(b"a", t(10)), (b"b", Timestamp(u64::MAX))])
        .unwrap();
    e.system(3, &[(b"c", t(500))]).unwrap();
    settle(&mut e);
    let mut bytes = Vec::new();
    assert!(e.core().snapshot(&mut bytes));
    assert_eq!(&bytes[..8], b"ZRSNAP\0\x04");
    let cfg = EngineConfig::default();
    let restore = |bytes: &[u8], lsn: Lsn| {
        Core::restore(
            Arc::new(Ledger),
            0,
            cfg.idem_entries,
            cfg.idem_bytes,
            lsn,
            bytes,
        )
    };
    let back = restore(&bytes, e.core().applied()).unwrap();
    assert_eq!(table(&back), table(e.core()));
    let mut again = Vec::new();
    assert!(back.snapshot(&mut again));
    assert_eq!(again, bytes, "one partition, two snapshots");

    // Entries that have ended by the last record's time are left out, and
    // a partition left with none is written as before.
    e.set_time(t(600));
    e.system(1, &[(b"b", Timestamp(0))]).unwrap();
    deposit(&mut e, 2, 1);
    settle(&mut e);
    assert_eq!(table(e.core()), vec![(3, b"c".to_vec(), t(500))]);
    let mut none = Vec::new();
    assert!(e.core().snapshot(&mut none));
    assert_eq!(&none[..8], b"ZRSNAP\0\x02");
    assert!(
        restore(&none, e.core().applied())
            .unwrap()
            .system()
            .is_empty()
    );
}

#[test]
fn a_snapshot_of_version_7_is_refused_and_named() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.system(1, &[(b"a", Timestamp(u64::MAX))]).unwrap();
    settle(&mut e);
    let mut bytes = Vec::new();
    assert!(e.core().snapshot(&mut bytes));
    bytes[7] = 7;
    let end = bytes.len() - 4;
    let crc = zr_base::crc32c(&bytes[..end]);
    bytes[end..].copy_from_slice(&crc.to_le_bytes());
    let cfg = EngineConfig::default();
    let said = Core::restore(
        Arc::new(Ledger),
        0,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(1),
        &bytes,
    )
    .err()
    .expect("refused")
    .to_string();
    assert!(
        said.contains("format version 7; this code reads versions 2 to 6"),
        "{said}"
    );
}

// ---- the readers of the log

/// Writes a deposit, a system record and a deposit, and returns the log.
fn three() -> MemLog {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, 1);
    settle(&mut e);
    e.set_time(t(5));
    e.system(1, &[(b"id", t(99))]).unwrap();
    e.set_time(t(8));
    deposit(&mut e, 2, 2);
    settle(&mut e);
    assert_eq!(e.durable(), Lsn(3));
    log
}

type Seen = Arc<Mutex<Vec<(Lsn, Timestamp, Vec<u8>, usize)>>>;

struct Collect {
    seen: Seen,
    at: Lsn,
}

impl Sink for Collect {
    fn name(&self) -> &str {
        "collect"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(self.at)
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut seen = self.seen.lock().unwrap();
        for c in batch {
            seen.push((c.lsn, c.at, c.key.to_vec(), c.facts.len()));
            self.at = c.lsn;
        }
        Ok(())
    }
}

#[test]
fn a_sink_is_delivered_the_system_record_at_its_position_with_no_key_and_no_facts() {
    let log = three();
    let seen = Seen::default();
    let sink = Collect {
        seen: seen.clone(),
        at: Lsn(0),
    };
    let mut f = SinkFollower::new(0, Box::new(sink), log.reopen().reader().unwrap());
    while f.step().unwrap() {}
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            (Lsn(1), t(0), b"a".to_vec(), 1),
            (Lsn(2), t(5), Vec::new(), 0),
            (Lsn(3), t(8), b"a".to_vec(), 1),
        ]
    );
    assert_eq!(f.settled(), Lsn(3));
}

#[derive(Default)]
struct MapView {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: Lsn,
}

impl ViewStore for MapView {
    fn checkpoint(&self) -> Lsn {
        self.checkpoint
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        for (k, v) in &batch.puts {
            self.map.insert(k.clone(), v.clone());
        }
        self.checkpoint = checkpoint;
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.map.get(key).cloned())
    }

    fn scan(
        &self,
        _prefix: &[u8],
        _visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        Ok(())
    }
}

/// Puts each fact it is shown under its position, and fails the test on a
/// fact with an empty key, which only a record of the system's own has.
struct Every;

impl Projection<Ledger> for Every {
    fn name(&self) -> &str {
        "every"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        assert!(
            !key.is_empty(),
            "a view was shown a fact of the system's own record"
        );
        out.put(lsn.0.to_le_bytes().to_vec(), format!("{fact:?}"));
    }
}

#[test]
fn a_view_passes_over_the_system_record_and_its_checkpoint_passes_it() {
    let log = three();
    let store = SharedView::new(Box::new(MapView::default()));
    let mut f = ViewFollower::new(
        Arc::new(Ledger),
        0,
        Box::new(Every),
        store.clone(),
        log.reopen().reader().unwrap(),
    );
    while f.step().unwrap() {}
    assert_eq!(zero_rs_engine::view_checkpoint(&store), Lsn(3));
    let got = |lsn: u64| zero_rs_engine::view_get(&store, &lsn.to_le_bytes()).unwrap();
    assert!(got(1).is_some() && got(3).is_some());
    assert_eq!(got(2), None);
}

#[derive(Clone, Default)]
struct Snaps(Arc<Mutex<Vec<Saved>>>);

/// A snapshot saved: its position and its bytes.
type Saved = (Lsn, Vec<u8>);

impl SnapshotStore for Snaps {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.lock().unwrap().push((lsn, bytes.to_vec()));
        Ok(())
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        Ok(self.0.lock().unwrap().last().cloned())
    }
}

#[test]
fn the_standby_applies_the_system_record_hands_it_out_and_keeps_it_in_its_snapshot() {
    let log = three();
    let cfg = EngineConfig::default();
    let core = Core::new(Arc::new(Ledger), 0, cfg.idem_entries, cfg.idem_bytes);
    let snaps = Snaps::default();
    let mut r = Replica::new(
        core,
        log.reopen().reader().unwrap(),
        Box::new(snaps.clone()),
        0,
    );
    r.watch_system();
    while r.step().unwrap() {}
    assert_eq!(r.core().applied(), Lsn(3));
    assert_eq!(
        r.take_system(),
        (false, vec![applied(2, 5, 1, &[(b"id", START + 99)])])
    );
    assert_eq!(r.take_system(), (false, Vec::new()));
    assert!(r.save().unwrap());
    let (lsn, bytes) = snaps.clone().latest().unwrap().unwrap();
    assert_eq!(&bytes[..8], b"ZRSNAP\0\x04");
    let back = Core::restore(
        Arc::new(Ledger),
        0,
        cfg.idem_entries,
        cfg.idem_bytes,
        lsn,
        &bytes,
    )
    .unwrap();
    assert_eq!(table(&back), table(r.core()));
    // Started afresh from that snapshot, it says so, and its table is the
    // one to take whole.
    r.rebuild().unwrap();
    assert_eq!(r.take_system(), (true, Vec::new()));
    assert_eq!(table(r.core()), vec![(1, b"id".to_vec(), t(99))]);
}

#[test]
fn a_reader_of_the_raw_log_sees_the_record_in_its_place_by_its_flag() {
    let log = three();
    let mut kinds = Vec::new();
    let mut handle = log.reopen();
    handle
        .replay(handle.first(), &mut |lsn, payload| {
            let view = RecordView::parse(payload).unwrap();
            kinds.push((lsn, view.system.map(|s| s.kind())));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        kinds,
        vec![(Lsn(1), None), (Lsn(2), Some(1)), (Lsn(3), None)]
    );
}
