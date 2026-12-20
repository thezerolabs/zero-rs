//! Integration tests for follower lag reporting, slow detection, per-sink
//! byte caps, per-follower retry back-off, and catch-up damage counting.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirLock, DirStorage, FollowerKind, FollowerLag, GroupConfig, Handle, Inbound, Outcome,
    PeerLinks, Runtime, RuntimeError, Storage, Subscription,
};
use zr_core::{
    Committed, Log, LogError, LogReader, Lsn, PartitionId, Position, Projection, Records,
    RefusalCode, RoutingSeed, Sink, SinkError, SnapshotStore, StoreError, Timestamp, ViewBatch,
    ViewRead,
};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::MemViewStore;
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Fact, Ledger};

const LONG: Duration = Duration::from_secs(20);
const SEGMENT: u64 = 16 << 10;
const SEG_HEADER: u64 = 64;
const LOG_DIR: &str = "node/p0000/log";
const SNAP_DIR: &str = "node/p0000/snap";
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([11; 16]);

fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < LONG, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn deposit(handle: &Handle<Ledger>, key: &str, amount: u64) -> u64 {
    match handle
        .command(key.to_string(), Command::Deposit(amount))
        .wait()
    {
        Outcome::Accepted { position, .. } => position.lsn.0,
        other => panic!("expected accepted, got {other:?}"),
    }
}

fn pad(handle: &Handle<Ledger>, key: &str, len: usize) -> u64 {
    match handle.command(key.to_string(), Command::Pad(len)).wait() {
        Outcome::Accepted { position, .. } => position.lsn.0,
        other => panic!("expected accepted, got {other:?}"),
    }
}

/// Segment files with a written header, oldest first: `(name, first_lsn, len)`.
fn headed_segments(disk: &SimDisk) -> Vec<(String, u64, u64)> {
    let dir = disk.dir(LOG_DIR);
    let mut names: Vec<String> = dir
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let Ok(file) = dir.open(&name) else {
            continue;
        };
        let len = file.len().unwrap_or(0);
        if len < 24 {
            continue;
        }
        let mut head = [0u8; 24];
        if file.read_at(0, &mut head).unwrap_or(0) == 24 && head.iter().any(|&b| b != 0) {
            let first = u64::from_le_bytes(head[16..24].try_into().unwrap());
            out.push((name, first, len));
        }
    }
    out
}

fn find_lag(lags: &[FollowerLag], kind: FollowerKind, name: &str) -> Option<FollowerLag> {
    lags.iter()
        .find(|f| f.kind == kind && f.follower == name)
        .cloned()
}

/// A sink controlled by shared atomics for failure injection, retries count,
/// initial position, and blocking inside `deliver`.
#[derive(Clone)]
struct ControlledSink {
    name: String,
    pos: Arc<AtomicU64>,
    fail: Arc<AtomicBool>,
    attempts: Arc<AtomicU64>,
    gate: Arc<Gate>,
}

impl ControlledSink {
    fn new(name: &str, start_pos: u64, fail: bool) -> Self {
        ControlledSink {
            name: name.to_string(),
            pos: Arc::new(AtomicU64::new(start_pos)),
            fail: Arc::new(AtomicBool::new(fail)),
            attempts: Arc::new(AtomicU64::new(0)),
            gate: Arc::new(Gate::open_gate()),
        }
    }

    fn blocked(name: &str) -> Self {
        let s = Self::new(name, 0, false);
        s.gate.close();
        s
    }
}

impl Sink for ControlledSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(Lsn(self.pos.load(Ordering::Acquire)))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        self.gate.wait();
        if self.fail.load(Ordering::Acquire) {
            return Err(SinkError("injected sink failure".into()));
        }
        if let Some(last) = batch.last() {
            self.pos.store(last.lsn.0, Ordering::Release);
        }
        Ok(())
    }
}

struct Gate {
    open: Mutex<bool>,
    entered: AtomicBool,
    cv: Condvar,
}

impl Gate {
    fn open_gate() -> Self {
        Gate {
            open: Mutex::new(true),
            entered: AtomicBool::new(false),
            cv: Condvar::new(),
        }
    }

    fn close(&self) {
        *self.open.lock().unwrap() = false;
    }

    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }

    fn wait(&self) {
        let mut open = self.open.lock().unwrap();
        if !*open {
            self.entered.store(true, Ordering::Release);
        }
        while !*open {
            open = self.cv.wait(open).unwrap();
        }
    }
}

/// Simple view projection writing one entry per committed fact.
struct CountView {
    name: String,
    fail: Arc<AtomicBool>,
}

impl CountView {
    fn new(name: &str) -> Self {
        CountView {
            name: name.to_string(),
            fail: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Projection<Ledger> for CountView {
    fn name(&self) -> &str {
        &self.name
    }

    fn project(
        &mut self,
        lsn: Lsn,
        _at: Timestamp,
        _key: &[u8],
        _fact: &Fact,
        batch: &mut ViewBatch,
    ) {
        batch.put(lsn.0.to_be_bytes().to_vec(), vec![1]);
    }

    fn project_read(
        &mut self,
        _view: &dyn ViewRead,
        lsn: Lsn,
        at: Timestamp,
        key: &[u8],
        fact: &Fact,
        batch: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        if self.fail.load(Ordering::Acquire) {
            return Err(StoreError::Invalid("injected view failure".into()));
        }
        self.project(lsn, at, key, fact, batch);
        Ok(())
    }
}

/// Reader wrapper that delegates everything except `held_bytes` (returns `None`).
struct UnmeasuredReader(Box<dyn LogReader>);

impl LogReader for UnmeasuredReader {
    fn last(&self) -> Lsn {
        self.0.last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        self.0.read(from, max, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.0.release_before(lsn)
    }
}

struct UnmeasuredLog(MemLog);

impl Log for UnmeasuredLog {
    fn last(&self) -> Lsn {
        self.0.last()
    }
    fn first(&self) -> Lsn {
        self.0.first()
    }
    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.0.begin_append(records)
    }
    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.0.poll_append()
    }
    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.0.replay(from, visit)
    }
    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.0.release_before(lsn)
    }
    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(UnmeasuredReader(self.0.reader()?)))
    }
}

struct MemStorage {
    log: MemLog,
    unmeasured: bool,
}

impl Storage for MemStorage {
    fn lock(&mut self) -> Result<Option<DirLock>, RuntimeError> {
        Ok(None)
    }

    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
    ) -> Result<Option<zero_rs_runtime::RunBook>, StoreError> {
        Ok(None)
    }

    fn log(&mut self, _partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        let log = self.log.reopen();
        if self.unmeasured {
            Ok(Box::new(UnmeasuredLog(log)))
        } else {
            Ok(Box::new(log))
        }
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(None)
    }
}

/// No-op links for a single-node replication group.
struct SoloLinks;

impl PeerLinks for SoloLinks {
    fn start(&self, _inbound: Arc<dyn Inbound>) -> io::Result<()> {
        Ok(())
    }
    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }
    fn send(&self, _to: u16, _version: u16, _message: Bytes) -> bool {
        false
    }
    fn stop(&self) {}
}

#[test]
fn a_failing_sink_with_a_cap_is_cut_reported_failing_and_keeps_the_log_bounded() {
    let d = disk();
    // Non-multiple cap (2.5 segments = 40 KiB) so headed bytes stay strictly
    // below cap + one segment (56 KiB): the 3rd segment (48 KiB > 40 KiB)
    // immediately cuts the sink and releases older segments covered by snapshots.
    let cap = SEGMENT * 2 + SEGMENT / 2;
    let sink = ControlledSink::new("bad", 0, true);
    let sink_handle = sink.clone();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(sink.clone()))
        .sink_cap("bad", cap)
        .start()
        .unwrap();
    let handle = runtime.handle();

    let mut max_headed_bytes = 0u64;
    let mut ever_released = false;
    for i in 0..40 {
        pad(&handle, &format!("k{}", i % 4), 2048);
        // Wait for the snapshot replica to keep up after each write so release
        // is gated solely by the sink / its cap.
        let target = i as u64 + 1;
        wait_for("replica catch-up", || {
            let h = handle.health();
            find_lag(&h.follower_lag, FollowerKind::Snapshot, "snapshots")
                .is_some_and(|l| l.records == 0)
        });
        let segs = headed_segments(&d);
        let bytes: u64 = segs.iter().map(|(_, _, len)| *len).sum();
        max_headed_bytes = max_headed_bytes.max(bytes);
        if segs.first().is_some_and(|(_, first, _)| *first > 1) {
            ever_released = true;
        }
        assert!(
            bytes < cap + SEGMENT,
            "at record {target}, headed log bytes {bytes} reached cap+segment {} ({segs:?})",
            cap + SEGMENT
        );
    }

    assert!(ever_released, "expected old segments to be released");
    assert!(max_headed_bytes < cap + SEGMENT);

    let health = handle.health();
    assert!(!health.is_ok());
    let err = health
        .followers
        .iter()
        .find(|(p, name, _)| *p == 0 && name == "bad")
        .map(|(_, _, msg)| msg.as_str())
        .expect("cut sink must appear in health.followers");
    assert!(
        err.contains("max_follower_lag_bytes"),
        "unexpected error: {err}"
    );
    let lag = find_lag(&health.follower_lag, FollowerKind::Sink, "bad").unwrap();
    assert!(lag.cut, "expected lag.cut == true: {lag:?}");
    assert_eq!(lag.records, 40);
    runtime.shutdown();

    // Restarting with the cut sink still at position 0 is refused with Behind.
    let err = match Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .sink(move |_| Box::new(sink_handle.clone()))
        .sink_cap("bad", cap)
        .start()
    {
        Ok(_) => panic!("restart with behind sink must fail"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            RuntimeError::Behind {
                partition: 0,
                kind: "sink",
                ref name,
                at: Lsn(0),
                first,
            } if name == "bad" && first > Lsn(1)
        ),
        "unexpected restart error: {err:?}"
    );

    // Dropping the cut sink allows the runtime to start cleanly.
    let restarted = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .start()
        .unwrap();
    restarted.shutdown();
}

#[test]
fn a_failing_sink_without_a_cap_keeps_holding_the_log_back() {
    let d = disk();
    let sink = ControlledSink::new("uncapped", 0, true);
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(sink.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();

    for i in 0..20 {
        pad(&handle, "k", 2048);
        let _ = i;
    }
    wait_for("replica caught up", || {
        let h = handle.health();
        find_lag(&h.follower_lag, FollowerKind::Snapshot, "snapshots")
            .is_some_and(|l| l.records == 0)
    });
    let segs = headed_segments(&d);
    assert!(segs.len() >= 5, "expected >= 5 segments, got {segs:?}");
    assert_eq!(segs[0].1, 1, "segment starting at 1 must still be held");
    let lag = find_lag(
        &handle.health().follower_lag,
        FollowerKind::Sink,
        "uncapped",
    )
    .unwrap();
    assert!(!lag.cut);
    assert_eq!(lag.bytes, Some(segs.len() as u64 * SEGMENT));
    runtime.shutdown();
}

#[test]
fn a_cap_applies_only_to_the_named_sink() {
    let d = disk();
    let capped = ControlledSink::new("capped", 0, true);
    let uncapped = ControlledSink::new("uncapped", 0, true);
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
            cfg.max_follower_lag_bytes
                .insert("capped".to_string(), SEGMENT * 2);
        })
        .sink(move |_| Box::new(capped.clone()))
        .sink(move |_| Box::new(uncapped.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();

    for _ in 0..16 {
        pad(&handle, "k", 2048);
    }
    wait_for("capped sink to be cut", || {
        find_lag(&handle.health().follower_lag, FollowerKind::Sink, "capped").is_some_and(|l| l.cut)
    });
    let h = handle.health();
    let uncapped_lag = find_lag(&h.follower_lag, FollowerKind::Sink, "uncapped").unwrap();
    assert!(!uncapped_lag.cut);
    // Uncapped sink continues to pin the first segment.
    let segs = headed_segments(&d);
    assert_eq!(segs[0].1, 1);
    runtime.shutdown();
}

#[test]
fn invalid_sink_caps_are_refused_at_start() {
    // Cap of zero.
    let s = ControlledSink::new("s", 0, false);
    let err = Runtime::builder(Ledger)
        .memory()
        .sink(move |_| Box::new(s.clone()))
        .sink_cap("s", 0)
        .start()
        .err()
        .expect("zero cap must be refused");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // Unknown sink name (no sinks registered).
    let err = Runtime::builder(Ledger)
        .memory()
        .sink_cap("missing", 4096)
        .start()
        .err()
        .expect("unknown sink cap must be refused");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // Name of a view, not a sink.
    let err = Runtime::builder(Ledger)
        .memory()
        .view(|_| {
            Ok((
                Box::new(CountView::new("only_a_view")),
                Box::new(MemViewStore::new()),
            ))
        })
        .sink_cap("only_a_view", 4096)
        .start()
        .err()
        .expect("cap naming a view must be refused");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");

    // Log whose reader returns None for held_bytes.
    let s = ControlledSink::new("s", 0, false);
    let err = Runtime::builder(Ledger)
        .storage(MemStorage {
            log: MemLog::new(),
            unmeasured: true,
        })
        .sink(move |_| Box::new(s.clone()))
        .sink_cap("s", 4096)
        .start()
        .err()
        .expect("cap on unmeasured log must be refused");
    assert!(matches!(err, RuntimeError::Config(_)), "{err:?}");
}

#[test]
fn a_view_stays_within_two_deliveries_of_the_log_end_beside_a_failing_sink() {
    // One view delivery takes at most 1,024 records; with a partition-wide
    // 100 ms back-off from a failing sink, steady bursts rapidly fall many
    // thousands of records behind. With per-follower back-off, the view keeps
    // stepping on every round while the sink backs off 100 ms.
    const TWO_DELIVERIES: u64 = 2 * 1024;
    let d = disk();
    let bad = ControlledSink::new("bad", 0, true);
    let attempts = bad.attempts.clone();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(4 << 20))
        .configure(|cfg| {
            cfg.snapshot_every = 0;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(bad.clone()))
        .view(|_| {
            Ok((
                Box::new(CountView::new("counts")),
                Box::new(MemViewStore::new()),
            ))
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    let view = handle.view("counts").unwrap();

    // Trigger the first sink failure so its 100 ms back-off is active.
    deposit(&handle, "a", 1);
    wait_for("first sink attempt", || {
        attempts.load(Ordering::Relaxed) >= 1
    });

    // Steady load: 60 bursts of 100 commands (6,000 commands) spaced slightly
    // so the follower thread runs concurrently right inside the sink's retry
    // window.
    let mut max_lag = 0u64;
    let began = Instant::now();
    for round in 0..60 {
        let calls: Vec<_> = (0..100)
            .map(|i| handle.command(format!("k-{}", (round + i) % 16), Command::Deposit(1)))
            .collect();
        for call in calls {
            assert!(matches!(call.wait(), Outcome::Accepted { .. }));
        }
        // Yield briefly to let the follower thread drain the view batch
        // without waiting 100 ms for the sink retry.
        std::thread::sleep(Duration::from_millis(2));
        let durable = handle.stats_snapshot(0).unwrap().engine.durable.0;
        let cp = view.checkpoint(0).unwrap().0;
        max_lag = max_lag.max(durable.saturating_sub(cp));
    }
    let elapsed = began.elapsed();

    wait_for("view fully caught up", || {
        let durable = handle.stats_snapshot(0).unwrap().engine.durable.0;
        view.checkpoint(0).unwrap().0 == durable
    });
    assert!(
        max_lag <= TWO_DELIVERIES,
        "view lagged {max_lag} records (> {TWO_DELIVERIES}) beside failing sink"
    );
    // Confirm the failing sink actually backed off (~100 ms per retry) instead
    // of being called on every round.
    let total_attempts = attempts.load(Ordering::Relaxed);
    let max_expected_attempts = (elapsed.as_millis() / 80) as u64 + 4;
    assert!(
        total_attempts <= max_expected_attempts,
        "sink retried {total_attempts} times in {elapsed:?} (expected <= {max_expected_attempts})"
    );
    runtime.shutdown();
}

#[test]
fn follower_lag_in_records_and_bytes_matches_exact_counts() {
    // Part A: WAL segment byte counts for snapshot replica, view, and sink.
    let d = disk();
    let sink = ControlledSink::new("export", 0, true);
    let view_proj = CountView::new("balances");
    let view_fail = view_proj.fail.clone();
    view_fail.store(true, Ordering::Release);
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 1000;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .view(move |_| {
            Ok((
                Box::new(CountView {
                    name: "balances".to_string(),
                    fail: view_fail.clone(),
                }),
                Box::new(MemViewStore::new()),
            ))
        })
        .sink(move |_| Box::new(sink.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();

    let mut total = 0u64;
    while headed_segments(&d).len() < 3 {
        pad(&handle, "k", 2048);
        total += 1;
    }
    let segs = headed_segments(&d);
    let expected_bytes = segs.len() as u64 * SEGMENT;
    let s2_first = segs[1].1;

    wait_for("snapshot replica caught up", || {
        find_lag(
            &handle.health().follower_lag,
            FollowerKind::Snapshot,
            "snapshots",
        )
        .is_some_and(|l| l.records == 0)
    });
    let health = handle.health();
    let snap = find_lag(&health.follower_lag, FollowerKind::Snapshot, "snapshots").unwrap();
    let view = find_lag(&health.follower_lag, FollowerKind::View, "balances").unwrap();
    let export = find_lag(&health.follower_lag, FollowerKind::Sink, "export").unwrap();
    assert_eq!((snap.records, snap.bytes), (0, Some(0)));
    assert_eq!((view.records, view.bytes), (total, Some(expected_bytes)));
    assert_eq!(
        (export.records, export.bytes),
        (total, Some(expected_bytes))
    );
    // stats_snapshot reports the exact same lag figures for metrics.
    let stats = handle.stats_snapshot(0).unwrap();
    let export_stats = find_lag(&stats.followers, FollowerKind::Sink, "export").unwrap();
    assert_eq!(export_stats.records, total);
    assert_eq!(export_stats.bytes, Some(expected_bytes));
    runtime.shutdown();

    // Restart with the sink already settled at s2_first - 1 so segment 1 is behind it.
    let resumed_at = s2_first - 1;
    let resumed_sink = ControlledSink::new("export", resumed_at, true);
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 1000;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(resumed_sink.clone()))
        .start()
        .unwrap();
    let h = runtime.health();
    let export = find_lag(&h.follower_lag, FollowerKind::Sink, "export").unwrap();
    assert_eq!(export.records, total - resumed_at);
    assert_eq!(export.bytes, Some((segs.len() as u64 - 1) * SEGMENT));
    runtime.shutdown();

    // Part B: Exact payload byte counts on MemLog.
    let mem = MemLog::new();
    let mem_check = mem.reopen();
    let mem_sink = ControlledSink::new("mem_sink", 0, true);
    let mem_sink_ctrl = mem_sink.clone();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(MemStorage {
            log: mem,
            unmeasured: false,
        })
        .sink(move |_| Box::new(mem_sink.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();
    for i in 1..=7 {
        deposit(&handle, &format!("acct-{i}"), i * 10);
    }
    let mut exact_bytes = 0u64;
    let mut r = mem_check.reader().unwrap();
    r.read(Lsn(1), 100, &mut |_, payload| {
        exact_bytes += payload.len() as u64;
        Ok(())
    })
    .unwrap();
    let lag = find_lag(
        &handle.health().follower_lag,
        FollowerKind::Sink,
        "mem_sink",
    )
    .unwrap();
    assert_eq!(lag.records, 7);
    assert_eq!(lag.bytes, Some(exact_bytes));

    // Allow delivery and verify lag returns to 0 records and Some(0) bytes.
    mem_sink_ctrl.fail.store(false, Ordering::Release);
    wait_for("mem_sink caught up", || {
        find_lag(
            &handle.health().follower_lag,
            FollowerKind::Sink,
            "mem_sink",
        )
        .is_some_and(|l| l.records == 0 && l.bytes == Some(0))
    });
    runtime.shutdown();

    // Part C: Unmeasured reader reports bytes: None.
    let u_sink = ControlledSink::new("u", 0, true);
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(MemStorage {
            log: MemLog::new(),
            unmeasured: true,
        })
        .sink(move |_| Box::new(u_sink.clone()))
        .start()
        .unwrap();
    deposit(&runtime.handle(), "a", 1);
    let lag = find_lag(&runtime.health().follower_lag, FollowerKind::Sink, "u").unwrap();
    assert_eq!(lag.records, 1);
    assert_eq!(lag.bytes, None);
    runtime.shutdown();
}

#[test]
fn slow_follower_reporting_tracks_progress_only_while_behind() {
    let slow_after = Duration::from_millis(200);
    let sink = ControlledSink::blocked("slow_sink");
    let sink_ctrl = sink.clone();
    let runtime = Runtime::builder(Ledger)
        .memory()
        .configure(|cfg| {
            cfg.follower_slow_after = slow_after;
            cfg.snapshot_every = 0;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(sink.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();

    // Idle partition past follower_slow_after must NOT report slow.
    std::thread::sleep(slow_after + Duration::from_millis(40));
    let h = handle.health();
    assert!(h.is_ok(), "idle runtime should be ok: {h:?}");
    let lag = find_lag(&h.follower_lag, FollowerKind::Sink, "slow_sink").unwrap();
    assert!(!lag.slow);
    assert_eq!(lag.records, 0);
    assert!(lag.since_progress >= slow_after);

    // First write after being idle: sink blocks inside deliver(), must NOT
    // immediately report slow until slow_after elapses while behind.
    let wrote_at = Instant::now();
    deposit(&handle, "a", 1);
    wait_for("sink entered deliver", || {
        sink_ctrl.gate.entered.load(Ordering::Acquire)
    });
    let right_away = find_lag(
        &handle.health().follower_lag,
        FollowerKind::Sink,
        "slow_sink",
    )
    .unwrap();
    assert_eq!(right_away.records, 1);
    if wrote_at.elapsed() < slow_after {
        assert!(
            !right_away.slow,
            "freshly behind follower after idle period must not be reported slow immediately"
        );
    }

    // Keep growing the log while the sink stays blocked inside deliver().
    deposit(&handle, "a", 2);
    deposit(&handle, "a", 3);
    wait_for("sink reported slow", || {
        let h = handle.health();
        !h.is_ok()
            && find_lag(&h.follower_lag, FollowerKind::Sink, "slow_sink")
                .is_some_and(|l| l.slow && l.records == 3 && l.bytes == Some(4 << 20))
    });
    assert!(
        handle.health().followers.is_empty(),
        "blocked sink has not returned an error"
    );

    // Release the gate: sink catches up and slow clears immediately.
    sink_ctrl.gate.open();
    wait_for("slow flag cleared", || {
        let h = handle.health();
        h.is_ok()
            && find_lag(&h.follower_lag, FollowerKind::Sink, "slow_sink")
                .is_some_and(|l| !l.slow && l.records == 0 && l.bytes == Some(0))
    });
    runtime.shutdown();
}

fn to_end(sub: &mut Subscription<Ledger>) -> (Vec<u64>, Outcome<Ledger>) {
    let mut items = Vec::new();
    loop {
        match sub.recv_timeout(LONG) {
            Ok(Some(Outcome::Push { place, .. })) => items.push(place.lsn().0),
            Ok(Some(end)) => return (items, end),
            other => panic!("unexpected subscription event: {other:?}"),
        }
    }
}

#[test]
fn catch_up_over_a_damaged_record_moves_the_counter_by_one_and_health_names_the_position() {
    let d = disk();
    // Write 3 segments with snapshots disabled so nothing is released.
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(64 << 10))
        .configure(|cfg| {
            cfg.snapshot_every = 0;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut last = 0u64;
    while headed_segments(&d).len() < 3 {
        last = deposit(&handle, "alice", 1);
    }
    runtime.shutdown();

    let segs = headed_segments(&d);
    let damaged_name = segs[segs.len() - 2].0.clone();
    let damaged_first = segs[segs.len() - 2].1;
    let last_first = segs[segs.len() - 1].1;
    let snap_at = last_first - 1;
    assert!(snap_at > 0 && snap_at <= last && snap_at * 2 > last);

    // Take a snapshot covering the second-to-last segment.
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(64 << 10))
        .configure(|cfg| {
            cfg.snapshot_every = snap_at;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .start()
        .unwrap();
    let snap_file = format!("snap-{snap_at:020}.snap");
    wait_for("covering snapshot", || {
        d.dir(SNAP_DIR).list().unwrap().contains(&snap_file)
    });
    runtime.shutdown();

    // Flip a byte in the first batch header of the second-to-last segment.
    assert!(d.corrupt(LOG_DIR, &damaged_name, SEG_HEADER + 8, 0x01));

    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(64 << 10))
        .configure(|cfg| {
            cfg.snapshot_every = 1_000_000;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    assert_eq!(handle.stats_snapshot(0).unwrap().engine.catch_up_damaged, 0);

    let mut sub = handle.subscribe_after("alice", Position::default());
    assert!(matches!(
        sub.recv_timeout(LONG),
        Ok(Some(Outcome::Subscribed { .. }))
    ));
    let (items, end) = to_end(&mut sub);
    assert_eq!(items, (1..damaged_first).collect::<Vec<u64>>());
    assert!(
        matches!(
            &end,
            Outcome::Ended { key, refusal }
                if &key[..] == b"alice"
                    && refusal.code == RefusalCode::Damaged
                    && refusal.boundary == Some(Lsn(damaged_first))
        ),
        "{end:?}"
    );
    let stats = handle.stats_snapshot(0).unwrap();
    assert_eq!(stats.engine.catch_up_damaged, 1);
    assert_eq!(stats.engine.lagged, 0);

    let health = handle.health();
    let note = health
        .followers
        .iter()
        .find(|(p, name, _)| *p == 0 && name == "catch-up")
        .map(|(_, _, msg)| msg.as_str())
        .expect("catch-up damage must appear in health.followers");
    assert!(
        note.contains(&damaged_first.to_string()),
        "health note must name position {damaged_first}: {note}"
    );
    runtime.shutdown();
}

#[test]
fn a_capped_failing_sink_in_a_replication_group_is_cut_and_releases_batch_files() {
    let d = disk();
    let mut group = GroupConfig::new(42, 0, 1, GROUP_SEED);
    group.new_group = true;
    group.tune = |c| {
        c.heartbeat = 20_000_000;
        c.election_timeout = 100_000_000;
        c.request_timeout = 50_000_000;
        c.max_batches = 64;
    };
    let sink = ControlledSink::new("gbad", 0, true);
    let cap = 2048;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(sink.clone()))
        .sink_cap("gbad", cap)
        .group(group, Arc::new(SoloLinks))
        .start()
        .unwrap();
    let handle = runtime.handle();

    // Wait for solo replica to elect itself primary and accept writes.
    wait_for("solo primary ready", || {
        matches!(
            handle.command("a", Command::Pad(512)).wait(),
            Outcome::Accepted { .. }
        )
    });
    for i in 0..12 {
        pad(&handle, &format!("a{}", i % 3), 512);
    }
    wait_for("group sink cut", || {
        find_lag(&handle.health().follower_lag, FollowerKind::Sink, "gbad").is_some_and(|l| l.cut)
    });
    let batch_dir = d.dir("node/p0000/replica/batches");
    wait_for("earliest batch file released", || {
        let names = batch_dir.list().unwrap_or_default();
        let firsts: Vec<u64> = names
            .iter()
            .filter_map(|name| zr_store::batches::batch_of(name))
            .collect();
        !firsts.is_empty() && !firsts.contains(&1)
    });
    let h = handle.health();
    assert!(!h.is_ok());
    let lag = find_lag(&h.follower_lag, FollowerKind::Sink, "gbad").unwrap();
    assert!(lag.cut);
    assert!(lag.bytes.is_some());
    runtime.shutdown();
}

#[test]
fn capped_failing_view_is_isolated_and_releases_log() {
    let d = disk();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(d.dir("node")).segment_size(SEGMENT))
        .configure(|cfg| {
            cfg.snapshot_every = 2;
            cfg.snapshot_on_shutdown = false;
            cfg.follower_idle = Duration::from_millis(1);
            cfg.scrub_rate = 0;
        })
        .view(|_| {
            Ok((
                Box::new(CountView {
                    name: "vfail".to_string(),
                    fail: Arc::new(AtomicBool::new(true)),
                }),
                Box::new(MemViewStore::new()),
            ))
        })
        .view_cap("vfail", 2 * SEGMENT)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let view = handle.view("vfail").unwrap();

    for _ in 0..16 {
        pad(&handle, "k", 2048);
    }
    wait_for(
        "capped view isolated out of service and segment 1 released",
        || {
            let h = handle.health();
            h.views_out_of_service == 1
                && h.followers.iter().any(|(p, name, msg)| {
                    *p == 0 && name == "vfail" && msg.contains("out of service:")
                })
                && headed_segments(&d).first().is_some_and(|s| s.1 > 1)
        },
    );
    let h = handle.health();
    assert!(!h.is_ok());
    assert!(matches!(view.get(0, b"k"), Err(StoreError::Corrupt(_))));
    assert!(matches!(
        view.scan(0, b"", |_, _| true),
        Err(StoreError::Corrupt(_))
    ));
    runtime.shutdown();
}

#[test]
fn retention_warning_fires_before_cap_and_clears_on_catch_up() {
    let sink = ControlledSink::new("warn_sink", 0, true);
    let sink_ctrl = sink.clone();
    let cap = 2000u64;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(MemStorage {
            log: MemLog::new(),
            unmeasured: false,
        })
        .configure(|cfg| {
            cfg.snapshot_every = 0;
            cfg.follower_slow_after = Duration::from_secs(30);
            cfg.follower_idle = Duration::from_millis(1);
            cfg.scrub_rate = 0;
        })
        .sink(move |_| Box::new(sink.clone()))
        .sink_cap("warn_sink", cap)
        .start()
        .unwrap();
    let handle = runtime.handle();

    // One padded command whose serialized payload lies between 50% and 100% of cap.
    pad(&handle, "k", 1200);
    wait_for("retention warning for warn_sink", || {
        handle
            .health()
            .log_retention_warnings
            .iter()
            .any(|(p, msg)| *p == 0 && msg.contains("warn_sink") && msg.contains("50%"))
    });
    let h = handle.health();
    let lag = find_lag(&h.follower_lag, FollowerKind::Sink, "warn_sink").unwrap();
    assert!(!lag.cut, "warning must fire before hitting cap: {lag:?}");
    assert!(
        !h.log_retention_warnings.is_empty(),
        "expected non-fatal retention warning"
    );

    // Let the sink catch up; the warning clears automatically.
    sink_ctrl.fail.store(false, Ordering::Release);
    wait_for("retention warning cleared after catch-up", || {
        handle.health().log_retention_warnings.is_empty()
    });
    assert!(handle.health().is_ok());
    runtime.shutdown();
}
