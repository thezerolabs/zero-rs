//! Unit tests for leader-only sink followers and reseed event recovery.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use zero_rs_engine::{Caller, Engine, EngineConfig, Follower, SinkFollower, SinkLead};
use zr_core::{Committed, Log, Lsn, PartitionId, Sink, SinkError, SinkEvent, Timestamp};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

const SEC: u64 = 1_000_000_000;

fn append_records(log: &MemLog, count: u64) -> Lsn {
    let mut engine: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    for i in 1..=count {
        engine.set_time(Timestamp(engine.now().0 + 1));
        engine.command(i, &Caller::key(b"acct"), None, Command::Deposit(1));
        for _ in 0..1000 {
            engine.tick();
            while engine.next_outcome().is_some() {}
            if engine.is_idle() {
                break;
            }
        }
        assert!(engine.is_idle(), "engine never became idle");
    }
    engine.durable()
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
            self.cv.notify_all();
        }
        while !*open {
            open = self.cv.wait(open).unwrap();
        }
    }

    fn wait_entered(&self) {
        let mut open = self.open.lock().unwrap();
        while !self.entered.load(Ordering::Acquire) {
            open = self.cv.wait(open).unwrap();
        }
    }
}

#[derive(Clone)]
struct ProbeSink {
    name: String,
    pos: Arc<AtomicU64>,
    pos_calls: Arc<AtomicU64>,
    fail_pos: Arc<AtomicBool>,
    fail_deliver: Arc<AtomicBool>,
    accept_event: Arc<AtomicBool>,
    delivered: Arc<Mutex<Vec<Lsn>>>,
    events: Arc<Mutex<Vec<SinkEvent>>>,
    event_calls: Arc<AtomicU64>,
    gate: Arc<Gate>,
}

impl ProbeSink {
    fn new(name: &str) -> Self {
        ProbeSink {
            name: name.to_string(),
            pos: Arc::new(AtomicU64::new(0)),
            pos_calls: Arc::new(AtomicU64::new(0)),
            fail_pos: Arc::new(AtomicBool::new(false)),
            fail_deliver: Arc::new(AtomicBool::new(false)),
            accept_event: Arc::new(AtomicBool::new(true)),
            delivered: Arc::new(Mutex::new(Vec::new())),
            events: Arc::new(Mutex::new(Vec::new())),
            event_calls: Arc::new(AtomicU64::new(0)),
            gate: Arc::new(Gate::open_gate()),
        }
    }

    fn set_pos(&self, lsn: u64) {
        self.pos.store(lsn, Ordering::SeqCst);
    }

    fn delivered(&self) -> Vec<u64> {
        self.delivered
            .lock()
            .unwrap()
            .iter()
            .map(|lsn| lsn.0)
            .collect()
    }

    fn events(&self) -> Vec<SinkEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl Sink for ProbeSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        self.pos_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_pos.load(Ordering::SeqCst) {
            return Err(SinkError("position unavailable".into()));
        }
        Ok(Lsn(self.pos.load(Ordering::SeqCst)))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        self.gate.wait();
        if self.fail_deliver.load(Ordering::SeqCst) {
            return Err(SinkError("delivery refused".into()));
        }
        let mut out = self.delivered.lock().unwrap();
        for rec in batch {
            out.push(rec.lsn);
            self.pos.store(rec.lsn.0, Ordering::SeqCst);
        }
        Ok(())
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        self.event_calls.fetch_add(1, Ordering::SeqCst);
        self.events.lock().unwrap().push(event.clone());
        if self.accept_event.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(SinkError("reseed refused".into()))
        }
    }
}

#[test]
fn paused_leader_only_delivers_nothing_and_polls_position_at_interval() {
    let log = MemLog::new();
    append_records(&log, 10);

    let sink = ProbeSink::new("out");
    let lead = SinkLead::new();
    let mut follower = SinkFollower::new(0, Box::new(sink.clone()), log.reader().unwrap())
        .leader_only(lead.clone(), Duration::from_secs(1));

    // Initial paused poll at t = 0 queries position once and delivers nothing.
    assert!(!follower.is_dormant());
    assert!(!follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 1);
    assert_eq!(follower.settled(), Lsn(0));
    assert!(sink.delivered().is_empty());
    assert!(follower.is_dormant());
    assert_eq!(follower.poll_in(), Some(Duration::from_secs(1)));

    // Before poll elapses, external position advances are not queried.
    sink.set_pos(4);
    lead.set_now(SEC - 1);
    assert!(follower.is_dormant());
    assert_eq!(follower.poll_in(), Some(Duration::from_nanos(1)));
    assert!(!follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 1);
    assert_eq!(follower.settled(), Lsn(0));

    // At exactly poll interval, position is queried and settled moves up.
    lead.set_now(SEC);
    assert!(!follower.is_dormant());
    assert_eq!(follower.poll_in(), None);
    assert!(follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 2);
    assert_eq!(follower.settled(), Lsn(4));
    assert!(sink.delivered().is_empty());

    // Monotonic clock guard on SinkLead::set_now ignores older timestamps.
    lead.set_now(SEC / 2);
    assert_eq!(lead.now(), SEC);

    // While paused, settled never moves backward if position reports less.
    sink.set_pos(2);
    lead.set_now(2 * SEC);
    assert!(!follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 3);
    assert_eq!(follower.settled(), Lsn(4));
    assert!(sink.delivered().is_empty());
}

#[test]
fn new_view_forgets_cursor_and_resumes_from_sink_position() {
    let log = MemLog::new();
    append_records(&log, 5);

    let sink = ProbeSink::new("out");
    let lead = SinkLead::leading(1);
    let mut follower = SinkFollower::new(0, Box::new(sink.clone()), log.reader().unwrap())
        .leader_only(lead.clone(), Duration::from_secs(1));

    // View 1 delivers 1..=5.
    assert!(follower.step().unwrap());
    assert_eq!(sink.delivered(), vec![1, 2, 3, 4, 5]);
    assert_eq!(follower.settled(), Lsn(5));
    let calls_after_v1 = sink.pos_calls.load(Ordering::SeqCst);
    assert_eq!(calls_after_v1, 1);

    // Subsequent step in the same view reuses its cached cursor.
    assert!(!follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 1);

    // Step down to backup at t = 5s: resets leadership without immediate poll.
    lead.set_now(5 * SEC);
    lead.set_view(0);
    assert!(!follower.is_dormant());
    assert!(!follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 1);
    assert!(follower.is_dormant());

    // Another primary commits 6..=10 and advances the shared sink to 8.
    append_records(&log, 5);
    sink.set_pos(8);

    // Promoted to view 2: forgets cached cursor (5), reads position (8), delivers 9..=10.
    lead.set_view(2);
    assert!(!follower.is_dormant());
    assert!(follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 2);
    assert_eq!(sink.delivered(), vec![1, 2, 3, 4, 5, 9, 10]);
    assert_eq!(follower.settled(), Lsn(10));

    // Direct view jump 2 -> 4 (never seeing 0) with lower sink position (7):
    // forgets cursor (10), reads 7, re-delivers 8..=10.
    sink.set_pos(7);
    lead.set_view(4);
    assert!(!follower.is_dormant());
    assert!(follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 3);
    assert_eq!(sink.delivered(), vec![1, 2, 3, 4, 5, 9, 10, 8, 9, 10]);
    assert_eq!(follower.settled(), Lsn(10));

    // Transient error during promotion to view 5 keeps view 5 pending so the
    // retry still re-reads position afresh.
    sink.set_pos(9);
    sink.fail_pos.store(true, Ordering::SeqCst);
    lead.set_view(5);
    assert!(follower.step().is_err());
    sink.fail_pos.store(false, Ordering::SeqCst);
    assert!(!follower.is_dormant());
    assert!(follower.step().unwrap());
    assert_eq!(sink.delivered(), vec![1, 2, 3, 4, 5, 9, 10, 8, 9, 10, 10]);
}

#[test]
fn delivery_in_flight_completes_when_leadership_drops() {
    let log = MemLog::new();
    append_records(&log, 4);

    let sink = ProbeSink::new("out");
    sink.gate.close();
    let gate = sink.gate.clone();
    let lead = SinkLead::leading(1);
    let mut follower = SinkFollower::new(0, Box::new(sink.clone()), log.reader().unwrap())
        .leader_only(lead.clone(), Duration::from_secs(1));

    let handle = std::thread::spawn(move || {
        let moved = follower.step().unwrap();
        (moved, follower)
    });

    gate.wait_entered();
    // Drop leadership while deliver() is blocked in flight.
    lead.set_view(0);
    gate.open();

    let (moved, mut follower) = handle.join().unwrap();
    assert!(moved);
    assert_eq!(sink.delivered(), vec![1, 2, 3, 4]);
    assert_eq!(follower.settled(), Lsn(4));

    // Further writes are not delivered after stepping down.
    append_records(&log, 4);
    assert!(!follower.step().unwrap());
    assert_eq!(sink.delivered(), vec![1, 2, 3, 4]);
}

#[test]
fn position_ahead_of_replica_waits_without_error() {
    let log = MemLog::new();
    append_records(&log, 3);

    let sink = ProbeSink::new("out");
    sink.set_pos(7);
    let lead = SinkLead::new();
    let mut follower = SinkFollower::new(0, Box::new(sink.clone()), log.reader().unwrap())
        .leader_only(lead.clone(), Duration::from_secs(1));

    // Paused backup observes position ahead of its local durable tail.
    assert!(follower.step().unwrap());
    assert_eq!(follower.settled(), Lsn(7));
    assert!(sink.delivered().is_empty());

    // Promoted leader with position still ahead reads nothing and waits cleanly.
    lead.set_view(1);
    assert!(!follower.step().unwrap());
    assert_eq!(follower.settled(), Lsn(7));
    assert!(sink.delivered().is_empty());

    // Once the replica catches up past 7, delivery starts at 8.
    append_records(&log, 7);
    assert!(follower.step().unwrap());
    assert_eq!(sink.delivered(), vec![8, 9, 10]);
    assert_eq!(follower.settled(), Lsn(10));
}

#[test]
fn reseed_required_fires_once_polls_position_and_resumes_clearing_cut() {
    let log = MemLog::new();
    append_records(&log, 12);

    let sink = ProbeSink::new("idx");
    sink.set_pos(2);
    let mut follower = SinkFollower::new(3, Box::new(sink.clone()), log.reader().unwrap())
        .starting_at(Lsn(2))
        .with_snapshot(Lsn(10));

    // Cut before the log releases: dormant so the driver does not spin.
    follower.cut();
    assert!(follower.is_cut());
    assert!(follower.is_dormant());
    assert!(follower.step().is_err());
    assert!(sink.events().is_empty());

    // Release log before LSN 8: follower wakes and raises ReseedRequired once.
    log.reopen().release_before(Lsn(8)).unwrap();
    assert!(!follower.is_dormant());
    assert!(follower.step().is_err());
    assert_eq!(
        sink.events(),
        vec![SinkEvent::ReseedRequired {
            partition: 3,
            held: Lsn(2),
            first: Lsn(8),
            snapshot: Lsn(10),
        }]
    );
    assert!(!follower.is_dormant());
    assert!(follower.is_cut());

    // Retries poll position without repeating ReseedRequired while snapshot 10
    // still covers the start of the log.
    let before_polls = sink.pos_calls.load(Ordering::SeqCst);
    assert!(follower.step().is_err());
    sink.set_pos(6);
    assert!(follower.step().is_err());
    log.reopen().release_before(Lsn(10)).unwrap();
    assert!(follower.step().is_err());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), before_polls + 3);
    assert_eq!(sink.events().len(), 1);
    assert!(follower.is_cut());

    // Once position reaches snapshot 10 (>= first - 1 = 9), cut clears and
    // records 11..=12 are delivered in order.
    sink.set_pos(10);
    assert!(follower.step().unwrap());
    assert!(!follower.is_cut());
    assert!(!follower.is_dormant());
    assert_eq!(sink.delivered(), vec![11, 12]);
    assert_eq!(follower.settled(), Lsn(12));
    assert_eq!(sink.events().len(), 1);
}

#[test]
fn slow_reseed_past_advertised_snapshot_notifies_again_with_newer_snapshot() {
    let log = MemLog::new();
    append_records(&log, 16);
    log.reopen().release_before(Lsn(6)).unwrap();

    let sink = ProbeSink::new("idx");
    let mut follower = SinkFollower::new(0, Box::new(sink.clone()), log.reader().unwrap())
        .starting_at(Lsn(0))
        .with_snapshot(Lsn(8));
    follower.cut();

    assert!(follower.step().is_err());
    assert_eq!(sink.events().len(), 1);

    // Log advances past snapshot 8 (first = 12 > 8 + 1) and a newer snapshot exists.
    log.reopen().release_before(Lsn(12)).unwrap();
    follower.set_snapshot(Lsn(14));
    assert!(follower.step().is_err());
    assert_eq!(
        sink.events(),
        vec![
            SinkEvent::ReseedRequired {
                partition: 0,
                held: Lsn(0),
                first: Lsn(6),
                snapshot: Lsn(8),
            },
            SinkEvent::ReseedRequired {
                partition: 0,
                held: Lsn(0),
                first: Lsn(12),
                snapshot: Lsn(14),
            },
        ]
    );

    // Another retry with unchanged snapshot does not emit a third event.
    assert!(follower.step().is_err());
    assert_eq!(sink.events().len(), 2);

    // Reseed to 14 resumes cleanly at 15..=16.
    sink.set_pos(14);
    assert!(follower.step().unwrap());
    assert!(!follower.is_cut());
    assert_eq!(sink.delivered(), vec![15, 16]);
}

#[test]
fn refused_reseed_becomes_dormant_without_repeating_event() {
    let log = MemLog::new();
    append_records(&log, 10);
    log.reopen().release_before(Lsn(6)).unwrap();

    let sink = ProbeSink::new("plain");
    sink.accept_event.store(false, Ordering::SeqCst);
    let mut follower = SinkFollower::new(0, Box::new(sink.clone()), log.reader().unwrap())
        .starting_at(Lsn(0))
        .with_snapshot(Lsn(8));
    follower.cut();

    assert!(!follower.is_dormant());
    assert!(follower.step().is_err());
    assert_eq!(sink.event_calls.load(Ordering::SeqCst), 1);
    assert!(follower.is_dormant());
    assert!(follower.is_cut());

    // Even if stepped manually again, the event is not fired twice.
    assert!(follower.step().is_err());
    assert_eq!(sink.event_calls.load(Ordering::SeqCst), 1);
    assert!(follower.is_dormant());
}

#[test]
fn paused_leader_only_never_raises_reseed_until_promoted() {
    let log = MemLog::new();
    append_records(&log, 14);
    log.reopen().release_before(Lsn(9)).unwrap();

    let sink = ProbeSink::new("shared");
    let lead = SinkLead::new();
    let mut follower = SinkFollower::new(0, Box::new(sink.clone()), log.reader().unwrap())
        .starting_at(Lsn(0))
        .with_snapshot(Lsn(12))
        .leader_only(lead.clone(), Duration::from_secs(1));
    follower.cut();

    // Multiple paused polls raise no reseed event and deliver nothing.
    for tick in 0..4u64 {
        lead.set_now(tick * SEC);
        assert!(!follower.step().unwrap());
    }
    assert!(sink.events().is_empty());
    assert!(sink.delivered().is_empty());
    assert!(follower.is_cut());

    // Promotion with position still at 0 raises ReseedRequired once.
    lead.set_view(2);
    assert!(!follower.is_dormant());
    assert!(follower.step().is_err());
    assert_eq!(
        sink.events(),
        vec![SinkEvent::ReseedRequired {
            partition: 0,
            held: Lsn(0),
            first: Lsn(9),
            snapshot: Lsn(12),
        }]
    );

    // Separate follower whose shared sink advanced past `first - 1` while paused
    // clears `cut` on promotion without raising any reseed event, even when a
    // paused poll already recorded that position before promotion.
    let sink2 = ProbeSink::new("shared2");
    let lead2 = SinkLead::new();
    let mut follower2 = SinkFollower::new(0, Box::new(sink2.clone()), log.reader().unwrap())
        .starting_at(Lsn(0))
        .with_snapshot(Lsn(12))
        .leader_only(lead2.clone(), Duration::from_secs(1));
    follower2.cut();
    sink2.set_pos(11);
    lead2.set_now(SEC);
    assert!(follower2.step().unwrap());
    lead2.set_view(3);
    assert!(follower2.step().unwrap());
    assert!(!follower2.is_cut());
    assert!(sink2.events().is_empty());
    assert_eq!(sink2.delivered(), vec![12, 13, 14]);
}

#[test]
fn paused_poll_error_respects_poll_interval_and_clears_on_recovery() {
    let log = MemLog::new();
    append_records(&log, 5);

    let sink = ProbeSink::new("out");
    sink.fail_pos.store(true, Ordering::SeqCst);
    let lead = SinkLead::new();
    let mut follower = SinkFollower::new(0, Box::new(sink.clone()), log.reader().unwrap())
        .leader_only(lead.clone(), Duration::from_secs(1));

    // Initial poll fails at t = 0 and stays dormant until t = 1s.
    assert!(follower.step().is_err());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 1);
    assert!(follower.is_dormant());

    lead.set_now(SEC / 2);
    assert!(follower.is_dormant());
    assert!(follower.step().is_err());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 1);

    // At t = 1s position succeeds and advances settled.
    sink.fail_pos.store(false, Ordering::SeqCst);
    sink.set_pos(3);
    lead.set_now(SEC);
    assert!(!follower.is_dormant());
    assert!(follower.step().unwrap());
    assert_eq!(sink.pos_calls.load(Ordering::SeqCst), 2);
    assert_eq!(follower.settled(), Lsn(3));
}
