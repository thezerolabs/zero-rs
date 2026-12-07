//! Engine tests for bounded overlapping log appends (`Flying` ring).
//!
//! Verifies that `Engine` keeps up to `Log::appends_in_flight()` appends in
//! flight at once, releases outcomes strictly in log order, treats
//! `LogError::Busy` while appends are in flight as retry-later (stopping only
//! when nothing is in flight), halts cleanly on a failed middle append, and
//! drains in-flight appends before issuing a group membership change alone.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

use zr_core::{Log, LogError, LogReader, Lsn, Records, Timestamp};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};

type E = Engine<Ledger, u64>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Batch,
    Change,
}

struct Entry {
    last: Lsn,
    kind: Kind,
    records: Vec<Vec<u8>>,
    result: Option<Result<Lsn, LogError>>,
}

struct Shared {
    cap: usize,
    next_lsn: u64,
    durable: Lsn,
    stopped: bool,
    force_busy: bool,
    most_in_flight: usize,
    history: Vec<(Kind, usize)>,
    queue: VecDeque<Entry>,
    mem: MemLog,
}

#[derive(Clone)]
struct MultiLog {
    shared: Arc<Mutex<Shared>>,
}

impl MultiLog {
    fn new(cap: usize) -> MultiLog {
        MultiLog {
            shared: Arc::new(Mutex::new(Shared {
                cap,
                next_lsn: 1,
                durable: Lsn::ZERO,
                stopped: false,
                force_busy: false,
                most_in_flight: 0,
                history: Vec::new(),
                queue: VecDeque::new(),
                mem: MemLog::new(),
            })),
        }
    }

    fn in_flight(&self) -> usize {
        self.shared.lock().unwrap().queue.len()
    }

    fn most_in_flight(&self) -> usize {
        self.shared.lock().unwrap().most_in_flight
    }

    fn set_force_busy(&self, on: bool) {
        self.shared.lock().unwrap().force_busy = on;
    }

    fn history(&self) -> Vec<(Kind, usize)> {
        self.shared.lock().unwrap().history.clone()
    }

    /// Marks the queued append at index `idx` (0 = oldest) complete with `Ok`.
    fn complete_at(&self, idx: usize) {
        let mut s = self.shared.lock().unwrap();
        let entry = &mut s.queue[idx];
        entry.result = Some(Ok(entry.last));
    }

    /// Marks the queued append at index `idx` complete with an I/O error.
    fn fail_at(&self, idx: usize) {
        let mut s = self.shared.lock().unwrap();
        s.queue[idx].result = Some(Err(LogError::Io(io::Error::other("injected failure"))));
    }
}

impl Log for MultiLog {
    fn last(&self) -> Lsn {
        self.shared.lock().unwrap().durable
    }

    fn first(&self) -> Lsn {
        Lsn(1)
    }

    fn appends_in_flight(&self) -> usize {
        self.shared.lock().unwrap().cap
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        let mut s = self.shared.lock().unwrap();
        if s.stopped {
            return Err(LogError::Stopped);
        }
        if s.force_busy || s.queue.len() >= s.cap {
            return Err(LogError::Busy);
        }
        let count = records.len() as u64;
        let last = Lsn(s.next_lsn + count - 1);
        s.next_lsn += count;
        let raw: Vec<Vec<u8>> = records.iter().map(|r| r.to_vec()).collect();
        s.queue.push_back(Entry {
            last,
            kind: Kind::Batch,
            records: raw,
            result: None,
        });
        let len = s.queue.len();
        s.most_in_flight = s.most_in_flight.max(len);
        s.history.push((Kind::Batch, len));
        Ok(())
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        let mut s = self.shared.lock().unwrap();
        if s.stopped {
            return Err(LogError::Stopped);
        }
        if !s.queue.is_empty() {
            return Err(LogError::Busy);
        }
        let last = Lsn(s.next_lsn);
        s.next_lsn += 1;
        s.queue.push_back(Entry {
            last,
            kind: Kind::Change,
            records: vec![record.to_vec()],
            result: None,
        });
        s.history.push((Kind::Change, 1));
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let mut s = self.shared.lock().unwrap();
        if s.stopped {
            return None;
        }
        s.queue.front()?.result.as_ref()?;
        let entry = s.queue.pop_front()?;
        let res = entry.result?;
        match res {
            Ok(lsn) => {
                let mut r = Records::new();
                for rec in &entry.records {
                    r.push(rec);
                }
                if entry.kind == Kind::Batch {
                    s.mem.begin_append(&r).unwrap();
                    let _ = s.mem.poll_append();
                }
                s.durable = lsn;
                Some(Ok(lsn))
            }
            Err(e) => {
                s.stopped = true;
                s.queue.clear();
                Some(Err(e))
            }
        }
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.shared.lock().unwrap().mem.replay(from, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.shared.lock().unwrap().mem.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        self.shared.lock().unwrap().mem.reader()
    }
}

fn open(cap: usize) -> (MultiLog, E) {
    let log = MultiLog::new(cap);
    let mut e = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.set_time(Timestamp(1_000_000));
    (log, e)
}

fn drain_accepted(e: &mut E) -> Vec<(u64, Lsn)> {
    let mut out = Vec::new();
    while let Some((tok, outcome)) = e.next_outcome() {
        if let Outcome::Accepted { position, .. } = outcome {
            out.push((tok, position.lsn));
        }
    }
    out
}

#[test]
fn engine_overlaps_up_to_cap_and_answers_strictly_in_order() {
    let (log, mut e) = open(4);
    for tok in 1..=5u64 {
        e.command(tok, &Caller::key(b"a"), None, Command::Deposit(1));
        e.tick();
    }
    assert_eq!(log.in_flight(), 4);
    assert_eq!(log.most_in_flight(), 4);
    assert!(e.is_appending());

    // Complete 4th, 3rd, and 2nd out of order: nothing released until 1st finishes.
    log.complete_at(3);
    log.complete_at(2);
    log.complete_at(1);
    e.tick();
    assert!(drain_accepted(&mut e).is_empty());
    assert_eq!(log.in_flight(), 4);

    // Complete 1st: 1..=4 release strictly in order, and held command 5 starts.
    log.complete_at(0);
    e.tick();
    assert_eq!(
        drain_accepted(&mut e),
        vec![(1, Lsn(1)), (2, Lsn(2)), (3, Lsn(3)), (4, Lsn(4))]
    );
    assert_eq!(log.in_flight(), 1);

    log.complete_at(0);
    e.tick();
    assert_eq!(drain_accepted(&mut e), vec![(5, Lsn(5))]);
    assert!(e.is_idle());
}

#[test]
fn busy_with_flying_retries_later_while_busy_when_empty_stops_engine() {
    let (log, mut e) = open(4);
    e.command(1, &Caller::key(b"a"), None, Command::Deposit(1));
    e.tick();
    assert_eq!(log.in_flight(), 1);

    // Return Busy while batch 1 is still flying (e.g. rolling segment).
    log.set_force_busy(true);
    e.command(2, &Caller::key(b"a"), None, Command::Deposit(1));
    e.tick();
    assert!(!e.is_stopped(), "Busy with an append in flight must retry");
    assert_eq!(log.in_flight(), 1);

    // Clearing Busy and finishing batch 1 launches held batch 2.
    log.set_force_busy(false);
    log.complete_at(0);
    e.tick();
    assert_eq!(drain_accepted(&mut e), vec![(1, Lsn(1))]);
    assert_eq!(log.in_flight(), 1);
    log.complete_at(0);
    e.tick();
    assert_eq!(drain_accepted(&mut e), vec![(2, Lsn(2))]);
    assert!(e.is_idle());

    // Busy when NOTHING is in flight is a broken log contract and stops engine.
    log.set_force_busy(true);
    e.command(3, &Caller::key(b"a"), None, Command::Deposit(1));
    e.tick();
    assert!(e.is_stopped(), "Busy with nothing in flight must stop");
}

#[test]
fn failed_middle_append_halts_engine_without_answering_later_batch() {
    let (log, mut e) = open(4);
    for tok in 1..=3u64 {
        e.command(tok, &Caller::key(b"a"), None, Command::Deposit(1));
        e.tick();
    }
    assert_eq!(log.in_flight(), 3);

    log.complete_at(0);
    log.fail_at(1);
    log.complete_at(2);
    e.tick();

    assert!(e.is_stopped());
    assert!(!e.is_appending());
    let accepted = drain_accepted(&mut e);
    assert!(
        accepted.iter().all(|(tok, _)| *tok == 1),
        "nothing at or after failed token 2 may be accepted: {accepted:?}"
    );
}

#[test]
fn group_change_drains_in_flight_batches_and_flies_alone() {
    let (log, mut e) = open(4);
    e.command(1, &Caller::key(b"a"), None, Command::Deposit(1));
    e.tick();
    e.command(2, &Caller::key(b"a"), None, Command::Deposit(1));
    e.tick();
    assert_eq!(log.in_flight(), 2);

    // Queue command 3 in `building`, then schedule a membership change, then
    // queue command 4 after the change (must wait until change completes).
    e.command(3, &Caller::key(b"a"), None, Command::Deposit(1));
    let change_lsn = e.change(b"members-v2").unwrap();
    assert_eq!(change_lsn, Lsn(4));
    e.command(4, &Caller::key(b"a"), None, Command::Deposit(1));
    e.tick();
    assert_eq!(log.in_flight(), 2, "must not start before/change/4 yet");

    // Finish batch 1 only: batch 2 still flies, so nothing new begins.
    log.complete_at(0);
    e.tick();
    assert_eq!(log.in_flight(), 1);

    // Finish batch 2: `change.before` (command 3) now flies alone.
    log.complete_at(0);
    e.tick();
    assert_eq!(log.in_flight(), 1);

    // Finish `change.before`: `change.record` now flies alone.
    log.complete_at(0);
    e.tick();
    assert_eq!(log.in_flight(), 1);

    // Finish `change.record`: command 4 now starts.
    log.complete_at(0);
    e.tick();
    assert_eq!(log.in_flight(), 1);

    log.complete_at(0);
    e.tick();
    assert_eq!(
        drain_accepted(&mut e),
        vec![(1, Lsn(1)), (2, Lsn(2)), (3, Lsn(3)), (4, Lsn(5))]
    );
    assert!(e.is_idle());
    assert_eq!(
        log.history(),
        vec![
            (Kind::Batch, 1),
            (Kind::Batch, 2),
            (Kind::Batch, 1),
            (Kind::Change, 1),
            (Kind::Batch, 1),
        ]
    );
}
