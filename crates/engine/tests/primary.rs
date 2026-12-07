//! The engine of a replicated partition's primary: opened from a copy of the
//! partition, stopped as a step-down when its replica leaves the view, and
//! the member that drives it beside a replica of the group.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zr_cluster::{
    Boot, Config, DiskDone, DiskOp, Found, OpenReader, Output, ReadPoint, Replica, Role, replicated,
};
use zr_core::{Log, LogError, LogReader, Lsn, Position, RefusalCode};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};
use zr_wal::SuperblockState;
use zr_wal::batch::{batch_records, check_batch, decode_batch_header};

use zero_rs_engine::{Caller, Core, Engine, EngineConfig, EngineError, Member, Outcome};

type Out = Outcome<Ledger>;
type E = Engine<Ledger, u64>;

fn open(log: &MemLog) -> E {
    Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap()
}

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn accepted(lsn: u64, balance: u64) -> Out {
    Outcome::Accepted {
        position: pos(lsn),
        reply: Balance(balance),
        duplicate: false,
    }
}

fn drain(e: &mut E) -> Vec<(u64, Out)> {
    let mut out = Vec::new();
    while let Some(o) = e.next_outcome() {
        out.push(o);
    }
    out
}

fn settle(e: &mut E) -> Vec<(u64, Out)> {
    let mut out = drain(e);
    for _ in 0..1000 {
        e.tick();
        out.extend(drain(e));
        if e.is_idle() {
            return out;
        }
    }
    panic!("the engine never became idle");
}

fn deposit(e: &mut E, token: u64, key: &[u8], amount: u64) {
    e.command(token, &Caller::key(key), None, Command::Deposit(amount));
}

fn snapshot(e: &E) -> Vec<u8> {
    let mut bytes = Vec::new();
    assert!(e.core().snapshot(&mut bytes));
    bytes
}

fn not_leader(outcome: &Out, leader: Option<u16>) -> bool {
    outcome
        .refusal()
        .is_some_and(|r| r.code == RefusalCode::NotLeader && r.leader == leader)
}

fn ended_not_leader(outcome: &Out, leader: Option<u16>) -> bool {
    matches!(outcome, Outcome::Ended { refusal, .. }
        if refusal.code == RefusalCode::NotLeader && refusal.leader == leader)
}

#[test]
fn an_engine_that_steps_down_refuses_what_it_held_as_not_leader_naming_the_primary() {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 5))]);
    e.subscribe(50, b"a");
    e.subscribe(51, b"b");
    assert_eq!(drain(&mut e).len(), 2);

    log.hold(true);
    let a = Caller::key(b"a");
    deposit(&mut e, 2, b"a", 7);
    e.tick();
    deposit(&mut e, 3, b"a", 1);
    e.query(4, &a, None, Query::Balance);
    e.subscribe(52, b"a");
    assert!(drain(&mut e).is_empty());

    e.step_down(Some(2));
    assert!(e.is_stopped());
    let out = drain(&mut e);
    let mut tokens: Vec<u64> = out.iter().map(|(t, _)| *t).collect();
    tokens.sort();
    // The pushes for the two deposits are dropped. Every request is
    // answered once, and every subscriber is told once, naming the primary.
    assert_eq!(tokens, vec![2, 3, 4, 50, 51, 52]);
    for (token, outcome) in &out {
        match token {
            50 | 51 => {
                assert!(ended_not_leader(outcome, Some(2)), "{token}: {outcome:?}");
                assert!(!outcome.is_answer() && outcome.is_final());
            }
            _ => {
                assert!(not_leader(outcome, Some(2)), "{token}: {outcome:?}");
                assert!(outcome.is_answer());
            }
        }
    }

    // From here on everything is refused the same way, and the log is left
    // alone.
    let appends = log.appends();
    log.hold(false);
    deposit(&mut e, 6, b"a", 1);
    e.query(7, &a, None, Query::Balance);
    e.signal(8, b"a", Bytes::new());
    e.subscribe(9, b"a");
    e.unsubscribe(10, b"a");
    assert!(!e.tick());
    let out = drain(&mut e);
    assert_eq!(out.len(), 5);
    assert!(out.iter().all(|(_, o)| not_leader(o, Some(2))), "{out:?}");
    assert_eq!(log.appends(), appends);
    assert!(e.stop_reason().is_some());

    // A second step-down, or a stop, changes nothing.
    e.step_down(Some(1));
    e.halt("stopped by the test");
    assert!(drain(&mut e).is_empty());
}

#[test]
fn an_append_that_fails_because_the_replica_left_the_view_is_a_step_down() {
    let store = MemLog::new();
    let open: OpenReader = Arc::new(move || store.reader());
    let (log, feed) = replicated(Lsn::ZERO, ReadPoint::new(), open, 1 << 20);
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.subscribe(50, b"a");
    assert_eq!(drain(&mut e).len(), 1);
    deposit(&mut e, 1, b"a", 5);
    e.tick();
    assert!(feed.busy(), "the batch waits for the replica");
    feed.step_down(3, Some(1));
    e.tick();
    assert!(e.is_stopped());
    let out = drain(&mut e);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(out.iter().any(|(t, o)| *t == 1 && not_leader(o, Some(1))));
    assert!(
        out.iter()
            .any(|(t, o)| *t == 50 && ended_not_leader(o, Some(1)))
    );
}

#[test]
fn an_engine_opened_from_a_copy_of_the_partition_replays_only_what_follows_it() {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    deposit(&mut e, 2, b"a", 7);
    settle(&mut e);
    let copy = e
        .core()
        .duplicate()
        .expect("the copy is made")
        .expect("the ledger takes snapshots");
    assert_eq!(copy.applied(), Lsn(2));
    deposit(&mut e, 3, b"a", 1);
    deposit(&mut e, 4, b"b", 2);
    settle(&mut e);
    let whole = snapshot(&e);
    drop(e);

    let mut again: E =
        Engine::from_core(copy, (), Box::new(log.reopen()), EngineConfig::default()).unwrap();
    assert_eq!(snapshot(&again), whole);
    assert_eq!(again.state().balance(b"a"), 13);
    deposit(&mut again, 1, b"b", 1);
    assert_eq!(settle(&mut again), vec![(1, accepted(5, 3))]);

    // A copy the log is behind, or a copy of another partition, is refused.
    let ahead = again.core().duplicate().unwrap().unwrap();
    assert!(matches!(
        Engine::<Ledger, u64>::from_core(
            ahead,
            (),
            Box::new(MemLog::new()),
            EngineConfig::default()
        ),
        Err(EngineError::Snapshot(_))
    ));
    let other = Core::new(Arc::new(Ledger), 1, 1000, 1 << 20);
    assert!(matches!(
        Engine::<Ledger, u64>::from_core(
            other,
            (),
            Box::new(log.reopen()),
            EngineConfig::default()
        ),
        Err(EngineError::Snapshot(_))
    ));
}

// ---- a member alone in its group

/// Batches kept in memory, by first position, as one replica's store.
type Batches = Arc<Mutex<BTreeMap<u64, Bytes>>>;

/// Reads the batches of a store as far as they are written.
struct StoreReader(Batches);

impl LogReader for StoreReader {
    fn last(&self) -> Lsn {
        let batches = self.0.lock().unwrap();
        batches
            .values()
            .next_back()
            .and_then(|b| decode_batch_header(b).ok())
            .map_or(Lsn::ZERO, |h| h.last())
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let batches = self.0.lock().unwrap().clone();
        let mut at = from;
        let mut count = 0;
        while count < max {
            let Some((&first, bytes)) = batches.range(..=at.0).next_back() else {
                break;
            };
            let h = check_batch(bytes).map_err(|e| LogError::Corrupt {
                lsn: Lsn(first),
                detail: e.to_string(),
            })?;
            if h.last() < at {
                break;
            }
            for (k, record) in batch_records(bytes).enumerate() {
                let lsn = Lsn(first + k as u64);
                if lsn < at {
                    continue;
                }
                if count == max {
                    return Ok(at);
                }
                visit(lsn, record)?;
                at = lsn.next();
                count += 1;
            }
        }
        Ok(at)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

/// One replica that is a group on its own, its store in memory, and the
/// member beside it.
struct Alone {
    replica: Replica,
    member: Member<Ledger, u64>,
    batches: Batches,
    superblock: Option<SuperblockState>,
    pending: VecDeque<DiskOp>,
    now: u64,
    fail_next_write: bool,
    out: Vec<(u64, Out)>,
}

impl Alone {
    fn new() -> Alone {
        let batches: Batches = Arc::default();
        let superblock = SuperblockState {
            cluster_id: 9,
            ..SuperblockState::default()
        };
        let boot = Boot {
            superblock: Some(superblock),
            area: None,
            batches: Vec::<Found>::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let replica = Replica::new(Config::new(9, 0, 0, 1, 5), boot, 0, &mut out).unwrap();
        let reader = batches.clone();
        let open: OpenReader =
            Arc::new(move || Ok(Box::new(StoreReader(reader.clone())) as Box<dyn LogReader>));
        let member = Member::new(EngineConfig::default(), ReadPoint::new(), open);
        let mut g = Alone {
            replica,
            member,
            batches,
            superblock: Some(superblock),
            pending: VecDeque::new(),
            now: 0,
            fail_next_write: false,
            out: Vec::new(),
        };
        g.carry_out(out);
        g
    }

    /// Calls the replica, then the member, then carries out what they ask.
    fn call(
        &mut self,
        f: impl FnOnce(&mut Replica, &mut Member<Ledger, u64>, u64, &mut Vec<Output>),
    ) {
        let mut out = Vec::new();
        f(&mut self.replica, &mut self.member, self.now, &mut out);
        self.member
            .after(&mut self.replica, &mut out, &mut |_, _| {});
        self.carry_out(out);
        while let Some(o) = self.member.next_outcome() {
            self.out.push(o);
        }
    }

    fn carry_out(&mut self, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Disk(op) => self.pending.push_back(op),
                Output::Send { .. } => panic!("a replica alone sends to no one"),
                _ => {}
            }
        }
    }

    fn disk(&mut self, op: DiskOp) -> DiskDone {
        let writes = !matches!(op, DiskOp::Read { .. });
        if writes && self.fail_next_write {
            self.fail_next_write = false;
            return DiskDone::Failed;
        }
        let mut batches = self.batches.lock().unwrap();
        match op {
            DiskOp::Append { first, frame } | DiskOp::Replace { first, frame } => {
                batches.insert(first, frame);
                DiskDone::Done
            }
            DiskOp::Truncate { after } => {
                let _ = batches.split_off(&(after + 1));
                DiskDone::Done
            }
            DiskOp::Remove { first, last } => {
                batches.retain(|at, _| !(first..=last).contains(at));
                DiskDone::Done
            }
            DiskOp::Read { first } => DiskDone::Read(batches.get(&first).cloned()),
            DiskOp::Superblock(state) | DiskOp::SuperblockWithArea(state, _) => {
                self.superblock = Some(state);
                DiskDone::Done
            }
            DiskOp::Release { upto } => {
                *batches = batches.split_off(&(upto + 1));
                DiskDone::Done
            }
            DiskOp::SnapRead { .. } => DiskDone::Chunk {
                total: 0,
                bytes: Bytes::new(),
            },
            // A replica alone follows no log, so it is never given a batch
            // to write over one it cannot read, nor a snapshot of a peer.
            DiskOp::Overwrite { .. } | DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => {
                DiskDone::Refused
            }
        }
    }

    /// Carries out the disk operations given so far, lets a millisecond
    /// pass, and builds the engine once the replica is ready for one.
    fn step(&mut self) {
        for _ in 0..self.pending.len() {
            let Some(op) = self.pending.pop_front() else {
                break;
            };
            let done = self.disk(op);
            self.call(|r, _, now, out| r.disk_done(now, done, out));
        }
        self.now += 1_000_000;
        self.call(|r, _, now, out| r.tick(now, out));
        if self.member.wants_core(&self.replica).is_some() {
            let core = Core::new(Arc::new(Ledger), 0, 1000, 1 << 20);
            assert!(self.member.promote(&self.replica, core, ()).unwrap());
        }
    }

    fn ready(&mut self) {
        for _ in 0..100 {
            if self.member.engine().is_some() {
                return;
            }
            self.step();
        }
        panic!("the member never built its engine");
    }

    fn take(&mut self) -> Vec<(u64, Out)> {
        std::mem::take(&mut self.out)
    }
}

#[test]
fn a_member_alone_in_its_group_answers_only_what_the_group_committed() {
    let mut g = Alone::new();
    let caller = Caller::key(b"a");
    g.member.command(1, &caller, None, Command::Deposit(5));
    assert!(
        g.take().is_empty(),
        "the answer of a member with no engine comes out on the next call"
    );
    g.call(|_, _, _, _| {});
    let out = g.take();
    assert_eq!(out.len(), 1);
    assert!(out[0].1.refusal().is_some(), "{:?}", out[0]);

    g.ready();
    assert_eq!(g.replica.role(), Role::Primary);
    assert_eq!(g.member.stats().promotions, 1);
    g.member.command(2, &caller, None, Command::Deposit(5));
    g.call(|_, _, _, _| {});
    assert!(g.take().is_empty(), "nothing before the batch is committed");
    assert!(
        g.pending
            .iter()
            .any(|op| matches!(op, DiskOp::Append { first: 1, .. })),
        "the batch is on its way to the disk"
    );
    g.step();
    assert_eq!(g.take(), vec![(2, accepted(1, 5))]);
    assert_eq!(g.replica.commit(), Lsn(1));
    assert_eq!(g.member.point().get(), Lsn(1));

    // A query waits for the read barrier, then the engine answers it.
    g.call(|r, m, now, out| m.query(r, now, 3, &caller, None, Query::Balance, out));
    for _ in 0..5 {
        g.step();
    }
    let out = g.take();
    assert!(
        matches!(
            &out[..],
            [(
                3,
                Outcome::Answer {
                    answer: Answer(5),
                    ..
                }
            )]
        ),
        "{out:?}"
    );
    assert_eq!(g.member.stats().queries_read, 1);
}

#[test]
fn a_member_whose_replica_stops_refuses_what_its_engine_held_and_all_that_follows() {
    let mut g = Alone::new();
    g.ready();
    let caller = Caller::key(b"a");
    g.member.subscribe(50, b"a");
    g.member.command(1, &caller, None, Command::Deposit(5));
    g.call(|_, _, _, _| {});
    g.step();
    let out = g.take();
    assert!(
        out.iter()
            .any(|(t, o)| *t == 50 && matches!(o, Outcome::Subscribed { .. })),
        "{out:?}"
    );
    assert!(out.contains(&(1, accepted(1, 5))), "{out:?}");

    g.fail_next_write = true;
    g.member.command(2, &caller, None, Command::Deposit(5));
    g.call(|_, _, _, _| {});
    g.step();
    assert_eq!(g.replica.role(), Role::Stopped);
    assert!(g.member.engine().is_none());
    assert_eq!(g.member.stats().stops, 1);
    let out = g.take();
    assert_eq!(out.len(), 2, "{out:?}");
    for (token, outcome) in &out {
        let code = match outcome {
            Outcome::Ended { refusal, .. } => refusal.code,
            o => o.refusal().expect("a refusal").code,
        };
        assert_eq!(code, RefusalCode::Stopped, "{token}: {outcome:?}");
    }

    g.member.command(3, &caller, None, Command::Deposit(5));
    g.call(|_, _, _, _| {});
    let out = g.take();
    assert!(
        matches!(&out[..], [(3, o)] if o.refusal().is_some_and(|r| r.code == RefusalCode::Stopped)),
        "{out:?}"
    );
    assert_eq!(
        g.batches.lock().unwrap().len(),
        1,
        "the failed batch is not in the store"
    );
}
