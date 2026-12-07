//! What a panic of the application leaves behind away from the engine
//! itself: in a copy of a partition that is fed from the log, and in a
//! follower that catches subscriptions up. Nothing is built on, saved from
//! or copied from a state that holds half a record, and nobody is left
//! waiting for a part that was given up.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Log, Lsn, PartitionId, QueryCtx,
    SnapshotCtx, SnapshotStore, StoreError,
};
use zr_testkit::MemLog;

use zero_rs_engine::{
    Caller, CatchUpFollower, CaughtUp, Core, Delivery, Engine, EngineConfig, EngineError, Follower,
    Outcome, POISONED, Replica,
};

/// The command whose facts [`Fickle`] cannot apply from the log while it is
/// told so.
const UNREPLAYED: u64 = 29;
/// The command whose facts [`Fickle`] cannot publish while it is told so.
const UNPUBLISHED: u64 = 19;

/// An application that adds up what it is sent, twice over: every command
/// is recorded as two facts, so that a record can be half applied and half
/// handed out. It fails where its commands and its switches tell it to.
#[derive(Default)]
struct Fickle {
    replay_fails: AtomicBool,
    publish_fails: AtomicBool,
}

impl App for Fickle {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        state: &u64,
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, ()> {
        facts.push(*command);
        facts.push(*command);
        Ok(state + 2 * command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, ctx: &mut ApplyCtx<'_>) {
        // The state is changed before the panic: the first fact of the
        // record is in it, and the second never gets there.
        *state += fact;
        let fails = ctx.replay && *fact == UNREPLAYED && self.replay_fails.load(Ordering::SeqCst);
        assert!(!fails, "twenty-nine cannot be replayed");
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn publish(&self, key: &[u8], fact: &u64, out: &mut zr_core::Publish<'_>) {
        let fails = *fact == UNPUBLISHED && self.publish_fails.load(Ordering::SeqCst);
        assert!(!fails, "nineteen cannot be published");
        out.push(key, &fact.to_le_bytes());
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("not eight bytes"))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        self.decode_fact(bytes, ctx)
    }

    fn snapshot(&self, state: &u64, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(&state.to_le_bytes());
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<u64, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| CodecError::new("not eight bytes"))
    }
}

type Out = Outcome<Fickle>;
type E = Engine<Fickle, u64>;

fn open(app: &Arc<Fickle>, log: &MemLog) -> E {
    Engine::open(
        app.clone(),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap()
}

fn drain(e: &mut E) -> Vec<(u64, Out)> {
    let mut out = Vec::new();
    while let Some(o) = e.next_outcome() {
        out.push(o);
    }
    out
}

/// Ticks until the engine has nothing left to do, and returns what came out.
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

/// Writes one record to the key `a` for each of `commands`, with an engine
/// that is then dropped.
fn write(app: &Arc<Fickle>, log: &MemLog, commands: &[u64]) {
    let mut e = open(app, log);
    for (token, command) in commands.iter().enumerate() {
        e.command(token as u64, &Caller::key(b"a"), None, *command);
    }
    let out = settle(&mut e);
    assert_eq!(out.len(), commands.len(), "{out:?}");
    assert!(
        out.iter()
            .all(|(_, o)| matches!(o, Outcome::Accepted { .. })),
        "{out:?}"
    );
}

/// Every record in the log, with its position.
fn records(log: &MemLog) -> Vec<(Lsn, Vec<u8>)> {
    let mut reader = log.reopen().reader().unwrap();
    let mut records = Vec::new();
    reader
        .read(Lsn(1), 1000, &mut |lsn, payload| {
            records.push((lsn, payload.to_vec()));
            Ok(())
        })
        .unwrap();
    records
}

/// An empty copy of partition 0.
fn empty(app: &Arc<Fickle>) -> Core<Fickle> {
    let cfg = EngineConfig::default();
    Core::new(app.clone(), 0, cfg.idem_entries, cfg.idem_bytes)
}

/// Runs `f`, in which the application must panic, as a driver that guards
/// its calls does, and returns what the panic said.
fn panic_of(f: impl FnOnce()) -> String {
    let payload = catch_unwind(AssertUnwindSafe(f)).expect_err("the application was to panic");
    match payload.downcast_ref::<&str>() {
        Some(text) => (*text).to_string(),
        None => payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default(),
    }
}

// ---- a copy of a partition

#[test]
fn a_copy_that_holds_half_a_record_is_not_applied_to_saved_or_copied() {
    let app = Arc::new(Fickle::default());
    let log = MemLog::new();
    write(&app, &log, &[5, UNREPLAYED, 7]);
    let records = records(&log);
    assert_eq!(records.len(), 3);

    let mut core = empty(&app);
    core.apply_record(records[0].0, &records[0].1).unwrap();
    assert_eq!(*core.state(), 10);
    assert!(!core.is_poisoned());

    app.replay_fails.store(true, Ordering::SeqCst);
    let said = panic_of(|| {
        let _ = core.apply_record(records[1].0, &records[1].1);
    });
    assert_eq!(said, "twenty-nine cannot be replayed");
    // The state holds the first of the record's two facts, and the position
    // still names the record before it.
    assert_eq!(*core.state(), 10 + UNREPLAYED);
    assert_eq!(core.applied(), records[0].0);
    assert!(core.is_poisoned());

    // Nothing more is applied to it, whether or not the application would
    // now get through: the same record again would count its first fact
    // twice.
    app.replay_fails.store(false, Ordering::SeqCst);
    for (lsn, payload) in &records[1..] {
        assert!(matches!(
            core.apply_record(*lsn, payload),
            Err(EngineError::Poisoned)
        ));
    }
    assert_eq!(*core.state(), 10 + UNREPLAYED);
    // No snapshot is taken of it, and no copy.
    let mut bytes = vec![1, 2, 3];
    assert!(!core.snapshot(&mut bytes));
    assert!(bytes.is_empty());
    assert!(matches!(core.duplicate(), Err(EngineError::Poisoned)));
    assert_eq!(EngineError::Poisoned.to_string(), POISONED);
    // And no engine is opened from it.
    let opened: Result<E, EngineError> =
        Engine::from_core(core, (), Box::new(log.reopen()), EngineConfig::default());
    assert!(matches!(opened, Err(EngineError::Poisoned)));
}

/// Snapshots, with the position each was taken at.
type Saved = Vec<(Lsn, Vec<u8>)>;

#[derive(Clone, Default)]
struct Snaps(Arc<Mutex<Saved>>);

impl Snaps {
    fn positions(&self) -> Vec<Lsn> {
        self.0.lock().unwrap().iter().map(|(lsn, _)| *lsn).collect()
    }

    /// The state in the newest snapshot, restored.
    fn newest(&self, app: &Arc<Fickle>) -> (Lsn, u64) {
        let (lsn, bytes) = self.0.lock().unwrap().last().cloned().unwrap();
        let cfg = EngineConfig::default();
        let core = Core::restore(
            app.clone(),
            0,
            cfg.idem_entries,
            cfg.idem_bytes,
            lsn,
            &bytes,
        )
        .unwrap();
        (lsn, *core.state())
    }
}

impl SnapshotStore for Snaps {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.lock().unwrap().push((lsn, bytes.to_vec()));
        Ok(())
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        Ok(self.0.lock().unwrap().last().cloned())
    }
}

/// A copy of partition 0 that starts empty and saves a snapshot every
/// `every` records.
fn new_copy(app: &Arc<Fickle>, log: &MemLog, snaps: &Snaps, every: u64) -> Replica<Fickle> {
    let reader = log.reopen().reader().unwrap();
    Replica::new(empty(app), reader, Box::new(snaps.clone()), every)
}

/// Steps a follower until it has nothing more to do.
fn catch_up(follower: &mut dyn Follower) {
    for _ in 0..10_000 {
        if !follower.step().unwrap() {
            return;
        }
    }
    panic!("{} never caught up", follower.name());
}

#[test]
fn a_poisoned_copy_is_never_saved_and_starts_again_from_its_newest_snapshot() {
    let app = Arc::new(Fickle::default());
    let log = MemLog::new();
    write(&app, &log, &[5, 6, UNREPLAYED, 7]);
    let snaps = Snaps::default();
    let mut copy = new_copy(&app, &log, &snaps, 2);
    assert!(copy.step().unwrap());
    assert_eq!(snaps.positions(), [Lsn(2)]);
    assert_eq!(snaps.newest(&app), (Lsn(2), 22));

    app.replay_fails.store(true, Ordering::SeqCst);
    let said = panic_of(|| {
        let _ = copy.step();
    });
    assert_eq!(said, "twenty-nine cannot be replayed");
    assert!(copy.is_poisoned());
    // However often it is asked, it is neither saved nor moved on.
    assert!(matches!(copy.save(), Err(EngineError::Poisoned)));
    assert!(matches!(copy.step(), Err(EngineError::Poisoned)));
    assert_eq!(snaps.positions(), [Lsn(2)]);

    // Started again, it holds what its newest snapshot held. While the
    // application still fails at the record, it is poisoned there again.
    copy.rebuild().unwrap();
    assert!(!copy.is_poisoned());
    assert_eq!(copy.core().applied(), Lsn(2));
    assert_eq!(*copy.core().state(), 22);
    panic_of(|| {
        let _ = copy.step();
    });
    assert!(copy.is_poisoned());
    assert_eq!(snaps.positions(), [Lsn(2)]);

    // Once the application gets through, so does the copy, and what it
    // saves holds the whole of every record.
    app.replay_fails.store(false, Ordering::SeqCst);
    copy.rebuild().unwrap();
    catch_up(&mut copy);
    assert_eq!(copy.core().applied(), Lsn(4));
    assert_eq!(*copy.core().state(), 2 * (5 + 6 + UNREPLAYED + 7));
    assert_eq!(snaps.positions(), [Lsn(2), Lsn(4)]);
    assert_eq!(snaps.newest(&app), (Lsn(4), 2 * (5 + 6 + UNREPLAYED + 7)));
    assert_eq!(copy.settled(), Lsn(2));
}

#[test]
fn a_poisoned_copy_with_no_snapshot_starts_again_from_nothing() {
    let app = Arc::new(Fickle::default());
    let log = MemLog::new();
    write(&app, &log, &[5, UNREPLAYED, 7]);
    let snaps = Snaps::default();
    // It never saves on its own.
    let mut copy = new_copy(&app, &log, &snaps, 0);

    app.replay_fails.store(true, Ordering::SeqCst);
    panic_of(|| {
        let _ = copy.step();
    });
    assert!(copy.is_poisoned());
    app.replay_fails.store(false, Ordering::SeqCst);

    copy.rebuild().unwrap();
    assert!(!copy.is_poisoned());
    assert_eq!(copy.core().applied(), Lsn::ZERO);
    assert_eq!(*copy.core().state(), 0);
    catch_up(&mut copy);
    assert_eq!(*copy.core().state(), 2 * (5 + UNREPLAYED + 7));
    assert!(copy.save().unwrap());
    assert_eq!(snaps.newest(&app), (Lsn(3), 2 * (5 + UNREPLAYED + 7)));
}

#[test]
fn a_copy_started_again_from_an_older_snapshot_lets_no_more_of_the_log_go() {
    let app = Arc::new(Fickle::default());
    let log = MemLog::new();
    write(&app, &log, &[1, 2, 3, 4, 5, UNREPLAYED]);
    let snaps = Snaps::default();
    let mut copy = new_copy(&app, &log, &snaps, 2);
    assert!(copy.step().unwrap());
    assert!(copy.step().unwrap());
    assert_eq!(snaps.positions(), [Lsn(2), Lsn(4)]);
    // The log may go up to the snapshot before the newest.
    assert_eq!(copy.settled(), Lsn(2));

    app.replay_fails.store(true, Ordering::SeqCst);
    panic_of(|| {
        let _ = copy.step();
    });
    app.replay_fails.store(false, Ordering::SeqCst);
    // The newest snapshot is gone from the store, as one that turned out to
    // be damaged is. The copy starts from the one before it, and no longer
    // knows of a snapshot older than the one it holds.
    snaps.0.lock().unwrap().pop();
    copy.rebuild().unwrap();
    assert_eq!(copy.core().applied(), Lsn(2));
    assert_eq!(copy.newest(), Lsn(2));
    assert_eq!(copy.settled(), Lsn::ZERO);
    catch_up(&mut copy);
    assert_eq!(*copy.core().state(), 2 * (1 + 2 + 3 + 4 + 5 + UNREPLAYED));
}

// ---- subscriptions catching up

/// The items handed to subscriber `token`: the position and the amount of
/// each.
fn pushes(got: &[(u64, Lsn, Bytes)], token: u64) -> Vec<(Lsn, u64)> {
    got.iter()
        .filter(|(t, _, _)| *t == token)
        .map(|(_, lsn, body)| (*lsn, u64::from_le_bytes(body[..].try_into().unwrap())))
        .collect()
}

#[test]
fn a_follower_that_gives_up_its_parts_ends_them_as_lagged_and_answers_who_waited() {
    let app = Arc::new(Fickle::default());
    let log = MemLog::new();
    let mut e = open(&app, &log);
    for (token, command) in [1, 2, UNPUBLISHED, 4].into_iter().enumerate() {
        e.command(100 + token as u64, &Caller::key(b"a"), None, command);
    }
    assert_eq!(settle(&mut e).len(), 4);
    let mut f: CatchUpFollower<u64> = CatchUpFollower::new(vec![e.reader().unwrap()]);

    // Two subscribers resume from the start of the log.
    let zero = zr_core::Position {
        partition: 0,
        lsn: Lsn(0),
    };
    e.subscribe_after(1, b"a", zero);
    e.subscribe_after(2, b"a", zero);
    let out = settle(&mut e);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(
        out.iter()
            .all(|(_, o)| matches!(o, Outcome::Subscribed { .. })),
        "{out:?}"
    );
    while let Some(part) = e.take_catch_up() {
        f.add(part);
    }
    assert!(!f.is_empty());

    // The application panics while it publishes what the follower read.
    app.publish_fails.store(true, Ordering::SeqCst);
    let mut got: Vec<(u64, Lsn, Bytes)> = Vec::new();
    let said = panic_of(|| {
        for _ in 0..10 {
            f.step(&*app, &mut |token, _key, place, body| {
                got.push((*token, place.lsn(), body.clone()));
                Delivery::Taken
            });
        }
    });
    assert_eq!(said, "nineteen cannot be published");
    // The second subscriber unsubscribes, and is to be answered once the
    // follower has reported.
    e.unsubscribe(2, b"a");
    assert!(settle(&mut e).is_empty(), "it waits for the follower");

    f.abandon();
    assert!(f.is_empty());
    let mut reports = Vec::new();
    while let Some(report) = f.take_done() {
        reports.push(report);
    }
    assert_eq!(reports.len(), 2, "{reports:?}");
    for (id, through, how) in reports {
        assert_eq!(how, CaughtUp::Released);
        e.caught_up(id, through, how);
    }
    let out = settle(&mut e);
    // The first is told that it lagged, at a position after which it was
    // handed nothing. The second gets the answer it waited for, and no
    // more.
    let lagged: Vec<Lsn> = out
        .iter()
        .filter_map(|(token, o)| match o {
            Outcome::Lagged { position, .. } if *token == 1 => Some(position.lsn),
            _ => None,
        })
        .collect();
    assert_eq!(lagged.len(), 1, "{out:?}");
    assert!(
        pushes(&got, 1).iter().all(|(lsn, _)| *lsn <= lagged[0]),
        "{got:?} {out:?}"
    );
    let second: Vec<&Out> = out
        .iter()
        .filter(|(t, _)| *t == 2)
        .map(|(_, o)| o)
        .collect();
    assert!(matches!(second[..], [Outcome::Unsubscribed]), "{out:?}");
    assert_eq!(out.len(), 2, "{out:?}");

    // The follower serves whoever comes next.
    app.publish_fails.store(false, Ordering::SeqCst);
    e.subscribe_after(3, b"a", zero);
    assert_eq!(settle(&mut e).len(), 1);
    while let Some(part) = e.take_catch_up() {
        f.add(part);
    }
    let mut got: Vec<(u64, Lsn, Bytes)> = Vec::new();
    for _ in 0..100 {
        f.step(&*app, &mut |token, _key, place, body| {
            got.push((*token, place.lsn(), body.clone()));
            Delivery::Taken
        });
        if f.is_empty() {
            break;
        }
    }
    assert!(f.is_empty());
    let all: Vec<(Lsn, u64)> = [1, 2, UNPUBLISHED, 4]
        .into_iter()
        .enumerate()
        .flat_map(|(at, amount)| {
            let lsn = Lsn(at as u64 + 1);
            [(lsn, amount), (lsn, amount)]
        })
        .collect();
    assert_eq!(pushes(&got, 3), all);
}

#[test]
fn a_part_given_up_between_two_items_of_a_record_ends_before_that_record() {
    let app = Arc::new(Fickle::default());
    let log = MemLog::new();
    let mut e = open(&app, &log);
    for (token, command) in [1, 2, 3].into_iter().enumerate() {
        e.command(100 + token as u64, &Caller::key(b"a"), None, command);
    }
    assert_eq!(settle(&mut e).len(), 3);
    let mut f: CatchUpFollower<u64> = CatchUpFollower::new(vec![e.reader().unwrap()]);
    e.subscribe_after(
        1,
        b"a",
        zr_core::Position {
            partition: 0,
            lsn: Lsn(0),
        },
    );
    assert_eq!(settle(&mut e).len(), 1);
    while let Some(part) = e.take_catch_up() {
        f.add(part);
    }

    // Whatever delivers the items panics at the second item of the second
    // record: the subscriber has taken the first.
    let mut got: Vec<(u64, Lsn, Bytes)> = Vec::new();
    let said = panic_of(|| {
        for _ in 0..10 {
            f.step(&*app, &mut |token, _key, place, body| {
                assert!(got.len() < 3, "the fourth item cannot be delivered");
                got.push((*token, place.lsn(), body.clone()));
                Delivery::Taken
            });
        }
    });
    assert_eq!(said, "the fourth item cannot be delivered");
    assert_eq!(
        pushes(&got, 1),
        [(Lsn(1), 1), (Lsn(1), 1), (Lsn(2), 2)],
        "{got:?}"
    );

    f.abandon();
    let (id, through, how) = f.take_done().unwrap();
    assert!(f.take_done().is_none());
    // A subscriber that resumes after the position is given the whole of
    // the second record: its first item a second time, and its second item,
    // which it would otherwise never get.
    assert_eq!((through, how), (Lsn(1), CaughtUp::Released));
    e.caught_up(id, through, how);
    let out = settle(&mut e);
    assert!(
        matches!(&out[..], [(1, Outcome::Lagged { position, .. })] if position.lsn == Lsn(1)),
        "{out:?}"
    );
}
