//! Single-node run tokens, history judgement without engine-thread disk reads,
//! follower floor checks, memoization, and ending subscriptions during checks.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zero_rs_engine::{
    Caller, CatchUp, CatchUpFollower, CaughtUp, Delivery, Durability, Engine, EngineConfig,
    LineRun, MAX_FLOOR_MEMO, Outcome, RunHistory,
};
use zr_base::Rng;
use zr_core::{
    Follow, Log, LogError, LogReader, Lsn, Mark, Next, Place, Position, Records, Refusal,
    RefusalCode, Run, RunKind,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn ledger() -> Arc<Ledger> {
    Arc::new(Ledger)
}

#[derive(Clone, Default)]
struct ChainControl {
    hashes: Arc<Mutex<BTreeMap<Lsn, Option<u64>>>>,
    panic_on_log_read: Arc<AtomicBool>,
    fail_hash_read: Arc<AtomicBool>,
    fail_next_append: Arc<AtomicBool>,
    hash_reads: Arc<AtomicUsize>,
    next_hash_seed: Arc<Mutex<u64>>,
}

impl ChainControl {
    fn new(seed: u64) -> Self {
        Self {
            next_hash_seed: Arc::new(Mutex::new(seed.max(1))),
            ..Self::default()
        }
    }

    fn hash_of(&self, lsn: Lsn) -> u64 {
        if lsn == Lsn::ZERO {
            return 0;
        }
        self.hashes
            .lock()
            .unwrap()
            .get(&lsn)
            .copied()
            .flatten()
            .unwrap_or(0)
    }

    fn set_hash(&self, lsn: Lsn, hash: Option<u64>) {
        self.hashes.lock().unwrap().insert(lsn, hash);
    }

    fn hash_reads(&self) -> usize {
        self.hash_reads.load(Ordering::SeqCst)
    }
}

/// `MemLog` wrapped with deterministic per-LSN chain hashes and fault hooks.
#[derive(Clone)]
struct ChainedLog {
    inner: MemLog,
    ctl: ChainControl,
}

impl ChainedLog {
    fn new(seed: u64) -> (Self, ChainControl) {
        let ctl = ChainControl::new(seed);
        let log = Self {
            inner: MemLog::new(),
            ctl: ctl.clone(),
        };
        (log, ctl)
    }

    fn from_inner(inner: MemLog, ctl: ChainControl) -> Self {
        Self { inner, ctl }
    }
}

impl Log for ChainedLog {
    fn last(&self) -> Lsn {
        self.inner.last()
    }

    fn durable(&self) -> Lsn {
        self.inner.durable()
    }

    fn first(&self) -> Lsn {
        self.inner.first()
    }

    fn last_chain_hash(&self) -> Option<u64> {
        let last = self.inner.durable();
        if last == Lsn::ZERO {
            return Some(0);
        }
        Some(self.ctl.hash_of(last))
    }

    fn max_batch(&self) -> usize {
        self.inner.max_batch()
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.ctl.fail_next_append.swap(false, Ordering::SeqCst) {
            return Err(LogError::Io(std::io::Error::other("injected append error")));
        }
        let before = self.inner.last();
        self.inner.begin_append(records)?;
        let count = records.len() as u64;
        let mut seed = self.ctl.next_hash_seed.lock().unwrap();
        let mut map = self.ctl.hashes.lock().unwrap();
        for offset in 1..=count {
            *seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407)
                | 1;
            map.insert(Lsn(before.0 + offset), Some(*seed));
        }
        Ok(())
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        self.inner.begin_change(record)
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        if self.ctl.fail_next_append.swap(false, Ordering::SeqCst) {
            return Some(Err(LogError::Io(std::io::Error::other(
                "injected sync error",
            ))));
        }
        self.inner.poll_append()
    }

    fn wait_append(&mut self, timeout: Duration) {
        self.inner.wait_append(timeout);
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        assert!(
            !self.ctl.panic_on_log_read.load(Ordering::SeqCst),
            "engine thread called Log::replay during subscribe_after"
        );
        self.inner.replay(from, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        assert!(
            !self.ctl.panic_on_log_read.load(Ordering::SeqCst),
            "engine thread called Log::reader during subscribe_after"
        );
        Ok(Box::new(ChainedReader {
            inner: self.inner.reader()?,
            mem: self.inner.clone(),
            ctl: self.ctl.clone(),
        }))
    }

    fn close(&mut self) -> Result<(), LogError> {
        self.inner.close()
    }
}

struct ChainedReader {
    inner: Box<dyn LogReader>,
    mem: MemLog,
    ctl: ChainControl,
}

impl LogReader for ChainedReader {
    fn last(&self) -> Lsn {
        self.inner.last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        self.inner.read(from, max, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }

    fn first(&self) -> Option<Lsn> {
        self.inner.first()
    }

    fn chain_hash_at(&mut self, lsn: Lsn) -> Result<Option<u64>, LogError> {
        self.ctl.hash_reads.fetch_add(1, Ordering::SeqCst);
        if self.ctl.fail_hash_read.load(Ordering::SeqCst) {
            return Err(LogError::Io(std::io::Error::other(
                "injected chain hash read error",
            )));
        }
        if lsn == Lsn::ZERO {
            return Ok(Some(0));
        }
        if lsn > self.inner.last() {
            return Err(LogError::OutOfRange(lsn));
        }
        if lsn < self.mem.first() {
            return Ok(None);
        }
        Ok(self.ctl.hashes.lock().unwrap().get(&lsn).copied().flatten())
    }
}

fn drain(e: &mut Engine<Ledger, u64, ()>) -> Vec<(u64, Outcome<Ledger>)> {
    let mut out = Vec::new();
    while let Some(item) = e.next_outcome() {
        out.push(item);
    }
    out
}

fn settle(e: &mut Engine<Ledger, u64, ()>) -> Vec<(u64, Outcome<Ledger>)> {
    let mut out = Vec::new();
    for _ in 0..200 {
        e.tick();
        out.extend(drain(e));
        if e.is_idle() {
            break;
        }
    }
    out
}

fn drive_all(
    e: &mut Engine<Ledger, u64, ()>,
    f: &mut CatchUpFollower<u64>,
) -> Vec<(u64, Outcome<Ledger>)> {
    let app = Ledger;
    let mut out = Vec::new();
    for _ in 0..400 {
        e.tick();
        out.extend(drain(e));
        while let Some(part) = e.take_catch_up() {
            f.add(part);
        }
        let mut moved = false;
        while f.step(&app, &mut |token, key, place, body| {
            out.push((
                *token,
                Outcome::Push {
                    key: key.clone(),
                    place,
                    body: body.clone(),
                },
            ));
            Delivery::Taken
        }) {
            moved = true;
        }
        while let Some((id, through, how)) = f.take_done() {
            e.caught_up(id, through, how);
            moved = true;
        }
        if !moved && e.is_idle() && f.is_empty() {
            break;
        }
    }
    out
}

fn deposit(e: &mut Engine<Ledger, u64, ()>, token: u64, key: &[u8], amount: u64) {
    e.command(token, &Caller::key(key), None, Command::Deposit(amount));
}

fn open_with_run(
    log: ChainedLog,
    durability: Durability,
    nonce: u64,
    history: RunHistory,
    tune: impl FnOnce(&mut EngineConfig),
) -> (Engine<Ledger, u64, ()>, Run) {
    let mut cfg = EngineConfig {
        durability,
        ..EngineConfig::default()
    };
    tune(&mut cfg);
    let mut e = Engine::open(ledger(), (), Box::new(log), None, cfg).unwrap();
    let (floor, hash, _) = e.open_floor();
    let kind = match durability {
        Durability::Strict => RunKind::Strict,
        Durability::Relaxed => RunKind::Relaxed,
    };
    let run = Run {
        kind,
        floor,
        id: nonce,
        hash,
    };
    e.set_run(run, history);
    (e, run)
}

fn book_history(line: Vec<LineRun>) -> RunHistory {
    RunHistory {
        line,
        off_line: Vec::new(),
        has_book: true,
        book_full: false,
        oldest_floor: Lsn::ZERO,
        no_break: false,
    }
}

fn take_parts(e: &mut Engine<Ledger, u64, ()>) -> Vec<CatchUp<u64>> {
    let mut parts = Vec::new();
    while let Some(part) = e.take_catch_up() {
        parts.push(part);
    }
    parts
}

fn subscribed_mark(out: &[(u64, Outcome<Ledger>)], token: u64) -> Mark {
    out.iter()
        .find_map(|(t, o)| match o {
            Outcome::Subscribed { mark } if *t == token => Some(*mark),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no Subscribed for token {token} in {out:?}"))
}

fn push_lsns(out: &[(u64, Outcome<Ledger>)], token: u64) -> Vec<u64> {
    out.iter()
        .filter_map(|(t, o)| match o {
            Outcome::Push { place, .. } if *t == token => Some(place.lsn().0),
            _ => None,
        })
        .collect()
}

fn lagged_at(out: &[(u64, Outcome<Ledger>)], token: u64) -> Option<Lsn> {
    out.iter().find_map(|(t, o)| match o {
        Outcome::Lagged { position, .. } if *t == token => Some(position.lsn),
        _ => None,
    })
}

#[test]
fn under_relaxed_a_resume_in_the_same_run_is_exact() {
    let (log, _ctl) = ChainedLog::new(10);
    let (mut e, run) = open_with_run(
        log,
        Durability::Relaxed,
        101,
        book_history(Vec::new()),
        |_| {},
    );
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);

    e.subscribe(1, b"k");
    deposit(&mut e, 10, b"k", 1);
    deposit(&mut e, 11, b"k", 2);
    deposit(&mut e, 12, b"k", 3);
    let out = settle(&mut e);
    assert_eq!(
        subscribed_mark(&out, 1),
        Mark::new(Place::whole(pos(0)), Some(run))
    );
    assert_eq!(push_lsns(&out, 1), vec![1, 2, 3]);

    // Resume inside the same relaxed run after record 1.
    let mark = Mark::new(Place::index(pos(1), 0), Some(run));
    e.subscribe_after(2, b"k", mark);
    let out = drive_all(&mut e, &mut f);
    assert_eq!(subscribed_mark(&out, 2), mark);
    assert_eq!(lagged_at(&out, 2), None);
    assert_eq!(push_lsns(&out, 2), vec![2, 3]);
}

#[test]
fn under_relaxed_a_resume_whose_record_a_crash_took_is_told_a_gap_where_the_histories_part() {
    let (log1, ctl) = ChainedLog::new(20);
    let mem = log1.inner.clone();
    let (mut e1, run1) = open_with_run(
        log1,
        Durability::Relaxed,
        101,
        book_history(Vec::new()),
        |_| {},
    );
    deposit(&mut e1, 10, b"k", 1);
    deposit(&mut e1, 11, b"k", 2);
    let _ = settle(&mut e1);

    // Hold the third write so relaxed hands out its push without making it durable.
    mem.hold(true);
    e1.subscribe(1, b"k");
    deposit(&mut e1, 12, b"k", 99);
    e1.tick();
    let live = drain(&mut e1);
    assert_eq!(push_lsns(&live, 1), vec![3]);
    let client_mark = Mark::new(Place::index(pos(3), 0), Some(run1));
    drop(e1);

    // Simulate crash losing record 3: reopen drops the in-flight append.
    mem.hold(false);
    let log2 = ChainedLog::from_inner(mem.reopen(), ctl.clone());
    let hist2 = book_history(vec![LineRun {
        nonce: run1.id,
        floor: run1.floor,
        hash: run1.hash,
        next_floor: Lsn(2),
    }]);
    let (mut e2, _run2) = open_with_run(log2, Durability::Relaxed, 102, hist2, |_| {});
    // New run writes another record at LSN 3.
    deposit(&mut e2, 20, b"k", 500);
    let _ = settle(&mut e2);

    e2.subscribe_after(2, b"k", client_mark);
    let out = settle(&mut e2);
    // Asked mark and run returned unchanged, then immediate Lagged at floor 2.
    assert_eq!(subscribed_mark(&out, 2), client_mark);
    assert_eq!(lagged_at(&out, 2), Some(Lsn(2)));
    assert_eq!(push_lsns(&out, 2), Vec::<u64>::new());
}

#[test]
fn under_relaxed_two_crashes_with_the_client_away_never_resume_past_a_record_it_did_not_have() {
    let (log1, ctl) = ChainedLog::new(30);
    let mem = log1.inner.clone();
    let (mut e1, run1) = open_with_run(
        log1,
        Durability::Relaxed,
        1,
        book_history(Vec::new()),
        |_| {},
    );
    deposit(&mut e1, 10, b"k", 1);
    let _ = settle(&mut e1);
    // Client saw uncommitted record 2 in run 1.
    let client_mark = Mark::new(Place::index(pos(2), 0), Some(run1));
    drop(e1);

    // Run 2 started at floor 1, committed record 2 and 3, then crashed losing record 4.
    let log2 = ChainedLog::from_inner(mem.reopen(), ctl.clone());
    let mem2 = log2.inner.clone();
    let run2_floor = Lsn(1);
    let run2_hash = ctl.hash_of(run2_floor);
    let (mut e2, run2) = open_with_run(
        log2,
        Durability::Relaxed,
        2,
        book_history(vec![LineRun {
            nonce: run1.id,
            floor: run1.floor,
            hash: run1.hash,
            next_floor: run2_floor,
        }]),
        |_| {},
    );
    deposit(&mut e2, 20, b"k", 20);
    deposit(&mut e2, 21, b"k", 30);
    let _ = settle(&mut e2);
    drop(e2);

    // Run 3 opens at floor 3, with run 1 -> next_floor 1, run 2 -> next_floor 3.
    let log3 = ChainedLog::from_inner(mem2.reopen(), ctl.clone());
    let hist3 = book_history(vec![
        LineRun {
            nonce: run1.id,
            floor: run1.floor,
            hash: run1.hash,
            next_floor: Lsn(1),
        },
        LineRun {
            nonce: run2.id,
            floor: run2_floor,
            hash: run2_hash,
            next_floor: Lsn(3),
        },
    ]);
    let (mut e3, _run3) = open_with_run(log3, Durability::Relaxed, 3, hist3, |_| {});
    deposit(&mut e3, 30, b"k", 40);
    let _ = settle(&mut e3);

    // Even though run 3's floor (3) is past client_mark (2), run 1's next_floor is 1.
    e3.subscribe_after(9, b"k", client_mark);
    let out = settle(&mut e3);
    assert_eq!(subscribed_mark(&out, 9), client_mark);
    assert_eq!(lagged_at(&out, 9), Some(Lsn(1)));
    assert_eq!(push_lsns(&out, 9), Vec::<u64>::new());
}

#[test]
fn under_relaxed_a_resume_after_a_restart_that_lost_nothing_is_exact() {
    let (log1, ctl) = ChainedLog::new(40);
    let mem = log1.inner.clone();
    let (mut e1, run1) = open_with_run(
        log1,
        Durability::Relaxed,
        1,
        book_history(Vec::new()),
        |_| {},
    );
    deposit(&mut e1, 10, b"k", 1);
    deposit(&mut e1, 11, b"k", 2);
    let _ = settle(&mut e1);
    let mark = Mark::new(Place::index(pos(2), 0), Some(run1));
    drop(e1);

    let log2 = ChainedLog::from_inner(mem, ctl);
    let hist2 = book_history(vec![LineRun {
        nonce: run1.id,
        floor: run1.floor,
        hash: run1.hash,
        next_floor: Lsn(2),
    }]);
    let (mut e2, run2) = open_with_run(log2, Durability::Relaxed, 2, hist2, |_| {});
    let mut f2 = CatchUpFollower::new(vec![e2.reader().unwrap()]);
    deposit(&mut e2, 20, b"k", 3);
    let _ = settle(&mut e2);

    e2.subscribe_after(7, b"k", mark);
    let out = drive_all(&mut e2, &mut f2);
    assert_eq!(subscribed_mark(&out, 7), Mark::new(mark.place, Some(run2)));
    assert_eq!(lagged_at(&out, 7), None);
    assert_eq!(push_lsns(&out, 7), vec![3]);
}

#[test]
fn subscribe_after_never_reads_the_log() {
    let (log, ctl) = ChainedLog::new(50);
    let (mut e, run) = open_with_run(
        log,
        Durability::Strict,
        10,
        book_history(Vec::new()),
        |_| {},
    );
    for i in 1..=5 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let h3 = ctl.hash_of(Lsn(3));
    let hist = RunHistory {
        line: vec![LineRun {
            nonce: 9,
            floor: Lsn(1),
            hash: ctl.hash_of(Lsn(1)),
            next_floor: Lsn(3),
        }],
        off_line: vec![8],
        has_book: true,
        book_full: true,
        oldest_floor: Lsn(2),
        no_break: true,
    };
    e.set_run(run, hist);

    ctl.panic_on_log_read.store(true, Ordering::SeqCst);
    let before_reads = ctl.hash_reads();
    let cases = [
        // Row 1: same run (valid and forged hash).
        Mark::new(Place::whole(pos(2)), Some(run)),
        Mark::new(
            Place::whole(pos(2)),
            Some(Run {
                hash: run.hash ^ 1,
                ..run
            }),
        ),
        // Row 2: booked on line (exact and gap and forged hash).
        Mark::new(
            Place::whole(pos(2)),
            Some(Run {
                kind: RunKind::Relaxed,
                floor: Lsn(1),
                id: 9,
                hash: ctl.hash_of(Lsn(1)),
            }),
        ),
        Mark::new(
            Place::whole(pos(4)),
            Some(Run {
                kind: RunKind::Relaxed,
                floor: Lsn(1),
                id: 9,
                hash: ctl.hash_of(Lsn(1)),
            }),
        ),
        Mark::new(
            Place::whole(pos(2)),
            Some(Run {
                kind: RunKind::Relaxed,
                floor: Lsn(1),
                id: 9,
                hash: 0xdead,
            }),
        ),
        // Row 3: unbooked, P <= F (real and forged).
        Mark::new(
            Place::whole(pos(2)),
            Some(Run {
                kind: RunKind::Strict,
                floor: Lsn(3),
                id: 777,
                hash: h3,
            }),
        ),
        Mark::new(
            Place::whole(pos(2)),
            Some(Run {
                kind: RunKind::Relaxed,
                floor: Lsn(3),
                id: 778,
                hash: h3 ^ 0xff,
            }),
        ),
        // Row 4: older Strict run behind a full break-free book.
        Mark::new(
            Place::whole(pos(4)),
            Some(Run {
                kind: RunKind::Strict,
                floor: Lsn(2),
                id: 779,
                hash: ctl.hash_of(Lsn(2)),
            }),
        ),
        // Row 5: off-line booked run past floor, forged floor past end, group token past floor.
        Mark::new(
            Place::whole(pos(4)),
            Some(Run {
                kind: RunKind::Strict,
                floor: Lsn(1),
                id: 8,
                hash: ctl.hash_of(Lsn(1)),
            }),
        ),
        Mark::new(
            Place::whole(pos(2)),
            Some(Run {
                kind: RunKind::Strict,
                floor: Lsn(99),
                id: 780,
                hash: 1234,
            }),
        ),
        Mark::new(
            Place::whole(pos(4)),
            Some(Run {
                kind: RunKind::ViewRelaxed,
                floor: Lsn(2),
                id: 1,
                hash: ctl.hash_of(Lsn(2)),
            }),
        ),
    ];
    for (idx, mark) in cases.into_iter().enumerate() {
        e.subscribe_after(100 + idx as u64, b"k", mark);
    }
    assert_eq!(ctl.hash_reads(), before_reads);
    ctl.panic_on_log_read.store(false, Ordering::SeqCst);
}

#[test]
fn a_run_not_in_the_book_whose_floor_decides_is_checked_on_the_follower_and_subscribed_waits_for_it()
 {
    let (log, ctl) = ChainedLog::new(60);
    let (mut e, run) = open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    for i in 1..=4 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let old_run = Run {
        kind: RunKind::Relaxed,
        floor: Lsn(3),
        id: 99,
        hash: ctl.hash_of(Lsn(3)),
    };
    let asked = Mark::new(Place::whole(pos(2)), Some(old_run));
    e.subscribe_after(50, b"k", asked);
    e.tick();

    // Subscribed has NOT come out yet; waiting counts it once; check part is ready.
    assert!(drain(&mut e).is_empty());
    assert_eq!(e.stats().waiting, 1);
    assert_eq!(e.checks_in_flight(), 1);
    let parts = take_parts(&mut e);
    assert_eq!(parts.len(), 1);
    assert!(parts[0].is_check());

    // Run check on follower and report it.
    f.add(parts.into_iter().next().unwrap());
    let app = Ledger;
    assert!(f.step(&app, &mut |_, _, _, _| Delivery::Taken));
    let (id, through, how) = f.take_done().unwrap();
    assert_eq!(how, CaughtUp::Done);
    e.caught_up(id, through, how);

    let out = drive_all(&mut e, &mut f);
    assert_eq!(subscribed_mark(&out, 50), Mark::new(asked.place, Some(run)));
    assert_eq!(push_lsns(&out, 50), vec![3, 4]);
    assert_eq!(e.stats().waiting, 0);
    assert_eq!(e.checks_in_flight(), 0);
}

#[test]
fn a_check_on_the_follower_holds_back_no_other_reply() {
    let (log, ctl) = ChainedLog::new(70);
    let (mut e, _run) = open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
    for i in 1..=3 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let old = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 99,
        hash: ctl.hash_of(Lsn(2)),
    };
    e.subscribe_after(100, b"k", Mark::new(Place::whole(pos(1)), Some(old)));
    let checks = take_parts(&mut e);
    assert_eq!(checks.len(), 1);
    assert!(checks[0].is_check());

    // A command submitted after the resume finishes and replies before the check reports.
    deposit(&mut e, 200, b"other", 42);
    let out = settle(&mut e);
    assert!(
        out.iter()
            .any(|(t, o)| *t == 200 && matches!(o, Outcome::Accepted { .. })),
        "command reply was held behind check: {out:?}"
    );
    assert!(
        !out.iter().any(|(t, _)| *t == 100),
        "resume replied before check reported: {out:?}"
    );
    assert_eq!(e.stats().waiting, 1);

    e.caught_up(checks[0].id(), Lsn(2), CaughtUp::Done);
    let out2 = settle(&mut e);
    assert!(
        out2.iter()
            .any(|(t, o)| *t == 100 && matches!(o, Outcome::Subscribed { .. }))
    );
}

#[test]
fn resumes_naming_one_floor_cost_one_check_per_run() {
    let (log, ctl) = ChainedLog::new(80);
    let (mut e, run) = open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    for i in 1..=4 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let floor_hash = ctl.hash_of(Lsn(3));
    let r_a = Run {
        kind: RunKind::Strict,
        floor: Lsn(3),
        id: 901,
        hash: floor_hash,
    };
    let r_b = Run {
        kind: RunKind::Relaxed,
        floor: Lsn(3),
        id: 902,
        hash: floor_hash,
    };
    e.subscribe_after(10, b"k", Mark::new(Place::whole(pos(1)), Some(r_a)));
    e.subscribe_after(11, b"k", Mark::new(Place::whole(pos(2)), Some(r_b)));
    // Only one check part issued for both concurrent waiters.
    let parts = take_parts(&mut e);
    assert_eq!(parts.len(), 1);
    assert!(parts[0].is_check());
    f.add(parts.into_iter().next().unwrap());

    let out = drive_all(&mut e, &mut f);
    assert_eq!(ctl.hash_reads(), 1);
    assert_eq!(
        subscribed_mark(&out, 10),
        Mark::new(Place::whole(pos(1)), Some(run))
    );
    assert_eq!(
        subscribed_mark(&out, 11),
        Mark::new(Place::whole(pos(2)), Some(run))
    );
    assert_eq!(push_lsns(&out, 10), vec![2, 3, 4]);
    assert_eq!(push_lsns(&out, 11), vec![3, 4]);

    // Later resume naming the same (floor, hash) hits the settled memo: zero new checks.
    e.subscribe_after(12, b"k", Mark::new(Place::whole(pos(2)), Some(r_a)));
    let out2 = drive_all(&mut e, &mut f);
    assert_eq!(ctl.hash_reads(), 1);
    assert_eq!(
        subscribed_mark(&out2, 12),
        Mark::new(Place::whole(pos(2)), Some(run))
    );
    assert_eq!(push_lsns(&out2, 12), vec![3, 4]);
}

#[test]
fn a_floor_that_fails_on_the_follower_is_told_the_history_changed() {
    let (log, ctl) = ChainedLog::new(90);
    let (mut e, run) = open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    for i in 1..=4 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let wrong = Run {
        kind: RunKind::Strict,
        floor: Lsn(3),
        id: 55,
        hash: ctl.hash_of(Lsn(3)) ^ 0x1234,
    };
    let asked = Mark::new(Place::whole(pos(2)), Some(wrong));
    e.subscribe_after(10, b"k", asked);
    let out = drive_all(&mut e, &mut f);
    assert_eq!(ctl.hash_reads(), 1);
    assert_eq!(subscribed_mark(&out, 10), asked);
    assert_eq!(lagged_at(&out, 10), Some(run.floor));

    // Differs IS memoized: a second resume gets immediate Lagged with no second read.
    e.subscribe_after(11, b"k", asked);
    let out2 = settle(&mut e);
    assert_eq!(ctl.hash_reads(), 1);
    assert_eq!(subscribed_mark(&out2, 11), asked);
    assert_eq!(lagged_at(&out2, 11), Some(run.floor));
}

#[test]
fn a_follower_that_cannot_read_the_floor_tells_read_the_state() {
    let (log, ctl) = ChainedLog::new(100);
    let (mut e, run) = open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    for i in 1..=3 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let old = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 77,
        hash: ctl.hash_of(Lsn(2)),
    };
    let asked = Mark::new(Place::whole(pos(1)), Some(old));

    ctl.fail_hash_read.store(true, Ordering::SeqCst);
    e.subscribe_after(10, b"k", asked);
    let out = drive_all(&mut e, &mut f);
    assert_eq!(subscribed_mark(&out, 10), asked);
    assert_eq!(lagged_at(&out, 10), Some(run.floor));
    assert_eq!(ctl.hash_reads(), 1);

    // Released is NOT memoized: once reads work again, a retry succeeds exactly.
    ctl.fail_hash_read.store(false, Ordering::SeqCst);
    e.subscribe_after(11, b"k", asked);
    let out2 = drive_all(&mut e, &mut f);
    assert_eq!(ctl.hash_reads(), 2);
    assert_eq!(
        subscribed_mark(&out2, 11),
        Mark::new(asked.place, Some(run))
    );
    assert_eq!(lagged_at(&out2, 11), None);
    assert_eq!(push_lsns(&out2, 11), vec![2, 3]);
}

#[test]
fn a_storage_without_a_book_keeps_strict_resumes_exact_and_relaxed_ones_read_the_state_past_their_floor()
 {
    let (log, ctl) = ChainedLog::new(110);
    let no_book = RunHistory {
        has_book: false,
        ..RunHistory::default()
    };
    let (mut e, run) = open_with_run(log, Durability::Strict, 2, no_book, |_| {});
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    for i in 1..=4 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let h2 = ctl.hash_of(Lsn(2));
    let strict_old = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 1,
        hash: h2,
    };
    let relaxed_old = Run {
        kind: RunKind::Relaxed,
        floor: Lsn(2),
        id: 3,
        hash: h2,
    };

    // Strict past floor: row 4 checks floor on follower and resumes exact.
    e.subscribe_after(10, b"k", Mark::new(Place::whole(pos(3)), Some(strict_old)));
    let out = drive_all(&mut e, &mut f);
    assert_eq!(
        subscribed_mark(&out, 10),
        Mark::new(Place::whole(pos(3)), Some(run))
    );
    assert_eq!(lagged_at(&out, 10), None);
    assert_eq!(push_lsns(&out, 10), vec![4]);

    // Strict past assigned (P > A) after floor check holds: Refused(no_such_position).
    let strict_other_floor = Run {
        kind: RunKind::Strict,
        floor: Lsn(1),
        id: 4,
        hash: ctl.hash_of(Lsn(1)),
    };
    e.subscribe_after(
        11,
        b"k",
        Mark::new(Place::whole(pos(99)), Some(strict_other_floor)),
    );
    let out_oob = drive_all(&mut e, &mut f);
    assert!(out_oob.iter().any(|(t, o)| *t == 11
        && matches!(
            o,
            Outcome::Refused(r) if r.code == RefusalCode::BadMessage
        )));
    assert_eq!(e.stats().waiting, 0);

    // Relaxed past floor: row 5 -> immediate Lagged.
    let asked_relaxed = Mark::new(Place::whole(pos(3)), Some(relaxed_old));
    e.subscribe_after(12, b"k", asked_relaxed);
    let out_r = settle(&mut e);
    assert_eq!(subscribed_mark(&out_r, 12), asked_relaxed);
    assert_eq!(lagged_at(&out_r, 12), Some(run.floor));

    // Relaxed at or before floor: row 3 -> exact (memo hit on Lsn(2)).
    e.subscribe_after(13, b"k", Mark::new(Place::whole(pos(2)), Some(relaxed_old)));
    let out_r2 = drive_all(&mut e, &mut f);
    assert_eq!(
        subscribed_mark(&out_r2, 13),
        Mark::new(Place::whole(pos(2)), Some(run))
    );
    assert_eq!(lagged_at(&out_r2, 13), None);
    assert_eq!(push_lsns(&out_r2, 13), vec![3, 4]);
}

#[test]
fn a_run_older_than_the_book_is_checked_at_its_floor_under_strict_and_reads_the_state_under_relaxed()
 {
    let (log, ctl) = ChainedLog::new(120);
    let (mut e, run) = open_with_run(log, Durability::Strict, 300, RunHistory::default(), |_| {});
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    for i in 1..=5 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let full_clean = RunHistory {
        line: Vec::new(),
        off_line: Vec::new(),
        has_book: true,
        book_full: true,
        oldest_floor: Lsn(3),
        no_break: true,
    };
    e.set_run(run, full_clean);

    let old_strict = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 1,
        hash: ctl.hash_of(Lsn(2)),
    };
    let old_relaxed = Run {
        kind: RunKind::Relaxed,
        floor: Lsn(2),
        id: 2,
        hash: ctl.hash_of(Lsn(2)),
    };

    // Break-free full book: older Strict checked at floor -> exact.
    e.subscribe_after(1, b"k", Mark::new(Place::whole(pos(4)), Some(old_strict)));
    let out = drive_all(&mut e, &mut f);
    assert_eq!(
        subscribed_mark(&out, 1),
        Mark::new(Place::whole(pos(4)), Some(run))
    );
    assert_eq!(push_lsns(&out, 1), vec![5]);

    // Older Relaxed past floor -> Lagged.
    let asked_rel = Mark::new(Place::whole(pos(4)), Some(old_relaxed));
    e.subscribe_after(2, b"k", asked_rel);
    let out_rel = settle(&mut e);
    assert_eq!(subscribed_mark(&out_rel, 2), asked_rel);
    assert_eq!(lagged_at(&out_rel, 2), Some(run.floor));

    // Full book WITH a break: even older Strict past floor reads the state.
    e.set_run(
        run,
        RunHistory {
            line: Vec::new(),
            off_line: Vec::new(),
            has_book: true,
            book_full: true,
            oldest_floor: Lsn(3),
            no_break: false,
        },
    );
    let asked_strict = Mark::new(Place::whole(pos(4)), Some(old_strict));
    e.subscribe_after(3, b"k", asked_strict);
    let out_brk = settle(&mut e);
    assert_eq!(subscribed_mark(&out_brk, 3), asked_strict);
    assert_eq!(lagged_at(&out_brk, 3), Some(run.floor));
}

#[test]
fn a_floor_in_a_format_1_batch_and_a_floor_released_while_checking_hold_unchecked() {
    let (mut log, ctl) = ChainedLog::new(130);
    let inner_for_release = log.inner.clone();
    let (mut e, run) = open_with_run(
        log.clone(),
        Durability::Strict,
        5,
        book_history(Vec::new()),
        |_| {},
    );
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    for i in 1..=5 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    // Format-1 batch at LSN 2 carries no chain hash (`Ok(None)`).
    ctl.set_hash(Lsn(2), None);
    let fmt1 = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 1,
        hash: 0xfeed_face,
    };
    e.subscribe_after(10, b"k", Mark::new(Place::whole(pos(2)), Some(fmt1)));
    let out1 = drive_all(&mut e, &mut f);
    assert_eq!(
        subscribed_mark(&out1, 10),
        Mark::new(Place::whole(pos(2)), Some(run))
    );
    assert_eq!(lagged_at(&out1, 10), None);
    assert_eq!(push_lsns(&out1, 10), vec![3, 4, 5]);

    // Floor at LSN 3 is still present when subscribe_after starts the check, then released
    // before the follower runs it: check returns Done (holds unchecked), and since
    // first_needed (4) >= first (4), catch-up proceeds cleanly.
    let rel_run = Run {
        kind: RunKind::Strict,
        floor: Lsn(3),
        id: 2,
        hash: 0xbad_0000_1111,
    };
    e.subscribe_after(11, b"k", Mark::new(Place::whole(pos(3)), Some(rel_run)));
    let parts = take_parts(&mut e);
    assert_eq!(parts.len(), 1);
    assert!(parts[0].is_check());
    log.inner = inner_for_release;
    log.release_before(Lsn(4)).unwrap();

    f.add(parts.into_iter().next().unwrap());
    let out2 = drive_all(&mut e, &mut f);
    assert_eq!(
        subscribed_mark(&out2, 11),
        Mark::new(Place::whole(pos(3)), Some(run))
    );
    assert_eq!(lagged_at(&out2, 11), None);
    assert_eq!(push_lsns(&out2, 11), vec![4, 5]);
}

#[test]
fn an_overflow_during_a_check_gives_subscribed_with_the_asked_mark_then_lagged() {
    for join_second in [false, true] {
        let (log, ctl) = ChainedLog::new(140 + u64::from(join_second));
        let (mut e, run) = open_with_run(
            log,
            Durability::Strict,
            10,
            book_history(Vec::new()),
            |cfg| cfg.max_parked = 4,
        );
        let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
        for i in 1..=3 {
            deposit(&mut e, i, b"k", i);
        }
        let _ = settle(&mut e);

        let old = Run {
            kind: RunKind::Strict,
            floor: Lsn(3),
            id: 42,
            hash: ctl.hash_of(Lsn(3)),
        };
        let asked_first = Mark::new(Place::whole(pos(1)), Some(old));
        let asked_second = Mark::new(Place::whole(pos(2)), Some(old));
        let target_key: &[u8] = if join_second { b"other" } else { b"k" };
        e.subscribe_after(100, target_key, asked_first);
        if join_second {
            e.subscribe_after(101, b"k", asked_second);
        }
        let checks = take_parts(&mut e);
        assert_eq!(checks.len(), 1);
        assert!(checks[0].is_check());
        let expected_waiting_after = usize::from(join_second);

        // Publish 5 items to "k" (past max_parked = 4) before the check reports.
        for i in 0..5 {
            deposit(&mut e, 200 + i, b"k", 10 + i);
        }
        let out = settle(&mut e);
        let overflowed = if join_second { 101 } else { 100 };
        let expected_asked = if join_second {
            asked_second
        } else {
            asked_first
        };
        let events: Vec<&Outcome<Ledger>> = out
            .iter()
            .filter_map(|(t, o)| (*t == overflowed).then_some(o))
            .collect();
        assert_eq!(events.len(), 2, "join_second={join_second}: {events:?}");
        assert!(
            matches!(events[0], Outcome::Subscribed { mark } if *mark == expected_asked),
            "got {:?}",
            events[0]
        );
        assert!(
            matches!(events[1], Outcome::Lagged { .. }),
            "got {:?}",
            events[1]
        );
        assert_eq!(e.stats().waiting, expected_waiting_after);

        // Report the check: result is kept in the memo (and first waiter answered if joined).
        f.add(checks.into_iter().next().unwrap());
        let out_after = drive_all(&mut e, &mut f);
        assert_eq!(ctl.hash_reads(), 1);
        if join_second {
            assert_eq!(
                subscribed_mark(&out_after, 100),
                Mark::new(asked_first.place, Some(run))
            );
        }
        assert_eq!(e.stats().waiting, 0);

        // Later resume naming the same floor needs no second check.
        e.subscribe_after(102, b"k", asked_first);
        let out_memo = drive_all(&mut e, &mut f);
        assert_eq!(ctl.hash_reads(), 1);
        assert_eq!(
            subscribed_mark(&out_memo, 102),
            Mark::new(asked_first.place, Some(run))
        );
    }
}

#[test]
fn the_first_resume_on_a_check_ending_still_lets_a_joined_resume_get_its_answer() {
    #[derive(Copy, Clone, Debug)]
    enum EndWay {
        Unsubscribe,
        Drop,
        Overflow,
    }
    for way in [EndWay::Unsubscribe, EndWay::Drop, EndWay::Overflow] {
        for result in [CaughtUp::Done, CaughtUp::Differs, CaughtUp::Released] {
            let (log, ctl) = ChainedLog::new(150);
            let (mut e, run) = open_with_run(
                log,
                Durability::Strict,
                10,
                book_history(Vec::new()),
                |cfg| cfg.max_parked = 4,
            );
            let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
            for i in 1..=3 {
                deposit(&mut e, i, b"kb", i);
            }
            let _ = settle(&mut e);

            let old = Run {
                kind: RunKind::Strict,
                floor: Lsn(3),
                id: 50,
                hash: ctl.hash_of(Lsn(3)),
            };
            let asked_a = Mark::new(Place::whole(pos(1)), Some(old));
            let asked_b = Mark::new(Place::whole(pos(1)), Some(old));
            e.subscribe_after(1, b"ka", asked_a);
            e.subscribe_after(2, b"kb", asked_b);
            let checks = take_parts(&mut e);
            assert_eq!(checks.len(), 1);
            assert!(checks[0].is_check());
            let check_id = checks[0].id();

            match way {
                EndWay::Unsubscribe => {
                    e.unsubscribe(1, b"ka");
                    let out = settle(&mut e);
                    let a_ev: Vec<_> = out.iter().filter(|(t, _)| *t == 1).collect();
                    assert_eq!(a_ev.len(), 2, "{way:?} {result:?}: {a_ev:?}");
                    assert!(matches!(a_ev[0].1, Outcome::Subscribed { mark } if mark == asked_a));
                    assert!(matches!(a_ev[1].1, Outcome::Unsubscribed));
                }
                EndWay::Drop => {
                    e.drop_subscription(&1, b"ka");
                    let out = settle(&mut e);
                    let a_ev: Vec<_> = out.iter().filter(|(t, _)| *t == 1).collect();
                    assert_eq!(a_ev.len(), 1, "{way:?} {result:?}: {a_ev:?}");
                    assert!(matches!(a_ev[0].1, Outcome::Subscribed { mark } if mark == asked_a));
                }
                EndWay::Overflow => {
                    for i in 0..5 {
                        deposit(&mut e, 20 + i, b"ka", 1);
                    }
                    let out = settle(&mut e);
                    let a_ev: Vec<_> = out.iter().filter(|(t, _)| *t == 1).collect();
                    assert_eq!(a_ev.len(), 2, "{way:?} {result:?}: {a_ev:?}");
                    assert!(matches!(a_ev[0].1, Outcome::Subscribed { mark } if mark == asked_a));
                    assert!(matches!(a_ev[1].1, Outcome::Lagged { .. }));
                }
            }
            assert_eq!(e.stats().waiting, 1, "{way:?} {result:?}");

            // Now report the check and verify B receives its exact answer.
            e.caught_up(check_id, Lsn(3), result);
            let out_b = drive_all(&mut e, &mut f);
            match result {
                CaughtUp::Done => {
                    assert_eq!(
                        subscribed_mark(&out_b, 2),
                        Mark::new(asked_b.place, Some(run)),
                        "{way:?}"
                    );
                    assert_eq!(lagged_at(&out_b, 2), None, "{way:?}");
                    assert_eq!(push_lsns(&out_b, 2), vec![2, 3], "{way:?}");
                }
                CaughtUp::Differs | CaughtUp::Released => {
                    assert_eq!(subscribed_mark(&out_b, 2), asked_b, "{way:?} {result:?}");
                    assert_eq!(lagged_at(&out_b, 2), Some(run.floor), "{way:?} {result:?}");
                }
                _ => unreachable!(),
            }
            assert_eq!(e.stats().waiting, 0);
            assert_eq!(e.checks_in_flight(), 0);
            assert_eq!(e.catching_up(), 0);
        }
    }
}

#[test]
fn a_stop_during_a_check_answers_every_waiting_resume_once() {
    // Case A: gate is durable when stop happens -> Subscribed (asked mark) then Ended.
    {
        let (log, ctl) = ChainedLog::new(160);
        let (mut e, _run) =
            open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
        for i in 1..=2 {
            deposit(&mut e, i, b"k", i);
        }
        let _ = settle(&mut e);

        let old = Run {
            kind: RunKind::Strict,
            floor: Lsn(2),
            id: 1,
            hash: ctl.hash_of(Lsn(2)),
        };
        let asked = Mark::new(Place::whole(pos(1)), Some(old));
        e.subscribe_after(10, b"k", asked);
        let check = take_parts(&mut e).pop().unwrap();
        assert!(check.is_check());

        // Trigger engine stop via failed append on a later command.
        ctl.fail_next_append.store(true, Ordering::SeqCst);
        deposit(&mut e, 99, b"k", 7);
        e.tick();
        let out = drain(&mut e);
        let ev: Vec<_> = out.iter().filter(|(t, _)| *t == 10).collect();
        assert_eq!(
            ev.len(),
            2,
            "durable gate expected Subscribed+Ended: {ev:?}"
        );
        assert!(matches!(ev[0].1, Outcome::Subscribed { mark } if mark == asked));
        assert!(matches!(
            ev[1].1,
            Outcome::Ended { ref refusal, .. } if refusal.code == RefusalCode::Stopped
        ));
        assert_eq!(e.stats().waiting, 0);
        assert_eq!(e.checks_in_flight(), 0);

        // Late check report is silently dropped.
        e.caught_up(check.id(), Lsn(2), CaughtUp::Done);
        assert!(drain(&mut e).is_empty());
    }

    // Case B: gate is NOT durable when stop happens -> Refused(Stopped) only.
    {
        let (log, ctl) = ChainedLog::new(161);
        let mem = log.inner.clone();
        let (mut e, _run) =
            open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
        for i in 1..=2 {
            deposit(&mut e, i, b"k", i);
        }
        let _ = settle(&mut e);

        // Hold an in-flight append so assigned > durable when subscribe_after runs.
        mem.hold(true);
        deposit(&mut e, 50, b"other", 1);
        e.tick();

        let old = Run {
            kind: RunKind::Strict,
            floor: Lsn(2),
            id: 1,
            hash: ctl.hash_of(Lsn(2)),
        };
        let asked = Mark::new(Place::whole(pos(1)), Some(old));
        e.subscribe_after(11, b"k", asked);
        let check = take_parts(&mut e).pop().unwrap();
        assert!(check.is_check());

        // Fail the held sync so stop_as fires with gate > durable.
        ctl.fail_next_append.store(true, Ordering::SeqCst);
        mem.hold(false);
        e.tick();
        let out = drain(&mut e);
        let ev: Vec<_> = out.iter().filter(|(t, _)| *t == 11).collect();
        assert_eq!(ev.len(), 1, "undurable gate expected Refused only: {ev:?}");
        assert!(matches!(
            ev[0].1,
            Outcome::Refused(ref r) if r.code == RefusalCode::Stopped
        ));
        assert_eq!(e.stats().waiting, 0);
        assert_eq!(e.checks_in_flight(), 0);

        // Late check report is silently dropped.
        e.caught_up(check.id(), Lsn(2), CaughtUp::Done);
        assert!(drain(&mut e).is_empty());
    }
}

#[test]
fn a_shutdown_during_a_check_answers_every_waiting_resume_once() {
    let (log, ctl) = ChainedLog::new(170);
    let (mut e, _run) = open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
    for i in 1..=2 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let old = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 1,
        hash: ctl.hash_of(Lsn(2)),
    };
    let asked = Mark::new(Place::whole(pos(1)), Some(old));
    e.subscribe_after(10, b"k", asked);
    e.subscribe_after(11, b"k", asked);
    let check = take_parts(&mut e).pop().unwrap();

    e.end_subscriptions(Refusal::new(RefusalCode::Stopped, "shutting down"));
    let out = settle(&mut e);
    for token in [10, 11] {
        let ev: Vec<_> = out.iter().filter(|(t, _)| *t == token).collect();
        assert_eq!(ev.len(), 2, "token {token}: {ev:?}");
        assert!(matches!(ev[0].1, Outcome::Subscribed { mark } if mark == asked));
        assert!(matches!(ev[1].1, Outcome::Ended { .. }));
    }
    assert_eq!(e.stats().waiting, 0);
    assert_eq!(e.catching_up(), 0);
    // Check itself is still tracked as an orphan until the follower reports it.
    assert_eq!(e.checks_in_flight(), 1);
    e.caught_up(check.id(), Lsn(2), CaughtUp::Done);
    assert_eq!(e.checks_in_flight(), 0);
    assert!(drain(&mut e).is_empty());
}

#[test]
fn the_memo_never_drops_a_floor_being_checked() {
    let (log, ctl) = ChainedLog::new(180);
    let (mut e, run) = open_with_run(
        log,
        Durability::Strict,
        2,
        book_history(Vec::new()),
        |cfg| {
            cfg.max_catching_up = 64;
            cfg.max_subscriptions = 512;
            cfg.max_waiting = 512;
        },
    );
    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    for i in 1..=3 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let real_h2 = ctl.hash_of(Lsn(2));
    // Start 4 in-flight checks on distinct (floor, hash) keys.
    let mut inflight = Vec::new();
    for j in 0..4u64 {
        let tok = Run {
            kind: RunKind::Strict,
            floor: Lsn(2),
            id: 1000 + j,
            hash: real_h2.wrapping_add(10_000 + j),
        };
        e.subscribe_after(
            10 + j,
            format!("k{j}").as_bytes(),
            Mark::new(Place::whole(pos(1)), Some(tok)),
        );
        let p = take_parts(&mut e).pop().unwrap();
        assert!(p.is_check());
        inflight.push((10 + j, p.id()));
    }

    // Settle MAX_FLOOR_MEMO + 1 (= 257) distinct floors while the 4 checks remain in flight.
    let first_settled_hash = real_h2.wrapping_add(1);
    for i in 0..=(MAX_FLOOR_MEMO as u64) {
        let tok = Run {
            kind: RunKind::Strict,
            floor: Lsn(2),
            id: 2000 + i,
            hash: first_settled_hash.wrapping_add(i),
        };
        let token = 100 + i;
        e.subscribe_after(token, b"s", Mark::new(Place::whole(pos(1)), Some(tok)));
        let p = take_parts(&mut e).pop().unwrap();
        assert!(p.is_check());
        e.caught_up(p.id(), Lsn(2), CaughtUp::Differs);
        let _ = settle(&mut e);
    }

    // The oldest settled floor (first_settled_hash) was evicted and requires a new check.
    let oldest = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 9999,
        hash: first_settled_hash,
    };
    e.subscribe_after(900, b"s", Mark::new(Place::whole(pos(1)), Some(oldest)));
    let evict_check = take_parts(&mut e);
    assert_eq!(
        evict_check.len(),
        1,
        "oldest settled floor should be evicted"
    );
    assert!(evict_check[0].is_check());
    e.caught_up(evict_check[0].id(), Lsn(2), CaughtUp::Differs);
    let _ = settle(&mut e);

    // Every one of the 4 in-flight checks is still tracked and answers its waiter.
    assert_eq!(e.checks_in_flight(), 4);
    for (token, check_id) in inflight {
        e.caught_up(check_id, Lsn(2), CaughtUp::Done);
        let out = drive_all(&mut e, &mut f);
        assert_eq!(
            subscribed_mark(&out, token),
            Mark::new(Place::whole(pos(1)), Some(run))
        );
    }
    assert_eq!(e.checks_in_flight(), 0);
    assert_eq!(e.stats().waiting, 0);
}

#[test]
fn a_check_with_no_waiting_resume_counts_against_max_catching_up_until_it_reports() {
    let (log, ctl) = ChainedLog::new(190);
    let (mut e, _run) = open_with_run(
        log,
        Durability::Strict,
        2,
        book_history(Vec::new()),
        |cfg| cfg.max_catching_up = 1,
    );
    for i in 1..=3 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);

    let r1 = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 1,
        hash: ctl.hash_of(Lsn(2)),
    };
    let r2 = Run {
        kind: RunKind::Strict,
        floor: Lsn(3),
        id: 3,
        hash: ctl.hash_of(Lsn(3)),
    };
    e.subscribe_after(10, b"k", Mark::new(Place::whole(pos(1)), Some(r1)));
    let check = take_parts(&mut e).pop().unwrap();
    assert!(check.is_check());

    // End the sole waiter: check becomes an orphan still occupying the 1 catch-up slot.
    e.drop_subscription(&10, b"k");
    let _ = settle(&mut e);
    assert_eq!(e.catching_up(), 0);
    assert_eq!(e.checks_in_flight(), 1);

    // Another catch-up/check resume is refused Overloaded while the orphan is in flight.
    e.subscribe_after(11, b"k", Mark::new(Place::whole(pos(1)), Some(r2)));
    let out = drain(&mut e);
    assert!(matches!(
        out.as_slice(),
        [(11, Outcome::Refused(r))] if r.code == RefusalCode::Overloaded
    ));

    // Once the orphan reports, the slot is freed and the next resume is accepted.
    e.caught_up(check.id(), Lsn(2), CaughtUp::Done);
    assert_eq!(e.checks_in_flight(), 0);
    e.subscribe_after(12, b"k", Mark::new(Place::whole(pos(1)), Some(r2)));
    let parts = take_parts(&mut e);
    assert_eq!(parts.len(), 1);
    assert!(parts[0].is_check());
}

#[test]
fn the_follower_runs_a_lone_check_and_reports_it_and_abandon_reports_queued_checks_released() {
    let (log, ctl) = ChainedLog::new(200);
    let (mut e, _run) = open_with_run(log, Durability::Strict, 2, book_history(Vec::new()), |_| {});
    for i in 1..=3 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);
    let app = Ledger;

    // 1. Lone check: follower is non-empty, steps and reports Done even after waiter unsubscribes.
    let r1 = Run {
        kind: RunKind::Strict,
        floor: Lsn(2),
        id: 1,
        hash: ctl.hash_of(Lsn(2)),
    };
    e.subscribe_after(10, b"k", Mark::new(Place::whole(pos(1)), Some(r1)));
    let check1 = take_parts(&mut e).pop().unwrap();
    let check1_id = check1.id();
    e.unsubscribe(10, b"k");
    let _ = settle(&mut e);

    let mut f = CatchUpFollower::new(vec![e.reader().unwrap()]);
    assert!(f.is_empty());
    f.add(check1);
    assert!(!f.is_empty());
    assert_eq!(f.len(), 1);
    assert!(f.step(&app, &mut |_, _, _, _| Delivery::Taken));
    assert_eq!(f.take_done(), Some((check1_id, Lsn(2), CaughtUp::Done)));
    assert!(f.is_empty());

    // 2. Abandon reports queued checks as Released.
    let r2 = Run {
        kind: RunKind::Strict,
        floor: Lsn(3),
        id: 3,
        hash: ctl.hash_of(Lsn(3)),
    };
    e.subscribe_after(11, b"k", Mark::new(Place::whole(pos(1)), Some(r2)));
    let check2 = take_parts(&mut e).pop().unwrap();
    let check2_id = check2.id();
    f.add(check2);
    f.abandon();
    assert_eq!(f.take_done(), Some((check2_id, Lsn(3), CaughtUp::Released)));
    assert!(f.is_empty());
    e.caught_up(check2_id, Lsn(3), CaughtUp::Released);
    let _ = settle(&mut e);

    // 3. Follower with zero readers reports a check Released.
    e.subscribe_after(12, b"k", Mark::new(Place::whole(pos(1)), Some(r2)));
    let check3 = take_parts(&mut e).pop().unwrap();
    let check3_id = check3.id();
    let mut empty = CatchUpFollower::new(Vec::new());
    empty.add(check3);
    assert!(!empty.is_empty());
    assert!(empty.step(&app, &mut |_, _, _, _| Delivery::Taken));
    assert_eq!(
        empty.take_done(),
        Some((check3_id, Lsn(3), CaughtUp::Released))
    );
}

#[test]
fn a_gap_gives_back_the_asked_mark_and_run_and_a_resume_after_a_lost_lagged_is_told_again() {
    let (log, ctl) = ChainedLog::new(210);
    let (mut e, _run) = open_with_run(
        log,
        Durability::Relaxed,
        2,
        book_history(vec![LineRun {
            nonce: 1,
            floor: Lsn(0),
            hash: 0,
            next_floor: Lsn(2),
        }]),
        |_| {},
    );
    for i in 1..=4 {
        deposit(&mut e, i, b"k", i);
    }
    let _ = settle(&mut e);
    let _ = ctl;

    let run1 = Run {
        kind: RunKind::Relaxed,
        floor: Lsn(0),
        id: 1,
        hash: 0,
    };
    let asked = Mark::new(Place::index(pos(3), 0), Some(run1));
    let mut follow = Follow::new();
    e.subscribe_after(10, b"k", asked);
    let out1 = settle(&mut e);
    let sub1 = subscribed_mark(&out1, 10);
    assert_eq!(sub1, asked);
    // Suppose connection drops between Subscribed and Lagged: caller folds only Subscribed.
    follow.subscribed(sub1);
    assert_eq!(follow.mark(), Some(asked));

    // Reconnecting with follow.mark() asks again with the old run and is told Lagged again.
    e.subscribe_after(11, b"k", follow.mark().unwrap());
    let out2 = settle(&mut e);
    let sub2 = subscribed_mark(&out2, 11);
    assert_eq!(sub2, asked);
    follow.subscribed(sub2);
    let lag_pos = lagged_at(&out2, 11).unwrap();
    assert_eq!(lag_pos, Lsn(2));
    assert_eq!(
        follow.lagged(pos(lag_pos.0)),
        Next::ReadState(pos(lag_pos.0))
    );
}

#[test]
fn one_answer_per_subscribe_and_no_leaked_slot_under_random_ends_during_checks() {
    const SEEDS: u64 = 256;
    const STEPS: usize = 2_000;
    const MAX_WAITING: usize = 12;
    const KEYS: [&[u8]; 3] = [b"a", b"b", b"c"];

    for seed in 0..SEEDS {
        let mut rng = Rng::new(0x9e37_79b9_7f4a_7c15 ^ seed.wrapping_mul(0xbf58_476d_1ce4_e5b9));
        let (log, ctl) = ChainedLog::new(1000 + seed);
        let mem = log.inner.clone();
        let (mut e, _run) = open_with_run(
            log,
            Durability::Strict,
            77,
            book_history(Vec::new()),
            |cfg| {
                cfg.max_parked = 4;
                cfg.max_waiting = MAX_WAITING;
                cfg.max_catching_up = 10;
                cfg.max_subscriptions = 32;
            },
        );
        let mut follower = CatchUpFollower::new(vec![e.reader().unwrap()]);
        let app = Ledger;
        // Seed 5 initial durable records so all 4 candidate floors (1..=4) exist.
        for i in 1..=5 {
            deposit(&mut e, i, KEYS[(i as usize) % KEYS.len()], i);
        }
        let _ = settle(&mut e);

        let mut next_token: u64 = 100;
        // Per token: (pending subscribes, pending unsubscribes, pending commands).
        let mut pending: HashMap<u64, (usize, usize, usize)> = HashMap::new();
        let mut pending_total: usize = 0;
        let mut sub_answers: HashMap<u64, usize> = HashMap::new();
        let mut active_tokens: Vec<(u64, &'static [u8])> = Vec::new();
        let mut checks_in_flight: Vec<(u64, Lsn)> = Vec::new();
        let mut parts_in_flight: Vec<u64> = Vec::new();
        let mut stopped = false;

        let mut next_nonce: u64 = 1000;
        let floors = [
            (Lsn(1), ctl.hash_of(Lsn(1))),
            (Lsn(2), ctl.hash_of(Lsn(2)) ^ 0xaa),
            (Lsn(3), ctl.hash_of(Lsn(3))),
            (Lsn(4), ctl.hash_of(Lsn(4)) ^ 0x55),
        ];

        let collect = |e: &mut Engine<Ledger, u64, ()>,
                       follower: &mut CatchUpFollower<u64>,
                       pending: &mut HashMap<u64, (usize, usize, usize)>,
                       pending_total: &mut usize,
                       sub_answers: &mut HashMap<u64, usize>,
                       checks_in_flight: &mut Vec<(u64, Lsn)>,
                       parts_in_flight: &mut Vec<u64>| {
            while let Some((t, o)) = e.next_outcome() {
                if o.is_answer() {
                    let entry = pending.get_mut(&t).unwrap_or_else(|| {
                        panic!("seed {seed}: unexpected answer {o:?} for token {t}")
                    });
                    match &o {
                        Outcome::Subscribed { .. } => {
                            assert!(entry.0 > 0, "seed {seed}: extra Subscribed for token {t}");
                            entry.0 -= 1;
                            *sub_answers.get_mut(&t).unwrap() += 1;
                        }
                        Outcome::Unsubscribed => {
                            assert!(entry.1 > 0, "seed {seed}: extra Unsubscribed for token {t}");
                            entry.1 -= 1;
                        }
                        Outcome::Accepted { .. } | Outcome::Rejected(_) => {
                            assert!(entry.2 > 0, "seed {seed}: extra cmd reply for token {t}");
                            entry.2 -= 1;
                        }
                        Outcome::Refused(_) => {
                            // Immediate overload refusals for an unsubscribe jump ahead of a
                            // waiting subscribe; stop refusals cover every pending request.
                            if entry.1 > 0 {
                                entry.1 -= 1;
                            } else if entry.0 > 0 {
                                entry.0 -= 1;
                                *sub_answers.get_mut(&t).unwrap() += 1;
                            } else {
                                assert!(entry.2 > 0, "seed {seed}: extra Refused for token {t}");
                                entry.2 -= 1;
                            }
                        }
                        other => panic!("seed {seed}: unexpected answer {other:?}"),
                    }
                    *pending_total -= 1;
                    if *entry == (0, 0, 0) {
                        pending.remove(&t);
                    }
                }
            }
            while let Some(part) = e.take_catch_up() {
                if part.is_check() {
                    checks_in_flight.push((part.id(), Lsn(1)));
                } else {
                    parts_in_flight.push(part.id());
                    follower.add(part);
                }
            }
        };

        for _step in 0..STEPS {
            if stopped {
                break;
            }
            let draw = rng.below(100);
            match draw {
                // Resume naming one of four floors (sometimes salted so checks recur), or none.
                0..=27 => {
                    let token = next_token;
                    next_token += 1;
                    let key = KEYS[rng.below(KEYS.len() as u64) as usize];
                    let pick = rng.below(5) as usize;
                    let mark = if pick == 4 {
                        Mark::whole(pos(rng.below(4)))
                    } else {
                        let (fl, base_h) = floors[pick];
                        let salt = if rng.below(4) == 0 { rng.below(8) } else { 0 };
                        next_nonce += 1;
                        let asked_lsn = Lsn(rng.below(fl.0 + 1));
                        let place = if asked_lsn.0 > 0 && rng.below(2) == 0 {
                            Place::index(pos(asked_lsn.0), 0)
                        } else {
                            Place::whole(pos(asked_lsn.0))
                        };
                        Mark::new(
                            place,
                            Some(Run {
                                kind: RunKind::Strict,
                                floor: fl,
                                id: next_nonce,
                                hash: base_h ^ salt,
                            }),
                        )
                    };
                    pending.entry(token).or_default().0 += 1;
                    pending_total += 1;
                    sub_answers.insert(token, 0);
                    active_tokens.push((token, key));
                    e.subscribe_after(token, key, mark);
                }
                // Unsubscribe (including while still waiting on a check).
                28..=41 => {
                    if !active_tokens.is_empty() {
                        let idx = rng.below(active_tokens.len() as u64) as usize;
                        let (token, key) = active_tokens[idx];
                        pending.entry(token).or_default().1 += 1;
                        pending_total += 1;
                        e.unsubscribe(token, key);
                    }
                }
                // Drop subscriber (including while still waiting on a check).
                42..=49 => {
                    if !active_tokens.is_empty() {
                        let idx = rng.below(active_tokens.len() as u64) as usize;
                        let (token, key) = active_tokens.swap_remove(idx);
                        e.drop_subscription(&token, key);
                    }
                }
                // Publish for a key.
                50..=67 => {
                    let token = next_token;
                    next_token += 1;
                    let key = KEYS[rng.below(KEYS.len() as u64) as usize];
                    pending.entry(token).or_default().2 += 1;
                    pending_total += 1;
                    if rng.below(3) == 0 {
                        mem.hold(true);
                    }
                    deposit(&mut e, token, key, 1);
                    if rng.below(2) == 0 {
                        mem.hold(false);
                    }
                }
                // Report a check in flight with holds / differs / could not read.
                68..=81 => {
                    if !checks_in_flight.is_empty() {
                        let idx = rng.below(checks_in_flight.len() as u64) as usize;
                        let (id, fl) = checks_in_flight.swap_remove(idx);
                        let how = match rng.below(3) {
                            0 => CaughtUp::Done,
                            1 => CaughtUp::Differs,
                            _ => CaughtUp::Released,
                        };
                        e.caught_up(id, fl, how);
                    }
                }
                // Step catch-up follower and report finished parts.
                82..=94 => {
                    let _ = follower.step(&app, &mut |_, _, _, _| Delivery::Taken);
                    while let Some((id, through, how)) = follower.take_done() {
                        if let Some(p) = parts_in_flight.iter().position(|&x| x == id) {
                            parts_in_flight.swap_remove(p);
                        }
                        e.caught_up(id, through, how);
                    }
                }
                // Abandon every queued check and catch-up part.
                95..=98 => {
                    for (id, fl) in checks_in_flight.drain(..) {
                        e.caught_up(id, fl, CaughtUp::Released);
                    }
                    follower.abandon();
                    while let Some((id, through, how)) = follower.take_done() {
                        if let Some(p) = parts_in_flight.iter().position(|&x| x == id) {
                            parts_in_flight.swap_remove(p);
                        }
                        e.caught_up(id, through, how);
                    }
                }
                // Rare stop via injected append failure.
                _ => {
                    if rng.below(20) == 0 {
                        let token = next_token;
                        next_token += 1;
                        pending.entry(token).or_default().2 += 1;
                        pending_total += 1;
                        mem.hold(false);
                        ctl.fail_next_append.store(true, Ordering::SeqCst);
                        deposit(&mut e, token, b"a", 1);
                        e.tick();
                        stopped = true;
                    } else {
                        mem.hold(false);
                        e.tick();
                    }
                }
            }
            if rng.below(2) == 0 {
                e.tick();
            }
            collect(
                &mut e,
                &mut follower,
                &mut pending,
                &mut pending_total,
                &mut sub_answers,
                &mut checks_in_flight,
                &mut parts_in_flight,
            );
            assert_eq!(
                e.stats().waiting,
                pending_total,
                "seed {seed}: stats().waiting drifted from unanswered count"
            );
        }

        // Release any held append, report every outstanding check and part, drain all outcomes.
        mem.hold(false);
        for _ in 0..500 {
            e.tick();
            collect(
                &mut e,
                &mut follower,
                &mut pending,
                &mut pending_total,
                &mut sub_answers,
                &mut checks_in_flight,
                &mut parts_in_flight,
            );
            for (id, fl) in checks_in_flight.drain(..) {
                e.caught_up(id, fl, CaughtUp::Done);
            }
            while follower.step(&app, &mut |_, _, _, _| Delivery::Taken) {}
            while let Some((id, through, how)) = follower.take_done() {
                if let Some(p) = parts_in_flight.iter().position(|&x| x == id) {
                    parts_in_flight.swap_remove(p);
                }
                e.caught_up(id, through, how);
            }
            if checks_in_flight.is_empty()
                && parts_in_flight.is_empty()
                && follower.is_empty()
                && e.is_idle()
            {
                break;
            }
        }
        collect(
            &mut e,
            &mut follower,
            &mut pending,
            &mut pending_total,
            &mut sub_answers,
            &mut checks_in_flight,
            &mut parts_in_flight,
        );

        assert_eq!(
            pending_total, 0,
            "seed {seed}: unanswered requests remained: {pending:?}"
        );
        for (token, count) in &sub_answers {
            assert_eq!(
                *count, 1,
                "seed {seed}: subscribe {token} had {count} answers instead of 1"
            );
        }
        assert_eq!(e.stats().waiting, 0, "seed {seed}: waiting != 0");
        assert_eq!(e.catching_up(), 0, "seed {seed}: catching_up != 0");
        assert_eq!(
            e.checks_in_flight(),
            0,
            "seed {seed}: checks_in_flight != 0"
        );

        if !stopped {
            // Confirm no leaked waiting slot: MAX_WAITING fresh requests sit waiting while held.
            e.end_subscriptions(Refusal::new(RefusalCode::Stopped, "reset"));
            let _ = settle(&mut e);
            mem.hold(true);
            let mut accepted = 0usize;
            // One command makes assigned > durable so the next subscribes sit waiting.
            deposit(&mut e, next_token, b"a", 1);
            next_token += 1;
            e.tick();
            accepted += 1;
            while accepted < MAX_WAITING {
                let tok = next_token;
                next_token += 1;
                e.subscribe(tok, b"a");
                let immediate = drain(&mut e);
                assert!(
                    immediate.is_empty(),
                    "seed {seed}: subscribe {accepted}/{MAX_WAITING} refused early: {immediate:?}"
                );
                accepted += 1;
            }
            assert_eq!(e.stats().waiting, MAX_WAITING);
            mem.hold(false);
            let _ = settle(&mut e);
            assert_eq!(e.stats().waiting, 0);
        }
    }
}
