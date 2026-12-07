//! A projection that reads its own view while it projects, and the bound on
//! how much a view follower gathers in one step.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zr_core::{
    Log, LogError, LogReader, Lsn, Projection, StoreError, Timestamp, ViewBatch, ViewRead,
    ViewReader, ViewStore,
};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::{FileViewStore, MemViewStore};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Fact, Ledger};
use zr_testkit::stores::CommitHook;

use zero_rs_engine::{
    Caller, Engine, EngineConfig, EngineError, Follower, SharedView, ViewFollower, view_checkpoint,
    view_get,
};

type E = Engine<Ledger, u64>;

/// The most bytes of changes a view follower takes into one step, but for a
/// record whose changes alone pass it, which goes in a step of its own.
const CAP: usize = 4 << 20;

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

fn settle(e: &mut E) {
    for _ in 0..1000 {
        e.tick();
        while e.next_outcome().is_some() {}
        if e.is_idle() {
            return;
        }
    }
    panic!("the engine never became idle");
}

/// Runs `commands` on `account`, one record each.
fn run(e: &mut E, account: &[u8], commands: impl IntoIterator<Item = Command>) {
    for (i, command) in commands.into_iter().enumerate() {
        e.command(i as u64, &Caller::key(account), None, command);
        if i % 64 == 63 {
            settle(e);
        }
    }
    settle(e);
}

fn follower(
    log: &MemLog,
    projection: Box<dyn Projection<Ledger>>,
    store: &SharedView,
) -> ViewFollower<Ledger> {
    let reader = log.reopen().reader().unwrap();
    ViewFollower::new(Arc::new(Ledger), 0, projection, store.clone(), reader)
}

/// Runs a follower until it has nothing more to do.
fn catch_up(follower: &mut dyn Follower) {
    for _ in 0..10_000 {
        if !follower.step().unwrap() {
            return;
        }
    }
    panic!("the follower never caught up");
}

fn take_one(left: &AtomicU32) -> bool {
    left.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
}

/// A disk in memory whose writes are done as soon as they are begun, so
/// that a map view's write in the background ends at the step that began
/// it: the clock of these tests never moves.
fn quick_disk() -> SimDisk {
    let disk = SimDisk::new(16, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

// ---- projections

fn count_key(account: &[u8]) -> Vec<u8> {
    [&b"count/"[..], account].concat()
}

fn number(value: Option<Vec<u8>>) -> u64 {
    value.map_or(0, |bytes| {
        String::from_utf8(bytes).unwrap().parse().unwrap()
    })
}

/// Counts the deposits on each account under `count/<account>`: for each
/// one it reads the count and puts it back one higher.
struct Count {
    /// The store as committed, which is all `project` can read: the way a
    /// projection read its view before it was given the view to read.
    committed: SharedView,
    /// The position of each fact it was given, in order.
    seen: Arc<Mutex<Vec<Lsn>>>,
    /// Whether a read that fails counts from zero instead of failing.
    lets_errors_go: bool,
    /// How many calls are still to fail with an error of the projection's
    /// own.
    refusals: Arc<AtomicU32>,
    /// The position of a record whose next call fails with an error of the
    /// projection's own, once; 0 for none.
    refuse_at: Arc<AtomicU64>,
}

impl Count {
    fn new(store: &SharedView) -> Count {
        Count {
            committed: store.clone(),
            seen: Arc::default(),
            lets_errors_go: false,
            refusals: Arc::default(),
            refuse_at: Arc::default(),
        }
    }
}

impl Projection<Ledger> for Count {
    fn name(&self) -> &str {
        "count"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        self.seen.lock().unwrap().push(lsn);
        if let Fact::Deposited(_) = fact {
            let now = view_get(&self.committed, &count_key(key)).ok().flatten();
            out.put(count_key(key), (number(now) + 1).to_string());
        }
    }

    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        fact: &Fact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        self.seen.lock().unwrap().push(lsn);
        let refused_here = self
            .refuse_at
            .compare_exchange(lsn.0, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        if refused_here || take_one(&self.refusals) {
            return Err(StoreError::Invalid("the projection refused".into()));
        }
        if let Fact::Deposited(_) = fact {
            let now = match view.get(&count_key(key)) {
                Ok(now) => now,
                Err(_) if self.lets_errors_go => None,
                Err(e) => return Err(e),
            };
            out.put(count_key(key), (number(now) + 1).to_string());
        }
        Ok(())
    }
}

/// Counts as [`Count`] does, through a reader of the store that was taken
/// where the view was made, as in the closure given to the runtime's
/// builder.
struct ClosureCount {
    reader: Arc<dyn ViewReader>,
}

impl Projection<Ledger> for ClosureCount {
    fn name(&self) -> &str {
        "count"
    }

    fn project(&mut self, _lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(_) = fact {
            let now = self.reader.get(&count_key(key)).unwrap();
            out.put(count_key(key), (number(now) + 1).to_string());
        }
    }
}

fn entry(account: &[u8], lsn: u64) -> Vec<u8> {
    [account, format!("/{lsn:08}").as_bytes()].concat()
}

/// Puts the bytes of each padded fact into the view: under the account and
/// the position, or, with `slots`, under one of that many keys in turn.
struct Copies {
    slots: Option<u64>,
}

impl Projection<Ledger> for Copies {
    fn name(&self) -> &str {
        "copies"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Padded(bytes) = fact {
            let at = match self.slots {
                None => entry(key, lsn.0),
                Some(slots) => format!("slot/{}", lsn.0 % slots).into_bytes(),
            };
            out.put(at, bytes.clone());
        }
    }
}

/// Counts every fact on each account under `count/<account>`, reading the
/// count through the view it is given, and for a padded fact puts a KiB for
/// each of its bytes under the account and the position: a record of a few
/// KiB asks for changes of a few MiB.
struct Tally {
    /// The position of each fact it was given, in order.
    seen: Arc<Mutex<Vec<Lsn>>>,
}

impl Projection<Ledger> for Tally {
    fn name(&self) -> &str {
        "tally"
    }

    fn project(&mut self, _: Lsn, _: Timestamp, _: &[u8], _: &Fact, _: &mut ViewBatch) {
        unreachable!("the follower gives every fact to project_read");
    }

    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        fact: &Fact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        self.seen.lock().unwrap().push(lsn);
        let now = view.get(&count_key(key))?;
        out.put(count_key(key), (number(now) + 1).to_string());
        if let Fact::Padded(bytes) = fact {
            out.put(entry(key, lsn.0), vec![0xCD; bytes.len() << 10]);
        }
        Ok(())
    }
}

// ---- stores and readers

/// A view store with no reader of its own, so that its follower reads it
/// under its lock. Its reads fail while `failing` is above zero.
#[derive(Default)]
struct Plain {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: Lsn,
    commits: Arc<AtomicU64>,
    failing: Arc<AtomicU32>,
}

impl ViewStore for Plain {
    fn checkpoint(&self) -> Lsn {
        self.checkpoint
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        for (k, v) in &batch.puts {
            self.map.insert(k.clone(), v.clone());
        }
        for k in &batch.deletes {
            self.map.remove(k);
        }
        self.checkpoint = checkpoint;
        self.commits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn commit_count(&self) -> Option<u64> {
        Some(self.commits.load(Ordering::SeqCst))
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        if take_one(&self.failing) {
            return Err(StoreError::Io(std::io::Error::other(
                "injected read failure",
            )));
        }
        Ok(self.map.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        for (k, v) in self.map.range(prefix.to_vec()..) {
            if !k.starts_with(prefix) || !visit(k, v) {
                break;
            }
        }
        Ok(())
    }
}

/// What one commit gave its store.
#[derive(Debug)]
struct Commit {
    checkpoint: Lsn,
    /// The batch's size as the map view counts it: 8 bytes and the key and
    /// value for each put, 4 bytes and the key for each removal.
    bytes: usize,
    keys: Vec<Vec<u8>>,
}

/// Passes everything on to the store inside it, and notes each commit that
/// was asked of it, or, of those made only at a count of commits, each that
/// was made.
struct Recorded {
    inner: Box<dyn ViewStore>,
    commits: Arc<Mutex<Vec<Commit>>>,
}

impl Recorded {
    fn note(&self, batch: &ViewBatch, checkpoint: Lsn) {
        let puts = batch.puts.iter().map(|(k, v)| 8 + k.len() + v.len());
        let deletes = batch.deletes.iter().map(|k| 4 + k.len());
        self.commits.lock().unwrap().push(Commit {
            checkpoint,
            bytes: puts.chain(deletes).sum(),
            keys: batch.puts.iter().map(|(k, _)| k.clone()).collect(),
        });
    }
}

impl ViewStore for Recorded {
    fn checkpoint(&self) -> Lsn {
        self.inner.checkpoint()
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        self.note(batch, checkpoint);
        self.inner.commit(batch, checkpoint)
    }

    fn commit_if_count(
        &mut self,
        batch: &ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<bool, StoreError> {
        let made = self.inner.commit_if_count(batch, checkpoint, count)?;
        if made {
            self.note(batch, checkpoint);
        }
        Ok(made)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.inner.scan(prefix, visit)
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        self.inner.reader()
    }

    fn commit_count(&self) -> Option<u64> {
        self.inner.commit_count()
    }
}

/// Passes everything on to the store inside it but its count of commits:
/// a store that does not count them.
struct Uncounted {
    inner: MemViewStore,
}

impl ViewStore for Uncounted {
    fn checkpoint(&self) -> Lsn {
        self.inner.checkpoint()
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        self.inner.commit(batch, checkpoint)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.inner.scan(prefix, visit)
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        self.inner.reader()
    }
}

/// A log reader that counts the records it hands out.
struct Counted {
    inner: Box<dyn LogReader>,
    visited: Arc<AtomicU64>,
}

impl LogReader for Counted {
    fn last(&self) -> Lsn {
        self.inner.last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let visited = &self.visited;
        self.inner.read(from, max, &mut |lsn, payload| {
            visited.fetch_add(1, Ordering::SeqCst);
            visit(lsn, payload)
        })
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }
}

// ---- a projection that reads its view

/// Two deposits on account `a`, in two records that one step of the
/// follower reads, each counted by `projection` into `store`. Returns the
/// count the view ends with.
fn count_two_deposits(
    store: &SharedView,
    projection: impl FnOnce(&SharedView) -> Box<dyn Projection<Ledger>>,
) -> Option<Vec<u8>> {
    let log = MemLog::new();
    let mut e = open(&log);
    run(&mut e, b"a", [Command::Deposit(5), Command::Deposit(7)]);
    assert_eq!(e.durable(), Lsn(2));
    let mut f = follower(&log, projection(store), store);
    assert!(f.step().unwrap());
    assert_eq!(f.settled(), Lsn(2), "one step takes both records");
    assert!(!f.step().unwrap());
    view_get(store, &count_key(b"a")).unwrap()
}

fn counted(store: &SharedView) -> Box<dyn Projection<Ledger>> {
    Box::new(Count::new(store))
}

#[test]
fn two_deposits_in_one_step_count_two_in_a_view_kept_in_memory() {
    let store = SharedView::new(Box::new(MemViewStore::new()));
    assert_eq!(count_two_deposits(&store, counted), Some(b"2".to_vec()));
}

#[test]
fn two_deposits_in_one_step_count_two_in_the_map_view() {
    let disk = quick_disk();
    let view = FileViewStore::new(disk.dir("view")).unwrap();
    let store = SharedView::new(Box::new(view));
    assert_eq!(count_two_deposits(&store, counted), Some(b"2".to_vec()));
}

#[test]
fn two_deposits_in_one_step_count_two_in_a_view_read_under_its_lock() {
    let store = SharedView::new(Box::new(Plain::default()));
    assert_eq!(count_two_deposits(&store, counted), Some(b"2".to_vec()));
}

#[test]
fn a_count_read_through_a_reader_taken_where_the_view_is_made_loses_one_of_two_deposits() {
    // What reading through `project_read` mends, and what it leaves as it
    // was for a projection that still reads around it: both deposits read
    // the count as committed before the step, and the second puts back the
    // same number as the first.
    let disk = quick_disk();
    let stores: [Box<dyn ViewStore>; 2] = [
        Box::new(MemViewStore::new()),
        Box::new(FileViewStore::new(disk.dir("view")).unwrap()),
    ];
    for store in stores {
        let reader = store.reader().expect("the store has a reader");
        let store = SharedView::new(store);
        let count = count_two_deposits(&store, |_| {
            Box::new(ClosureCount { reader }) as Box<dyn Projection<Ledger>>
        });
        assert_eq!(count, Some(b"1".to_vec()));
    }
}

#[test]
fn a_read_of_the_view_that_fails_fails_the_step_and_the_next_step_is_given_the_same_records() {
    let log = MemLog::new();
    let mut e = open(&log);
    run(&mut e, b"a", [Command::Deposit(5), Command::Deposit(7)]);
    let commits = Arc::new(AtomicU64::new(0));
    let store = SharedView::new(Box::new(Plain {
        commits: commits.clone(),
        failing: Arc::new(AtomicU32::new(1)),
        ..Plain::default()
    }));
    let count = Count::new(&store);
    let seen = count.seen.clone();
    let mut f = follower(&log, Box::new(count), &store);

    match f.step() {
        Err(EngineError::Store(StoreError::Io(e))) => {
            assert_eq!(e.to_string(), "injected read failure")
        }
        other => panic!("the step should fail with the read's error: {other:?}"),
    }
    assert_eq!(*seen.lock().unwrap(), [Lsn(1)]);
    assert_eq!(commits.load(Ordering::SeqCst), 0);
    assert_eq!(f.settled(), Lsn::ZERO);
    assert_eq!(view_checkpoint(&store), Lsn::ZERO);

    assert!(f.step().unwrap());
    assert_eq!(*seen.lock().unwrap(), [Lsn(1), Lsn(1), Lsn(2)]);
    assert_eq!(view_get(&store, b"count/a").unwrap(), Some(b"2".to_vec()));
    assert_eq!(f.settled(), Lsn(2));
}

#[test]
fn a_read_that_fails_fails_the_step_even_when_the_projection_lets_the_error_go() {
    let log = MemLog::new();
    let mut e = open(&log);
    run(&mut e, b"a", [Command::Deposit(5), Command::Deposit(7)]);
    let commits = Arc::new(AtomicU64::new(0));
    let store = SharedView::new(Box::new(Plain {
        commits: commits.clone(),
        failing: Arc::new(AtomicU32::new(1)),
        ..Plain::default()
    }));
    let count = Count {
        lets_errors_go: true,
        ..Count::new(&store)
    };
    let seen = count.seen.clone();
    let mut f = follower(&log, Box::new(count), &store);

    // The projection counted the first deposit from zero and carried on;
    // the step fails all the same, at the fact whose read failed.
    assert!(matches!(
        f.step(),
        Err(EngineError::Store(StoreError::Io(_)))
    ));
    assert_eq!(*seen.lock().unwrap(), [Lsn(1)]);
    assert_eq!(commits.load(Ordering::SeqCst), 0);
    assert_eq!(view_get(&store, b"count/a").unwrap(), None);

    catch_up(&mut f);
    assert_eq!(*seen.lock().unwrap(), [Lsn(1), Lsn(1), Lsn(2)]);
    assert_eq!(view_get(&store, b"count/a").unwrap(), Some(b"2".to_vec()));
    assert_eq!(f.settled(), Lsn(2));
}

#[test]
fn an_error_the_projection_returns_fails_the_step_and_the_next_step_is_given_the_same_records() {
    let log = MemLog::new();
    let mut e = open(&log);
    run(&mut e, b"a", [Command::Deposit(5), Command::Deposit(7)]);
    let store = SharedView::new(Box::new(MemViewStore::new()));
    let count = Count::new(&store);
    count.refusals.store(1, Ordering::SeqCst);
    let seen = count.seen.clone();
    let mut f = follower(&log, Box::new(count), &store);

    assert!(matches!(
        f.step(),
        Err(EngineError::Store(StoreError::Invalid(_)))
    ));
    assert_eq!(*seen.lock().unwrap(), [Lsn(1)]);
    assert_eq!(view_checkpoint(&store), Lsn::ZERO);

    catch_up(&mut f);
    assert_eq!(*seen.lock().unwrap(), [Lsn(1), Lsn(1), Lsn(2)]);
    assert_eq!(view_get(&store, b"count/a").unwrap(), Some(b"2".to_vec()));
}

#[test]
fn a_projection_that_fails_past_its_checkpoint_is_given_the_records_again_from_there() {
    let log = MemLog::new();
    let mut e = open(&log);
    run(&mut e, b"a", [Command::Deposit(5), Command::Deposit(7)]);
    let store = SharedView::new(Box::new(MemViewStore::new()));
    let count = Count::new(&store);
    let (seen, refuse_at) = (count.seen.clone(), count.refuse_at.clone());
    let mut f = follower(&log, Box::new(count), &store);
    catch_up(&mut f);
    assert_eq!(view_checkpoint(&store), Lsn(2));
    assert_eq!(view_get(&store, b"count/a").unwrap(), Some(b"2".to_vec()));

    // Three more, and the projection fails on the second of them.
    run(
        &mut e,
        b"a",
        [
            Command::Deposit(1),
            Command::Deposit(2),
            Command::Deposit(3),
        ],
    );
    refuse_at.store(4, Ordering::SeqCst);
    assert!(matches!(
        f.step(),
        Err(EngineError::Store(StoreError::Invalid(_)))
    ));
    assert_eq!(seen.lock().unwrap()[2..], [Lsn(3), Lsn(4)]);
    // Nothing of the failed step was kept: not the record before the one
    // that failed either.
    assert_eq!(view_checkpoint(&store), Lsn(2));
    assert_eq!(view_get(&store, b"count/a").unwrap(), Some(b"2".to_vec()));

    // The next steps start from the checkpoint, not from the start of the
    // log, and each record counts once.
    catch_up(&mut f);
    assert_eq!(
        *seen.lock().unwrap(),
        [Lsn(1), Lsn(2), Lsn(3), Lsn(4), Lsn(3), Lsn(4), Lsn(5)]
    );
    assert_eq!(view_get(&store, b"count/a").unwrap(), Some(b"5".to_vec()));
    assert_eq!(view_checkpoint(&store), Lsn(5));
    assert_eq!(f.settled(), Lsn(5));
}

// ---- the bound on a step

#[test]
fn a_step_of_a_thousand_and_twenty_four_small_records_commits_them_all_at_once() {
    let log = MemLog::new();
    let mut e = open(&log);
    run(&mut e, b"a", (0..1024).map(|_| Command::Pad(16)));
    assert_eq!(e.durable(), Lsn(1024));
    let commits = Arc::new(Mutex::new(Vec::new()));
    let store = SharedView::new(Box::new(Recorded {
        inner: Box::new(MemViewStore::new()),
        commits: commits.clone(),
    }));
    let mut f = follower(&log, Box::new(Copies { slots: None }), &store);

    assert!(f.step().unwrap());
    assert!(!f.step().unwrap());
    let commits = commits.lock().unwrap();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].checkpoint, Lsn(1024));
    assert_eq!(commits[0].keys.len(), 1024);
}

#[test]
fn records_whose_changes_pass_the_cap_are_committed_in_steps_that_each_end_at_the_last_record_taken()
 {
    const RECORDS: u64 = 24;
    const PAD: usize = 600 << 10;
    let log = MemLog::new();
    let mut e = open(&log);
    run(&mut e, b"a", (0..RECORDS).map(|_| Command::Pad(PAD)));
    assert_eq!(e.durable(), Lsn(RECORDS));
    let commits = Arc::new(Mutex::new(Vec::new()));
    let store = SharedView::new(Box::new(Recorded {
        inner: Box::new(MemViewStore::new()),
        commits: commits.clone(),
    }));
    let mut f = follower(&log, Box::new(Copies { slots: None }), &store);
    catch_up(&mut f);

    // The changes of one record. Six stay under the cap and seven pass it,
    // so each step takes six: the seventh is left to the next step.
    let one = 8 + entry(b"a", 1).len() + PAD;
    assert!(6 * one <= CAP && 7 * one > CAP);
    let commits = commits.lock().unwrap();
    let checkpoints: Vec<u64> = commits.iter().map(|c| c.checkpoint.0).collect();
    assert_eq!(checkpoints, [6, 12, 18, 24]);
    let mut before = 0;
    for commit in commits.iter() {
        assert!(commit.bytes <= CAP, "a step passes the cap: {commit:?}");
        // A commit holds the records after the one before it, up to its
        // checkpoint and no further.
        let want: Vec<Vec<u8>> = (before + 1..=commit.checkpoint.0)
            .map(|lsn| entry(b"a", lsn))
            .collect();
        assert_eq!(commit.keys, want);
        before = commit.checkpoint.0;
    }

    // The view ends as one big step would have left it.
    assert_eq!(view_checkpoint(&store), Lsn(RECORDS));
    for lsn in 1..=RECORDS {
        let value = view_get(&store, &entry(b"a", lsn)).unwrap();
        assert_eq!(value, Some(vec![0xAB; PAD]), "the entry of record {lsn}");
    }
}

fn recorded(commits: &Arc<Mutex<Vec<Commit>>>) -> SharedView {
    SharedView::new(Box::new(Recorded {
        inner: Box::new(MemViewStore::new()),
        commits: commits.clone(),
    }))
}

#[test]
fn a_record_whose_changes_alone_pass_the_cap_is_committed_in_a_step_of_its_own() {
    let log = MemLog::new();
    let mut e = open(&log);
    // Records whose changes come to 1, 1, 5, 1 and 1 MiB.
    run(
        &mut e,
        b"a",
        [1, 1, 5, 1, 1].map(|mib| Command::Pad(mib << 10)),
    );
    assert_eq!(e.durable(), Lsn(5));
    let commits = Arc::new(Mutex::new(Vec::new()));
    let store = recorded(&commits);
    let tally = Tally {
        seen: Arc::default(),
    };
    let mut f = follower(&log, Box::new(tally), &store);
    catch_up(&mut f);

    // The third record would take the first step past the cap, so it is
    // left to the next, where it goes alone.
    let commits = commits.lock().unwrap();
    let checkpoints: Vec<u64> = commits.iter().map(|c| c.checkpoint.0).collect();
    assert_eq!(checkpoints, [2, 3, 5]);
    assert_eq!(commits[1].keys, [entry(b"a", 3), count_key(b"a")]);
    assert!(commits[1].bytes > CAP);
    assert!(commits[0].bytes <= CAP && commits[2].bytes <= CAP);
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 5);
    for lsn in 1..=5 {
        let value = view_get(&store, &entry(b"a", lsn)).unwrap();
        assert!(value.is_some(), "the entry of record {lsn}");
    }
}

#[test]
fn a_record_left_to_the_next_step_at_the_cap_is_projected_once_and_its_changes_taken_there() {
    let log = MemLog::new();
    let mut e = open(&log);
    // Each record holds two facts, a deposit and 3 KiB of padding, and its
    // changes come to 3 MiB: two records pass the cap.
    run(
        &mut e,
        b"a",
        (0..3).map(|_| Command::Memo(vec![7; 3 << 10])),
    );
    assert_eq!(e.durable(), Lsn(3));
    let commits = Arc::new(Mutex::new(Vec::new()));
    let store = recorded(&commits);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tally = Tally { seen: seen.clone() };
    let mut f = follower(&log, Box::new(tally), &store);
    catch_up(&mut f);

    let commits = commits.lock().unwrap();
    let checkpoints: Vec<u64> = commits.iter().map(|c| c.checkpoint.0).collect();
    assert_eq!(checkpoints, [1, 2, 3]);
    // The second and the third record are each projected in the step that
    // leaves them out, and the next step takes their changes as they are.
    let seen: Vec<u64> = seen.lock().unwrap().iter().map(|lsn| lsn.0).collect();
    assert_eq!(seen, [1, 1, 2, 2, 3, 3]);
    // Each fact counts once: the second fact of a record reads the count
    // the first left, and a record left out keeps the count it read.
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 6);
    for lsn in 1..=3 {
        let value = view_get(&store, &entry(b"a", lsn)).unwrap();
        assert_eq!(
            value,
            Some(vec![0xCD; 3 << 20]),
            "the entry of record {lsn}"
        );
    }
}

#[test]
fn when_every_step_stops_at_the_cap_each_record_is_projected_exactly_once() {
    const RECORDS: u64 = 12;
    let log = MemLog::new();
    let mut e = open(&log);
    // Each record's changes come to 3 MiB, so every step takes one record
    // and leaves out the next.
    run(&mut e, b"a", (0..RECORDS).map(|_| Command::Pad(3 << 10)));
    assert_eq!(e.durable(), Lsn(RECORDS));
    let commits = Arc::new(Mutex::new(Vec::new()));
    let store = recorded(&commits);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tally = Tally { seen: seen.clone() };
    let mut f = follower(&log, Box::new(tally), &store);
    catch_up(&mut f);

    let commits = commits.lock().unwrap();
    let checkpoints: Vec<u64> = commits.iter().map(|c| c.checkpoint.0).collect();
    assert_eq!(checkpoints, (1..=RECORDS).collect::<Vec<_>>());
    let seen: Vec<u64> = seen.lock().unwrap().iter().map(|lsn| lsn.0).collect();
    assert_eq!(
        seen,
        (1..=RECORDS).collect::<Vec<_>>(),
        "each record is projected exactly once"
    );
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), RECORDS);
}

#[test]
fn a_record_left_out_at_the_cap_is_projected_again_if_anything_else_commits_to_the_view_meanwhile()
{
    let log = MemLog::new();
    let mut e = open(&log);
    // Records of two facts and 3 MiB of changes each, as above.
    run(
        &mut e,
        b"a",
        (0..3).map(|_| Command::Memo(vec![7; 3 << 10])),
    );
    assert_eq!(e.durable(), Lsn(3));
    // The follower's store, and a clone of it that writes to the same
    // entries from outside the follower.
    let beside = MemViewStore::new();
    let store = SharedView::new(Box::new(beside.clone()));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tally = Tally { seen: seen.clone() };
    let mut f = follower(&log, Box::new(tally), &store);

    // The first step takes the first record and leaves out the second,
    // whose changes rest on the count of 2 it left.
    assert!(f.step().unwrap());
    assert_eq!(view_checkpoint(&store), Lsn(1));
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 2);
    // Something else commits to the view: it sets the count to 10 and
    // moves the checkpoint.
    let mut outside = beside;
    let mut batch = ViewBatch::new();
    batch.put(count_key(b"a"), "10");
    outside.commit(&batch, Lsn(2)).unwrap();
    catch_up(&mut f);

    // The second record is projected again, against the count of 10; the
    // third, left out by the next step, is taken as it was projected.
    let seen: Vec<u64> = seen.lock().unwrap().iter().map(|lsn| lsn.0).collect();
    assert_eq!(seen, [1, 1, 2, 2, 2, 2, 3, 3]);
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 14);
    assert_eq!(view_checkpoint(&store), Lsn(3));
}

#[test]
fn a_record_left_out_at_the_cap_is_projected_again_after_a_commit_that_leaves_the_checkpoint_where_it_was()
 {
    let log = MemLog::new();
    let mut e = open(&log);
    run(
        &mut e,
        b"a",
        (0..3).map(|_| Command::Memo(vec![7; 3 << 10])),
    );
    let beside = MemViewStore::new();
    let store = SharedView::new(Box::new(beside.clone()));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tally = Tally { seen: seen.clone() };
    let mut f = follower(&log, Box::new(tally), &store);

    assert!(f.step().unwrap());
    assert_eq!(view_checkpoint(&store), Lsn(1));
    // Something else commits to the view: it sets the count to 10 and
    // leaves the checkpoint where the follower put it.
    let mut outside = beside;
    let mut batch = ViewBatch::new();
    batch.put(count_key(b"a"), "10");
    outside.commit(&batch, Lsn(1)).unwrap();
    assert_eq!(view_checkpoint(&store), Lsn(1));
    catch_up(&mut f);

    // The store's count of commits moved, so the second record is
    // projected again, against the count of 10.
    let seen: Vec<u64> = seen.lock().unwrap().iter().map(|lsn| lsn.0).collect();
    assert_eq!(seen, [1, 1, 2, 2, 2, 2, 3, 3]);
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 14);
    assert_eq!(view_checkpoint(&store), Lsn(3));
}

#[test]
fn a_record_left_out_at_the_cap_is_projected_again_whenever_the_store_does_not_count_its_commits() {
    let log = MemLog::new();
    let mut e = open(&log);
    run(
        &mut e,
        b"a",
        (0..3).map(|_| Command::Memo(vec![7; 3 << 10])),
    );
    let store = SharedView::new(Box::new(Uncounted {
        inner: MemViewStore::new(),
    }));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tally = Tally { seen: seen.clone() };
    let mut f = follower(&log, Box::new(tally), &store);
    catch_up(&mut f);

    // Nothing tells the follower that the view is as it left it, so each
    // record left out is projected again in the next step.
    let seen: Vec<u64> = seen.lock().unwrap().iter().map(|lsn| lsn.0).collect();
    assert_eq!(seen, [1, 1, 2, 2, 2, 2, 3, 3, 3, 3]);
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 6);
    assert_eq!(view_checkpoint(&store), Lsn(3));
}

#[test]
fn after_a_step_that_stops_at_the_cap_the_next_reads_at_most_twice_the_records_that_step_took() {
    const RECORDS: u64 = 200;
    const PAD: usize = 128 << 10;
    let log = MemLog::new();
    let mut e = open(&log);
    run(&mut e, b"a", (0..RECORDS).map(|_| Command::Pad(PAD)));
    assert_eq!(e.durable(), Lsn(RECORDS));
    let commits = Arc::new(Mutex::new(Vec::new()));
    let store = SharedView::new(Box::new(Recorded {
        inner: Box::new(MemViewStore::new()),
        commits: commits.clone(),
    }));
    let visited = Arc::new(AtomicU64::new(0));
    let reader = Box::new(Counted {
        inner: log.reopen().reader().unwrap(),
        visited: visited.clone(),
    });
    // Four keys, each put over and over: the cap counts every put, so a
    // step stops at the cap though its batch holds four entries.
    let projection = Box::new(Copies { slots: Some(4) });
    let mut f = ViewFollower::new(Arc::new(Ledger), 0, projection, store.clone(), reader);

    // For each step: the records the log handed out, and those the step
    // took, which its checkpoint says.
    let mut steps = Vec::new();
    for _ in 0..100 {
        let (read, at) = (visited.load(Ordering::SeqCst), f.settled());
        if !f.step().unwrap() {
            break;
        }
        steps.push((visited.load(Ordering::SeqCst) - read, f.settled().0 - at.0));
    }

    // A record's changes are 8 bytes, a key of 6 and 128 KiB: 31 of them
    // stay under the cap and 32 pass it.
    const _: () = assert!(31 * (8 + 6 + PAD) <= CAP && 32 * (8 + 6 + PAD) > CAP);
    let taken: Vec<u64> = steps.iter().map(|&(_, taken)| taken).collect();
    assert_eq!(taken, [31, 31, 31, 31, 31, 31, 14]);
    assert!(commits.lock().unwrap().iter().all(|c| c.keys.len() <= 4));
    // The first step reads as far as a step may; each after a step that
    // stopped at the cap reads no more than twice what that step took.
    assert_eq!(steps[0].0, RECORDS);
    for pair in steps.windows(2) {
        assert!(
            pair[1].0 <= 2 * pair[0].1,
            "a step read {} records after one that took {}",
            pair[1].0,
            pair[0].1
        );
    }
    assert_eq!(view_checkpoint(&store), Lsn(RECORDS));
    for slot in 0..4u64 {
        let value = view_get(&store, format!("slot/{slot}").as_bytes()).unwrap();
        assert_eq!(value, Some(vec![0xAB; PAD]));
    }
}

/// A batch that sets the count of account `a` to 10: what something else
/// commits to the view in the tests below.
fn ten() -> ViewBatch {
    let mut batch = ViewBatch::new();
    batch.put(count_key(b"a"), "10");
    batch
}

/// Every entry of a view, in key order, and its checkpoint.
type Contents = (Vec<(Vec<u8>, Vec<u8>)>, Lsn);

/// What a follower makes of `log` in a view kept in memory when something
/// else commits [`ten`] at checkpoint 1 between the follower's first step,
/// which must end there, and the next: the entries and the checkpoint of
/// the view after the follower has caught up.
fn serial(log: &MemLog) -> Contents {
    let beside = MemViewStore::new();
    let store = SharedView::new(Box::new(beside.clone()));
    let tally = Tally {
        seen: Arc::default(),
    };
    let mut f = follower(log, Box::new(tally), &store);
    assert!(f.step().unwrap());
    assert_eq!(view_checkpoint(&store), Lsn(1));
    let mut outside = beside.clone();
    outside.commit(&ten(), Lsn(1)).unwrap();
    catch_up(&mut f);
    (beside.entries(), view_checkpoint(&store))
}

#[test]
fn a_step_writes_nothing_over_a_commit_made_between_its_projection_and_its_commit_and_is_done_again_over_it()
 {
    let log = MemLog::new();
    let mut e = open(&log);
    // Two records of two facts and 3 MiB of changes each, then two of one
    // deposit each.
    run(
        &mut e,
        b"a",
        [
            Command::Memo(vec![7; 3 << 10]),
            Command::Memo(vec![7; 3 << 10]),
            Command::Deposit(5),
            Command::Deposit(5),
        ],
    );
    assert_eq!(e.durable(), Lsn(4));
    // Just before the follower's second commit, after its step has
    // projected what it commits, something else commits to the same
    // entries: it sets the count to 10 and leaves the checkpoint at 1.
    let beside = MemViewStore::new();
    let mut outside = beside.clone();
    let hook = CommitHook::before(Box::new(beside.clone()), 2, move || {
        outside.commit(&ten(), Lsn(1)).unwrap();
    });
    let store = SharedView::new(Box::new(hook));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tally = Tally { seen: seen.clone() };
    let mut f = follower(&log, Box::new(tally), &store);

    // The first step takes the first record and leaves out the second.
    assert!(f.step().unwrap());
    assert_eq!(view_checkpoint(&store), Lsn(1));
    // The second takes the second record's changes as they were projected,
    // and projects the third, all on the count of 2 the first step left.
    // The count moved before its commit, so it writes none of it: the view
    // holds what the first step and the other commit wrote, and nothing
    // more.
    assert!(f.step().unwrap());
    assert_eq!(
        beside.commits(),
        2,
        "only the other commit came after the first step's"
    );
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 10);
    assert_eq!(view_checkpoint(&store), Lsn(1));
    assert_eq!(view_get(&store, &entry(b"a", 2)).unwrap(), None);
    catch_up(&mut f);

    // The step is done again from the view's checkpoint, over the count of
    // 10: the second and third records are projected once more, and the
    // view ends as it would have had the other commit come between the
    // first two steps.
    let seen: Vec<u64> = seen.lock().unwrap().iter().map(|lsn| lsn.0).collect();
    assert_eq!(seen, [1, 1, 2, 2, 3, 2, 2, 3, 4]);
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 14);
    assert_eq!((beside.entries(), view_checkpoint(&store)), serial(&log));
}

#[test]
fn a_commit_by_something_else_just_after_the_followers_own_is_not_taken_for_part_of_it() {
    let log = MemLog::new();
    let mut e = open(&log);
    run(
        &mut e,
        b"a",
        (0..3).map(|_| Command::Memo(vec![7; 3 << 10])),
    );
    // Just after the follower's first commit, while it still holds the
    // store, something else commits to the same entries: it sets the count
    // to 10 and leaves the checkpoint at 1.
    let beside = MemViewStore::new();
    let mut outside = beside.clone();
    let hook = CommitHook::after(Box::new(beside.clone()), 1, move || {
        outside.commit(&ten(), Lsn(1)).unwrap();
    });
    let store = SharedView::new(Box::new(hook));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tally = Tally { seen: seen.clone() };
    let mut f = follower(&log, Box::new(tally), &store);

    assert!(f.step().unwrap());
    assert_eq!(beside.commits(), 2);
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 10);
    catch_up(&mut f);

    // The other commit is not the follower's own, so the second record,
    // which the first step left out on the count of 2, is projected again
    // over the count of 10.
    let seen: Vec<u64> = seen.lock().unwrap().iter().map(|lsn| lsn.0).collect();
    assert_eq!(seen, [1, 1, 2, 2, 2, 2, 3, 3]);
    assert_eq!(number(view_get(&store, &count_key(b"a")).unwrap()), 14);
    assert_eq!((beside.entries(), view_checkpoint(&store)), serial(&log));
}
