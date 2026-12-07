//! A view follower that hands its batches to a store that writes them in
//! the background: what it reads while they are in flight, when it counts
//! them as settled, and what it does when the store is full, fails, or is
//! committed to by something else.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{
    Log, LogError, LogReader, Lsn, Projection, StoreError, Submitted, Timestamp, ViewBatch,
    ViewRead, ViewReader, ViewStore,
};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::{FileViewStore, ViewConfig};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Fact, Ledger};

use zero_rs_engine::{
    Caller, Engine, EngineConfig, Follower, SharedView, ViewFollower, view_checkpoint, view_get,
};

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

/// Deposits each of `amounts` on `account`, one record each, and returns
/// the position of the last.
fn deposit(e: &mut E, log: &MemLog, account: &[u8], amounts: &[u64]) -> Lsn {
    for (i, amount) in amounts.iter().enumerate() {
        e.command(
            i as u64,
            &Caller::key(account),
            None,
            Command::Deposit(*amount),
        );
    }
    settle(e);
    log.last()
}

fn follower(
    log: &MemLog,
    projection: Box<dyn Projection<Ledger>>,
    store: &SharedView,
) -> ViewFollower<Ledger> {
    let reader = log.reopen().reader().unwrap();
    ViewFollower::new(Arc::new(Ledger), 0, projection, store.clone(), reader)
}

/// A follower over `store` whose log reader counts the records it gives out.
fn counted_follower(
    log: &MemLog,
    projection: Box<dyn Projection<Ledger>>,
    store: &SharedView,
    reads: &Arc<Mutex<u64>>,
) -> ViewFollower<Ledger> {
    let reader = Box::new(Counted {
        inner: log.reopen().reader().unwrap(),
        reads: reads.clone(),
    });
    ViewFollower::new(Arc::new(Ledger), 0, projection, store.clone(), reader)
}

/// Steps `follower` until a step does nothing.
fn catch_up(follower: &mut dyn Follower) {
    for _ in 0..10_000 {
        if !follower.step().unwrap() {
            return;
        }
    }
    panic!("the follower never caught up");
}

fn count_key(account: &[u8]) -> Vec<u8> {
    [&b"count/"[..], account].concat()
}

/// The count under `account`, as a reader of the view sees it.
fn count(view: &SharedView, account: &[u8]) -> Option<u64> {
    view_get(view, &count_key(account))
        .unwrap()
        .map(|bytes| String::from_utf8(bytes).unwrap().parse().unwrap())
}

// ---- projections

/// Counts the deposits on each account under `count/<account>`: for each
/// one it reads the count through the view it is given and puts it back
/// one higher.
struct Count;

impl Projection<Ledger> for Count {
    fn name(&self) -> &str {
        "count"
    }

    fn project(&mut self, _: Lsn, _: Timestamp, _: &[u8], _: &Fact, _: &mut ViewBatch) {
        unreachable!("the follower gives every fact to project_read");
    }

    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        _lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        fact: &Fact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        if let Fact::Deposited(_) = fact {
            let now = view.get(&count_key(key))?.map_or(0, |bytes| {
                String::from_utf8(bytes).unwrap().parse::<u64>().unwrap()
            });
            out.put(count_key(key), (now + 1).to_string());
        }
        Ok(())
    }
}

/// For each deposit of `n`, puts `n` keys of its own: a record asks for as
/// many changes as its amount.
struct Spread;

impl Projection<Ledger> for Spread {
    fn name(&self) -> &str {
        "spread"
    }

    fn project(&mut self, lsn: Lsn, _: Timestamp, _: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(n) = fact {
            for i in 0..*n {
                out.put(format!("spread/{:08}/{i:05}", lsn.0), "x");
            }
        }
    }
}

// ---- a store that writes in the background as the test says

/// What [`Manual`] holds.
#[derive(Default)]
struct Shelf {
    /// What is durable and applied.
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: Lsn,
    /// Every commit and every batch taken.
    commits: u64,
    /// The batches taken and not yet applied, oldest first.
    taken: VecDeque<(ViewBatch, Lsn)>,
    /// How many of the oldest batches taken have been written: the next
    /// poll applies them.
    landed: usize,
    /// The most batches it holds: one more is given back.
    room: usize,
    /// Whether the next poll fails, as a write that failed does.
    fail: bool,
    /// Whether it failed: it takes nothing more.
    failed: bool,
    /// The puts and removals of each batch taken.
    sizes: Vec<usize>,
}

impl Shelf {
    fn apply(&mut self, batch: &ViewBatch, checkpoint: Lsn) {
        for (key, value) in &batch.puts {
            self.map.insert(key.clone(), value.clone());
        }
        for key in &batch.deletes {
            self.map.remove(key);
        }
        self.checkpoint = checkpoint;
    }
}

fn stopped() -> StoreError {
    StoreError::Io(std::io::Error::other(
        "the store stopped after a failed write",
    ))
}

/// A view store kept in memory that writes in the background as the test
/// says: a batch it takes is applied by the first poll after the test has
/// landed it, and not before.
#[derive(Clone)]
struct Manual(Arc<Mutex<Shelf>>);

impl Manual {
    /// A store that holds `room` batches at most.
    fn new(room: usize) -> Manual {
        Manual(Arc::new(Mutex::new(Shelf {
            room,
            ..Shelf::default()
        })))
    }

    fn shelf(&self) -> MutexGuard<'_, Shelf> {
        self.0.lock().unwrap()
    }

    /// Every batch taken so far has been written.
    fn land(&self) {
        let mut shelf = self.shelf();
        shelf.landed = shelf.taken.len();
    }

    /// The oldest batch taken and not yet written has been.
    fn land_one(&self) {
        let mut shelf = self.shelf();
        shelf.landed = (shelf.landed + 1).min(shelf.taken.len());
    }

    /// The write in flight fails: the next poll says so.
    fn fail(&self) {
        self.shelf().fail = true;
    }

    /// A commit by something else that holds the store: the batches taken
    /// are written and applied first, as a map view does.
    fn commit_outside(&self, batch: &ViewBatch, checkpoint: Lsn) {
        let mut shelf = self.shelf();
        while let Some((taken, at)) = shelf.taken.pop_front() {
            shelf.apply(&taken, at);
        }
        shelf.landed = 0;
        shelf.apply(batch, checkpoint);
        shelf.commits += 1;
    }

    /// The store as a restart finds it: what was durable, and nothing else.
    fn reopened(&self) -> Manual {
        let shelf = self.shelf();
        Manual(Arc::new(Mutex::new(Shelf {
            map: shelf.map.clone(),
            checkpoint: shelf.checkpoint,
            room: shelf.room,
            ..Shelf::default()
        })))
    }

    fn holds(&self) -> usize {
        self.shelf().taken.len()
    }
}

impl ViewStore for Manual {
    fn checkpoint(&self) -> Lsn {
        self.shelf().checkpoint
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        if self.shelf().failed {
            return Err(stopped());
        }
        self.commit_outside(batch, checkpoint);
        Ok(())
    }

    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        let mut shelf = self.shelf();
        if shelf.failed {
            return Err(stopped());
        }
        if shelf.taken.len() >= shelf.room {
            return Ok(Submitted::Full(batch));
        }
        shelf.sizes.push(batch.puts.len() + batch.deletes.len());
        shelf.taken.push_back((batch, checkpoint));
        shelf.commits += 1;
        Ok(Submitted::Taken)
    }

    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        let mut shelf = self.shelf();
        if shelf.failed {
            return Err(stopped());
        }
        if shelf.fail {
            shelf.failed = true;
            shelf.taken.clear();
            shelf.landed = 0;
            return Err(StoreError::Io(std::io::Error::other(
                "injected write failure",
            )));
        }
        while shelf.landed > 0 {
            let (batch, at) = shelf.taken.pop_front().expect("a batch landed");
            shelf.apply(&batch, at);
            shelf.landed -= 1;
        }
        Ok(shelf.checkpoint)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.shelf().map.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        let shelf = self.shelf();
        for (key, value) in shelf.map.range(prefix.to_vec()..) {
            if !key.starts_with(prefix) || !visit(key, value) {
                break;
            }
        }
        Ok(())
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        Some(Arc::new(self.clone()))
    }

    fn commit_count(&self) -> Option<u64> {
        Some(self.shelf().commits)
    }

    fn commit_if_count(
        &mut self,
        batch: &ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<bool, StoreError> {
        if self.shelf().commits != count {
            return Ok(false);
        }
        self.commit(batch, checkpoint)?;
        Ok(true)
    }

    fn submit_if_count(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<Option<Submitted>, StoreError> {
        if self.shelf().commits != count {
            return Ok(None);
        }
        self.submit(batch, checkpoint).map(Some)
    }
}

impl ViewReader for Manual {
    fn checkpoint(&self) -> Lsn {
        self.shelf().checkpoint
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.shelf().map.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        ViewStore::scan(self, prefix, visit)
    }
}

/// A log reader that counts the records it gives out.
struct Counted {
    inner: Box<dyn LogReader>,
    reads: Arc<Mutex<u64>>,
}

impl LogReader for Counted {
    fn last(&self) -> Lsn {
        self.inner.last()
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let reads = &self.reads;
        self.inner.read(from, max, &mut |lsn, payload| {
            *reads.lock().unwrap() += 1;
            visit(lsn, payload)
        })
    }
}

/// Has the follower hand over one batch, which stays in flight past its
/// step, so that it copies every batch after it; then lets it land.
fn begin_copying(e: &mut E, log: &MemLog, store: &Manual, f: &mut ViewFollower<Ledger>) {
    deposit(e, log, b"warm", &[1]);
    assert!(f.step().unwrap());
    assert!(f.in_flight());
    store.land();
    f.step().unwrap();
    assert!(!f.in_flight());
}

// ---- the tests

#[test]
fn a_follower_settles_on_a_batch_only_once_the_store_says_it_is_durable() {
    let log = MemLog::new();
    let mut e = open(&log);
    let last = deposit(&mut e, &log, b"alice", &[1, 1, 1]);
    let store = Manual::new(8);
    let view = SharedView::new(Box::new(store.clone()));
    let mut f = follower(&log, Box::new(Count), &view);

    assert!(f.step().unwrap());
    assert!(f.in_flight(), "the batch is in flight");
    assert_eq!(store.holds(), 1);
    assert_eq!(
        f.settled(),
        Lsn::ZERO,
        "settled before the batch was durable"
    );
    assert_eq!(
        count(&view, b"alice"),
        None,
        "a reader saw a batch in flight"
    );
    assert_eq!(view_checkpoint(&view), Lsn::ZERO);

    // Steps while the write is on its way do nothing, and read no more.
    assert!(!f.step().unwrap());
    assert!(!f.step().unwrap());
    assert_eq!(f.settled(), Lsn::ZERO);

    store.land();
    assert!(f.step().unwrap(), "taking in a durable batch is progress");
    assert!(!f.in_flight());
    assert_eq!(f.settled(), last);
    assert_eq!(count(&view, b"alice"), Some(3));
    assert_eq!(view_checkpoint(&view), last);
    assert!(!f.step().unwrap());
}

#[test]
fn a_step_reads_the_batches_in_flight_newest_first_over_the_store_and_no_reader_sees_them() {
    let log = MemLog::new();
    let mut e = open(&log);
    let store = Manual::new(8);
    let view = SharedView::new(Box::new(store.clone()));
    let mut f = follower(&log, Box::new(Count), &view);
    begin_copying(&mut e, &log, &store, &mut f);

    let first = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    let second = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    let third = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    // Each step read the count its own last batch in flight put there, the
    // newest of them, and none of the three has reached the store.
    assert_eq!(store.holds(), 3);
    let puts: Vec<String> = store
        .shelf()
        .taken
        .iter()
        .map(|(batch, _)| String::from_utf8(batch.puts[0].1.clone()).unwrap())
        .collect();
    assert_eq!(puts, ["1", "2", "3"]);
    assert_eq!(
        count(&view, b"alice"),
        None,
        "a reader saw a batch in flight"
    );

    store.land_one();
    f.step().unwrap();
    assert_eq!(f.settled(), first);
    assert_eq!(count(&view, b"alice"), Some(1));
    store.land_one();
    f.step().unwrap();
    assert_eq!(f.settled(), second);
    assert_eq!(count(&view, b"alice"), Some(2));
    // A step with one batch left in flight reads it over the store.
    let fourth = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    store.land();
    f.step().unwrap();
    assert!(!f.in_flight());
    assert!(third < fourth);
    assert_eq!(f.settled(), fourth);
    assert_eq!(count(&view, b"alice"), Some(4));
}

#[test]
fn a_store_that_fails_sends_the_follower_back_and_the_records_are_projected_again() {
    let log = MemLog::new();
    let mut e = open(&log);
    let store = Manual::new(8);
    let view = SharedView::new(Box::new(store.clone()));
    let mut f = follower(&log, Box::new(Count), &view);
    begin_copying(&mut e, &log, &store, &mut f);
    let durable = f.settled();

    deposit(&mut e, &log, b"alice", &[1, 1]);
    assert!(f.step().unwrap());
    let last = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    store.fail();
    assert!(f.step().is_err());
    assert!(!f.in_flight(), "the batches the store lost are dropped");
    assert_eq!(f.settled(), durable);
    assert_eq!(count(&view, b"alice"), None);
    // The store stays stopped, and so does the follower.
    assert!(f.step().is_err());
    assert_eq!(f.settled(), durable);

    // Reopened, the store holds what was durable, and a follower made anew
    // projects every record after it once more.
    let store = store.reopened();
    let view = SharedView::new(Box::new(store.clone()));
    let mut f = follower(&log, Box::new(Count), &view);
    assert_eq!(f.settled(), durable);
    assert!(f.step().unwrap());
    store.land();
    catch_up(&mut f);
    assert_eq!(f.settled(), last);
    assert_eq!(count(&view, b"alice"), Some(3));
}

#[test]
fn a_full_store_gives_the_batch_back_and_the_follower_reads_no_more_of_the_log_until_it_is_taken() {
    let log = MemLog::new();
    let mut e = open(&log);
    let store = Manual::new(1);
    let view = SharedView::new(Box::new(store.clone()));
    let reads = Arc::new(Mutex::new(0));
    let mut f = counted_follower(&log, Box::new(Count), &view, &reads);
    begin_copying(&mut e, &log, &store, &mut f);

    let first = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    assert_eq!(store.holds(), 1);
    // The store is full: the step's batch comes back, and the follower
    // holds it.
    let second = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    assert_eq!(store.holds(), 1);
    assert!(f.in_flight());
    let read = *reads.lock().unwrap();
    deposit(&mut e, &log, b"alice", &[1, 1]);
    assert!(
        !f.step().unwrap(),
        "a step with its batch given back did something"
    );
    assert!(!f.step().unwrap());
    assert_eq!(
        *reads.lock().unwrap(),
        read,
        "the log was read while the store was full"
    );
    assert!(f.settled() < first);

    // The first lands: the batch given back is taken, at the count it was
    // worked out at, and the follower reads on only after that.
    store.land();
    assert!(f.step().unwrap());
    assert_eq!(store.holds(), 1);
    assert_eq!(f.settled(), first);
    assert_eq!(*reads.lock().unwrap(), read);
    store.land();
    assert!(f.step().unwrap());
    assert_eq!(f.settled(), second);
    loop {
        store.land();
        if !f.step().unwrap() && !f.in_flight() {
            break;
        }
    }
    assert_eq!(count(&view, b"alice"), Some(4));
    assert_eq!(f.settled(), log.last());
}

#[test]
fn a_commit_by_something_else_while_batches_are_in_flight_makes_the_follower_begin_again_from_the_store()
 {
    let log = MemLog::new();
    let mut e = open(&log);
    let store = Manual::new(8);
    let view = SharedView::new(Box::new(store.clone()));
    let mut f = follower(&log, Box::new(Count), &view);
    begin_copying(&mut e, &log, &store, &mut f);

    let three = deposit(&mut e, &log, b"alice", &[1, 1, 1]);
    assert!(f.step().unwrap());
    assert!(f.in_flight());
    // Something else that holds the store sets the count, at the
    // follower's own checkpoint; the store writes the batch in flight
    // first.
    let mut batch = ViewBatch::new();
    batch.put(count_key(b"alice"), "10");
    store.commit_outside(&batch, three);
    let fourth = deposit(&mut e, &log, b"alice", &[1]);
    // The follower sees the count move, and begins again from the store's
    // checkpoint, over the view as it now is.
    assert!(f.step().unwrap());
    assert_eq!(f.settled(), three);
    catch_up(&mut f);
    store.land();
    catch_up(&mut f);
    assert!(!f.in_flight());
    assert_eq!(f.settled(), fourth);
    assert_eq!(count(&view, b"alice"), Some(11));

    // And with the batches still in flight when the count moves: the
    // follower waits until they are durable before it begins again.
    let fifth = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    let sixth = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    assert_eq!(store.holds(), 2);
    let mut batch = ViewBatch::new();
    batch.put(b"other".to_vec(), "x");
    // Committed through another handle that does not write the batches
    // taken first: the count moves, and the batches stay in flight.
    {
        let mut shelf = store.shelf();
        shelf.commits += 1;
        shelf.map.insert(b"other".to_vec(), b"x".to_vec());
    }
    let seventh = deposit(&mut e, &log, b"alice", &[1]);
    assert!(
        !f.step().unwrap(),
        "the follower read on over a count that moved"
    );
    assert_eq!(store.holds(), 2);
    store.land_one();
    f.step().unwrap();
    assert_eq!(f.settled(), fifth);
    assert!(f.in_flight());
    store.land_one();
    f.step().unwrap();
    assert_eq!(f.settled(), sixth);
    catch_up(&mut f);
    store.land();
    catch_up(&mut f);
    assert_eq!(f.settled(), seventh);
    assert_eq!(count(&view, b"alice"), Some(14));
}

#[test]
fn a_step_hands_over_no_more_than_2048_changes_unless_one_record_asks_for_more() {
    let log = MemLog::new();
    let mut e = open(&log);
    // Records of 700 changes: two go in a step, and the third would take
    // it past the bound. A record of 3000 goes in a step of its own.
    let mut amounts = vec![700; 9];
    amounts.push(3000);
    amounts.extend([700; 4]);
    let last = deposit(&mut e, &log, b"alice", &amounts);
    let store = Manual::new(64);
    let view = SharedView::new(Box::new(store.clone()));
    let mut f = follower(&log, Box::new(Spread), &view);
    loop {
        store.land();
        if !f.step().unwrap() && !f.in_flight() {
            break;
        }
    }
    assert_eq!(f.settled(), last);
    let sizes = store.shelf().sizes.clone();
    assert_eq!(sizes.iter().sum::<usize>(), 9 * 700 + 3000 + 4 * 700);
    for size in &sizes {
        assert!(
            *size <= 2048 || *size == 3000,
            "a batch of {size} changes: {sizes:?}"
        );
    }
    assert!(sizes.contains(&3000), "{sizes:?}");
    assert!(sizes.contains(&1400), "{sizes:?}");
}

/// A disk in memory whose writes take a millisecond of its clock.
fn slow_disk(clock: &SimClock) -> SimDisk {
    let disk = SimDisk::new(7, clock.clone());
    disk.set_faults(Faults {
        latency: (1_000_000, 1_000_000),
        ..Faults::default()
    });
    disk
}

#[test]
fn over_a_map_view_a_batch_is_read_and_settled_only_once_its_sync_is_done() {
    let log = MemLog::new();
    let mut e = open(&log);
    let clock = SimClock::new(0);
    let disk = slow_disk(&clock);
    let store = FileViewStore::open(disk.dir("view"), ViewConfig::default()).unwrap();
    let view = SharedView::new(Box::new(store));
    let mut f = follower(&log, Box::new(Count), &view);

    let first = deposit(&mut e, &log, b"alice", &[1, 1]);
    assert!(f.step().unwrap());
    assert!(f.in_flight());
    assert_eq!(f.settled(), Lsn::ZERO);
    assert_eq!(
        count(&view, b"alice"),
        None,
        "a reader saw a batch before its sync"
    );
    // The batch was not copied: until it is durable, no step reads on.
    deposit(&mut e, &log, b"alice", &[1]);
    assert!(!f.step().unwrap());
    clock.advance(10_000_000);
    assert!(f.step().unwrap());
    assert_eq!(f.settled(), first);
    assert_eq!(count(&view, b"alice"), Some(2));

    // That step took the third deposit. From here on the batches are
    // copied: a step reads the one in flight.
    assert!(f.in_flight());
    let last = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    assert_eq!(f.settled(), first);
    assert_eq!(
        count(&view, b"alice"),
        Some(2),
        "a reader saw a batch before its sync"
    );
    for _ in 0..4 {
        clock.advance(10_000_000);
        f.step().unwrap();
    }
    assert!(!f.in_flight());
    assert_eq!(f.settled(), last);
    assert_eq!(count(&view, b"alice"), Some(4));
}

#[test]
fn over_a_map_view_whose_write_fails_the_follower_goes_back_and_a_new_one_projects_again() {
    let log = MemLog::new();
    let mut e = open(&log);
    let clock = SimClock::new(0);
    let disk = slow_disk(&clock);
    let store = FileViewStore::open(disk.dir("view"), ViewConfig::default()).unwrap();
    let view = SharedView::new(Box::new(store));
    let mut f = follower(&log, Box::new(Count), &view);
    let first = deposit(&mut e, &log, b"alice", &[1]);
    assert!(f.step().unwrap());
    clock.advance(10_000_000);
    assert!(f.step().unwrap());
    assert_eq!(f.settled(), first);

    disk.fail_next_syncs_in("view", 1);
    let last = deposit(&mut e, &log, b"alice", &[1, 1]);
    assert!(f.step().unwrap());
    clock.advance(10_000_000);
    assert!(f.step().is_err());
    assert!(!f.in_flight());
    assert_eq!(f.settled(), first);
    assert_eq!(count(&view, b"alice"), Some(1));
    drop(f);
    drop(view);

    disk.crash();
    // The group whose sync failed is there whole, or not at all.
    let store = FileViewStore::open(disk.dir("view"), ViewConfig::default()).unwrap();
    let reopened = ViewStore::checkpoint(&store);
    let view = SharedView::new(Box::new(store));
    let found = count(&view, b"alice");
    assert!(
        (reopened, found) == (first, Some(1)) || (reopened, found) == (last, Some(3)),
        "reopened at {reopened} with a count of {found:?}"
    );
    let mut f = follower(&log, Box::new(Count), &view);
    for _ in 0..4 {
        f.step().unwrap();
        clock.advance(10_000_000);
    }
    f.step().unwrap();
    assert!(!f.in_flight());
    assert_eq!(f.settled(), last);
    assert_eq!(count(&view, b"alice"), Some(3));
}
