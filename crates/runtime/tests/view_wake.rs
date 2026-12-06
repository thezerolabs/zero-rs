//! The follower thread of a view whose write is in flight: it is woken as the
//! write lands, not by a timer; a shutdown waits for the write; and a write
//! that never lands holds back only its own view.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::Thread;
use std::time::{Duration, Instant};

use zero_rs_runtime::{DirStorage, Handle, Outcome, Runtime, RuntimeConfig};
use zr_core::{
    Committed, Lsn, PartitionId, Projection, Sink, SinkError, StoreError, Submitted, Timestamp,
    ViewBatch, ViewRead, ViewReader, ViewStore,
};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::{FileViewStore, ViewConfig};
use zr_testkit::ledger::{Command, Fact, Ledger};

const LONG: Duration = Duration::from_secs(20);

/// Longer than any test runs: a follower thread that sleeps this long is
/// woken by something else, or not at all.
const HOUR: Duration = Duration::from_secs(3600);

fn disk() -> SimDisk {
    let disk = SimDisk::new(3, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn deposit(handle: &Handle<Ledger>, account: &str, amount: u64) -> Lsn {
    match handle.command(account, Command::Deposit(amount)).wait() {
        Outcome::Accepted { position, .. } => position.lsn,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

/// Writes `n` deposits on `alice` to the log in `disk`'s directory `data`,
/// with no view and no snapshot, so that a runtime started after it finds
/// them all in its log to project.
fn write_deposits(disk: &SimDisk, n: u64) -> Lsn {
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("data")))
        .configure(|cfg| cfg.snapshot_on_shutdown = false)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let mut last = Lsn::ZERO;
    for _ in 0..n {
        last = deposit(&handle, "alice", 1);
    }
    runtime.shutdown();
    last
}

/// Starts a runtime over the log `write_deposits` wrote, with the counting
/// view over `store`, a follower thread that sleeps for an hour when idle,
/// and `change` made to its settings.
fn start(
    disk: &SimDisk,
    store: &Landing,
    change: impl FnOnce(&mut RuntimeConfig),
) -> Runtime<Ledger> {
    let store = store.clone();
    Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("data")))
        .configure(|cfg| {
            cfg.follower_idle = HOUR;
            cfg.scrub_rate = 0;
            change(cfg);
        })
        .view(move |_| {
            Ok((
                Box::new(Count) as Box<dyn Projection<Ledger>>,
                Box::new(store.clone()) as Box<dyn ViewStore>,
            ))
        })
        .start()
        .unwrap()
}

const COUNT: &[u8] = b"count/alice";

/// Counts the deposits on each account under `count/<account>`, reading the
/// count through the view it is given.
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
            let at = [&b"count/"[..], key].concat();
            let now = view.get(&at)?.map_or(0, |bytes| {
                String::from_utf8(bytes).unwrap().parse::<u64>().unwrap()
            });
            out.put(at, (now + 1).to_string());
        }
        Ok(())
    }
}

/// The count a reader of the view sees.
fn count(handle: &Handle<Ledger>) -> Option<u64> {
    let view = handle.view("count").expect("the view is there");
    view.get(0, COUNT)
        .unwrap()
        .map(|bytes| String::from_utf8(bytes).unwrap().parse().unwrap())
}

// ---- a store whose writes land when the test says

/// What [`Landing`] holds.
#[derive(Default)]
struct Held {
    /// What is durable and applied.
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: Lsn,
    commits: u64,
    /// The batches taken and not yet applied, oldest first.
    taken: VecDeque<(ViewBatch, Lsn)>,
    /// How many of the oldest batches taken have landed: the next poll
    /// applies them.
    landed: usize,
    /// The thread that hands batches over, which a write wakes as it lands.
    owner: Option<Thread>,
    /// The commits made through `commit`, which waits for the device.
    committed: usize,
    /// The timeout of each wait for a write.
    waits: Vec<Duration>,
    /// How many waits have put the thread to sleep.
    parks: usize,
    /// How many had, as the write landed.
    parks_at_landing: Option<usize>,
    /// How many more had begun when the poll that applied the landed write
    /// came.
    parks_before_read: Option<usize>,
    /// A wait shorter than this lands the batches taken, as a write that
    /// lands while a shutdown waits for it.
    land_under: Option<Duration>,
}

impl Held {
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

/// A view store kept in memory whose writes are in flight until the test
/// lands them. A write that lands wakes the thread that handed its batch
/// over, as the map view's writes do.
#[derive(Clone, Default)]
struct Landing(Arc<Mutex<Held>>);

impl Landing {
    fn held(&self) -> MutexGuard<'_, Held> {
        self.0.lock().unwrap()
    }

    /// Every write in flight lands, and wakes the thread that began it.
    fn land(&self) {
        let owner = {
            let mut held = self.held();
            held.landed = held.taken.len();
            held.parks_at_landing = Some(held.parks);
            held.owner.clone()
        };
        if let Some(owner) = owner {
            owner.unpark();
        }
    }
}

impl ViewStore for Landing {
    fn checkpoint(&self) -> Lsn {
        self.held().checkpoint
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        let mut held = self.held();
        held.committed += 1;
        while let Some((taken, at)) = held.taken.pop_front() {
            held.apply(&taken, at);
        }
        held.landed = 0;
        held.apply(batch, checkpoint);
        held.commits += 1;
        Ok(())
    }

    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        let mut held = self.held();
        held.owner = Some(std::thread::current());
        held.taken.push_back((batch, checkpoint));
        held.commits += 1;
        Ok(Submitted::Taken)
    }

    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        let mut held = self.held();
        if held.landed > 0 && held.parks_before_read.is_none() {
            let at = held.parks_at_landing.expect("a write landed");
            held.parks_before_read = Some(held.parks - at);
        }
        while held.landed > 0 {
            let (batch, at) = held.taken.pop_front().expect("a batch landed");
            held.apply(&batch, at);
            held.landed -= 1;
        }
        Ok(held.checkpoint)
    }

    fn wait_durable(&mut self, timeout: Duration) {
        {
            let mut held = self.held();
            held.waits.push(timeout);
            if held.landed > 0 || held.taken.is_empty() {
                return;
            }
            if held.land_under.is_some_and(|under| timeout < under) {
                held.landed = held.taken.len();
                held.parks_at_landing = Some(held.parks);
                return;
            }
            held.parks += 1;
        }
        std::thread::park_timeout(timeout);
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.held().map.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        let held = self.held();
        for (key, value) in held.map.range(prefix.to_vec()..) {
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
        Some(self.held().commits)
    }

    fn commit_if_count(
        &mut self,
        batch: &ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<bool, StoreError> {
        if self.held().commits != count {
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
        if self.held().commits != count {
            return Ok(None);
        }
        self.submit(batch, checkpoint).map(Some)
    }
}

impl ViewReader for Landing {
    fn checkpoint(&self) -> Lsn {
        self.held().checkpoint
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.held().map.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        ViewStore::scan(self, prefix, visit)
    }
}

/// Waits until the follower has handed its batch over and its thread has
/// gone to sleep in the store for the write.
fn wait_for_the_rest(store: &Landing) {
    wait_for("the view's batch to be handed over", || {
        let held = store.held();
        !held.taken.is_empty() || held.committed > 0
    });
    assert_eq!(
        store.held().committed,
        0,
        "the follower committed its batch and waited for the device"
    );
    wait_for("the follower thread to rest for the view's write", || {
        store.held().parks > 0
    });
}

// ---- the tests

#[test]
fn a_views_batch_is_read_as_soon_as_its_write_lands_and_not_when_a_timer_ends() {
    let disk = disk();
    let last = write_deposits(&disk, 3);
    let store = Landing::default();
    let runtime = start(&disk, &store, |_| {});
    let handle = runtime.handle();
    wait_for_the_rest(&store);
    assert_eq!(
        count(&handle),
        None,
        "a reader saw a batch whose write is in flight"
    );

    // The write lands. The follower thread, which would sleep an hour, is
    // woken by it, and the batch is read with no further sleep.
    store.land();
    wait_for("the batch to be read", || count(&handle) == Some(3));
    let view = handle.view("count").expect("the view is there");
    assert!(view.checkpoint(0).unwrap() >= last);
    {
        let held = store.held();
        assert!(
            held.waits.iter().all(|rest| *rest >= HOUR / 2),
            "the follower thread rested for the write with a timer: {:?}",
            held.waits
        );
        assert_eq!(
            held.parks_before_read,
            Some(0),
            "the follower thread slept again between the landing and the read"
        );
    }
    runtime.shutdown();
}

#[test]
fn a_shutdown_waits_for_a_views_write_in_flight_to_land() {
    let disk = disk();
    let last = write_deposits(&disk, 2);
    let store = Landing::default();
    store.held().land_under = Some(HOUR / 2);
    let runtime = start(&disk, &store, |cfg| {
        cfg.shutdown_grace = Duration::from_secs(60)
    });
    let handle = runtime.handle();
    wait_for_the_rest(&store);
    assert_eq!(count(&handle), None);

    // The write lands while the shutdown waits for it, well before the end
    // of the grace.
    let began = Instant::now();
    runtime.shutdown();
    let took = began.elapsed();
    let held = store.held();
    assert!(
        held.waits.iter().any(|timeout| *timeout < HOUR / 2),
        "the shutdown did not wait for the view's write: {:?}",
        held.waits
    );
    assert!(held.taken.is_empty(), "the shutdown left a batch in flight");
    assert!(held.checkpoint >= last);
    assert_eq!(held.map.get(COUNT), Some(&b"2".to_vec()));
    assert!(took < Duration::from_secs(30), "the shutdown took {took:?}");
}

/// Records the positions it is given.
#[derive(Clone, Default)]
struct Positions(Arc<Mutex<Vec<Lsn>>>);

impl Sink for Positions {
    fn name(&self) -> &str {
        "positions"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(self.0.lock().unwrap().last().copied().unwrap_or(Lsn::ZERO))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        self.0
            .lock()
            .unwrap()
            .extend(batch.iter().map(|record| record.lsn));
        Ok(())
    }
}

/// The names of the snapshots of partition 0 in `disk`'s directory `data`.
fn snapshots(disk: &SimDisk) -> BTreeSet<String> {
    disk.dir("data/p0000/snap")
        .list()
        .unwrap_or_default()
        .into_iter()
        .collect()
}

#[test]
fn a_view_whose_write_never_lands_holds_back_only_itself() {
    let disk = disk();
    let sink = Positions::default();
    let given = sink.clone();
    let dir = disk.dir("view");
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("data")))
        .configure(|cfg| {
            cfg.shutdown_grace = Duration::from_millis(300);
            cfg.snapshot_every = 4;
        })
        .view(move |_| {
            Ok((
                Box::new(Count) as Box<dyn Projection<Ledger>>,
                Box::new(FileViewStore::open(dir.clone(), ViewConfig::default())?) as _,
            ))
        })
        .sink(move |_| Box::new(sink.clone()))
        .start()
        .unwrap();
    let handle = runtime.handle();
    let first = deposit(&handle, "alice", 1);
    wait_for("the view to take the first deposit", || {
        count(&handle) == Some(1)
    });

    disk.hang_next_write_syncs_in("view", 1);
    let second = deposit(&handle, "alice", 1);
    wait_for("the view's write to hang", || disk.hung() == 1);
    let taken = snapshots(&disk);
    let mut last = second;
    for _ in 0..8 {
        last = deposit(&handle, "alice", 1);
    }
    // The sink and the copy that snapshots are taken from, on the same
    // follower thread, go on.
    wait_for("the sink to be given every record", || {
        given.0.lock().unwrap().last() == Some(&last)
    });
    wait_for("a snapshot to be taken", || {
        snapshots(&disk).iter().any(|name| !taken.contains(name))
    });
    // The view reports itself behind, and not failing.
    let view = handle.view("count").expect("the view is there");
    let at = view.checkpoint(0).unwrap();
    assert!(
        first <= at && at < second,
        "the view is at {at:?}, not behind its hung write"
    );
    assert_eq!(count(&handle), Some(1));
    let health = runtime.health();
    assert!(
        health.followers.is_empty(),
        "a write that has not landed is not a failure: {:?}",
        health.followers
    );
    runtime.shutdown();
}
