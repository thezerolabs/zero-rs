//! The followers: snapshots, views and sinks, each fed from the log behind
//! the engine.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zr_base::Rng;
use zr_core::{
    CodecCtx, Committed, DecodeOutcome, Log, LogError, LogReader, Lsn, PartitionId, Position,
    Projection, Sink, SinkError, SnapshotStore, StoreError, Timestamp, ViewBatch, ViewStore,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Fact, Ledger};

use zero_rs_engine::{
    Caller, Core, Engine, EngineConfig, EngineError, Follower, Replica, SharedView, SinkFollower,
    ViewFollower, view_checkpoint, view_get, view_scan,
};

type E = Engine<Ledger, u64>;

fn open(log: &MemLog, snapshot: Option<(Lsn, &[u8])>) -> E {
    Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        snapshot,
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

fn work(e: &mut E, rng: &mut Rng, commands: u32) {
    let accounts: [&[u8]; 4] = [b"ann", b"bob", b"cy", b"dee"];
    for i in 0..commands {
        let key = accounts[rng.below(4) as usize];
        let command = match rng.below(6) {
            0..=2 => Command::Deposit(rng.range(1, 20)),
            3 => Command::Withdraw(rng.range(1, 20)),
            4 => Command::Remind {
                id: rng.below(5),
                after: rng.range(1, 50),
                note: b"tea".to_vec(),
            },
            _ => Command::Touch,
        };
        e.set_time(Timestamp(e.now().0 + rng.range(1, 30)));
        e.command(i as u64, &Caller::key(key), None, command);
        if rng.chance(1, 3) {
            e.tick();
        }
    }
    settle(e);
}

fn snapshot_of(core: &Core<Ledger>) -> Vec<u8> {
    let mut bytes = Vec::new();
    assert!(core.snapshot(&mut bytes));
    bytes
}

/// Runs a follower until it has nothing more to do.
fn catch_up(follower: &mut dyn Follower) {
    for _ in 0..10_000 {
        if !follower.step().unwrap() {
            return;
        }
    }
    panic!("{} never caught up", follower.name());
}

// ---- snapshots

/// Snapshots, with the position each was taken at.
type Saved = Vec<(Lsn, Vec<u8>)>;

#[derive(Clone, Default)]
struct Snaps(Arc<Mutex<Saved>>);

impl SnapshotStore for Snaps {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        self.0.lock().unwrap().push((lsn, bytes.to_vec()));
        Ok(())
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        Ok(self.0.lock().unwrap().last().cloned())
    }
}

fn replica(log: &MemLog, snaps: &Snaps, every: u64) -> Replica<Ledger> {
    let reader = log.reopen().reader().unwrap();
    let cfg = EngineConfig::default();
    let core = match snaps.clone().latest().unwrap() {
        Some((lsn, bytes)) => Core::restore(
            Arc::new(Ledger),
            0,
            cfg.idem_entries,
            cfg.idem_bytes,
            lsn,
            &bytes,
        )
        .unwrap(),
        None => Core::new(Arc::new(Ledger), 0, cfg.idem_entries, cfg.idem_bytes),
    };
    Replica::new(core, reader, Box::new(snaps.clone()), every)
}

#[test]
fn a_replica_follows_the_log_and_its_snapshots_restart_the_engine() {
    let log = MemLog::new();
    let snaps = Snaps::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(3);
    let mut r = replica(&log, &snaps, 50);

    for round in 0..6 {
        work(&mut e, &mut rng, 120);
        catch_up(&mut r);
        assert_eq!(r.core().applied(), e.durable(), "round {round}");
        assert_eq!(
            snapshot_of(r.core()),
            snapshot_of(e.core()),
            "round {round}: the copy is exact"
        );
    }
    let saved = snaps.0.lock().unwrap().clone();
    assert!(
        saved.len() >= 5,
        "snapshots were taken along the way: {}",
        saved.len()
    );
    assert!(saved.windows(2).all(|w| w[0].0 < w[1].0));
    assert_eq!(r.newest(), saved.last().unwrap().0);

    // Every snapshot, with the log after it, gives the same partition.
    let live = snapshot_of(e.core());
    drop(e);
    for (lsn, bytes) in &saved {
        let from = open(&log, Some((*lsn, bytes)));
        assert_eq!(snapshot_of(from.core()), live, "from the snapshot at {lsn}");
    }
}

#[test]
fn the_log_is_released_only_up_to_the_snapshot_before_the_newest() {
    let log = MemLog::new();
    let snaps = Snaps::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(4);
    let mut r = replica(&log, &snaps, 0);
    let first = |log: &MemLog| log.reopen().first();

    work(&mut e, &mut rng, 100);
    catch_up(&mut r);
    assert!(r.save().unwrap());
    assert!(!r.save().unwrap(), "nothing new to save");
    let one = r.newest();
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(first(&log), Lsn(1), "with one snapshot, everything is kept");
    assert_eq!(r.settled(), Lsn::ZERO);

    work(&mut e, &mut rng, 100);
    catch_up(&mut r);
    assert!(r.save().unwrap());
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(first(&log), one.next(), "kept from the first snapshot on");
    assert_eq!(r.settled(), one);

    // The newest snapshot is lost. The one before it still restarts the
    // engine, because the log after it is all there.
    let live = snapshot_of(e.core());
    drop(e);
    let older = snaps.0.lock().unwrap()[0].clone();
    let from = open(&log, Some((older.0, &older.1)));
    assert_eq!(snapshot_of(from.core()), live);
    drop(from);

    // A slower follower holds the log back further.
    let mut e = open(&log, Some((older.0, &older.1)));
    work(&mut e, &mut rng, 100);
    catch_up(&mut r);
    assert!(r.save().unwrap());
    let before = first(&log);
    r.release(Lsn(before.0 + 3)).unwrap();
    assert_eq!(
        first(&log),
        Lsn(before.0 + 4),
        "no further than the slowest follower allows"
    );
}

#[test]
fn a_replica_resumes_from_the_newest_snapshot() {
    let log = MemLog::new();
    let snaps = Snaps::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(5);
    let mut r = replica(&log, &snaps, 40);
    work(&mut e, &mut rng, 200);
    catch_up(&mut r);
    drop(r);

    work(&mut e, &mut rng, 100);
    let mut r = replica(&log, &snaps, 40);
    assert!(r.core().applied() > Lsn::ZERO && r.core().applied() < e.durable());
    catch_up(&mut r);
    assert_eq!(snapshot_of(r.core()), snapshot_of(e.core()));
}

#[test]
fn a_replica_that_is_behind_saves_a_snapshot_at_every_stretch_it_passes() {
    let log = MemLog::new();
    let snaps = Snaps::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(6);
    work(&mut e, &mut rng, 200);
    let end = e.durable().0;
    assert!(end >= 100, "{end} records");

    // The whole log is written before the replica reads any of it: it
    // still saves a snapshot every 10 records, not one where it ends.
    let mut r = replica(&log, &snaps, 10);
    catch_up(&mut r);
    assert_eq!(r.core().applied().0, end);
    let saved: Vec<u64> = snaps
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|(lsn, _)| lsn.0)
        .collect();
    let tens: Vec<u64> = (1..=end / 10).map(|k| 10 * k).collect();
    assert_eq!(saved, tens);
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), Lsn(tens[tens.len() - 2] + 1));
}

#[test]
fn a_replica_told_of_the_snapshot_before_its_own_lets_the_log_go_up_to_it() {
    let log = MemLog::new();
    let snaps = Snaps::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(7);
    let mut r = replica(&log, &snaps, 0);
    work(&mut e, &mut rng, 100);
    catch_up(&mut r);
    assert!(r.save().unwrap());
    let one = r.newest();
    work(&mut e, &mut rng, 100);
    catch_up(&mut r);
    assert!(r.save().unwrap());
    drop(r);

    // Started again from the newest snapshot, the replica knows nothing of
    // the one before it, and keeps the whole log until it is told.
    let mut r = replica(&log, &snaps, 0);
    assert_eq!(r.settled(), Lsn::ZERO);
    assert!(!r.set_older(r.newest()).unwrap());
    assert_eq!(
        r.settled(),
        Lsn::ZERO,
        "the newest is not the one before it"
    );
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), Lsn(1));
    assert!(r.set_older(one).unwrap());
    assert_eq!(r.settled(), one);
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), one.next());
}

/// A store that can be asked whether a snapshot still reads back whole, and
/// told what to answer.
#[derive(Clone, Default)]
struct Checked {
    snaps: Snaps,
    /// The positions of the snapshots that no longer read back whole.
    damaged: Arc<Mutex<Vec<Lsn>>>,
    /// Every position that was asked about, in the order of the asking.
    asked: Arc<Mutex<Vec<Lsn>>>,
    /// How many of the next saves fail.
    failing_saves: Arc<AtomicU32>,
    /// How many of the next askings end in an error.
    failing_checks: Arc<AtomicU32>,
}

impl Checked {
    fn asked(&self) -> Vec<Lsn> {
        self.asked.lock().unwrap().clone()
    }

    fn saved(&self) -> usize {
        self.snaps.0.lock().unwrap().len()
    }
}

/// Takes one from `left` if any is left.
fn take_one(left: &AtomicU32) -> bool {
    let n = left.load(Ordering::Relaxed);
    if n > 0 {
        left.store(n - 1, Ordering::Relaxed);
    }
    n > 0
}

impl SnapshotStore for Checked {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        if take_one(&self.failing_saves) {
            return Err(StoreError::Full("told to fail".into()));
        }
        self.snaps.save(lsn, bytes)
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        self.snaps.latest()
    }

    fn check(&mut self, lsn: Lsn) -> Result<bool, StoreError> {
        self.asked.lock().unwrap().push(lsn);
        if take_one(&self.failing_checks) {
            return Err(StoreError::Io(std::io::Error::other("told to fail")));
        }
        Ok(!self.damaged.lock().unwrap().contains(&lsn))
    }
}

/// A replica that starts from the newest snapshot in `store` and saves only
/// when it is told to.
fn checking_replica(log: &MemLog, store: &Checked) -> Replica<Ledger> {
    let reader = log.reopen().reader().unwrap();
    let cfg = EngineConfig::default();
    let core = match store.clone().latest().unwrap() {
        Some((lsn, bytes)) => Core::restore(
            Arc::new(Ledger),
            0,
            cfg.idem_entries,
            cfg.idem_bytes,
            lsn,
            &bytes,
        )
        .unwrap(),
        None => Core::new(Arc::new(Ledger), 0, cfg.idem_entries, cfg.idem_bytes),
    };
    Replica::new(core, reader, Box::new(store.clone()), 0)
}

/// More work, read by the replica.
fn more(e: &mut E, rng: &mut Rng, r: &mut Replica<Ledger>) {
    work(e, rng, 60);
    catch_up(r);
}

/// More work, and a snapshot of it. Returns the position it was taken at.
fn snapshot_after_more(e: &mut E, rng: &mut Rng, r: &mut Replica<Ledger>) -> Lsn {
    more(e, rng, r);
    assert!(r.save().unwrap());
    r.newest()
}

#[test]
fn each_snapshot_is_read_back_once_before_the_log_is_kept_from_it() {
    let log = MemLog::new();
    let store = Checked::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(21);
    let mut r = checking_replica(&log, &store);

    // Before the first save there is no snapshot to read back.
    let one = snapshot_after_more(&mut e, &mut rng, &mut r);
    assert_eq!(store.asked(), vec![]);
    assert_eq!(r.settled(), Lsn::ZERO);

    let two = snapshot_after_more(&mut e, &mut rng, &mut r);
    assert_eq!(store.asked(), vec![one]);
    assert_eq!(r.settled(), one);

    let three = snapshot_after_more(&mut e, &mut rng, &mut r);
    assert_eq!(store.asked(), vec![one, two]);
    assert_eq!(r.settled(), two);
    assert!(!r.save().unwrap(), "nothing new to save");
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(store.asked(), vec![one, two], "releasing reads nothing");
    assert_eq!(log.reopen().first(), two.next());
    assert_eq!(r.newest(), three);
}

#[test]
fn the_log_is_kept_from_the_last_snapshot_that_read_back_whole() {
    let log = MemLog::new();
    let store = Checked::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(22);
    let mut r = checking_replica(&log, &store);
    let one = snapshot_after_more(&mut e, &mut rng, &mut r);
    let two = snapshot_after_more(&mut e, &mut rng, &mut r);
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), one.next());

    // The second no longer reads back. The third is saved all the same, and
    // the log stays where it was.
    store.damaged.lock().unwrap().push(two);
    let three = snapshot_after_more(&mut e, &mut rng, &mut r);
    assert_eq!(store.saved(), 3);
    assert_eq!(r.newest(), three);
    assert_eq!(r.settled(), one);
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), one.next());

    // The third does read back, so the fourth moves the log on, past the
    // damaged one.
    snapshot_after_more(&mut e, &mut rng, &mut r);
    assert_eq!(store.asked(), vec![one, two, three]);
    assert_eq!(r.settled(), three);
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), three.next());
}

#[test]
fn a_save_that_is_tried_again_does_not_read_the_same_snapshot_back_twice() {
    for damaged in [false, true] {
        let log = MemLog::new();
        let store = Checked::default();
        let mut e = open(&log, None);
        let mut rng = Rng::new(23);
        let mut r = checking_replica(&log, &store);
        let one = snapshot_after_more(&mut e, &mut rng, &mut r);
        let two = snapshot_after_more(&mut e, &mut rng, &mut r);
        if damaged {
            store.damaged.lock().unwrap().push(two);
        }

        // The save fails after the second snapshot was read back. Nothing
        // has moved: the second is still the newest, and the log is still
        // kept from the first.
        more(&mut e, &mut rng, &mut r);
        store.failing_saves.store(2, Ordering::Relaxed);
        assert!(r.save().is_err());
        assert!(r.save().is_err());
        assert_eq!(store.asked(), vec![one, two]);
        assert_eq!((r.newest(), r.settled()), (two, one), "damaged: {damaged}");

        // Tried again, it goes by the answer it has.
        assert!(r.save().unwrap());
        assert_eq!(store.asked(), vec![one, two]);
        let kept_from = if damaged { one } else { two };
        assert_eq!(r.settled(), kept_from, "damaged: {damaged}");
    }
}

#[test]
fn when_the_store_cannot_tell_nothing_is_saved_and_the_log_stays() {
    let log = MemLog::new();
    let store = Checked::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(24);
    let mut r = checking_replica(&log, &store);
    let one = snapshot_after_more(&mut e, &mut rng, &mut r);
    let two = snapshot_after_more(&mut e, &mut rng, &mut r);

    more(&mut e, &mut rng, &mut r);
    store.failing_checks.store(1, Ordering::Relaxed);
    assert!(r.save().is_err());
    assert_eq!(store.saved(), 2, "no snapshot was saved");
    assert_eq!((r.newest(), r.settled()), (two, one));
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), one.next());

    // The next try asks again, and this time the store can tell.
    assert!(r.save().unwrap());
    assert_eq!(store.asked(), vec![one, two, two]);
    assert_eq!(r.settled(), two);
}

#[test]
fn a_replica_told_of_an_older_snapshot_has_it_read_back_before_it_takes_it() {
    let log = MemLog::new();
    let store = Checked::default();
    let mut e = open(&log, None);
    let mut rng = Rng::new(25);
    let mut r = checking_replica(&log, &store);
    let one = snapshot_after_more(&mut e, &mut rng, &mut r);
    let two = snapshot_after_more(&mut e, &mut rng, &mut r);
    let three = snapshot_after_more(&mut e, &mut rng, &mut r);
    drop(r);

    // Started again from the third, with the second no longer whole.
    store.asked.lock().unwrap().clear();
    store.damaged.lock().unwrap().push(two);
    let mut r = checking_replica(&log, &store);
    assert_eq!((r.newest(), r.settled()), (three, Lsn::ZERO));

    assert!(!r.set_older(two).unwrap());
    assert_eq!(r.settled(), Lsn::ZERO, "a damaged one is not taken");
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), Lsn(1));

    store.failing_checks.store(1, Ordering::Relaxed);
    assert!(r.set_older(one).is_err());
    assert_eq!(r.settled(), Lsn::ZERO, "nor one the store cannot tell of");

    assert!(r.set_older(one).unwrap());
    assert_eq!(r.settled(), one);
    assert_eq!(store.asked(), vec![two, one, one]);

    // The newest is not the one before it, and is not read for the asking.
    assert!(!r.set_older(three).unwrap());
    assert_eq!(store.asked(), vec![two, one, one]);
    assert_eq!(r.settled(), one);
    r.release(Lsn(u64::MAX)).unwrap();
    assert_eq!(log.reopen().first(), one.next());
}

// ---- views

#[derive(Default)]
struct View {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: Lsn,
    commits: Arc<AtomicU64>,
    fail: Arc<AtomicU32>,
}

impl ViewStore for View {
    fn checkpoint(&self) -> Lsn {
        self.checkpoint
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        if self.fail.load(Ordering::SeqCst) > 0 {
            self.fail.fetch_sub(1, Ordering::SeqCst);
            return Err(StoreError::Invalid("injected failure".into()));
        }
        assert!(
            checkpoint > self.checkpoint,
            "the checkpoint only moves forward"
        );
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

/// Keeps one entry per money movement, keyed by account and position, and
/// counts every fact it is shown.
struct Movements {
    shown: Arc<AtomicU64>,
}

impl Projection<Ledger> for Movements {
    fn name(&self) -> &str {
        "movements"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        self.shown.fetch_add(1, Ordering::SeqCst);
        let text = match fact {
            Fact::Deposited(n) => format!("+{n}"),
            Fact::Withdrawn(n) => format!("-{n}"),
            _ => return,
        };
        let mut entry = key.to_vec();
        entry.push(b'/');
        entry.extend_from_slice(format!("{:08}", lsn.0).as_bytes());
        out.put(entry, text);
    }
}

/// What the view should hold, worked out from the log itself.
fn movements_in(log: &MemLog) -> (BTreeMap<Vec<u8>, Vec<u8>>, u64) {
    let mut map = BTreeMap::new();
    let mut facts = 0;
    let mut handle = log.reopen();
    handle
        .replay(handle.first(), &mut |lsn, payload| {
            let view = zr_core::record::RecordView::parse(payload).unwrap();
            let cctx = CodecCtx::new(0, view.key, Position { partition: 0, lsn });
            let fact_count = view.fact_count();
            for (idx, bytes) in view.facts().enumerate() {
                facts += 1;
                let fact_ctx = cctx.with_fact_position(idx as u32, fact_count);
                let text = match zr_core::App::decode_fact(&Ledger, bytes, &fact_ctx).unwrap() {
                    DecodeOutcome::Value(Fact::Deposited(n)) => format!("+{n}"),
                    DecodeOutcome::Value(Fact::Withdrawn(n)) => format!("-{n}"),
                    _ => continue,
                };
                let mut entry = view.key.to_vec();
                entry.push(b'/');
                entry.extend_from_slice(format!("{:08}", lsn.0).as_bytes());
                map.insert(entry, text.into_bytes());
            }
            Ok(())
        })
        .unwrap();
    (map, facts)
}

fn view_follower(log: &MemLog, store: &SharedView, shown: &Arc<AtomicU64>) -> ViewFollower<Ledger> {
    let reader: Box<dyn LogReader> = log.reopen().reader().unwrap();
    ViewFollower::new(
        Arc::new(Ledger),
        0,
        Box::new(Movements {
            shown: shown.clone(),
        }),
        store.clone(),
        reader,
    )
}

#[test]
fn a_view_is_built_from_the_log_and_resumes_without_repeating_or_skipping() {
    let log = MemLog::new();
    let fail = Arc::new(AtomicU32::new(0));
    let store = SharedView::new(Box::new(View {
        fail: fail.clone(),
        ..View::default()
    }));
    let shown = Arc::new(AtomicU64::new(0));
    let mut e = open(&log, None);
    let mut rng = Rng::new(6);

    let mut f = view_follower(&log, &store, &shown);
    assert_eq!(f.name(), "movements");
    for _ in 0..3 {
        work(&mut e, &mut rng, 150);
        catch_up(&mut f);
    }
    assert_eq!(view_checkpoint(&store), f.settled());
    drop(f);

    // A restart resumes from the checkpoint in the store.
    work(&mut e, &mut rng, 150);
    let mut f = view_follower(&log, &store, &shown);
    // A commit that fails leaves the follower where it was, and the step
    // can be tried again.
    fail.store(1, Ordering::SeqCst);
    let before = f.settled();
    assert!(f.step().is_err());
    assert_eq!(f.settled(), before);
    catch_up(&mut f);

    let (want, facts) = movements_in(&log);
    let mut got = BTreeMap::new();
    view_scan(&store, b"", &mut |k, v| {
        got.insert(k.to_vec(), v.to_vec());
        true
    })
    .unwrap();
    assert_eq!(got, want, "the view holds exactly what the log says");
    assert!(!want.is_empty());
    let (key, value) = want.iter().next().unwrap();
    assert_eq!(view_get(&store, key).unwrap().as_ref(), Some(value));

    // The failed step read some facts again, and no others were repeated:
    // every fact was shown once, plus those of the one batch that failed.
    let shown = shown.load(Ordering::SeqCst);
    assert!(
        shown >= facts && shown <= facts + 1024 * 4,
        "shown {shown}, facts {facts}"
    );

    let mut prefixed = Vec::new();
    view_scan(&store, b"ann/", &mut |k, _| {
        prefixed.push(k.to_vec());
        true
    })
    .unwrap();
    assert!(prefixed.iter().all(|k| k.starts_with(b"ann/")));
    assert_eq!(
        prefixed.len(),
        want.keys().filter(|k| k.starts_with(b"ann/")).count()
    );
}

#[test]
fn a_view_that_nothing_changes_still_moves_its_checkpoint_now_and_then() {
    let log = MemLog::new();
    let commits = Arc::new(AtomicU64::new(0));
    let store = SharedView::new(Box::new(View {
        commits: commits.clone(),
        ..View::default()
    }));
    let shown = Arc::new(AtomicU64::new(0));
    let mut e = open(&log, None);
    // Reminders change nothing in this view.
    for i in 0..6000u64 {
        e.command(
            i,
            &Caller::key(b"a"),
            None,
            Command::Remind {
                id: 1,
                after: 1 << 40,
                note: vec![],
            },
        );
        if i % 64 == 0 {
            settle(&mut e);
        }
    }
    settle(&mut e);
    let mut f = view_follower(&log, &store, &shown);
    catch_up(&mut f);
    let written = commits.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&written),
        "the store was written {written} times for 6000 records"
    );
    assert!(
        f.settled() >= Lsn(4096),
        "so the log can be released: {}",
        f.settled()
    );
    assert!(f.settled() <= e.durable());
}

/// Keeps every reminder that is set, by account and id.
struct Reminders;

impl Projection<Ledger> for Reminders {
    fn name(&self) -> &str {
        "reminders"
    }

    fn project(&mut self, _lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        let entry = |id: &u64| [key, format!("/{id}").as_bytes()].concat();
        match fact {
            Fact::ReminderSet { id, note, .. } => out.put(entry(id), note.clone()),
            Fact::ReminderForgotten { id } | Fact::Reminded { id, .. } => out.delete(entry(id)),
            _ => {}
        }
    }
}

#[test]
fn a_key_that_one_fact_removes_and_a_later_one_puts_back_is_kept() {
    let log = MemLog::new();
    let store = SharedView::new(Box::new(View::default()));
    let mut e = open(&log, None);
    let account = Caller::key(b"a");
    let remind = |id, after, note: &[u8]| Command::Remind {
        id,
        after,
        note: note.to_vec(),
    };
    // Reminder 1 is set, forgotten and set again, in three records.
    e.command(0, &account, None, remind(1, 1 << 40, b"tea"));
    e.command(1, &account, None, Command::Forget { id: 1 });
    e.command(2, &account, None, remind(1, 1 << 40, b"cake"));
    // Reminder 2 comes due and sets itself again, in one record.
    e.command(3, &account, None, remind(2, 10, b"again"));
    settle(&mut e);
    e.set_time(Timestamp(e.now().0 + 100));
    settle(&mut e);

    let reader = log.reopen().reader().unwrap();
    let mut f = ViewFollower::new(
        Arc::new(Ledger),
        0,
        Box::new(Reminders),
        store.clone(),
        reader,
    );
    // One step reads every record, so the changes of all their facts go to
    // the store together.
    assert!(f.step().unwrap());
    assert!(!f.step().unwrap());
    assert_eq!(f.settled(), e.durable());
    assert_eq!(view_get(&store, b"a/1").unwrap(), Some(b"cake".to_vec()));
    assert_eq!(
        view_get(&store, b"a/2").unwrap(),
        Some(b"once more".to_vec())
    );
}

// ---- sinks

/// Records a sink was given: position, payload and partition count.
type Seen = Vec<(Lsn, Vec<u8>, usize)>;

struct Collect {
    seen: Arc<Mutex<Seen>>,
    position: Arc<AtomicU64>,
    fail: Arc<AtomicU32>,
}

impl Sink for Collect {
    fn name(&self) -> &str {
        "collect"
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        assert_eq!(partition, 0);
        Ok(Lsn(self.position.load(Ordering::SeqCst)))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        if self.fail.load(Ordering::SeqCst) > 0 {
            self.fail.fetch_sub(1, Ordering::SeqCst);
            return Err(SinkError("injected failure".into()));
        }
        let mut seen = self.seen.lock().unwrap();
        for c in batch {
            assert_eq!(c.partition, 0);
            seen.push((c.lsn, c.key.to_vec(), c.facts.len()));
            self.position.store(c.lsn.0, Ordering::SeqCst);
        }
        Ok(())
    }
}

#[test]
fn a_sink_is_delivered_every_record_in_order_and_a_failed_batch_again() {
    let log = MemLog::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let position = Arc::new(AtomicU64::new(0));
    let fail = Arc::new(AtomicU32::new(0));
    let sink = |log: &MemLog| {
        SinkFollower::new(
            0,
            Box::new(Collect {
                seen: seen.clone(),
                position: position.clone(),
                fail: fail.clone(),
            }),
            log.reopen().reader().unwrap(),
        )
    };
    let mut e = open(&log, None);
    let mut rng = Rng::new(7);
    let mut f = sink(&log);
    assert_eq!(f.name(), "collect");

    work(&mut e, &mut rng, 300);
    fail.store(2, Ordering::SeqCst);
    assert!(f.step().is_err());
    assert!(f.step().is_err());
    assert!(
        seen.lock().unwrap().is_empty(),
        "nothing was delivered by the failed attempts"
    );
    catch_up(&mut f);
    assert_eq!(f.settled(), e.durable());
    drop(f);

    // A restart resumes from the position the sink reports.
    work(&mut e, &mut rng, 300);
    let mut f = sink(&log);
    catch_up(&mut f);

    let seen = seen.lock().unwrap();
    let last = e.durable().0;
    assert_eq!(seen.len() as u64, last, "every record once");
    for (i, (lsn, _, _)) in seen.iter().enumerate() {
        assert_eq!(*lsn, Lsn(i as u64 + 1));
    }
    let mut handle = log.reopen();
    let mut want = Vec::new();
    handle
        .replay(Lsn(1), &mut |lsn, payload| {
            let view = zr_core::record::RecordView::parse(payload).unwrap();
            want.push((lsn, view.key.to_vec(), view.fact_count() as usize));
            Ok(())
        })
        .unwrap();
    assert_eq!(*seen, want);
}

// ---- a log damaged partway

/// Where the log the tests below read is damaged.
const DAMAGED: Lsn = Lsn(17);

/// The last record before the damage.
const BEFORE: Lsn = Lsn(DAMAGED.0 - 1);

/// A reader of a log damaged at [`DAMAGED`]. It reads each record before
/// the damage whole and fails at it, as a log's own reader does at a batch
/// that fails its checksum.
struct Damaged(Box<dyn LogReader>);

fn damage() -> LogError {
    LogError::Corrupt {
        lsn: DAMAGED,
        detail: "batch header fails its checksum".into(),
    }
}

impl LogReader for Damaged {
    fn last(&self) -> Lsn {
        self.0.last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let mut met = false;
        let read = self.0.read(from, max, &mut |lsn, payload| {
            if lsn >= DAMAGED {
                met = true;
                return Err(damage());
            }
            visit(lsn, payload)
        });
        if met { Err(damage()) } else { read }
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.0.release_before(lsn)
    }
}

fn damaged(log: &MemLog) -> Box<dyn LogReader> {
    Box::new(Damaged(log.reopen().reader().unwrap()))
}

/// A log written well past the damage.
fn written_past_the_damage(seed: u64) -> MemLog {
    let log = MemLog::new();
    let mut e = open(&log, None);
    work(&mut e, &mut Rng::new(seed), 200);
    assert!(e.durable() > DAMAGED, "{:?}", e.durable());
    log
}

/// Steps `follower` until a step fails, and returns where the damage it
/// met is.
fn step_to_damage(follower: &mut dyn Follower) -> Lsn {
    for _ in 0..10_000 {
        match follower.step() {
            Ok(_) => {}
            Err(EngineError::Log(LogError::Corrupt { lsn, .. })) => return lsn,
            Err(other) => panic!("{} failed otherwise: {other}", follower.name()),
        }
    }
    panic!("{} never met the damage", follower.name());
}

#[test]
fn a_sink_over_a_damaged_log_is_given_every_record_before_the_damage_then_fails_there() {
    let log = written_past_the_damage(8);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut f = SinkFollower::new(
        0,
        Box::new(Collect {
            seen: seen.clone(),
            position: Arc::new(AtomicU64::new(0)),
            fail: Arc::new(AtomicU32::new(0)),
        }),
        damaged(&log),
    );
    let given = || -> Vec<Lsn> {
        seen.lock()
            .unwrap()
            .iter()
            .map(|(lsn, _, _)| *lsn)
            .collect()
    };
    let before: Vec<Lsn> = (1..DAMAGED.0).map(Lsn).collect();
    assert_eq!(step_to_damage(&mut f), DAMAGED);
    assert_eq!(given(), before, "every record before the damage, once each");
    assert_eq!(f.settled(), BEFORE);
    // Tried again, it starts at the damage and is given nothing more.
    assert_eq!(step_to_damage(&mut f), DAMAGED);
    assert_eq!(given(), before);
    assert_eq!(f.settled(), BEFORE);
}

/// The position of an entry of [`Movements`].
fn position_of(entry: &[u8]) -> u64 {
    std::str::from_utf8(&entry[entry.len() - 8..])
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn a_view_over_a_damaged_log_takes_every_record_before_the_damage_then_fails_there() {
    let log = written_past_the_damage(9);
    let store = SharedView::new(Box::new(View::default()));
    let shown = Arc::new(AtomicU64::new(0));
    let mut f = ViewFollower::new(
        Arc::new(Ledger),
        0,
        Box::new(Movements { shown }),
        store.clone(),
        damaged(&log),
    );
    assert_eq!(step_to_damage(&mut f), DAMAGED);
    assert_eq!(view_checkpoint(&store), BEFORE);
    assert_eq!(f.settled(), BEFORE);
    let (all, _) = movements_in(&log);
    let want: BTreeMap<Vec<u8>, Vec<u8>> = all
        .into_iter()
        .filter(|(entry, _)| position_of(entry) <= BEFORE.0)
        .collect();
    assert!(!want.is_empty());
    let held = || {
        let mut held = BTreeMap::new();
        view_scan(&store, b"", &mut |k, v| {
            held.insert(k.to_vec(), v.to_vec());
            true
        })
        .unwrap();
        held
    };
    assert_eq!(
        held(),
        want,
        "the view holds what the records before the damage say"
    );
    // Tried again, it starts at the damage and takes nothing more.
    assert_eq!(step_to_damage(&mut f), DAMAGED);
    assert_eq!(view_checkpoint(&store), BEFORE);
    assert_eq!(held(), want);
}

#[test]
fn a_replica_over_a_damaged_log_applies_every_record_before_the_damage_then_fails_there() {
    let log = written_past_the_damage(10);
    let snaps = Snaps::default();
    let cfg = EngineConfig::default();
    let core = Core::new(Arc::new(Ledger), 0, cfg.idem_entries, cfg.idem_bytes);
    let mut r = Replica::new(core, damaged(&log), Box::new(snaps.clone()), 5);
    assert_eq!(step_to_damage(&mut r), DAMAGED);
    assert_eq!(r.core().applied(), BEFORE);
    // A snapshot every five records: the last before the damage is at 15.
    assert_eq!(r.newest(), Lsn(15));
    assert_eq!(step_to_damage(&mut r), DAMAGED);
    assert_eq!(r.core().applied(), BEFORE);
    assert_eq!(r.newest(), Lsn(15));
}

#[test]
fn sink_follower_starting_at_and_cut_and_lag_from() {
    let log = written_past_the_damage(11);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut f = SinkFollower::new(
        0,
        Box::new(Collect {
            seen: seen.clone(),
            position: Arc::new(AtomicU64::new(0)),
            fail: Arc::new(AtomicU32::new(0)),
        }),
        log.reader().unwrap(),
    )
    .starting_at(Lsn(5));
    assert_eq!(f.settled(), Lsn(5));
    assert_eq!(f.lag_from(), Lsn(5));
    assert!(!f.is_cut());
    assert!(f.held_bytes(Lsn(6)).unwrap() > 0);
    assert_eq!(f.log_last(), Some(log.last()));

    f.cut();
    assert!(f.is_cut());
    let err = f.step().unwrap_err();
    assert!(matches!(err, EngineError::Sink(_)), "{err:?}");
    assert!(seen.lock().unwrap().is_empty(), "cut sink must not deliver");
    assert_eq!(f.settled(), Lsn(5));
}
