//! A snapshot that decays where it lies, before the log is released up to
//! it.
//!
//! A replica keeps its newest two snapshots and has the log released up to
//! the older of them, so that the older one can still be brought up to date
//! when the newest turns out to be damaged. That is worth something only
//! while the older one reads back whole. The snapshots here are files of the
//! real store on the simulated disk, and one of them is damaged between the
//! save that wrote it and the save that makes it the older of the two.

use std::sync::Arc;

use zr_base::Rng;
use zr_core::{Log, Lsn, SnapshotStore, Timestamp};
use zr_engine::{Caller, Core, Engine, EngineConfig, Follower, Replica};
use zr_io::{SimClock, SimDisk};
use zr_store::FileSnapshotStore;
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

type E = Engine<Ledger, u64>;

/// The directory of the disk the snapshots are in.
const SNAPS: &str = "snap";

/// The seeds every case here is run over.
const SEEDS: std::ops::Range<u64> = 0..16;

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

/// Sixty deposits, all durable when this returns.
fn work(e: &mut E, rng: &mut Rng) {
    let accounts: [&[u8]; 4] = [b"ann", b"bob", b"cy", b"dee"];
    for token in 0..60 {
        let key = accounts[rng.below(4) as usize];
        e.set_time(Timestamp(e.now().0 + rng.range(1, 30)));
        let deposit = Command::Deposit(rng.range(1, 20));
        e.command(token, &Caller::key(key), None, deposit);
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

/// The store of the snapshot files on `disk`, opened as a process opens it
/// when it starts.
fn store(disk: &SimDisk) -> FileSnapshotStore {
    FileSnapshotStore::new(disk.dir(SNAPS)).unwrap()
}

/// A replica that reads `log` and saves its snapshots in `store`, only when
/// it is told to.
fn replica(log: &MemLog, mut store: FileSnapshotStore) -> Replica<Ledger> {
    let cfg = EngineConfig::default();
    let core = match store.latest().unwrap() {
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
    let reader = log.reopen().reader().unwrap();
    Replica::new(core, reader, Box::new(store), 0)
}

/// More work, read by the replica, and a snapshot of it. Returns the
/// position the snapshot was taken at.
fn saved(e: &mut E, rng: &mut Rng, r: &mut Replica<Ledger>) -> Lsn {
    work(e, rng);
    for _ in 0..10_000 {
        if !r.step().unwrap() {
            assert!(r.save().unwrap());
            return r.newest();
        }
    }
    panic!("the replica never caught up");
}

/// Flips one bit in the middle of the file of the snapshot taken at `at`,
/// in the cache and on the medium.
fn damage(disk: &SimDisk, at: Lsn) {
    let name = FileSnapshotStore::file_name(at);
    let len = disk
        .read_file(SNAPS, &name)
        .expect("the snapshot's file is there")
        .len() as u64;
    assert!(disk.corrupt(SNAPS, &name, len / 2, 0x10));
}

fn first(log: &MemLog) -> Lsn {
    log.reopen().first()
}

#[test]
fn the_log_is_not_released_up_to_an_older_snapshot_that_no_longer_reads_back() {
    for seed in SEEDS {
        let disk = SimDisk::new(seed, SimClock::new(0));
        let log = MemLog::new();
        let mut e = open(&log, None);
        let mut rng = Rng::new(seed);
        let mut r = replica(&log, store(&disk));

        // Two snapshots, and the log released up to the first of them.
        let one = saved(&mut e, &mut rng, &mut r);
        let two = saved(&mut e, &mut rng, &mut r);
        r.release(Lsn(u64::MAX)).unwrap();
        assert_eq!(first(&log), one.next(), "seed {seed}");

        // The second decays where it lies. Nothing has read it since it was
        // written.
        damage(&disk, two);

        // A third is saved, and the second is now the older of the newest
        // two: the one the log would be released up to.
        let three = saved(&mut e, &mut rng, &mut r);
        r.release(Lsn(u64::MAX)).unwrap();
        assert_eq!(
            first(&log),
            one.next(),
            "seed {seed}: the log was released up to the snapshot at {two}, which is damaged; \
             the last snapshot that read back whole is the one at {one}"
        );
        assert_eq!(r.settled(), one, "seed {seed}");

        // The newest is then damaged as well. A start falls back to the
        // first, and the log still reaches back to it.
        let live = snapshot_of(e.core());
        drop(e);
        drop(r);
        damage(&disk, three);
        let (at, bytes) = store(&disk)
            .latest()
            .unwrap()
            .unwrap_or_else(|| panic!("seed {seed}: no snapshot reads back whole"));
        assert_eq!(at, one, "seed {seed}");
        let from = open(&log, Some((at, &bytes)));
        assert_eq!(snapshot_of(from.core()), live, "seed {seed}");
    }
}

#[test]
fn a_replica_that_starts_takes_the_newest_older_snapshot_that_reads_back() {
    // A store that keeps three, so that two are left below the newest.
    let keeping_three = |disk: &SimDisk| FileSnapshotStore::open(disk.dir(SNAPS), 3).unwrap();
    for seed in SEEDS {
        let disk = SimDisk::new(seed, SimClock::new(0));
        let log = MemLog::new();
        let mut e = open(&log, None);
        let mut rng = Rng::new(seed);
        let mut r = replica(&log, keeping_three(&disk));
        let one = saved(&mut e, &mut rng, &mut r);
        let two = saved(&mut e, &mut rng, &mut r);
        let three = saved(&mut e, &mut rng, &mut r);
        drop(r);
        damage(&disk, two);

        // A new process, which starts from the newest snapshot and is told
        // of the ones its store lists below it, newest first, as the
        // standby of a group is. The file at `two` is listed like the
        // others.
        let store = keeping_three(&disk);
        assert_eq!(store.held(), vec![one, two, three], "seed {seed}");
        let mut r = replica(&log, store);
        assert_eq!((r.newest(), r.settled()), (three, Lsn::ZERO));
        assert!(!r.set_older(two).unwrap(), "seed {seed}");
        r.release(Lsn(u64::MAX)).unwrap();
        assert_eq!(first(&log), Lsn(1), "seed {seed}: nothing is released");
        assert!(r.set_older(one).unwrap(), "seed {seed}");
        r.release(Lsn(u64::MAX)).unwrap();
        assert_eq!(first(&log), one.next(), "seed {seed}");

        // The damaged one no longer counts among the three kept: the next
        // save does not remove the first to make room. Its file went when
        // it failed, so a store opened later does not list it either.
        let four = saved(&mut e, &mut rng, &mut r);
        assert_eq!(r.settled(), three, "seed {seed}");
        drop(r);
        let held = keeping_three(&disk).held();
        assert_eq!(held, vec![one, three, four], "seed {seed}");
    }
}
