//! A view follower far behind the log: it tells its map view it is
//! catching up, so that the view writes the batches in larger groups and
//! syncs once a group holds half of what the view may hold, and once more
//! at the end. A follower close behind the log does not.

use std::sync::Arc;

use zr_core::{Log, Lsn, Projection, Timestamp, ViewBatch, ViewStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::{FileViewStore, ViewConfig};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Fact, Ledger};

use zero_rs_engine::{Caller, Engine, EngineConfig, Follower, SharedView, ViewFollower};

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

/// Writes `count` deposits, one record each, and returns the position of
/// the last.
fn deposits(e: &mut E, log: &MemLog, count: u64) -> Lsn {
    let before = log.last();
    let mut made = 0;
    while made < count {
        let chunk = (count - made).min(512);
        for i in 0..chunk {
            e.command(made + i, &Caller::key(b"alice"), None, Command::Deposit(1));
        }
        settle(e);
        made += chunk;
    }
    let last = log.last();
    assert_eq!(last.0 - before.0, count, "one record a deposit");
    last
}

/// Puts one key of its own for each deposit: `spread/<position>`.
struct Spread;

impl Projection<Ledger> for Spread {
    fn name(&self) -> &str {
        "spread"
    }

    fn project(&mut self, lsn: Lsn, _: Timestamp, _: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(_) = fact {
            out.put(format!("spread/{:08}", lsn.0), "x");
        }
    }
}

/// A disk in memory whose writes take a millisecond of its clock.
fn slow_disk(clock: &SimClock) -> SimDisk {
    let disk = SimDisk::new(11, clock.clone());
    disk.set_faults(Faults {
        latency: (1_000_000, 1_000_000),
        ..Faults::default()
    });
    disk
}

/// A map view that holds at most 256 KiB of batches, so that a follower
/// catching up has it write a group once 128 KiB of batches wait, and whose
/// journal is never due for compaction, so that every sync is a group's.
fn config() -> ViewConfig {
    ViewConfig {
        compact_min_bytes: u64::MAX,
        max_pending_bytes: 256 << 10,
        ..ViewConfig::default()
    }
}

/// How many keys the view holds.
fn keys(store: &dyn ViewStore) -> u64 {
    let mut keys = 0;
    store
        .scan(b"spread/", &mut |_, _| {
            keys += 1;
            true
        })
        .unwrap();
    keys
}

/// Follows `count` records written before the follower starts, stepping it
/// with the clock moving on by more than a write takes between steps, and
/// checks after each step that the view shows what the follower has
/// settled on. With `crash_after`, the machine crashes after that many
/// steps, and the view must then hold what the follower settled on and no
/// part of a batch. Returns the syncs of the view's journal and the steps.
fn follow(count: u64, crash_after: Option<usize>) -> (u64, usize) {
    let log = MemLog::new();
    let mut e = open(&log);
    let last = deposits(&mut e, &log, count);
    // The position before the first deposit.
    let first = last.0 - count;
    let clock = SimClock::new(0);
    let disk = slow_disk(&clock);
    let store = FileViewStore::open(disk.dir("view"), config()).unwrap();
    let view = SharedView::new(Box::new(store));
    let reader = log.reopen().reader().unwrap();
    let mut f = ViewFollower::new(Arc::new(Ledger), 0, Box::new(Spread), view.clone(), reader);
    let before = disk.stats_in("view").syncs;
    let mut steps = 0;
    for _ in 0..10_000 {
        if crash_after == Some(steps) {
            let settled = f.settled();
            drop(f);
            drop(view);
            disk.crash();
            // What the follower settled on is durable, and the view holds
            // every record up to its checkpoint and none after.
            let store = FileViewStore::open(disk.dir("view"), config()).unwrap();
            let at = store.checkpoint();
            assert!(at >= settled, "settled on {settled}, reopened at {at}");
            assert!(at <= last);
            assert_eq!(
                keys(&store),
                at.0.saturating_sub(first),
                "the keys of a view at {at}"
            );
            return (disk.stats_in("view").syncs - before, steps);
        }
        let moved = f.step().unwrap();
        steps += 1;
        let shown = zero_rs_engine::view_checkpoint(&view);
        assert_eq!(shown, f.settled(), "a reader shows what is settled");
        clock.advance(10_000_000);
        if !moved && !f.in_flight() {
            break;
        }
    }
    assert_eq!(f.settled(), last);
    assert!(!f.in_flight());
    let syncs = disk.stats_in("view").syncs - before;
    drop(f);
    drop(view);
    disk.crash();
    let store = FileViewStore::open(disk.dir("view"), config()).unwrap();
    assert_eq!(store.checkpoint(), last);
    assert_eq!(keys(&store), count);
    (syncs, steps)
}

#[test]
fn a_follower_far_behind_the_log_has_its_map_view_sync_once_a_group_is_large_and_once_at_the_end() {
    // 40 steps of 1,024 records, each a batch of 1,024 puts of 24 bytes:
    // 16 + 24,576 bytes. Catching up from the second step on, the view
    // writes a group once six batches wait. Not catching up, it would sync
    // once a step.
    let (syncs, steps) = follow(40 * 1024, None);
    assert!(steps >= 40, "{steps} steps");
    let batch = 16 + 1024 * 24;
    let groups = (40 * batch as u64).div_ceil(128 << 10);
    assert!(
        syncs <= groups + 2,
        "{syncs} syncs over {steps} steps; at most {} expected",
        groups + 2
    );
}

#[test]
fn a_follower_close_behind_the_log_has_its_map_view_sync_each_batch() {
    let (syncs, steps) = follow(3 * 1024, None);
    assert!(steps >= 3, "{steps} steps");
    assert_eq!(syncs, 3, "one sync for each step's batch");
}

#[test]
fn a_crash_while_a_follower_catches_up_keeps_what_it_settled_on_and_no_part_of_a_batch() {
    for after in [3, 7, 12, 20, 33] {
        follow(40 * 1024, Some(after));
    }
}
