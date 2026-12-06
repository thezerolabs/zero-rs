//! The system records of partition 0 on a single node: written through
//! the runtime, answered once durable, handed to the one taker of the feed
//! after the whole set, and read back from the log at the next start.

use std::time::Duration;

use zero_rs_runtime::{DirStorage, Runtime, SystemEvent, SystemFeed};
use zr_core::{Lsn, RefusalCode, Timestamp};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Command, Ledger};

const LONG: Duration = Duration::from_secs(20);
const FOREVER: Timestamp = Timestamp(u64::MAX);

fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn start(disk: &SimDisk, partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .partitions(partitions)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .unwrap()
}

/// The events the feed hands out until `done` says it has them all, with
/// the freshness last told.
fn events_until(
    feed: &mut SystemFeed,
    mut done: impl FnMut(&[SystemEvent]) -> bool,
) -> (u64, Vec<SystemEvent>) {
    let deadline = std::time::Instant::now() + LONG;
    let mut all = Vec::new();
    let mut fresh = 0;
    while !done(&all) {
        assert!(
            std::time::Instant::now() < deadline,
            "the feed handed out only {all:?}"
        );
        let (until, events) = feed.next(Duration::from_millis(50));
        fresh = until;
        all.extend(events);
    }
    (fresh, all)
}

fn key(n: u8) -> Vec<u8> {
    vec![n; 16]
}

/// The one event, a set: its position and its entries.
fn set(events: &[SystemEvent]) -> (Lsn, Vec<(u8, Vec<u8>, Timestamp)>) {
    match events {
        [SystemEvent::Set { through, entries }] => (*through, entries.clone()),
        other => panic!("expected the set alone, got {other:?}"),
    }
}

#[test]
fn a_system_record_is_answered_once_durable_and_fed_after_the_whole_set() {
    let disk = disk();
    let runtime = start(&disk, 2);
    let system = runtime.system();
    let mut feed = system.feed().expect("the feed is free");
    // The whole set comes first, empty here, and with it a single node is
    // fresh for good: every record is written through it.
    let (fresh, events) = events_until(&mut feed, |e| !e.is_empty());
    assert_eq!(set(&events).1, Vec::new());
    assert_eq!(fresh, u64::MAX);
    let lsn = system
        .write(1, vec![(key(1), FOREVER), (key(2), FOREVER)], LONG)
        .unwrap();
    let (_, events) = events_until(&mut feed, |e| !e.is_empty());
    let [SystemEvent::Applied(applied)] = &events[..] else {
        panic!("expected the record, got {events:?}");
    };
    assert_eq!(applied.lsn, lsn);
    assert_eq!(applied.kind, 1);
    assert_eq!(applied.entries, vec![(key(1), FOREVER), (key(2), FOREVER)]);
    // An entry with end zero removes its key.
    system.write(1, vec![(key(1), Timestamp(0))], LONG).unwrap();
    let (_, events) = events_until(&mut feed, |e| !e.is_empty());
    let [SystemEvent::Applied(applied)] = &events[..] else {
        panic!("expected the record, got {events:?}");
    };
    assert_eq!(applied.entries, vec![(key(1), Timestamp(0))]);
    // The application's requests go on beside them.
    runtime
        .handle()
        .command("alice", Command::Deposit(3))
        .wait();
    runtime.shutdown();
}

#[test]
fn the_feed_has_one_taker_and_the_next_one_is_handed_the_whole_set() {
    let disk = disk();
    let runtime = start(&disk, 1);
    let system = runtime.system();
    let written = system.write(2, vec![(key(7), FOREVER)], LONG).unwrap();
    let feed = system.feed().expect("the feed is free");
    assert!(system.feed().is_none(), "a second taker");
    drop(feed);
    let mut feed = system.feed().expect("the feed was given back");
    let (fresh, events) = events_until(&mut feed, |e| !e.is_empty());
    let (through, entries) = set(&events);
    assert_eq!(entries, vec![(2, key(7), FOREVER)]);
    assert!(
        through >= written,
        "a set as of {through:?} holds the record at {written:?}"
    );
    assert_eq!(fresh, u64::MAX);
    runtime.shutdown();
}

#[test]
fn a_restart_hands_the_feed_the_entries_its_log_holds() {
    let disk = disk();
    let runtime = start(&disk, 2);
    let system = runtime.system();
    system
        .write(1, vec![(key(1), FOREVER), (key(2), FOREVER)], LONG)
        .unwrap();
    system.write(1, vec![(key(2), Timestamp(0))], LONG).unwrap();
    let last = system.write(2, vec![(key(9), FOREVER)], LONG).unwrap();
    runtime.shutdown();
    let runtime = start(&disk, 2);
    let mut feed = runtime.system().feed().unwrap();
    let (fresh, events) = events_until(&mut feed, |e| !e.is_empty());
    let (through, entries) = set(&events);
    assert_eq!(entries, vec![(1, key(1), FOREVER), (2, key(9), FOREVER)]);
    assert!(
        through >= last,
        "a set as of {through:?} holds the record at {last:?}"
    );
    assert_eq!(fresh, u64::MAX);
    runtime.shutdown();
}

#[test]
fn an_entry_whose_end_has_passed_is_not_handed_out_after_the_next_record_of_its_kind() {
    let disk = disk();
    let runtime = start(&disk, 1);
    let system = runtime.system();
    // Ends a moment from now on the wall clock the engine stamps with.
    let soon = Timestamp(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
            + 20_000_000,
    );
    system.write(1, vec![(key(1), soon)], LONG).unwrap();
    std::thread::sleep(Duration::from_millis(40));
    system.write(1, vec![(key(2), FOREVER)], LONG).unwrap();
    runtime.shutdown();
    let runtime = start(&disk, 1);
    let mut feed = runtime.system().feed().unwrap();
    let (_, events) = events_until(&mut feed, |e| !e.is_empty());
    assert_eq!(set(&events).1, vec![(1, key(2), FOREVER)]);
    runtime.shutdown();
}

#[test]
fn a_record_that_is_not_one_or_would_hold_too_many_is_refused_and_nothing_is_written() {
    let disk = disk();
    let runtime = start(&disk, 1);
    let system = runtime.system();
    let refused = system.write(0, vec![(key(1), FOREVER)], LONG).unwrap_err();
    assert_eq!(refused.code, RefusalCode::BadMessage, "{refused}");
    let refused = system.write(1, Vec::new(), LONG).unwrap_err();
    assert_eq!(refused.code, RefusalCode::BadMessage, "{refused}");
    // Up to the bound in records of a size the log takes, then one more.
    let max = zr_engine::SYSTEM_ENTRIES_MAX;
    let mut n = 0u32;
    while (n as usize) < max {
        let entries = (0..128u32)
            .take(max - n as usize)
            .map(|i| ((n + i).to_le_bytes().to_vec(), FOREVER))
            .collect::<Vec<_>>();
        n += entries.len() as u32;
        system.write(1, entries, LONG).unwrap();
    }
    let refused = system
        .write(1, vec![(u32::MAX.to_le_bytes().to_vec(), FOREVER)], LONG)
        .unwrap_err();
    assert_eq!(refused.code, RefusalCode::TooLarge, "{refused}");
    // Another kind has a bound of its own, and a key held already adds
    // nothing.
    system.write(2, vec![(key(1), FOREVER)], LONG).unwrap();
    system
        .write(1, vec![(0u32.to_le_bytes().to_vec(), FOREVER)], LONG)
        .unwrap();
    runtime.shutdown();
}

#[test]
fn a_write_once_the_runtime_has_shut_down_is_refused_at_once() {
    let disk = disk();
    let runtime = start(&disk, 1);
    let system = runtime.system();
    runtime.shutdown();
    let refused = system.write(1, vec![(key(1), FOREVER)], LONG).unwrap_err();
    assert_eq!(refused.code, RefusalCode::ShuttingDown, "{refused}");
}
