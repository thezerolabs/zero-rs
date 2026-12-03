//! Crashes, failed writes and syncs, and damage, against the front of the
//! view store larger than memory on a simulated disk, over a store behind
//! it that is kept in memory.

use std::sync::Arc;

use zero_rs_store::dview::{DiskViewConfig, DiskViewStore, MemBackDisk};
use zr_core::{Lsn, StoreError, ViewBatch, ViewReader, ViewStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};
use zr_wal::batch::BATCH_HEADER;

/// The view's directory on the simulated disk, and its journal's.
const DIR: &str = "view";
const JOURNAL: &str = "view/journal";
/// The names of the journal's first two segments.
const SEGMENT_1: &str = "00000000000000000001.jseg";
const SEGMENT_2: &str = "00000000000000000002.jseg";
/// The name of the mark of damage in the view's directory.
const MARK: &str = "DAMAGE";
const UNIT: u64 = 4096;

fn open(disk: &SimDisk, back: &MemBackDisk, config: &DiskViewConfig) -> DiskViewStore {
    DiskViewStore::open(disk.dir(DIR), config.clone(), back)
        .unwrap_or_else(|e| panic!("opening failed: {e}"))
}

/// Settings under which nothing is handed to the store behind, so that
/// every commit is in the journal alone, in segments of 19 units: the
/// header, and a mark and a record of one unit for each of nine commits.
fn journal_only() -> DiskViewConfig {
    DiskViewConfig {
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * UNIT,
        ..DiskViewConfig::default()
    }
}

fn key(n: u64) -> Vec<u8> {
    format!("key/{n:03}").into_bytes()
}

fn value(n: u64) -> Vec<u8> {
    vec![n as u8; 40]
}

/// The batch of commit `n` of a test that counts its commits: one entry,
/// whose record takes one unit of the journal.
fn entry(n: u64) -> ViewBatch {
    let mut batch = ViewBatch::new();
    batch.put(key(n), value(n));
    batch
}

/// Checks that `store` holds the entry of every commit up to `last`.
fn holds_through(store: &DiskViewStore, last: u64, what: &str) {
    for n in 1..=last {
        match store.get(&key(n)) {
            Ok(Some(found)) => assert!(
                found == value(n),
                "{what}: commit {n} of {last} reads as something else"
            ),
            Ok(None) => panic!("{what}: commit {n} of {last} is gone"),
            Err(e) => panic!("{what}: commit {n} of {last} cannot be read: {e}"),
        }
    }
}

/// The ways a crash treats what was not synced.
fn crashes() -> Vec<(&'static str, Faults)> {
    let lose = Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    };
    let tear = Faults {
        crash_tear: (1, 1),
        crash_tear_block: (1, 1),
        crash_scramble: (1, 1),
        ..lose.clone()
    };
    vec![
        ("losing", lose),
        ("tearing in blocks", tear),
        (
            "keeping",
            Faults {
                crash_keep: (1, 1),
                ..Faults::default()
            },
        ),
        (
            "a mix",
            Faults {
                crash_tear_block: (1, 2),
                crash_scramble: (1, 2),
                ..Faults::default()
            },
        ),
    ]
}

#[test]
fn a_commit_whose_sync_failed_is_durable_once_an_open_has_shown_it() {
    let config = journal_only();
    for (kind, (name, faults)) in crashes().into_iter().enumerate() {
        for seed in 0..8u64 {
            let what = format!("crashes {name}, seed {seed}");
            let disk = SimDisk::new(100 + seed * 16 + kind as u64, SimClock::new(0));
            disk.set_faults(faults.clone());
            disk.record_rewrites();
            let back = MemBackDisk::new();
            let mut store = open(&disk, &back, &config);
            let acked = 1 + seed % 4;
            for n in 1..=acked {
                store.commit(&entry(n), Lsn(n)).expect("commit");
            }

            // The sync of the next commit fails. Its record is whole in
            // the cache, and what the disk holds of it only a crash of the
            // machine will show.
            let failed = acked + 1;
            disk.fail_next_syncs_in(JOURNAL, 1);
            match store.commit(&entry(failed), Lsn(failed)) {
                Err(StoreError::Io(_)) => {}
                other => panic!("{what}: a commit whose sync failed returned {other:?}"),
            }
            assert!(store.is_failed(), "{what}");
            assert_eq!(store.checkpoint(), Lsn(acked), "{what}");
            // The process dies and the machine stays up, its cache with it.
            disk.crash_process();
            drop(store);

            let mut store = open(&disk, &back, &config);
            assert_eq!(
                store.checkpoint(),
                Lsn(failed),
                "{what}: the record was whole in the cache, and the open reads it"
            );
            let next = failed + 1;
            store
                .commit(&entry(next), Lsn(next))
                .unwrap_or_else(|e| panic!("{what}: the commit after the open failed: {e}"));
            drop(store);

            // Now the machine goes down and takes what was never synced.
            // Commit `failed` was shown by an open and commit `next` was
            // acknowledged on top of it: both are there, with all before.
            disk.crash();
            let store = open(&disk, &back, &config);
            holds_through(&store, next, &what);
            assert_eq!(store.checkpoint(), Lsn(next), "{what}");
            assert_eq!(store.damage(), None, "{what}");
            assert_eq!(disk.take_rewrites(), [], "{what}");
        }
    }
}

#[test]
fn a_commit_that_filled_its_segment_unsynced_is_durable_before_the_next_goes_to_another_segment() {
    // Nine commits of one unit each fill a segment of 19 units.
    const FILLS: u64 = 9;
    let config = journal_only();
    // The steps the open and the first eight commits take, from a disk of
    // its own.
    let before = {
        let disk = SimDisk::new(7, SimClock::new(0));
        let back = MemBackDisk::new();
        let steps = IoSteps::new();
        let mut store =
            DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back).expect("open");
        for n in 1..FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
        }
        let before = steps.count();
        store.commit(&entry(FILLS), Lsn(FILLS)).expect("commit");
        let trace = steps.trace();
        assert_eq!(
            trace[before as usize..before as usize + 2],
            [StepKind::Write, StepKind::FileSync],
            "the ninth commit is one write and one sync"
        );
        before
    };
    for (name, faults) in crashes() {
        let what = format!("crashes {name}");
        let disk = SimDisk::new(7, SimClock::new(0));
        disk.set_faults(faults);
        disk.record_rewrites();
        let back = MemBackDisk::new();
        // The process dies between the write of the ninth commit and its
        // sync.
        let dying = disk.clone();
        let steps = IoSteps::crash_at(before + 2, move || dying.crash_process());
        let mut store =
            DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back).expect("open");
        for n in 1..FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
        }
        assert!(store.commit(&entry(FILLS), Lsn(FILLS)).is_err(), "{what}");
        assert!(steps.crashed(), "{what}");
        drop(store);

        // The machine stayed up: the record is whole in its cache, and an
        // open reads it.
        let mut store = open(&disk, &back, &config);
        assert_eq!(store.checkpoint(), Lsn(FILLS), "{what}");
        // The segment is full. The next commit goes to the next one, and
        // its sync says nothing of the segment before.
        store
            .commit(&entry(FILLS + 1), Lsn(FILLS + 1))
            .unwrap_or_else(|e| panic!("{what}: the commit after the open failed: {e}"));
        drop(store);
        disk.crash();
        let store = open(&disk, &back, &config);
        holds_through(&store, FILLS + 1, &what);
        assert_eq!(store.checkpoint(), Lsn(FILLS + 1), "{what}");
        assert_eq!(store.damage(), None, "{what}");
        assert_eq!(disk.take_rewrites(), [], "{what}");
    }
}

#[test]
fn an_open_whose_sync_fails_while_it_writes_the_last_record_again_loses_nothing() {
    const ACKED: u64 = 4;
    let config = journal_only();
    // Four commits and a fifth whose sync fails; then the process dies,
    // with the fifth whole in the cache.
    let build = |faults: &Faults| {
        let disk = SimDisk::new(11, SimClock::new(0));
        disk.set_faults(faults.clone());
        disk.record_rewrites();
        let back = MemBackDisk::new();
        let mut store = open(&disk, &back, &config);
        for n in 1..=ACKED {
            store.commit(&entry(n), Lsn(n)).expect("commit");
        }
        disk.fail_next_syncs_in(JOURNAL, 1);
        assert!(store.commit(&entry(ACKED + 1), Lsn(ACKED + 1)).is_err());
        disk.crash_process();
        drop(store);
        (disk, back)
    };
    for (name, faults) in crashes() {
        // The syncs of the open that follows, from a disk of its own: of
        // the copy of the last record, and then of the mark that vouches
        // for it.
        let syncs: Vec<u64> = {
            let (disk, back) = build(&faults);
            let steps = IoSteps::new();
            let store = DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back)
                .expect("open");
            assert_eq!(store.checkpoint(), Lsn(ACKED + 1));
            let trace = steps.trace();
            let syncs = trace.iter().enumerate();
            syncs
                .filter(|(_, kind)| **kind == StepKind::FileSync)
                .map(|(index, _)| index as u64 + 1)
                .collect()
        };
        assert!(
            syncs.len() >= 2,
            "crashes {name}: an open that writes the last record again syncs twice: {syncs:?}"
        );
        for (which, at) in syncs.iter().take(2).enumerate() {
            for crash_at_once in [false, true] {
                let what = format!(
                    "crashes {name}, sync {} of the open fails, a crash at once: {crash_at_once}",
                    which + 1
                );
                let (disk, back) = build(&faults);
                let failing = disk.clone();
                let steps = IoSteps::call_at(*at, move || failing.fail_next_syncs(1));
                match DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back) {
                    Err(StoreError::Io(_)) => {}
                    Err(e) => panic!("{what}: {e}"),
                    Ok(_) => panic!("{what}: the open went on after a sync of its own failed"),
                }
                assert_eq!(disk.stats().failed_syncs, 2, "{what}");

                let mut last = ACKED + 1;
                if crash_at_once {
                    // No open has shown the fifth commit: it may be there
                    // after the crash, whole, or not.
                    disk.crash();
                    let store = open(&disk, &back, &config);
                    assert_eq!(store.damage(), None, "{what}");
                    last = store.checkpoint().0;
                    assert!(last == ACKED || last == ACKED + 1, "{what}: {last}");
                }
                let mut store = open(&disk, &back, &config);
                assert_eq!(store.damage(), None, "{what}");
                assert_eq!(store.checkpoint(), Lsn(last), "{what}");
                holds_through(&store, last, &what);
                store
                    .commit(&entry(last + 1), Lsn(last + 1))
                    .unwrap_or_else(|e| panic!("{what}: the commit after the open failed: {e}"));
                drop(store);
                disk.crash();
                let store = open(&disk, &back, &config);
                assert_eq!(store.damage(), None, "{what}");
                holds_through(&store, last + 1, &what);
                assert_eq!(store.checkpoint(), Lsn(last + 1), "{what}");
                assert_eq!(disk.take_rewrites(), [], "{what}");
            }
        }
    }
}

#[test]
fn a_second_crash_at_any_step_of_the_open_after_a_crash_that_tore_the_last_record_loses_nothing() {
    let config = journal_only();
    let mut whole = 0;
    let mut gone = 0;
    let mut wrote = 0;
    for (kind, (name, faults)) in crashes().into_iter().enumerate() {
        for seed in 0..6u64 {
            let acked = 4 + seed % 4;
            // The last record takes one unit, or three.
            let last_value = vec![0xa5u8; if seed % 2 == 1 { 9000 } else { 40 }];
            // `acked` commits, one more whose sync fails, and a crash of
            // the machine: of the last record the disk holds all, a part
            // or nothing.
            let build = || {
                let disk = SimDisk::new(200 + seed * 16 + kind as u64, SimClock::new(0));
                disk.set_faults(faults.clone());
                disk.record_rewrites();
                let back = MemBackDisk::new();
                let mut store = open(&disk, &back, &config);
                for n in 1..=acked {
                    store.commit(&entry(n), Lsn(n)).expect("commit");
                }
                let mut batch = ViewBatch::new();
                batch.put(key(acked + 1), last_value.clone());
                disk.fail_next_syncs_in(JOURNAL, 1);
                assert!(store.commit(&batch, Lsn(acked + 1)).is_err());
                disk.crash();
                drop(store);
                (disk, back)
            };
            // The steps of the open that follows, from a disk of its own.
            let total = {
                let (disk, back) = build();
                let steps = IoSteps::new();
                let store = DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back)
                    .expect("open");
                assert_eq!(store.damage(), None);
                if store.checkpoint() == Lsn(acked + 1) {
                    whole += 1;
                } else {
                    gone += 1;
                }
                if steps.trace().contains(&StepKind::Write) {
                    wrote += 1;
                }
                steps.count()
            };
            for step in 1..=total {
                let what = format!(
                    "crashes {name}, seed {seed}, a second crash at step {step} of {total} of \
                     the open"
                );
                let (disk, back) = build();
                let crash = disk.clone();
                let steps = IoSteps::crash_at(step, move || crash.crash());
                let shown = DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back)
                    .ok()
                    .map(|store| store.checkpoint());
                assert!(steps.crashed(), "{what}");

                let mut store = open(&disk, &back, &config);
                assert_eq!(store.damage(), None, "{what}");
                holds_through(&store, acked, &what);
                // The last record is there whole, or not at all.
                let last = store.checkpoint().0;
                let found = store.get(&key(acked + 1));
                match found.unwrap_or_else(|e| panic!("{what}: {e}")) {
                    Some(found) => {
                        assert!(found == last_value, "{what}: the last record reads torn");
                        assert_eq!(last, acked + 1, "{what}");
                    }
                    None => assert_eq!(last, acked, "{what}"),
                }
                if let Some(shown) = shown {
                    assert!(
                        Lsn(last) >= shown,
                        "{what}: an open showed position {shown} and the view is now at {last}"
                    );
                }

                // The store goes on, and what it acknowledges then stays.
                store
                    .commit(&entry(last + 1), Lsn(last + 1))
                    .unwrap_or_else(|e| panic!("{what}: the commit after both crashes: {e}"));
                drop(store);
                disk.crash();
                let store = open(&disk, &back, &config);
                assert_eq!(store.damage(), None, "{what}");
                assert_eq!(store.checkpoint(), Lsn(last + 1), "{what}");
                holds_through(&store, acked, &what);
                assert_eq!(
                    store.get(&key(last + 1)).expect("get"),
                    Some(value(last + 1)),
                    "{what}"
                );
                if last == acked + 1 {
                    assert!(
                        store.get(&key(last)).expect("get") == Some(last_value.clone()),
                        "{what}: the last record was shown and is gone"
                    );
                }
                // No unit that held anything was written a second time.
                assert_eq!(disk.take_rewrites(), [], "{what}");
            }
        }
    }
    assert!(
        whole > 0 && gone > 0,
        "the first crash should sometimes leave the last record whole ({whole}) and sometimes \
         not ({gone})"
    );
    assert!(wrote > 0, "no open wrote the last record again");
}

/// Settings under which the table is handed to the store behind at every
/// commit, which holds it by the time the commit returns, with the journal
/// in segments of 19 units as under [`journal_only`].
fn handing_on() -> DiskViewConfig {
    DiskViewConfig {
        table_bytes: 1 << 10,
        scan_page_bytes: 256,
        ..journal_only()
    }
}

/// How a commit that does not come back ends.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Death {
    /// The process dies between the commit's write and its sync.
    BeforeTheSync,
    /// The commit's sync fails.
    FailedSync,
    /// The commit's write fails part of the way through.
    FailedWrite,
}

#[test]
fn an_open_that_lets_go_of_a_segment_can_crash_at_any_step_and_the_view_is_not_damaged() {
    // Nine commits of one unit each fill a segment of 19 units, and the
    // store behind holds each of them when it returns.
    const FILLS: u64 = 9;
    let config = handing_on();
    let after_header = |disk: &SimDisk| {
        let second = disk.read_file(JOURNAL, SEGMENT_2).expect("segment 2");
        second[UNIT as usize..].iter().any(|byte| *byte != 0)
    };
    // The steps the open and the nine commits take, from a disk of its
    // own. The tenth commit is one write and one sync, in the second
    // segment, which was made ahead.
    let before = {
        let disk = SimDisk::new(7, SimClock::new(0));
        let back = MemBackDisk::new();
        let steps = IoSteps::new();
        let mut store =
            DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back).expect("open");
        for n in 1..=FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
        }
        assert_eq!(back.position(), Lsn(FILLS));
        assert!(!after_header(&disk));
        let before = steps.count();
        store
            .commit(&entry(FILLS + 1), Lsn(FILLS + 1))
            .expect("commit");
        assert_eq!(
            steps.trace()[before as usize..before as usize + 2],
            [StepKind::Write, StepKind::FileSync],
            "the tenth commit is one write and one sync"
        );
        assert!(after_header(&disk));
        before
    };
    // Nine commits, and a tenth that goes on to the second segment and
    // does not come back. The process dies and the machine stays up: what
    // the commit left of its record is in the cache, and the store behind
    // holds every commit before it.
    let build = |seed: u64, faults: &Faults, death: Death| {
        let disk = SimDisk::new(seed, SimClock::new(0));
        disk.set_faults(faults.clone());
        disk.record_rewrites();
        let back = MemBackDisk::new();
        let hook = disk.clone();
        let steps = match death {
            Death::BeforeTheSync => IoSteps::crash_at(before + 2, move || hook.crash_process()),
            Death::FailedSync => IoSteps::call_at(before + 2, move || hook.fail_next_syncs(1)),
            Death::FailedWrite => IoSteps::call_at(before + 1, move || hook.fail_next_writes(1)),
        };
        let mut store =
            DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back).expect("open");
        for n in 1..=FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
        }
        assert!(store.commit(&entry(FILLS + 1), Lsn(FILLS + 1)).is_err());
        assert_eq!(back.position(), Lsn(FILLS));
        if death != Death::BeforeTheSync {
            disk.crash_process();
        }
        drop(store);
        (disk, back)
    };
    let mut parts = 0;
    for (kind, (name, faults)) in crashes().into_iter().enumerate() {
        for death in [Death::BeforeTheSync, Death::FailedSync, Death::FailedWrite] {
            for seed in 0..3u64 {
                let seed = 500 + kind as u64 * 100 + death as u64 * 10 + seed;
                // The open that follows, from a disk of its own.
                let total = {
                    let what = format!("crashes {name}, seed {seed}, {death:?}");
                    let (disk, back) = build(seed, &faults, death);
                    let left = after_header(&disk);
                    let steps = IoSteps::new();
                    let store =
                        DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back)
                            .unwrap_or_else(|e| panic!("{what}: {e}"));
                    assert_eq!(store.damage(), None, "{what}");
                    let shown = store.checkpoint().0;
                    if death == Death::FailedWrite {
                        assert!(shown == FILLS || shown == FILLS + 1, "{what}: {shown}");
                        parts += u32::from(left && shown == FILLS);
                    } else {
                        // The record is whole in the cache.
                        assert_eq!(shown, FILLS + 1, "{what}");
                    }
                    // The store behind holds all that the first segment
                    // holds: it goes, once the second holds anything.
                    let files = disk.dir(JOURNAL).list().expect("list");
                    assert_eq!(
                        files.iter().any(|file| file.as_str() == SEGMENT_1),
                        !left,
                        "{what}: the journal holds {files:?}"
                    );
                    steps.count()
                };
                // A crash of the machine at each step of that open, and
                // one after it.
                for step in 1..=total + 1 {
                    let what = format!(
                        "crashes {name}, seed {seed}, {death:?}, a crash at step {step} of \
                         {total} of the open"
                    );
                    let (disk, back) = build(seed, &faults, death);
                    let shown = if step <= total {
                        let crash = disk.clone();
                        let steps = IoSteps::crash_at(step, move || crash.crash());
                        let opened =
                            DiskViewStore::open(steps.wrap(disk.dir(DIR)), config.clone(), &back);
                        assert!(steps.crashed(), "{what}");
                        opened.ok().map(|store| store.checkpoint())
                    } else {
                        let shown = open(&disk, &back, &config).checkpoint();
                        disk.crash();
                        Some(shown)
                    };

                    let mut store = open(&disk, &back, &config);
                    assert_eq!(store.damage(), None, "{what}");
                    // The tenth commit is there whole, or not at all.
                    let last = store.checkpoint().0;
                    assert!(last == FILLS || last == FILLS + 1, "{what}: {last}");
                    holds_through(&store, last, &what);
                    let tenth = store.get(&key(FILLS + 1));
                    let tenth = tenth.unwrap_or_else(|e| panic!("{what}: {e}"));
                    assert_eq!(tenth.is_some(), last == FILLS + 1, "{what}");
                    if let Some(shown) = shown {
                        assert!(
                            Lsn(last) >= shown,
                            "{what}: an open showed position {shown} and the view is now at {last}"
                        );
                    }

                    // The store goes on, and what it acknowledges stays.
                    store
                        .commit(&entry(last + 1), Lsn(last + 1))
                        .unwrap_or_else(|e| panic!("{what}: the commit after the crash: {e}"));
                    drop(store);
                    disk.crash();
                    let store = open(&disk, &back, &config);
                    assert_eq!(store.damage(), None, "{what}");
                    assert_eq!(store.checkpoint(), Lsn(last + 1), "{what}");
                    holds_through(&store, last + 1, &what);
                    assert_eq!(disk.take_rewrites(), [], "{what}");
                }
            }
        }
    }
    assert!(parts > 0, "no failed write left a part of its record");
}

#[test]
fn a_store_behind_that_fails_while_it_takes_a_table_stops_the_store_and_loses_nothing() {
    for kept in [false, true] {
        let what = format!("the table reached the disk all the same: {kept}");
        let disk = SimDisk::new(50 + u64::from(kept), SimClock::new(0));
        let back = MemBackDisk::new();
        let config = orders();
        let mut store = filled(&disk, &back, 3);
        back.fail_next_step(kept);
        // The commit is durable in the journal before the store behind is
        // asked for anything: it is acknowledged, and the store stops.
        store
            .commit(&entry(4), Lsn(4))
            .unwrap_or_else(|e| panic!("{what}: a commit that was durable failed: {e}"));
        assert!(store.is_failed(), "{what}");
        assert_eq!(store.damage(), None, "{what}");
        match store.commit(&entry(5), Lsn(5)) {
            Err(StoreError::Io(_)) => {}
            other => panic!("{what}: a commit to a stopped store returned {other:?}"),
        }
        // Reads go on, with everything acknowledged.
        holds_through(&store, 4, &what);
        assert_eq!(store.checkpoint(), Lsn(4), "{what}");
        assert_eq!(store.get(&key(5)).expect("get"), None, "{what}");
        assert_eq!(back.position(), Lsn(if kept { 4 } else { 3 }), "{what}");

        disk.crash();
        drop(store);
        let mut store = open(&disk, &back, &config);
        assert!(!store.is_failed(), "{what}");
        holds_through(&store, 4, &what);
        assert_eq!(store.checkpoint(), Lsn(4), "{what}");
        store
            .commit(&entry(5), Lsn(5))
            .unwrap_or_else(|e| panic!("{what}: the store did not go on once opened again: {e}"));
        assert_eq!(back.position(), Lsn(5), "{what}");
        drop(store);
        disk.crash();
        let store = open(&disk, &back, &config);
        holds_through(&store, 5, &what);
        assert_eq!(store.checkpoint(), Lsn(5), "{what}");
    }
}

/// Settings of a view an error can call by its names, under which the
/// table is handed to the store behind at every commit.
fn orders() -> DiskViewConfig {
    DiskViewConfig {
        partition: 3,
        projection: "orders".into(),
        table_bytes: 1 << 10,
        scan_page_bytes: 256,
        ..journal_only()
    }
}

/// A store over a view of `count` entries, each of them held by the store
/// behind.
fn filled(disk: &SimDisk, back: &MemBackDisk, count: u64) -> DiskViewStore {
    let mut store = open(disk, back, &orders());
    for n in 1..=count {
        store.commit(&entry(n), Lsn(n)).expect("commit");
    }
    assert_eq!(back.position(), Lsn(count));
    store
}

/// The text of the damage a call told of.
fn told<T: std::fmt::Debug>(result: Result<T, StoreError>, call: &str) -> String {
    match result {
        Err(StoreError::Corrupt(text)) => text,
        other => panic!("{call} that meets damage returned {other:?}"),
    }
}

/// Checks that every call of `store` but the one for its checkpoint is
/// refused with `text`.
fn refuses_everything(store: &mut DiskViewStore, text: &str, what: &str) {
    let refused = |result: Result<(), StoreError>, call: &str| match result {
        Err(StoreError::Corrupt(told)) => assert_eq!(told, text, "{what}: {call}"),
        Err(e) => panic!("{what}: {call} on a damaged view failed with {e}"),
        Ok(()) => panic!("{what}: {call} on a damaged view was answered"),
    };
    let checkpoint = store.checkpoint();
    refused(store.commit(&entry(900), Lsn(checkpoint.0 + 1)), "a commit");
    refused(
        store.commit(&ViewBatch::new(), checkpoint),
        "a commit of nothing",
    );
    refused(store.get(&key(1)).map(|_| ()), "a lookup");
    refused(store.scan(b"", &mut |_, _| true), "a scan");
    refused(store.check().map(|_| ()), "a check");
    let elsewhere = SimDisk::new(1, SimClock::new(0));
    refused(
        store.backup(&*elsewhere.dir("backup")).map(|_| ()),
        "a backup",
    );
    let reader: Arc<dyn ViewReader> = store.reader().expect("a reader");
    refused(reader.get(&key(1)).map(|_| ()), "a reader's lookup");
    refused(reader.scan(b"", &mut |_, _| true), "a reader's scan");
    assert_eq!(reader.checkpoint(), checkpoint, "{what}");
    assert_eq!(store.checkpoint(), checkpoint, "{what}");
}

/// What holds once `store` has told of damage with `text`: the mark is
/// durable, every call is refused with that text, and after a crash an open
/// gives a store that refuses with it too.
fn marked_and_refused(
    disk: &SimDisk,
    back: &MemBackDisk,
    config: &DiskViewConfig,
    mut store: DiskViewStore,
    text: &str,
    what: &str,
) {
    let names = disk.durable_names(DIR);
    assert!(
        names.iter().any(|name| name == MARK),
        "{what}: the damage was told and no mark of it is durable in the view's directory, \
         which holds {names:?}"
    );
    assert!(
        text.starts_with("the view \"orders\" of partition 3 is damaged: "),
        "{what}: {text}"
    );
    assert!(text.contains(" UTC, with the view at position "), "{text}");
    assert!(
        text.ends_with(
            "it is recorded in the file DAMAGE of the view's directory, and repair is the \
             operator's"
        ),
        "{what}: {text}"
    );
    let checkpoint = store.checkpoint();
    assert_eq!(store.damage().as_deref(), Some(text), "{what}");
    refuses_everything(&mut store, text, what);
    assert!(!store.is_failed(), "{what}");
    assert_eq!(store.stats().findings, 1, "{what}");

    // A crash just after, one that takes all that was not synced: the
    // mark was durable, the file and its name, before the error was
    // returned.
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    disk.crash();
    drop(store);
    let mut store = DiskViewStore::open(disk.dir(DIR), config.clone(), back)
        .unwrap_or_else(|e| panic!("{what}: a view that is marked did not open: {e}"));
    assert_eq!(
        store.damage().as_deref(),
        Some(text),
        "{what}: after a crash"
    );
    assert_eq!(store.checkpoint(), checkpoint, "{what}: after a crash");
    refuses_everything(&mut store, text, what);
    assert_eq!(store.stats().findings, 1, "{what}: after a crash");
    assert!(disk.dir(DIR).exists(MARK).expect("exists"), "{what}");
}

#[test]
fn damage_a_lookup_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash() {
    let disk = SimDisk::new(61, SimClock::new(0));
    let back = MemBackDisk::new();
    let store = filled(&disk, &back, 8);
    back.spoil(&key(5));
    // What is not damaged is read as before.
    assert_eq!(store.get(&key(4)).expect("get"), Some(value(4)));
    let text = told(store.get(&key(5)), "a lookup");
    for part in [
        "a lookup found it in file 1 at unit 4 ",
        "(changes from position 0 to 8; checksum ",
        "with the view at position 8;",
    ] {
        assert!(text.contains(part), "{text}");
    }
    marked_and_refused(&disk, &back, &orders(), store, &text, "a lookup");
}

#[test]
fn damage_a_scan_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash() {
    let disk = SimDisk::new(62, SimClock::new(0));
    let back = MemBackDisk::new();
    let store = filled(&disk, &back, 8);
    back.spoil(&key(7));
    let mut visited = Vec::new();
    let scanned = store.scan(b"key/", &mut |key, _| {
        visited.push(key.to_vec());
        true
    });
    let text = told(scanned, "a scan");
    assert!(
        text.contains("a scan found it in file 1 at unit 6 "),
        "{text}"
    );
    // The pages before the damage were visited; nothing at it or past it
    // was.
    assert!(!visited.is_empty(), "the scan visited nothing");
    assert!(
        visited.iter().all(|found| *found < key(7)),
        "the scan went on past the damage: {visited:?}"
    );
    marked_and_refused(&disk, &back, &orders(), store, &text, "a scan");
}

#[test]
fn damage_a_check_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash() {
    let disk = SimDisk::new(63, SimClock::new(0));
    let back = MemBackDisk::new();
    let store = filled(&disk, &back, 8);
    assert_eq!(store.check().expect("check"), Lsn(8));
    back.spoil(&key(2));
    let text = told(store.check(), "a check");
    assert!(
        text.contains("a check found it in file 1 at unit 1 "),
        "{text}"
    );
    marked_and_refused(&disk, &back, &orders(), store, &text, "a check");
}

#[test]
fn damage_the_store_behind_finds_at_its_work_is_marked_and_the_durable_commit_is_acknowledged() {
    let disk = SimDisk::new(64, SimClock::new(0));
    let back = MemBackDisk::new();
    let mut store = filled(&disk, &back, 8);
    back.spoil(&key(5));
    // The commit is durable in the journal before the store behind is
    // asked for anything: it is acknowledged, and every call after it is
    // refused.
    store
        .commit(&entry(9), Lsn(9))
        .expect("a commit that was durable before the damage was found");
    let text = store
        .damage()
        .expect("the store behind found damage at its work, and the store knows of none");
    for part in [
        "the work of the store behind the journal found it in file 1 at unit 4 ",
        "with the view at position 9;",
    ] {
        assert!(text.contains(part), "{text}");
    }
    marked_and_refused(&disk, &back, &orders(), store, &text, "the store behind");
}

#[test]
fn damage_an_open_finds_in_the_store_behind_is_marked_and_the_open_gives_a_store_that_refuses() {
    let disk = SimDisk::new(65, SimClock::new(0));
    let back = MemBackDisk::new();
    drop(filled(&disk, &back, 8));
    back.spoil_open();
    let store = DiskViewStore::open(disk.dir(DIR), orders(), &back)
        .unwrap_or_else(|e| panic!("a view whose store behind is damaged did not open: {e}"));
    let text = store
        .damage()
        .expect("the store behind is damaged, and the store opened without a word of it");
    assert!(
        text.contains("the opening of the store behind the journal found it in file 0 at unit 0 "),
        "{text}"
    );
    // Nothing of the view was read: its position is not known.
    assert_eq!(store.checkpoint(), Lsn(0));
    marked_and_refused(&disk, &back, &orders(), store, &text, "an open");
}

#[test]
fn a_journal_record_that_fails_under_a_mark_is_marked_and_the_open_gives_a_store_that_refuses() {
    let disk = SimDisk::new(66, SimClock::new(0));
    let back = MemBackDisk::new();
    // Nothing is handed to the store behind: the six commits are in the
    // journal alone, record `k` in unit `2k` behind the mark in `2k - 1`.
    let config = DiskViewConfig {
        partition: 3,
        projection: "orders".into(),
        ..journal_only()
    };
    let mut store = open(&disk, &back, &config);
    for n in 1..=6 {
        store.commit(&entry(n), Lsn(n)).expect("commit");
    }
    drop(store);
    assert_eq!(back.position(), Lsn(0));
    // A bit of the third record flips. The mark written with the fourth
    // vouches for it: it was whole once, so this is no write cut short.
    let offset = 6 * UNIT + BATCH_HEADER as u64 + 9;
    assert!(disk.corrupt(JOURNAL, SEGMENT_1, offset, 0x10));

    let store = DiskViewStore::open(disk.dir(DIR), config.clone(), &back)
        .unwrap_or_else(|e| panic!("a view whose journal is damaged did not open: {e}"));
    let text = store.damage().expect(
        "a record fails under a mark that vouches for it, and the store opened without a word \
         of damage",
    );
    for part in [
        "the reading of the journal found it in segment 1 of the journal at unit 6 ",
        "with the view at position 2;",
    ] {
        assert!(text.contains(part), "{text}");
    }
    // The view stood at the last record before the damage.
    assert_eq!(store.checkpoint(), Lsn(2));
    marked_and_refused(&disk, &back, &config, store, &text, "a journal record");
}

#[test]
fn a_mark_that_cannot_be_written_stops_the_store_and_the_next_open_meets_the_damage_again() {
    let mut marked = 0;
    let mut met_again = 0;
    // The steps of the writing: the file made, written and synced, then
    // renamed, and the directory synced.
    for step in 0..5u64 {
        for (kind, (name, faults)) in crashes().into_iter().enumerate() {
            let what = format!("step {step} of the writing fails, crashes {name}");
            let disk = SimDisk::new(700 + step * 16 + kind as u64, SimClock::new(0));
            disk.set_faults(faults);
            let back = MemBackDisk::new();
            let mut store = filled(&disk, &back, 8);
            back.spoil(&key(5));
            match step {
                0 => disk.fail_next_creates_in(DIR, 1),
                1 => disk.fail_next_writes_in(DIR, 1),
                2 => disk.fail_next_syncs_in(DIR, 1),
                3 => disk.fail_next_renames_in(DIR, 1),
                _ => disk.fail_next_dir_syncs_in(DIR, 1),
            }
            let text = told(store.get(&key(5)), "a lookup");
            assert!(
                text.contains("a lookup found it in file 1 at unit 4 "),
                "{what}: {text}"
            );
            assert!(
                text.contains("it could not be recorded in the view's directory"),
                "{what}: {text}"
            );
            // The finding is kept for as long as the store lives, and the
            // writing is not tried again.
            assert!(store.is_failed(), "{what}");
            assert_eq!(store.damage().as_deref(), Some(&text[..]), "{what}");
            let written = disk.stats();
            refuses_everything(&mut store, &text, &what);
            assert_eq!(disk.stats(), written, "{what}: the store wrote again");

            disk.crash();
            drop(store);
            let mut store = DiskViewStore::open(disk.dir(DIR), orders(), &back)
                .unwrap_or_else(|e| panic!("{what}: the view did not open: {e}"));
            match store.damage() {
                // The mark reached the disk all the same, whole or cut
                // short, under one of its names.
                Some(found) => {
                    assert!(found.contains("damaged"), "{what}: {found}");
                    refuses_everything(&mut store, &found, &what);
                    marked += 1;
                }
                // Nothing of the mark is left: the same read meets the
                // same damage, and this time it is recorded.
                None => {
                    let again = told(store.get(&key(5)), "a lookup");
                    assert!(
                        again.contains("a lookup found it in file 1 at unit 4 "),
                        "{what}: {again}"
                    );
                    assert!(
                        again.contains("it is recorded in the file DAMAGE"),
                        "{what}: {again}"
                    );
                    let names = disk.durable_names(DIR);
                    assert!(names.iter().any(|name| name == MARK), "{what}: {names:?}");
                    met_again += 1;
                }
            }
        }
    }
    assert!(
        marked > 0 && met_again > 0,
        "a mark whose writing failed should sometimes be found by the next open ({marked}) and \
         sometimes not ({met_again})"
    );
}

#[test]
fn the_mark_of_a_view_is_read_without_opening_the_view() {
    let disk = SimDisk::new(80, SimClock::new(0));
    let back = MemBackDisk::new();
    let store = filled(&disk, &back, 8);
    let at = |disk: &SimDisk| DiskViewStore::damage_at(&*disk.dir(DIR), &orders()).expect("read");
    assert_eq!(at(&disk), None);
    back.spoil(&key(5));
    let text = told(store.get(&key(5)), "a lookup");
    assert_eq!(at(&disk), Some(text.clone()));
    drop(store);
    disk.crash();
    assert_eq!(at(&disk), Some(text));
}
