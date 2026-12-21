//! Crashes, failed writes and syncs, and damage, against the front of the
//! view store larger than memory on a simulated disk, over a store behind
//! it that is kept in memory.
//!
//! `ZR_SIM_SEEDS` sets how many seeds the runs with the default settings
//! make, over their three parts together: 30 unless it says more. With 300
//! they make the whole matrix, as the runs with other settings do; that
//! takes a release build.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;

use zero_rs_store::dview::{BackUnderTest, DiskViewConfig, DiskViewStore};
use zr_base::Rng;
use zr_base::crc::crc32c_append;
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
const SEEDS: u64 = 300;
const ROUNDS: usize = 3;
const COMMITS_PER_ROUND: usize = 14;
/// The runs with the default settings that every run of the tests makes,
/// unless `ZR_SIM_SEEDS` asks for more. They are fewer than the others:
/// with segments of 128 MiB every open reads as much, and a run opens the
/// store seventeen times. `ZR_SIM_SEEDS=300` runs all of [`SEEDS`] with
/// those settings, as the nightly run does (scripts/nightly.sh).
const DEFAULT_SEEDS: u64 = 30;
/// The parts those runs are split into, which the harness runs side by
/// side.
const PARTS: u64 = 3;

/// How many seeds the runs with the default settings make in all:
/// [`DEFAULT_SEEDS`], or more if `ZR_SIM_SEEDS` says so. A smaller number
/// is not taken: with fewer runs a part may not meet both outcomes of a
/// batch in doubt, which the tally requires.
fn default_seeds() -> u64 {
    std::env::var("ZR_SIM_SEEDS")
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
        .map_or(DEFAULT_SEEDS, |asked| asked.max(DEFAULT_SEEDS))
}

fn open<B: BackUnderTest>(disk: &SimDisk, back: &B, config: &DiskViewConfig) -> DiskViewStore {
    B::open_store(back, disk.dir(DIR), config.clone())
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

pub(crate) fn a_commit_whose_sync_failed_is_durable_once_an_open_has_shown_it<B: BackUnderTest>() {
    let config = journal_only();
    for (kind, (name, faults)) in crashes().into_iter().enumerate() {
        for seed in 0..8u64 {
            let what = format!("crashes {name}, seed {seed}");
            let disk = SimDisk::new(100 + seed * 16 + kind as u64, SimClock::new(0));
            disk.set_faults(faults.clone());
            disk.record_rewrites();
            let back = B::fresh();
            let mut store = open::<B>(&disk, &back, &config);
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

            let mut store = open::<B>(&disk, &back, &config);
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
            let store = open::<B>(&disk, &back, &config);
            holds_through(&store, next, &what);
            assert_eq!(store.checkpoint(), Lsn(next), "{what}");
            assert_eq!(store.damage(), None, "{what}");
            assert_eq!(disk.take_rewrites(), [], "{what}");
        }
    }
}

pub(crate) fn a_commit_that_filled_its_segment_unsynced_is_durable_before_the_next_goes_to_another_segment<
    B: BackUnderTest,
>() {
    // Nine commits of one unit each fill a segment of 19 units.
    const FILLS: u64 = 9;
    let config = journal_only();
    // The steps the open and the first eight commits take, from a disk of
    // its own.
    let before = {
        let disk = SimDisk::new(7, SimClock::new(0));
        let back = B::fresh();
        let steps = IoSteps::new();
        let mut store =
            B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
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
        let back = B::fresh();
        // The process dies between the write of the ninth commit and its
        // sync.
        let dying = disk.clone();
        let steps = IoSteps::crash_at(before + 2, move || dying.crash_process());
        let mut store =
            B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
        for n in 1..FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
        }
        assert!(store.commit(&entry(FILLS), Lsn(FILLS)).is_err(), "{what}");
        assert!(steps.crashed(), "{what}");
        drop(store);

        // The machine stayed up: the record is whole in its cache, and an
        // open reads it.
        let mut store = open::<B>(&disk, &back, &config);
        assert_eq!(store.checkpoint(), Lsn(FILLS), "{what}");
        // The segment is full. The next commit goes to the next one, and
        // its sync says nothing of the segment before.
        store
            .commit(&entry(FILLS + 1), Lsn(FILLS + 1))
            .unwrap_or_else(|e| panic!("{what}: the commit after the open failed: {e}"));
        drop(store);
        disk.crash();
        let store = open::<B>(&disk, &back, &config);
        holds_through(&store, FILLS + 1, &what);
        assert_eq!(store.checkpoint(), Lsn(FILLS + 1), "{what}");
        assert_eq!(store.damage(), None, "{what}");
        assert_eq!(disk.take_rewrites(), [], "{what}");
    }
}

pub(crate) fn an_open_whose_sync_fails_while_it_writes_the_last_record_again_loses_nothing<
    B: BackUnderTest,
>() {
    const ACKED: u64 = 4;
    let config = journal_only();
    // Four commits and a fifth whose sync fails; then the process dies,
    // with the fifth whole in the cache.
    let build = |faults: &Faults| {
        let disk = SimDisk::new(11, SimClock::new(0));
        disk.set_faults(faults.clone());
        disk.record_rewrites();
        let back = B::fresh();
        let mut store = open::<B>(&disk, &back, &config);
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
            let store =
                B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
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
                match B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()) {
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
                    let store = open::<B>(&disk, &back, &config);
                    assert_eq!(store.damage(), None, "{what}");
                    last = store.checkpoint().0;
                    assert!(last == ACKED || last == ACKED + 1, "{what}: {last}");
                }
                let mut store = open::<B>(&disk, &back, &config);
                assert_eq!(store.damage(), None, "{what}");
                assert_eq!(store.checkpoint(), Lsn(last), "{what}");
                holds_through(&store, last, &what);
                store
                    .commit(&entry(last + 1), Lsn(last + 1))
                    .unwrap_or_else(|e| panic!("{what}: the commit after the open failed: {e}"));
                drop(store);
                disk.crash();
                let store = open::<B>(&disk, &back, &config);
                assert_eq!(store.damage(), None, "{what}");
                holds_through(&store, last + 1, &what);
                assert_eq!(store.checkpoint(), Lsn(last + 1), "{what}");
                assert_eq!(disk.take_rewrites(), [], "{what}");
            }
        }
    }
}

pub(crate) fn a_second_crash_at_any_step_of_the_open_after_a_crash_that_tore_the_last_record_loses_nothing<
    B: BackUnderTest,
>() {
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
                let back = B::fresh();
                let mut store = open::<B>(&disk, &back, &config);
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
                let store =
                    B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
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
                let shown = B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone())
                    .ok()
                    .map(|store| store.checkpoint());
                assert!(steps.crashed(), "{what}");

                let mut store = open::<B>(&disk, &back, &config);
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
                let store = open::<B>(&disk, &back, &config);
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

pub(crate) fn an_open_that_lets_go_of_a_segment_can_crash_at_any_step_and_the_view_is_not_damaged<
    B: BackUnderTest,
>() {
    // Nine commits of one unit each fill a segment of 19 units, and the
    // store behind holds each of them when it returns.
    const FILLS: u64 = 9;
    let config = handing_on();
    let after_header = |disk: &SimDisk| {
        let second = disk.read_file(JOURNAL, SEGMENT_2).expect("segment 2");
        second[UNIT as usize..].iter().any(|byte| *byte != 0)
    };
    // The steps the open, the nine commits and a step take, from a disk of
    // its own. The owner steps once while the first segment fills its
    // second half, and the second segment is made ahead, its header
    // written: the tenth commit is one write and one sync, in the second
    // segment.
    let before = {
        let disk = SimDisk::new(7, SimClock::new(0));
        let back = B::fresh();
        let steps = IoSteps::new();
        let mut store =
            B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
        for n in 1..=FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
            if n == 5 {
                store.step().expect("step");
            }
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
        let back = B::fresh();
        let hook = disk.clone();
        let steps = match death {
            Death::BeforeTheSync => IoSteps::crash_at(before + 2, move || hook.crash_process()),
            Death::FailedSync => IoSteps::call_at(before + 2, move || hook.fail_next_syncs(1)),
            Death::FailedWrite => IoSteps::call_at(before + 1, move || hook.fail_next_writes(1)),
        };
        let mut store =
            B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
        for n in 1..=FILLS {
            store.commit(&entry(n), Lsn(n)).expect("commit");
            if n == 5 {
                store.step().expect("step");
            }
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
                    let store = B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone())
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
                            B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone());
                        assert!(steps.crashed(), "{what}");
                        opened.ok().map(|store| store.checkpoint())
                    } else {
                        let shown = open::<B>(&disk, &back, &config).checkpoint();
                        disk.crash();
                        Some(shown)
                    };

                    let mut store = open::<B>(&disk, &back, &config);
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
                    let store = open::<B>(&disk, &back, &config);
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

pub(crate) fn a_store_behind_that_fails_while_it_takes_a_table_stops_the_store_and_loses_nothing<
    B: BackUnderTest,
>() {
    for kept in [false, true] {
        let what = format!("the table reached the disk all the same: {kept}");
        let disk = SimDisk::new(50 + u64::from(kept), SimClock::new(0));
        let back = B::fresh();
        let config = orders();
        let mut store = filled::<B>(&disk, &back, 3);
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
        let mut store = open::<B>(&disk, &back, &config);
        assert!(!store.is_failed(), "{what}");
        holds_through(&store, 4, &what);
        assert_eq!(store.checkpoint(), Lsn(4), "{what}");
        store
            .commit(&entry(5), Lsn(5))
            .unwrap_or_else(|e| panic!("{what}: the store did not go on once opened again: {e}"));
        assert_eq!(back.position(), Lsn(5), "{what}");
        drop(store);
        disk.crash();
        let store = open::<B>(&disk, &back, &config);
        holds_through(&store, 5, &what);
        assert_eq!(store.checkpoint(), Lsn(5), "{what}");
    }
}

/// A store after three commits, over a store behind that holds a table
/// durably at the second step after the table was handed to it: it holds
/// the first two commits and owes the table of the third.
fn owing<B: BackUnderTest>(disk: &SimDisk, back: &B) -> DiskViewStore {
    let mut store = open::<B>(disk, back, &orders());
    for n in 1..=3 {
        store.commit(&entry(n), Lsn(n)).expect("commit");
    }
    assert_eq!(back.position(), Lsn(2));
    assert!(store.stats().frozen_bytes > 0);
    store
}

pub(crate) fn a_step_with_no_commit_that_fails_stops_the_store_and_loses_nothing<
    B: BackUnderTest,
>() {
    for kept in [false, true] {
        let what = format!("the table reached the disk all the same: {kept}");
        let disk = SimDisk::new(70 + u64::from(kept), SimClock::new(0));
        let back = B::taking(2);
        let config = orders();
        let mut store = owing::<B>(&disk, &back);
        back.fail_next_step(kept);
        match store.step() {
            Err(StoreError::Io(_)) => {}
            other => panic!("{what}: a step whose sync failed returned {other:?}"),
        }
        assert!(store.is_failed(), "{what}");
        assert_eq!(store.damage(), None, "{what}");
        for refused in [store.step().map(|_| ()), store.commit(&entry(4), Lsn(4))] {
            match refused {
                Err(StoreError::Io(_)) => {}
                other => panic!("{what}: a stopped store answered a call with {other:?}"),
            }
        }
        // Reads go on, with everything acknowledged.
        holds_through(&store, 3, &what);
        assert_eq!(store.checkpoint(), Lsn(3), "{what}");
        assert_eq!(back.position(), Lsn(if kept { 3 } else { 2 }), "{what}");

        disk.crash();
        drop(store);
        let mut store = open::<B>(&disk, &back, &config);
        assert!(!store.is_failed(), "{what}");
        holds_through(&store, 3, &what);
        assert_eq!(store.checkpoint(), Lsn(3), "{what}");
        store
            .commit(&entry(4), Lsn(4))
            .unwrap_or_else(|e| panic!("{what}: the store did not go on once opened again: {e}"));
        holds_through(&store, 4, &what);
    }
}

pub(crate) fn a_backup_that_fails_part_way_leaves_no_backup_and_the_store_and_the_next_backup_go_on<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(67, SimClock::new(0));
    let back = B::fresh();
    let mut store = filled::<B>(&disk, &back, 6);
    let to = disk.dir("copy");
    back.fail_backup_after(100);
    match store.backup(&*to) {
        Err(StoreError::Io(_)) => {}
        other => panic!("a backup whose write failed returned {other:?}"),
    }
    assert!(!store.is_failed(), "a backup that failed stopped the store");
    assert_eq!(store.damage(), None);
    assert_eq!(
        B::backup_in(&*to),
        None,
        "what a backup that failed left reads as a backup"
    );

    // The store goes on, and so does the next backup, into the same
    // directory.
    store.commit(&entry(7), Lsn(7)).expect("commit");
    holds_through(&store, 7, "after a backup that failed");
    let at = store
        .backup(&*to)
        .unwrap_or_else(|e| panic!("a backup into the directory of one that failed: {e}"));
    assert_eq!(at, Lsn(7));
    assert_eq!(B::backup_in(&*to), Some(Lsn(7)));
}

pub(crate) fn a_step_lets_go_of_a_segment_only_once_the_one_that_stays_holds_something_durable<
    B: BackUnderTest,
>() {
    // Each commit takes two units of the journal. The ninth fills the
    // first segment and brings the journal behind the table to its bound,
    // one and a half times the table: the table is handed on then, and
    // the store behind holds it at its second step.
    let config = DiskViewConfig {
        table_bytes: 44 << 10,
        ..journal_only()
    };
    // Each of the ways a crash of the runs treats what was not synced.
    let mut alone = 0;
    for (pick, seed) in (0..6).flat_map(|pick| (0..32u64).map(move |seed| (pick, seed))) {
        let what = format!("crashes of mix {pick}, seed {seed}");
        let disk = SimDisk::new(900 + pick * 100 + seed, SimClock::new(0));
        disk.set_faults(faults_of(pick));
        // A write that fails leaves whole units.
        disk.set_direct_align(UNIT as usize);
        disk.record_rewrites();
        let back = B::taking(2);
        let mut store = open::<B>(&disk, &back, &config);
        for n in 1..=9 {
            assert_eq!(store.stats().frozen_bytes, 0, "{what}: before commit {n}");
            store.commit(&entry(n), Lsn(n)).expect("commit");
            // The owner steps once while the first segment fills its second
            // half: the second segment's header is written then.
            if n == 5 {
                store.step().expect("step");
            }
        }
        assert!(store.stats().frozen_bytes > 0, "{what}");
        // The tenth commit goes on to the second segment, and its write
        // fails: nothing of it is left, or its first unit, the mark that
        // vouches for the ninth.
        disk.fail_next_writes(1);
        match store.commit(&entry(10), Lsn(10)) {
            Err(StoreError::Io(_)) => {}
            other => panic!("{what}: a commit whose write failed returned {other:?}"),
        }
        disk.crash_process();
        drop(store);
        assert_eq!(back.position(), Lsn(0), "{what}");
        let second = disk.read_file(JOURNAL, SEGMENT_2).expect("segment 2");
        let mark_left = second[UNIT as usize..].iter().any(|byte| *byte != 0);

        // The open puts the nine commits back and hands the table on. With
        // the mark there it has nothing to write: the second segment holds
        // a header that is durable and a mark that may not be.
        let steps = IoSteps::new();
        let mut store = B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone())
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(store.damage(), None, "{what}");
        assert_eq!(store.checkpoint(), Lsn(9), "{what}");
        let quiet = !steps.trace().contains(&StepKind::Write);
        assert_eq!(quiet, mark_left, "{what}: {:?}", steps.trace());
        assert!(store.stats().frozen_bytes > 0, "{what}");

        // No commit comes. The second step has the store behind hold the
        // table, and the first segment is let go of.
        assert!(store.step().expect("step") > 0, "{what}");
        assert_eq!(store.step().expect("step"), 0, "{what}");
        assert_eq!(back.position(), Lsn(9), "{what}");
        let files = disk.dir(JOURNAL).list().expect("list");
        assert!(
            files.iter().all(|file| file.as_str() != SEGMENT_1),
            "{what}: {files:?}"
        );
        drop(store);

        // The machine goes down, and takes what was not synced. Whether
        // the first segment is gone for good is the crash's to say.
        disk.crash();
        alone += u32::from(quiet && disk.read_file(JOURNAL, SEGMENT_1).is_none());
        let mut store = open::<B>(&disk, &back, &config);
        assert_eq!(store.damage(), None, "{what}");
        assert_eq!(store.checkpoint(), Lsn(9), "{what}");
        holds_through(&store, 9, &what);
        store
            .commit(&entry(10), Lsn(10))
            .unwrap_or_else(|e| panic!("{what}: the commit after the crash: {e}"));
        drop(store);
        disk.crash();
        let store = open::<B>(&disk, &back, &config);
        assert_eq!(store.damage(), None, "{what}");
        holds_through(&store, 10, &what);
        assert_eq!(disk.take_rewrites(), [], "{what}");
    }
    assert!(
        alone > 0,
        "no run left the second segment alone after an open that wrote nothing"
    );
}

pub(crate) fn with_a_step_now_and_then_no_commit_writes_or_syncs_more_than_its_own_record<
    B: BackUnderTest,
>() {
    // Nothing is handed to the store behind: every commit is one write of
    // a mark and its record, and one sync, nine to a segment. The owner
    // steps after every third commit, and so at least once while each
    // segment fills its second half.
    let disk = SimDisk::new(75, SimClock::new(0));
    let back = B::fresh();
    let steps = IoSteps::new();
    let mut store = B::open_store(&back, steps.wrap(disk.dir(DIR)), journal_only())
        .unwrap_or_else(|e| panic!("opening failed: {e}"));
    for n in 1..=40 {
        let before = steps.count() as usize;
        store.commit(&entry(n), Lsn(n)).expect("commit");
        let trace = steps.trace();
        let made = &trace[before..];
        let count = |kind: StepKind| made.iter().filter(|step| **step == kind).count();
        assert_eq!(
            (count(StepKind::Write), count(StepKind::FileSync)),
            (1, 1),
            "commit {n} wrote or synced more than its own record: {made:?}"
        );
        if n % 3 == 0 {
            store.step().expect("step");
        }
    }
    let files = disk.dir(JOURNAL).list().expect("list");
    assert!(
        files
            .iter()
            .any(|file| file.as_str() == "00000000000000000005.jseg"),
        "the journal did not go on to its fifth segment: {files:?}"
    );
    drop(store);
    disk.crash();
    let store = open::<B>(&disk, &back, &journal_only());
    holds_through(&store, 40, "after a crash");
}

pub(crate) fn an_open_counts_only_the_journal_it_keeps_and_hands_no_small_table_on<
    B: BackUnderTest,
>() {
    // Each commit takes two units of the journal, nine to a segment. The
    // journal behind the table reaches its bound, 42 units, at the
    // twentieth commit, in the third segment.
    let config = DiskViewConfig {
        table_bytes: 112 << 10,
        ..journal_only()
    };
    let disk = SimDisk::new(74, SimClock::new(0));
    let back = B::fresh();
    let mut store = open::<B>(&disk, &back, &config);
    back.hold();
    let mut last = 0;
    while store.stats().frozen_bytes == 0 {
        assert!(last < 40, "no table was handed on");
        last += 1;
        store.commit(&entry(last), Lsn(last)).expect("commit");
    }
    let held = last;
    for _ in 0..3 {
        last += 1;
        store.commit(&entry(last), Lsn(last)).expect("commit");
    }
    // The store behind makes the table durable, and the store stops before
    // it lets go of any of the journal.
    back.fail_next_step(true);
    back.release();
    assert!(store.step().is_err(), "a step whose sync failed");
    assert_eq!(back.position(), Lsn(held));
    drop(store);
    let before = disk.dir(JOURNAL).list().expect("list").len();

    // The open puts the last three commits back into the table and lets go
    // of the segments the store behind holds. What it keeps is far below
    // the bound: the table of three commits is not handed on.
    let mut store = open::<B>(&disk, &back, &config);
    let after = disk.dir(JOURNAL).list().expect("list").len();
    assert!(
        after < before,
        "the open let go of no segment: {before}, {after}"
    );
    assert_eq!(store.checkpoint(), Lsn(last));
    holds_through(&store, last, "after the open");
    let stats = store.stats();
    assert!(
        stats.frozen_bytes == 0 && stats.journal_bytes < config.table_bytes,
        "the open counted the segments it let go of, and handed on a table of three commits: \
         {stats:?}"
    );
    last += 1;
    store.commit(&entry(last), Lsn(last)).expect("commit");
    let stats = store.stats();
    assert_eq!((stats.frozen_bytes, stats.waits), (0, 0), "{stats:?}");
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
fn filled<B: BackUnderTest>(disk: &SimDisk, back: &B, count: u64) -> DiskViewStore {
    let mut store = open::<B>(disk, back, &orders());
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
    refused(store.step().map(|_| ()), "a step");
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
fn marked_and_refused<B: BackUnderTest>(
    disk: &SimDisk,
    back: &B,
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
    let mut store = B::open_store(back, disk.dir(DIR), config.clone())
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

pub(crate) fn damage_a_lookup_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(61, SimClock::new(0));
    let back = B::fresh();
    let store = filled::<B>(&disk, &back, 8);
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
    marked_and_refused::<B>(&disk, &back, &orders(), store, &text, "a lookup");
}

pub(crate) fn damage_a_scan_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(62, SimClock::new(0));
    let back = B::fresh();
    let store = filled::<B>(&disk, &back, 8);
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
    marked_and_refused::<B>(&disk, &back, &orders(), store, &text, "a scan");
}

pub(crate) fn damage_a_check_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(63, SimClock::new(0));
    let back = B::fresh();
    let store = filled::<B>(&disk, &back, 8);
    assert_eq!(store.check().expect("check"), Lsn(8));
    back.spoil(&key(2));
    let text = told(store.check(), "a check");
    assert!(
        text.contains("a check found it in file 1 at unit 1 "),
        "{text}"
    );
    marked_and_refused::<B>(&disk, &back, &orders(), store, &text, "a check");
}

pub(crate) fn damage_a_backup_finds_in_the_position_of_the_store_behind_is_marked_before_it_is_told<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(73, SimClock::new(0));
    let back = B::fresh();
    let store = filled::<B>(&disk, &back, 8);
    back.misplace_next_backup();
    let text = told(store.backup(&*disk.dir("copy")), "a backup");
    marked_and_refused::<B>(&disk, &back, &orders(), store, &text, "a backup");
    assert!(
        text.contains(
            "a backup found it in the mark of the journal the store behind keeps, which names \
             record 1000008 of epoch "
        ) && text.contains(" (changes from position 0 to 8) on "),
        "{text}"
    );
}

pub(crate) fn damage_the_store_behind_finds_at_its_work_is_marked_and_the_durable_commit_is_acknowledged<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(64, SimClock::new(0));
    let back = B::fresh();
    let mut store = filled::<B>(&disk, &back, 8);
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
    marked_and_refused::<B>(&disk, &back, &orders(), store, &text, "the store behind");
}

pub(crate) fn damage_the_store_behind_finds_at_a_step_with_no_commit_is_marked_before_it_is_told<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(72, SimClock::new(0));
    let back = B::taking(2);
    let mut store = owing::<B>(&disk, &back);
    back.spoil(&key(2));
    let text = told(store.step(), "a step");
    for part in [
        "the work of the store behind the journal found it in file 1 at unit 1 ",
        "with the view at position 3;",
    ] {
        assert!(text.contains(part), "{text}");
    }
    marked_and_refused::<B>(
        &disk,
        &back,
        &orders(),
        store,
        &text,
        "a step with no commit",
    );
}

pub(crate) fn damage_an_open_finds_in_the_store_behind_is_marked_and_the_open_gives_a_store_that_refuses<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(65, SimClock::new(0));
    let back = B::fresh();
    drop(filled::<B>(&disk, &back, 8));
    back.spoil_open();
    let store = B::open_store(&back, disk.dir(DIR), orders())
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
    marked_and_refused::<B>(&disk, &back, &orders(), store, &text, "an open");
}

pub(crate) fn a_journal_record_that_fails_under_a_mark_is_marked_and_the_open_gives_a_store_that_refuses<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(66, SimClock::new(0));
    let back = B::fresh();
    // Nothing is handed to the store behind: the six commits are in the
    // journal alone, record `k` in unit `2k` behind the mark in `2k - 1`.
    let config = DiskViewConfig {
        partition: 3,
        projection: "orders".into(),
        ..journal_only()
    };
    let mut store = open::<B>(&disk, &back, &config);
    for n in 1..=6 {
        store.commit(&entry(n), Lsn(n)).expect("commit");
    }
    drop(store);
    assert_eq!(back.position(), Lsn(0));
    // A bit of the third record flips. The mark written with the fourth
    // vouches for it: it was whole once, so this is no write cut short.
    let offset = 6 * UNIT + BATCH_HEADER as u64 + 9;
    assert!(disk.corrupt(JOURNAL, SEGMENT_1, offset, 0x10));

    let store = B::open_store(&back, disk.dir(DIR), config.clone())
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
    marked_and_refused::<B>(&disk, &back, &config, store, &text, "a journal record");
}

pub(crate) fn a_mark_that_cannot_be_written_stops_the_store_and_the_next_open_meets_the_damage_again<
    B: BackUnderTest,
>() {
    let mut marked = 0;
    let mut met_again = 0;
    // The steps of the writing: the file made, written and synced, then
    // renamed, and the directory synced.
    for step in 0..5u64 {
        for (kind, (name, faults)) in crashes().into_iter().enumerate() {
            let what = format!("step {step} of the writing fails, crashes {name}");
            let disk = SimDisk::new(700 + step * 16 + kind as u64, SimClock::new(0));
            disk.set_faults(faults);
            let back = B::fresh();
            let mut store = filled::<B>(&disk, &back, 8);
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
            let mut store = B::open_store(&back, disk.dir(DIR), orders())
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

pub(crate) fn the_mark_of_a_view_is_read_without_opening_the_view<B: BackUnderTest>() {
    let disk = SimDisk::new(80, SimClock::new(0));
    let back = B::fresh();
    let store = filled::<B>(&disk, &back, 8);
    let at = |disk: &SimDisk| DiskViewStore::damage_at(&*disk.dir(DIR), &orders()).expect("read");
    assert_eq!(at(&disk), None);
    back.spoil(&key(5));
    let text = told(store.get(&key(5)), "a lookup");
    assert_eq!(at(&disk), Some(text.clone()));
    drop(store);
    disk.crash();
    assert_eq!(at(&disk), Some(text));
}

/// What a view holds: its entries and its checkpoint.
#[derive(Clone, Default, PartialEq, Eq)]
struct Model {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: u64,
}

impl Model {
    fn apply(&mut self, batch: &ViewBatch, checkpoint: u64) {
        for (key, value) in &batch.puts {
            self.entries.insert(key.clone(), value.clone());
        }
        for key in &batch.deletes {
            self.entries.remove(key);
        }
        self.checkpoint = checkpoint;
    }

    fn describe(&self) -> String {
        let mut crc = 0;
        for (key, value) in &self.entries {
            crc = crc32c_append(crc, key);
            crc = crc32c_append(crc, value);
        }
        format!(
            "{} entries at checkpoint {} (checksum {crc:08x})",
            self.entries.len(),
            self.checkpoint
        )
    }
}

/// Everything a store holds, read through its interface.
fn read_back(store: &DiskViewStore, what: &str) -> Model {
    let mut entries = BTreeMap::new();
    store
        .scan(b"", &mut |key, value| {
            entries.insert(key.to_vec(), value.to_vec());
            true
        })
        .unwrap_or_else(|e| panic!("{what}: a scan failed: {e}"));
    for (key, value) in entries.iter().take(3) {
        let found = store.get(key);
        let found = found.unwrap_or_else(|e| panic!("{what}: a lookup failed: {e}"));
        assert!(
            found.as_ref() == Some(value),
            "{what}: a lookup and a scan disagree"
        );
    }
    Model {
        entries,
        checkpoint: store.checkpoint().0,
    }
}

fn some_key(rng: &mut Rng) -> Vec<u8> {
    let table = ["user", "order", "item"][rng.below(3) as usize];
    format!("{table}/{:02}", rng.below(6)).into_bytes()
}

/// The next batch to commit on top of `model`, with its checkpoint. Values
/// are often longer than a disk sector, so that a record can be torn. Now
/// and then the batch is empty or the checkpoint stays where it is.
fn next_batch(rng: &mut Rng, model: &Model) -> (ViewBatch, u64) {
    let mut batch = ViewBatch::new();
    if rng.below(10) > 0 {
        for _ in 0..rng.range(1, 5) {
            let len = match rng.below(6) {
                0 => 0,
                1 => rng.below(4000) as usize,
                _ => rng.below(300) as usize,
            };
            let mut value = vec![0u8; len];
            rng.fill(&mut value);
            batch.put(some_key(rng), value);
        }
        for _ in 0..rng.below(3) {
            batch.delete(some_key(rng));
        }
    }
    (batch, model.checkpoint + rng.below(3))
}

/// Checks what a store holds against what it may hold: the state after the
/// last acknowledged batch, or that state with the batch that was cut short
/// applied whole. Returns the state found, and whether it includes the
/// batch in doubt.
fn settle(found: Model, acked: Model, in_doubt: Option<Model>, what: &str) -> (Model, bool) {
    if in_doubt.as_ref() == Some(&found) {
        return (found, true);
    }
    if found == acked {
        return (found, false);
    }
    panic!(
        "{what}: the store holds {}; with every acknowledged batch it would hold {}, and with \
         the batch in doubt as well {}",
        found.describe(),
        acked.describe(),
        in_doubt.map_or("(no batch was in doubt)".to_string(), |m| m.describe())
    );
}

/// Opens the store of a run at a moment when nothing may have harmed it.
fn open_sound<B: BackUnderTest>(
    disk: &SimDisk,
    back: &B,
    config: &DiskViewConfig,
    what: &str,
) -> DiskViewStore {
    let store = B::open_store(back, disk.dir(DIR), config.clone())
        .unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
    if let Some(text) = store.damage() {
        panic!("{what}: the store opened as damaged: {text}");
    }
    store
}

/// What a run is made of: the settings, how a crash treats what was not
/// synced, and how many steps the store behind takes over a table.
struct Setup {
    config: DiskViewConfig,
    faults: Faults,
    back_steps: u32,
}

/// How a crash of run `pick` treats what was not synced: a mix, keeping
/// all, losing all, tearing all, and a mix in which the crash is often one
/// of the process alone or takes names that were not synced.
fn faults_of(pick: u64) -> Faults {
    let mix = Faults {
        crash_tear_block: (1, 2),
        crash_scramble: (1, 2),
        ..Faults::default()
    };
    match pick {
        0 => mix,
        1 => Faults {
            crash_keep: (1, 1),
            ..mix
        },
        2 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..mix
        },
        3 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            crash_tear_block: (1, 1),
            crash_scramble: (1, 1),
            ..mix
        },
        4 => Faults {
            crash_keep_cache: (1, 2),
            ..mix
        },
        _ => Faults {
            crash_lose_dir: (1, 2),
            ..mix
        },
    }
}

/// The small settings: the table is handed on at every commit, a scan
/// takes many pages, and the journal goes from segment to segment.
fn small_setup(seed: u64) -> Setup {
    let mut pick = Rng::new(seed ^ 0x5e77_1465);
    let config = DiskViewConfig {
        table_bytes: 1 << 10,
        scan_page_bytes: 256,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * UNIT,
        ..DiskViewConfig::default()
    };
    Setup {
        config,
        faults: faults_of(pick.below(6)),
        back_steps: 1 + pick.below(3) as u32,
    }
}

/// Settings between the small ones and the defaults: a table takes a few
/// commits before it is handed on, so that a crash finds several records
/// to put back and, as often as not, a table the store behind still owes.
fn middle_setup(seed: u64) -> Setup {
    let mut pick = Rng::new(seed ^ 0x6d1d_d1e5);
    let config = DiskViewConfig {
        table_bytes: [8 << 10, 16 << 10, 24 << 10][pick.below(3) as usize],
        scan_page_bytes: [256, 0, 4096][pick.below(3) as usize],
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: [19, 19, 40][pick.below(3) as usize] * UNIT,
        ..DiskViewConfig::default()
    };
    Setup {
        config,
        faults: faults_of(pick.below(6)),
        back_steps: 1 + pick.below(3) as u32,
    }
}

/// The default settings: nothing is handed on, and the journal is one
/// segment.
fn default_setup(seed: u64) -> Setup {
    let mut pick = Rng::new(seed ^ 0x5e77_1465);
    Setup {
        config: DiskViewConfig::default(),
        faults: faults_of(pick.below(6)),
        back_steps: 1,
    }
}

/// The default settings but for the largest batch, 1 MiB, and with it the
/// segment of the journal, the smallest such a batch allows. The table, the
/// page of a scan, the limits on keys and values and the share of work of
/// the store behind are the defaults: nothing is handed on, and every
/// commit is in the journal alone. What differs is what an open costs: it
/// reads 1 MiB of journal where the defaults have it read 128.
fn light_setup(seed: u64) -> Setup {
    Setup {
        config: DiskViewConfig {
            max_batch_bytes: 1 << 20,
            journal_segment_bytes: 259 * UNIT,
            ..DiskViewConfig::default()
        },
        ..default_setup(seed)
    }
}

/// What the crash runs came across, to check that they were not all alike.
#[derive(Default)]
struct Tally {
    crashes: u64,
    in_doubt_survived: u64,
    in_doubt_lost: u64,
    crashed_while_opening: u64,
    kinds: BTreeSet<String>,
    /// The tables the stores behind made their own, and the commits that
    /// waited for one.
    installs: u64,
    waits: u64,
}

impl Tally {
    fn count(&mut self, store: &DiskViewStore) {
        let stats = store.stats();
        self.installs += stats.installs;
        self.waits += stats.waits;
    }
}

/// Runs the scenario of `seed`: rounds of opening the store and committing
/// batches, with a step of the owner after one commit in three, drawn
/// apart from the batches. Round `r` crashes at step `crashes[r]` of that
/// round; a round without an entry runs to its end. The disk then crashes
/// once more and the store is checked a last time. Returns the steps of the
/// last round.
fn crash_run<B: BackUnderTest>(
    seed: u64,
    setup: &Setup,
    crashes: &[u64],
    rounds: usize,
    mut tally: Option<&mut Tally>,
) -> Vec<StepKind> {
    let config = &setup.config;
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(setup.faults.clone());
    disk.record_rewrites();
    let back = B::taking(setup.back_steps);
    let mut acked = Model::default();
    let mut in_doubt: Option<Model> = None;
    let mut trace = Vec::new();
    for round in 0..rounds {
        let what = format!("seed {seed}, round {round}");
        let mut rng = Rng::new(seed.wrapping_mul(1_000_003).wrapping_add(round as u64));
        let mut stepping = Rng::new(seed.wrapping_mul(7_919).wrapping_add(round as u64) ^ 0x57e9);
        let steps = match crashes.get(round) {
            Some(&at) => {
                let disk = disk.clone();
                IoSteps::crash_at(at, move || disk.crash())
            }
            None => IoSteps::new(),
        };
        match B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()) {
            Err(e) => {
                assert!(
                    steps.crashed(),
                    "{what}: opening failed without a crash: {e}"
                );
                if let Some(tally) = tally.as_deref_mut() {
                    tally.crashed_while_opening += 1;
                }
            }
            Ok(mut store) => {
                if let Some(text) = store.damage() {
                    panic!("{what}: the store opened as damaged: {text}");
                }
                if steps.crashed() {
                    // `begin_prepare` inside `Journal::open` can trip the crash
                    // hook without being polled yet; treat the round as crashed
                    // during open rather than reading through a dead handle.
                    if let Some(tally) = tally.as_deref_mut() {
                        tally.crashed_while_opening += 1;
                    }
                } else {
                    let had_doubt = in_doubt.is_some();
                    let (found, was_in_doubt) =
                        settle(read_back(&store, &what), acked, in_doubt.take(), &what);
                    acked = found;
                    if let Some(tally) = tally.as_deref_mut() {
                        if was_in_doubt {
                            tally.in_doubt_survived += 1;
                        } else if had_doubt {
                            tally.in_doubt_lost += 1;
                        }
                    }
                    for _ in 0..COMMITS_PER_ROUND {
                        let (batch, checkpoint) = next_batch(&mut rng, &acked);
                        match store.commit(&batch, Lsn(checkpoint)) {
                            Ok(()) => acked.apply(&batch, checkpoint),
                            Err(e) => {
                                assert!(
                                    steps.crashed(),
                                    "{what}: a commit failed without a crash: {e}"
                                );
                                let mut next = acked.clone();
                                next.apply(&batch, checkpoint);
                                in_doubt = Some(next);
                                break;
                            }
                        }
                        if stepping.below(3) == 0
                            && let Err(e) = store.step()
                        {
                            assert!(
                                steps.crashed(),
                                "{what}: a step failed without a crash: {e}"
                            );
                            break;
                        }
                    }
                    if !steps.crashed() {
                        assert!(
                            read_back(&store, &what) == acked,
                            "{what}: the store answers with something other than the acknowledged batches"
                        );
                    }
                    if let Some(tally) = tally.as_deref_mut() {
                        tally.count(&store);
                    }
                }
            }
        }
        trace = steps.trace();
        if let Some(tally) = tally.as_deref_mut()
            && let Some(&at) = crashes.get(round)
            && steps.crashed()
        {
            tally.crashes += 1;
            tally.kinds.insert(format!("{:?}", trace[at as usize - 1]));
        }
    }

    let what = format!("seed {seed}, at the end");
    disk.crash();
    let mut store = open_sound::<B>(&disk, &back, config, &what);
    let (mut model, _) = settle(read_back(&store, &what), acked, in_doubt, &what);

    // The store carries on from there.
    let mut batch = ViewBatch::new();
    batch.put("after/recovery", vec![7u8; 900]);
    batch.delete("user/00");
    let checkpoint = model.checkpoint + 1;
    store
        .commit(&batch, Lsn(checkpoint))
        .unwrap_or_else(|e| panic!("{what}: a commit after recovery failed: {e}"));
    model.apply(&batch, checkpoint);
    if let Some(tally) = tally {
        tally.count(&store);
    }
    drop(store);
    disk.crash();
    let store = open_sound::<B>(&disk, &back, config, &what);
    let found = read_back(&store, &what);
    assert!(
        found == model,
        "{what}: after a commit and a crash the store holds {}, not {}",
        found.describe(),
        model.describe()
    );
    // No unit that held anything was written a second time.
    assert_eq!(disk.take_rewrites(), [], "{what}");
    trace
}

/// Crashes each run of `seeds` at a step picked from each of its rounds.
fn crash_matrix<B: BackUnderTest>(seeds: Range<u64>, setup: fn(u64) -> Setup) -> Tally {
    let mut tally = Tally::default();
    for seed in seeds {
        let setup = setup(seed);
        let mut pick = Rng::new(seed ^ 0x5eed_cafe);
        let mut crashes = Vec::new();
        for round in 0..ROUNDS {
            let trace = crash_run::<B>(seed, &setup, &crashes, round + 1, None);
            assert!(!trace.is_empty(), "seed {seed}: round {round} took no step");
            crashes.push(1 + pick.below(trace.len() as u64));
        }
        crash_run::<B>(seed, &setup, &crashes, ROUNDS, Some(&mut tally));
    }
    tally
}

/// Crashes every run at a step of each of its rounds, with settings under
/// which tables are handed on, and checks that the runs were not all alike.
fn crashes_with_tables_handed_on<B: BackUnderTest>(setup: fn(u64) -> Setup) {
    let tally = crash_matrix::<B>(0..SEEDS, setup);
    assert_eq!(tally.crashes, SEEDS * ROUNDS as u64);
    assert!(
        tally.in_doubt_survived > 0 && tally.in_doubt_lost > 0,
        "batches cut short by a crash should sometimes survive ({}) and sometimes not ({})",
        tally.in_doubt_survived,
        tally.in_doubt_lost
    );
    assert!(tally.crashed_while_opening > 0);
    for kind in ["Write", "FileSync", "DirSync", "Remove", "Prepare"] {
        assert!(
            tally.kinds.contains(kind),
            "no crash fell on a step of kind {kind}: {:?}",
            tally.kinds
        );
    }
    assert!(
        tally.installs >= SEEDS,
        "the stores behind took {} tables in all, fewer than one a run",
        tally.installs
    );
    assert!(tally.waits > 0, "no commit waited for the store behind");
}

pub(crate) fn a_crash_at_any_step_leaves_whole_batches_and_every_acknowledged_one<
    B: BackUnderTest,
>() {
    crashes_with_tables_handed_on::<B>(small_setup);
}

pub(crate) fn a_crash_at_any_step_loses_nothing_acknowledged_when_a_table_takes_several_commits<
    B: BackUnderTest,
>() {
    crashes_with_tables_handed_on::<B>(middle_setup);
}

/// Checks what `runs` runs came across under settings with which nothing
/// is handed on: each crashed in every round, and they were not all alike.
fn in_the_journal_alone(tally: &Tally, runs: u64) {
    assert_eq!(tally.crashes, runs * ROUNDS as u64);
    assert!(
        tally.in_doubt_survived > 0 && tally.in_doubt_lost > 0,
        "batches cut short by a crash should sometimes survive ({}) and sometimes not ({})",
        tally.in_doubt_survived,
        tally.in_doubt_lost
    );
    for kind in ["Write", "FileSync"] {
        assert!(
            tally.kinds.contains(kind),
            "no crash fell on a step of kind {kind}: {:?}",
            tally.kinds
        );
    }
    assert_eq!(
        tally.installs, 0,
        "nothing is handed on with a table of 64 MiB"
    );
}

pub(crate) fn a_crash_at_any_step_loses_nothing_acknowledged_with_the_default_table_and_small_segments<
    B: BackUnderTest,
>() {
    // The segment is the smallest that the largest batch allows.
    let smaller = DiskViewConfig {
        journal_segment_bytes: 258 * UNIT,
        ..light_setup(0).config
    };
    let disk = SimDisk::new(0, SimClock::new(0));
    assert!(
        matches!(
            B::open_store(&B::fresh(), disk.dir(DIR), smaller),
            Err(StoreError::Invalid(_))
        ),
        "a store opened with segments of 258 units and batches of 1 MiB"
    );
    let tally = crash_matrix::<B>(0..SEEDS, light_setup);
    in_the_journal_alone(&tally, SEEDS);
}

/// One part of the runs with the default settings that every run of the
/// tests makes.
fn crashes_with_the_default_settings<B: BackUnderTest>(part: u64) {
    let all = default_seeds();
    let seeds = part * all / PARTS..(part + 1) * all / PARTS;
    let runs = seeds.end - seeds.start;
    println!(
        "part {} of {PARTS} of the runs with the default settings: seeds {} to {}, {runs} of {all}",
        part + 1,
        seeds.start,
        seeds.end - 1
    );
    let tally = crash_matrix::<B>(seeds, default_setup);
    in_the_journal_alone(&tally, runs);
}

pub(crate) fn with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_1_of_3<
    B: BackUnderTest,
>() {
    crashes_with_the_default_settings::<B>(0);
}

pub(crate) fn with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_2_of_3<
    B: BackUnderTest,
>() {
    crashes_with_the_default_settings::<B>(1);
}

pub(crate) fn with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_3_of_3<
    B: BackUnderTest,
>() {
    crashes_with_the_default_settings::<B>(2);
}

/// A fault a test injects at one step.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Fault {
    /// The disk fails that sync.
    Sync,
    /// The disk fails that write part of the way through.
    Write,
    /// That operation, whatever it is, returns an error and does nothing.
    Step,
}

/// What happens after the fault.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Aftermath {
    /// The machine crashes.
    Crash,
    /// The store is opened again without a crash, more batches are
    /// committed, and only then does the machine crash.
    Reopen,
    /// The store is opened again without a crash, and the machine crashes
    /// before anything is committed: what the store showed when it was
    /// opened must still be there.
    ReopenThenCrash,
}

fn arm(fault: Fault, step: u64, disk: &SimDisk) -> IoSteps {
    let disk = disk.clone();
    match fault {
        Fault::Sync => IoSteps::call_at(step, move || disk.fail_next_syncs(1)),
        Fault::Write => IoSteps::call_at(step, move || disk.fail_next_writes(1)),
        Fault::Step => IoSteps::fail_at(step),
    }
}

/// The steps of `trace` after the first `skip` at which `fault` can be
/// injected.
fn candidates(fault: Fault, trace: &[StepKind], skip: u64) -> Vec<u64> {
    let fits = |kind: StepKind| match fault {
        Fault::Sync => kind == StepKind::FileSync,
        Fault::Write => kind == StepKind::Write,
        Fault::Step => true,
    };
    let mut steps = Vec::new();
    for (index, kind) in trace.iter().enumerate() {
        if index as u64 >= skip && fits(*kind) {
            steps.push(index as u64 + 1);
        }
    }
    steps
}

/// What a fault run did.
struct FaultRun {
    /// The steps of the instance the fault was injected into.
    trace: Vec<StepKind>,
    /// How many of them opening took.
    open_steps: u64,
    /// Whether the failing call was a commit: the fault fell before the
    /// commit was durable.
    commit_failed: bool,
    /// Whether the failed batch would have changed what the store holds.
    doubt_differs: bool,
    /// Whether the batch in doubt was there when the store was opened again.
    in_doubt_kept: bool,
}

/// Checks a store that has stopped: it refuses every change, leaves the
/// disk alone, and still answers with the acknowledged batches.
fn stopped_and_answering(
    store: &mut DiskViewStore,
    disk: &SimDisk,
    steps: &IoSteps,
    acked: &Model,
    what: &str,
) {
    assert!(store.is_failed(), "{what}");
    assert_eq!(store.damage(), None, "{what}");
    let before = disk.stats();
    let count = steps.count();
    let mut more = ViewBatch::new();
    more.put("late", "entry");
    let again = store.commit(&more, Lsn(acked.checkpoint + 1));
    assert!(matches!(again, Err(StoreError::Io(_))), "{what}");
    assert!(matches!(store.step(), Err(StoreError::Io(_))), "{what}");
    assert_eq!(disk.stats(), before, "{what}");
    assert_eq!(steps.count(), count, "{what}");
    assert!(
        read_back(store, what) == *acked,
        "{what}: the stopped store answers with something other than the acknowledged batches"
    );
}

/// Commits a series of batches with `fault` injected at step `at`, or with
/// no fault when `at` is `None`.
fn fault_run<B: BackUnderTest>(
    seed: u64,
    fault: Fault,
    at: Option<u64>,
    aftermath: Aftermath,
) -> FaultRun {
    let what = format!("seed {seed}, {fault:?} at step {at:?}, then {aftermath:?}");
    // Half the runs hand the table on at every commit, half every few.
    let setup = if seed.is_multiple_of(2) {
        small_setup(seed)
    } else {
        middle_setup(seed)
    };
    let config = &setup.config;
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(setup.faults.clone());
    disk.record_rewrites();
    let back = B::taking(setup.back_steps);
    let mut rng = Rng::new(seed ^ 0xfa17);
    // The owner steps after one commit in four, drawn apart from the
    // batches.
    let mut stepping = Rng::new(seed ^ 0x57e9_fa17);
    let mut acked = Model::default();
    let mut in_doubt: Option<Model> = None;

    // Some history first, from an instance that closes in good order.
    {
        let mut store = open_sound::<B>(&disk, &back, config, &what);
        for _ in 0..rng.below(6) {
            let (batch, checkpoint) = next_batch(&mut rng, &acked);
            store.commit(&batch, Lsn(checkpoint)).expect("commit");
            acked.apply(&batch, checkpoint);
        }
    }

    let steps = match at {
        Some(step) => arm(fault, step, &disk),
        None => IoSteps::new(),
    };
    let reached = |steps: &IoSteps| at.is_some_and(|at| steps.count() >= at);
    let mut failed = false;
    let mut commit_failed = false;
    let mut doubt_differs = false;
    let mut open_steps = 0;
    match B::open_store(&back, steps.wrap(disk.dir(DIR)), config.clone()) {
        Err(e) => {
            assert!(
                reached(&steps),
                "{what}: opening failed before the fault: {e}"
            );
            assert!(matches!(e, StoreError::Io(_)), "{what}: {e}");
            failed = true;
        }
        Ok(mut store) => {
            assert_eq!(store.damage(), None, "{what}");
            assert!(!store.is_failed(), "{what}");
            open_steps = steps.count();
            assert!(
                read_back(&store, &what) == acked,
                "{what}: wrong state at open"
            );
            // One commit more than a run without a fault takes: the making
            // of a segment ahead that fails is met by the commit after it.
            let commits = COMMITS_PER_ROUND + usize::from(at.is_some());
            for _ in 0..commits {
                let (batch, checkpoint) = next_batch(&mut rng, &acked);
                match store.commit(&batch, Lsn(checkpoint)) {
                    Ok(()) => {
                        acked.apply(&batch, checkpoint);
                        if store.is_failed() {
                            // The fault fell after the commit was durable:
                            // the commit is acknowledged, and the store has
                            // stopped.
                            assert!(reached(&steps), "{what}: stopped before the fault");
                            failed = true;
                            stopped_and_answering(&mut store, &disk, &steps, &acked, &what);
                            break;
                        }
                        if stepping.below(4) == 0
                            && let Err(e) = store.step()
                        {
                            // The fault fell in the step: nothing was in
                            // doubt, and the store has stopped.
                            assert!(
                                reached(&steps),
                                "{what}: a step failed before the fault: {e}"
                            );
                            assert!(matches!(e, StoreError::Io(_)), "{what}: {e}");
                            failed = true;
                            stopped_and_answering(&mut store, &disk, &steps, &acked, &what);
                            break;
                        }
                    }
                    Err(e) => {
                        assert!(
                            reached(&steps),
                            "{what}: a commit failed before the fault: {e}"
                        );
                        assert!(matches!(e, StoreError::Io(_)), "{what}: {e}");
                        let mut next = acked.clone();
                        next.apply(&batch, checkpoint);
                        doubt_differs = next != acked;
                        in_doubt = Some(next);
                        failed = true;
                        commit_failed = true;
                        stopped_and_answering(&mut store, &disk, &steps, &acked, &what);
                        break;
                    }
                }
            }
        }
    }
    let mut run = FaultRun {
        trace: steps.trace(),
        open_steps,
        commit_failed,
        doubt_differs,
        in_doubt_kept: false,
    };
    if at.is_none() {
        return run;
    }
    // No failure is passed over: whatever fails stops the store, or the
    // open.
    assert!(failed, "{what}: the fault went unnoticed");
    match fault {
        Fault::Sync => assert_eq!(disk.stats().failed_syncs, 1, "{what}"),
        Fault::Write => assert_eq!(disk.stats().failed_writes, 1, "{what}"),
        Fault::Step => {}
    }

    if aftermath == Aftermath::Crash {
        disk.crash();
    }
    let mut store = open_sound::<B>(&disk, &back, config, &what);
    let (mut model, kept) = settle(read_back(&store, &what), acked, in_doubt, &what);
    run.in_doubt_kept = kept;
    if aftermath != Aftermath::Crash {
        if aftermath == Aftermath::Reopen {
            for _ in 0..8 {
                let (batch, checkpoint) = next_batch(&mut rng, &model);
                store
                    .commit(&batch, Lsn(checkpoint))
                    .unwrap_or_else(|e| panic!("{what}: a commit after reopening failed: {e}"));
                model.apply(&batch, checkpoint);
            }
        }
        drop(store);
        disk.crash();
        let store = open_sound::<B>(&disk, &back, config, &what);
        let found = read_back(&store, &what);
        assert!(
            found == model,
            "{what}: after the crash the store holds {}, not {}",
            found.describe(),
            model.describe()
        );
    }
    assert_eq!(disk.take_rewrites(), [], "{what}");
    run
}

/// Injects `fault` at steps picked from each seed: once followed by a
/// crash, once by opening again without one, and once more without one at
/// a step of a commit.
fn faults_at_random_steps<B: BackUnderTest>(fault: Fault) {
    let mut failed_commits = 0;
    let mut kept = 0;
    let mut dropped = 0;
    for seed in 0..SEEDS {
        let dry = fault_run::<B>(seed, fault, None, Aftermath::Crash);
        let anywhere = candidates(fault, &dry.trace, 0);
        let in_commits = candidates(fault, &dry.trace, dry.open_steps);
        assert!(
            !in_commits.is_empty(),
            "seed {seed}: nowhere to inject {fault:?}"
        );
        let mut pick = Rng::new(seed ^ 0x0bad_5eed);
        let mut choose = |steps: &[u64]| steps[pick.below(steps.len() as u64) as usize];
        fault_run::<B>(seed, fault, Some(choose(&anywhere)), Aftermath::Crash);
        fault_run::<B>(seed, fault, Some(choose(&anywhere)), Aftermath::Reopen);
        let at = choose(&in_commits);
        let run = fault_run::<B>(seed, fault, Some(at), Aftermath::Reopen);
        let at_once = fault_run::<B>(seed, fault, Some(at), Aftermath::ReopenThenCrash);
        assert_eq!(
            at_once.in_doubt_kept, run.in_doubt_kept,
            "seed {seed}: the same fault at step {at} came out differently"
        );
        if !run.commit_failed {
            continue;
        }
        failed_commits += 1;
        if !run.doubt_differs {
            continue;
        }
        if run.in_doubt_kept {
            kept += 1;
        } else {
            dropped += 1;
        }
    }
    let seen = format!("{failed_commits} commits failed, {kept} kept, {dropped} dropped");
    assert!(failed_commits >= SEEDS / 4, "{seen}");
    match fault {
        // The record is whole in the cache, so opening again without a
        // crash takes the batch in, and has to make it durable. The one
        // sync of a commit that comes before its record is that of the
        // header of a new segment.
        Fault::Sync => assert!(kept >= SEEDS / 4 && kept > dropped, "{seen}"),
        // A record written in part is passed over. A write that fails may
        // have left all of the record but zeros all the same, and then the
        // record is read.
        Fault::Write => assert!(dropped > 0 && kept > 0, "{seen}"),
        Fault::Step => assert!(kept > 0 && dropped > 0, "{seen}"),
    }
}

pub(crate) fn a_failed_sync_stops_the_store_and_loses_nothing_acknowledged<B: BackUnderTest>() {
    faults_at_random_steps::<B>(Fault::Sync);
}

pub(crate) fn a_failed_write_stops_the_store_and_loses_nothing_acknowledged<B: BackUnderTest>() {
    faults_at_random_steps::<B>(Fault::Write);
}

pub(crate) fn a_failed_operation_of_any_kind_loses_nothing_acknowledged<B: BackUnderTest>() {
    faults_at_random_steps::<B>(Fault::Step);
}

/// The journal's unit is the write unit of its directory's files, where
/// that is more than 4096 bytes: on files that report 16 KiB, every write
/// of a commit starts on a multiple of 16 KiB, and nothing lies between the
/// header and the first of them, where units of 4096 bytes would put the
/// first commit (D501).
pub(crate) fn a_journal_takes_the_write_unit_of_its_files_as_its_unit<B: BackUnderTest>() {
    let unit = 4 * UNIT;
    let disk = SimDisk::new(17, SimClock::new(0));
    disk.set_write_unit(unit as usize);
    disk.record_rewrites();
    let back = B::taking(2);
    let config = DiskViewConfig {
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * unit,
        ..DiskViewConfig::default()
    };
    let mut store = open::<B>(&disk, &back, &config);
    for n in 1..=3 {
        store.commit(&entry(n), Lsn(n)).expect("commit");
    }
    drop(store);
    let segment = disk.read_file(JOURNAL, SEGMENT_1).expect("segment 1");
    let unit = unit as usize;
    assert!(
        segment[UNIT as usize..unit].iter().all(|byte| *byte == 0),
        "something lies between the header and the second unit of 16 KiB"
    );
    assert!(
        segment[unit..unit + UNIT as usize]
            .iter()
            .any(|byte| *byte != 0),
        "the first commit does not start on the second unit of 16 KiB"
    );
    assert_eq!(disk.take_rewrites(), [], "nothing written over");
    let store = open::<B>(&disk, &back, &config);
    holds_through(&store, 3, "after reopening");
}

/// Makes every test of this file over the store behind `$back`, in the
/// module `$name`; the line after it makes them over the one kept in
/// memory. A store behind on disk is tested by a test file of its own that
/// takes this one in by its path, brings its tests into its root and makes
/// them over that store, and no test here is changed:
///
/// ```text
/// #[macro_use]
/// #[path = "<this file>"]
/// mod faults;
/// use faults::*;
/// dview_faults_over!(on_disk, TheStoreBehind);
/// ```
///
/// The tests over the one kept in memory run in that file too.
macro_rules! dview_faults_over {
    ($name:ident, $back:ty) => {
        mod $name {
            #[test]
            fn a_journal_takes_the_write_unit_of_its_files_as_its_unit() {
                super::a_journal_takes_the_write_unit_of_its_files_as_its_unit::<$back>();
            }

            #[test]
            fn a_commit_whose_sync_failed_is_durable_once_an_open_has_shown_it() {
                super::a_commit_whose_sync_failed_is_durable_once_an_open_has_shown_it::<$back>();
            }

            #[test]
            fn a_commit_that_filled_its_segment_unsynced_is_durable_before_the_next_goes_to_another_segment() {
                super::a_commit_that_filled_its_segment_unsynced_is_durable_before_the_next_goes_to_another_segment::<$back>();
            }

            #[test]
            fn an_open_whose_sync_fails_while_it_writes_the_last_record_again_loses_nothing() {
                super::an_open_whose_sync_fails_while_it_writes_the_last_record_again_loses_nothing::<$back>();
            }

            #[test]
            fn a_second_crash_at_any_step_of_the_open_after_a_crash_that_tore_the_last_record_loses_nothing() {
                super::a_second_crash_at_any_step_of_the_open_after_a_crash_that_tore_the_last_record_loses_nothing::<$back>();
            }

            #[test]
            fn an_open_that_lets_go_of_a_segment_can_crash_at_any_step_and_the_view_is_not_damaged() {
                super::an_open_that_lets_go_of_a_segment_can_crash_at_any_step_and_the_view_is_not_damaged::<$back>();
            }

            #[test]
            fn a_store_behind_that_fails_while_it_takes_a_table_stops_the_store_and_loses_nothing() {
                super::a_store_behind_that_fails_while_it_takes_a_table_stops_the_store_and_loses_nothing::<$back>();
            }

            #[test]
            fn a_step_with_no_commit_that_fails_stops_the_store_and_loses_nothing() {
                super::a_step_with_no_commit_that_fails_stops_the_store_and_loses_nothing::<$back>();
            }

            #[test]
            fn a_backup_that_fails_part_way_leaves_no_backup_and_the_store_and_the_next_backup_go_on() {
                super::a_backup_that_fails_part_way_leaves_no_backup_and_the_store_and_the_next_backup_go_on::<$back>();
            }

            #[test]
            fn a_step_lets_go_of_a_segment_only_once_the_one_that_stays_holds_something_durable() {
                super::a_step_lets_go_of_a_segment_only_once_the_one_that_stays_holds_something_durable::<$back>();
            }

            #[test]
            fn with_a_step_now_and_then_no_commit_writes_or_syncs_more_than_its_own_record() {
                super::with_a_step_now_and_then_no_commit_writes_or_syncs_more_than_its_own_record::<$back>();
            }

            #[test]
            fn an_open_counts_only_the_journal_it_keeps_and_hands_no_small_table_on() {
                super::an_open_counts_only_the_journal_it_keeps_and_hands_no_small_table_on::<$back>();
            }

            #[test]
            fn damage_a_lookup_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash() {
                super::damage_a_lookup_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash::<$back>();
            }

            #[test]
            fn damage_a_scan_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash() {
                super::damage_a_scan_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash::<$back>();
            }

            #[test]
            fn damage_a_check_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash() {
                super::damage_a_check_finds_is_marked_before_it_is_told_and_refused_by_name_after_a_crash::<$back>();
            }

            #[test]
            fn damage_a_backup_finds_in_the_position_of_the_store_behind_is_marked_before_it_is_told() {
                super::damage_a_backup_finds_in_the_position_of_the_store_behind_is_marked_before_it_is_told::<$back>();
            }

            #[test]
            fn damage_the_store_behind_finds_at_its_work_is_marked_and_the_durable_commit_is_acknowledged() {
                super::damage_the_store_behind_finds_at_its_work_is_marked_and_the_durable_commit_is_acknowledged::<$back>();
            }

            #[test]
            fn damage_the_store_behind_finds_at_a_step_with_no_commit_is_marked_before_it_is_told() {
                super::damage_the_store_behind_finds_at_a_step_with_no_commit_is_marked_before_it_is_told::<$back>();
            }

            #[test]
            fn damage_an_open_finds_in_the_store_behind_is_marked_and_the_open_gives_a_store_that_refuses() {
                super::damage_an_open_finds_in_the_store_behind_is_marked_and_the_open_gives_a_store_that_refuses::<$back>();
            }

            #[test]
            fn a_journal_record_that_fails_under_a_mark_is_marked_and_the_open_gives_a_store_that_refuses() {
                super::a_journal_record_that_fails_under_a_mark_is_marked_and_the_open_gives_a_store_that_refuses::<$back>();
            }

            #[test]
            fn a_mark_that_cannot_be_written_stops_the_store_and_the_next_open_meets_the_damage_again() {
                super::a_mark_that_cannot_be_written_stops_the_store_and_the_next_open_meets_the_damage_again::<$back>();
            }

            #[test]
            fn the_mark_of_a_view_is_read_without_opening_the_view() {
                super::the_mark_of_a_view_is_read_without_opening_the_view::<$back>();
            }

            #[test]
            fn a_crash_at_any_step_leaves_whole_batches_and_every_acknowledged_one() {
                super::a_crash_at_any_step_leaves_whole_batches_and_every_acknowledged_one::<$back>();
            }

            #[test]
            fn a_crash_at_any_step_loses_nothing_acknowledged_when_a_table_takes_several_commits() {
                super::a_crash_at_any_step_loses_nothing_acknowledged_when_a_table_takes_several_commits::<$back>();
            }

            #[test]
            fn a_crash_at_any_step_loses_nothing_acknowledged_with_the_default_table_and_small_segments() {
                super::a_crash_at_any_step_loses_nothing_acknowledged_with_the_default_table_and_small_segments::<$back>();
            }

            #[test]
            fn with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_1_of_3() {
                super::with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_1_of_3::<$back>();
            }

            #[test]
            fn with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_2_of_3() {
                super::with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_2_of_3::<$back>();
            }

            #[test]
            fn with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_3_of_3() {
                super::with_the_default_settings_a_crash_at_any_step_loses_nothing_acknowledged_part_3_of_3::<$back>();
            }

            #[test]
            fn a_failed_sync_stops_the_store_and_loses_nothing_acknowledged() {
                super::a_failed_sync_stops_the_store_and_loses_nothing_acknowledged::<$back>();
            }

            #[test]
            fn a_failed_write_stops_the_store_and_loses_nothing_acknowledged() {
                super::a_failed_write_stops_the_store_and_loses_nothing_acknowledged::<$back>();
            }

            #[test]
            fn a_failed_operation_of_any_kind_loses_nothing_acknowledged() {
                super::a_failed_operation_of_any_kind_loses_nothing_acknowledged::<$back>();
            }
        }
    };
}

dview_faults_over!(mem_back, zero_rs_store::dview::MemBackDisk);
dview_faults_over!(run_back, zero_rs_store::dview::RunsUnderTest);
dview_faults_over!(state_back, zero_rs_store::dview::StateRunsUnderTest);
