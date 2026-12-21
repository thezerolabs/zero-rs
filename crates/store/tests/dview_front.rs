//! The front of the view store larger than memory, over a store behind it
//! that is kept in memory: the conformance suite, and the front's own
//! rules.

use std::collections::BTreeMap;
use std::panic;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use zero_rs_store::dview::{BackUnderTest, DiskViewConfig, DiskViewStore};
use zr_base::Rng;
use zr_core::{Lsn, StoreError, ViewBatch, ViewReader, ViewStore};
use zr_io::{SimClock, SimDisk};
use zr_testkit::stores::check_view_store;

const DIR: &str = "view";
const UNIT: u64 = 4096;

fn open<B: BackUnderTest>(disk: &SimDisk, back: &B, config: &DiskViewConfig) -> DiskViewStore {
    B::open_store(back, disk.dir(DIR), config.clone()).expect("open")
}

/// Settings under which the table is handed on at every commit, a scan
/// takes many pages, and the journal goes from segment to segment.
fn small() -> DiskViewConfig {
    DiskViewConfig {
        table_bytes: 1 << 10,
        scan_page_bytes: 256,
        max_batch_bytes: 1 << 20,
        // The smallest there is for a batch of 1 MiB: the segment's
        // header, one mark and 257 units of record.
        journal_segment_bytes: 259 * UNIT,
        ..DiskViewConfig::default()
    }
}

pub(crate) fn the_conformance_suite_passes_with_the_default_settings<B: BackUnderTest>() {
    let disk = SimDisk::new(41, SimClock::new(0));
    let back = B::fresh();
    check_view_store(&mut || Box::new(open::<B>(&disk, &back, &DiskViewConfig::default())));
}

pub(crate) fn the_store_counts_every_commit<B: BackUnderTest>() {
    let disk = SimDisk::new(45, SimClock::new(0));
    let back = B::fresh();
    let mut store = open::<B>(&disk, &back, &DiskViewConfig::default());
    let first = store.commit_count().expect("the store counts its commits");
    let mut batch = ViewBatch::new();
    batch.put("a", "1");
    store.commit(&batch, Lsn(1)).expect("commit");
    store.commit(&ViewBatch::new(), Lsn(1)).expect("commit");
    assert_eq!(store.commit_count(), Some(first + 2));
    assert!(store.commit(&batch, Lsn(0)).is_err());
    assert_eq!(store.commit_count(), Some(first + 2), "a refused commit");
}

pub(crate) fn the_conformance_suite_passes_with_a_crash_before_every_reopening<B: BackUnderTest>() {
    let disk = SimDisk::new(42, SimClock::new(0));
    let back = B::fresh();
    check_view_store(&mut || {
        disk.crash();
        Box::new(open::<B>(&disk, &back, &DiskViewConfig::default()))
    });
    assert!(disk.stats().crashes >= 4);
}

pub(crate) fn the_conformance_suite_passes_with_small_settings<B: BackUnderTest>() {
    for steps in [1, 3] {
        let disk = SimDisk::new(43, SimClock::new(0));
        let back = B::taking(steps);
        check_view_store(&mut || Box::new(open::<B>(&disk, &back, &small())));
        let store = open::<B>(&disk, &back, &small());
        let stats = store.stats();
        assert!(stats.back_entries > 100, "{stats:?}");
        assert!(
            back.position() > Lsn(20),
            "the store behind took what was committed"
        );
    }
}

pub(crate) fn the_conformance_suite_passes_with_small_settings_and_a_crash_before_every_reopening<
    B: BackUnderTest,
>() {
    for steps in [1, 3] {
        let disk = SimDisk::new(44, SimClock::new(0));
        let back = B::taking(steps);
        check_view_store(&mut || {
            disk.crash();
            Box::new(open::<B>(&disk, &back, &small()))
        });
        assert!(disk.stats().crashes >= 4);
        assert!(
            back.position() > Lsn(20),
            "the store behind took what was committed"
        );
    }
}

pub(crate) fn a_segment_too_small_for_the_largest_batch_is_refused_at_open<B: BackUnderTest>() {
    let disk = SimDisk::new(45, SimClock::new(0));
    let back = B::fresh();
    // A batch of 64 KiB is a record of 17 units, which a segment holds
    // behind its header and one mark: 19 units, and no fewer.
    let config = |units: u64| DiskViewConfig {
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: units * UNIT,
        ..DiskViewConfig::default()
    };
    match B::open_store(&back, disk.dir(DIR), config(18)) {
        Err(StoreError::Invalid(text)) => {
            assert!(text.contains("journal_segment_bytes"), "{text}");
        }
        Err(e) => panic!("{e}"),
        Ok(_) => panic!(
            "a store opened with segments of 18 units, which cannot hold a batch of \
             max_batch_bytes"
        ),
    }
    // The refusal left nothing behind, and the smallest segment that is
    // allowed takes the largest batch there is.
    let mut store = open::<B>(&disk, &back, &config(19));
    let mut batch = ViewBatch::new();
    batch.put("k", vec![7u8; (64 << 10) - 16 - 8 - 1]);
    store.commit(&batch, Lsn(1)).expect("the largest batch");
    let mut over = ViewBatch::new();
    over.put("k", vec![7u8; (64 << 10) - 16 - 8]);
    assert!(matches!(
        store.commit(&over, Lsn(2)),
        Err(StoreError::Invalid(_))
    ));
    store
        .commit(&batch, Lsn(2))
        .expect("the largest batch again");
    drop(store);
    let store = open::<B>(&disk, &back, &config(19));
    assert_eq!(store.checkpoint(), Lsn(2));
    assert_eq!(
        store.get(b"k").expect("get"),
        Some(vec![7u8; (64 << 10) - 25])
    );
}

pub(crate) fn a_commit_that_repeats_its_checkpoint_with_changes_is_replayed_after_a_crash<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(46, SimClock::new(0));
    let back = B::fresh();
    let mut store = open::<B>(&disk, &back, &small());
    let mut first = ViewBatch::new();
    first.put("a", "1");
    first.put("b", "2");
    store.commit(&first, Lsn(5)).expect("commit");
    assert_eq!(
        back.position(),
        Lsn(5),
        "the store behind holds the first commit"
    );

    // From here on the store behind makes nothing durable: the next commit
    // is in the journal alone when the crash comes.
    back.hold();
    let mut second = ViewBatch::new();
    second.put("c", "3");
    second.delete("a");
    store
        .commit(&second, Lsn(5))
        .expect("a commit that leaves the checkpoint where it is");
    disk.crash();
    drop(store);
    back.release();
    assert_eq!(back.position(), Lsn(5));

    let store = open::<B>(&disk, &back, &small());
    assert_eq!(store.checkpoint(), Lsn(5));
    let found = |key: &[u8]| store.get(key).expect("get");
    assert_eq!(
        (found(b"a"), found(b"b"), found(b"c")),
        (None, Some(b"2".to_vec()), Some(b"3".to_vec())),
        "the second commit at checkpoint 5 was acknowledged and is not there after the crash"
    );
}

pub(crate) fn a_commit_waits_for_a_store_behind_that_does_not_finish_and_memory_and_journal_stay_bounded<
    B: BackUnderTest,
>() {
    const COMMITS: u64 = 80;
    const VALUE: usize = 3000;
    let disk = SimDisk::new(47, SimClock::new(0));
    let back = B::fresh();
    let config = DiskViewConfig {
        table_bytes: 16 << 10,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * UNIT,
        ..DiskViewConfig::default()
    };
    let mut store = open::<B>(&disk, &back, &config);

    // The store behind takes the first table and never finishes with it.
    back.hold();
    let committer = thread::spawn(move || {
        for i in 0..COMMITS {
            let mut batch = ViewBatch::new();
            batch.put(format!("key/{i:04}"), vec![i as u8; VALUE]);
            store.commit(&batch, Lsn(i + 1)).expect("commit");
        }
        store
    });
    let deadline = Instant::now() + Duration::from_secs(120);
    while !back.waiting() && !committer.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the commits neither waited nor ended"
        );
        thread::sleep(Duration::from_millis(1));
    }
    let waited = back.waiting();
    assert_eq!(back.position(), Lsn(0), "the store behind was held");
    back.release();
    let store = committer.join().expect("the committing thread");
    let stats = store.stats();

    // Two tables at most, each of its size and one batch more; and the
    // journal behind each, of its bound and one record more, with what
    // the oldest segment still holds of records let go of.
    let entry = 8 + 8 + VALUE as u64;
    let record = 2 * UNIT;
    let journal_bound = config.table_bytes + config.table_bytes / 2;
    let most_table = 2 * (config.table_bytes + entry);
    let most_journal = 2 * (journal_bound + record) + config.journal_segment_bytes;
    assert!(
        stats.peak_table_bytes <= most_table,
        "with the store behind stalled the tables grew to {} bytes; their bound is {most_table}",
        stats.peak_table_bytes
    );
    assert!(
        stats.peak_journal_bytes <= most_journal,
        "with the store behind stalled the journal grew to {} bytes; its bound is {most_journal}",
        stats.peak_journal_bytes
    );
    assert!(waited, "no commit waited for the store behind");
    assert!(
        stats.waits >= 1 && stats.wait_nanos > 0,
        "the wait was not counted: {stats:?}"
    );
    assert_eq!(store.checkpoint(), Lsn(COMMITS));
    assert!(
        back.position() > Lsn(COMMITS / 2),
        "once let go, the store behind takes the tables as they fill"
    );
    let mut seen = 0;
    store
        .scan(b"key/", &mut |_, value| {
            seen += 1;
            value.len() == VALUE
        })
        .expect("scan");
    assert_eq!(seen, COMMITS);
}

/// A batch whose one entry fills a table of [`small`] on its own.
fn filler(n: u64) -> ViewBatch {
    let mut batch = ViewBatch::new();
    batch.put(format!("filler/{n}"), vec![n as u8; 1100]);
    batch
}

pub(crate) fn a_table_the_store_behind_holds_is_read_from_there_before_the_next_table_is_handed_on<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(54, SimClock::new(0));
    let back = B::fresh();
    // With these settings every commit hands its table on.
    let mut store = open::<B>(&disk, &back, &small());
    let mut first = filler(0);
    first.put("k", "old");
    store.commit(&first, Lsn(1)).expect("commit");
    assert_eq!(
        back.position(),
        Lsn(1),
        "the first table was not made durable"
    );
    assert_eq!(store.stats().frozen_bytes, 0);

    // The store behind makes nothing durable from here on. The second
    // table deletes `k` and puts `j`; it is handed on and owed.
    back.hold();
    let mut second = ViewBatch::new();
    second.delete("k");
    second.put("j", "new");
    store.commit(&second, Lsn(2)).expect("commit");
    assert!(
        store.stats().frozen_bytes > 0,
        "the second table was not handed on: {:?}",
        store.stats()
    );

    // The next commit waits for the store behind, whose wait makes the
    // second table durable and then finds no room. The commit is refused
    // and the store goes on.
    back.release();
    back.full_after_wait();
    match store.commit(&filler(1), Lsn(3)) {
        Err(StoreError::Full(_)) => {}
        other => panic!("the commit whose wait found no room returned {other:?}"),
    }
    assert!(
        !store.is_failed(),
        "a wait that found no room stopped the store"
    );
    assert_eq!(store.stats().waits, 1, "{:?}", store.stats());
    assert_eq!(
        back.position(),
        Lsn(2),
        "the wait did not make the second table durable"
    );

    // The store behind is held again, and it is ready: the next commit
    // does not wait, and its table is handed on.
    back.hold();
    store.commit(&filler(2), Lsn(3)).expect("commit");
    assert!(
        store.stats().frozen_bytes > 0,
        "the third table was not handed on: {:?}",
        store.stats()
    );
    assert_eq!(store.checkpoint(), Lsn(3));

    // The second table's changes are read, from the store and from a
    // reader alike.
    let reader: Arc<dyn ViewReader> = store.reader().expect("a reader");
    for (view, what) in [
        (Through::Store(&store), "the store"),
        (Through::Reader(&*reader), "a reader"),
    ] {
        assert_eq!(
            (view.get(b"j").expect("get"), view.get(b"k").expect("get")),
            (Some(b"new".to_vec()), None),
            "{what} lost the changes of a table the store behind holds: `j` was put and `k` \
             deleted there"
        );
    }
    back.release();
    store.step().expect("step");
    assert_eq!(back.position(), Lsn(3));
    assert_eq!(store.get(b"j").expect("get"), Some(b"new".to_vec()));
    assert_eq!(store.get(b"k").expect("get"), None);
}

pub(crate) fn a_view_whose_every_commit_the_store_behind_holds_hands_nothing_on_when_it_is_opened<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(48, SimClock::new(0));
    let back = B::fresh();
    let mut batch = ViewBatch::new();
    batch.put("a", "1");
    // With these settings one commit fills the table: it is handed on, and
    // the store behind holds it before the commit returns.
    let mut store = open::<B>(&disk, &back, &small());
    store.commit(&batch, Lsn(1)).expect("commit");
    let stats = store.stats();
    assert_eq!((stats.waits, stats.installs), (0, 1), "{stats:?}");
    assert_eq!(back.position(), Lsn(1));
    drop(store);

    // Opened again, the journal still has that commit's record, and the
    // store behind holds the commit: there is nothing to hand on, and the
    // next commit waits for nothing.
    let mut store = open::<B>(&disk, &back, &small());
    store.commit(&batch, Lsn(2)).expect("commit");
    let stats = store.stats();
    assert_eq!(
        (stats.waits, stats.installs),
        (0, 1),
        "the open handed a table with nothing in it to the store behind, and the first commit \
         waited for it: {stats:?}"
    );
    assert_eq!(back.position(), Lsn(2));
}

pub(crate) fn a_scan_whose_visitor_sleeps_does_not_keep_the_table_handed_on_from_being_freed<
    B: BackUnderTest,
>() {
    const VALUE: usize = 3000;
    let disk = SimDisk::new(49, SimClock::new(0));
    let back = B::fresh();
    let config = DiskViewConfig {
        table_bytes: 16 << 10,
        scan_page_bytes: 256,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * UNIT,
        ..DiskViewConfig::default()
    };
    let mut store = open::<B>(&disk, &back, &config);

    // The store behind takes a table and does not finish with it.
    back.hold();
    let mut committed = 0;
    while store.stats().frozen_bytes == 0 {
        assert!(committed < 20, "no table was handed on");
        let mut batch = ViewBatch::new();
        batch.put(format!("key/{committed:04}"), vec![committed as u8; VALUE]);
        committed += 1;
        store.commit(&batch, Lsn(committed)).expect("commit");
    }
    let held = store.stats().frozen_bytes;

    // A scan on another thread, whose visitor stops at its first entry
    // until it is told to go on. The page it was given was gathered from
    // the table handed on.
    let reader: Arc<dyn ViewReader> = store.reader().expect("a reader");
    let (at_first, reached) = mpsc::channel();
    let (go_on, told) = mpsc::channel::<()>();
    let scanner = thread::spawn(move || {
        let mut seen = 0u64;
        reader
            .scan(b"key/", &mut |_, value| {
                if seen == 0 {
                    at_first.send(()).expect("the test waits for this");
                    // Returns once the test lets go of its end.
                    let _ = told.recv();
                }
                seen += 1;
                value.len() == VALUE
            })
            .expect("scan");
        seen
    });
    reached
        .recv_timeout(Duration::from_secs(120))
        .expect("the scan reached its first entry");

    // While the visitor sleeps the store behind finishes, and the next
    // commit lets go of the table.
    back.release();
    let mut other = ViewBatch::new();
    other.put("other", "entry");
    store.commit(&other, Lsn(committed + 1)).expect("commit");
    let position = back.position();
    let still_held = store.stats().frozen_bytes;
    drop(go_on);
    let seen = scanner.join().expect("the scanning thread");

    assert_eq!(position, Lsn(committed), "the store behind took the table");
    assert_eq!(
        still_held, 0,
        "the table handed on, of {held} bytes, was not freed while the visitor of a scan slept"
    );
    assert_eq!(seen, committed, "the scan went on to every entry");
}

pub(crate) fn steps_with_no_commit_have_the_store_behind_finish_the_table_it_owes<
    B: BackUnderTest,
>() {
    let disk = SimDisk::new(53, SimClock::new(0));
    // A store behind that holds a table durably at the third step after
    // the table was handed to it.
    let back = B::taking(3);
    let mut store = open::<B>(&disk, &back, &small());
    let mut batch = ViewBatch::new();
    batch.put("a", vec![7u8; 2000]);
    // The commit fills the table and hands it on, and has the store behind
    // do the first of the three steps.
    store.commit(&batch, Lsn(1)).expect("commit");
    let stats = store.stats();
    assert!(stats.owed_bytes > 0 && stats.frozen_bytes > 0, "{stats:?}");
    assert_eq!((stats.installs, back.position()), (0, Lsn(0)), "{stats:?}");

    // No commit comes. The second step leaves the table owed; at the third
    // the store behind holds it, and the table is freed.
    assert_eq!(store.step().expect("step"), stats.owed_bytes);
    assert_eq!(back.position(), Lsn(0));
    assert_eq!(store.stats().frozen_bytes, stats.frozen_bytes);
    assert_eq!(store.step().expect("step"), 0);
    let stats = store.stats();
    assert_eq!(
        (stats.owed_bytes, stats.frozen_bytes, stats.installs),
        (0, 0, 1),
        "{stats:?}"
    );
    assert_eq!(back.position(), Lsn(1));
    assert_eq!(store.get(b"a").expect("get"), Some(vec![7u8; 2000]));
    // With nothing owed a step has nothing to do (and does not touch the cache).
    let stats = store.stats();
    assert_eq!(store.step().expect("step"), 0);
    assert_eq!(store.stats(), stats);

    // What the steps made durable is the store behind's after a crash: the
    // open puts nothing back into the table.
    disk.crash();
    drop(store);
    let store = open::<B>(&disk, &back, &small());
    assert_eq!(store.stats().active_bytes, 0);
    assert_eq!(store.checkpoint(), Lsn(1));
    assert_eq!(store.get(b"a").expect("get"), Some(vec![7u8; 2000]));
}

type Entries = BTreeMap<Vec<u8>, Vec<u8>>;

/// A read through a store or through one of its readers.
enum Through<'a> {
    Store(&'a DiskViewStore),
    Reader(&'a dyn ViewReader),
}

impl Through<'_> {
    fn checkpoint(&self) -> Lsn {
        match self {
            Through::Store(store) => store.checkpoint(),
            Through::Reader(reader) => reader.checkpoint(),
        }
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        match self {
            Through::Store(store) => store.get(key),
            Through::Reader(reader) => reader.get(key),
        }
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        match self {
            Through::Store(store) => store.scan(prefix, visit),
            Through::Reader(reader) => reader.scan(prefix, visit),
        }
    }
}

/// Checks a lookup of `key` against the map.
fn same_value(view: &Through<'_>, model: &Entries, key: &[u8], what: &str) {
    let found = view.get(key);
    let found = found.unwrap_or_else(|e| panic!("{what}: a lookup failed: {e}"));
    assert!(
        found.as_ref() == model.get(key),
        "{what}: the key {} reads as {:?} bytes, and the map holds {:?}",
        String::from_utf8_lossy(key),
        found.map(|value| value.len()),
        model.get(key).map(Vec::len)
    );
}

/// Checks a scan of `prefix` that stops after `limit` entries against the
/// map.
fn same_entries(view: &Through<'_>, model: &Entries, prefix: &[u8], limit: usize, what: &str) {
    let mut found: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    view.scan(prefix, &mut |key, value| {
        found.push((key.to_vec(), value.to_vec()));
        found.len() < limit
    })
    .unwrap_or_else(|e| panic!("{what}: a scan failed: {e}"));
    let expected: Vec<(Vec<u8>, Vec<u8>)> = model
        .range(prefix.to_vec()..)
        .take_while(|(key, _)| key.starts_with(prefix))
        .take(limit)
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    assert!(
        found == expected,
        "{what}: a scan of the prefix {:?} that stops after {limit} entries gave {} entries, and \
         the map gives {}, or the same number and other entries",
        String::from_utf8_lossy(prefix),
        found.len(),
        expected.len()
    );
}

/// The map after each commit of a run, by the number of the commit, for a
/// reader that runs beside the commits. The map a commit leaves is put
/// here before the commit begins, and `done` names the last commit that
/// returned.
#[derive(Default)]
struct History {
    maps: Mutex<Vec<Entries>>,
    done: AtomicUsize,
    stop: AtomicBool,
}

impl History {
    fn maps(&self) -> std::sync::MutexGuard<'_, Vec<Entries>> {
        self.maps.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Looks keys up through `reader`, on a thread of its own, until it is
/// told to stop. Each lookup is checked against the maps of the commits
/// that may have been the last applied while it ran: from the last that
/// had returned before it to the last that had begun after it. Returns the
/// number of lookups.
fn read_beside(reader: Arc<dyn ViewReader>, history: Arc<History>, seed: u64) -> JoinHandle<u64> {
    thread::spawn(move || {
        let mut rng = Rng::new(seed ^ 0x6265_7369_6465);
        let mut lookups = 0;
        while !history.stop.load(Ordering::Acquire) {
            let table = ["user", "order", "item"][rng.below(3) as usize];
            let key = format!("{table}/{:03}", rng.below(60)).into_bytes();
            let first = history.done.load(Ordering::Acquire);
            let found = reader
                .get(&key)
                .unwrap_or_else(|e| panic!("seed {seed}: a lookup beside the commits failed: {e}"));
            let maps = history.maps();
            let last = maps.len() - 1;
            assert!(
                maps[first..=last]
                    .iter()
                    .any(|map| map.get(&key) == found.as_ref()),
                "seed {seed}: the key {} read beside the commits as {:?} bytes, which no map from \
                 commit {first} to commit {last} holds",
                String::from_utf8_lossy(&key),
                found.map(|value| value.len())
            );
            drop(maps);
            lookups += 1;
            thread::yield_now();
        }
        lookups
    })
}

/// Stops the reader beside the commits and returns its lookups.
fn stop_beside(beside: JoinHandle<u64>, history: &History) -> u64 {
    history.stop.store(true, Ordering::Release);
    let lookups = match beside.join() {
        Ok(lookups) => lookups,
        Err(panicked) => panic::resume_unwind(panicked),
    };
    history.stop.store(false, Ordering::Release);
    lookups
}

pub(crate) fn the_store_answers_as_a_map_does_through_commits_reads_and_reopenings<
    B: BackUnderTest,
>() {
    const SEEDS: u64 = 60;
    const STEPS: u64 = 120;
    const PREFIXES: [&[u8]; 7] = [
        b"",
        b"user/",
        b"order/",
        b"item/0",
        b"user/01",
        b"item/059",
        b"none/",
    ];
    // The times a store was opened again: in good order, after a crash of
    // the machine, after a crash of the process alone.
    let mut reopenings = [0u64; 3];
    let mut installs = 0;
    let mut lookups_beside = 0;
    for seed in 0..SEEDS {
        let config = match seed % 6 {
            0 | 1 => small(),
            2 | 3 => DiskViewConfig {
                table_bytes: 8 << 10,
                ..small()
            },
            4 => DiskViewConfig {
                table_bytes: 24 << 10,
                scan_page_bytes: 4096,
                ..small()
            },
            _ => DiskViewConfig::default(),
        };
        let disk = SimDisk::new(1000 + seed, SimClock::new(0));
        let back = B::taking(1 + (seed % 3) as u32);
        let mut rng = Rng::new(seed ^ 0x6d6f_6465);
        let some_key = |rng: &mut Rng| {
            let table = ["user", "order", "item"][rng.below(3) as usize];
            format!("{table}/{:03}", rng.below(60)).into_bytes()
        };
        let mut model = Entries::new();
        let mut checkpoint = 0;
        let mut store = open::<B>(&disk, &back, &config);
        // A reader on a thread of its own looks keys up while the commits
        // go on.
        let history = Arc::new(History::default());
        history.maps().push(Entries::new());
        let mut commits = 0;
        let mut beside = read_beside(
            store.reader().expect("a reader"),
            Arc::clone(&history),
            seed,
        );
        for step in 0..STEPS {
            let what = format!("seed {seed}, step {step}");
            match rng.below(20) {
                0 => {
                    // The store is let go of, in good order or by a crash,
                    // and opened again. A reader taken before outlives it,
                    // and answers as the store did.
                    let reader: Arc<dyn ViewReader> = store.reader().expect("a reader");
                    installs += store.stats().installs;
                    lookups_beside += stop_beside(beside, &history);
                    drop(store);
                    let how = rng.below(3) as usize;
                    match how {
                        0 => {}
                        1 => disk.crash(),
                        _ => disk.crash_process(),
                    }
                    reopenings[how] += 1;
                    let old = Through::Reader(&*reader);
                    assert_eq!(old.checkpoint(), Lsn(checkpoint), "{what}");
                    same_entries(&old, &model, b"", usize::MAX, &what);

                    store = open::<B>(&disk, &back, &config);
                    assert_eq!(store.damage(), None, "{what}");
                    assert_eq!(store.checkpoint(), Lsn(checkpoint), "{what}");
                    same_entries(&Through::Store(&store), &model, b"", usize::MAX, &what);
                    beside = read_beside(
                        store.reader().expect("a reader"),
                        Arc::clone(&history),
                        seed,
                    );
                }
                1..=9 => {
                    let mut batch = ViewBatch::new();
                    for _ in 0..rng.below(5) {
                        let len = if rng.chance(1, 8) {
                            rng.range(1000, 3000)
                        } else {
                            rng.below(120)
                        };
                        let mut value = vec![0u8; len as usize];
                        rng.fill(&mut value);
                        batch.put(some_key(&mut rng), value);
                    }
                    for _ in 0..rng.below(3) {
                        batch.delete(some_key(&mut rng));
                    }
                    checkpoint += rng.below(3);
                    for (key, value) in &batch.puts {
                        model.insert(key.clone(), value.clone());
                    }
                    for key in &batch.deletes {
                        model.remove(key);
                    }
                    history.maps().push(model.clone());
                    store
                        .commit(&batch, Lsn(checkpoint))
                        .unwrap_or_else(|e| panic!("{what}: a commit failed: {e}"));
                    commits += 1;
                    history.done.store(commits, Ordering::Release);
                    assert_eq!(store.checkpoint(), Lsn(checkpoint), "{what}");
                }
                read => {
                    let reader: Arc<dyn ViewReader> = store.reader().expect("a reader");
                    let view = if rng.chance(1, 2) {
                        Through::Store(&store)
                    } else {
                        Through::Reader(&*reader)
                    };
                    if read < 15 {
                        same_value(&view, &model, &some_key(&mut rng), &what);
                    } else {
                        let prefix = PREFIXES[rng.below(PREFIXES.len() as u64) as usize];
                        let limit = if rng.chance(1, 3) {
                            1 + rng.below(7) as usize
                        } else {
                            usize::MAX
                        };
                        same_entries(&view, &model, prefix, limit, &what);
                    }
                }
            }
        }

        // At the end the machine crashes, and everything is there.
        let what = format!("seed {seed}, at the end");
        installs += store.stats().installs;
        lookups_beside += stop_beside(beside, &history);
        drop(store);
        disk.crash();
        let store = open::<B>(&disk, &back, &config);
        assert_eq!(store.damage(), None, "{what}");
        assert_eq!(store.checkpoint(), Lsn(checkpoint), "{what}");
        let view = Through::Store(&store);
        same_entries(&view, &model, b"", usize::MAX, &what);
        for key in model.keys().take(20) {
            same_value(&view, &model, key, &what);
        }
    }
    assert!(
        reopenings.iter().all(|times| *times > 20),
        "the stores were opened again {reopenings:?} times: in good order, after a crash of the \
         machine, after a crash of the process"
    );
    assert!(
        installs > SEEDS,
        "the stores behind took {installs} tables in all"
    );
    assert!(
        lookups_beside > SEEDS * 10,
        "the readers beside the commits looked up {lookups_beside} keys in all"
    );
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
/// mod front;
/// use front::*;
/// dview_front_over!(on_disk, TheStoreBehind);
/// ```
///
/// The tests over the one kept in memory run in that file too.
macro_rules! dview_front_over {
    ($name:ident, $back:ty) => {
        mod $name {
            #[test]
            fn the_conformance_suite_passes_with_the_default_settings() {
                super::the_conformance_suite_passes_with_the_default_settings::<$back>();
            }

            #[test]
            fn the_store_counts_every_commit() {
                super::the_store_counts_every_commit::<$back>();
            }

            #[test]
            fn the_conformance_suite_passes_with_a_crash_before_every_reopening() {
                super::the_conformance_suite_passes_with_a_crash_before_every_reopening::<$back>();
            }

            #[test]
            fn the_conformance_suite_passes_with_small_settings() {
                super::the_conformance_suite_passes_with_small_settings::<$back>();
            }

            #[test]
            fn the_conformance_suite_passes_with_small_settings_and_a_crash_before_every_reopening() {
                super::the_conformance_suite_passes_with_small_settings_and_a_crash_before_every_reopening::<$back>();
            }

            #[test]
            fn a_segment_too_small_for_the_largest_batch_is_refused_at_open() {
                super::a_segment_too_small_for_the_largest_batch_is_refused_at_open::<$back>();
            }

            #[test]
            fn a_commit_that_repeats_its_checkpoint_with_changes_is_replayed_after_a_crash() {
                super::a_commit_that_repeats_its_checkpoint_with_changes_is_replayed_after_a_crash::<$back>();
            }

            #[test]
            fn a_commit_waits_for_a_store_behind_that_does_not_finish_and_memory_and_journal_stay_bounded() {
                super::a_commit_waits_for_a_store_behind_that_does_not_finish_and_memory_and_journal_stay_bounded::<$back>();
            }

            #[test]
            fn a_table_the_store_behind_holds_is_read_from_there_before_the_next_table_is_handed_on() {
                super::a_table_the_store_behind_holds_is_read_from_there_before_the_next_table_is_handed_on::<$back>();
            }

            #[test]
            fn a_view_whose_every_commit_the_store_behind_holds_hands_nothing_on_when_it_is_opened() {
                super::a_view_whose_every_commit_the_store_behind_holds_hands_nothing_on_when_it_is_opened::<$back>();
            }

            #[test]
            fn a_scan_whose_visitor_sleeps_does_not_keep_the_table_handed_on_from_being_freed() {
                super::a_scan_whose_visitor_sleeps_does_not_keep_the_table_handed_on_from_being_freed::<$back>();
            }

            #[test]
            fn steps_with_no_commit_have_the_store_behind_finish_the_table_it_owes() {
                super::steps_with_no_commit_have_the_store_behind_finish_the_table_it_owes::<$back>();
            }

            #[test]
            fn the_store_answers_as_a_map_does_through_commits_reads_and_reopenings() {
                super::the_store_answers_as_a_map_does_through_commits_reads_and_reopenings::<$back>();
            }
        }
    };
}

dview_front_over!(mem_back, zero_rs_store::dview::MemBackDisk);
dview_front_over!(run_back, zero_rs_store::dview::RunsUnderTest);
dview_front_over!(state_back, zero_rs_store::dview::StateRunsUnderTest);
