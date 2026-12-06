//! The file-backed view store while its caller is catching up: it holds
//! back the batches it takes until they come to half of what it may hold,
//! and then writes them as one group with one sync, and once more when the
//! caller says it has caught up. A batch is still read, and counted
//! durable, only once the sync of its group is done, and after a crash at
//! any step every group is there whole or not at all.

use std::collections::BTreeMap;

use zero_rs_store::{FileViewStore, ViewConfig};
use zr_base::Rng;
use zr_base::crc::crc32c_append;
use zr_core::{Lsn, Submitted, ViewBatch, ViewReader, ViewStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

const DIR: &str = "view";
/// Longer than any write and sync of the simulated disk takes.
const LATER: u64 = 1_000_000_000;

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

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk, config: ViewConfig) -> FileViewStore {
    FileViewStore::open(disk.dir(DIR), config).unwrap_or_else(|e| panic!("open: {e}"))
}

/// Settings under which the journal is never due for compaction, and the
/// store holds at most `bound` bytes of batches.
fn bounded(bound: usize) -> ViewConfig {
    ViewConfig {
        compact_min_bytes: u64::MAX,
        max_pending_bytes: bound,
        ..ViewConfig::default()
    }
}

/// Everything a store holds, read through its interface.
fn read_back(store: &dyn ViewStore) -> Model {
    let mut entries = BTreeMap::new();
    store
        .scan(b"", &mut |key, value| {
            entries.insert(key.to_vec(), value.to_vec());
            true
        })
        .expect("scan");
    Model {
        entries,
        checkpoint: store.checkpoint().0,
    }
}

/// Everything a reader of a store shows.
fn read_reader(reader: &dyn ViewReader) -> Model {
    let mut entries = BTreeMap::new();
    reader
        .scan(b"", &mut |key, value| {
            entries.insert(key.to_vec(), value.to_vec());
            true
        })
        .expect("scan");
    Model {
        entries,
        checkpoint: reader.checkpoint().0,
    }
}

/// Hands `batch` to `store`, which must take it.
fn take(store: &mut FileViewStore, batch: ViewBatch, checkpoint: u64) {
    match store.submit(batch, Lsn(checkpoint)) {
        Ok(Submitted::Taken) => {}
        Ok(Submitted::Full(_)) => panic!("the store gave back the batch at {checkpoint}"),
        Err(e) => panic!("the batch at {checkpoint} was refused: {e}"),
    }
}

/// How many writes with their syncs `steps` has seen since its step `from`.
fn write_syncs(steps: &IoSteps, from: usize) -> usize {
    steps.trace()[from..]
        .iter()
        .filter(|kind| **kind == StepKind::WriteSync)
        .count()
}

/// The generation of `store` and the length its journal has on the disk,
/// with what is being written to it.
fn journal_on_disk(disk: &SimDisk, store: &FileViewStore) -> (u64, usize) {
    let generation = store.generation();
    let name = format!("view-{generation:020}.journal");
    let len = disk.read_file(DIR, &name).map_or(0, |file| file.len());
    (generation, len)
}

/// Whether a call that returned with no crash in it sent a group: the
/// journal grew on the disk in it, from `before` to `after` (each as
/// [`journal_on_disk`] says), where a journal begun in the call counts as
/// grown from `fresh`, the length of a new one.
fn sent_in(before: (u64, usize), after: (u64, usize), fresh: usize) -> bool {
    let from = if after.0 == before.0 { before.1 } else { fresh };
    after.1 > from
}

/// A batch that puts one key and counts 1,024 bytes as a record's payload:
/// 16, and 8 for the put, a key of 9 bytes and a value of 991.
fn kilobyte(n: u64) -> ViewBatch {
    let mut batch = ViewBatch::new();
    batch.put(format!("key/{n:05}"), vec![n as u8; 991]);
    batch
}

/// Takes the batches `1..=count` of [`kilobyte`] one at a time, the
/// write of each group done before the next batch, into a store that holds
/// at most 64 KiB; with the caller catching up, or not. Returns the writes
/// and syncs of the journal and the store's checkpoint after each batch.
fn take_kilobytes(count: u64, catching_up: bool) -> (usize, Vec<u64>) {
    let (disk, clock) = sim(7);
    let steps = IoSteps::new();
    let mut store =
        FileViewStore::open(steps.wrap(disk.dir(DIR)), bounded(64 << 10)).expect("open");
    let opened = steps.trace().len();
    store.set_catching_up(catching_up).expect("catching up");
    let mut model = Model::default();
    let mut shown = Vec::new();
    for n in 1..=count {
        let batch = kilobyte(n);
        model.apply(&batch, n);
        take(&mut store, batch, n);
        clock.advance(LATER);
        store.poll_durable().expect("poll");
        shown.push(store.checkpoint().0);
    }
    store.set_catching_up(false).expect("caught up");
    while store.checkpoint() != Lsn(count) {
        clock.advance(LATER);
        store.poll_durable().expect("poll");
    }
    assert!(read_back(&store) == model);
    disk.crash();
    drop(store);
    let found = read_back(&open(&disk, bounded(64 << 10)));
    assert!(
        found == model,
        "after a crash the store holds {}, not {}",
        found.describe(),
        model.describe()
    );
    (write_syncs(&steps, opened), shown)
}

#[test]
fn a_view_catching_up_syncs_each_time_half_its_bound_waits_and_once_more_when_catch_up_ends() {
    // Half of 64 KiB is 32 batches: ten groups of 32, and the last ten
    // batches when catch-up ends.
    let (syncs, shown) = take_kilobytes(330, true);
    assert_eq!(syncs, 11, "writes and syncs of a catch-up of 330 batches");
    // Until catch-up ends, a reader sees whole groups, each once its sync
    // is done.
    for (n, at) in (1..=330u64).zip(&shown) {
        assert_eq!(*at, n / 32 * 32, "the checkpoint shown after batch {n}");
    }
    // Not catching up, each batch goes out as soon as the write before it
    // is done.
    let (syncs, shown) = take_kilobytes(330, false);
    assert_eq!(
        syncs, 330,
        "writes and syncs of 330 batches not catching up"
    );
    assert_eq!(shown, (1..=330).collect::<Vec<u64>>());
}

#[test]
fn a_view_catching_up_that_holds_its_bound_sends_what_it_holds_and_gives_the_batch_back() {
    let (disk, clock) = sim(8);
    // A write is done as soon as it is asked for, so that the commit below
    // does not wait for a clock that stands still.
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let steps = IoSteps::new();
    let mut store = FileViewStore::open(steps.wrap(disk.dir(DIR)), bounded(10_000)).expect("open");
    let opened = steps.trace().len();
    store.set_catching_up(true).expect("catching up");
    let one = |n: u64, len: usize| {
        let mut batch = ViewBatch::new();
        batch.put(format!("key/{n}"), vec![n as u8; len]);
        batch
    };
    // 16 + 8 + 5 + 3000 = 3029 bytes, under half the bound: held back.
    take(&mut store, one(1, 3000), 1);
    assert_eq!(write_syncs(&steps, opened), 0);
    // 8029 more would pass the bound: the batch is given back, and what the
    // store holds goes out, so that the caller's next try finds room.
    match store.submit(one(2, 8000), Lsn(2)) {
        Ok(Submitted::Full(back)) => assert_eq!(back.puts, one(2, 8000).puts),
        other => panic!("a batch over the bound: {other:?}"),
    }
    assert_eq!(write_syncs(&steps, opened), 1);
    assert_eq!(store.checkpoint(), Lsn(0));
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(1));
    // Over half the bound on its own: it goes out at once.
    take(&mut store, one(2, 8000), 2);
    assert_eq!(write_syncs(&steps, opened), 2);
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(2));
    // A commit writes out what is held back before its own batch.
    take(&mut store, one(3, 10), 3);
    assert_eq!(write_syncs(&steps, opened), 2);
    store.commit(&one(4, 10), Lsn(4)).expect("commit");
    assert_eq!(store.checkpoint(), Lsn(4));
    assert!(store.get(b"key/3").expect("get").is_some());
    disk.crash();
    drop(store);
    let store = open(&disk, bounded(10_000));
    assert_eq!(store.checkpoint(), Lsn(4));
    for n in 1..=4u64 {
        assert!(
            store
                .get(format!("key/{n}").as_bytes())
                .expect("get")
                .is_some(),
            "key/{n} after a crash"
        );
    }
}

/// When the scenario of [`catch_up_run`] crashes the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crash {
    /// It does not: every batch is made durable, and then the machine
    /// crashes.
    Never,
    /// Just before step `n` of the store's operations on the disk.
    AtStep(u64),
    /// Between two calls to the store, before call `n`.
    BeforeCall(usize),
}

/// What the runs of [`catch_up_run`] came to.
#[derive(Default)]
struct Tally {
    /// Calls after which batches taken while the caller was catching up
    /// were not yet sent.
    held_back: u64,
    /// Crashes after which the store held more than it had shown.
    beyond: u64,
    /// Runs that compacted.
    generations: u64,
}

/// Settings of the run of `seed`: a small bound, so that groups are held
/// back and given back, and a journal compacted every few groups, in one
/// step or over several.
fn run_config(seed: u64) -> ViewConfig {
    ViewConfig {
        compact_min_bytes: [300, 12 << 10][(seed % 2) as usize],
        compact_ratio: [0, 2][((seed / 2) % 2) as usize],
        compact_step_bytes: [200, u64::MAX][((seed / 4) % 2) as usize],
        max_pending_bytes: [6_000, 20_000][((seed / 8) % 2) as usize],
        ..ViewConfig::default()
    }
}

/// The next batch on top of `model`, with its checkpoint, which is always
/// ahead of the model's so that a checkpoint names one state.
fn next_batch(rng: &mut Rng, model: &Model) -> (ViewBatch, u64) {
    let mut batch = ViewBatch::new();
    for _ in 0..rng.below(3) {
        let mut value = vec![0u8; rng.below(1500) as usize];
        rng.fill(&mut value);
        batch.put(format!("user/{:02}", rng.below(8)), value);
    }
    if rng.chance(1, 3) {
        batch.delete(format!("user/{:02}", rng.below(8)));
    }
    (batch, model.checkpoint + 1 + rng.below(2))
}

const CALLS: usize = 40;

/// Runs the scenario of `seed`: batches submitted, the store polled as the
/// clock moves on, and the caller now catching up and now not, in an order
/// the seed decides, until `crash`; then the machine crashes. The store
/// must then hold one of the states it was given, at the end of a group it
/// sent or at what it had shown, and never less than it had shown. Returns
/// the steps of the run and the number of calls made to the store.
fn catch_up_run(seed: u64, crash: Crash, tally: &mut Tally) -> (Vec<StepKind>, usize) {
    let what = format!("seed {seed}, crash {crash:?}");
    let (disk, clock) = sim(seed);
    let steps = match crash {
        Crash::AtStep(n) => {
            let disk = disk.clone();
            IoSteps::crash_at(n, move || disk.crash())
        }
        _ => IoSteps::new(),
    };
    let config = run_config(seed);
    let Ok(mut store) = FileViewStore::open(steps.wrap(disk.dir(DIR)), config.clone()) else {
        assert!(steps.crashed(), "{what}: opening failed without a crash");
        return (steps.trace(), 0);
    };
    let reader = store.reader().expect("a reader");
    let fresh = journal_on_disk(&disk, &store).1;
    let mut rng = Rng::new(seed ^ 0x5eed_ca7c);
    // The state after each batch taken, in order, from the empty view.
    let mut states = vec![Model::default()];
    // The states a crash may leave: the end of each group sent.
    let mut ends = vec![0usize];
    let mut catching_up = false;
    let mut calls = 0;
    let mut crashed = false;
    let mut failed = false;
    for call in 0..CALLS {
        if crash == Crash::BeforeCall(call) {
            disk.crash();
            crashed = true;
            break;
        }
        calls += 1;
        let before = journal_on_disk(&disk, &store);
        let roll = rng.below(10);
        let result = if roll < 6 {
            let last = states.last().expect("the empty view").clone();
            let (batch, checkpoint) = next_batch(&mut rng, &last);
            let mut next = last;
            next.apply(&batch, checkpoint);
            match store.submit(batch, Lsn(checkpoint)) {
                Ok(Submitted::Taken) => {
                    states.push(next);
                    Ok(())
                }
                Ok(Submitted::Full(_)) => Ok(()),
                Err(e) => Err(e),
            }
        } else if roll < 9 {
            clock.advance(rng.below(400_000));
            store.poll_durable().map(|_| ())
        } else {
            catching_up = !catching_up;
            store.set_catching_up(catching_up)
        };
        // A call that failed sent no group: the write of a group is the last
        // thing a call begins.
        if result.is_ok()
            && !steps.crashed()
            && sent_in(before, journal_on_disk(&disk, &store), fresh)
        {
            // The group sent holds every batch taken and not yet sent.
            ends.push(states.len() - 1);
        } else if catching_up && *ends.last().expect("the empty view") < states.len() - 1 {
            tally.held_back += 1;
        }
        if let Err(e) = result {
            assert!(
                steps.crashed(),
                "{what}: a call failed without a crash: {e}"
            );
            failed = true;
            break;
        }
        // A reader shows a state the store was given, whole.
        let shown = read_reader(&*reader);
        assert!(
            states.contains(&shown),
            "{what}: a reader shows {}, which is no state the store was given",
            shown.describe()
        );
    }
    if !crashed && !failed && !steps.crashed() {
        // Everything taken is written out and made durable, unless a crash
        // comes first.
        let before = journal_on_disk(&disk, &store);
        let done = store.set_catching_up(false);
        if done.is_ok()
            && !steps.crashed()
            && sent_in(before, journal_on_disk(&disk, &store), fresh)
        {
            ends.push(states.len() - 1);
        }
        let last = states.last().expect("the empty view").checkpoint;
        if done.is_ok() {
            // What waits for the end of a compaction goes out at a poll.
            while store.checkpoint() != Lsn(last) && !steps.crashed() {
                clock.advance(LATER);
                let before = journal_on_disk(&disk, &store);
                if store.poll_durable().is_err() {
                    break;
                }
                if !steps.crashed() && sent_in(before, journal_on_disk(&disk, &store), fresh) {
                    ends.push(states.len() - 1);
                }
            }
        }
    }
    // What the store has shown, which a crash must not take away.
    let shown = states
        .iter()
        .position(|state| state.checkpoint == store.checkpoint().0)
        .expect("a checkpoint the store was given");
    assert!(read_back(&store) == states[shown], "{what}");
    tally.generations += store.generation();
    let trace = steps.trace();
    disk.crash();
    drop(store);

    let store = open(&disk, config);
    let found = read_back(&store);
    let at = states
        .iter()
        .rposition(|state| *state == found)
        .unwrap_or_else(|| {
            panic!(
                "{what}: after a crash the store holds {}, which is no state it was given",
                found.describe()
            )
        });
    assert!(
        at >= shown,
        "{what}: after a crash the store holds {}, less than the {} it had shown",
        found.describe(),
        states[shown].describe()
    );
    assert!(
        at == shown || ends.contains(&at),
        "{what}: after a crash the store holds {}, which ends no group it sent",
        found.describe()
    );
    if at > shown {
        tally.beyond += 1;
    }
    (trace, calls)
}

#[test]
fn a_crash_at_any_step_of_a_catch_up_leaves_every_group_whole_or_not_at_all() {
    let mut tally = Tally::default();
    for seed in 0..16 {
        let (trace, calls) = catch_up_run(seed, Crash::Never, &mut tally);
        for step in 1..=trace.len() as u64 {
            catch_up_run(seed, Crash::AtStep(step), &mut tally);
        }
        for call in 0..calls {
            catch_up_run(seed, Crash::BeforeCall(call), &mut tally);
        }
    }
    assert!(tally.held_back > 0, "no group was held back");
    assert!(
        tally.beyond > 0,
        "no crash left a group whose sync was done before it was shown"
    );
    assert!(tally.generations > 0, "no store compacted");
}
