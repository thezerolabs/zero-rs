//! Batches handed to the file-backed view store with `submit`, on a
//! simulated disk whose clock the tests move: the store writes them in
//! groups while its caller goes on, each group one record, one write and
//! one sync; it applies a batch only once the sync of its group is done;
//! and after a crash at any step, every group is there whole or not at all.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use zero_rs_store::{FileViewStore, MemViewStore, ViewConfig};
use zr_base::Rng;
use zr_base::crc::crc32c_append;
use zr_core::{Lsn, StoreError, Submitted, ViewBatch, ViewStore};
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

/// Settings under which the journal is never due for compaction.
fn quiet() -> ViewConfig {
    ViewConfig {
        compact_min_bytes: u64::MAX,
        ..ViewConfig::default()
    }
}

/// Everything a store holds, read through its interface.
fn read_back(store: &FileViewStore) -> Model {
    let mut entries = BTreeMap::new();
    store
        .scan(b"", &mut |key, value| {
            entries.insert(key.to_vec(), value.to_vec());
            true
        })
        .expect("scan");
    assert_eq!(entries.len(), store.len());
    for (key, value) in entries.iter().take(3) {
        assert_eq!(store.get(key).expect("get").as_ref(), Some(value));
    }
    Model {
        entries,
        checkpoint: store.checkpoint().0,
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

/// How many steps of `kind` `steps` has seen since its step `from`.
fn count(steps: &IoSteps, from: usize, kind: StepKind) -> usize {
    steps.trace()[from..].iter().filter(|k| **k == kind).count()
}

/// Checks what a store holds after a crash against what it may hold: the
/// state the store had made durable, or that state with the group being
/// written applied whole. Returns whether it is the latter.
fn settle(found: &Model, acked: &Model, in_doubt: Option<&Model>, what: &str) -> bool {
    if in_doubt == Some(found) {
        return true;
    }
    if found == acked {
        return false;
    }
    panic!(
        "{what}: the store holds {}; with what it had made durable it would hold {}, and with \
         the group being written as well {}",
        found.describe(),
        acked.describe(),
        in_doubt.map_or("(no group was being written)".to_string(), Model::describe)
    );
}

#[test]
fn a_store_that_does_not_write_in_the_background_has_made_a_batch_durable_when_it_takes_it() {
    let mut store = MemViewStore::new();
    let mut batch = ViewBatch::new();
    batch.put("a", "1");
    assert!(matches!(store.submit(batch, Lsn(3)), Ok(Submitted::Taken)));
    assert_eq!(store.checkpoint(), Lsn(3));
    assert_eq!(store.get(b"a").expect("get"), Some(b"1".to_vec()));
    assert_eq!(store.poll_durable().expect("poll"), Lsn(3));
    store.wait_durable(Duration::from_secs(3600));
}

#[test]
fn a_submitted_batch_is_read_only_once_the_sync_of_its_write_is_done() {
    let (disk, clock) = sim(1);
    let mut store = open(&disk, quiet());
    let reader = store.reader().expect("a reader");
    let mut batch = ViewBatch::new();
    batch.put("a", "1");
    batch.put("b", "2");
    take(&mut store, batch, 5);
    // The clock stands still, so the write and its sync do not end: however
    // often the store is asked, nothing of the batch shows.
    for _ in 0..3 {
        assert_eq!(store.poll_durable().expect("poll"), Lsn(0));
        assert_eq!(store.checkpoint(), Lsn(0));
        assert_eq!(reader.checkpoint(), Lsn(0));
        assert_eq!(store.get(b"a").expect("get"), None);
        assert_eq!(reader.get(b"b").expect("get"), None);
        store.wait_durable(Duration::ZERO);
    }
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(5));
    assert_eq!(reader.checkpoint(), Lsn(5));
    assert_eq!(reader.get(b"a").expect("get"), Some(b"1".to_vec()));
    assert_eq!(store.get(b"b").expect("get"), Some(b"2".to_vec()));
    disk.crash();
    drop(store);
    let store = open(&disk, quiet());
    assert_eq!(store.checkpoint(), Lsn(5));
    assert_eq!(store.get(b"a").expect("get"), Some(b"1".to_vec()));
    assert_eq!(store.get(b"b").expect("get"), Some(b"2".to_vec()));
}

#[test]
fn batches_that_wait_for_a_write_go_out_together_in_one_write_and_one_sync() {
    let (disk, clock) = sim(2);
    let steps = IoSteps::new();
    let mut store = FileViewStore::open(steps.wrap(disk.dir(DIR)), quiet()).expect("open");
    let opened = steps.trace().len();
    let mut model = Model::default();
    for checkpoint in 1..=10u64 {
        let mut batch = ViewBatch::new();
        batch.put(format!("key/{checkpoint:02}"), vec![checkpoint as u8; 700]);
        if checkpoint > 1 {
            batch.delete(format!("key/{:02}", checkpoint - 1));
        }
        model.apply(&batch, checkpoint);
        take(&mut store, batch, checkpoint);
    }
    // The first batch went out at once, alone; the nine after it wait.
    assert_eq!(steps.trace()[opened..], [StepKind::WriteSync]);
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(1));
    // Its write done, the nine go out as one.
    assert_eq!(
        steps.trace()[opened..],
        [StepKind::WriteSync, StepKind::WriteSync]
    );
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(10));
    assert_eq!(
        steps.trace()[opened..],
        [StepKind::WriteSync, StepKind::WriteSync]
    );
    assert!(read_back(&store) == model);
    disk.crash();
    drop(store);
    assert!(read_back(&open(&disk, quiet())) == model);
}

#[test]
fn a_group_leaves_each_key_as_its_batches_applied_one_after_another_leave_it() {
    for seed in 0..200 {
        let (disk, clock) = sim(seed);
        let steps = IoSteps::new();
        let mut store = FileViewStore::open(steps.wrap(disk.dir(DIR)), quiet()).expect("open");
        let opened = steps.trace().len();
        let mut rng = Rng::new(seed);
        let mut model = Model::default();
        for round in 0..3 {
            // Few keys, so that batches of a group put and delete the same
            // ones, and a batch at times both puts and deletes one.
            for _ in 0..rng.range(2, 7) {
                let mut batch = ViewBatch::new();
                for _ in 0..rng.below(4) {
                    batch.put(format!("k{}", rng.below(4)), format!("v{}", rng.below(100)));
                }
                for _ in 0..rng.below(3) {
                    batch.delete(format!("k{}", rng.below(4)));
                }
                let checkpoint = model.checkpoint + 1;
                model.apply(&batch, checkpoint);
                take(&mut store, batch, checkpoint);
            }
            clock.advance(LATER);
            store.poll_durable().expect("poll");
            clock.advance(LATER);
            assert_eq!(store.poll_durable().expect("poll"), Lsn(model.checkpoint));
            assert!(
                read_back(&store) == model,
                "seed {seed}, round {round}: the store holds {}, not {}",
                read_back(&store).describe(),
                model.describe()
            );
        }
        // Each round, one batch alone and then the rest as one group.
        assert_eq!(count(&steps, opened, StepKind::WriteSync), 6, "seed {seed}");
        disk.crash();
        drop(store);
        let found = read_back(&open(&disk, quiet()));
        assert!(
            found == model,
            "seed {seed}: replayed, the store holds {}, not {}",
            found.describe(),
            model.describe()
        );
    }
}

/// A batch of a few puts, some longer than a write unit of the simulated
/// disk, so that a group of them spans several units, and a delete or two.
fn big_batch(rng: &mut Rng, model: &Model) -> (ViewBatch, u64) {
    let mut batch = ViewBatch::new();
    for _ in 0..rng.range(1, 3) {
        let mut value = vec![0u8; rng.range(1000, 3000) as usize];
        rng.fill(&mut value);
        batch.put(format!("key/{:02}", rng.below(20)), value);
    }
    for _ in 0..rng.below(3) {
        batch.delete(format!("key/{:02}", rng.below(20)));
    }
    (batch, model.checkpoint + 1)
}

#[test]
fn a_crash_while_a_group_is_written_leaves_all_of_it_or_none_of_it() {
    let (mut whole, mut none) = (0, 0);
    for seed in 0..300 {
        let what = format!("seed {seed}");
        let (disk, clock) = sim(seed);
        if seed % 3 == 0 {
            // Torn writes lose or keep whole blocks of 4 KiB, some as noise.
            disk.set_faults(Faults {
                crash_tear_block: (1, 2),
                ..Faults::default()
            });
        }
        let mut store = open(&disk, quiet());
        let mut rng = Rng::new(seed);
        let mut acked = Model::default();
        let mut in_doubt = None;
        let groups = rng.range(1, 3);
        for group in 1..=groups {
            // One batch goes out alone; those after it wait for its write
            // and then go out together, as one record over several units.
            let mut pending = acked.clone();
            let (first, checkpoint) = big_batch(&mut rng, &pending);
            pending.apply(&first, checkpoint);
            take(&mut store, first, checkpoint);
            let alone = pending.clone();
            for _ in 0..rng.range(2, 5) {
                let (batch, checkpoint) = big_batch(&mut rng, &pending);
                pending.apply(&batch, checkpoint);
                take(&mut store, batch, checkpoint);
            }
            clock.advance(LATER);
            assert_eq!(
                store.poll_durable().expect("poll"),
                Lsn(alone.checkpoint),
                "{what}"
            );
            acked = alone;
            if group == groups {
                in_doubt = Some(pending);
                break;
            }
            clock.advance(LATER);
            assert_eq!(
                store.poll_durable().expect("poll"),
                Lsn(pending.checkpoint),
                "{what}"
            );
            acked = pending;
        }
        assert!(read_back(&store) == acked, "{what}");
        if seed % 4 == 1 {
            disk.crash_process();
        } else {
            disk.crash();
        }
        drop(store);
        let store = open(&disk, quiet());
        if settle(&read_back(&store), &acked, in_doubt.as_ref(), &what) {
            whole += 1;
        } else {
            none += 1;
        }
    }
    assert!(
        whole > 0 && none > 0,
        "a group cut short by a crash should sometimes be there whole ({whole}) and sometimes \
         not at all ({none})"
    );
}

/// Where a run of [`group_run`] crashes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Crash {
    /// It does not: every batch is made durable, and then the machine
    /// crashes.
    Never,
    /// Just before step `n` of the store's operations on the disk.
    AtStep(u64),
    /// Between two calls to the store, before call `n`.
    BeforeCall(usize),
}

/// What the runs of [`group_run`] came across, to check they were not all
/// alike.
#[derive(Default)]
struct GroupTally {
    /// Crashes while a group was being written, after which the store held
    /// it whole, and after which it held none of it.
    whole: u64,
    none: u64,
    /// The kinds of step that a crash after the store had opened fell on.
    kinds: BTreeSet<String>,
    generations: u64,
    /// Runs in which a compaction spread over several groups was under way.
    spread: u64,
}

/// Settings under which a journal is compacted every few groups, in one
/// step or over several.
fn group_config(seed: u64) -> ViewConfig {
    ViewConfig {
        compact_min_bytes: [300, 12 << 10][(seed % 2) as usize],
        compact_ratio: [0, 1, 2][((seed / 2) % 3) as usize],
        compact_step_bytes: [0, 200, 1500, u64::MAX][((seed / 6) % 4) as usize],
        ..ViewConfig::default()
    }
}

/// The next batch to submit on top of `model`, with its checkpoint, which
/// is always ahead of the model's so that a checkpoint names one state.
fn group_batch(rng: &mut Rng, model: &Model) -> (ViewBatch, u64) {
    let mut batch = ViewBatch::new();
    for _ in 0..rng.below(3) {
        let len = match rng.below(4) {
            0 => rng.below(3000) as usize,
            _ => rng.below(400) as usize,
        };
        let mut value = vec![0u8; len];
        rng.fill(&mut value);
        let table = ["user", "order", "item"][rng.below(3) as usize];
        batch.put(format!("{table}/{:02}", rng.below(6)), value);
    }
    for _ in 0..rng.below(3) {
        let table = ["user", "order", "item"][rng.below(3) as usize];
        batch.delete(format!("{table}/{:02}", rng.below(6)));
    }
    (batch, model.checkpoint + 1 + rng.below(2))
}

const CALLS: usize = 24;

/// The generation of `store` and the length its journal has on the disk,
/// with what is being written to it.
fn journal_on_disk(disk: &SimDisk, store: &FileViewStore) -> (u64, usize) {
    let generation = store.generation();
    let name = format!("view-{generation:020}.journal");
    let len = disk.read_file(DIR, &name).map_or(0, |file| file.len());
    (generation, len)
}

/// [`group_run`]'s picture of what is being written, taken from what the
/// journal of the store holds on the disk, writes in flight included: a
/// call sent a group when the journal grew in it, and the group holds every
/// batch taken until then. The batches that wait may go out at any call
/// after the write before them is done, or later, once the end of a
/// compaction is done.
struct Sends {
    /// The length of a new journal.
    fresh: usize,
    /// The generation and the journal's length before the call.
    before: (u64, usize),
    /// The last batch of the group sent last.
    flying: Option<usize>,
}

impl Sends {
    fn new(disk: &SimDisk, store: &FileViewStore) -> Sends {
        let before = journal_on_disk(disk, store);
        Sends {
            fresh: before.1,
            before,
            flying: None,
        }
    }

    /// Notes the journal before a call.
    fn before(&mut self, disk: &SimDisk, store: &FileViewStore) {
        self.before = journal_on_disk(disk, store);
    }

    /// Notes a call that returned with no crash in it, when the last batch
    /// taken is `last`: a journal begun in the call counts as grown from
    /// the length of a new one.
    fn after(&mut self, disk: &SimDisk, store: &FileViewStore, last: usize) {
        let (generation, len) = journal_on_disk(disk, store);
        let from = if generation == self.before.0 {
            self.before.1
        } else {
            self.fresh
        };
        if len > from {
            self.flying = Some(last);
        }
    }
}

/// Checks a call of [`group_run`]: one that failed must have met the
/// crash. Returns false when the call failed or a crash came in it, which
/// ends the run. A failed call sent no group, and the one sent before it
/// had been taken in, so the picture stays as it was.
fn called(result: Result<(), StoreError>, steps: &IoSteps, what: &str) -> bool {
    if let Err(e) = result {
        assert!(
            steps.crashed(),
            "{what}: a call failed without a crash: {e}"
        );
        return false;
    }
    !steps.crashed()
}

/// Runs the scenario of `seed`: batches submitted and the store polled as
/// the clock moves on, in an order the seed decides, until `crash`; then
/// the machine crashes, and the store must hold what it had made durable,
/// or that with the group it was writing whole. Returns the steps of the
/// run and the number of calls made to the store.
fn group_run(seed: u64, crash: Crash, tally: &mut GroupTally) -> (Vec<StepKind>, usize) {
    let what = format!("seed {seed}, crash {crash:?}");
    let (disk, clock) = sim(seed);
    let steps = match crash {
        Crash::AtStep(n) => {
            let disk = disk.clone();
            IoSteps::crash_at(n, move || disk.crash())
        }
        _ => IoSteps::new(),
    };
    let config = group_config(seed);
    let mut store = match FileViewStore::open(steps.wrap(disk.dir(DIR)), config.clone()) {
        Ok(store) => store,
        Err(e) => {
            assert!(
                steps.crashed(),
                "{what}: opening failed without a crash: {e}"
            );
            let found = read_back(&open(&disk, config));
            assert!(found == Model::default(), "{what}: {}", found.describe());
            return (steps.trace(), 0);
        }
    };
    let opened = steps.trace().len();
    let mut rng = Rng::new(seed ^ 0x9e37_79b9);
    // The state after each batch taken, in order, from the empty view.
    let mut states = vec![Model::default()];
    let mut sends = Sends::new(&disk, &store);
    let mut calls = 0;
    let mut spread = false;
    let mut crashed = false;
    for call in 0..CALLS {
        if crash == Crash::BeforeCall(call) {
            disk.crash();
            crashed = true;
            break;
        }
        calls += 1;
        sends.before(&disk, &store);
        let result = if rng.chance(2, 3) {
            let last = states.last().expect("the empty view").clone();
            let (batch, checkpoint) = group_batch(&mut rng, &last);
            let mut next = last;
            next.apply(&batch, checkpoint);
            match store.submit(batch, Lsn(checkpoint)) {
                Ok(Submitted::Taken) => {
                    states.push(next);
                    Ok(())
                }
                Ok(Submitted::Full(_)) => panic!("{what}: the store is full"),
                Err(e) => Err(e),
            }
        } else {
            clock.advance(rng.below(300_000));
            store.poll_durable().map(|_| ())
        };
        if !called(result, &steps, &what) {
            break;
        }
        sends.after(&disk, &store, states.len() - 1);
        spread |= store.is_compacting();
    }
    if !crashed && !steps.crashed() {
        // Everything taken is written out and made durable, unless a crash
        // comes first.
        let last = states.last().expect("the empty view").checkpoint;
        while store.checkpoint() != Lsn(last) {
            clock.advance(LATER);
            sends.before(&disk, &store);
            if !called(store.poll_durable().map(|_| ()), &steps, &what) {
                break;
            }
            sends.after(&disk, &store, states.len() - 1);
        }
    }
    // Nothing after the open waits for the device: each write and sync, of
    // a file or of the directory, is begun in one call and taken in by a
    // later one.
    for kind in &steps.trace()[opened..] {
        assert!(
            !matches!(
                kind,
                StepKind::Write | StepKind::FileSync | StepKind::DirSync
            ),
            "{what}: a step of kind {kind:?} after the open"
        );
    }
    // What the store shows is what it has made durable.
    let acked = states
        .iter()
        .position(|state| state.checkpoint == store.checkpoint().0)
        .expect("a checkpoint the store was given");
    assert!(read_back(&store) == states[acked], "{what}");
    if let Crash::AtStep(n) = crash
        && steps.crashed()
        && n as usize > opened
    {
        tally
            .kinds
            .insert(format!("{:?}", steps.trace()[n as usize - 1]));
    }
    tally.generations += store.generation();
    tally.spread += u64::from(spread);
    let trace = steps.trace();
    disk.crash();
    drop(store);

    let mut store = open(&disk, config.clone());
    let found = read_back(&store);
    let in_doubt = sends
        .flying
        .filter(|&last| last > acked)
        .map(|last| &states[last]);
    if in_doubt.is_some() {
        if settle(&found, &states[acked], in_doubt, &what) {
            tally.whole += 1;
        } else {
            tally.none += 1;
        }
    } else {
        settle(&found, &states[acked], None, &what);
    }

    // The store carries on from there.
    let mut model = found;
    let mut batch = ViewBatch::new();
    batch.put("after/recovery", vec![7u8; 900]);
    batch.delete("user/00");
    let checkpoint = model.checkpoint + 1;
    model.apply(&batch, checkpoint);
    take(&mut store, batch, checkpoint);
    while store.checkpoint() != Lsn(checkpoint) {
        clock.advance(LATER);
        store.poll_durable().expect("poll after recovery");
    }
    disk.crash();
    drop(store);
    let found = read_back(&open(&disk, config));
    assert!(
        found == model,
        "{what}: after a batch and a crash the store holds {}, not {}",
        found.describe(),
        model.describe()
    );
    (trace, calls)
}

#[test]
fn a_crash_at_any_step_or_between_any_two_calls_leaves_every_group_whole_or_not_at_all() {
    let mut tally = GroupTally::default();
    for seed in 0..24 {
        let (trace, calls) = group_run(seed, Crash::Never, &mut tally);
        for step in 1..=trace.len() as u64 {
            group_run(seed, Crash::AtStep(step), &mut tally);
        }
        for call in 0..calls {
            group_run(seed, Crash::BeforeCall(call), &mut tally);
        }
    }
    assert!(
        tally.whole > 0 && tally.none > 0,
        "a group cut short by a crash should sometimes be there whole ({}) and sometimes not \
         at all ({})",
        tally.whole,
        tally.none
    );
    for kind in ["WriteSync", "Create", "Rename", "BeginDirSync", "Remove"] {
        assert!(
            tally.kinds.contains(kind),
            "no crash after the open fell on a step of kind {kind}: {:?}",
            tally.kinds
        );
    }
    assert!(tally.generations > 0, "no store compacted");
    assert!(tally.spread > 0, "no compaction was spread over groups");
}

#[test]
fn a_store_holding_its_bound_gives_a_batch_back_whole_and_takes_it_once_a_write_is_done() {
    let (disk, clock) = sim(5);
    let config = ViewConfig {
        max_pending_bytes: 10_000,
        ..quiet()
    };
    let mut store = open(&disk, config);
    let one = |n: u64, len: usize| {
        let mut batch = ViewBatch::new();
        batch.put(format!("key/{n}"), vec![n as u8; len]);
        batch
    };
    // Each of these counts 16 + 8 + 5 + 3000 = 3029 bytes: three fit.
    take(&mut store, one(1, 3000), 1);
    take(&mut store, one(2, 3000), 2);
    take(&mut store, one(3, 3000), 3);
    match store.submit(one(4, 3000), Lsn(4)) {
        Ok(Submitted::Full(back)) => assert_eq!(back.puts, one(4, 3000).puts),
        other => panic!("a fourth batch over the bound: {other:?}"),
    }
    assert_eq!(store.checkpoint(), Lsn(0));
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(1));
    // Two are held now, being written together, and the fourth fits.
    take(&mut store, one(4, 3000), 4);
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(3));
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(4));
    // A batch over the bound is taken when the store holds nothing, and
    // nothing more until it is durable.
    take(&mut store, one(5, 20_000), 5);
    assert!(matches!(
        store.submit(one(6, 10), Lsn(6)),
        Ok(Submitted::Full(_))
    ));
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(5));
    take(&mut store, one(6, 10), 6);
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(6));
    for n in 1..=6u64 {
        assert!(
            store
                .get(format!("key/{n}").as_bytes())
                .expect("get")
                .is_some()
        );
    }
}

#[test]
fn a_batch_behind_the_newest_one_taken_is_refused_and_changes_nothing() {
    let (disk, clock) = sim(6);
    let steps = IoSteps::new();
    let mut store = FileViewStore::open(steps.wrap(disk.dir(DIR)), quiet()).expect("open");
    let opened = steps.trace().len();
    let mut batch = ViewBatch::new();
    batch.put("a", "1");
    take(&mut store, batch, 5);
    // Being written, it is not applied yet; still, a batch behind it is
    // behind.
    assert_eq!(store.checkpoint(), Lsn(0));
    let mut behind = ViewBatch::new();
    behind.put("b", "2");
    assert!(matches!(
        store.submit(behind.clone(), Lsn(4)),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        store.commit(&behind, Lsn(4)),
        Err(StoreError::Invalid(_))
    ));
    // An empty batch at the newest checkpoint is taken and writes nothing;
    // one at a later checkpoint is written, to move the checkpoint.
    take(&mut store, ViewBatch::new(), 5);
    take(&mut store, ViewBatch::new(), 7);
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(5));
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(7));
    assert_eq!(count(&steps, opened, StepKind::WriteSync), 2);
    assert_eq!(store.get(b"a").expect("get"), Some(b"1".to_vec()));
    assert_eq!(store.get(b"b").expect("get"), None);
    assert!(!store.is_failed());
}

#[test]
fn a_commit_or_a_compaction_first_makes_the_batches_taken_before_it_durable_in_order() {
    let (disk, _clock) = sim(7);
    // Every write and sync is done as soon as it is asked about, so a call
    // that waits for one does not wait for the clock.
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let mut store = open(&disk, quiet());
    let mut model = Model::default();
    for n in 1..=3u64 {
        let mut batch = ViewBatch::new();
        batch.put("key", format!("{n}"));
        batch.put(format!("key/{n}"), "x");
        model.apply(&batch, n);
        take(&mut store, batch, n);
    }
    let mut last = ViewBatch::new();
    last.put("key", "committed");
    last.delete("key/2");
    store.commit(&last, Lsn(4)).expect("commit");
    model.apply(&last, 4);
    assert!(read_back(&store) == model);
    for n in 5..=6u64 {
        let mut batch = ViewBatch::new();
        batch.put("key", format!("{n}"));
        batch.delete("key/1");
        model.apply(&batch, n);
        take(&mut store, batch, n);
    }
    store.compact().expect("compact");
    assert_eq!(store.generation(), 1);
    assert!(read_back(&store) == model);
    disk.crash();
    drop(store);
    assert!(read_back(&open(&disk, quiet())) == model);
}

#[test]
fn a_failed_write_of_a_group_stops_the_store_and_applies_none_of_it() {
    for crash in [false, true] {
        let what = format!("crash {crash}");
        let (disk, clock) = sim(10);
        let mut store = open(&disk, quiet());
        let reader = store.reader().expect("a reader");
        let mut acked = Model::default();
        let mut first = ViewBatch::new();
        first.put("a", "1");
        acked.apply(&first, 1);
        take(&mut store, first, 1);
        let mut group = acked.clone();
        let mut second = ViewBatch::new();
        second.put("b", "2");
        group.apply(&second, 2);
        take(&mut store, second, 2);
        let mut third = ViewBatch::new();
        third.put("c", "3");
        third.delete("a");
        group.apply(&third, 3);
        take(&mut store, third, 3);
        // The first is being written; the group's sync is the next.
        disk.fail_next_syncs(1);
        clock.advance(LATER);
        assert_eq!(store.poll_durable().expect("poll"), Lsn(1), "{what}");
        clock.advance(LATER);
        assert!(store.poll_durable().is_err(), "{what}");
        assert!(store.is_failed(), "{what}");
        assert!(read_back(&store) == acked, "{what}");
        assert_eq!(reader.checkpoint(), Lsn(1), "{what}");
        assert_eq!(reader.get(b"b").expect("get"), None, "{what}");
        assert!(store.submit(ViewBatch::new(), Lsn(4)).is_err(), "{what}");
        assert!(store.poll_durable().is_err(), "{what}");
        assert!(store.commit(&ViewBatch::new(), Lsn(4)).is_err(), "{what}");
        assert!(store.compact().is_err(), "{what}");
        if crash {
            disk.crash();
        }
        drop(store);
        let found = read_back(&open(&disk, quiet()));
        settle(&found, &acked, Some(&group), &what);
        // What the store showed when it opened stays after a crash.
        disk.crash();
        assert!(read_back(&open(&disk, quiet())) == found, "{what}");
    }
}

/// A batch of one put.
fn put_one(key: &str, value: &str) -> ViewBatch {
    let mut batch = ViewBatch::new();
    batch.put(key, value);
    batch
}

#[test]
fn each_batch_a_file_view_takes_raises_its_count_of_commits_as_it_takes_it() {
    let (disk, clock) = sim(12);
    // Room for one batch at a time.
    let config = ViewConfig {
        max_pending_bytes: 1,
        ..quiet()
    };
    let mut store = open(&disk, config);
    let start = store
        .commit_count()
        .expect("a file view counts its commits");
    take(&mut store, put_one("a", "1"), 1);
    // Counted while its write is still in flight.
    assert_eq!(store.checkpoint(), Lsn(0));
    assert_eq!(store.commit_count(), Some(start + 1));
    // A batch given back, and one refused, are not counted.
    assert!(matches!(
        store.submit(put_one("b", "2"), Lsn(2)),
        Ok(Submitted::Full(_))
    ));
    assert!(matches!(
        store.submit(put_one("b", "2"), Lsn(0)),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(store.commit_count(), Some(start + 1));
    // An empty batch at the newest checkpoint counts, as such a commit does.
    take(&mut store, ViewBatch::new(), 1);
    assert_eq!(store.commit_count(), Some(start + 2));
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(1));
    // Being made durable adds nothing.
    assert_eq!(store.commit_count(), Some(start + 2));
    store.commit(&put_one("b", "2"), Lsn(2)).expect("commit");
    assert_eq!(store.commit_count(), Some(start + 3));
}

#[test]
fn a_batch_handed_to_a_file_view_at_a_count_of_commits_that_moved_is_not_taken() {
    let (disk, clock) = sim(13);
    let steps = IoSteps::new();
    let mut store = FileViewStore::open(steps.wrap(disk.dir(DIR)), quiet()).expect("open");
    let opened = steps.trace().len();
    let count = store
        .commit_count()
        .expect("a file view counts its commits");
    // At a count that is not the store's, nothing is taken or written.
    assert!(matches!(
        store.submit_if_count(put_one("a", "1"), Lsn(1), count + 1),
        Ok(None)
    ));
    assert_eq!(steps.trace().len(), opened);
    assert_eq!(store.commit_count(), Some(count));
    // At the store's count the batch is taken, and counted, while its
    // write is in flight.
    assert!(matches!(
        store.submit_if_count(put_one("a", "1"), Lsn(1), count),
        Ok(Some(Submitted::Taken))
    ));
    assert_eq!(store.checkpoint(), Lsn(0));
    assert_eq!(store.commit_count(), Some(count + 1));
    // A step that read the count after the first batch was taken has its
    // batch taken, to wait for that write; one that read it before has not.
    assert!(matches!(
        store.submit_if_count(put_one("b", "2"), Lsn(2), count + 1),
        Ok(Some(Submitted::Taken))
    ));
    assert!(matches!(
        store.submit_if_count(put_one("c", "3"), Lsn(3), count + 1),
        Ok(None)
    ));
    assert_eq!(steps.trace()[opened..], [StepKind::WriteSync]);
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(1));
    clock.advance(LATER);
    assert_eq!(store.poll_durable().expect("poll"), Lsn(2));
    assert_eq!(store.get(b"b").expect("get"), Some(b"2".to_vec()));
    assert_eq!(store.get(b"c").expect("get"), None);
    assert_eq!(store.commit_count(), Some(count + 2));
}

#[test]
fn a_store_kept_in_memory_takes_a_batch_at_a_count_of_commits_only_at_that_count() {
    let store = MemViewStore::new();
    let mut mine = store.clone();
    let mut other = store.clone();
    let count = mine
        .commit_count()
        .expect("a store kept in memory counts its commits");
    assert!(matches!(
        mine.submit_if_count(put_one("a", "1"), Lsn(1), count),
        Ok(Some(Submitted::Taken))
    ));
    // Durable and applied as it is taken.
    assert_eq!(mine.checkpoint(), Lsn(1));
    assert_eq!(store.get(b"a").expect("get"), Some(b"1".to_vec()));
    other.commit(&put_one("b", "2"), Lsn(2)).expect("commit");
    assert!(matches!(
        mine.submit_if_count(put_one("c", "3"), Lsn(3), count + 1),
        Ok(None)
    ));
    assert_eq!(store.get(b"c").expect("get"), None);
    assert_eq!(store.checkpoint(), Lsn(2));
    assert_eq!(store.commit_count(), Some(count + 2));
}
