//! The end of a compaction spread over the groups that the file-backed view
//! store writes in the background, on a simulated disk whose clock the
//! tests move and on a real directory. No call to the store waits for a
//! write or a sync, of a file or of the directory, and none begins more
//! than one sync of the directory; the batches that wait for the end go out
//! at the third poll after it begins; and after a crash at any stage of it,
//! or between any two calls, the store opens with every batch it had made
//! durable.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_store::{FileViewStore, ViewConfig};
use zr_base::Rng;
use zr_base::crc::crc32c_append;
use zr_core::{Lsn, StoreError, Submitted, ViewBatch, ViewStore};
use zr_io::{
    Dir, Faults, File, Pending, SimClock, SimDisk, StdDir, StdOptions, StdStats, SyncMode,
};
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

/// Opens the store again after a crash: it must open, whatever stage of a
/// compaction the crash fell on.
fn reopen(dir: Arc<dyn Dir>, config: ViewConfig, what: &str) -> FileViewStore {
    FileViewStore::open(dir, config)
        .unwrap_or_else(|e| panic!("{what}: after a crash the store does not open: {e}"))
}

/// Settings under which a journal is compacted every few groups, in one
/// group or over several.
fn finish_config(seed: u64) -> ViewConfig {
    ViewConfig {
        compact_min_bytes: [300, 4096][(seed % 2) as usize],
        compact_ratio: [0, 1][((seed / 2) % 2) as usize],
        compact_step_bytes: [0, 200, 1500, u64::MAX][((seed / 4) % 4) as usize],
        ..ViewConfig::default()
    }
}

/// The next batch to submit on top of `model`, with its checkpoint, which
/// is always ahead of the model's so that a checkpoint names one state.
fn next_batch(rng: &mut Rng, model: &Model) -> (ViewBatch, u64) {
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

/// Hands `batch` to `store`, and applies it to `model` if the store takes
/// it. A batch given back is dropped: the next one is still ahead.
fn hand(
    store: &mut FileViewStore,
    model: &mut Model,
    batch: ViewBatch,
    checkpoint: u64,
) -> Result<(), StoreError> {
    let mut next = model.clone();
    next.apply(&batch, checkpoint);
    if let Submitted::Taken = store.submit(batch, Lsn(checkpoint))? {
        *model = next;
    }
    Ok(())
}

/// Checks the steps one call made against the bound: none of them waits
/// for the device, and one sync of the directory is begun at most.
fn check_call(slice: &[StepKind], what: &str) {
    for kind in slice {
        assert!(
            !matches!(
                kind,
                StepKind::Write | StepKind::FileSync | StepKind::DirSync
            ),
            "{what}: a call made a step of kind {kind:?}, which waits for the device: {slice:?}"
        );
    }
    let syncs = count(slice, StepKind::BeginDirSync);
    assert!(
        syncs <= 1,
        "{what}: a call began {syncs} syncs of the directory: {slice:?}"
    );
}

/// How many steps of `kind` `slice` holds.
fn count(slice: &[StepKind], kind: StepKind) -> usize {
    slice.iter().filter(|k| **k == kind).count()
}

/// Whether the steps of a call begin the end of a compaction: the header
/// of the base file is written, and the next journal is created and
/// written, both in flight at once.
fn begins_end(slice: &[StepKind]) -> bool {
    slice.starts_with(&[StepKind::WriteSync, StepKind::Create, StepKind::WriteSync])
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

#[test]
fn no_call_to_a_view_compacting_over_groups_waits_for_the_disk_or_begins_two_syncs_of_the_directory()
 {
    let (mut ends, mut syncs) = (0, 0);
    for seed in 0..32 {
        let what = format!("seed {seed}");
        let (disk, clock) = sim(seed);
        let steps = IoSteps::new();
        let config = finish_config(seed);
        let mut store =
            FileViewStore::open(steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
        let opened = steps.trace().len();
        let mut rng = Rng::new(seed ^ 0x51ab_e11d);
        let mut model = Model::default();
        let mut catching_up = false;
        let mut call = 0;
        loop {
            let drained = call >= 150;
            if drained && !catching_up && store.checkpoint() == Lsn(model.checkpoint) {
                break;
            }
            assert!(
                call < 400,
                "{what}: the store did not make every batch durable"
            );
            call += 1;
            let from = steps.trace().len();
            let roll = rng.below(10);
            if drained && catching_up {
                catching_up = false;
                store.set_catching_up(false).expect("caught up");
            } else if drained {
                clock.advance(LATER);
                store.poll_durable().expect("poll");
            } else if roll < 6 {
                let (batch, checkpoint) = next_batch(&mut rng, &model);
                hand(&mut store, &mut model, batch, checkpoint).expect("submit");
            } else if roll < 9 {
                clock.advance(rng.below(300_000));
                store.poll_durable().expect("poll");
            } else {
                catching_up = !catching_up;
                store.set_catching_up(catching_up).expect("catching up");
            }
            check_call(&steps.trace()[from..], &format!("{what}, call {call}"));
        }
        assert!(read_back(&store) == model, "{what}");
        ends += store.generation();
        syncs += count(&steps.trace()[opened..], StepKind::BeginDirSync);
        disk.crash();
        drop(store);
        let found = read_back(&reopen(disk.dir(DIR), config, &what));
        assert!(
            found == model,
            "{what}: after a crash the store holds {}, not {}",
            found.describe(),
            model.describe()
        );
    }
    assert!(ends > 0, "no compaction came to its end");
    assert!(syncs > 0, "no sync of the directory was begun");
}

/// A directory that leaves [`Dir::begin_sync`] as the trait has it: the
/// sync is made in the call that begins it.
struct SyncsWhenAsked(Arc<dyn Dir>);

impl Dir for SyncsWhenAsked {
    fn list(&self) -> io::Result<Vec<String>> {
        self.0.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.0.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.open(name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.0.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.0.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.0.subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.0.begin_prepare(name, len)
    }

    fn write_unit(&self) -> usize {
        self.0.write_unit()
    }

    fn lock(&self, name: &str) -> io::Result<Option<zr_io::DirLock>> {
        self.0.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.0.lock_anywhere(name)
    }
}

#[test]
fn under_a_directory_that_syncs_in_the_call_that_begins_a_sync_no_call_syncs_it_twice() {
    let (mut ends, mut synced) = (0, 0);
    for seed in 0..16 {
        let what = format!("seed {seed}");
        let (disk, clock) = sim(seed);
        let config = finish_config(seed);
        let dir = || -> Arc<dyn Dir> { Arc::new(SyncsWhenAsked(disk.dir(DIR))) };
        let mut store = FileViewStore::open(dir(), config.clone()).expect("open");
        let mut rng = Rng::new(seed ^ 0xd1_5c);
        let mut model = Model::default();
        let mut call = 0;
        loop {
            let drained = call >= 150;
            if drained && store.checkpoint() == Lsn(model.checkpoint) {
                break;
            }
            assert!(
                call < 400,
                "{what}: the store did not make every batch durable"
            );
            call += 1;
            let before = disk.stats_in(DIR).dir_syncs;
            if !drained && rng.chance(2, 3) {
                let (batch, checkpoint) = next_batch(&mut rng, &model);
                hand(&mut store, &mut model, batch, checkpoint).expect("submit");
            } else {
                clock.advance(if drained { LATER } else { rng.below(300_000) });
                store.poll_durable().expect("poll");
            }
            let made = disk.stats_in(DIR).dir_syncs - before;
            assert!(
                made <= 1,
                "{what}, call {call}: {made} syncs of the directory"
            );
            synced += made;
        }
        assert!(read_back(&store) == model, "{what}");
        ends += store.generation();
        disk.crash();
        drop(store);
        let found = read_back(&reopen(dir(), config, &what));
        assert!(
            found == model,
            "{what}: after a crash the store holds {}",
            found.describe()
        );
    }
    assert!(ends > 0, "no compaction came to its end");
    assert!(synced > 0, "no call synced the directory");
}

/// Where a run of [`finish_run`] crashes.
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

/// The points of the end of a compaction at which a crash is tried.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Boundary {
    /// The parts are durable, and the header of the base file is about to
    /// be written.
    PartsSynced,
    /// The base file has its name, and the sync of the directory that makes
    /// the name durable is about to begin.
    BaseNamed,
    /// That sync has landed, and the journal is about to get its name.
    BaseSynced,
    /// The journal has its name, and the second sync is about to begin.
    JournalNamed,
    /// That sync has landed: the store has moved to the next generation and
    /// is about to remove the files of the old one.
    JournalSynced,
    /// The call that moved to the next generation has returned.
    Switched,
}

/// Where the crashes of a run fall at the ends of its compactions.
#[derive(Default)]
struct Plan {
    at_step: BTreeMap<u64, Boundary>,
    before_call: BTreeMap<usize, Boundary>,
}

impl Plan {
    /// Finds the ends of compactions in the steps of a run with no crash,
    /// `trace`, where call `c` began at step `starts[c] + 1`: a crash at
    /// step `n` falls just before `trace[n - 1]`, and one before call `c`
    /// just after the steps of the calls before it.
    fn new(trace: &[StepKind], starts: &[usize]) -> Plan {
        let mut plan = Plan::default();
        let next = |from: usize, kind: StepKind| (from..trace.len()).find(|&i| trace[i] == kind);
        for &start in starts {
            if !begins_end(&trace[start..]) {
                continue;
            }
            plan.at_step.insert(start as u64 + 1, Boundary::PartsSynced);
            let Some(base) = next(start + 3, StepKind::Rename) else {
                continue;
            };
            let Some(first) = next(base, StepKind::BeginDirSync) else {
                continue;
            };
            plan.at_step.insert(first as u64 + 1, Boundary::BaseNamed);
            let Some(journal) = next(first, StepKind::Rename) else {
                continue;
            };
            plan.at_step
                .insert(journal as u64 + 1, Boundary::BaseSynced);
            let Some(second) = next(journal, StepKind::BeginDirSync) else {
                continue;
            };
            plan.at_step
                .insert(second as u64 + 1, Boundary::JournalNamed);
            let Some(remove) = next(second, StepKind::Remove) else {
                continue;
            };
            plan.at_step
                .insert(remove as u64 + 1, Boundary::JournalSynced);
            if let Some(call) = starts.iter().position(|&s| s > remove) {
                plan.before_call.insert(call, Boundary::Switched);
            }
        }
        plan
    }

    fn boundary(&self, crash: Crash) -> Option<Boundary> {
        match crash {
            Crash::Never => None,
            Crash::AtStep(n) => self.at_step.get(&n).copied(),
            Crash::BeforeCall(c) => self.before_call.get(&c).copied(),
        }
    }
}

/// What a run of [`finish_run`] did with no crash: its steps, and the step
/// each call began after.
struct Run {
    trace: Vec<StepKind>,
    starts: Vec<usize>,
}

/// Checks a call of [`finish_run`]: one that failed must have met the
/// crash. Returns false when the call failed or a crash came in it, which
/// ends the run. A failed call sent no group: the write of a group is the
/// last thing a call begins.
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

/// The calls a run makes before it only polls, until every batch is
/// durable.
const CALLS: usize = 40;

/// Runs the scenario of `seed`: batches submitted and the store polled as
/// the clock moves on, in an order the seed decides, and then polls until
/// every batch is durable, unless `crash` comes first; then the machine
/// crashes. The store must open, and hold what it had made durable, or
/// that with the group it was writing whole, and carry on from there.
fn finish_run(seed: u64, crash: Crash) -> Run {
    let what = format!("seed {seed}, crash {crash:?}");
    let (disk, clock) = sim(seed);
    let steps = match crash {
        Crash::AtStep(n) => {
            let disk = disk.clone();
            IoSteps::crash_at(n, move || disk.crash())
        }
        _ => IoSteps::new(),
    };
    let config = finish_config(seed);
    let mut store = match FileViewStore::open(steps.wrap(disk.dir(DIR)), config.clone()) {
        Ok(store) => store,
        Err(e) => {
            assert!(
                steps.crashed(),
                "{what}: opening failed without a crash: {e}"
            );
            let found = read_back(&reopen(disk.dir(DIR), config, &what));
            assert!(found == Model::default(), "{what}: {}", found.describe());
            return Run {
                trace: steps.trace(),
                starts: Vec::new(),
            };
        }
    };
    let fresh = journal_on_disk(&disk, &store).1;
    let mut rng = Rng::new(seed ^ 0x7e_57ab);
    // The state after each batch taken, in order, from the empty view, and
    // the last batch of the group sent last.
    let mut states = vec![Model::default()];
    let mut flying: Option<usize> = None;
    let mut starts = Vec::new();
    let mut crashed = false;
    for call in 0.. {
        let drained = call >= CALLS;
        let last = states.last().expect("the empty view").checkpoint;
        if drained && store.checkpoint() == Lsn(last) {
            break;
        }
        assert!(
            call < CALLS + 100,
            "{what}: the store did not make every batch durable"
        );
        if crash == Crash::BeforeCall(call) {
            disk.crash();
            crashed = true;
            break;
        }
        starts.push(steps.trace().len());
        let before = journal_on_disk(&disk, &store);
        let result = if !drained && rng.chance(2, 3) {
            let last = states.last().expect("the empty view").clone();
            let (batch, checkpoint) = next_batch(&mut rng, &last);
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
            clock.advance(if drained { LATER } else { rng.below(300_000) });
            store.poll_durable().map(|_| ())
        };
        if !called(result, &steps, &what) {
            break;
        }
        if sent_in(before, journal_on_disk(&disk, &store), fresh) {
            flying = Some(states.len() - 1);
        }
    }
    // What the store shows is what it has made durable.
    let acked = states
        .iter()
        .position(|state| state.checkpoint == store.checkpoint().0)
        .expect("a checkpoint the store was given");
    assert!(read_back(&store) == states[acked], "{what}");
    let trace = steps.trace();
    if !crashed {
        disk.crash();
    }
    drop(store);

    let mut store = reopen(disk.dir(DIR), config.clone(), &what);
    let found = read_back(&store);
    let in_doubt = flying
        .filter(|&last| last > acked)
        .map(|last| &states[last]);
    assert!(
        found == states[acked] || in_doubt == Some(&found),
        "{what}: the store holds {}; with what it had made durable it would hold {}, and with \
         the group being written as well {}",
        found.describe(),
        states[acked].describe(),
        in_doubt.map_or("(no group was being written)".to_string(), Model::describe)
    );

    // The store carries on from there.
    let mut model = found;
    let mut batch = ViewBatch::new();
    batch.put("after/recovery", vec![7u8; 900]);
    batch.delete("user/00");
    let checkpoint = model.checkpoint + 1;
    model.apply(&batch, checkpoint);
    store
        .commit(&batch, Lsn(checkpoint))
        .expect("commit after recovery");
    disk.crash();
    drop(store);
    let found = read_back(&reopen(disk.dir(DIR), config, &what));
    assert!(
        found == model,
        "{what}: after a batch and a crash the store holds {}, not {}",
        found.describe(),
        model.describe()
    );
    Run { trace, starts }
}

#[test]
fn a_crash_at_every_stage_of_the_end_of_a_compaction_over_groups_loses_nothing_made_durable() {
    let mut hit = BTreeSet::new();
    for seed in 0..32 {
        let run = finish_run(seed, Crash::Never);
        let plan = Plan::new(&run.trace, &run.starts);
        let crashes = (1..=run.trace.len() as u64)
            .map(Crash::AtStep)
            .chain((0..run.starts.len()).map(Crash::BeforeCall));
        for crash in crashes {
            finish_run(seed, crash);
            if let Some(boundary) = plan.boundary(crash) {
                hit.insert(boundary);
            }
        }
    }
    let every = [
        Boundary::PartsSynced,
        Boundary::BaseNamed,
        Boundary::BaseSynced,
        Boundary::JournalNamed,
        Boundary::JournalSynced,
        Boundary::Switched,
    ];
    for boundary in every {
        assert!(
            hit.contains(&boundary),
            "no crash fell at {boundary:?}: {hit:?}"
        );
    }
}

#[test]
fn the_batches_that_wait_for_the_end_of_a_compaction_go_out_at_the_third_poll_after_it_begins() {
    // Every write and sync takes this long, and the clock moves on as much
    // before each poll: what one poll begins, the next takes in.
    const TAKES: u64 = 50_000;
    let (mut ends, mut idle_ends, mut longest) = (0, 0, 0);
    for seed in 0..12 {
        let what = format!("seed {seed}");
        let (disk, clock) = sim(seed);
        disk.set_faults(Faults {
            latency: (TAKES, TAKES),
            ..Faults::default()
        });
        let steps = IoSteps::new();
        let config = ViewConfig {
            compact_min_bytes: 2048,
            compact_ratio: 0,
            compact_step_bytes: [0, 1500, u64::MAX][(seed % 3) as usize],
            ..ViewConfig::default()
        };
        let mut store =
            FileViewStore::open(steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
        let fresh = journal_on_disk(&disk, &store).1;
        let mut rng = Rng::new(seed ^ 0x401d);
        let mut model = Model::default();
        // The polls made, the poll after which the oldest batch that waits
        // was taken, and the poll that began the end of a compaction.
        let mut polls = 0u64;
        let mut oldest: Option<u64> = None;
        let mut began: Option<u64> = None;
        for round in 0..120 {
            for _ in 0..rng.range(1, 4) {
                let before = journal_on_disk(&disk, &store);
                let (batch, checkpoint) = next_batch(&mut rng, &model);
                hand(&mut store, &mut model, batch, checkpoint).expect("submit");
                if sent_in(before, journal_on_disk(&disk, &store), fresh) {
                    oldest = None;
                } else if oldest.is_none() {
                    oldest = Some(polls);
                }
            }
            if began.is_some() && round % 2 == 1 {
                // The caller stops for a while: no poll takes the end
                // further, and a batch taken meanwhile waits for it.
                clock.advance(LATER);
                let before = journal_on_disk(&disk, &store);
                let (batch, checkpoint) = next_batch(&mut rng, &model);
                hand(&mut store, &mut model, batch, checkpoint).expect("submit");
                assert!(
                    !sent_in(before, journal_on_disk(&disk, &store), fresh),
                    "{what}: a batch went out before the end of a compaction"
                );
                oldest = oldest.or(Some(polls));
                idle_ends += 1;
            }
            clock.advance(TAKES);
            let generation = store.generation();
            let before = journal_on_disk(&disk, &store);
            let from = steps.trace().len();
            store.poll_durable().expect("poll");
            polls += 1;
            if sent_in(before, journal_on_disk(&disk, &store), fresh) {
                if let Some(taken) = oldest.take() {
                    longest = longest.max(polls - taken);
                    assert!(
                        polls - taken <= 4,
                        "{what}: a batch waited {} polls before going out",
                        polls - taken
                    );
                }
            } else if let Some(taken) = oldest {
                assert!(
                    polls - taken <= 3,
                    "{what}: a batch has waited {} polls without going out",
                    polls - taken
                );
            }
            if store.generation() != generation {
                let start = began.take().expect("an end that began");
                ends += 1;
                assert!(
                    polls - start <= 3,
                    "{what}: the end of a compaction took {} polls",
                    polls - start
                );
            }
            if begins_end(&steps.trace()[from..]) {
                began = Some(polls);
            }
        }
        while store.checkpoint() != Lsn(model.checkpoint) {
            clock.advance(TAKES);
            store.poll_durable().expect("poll");
        }
        assert!(read_back(&store) == model, "{what}");
    }
    assert!(ends > 0, "no compaction came to its end");
    assert!(idle_ends > 0, "no end of a compaction waited for a caller");
    assert_eq!(longest, 4, "the longest wait of a batch, in polls");
}

/// A directory of the operating system for one test, emptied first so that
/// the test does not start from what an earlier run left behind.
fn real_dir(name: &str) -> Arc<StdDir> {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let options = StdOptions {
        sync: SyncMode::Os,
        uring: true,
        ..StdOptions::default()
    };
    let dir = StdDir::open(&path, options).expect("open the test directory");
    for name in dir.list().expect("list") {
        dir.remove(&name).expect("remove");
    }
    dir
}

/// The writes and the syncs of a directory that `stats` counts as begun
/// away from the calling thread, through an io_uring or a helper thread.
fn away(stats: &StdStats) -> (u64, u64) {
    (
        stats.paired_writes + stats.thread_writes + stats.direct_writes,
        stats.ring_dir_syncs + stats.thread_dir_syncs,
    )
}

/// Makes one call to a store on a real directory, `dir`, and checks it
/// against the bound: no step that waits for the device, one sync of the
/// directory begun at most, and each write and sync begun is left to an
/// io_uring or the directory's helper thread. Returns its steps.
fn call_on(
    steps: &IoSteps,
    dir: &StdDir,
    what: &str,
    call: impl FnOnce() -> Result<(), StoreError>,
) -> Vec<StepKind> {
    let from = steps.trace().len();
    let before = away(&dir.stats());
    call().unwrap_or_else(|e| panic!("{what}: {e}"));
    let slice = steps.trace()[from..].to_vec();
    let after = away(&dir.stats());
    check_call(&slice, what);
    assert_eq!(
        after.0 - before.0,
        count(&slice, StepKind::WriteSync) as u64,
        "{what}: writes left in flight: {slice:?}"
    );
    assert_eq!(
        after.1 - before.1,
        count(&slice, StepKind::BeginDirSync) as u64,
        "{what}: syncs of the directory left in flight: {slice:?}"
    );
    slice
}

#[test]
fn on_a_real_directory_each_write_and_sync_a_call_begins_lands_after_it_returns() {
    let dir = real_dir("view-finish");
    let steps = IoSteps::new();
    let config = ViewConfig {
        compact_min_bytes: 4096,
        compact_ratio: 0,
        compact_step_bytes: 1500,
        ..ViewConfig::default()
    };
    let mut store = FileViewStore::open(steps.wrap(dir.clone()), config.clone()).expect("open");
    let mut rng = Rng::new(17);
    let mut model = Model::default();
    // Each end of a compaction, from the poll that begins it to the one that
    // moves to the next generation and sends what waits: the longest, and
    // the most polls one took.
    let (mut ends, mut longest, mut most) = (0, Duration::ZERO, 0);
    let mut began: Option<(Instant, u32)> = None;
    for round in 0.. {
        let drained = round >= 400;
        if drained && store.checkpoint() == Lsn(model.checkpoint) {
            break;
        }
        assert!(
            round < 100_000,
            "the store did not make every batch durable"
        );
        let what = format!("round {round}");
        if !drained {
            let (batch, checkpoint) = next_batch(&mut rng, &model);
            call_on(&steps, &dir, &what, || {
                hand(&mut store, &mut model, batch, checkpoint)
            });
        }
        store.wait_durable(Duration::from_millis(5));
        let generation = store.generation();
        let at = Instant::now();
        let slice = call_on(&steps, &dir, &what, || store.poll_durable().map(|_| ()));
        if let Some((start, polls)) = began.as_mut() {
            *polls += 1;
            if store.generation() != generation {
                ends += 1;
                longest = longest.max(start.elapsed());
                most = most.max(*polls);
                began = None;
            }
        }
        if begins_end(&slice) {
            began = Some((at, 0));
        }
    }
    eprintln!(
        "on a real directory ({}): {ends} ends of compactions over groups, the longest {:?}, \
         the most polls {most}",
        if dir.uses_uring() {
            "io_uring"
        } else {
            "helper threads"
        },
        longest
    );
    assert!(ends > 0, "no compaction came to its end");
    assert!(read_back(&store) == model);
    drop(store);
    let found = read_back(&FileViewStore::open(dir, config).expect("open again"));
    assert!(
        found == model,
        "opened again, the store holds {}",
        found.describe()
    );
}
