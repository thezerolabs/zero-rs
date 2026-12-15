//! Crashes, failed writes and syncs, and damaged files, against the
//! file-backed view store on a simulated disk.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use zero_rs_store::{FileViewStore, ViewConfig};
use zr_base::crc::crc32c_append;
use zr_base::{Rng, crc32c};
use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

const DIR: &str = "view";
/// The write unit of the simulated disk's files, which a journal lays its
/// records out on: each starts on a multiple of it, and the header has the
/// first unit to itself.
const UNIT: usize = 4096;
/// The bytes of a journal's header.
const HEADER: usize = 24;
const SEEDS: u64 = 300;
const ROUNDS: usize = 3;
const COMMITS_PER_ROUND: usize = 14;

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

fn disk(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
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

/// Settings under which a store compacts every few commits: at every one,
/// every few and every dozen or so, as each record takes a write unit at
/// least.
fn config_of(seed: u64) -> ViewConfig {
    ViewConfig {
        compact_min_bytes: [300, 12 << 10, 48 << 10][(seed % 3) as usize],
        compact_ratio: [1, 2, 3][((seed / 3) % 3) as usize],
        ..ViewConfig::default()
    }
}

fn key(rng: &mut Rng) -> Vec<u8> {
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
            batch.put(key(rng), value);
        }
        for _ in 0..rng.below(3) {
            batch.delete(key(rng));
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

fn temp_files(disk: &SimDisk) -> Vec<String> {
    let names = disk.dir(DIR).list().expect("list");
    names
        .into_iter()
        .filter(|name| name.ends_with(".tmp"))
        .collect()
}

/// What the crash runs came across, to check that they were not all alike.
#[derive(Default)]
struct Tally {
    crashes: u64,
    in_doubt_survived: u64,
    in_doubt_lost: u64,
    crashed_while_opening: u64,
    torn_tails_cut: u64,
    generations: u64,
    kinds: BTreeSet<String>,
    kinds_in_later_rounds: BTreeSet<String>,
    /// Compactions spread over several commits that began, and that ended.
    spread_begun: u64,
    spread_ended: u64,
    /// Stores opened on a base file of version 2.
    bases_of_parts_opened: u64,
    /// Crashes in a commit that found such a compaction under way, and the
    /// kinds of step they fell on.
    crashes_while_compacting: u64,
    kinds_while_compacting: BTreeSet<String>,
    /// How often the store opened as the generation it was at after such a
    /// crash, and how often as the next one.
    opened_old_after: u64,
    opened_new_after: u64,
}

/// The format version of the newest base file on `disk`, if it has one.
fn newest_base_version(disk: &SimDisk) -> Option<u32> {
    let names = disk.dir(DIR).list().expect("list");
    let bases = names.into_iter().filter(|name| name.ends_with(".base"));
    let newest = bases.max()?;
    let bytes = disk.read_file(DIR, &newest).expect("read");
    Some(le_u32(&bytes, 4))
}

/// Runs the scenario of `seed`: rounds of opening the store and committing
/// batches. Round `r` crashes at step `crashes[r]` of that round; a round
/// without an entry runs to its end. The disk then crashes once more and
/// the store is checked a last time. Returns the steps of the last round.
fn crash_run(
    seed: u64,
    crashes: &[u64],
    rounds: usize,
    tally: Option<&mut Tally>,
) -> Vec<StepKind> {
    crash_run_with(seed, config_of(seed), crashes, rounds, tally)
}

/// [`crash_run`] with the settings given.
fn crash_run_with(
    seed: u64,
    config: ViewConfig,
    crashes: &[u64],
    rounds: usize,
    mut tally: Option<&mut Tally>,
) -> Vec<StepKind> {
    let disk = disk(seed);
    // The generation of the store when a crash fell in a commit that found
    // a compaction spread over commits under way, until it is opened again.
    let mut compacting_at_crash: Option<u64> = None;
    let mut acked = Model::default();
    let mut in_doubt: Option<Model> = None;
    let mut trace = Vec::new();
    for round in 0..rounds {
        let what = format!("seed {seed}, round {round}");
        let mut crashed_compacting = false;
        let mut rng = Rng::new(seed.wrapping_mul(1_000_003).wrapping_add(round as u64));
        let steps = match crashes.get(round) {
            Some(&at) => {
                let disk = disk.clone();
                IoSteps::crash_at(at, move || disk.crash())
            }
            None => IoSteps::new(),
        };
        match FileViewStore::open(steps.wrap(disk.dir(DIR)), config.clone()) {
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
                let had_doubt = in_doubt.is_some();
                let (found, was_in_doubt) =
                    settle(read_back(&store), acked, in_doubt.take(), &what);
                acked = found;
                if let Some(tally) = tally.as_deref_mut() {
                    if was_in_doubt {
                        tally.in_doubt_survived += 1;
                    } else if had_doubt {
                        tally.in_doubt_lost += 1;
                    }
                    if newest_base_version(&disk) == Some(2) {
                        tally.bases_of_parts_opened += 1;
                    }
                    match compacting_at_crash {
                        Some(then) if store.generation() > then => tally.opened_new_after += 1,
                        Some(_) => tally.opened_old_after += 1,
                        None => {}
                    }
                }
                compacting_at_crash = None;
                for _ in 0..COMMITS_PER_ROUND {
                    let (batch, checkpoint) = next_batch(&mut rng, &acked);
                    let compacting = store.is_compacting();
                    let generation = store.generation();
                    match store.commit(&batch, Lsn(checkpoint)) {
                        Ok(()) => {
                            acked.apply(&batch, checkpoint);
                            if compacting && !store.is_compacting() {
                                assert_eq!(store.generation(), generation + 1, "{what}");
                            }
                            if let Some(tally) = tally.as_deref_mut() {
                                if !compacting && store.is_compacting() {
                                    tally.spread_begun += 1;
                                }
                                if compacting && !store.is_compacting() {
                                    tally.spread_ended += 1;
                                }
                            }
                        }
                        Err(e) => {
                            assert!(
                                steps.crashed(),
                                "{what}: commit failed without a crash: {e}"
                            );
                            let mut next = acked.clone();
                            next.apply(&batch, checkpoint);
                            in_doubt = Some(next);
                            if compacting {
                                compacting_at_crash = Some(generation);
                                crashed_compacting = true;
                            }
                            break;
                        }
                    }
                }
                assert!(
                    read_back(&store) == acked,
                    "{what}: the store answers with something other than the acknowledged batches"
                );
            }
        }
        trace = steps.trace();
        if let Some(tally) = tally.as_deref_mut() {
            if trace.contains(&StepKind::SetLen) {
                tally.torn_tails_cut += 1;
            }
            if let Some(&at) = crashes.get(round)
                && steps.crashed()
            {
                let kind = format!("{:?}", trace[at as usize - 1]);
                tally.crashes += 1;
                if round > 0 {
                    tally.kinds_in_later_rounds.insert(kind.clone());
                }
                if crashed_compacting {
                    tally.crashes_while_compacting += 1;
                    tally.kinds_while_compacting.insert(kind.clone());
                }
                tally.kinds.insert(kind);
            }
        }
    }

    let what = format!("seed {seed}, at the end");
    disk.crash();
    let mut store = FileViewStore::open(disk.dir(DIR), config.clone())
        .unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
    assert_eq!(temp_files(&disk), Vec::<String>::new(), "{what}");
    let (mut model, _) = settle(read_back(&store), acked, in_doubt, &what);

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
        tally.generations += store.generation();
    }
    drop(store);
    disk.crash();
    let store = FileViewStore::open(disk.dir(DIR), config)
        .unwrap_or_else(|e| panic!("{what}: reopening failed: {e}"));
    let found = read_back(&store);
    assert!(
        found == model,
        "{what}: after a commit and a crash the store holds {}, not {}",
        found.describe(),
        model.describe()
    );
    trace
}

#[test]
fn a_crash_at_any_step_leaves_whole_batches_and_every_acknowledged_one() {
    let mut tally = Tally::default();
    for seed in 0..SEEDS {
        let mut pick = Rng::new(seed ^ 0x5eed_cafe);
        let mut crashes = Vec::new();
        for round in 0..ROUNDS {
            let trace = crash_run(seed, &crashes, round + 1, None);
            assert!(!trace.is_empty(), "seed {seed}: round {round} took no step");
            crashes.push(1 + pick.below(trace.len() as u64));
        }
        crash_run(seed, &crashes, ROUNDS, Some(&mut tally));
    }
    assert_eq!(tally.crashes, SEEDS * ROUNDS as u64);
    assert!(
        tally.in_doubt_survived > 0 && tally.in_doubt_lost > 0,
        "batches cut short by a crash should sometimes survive ({}) and sometimes not ({})",
        tally.in_doubt_survived,
        tally.in_doubt_lost
    );
    assert!(tally.crashed_while_opening > 0);
    assert!(
        tally.torn_tails_cut > 0,
        "no open had a torn tail to cut off"
    );
    assert!(
        tally.generations >= SEEDS,
        "the stores compacted {} times in all, fewer than once each",
        tally.generations
    );
    for kind in ["Write", "FileSync", "DirSync", "Remove"] {
        assert!(
            tally.kinds.contains(kind),
            "no crash fell on a step of kind {kind}: {:?}",
            tally.kinds
        );
    }
    // After the first round the journal exists, so these are steps of a
    // compaction.
    for kind in ["Create", "Rename"] {
        assert!(
            tally.kinds_in_later_rounds.contains(kind),
            "no crash fell on a {kind} of a compaction: {:?}",
            tally.kinds_in_later_rounds
        );
    }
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
    /// Whether the failing call was a commit, rather than the open.
    commit_failed: bool,
    /// Whether the failed batch would have changed what the store holds.
    doubt_differs: bool,
    /// Whether the batch in doubt was there when the store was opened again.
    in_doubt_kept: bool,
    /// Whether the commit that failed found a compaction spread over
    /// commits under way.
    failed_while_compacting: bool,
}

/// Commits a series of batches with `fault` injected at step `at`, or with
/// no fault when `at` is `None`.
fn fault_run(seed: u64, fault: Fault, at: Option<u64>, aftermath: Aftermath) -> FaultRun {
    fault_run_with(seed, config_of(seed), fault, at, aftermath)
}

/// [`fault_run`] with the settings given.
fn fault_run_with(
    seed: u64,
    config: ViewConfig,
    fault: Fault,
    at: Option<u64>,
    aftermath: Aftermath,
) -> FaultRun {
    let what = format!("seed {seed}, {fault:?} at step {at:?}, then {aftermath:?}");
    let disk = disk(seed);
    let mut rng = Rng::new(seed ^ 0xfa17);
    let mut acked = Model::default();
    let mut in_doubt: Option<Model> = None;

    // Some history first, from an instance that closes in good order.
    {
        let mut store = FileViewStore::open(disk.dir(DIR), config.clone()).expect("open");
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
    let mut failed_while_compacting = false;
    let mut doubt_differs = false;
    let mut open_steps = 0;
    match FileViewStore::open(steps.wrap(disk.dir(DIR)), config.clone()) {
        Err(e) => {
            assert!(
                reached(&steps),
                "{what}: opening failed before the fault: {e}"
            );
            assert!(matches!(e, StoreError::Io(_)), "{what}: {e}");
            failed = true;
        }
        Ok(mut store) => {
            open_steps = steps.count();
            assert!(read_back(&store) == acked, "{what}: wrong state at open");
            for _ in 0..COMMITS_PER_ROUND {
                let (batch, checkpoint) = next_batch(&mut rng, &acked);
                let compacting = store.is_compacting();
                match store.commit(&batch, Lsn(checkpoint)) {
                    Ok(()) => {
                        assert!(!store.is_failed(), "{what}");
                        acked.apply(&batch, checkpoint);
                    }
                    Err(e) => {
                        failed_while_compacting = compacting;
                        assert!(
                            reached(&steps),
                            "{what}: a commit failed before the fault: {e}"
                        );
                        assert!(matches!(e, StoreError::Io(_)), "{what}: {e}");
                        assert!(store.is_failed(), "{what}");
                        let mut next = acked.clone();
                        next.apply(&batch, checkpoint);
                        doubt_differs = next != acked;
                        in_doubt = Some(next);
                        failed = true;
                        commit_failed = true;

                        // The stopped store refuses every change and leaves
                        // the disk alone.
                        let before = disk.stats();
                        let count = steps.count();
                        let mut more = ViewBatch::new();
                        more.put("late", "entry");
                        let again = store.commit(&more, Lsn(checkpoint + 1));
                        assert!(matches!(again, Err(StoreError::Io(_))), "{what}");
                        let again = store.commit(&batch, Lsn(checkpoint));
                        assert!(matches!(again, Err(StoreError::Io(_))), "{what}");
                        assert!(matches!(store.compact(), Err(StoreError::Io(_))), "{what}");
                        assert_eq!(disk.stats(), before, "{what}");
                        assert_eq!(steps.count(), count, "{what}");

                        // It still answers, with the acknowledged batches
                        // and nothing of the failed one.
                        assert!(
                            read_back(&store) == acked,
                            "{what}: the failed batch shows in the stopped store"
                        );
                        break;
                    }
                }
            }
        }
    }
    let trace = steps.trace();
    let mut run = FaultRun {
        trace,
        open_steps,
        commit_failed,
        doubt_differs,
        in_doubt_kept: false,
        failed_while_compacting,
    };
    if at.is_none() {
        return run;
    }
    if failed {
        match fault {
            Fault::Sync => assert_eq!(disk.stats().failed_syncs, 1, "{what}"),
            Fault::Write => assert_eq!(disk.stats().failed_writes, 1, "{what}"),
            Fault::Step => {}
        }
    } else {
        // Only an operation whose failure the store may ignore lets every
        // commit succeed: removing the files of a generation left behind.
        assert_eq!(fault, Fault::Step, "{what}: the fault went unnoticed");
    }

    if aftermath == Aftermath::Crash {
        disk.crash();
    }
    let mut store = FileViewStore::open(disk.dir(DIR), config.clone())
        .unwrap_or_else(|e| panic!("{what}: opening again failed: {e}"));
    assert_eq!(temp_files(&disk), Vec::<String>::new(), "{what}");
    let (mut model, kept) = settle(read_back(&store), acked, in_doubt, &what);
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
        let store = FileViewStore::open(disk.dir(DIR), config)
            .unwrap_or_else(|e| panic!("{what}: opening after the crash failed: {e}"));
        let found = read_back(&store);
        assert!(
            found == model,
            "{what}: after the crash the store holds {}, not {}",
            found.describe(),
            model.describe()
        );
    }
    run
}

/// Injects `fault` at steps picked from each seed: once followed by a
/// crash, once by opening again without one, and once more without one at
/// a step of a commit.
fn faults_at_random_steps(fault: Fault) {
    let mut failed_commits = 0;
    let mut kept = 0;
    let mut dropped = 0;
    for seed in 0..SEEDS {
        let dry = fault_run(seed, fault, None, Aftermath::Crash);
        let anywhere = candidates(fault, &dry.trace, 0);
        let in_commits = candidates(fault, &dry.trace, dry.open_steps);
        assert!(
            !in_commits.is_empty(),
            "seed {seed}: nowhere to inject {fault:?}"
        );
        let mut pick = Rng::new(seed ^ 0x0bad_5eed);
        let mut choose = |steps: &[u64]| steps[pick.below(steps.len() as u64) as usize];
        fault_run(seed, fault, Some(choose(&anywhere)), Aftermath::Crash);
        fault_run(seed, fault, Some(choose(&anywhere)), Aftermath::Reopen);
        let at = choose(&in_commits);
        let run = fault_run(seed, fault, Some(at), Aftermath::Reopen);
        let at_once = fault_run(seed, fault, Some(at), Aftermath::ReopenThenCrash);
        assert_eq!(
            at_once.in_doubt_kept, run.in_doubt_kept,
            "seed {seed}: the same fault at step {at} came out differently"
        );
        if !run.commit_failed {
            assert_eq!(fault, Fault::Step, "seed {seed}: no commit failed");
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
        if fault == Fault::Sync {
            // A sync followed by a rename is that of a file a compaction
            // writes, before the batch's record is written at all. Any
            // other is the sync of the record itself: the record is then
            // whole in the cache, so opening again without a crash takes
            // the batch in, and has to make it durable.
            let compacting = dry.trace.get(at as usize) == Some(&StepKind::Rename);
            assert_eq!(
                run.in_doubt_kept, !compacting,
                "seed {seed}: a sync failed at step {at}"
            );
        }
    }
    assert!(failed_commits >= SEEDS / 2);
    match fault {
        Fault::Sync => assert!(kept >= SEEDS / 2, "{kept} kept, {dropped} dropped"),
        // A record written in part is cut off again.
        Fault::Write => assert!(dropped >= SEEDS / 2, "{kept} kept, {dropped} dropped"),
        Fault::Step => assert!(kept > 0 && dropped > 0, "{kept} kept, {dropped} dropped"),
    }
}

#[test]
fn a_failed_sync_stops_the_store_and_loses_nothing_acknowledged() {
    faults_at_random_steps(Fault::Sync);
}

#[test]
fn a_failed_write_stops_the_store_and_loses_nothing_acknowledged() {
    faults_at_random_steps(Fault::Write);
}

#[test]
fn a_failed_operation_of_any_kind_loses_nothing_acknowledged() {
    faults_at_random_steps(Fault::Step);
}

/// The files of a small store, and what it held after each of its journal
/// records.
struct Template {
    /// Every file: name and bytes.
    files: Vec<(String, Vec<u8>)>,
    /// The name of the journal.
    journal: String,
    /// The name of the base file, if the store has compacted.
    base: Option<String>,
    /// `states[n]` is what the store holds with the first `n` records of
    /// the journal.
    states: Vec<Model>,
    /// Where each record of the journal starts and ends, without the
    /// zeros after it that take it to the next unit.
    records: Vec<(usize, usize)>,
}

impl Template {
    fn bytes(&self, name: &str) -> &[u8] {
        let (_, bytes) = self
            .files
            .iter()
            .find(|(n, _)| n == name)
            .expect("a file of the template");
        bytes
    }

    fn journal_bytes(&self) -> &[u8] {
        self.bytes(&self.journal)
    }

    /// The number of whole records in the first `len` bytes of the journal.
    fn records_within(&self, len: usize) -> usize {
        self.records.iter().filter(|(_, end)| *end <= len).count()
    }
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

/// Settings under which a store compacts only when told to.
fn quiet() -> ViewConfig {
    ViewConfig {
        compact_min_bytes: u64::MAX,
        ..ViewConfig::default()
    }
}

/// Builds a store with four journal records, on top of a base file if
/// `compacted`, and returns its files.
fn template(compacted: bool) -> Template {
    let disk = disk(7);
    let dir = disk.dir("template");
    let mut store = FileViewStore::open(dir.clone(), quiet()).expect("open");
    let mut model = Model::default();
    let commit = |store: &mut FileViewStore, model: &mut Model, batch: ViewBatch| {
        let checkpoint = model.checkpoint + 3;
        store.commit(&batch, Lsn(checkpoint)).expect("commit");
        model.apply(&batch, checkpoint);
    };
    if compacted {
        let mut batch = ViewBatch::new();
        batch.put("base/a", "first value");
        batch.put("base/b", vec![b'b'; 70]);
        batch.put("base/c", "");
        batch.put("user/1", "to be replaced");
        commit(&mut store, &mut model, batch);
        store.compact().expect("compact");
    }
    let mut states = vec![model.clone()];
    for index in 0..4u8 {
        let mut batch = ViewBatch::new();
        batch.put(
            format!("user/{index}"),
            vec![b'a' + index; 20 + index as usize],
        );
        batch.put("shared", format!("written by batch {index}"));
        if index == 2 {
            batch.delete("user/0");
        }
        commit(&mut store, &mut model, batch);
        states.push(model.clone());
    }
    let generation = store.generation();
    drop(store);
    let mut files = Vec::new();
    for name in dir.list().expect("list") {
        let bytes = disk.read_file("template", &name).expect("read");
        files.push((name, bytes));
    }
    let journal = format!("view-{generation:020}.journal");
    let base = compacted.then(|| format!("view-{generation:020}.base"));
    assert_eq!(files.len(), if compacted { 2 } else { 1 });
    let mut template = Template {
        files,
        journal,
        base,
        states,
        records: Vec::new(),
    };
    let bytes = template.journal_bytes();
    assert_eq!(bytes[..HEADER], journal_header(generation));
    assert!(bytes[HEADER..UNIT].iter().all(|&b| b == 0));
    let mut records = Vec::new();
    let mut at = UNIT;
    while at < bytes.len() {
        let end = at + 16 + le_u32(bytes, at + 4) as usize;
        records.push((at, end));
        assert!(
            bytes[end..end.next_multiple_of(UNIT)]
                .iter()
                .all(|&b| b == 0)
        );
        at = end.next_multiple_of(UNIT);
    }
    assert_eq!(at, bytes.len());
    assert_eq!(records.len(), 4);
    template.records = records;
    template
}

/// A disk holding the template's files, with `name` replaced by `bytes`.
fn planted(template: &Template, name: &str, bytes: &[u8]) -> SimDisk {
    let disk = disk(3);
    let dir = disk.dir(DIR);
    for (file_name, original) in &template.files {
        let content = if file_name == name { bytes } else { original };
        let mut file = dir.create(file_name).expect("create");
        if !content.is_empty() {
            file.write_at(0, content).expect("write");
        }
        file.sync().expect("sync");
    }
    dir.sync().expect("sync the directory");
    disk
}

fn open(disk: &SimDisk) -> Result<FileViewStore, StoreError> {
    FileViewStore::open(disk.dir(DIR), quiet())
}

/// Opens the template with `name` replaced by `bytes` and expects
/// corruption to be reported.
fn expect_corrupt(template: &Template, name: &str, bytes: &[u8], what: &str) {
    match open(&planted(template, name, bytes)) {
        Err(StoreError::Corrupt(_)) => {}
        Err(e) => panic!("{what}: expected corruption to be reported, got: {e}"),
        Ok(store) => panic!(
            "{what}: expected corruption to be reported, but the store opened with {}",
            read_back(&store).describe()
        ),
    }
}

/// Opens the template with its journal replaced by `bytes` and expects the
/// state after the first `records` records, with the journal cut back to
/// them, and a store that goes on working.
fn expect_cut(template: &Template, bytes: &[u8], records: usize, what: &str) {
    let disk = planted(template, &template.journal, bytes);
    let mut store = open(&disk).unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
    let found = read_back(&store);
    let mut model = template.states[records].clone();
    assert!(
        found == model,
        "{what}: the store holds {}, not {}",
        found.describe(),
        model.describe()
    );
    // The last whole record and the zeros after it, which the open writes
    // again.
    let end = if records == 0 {
        UNIT
    } else {
        template.records[records - 1].1.next_multiple_of(UNIT)
    };
    let journal = disk.read_file(DIR, &template.journal).expect("journal");
    assert_eq!(journal.len(), end, "{what}: the journal was not cut back");
    assert_eq!(journal, template.journal_bytes()[..end], "{what}");

    let mut batch = ViewBatch::new();
    batch.put("after", "the damage");
    let checkpoint = model.checkpoint + 1;
    store
        .commit(&batch, Lsn(checkpoint))
        .unwrap_or_else(|e| panic!("{what}: a commit failed: {e}"));
    model.apply(&batch, checkpoint);
    drop(store);
    disk.crash();
    let store = open(&disk).unwrap_or_else(|e| panic!("{what}: reopening failed: {e}"));
    assert!(
        read_back(&store) == model,
        "{what}: wrong state after a commit"
    );
}

fn flipped(bytes: &[u8], offset: usize) -> Vec<u8> {
    let mut copy = bytes.to_vec();
    copy[offset] ^= 1 << (offset % 8);
    copy
}

#[test]
fn the_template_opens_as_it_was_written() {
    for compacted in [false, true] {
        let template = template(compacted);
        let journal = template.journal_bytes().to_vec();
        expect_cut(&template, &journal, 4, "the intact journal");
    }
}

#[test]
fn a_flipped_byte_in_the_journal_is_reported_unless_it_is_in_the_last_record() {
    for compacted in [false, true] {
        let template = template(compacted);
        let journal = template.journal_bytes();
        let (last, last_end) = template.records[3];
        for offset in 0..journal.len() {
            let what = format!("compacted {compacted}, a flip at offset {offset} of the journal");
            // The flip is made on the disk itself, the way silent corruption
            // would be.
            let disk = planted(&template, "", &[]);
            let mask = 1 << (offset % 8);
            assert!(disk.corrupt(DIR, &template.journal, offset as u64, mask));
            let opened = open(&disk);
            if offset < last {
                assert!(
                    matches!(opened, Err(StoreError::Corrupt(_))),
                    "{what} was not reported as corruption"
                );
            } else if offset >= last_end {
                // In the zeros after the last record, which the open writes
                // again with it.
                let store = opened.unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
                assert!(
                    read_back(&store) == template.states[4],
                    "{what}: the store does not hold the four batches"
                );
                let journal_now = disk.read_file(DIR, &template.journal).expect("journal");
                assert_eq!(journal_now, journal, "{what}");
            } else {
                let store = opened.unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
                assert!(
                    read_back(&store) == template.states[3],
                    "{what}: the store does not hold the first three batches"
                );
                let cut = disk.read_file(DIR, &template.journal).expect("journal");
                assert_eq!(cut, journal[..last], "{what}");
            }
        }
        // The same through planted bytes, and the store works afterwards.
        for offset in [last, last + 5, last + 9, last + 13, last + 16, last_end - 1] {
            let what = format!("compacted {compacted}, a flip at offset {offset} of the journal");
            expect_cut(&template, &flipped(journal, offset), 3, &what);
        }
        for offset in [last_end, journal.len() - 1] {
            let what = format!("compacted {compacted}, a flip at offset {offset} of the journal");
            expect_cut(&template, &flipped(journal, offset), 4, &what);
        }
    }
}

#[test]
fn a_flipped_byte_anywhere_in_the_base_file_is_reported() {
    let template = template(true);
    let name = template.base.clone().expect("a base file");
    let base = template.bytes(&name);
    assert!(base.len() > 48 + 100);
    for offset in 0..base.len() {
        let disk = planted(&template, "", &[]);
        for mask in [1u8 << (offset % 8), 0x80, 0xff] {
            assert!(disk.corrupt(DIR, &name, offset as u64, mask));
            assert!(
                matches!(open(&disk), Err(StoreError::Corrupt(_))),
                "a flip of {mask:#04x} at offset {offset} of the base file was not reported"
            );
            assert!(disk.corrupt(DIR, &name, offset as u64, mask));
        }
        if offset % 16 == 0 {
            let store = open(&disk).expect("the base file is intact again");
            assert!(read_back(&store) == template.states[4]);
        }
    }
}

#[test]
fn a_journal_cut_short_opens_with_its_whole_records() {
    for compacted in [false, true] {
        let template = template(compacted);
        let journal = template.journal_bytes();
        for len in 0..journal.len() {
            let what = format!("compacted {compacted}, the journal cut to {len} bytes");
            // The header and the zeros after it were synced before the
            // journal had its name: a journal without them all is damaged.
            if len < UNIT {
                expect_corrupt(&template, &template.journal, &journal[..len], &what);
            } else {
                let records = template.records_within(len);
                expect_cut(&template, &journal[..len], records, &what);
            }
        }
    }
}

#[test]
fn a_base_file_cut_short_or_grown_is_reported() {
    let template = template(true);
    let name = template.base.clone().expect("a base file");
    let base = template.bytes(&name);
    for len in 0..base.len() {
        let what = format!("the base file cut to {len} bytes");
        expect_corrupt(&template, &name, &base[..len], &what);
    }
    for extra in [1usize, 8, 48, 4096] {
        let mut grown = base.to_vec();
        grown.extend(std::iter::repeat_n(0u8, extra));
        let what = format!("the base file grown by {extra} bytes");
        expect_corrupt(&template, &name, &grown, &what);
    }
}

#[test]
fn bytes_after_the_last_record_are_cut_off() {
    for compacted in [false, true] {
        let template = template(compacted);
        let journal = template.journal_bytes();
        let mut rng = Rng::new(99);
        for extra in [1usize, 15, 16, 17, 511, 512, 513, 5000, 300_000] {
            let mut grown = journal.to_vec();
            grown.extend(std::iter::repeat_n(0u8, extra));
            let what = format!("compacted {compacted}, {extra} zero bytes after the journal");
            expect_cut(&template, &grown, 4, &what);

            let mut noise = vec![0u8; extra];
            rng.fill(&mut noise);
            let mut grown = journal.to_vec();
            grown.extend_from_slice(&noise);
            let what = format!("compacted {compacted}, {extra} random bytes after the journal");
            expect_cut(&template, &grown, 4, &what);
        }
    }
}

/// A record as the format describes it, for building journals by hand.
fn record(generation: u64, offset: u64, payload: &[u8]) -> Vec<u8> {
    record_claiming(
        generation,
        offset,
        payload.len() as u32,
        crc32c(payload),
        payload,
    )
}

/// A record whose header claims `len` payload bytes and the payload
/// checksum `payload_crc`, followed by `payload` whatever it is.
fn record_claiming(
    generation: u64,
    offset: u64,
    len: u32,
    payload_crc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(b"ZRVR");
    record.extend_from_slice(&len.to_le_bytes());
    record.extend_from_slice(&payload_crc.to_le_bytes());
    let mut covered = Vec::new();
    covered.extend_from_slice(&generation.to_le_bytes());
    covered.extend_from_slice(&offset.to_le_bytes());
    covered.extend_from_slice(&record);
    record.extend_from_slice(&crc32c(&covered).to_le_bytes());
    record.extend_from_slice(payload);
    record
}

/// The payload of a record with one put.
fn payload(checkpoint: u64, key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&checkpoint.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
    payload.extend_from_slice(&(value.len() as u32).to_le_bytes());
    payload.extend_from_slice(key);
    payload.extend_from_slice(value);
    payload
}

#[test]
fn records_built_by_hand_are_read_like_the_stores_own() {
    for compacted in [false, true] {
        let template = template(compacted);
        let generation = u64::from(compacted);
        let journal = template.journal_bytes();
        let checkpoint = template.states[4].checkpoint;
        let mut grown = journal.to_vec();
        grown.extend(record(
            generation,
            journal.len() as u64,
            &payload(checkpoint + 5, b"by/hand", b"a value"),
        ));
        let store = open(&planted(&template, &template.journal, &grown)).expect("open");
        let mut model = template.states[4].clone();
        model
            .entries
            .insert(b"by/hand".to_vec(), b"a value".to_vec());
        model.checkpoint = checkpoint + 5;
        assert!(read_back(&store) == model);
    }
}

#[test]
fn records_that_check_out_but_lie_are_handled_without_trusting_them() {
    for compacted in [false, true] {
        let template = template(compacted);
        let generation = u64::from(compacted);
        let journal = template.journal_bytes();
        let end = journal.len() as u64;
        let checkpoint = template.states[4].checkpoint;
        let good = payload(checkpoint + 1, b"k", b"v");
        let with = |tail: Vec<u8>| {
            let mut grown = journal.to_vec();
            grown.extend(tail);
            grown
        };

        // A header that claims far more payload than the file holds is a
        // torn tail, however large the claim.
        for claimed in [
            good.len() as u32 + 1,
            1 << 20,
            1 << 30,
            (1 << 30) + 1,
            u32::MAX,
        ] {
            let tail = record_claiming(generation, end, claimed, crc32c(&good), &good);
            let what = format!("compacted {compacted}, a record claiming {claimed} bytes");
            expect_cut(&template, &with(tail), 4, &what);
        }

        // So is a whole record whose payload fails its checksum.
        let tail = record_claiming(generation, end, good.len() as u32, crc32c(&good) ^ 1, &good);
        expect_cut(
            &template,
            &with(tail),
            4,
            "a last record with a bad payload",
        );

        // A record written for another place or another generation is not a
        // record here.
        let tail = record(generation, end + 1, &good);
        expect_cut(&template, &with(tail), 4, "a record for another offset");
        let tail = record(generation + 1, end, &good);
        expect_cut(&template, &with(tail), 4, "a record for another generation");

        // A damaged record with a good one after it, where the next record
        // starts, is corruption.
        let mut tail = record_claiming(generation, end, good.len() as u32, 0, &good);
        tail.resize(UNIT, 0);
        let next = end + UNIT as u64;
        tail.extend(record(
            generation,
            next,
            &payload(checkpoint + 2, b"k2", b"v2"),
        ));
        let name = &template.journal;
        expect_corrupt(
            &template,
            name,
            &with(tail),
            "a good record after a bad one",
        );

        // A record that passes its checksums and does not parse is
        // corruption, and its counts are not trusted.
        let mut lying = Vec::new();
        lying.extend_from_slice(&(checkpoint + 1).to_le_bytes());
        lying.extend_from_slice(&u32::MAX.to_le_bytes());
        lying.extend_from_slice(&u32::MAX.to_le_bytes());
        let tail = record(generation, end, &lying);
        expect_corrupt(
            &template,
            name,
            &with(tail),
            "counts with nothing behind them",
        );

        let mut lying = payload(checkpoint + 1, b"key", b"value");
        lying[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        let tail = record(generation, end, &lying);
        expect_corrupt(&template, name, &with(tail), "a key longer than the record");

        let mut lying = payload(checkpoint + 1, b"key", b"value");
        lying.extend_from_slice(b"extra");
        let tail = record(generation, end, &lying);
        expect_corrupt(&template, name, &with(tail), "bytes after the last delete");

        let tail = record(generation, end, &[0u8; 15]);
        expect_corrupt(&template, name, &with(tail), "a payload of fifteen bytes");

        // A checkpoint that goes backwards is corruption too.
        let tail = record(generation, end, &payload(checkpoint - 1, b"k", b"v"));
        expect_corrupt(&template, name, &with(tail), "a checkpoint going backwards");
    }
}

/// A base file as the format describes it, for building one by hand.
fn base_file(generation: u64, checkpoint: u64, count: u64, body: &[u8]) -> Vec<u8> {
    base_file_claiming(generation, checkpoint, count, body.len() as u64, body)
}

fn base_file_claiming(
    generation: u64,
    checkpoint: u64,
    count: u64,
    body_len: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut file = Vec::new();
    file.extend_from_slice(b"ZRVB");
    file.extend_from_slice(&1u32.to_le_bytes());
    file.extend_from_slice(&generation.to_le_bytes());
    file.extend_from_slice(&checkpoint.to_le_bytes());
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&body_len.to_le_bytes());
    file.extend_from_slice(&crc32c(body).to_le_bytes());
    let crc = crc32c(&file);
    file.extend_from_slice(&crc.to_le_bytes());
    file.extend_from_slice(body);
    file
}

fn entry(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.extend_from_slice(&(key.len() as u32).to_le_bytes());
    entry.extend_from_slice(&(value.len() as u32).to_le_bytes());
    entry.extend_from_slice(key);
    entry.extend_from_slice(value);
    entry
}

/// The header of a journal: its version, its generation and the unit it
/// lays its records out on.
fn journal_header(generation: u64) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(b"ZRVJ");
    header.extend_from_slice(&2u32.to_le_bytes());
    header.extend_from_slice(&generation.to_le_bytes());
    header.extend_from_slice(&(UNIT as u32).to_le_bytes());
    let crc = crc32c(&header);
    header.extend_from_slice(&crc.to_le_bytes());
    header
}

/// A journal with only its header, and the zeros after it to the end of
/// the first unit.
fn empty_journal(generation: u64) -> Vec<u8> {
    let mut file = journal_header(generation);
    file.resize(UNIT, 0);
    file
}

/// Opens a store over exactly these files.
fn open_over(files: &[(&str, &[u8])]) -> Result<FileViewStore, StoreError> {
    let disk = disk(5);
    let dir = disk.dir(DIR);
    for (name, bytes) in files {
        let mut file = dir.create(name).expect("create");
        if !bytes.is_empty() {
            file.write_at(0, bytes).expect("write");
        }
        file.sync().expect("sync");
    }
    dir.sync().expect("sync the directory");
    FileViewStore::open(dir, quiet())
}

const BASE_5: &str = "view-00000000000000000005.base";
const JOURNAL_5: &str = "view-00000000000000000005.journal";

#[test]
fn a_base_file_built_by_hand_is_read_like_the_stores_own() {
    let template = template(true);
    let name = template.base.clone().expect("a base file");
    let state = &template.states[0];
    let mut body = Vec::new();
    for (key, value) in &state.entries {
        body.extend(entry(key, value));
    }
    let by_hand = base_file(1, state.checkpoint, state.entries.len() as u64, &body);
    assert_eq!(by_hand, template.bytes(&name));

    let mut body = entry(b"a", b"1");
    body.extend(entry(b"b", b""));
    let base = base_file(5, 40, 2, &body);
    let store = open_over(&[(BASE_5, &base), (JOURNAL_5, &empty_journal(5))]).expect("open");
    assert_eq!(store.generation(), 5);
    assert_eq!(store.checkpoint(), Lsn(40));
    assert_eq!(store.get(b"a").expect("get"), Some(b"1".to_vec()));
    assert_eq!(store.get(b"b").expect("get"), Some(Vec::new()));
    assert_eq!(store.len(), 2);
}

#[test]
fn base_files_that_check_out_but_lie_are_reported() {
    let journal = empty_journal(5);
    let expect =
        |base: Vec<u8>, what: &str| match open_over(&[(BASE_5, &base), (JOURNAL_5, &journal)]) {
            Err(StoreError::Corrupt(_)) => {}
            Err(e) => panic!("{what}: expected corruption to be reported, got: {e}"),
            Ok(_) => panic!("{what}: expected corruption to be reported, but the store opened"),
        };
    let mut two = entry(b"a", b"1");
    two.extend(entry(b"b", b"2"));

    expect(
        base_file(5, 40, u64::MAX, &two),
        "a count of entries beyond the file",
    );
    expect(base_file(5, 40, 3, &two), "a count one too high");
    expect(base_file(5, 40, 1, &two), "a count one too low");
    expect(
        base_file(5, 40, 0, &two),
        "a count of zero over two entries",
    );
    for claimed in [0, 11, 13, 1 << 40, u64::MAX] {
        expect(
            base_file_claiming(5, 40, 2, claimed, &two),
            &format!("a body length of {claimed} over twenty bytes of entries"),
        );
    }
    expect(
        base_file(6, 40, 2, &two),
        "a generation that is not the one in the name",
    );

    let mut unsorted = entry(b"b", b"2");
    unsorted.extend(entry(b"a", b"1"));
    expect(base_file(5, 40, 2, &unsorted), "entries out of order");
    let mut twice = entry(b"a", b"1");
    twice.extend(entry(b"a", b"2"));
    expect(base_file(5, 40, 2, &twice), "the same key twice");

    let mut long_key = entry(b"a", b"1");
    long_key[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    expect(base_file(5, 40, 1, &long_key), "a key longer than the file");
    let mut long_value = entry(b"a", b"1");
    long_value[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    expect(
        base_file(5, 40, 1, &long_value),
        "a value longer than the file",
    );
    let mut both = entry(b"a", b"1");
    both[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    both[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    expect(
        base_file(5, 40, 1, &both),
        "a key and a value longer than the file",
    );

    let mut version = base_file(5, 40, 2, &two);
    version[4..8].copy_from_slice(&3u32.to_le_bytes());
    let crc = crc32c(&version[..44]);
    version[44..48].copy_from_slice(&crc.to_le_bytes());
    expect(version, "a version this code does not know");
}

#[test]
fn files_that_do_not_fit_together_are_reported() {
    let mut body = entry(b"a", b"1");
    body.extend(entry(b"b", b"2"));
    let base = base_file(5, 40, 2, &body);

    // A journal whose header names another generation.
    let opened = open_over(&[(BASE_5, &base), (JOURNAL_5, &empty_journal(4))]);
    assert!(matches!(opened, Err(StoreError::Corrupt(_))));

    // A journal with no base file of its generation or a later one.
    let opened = open_over(&[
        (BASE_5, &base),
        (JOURNAL_5, &empty_journal(5)),
        ("view-00000000000000000006.journal", &empty_journal(6)),
    ]);
    assert!(matches!(opened, Err(StoreError::Corrupt(_))));
    let opened = open_over(&[("view-00000000000000000001.journal", &empty_journal(1))]);
    assert!(matches!(opened, Err(StoreError::Corrupt(_))));

    // A journal whose first record moves the checkpoint behind the base.
    let mut journal = empty_journal(5);
    journal.extend(record(5, UNIT as u64, &payload(39, b"c", b"3")));
    let opened = open_over(&[(BASE_5, &base), (JOURNAL_5, &journal)]);
    assert!(matches!(opened, Err(StoreError::Corrupt(_))));

    // Files of older generations and files with other names do not count.
    let stray = b"not a file of this store";
    let store = open_over(&[
        (BASE_5, &base),
        (JOURNAL_5, &empty_journal(5)),
        ("view-00000000000000000004.base", stray),
        ("view-00000000000000000004.journal", stray),
        ("view-00000000000000000006.base.tmp", stray),
        ("view-00000000000000000009.journal.tmp", stray),
        ("view-6.base", stray),
        ("view-99999999999999999999.base", stray),
        ("notes.txt", stray),
    ])
    .expect("open");
    assert_eq!(store.generation(), 5);
    assert_eq!(store.len(), 2);
}

/// A batch of up to `puts` puts with values of `shortest..=longest` bytes,
/// and one delete.
fn sized_batch(
    rng: &mut Rng,
    model: &Model,
    puts: u64,
    shortest: u64,
    longest: u64,
) -> (ViewBatch, u64) {
    let mut batch = ViewBatch::new();
    for _ in 0..rng.range(1, puts) {
        let mut value = vec![0u8; rng.range(shortest, longest) as usize];
        rng.fill(&mut value);
        batch.put(key(rng), value);
    }
    batch.delete(key(rng));
    (batch, model.checkpoint + 1)
}

/// A batch whose record spans several disk sectors.
fn large_batch(rng: &mut Rng, model: &Model) -> (ViewBatch, u64) {
    sized_batch(rng, model, 6, 300, 3000)
}

#[test]
fn a_record_torn_by_a_crash_is_cut_off_whatever_the_tear() {
    // On the disk's write unit, and on none, where records lie back to back.
    for unit in [UNIT, 1] {
        torn_records(unit);
    }
}

fn torn_records(unit: usize) {
    let (mut cut, mut whole, mut gone) = (0, 0, 0);
    for seed in 0..SEEDS {
        let what = format!("unit {unit}, seed {seed}");
        let disk = disk(seed);
        disk.set_write_unit(unit);
        // At a crash every unsynced write is torn: each of its sectors is
        // kept or lost on its own. An unpadded journal (unit 1) appends inside
        // sectors that already hold synced bytes, so scrambling there damages
        // earlier data instead of leaving a torn tail to cut off.
        let defaults = Faults::default();
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            crash_scramble: if unit == 1 {
                (0, 1)
            } else {
                defaults.crash_scramble
            },
            ..defaults
        });
        let mut rng = Rng::new(seed ^ 0x7ea5);
        let mut model = Model::default();
        let mut store = open(&disk).expect("open");
        for _ in 0..rng.below(4) {
            let (batch, checkpoint) = next_batch(&mut rng, &model);
            store.commit(&batch, Lsn(checkpoint)).expect("commit");
            model.apply(&batch, checkpoint);
        }
        drop(store);

        // A store at rest opens with the same steps every time, so one
        // counted open tells where the sync of the next commit will fall.
        // The count is taken before the drop, which removes the mark.
        let counted = IoSteps::new();
        let at_rest = FileViewStore::open(counted.wrap(disk.dir(DIR)), quiet()).expect("open");
        let opening = counted.count();
        drop(at_rest);
        let steps = {
            let disk = disk.clone();
            IoSteps::crash_at(opening + 2, move || disk.crash())
        };
        let mut store = FileViewStore::open(steps.wrap(disk.dir(DIR)), quiet()).expect("open");
        // Records of one or two sectors, of a few, and of many.
        let (batch, checkpoint) = match seed % 3 {
            0 => sized_batch(&mut rng, &model, 1, 0, 700),
            1 => sized_batch(&mut rng, &model, 2, 300, 1200),
            _ => large_batch(&mut rng, &model),
        };
        let failed = store.commit(&batch, Lsn(checkpoint));
        assert!(failed.is_err() && steps.crashed(), "{what}: no crash");
        assert_eq!(steps.trace().last(), Some(&StepKind::FileSync), "{what}");
        drop(store);

        let mut with_batch = model.clone();
        with_batch.apply(&batch, checkpoint);
        let recovery = IoSteps::new();
        let mut store = FileViewStore::open(recovery.wrap(disk.dir(DIR)), quiet())
            .unwrap_or_else(|e| panic!("{what}: opening after the crash failed: {e}"));
        let (found, kept) = settle(read_back(&store), model, Some(with_batch), &what);
        model = found;
        if kept {
            whole += 1;
        } else if recovery.trace().contains(&StepKind::SetLen) {
            cut += 1;
        } else {
            gone += 1;
        }

        // The store goes on from there, and a second crash loses nothing.
        let (batch, checkpoint) = large_batch(&mut rng, &model);
        store
            .commit(&batch, Lsn(checkpoint))
            .unwrap_or_else(|e| panic!("{what}: a commit after recovery failed: {e}"));
        model.apply(&batch, checkpoint);
        drop(store);
        disk.crash();
        let store = open(&disk).unwrap_or_else(|e| panic!("{what}: reopening failed: {e}"));
        assert!(read_back(&store) == model, "{what}: wrong state at the end");
    }
    // A record padded to a unit leaves no trace only if every sector of the
    // unit is lost, the zeros after it too: rarely.
    assert!(
        cut >= SEEDS / 3 && whole >= SEEDS / 30 && (gone >= SEEDS / 30 || unit > 1),
        "unit {unit}: {cut} records were cut off, {whole} survived whole and {gone} left no trace"
    );
}

#[test]
fn a_cut_whose_sync_fails_leaves_nothing_that_matters() {
    let mut cut_again = 0;
    for seed in 0..SEEDS {
        let what = format!("seed {seed}");
        let disk = disk(seed);
        let mut rng = Rng::new(seed ^ 0x0c07);
        let mut model = Model::default();
        let mut store = open(&disk).expect("open");
        for _ in 0..rng.below(4) {
            let (batch, checkpoint) = next_batch(&mut rng, &model);
            store.commit(&batch, Lsn(checkpoint)).expect("commit");
            model.apply(&batch, checkpoint);
        }

        // A commit whose write fails part of the way through leaves the
        // start of its record in the cache.
        let (batch, checkpoint) = large_batch(&mut rng, &model);
        let mut with_batch = model.clone();
        with_batch.apply(&batch, checkpoint);
        disk.fail_next_writes(1);
        let failed = store.commit(&batch, Lsn(checkpoint));
        assert!(matches!(failed, Err(StoreError::Io(_))), "{what}");
        drop(store);

        // Opening cuts that off, and now the sync that would make the cut
        // durable fails, so opening fails. What the disk really holds
        // behind the cut is from here on unknown.
        disk.fail_next_syncs(1);
        match open(&disk) {
            Err(StoreError::Io(_)) => {}
            Err(e) => panic!("{what}: opening failed in an unexpected way: {e}"),
            // Nothing to cut and no record to make durable again: opening
            // had nothing to sync.
            Ok(_) => disk.fail_next_syncs(0),
        }
        if seed % 2 == 0 {
            disk.crash();
        }

        let mut store = open(&disk).unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
        let (found, _) = settle(read_back(&store), model, Some(with_batch), &what);
        model = found;

        // A short record goes where the long one was cut off.
        let mut small = ViewBatch::new();
        small.put("small", "record");
        let checkpoint = model.checkpoint + 1;
        store
            .commit(&small, Lsn(checkpoint))
            .unwrap_or_else(|e| panic!("{what}: a commit failed: {e}"));
        model.apply(&small, checkpoint);
        drop(store);

        // After a crash, whatever was left behind it does not count.
        disk.crash();
        let recovery = IoSteps::new();
        let mut store = FileViewStore::open(recovery.wrap(disk.dir(DIR)), quiet())
            .unwrap_or_else(|e| panic!("{what}: opening after the crash failed: {e}"));
        assert!(
            read_back(&store) == model,
            "{what}: wrong state after the crash"
        );
        if recovery.trace().contains(&StepKind::SetLen) {
            cut_again += 1;
        }

        let (batch, checkpoint) = large_batch(&mut rng, &model);
        store
            .commit(&batch, Lsn(checkpoint))
            .unwrap_or_else(|e| panic!("{what}: a later commit failed: {e}"));
        model.apply(&batch, checkpoint);
        drop(store);
        disk.crash();
        let store = open(&disk).unwrap_or_else(|e| panic!("{what}: reopening failed: {e}"));
        assert!(read_back(&store) == model, "{what}: wrong state at the end");
    }
    assert!(
        cut_again > 0,
        "the failed sync never left anything behind the short record"
    );
}

/// Settings under which every third commit compacts first: two records,
/// which take a write unit each, are enough.
fn compacting() -> ViewConfig {
    ViewConfig {
        compact_min_bytes: 2 * UNIT as u64,
        compact_ratio: 0,
        ..ViewConfig::default()
    }
}

/// Commits twelve small batches, the same ones every time, and stops at the
/// first that fails. Returns how many were committed.
fn commit_twelve(store: &mut FileViewStore) -> u64 {
    for n in 1..=12u64 {
        let mut batch = ViewBatch::new();
        batch.put(format!("key/{n:02}"), vec![n as u8; 200]);
        if store.commit(&batch, Lsn(n)).is_err() {
            return n - 1;
        }
    }
    12
}

/// The 1-based numbers of the renames among `trace`.
fn renames_in(trace: &[StepKind]) -> Vec<u64> {
    let renames = trace.iter().enumerate();
    let renames = renames.filter(|(_, kind)| **kind == StepKind::Rename);
    renames.map(|(index, _)| index as u64 + 1).collect()
}

/// For each journal given its name: its generation, and whether the base
/// file of that generation was durable at that moment.
type Named = Arc<Mutex<Vec<(u64, bool)>>>;

/// Something to call just before a rename. If a journal is waiting under
/// its temporary name, the rename is that journal's, and the call notes the
/// generation and whether its base file would survive a crash right now.
fn note_journal(disk: &SimDisk, named: &Named) -> impl FnMut() + Send + 'static {
    let disk = disk.clone();
    let named = named.clone();
    move || {
        let durable = disk.durable_names(DIR);
        for name in disk.dir(DIR).list().expect("list") {
            let digits = name.strip_prefix("view-");
            let digits = digits.and_then(|rest| rest.strip_suffix(".journal.tmp"));
            if let Some(generation) = digits.and_then(|digits| digits.parse::<u64>().ok()) {
                let base = format!("view-{generation:020}.base");
                let entry = (generation, durable.contains(&base));
                named.lock().expect("lock").push(entry);
            }
        }
    }
}

#[test]
fn a_journal_gets_its_name_only_after_its_base_file_is_durable() {
    let run = |steps: &IoSteps, disk: &SimDisk| {
        let dir = steps.wrap(disk.dir(DIR));
        let mut store = FileViewStore::open(dir, compacting()).expect("open");
        assert_eq!(commit_twelve(&mut store), 12);
        store.generation()
    };
    let counted = IoSteps::new();
    let compactions = run(&counted, &disk(1));
    assert!(compactions >= 3, "only {compactions} compactions");

    // The same run again for each of its renames, looking at the disk just
    // before that rename.
    let named = Named::default();
    for step in renames_in(&counted.trace()) {
        let disk = disk(1);
        let steps = IoSteps::call_at(step, note_journal(&disk, &named));
        assert_eq!(run(&steps, &disk), compactions);
    }
    let named = named.lock().expect("lock").clone();
    // Generation 0 has no base file.
    let later: Vec<(u64, bool)> = named.into_iter().filter(|(g, _)| *g > 0).collect();
    assert_eq!(
        later.len() as u64,
        compactions,
        "one journal for each compaction, found {later:?}"
    );
    for (generation, durable) in later {
        assert!(
            durable,
            "the journal of generation {generation} got its name while a crash could still take \
             its base file away"
        );
    }
}

#[test]
fn a_journal_created_at_open_waits_for_its_base_file_too() {
    let base = "view-00000000000000000001.base".to_string();
    let journal = "view-00000000000000000001.journal".to_string();

    // The step to fail: the directory sync that follows the rename of the
    // first base file. The first rename of all is that of journal 0.
    let counted = IoSteps::new();
    let dir = counted.wrap(disk(2).dir(DIR));
    let mut store = FileViewStore::open(dir, compacting()).expect("open");
    assert_eq!(commit_twelve(&mut store), 12);
    let trace = counted.trace();
    let base_rename = renames_in(&trace)[1];
    assert_eq!(trace[base_rename as usize], StepKind::DirSync);
    let sync = base_rename + 1;

    // Leaves a compaction stopped there: the base file has its name, a
    // crash could still take it away, and there is no journal for it.
    let stop = |disk: &SimDisk| {
        let dir = IoSteps::fail_at(sync).wrap(disk.dir(DIR));
        let mut store = FileViewStore::open(dir, compacting()).expect("open");
        assert_eq!(commit_twelve(&mut store), 2);
        assert!(store.is_failed());
        drop(store);
        let names = disk.dir(DIR).list().expect("list");
        assert!(names.contains(&base) && !names.contains(&journal));
        assert!(!disk.durable_names(DIR).contains(&base));
    };

    // Opening with no crash in between settles the in-doubt generation by
    // writing base and journal anew at generation 2, syncing the base file's
    // name before the journal gets its name.
    let journal_2 = "view-00000000000000000002.journal".to_string();
    let first = disk(2);
    stop(&first);
    let counted = IoSteps::new();
    let store = FileViewStore::open(counted.wrap(first.dir(DIR)), compacting()).expect("open");
    assert_eq!(store.generation(), 2);
    let renames = renames_in(&counted.trace());
    assert_eq!(
        renames.len(),
        2,
        "in-doubt open renames the settled base and journal"
    );

    // And again, looking at the disk just before that journal rename.
    let second = disk(2);
    stop(&second);
    let named = Named::default();
    let steps = IoSteps::call_at(renames[1], note_journal(&second, &named));
    let store = FileViewStore::open(steps.wrap(second.dir(DIR)), compacting()).expect("open");
    assert_eq!(*named.lock().expect("lock"), vec![(2, true)]);

    // The store holds the two batches that were committed, and they stay
    // through a crash.
    let found = read_back(&store);
    assert_eq!((found.entries.len(), found.checkpoint), (2, 2));
    drop(store);
    second.crash();
    let store = FileViewStore::open(second.dir(DIR), compacting()).expect("open");
    assert!(read_back(&store) == found);
    assert!(second.durable_names(DIR).contains(&journal_2));

    // Without `view.unsynced` (for example a pre-mark directory stopped between
    // steps 1 and 2), opening renames the missing journal only after syncing
    // the base file.
    let third = disk(2);
    stop(&third);
    third.dir(DIR).remove("view.unsynced").expect("remove mark");
    let counted = IoSteps::new();
    let store = FileViewStore::open(counted.wrap(third.dir(DIR)), compacting()).expect("open");
    assert_eq!(store.generation(), 1);
    let legacy_renames = renames_in(&counted.trace());
    assert_eq!(
        legacy_renames.len(),
        1,
        "opening without doubt mark renames the new journal only"
    );
    let fourth = disk(2);
    stop(&fourth);
    fourth
        .dir(DIR)
        .remove("view.unsynced")
        .expect("remove mark");
    let named = Named::default();
    let steps = IoSteps::call_at(legacy_renames[0], note_journal(&fourth, &named));
    let store = FileViewStore::open(steps.wrap(fourth.dir(DIR)), compacting()).expect("open");
    assert_eq!(*named.lock().expect("lock"), vec![(1, true)]);
    drop(store);
    fourth.crash();
    let store = FileViewStore::open(fourth.dir(DIR), compacting()).expect("open");
    assert!(read_back(&store) == found);
    assert!(fourth.durable_names(DIR).contains(&journal));
}

/// Settings under which a store compacts every few commits and copies only
/// a little with each, so that most compactions take several commits.
fn spread_config_of(seed: u64) -> ViewConfig {
    ViewConfig {
        compact_step_bytes: [0, 200, 1500][((seed / 9) % 3) as usize],
        ..config_of(seed)
    }
}

#[test]
fn a_crash_at_any_step_of_a_compaction_spread_over_commits_loses_nothing_acknowledged() {
    let mut tally = Tally::default();
    for seed in 0..SEEDS {
        let config = spread_config_of(seed);
        let mut pick = Rng::new(seed ^ 0x5eed_cafe);
        let mut crashes = Vec::new();
        for round in 0..ROUNDS {
            let trace = crash_run_with(seed, config.clone(), &crashes, round + 1, None);
            assert!(!trace.is_empty(), "seed {seed}: round {round} took no step");
            crashes.push(1 + pick.below(trace.len() as u64));
        }
        crash_run_with(seed, config, &crashes, ROUNDS, Some(&mut tally));
    }
    println!(
        "tally of the crash runs: {} compactions begun, {} ended, {} bases of parts opened, {} \
         crashes while compacting on {:?}, then {} opened as the old generation and {} as the \
         new; {} in doubt survived, {} lost",
        tally.spread_begun,
        tally.spread_ended,
        tally.bases_of_parts_opened,
        tally.crashes_while_compacting,
        tally.kinds_while_compacting,
        tally.opened_old_after,
        tally.opened_new_after,
        tally.in_doubt_survived,
        tally.in_doubt_lost
    );
    assert_eq!(tally.crashes, SEEDS * ROUNDS as u64);
    assert!(
        tally.in_doubt_survived > 0 && tally.in_doubt_lost > 0,
        "batches cut short by a crash should sometimes survive ({}) and sometimes not ({})",
        tally.in_doubt_survived,
        tally.in_doubt_lost
    );
    // The runs are of no use unless compactions of this kind began, ended,
    // left base files that were opened later, and were cut short by crashes
    // at every kind of step they take.
    assert!(
        tally.spread_begun >= SEEDS && tally.spread_ended >= SEEDS / 3,
        "{} compactions spread over commits began and {} ended",
        tally.spread_begun,
        tally.spread_ended
    );
    assert!(
        tally.bases_of_parts_opened >= SEEDS / 3,
        "only {} stores opened on a base file of parts",
        tally.bases_of_parts_opened
    );
    assert!(
        tally.crashes_while_compacting >= SEEDS / 3,
        "only {} crashes fell in a compaction spread over commits",
        tally.crashes_while_compacting
    );
    assert!(
        tally.opened_old_after > 0 && tally.opened_new_after > 0,
        "after a crash in such a compaction the store opened {} times as the generation it \
         was at and {} times as the next",
        tally.opened_old_after,
        tally.opened_new_after
    );
    for kind in ["Write", "FileSync", "Rename", "DirSync"] {
        assert!(
            tally.kinds_while_compacting.contains(kind),
            "no crash in such a compaction fell on a step of kind {kind}: {:?}",
            tally.kinds_while_compacting
        );
    }
}

#[test]
fn a_fault_in_a_compaction_spread_over_commits_stops_the_store_and_loses_nothing_acknowledged() {
    for fault in [Fault::Sync, Fault::Write, Fault::Step] {
        let mut failed_commits = 0;
        let mut while_compacting = 0;
        for seed in 0..SEEDS {
            let config = spread_config_of(seed);
            let dry = fault_run_with(seed, config.clone(), fault, None, Aftermath::Crash);
            let in_commits = candidates(fault, &dry.trace, dry.open_steps);
            assert!(
                !in_commits.is_empty(),
                "seed {seed}: nowhere to inject {fault:?}"
            );
            let mut pick = Rng::new(seed ^ 0x0bad_5eed);
            for aftermath in [
                Aftermath::Crash,
                Aftermath::Reopen,
                Aftermath::ReopenThenCrash,
            ] {
                let at = in_commits[pick.below(in_commits.len() as u64) as usize];
                let run = fault_run_with(seed, config.clone(), fault, Some(at), aftermath);
                if run.commit_failed {
                    failed_commits += 1;
                }
                if run.failed_while_compacting {
                    while_compacting += 1;
                }
            }
        }
        println!(
            "tally of the fault runs: {fault:?}: {failed_commits} commits failed, \
             {while_compacting} of them in a compaction spread over commits"
        );
        assert!(
            while_compacting >= SEEDS / 3,
            "{fault:?}: only {while_compacting} faults fell in a compaction spread over commits"
        );
    }
}

/// A part of a base file of version 2: a payload with its length before it.
fn part(payload: &[u8]) -> Vec<u8> {
    let mut part = (payload.len() as u32).to_le_bytes().to_vec();
    part.extend_from_slice(payload);
    part
}

/// The payload of a record with one delete.
fn delete_payload(checkpoint: u64, key: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&checkpoint.to_le_bytes());
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
    payload.extend_from_slice(key);
    payload
}

/// A base file of version 2 as the format describes it, for building one
/// by hand: `count` is the number of parts the header claims.
fn base_of_parts(generation: u64, checkpoint: u64, count: u64, body: &[u8]) -> Vec<u8> {
    let mut file = base_file(generation, checkpoint, count, body);
    file[4..8].copy_from_slice(&2u32.to_le_bytes());
    let crc = crc32c(&file[..44]);
    file[44..48].copy_from_slice(&crc.to_le_bytes());
    file
}

#[test]
fn a_base_file_of_parts_built_by_hand_is_read_like_the_stores_own() {
    // Entries copied, a batch that was committed meanwhile, more entries
    // copied, and a batch that deletes one of the first.
    let mut body = part(&payload(3, b"a", b"1"));
    body.extend(part(&payload(3, b"b", b"2")));
    body.extend(part(&payload(7, b"a", b"one")));
    body.extend(part(&payload(7, b"c", b"3")));
    body.extend(part(&delete_payload(8, b"b")));
    body.extend(part(&payload(8, b"d", b"")));
    let base = base_of_parts(5, 8, 6, &body);
    let store = open_over(&[(BASE_5, &base), (JOURNAL_5, &empty_journal(5))]).expect("open");
    assert_eq!(store.generation(), 5);
    assert_eq!(store.checkpoint(), Lsn(8));
    assert_eq!(store.get(b"a").expect("get"), Some(b"one".to_vec()));
    assert_eq!(store.get(b"b").expect("get"), None);
    assert_eq!(store.get(b"c").expect("get"), Some(b"3".to_vec()));
    assert_eq!(store.get(b"d").expect("get"), Some(Vec::new()));
    assert_eq!(store.len(), 3);
    assert_eq!(store.live_bytes(), (8 + 1 + 3) + (8 + 1 + 1) + (8 + 1));

    // The journal of the generation is replayed on top of the parts.
    let mut journal = empty_journal(5);
    journal.extend(record(5, UNIT as u64, &payload(9, b"c", b"three")));
    let store = open_over(&[(BASE_5, &base), (JOURNAL_5, &journal)]).expect("open");
    assert_eq!(store.checkpoint(), Lsn(9));
    assert_eq!(store.get(b"c").expect("get"), Some(b"three".to_vec()));

    // No part at all is a view with nothing in it, at checkpoint zero.
    let empty = base_of_parts(5, 0, 0, &[]);
    let store = open_over(&[(BASE_5, &empty), (JOURNAL_5, &empty_journal(5))]).expect("open");
    assert_eq!(store.checkpoint(), Lsn(0));
    assert_eq!(store.len(), 0);
}

#[test]
fn base_files_of_parts_that_check_out_but_lie_are_reported() {
    let journal = empty_journal(5);
    let expect =
        |base: Vec<u8>, what: &str| match open_over(&[(BASE_5, &base), (JOURNAL_5, &journal)]) {
            Err(StoreError::Corrupt(_)) => {}
            Err(e) => panic!("{what}: expected corruption to be reported, got: {e}"),
            Ok(_) => panic!("{what}: expected corruption to be reported, but the store opened"),
        };
    let mut two = part(&payload(40, b"a", b"1"));
    two.extend(part(&payload(40, b"b", b"2")));

    expect(
        base_of_parts(5, 40, u64::MAX, &two),
        "a count of parts beyond the file",
    );
    expect(base_of_parts(5, 40, 3, &two), "a count one too high");
    expect(base_of_parts(5, 40, 1, &two), "a count one too low");
    expect(
        base_of_parts(5, 40, 0, &two),
        "a count of zero over two parts",
    );
    expect(
        base_of_parts(6, 40, 2, &two),
        "a generation that is not the one in the name",
    );
    expect(
        base_of_parts(5, 41, 2, &two),
        "a checkpoint after the one the parts end at",
    );
    expect(
        base_of_parts(5, 39, 2, &two),
        "a checkpoint before the one the parts end at",
    );
    expect(
        base_of_parts(5, 40, 0, &[]),
        "a checkpoint and no part to end at it",
    );

    let mut back = part(&payload(40, b"a", b"1"));
    back.extend(part(&payload(39, b"b", b"2")));
    expect(
        base_of_parts(5, 39, 2, &back),
        "a part that moves the checkpoint back",
    );

    let mut long = part(&payload(40, b"a", b"1"));
    long[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    expect(
        base_of_parts(5, 40, 1, &long),
        "a part longer than the file",
    );
    let mut longer = part(&payload(40, b"a", b"1"));
    let claimed = le_u32(&longer, 0) + 1;
    longer[0..4].copy_from_slice(&claimed.to_le_bytes());
    expect(
        base_of_parts(5, 40, 1, &longer),
        "a part one byte longer than the file",
    );
    let mut shorter = part(&payload(40, b"a", b"1"));
    let claimed = le_u32(&shorter, 0) - 1;
    shorter[0..4].copy_from_slice(&claimed.to_le_bytes());
    expect(
        base_of_parts(5, 40, 1, &shorter),
        "a part one byte shorter than its put",
    );
    expect(
        base_of_parts(5, 40, 1, &part(&40u64.to_le_bytes())),
        "a part too short for its counts",
    );
    expect(
        base_of_parts(5, 40, 1, &[0, 0]),
        "a part cut off inside its length",
    );

    let mut puts = payload(40, b"a", b"1");
    puts[8..12].copy_from_slice(&2u32.to_le_bytes());
    expect(
        base_of_parts(5, 40, 1, &part(&puts)),
        "a part that counts more puts than it holds",
    );
    let mut long_key = payload(40, b"a", b"1");
    long_key[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    expect(
        base_of_parts(5, 40, 1, &part(&long_key)),
        "a put with a key longer than its part",
    );
    let mut trailing = payload(40, b"a", b"1");
    trailing.push(0);
    expect(
        base_of_parts(5, 40, 1, &part(&trailing)),
        "a part with a byte after its last put",
    );

    // What a base file of version 1 holds, under version 2.
    let mut entries = entry(b"a", b"1");
    entries.extend(entry(b"b", b"2"));
    expect(
        base_of_parts(5, 40, 2, &entries),
        "entries where parts should be, counted as entries",
    );
    expect(
        base_of_parts(5, 40, 1, &entries),
        "entries where parts should be, counted as one part",
    );
    // And parts under version 1.
    expect(base_file(5, 40, 2, &two), "parts where entries should be");
}

/// The files of a small store whose base file a compaction spread over
/// commits wrote, with a record in the journal after it, and what the store
/// holds.
fn template_of_parts() -> (Template, Model) {
    let disk = disk(7);
    let dir = disk.dir("template");
    let mut model = Model::default();
    let mut store = FileViewStore::open(dir.clone(), quiet()).expect("open");
    let mut batch = ViewBatch::new();
    batch.put("base/a", "first value");
    batch.put("base/b", vec![b'b'; 70]);
    batch.put("base/c", "");
    batch.put("user/1", "to be replaced");
    for n in 1..=4 {
        batch.put(format!("item/{n}"), vec![b'i'; 30]);
    }
    store.commit(&batch, Lsn(3)).expect("commit");
    model.apply(&batch, 3);
    drop(store);

    // A step of ten bytes: each commit copies about two entries.
    let spread = ViewConfig {
        compact_min_bytes: 1,
        compact_ratio: 0,
        compact_step_bytes: 10,
        ..ViewConfig::default()
    };
    let mut store = FileViewStore::open(dir.clone(), spread).expect("open again");
    let mut commits = 0;
    while store.generation() == 0 {
        commits += 1;
        let mut batch = ViewBatch::new();
        match commits {
            1 => batch.put("user/1", "replaced"),
            2 => batch.delete("base/c"),
            _ => batch.put("user/2", vec![commits as u8; 9]),
        }
        let checkpoint = model.checkpoint + 3;
        store.commit(&batch, Lsn(checkpoint)).expect("commit");
        model.apply(&batch, checkpoint);
    }
    assert!(
        commits >= 3,
        "the compaction took {commits} commits, too few to hold a batch"
    );
    drop(store);

    // One more record, from a store that does not begin the next compaction
    // with it.
    let mut store = FileViewStore::open(dir.clone(), quiet()).expect("open a third time");
    let mut batch = ViewBatch::new();
    batch.put("shared", "written after the compaction");
    let checkpoint = model.checkpoint + 3;
    store.commit(&batch, Lsn(checkpoint)).expect("commit");
    model.apply(&batch, checkpoint);
    assert_eq!(store.generation(), 1);
    drop(store);

    let mut files = Vec::new();
    for name in dir.list().expect("list") {
        let bytes = disk.read_file("template", &name).expect("read");
        files.push((name, bytes));
    }
    assert_eq!(files.len(), 2);
    let template = Template {
        files,
        journal: format!("view-{:020}.journal", 1),
        base: Some(format!("view-{:020}.base", 1)),
        states: Vec::new(),
        records: Vec::new(),
    };
    (template, model)
}

#[test]
fn damage_anywhere_in_a_base_file_of_parts_is_reported() {
    let (template, model) = template_of_parts();
    let name = template.base.clone().expect("a base file");
    let base = template.bytes(&name);
    assert_eq!(le_u32(base, 4), 2, "the base file is of version 2");
    assert!(
        u64::from_le_bytes(base[24..32].try_into().expect("eight bytes")) >= 5,
        "the base file holds parts of entries and parts of batches"
    );
    let store = open(&planted(&template, &name, base)).expect("open");
    assert!(read_back(&store) == model, "the files as they were written");

    for offset in 0..base.len() {
        expect_corrupt(
            &template,
            &name,
            &flipped(base, offset),
            &format!("a flipped bit in byte {offset} of the base file"),
        );
    }
    for len in [0, 1, 47, 48, 49, base.len() - 1] {
        expect_corrupt(
            &template,
            &name,
            &base[..len],
            &format!("the base file cut to {len} bytes"),
        );
    }
    let mut grown = base.to_vec();
    grown.push(0);
    expect_corrupt(&template, &name, &grown, "a byte after the base file");
}

#[derive(Copy, Clone, Debug)]
enum CompactionEndKind {
    OneStep,
    OverCommits,
    Grouped,
}

fn drive_compaction_end_with_dir_sync_fault(
    seed: u64,
    mode: CompactionEndKind,
    fail_at_step: Option<u64>,
) -> Vec<u64> {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(seed, clock.clone());
    let quiet_cfg = ViewConfig {
        compact_min_bytes: u64::MAX,
        ..ViewConfig::default()
    };
    let mut acked = Model::default();

    // Seed initial durable entries in generation 0 and close cleanly.
    {
        let mut store = FileViewStore::open(disk.dir(DIR), quiet_cfg.clone()).expect("open gen 0");
        for i in 1..=4u64 {
            let mut batch = ViewBatch::new();
            batch.put(
                format!("k/{i}"),
                vec![(seed as u8).wrapping_add(i as u8); 128],
            );
            store.commit(&batch, Lsn(i)).expect("seed commit");
            acked.apply(&batch, i);
        }
        store.close().expect("close gen 0");
    }

    let steps = match fail_at_step {
        Some(step) => {
            let disk_hook = disk.clone();
            IoSteps::call_at(step, move || disk_hook.fail_next_dir_syncs_in(DIR, 1))
        }
        None => IoSteps::new(),
    };
    let open_steps: usize;
    let end_steps: usize;

    match mode {
        CompactionEndKind::OneStep => {
            let mut store =
                FileViewStore::open(steps.wrap(disk.dir(DIR)), quiet_cfg.clone()).expect("open");
            open_steps = steps.count() as usize;
            let res = store.compact();
            end_steps = steps.count() as usize;
            if fail_at_step.is_some() {
                assert!(
                    matches!(res, Err(StoreError::Io(_))),
                    "seed {seed} {mode:?} step {fail_at_step:?}: expected Io, got {res:?}"
                );
            } else {
                res.expect("baseline compact");
            }
        }
        CompactionEndKind::OverCommits => {
            let spread_cfg = ViewConfig {
                compact_min_bytes: 1,
                compact_ratio: 0,
                compact_step_bytes: 128,
                ..ViewConfig::default()
            };
            let mut store =
                FileViewStore::open(steps.wrap(disk.dir(DIR)), spread_cfg).expect("open spread");
            open_steps = steps.count() as usize;
            let mut cp = acked.checkpoint;
            let mut saw_err = false;
            for step in 0..16u64 {
                cp += 1;
                let mut batch = ViewBatch::new();
                batch.put(format!("spread/{step}"), vec![0x5a; 48]);
                match store.commit(&batch, Lsn(cp)) {
                    Ok(()) => {
                        acked.apply(&batch, cp);
                        if store.generation() >= 1 && fail_at_step.is_none() {
                            break;
                        }
                    }
                    Err(e) => {
                        assert!(matches!(e, StoreError::Io(_)), "expected Io, got {e}");
                        saw_err = true;
                        break;
                    }
                }
            }
            end_steps = steps.count() as usize;
            if fail_at_step.is_some() {
                assert!(saw_err, "seed {seed} {mode:?}: expected dir sync failure");
            }
        }
        CompactionEndKind::Grouped => {
            let grouped_cfg = ViewConfig {
                compact_min_bytes: 1,
                compact_ratio: 0,
                compact_step_bytes: 256,
                ..ViewConfig::default()
            };
            let mut store =
                FileViewStore::open(steps.wrap(disk.dir(DIR)), grouped_cfg).expect("open grouped");
            open_steps = steps.count() as usize;
            let mut cp = acked.checkpoint;
            let mut pending: Vec<(u64, ViewBatch)> = Vec::new();
            let mut saw_err = false;
            for step in 0..16u64 {
                cp += 1;
                let mut batch = ViewBatch::new();
                batch.put(format!("grp/{step}"), vec![0x33; 48]);
                let _ = store.submit(batch.clone(), Lsn(cp));
                pending.push((cp, batch));
                let mut broke = false;
                for _ in 0..8 {
                    clock.advance(1_000_000_000);
                    match store.poll_durable() {
                        Ok(done) => {
                            while let Some((p_cp, _)) = pending.first() {
                                if *p_cp <= done.0 {
                                    let (p_cp, p_b) = pending.remove(0);
                                    acked.apply(&p_b, p_cp);
                                } else {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            assert!(matches!(e, StoreError::Io(_)), "expected Io, got {e}");
                            saw_err = true;
                            broke = true;
                            break;
                        }
                    }
                }
                if broke || (store.generation() >= 1 && fail_at_step.is_none()) {
                    break;
                }
            }
            end_steps = steps.count() as usize;
            if fail_at_step.is_some() {
                assert!(
                    saw_err,
                    "seed {seed} {mode:?}: expected grouped dir sync failure"
                );
            }
        }
    }

    let trace = steps.trace();
    let dir_sync_steps: Vec<u64> = trace
        .iter()
        .enumerate()
        .filter_map(|(idx, kind)| {
            (idx >= open_steps
                && idx < end_steps
                && matches!(kind, StepKind::DirSync | StepKind::BeginDirSync))
            .then_some(idx as u64 + 1)
        })
        .collect();
    if fail_at_step.is_none() {
        return dir_sync_steps;
    }

    // Machine stays up: reopen without compacting, commit more batches, close cleanly,
    // then crash the machine and reopen.
    let mut reopened = FileViewStore::open(disk.dir(DIR), quiet_cfg.clone()).unwrap_or_else(|e| {
        panic!("seed {seed} {mode:?} step {fail_at_step:?}: reopen before crash failed: {e}")
    });
    let current = read_back(&reopened);
    assert!(
        current.checkpoint >= acked.checkpoint,
        "seed {seed} {mode:?}: checkpoint regressed below acknowledged"
    );
    for (k, v) in &acked.entries {
        assert_eq!(
            current.entries.get(k),
            Some(v),
            "seed {seed} {mode:?}: acknowledged key lost on pre-crash reopen"
        );
    }
    let mut expected = current;
    for extra in 1..=3u64 {
        let cp = expected.checkpoint + 1;
        let mut batch = ViewBatch::new();
        batch.put(format!("post/{extra}"), vec![0xa5; 96]);
        reopened
            .commit(&batch, Lsn(cp))
            .expect("commit after reopen");
        expected.apply(&batch, cp);
    }
    reopened.close().expect("clean close before crash");

    disk.crash();

    let after_crash = FileViewStore::open(disk.dir(DIR), quiet_cfg).unwrap_or_else(|e| {
        panic!("seed {seed} {mode:?} step {fail_at_step:?}: reopen after crash failed: {e}")
    });
    let found = read_back(&after_crash);
    assert!(
        found == expected,
        "seed {seed} {mode:?} step {fail_at_step:?}: after crash found {}, expected {}",
        found.describe(),
        expected.describe()
    );
    after_crash.close().expect("final clean close");
    let remaining = disk.dir(DIR).list().expect("list");
    assert!(
        !remaining
            .iter()
            .any(|n| n.contains("unsynced") || n.ends_with(".tmp")),
        "seed {seed} {mode:?}: unexpected leftover files {remaining:?}"
    );
    dir_sync_steps
}

#[test]
fn compaction_dir_sync_failure_reopen_commit_and_crash_preserves_every_batch() {
    for mode in [
        CompactionEndKind::OneStep,
        CompactionEndKind::OverCommits,
        CompactionEndKind::Grouped,
    ] {
        for seed in 0..16u64 {
            let dir_sync_steps = drive_compaction_end_with_dir_sync_fault(seed, mode, None);
            assert!(
                dir_sync_steps.len() >= 2,
                "seed {seed} {mode:?}: expected at least 2 compaction-end dir syncs, saw {dir_sync_steps:?}"
            );
            for step in dir_sync_steps {
                drive_compaction_end_with_dir_sync_fault(seed, mode, Some(step));
            }
        }
    }
}
