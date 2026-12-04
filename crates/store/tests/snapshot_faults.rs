//! Crashes, failed writes and syncs, and damaged files, against the
//! file-backed snapshot store on a simulated disk.

use std::collections::BTreeSet;

use zero_rs_store::FileSnapshotStore;
use zr_base::{Rng, crc32c};
use zr_core::{Lsn, SnapshotStore, StoreError};
use zr_io::{Dir, Faults, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

const DIR: &str = "snapshots";
const SEEDS: u64 = 300;
const ROUNDS: usize = 3;
const SAVES_PER_ROUND: usize = 5;

/// One snapshot as a test saved it.
#[derive(Clone, PartialEq, Eq)]
struct Saved {
    lsn: u64,
    bytes: Vec<u8>,
}

fn describe(saved: &Option<Saved>) -> String {
    match saved {
        None => "no snapshot".to_string(),
        Some(saved) => format!(
            "the snapshot at {} ({} bytes, checksum {:08x})",
            saved.lsn,
            saved.bytes.len(),
            crc32c(&saved.bytes)
        ),
    }
}

fn disk(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

/// The number of snapshots the store of `seed` keeps.
fn keep_of(seed: u64) -> usize {
    1 + (seed % 3) as usize
}

/// The next snapshot to save after one at `newest`. Now and then it is at
/// the same position, which replaces the snapshot there.
fn next_save(rng: &mut Rng, newest: Option<u64>) -> Saved {
    let lsn = match newest {
        None => 1 + rng.below(5),
        Some(lsn) => lsn + rng.below(4),
    };
    let len = match rng.below(8) {
        0 => 0,
        1 => rng.below(40) as usize,
        _ => rng.below(6000) as usize,
    };
    let mut bytes = vec![0u8; len];
    rng.fill(&mut bytes);
    Saved { lsn, bytes }
}

fn latest(store: &mut FileSnapshotStore, what: &str) -> Option<Saved> {
    store
        .latest()
        .unwrap_or_else(|e| panic!("{what}: latest failed: {e}"))
        .map(|(lsn, bytes)| Saved { lsn: lsn.0, bytes })
}

/// Checks what a store holds against what it may hold: the last snapshot
/// whose save was acknowledged, or the one whose save was cut short. Returns
/// the one found, and whether it was the one in doubt.
fn settle(
    found: Option<Saved>,
    acked: Option<Saved>,
    in_doubt: Option<Saved>,
    what: &str,
) -> (Option<Saved>, bool) {
    if in_doubt.is_some() && found == in_doubt {
        return (found, true);
    }
    if found == acked {
        return (found, false);
    }
    panic!(
        "{what}: the store holds {}, but the last acknowledged save was {} and the save in \
         doubt was {}",
        describe(&found),
        describe(&acked),
        describe(&in_doubt)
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
    /// Crashes that fell on `latest` while it wrote again a snapshot whose
    /// mark a crash had left beside it.
    crashed_while_writing_again: u64,
    kinds: BTreeSet<String>,
}

/// Runs the scenario of `seed`: rounds of opening the store and saving
/// snapshots. Round `r` crashes at step `crashes[r]` of that round; a round
/// without an entry runs to its end. The disk then crashes once more and
/// the store is checked a last time. Returns the steps of the last round.
fn crash_run(
    seed: u64,
    crashes: &[u64],
    rounds: usize,
    mut tally: Option<&mut Tally>,
) -> Vec<StepKind> {
    let disk = disk(seed);
    let keep = keep_of(seed);
    let mut acked: Option<Saved> = None;
    let mut in_doubt: Option<Saved> = None;
    let mut trace = Vec::new();
    for round in 0..rounds {
        let what = format!("seed {seed}, round {round}");
        let mut rng = Rng::new(seed.wrapping_mul(1_000_003).wrapping_add(round as u64));
        let steps = match crashes.get(round) {
            Some(&at) => {
                let disk = disk.clone();
                IoSteps::crash_at(at, move || disk.crash())
            }
            None => IoSteps::new(),
        };
        match FileSnapshotStore::open(steps.wrap(disk.dir(DIR)), keep) {
            Err(e) => {
                assert!(
                    steps.crashed(),
                    "{what}: opening failed without a crash: {e}"
                );
                if let Some(tally) = tally.as_deref_mut() {
                    tally.crashed_while_opening += 1;
                }
            }
            Ok(mut store) => 'round: {
                let found = match store.latest() {
                    Ok(found) => found.map(|(lsn, bytes)| Saved { lsn: lsn.0, bytes }),
                    // The crash fell on a step of writing again a snapshot
                    // whose name was in doubt. What was in doubt before
                    // the round is in doubt after it.
                    Err(e) => {
                        assert!(
                            steps.crashed(),
                            "{what}: latest failed without a crash: {e}"
                        );
                        if let Some(tally) = tally.as_deref_mut() {
                            tally.crashed_while_writing_again += 1;
                        }
                        break 'round;
                    }
                };
                let had_doubt = in_doubt.is_some();
                let (found, was_in_doubt) = settle(found, acked, in_doubt.take(), &what);
                acked = found;
                if let Some(tally) = tally.as_deref_mut() {
                    if was_in_doubt {
                        tally.in_doubt_survived += 1;
                    } else if had_doubt {
                        tally.in_doubt_lost += 1;
                    }
                }
                for _ in 0..SAVES_PER_ROUND {
                    let save = next_save(&mut rng, acked.as_ref().map(|s| s.lsn));
                    match store.save(Lsn(save.lsn), &save.bytes) {
                        Ok(()) => acked = Some(save),
                        Err(e) => {
                            assert!(steps.crashed(), "{what}: save failed without a crash: {e}");
                            in_doubt = Some(save);
                            break;
                        }
                    }
                }
            }
        }
        trace = steps.trace();
        if let (Some(tally), Some(&at)) = (tally.as_deref_mut(), crashes.get(round))
            && steps.crashed()
        {
            tally.crashes += 1;
            tally.kinds.insert(format!("{:?}", trace[at as usize - 1]));
        }
    }

    let what = format!("seed {seed}, at the end");
    disk.crash();
    let mut store = FileSnapshotStore::open(disk.dir(DIR), keep)
        .unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
    assert_eq!(temp_files(&disk), Vec::<String>::new(), "{what}");
    let found = latest(&mut store, &what);
    let (found, _) = settle(found, acked, in_doubt, &what);

    // The store carries on from there.
    let mut rng = Rng::new(seed ^ 0x00c0_ffee);
    let save = next_save(&mut rng, found.as_ref().map(|s| s.lsn));
    store
        .save(Lsn(save.lsn), &save.bytes)
        .unwrap_or_else(|e| panic!("{what}: a save after recovery failed: {e}"));
    drop(store);
    disk.crash();
    let mut store = FileSnapshotStore::open(disk.dir(DIR), keep)
        .unwrap_or_else(|e| panic!("{what}: reopening failed: {e}"));
    let found = latest(&mut store, &what);
    assert!(
        found.as_ref() == Some(&save),
        "{what}: after a save and a crash the store holds {}",
        describe(&found)
    );
    trace
}

#[test]
fn a_crash_at_any_step_leaves_the_last_acknowledged_snapshot_or_a_newer_one() {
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
        "saves cut short by a crash should sometimes survive ({}) and sometimes not ({})",
        tally.in_doubt_survived,
        tally.in_doubt_lost
    );
    assert!(tally.crashed_while_opening > 0);
    assert!(tally.crashed_while_writing_again > 0);
    for kind in ["Create", "Write", "FileSync", "Rename", "DirSync", "Remove"] {
        assert!(
            tally.kinds.contains(kind),
            "no crash fell on a step of kind {kind}: {:?}",
            tally.kinds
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
    /// The store is opened again without a crash, used, and only then does
    /// the machine crash.
    Reopen,
    /// The store is opened again without a crash, and the machine crashes
    /// before the store is used: what the store showed when it was opened
    /// must still be there.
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

/// The steps of `trace` at which `fault` can be injected.
fn candidates(fault: Fault, trace: &[StepKind]) -> Vec<u64> {
    let fits = |kind: StepKind| match fault {
        Fault::Sync => kind == StepKind::FileSync,
        Fault::Write => kind == StepKind::Write,
        Fault::Step => true,
    };
    let mut steps = Vec::new();
    for (index, kind) in trace.iter().enumerate() {
        if fits(*kind) {
            steps.push(index as u64 + 1);
        }
    }
    steps
}

/// Runs a series of saves with `fault` injected at step `at`, or with no
/// fault when `at` is `None`. Returns the steps taken up to the failure.
fn fault_run(seed: u64, fault: Fault, at: Option<u64>, aftermath: Aftermath) -> Vec<StepKind> {
    let what = format!("seed {seed}, {fault:?} at step {at:?}, then {aftermath:?}");
    let disk = disk(seed);
    let keep = keep_of(seed);
    let steps = match at {
        Some(step) => arm(fault, step, &disk),
        None => IoSteps::new(),
    };
    let mut rng = Rng::new(seed ^ 0xfa17);
    let mut acked: Option<Saved> = None;
    let mut in_doubt: Option<Saved> = None;
    let mut failed = false;
    match FileSnapshotStore::open(steps.wrap(disk.dir(DIR)), keep) {
        Err(e) => {
            assert!(
                at.is_some_and(|at| steps.count() >= at),
                "{what}: opening failed before the fault: {e}"
            );
            failed = true;
        }
        Ok(mut store) => {
            for _ in 0..2 * SAVES_PER_ROUND {
                let save = next_save(&mut rng, acked.as_ref().map(|s| s.lsn));
                match store.save(Lsn(save.lsn), &save.bytes) {
                    Ok(()) => {
                        assert!(!store.is_failed(), "{what}");
                        acked = Some(save);
                    }
                    Err(e) => {
                        assert!(
                            at.is_some_and(|at| steps.count() >= at),
                            "{what}: a save failed before the fault: {e}"
                        );
                        assert!(matches!(e, StoreError::Io(_)), "{what}: {e}");
                        assert!(store.is_failed(), "{what}");
                        in_doubt = Some(save);
                        failed = true;

                        // The stopped store refuses everything and leaves
                        // the disk alone.
                        let before = disk.stats();
                        let count = steps.count();
                        let again = store.save(Lsn(u64::MAX), b"one more");
                        assert!(matches!(again, Err(StoreError::Io(_))), "{what}");
                        assert!(matches!(store.latest(), Err(StoreError::Io(_))), "{what}");
                        assert_eq!(disk.stats(), before, "{what}");
                        assert_eq!(steps.count(), count, "{what}");
                        break;
                    }
                }
            }
        }
    }
    let trace = steps.trace();
    if at.is_none() {
        return trace;
    }
    if failed {
        match fault {
            Fault::Sync => assert_eq!(disk.stats().failed_syncs, 1, "{what}"),
            Fault::Write => assert_eq!(disk.stats().failed_writes, 1, "{what}"),
            Fault::Step => {}
        }
    } else {
        // Only an operation whose failure the store may ignore lets every
        // save succeed: removing a snapshot it no longer keeps.
        assert_eq!(fault, Fault::Step, "{what}: the fault went unnoticed");
    }

    if aftermath == Aftermath::Crash {
        disk.crash();
    }
    let mut store = FileSnapshotStore::open(disk.dir(DIR), keep)
        .unwrap_or_else(|e| panic!("{what}: opening again failed: {e}"));
    assert_eq!(temp_files(&disk), Vec::<String>::new(), "{what}");
    let found = latest(&mut store, &what);
    let (mut newest, _) = settle(found, acked, in_doubt, &what);
    if aftermath != Aftermath::Crash {
        if aftermath == Aftermath::Reopen {
            for _ in 0..3 {
                let save = next_save(&mut rng, newest.as_ref().map(|s| s.lsn));
                store
                    .save(Lsn(save.lsn), &save.bytes)
                    .unwrap_or_else(|e| panic!("{what}: a save after reopening failed: {e}"));
                newest = Some(save);
            }
        }
        drop(store);
        disk.crash();
        let mut store = FileSnapshotStore::open(disk.dir(DIR), keep)
            .unwrap_or_else(|e| panic!("{what}: opening after the crash failed: {e}"));
        let found = latest(&mut store, &what);
        assert!(
            found == newest,
            "{what}: after the crash the store holds {}, not {}",
            describe(&found),
            describe(&newest)
        );
    }
    trace
}

fn faults_at_random_steps(fault: Fault) {
    for seed in 0..SEEDS {
        let trace = fault_run(seed, fault, None, Aftermath::Crash);
        let steps = candidates(fault, &trace);
        assert!(
            !steps.is_empty(),
            "seed {seed}: nowhere to inject {fault:?}"
        );
        let mut pick = Rng::new(seed ^ 0x0bad_5eed);
        for aftermath in [
            Aftermath::Crash,
            Aftermath::Reopen,
            Aftermath::ReopenThenCrash,
        ] {
            let at = steps[pick.below(steps.len() as u64) as usize];
            fault_run(seed, fault, Some(at), aftermath);
        }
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

/// Puts a file with exactly these bytes in `dir`, replacing any there.
fn plant(dir: &dyn Dir, name: &str, bytes: &[u8]) {
    if dir.exists(name).expect("exists") {
        dir.remove(name).expect("remove");
    }
    let mut file = dir.create(name).expect("create");
    if !bytes.is_empty() {
        file.write_at(0, bytes).expect("write");
    }
    file.sync().expect("sync");
    dir.sync().expect("sync the directory");
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    Rng::new(seed).fill(&mut bytes);
    bytes
}

fn name_of(lsn: u64) -> String {
    format!("snap-{lsn:020}.snap")
}

/// A snapshot file's bytes, as the store writes them.
fn file_of(lsn: u64, payload: &[u8]) -> Vec<u8> {
    let disk = disk(1);
    let mut store = FileSnapshotStore::open(disk.dir("template"), 1).expect("open");
    store.save(Lsn(lsn), payload).expect("save");
    disk.read_file("template", &name_of(lsn))
        .expect("the file exists")
}

/// A header as the format describes it, for building files by hand.
fn header(version: u32, lsn: u64, payload_len: u64, payload_crc: u32) -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(b"ZRSS");
    header.extend_from_slice(&version.to_le_bytes());
    header.extend_from_slice(&lsn.to_le_bytes());
    header.extend_from_slice(&payload_len.to_le_bytes());
    header.extend_from_slice(&payload_crc.to_le_bytes());
    let crc = crc32c(&header);
    header.extend_from_slice(&crc.to_le_bytes());
    header
}

/// Opens a store over the given files and returns what `latest` says.
fn latest_over(files: &[(&str, &[u8])]) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
    let disk = disk(2);
    let dir = disk.dir(DIR);
    for (name, bytes) in files {
        plant(&*dir, name, bytes);
    }
    FileSnapshotStore::open(dir, 3)
        .expect("opening reads no snapshot, so damage cannot fail it")
        .latest()
}

#[test]
fn the_header_built_by_hand_matches_the_store() {
    let payload = pattern(300, 4);
    let mut by_hand = header(1, 77, 300, crc32c(&payload));
    by_hand.extend_from_slice(&payload);
    assert_eq!(by_hand, file_of(77, &payload));
}

#[test]
fn a_flipped_byte_anywhere_in_the_newest_snapshot_falls_back_to_the_one_before() {
    let older = pattern(300, 5);
    let newer = pattern(700, 6);
    let older_file = file_of(10, &older);
    let newer_file = file_of(20, &newer);
    assert_eq!(newer_file.len(), 32 + 700);
    let intact = latest_over(&[(&name_of(10), &older_file), (&name_of(20), &newer_file)]);
    assert!(intact.expect("latest") == Some((Lsn(20), newer.clone())));
    for offset in 0..newer_file.len() as u64 {
        let mask = 1u8 << (offset % 8);
        let disk = disk(offset);
        let dir = disk.dir(DIR);
        plant(&*dir, &name_of(10), &older_file);
        plant(&*dir, &name_of(20), &newer_file);
        assert!(disk.corrupt(DIR, &name_of(20), offset, mask));
        // With the bit flipped back the file is the intact one, so the flip
        // alone is the damage.
        let mut flipped_back = disk.read_file(DIR, &name_of(20)).expect("the file exists");
        flipped_back[offset as usize] ^= mask;
        assert!(flipped_back == newer_file);

        let mut store = FileSnapshotStore::open(dir.clone(), 3).expect("open");
        let found = store
            .latest()
            .unwrap_or_else(|e| panic!("a flip at offset {offset} is an error: {e}"));
        assert!(
            found == Some((Lsn(10), older.clone())),
            "a flip at offset {offset} of the newest snapshot did not fall back to the older one"
        );

        // The damaged file is removed for good, and a save below its
        // position is taken.
        assert_eq!(store.held(), vec![Lsn(10)]);
        assert_eq!(disk.durable_names(DIR), vec![name_of(10)]);
        store.save(Lsn(15), b"after the damage").expect("save");
        let found = store.latest().expect("latest");
        assert!(found == Some((Lsn(15), b"after the damage".to_vec())));
        disk.crash();
        let mut store = FileSnapshotStore::open(dir, 3).expect("open");
        assert_eq!(store.held(), vec![Lsn(10), Lsn(15)]);
        let found = store.latest().expect("latest");
        assert!(found == Some((Lsn(15), b"after the damage".to_vec())));
    }
}

#[test]
fn a_crash_at_any_step_after_falling_back_past_damage_loses_nothing_acknowledged() {
    let older = Saved {
        lsn: 10,
        bytes: pattern(300, 14),
    };
    let damaged = file_of(20, &pattern(700, 15));
    // Both below and above the damaged snapshot. With two kept, the second
    // save removes the snapshot fallen back to, and not the one after it.
    let saves = [
        Saved {
            lsn: 15,
            bytes: pattern(500, 16),
        },
        Saved {
            lsn: 25,
            bytes: pattern(900, 17),
        },
    ];
    let mut kinds = BTreeSet::new();
    let mut at = 1;
    loop {
        let what = format!("a crash at step {at}");
        let disk = disk(at);
        let dir = disk.dir(DIR);
        plant(&*dir, &name_of(10), &file_of(10, &older.bytes));
        plant(&*dir, &name_of(20), &damaged);
        assert!(disk.corrupt(DIR, &name_of(20), 100, 0x10));
        let steps = {
            let disk = disk.clone();
            IoSteps::crash_at(at, move || disk.crash())
        };
        let mut acked = Some(older.clone());
        let mut in_doubt = None;
        if let Ok(mut store) = FileSnapshotStore::open(steps.wrap(dir.clone()), 2) {
            match store.latest() {
                Ok(found) => assert!(found.is_some_and(|(lsn, _)| lsn == Lsn(10)), "{what}"),
                Err(e) => assert!(steps.crashed(), "{what}: latest failed: {e}"),
            }
            for save in &saves {
                match store.save(Lsn(save.lsn), &save.bytes) {
                    Ok(()) => acked = Some(save.clone()),
                    Err(e) => {
                        assert!(steps.crashed(), "{what}: save failed without a crash: {e}");
                        in_doubt = Some(save.clone());
                        break;
                    }
                }
            }
        }
        if !steps.crashed() {
            // The run without a crash ends with the two newest snapshots,
            // and nothing else, in the directory.
            assert_eq!(
                dir.list().expect("list"),
                vec![name_of(15), name_of(25)],
                "{what}"
            );
            break;
        }
        kinds.insert(format!("{:?}", steps.trace()[at as usize - 1]));

        let mut store = FileSnapshotStore::open(dir.clone(), 2)
            .unwrap_or_else(|e| panic!("{what}: opening again failed: {e}"));
        let found = latest(&mut store, &what);
        let (found, _) = settle(found, acked, in_doubt, &what);
        let found = found.unwrap_or_else(|| panic!("{what}: no snapshot is left"));
        assert!(!store.held().contains(&Lsn(20)), "{what}");

        // The store carries on from there, below the damaged position too.
        let next = Saved {
            lsn: found.lsn + 1,
            bytes: pattern(200, at),
        };
        store
            .save(Lsn(next.lsn), &next.bytes)
            .unwrap_or_else(|e| panic!("{what}: a save after recovery failed: {e}"));
        drop(store);
        disk.crash();
        let mut store = FileSnapshotStore::open(dir, 2)
            .unwrap_or_else(|e| panic!("{what}: opening after the crash failed: {e}"));
        let after = latest(&mut store, &what);
        assert!(
            after.as_ref() == Some(&next),
            "{what}: after a save and a crash the store holds {}",
            describe(&after)
        );
        // Removing the oldest is not synced, so a crash may bring it back.
        let held = store.held();
        assert!(
            held.ends_with(&[Lsn(found.lsn), Lsn(next.lsn)]) && !held.contains(&Lsn(20)),
            "{what}: the store holds {held:?}"
        );
        at += 1;
    }
    for kind in ["Remove", "DirSync", "Create", "Write", "FileSync", "Rename"] {
        assert!(
            kinds.contains(kind),
            "no crash fell on a step of kind {kind}: {kinds:?}"
        );
    }
}

#[test]
fn damage_to_every_snapshot_leaves_none_and_damage_to_an_older_one_is_not_noticed() {
    let older = pattern(64, 7);
    let newer = pattern(64, 8);
    let older_file = file_of(10, &older);
    let newer_file = file_of(20, &newer);
    for offset in 0..older_file.len() as u64 {
        let disk = disk(offset);
        let dir = disk.dir(DIR);
        plant(&*dir, &name_of(10), &older_file);
        plant(&*dir, &name_of(20), &newer_file);
        assert!(disk.corrupt(DIR, &name_of(10), offset, 0x40));
        let mut store = FileSnapshotStore::open(dir.clone(), 3).expect("open");
        assert!(store.latest().expect("latest") == Some((Lsn(20), newer.clone())));
        let other = newer_file.len() as u64 - 1 - offset;
        assert!(disk.corrupt(DIR, &name_of(20), other, 0x02));
        assert!(store.latest().expect("latest").is_none());
        let mut store = FileSnapshotStore::open(dir, 3).expect("open");
        assert!(store.latest().expect("latest").is_none());
    }
}

#[test]
fn a_snapshot_cut_short_or_grown_falls_back_to_the_one_before() {
    let older = pattern(100, 9);
    let newer = pattern(600, 10);
    let older_file = file_of(10, &older);
    let newer_file = file_of(20, &newer);
    let fallback = Some((Lsn(10), older.clone()));
    for len in 0..newer_file.len() {
        let found = latest_over(&[
            (&name_of(10), &older_file),
            (&name_of(20), &newer_file[..len]),
        ])
        .unwrap_or_else(|e| panic!("a snapshot cut to {len} bytes is an error: {e}"));
        assert!(found == fallback, "a snapshot cut to {len} bytes was used");
    }
    for extra in [1usize, 31, 32, 512, 5000] {
        let mut grown = newer_file.clone();
        grown.extend_from_slice(&pattern(extra, extra as u64));
        let found = latest_over(&[(&name_of(10), &older_file), (&name_of(20), &grown)])
            .unwrap_or_else(|e| panic!("a snapshot grown by {extra} bytes is an error: {e}"));
        assert!(
            found == fallback,
            "a snapshot grown by {extra} bytes was used"
        );
    }
    let intact = latest_over(&[(&name_of(10), &older_file), (&name_of(20), &newer_file)]);
    assert!(intact.expect("latest") == Some((Lsn(20), newer)));
}

#[test]
fn headers_that_check_out_but_lie_are_handled_without_trusting_them() {
    let older = pattern(50, 11);
    let older_file = file_of(10, &older);
    let fallback = Some((Lsn(10), older.clone()));
    let payload = pattern(200, 12);

    // A length far beyond the file, in a header whose checksum is right.
    for claimed in [201u64, 1 << 20, 1 << 40, u64::MAX - 32, u64::MAX] {
        let mut file = header(1, 20, claimed, crc32c(&payload));
        file.extend_from_slice(&payload);
        let found = latest_over(&[(&name_of(10), &older_file), (&name_of(20), &file)]);
        assert!(
            found.expect("latest") == fallback,
            "claimed length {claimed}"
        );
    }

    // A header only, claiming a payload.
    let file = header(1, 20, 200, crc32c(&payload));
    let found = latest_over(&[(&name_of(10), &older_file), (&name_of(20), &file)]);
    assert!(found.expect("latest") == fallback);

    // The right length and a payload checksum that does not match.
    let mut file = header(1, 20, 200, crc32c(&payload) ^ 1);
    file.extend_from_slice(&payload);
    let found = latest_over(&[(&name_of(10), &older_file), (&name_of(20), &file)]);
    assert!(found.expect("latest") == fallback);

    // A position that is not the one in the name.
    let mut file = header(1, 21, 200, crc32c(&payload));
    file.extend_from_slice(&payload);
    let found = latest_over(&[(&name_of(10), &older_file), (&name_of(20), &file)]);
    assert!(found.expect("latest") == fallback);

    // A version this code does not know is reported, not skipped.
    let mut file = header(2, 20, 200, crc32c(&payload));
    file.extend_from_slice(&payload);
    let found = latest_over(&[(&name_of(10), &older_file), (&name_of(20), &file)]);
    assert!(matches!(found, Err(StoreError::Corrupt(_))));

    // So is an intact snapshot over the size limit.
    let disk = disk(3);
    let dir = disk.dir(DIR);
    plant(&*dir, &name_of(10), &older_file);
    plant(&*dir, &name_of(20), &file_of(20, &payload));
    let mut store = FileSnapshotStore::open(dir, 3).expect("open");
    store.set_max_bytes(199);
    assert!(matches!(store.latest(), Err(StoreError::Corrupt(_))));
    store.set_max_bytes(200);
    assert!(store.latest().expect("latest") == Some((Lsn(20), payload)));
}

#[test]
fn files_with_other_names_are_not_snapshots() {
    let payload = pattern(40, 13);
    let good = file_of(5, &payload);
    let stray = file_of(99, b"not for this store");
    let found = latest_over(&[
        (&name_of(5), &good),
        ("snap-99.snap", &stray),
        ("snap-99999999999999999999.snap", &stray),
        ("snap-0000000000000000009x.snap", &stray),
        ("snap-00000000000000000099.snap.bak", &stray),
        ("other-00000000000000000099.snap", &stray),
        ("notes.txt", b"hello"),
    ]);
    assert!(found.expect("latest") == Some((Lsn(5), payload)));
}

#[test]
fn snapshots_read_back_in_short_pieces_are_whole_and_the_newest_stays_the_newest() {
    let mut cut = 0;
    for seed in 0..60 {
        let disk = disk(seed);
        disk.set_faults(Faults {
            short_read: (1, 2),
            ..disk.faults()
        });
        let older = pattern(3000 + seed as usize * 37, seed);
        let newer = pattern(9000 + seed as usize * 101, seed + 1000);
        let mut store = FileSnapshotStore::open(disk.dir(DIR), 2).expect("open");
        store.save(Lsn(10), &older).expect("save the older");
        store.save(Lsn(20), &newer).expect("save the newer");
        for _ in 0..3 {
            let mut store = FileSnapshotStore::open(disk.dir(DIR), 2).expect("open again");
            for lsn in [20, 10] {
                let checked = store.check(Lsn(lsn));
                assert!(
                    matches!(checked, Ok(true)),
                    "seed {seed}: the snapshot at {lsn} checked as {checked:?}"
                );
            }
            let found = latest(&mut store, &format!("seed {seed}"));
            assert!(
                found
                    == Some(Saved {
                        lsn: 20,
                        bytes: newer.clone()
                    }),
                "seed {seed}: latest found {}",
                describe(&found)
            );
        }
        cut += disk.stats().short_reads;
    }
    assert!(cut > 200, "only {cut} reads were cut short");
}

/// A store over the snapshots at 10 and 20, with the bit at the middle of
/// each file named in `damaged` flipped.
fn two_snapshots(damaged: &[u64]) -> (SimDisk, FileSnapshotStore, Vec<u8>, Vec<u8>) {
    let older = pattern(500, 21);
    let newer = pattern(800, 22);
    let disk = disk(4);
    let dir = disk.dir(DIR);
    plant(&*dir, &name_of(10), &file_of(10, &older));
    plant(&*dir, &name_of(20), &file_of(20, &newer));
    for &lsn in damaged {
        let len = disk.read_file(DIR, &name_of(lsn)).expect("the file").len() as u64;
        assert!(disk.corrupt(DIR, &name_of(lsn), len / 2, 0x04));
    }
    let store = FileSnapshotStore::open(dir, 2).expect("open");
    (disk, store, older, newer)
}

#[test]
fn a_start_whose_lacking_records_were_in_damaged_snapshots_is_told_which_and_nothing_is_removed() {
    // Both damaged, and the log begins after the older one: records 1 to
    // 14 are in neither.
    let (disk, mut store, _, _) = two_snapshots(&[10, 20]);
    for _ in 0..2 {
        let Err(StoreError::Corrupt(why)) = store.latest_for(Lsn(15)) else {
            panic!("the start was not told of the damage");
        };
        assert!(why.contains("records 1 to 14"), "{why}");
        assert!(
            why.contains("the snapshot at 10 and the snapshot at 20"),
            "{why}"
        );
        let names = disk.durable_names(DIR);
        assert!(
            names.contains(&name_of(10)) && names.contains(&name_of(20)),
            "{names:?}"
        );
    }

    // The newer one damaged, the older whole, and the log begins after the
    // older one: records 11 to 14 are in neither.
    let (_, mut store, _, _) = two_snapshots(&[20]);
    let Err(StoreError::Corrupt(why)) = store.latest_for(Lsn(15)) else {
        panic!("the start was not told of the damage");
    };
    assert!(why.contains("records 11 to 14"), "{why}");
    assert!(why.contains("the snapshot at 20 does not"), "{why}");
    assert!(why.contains("the newest that does is at 10"), "{why}");
}

#[test]
fn a_start_that_damage_cost_nothing_goes_on_as_latest_says() {
    // The newer one damaged, and the log still holds what follows the older.
    let (disk, mut store, older, _) = two_snapshots(&[20]);
    let found = store.latest_for(Lsn(11)).expect("latest_for");
    assert!(found == Some((Lsn(10), older)));
    assert!(!disk.durable_names(DIR).contains(&name_of(20)));

    // The older one damaged and the newer one whole: nothing lacks.
    let (_, mut store, _, newer) = two_snapshots(&[10]);
    let found = store.latest_for(Lsn(21)).expect("latest_for");
    assert!(found == Some((Lsn(20), newer)));

    // Nothing damaged and the log begins past the newest: no damage to name,
    // and the start finds the gap itself.
    let (_, mut store, _, newer) = two_snapshots(&[]);
    let found = store.latest_for(Lsn(40)).expect("latest_for");
    assert!(found == Some((Lsn(20), newer)));

    // A damaged snapshot that would not have reached the log either: the
    // start finds the gap itself, and it is not the disk's doing.
    let (_, mut store, older, _) = two_snapshots(&[20]);
    let found = store.latest_for(Lsn(40)).expect("latest_for");
    assert!(found == Some((Lsn(10), older)));
}

#[test]
fn a_snapshot_that_failed_its_check_while_no_other_had_read_back_whole_stays_for_a_start_to_name() {
    // One snapshot, read back whole by a start, and then decayed where it
    // lies: the check before the next save finds it damaged. Nothing else
    // the store knows to be whole stands, so its file stays, and the start
    // after a crash is told what the disk took.
    let disk = disk(5);
    plant(
        &*disk.dir(DIR),
        &name_of(20),
        &file_of(20, &pattern(800, 23)),
    );
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 2).expect("open");
    assert_eq!(
        store.latest().expect("latest").map(|(lsn, _)| lsn),
        Some(Lsn(20))
    );
    let len = disk.read_file(DIR, &name_of(20)).expect("the file").len() as u64;
    assert!(disk.corrupt(DIR, &name_of(20), len / 2, 0x04));
    assert!(!store.check(Lsn(20)).expect("check"));
    assert!(disk.durable_names(DIR).contains(&name_of(20)));
    drop(store);
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 2).expect("open");
    let Err(StoreError::Corrupt(why)) = store.latest_for(Lsn(15)) else {
        panic!("the start was not told of the damage");
    };
    assert!(why.contains("records 1 to 14"), "{why}");
    assert!(
        why.contains("the snapshot at 20 does not read back whole, and none does"),
        "{why}"
    );

    // Two snapshots, of which the start read only the newer: the older one
    // has not been read since the store was opened, so it is not known to
    // be whole, and the newer one's file stays as well.
    let (disk, mut store, _, _) = two_snapshots(&[]);
    assert_eq!(
        store.latest().expect("latest").map(|(lsn, _)| lsn),
        Some(Lsn(20))
    );
    let len = disk.read_file(DIR, &name_of(20)).expect("the file").len() as u64;
    assert!(disk.corrupt(DIR, &name_of(20), len / 2, 0x04));
    assert!(!store.check(Lsn(20)).expect("check"));
    drop(store);
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 2).expect("open");
    let Err(StoreError::Corrupt(why)) = store.latest_for(Lsn(15)) else {
        panic!("the start was not told of the damage");
    };
    assert!(why.contains("records 11 to 14"), "{why}");
    assert!(why.contains("the newest that does is at 10"), "{why}");
}

/// The snapshot files in the directory, as listed now.
fn snapshot_files(disk: &SimDisk) -> Vec<String> {
    let mut names: Vec<String> = disk
        .dir(DIR)
        .list()
        .expect("list")
        .into_iter()
        .filter(|name| name.ends_with(".snap"))
        .collect();
    names.sort();
    names
}

/// Saves a snapshot at `lsn`, lets it decay where it lies, and has the check
/// before the next save find it damaged.
fn save_and_fail_its_check(disk: &SimDisk, store: &mut FileSnapshotStore, lsn: u64) {
    store.save(Lsn(lsn), &pattern(300, lsn)).expect("save");
    let len = disk.read_file(DIR, &name_of(lsn)).expect("the file").len() as u64;
    assert!(disk.corrupt(DIR, &name_of(lsn), len / 2, 0x04));
    assert!(!store.check(Lsn(lsn)).expect("check"));
}

#[test]
fn snapshots_that_fail_their_checks_one_after_another_leave_no_more_than_one_file_behind() {
    // The store keeps one snapshot, and the newest decays each time before
    // the check that comes before the next save. When it fails, nothing
    // else counts, so its file stays for a start to name. The next save
    // reaches the log's start, and the file kept before is no longer
    // needed: it goes, and the files do not pile up while the store runs.
    let disk = disk(6);
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 1).expect("open");
    for round in 1..=5u64 {
        save_and_fail_its_check(&disk, &mut store, round * 10);
        assert_eq!(
            snapshot_files(&disk),
            vec![name_of(round * 10)],
            "after round {round}"
        );
        assert_eq!(store.held(), vec![], "after round {round}");
    }
}

#[test]
fn a_snapshot_saved_again_where_a_damaged_file_was_kept_is_not_removed_with_it() {
    // The damaged file at 10 stays, as nothing else counts. A replica that
    // starts afresh can save at that same position again: the new snapshot
    // replaces the damaged file, and the store must not take it for the one
    // it kept and remove it.
    let (disk, later) = (disk(7), disk(8));
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 1).expect("open");
    save_and_fail_its_check(&disk, &mut store, 10);
    assert_eq!(snapshot_files(&disk), vec![name_of(10)]);
    let again = pattern(400, 11);
    store.save(Lsn(10), &again).expect("save");
    assert!(store.check(Lsn(10)).expect("check"));
    store.save(Lsn(20), &pattern(400, 21)).expect("save");
    assert_eq!(snapshot_files(&disk), vec![name_of(20)]);
    drop(store);
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 1).expect("open");
    assert_eq!(
        store.latest().expect("latest").map(|(lsn, _)| lsn),
        Some(Lsn(20))
    );

    // The same, with the new snapshot the newest when the store is next
    // opened.
    let disk = later;
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 1).expect("open");
    save_and_fail_its_check(&disk, &mut store, 10);
    store.save(Lsn(10), &again).expect("save");
    assert_eq!(snapshot_files(&disk), vec![name_of(10)]);
    drop(store);
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 1).expect("open");
    assert_eq!(store.latest().expect("latest"), Some((Lsn(10), again)));
}

/// Flips the bit at the middle of the snapshot file at `lsn`.
fn decay(disk: &SimDisk, lsn: u64) {
    let len = disk.read_file(DIR, &name_of(lsn)).expect("the file").len() as u64;
    assert!(disk.corrupt(DIR, &name_of(lsn), len / 2, 0x04));
}

/// What the start of a store opened again over `disk` is told, with the log
/// beginning at `first`, when it lacks records the disk damaged.
fn told_at_start(disk: &SimDisk, first: Lsn) -> String {
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 2).expect("open");
    match store.latest_for(first) {
        Err(StoreError::Corrupt(why)) => why,
        other => panic!("the start was not told of the damage: {other:?}"),
    }
}

#[test]
fn a_failed_snapshot_stays_while_none_that_counts_reaches_the_record_before_the_log() {
    // The start was told that the log begins at 21. The snapshot at 10
    // reads back whole and counts, but the log no longer holds records 11
    // to 20, so it does not reach the log's start. The one at 20 then
    // decays: its file stays, and the next start is told what the disk
    // took, and not of a gap.
    let (disk, mut store, _, newer) = two_snapshots(&[]);
    assert!(store.latest_for(Lsn(21)).expect("latest_for") == Some((Lsn(20), newer)));
    assert!(store.check(Lsn(10)).expect("check"));
    decay(&disk, 20);
    assert!(!store.check(Lsn(20)).expect("check"));
    assert!(snapshot_files(&disk).contains(&name_of(20)));
    drop(store);
    let why = told_at_start(&disk, Lsn(21));
    assert!(why.contains("records 11 to 20"), "{why}");
    assert!(why.contains("the snapshot at 20 does not"), "{why}");
    assert!(why.contains("the newest that does is at 10"), "{why}");

    // Told that the log begins at 11; then the check of the one at 20 says
    // it is whole, and the log may be let go up to it from then on. When it
    // decays and fails a later check, the one at 10 no longer reaches the
    // log's start, and the file stays.
    let (disk, mut store, _, newer) = two_snapshots(&[]);
    assert!(store.latest_for(Lsn(11)).expect("latest_for") == Some((Lsn(20), newer)));
    assert!(store.check(Lsn(10)).expect("check"));
    assert!(store.check(Lsn(20)).expect("check"));
    decay(&disk, 20);
    assert!(!store.check(Lsn(20)).expect("check"));
    assert!(snapshot_files(&disk).contains(&name_of(20)));
    drop(store);
    let why = told_at_start(&disk, Lsn(21));
    assert!(why.contains("records 11 to 20"), "{why}");

    // Told that the log begins at 11, and no check has said that the one
    // at 20 is whole: the one at 10 reaches the log's start, and the file
    // of the one at 20 goes.
    let (disk, mut store, older, newer) = two_snapshots(&[]);
    assert!(store.latest_for(Lsn(11)).expect("latest_for") == Some((Lsn(20), newer)));
    assert!(store.check(Lsn(10)).expect("check"));
    decay(&disk, 20);
    assert!(!store.check(Lsn(20)).expect("check"));
    assert_eq!(snapshot_files(&disk), vec![name_of(10)]);
    drop(store);
    let mut store = FileSnapshotStore::open(disk.dir(DIR), 2).expect("open");
    assert!(store.latest_for(Lsn(11)).expect("latest_for") == Some((Lsn(10), older)));
}
