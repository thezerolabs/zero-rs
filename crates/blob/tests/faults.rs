//! Crashes, failed writes and syncs, and damaged files, against the
//! file-backed blob store on a simulated disk.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use zero_rs_blob::{BlobConfig, BlobScope, BlobSecret, FileBlobStore, MAX_BLOB_BYTES};
use zr_base::{Rng, crc32c};
use zr_core::{BlobRef, BlobStore, BlobWriteId, StoreError, Timestamp};
use zr_io::{Dir, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

const DIR: &str = "blobs";
const SEEDS: u64 = 300;
const ROUNDS: usize = 3;
const JOBS_PER_ROUND: usize = 4;
/// The number of content bytes that share one checksum in a blob file.
const CHUNK: usize = 65536;
/// The length of the header of a blob file.
const HEADER: usize = 52;

fn disk(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

/// The store of a seed from here up does not read back what it wrote.
const NO_READ_BACK: u64 = 1 << 32;
/// How many of those seeds the tests run.
const NO_READ_BACK_SEEDS: u64 = 100;

/// The limits the store of `seed` runs with.
fn config_of(seed: u64) -> BlobConfig {
    let config = if seed.is_multiple_of(3) {
        BlobConfig {
            max_blob: 1 << 20,
            max_open_writes: 2,
            ..BlobConfig::default()
        }
    } else {
        BlobConfig::default()
    };
    BlobConfig {
        read_back: seed < NO_READ_BACK,
        ..config
    }
}

/// The name a store must give to `content`.
fn ref_of(content: &[u8]) -> BlobRef {
    BlobRef {
        hash: Sha256::digest(content).into(),
        len: content.len() as u64,
    }
}

/// The subdirectory of a blob, as a path on the simulated disk.
fn shard_of(blob: &BlobRef) -> String {
    format!("{DIR}/{}", &blob.hex()[..2])
}

fn name_of(blob: &BlobRef) -> String {
    format!("{}-{}.blob", blob.hex(), blob.len)
}

/// Where the file of a blob is, below the directory of the store.
fn path_of(blob: &BlobRef) -> String {
    format!("{}/{}", &blob.hex()[..2], name_of(blob))
}

/// A blob as a test stored it.
struct Stored {
    blob: BlobRef,
    content: Vec<u8>,
}

/// The blobs a store must hold, by the path of their files.
type Held = BTreeMap<String, Stored>;

/// Every file in the directory of the store, by name, and every file in
/// its subdirectories, as `<subdirectory>/<name>`.
fn files(disk: &SimDisk) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for name in disk.dir(DIR).list().expect("list") {
        found.insert(name);
    }
    for shard in 0..256 {
        let sub = format!("{shard:02x}");
        for name in disk.dir(&format!("{DIR}/{sub}")).list().expect("list") {
            found.insert(format!("{sub}/{name}"));
        }
    }
    found
}

/// Reads a blob from its first byte to its last, in pieces that do not
/// line up with the chunks it is stored in.
fn read_all(store: &FileBlobStore, blob: &BlobRef) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 50_000];
    loop {
        let n = store.read(blob, out.len() as u64, &mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
        assert!(
            out.len() as u64 <= blob.len,
            "a read went past the end of blob {blob}"
        );
    }
}

/// Checks that the store holds every blob of `held`, each with exactly its
/// bytes, and that the disk holds their files and no other file.
fn check(store: &FileBlobStore, disk: &SimDisk, held: &Held, what: &str) {
    for stored in held.values() {
        let blob = &stored.blob;
        match store.contains(blob) {
            Ok(true) => {}
            Ok(false) => panic!("{what}: blob {blob} was stored and is gone"),
            Err(e) => panic!("{what}: asking for blob {blob} failed: {e}"),
        }
        match read_all(store, blob) {
            Ok(content) => assert!(
                content == stored.content,
                "{what}: blob {blob} reads back as {} bytes with checksum {:08x}",
                content.len(),
                crc32c(&content)
            ),
            Err(e) => panic!("{what}: reading blob {blob} failed: {e}"),
        }
    }
    let expected: BTreeSet<String> = held.keys().cloned().collect();
    let found = files(disk);
    assert!(
        found == expected,
        "{what}: the disk holds files that are not stored blobs, {:?}, and lacks {:?}",
        found.difference(&expected).collect::<Vec<_>>(),
        expected.difference(&found).collect::<Vec<_>>()
    );
}

/// Checks a store that was opened again against what it must hold and what
/// it may hold: a blob whose `finish` did not return is there whole or not
/// there at all. Returns whether it was there; it then counts as held.
fn settle(
    store: &FileBlobStore,
    disk: &SimDisk,
    held: &mut Held,
    in_doubt: Option<Vec<u8>>,
    what: &str,
) -> bool {
    let mut kept = false;
    if let Some(content) = in_doubt {
        let blob = ref_of(&content);
        match store.contains(&blob) {
            Ok(true) => {
                kept = true;
                held.insert(path_of(&blob), Stored { blob, content });
            }
            Ok(false) => {}
            Err(e) => panic!("{what}: asking for the blob in doubt, {blob}, failed: {e}"),
        }
    }
    check(store, disk, held, what);
    kept
}

/// The content of a new blob: nothing, a few bytes, a few sectors, about
/// one chunk, or more than one chunk.
fn content(rng: &mut Rng) -> Vec<u8> {
    let len = match rng.below(16) {
        0 => 0,
        1 => 1 + rng.below(64),
        2 => CHUNK as u64 - 1 + rng.below(3),
        3 => CHUNK as u64 + 1 + rng.below(80_000),
        _ => rng.below(6000),
    };
    let mut bytes = vec![0u8; len as usize];
    rng.fill(&mut bytes);
    bytes
}

/// Cuts `content` into the pieces it is written in. Now and then an empty
/// piece is added, which changes nothing.
fn pieces<'a>(rng: &mut Rng, content: &'a [u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let most = match rng.below(4) {
            0 => 1 + rng.below(16),
            1 => 1 + rng.below(700),
            _ => 1 + rng.below(40_000),
        } as usize;
        let (piece, tail) = rest.split_at(most.min(rest.len()));
        out.push(piece);
        rest = tail;
    }
    if rng.below(8) == 0 {
        out.push(&content[..0]);
    }
    out
}

/// One thing a test does with a store.
enum Job {
    /// Store this content.
    Put(Vec<u8>),
    /// Begin a blob with this content, write half of it, and abort it.
    Abandon(Vec<u8>),
    /// Write two blobs at the same time and finish the second one first.
    Pair(Vec<u8>, Vec<u8>),
}

/// The next job. Some of them store content the store already holds.
fn next_job(rng: &mut Rng, held: &Held) -> Job {
    let again = |rng: &mut Rng| {
        let nth = rng.below(held.len().max(1) as u64) as usize;
        match held.values().nth(nth) {
            Some(stored) => stored.content.clone(),
            None => content(rng),
        }
    };
    match rng.below(10) {
        0..=4 => Job::Put(content(rng)),
        5 | 6 => Job::Put(again(rng)),
        7 => Job::Abandon(content(rng)),
        8 => Job::Pair(content(rng), content(rng)),
        _ => Job::Pair(content(rng), again(rng)),
    }
}

/// Why a job stopped before its end.
struct Stopped {
    error: StoreError,
    /// The content whose `finish` failed, when that was the failing call:
    /// the blob may have been stored all the same.
    in_doubt: Option<Vec<u8>>,
    /// The writes that were in progress when the call failed.
    open: Vec<BlobWriteId>,
}

fn begin(store: &mut FileBlobStore, others: &[BlobWriteId]) -> Result<BlobWriteId, Stopped> {
    store.begin().map_err(|error| Stopped {
        error,
        in_doubt: None,
        open: others.to_vec(),
    })
}

fn write_all(
    store: &mut FileBlobStore,
    rng: &mut Rng,
    id: BlobWriteId,
    bytes: &[u8],
    others: &[BlobWriteId],
) -> Result<(), Stopped> {
    for piece in pieces(rng, bytes) {
        store.write(id, piece).map_err(|error| {
            let mut open = others.to_vec();
            open.push(id);
            Stopped {
                error,
                in_doubt: None,
                open,
            }
        })?;
    }
    Ok(())
}

fn finish(
    store: &mut FileBlobStore,
    id: BlobWriteId,
    content: &[u8],
    held: &mut Held,
    others: &[BlobWriteId],
) -> Result<(), Stopped> {
    match store.finish(id) {
        Ok(blob) => {
            assert!(
                blob == ref_of(content),
                "finish named {} bytes of content {blob}",
                content.len()
            );
            let content = content.to_vec();
            held.insert(path_of(&blob), Stored { blob, content });
            Ok(())
        }
        Err(error) => Err(Stopped {
            error,
            in_doubt: Some(content.to_vec()),
            open: others.to_vec(),
        }),
    }
}

/// Does `job`, recording in `held` every blob whose `finish` returned its
/// name.
fn run_job(
    store: &mut FileBlobStore,
    rng: &mut Rng,
    job: &Job,
    held: &mut Held,
) -> Result<(), Stopped> {
    match job {
        Job::Put(content) => {
            let id = begin(store, &[])?;
            write_all(store, rng, id, content, &[])?;
            finish(store, id, content, held, &[])
        }
        Job::Abandon(content) => {
            let id = begin(store, &[])?;
            write_all(store, rng, id, &content[..content.len() / 2], &[])?;
            store.abort(id);
            Ok(())
        }
        Job::Pair(first, second) => {
            let a = begin(store, &[])?;
            let b = begin(store, &[a])?;
            let (head, tail) = first.split_at(first.len() / 2);
            write_all(store, rng, a, head, &[b])?;
            write_all(store, rng, b, second, &[a])?;
            write_all(store, rng, a, tail, &[b])?;
            finish(store, b, second, held, &[a])?;
            finish(store, a, first, held, &[])
        }
    }
}

/// Does `job` on a store that has no reason to fail.
fn must_run(store: &mut FileBlobStore, rng: &mut Rng, job: &Job, held: &mut Held, what: &str) {
    if let Err(stopped) = run_job(store, rng, job, held) {
        panic!("{what}: a call failed: {}", stopped.error);
    }
}

/// The blob a failed job leaves in doubt: none when the store held that
/// content before, because then nothing new was at stake.
fn doubt_of(stopped: Stopped, held: &Held) -> Option<Vec<u8>> {
    stopped
        .in_doubt
        .filter(|content| !held.contains_key(&path_of(&ref_of(content))))
}

/// The steps one instance of the store took: all of them, and how many of
/// them opening took.
struct Steps {
    trace: Vec<StepKind>,
    opening: u64,
}

/// The steps of `trace` that are of `kind`.
fn steps_of(kind: StepKind, trace: &[StepKind]) -> Vec<u64> {
    let mut steps = Vec::new();
    for (index, found) in trace.iter().enumerate() {
        if *found == kind {
            steps.push(index as u64 + 1);
        }
    }
    steps
}

/// Picks a step of `steps`. Opening takes 256 steps that only obtain the
/// subdirectories, and as many again when it has to sync them all, so a
/// step picked evenly would nearly always be one of those: most picks are
/// made among the steps after opening.
fn pick_step(pick: &mut Rng, steps: &Steps) -> u64 {
    let mut obtaining = Vec::new();
    let mut opening = Vec::new();
    let mut working = Vec::new();
    for (index, kind) in steps.trace.iter().enumerate() {
        let step = index as u64 + 1;
        if step > steps.opening {
            working.push(step);
        } else if *kind == StepKind::Subdir {
            obtaining.push(step);
        } else {
            opening.push(step);
        }
    }
    assert!(!working.is_empty(), "the store did nothing after opening");
    let class = match pick.below(20) {
        0 => &obtaining,
        1..=3 => &opening,
        _ => &working,
    };
    let class = if class.is_empty() { &working } else { class };
    class[pick.below(class.len() as u64) as usize]
}

/// What the crash runs came across, to check that they were not all alike.
#[derive(Default)]
struct Tally {
    crashes: u64,
    in_doubt_kept: u64,
    in_doubt_lost: u64,
    crashed_while_opening: u64,
    /// Openings that found a blob half gathered and synced every
    /// subdirectory.
    wary_openings: u64,
    kinds: BTreeSet<String>,
}

/// Runs the scenario of `seed`: rounds of opening the store and storing
/// blobs. Round `r` crashes at step `crashes[r]` of that round; a round
/// without an entry runs to its end. The disk then crashes once more and
/// the store is checked, used and checked again. Returns the steps of the
/// last round.
fn crash_run(seed: u64, crashes: &[u64], rounds: usize, mut tally: Option<&mut Tally>) -> Steps {
    let disk = disk(seed);
    let config = config_of(seed);
    let mut held = Held::new();
    let mut in_doubt: Option<Vec<u8>> = None;
    let mut last = Steps {
        trace: Vec::new(),
        opening: 0,
    };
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
        let mut opening = 0;
        match FileBlobStore::open(steps.wrap(disk.dir(DIR)), config.clone()) {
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
                opening = steps.count();
                let had_doubt = in_doubt.is_some();
                let kept = settle(&store, &disk, &mut held, in_doubt.take(), &what);
                if let Some(tally) = tally.as_deref_mut() {
                    if kept {
                        tally.in_doubt_kept += 1;
                    } else if had_doubt {
                        tally.in_doubt_lost += 1;
                    }
                    if steps_of(StepKind::DirSync, &steps.trace()).len() >= 256 {
                        tally.wary_openings += 1;
                    }
                }
                for _ in 0..JOBS_PER_ROUND {
                    let job = next_job(&mut rng, &held);
                    if let Err(stopped) = run_job(&mut store, &mut rng, &job, &mut held) {
                        assert!(
                            steps.crashed(),
                            "{what}: a call failed without a crash: {}",
                            stopped.error
                        );
                        in_doubt = doubt_of(stopped, &held);
                        break;
                    }
                }
            }
        }
        let trace = steps.trace();
        if let (Some(tally), Some(&at)) = (tally.as_deref_mut(), crashes.get(round))
            && steps.crashed()
        {
            tally.crashes += 1;
            tally.kinds.insert(format!("{:?}", trace[at as usize - 1]));
        }
        last = Steps { trace, opening };
    }

    let what = format!("seed {seed}, at the end");
    disk.crash();
    let mut store = FileBlobStore::open(disk.dir(DIR), config.clone())
        .unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
    settle(&store, &disk, &mut held, in_doubt, &what);

    // The store carries on from there.
    let mut rng = Rng::new(seed ^ 0x00c0_ffee);
    for _ in 0..2 {
        let job = next_job(&mut rng, &held);
        must_run(&mut store, &mut rng, &job, &mut held, &what);
    }
    drop(store);
    disk.crash();
    let store = FileBlobStore::open(disk.dir(DIR), config)
        .unwrap_or_else(|e| panic!("{what}: reopening failed: {e}"));
    check(&store, &disk, &held, &what);
    last
}

#[test]
fn a_crash_at_any_step_leaves_every_finished_blob_whole() {
    let mut tally = Tally::default();
    for seed in 0..SEEDS {
        let mut pick = Rng::new(seed ^ 0x5eed_cafe);
        let mut crashes = Vec::new();
        for round in 0..ROUNDS {
            let dry = crash_run(seed, &crashes, round + 1, None);
            crashes.push(pick_step(&mut pick, &dry));
        }
        crash_run(seed, &crashes, ROUNDS, Some(&mut tally));
    }
    assert_eq!(tally.crashes, SEEDS * ROUNDS as u64);
    assert!(
        tally.in_doubt_kept > 0 && tally.in_doubt_lost > 0,
        "blobs whose finish a crash cut short should sometimes be kept ({}) and sometimes not \
         ({})",
        tally.in_doubt_kept,
        tally.in_doubt_lost
    );
    assert!(tally.crashed_while_opening > 0);
    assert!(tally.wary_openings > 0);
    for kind in [
        "Subdir", "Create", "Write", "FileSync", "Link", "DirSync", "Remove",
    ] {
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
    /// The store is opened again without a crash and used, and then the
    /// machine crashes.
    Reopen,
    /// The store is opened again without a crash, and the machine crashes
    /// before the store is used: what the store held when it was opened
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

/// Checks that a store that has stopped refuses every change, still reads
/// what it finished earlier, and leaves the disk alone.
fn expect_refusal(
    store: &mut FileBlobStore,
    disk: &SimDisk,
    steps: &IoSteps,
    held: &Held,
    open: &[BlobWriteId],
    what: &str,
) {
    assert!(store.is_failed(), "{what}: the store did not stop");
    let before = disk.stats();
    let count = steps.count();
    let refused = |result: Result<(), StoreError>, call: &str| {
        assert!(
            matches!(result, Err(StoreError::Io(_))),
            "{what}: {call} on the stopped store did not fail as stopped"
        );
    };
    refused(store.begin().map(|_| ()), "begin");
    for &id in open.iter().chain(&[BlobWriteId(u64::MAX)]) {
        refused(store.write(id, b"more"), "write");
        refused(store.finish(id).map(|_| ()), "finish");
        store.abort(id);
    }
    refused(
        store.contains(&ref_of(b"never stored")).map(|_| ()),
        "contains",
    );
    for stored in held.values() {
        refused(store.contains(&stored.blob).map(|_| ()), "contains");
        match read_all(store, &stored.blob) {
            Ok(content) => assert!(
                content == stored.content,
                "{what}: the stopped store reads blob {} wrongly",
                stored.blob
            ),
            Err(e) => panic!(
                "{what}: the stopped store cannot read blob {}: {e}",
                stored.blob
            ),
        }
    }
    assert_eq!(
        disk.stats(),
        before,
        "{what}: the stopped store went back to the disk"
    );
    assert_eq!(
        steps.count(),
        count,
        "{what}: the stopped store went back to the disk"
    );
}

/// What a run with a fault came to.
struct FaultRun {
    steps: Steps,
    /// Whether a call returned an error.
    stopped: bool,
    /// Whether opening was the call that failed.
    stopped_opening: bool,
    /// Whether a blob was left in doubt.
    had_doubt: bool,
    /// Whether the blob in doubt was held when the store was opened again.
    kept: bool,
}

/// Stores blobs with `fault` injected at step `at`, or with no fault when
/// `at` is `None`, in which case the run ends there. Otherwise the store
/// is opened again, after a crash or without one, and checked after a last
/// crash.
fn fault_run(seed: u64, fault: Fault, at: Option<u64>, aftermath: Aftermath) -> FaultRun {
    let what = format!("seed {seed}, {fault:?} at step {at:?}, then {aftermath:?}");
    let disk = disk(seed);
    let config = config_of(seed);
    let mut rng = Rng::new(seed ^ 0xfa17);
    let mut held = Held::new();

    // Half of the runs start in a directory a store left in a hurry: two
    // blobs stored, one half gathered, and one whose file could not be
    // synced and never got its name.
    if seed % 2 == 1 {
        let mut store = FileBlobStore::open(disk.dir(DIR), config.clone()).expect("open");
        for _ in 0..2 {
            let job = Job::Put(content(&mut rng));
            must_run(&mut store, &mut rng, &job, &mut held, &what);
        }
        let gathered = store.begin().expect("begin");
        store.write(gathered, b"left half gathered").expect("write");
        let unlucky = store.begin().expect("begin");
        store.write(unlucky, b"never synced").expect("write");
        disk.fail_next_syncs(1);
        assert!(matches!(store.finish(unlucky), Err(StoreError::Io(_))));
    }
    let base = disk.stats();

    let steps = match at {
        Some(step) => arm(fault, step, &disk),
        None => IoSteps::new(),
    };
    let reached = |steps: &IoSteps| at.is_some_and(|at| steps.count() >= at);
    let mut in_doubt = None;
    let mut stopped = false;
    let mut stopped_opening = false;
    let mut opening = 0;
    match FileBlobStore::open(steps.wrap(disk.dir(DIR)), config.clone()) {
        Err(e) => {
            assert!(
                reached(&steps),
                "{what}: opening failed before the fault: {e}"
            );
            assert!(matches!(e, StoreError::Io(_)), "{what}: {e}");
            stopped = true;
            stopped_opening = true;
        }
        Ok(mut store) => {
            opening = steps.count();
            check(&store, &disk, &held, &what);
            for nth in 0..2 * JOBS_PER_ROUND {
                // The first job always stores a blob, so that every run has
                // a write and a sync to fail.
                let job = match nth {
                    0 => Job::Put(content(&mut rng)),
                    _ => next_job(&mut rng, &held),
                };
                match run_job(&mut store, &mut rng, &job, &mut held) {
                    Ok(()) => assert!(!store.is_failed(), "{what}"),
                    Err(stop) => {
                        assert!(
                            reached(&steps),
                            "{what}: a call failed before the fault: {}",
                            stop.error
                        );
                        assert!(
                            matches!(stop.error, StoreError::Io(_)),
                            "{what}: {}",
                            stop.error
                        );
                        expect_refusal(&mut store, &disk, &steps, &held, &stop.open, &what);
                        in_doubt = doubt_of(stop, &held);
                        stopped = true;
                        break;
                    }
                }
            }
            let before = disk.stats();
            drop(store);
            assert_eq!(
                disk.stats(),
                before,
                "{what}: dropping the store touched the disk"
            );
        }
    }
    let steps = Steps {
        trace: steps.trace(),
        opening,
    };
    let had_doubt = in_doubt.is_some();
    let Some(at) = at else {
        return FaultRun {
            steps,
            stopped,
            stopped_opening,
            had_doubt,
            kept: false,
        };
    };
    let after = disk.stats();
    match fault {
        Fault::Sync => {
            assert!(stopped, "{what}: the failed sync went unnoticed");
            assert_eq!(after.failed_syncs, base.failed_syncs + 1, "{what}");
        }
        Fault::Write => {
            assert!(stopped, "{what}: the failed write went unnoticed");
            assert_eq!(after.failed_writes, base.failed_writes + 1, "{what}");
        }
        // The store may ignore one kind of failure: removing a gathering
        // file it no longer needs, which the next opening does again.
        Fault::Step => assert!(
            stopped || (at > opening && steps.trace[at as usize - 1] == StepKind::Remove),
            "{what}: the fault went unnoticed"
        ),
    }

    if aftermath == Aftermath::Crash {
        disk.crash();
    }
    let mut store = FileBlobStore::open(disk.dir(DIR), config.clone())
        .unwrap_or_else(|e| panic!("{what}: opening again failed: {e}"));
    let kept = settle(&store, &disk, &mut held, in_doubt.clone(), &what);

    // Whatever the store held when it was opened it still holds after a
    // crash, whether it carried on in between or not. Storing the blob in
    // doubt again works whether it was kept or not.
    if aftermath != Aftermath::ReopenThenCrash {
        if let Some(content) = in_doubt {
            must_run(&mut store, &mut rng, &Job::Put(content), &mut held, &what);
        }
        for _ in 0..3 {
            let job = next_job(&mut rng, &held);
            must_run(&mut store, &mut rng, &job, &mut held, &what);
        }
    }
    drop(store);
    disk.crash();
    let what = format!("{what}, after the last crash");
    let store = FileBlobStore::open(disk.dir(DIR), config)
        .unwrap_or_else(|e| panic!("{what}: opening failed: {e}"));
    check(&store, &disk, &held, &what);
    FaultRun {
        steps,
        stopped,
        stopped_opening,
        had_doubt,
        kept,
    }
}

/// Runs every seed with `fault` at steps picked from the run without a
/// fault, once for each aftermath. Returns the runs with a fault.
fn faults_at_random_steps(fault: Fault) -> Vec<FaultRun> {
    faults_at_random_steps_of(0..SEEDS, fault)
}

/// As [`faults_at_random_steps`], for the seeds given.
fn faults_at_random_steps_of(seeds: std::ops::Range<u64>, fault: Fault) -> Vec<FaultRun> {
    let mut runs = Vec::new();
    for seed in seeds {
        let dry = fault_run(seed, fault, None, Aftermath::Crash);
        assert!(!dry.stopped, "seed {seed}: a call failed without a fault");
        let mut pick = Rng::new(seed ^ 0x0bad_5eed);
        for aftermath in [
            Aftermath::Crash,
            Aftermath::Reopen,
            Aftermath::ReopenThenCrash,
        ] {
            let among = match fault {
                Fault::Sync => steps_of(StepKind::FileSync, &dry.steps.trace),
                Fault::Write => steps_of(StepKind::Write, &dry.steps.trace),
                Fault::Step => vec![pick_step(&mut pick, &dry.steps)],
            };
            assert!(
                !among.is_empty(),
                "seed {seed}: nowhere to inject {fault:?}"
            );
            let at = among[pick.below(among.len() as u64) as usize];
            runs.push(fault_run(seed, fault, Some(at), aftermath));
        }
    }
    runs
}

#[test]
fn a_failed_sync_stops_the_store_and_loses_no_finished_blob() {
    let runs = faults_at_random_steps(Fault::Sync);
    // The only file the store syncs is a blob on its way to its name, so
    // every failed sync leaves a blob in doubt, and a blob whose sync failed
    // never gets its name.
    assert!(
        runs.iter()
            .all(|run| run.stopped && run.had_doubt && !run.kept)
    );
}

#[test]
fn a_failed_write_stops_the_store_and_loses_no_finished_blob() {
    let runs = faults_at_random_steps(Fault::Write);
    // Writes fail while a blob is gathered and while its file is written.
    let finishing = runs.iter().filter(|run| run.had_doubt).count();
    assert!(
        finishing > 0 && finishing < runs.len(),
        "{finishing} of the {} writes failed inside finish",
        runs.len()
    );
    assert!(runs.iter().all(|run| run.stopped && !run.kept));
}

#[test]
fn a_failed_operation_of_any_kind_loses_no_finished_blob() {
    let runs = faults_at_random_steps(Fault::Step);
    let count = |which: &dyn Fn(&FaultRun) -> bool| runs.iter().filter(|run| which(run)).count();
    let unnoticed = count(&|run| !run.stopped);
    let opening = count(&|run| run.stopped_opening);
    let kept = count(&|run| run.kept);
    let lost = count(&|run| run.had_doubt && !run.kept);
    assert!(
        unnoticed > 0 && opening > 0 && kept > 0 && lost > 0,
        "{unnoticed} faults were ignored, {opening} failed the opening, {kept} left a blob that \
         was kept and {lost} one that was not"
    );
}

#[test]
fn a_crash_at_any_step_leaves_every_finished_blob_whole_without_reading_back() {
    let mut tally = Tally::default();
    for seed in NO_READ_BACK..NO_READ_BACK + NO_READ_BACK_SEEDS {
        assert!(!config_of(seed).read_back);
        let mut pick = Rng::new(seed ^ 0x5eed_cafe);
        let mut crashes = Vec::new();
        for round in 0..ROUNDS {
            let dry = crash_run(seed, &crashes, round + 1, None);
            crashes.push(pick_step(&mut pick, &dry));
        }
        crash_run(seed, &crashes, ROUNDS, Some(&mut tally));
    }
    assert_eq!(tally.crashes, NO_READ_BACK_SEEDS * ROUNDS as u64);
    assert!(
        tally.in_doubt_kept > 0 && tally.in_doubt_lost > 0,
        "blobs whose finish a crash cut short should sometimes be kept ({}) and sometimes not \
         ({})",
        tally.in_doubt_kept,
        tally.in_doubt_lost
    );
}

#[test]
fn a_fault_at_any_step_loses_no_finished_blob_without_reading_back() {
    let seeds = NO_READ_BACK..NO_READ_BACK + NO_READ_BACK_SEEDS;
    // As with reading back: a blob whose file could not be synced never
    // gets its name, and no write that failed is tried again.
    let runs = faults_at_random_steps_of(seeds.clone(), Fault::Sync);
    assert!(
        runs.iter()
            .all(|run| run.stopped && run.had_doubt && !run.kept)
    );
    let runs = faults_at_random_steps_of(seeds.clone(), Fault::Write);
    assert!(runs.iter().all(|run| run.stopped && !run.kept));
    let finishing = runs.iter().filter(|run| run.had_doubt).count();
    assert!(
        finishing > 0 && finishing < runs.len(),
        "{finishing} of the {} writes failed inside finish",
        runs.len()
    );
    let runs = faults_at_random_steps_of(seeds, Fault::Step);
    assert!(runs.iter().any(|run| run.stopped));
}

#[test]
fn a_finish_whose_directory_sync_failed_is_settled_by_opening_again() {
    let mut kept = 0;
    for seed in 0..SEEDS {
        let what = format!("seed {seed}");
        let config = config_of(seed);
        // The same history twice: once to learn at which step the last
        // finish syncs its subdirectory, once with that step failing.
        let mut at = None;
        for _ in 0..2 {
            let disk = disk(seed);
            let mut rng = Rng::new(seed ^ 0xd125);
            let mut held = Held::new();
            let steps = match at {
                Some(step) => IoSteps::fail_at(step),
                None => IoSteps::new(),
            };
            let mut store =
                FileBlobStore::open(steps.wrap(disk.dir(DIR)), config.clone()).expect("open");
            for _ in 0..rng.below(4) {
                let job = next_job(&mut rng, &held);
                must_run(&mut store, &mut rng, &job, &mut held, &what);
            }
            let mut last = content(&mut rng);
            while held.contains_key(&path_of(&ref_of(&last))) {
                last.push(7);
            }
            let blob = ref_of(&last);
            let id = store.begin().expect("begin");
            write_all(&mut store, &mut rng, id, &last, &[])
                .unwrap_or_else(|stopped| panic!("{what}: a write failed: {}", stopped.error));
            let finished = store.finish(id);
            let Some(step) = at else {
                assert!(finished.is_ok(), "{what}: finish failed without a fault");
                // A finish ends by syncing the subdirectory and removing the
                // gathering file.
                let trace = steps.trace();
                assert_eq!(
                    trace[trace.len() - 2..],
                    [StepKind::DirSync, StepKind::Remove],
                    "{what}"
                );
                at = Some(trace.len() as u64 - 1);
                continue;
            };
            assert!(matches!(finished, Err(StoreError::Io(_))), "{what}");
            assert_eq!(steps.count(), step, "{what}");
            assert!(store.is_failed(), "{what}");
            drop(store);

            // No crash: the file has its name in the cache, and nothing has
            // made that name durable yet.
            let durable = disk.durable_names(&shard_of(&blob));
            assert!(!durable.contains(&name_of(&blob)), "{what}");
            let mut store = FileBlobStore::open(disk.dir(DIR), config.clone())
                .unwrap_or_else(|e| panic!("{what}: opening again failed: {e}"));
            let was_kept = settle(&store, &disk, &mut held, Some(last.clone()), &what);
            if was_kept {
                kept += 1;
                // What the store reports as held is durable from here on.
                let durable = disk.durable_names(&shard_of(&blob));
                assert!(durable.contains(&name_of(&blob)), "{what}");
            }

            // Storing the same content again finds a blob that was kept in
            // place, and has nothing to sync.
            let syncs = disk.stats().syncs;
            let again = Job::Put(last.clone());
            must_run(&mut store, &mut rng, &again, &mut held, &what);
            if was_kept {
                assert_eq!(disk.stats().syncs, syncs, "{what}");
            }
            let job = next_job(&mut rng, &held);
            must_run(&mut store, &mut rng, &job, &mut held, &what);
            drop(store);
            disk.crash();
            let store = FileBlobStore::open(disk.dir(DIR), config.clone())
                .unwrap_or_else(|e| panic!("{what}: opening after the crash failed: {e}"));
            check(&store, &disk, &held, &what);
        }
    }
    assert_eq!(
        kept, SEEDS,
        "a blob linked before the failed sync is in place when the store is opened again"
    );
}

#[test]
fn a_finish_completes_and_syncs_the_file_before_it_gives_it_its_name() {
    let disk = disk(9);
    let steps = IoSteps::new();
    let mut store = FileBlobStore::new(steps.wrap(disk.dir(DIR))).expect("open");
    for len in [0, 1, CHUNK, 2 * CHUNK + 1] {
        let content = pattern(len, len as u64 + 3);
        let id = store.begin().expect("begin");
        store.write(id, &content).expect("write");
        let before = steps.count() as usize;
        let blob = store.finish(id).expect("finish");
        // One write for the checksum of each chunk and one for the header;
        // the content is where it belongs already. Then the file is synced,
        // gets its name, the name is made durable, and the first name goes.
        let mut expected = vec![StepKind::Write; len.div_ceil(CHUNK) + 1];
        expected.extend([
            StepKind::FileSync,
            StepKind::Link,
            StepKind::DirSync,
            StepKind::Remove,
        ]);
        assert_eq!(steps.trace()[before..], expected, "a blob of {len} bytes");
        assert!(
            disk.durable_names(&shard_of(&blob))
                .contains(&name_of(&blob)),
            "a blob of {len} bytes"
        );
        let file = disk.read_file(&shard_of(&blob), &name_of(&blob));
        assert!(
            file.is_some_and(|file| file == file_of(&blob, &content)),
            "a blob of {len} bytes"
        );
    }
    assert_eq!(disk.dir(DIR).list().expect("list"), Vec::<String>::new());
}

fn stage_on(store: &mut FileBlobStore, content: &[u8], expires: u64) -> BlobRef {
    let id = store.begin().expect("begin");
    store.write(id, content).expect("write");
    store
        .finish_staged(id, Timestamp(expires))
        .expect("finish staged")
}

#[test]
fn a_sweep_records_its_time_durably_before_it_removes_a_blob() {
    let disk = disk(10);
    let steps = IoSteps::new();
    let mut store = FileBlobStore::new(steps.wrap(disk.dir(DIR))).expect("open");
    stage_on(&mut store, b"first", 100);
    let second = stage_on(&mut store, b"second", 200);
    assert_eq!(store.swept().expect("swept"), Timestamp(0));

    // Nothing has expired: nothing is removed, and no time is recorded.
    let before = steps.count() as usize;
    assert_eq!(store.sweep(Timestamp(100), 10).expect("sweep"), 0);
    assert!(steps.trace()[before..].is_empty());
    assert_eq!(store.swept().expect("swept"), Timestamp(0));

    // The time goes to a file of its own, which is synced and renamed into
    // place, and the directory is synced, before a blob's name goes.
    let before = steps.count() as usize;
    assert_eq!(store.sweep(Timestamp(150), 10).expect("sweep"), 1);
    assert_eq!(
        steps.trace()[before..],
        [
            StepKind::Remove,
            StepKind::Create,
            StepKind::Write,
            StepKind::FileSync,
            StepKind::Rename,
            StepKind::DirSync,
            StepKind::Remove,
        ]
    );
    assert_eq!(store.swept().expect("swept"), Timestamp(150));
    assert!(disk.durable_names(DIR).contains(&"swept.time".to_string()));

    // A sweep before an earlier time removes without recording it.
    stage_on(&mut store, b"third", 50);
    let before = steps.count() as usize;
    assert_eq!(store.sweep(Timestamp(60), 10).expect("sweep"), 1);
    assert_eq!(steps.trace()[before..], [StepKind::Remove]);
    assert_eq!(store.swept().expect("swept"), Timestamp(150));

    drop(store);
    disk.crash();
    let store = open_on(&disk);
    assert_eq!(store.swept().expect("swept"), Timestamp(150));
    assert!(matches!(store.contains(&second), Ok(true)));
    drop(store);

    // A damaged record cannot be read, and the time it held matters after
    // a restart, so the store does not open.
    assert!(disk.corrupt(DIR, "swept.time", 9, 0x01));
    assert!(matches!(
        FileBlobStore::new(disk.dir(DIR)),
        Err(StoreError::Corrupt(_))
    ));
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

/// The header of a blob file, as the format describes it.
fn header_of(magic: &[u8; 4], version: u32, len: u64, hash: &[u8; 32]) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(magic);
    header.extend_from_slice(&version.to_le_bytes());
    header.extend_from_slice(&len.to_le_bytes());
    header.extend_from_slice(hash);
    let crc = crc32c(&header);
    header.extend_from_slice(&crc.to_le_bytes());
    header
}

/// One chunk as it is stored: its bytes, then the checksum that ties them
/// to the header and to their place in the blob.
fn frame_of(header: &[u8], index: u64, chunk: &[u8]) -> Vec<u8> {
    let mut covered = header[48..52].to_vec();
    covered.extend_from_slice(&index.to_le_bytes());
    covered.extend_from_slice(chunk);
    let mut frame = chunk.to_vec();
    frame.extend_from_slice(&crc32c(&covered).to_le_bytes());
    frame
}

/// The bytes of the file of `blob` holding `content`, as the format
/// describes them.
fn file_of(blob: &BlobRef, content: &[u8]) -> Vec<u8> {
    let mut file = header_of(b"ZRBL", 1, blob.len, &blob.hash);
    let header = file.clone();
    for (index, chunk) in content.chunks(CHUNK).enumerate() {
        file.extend_from_slice(&frame_of(&header, index as u64, chunk));
    }
    file
}

/// Where chunk `index` of a blob of `len` bytes is in its file: the offset
/// of its first byte and the number of content bytes it holds.
fn frame_at(len: usize, index: usize) -> (usize, usize) {
    let size = (len - index * CHUNK).min(CHUNK);
    (HEADER + index * (CHUNK + 4), size)
}

fn open_on(disk: &SimDisk) -> FileBlobStore {
    FileBlobStore::new(disk.dir(DIR)).expect("open")
}

fn put(store: &mut FileBlobStore, content: &[u8]) -> BlobRef {
    let id = store.begin().expect("begin");
    for piece in content.chunks(30_000) {
        store.write(id, piece).expect("write");
    }
    store.finish(id).expect("finish")
}

/// Stores `content` as [`put`] does, and returns what the store answered.
fn try_put(store: &mut FileBlobStore, content: &[u8]) -> Result<BlobRef, StoreError> {
    let id = store.begin()?;
    for piece in content.chunks(30_000) {
        store.write(id, piece)?;
    }
    store.finish(id)
}

/// Checks that asking for the blob and reading it both report damage.
fn expect_corrupt(disk: &SimDisk, blob: &BlobRef, what: &str) {
    let store = open_on(disk);
    match store.contains(blob) {
        Err(StoreError::Corrupt(_)) => {}
        other => panic!("{what}: contains returned {other:?}"),
    }
    let mut buf = [0u8; 16];
    match store.read(blob, 0, &mut buf) {
        Err(StoreError::Corrupt(_)) => {}
        other => panic!("{what}: read returned {other:?}"),
    }
}

/// Checks that the blob is there and reads back as `content`.
fn expect_whole(disk: &SimDisk, blob: &BlobRef, content: &[u8], what: &str) {
    let store = open_on(disk);
    assert!(matches!(store.contains(blob), Ok(true)), "{what}");
    match read_all(&store, blob) {
        Ok(found) => assert!(found == content, "{what}: wrong bytes"),
        Err(e) => panic!("{what}: {e}"),
    }
}

/// The contents the damage tests store: no bytes, three bytes, exactly one
/// chunk, and two chunks and a part of a third.
fn samples() -> Vec<Vec<u8>> {
    vec![
        Vec::new(),
        b"abc".to_vec(),
        pattern(CHUNK, 5),
        pattern(150_000, 6),
    ]
}

#[test]
fn the_file_built_by_hand_matches_the_stores() {
    let disk = disk(1);
    let mut store = open_on(&disk);
    for len in [0, 1, 3, 65535, 65536, 65537, 150_000] {
        let content = pattern(len, len as u64 + 1);
        let blob = put(&mut store, &content);
        assert_eq!(blob, ref_of(&content), "{len} bytes");
        let file = disk
            .read_file(&shard_of(&blob), &name_of(&blob))
            .expect("the file of the blob");
        assert!(file == file_of(&blob, &content), "{len} bytes");
    }
}

#[test]
fn the_file_built_by_hand_matches_the_one_of_a_store_that_does_not_read_back() {
    let disk = disk(1);
    let config = BlobConfig {
        read_back: false,
        ..BlobConfig::default()
    };
    let mut store = FileBlobStore::open(disk.dir(DIR), config).expect("open");
    for len in [0, 1, 3, 65535, 65536, 65537, 150_000, 196_608, 196_615] {
        let content = pattern(len, len as u64 + 1);
        let blob = put(&mut store, &content);
        assert_eq!(blob, ref_of(&content), "{len} bytes");
        let file = disk
            .read_file(&shard_of(&blob), &name_of(&blob))
            .expect("the file of the blob");
        assert!(file == file_of(&blob, &content), "{len} bytes");
        assert!(
            read_all(&store, &blob).expect("read") == content,
            "{len} bytes"
        );
    }
}

#[test]
fn a_blob_file_built_by_hand_is_read_like_the_stores_own() {
    let disk = disk(2);
    let mut held = Held::new();
    for content in samples() {
        let blob = ref_of(&content);
        plant(
            &*disk.dir(&shard_of(&blob)),
            &name_of(&blob),
            &file_of(&blob, &content),
        );
        held.insert(path_of(&blob), Stored { blob, content });
    }
    let mut store = open_on(&disk);
    check(&store, &disk, &held, "files built by hand");

    // Storing the same contents finds every file in place.
    let syncs = disk.stats().syncs;
    for content in samples() {
        assert_eq!(put(&mut store, &content), ref_of(&content));
    }
    assert_eq!(disk.stats().syncs, syncs);
    check(&store, &disk, &held, "files built by hand, stored again");
}

#[test]
fn a_flipped_byte_anywhere_in_the_header_is_reported() {
    let disk = disk(3);
    let mut store = open_on(&disk);
    let contents = samples();
    let blobs: Vec<BlobRef> = contents
        .iter()
        .map(|content| put(&mut store, content))
        .collect();
    drop(store);
    for (blob, content) in blobs.iter().zip(&contents) {
        for offset in 0..HEADER as u64 {
            let what = format!("blob of {} bytes, a flip at offset {offset}", content.len());
            let mask = 1u8 << (offset % 8);
            assert!(disk.corrupt(&shard_of(blob), &name_of(blob), offset, mask));
            expect_corrupt(&disk, blob, &what);
            // The other blobs are not affected.
            let store = open_on(&disk);
            for (other, content) in blobs.iter().zip(&contents) {
                if other != blob {
                    assert!(matches!(store.contains(other), Ok(true)), "{what}");
                    assert!(read_all(&store, other).is_ok_and(|found| found == *content));
                }
            }
            assert!(disk.corrupt(&shard_of(blob), &name_of(blob), offset, mask));
        }
        expect_whole(&disk, blob, content, "after flipping every bit back");
    }
}

#[test]
fn a_flipped_byte_in_a_chunk_is_reported_when_that_chunk_is_read() {
    let disk = disk(4);
    let mut store = open_on(&disk);
    let mut rng = Rng::new(4);
    for content in samples() {
        if content.is_empty() {
            continue;
        }
        let blob = put(&mut store, &content);
        let chunks = content.len().div_ceil(CHUNK);
        // In every chunk: its first, last and some other bytes, and each
        // byte of its checksum.
        let mut flips = Vec::new();
        for index in 0..chunks {
            let (start, size) = frame_at(content.len(), index);
            flips.push((index, start));
            flips.push((index, start + size - 1));
            for _ in 0..6 {
                flips.push((index, start + rng.below(size as u64) as usize));
            }
            for byte in 0..4 {
                flips.push((index, start + size + byte));
            }
        }
        for (damaged, offset) in flips {
            let what = format!("blob of {} bytes, a flip at offset {offset}", content.len());
            let mask = 1u8 << (offset % 8);
            assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), offset as u64, mask));
            let reader = open_on(&disk);
            // The length and the header are right, so the blob is there.
            assert!(matches!(reader.contains(&blob), Ok(true)), "{what}");
            for index in 0..chunks {
                let from = index * CHUNK;
                let size = (content.len() - from).min(CHUNK);
                let mut buf = vec![0u8; size];
                let read = reader.read(&blob, from as u64, &mut buf);
                if index == damaged {
                    assert!(
                        matches!(read, Err(StoreError::Corrupt(_))),
                        "{what}: reading chunk {index} returned {read:?}"
                    );
                } else {
                    assert!(matches!(read, Ok(n) if n == size), "{what}: chunk {index}");
                    assert!(buf == content[from..from + size], "{what}: chunk {index}");
                }
            }
            assert!(
                matches!(read_all(&reader, &blob), Err(StoreError::Corrupt(_))),
                "{what}: reading everything"
            );
            assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), offset as u64, mask));
        }
        expect_whole(&disk, &blob, &content, "after flipping every bit back");
    }
}

#[test]
fn a_blob_file_cut_short_or_grown_is_reported() {
    let disk = disk(5);
    let mut store = open_on(&disk);
    for content in samples() {
        let blob = put(&mut store, &content);
        let dir = disk.dir(&shard_of(&blob));
        let whole = file_of(&blob, &content);
        let mut lengths = vec![0, 1, HEADER - 1, whole.len() - 1];
        if whole.len() > HEADER {
            lengths.extend([HEADER, HEADER + 1, whole.len() - 4, whole.len() - 5]);
        }
        for len in lengths {
            let what = format!("blob of {} bytes, cut to {len} bytes", content.len());
            plant(&*dir, &name_of(&blob), &whole[..len]);
            expect_corrupt(&disk, &blob, &what);
        }
        for extra in [1, 4, 600] {
            let what = format!("blob of {} bytes, grown by {extra} bytes", content.len());
            let mut grown = whole.clone();
            grown.extend(std::iter::repeat_n(0u8, extra));
            plant(&*dir, &name_of(&blob), &grown);
            expect_corrupt(&disk, &blob, &what);
        }
        plant(&*dir, &name_of(&blob), &whole);
        expect_whole(&disk, &blob, &content, "the whole file again");
    }
}

#[test]
fn headers_that_check_out_but_lie_are_reported() {
    let disk = disk(6);
    let content = pattern(70_000, 9);
    let blob = ref_of(&content);
    let dir = disk.dir(&shard_of(&blob));
    let whole = file_of(&blob, &content);
    let mut other_hash = blob.hash;
    other_hash[31] ^= 1;
    let lies = [
        (
            "another format version",
            header_of(b"ZRBL", 2, blob.len, &blob.hash),
        ),
        (
            "no format version",
            header_of(b"ZRBL", 0, blob.len, &blob.hash),
        ),
        ("another magic", header_of(b"ZRBX", 1, blob.len, &blob.hash)),
        (
            "a longer blob",
            header_of(b"ZRBL", 1, blob.len + 1, &blob.hash),
        ),
        ("an empty blob", header_of(b"ZRBL", 1, 0, &blob.hash)),
        (
            "a blob of absurd length",
            header_of(b"ZRBL", 1, u64::MAX, &blob.hash),
        ),
        ("another hash", header_of(b"ZRBL", 1, blob.len, &other_hash)),
    ];
    for (lie, header) in lies {
        let mut file = whole.clone();
        file[..HEADER].copy_from_slice(&header);
        plant(&*dir, &name_of(&blob), &file);
        expect_corrupt(&disk, &blob, &format!("a header claiming {lie}"));
    }

    // A file whose name claims more than any blob may hold is not looked
    // at, whatever is in it.
    for len in [MAX_BLOB_BYTES + 1, u64::MAX] {
        let absurd = BlobRef {
            hash: blob.hash,
            len,
        };
        plant(
            &*dir,
            &name_of(&absurd),
            &header_of(b"ZRBL", 1, len, &blob.hash),
        );
        let store = open_on(&disk);
        assert!(matches!(store.contains(&absurd), Ok(false)), "{len}");
        let mut buf = [0u8; 16];
        let read = store.read(&absurd, 0, &mut buf);
        assert!(matches!(read, Err(StoreError::NotFound)), "{len}");
    }

    // A name claiming the largest blob there can be, over a file of a few
    // bytes: reported from the length alone, without reading that much.
    let largest = BlobRef {
        hash: blob.hash,
        len: MAX_BLOB_BYTES,
    };
    plant(
        &*dir,
        &name_of(&largest),
        &header_of(b"ZRBL", 1, MAX_BLOB_BYTES, &blob.hash),
    );
    expect_corrupt(&disk, &largest, "a name claiming the largest blob");

    plant(&*dir, &name_of(&blob), &whole);
    expect_whole(&disk, &blob, &content, "the true file again");
}

#[test]
fn chunks_in_the_wrong_place_are_reported() {
    let disk = disk(7);
    let content = pattern(2 * CHUNK, 10);
    let blob = ref_of(&content);
    let dir = disk.dir(&shard_of(&blob));
    let whole = file_of(&blob, &content);
    let frame = CHUNK + 4;
    let chunk_fails = |file: &[u8], index: usize, what: &str| {
        plant(&*dir, &name_of(&blob), file);
        let store = open_on(&disk);
        assert!(matches!(store.contains(&blob), Ok(true)), "{what}");
        let mut buf = vec![0u8; 100];
        for chunk in 0..2 {
            let read = store.read(&blob, (chunk * CHUNK) as u64, &mut buf);
            if chunk == index || index == usize::MAX {
                assert!(
                    matches!(read, Err(StoreError::Corrupt(_))),
                    "{what}: chunk {chunk} returned {read:?}"
                );
            } else {
                assert!(matches!(read, Ok(100)), "{what}: chunk {chunk}");
                assert!(buf == content[chunk * CHUNK..chunk * CHUNK + 100], "{what}");
            }
        }
    };

    // The two chunks swapped: each still carries a checksum that was right
    // where it came from.
    let mut swapped = whole[..HEADER].to_vec();
    swapped.extend_from_slice(&whole[HEADER + frame..]);
    swapped.extend_from_slice(&whole[HEADER..HEADER + frame]);
    assert_eq!(swapped.len(), whole.len());
    chunk_fails(&swapped, usize::MAX, "two chunks swapped");

    // The first chunk repeated in the place of the second.
    let mut repeated = whole[..HEADER + frame].to_vec();
    repeated.extend_from_slice(&whole[HEADER..HEADER + frame]);
    chunk_fails(&repeated, 1, "a chunk repeated");

    // A chunk of another blob of the same length, in the same place.
    let other_content = pattern(2 * CHUNK, 11);
    let other = file_of(&ref_of(&other_content), &other_content);
    let mut foreign = whole.clone();
    foreign[HEADER..HEADER + frame].copy_from_slice(&other[HEADER..HEADER + frame]);
    chunk_fails(&foreign, 0, "a chunk of another blob");

    plant(&*dir, &name_of(&blob), &whole);
    expect_whole(&disk, &blob, &content, "the true file again");
}

/// The file of `blob` with the first byte of chunk `index` of its content
/// changed and the checksum of that chunk worked out again, as someone
/// would write it on purpose. Returns the file and the content it holds.
fn forged(blob: &BlobRef, content: &[u8], index: usize) -> (Vec<u8>, Vec<u8>) {
    let mut other = content.to_vec();
    other[index * CHUNK] ^= 0x55;
    (file_of(blob, &other), other)
}

/// A store on `disk` that works out the SHA-256 of what it reads.
fn verifying_on(disk: &SimDisk) -> FileBlobStore {
    let config = BlobConfig {
        verify_on_read: true,
        ..BlobConfig::default()
    };
    FileBlobStore::open(disk.dir(DIR), config).expect("open")
}

#[test]
fn a_chunk_altered_with_its_checksum_worked_out_again_is_not_read_as_the_blob() {
    let disk = disk(21);
    for content in samples() {
        let blob = ref_of(&content);
        let chunks = content.len().div_ceil(CHUNK);
        for index in 0..chunks {
            let what = format!("blob of {} bytes, chunk {index} forged", content.len());
            let (file, _) = forged(&blob, &content, index);
            plant(&*disk.dir(&shard_of(&blob)), &name_of(&blob), &file);
            let store = verifying_on(&disk);
            let read = read_all(&store, &blob);
            assert!(
                matches!(read, Err(StoreError::Corrupt(_))),
                "{what}: reading it returned {:?}",
                read.map(|bytes| bytes.len())
            );

            // No byte is returned from any part of it, the chunks that were
            // left alone included, however often it is asked for.
            for chunk in 0..chunks {
                let store = verifying_on(&disk);
                let mut buf = [0u8; 1];
                for _ in 0..2 {
                    let read = store.read(&blob, (chunk * CHUNK) as u64, &mut buf);
                    assert!(
                        matches!(read, Err(StoreError::Corrupt(_))),
                        "{what}: reading chunk {chunk} returned {read:?}"
                    );
                }
                let read = store.read(&blob, blob.len, &mut buf);
                assert!(
                    matches!(read, Err(StoreError::Corrupt(_))),
                    "{what}: reading at the end returned {read:?}"
                );
            }

            // The file is there, with the length and the header of the blob:
            // asking whether the store holds it does not read the content.
            let store = verifying_on(&disk);
            assert!(matches!(store.contains(&blob), Ok(true)), "{what}");
        }
        plant(
            &*disk.dir(&shard_of(&blob)),
            &name_of(&blob),
            &file_of(&blob, &content),
        );
        let store = verifying_on(&disk);
        assert!(
            read_all(&store, &blob).is_ok_and(|found| found == content),
            "the true file of {} bytes",
            content.len()
        );
    }
}

#[test]
fn without_the_hash_check_a_chunk_altered_with_its_checksum_is_read() {
    // What the default setting does, written down: the checksums are there
    // against damage, and a file written on purpose with checksums to match
    // passes them.
    let disk = disk(22);
    let content = pattern(150_000, 14);
    let blob = ref_of(&content);
    let (file, other) = forged(&blob, &content, 1);
    plant(&*disk.dir(&shard_of(&blob)), &name_of(&blob), &file);
    assert!(!BlobConfig::default().verify_on_read);
    let mut store = open_on(&disk);
    assert!(read_all(&store, &blob).is_ok_and(|found| found == other));
    // Storing the true content finds a file that passes every checksum, and
    // leaves it.
    assert_eq!(put(&mut store, &content), blob);
    assert!(read_all(&store, &blob).is_ok_and(|found| found == other));
    drop(store);

    // A store that works the hash out replaces it.
    let mut store = verifying_on(&disk);
    assert!(matches!(
        read_all(&store, &blob),
        Err(StoreError::Corrupt(_))
    ));
    let syncs = disk.stats().syncs;
    assert_eq!(put(&mut store, &content), blob);
    assert_eq!(disk.stats().syncs, syncs + 1, "a new file is synced");
    assert!(read_all(&store, &blob).is_ok_and(|found| found == content));
    drop(store);
    disk.crash();
    let store = verifying_on(&disk);
    assert!(read_all(&store, &blob).is_ok_and(|found| found == content));
    assert_eq!(files(&disk), BTreeSet::from([path_of(&blob)]));
}

#[test]
fn a_staged_blob_altered_with_its_checksum_is_not_read_with_the_hash_check() {
    let disk = disk(23);
    let content = pattern(100_000, 15);
    let mut store = verifying_on(&disk);
    let blob = stage_on(&mut store, &content, 500);
    assert!(read_all(&store, &blob).is_ok_and(|found| found == content));
    drop(store);
    let staged = format!("staged-{:020}-{}", 500, name_of(&blob));
    assert!(disk.read_file(DIR, &staged).is_some());
    let (file, _) = forged(&blob, &content, 1);
    plant(&*disk.dir(DIR), &staged, &file);

    let mut store = verifying_on(&disk);
    assert!(matches!(store.contains(&blob), Ok(true)));
    assert!(matches!(
        read_all(&store, &blob),
        Err(StoreError::Corrupt(_))
    ));
    // Staging the content again puts a true copy in its place.
    assert_eq!(stage_on(&mut store, &content, 500), blob);
    assert!(read_all(&store, &blob).is_ok_and(|found| found == content));
}

#[test]
fn a_tenants_blob_altered_with_its_checksum_is_not_read_with_the_hash_check() {
    let disk = disk(24);
    let config = BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new(*b"a secret of thirty-two bytes ..."),
        },
        verify_on_read: true,
        ..BlobConfig::default()
    };
    let content = pattern(100_000, 16);
    let mut store = FileBlobStore::open(disk.dir(DIR), config.clone()).expect("open");
    let id = store.begin_for(b"tenant").expect("begin");
    store.write(id, &content).expect("write");
    let name = store.finish(id).expect("finish");
    let read = |store: &FileBlobStore| {
        let mut out = vec![0u8; content.len() + 1];
        let n = store.read_for(b"tenant", &name, 0, &mut out)?;
        out.truncate(n);
        Ok::<Vec<u8>, StoreError>(out)
    };
    assert!(read(&store).is_ok_and(|found| found == content));
    drop(store);

    // The header holds the hash of the content, which the tenant's name is
    // derived from: the file keeps its header and its name, and one chunk
    // is changed with its checksum.
    let true_file = disk
        .read_file(&shard_of(&name), &name_of(&name))
        .expect("the file of the blob");
    let (forged_file, _) = forged(&ref_of(&content), &content, 0);
    assert_eq!(forged_file[..HEADER], true_file[..HEADER]);
    assert!(forged_file != true_file);
    plant(&*disk.dir(&shard_of(&name)), &name_of(&name), &forged_file);
    let store = FileBlobStore::open(disk.dir(DIR), config).expect("open");
    assert!(matches!(store.contains_for(b"tenant", &name), Ok(true)));
    assert!(matches!(read(&store), Err(StoreError::Corrupt(_))));
}

/// A way of damaging the file of a blob, and what to call it.
type Damage<'a> = (&'a str, &'a dyn Fn(&SimDisk));

#[test]
fn a_damaged_blob_is_replaced_by_storing_its_content_again() {
    let content = pattern(150_000, 12);
    let blob = ref_of(&content);
    let whole = file_of(&blob, &content);
    let damages: [Damage; 4] = [
        ("a flip in the header", &|disk: &SimDisk| {
            assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), 20, 0x10));
        }),
        ("a flip in the second chunk", &|disk: &SimDisk| {
            let offset = (HEADER + CHUNK + 4 + 1000) as u64;
            assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), offset, 0x01));
        }),
        ("a file cut short", &|disk: &SimDisk| {
            let dir = disk.dir(&shard_of(&blob));
            plant(&*dir, &name_of(&blob), &whole[..90_000]);
        }),
        ("an empty file", &|disk: &SimDisk| {
            plant(&*disk.dir(&shard_of(&blob)), &name_of(&blob), &[]);
        }),
    ];
    for (seed, (what, damage)) in damages.into_iter().enumerate() {
        let disk = disk(20 + seed as u64);
        let mut store = open_on(&disk);
        let small = put(&mut store, b"abc");
        assert_eq!(put(&mut store, &content), blob);
        drop(store);
        damage(&disk);

        let mut store = open_on(&disk);
        assert!(
            matches!(read_all(&store, &blob), Err(StoreError::Corrupt(_))),
            "{what}"
        );
        let syncs = disk.stats().syncs;
        assert_eq!(put(&mut store, &content), blob, "{what}");
        assert_eq!(
            disk.stats().syncs,
            syncs + 1,
            "{what}: a new file is synced"
        );
        assert!(read_all(&store, &blob).is_ok_and(|found| found == content));
        drop(store);

        // The new copy is durable.
        disk.crash();
        expect_whole(&disk, &blob, &content, what);
        expect_whole(&disk, &small, b"abc", what);
        let expected = BTreeSet::from([path_of(&blob), path_of(&small)]);
        assert_eq!(files(&disk), expected, "{what}");
    }
}

#[test]
fn a_crash_while_a_damaged_blob_is_replaced_leaves_the_old_copy_or_the_new() {
    let content = pattern(150_000, 13);
    let blob = ref_of(&content);
    // The disk each run starts from: the blob stored, then damaged.
    let damaged = |seed: u64| {
        let disk = disk(seed);
        let mut store = open_on(&disk);
        assert_eq!(put(&mut store, &content), blob);
        drop(store);
        let offset = (HEADER + CHUNK + 4 + 1000) as u64;
        assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), offset, 0x01));
        disk
    };
    let store_again = |store: &mut FileBlobStore| -> Result<BlobRef, StoreError> {
        let id = store.begin()?;
        for piece in content.chunks(30_000) {
            store.write(id, piece)?;
        }
        store.finish(id)
    };
    let disk = damaged(40);
    let steps = IoSteps::new();
    let mut store = FileBlobStore::new(steps.wrap(disk.dir(DIR))).expect("open");
    let opening = steps.count();
    assert_eq!(store_again(&mut store).expect("store again"), blob);
    let trace = steps.trace();

    let (mut old, mut new) = (0, 0);
    for at in opening + 1..=trace.len() as u64 {
        for seed in 0..8 {
            let disk = damaged(41 + seed);
            let steps = {
                let disk = disk.clone();
                IoSteps::crash_at(at, move || disk.crash())
            };
            let mut store = FileBlobStore::new(steps.wrap(disk.dir(DIR))).expect("open");
            // A crash at the last step, the removal of the first name of the
            // new file, does not stop the finish.
            let stored = store_again(&mut store);
            assert!(steps.crashed());
            drop(store);

            let what = format!(
                "a crash at step {at} ({:?}) of storing a damaged blob again, seed {seed}",
                trace[at as usize - 1]
            );
            match read_all(&open_on(&disk), &blob) {
                Ok(found) => {
                    assert!(found == content, "{what}: wrong bytes");
                    new += 1;
                }
                Err(StoreError::Corrupt(_)) => {
                    assert!(stored.is_err(), "{what}: the blob was reported stored");
                    old += 1;
                }
                Err(e) => panic!("{what} left neither copy: {e:?}"),
            }
            let expected = BTreeSet::from([path_of(&blob)]);
            assert_eq!(files(&disk), expected, "{what}");
        }
    }
    assert!(old > 0 && new > 0, "old copies {old}, new copies {new}");
}

#[test]
fn two_handles_that_store_the_same_content_at_once_both_get_its_name() {
    let content = pattern(150_000, 23);
    let blob = ref_of(&content);
    for damaged in [false, true] {
        let what = if damaged {
            "over a damaged copy"
        } else {
            "with nothing there"
        };
        // The disk each run starts from.
        let start = || {
            let disk = disk(60);
            if damaged {
                let mut store = open_on(&disk);
                assert_eq!(put(&mut store, &content), blob);
                drop(store);
                let offset = (HEADER + CHUNK + 4 + 1000) as u64;
                assert!(disk.corrupt(&shard_of(&blob), &name_of(&blob), offset, 0x01));
            }
            disk
        };
        // The step at which the store syncs its copy, before naming it.
        let file_sync = {
            let disk = start();
            let steps = IoSteps::new();
            let mut store = FileBlobStore::new(steps.wrap(disk.dir(DIR))).expect("open");
            assert_eq!(put(&mut store, &content), blob, "{what}");
            *steps_of(StepKind::FileSync, &steps.trace())
                .last()
                .expect("a file sync")
        };

        // Just before the first handle syncs its copy, a second handle
        // stores the same content from beginning to end.
        let disk = start();
        let second: Arc<Mutex<Option<FileBlobStore>>> = Arc::default();
        let stored_there: Arc<Mutex<Option<Result<BlobRef, StoreError>>>> = Arc::default();
        let steps = {
            let second = second.clone();
            let stored_there = stored_there.clone();
            let content = content.clone();
            IoSteps::call_at(file_sync, move || {
                let mut second = second.lock().unwrap();
                let store = second.as_mut().expect("the second handle");
                *stored_there.lock().unwrap() = Some(try_put(store, &content));
            })
        };
        let mut store = FileBlobStore::new(steps.wrap(disk.dir(DIR))).expect("open");
        *second.lock().unwrap() = Some(store.handle().expect("a second handle"));
        let stored_here = try_put(&mut store, &content);
        let stored_there = stored_there
            .lock()
            .unwrap()
            .take()
            .expect("the second handle stored the content");
        assert_eq!(stored_there.expect("the second handle"), blob, "{what}");
        assert_eq!(stored_here.expect("the first handle"), blob, "{what}");
        assert!(!store.is_failed(), "{what}");
        assert_eq!(read_all(&store, &blob).expect("read"), content, "{what}");
        drop(second);
        drop(store);
        assert_eq!(
            files(&disk),
            BTreeSet::from([path_of(&blob)]),
            "{what}: one copy is kept and no other file is left"
        );
        disk.crash();
        expect_whole(&disk, &blob, &content, what);
    }
}

#[test]
fn no_handle_finds_a_blob_before_its_name_is_durable() {
    let content = pattern(100_000, 24);
    let blob = ref_of(&content);
    // The step at which the store syncs the subdirectory it named the blob
    // in: the last step but one, before the first name of the file goes.
    let dir_sync = {
        let disk = disk(61);
        let steps = IoSteps::new();
        let mut store = FileBlobStore::new(steps.wrap(disk.dir(DIR))).expect("open");
        assert_eq!(put(&mut store, &content), blob);
        let trace = steps.trace();
        assert_eq!(
            trace[trace.len() - 3..],
            [StepKind::Link, StepKind::DirSync, StepKind::Remove]
        );
        trace.len() as u64 - 1
    };

    // Once the blob has its name but before the name is durable, a second
    // handle, on another thread, asks for the blob.
    let disk = disk(61);
    let second: Arc<Mutex<Option<FileBlobStore>>> = Arc::default();
    type Asking = std::thread::JoinHandle<(Result<bool, StoreError>, bool)>;
    let asking: Arc<Mutex<Option<Asking>>> = Arc::default();
    let steps = {
        let second = second.clone();
        let asking = asking.clone();
        let disk = disk.clone();
        IoSteps::call_at(dir_sync, move || {
            let second = second.lock().unwrap().take().expect("the second handle");
            let disk = disk.clone();
            *asking.lock().unwrap() = Some(std::thread::spawn(move || {
                let found = second.contains(&blob);
                // Whether the name was durable when the handle answered.
                let durable = disk
                    .durable_names(&shard_of(&blob))
                    .contains(&name_of(&blob));
                (found, durable)
            }));
            // Time for the second handle to answer, if it does not wait.
            std::thread::sleep(Duration::from_millis(200));
        })
    };
    let mut store = FileBlobStore::new(steps.wrap(disk.dir(DIR))).expect("open");
    *second.lock().unwrap() = Some(store.handle().expect("a second handle"));
    assert_eq!(put(&mut store, &content), blob);
    let asking = asking
        .lock()
        .unwrap()
        .take()
        .expect("the second handle asked");
    let (found, durable) = asking.join().expect("the second handle");
    assert!(
        matches!(found, Ok(true)),
        "the second handle answered {found:?}"
    );
    assert!(
        durable,
        "the second handle found the blob before its name was durable"
    );
}

#[test]
fn temporary_files_are_removed_at_open_and_other_files_are_left_alone() {
    let disk = disk(8);
    let mut store = open_on(&disk);
    let blob = put(&mut store, b"abc");
    drop(store);

    let root = disk.dir(DIR);
    let shard = disk.dir(&format!("{DIR}/00"));
    let own = disk.dir(&shard_of(&blob));
    let junk = pattern(700, 13);
    plant(&*root, "write-00000000000000000001.tmp", &junk);
    plant(&*root, "write-18446744073709551615.tmp", &[]);
    plant(&*shard, "incoming.tmp", &junk);
    plant(&*own, "incoming.tmp", &file_of(&blob, b"abc"));
    // Names the store does not use.
    plant(&*root, "write-1.tmp", &junk);
    plant(&*root, "notes.txt", &junk);
    plant(&*shard, "incoming.tmp.old", &junk);
    plant(&*shard, "not-a-blob.blob", &junk);

    let mut store = open_on(&disk);
    let expected = BTreeSet::from([
        "write-1.tmp".to_string(),
        "notes.txt".to_string(),
        "00/incoming.tmp.old".to_string(),
        "00/not-a-blob.blob".to_string(),
        path_of(&blob),
    ]);
    assert_eq!(files(&disk), expected);
    assert!(matches!(store.contains(&blob), Ok(true)));

    // The store works beside them, and they survive a crash with it.
    let more = put(&mut store, &junk);
    drop(store);
    disk.crash();
    expect_whole(&disk, &blob, b"abc", "after the crash");
    expect_whole(&disk, &more, &junk, "after the crash");
    let mut expected = expected;
    expected.insert(path_of(&more));
    assert_eq!(files(&disk), expected);
}

/// The file of the blob `abc`, byte for byte, as zero-rs 0.2 writes it.
const ABC_FILE_0_2: &str = "5a52424c010000000300000000000000ba7816bf8f01cfea414140de5dae2223b00361\
                            a396177a9cb410ff61f20015adb0f6f5d8616263c7301a86";

/// The file of the empty blob, byte for byte, as zero-rs 0.2 writes it.
const EMPTY_FILE_0_2: &str = "5a52424c010000000000000000000000e3b0c44298fc1c149afbf4c8996fb92427ae41\
                              e4649b934ca495991b7852b85514eaf3fe";

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex"))
        .collect()
}

#[test]
fn a_store_written_by_0_2_opens_and_reads_every_blob() {
    let disk = disk(9);
    let abc = ref_of(b"abc");
    let empty = ref_of(b"");
    assert!(
        file_of(&abc, b"abc") == unhex(ABC_FILE_0_2),
        "the format is the one 0.2 writes"
    );
    // The directory as 0.2 leaves it: 256 subdirectories, the blobs in them,
    // and what a crash in the middle of a finish leaves behind.
    let mut held = Held::new();
    plant(
        &*disk.dir(&shard_of(&abc)),
        &name_of(&abc),
        &unhex(ABC_FILE_0_2),
    );
    plant(
        &*disk.dir(&shard_of(&empty)),
        &name_of(&empty),
        &unhex(EMPTY_FILE_0_2),
    );
    held.insert(
        path_of(&abc),
        Stored {
            blob: abc,
            content: b"abc".to_vec(),
        },
    );
    held.insert(
        path_of(&empty),
        Stored {
            blob: empty,
            content: Vec::new(),
        },
    );
    for content in [pattern(CHUNK, 5), pattern(150_000, 6)] {
        let blob = ref_of(&content);
        plant(
            &*disk.dir(&shard_of(&blob)),
            &name_of(&blob),
            &file_of(&blob, &content),
        );
        held.insert(path_of(&blob), Stored { blob, content });
    }
    for shard in 0..256 {
        disk.dir(&format!("{DIR}/{shard:02x}"));
    }
    plant(
        &*disk.dir(DIR),
        "write-00000000000000000003.tmp",
        &pattern(100, 1),
    );
    plant(
        &*disk.dir(&shard_of(&abc)),
        "incoming.tmp",
        &unhex(ABC_FILE_0_2),
    );

    // With the defaults it reads every blob, and goes on as 0.2 did.
    let mut store = open_on(&disk);
    check(&store, &disk, &held, "a store written by 0.2");
    let more = put(&mut store, b"more");
    held.insert(
        path_of(&more),
        Stored {
            blob: more,
            content: b"more".to_vec(),
        },
    );
    check(
        &store,
        &disk,
        &held,
        "a store written by 0.2, with a new blob",
    );
    drop(store);

    // Staging works beside its blobs.
    let mut store = open_on(&disk);
    let id = store.begin().expect("begin");
    store.write(id, b"staged").expect("write");
    let staged = store.finish_staged(id, Timestamp(10)).expect("stage");
    assert!(matches!(store.contains(&staged), Ok(true)));
    assert_eq!(store.sweep(Timestamp(11), 10).expect("sweep"), 1);
    assert_eq!(store.swept().expect("swept"), Timestamp(11));
    // The sweep recorded its time in a file of its own; otherwise the
    // disk holds the blobs and nothing else.
    disk.dir(DIR).remove("swept.time").expect("remove");
    check(
        &store,
        &disk,
        &held,
        "a store written by 0.2, after a sweep",
    );
    drop(store);

    // Under tenant keying its names reach nothing, for any tenant, and its
    // files stay.
    let keyed = BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new([1u8; 32]),
        },
        ..BlobConfig::default()
    };
    let store = FileBlobStore::open(disk.dir(DIR), keyed).expect("open");
    for stored in held.values() {
        for tenant in [&b""[..], b"tenant-a"] {
            assert!(matches!(
                store.contains_for(tenant, &stored.blob),
                Ok(false)
            ));
            assert!(matches!(
                store.read_for(tenant, &stored.blob, 0, &mut [0u8; 8]),
                Err(StoreError::NotFound)
            ));
        }
    }
    drop(store);
    let store = open_on(&disk);
    check(
        &store,
        &disk,
        &held,
        "a store written by 0.2, opened with tenant keying and again without",
    );
}

#[test]
fn out_of_space_on_temp_upload_refuses_with_full_without_stopping_store() {
    let disk = disk(347);
    let mut store = FileBlobStore::open(disk.dir(DIR), BlobConfig::default()).expect("open");

    let keep_bytes = b"keep-me-forever".to_vec();
    let keep = put(&mut store, &keep_bytes);

    let expiring_bytes = vec![0x5au8; 12_288];
    let id = store.begin().expect("begin expiring");
    store.write(id, &expiring_bytes).expect("write expiring");
    let expiring = store
        .finish_staged(id, Timestamp(10))
        .expect("stage expiring");

    let to_pin_bytes = vec![0x33u8; 128];
    let id = store.begin().expect("begin to_pin");
    store.write(id, &to_pin_bytes).expect("write to_pin");
    let to_pin = store
        .finish_staged(id, Timestamp(100))
        .expect("stage to_pin");

    // 1. Out-of-space during `write` aborts only that upload with StoreError::Full.
    disk.set_room(Some(100));
    let id = store.begin().expect("begin full write");
    let err = store
        .write(id, &vec![7u8; 4096])
        .expect_err("write must fail full");
    assert!(
        matches!(err, StoreError::Full(_)),
        "expected Full, got {err:?}"
    );
    assert!(
        !store.is_failed(),
        "StorageFull on temp write must not stop store"
    );
    assert!(
        !disk
            .dir(DIR)
            .list()
            .expect("list")
            .iter()
            .any(|n| n.starts_with("write-") && n.ends_with(".tmp")),
        "aborted full write must clean up its temp file"
    );

    // 2. Out-of-space during `finish` pre-sync CRC/header write returns StoreError::Full.
    let payload = vec![9u8; 1024];
    disk.set_room(Some(HEADER as u64 + payload.len() as u64));
    let id = store.begin().expect("begin full finish");
    store
        .write(id, &payload)
        .expect("content write fits exact room");
    let err = store
        .finish(id)
        .expect_err("finish CRC write must fail full");
    assert!(
        matches!(err, StoreError::Full(_)),
        "expected Full, got {err:?}"
    );
    assert!(
        !store.is_failed(),
        "StorageFull on pre-sync finish write must not stop store"
    );
    assert!(
        !disk
            .dir(DIR)
            .list()
            .expect("list")
            .iter()
            .any(|n| n.starts_with("write-") && n.ends_with(".tmp")),
        "aborted full finish must clean up its temp file"
    );

    // 3. Sweeping the expired staged blob frees space without reopening.
    disk.set_room(Some(100));
    assert_eq!(store.sweep(Timestamp(20), 10).expect("sweep"), 1);
    assert!(!store.is_failed());
    assert!(
        disk.room().expect("room") > 3000,
        "sweep should reclaim expired blob space"
    );

    // 4. Subsequent uploads, pin, and pin_for_key all succeed without reopening.
    let after_bytes = b"after-recovery".to_vec();
    let after = put(&mut store, &after_bytes);

    let for_key_bytes = b"pinned-with-key".to_vec();
    let id = store.begin().expect("begin for_key");
    store.write(id, &for_key_bytes).expect("write for_key");
    let for_key = store
        .finish_staged(id, Timestamp(200))
        .expect("stage for_key");

    let mut pins = Vec::new();
    store.pin(&[to_pin], &mut pins).expect("pin");
    store
        .pin_for_key(0, b"pk-1", &[for_key], &mut pins)
        .expect("pin_for_key");
    assert!(!store.is_failed());
    assert!(store.contains(&keep).expect("contains keep"));
    assert!(store.contains(&after).expect("contains after"));
    assert!(store.contains(&to_pin).expect("contains to_pin"));
    assert!(store.contains(&for_key).expect("contains for_key"));
    assert!(!store.contains(&expiring).expect("contains expiring"));
    assert_eq!(read_all(&store, &keep).expect("read keep"), keep_bytes);
    assert_eq!(read_all(&store, &after).expect("read after"), after_bytes);
}
