//! Views in the world: a projection of the ledger and the view store that
//! runs in production, fed from the log while the machine crashes, the
//! process restarts and the disk fails under the store, and held to what
//! the projection makes of the log.
//!
//! The first test runs the store as it is, for as many seeds as
//! `ZR_SIM_SEEDS` says if it is set. The next runs each seed twice and
//! expects the same. The others put a store in its place that says a batch
//! is committed before it is, or make a view lag while the log is released,
//! and expect the check to say so or the log to wait.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex};

use common::*;
use zero_rs_sim::{Followers, VIEW_DIR};
use zr_core::{
    App, CodecCtx, DecodeOutcome, Position, Projection, StoreError, Timestamp, ViewBatch, ViewRead,
    ViewStore,
};
use zr_engine::{EngineError, Follower, view_checkpoint, view_get, view_scan};
use zr_io::{Dir, DirLock, File, IoBuf, Pending, SimDisk};
use zr_store::dview::manifest::parse_manifest_name;
use zr_store::dview::run::parse_run_name;
use zr_store::dview::{DEFAULT_PACE, DiskViewConfig, DiskViewStore};
use zr_store::{FileViewStore, ViewConfig};
use zr_testkit::ledger::Fact;

const SEEDS: u64 = 48;
const STEPS: u64 = 300;

/// What the view keeps: the last movement of each account, every reminder
/// that is set, the last reminder of each account that came due, and the
/// size of its last padding. A reminder that comes due is removed, and one
/// that sets itself again comes back in the same record.
struct Accounts;

impl Projection<Ledger> for Accounts {
    fn name(&self) -> &str {
        "accounts"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        let account = String::from_utf8_lossy(key);
        match fact {
            Fact::Deposited(n) => out.put(format!("last/{account}"), format!("{lsn} +{n}")),
            Fact::Withdrawn(n) => out.put(format!("last/{account}"), format!("{lsn} -{n}")),
            Fact::ReminderSet { id, due, note } => out.put(
                format!("reminder/{id:06}"),
                format!("{account} {due} {}", String::from_utf8_lossy(note)),
            ),
            Fact::ReminderForgotten { id } => out.delete(format!("reminder/{id:06}")),
            Fact::Reminded { id, note } => {
                out.delete(format!("reminder/{id:06}"));
                out.put(
                    format!("reminded/{account}"),
                    format!("{lsn} {id} {}", String::from_utf8_lossy(note)),
                );
            }
            Fact::Padded(bytes) => out.put(
                format!("padded/{account}"),
                format!("{lsn} {}", bytes.len()),
            ),
        }
    }
}

/// Small limits, so that the store moves to a new generation often.
fn view_config() -> ViewConfig {
    ViewConfig {
        compact_min_bytes: 600,
        compact_ratio: 1,
        ..ViewConfig::default()
    }
}

/// Opens the store of the view in its directory.
type Open = fn(Arc<dyn Dir>) -> Result<Box<dyn ViewStore>, StoreError>;

fn honest(dir: Arc<dyn Dir>) -> Result<Box<dyn ViewStore>, StoreError> {
    Ok(Box::new(FileViewStore::open(dir, view_config())?))
}

fn followers(open: Open) -> Followers<Ledger> {
    Followers::new().view(|| Box::new(Accounts), open)
}

/// The configuration of a seed: a log with small segments that is released
/// behind the snapshots, and disks that keep, lose or tear what was not
/// synced.
fn cfg(seed: u64) -> SimConfig {
    let faults = match seed % 3 {
        0 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        },
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        },
        _ => Faults::default(),
    };
    SimConfig {
        seed,
        faults,
        segment_size: [4096, 8192][(seed / 3 % 2) as usize],
        snapshot_every: [6, 25][(seed / 6 % 2) as usize],
        release: true,
        ..SimConfig::default()
    }
}

/// The usual mix of faults, and syncs and writes of the view's store that
/// fail too.
fn plan() -> Plan {
    Plan {
        steps: STEPS,
        fail_follower_sync: (1, 20),
        fail_follower_write: (1, 30),
        ..Plan::default()
    }
}

/// The end of a run: nothing more is made to fail, a few more records are
/// written and the view catches up with them, and then the machine crashes.
fn finish(world: &mut World<Ledger>) -> Result<Checked, SimError> {
    let faults = sound_faults(world.disk().faults());
    world.disk().set_faults(faults);
    for dir in world.follower_dirs() {
        world.fail_next_syncs_in(&dir, 0);
        world.fail_next_writes_in(&dir, 0);
        world.disk().fail_next_dir_syncs_in(&dir, 0);
    }
    world.fail_next_syncs(0);
    world.fail_next_writes(0);
    world.snapshots().fail_next_saves(0);
    if !world.is_up() {
        world.restart()?;
    }
    if world.view(0).is_none() {
        world.reopen_view(0)?;
    }
    for account in ACCOUNTS {
        world.command(account, None, Command::Deposit(1));
    }
    world.settle();
    world.crash()?;
    world.settle();
    world.check()
}

/// Records in the log in which a reminder came due and set itself again:
/// the view removes a key and puts it back within one record.
fn again(world: &mut World<Ledger>) -> u64 {
    let records = world.records();
    let records = ok(world, records);
    let mut found = 0;
    for (lsn, payload) in records {
        let record = RecordView::parse(&payload).expect("a record the log holds parses");
        let cctx = CodecCtx::new(0, record.key, Position { partition: 0, lsn });
        let fact_count = record.fact_count();
        let facts: Vec<Fact> = record
            .facts()
            .enumerate()
            .map(|(idx, bytes)| {
                let fact_ctx = cctx.with_fact_position(idx as u32, fact_count);
                match Ledger
                    .decode_fact(bytes, &fact_ctx)
                    .expect("a fact the log holds decodes")
                {
                    DecodeOutcome::Value(fact) => fact,
                    _ => panic!("unexpected erased fact"),
                }
            })
            .collect();
        if let [Fact::Reminded { .. }, Fact::ReminderSet { .. }] = &facts[..] {
            found += 1;
        }
    }
    found
}

/// The positions of the records after `checkpoint` that have facts. The
/// view follower writes nothing for a record without any, so a view that
/// has caught up can have its checkpoint behind such records.
fn changing(world: &mut World<Ledger>, checkpoint: Lsn) -> Vec<Lsn> {
    let records = world.records();
    let records = ok(world, records);
    records
        .into_iter()
        .filter(|(lsn, payload)| {
            let record = RecordView::parse(payload).expect("a record the log holds parses");
            *lsn > checkpoint && record.facts().next().is_some()
        })
        .map(|(lsn, _)| lsn)
        .collect()
}

/// How many times the view's store moved to a new generation.
fn generation(world: &World<Ledger>) -> u64 {
    let names = world
        .disk()
        .dir(&format!("{VIEW_DIR}/0"))
        .list()
        .unwrap_or_default();
    names
        .iter()
        .filter_map(|name| {
            name.strip_prefix("view-")?
                .strip_suffix(".base")?
                .parse::<u64>()
                .ok()
        })
        .max()
        .unwrap_or(0)
}

#[test]
fn a_view_holds_what_its_projection_makes_of_the_log_whatever_the_disk_does() {
    let all = soak_seeds(31_000, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = ok_world(seed, honest);
        world.disk().set_faults(Faults {
            dir_sync_fail: (1, 25),
            crash_lose_dir: (1, 2),
            ..world.disk().faults()
        });
        let mut load = Load::new(Mix::all());
        let report = passed(drive(&mut world, &plan(), &mut load));
        let finished = finish(&mut world);
        let last = ok(&world, finished);
        let checkpoint = view_checkpoint(world.view(0).expect("the view runs"));
        let durable = world.engine().durable();
        let missed = changing(&mut world, checkpoint);
        if checkpoint > durable || !missed.is_empty() {
            fail(
                &world,
                format!(
                    "the view did not catch up: its checkpoint is {checkpoint}, the log is durable up to {durable}, and the records at {missed:?} after the checkpoint have facts"
                ),
            );
        }
        let stats = world.stats();
        [
            stats.crashes,
            stats.follower_errors,
            stats.held_back,
            report.checked.views + last.views,
            again(&mut world),
            generation(&world),
        ]
    });
    let [crashes, errors, held_back, views, again, generations] = total(&runs);
    println!(
        "{crashes} crashes, {errors} failed steps of the view, {held_back} releases held back by it, {views} views compared with the log, {again} reminders set again in the record that removed them, {generations} new generations of the store"
    );
    if one_seed() {
        return;
    }
    assert!(crashes >= 5 * count, "only {crashes} crashes");
    assert!(
        errors >= 2 * count,
        "only {errors} steps of the view failed"
    );
    assert!(
        held_back >= count,
        "the view held the release back only {held_back} times"
    );
    assert!(
        views >= 5 * count,
        "only {views} views were compared with the log"
    );
    assert!(
        again >= count / 4,
        "only {again} records removed a key and put it back"
    );
    assert!(
        generations >= count,
        "the store moved to a new generation only {generations} times"
    );
}

#[test]
fn the_same_seed_gives_the_same_run_and_the_same_view() {
    each(seeds(31_000, 8), |seed| {
        let one = || {
            let mut world = ok_world(seed, honest);
            world.disk().set_faults(Faults {
                dir_sync_fail: (1, 25),
                crash_lose_dir: (1, 2),
                ..world.disk().faults()
            });
            let mut load = Load::new(Mix::all());
            let report = passed(drive(&mut world, &plan(), &mut load));
            let mut entries = Vec::new();
            let view = world.view(0).expect("the view runs");
            view_scan(view, b"", &mut |key, value| {
                entries.push((key.to_vec(), value.to_vec()));
                true
            })
            .expect("the view reads");
            (report, entries)
        };
        let (first, first_view) = one();
        let (again, again_view) = one();
        if let Some(line) = first
            .transcript
            .iter()
            .zip(&again.transcript)
            .position(|(a, b)| a != b)
        {
            panic!(
                "seed {seed}: two runs differ at line {line} of the transcript:\n  first: {}\n  again: {}",
                first.transcript[line], again.transcript[line]
            );
        }
        assert_eq!(
            first.transcript.len(),
            again.transcript.len(),
            "seed {seed}"
        );
        assert_eq!(first.stats, again.stats, "seed {seed}");
        assert_eq!(first.disk, again.disk, "seed {seed}");
        assert_eq!(first.checked, again.checked, "seed {seed}");
        assert!(!first_view.is_empty(), "seed {seed}: the view is empty");
        assert_eq!(first_view, again_view, "seed {seed}: the views differ");
    });
}

fn ok_world(seed: u64, open: Open) -> World<Ledger> {
    match World::with_followers(Ledger, cfg(seed), followers(open)) {
        Ok(world) => world,
        Err(e) => panic!("seed {seed}: the world could not be made: {e}"),
    }
}

/// A view store that says a batch is committed before it is: it keeps each
/// batch in memory and hands it to the store on the disk only with the next
/// one. Until a restart, what it reads back is what it said it committed.
struct Hasty<S: ViewStore> {
    inner: S,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: Lsn,
    held: Option<(ViewBatch, Lsn)>,
    commits: u64,
}

impl<S: ViewStore + 'static> Hasty<S> {
    fn wrap(inner: S) -> Result<Box<dyn ViewStore>, StoreError> {
        let mut entries = BTreeMap::new();
        inner.scan(b"", &mut |key, value| {
            entries.insert(key.to_vec(), value.to_vec());
            true
        })?;
        Ok(Box::new(Hasty {
            checkpoint: inner.checkpoint(),
            inner,
            entries,
            held: None,
            commits: 0,
        }))
    }
}

impl Hasty<FileViewStore> {
    fn open(dir: Arc<dyn Dir>) -> Result<Box<dyn ViewStore>, StoreError> {
        Hasty::wrap(FileViewStore::open(dir, view_config())?)
    }
}

impl<S: ViewStore> ViewStore for Hasty<S> {
    fn checkpoint(&self) -> Lsn {
        self.checkpoint
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        if let Some((held, at)) = self.held.take() {
            self.inner.commit(&held, at)?;
        }
        for (key, value) in &batch.puts {
            self.entries.insert(key.clone(), value.clone());
        }
        for key in &batch.deletes {
            self.entries.remove(key);
        }
        self.checkpoint = checkpoint;
        self.held = Some((batch.clone(), checkpoint));
        self.commits += 1;
        Ok(())
    }

    fn commit_count(&self) -> Option<u64> {
        Some(self.commits)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.entries.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        for (key, value) in &self.entries {
            if key.starts_with(prefix) && !visit(key, value) {
                break;
            }
        }
        Ok(())
    }

    fn step(&mut self) -> Result<u64, StoreError> {
        self.inner.step()
    }
}

#[test]
fn the_run_that_passes_with_the_real_store_fails_at_every_seed_with_one_that_lies() {
    // The same seeds, configuration, plan and load as the test at the top.
    let runs = each(seeds(31_000, SEEDS), |seed| {
        let mut world = ok_world(seed, Hasty::<FileViewStore>::open);
        let mut load = Load::new(Mix::all());
        let error = match drive(&mut world, &plan(), &mut load) {
            Err(failure) => failure.error,
            Ok(_) => match finish(&mut world) {
                Err(e) => e,
                Ok(_) => fail(
                    &world,
                    "the run passed with a view store that says a batch is committed before it is",
                ),
            },
        };
        if !error.breaks(Rule::View) {
            fail(
                &world,
                format!("the run failed for another reason: {error}"),
            );
        }
        u64::from(error.violations().iter().all(|v| v.rule == Rule::View))
    });
    let only_view = runs.iter().sum::<u64>();
    println!(
        "of {} seeds, {only_view} broke no rule but the view's",
        runs.len()
    );
}

#[test]
fn the_log_is_kept_for_a_view_that_lags_behind_the_snapshots() {
    let cfg = SimConfig {
        seed: 3,
        segment_size: 4096,
        snapshot_every: 4,
        release: true,
        ..SimConfig::default()
    };
    let mut world = World::with_followers(Ledger, cfg, followers(honest)).unwrap();
    let pad = |world: &mut World<Ledger>, n: usize| {
        for i in 0..n {
            world.command(ACCOUNTS[i % ACCOUNTS.len()], None, Command::Pad(1_500));
            world.settle();
        }
    };
    pad(&mut world, 12);
    let caught_up = view_checkpoint(world.view(0).unwrap());
    assert_eq!(caught_up, world.engine().durable());

    // The view's store fails and stops until the next recovery, while the
    // replica goes on saving snapshots.
    world.fail_next_syncs_in(&format!("{VIEW_DIR}/0"), 1);
    pad(&mut world, 30);
    let checkpoint = view_checkpoint(world.view(0).unwrap());
    let covered = world.replica().unwrap().settled();
    assert_eq!(checkpoint, caught_up, "the view stopped where it was");
    assert!(
        covered.0 > checkpoint.0 + 10,
        "the snapshots cover {covered}, well past the view at {checkpoint}"
    );
    let first = world.first_held().unwrap();
    assert!(
        first <= checkpoint.next(),
        "the log holds from {first}, and the view needs {} next",
        checkpoint.next()
    );
    assert!(world.stats().held_back > 0);
    check(&mut world);

    // After a restart the view goes on from where it was, and catches up.
    restart(&mut world);
    world.settle();
    let checked = check(&mut world);
    assert_eq!(checked.views, 1);
    assert_eq!(
        view_checkpoint(world.view(0).unwrap()),
        world.engine().durable()
    );
    // Once it has, the log is released past where it was.
    pad(&mut world, 12);
    assert!(world.first_held().unwrap() > checkpoint.next());
    check(&mut world);
}

/// Counts the facts of each account under `count/<account>`, reading the
/// count through the view as it projects. A memo is a deposit and a
/// padding, two facts of one record, so the second changes the key the
/// first did and reads what the first put.
struct Counts;

/// A view with nothing in it.
struct Nothing;

impl ViewRead for Nothing {
    fn get(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(None)
    }
}

impl Projection<Ledger> for Counts {
    fn name(&self) -> &str {
        "counts"
    }

    /// Without its view, every count starts again from nothing.
    fn project(&mut self, lsn: Lsn, at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        let _ = self.project_read(&Nothing, lsn, at, key, fact, out);
    }

    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        _lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        _fact: &Fact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        let key = format!("count/{}", String::from_utf8_lossy(key));
        let now = match view.get(key.as_bytes())? {
            Some(value) => String::from_utf8_lossy(&value)
                .parse::<u64>()
                .expect("a count is a number"),
            None => 0,
        };
        out.put(key, (now + 1).to_string());
        Ok(())
    }
}

#[test]
fn a_projection_that_reads_its_view_is_replayed_by_the_check_as_the_engine_projects_it() {
    each(seeds(33_000, 4), |seed| {
        let followers = Followers::new().view(|| Box::new(Counts), honest);
        let mut world = match World::with_followers(Ledger, cfg(seed), followers) {
            Ok(world) => world,
            Err(e) => panic!("seed {seed}: the world could not be made: {e}"),
        };
        // Each settle lets the view take a step over several records, each
        // with two facts of one account.
        for round in 0..3u8 {
            for account in ACCOUNTS {
                world.command(account, None, Command::Memo(vec![round; 8]));
            }
            world.settle();
        }
        let checked = world.check();
        let checked = ok(&world, checked);
        assert_eq!(checked.views, 1, "seed {seed}: the view was compared");
        let view = world.view(0).expect("the view runs");
        for account in ACCOUNTS {
            let key = format!("count/{}", String::from_utf8_lossy(account));
            assert_eq!(
                view_get(view, key.as_bytes()).expect("the view reads"),
                Some(b"6".to_vec()),
                "seed {seed}: {key}"
            );
        }
    });
}

// ---- disk-backed view store tests

/// Small disk-view settings so flushes, manifest advances, leveled merges,
/// cache evictions, open-file evictions, and journal rolls occur within a few
/// commits.
fn small_disk_config(seed: u64, projection: &str) -> DiskViewConfig {
    DiskViewConfig {
        partition: 0,
        projection: projection.into(),
        app_version: "1".into(),
        cluster: 0,
        reads_only_through_step: true,
        journal_secret: seed ^ 0x7669_6577_7365_6372,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * 4096,
        scan_page_bytes: 128,
        table_bytes: 1 << 10,
        block_bytes: 4096,
        run_bytes: 16 << 10,
        filter_bits: 10,
        filter_key: *b"sim-view-filter!",
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        pace: DEFAULT_PACE,
        step_bytes: 4096,
        step_cap_bytes: 24 << 10,
        cache_bytes: 32 << 10,
        open_files: 4,
        ..DiskViewConfig::default()
    }
}

fn disk_followers(seed: u64) -> Followers<Ledger> {
    Followers::new().disk_view(|| Box::new(Accounts), small_disk_config(seed, "accounts"))
}

fn ok_disk_world(seed: u64, followers: Followers<Ledger>) -> World<Ledger> {
    match World::with_followers(Ledger, cfg(seed), followers) {
        Ok(world) => world,
        Err(e) => panic!("seed {seed}: the world could not be made: {e}"),
    }
}

/// Fault settings with every non-corrupting fault of the simulated disk turned
/// on at once, layered over `base`.
fn all_non_corrupting_faults(base: Faults) -> Faults {
    Faults {
        dir_sync_fail: (1, 25),
        create_fail: (1, 30),
        rename_fail: (1, 16),
        remove_fail: (1, 25),
        set_len_fail: (1, 16),
        full: (1, 150),
        read_fail: (1, 30),
        short_read: (1, 8),
        crash_keep_cache: (1, 4),
        crash_scramble: (1, 2),
        crash_tear_block: (1, 4),
        crash_lose_dir: (1, 2),
        stall: (1, 20),
        stall_for: (1_000_000, 500_000_000),
        hang: (1, 80),
        ..base
    }
}

/// Fault settings with chance failures switched off so recovery, final
/// settlement, and catch-up finish cleanly.
fn sound_faults(base: Faults) -> Faults {
    Faults {
        dir_sync_fail: (0, 1),
        create_fail: (0, 1),
        rename_fail: (0, 1),
        remove_fail: (0, 1),
        set_len_fail: (0, 1),
        full: (0, 1),
        read_fail: (0, 1),
        short_read: (0, 1),
        hang: (0, 1),
        rot: (0, 1),
        lost_write: (0, 1),
        misdirected_write: (0, 1),
        ..base
    }
}

/// Drives [`Load`] while also aiming sync and write failures into each disk
/// view's `journal/` subdirectory and reopening views at random points.
struct DiskViewLoad {
    inner: Load,
    views: usize,
    reopen_chance: (u64, u64),
    journal_sync_fail: (u64, u64),
    journal_write_fail: (u64, u64),
    allow_damage_reopen: bool,
    reopens: u64,
}

impl DiskViewLoad {
    fn new(
        views: usize,
        reopen_chance: (u64, u64),
        journal_sync_fail: (u64, u64),
        journal_write_fail: (u64, u64),
    ) -> DiskViewLoad {
        DiskViewLoad {
            inner: Load::new(Mix::all()),
            views,
            reopen_chance,
            journal_sync_fail,
            journal_write_fail,
            allow_damage_reopen: false,
            reopens: 0,
        }
    }
}

impl Workload<Ledger> for DiskViewLoad {
    fn step(&mut self, world: &mut World<Ledger>, rng: &mut Rng, step: u64) {
        self.inner.step(world, rng, step);
        for i in 0..self.views {
            let need_reopen = world.view(i).is_none();
            let roll_reopen =
                self.reopen_chance.0 > 0 && rng.chance(self.reopen_chance.0, self.reopen_chance.1);
            if need_reopen || roll_reopen {
                match world.reopen_view(i) {
                    Ok(true) => self.reopens += 1,
                    Ok(false) => {}
                    Err(e) if e.is_io() => {}
                    Err(e) if self.allow_damage_reopen && e.is_damage() => {}
                    Err(e) => fail(world, format!("reopen view {i} failed unexpectedly: {e}")),
                }
            }
            if self.journal_sync_fail.0 > 0
                && rng.chance(self.journal_sync_fail.0, self.journal_sync_fail.1)
            {
                world.fail_next_syncs_in(&format!("{VIEW_DIR}/{i}/journal"), 1);
            }
            if self.journal_write_fail.0 > 0
                && rng.chance(self.journal_write_fail.0, self.journal_write_fail.1)
            {
                world.fail_next_writes_in(&format!("{VIEW_DIR}/{i}/journal"), 1);
            }
        }
    }

    fn outcome(&mut self, token: u64, outcome: &Outcome<Ledger>) {
        self.inner.outcome(token, outcome);
    }

    fn recovered(&mut self, world: &mut World<Ledger>) {
        self.inner.recovered(world);
    }
}

/// Clears aimed failures on every follower directory and its `journal/`
/// subdirectory, restores a sound disk, writes a final deposit per account,
/// crashes, settles, and runs the world check.
fn finish_disk(world: &mut World<Ledger>, views: usize) -> Result<Checked, SimError> {
    let faults = sound_faults(world.disk().faults());
    world.disk().set_faults(faults);
    world.disk().set_room(None);
    for dir in world.follower_dirs() {
        world.fail_next_syncs_in(&dir, 0);
        world.fail_next_writes_in(&dir, 0);
        let journal = format!("{dir}/journal");
        world.fail_next_syncs_in(&journal, 0);
        world.fail_next_writes_in(&journal, 0);
    }
    world.fail_next_syncs(0);
    world.fail_next_writes(0);
    world.snapshots().fail_next_saves(0);
    if !world.is_up() {
        world.restart()?;
    }
    for i in 0..views {
        if world.view(i).is_none() {
            world.reopen_view(i)?;
        }
    }
    for account in ACCOUNTS {
        world.command(account, None, Command::Deposit(1));
    }
    world.settle();
    world.crash()?;
    world.settle();
    world.check()
}

/// Highest manifest generation present in `dir`, or `0` if none.
fn manifest_generation(disk: &SimDisk, dir: &str) -> u64 {
    disk.undisturbed(|| {
        disk.dir(dir)
            .list()
            .unwrap_or_default()
            .iter()
            .filter_map(|name| parse_manifest_name(name))
            .max()
            .unwrap_or(0)
    })
}

/// Reads every file in `path` and its `journal/` subdirectory into a sorted map
/// keyed by relative path, holding off disk faults while inspecting.
fn snapshot_view_dir(disk: &SimDisk, path: &str) -> BTreeMap<String, Vec<u8>> {
    disk.undisturbed(|| {
        let mut out = BTreeMap::new();
        for name in disk.dir(path).list().expect("view directory lists") {
            let bytes = disk
                .read_file(path, &name)
                .unwrap_or_else(|| panic!("listed file {path}/{name} is readable"));
            out.insert(name, bytes);
        }
        let journal = format!("{path}/journal");
        if disk.is_dir(&journal) {
            for name in disk.dir(&journal).list().expect("journal directory lists") {
                let bytes = disk
                    .read_file(&journal, &name)
                    .unwrap_or_else(|| panic!("listed file {journal}/{name} is readable"));
                out.insert(format!("journal/{name}"), bytes);
            }
        }
        out
    })
}

/// Asserts two directory snapshots have identical file names and identical
/// bytes in every file, pointing to the first difference if they diverge.
#[track_caller]
fn assert_same_dir_bytes(
    seed: u64,
    what: &str,
    first: &BTreeMap<String, Vec<u8>>,
    again: &BTreeMap<String, Vec<u8>>,
) {
    let first_names: Vec<&str> = first.keys().map(String::as_str).collect();
    let again_names: Vec<&str> = again.keys().map(String::as_str).collect();
    assert_eq!(
        first_names, again_names,
        "seed {seed}: {what}: file lists differ"
    );
    for (name, a) in first {
        let b = &again[name];
        if a != b {
            let offset = a
                .iter()
                .zip(b)
                .position(|(x, y)| x != y)
                .unwrap_or_else(|| a.len().min(b.len()));
            panic!(
                "seed {seed}: {what}: file {name} differs at byte {offset} (len {} vs {})",
                a.len(),
                b.len()
            );
        }
    }
}

/// Whether `error` holds only last-record tail-truncation violations permitted
/// after post-sync media damage (never a wrong projected value, early ack, or
/// invented record).
fn is_tail_truncation_only(error: &SimError) -> bool {
    let vs = error.violations();
    !vs.is_empty()
        && vs.iter().all(|v| match v.rule {
            Rule::Lost => true,
            Rule::View => {
                !v.detail
                    .contains("is not what its projection makes of the log up to there")
                    && (v.detail.contains("had committed up to position")
                        || v.detail.contains("needs position"))
            }
            _ => false,
        })
}

/// Replays `Accounts` over `records` up to `checkpoint` without touching the
/// view store or mutating its block cache.
fn replay_accounts(records: &[(Lsn, Vec<u8>)], checkpoint: Lsn) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut projection = Accounts;
    let mut view = BTreeMap::new();
    let mut batch = ViewBatch::new();
    for (lsn, payload) in records {
        if *lsn > checkpoint {
            break;
        }
        let record = RecordView::parse(payload).expect("record parses");
        let cctx = CodecCtx::new(
            0,
            record.key,
            Position {
                partition: 0,
                lsn: *lsn,
            },
        );
        let fact_count = record.fact_count();
        for (idx, bytes) in record.facts().enumerate() {
            let fact_ctx = cctx.with_fact_position(idx as u32, fact_count);
            let DecodeOutcome::Value(fact) =
                Ledger.decode_fact(bytes, &fact_ctx).expect("fact decodes")
            else {
                panic!("unexpected erased fact");
            };
            batch.clear();
            projection.project(*lsn, record.at, record.key, &fact, &mut batch);
            for (k, v) in batch.puts.drain(..) {
                view.insert(k, v);
            }
            for k in batch.deletes.drain(..) {
                view.remove(&k);
            }
        }
    }
    view
}

#[test]
fn a_disk_view_holds_what_its_projection_makes_of_the_log_whatever_the_disk_does() {
    let all = soak_seeds(31_000, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = ok_disk_world(seed, disk_followers(seed));
        let mut load = DiskViewLoad::new(1, (1, 25), (1, 20), (1, 30));
        let report = passed(drive(&mut world, &plan(), &mut load));
        let finished = finish_disk(&mut world, 1);
        let last = ok(&world, finished);
        let view_dir = format!("{VIEW_DIR}/0");
        let cfg = small_disk_config(seed, "accounts");
        assert_eq!(
            DiskViewStore::damage_at(&*world.disk().dir(&view_dir), &cfg).expect("damage_at"),
            None,
            "seed {seed}: unexpected damage mark without media damage"
        );
        let checkpoint = view_checkpoint(world.view(0).expect("the view runs"));
        let durable = world.engine().durable();
        let missed = changing(&mut world, checkpoint);
        if checkpoint > durable || !missed.is_empty() {
            fail(
                &world,
                format!(
                    "the disk view did not catch up: checkpoint is {checkpoint}, log durable is {durable}, missed {missed:?}"
                ),
            );
        }
        let stats = world.stats();
        let manifest_advances = manifest_generation(world.disk(), &view_dir).saturating_sub(1);
        [
            stats.crashes,
            stats.follower_errors,
            stats.held_back,
            report.checked.views + last.views,
            again(&mut world),
            manifest_advances,
            load.reopens,
        ]
    });
    let [
        crashes,
        errors,
        held_back,
        views,
        again,
        manifest_advances,
        reopens,
    ] = total(&runs);
    println!(
        "disk view: {crashes} crashes, {errors} failed steps, {held_back} releases held back, {views} views compared, {again} reminders re-set in same record, {manifest_advances} manifest advances, {reopens} live reopens"
    );
    if one_seed() {
        return;
    }
    assert!(crashes >= 5 * count, "only {crashes} crashes");
    assert!(
        errors >= 2 * count,
        "only {errors} steps of the disk view failed"
    );
    assert!(
        held_back >= count,
        "the disk view held the release back only {held_back} times"
    );
    assert!(
        views >= 5 * count,
        "only {views} disk views were compared with the log"
    );
    assert!(
        again >= count / 4,
        "only {again} records removed a key and put it back"
    );
    assert!(
        manifest_advances >= count,
        "the disk view advanced its manifest only {manifest_advances} times"
    );
    assert!(
        reopens >= count,
        "the disk view reopened live only {reopens} times"
    );
}

#[test]
fn a_disk_view_in_the_world_keeps_its_rule_under_every_fault_and_random_reopens() {
    let all = soak_seeds(34_000, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let followers = Followers::new()
            .disk_view(|| Box::new(Accounts), small_disk_config(seed, "accounts"))
            .disk_view(|| Box::new(Counts), small_disk_config(seed, "counts"));
        let mut world = ok_disk_world(seed, followers);
        let faults = all_non_corrupting_faults(world.disk().faults());
        world.disk().set_faults(faults);
        let mut load = DiskViewLoad::new(2, (1, 20), (1, 30), (1, 45));
        let report = passed(drive(&mut world, &plan(), &mut load));
        let finished = finish_disk(&mut world, 2);
        let last = ok(&world, finished);
        let durable = world.engine().durable();
        for (i, name) in [(0, "accounts"), (1, "counts")] {
            let dir = format!("{VIEW_DIR}/{i}");
            let view_cfg = small_disk_config(seed, name);
            assert_eq!(
                DiskViewStore::damage_at(&*world.disk().dir(&dir), &view_cfg).expect("damage_at"),
                None,
                "seed {seed}: view {i} marked damaged with no media damage"
            );
            let cp = view_checkpoint(world.view(i).expect("view runs"));
            let missed = changing(&mut world, cp);
            if cp > durable || !missed.is_empty() {
                fail(
                    &world,
                    format!(
                        "view {i} did not catch up: checkpoint {cp}, durable {durable}, missed {missed:?}"
                    ),
                );
            }
        }
        let disk = world.disk().stats();
        let advances = manifest_generation(world.disk(), &format!("{VIEW_DIR}/0"))
            .saturating_sub(1)
            + manifest_generation(world.disk(), &format!("{VIEW_DIR}/1")).saturating_sub(1);
        [
            report.checked.views + last.views,
            advances,
            load.reopens,
            disk.process_crashes,
            disk.failed_dir_syncs,
            disk.failed_creates + disk.failed_renames + disk.failed_removes + disk.failed_set_lens,
            disk.no_room,
            disk.failed_reads,
            disk.short_reads,
            disk.scrambled_sectors,
            disk.torn_blocks,
            disk.stalls,
            disk.hung_write_syncs,
        ]
    });
    let [
        views,
        advances,
        reopens,
        process_crashes,
        dir_syncs,
        calls,
        no_room,
        failed_reads,
        short_reads,
        scrambled,
        torn_blocks,
        stalls,
        hung,
    ] = total(&runs);
    println!(
        "disk view every-fault ({count} seeds): {views} checks, {advances} manifest advances, {reopens} reopens, {process_crashes} process crashes, {dir_syncs} dir sync fails, {calls} meta fails, {no_room} full, {failed_reads} read fails, {short_reads} short reads, {scrambled} scrambled, {torn_blocks} torn blocks, {stalls} stalls, {hung} hangs"
    );
    if one_seed() {
        return;
    }
    for (what, n) in [
        ("live view reopens", reopens),
        ("process crashes", process_crashes),
        ("failed directory syncs", dir_syncs),
        ("failed creations, renames, removals and resizes", calls),
        ("full-disk calls", no_room),
        ("failed reads", failed_reads),
        ("short reads", short_reads),
        ("scrambled sectors", scrambled),
        ("torn 4 KiB blocks", torn_blocks),
        ("stalled calls", stalls),
        ("hanging write-and-syncs", hung),
    ] {
        assert!(n > 0, "no {what} in {count} seeds");
    }
    assert!(
        advances >= count,
        "only {advances} manifest advances across {count} seeds"
    );
    assert!(
        views >= 10 * count,
        "only {views} view checks across {count} seeds"
    );
}

#[test]
fn a_disk_view_under_corrupting_faults_reports_damage_and_never_serves_wrong_values() {
    // Part A: targeted corruption of a finalized run block and of a manifest in
    // World::with_followers writes the damage mark and keeps refusing across restart.
    let view_dir = format!("{VIEW_DIR}/0");
    for corrupt_manifest in [false, true] {
        let seed = 35_900 + u64::from(corrupt_manifest);
        let view_cfg = small_disk_config(seed, "accounts");
        let mut world = ok_disk_world(seed, disk_followers(seed));
        for round in 0..8u64 {
            for (idx, account) in ACCOUNTS.iter().enumerate() {
                world.command(account, None, Command::Deposit(round * 10 + idx as u64 + 1));
            }
            world.settle();
        }
        check(&mut world);
        let recovered = world.crash_and(|disk| {
            let names = disk.dir(&view_dir).list().expect("view dir lists");
            if corrupt_manifest {
                let gen_num = names
                    .iter()
                    .filter_map(|n| parse_manifest_name(n))
                    .max()
                    .expect("manifest exists");
                let name = format!("MANIFEST-{gen_num:020}");
                assert!(disk.corrupt(&view_dir, &name, 0, 0x01), "corrupt {name}");
            } else {
                let mut runs: Vec<String> = names
                    .into_iter()
                    .filter(|n| parse_run_name(n).is_some())
                    .collect();
                runs.sort();
                let target = runs.first().expect("at least one finalized run exists");
                let bytes = disk.read_file(&view_dir, target).expect("run readable");
                assert!(bytes.len() >= 4 * 4096, "run shorter than 4 units");
                assert!(
                    disk.corrupt(&view_dir, target, 4096, 0x01),
                    "corrupt {target} data block"
                );
            }
        });
        ok(&world, recovered);
        let view = world.view(0).expect("marked view opens in refusing state");
        let scan_err =
            view_scan(view, b"", &mut |_, _| true).expect_err("corrupt disk view must refuse scan");
        let StoreError::Corrupt(msg) = scan_err else {
            panic!("expected Corrupt from scan, got {scan_err:?}");
        };
        let mark = DiskViewStore::damage_at(&*world.disk().dir(&view_dir), &view_cfg)
            .expect("damage_at")
            .expect("damage mark written");
        assert_eq!(msg, mark, "scan error text must match durable mark");
        let get_err = view_get(view, b"last/alice").expect_err("marked view must refuse get");
        assert!(
            matches!(get_err, StoreError::Corrupt(ref m) if m == &mark),
            "expected Corrupt matching mark on get, got {get_err:?}"
        );
        // Restart keeps the view refusing with the exact same durable mark.
        let restarted = world.restart();
        ok(&world, restarted);
        let view_after = world.view(0).expect("restarted marked view opens refusing");
        let scan_after = view_scan(view_after, b"", &mut |_, _| true)
            .expect_err("restarted marked view refuses scan");
        assert!(
            matches!(scan_after, StoreError::Corrupt(ref m) if m == &mark),
            "expected same mark after restart, got {scan_after:?}"
        );
    }

    // Part B: seeded rot, lost_write, and misdirected_write combined with
    // non-corrupting faults and random reopens.
    let all = soak_seeds(35_000, 24);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = ok_disk_world(seed, disk_followers(seed));
        let faults = Faults {
            rot: (1, 180),
            lost_write: (1, 100),
            misdirected_write: (1, 100),
            crash_scramble: (1, 2),
            crash_tear_block: (1, 6),
            crash_keep_cache: (1, 4),
            crash_lose_dir: (1, 2),
            dir_sync_fail: (1, 40),
            read_fail: (1, 40),
            short_read: (1, 8),
            full: (1, 200),
            ..world.disk().faults()
        };
        world.disk().set_faults(faults);
        let mut load = DiskViewLoad::new(1, (1, 25), (1, 40), (1, 60));
        load.allow_damage_reopen = true;
        let outcome = drive(&mut world, &plan(), &mut load);
        let disk = world.disk().stats();
        let media = disk.rotted_bits + disk.lost_writes + disk.misdirected_writes;
        let (kept, halted, tail_cut) = match outcome {
            Ok(_) => (1, 0, 0),
            Err(failure) if failure.error.is_damage() && media > 0 => {
                if let SimError::Follower {
                    name,
                    error: EngineError::Store(StoreError::Corrupt(msg)),
                } = &failure.error
                    && name == "view 0"
                {
                    let view_cfg = small_disk_config(seed, "accounts");
                    let disk_ref = world.disk().clone();
                    let mark = disk_ref.undisturbed(|| {
                        DiskViewStore::damage_at(&*disk_ref.dir(&view_dir), &view_cfg)
                    });
                    if let Ok(Some(mark)) = mark {
                        if msg.contains("it could not be recorded") {
                            let same_place = msg.split(';').next() == mark.split(';').next();
                            assert!(
                                same_place || mark.contains("was cut short while it was written"),
                                "seed {seed}: disk mark {mark:?} disagrees with unrecorded error {msg:?}"
                            );
                        } else if !mark.contains(
                            "file DAMAGE of the view's directory is a mark that was cut short",
                        ) {
                            assert_eq!(msg, &mark, "seed {seed}: mark text mismatch");
                        }
                        let calm = sound_faults(world.disk().faults());
                        world.disk().set_faults(calm);
                        world.disk().set_room(None);
                        world.fail_next_syncs(0);
                        world.fail_next_writes(0);
                        if world.is_up() && world.reopen_view(0).is_ok() {
                            let view = world.view(0).expect("marked view reopens refusing");
                            let err = view_get(view, b"last/alice")
                                .expect_err("reopened marked view refuses get");
                            assert!(
                                matches!(err, StoreError::Corrupt(ref m) if m == &mark),
                                "seed {seed}: unexpected error after reopen: {err:?}"
                            );
                        }
                    }
                }
                (0, 1, 0)
            }
            Err(failure) if media > 0 && is_tail_truncation_only(&failure.error) => (0, 0, 1),
            Err(failure) => return Err(failed(failure)),
        };
        Ok([
            kept,
            halted,
            tail_cut,
            disk.rotted_bits,
            disk.lost_writes + disk.misdirected_writes,
        ])
    });
    let runs = all_passed(runs);
    let [kept, halted, tail_cut, rotted, lied] = total(&runs);
    println!(
        "disk view corrupting faults ({count} seeds): {kept} kept, {halted} halted on damage, {tail_cut} unvouched tail cuts; {rotted} rotted bits, {lied} lost/misdirected writes"
    );
    if one_seed() {
        return;
    }
    assert!(rotted > 0, "no rotted bits in {count} seeds");
    assert!(lied > 0, "no lost or misdirected writes in {count} seeds");
    assert!(
        halted > 0,
        "no seed halted with reported damage across {count} seeds"
    );
}

#[test]
fn the_same_seed_gives_the_same_run_view_and_directory_bytes_on_disk() {
    let view_dir = format!("{VIEW_DIR}/0");
    each(seeds(31_000, 8), |seed| {
        let one = || {
            let mut world = ok_disk_world(seed, disk_followers(seed));
            let faults = all_non_corrupting_faults(world.disk().faults());
            world.disk().set_faults(faults);
            let mut load = DiskViewLoad::new(1, (1, 20), (1, 25), (1, 35));
            let report = passed(drive(&mut world, &plan(), &mut load));
            world.fail_next_syncs(0);
            world.fail_next_writes(0);
            for dir in world.follower_dirs() {
                world.fail_next_syncs_in(&dir, 0);
                world.fail_next_writes_in(&dir, 0);
                world.fail_next_syncs_in(&format!("{dir}/journal"), 0);
                world.fail_next_writes_in(&format!("{dir}/journal"), 0);
            }
            if world.view(0).is_none() {
                world
                    .reopen_view(0)
                    .expect("disk view reopens on sound disk");
            }
            let mut entries = Vec::new();
            let view = world.view(0).expect("the view runs");
            view_scan(view, b"", &mut |key, value| {
                entries.push((key.to_vec(), value.to_vec()));
                true
            })
            .expect("the disk view scans");
            let files = snapshot_view_dir(world.disk(), &view_dir);
            (report, entries, files)
        };
        let (first, first_view, first_files) = one();
        let (again, again_view, again_files) = one();
        if let Some(line) = first
            .transcript
            .iter()
            .zip(&again.transcript)
            .position(|(a, b)| a != b)
        {
            panic!(
                "seed {seed}: two runs differ at line {line} of the transcript:\n  first: {}\n  again: {}",
                first.transcript[line], again.transcript[line]
            );
        }
        assert_eq!(
            first.transcript.len(),
            again.transcript.len(),
            "seed {seed}"
        );
        assert_eq!(first.stats, again.stats, "seed {seed}");
        assert_eq!(first.disk, again.disk, "seed {seed}");
        assert_eq!(first.checked, again.checked, "seed {seed}");
        assert!(!first_view.is_empty(), "seed {seed}: the view is empty");
        assert_eq!(first_view, again_view, "seed {seed}: the views differ");
        assert!(
            first_files
                .keys()
                .filter_map(|n| parse_manifest_name(n))
                .any(|g| g >= 2),
            "seed {seed}: expected flushed manifest generation >= 2 in {:?}",
            first_files.keys().collect::<Vec<_>>()
        );
        assert!(
            first_files.keys().any(|n| parse_run_name(n).is_some()),
            "seed {seed}: expected at least one finalized run file"
        );
        assert!(
            first_files
                .keys()
                .any(|n| n.starts_with("journal/") && n.ends_with(".jseg")),
            "seed {seed}: expected at least one journal segment file"
        );
        assert_same_dir_bytes(seed, "view directory", &first_files, &again_files);
    });

    // Damage marks written through the world's simulated clock are also
    // byte-for-byte identical across identical runs.
    let damaged_once = || {
        let seed = 31_999;
        let mut world = ok_disk_world(seed, disk_followers(seed));
        for round in 0..6u64 {
            for account in ACCOUNTS {
                world.command(account, None, Command::Deposit(round + 1));
            }
            world.settle();
        }
        let recovered = world.crash_and(|disk| {
            let mut runs: Vec<String> = disk
                .dir(&view_dir)
                .list()
                .expect("list")
                .into_iter()
                .filter(|n| parse_run_name(n).is_some())
                .collect();
            runs.sort();
            let first_run = runs.first().expect("run exists");
            assert!(disk.corrupt(&view_dir, first_run, 4096, 0x80));
        });
        ok(&world, recovered);
        let view = world.view(0).expect("view open");
        assert!(matches!(
            view_scan(view, b"", &mut |_, _| true),
            Err(StoreError::Corrupt(_))
        ));
        snapshot_view_dir(world.disk(), &view_dir)
    };
    let a = damaged_once();
    let b = damaged_once();
    assert!(a.contains_key("DAMAGE"), "expected DAMAGE file in snapshot");
    assert_same_dir_bytes(31_999, "damaged view directory", &a, &b);
}

#[test]
fn the_run_that_passes_with_the_disk_store_fails_at_every_seed_with_one_that_lies() {
    let runs = each(seeds(31_000, SEEDS), |seed| {
        let view_cfg = small_disk_config(seed, "accounts");
        let followers = Followers::new().view_with_clock(
            || Box::new(Accounts),
            move |dir, clock| {
                Hasty::wrap(DiskViewStore::open_runs_with_clock(
                    dir,
                    view_cfg.clone(),
                    clock,
                )?)
            },
        );
        let mut world = ok_disk_world(seed, followers);
        let mut load = Load::new(Mix::all());
        let error = match drive(&mut world, &plan(), &mut load) {
            Err(failure) => failure.error,
            Ok(_) => match finish_disk(&mut world, 1) {
                Err(e) => e,
                Ok(_) => fail(
                    &world,
                    "the run passed with a disk view store that says a batch is committed before it is",
                ),
            },
        };
        if !error.breaks(Rule::View) {
            fail(
                &world,
                format!("the run failed for another reason: {error}"),
            );
        }
        u64::from(error.violations().iter().all(|v| v.rule == Rule::View))
    });
    let only_view = runs.iter().sum::<u64>();
    println!(
        "disk view hasty: of {} seeds, {only_view} broke no rule but the view's",
        runs.len()
    );
}

#[test]
fn the_log_is_kept_for_a_disk_view_that_lags_behind_the_snapshots() {
    let cfg = SimConfig {
        seed: 3,
        segment_size: 4096,
        snapshot_every: 4,
        release: true,
        ..SimConfig::default()
    };
    let mut world = World::with_followers(Ledger, cfg, disk_followers(3)).unwrap();
    let pad = |world: &mut World<Ledger>, n: usize| {
        for i in 0..n {
            world.command(ACCOUNTS[i % ACCOUNTS.len()], None, Command::Pad(1_500));
            world.settle();
        }
    };
    pad(&mut world, 12);
    let caught_up = view_checkpoint(world.view(0).unwrap());
    assert_eq!(caught_up, world.engine().durable());

    // Fail the next journal sync so the disk view stops until recovery while
    // the replica keeps saving snapshots.
    world.fail_next_syncs_in(&format!("{VIEW_DIR}/0/journal"), 1);
    pad(&mut world, 30);
    let checkpoint = view_checkpoint(world.view(0).unwrap());
    let covered = world.replica().unwrap().settled();
    assert_eq!(checkpoint, caught_up, "the disk view stopped where it was");
    assert!(
        covered.0 > checkpoint.0 + 10,
        "the snapshots cover {covered}, well past the view at {checkpoint}"
    );
    let first = world.first_held().unwrap();
    assert!(
        first <= checkpoint.next(),
        "the log holds from {first}, and the disk view needs {} next",
        checkpoint.next()
    );
    assert!(world.stats().held_back > 0);
    check(&mut world);

    // After a restart the disk view goes on from where it was, and catches up.
    restart(&mut world);
    world.settle();
    let checked = check(&mut world);
    assert_eq!(checked.views, 1);
    assert_eq!(
        view_checkpoint(world.view(0).unwrap()),
        world.engine().durable()
    );
    // Once it has caught up, the log is released past where it was.
    pad(&mut world, 12);
    assert!(world.first_held().unwrap() > checkpoint.next());
    check(&mut world);
}

#[test]
fn a_projection_that_reads_its_disk_view_is_replayed_by_the_check_as_the_engine_projects_it() {
    each(seeds(33_000, 4), |seed| {
        let followers =
            Followers::new().disk_view(|| Box::new(Counts), small_disk_config(seed, "counts"));
        let mut world = ok_disk_world(seed, followers);
        for round in 0..3u8 {
            for account in ACCOUNTS {
                world.command(account, None, Command::Memo(vec![round; 8]));
            }
            world.settle();
            if round == 1 {
                // Reopen mid-run so round 3 reads counts back from flushed runs.
                assert!(
                    world.reopen_view(0).expect("disk view reopens"),
                    "seed {seed}"
                );
            }
        }
        let checked = world.check();
        let checked = ok(&world, checked);
        assert_eq!(checked.views, 1, "seed {seed}: the view was compared");
        let view = world.view(0).expect("the view runs");
        for account in ACCOUNTS {
            let key = format!("count/{}", String::from_utf8_lossy(account));
            assert_eq!(
                view_get(view, key.as_bytes()).expect("the disk view reads"),
                Some(b"6".to_vec()),
                "seed {seed}: {key}"
            );
        }
    });
}

/// One low-level `File::read_at` call recorded against a disk view directory.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DiskReadCall {
    file: String,
    offset: u64,
    requested: usize,
    outcome: Result<usize, io::ErrorKind>,
}

type ReadLog = Arc<Mutex<Vec<DiskReadCall>>>;

/// Directory wrapper recording every `read_at` issued on files inside the view
/// directory (not subdirectories) without altering any I/O behavior.
struct TracingReadDir {
    inner: Arc<dyn Dir>,
    log: ReadLog,
}

impl Dir for TracingReadDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let file = self.inner.open(name)?;
        Ok(Box::new(TracingReadFile {
            inner: file,
            name: name.to_string(),
            log: Arc::clone(&self.log),
        }))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let file = self.inner.create(name)?;
        Ok(Box::new(TracingReadFile {
            inner: file,
            name: name.to_string(),
            log: Arc::clone(&self.log),
        }))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.inner.link_into(name, subdir, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        self.inner.open_subdir(name)
    }

    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.inner.remove_empty_subdir(name)
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.inner.list_subdirs()
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct TracingReadFile {
    inner: Box<dyn File>,
    name: String,
    log: ReadLog,
}

impl File for TracingReadFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let res = self.inner.read_at(offset, buf);
        let outcome = res.as_ref().copied().map_err(io::Error::kind);
        self.log.lock().expect("read log lock").push(DiskReadCall {
            file: self.name.clone(),
            offset,
            requested: buf.len(),
            outcome,
        });
        res
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

type ScanEntries = Vec<(Vec<u8>, Vec<u8>)>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReadResult {
    Get(Result<Option<Vec<u8>>, io::ErrorKind>),
    Scan(Result<ScanEntries, io::ErrorKind>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReaderTraceEntry {
    checkpoint: Lsn,
    target: Vec<u8>,
    result: ReadResult,
    calls: Vec<DiskReadCall>,
    delta_failed_reads: u64,
    delta_short_reads: u64,
}

struct ReaderReplayRun {
    trace: Vec<ReaderTraceEntry>,
    full_log: Vec<DiskReadCall>,
    files: BTreeMap<String, Vec<u8>>,
    stats: [u64; 8],
}

fn run_reader_replay(seed: u64) -> ReaderReplayRun {
    let view_dir = format!("{VIEW_DIR}/0");
    let read_log: ReadLog = Arc::new(Mutex::new(Vec::new()));
    let log_for_open = Arc::clone(&read_log);
    let mut view_cfg = small_disk_config(seed, "accounts");
    view_cfg.cache_bytes = 64 << 10;
    view_cfg.open_files = 2;
    view_cfg.scan_page_bytes = 64;
    let cfg_for_open = view_cfg.clone();

    let followers = Followers::new().view_with_clock(
        || Box::new(Accounts),
        move |dir, clock| {
            let traced: Arc<dyn Dir> = Arc::new(TracingReadDir {
                inner: dir,
                log: Arc::clone(&log_for_open),
            });
            Ok(Box::new(DiskViewStore::open_runs_with_clock(
                traced,
                cfg_for_open.clone(),
                clock,
            )?))
        },
    );
    let sim_cfg = SimConfig {
        seed,
        segment_size: 8192,
        snapshot_every: 20,
        release: false,
        ..SimConfig::default()
    };
    let mut world = World::with_followers(Ledger, sim_cfg, followers)
        .unwrap_or_else(|e| panic!("seed {seed}: world start failed: {e}"));

    // Populate alice and a spread of reminders first, then flush further rounds
    // on bob..frank so alice and early reminders reside solely in sorted runs.
    world.command(b"alice", None, Command::Deposit(42));
    for id in 1..=24u64 {
        let account = ACCOUNTS[(id as usize) % ACCOUNTS.len()];
        world.command(
            account,
            None,
            Command::Remind {
                id,
                after: 900_000_000,
                note: format!("item-{id:02}-payload").into_bytes(),
            },
        );
        if id.is_multiple_of(4) {
            world.settle();
        }
    }
    for round in 1..=4u64 {
        for account in &ACCOUNTS[1..] {
            world.command(account, None, Command::Deposit(round * 5));
        }
        world.settle();
    }
    assert!(
        manifest_generation(world.disk(), &view_dir) >= 2,
        "seed {seed}: expected flushed sorted runs"
    );

    // Reopen cold and confirm zero reads occur while the clock advances idle.
    assert!(world.reopen_view(0).expect("cold reopen"));
    let idle_before = read_log.lock().expect("lock").len();
    world.clock().advance(25_000);
    assert_eq!(
        read_log.lock().expect("lock").len(),
        idle_before,
        "seed {seed}: idle clock advance must trigger zero disk reads"
    );

    // A cold point lookup performs disk reads at the call site; an immediate
    // repeat hits the block cache with zero disk reads.
    let view = world.view(0).expect("view open");
    let before_cold = read_log.lock().expect("lock").len();
    let alice_val = view_get(view, b"last/alice").expect("cold get succeeds");
    let after_cold = read_log.lock().expect("lock").len();
    let cold_reads = (after_cold - before_cold) as u64;
    assert!(alice_val.is_some(), "seed {seed}: last/alice missing");
    assert!(
        cold_reads > 0,
        "seed {seed}: expected cold get of flushed key to read disk at call site"
    );
    let repeat_val = view_get(view, b"last/alice").expect("hot get succeeds");
    let after_hot = read_log.lock().expect("lock").len();
    assert_eq!(repeat_val, alice_val);
    let cache_hits = u64::from(after_hot == after_cold);
    assert_eq!(
        after_hot, after_cold,
        "seed {seed}: repeat lookup of cached key should do zero disk reads"
    );

    let read_faults = Faults {
        read_fail: (1, 4),
        short_read: (1, 3),
        ..Faults::default()
    };
    world.disk().set_faults(read_faults.clone());

    let mut rng = Rng::new(seed ^ 0x7265_6164_7300_0001);
    let mut trace = Vec::with_capacity(48);
    let mut total_reads = cold_reads;
    let mut ok_gets = 0u64;
    let mut failed_gets = 0u64;
    let mut ok_scans = 0u64;
    let mut failed_scans = 0u64;
    let mut short_reads = 0u64;

    let keys: Vec<Vec<u8>> = {
        let mut list = vec![
            b"last/alice".to_vec(),
            b"last/bob".to_vec(),
            b"last/carol".to_vec(),
            b"last/absent-key".to_vec(),
            b"reminder/999999".to_vec(),
        ];
        for id in (1..=24u64).step_by(3) {
            list.push(format!("reminder/{id:06}").into_bytes());
        }
        list
    };
    let prefixes: [&[u8]; 4] = [b"", b"last/", b"reminder/", b"reminder/00001"];

    for step in 0..48u64 {
        if step > 0 && step.is_multiple_of(8) {
            // Reopen cold under sound faults so subsequent get/scan calls read
            // fresh run blocks and keep drawing read faults deterministically.
            world.disk().set_faults(Faults::default());
            assert!(world.reopen_view(0).expect("periodic cold reopen"));
            world.disk().set_faults(read_faults.clone());
        }
        let log_before_idle = read_log.lock().expect("lock").len();
        world.clock().advance(1_000);
        assert_eq!(
            read_log.lock().expect("lock").len(),
            log_before_idle,
            "seed {seed}: no background reads between calls"
        );

        let records = world.records().expect("records");
        let view = world.view(0).expect("view open");
        let cp = view_checkpoint(view);
        let expected = replay_accounts(&records, cp);
        let stats_before = world.disk().stats_in(&view_dir);
        let log_start = read_log.lock().expect("lock").len();

        let (target, result) = if step % 3 != 2 {
            let key = keys[rng.below(keys.len() as u64) as usize].clone();
            match view_get(view, &key) {
                Ok(val) => {
                    assert_eq!(
                        val.as_ref(),
                        expected.get(&key),
                        "seed {seed} step {step}: wrong value for {}",
                        String::from_utf8_lossy(&key)
                    );
                    ok_gets += 1;
                    (key, ReadResult::Get(Ok(val)))
                }
                Err(StoreError::Io(e)) => {
                    failed_gets += 1;
                    (key, ReadResult::Get(Err(e.kind())))
                }
                Err(other) => {
                    panic!("seed {seed} step {step}: unexpected get error under read_fail: {other}")
                }
            }
        } else {
            let prefix = prefixes[rng.below(prefixes.len() as u64) as usize];
            let limit = [1usize, 3, 8, usize::MAX][rng.below(4) as usize];
            let mut got = Vec::new();
            match view_scan(view, prefix, &mut |k, v| {
                got.push((k.to_vec(), v.to_vec()));
                got.len() < limit
            }) {
                Ok(()) => {
                    let want: Vec<(Vec<u8>, Vec<u8>)> = expected
                        .iter()
                        .filter(|(k, _)| k.starts_with(prefix))
                        .take(limit)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    assert_eq!(
                        got, want,
                        "seed {seed} step {step}: wrong scan entries for prefix {prefix:?}"
                    );
                    ok_scans += 1;
                    (prefix.to_vec(), ReadResult::Scan(Ok(got)))
                }
                Err(StoreError::Io(e)) => {
                    failed_scans += 1;
                    (prefix.to_vec(), ReadResult::Scan(Err(e.kind())))
                }
                Err(other) => {
                    panic!(
                        "seed {seed} step {step}: unexpected scan error under read_fail: {other}"
                    )
                }
            }
        };

        let calls = read_log.lock().expect("lock")[log_start..].to_vec();
        let stats_after = world.disk().stats_in(&view_dir);
        let delta_failed = stats_after.failed_reads - stats_before.failed_reads;
        let delta_short = stats_after.short_reads - stats_before.short_reads;
        total_reads += calls.len() as u64;
        short_reads += delta_short;
        trace.push(ReaderTraceEntry {
            checkpoint: cp,
            target,
            result,
            calls,
            delta_failed_reads: delta_failed,
            delta_short_reads: delta_short,
        });
    }

    // Transient read failures must never mark the view damaged.
    let mark = world.disk().undisturbed(|| {
        DiskViewStore::damage_at(&*world.disk().dir(&view_dir), &view_cfg).expect("damage_at")
    });
    assert_eq!(mark, None, "seed {seed}: transient read_fail wrote DAMAGE");

    let full_log = read_log.lock().expect("lock").clone();
    let files = snapshot_view_dir(world.disk(), &view_dir);
    ReaderReplayRun {
        trace,
        full_log,
        files,
        stats: [
            total_reads,
            ok_gets,
            failed_gets,
            ok_scans,
            failed_scans,
            short_reads,
            cold_reads,
            cache_hits,
        ],
    }
}

#[test]
fn simulated_disk_view_reads_run_at_call_sites_and_draw_faults_identically_on_replay() {
    let all = seeds(36_000, 8);
    let results = each(all, |seed| {
        let first = run_reader_replay(seed);
        let replay = run_reader_replay(seed);
        assert_eq!(
            first.trace, replay.trace,
            "seed {seed}: reader call trace diverged on replay"
        );
        assert_eq!(
            first.full_log, replay.full_log,
            "seed {seed}: low-level disk read_at sequence diverged on replay"
        );
        assert_same_dir_bytes(seed, "reader replay directory", &first.files, &replay.files);
        let fault_pattern: Vec<bool> = first
            .trace
            .iter()
            .map(|e| matches!(e.result, ReadResult::Get(Err(_)) | ReadResult::Scan(Err(_))))
            .collect();
        (first.stats, fault_pattern)
    });
    let counts: Vec<[u64; 8]> = results.iter().map(|(s, _)| *s).collect();
    let [
        reads,
        ok_gets,
        failed_gets,
        ok_scans,
        failed_scans,
        short_reads,
        cold_reads,
        cache_hits,
    ] = total(&counts);
    println!(
        "simulated reader replay: {reads} read_at calls ({cold_reads} initial cold, {cache_hits} hot hits), {ok_gets} ok gets, {failed_gets} failed gets, {ok_scans} ok scans, {failed_scans} failed scans, {short_reads} short reads"
    );
    if one_seed() {
        return;
    }
    assert!(reads > 0, "no disk reads recorded");
    assert!(ok_gets > 0, "no succeeding gets");
    assert!(failed_gets > 0, "no failing gets under read_fail");
    assert!(ok_scans > 0, "no succeeding scans");
    assert!(failed_scans > 0, "no failing scans under read_fail");
    assert!(short_reads > 0, "no short reads observed");
    let patterns: BTreeSet<&Vec<bool>> = results.iter().map(|(_, p)| p).collect();
    assert!(
        patterns.len() > 1,
        "expected fault draw order to vary across distinct seeds"
    );
}

struct MirrorAccounts;

impl Projection<Ledger> for MirrorAccounts {
    fn name(&self) -> &str {
        "mirror"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(n) = fact {
            let account = String::from_utf8_lossy(key);
            out.put(format!("last/{account}"), format!("{lsn} +{n}"));
        }
    }
}

struct MemSink {
    records: Arc<Mutex<Vec<Lsn>>>,
}

impl zr_core::Sink for MemSink {
    fn name(&self) -> &str {
        "audit"
    }

    fn position(&mut self, _partition: zr_core::PartitionId) -> Result<Lsn, zr_core::SinkError> {
        Ok(self
            .records
            .lock()
            .expect("lock")
            .last()
            .copied()
            .unwrap_or(Lsn::ZERO))
    }

    fn deliver(&mut self, batch: &[zr_core::Committed<'_>]) -> Result<(), zr_core::SinkError> {
        let mut guard = self.records.lock().expect("lock");
        for item in batch {
            if guard.last().copied().is_none_or(|prev| item.lsn > prev) {
                guard.push(item.lsn);
            }
        }
        Ok(())
    }
}

#[test]
fn rotted_disk_view_goes_out_of_service_alone_in_world() {
    let seed = 37_001;
    let bad_cfg = small_disk_config(seed, "accounts");
    let good_cfg = small_disk_config(seed + 1, "mirror");
    let bad_dir = format!("{VIEW_DIR}/0");
    let delivered: Arc<Mutex<Vec<Lsn>>> = Arc::new(Mutex::new(Vec::new()));
    let delivered_for_open = Arc::clone(&delivered);

    let followers = Followers::new()
        .disk_view(|| Box::new(Accounts), bad_cfg.clone())
        .disk_view(|| Box::new(MirrorAccounts), good_cfg)
        .sink(
            move |_dir| {
                Ok(Box::new(MemSink {
                    records: Arc::clone(&delivered_for_open),
                }))
            },
            |_dir| Ok(Vec::new()),
        );
    let sim_cfg = SimConfig {
        seed,
        segment_size: 4096,
        snapshot_every: 6,
        release: true,
        faults: Faults {
            latency: (0, 0),
            ..Faults::default()
        },
        ..SimConfig::default()
    };
    let mut world = World::with_followers(Ledger, sim_cfg, followers)
        .unwrap_or_else(|e| panic!("world start failed: {e}"));

    for round in 0..8u64 {
        for (idx, account) in ACCOUNTS.iter().enumerate() {
            world.command(account, None, Command::Deposit(round * 10 + idx as u64 + 1));
        }
        world.settle();
    }

    let names = world.disk().dir(&bad_dir).list().expect("view dir lists");
    let mut runs: Vec<String> = names
        .into_iter()
        .filter(|n| parse_run_name(n).is_some())
        .collect();
    runs.sort();
    let target = runs.first().expect("view 0 has a finalized run").clone();
    assert!(
        world.disk().corrupt(&bad_dir, &target, 4096, 0x01),
        "corrupt {target}"
    );

    let bad_view = world.view(0).expect("view 0 open");
    let err = view_scan(bad_view, b"", &mut |_, _| true)
        .expect_err("rotted run must fail scan with Corrupt");
    let StoreError::Corrupt(mark) = err else {
        panic!("expected Corrupt, got {err:?}");
    };
    let disk_mark = DiskViewStore::damage_at(&*world.disk().dir(&bad_dir), &bad_cfg)
        .expect("damage_at")
        .expect("DAMAGE written");
    assert_eq!(mark, disk_mark);
    let oos_cp = view_checkpoint(bad_view);
    let errors_before = world.stats().follower_errors;
    let releases_before = world.stats().releases;

    // Subscribe to alice and drive enough commands to roll segments and release
    // the log strictly past view 0's checkpoint.
    let sub_token = world.subscribe(b"alice");
    let mut pushes = 0usize;
    let mut last_lsn = oos_cp;
    for round in 0..16u64 {
        for account in ACCOUNTS {
            let cmd_token = world.command(account, None, Command::Deposit(100 + round));
            let outcomes = world.settle();
            let mut saw_accept = false;
            for (tok, outcome) in outcomes {
                if tok == cmd_token {
                    match outcome {
                        zr_engine::Outcome::Accepted { position, .. } => {
                            last_lsn = position.lsn;
                            saw_accept = true;
                        }
                        other => panic!("append must never be refused for damaged view: {other:?}"),
                    }
                } else if tok == sub_token && matches!(outcome, zr_engine::Outcome::Push { .. }) {
                    pushes += 1;
                }
            }
            assert!(saw_accept, "command outcome missing");
        }
    }

    assert!(
        pushes >= 16,
        "subscription kept receiving live items: {pushes}"
    );
    assert_eq!(
        world.stats().follower_errors,
        errors_before,
        "out-of-service view must be skipped without counting as failed"
    );
    assert!(
        world.stats().releases > releases_before,
        "log releases must proceed past damaged view"
    );
    let first_after = world.first_held().expect("first_held");
    assert!(
        first_after > oos_cp,
        "expected log start {first_after} to pass damaged view checkpoint {oos_cp}"
    );

    let good_view = world.view(1).expect("view 1 open");
    assert_eq!(view_checkpoint(good_view), last_lsn);
    assert!(
        view_get(good_view, b"last/alice")
            .expect("good get")
            .is_some()
    );
    assert_eq!(
        delivered.lock().expect("lock").last().copied(),
        Some(last_lsn),
        "sink must deliver every record"
    );
    let get_err = view_get(world.view(0).expect("view 0"), b"last/alice")
        .expect_err("marked view must refuse get");
    assert!(
        matches!(get_err, StoreError::Corrupt(ref m) if m == &mark),
        "expected Corrupt matching mark, got {get_err:?}"
    );

    // Restart succeeds with log already past view 0's checkpoint and view 0
    // remaining out of service with the exact same durable mark.
    let restarted = world.restart();
    ok(&world, restarted);
    let bad_after = world.view(0).expect("view 0 reopens refusing");
    let after_err = view_get(bad_after, b"last/alice").expect_err("restarted view refuses get");
    assert!(
        matches!(after_err, StoreError::Corrupt(ref m) if m == &mark),
        "expected Corrupt matching mark after restart, got {after_err:?}"
    );
    let post_tok = world.command(b"alice", None, Command::Deposit(999));
    let outcomes = world.settle();
    let post_lsn = outcomes
        .into_iter()
        .find_map(|(tok, out)| match (tok == post_tok, out) {
            (true, zr_engine::Outcome::Accepted { position, .. }) => Some(position.lsn),
            (true, other) => panic!("post-restart command refused: {other:?}"),
            (false, _) => None,
        })
        .expect("post-restart outcome");
    assert_eq!(view_checkpoint(world.view(1).expect("view 1")), post_lsn);
    assert_eq!(
        delivered.lock().expect("lock").last().copied(),
        Some(post_lsn)
    );
    assert_eq!(world.stats().follower_errors, errors_before);
}

#[test]
fn sim_view_follower_and_replay_supply_exact_codec_context() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use zr_core::{ApplyCtx, CodecError, DecideCtx, PartitionId, QueryCtx, SnapshotCtx};

    #[derive(Clone, Default)]
    struct CheckedLedger {
        fact_decodes: Arc<AtomicU64>,
        reply_decodes: Arc<AtomicU64>,
        snapshots: Arc<AtomicU64>,
        restores: Arc<AtomicU64>,
    }

    impl App for CheckedLedger {
        type Command = Command;
        type Query = Query;
        type Fact = Fact;
        type Reply = Balance;
        type Answer = Answer;
        type Rejection = Rejection;
        type State = zr_testkit::ledger::State;

        fn init(&self, partition: PartitionId) -> Self::State {
            Ledger.init(partition)
        }

        fn decide(
            &self,
            state: &Self::State,
            command: &Self::Command,
            ctx: &DecideCtx<'_>,
            facts: &mut Vec<Self::Fact>,
        ) -> Result<Self::Reply, Self::Rejection> {
            Ledger.decide(state, command, ctx, facts)
        }

        fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
            Ledger.apply(state, fact, ctx);
        }

        fn query(&self, state: &Self::State, query: &Self::Query, ctx: &QueryCtx<'_>) -> Answer {
            Ledger.query(state, query, ctx)
        }

        fn encode_fact(&self, fact: &Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            assert_eq!(ctx.partition, 3);
            assert_eq!(ctx.partition, ctx.position.partition);
            out.extend_from_slice(&ctx.partition.to_le_bytes());
            out.extend_from_slice(&ctx.position.lsn.0.to_le_bytes());
            out.extend_from_slice(&(ctx.key.len() as u32).to_le_bytes());
            out.extend_from_slice(ctx.key);
            Ledger.encode_fact(fact, ctx, out);
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Fact>, CodecError> {
            if bytes.len() < 16 {
                return Err(CodecError::new("short context header"));
            }
            let part = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            let lsn = Lsn(u64::from_le_bytes(bytes[4..12].try_into().unwrap()));
            let klen = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
            let key = bytes
                .get(16..16 + klen)
                .ok_or_else(|| CodecError::new("short key"))?;
            if ctx.partition != part
                || ctx.position
                    != (Position {
                        partition: part,
                        lsn,
                    })
                || ctx.key != key
            {
                return Err(CodecError::new(format!(
                    "fact context mismatch: got ({}, {:?}, {:?}) expected ({part}, {lsn:?}, {key:?})",
                    ctx.partition, ctx.position, ctx.key
                )));
            }
            self.fact_decodes.fetch_add(1, Ordering::Relaxed);
            Ledger.decode_fact(&bytes[16 + klen..], ctx)
        }

        fn encode_reply(&self, reply: &Balance, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
            assert_eq!(ctx.partition, 3);
            assert_eq!(ctx.partition, ctx.position.partition);
            out.extend_from_slice(&ctx.partition.to_le_bytes());
            out.extend_from_slice(&ctx.position.lsn.0.to_le_bytes());
            out.extend_from_slice(&(ctx.key.len() as u32).to_le_bytes());
            out.extend_from_slice(ctx.key);
            Ledger.encode_reply(reply, ctx, out);
        }

        fn decode_reply(
            &self,
            bytes: &[u8],
            ctx: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Balance>, CodecError> {
            if bytes.len() < 16 {
                return Err(CodecError::new("short reply context header"));
            }
            let part = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            let lsn = Lsn(u64::from_le_bytes(bytes[4..12].try_into().unwrap()));
            let klen = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
            let key = bytes
                .get(16..16 + klen)
                .ok_or_else(|| CodecError::new("short reply key"))?;
            if ctx.partition != part
                || ctx.position
                    != (Position {
                        partition: part,
                        lsn,
                    })
                || ctx.key != key
            {
                return Err(CodecError::new("reply context mismatch"));
            }
            self.reply_decodes.fetch_add(1, Ordering::Relaxed);
            Ledger.decode_reply(&bytes[16 + klen..], ctx)
        }

        fn snapshot(&self, state: &Self::State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
            assert_eq!(ctx.partition, 3);
            assert_eq!(ctx.partition, ctx.position.partition);
            out.extend_from_slice(&ctx.partition.to_le_bytes());
            out.extend_from_slice(&ctx.position.lsn.0.to_le_bytes());
            self.snapshots.fetch_add(1, Ordering::Relaxed);
            Ledger.snapshot(state, ctx, out)
        }

        fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
            if bytes.len() < 12 {
                return Err(CodecError::new("short snapshot context header"));
            }
            let part = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            let lsn = Lsn(u64::from_le_bytes(bytes[4..12].try_into().unwrap()));
            if ctx.partition != part
                || ctx.position
                    != (Position {
                        partition: part,
                        lsn,
                    })
            {
                return Err(CodecError::new("snapshot context mismatch"));
            }
            self.restores.fetch_add(1, Ordering::Relaxed);
            Ledger.restore(&bytes[12..], ctx)
        }
    }

    struct CheckedAccounts;

    impl Projection<CheckedLedger> for CheckedAccounts {
        fn name(&self) -> &str {
            "checked-accounts"
        }

        fn project(
            &mut self,
            lsn: Lsn,
            at: Timestamp,
            key: &[u8],
            fact: &Fact,
            out: &mut ViewBatch,
        ) {
            Accounts.project(lsn, at, key, fact, out);
        }
    }

    let app = CheckedLedger::default();
    let cfg = SimConfig {
        seed: 77_001,
        faults: Faults::default(),
        engine: zr_engine::EngineConfig {
            partition: 3,
            ..zr_engine::EngineConfig::default()
        },
        snapshot_every: 3,
        ..SimConfig::default()
    };
    let followers = Followers::new().view(|| Box::new(CheckedAccounts), honest);
    let mut world = World::with_followers(app.clone(), cfg, followers).expect("world starts");

    for i in 1..=6u64 {
        let key = if i % 2 == 0 {
            &b"bob"[..]
        } else {
            &b"alice"[..]
        };
        world.command(key, Some(IdemKey(u128::from(i))), Command::Deposit(i * 10));
        let _ = world.settle();
    }
    // Repeat an idempotent command to exercise Engine::decode_reply.
    world.command(b"alice", Some(IdemKey(1)), Command::Deposit(10));
    let _ = world.settle();

    // check() runs simulator view replay (crates/sim/src/follow.rs) against the log.
    let before = world.check().expect("check before restart");
    assert_eq!(before.views, 1);
    assert!(world.violations().is_empty(), "{:?}", world.violations());

    // Restart exercises snapshot restore + tail replay.
    world.restart().expect("restart succeeds");
    world.command(b"carol", Some(IdemKey(99)), Command::Deposit(5));
    let _ = world.settle();
    let after = world.check().expect("check after restart");
    assert_eq!(after.views, 1);
    assert!(world.violations().is_empty(), "{:?}", world.violations());

    assert!(app.fact_decodes.load(Ordering::Relaxed) >= 7);
    assert!(app.reply_decodes.load(Ordering::Relaxed) >= 1);
    assert!(app.snapshots.load(Ordering::Relaxed) >= 1);
    assert!(app.restores.load(Ordering::Relaxed) >= 1);
}
