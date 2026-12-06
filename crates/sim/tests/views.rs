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

use std::collections::BTreeMap;
use std::sync::Arc;

use common::*;
use zero_rs_sim::{Followers, VIEW_DIR};
use zr_core::{App, Projection, StoreError, Timestamp, ViewBatch, ViewRead, ViewStore};
use zr_engine::{Follower, view_checkpoint, view_get, view_scan};
use zr_io::Dir;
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
    for dir in world.follower_dirs() {
        world.fail_next_syncs_in(&dir, 0);
        world.fail_next_writes_in(&dir, 0);
    }
    world.fail_next_syncs(0);
    world.fail_next_writes(0);
    if !world.is_up() {
        world.restart()?;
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
    for (_, payload) in records {
        let record = RecordView::parse(&payload).expect("a record the log holds parses");
        let facts: Vec<Fact> = record
            .facts()
            .map(|bytes| {
                Ledger
                    .decode_fact(bytes)
                    .expect("a fact the log holds decodes")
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
struct Hasty {
    inner: FileViewStore,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: Lsn,
    held: Option<(ViewBatch, Lsn)>,
    commits: u64,
}

impl Hasty {
    fn open(dir: Arc<dyn Dir>) -> Result<Box<dyn ViewStore>, StoreError> {
        let inner = FileViewStore::open(dir, view_config())?;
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

impl ViewStore for Hasty {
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
}

#[test]
fn the_run_that_passes_with_the_real_store_fails_at_every_seed_with_one_that_lies() {
    // The same seeds, configuration, plan and load as the test at the top.
    let runs = each(seeds(31_000, SEEDS), |seed| {
        let mut world = ok_world(seed, Hasty::open);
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
