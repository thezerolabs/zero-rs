//! The file sink in a simulated world. The engine writes the ledger's
//! records to the log, the sink follows the log as it does in the runtime,
//! and the machine crashes, the process restarts and the disk fails under
//! the sink. At every check the world reads the sink's files back the way
//! any reader of JSON would and holds them to the log, record by record.
//!
//! The last test puts the sink on a directory that does not sync what is
//! appended to a file opened again, and expects the check to say so at
//! every seed.

mod common;

use std::sync::Arc;

use zero_rs_sinks::{JsonlConfig, JsonlSink};
use zr_base::Rng;
use zr_core::{Lsn, Sink, SinkError, Timestamp};
use zr_io::{Dir, Faults};
use zr_sim::{
    Checked, Delivered, Failure, Followers, Plan, Report, Rule, SINK_DIR, SimConfig, SimError,
    World, drive,
};
use zr_testkit::ledger::{Command, Ledger};

const SEEDS: u64 = 48;
const STEPS: u64 = 300;
/// The sink's name, which its file names begin with.
const NAME: &str = "facts";
const ACCOUNTS: [&[u8]; 4] = [b"ann", b"bob", b"cy", b"dee"];

/// The directory of the world's one sink.
fn sink_dir() -> String {
    format!("{SINK_DIR}/0")
}

/// Small files, so that the sink begins new ones often.
fn config() -> JsonlConfig {
    JsonlConfig {
        name: NAME.to_string(),
        max_file_bytes: 2_000,
        ..JsonlConfig::new(sink_dir())
    }
}

fn honest(dir: Arc<dyn Dir>) -> Result<Box<dyn Sink>, SinkError> {
    Ok(Box::new(JsonlSink::open_in(dir, config())?))
}

fn unsynced(dir: Arc<dyn Dir>) -> Result<Box<dyn Sink>, SinkError> {
    let dir: Arc<dyn Dir> = Arc::new(common::UnsyncedDir(dir));
    Ok(Box::new(JsonlSink::open_in(dir, config())?))
}

/// Every record in the sink's files, oldest file first, read the way any
/// reader of JSON would.
fn read_back(dir: &dyn Dir) -> Result<Vec<Delivered>, String> {
    let mut files = Vec::new();
    for name in dir.list().map_err(|e| e.to_string())? {
        let Some(number) = common::number_of(NAME, &name) else {
            continue;
        };
        let failed = |e: std::io::Error| format!("{name}: {e}");
        let file = dir.open(&name).map_err(failed)?;
        let mut bytes = vec![0; file.len().map_err(failed)? as usize];
        let mut done = 0;
        while done < bytes.len() {
            match file
                .read_at(done as u64, &mut bytes[done..])
                .map_err(failed)?
            {
                0 => return Err(format!("{name} ends before its length")),
                n => done += n,
            }
        }
        files.push((number, bytes));
    }
    files.sort();
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let records = std::panic::catch_unwind(|| common::read_files(&files))
        .map_err(|_| "the files are not JSON Lines that follow on from each other".to_string())?;
    Ok(records
        .into_iter()
        .map(|record| Delivered {
            partition: record.partition,
            lsn: Lsn(record.lsn),
            at: Timestamp(record.at),
            key: record.key,
            facts: record.facts,
        })
        .collect())
}

/// A few commands of every kind the ledger takes, now and then a large
/// one, for a few accounts.
fn load(world: &mut World<Ledger>, rng: &mut Rng, _step: u64) {
    for _ in 0..rng.below(4) {
        let account = ACCOUNTS[rng.below(ACCOUNTS.len() as u64) as usize];
        let id = rng.below(6);
        let command = match rng.below(9) {
            0..=2 => Command::Deposit(rng.range(1, 50)),
            3 => Command::Withdraw(rng.range(1, 50)),
            4 | 5 => Command::Remind {
                id,
                after: rng.range(1, 3_000_000),
                note: [&b"tea"[..], b"again", b"drop", b"reject"][rng.below(4) as usize].to_vec(),
            },
            6 => Command::Forget { id },
            7 => Command::Pad(rng.range(1, 600) as usize),
            _ => Command::Touch,
        };
        world.command(account, None, command);
    }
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

/// The usual mix of faults, and syncs and writes of the sink that fail too.
fn plan() -> Plan {
    Plan {
        steps: STEPS,
        fail_follower_sync: (1, 20),
        fail_follower_write: (1, 30),
        ..Plan::default()
    }
}

/// Opens the sink in its directory.
type Open = fn(Arc<dyn Dir>) -> Result<Box<dyn Sink>, SinkError>;

fn world(cfg: SimConfig, open: Open) -> World<Ledger> {
    let seed = cfg.seed;
    let followers = Followers::new().sink(open, read_back);
    World::with_followers(Ledger, cfg, followers)
        .unwrap_or_else(|e| panic!("seed {seed}: the world could not be made: {e}"))
}

/// The end of a run: nothing more is made to fail, a few more records are
/// written and the sink is given them, and then the machine crashes.
fn finish(world: &mut World<Ledger>) -> Result<Checked, SimError> {
    world.fail_next_syncs_in(&sink_dir(), 0);
    world.fail_next_writes_in(&sink_dir(), 0);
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

fn passed(result: Result<Report, Box<Failure>>) -> Report {
    result.unwrap_or_else(|failure| panic!("{failure}"))
}

#[test]
fn the_sink_holds_every_record_of_the_log_once_and_in_order_whatever_the_disk_does() {
    let mut totals = [0u64; 5];
    for seed in 41_000..41_000 + SEEDS {
        let mut world = world(cfg(seed), honest);
        let report = passed(drive(&mut world, &plan(), &mut load));
        let last = finish(&mut world).unwrap_or_else(|e| {
            panic!("seed {seed}: {e}\n{}", world.tail(60));
        });
        let held = read_back(&*world.disk().dir(&sink_dir())).unwrap();
        let end = held.last().map_or(Lsn::ZERO, |record| record.lsn);
        assert_eq!(
            end,
            world.engine().durable(),
            "seed {seed}: the sink did not catch up with the log"
        );
        let files = world.disk().dir(&sink_dir()).list().unwrap();
        let stats = world.stats();
        let counts = [
            stats.crashes,
            stats.follower_errors,
            stats.held_back,
            report.checked.sinks + last.sinks,
            files
                .iter()
                .filter_map(|name| common::number_of(NAME, name))
                .max()
                .unwrap_or(0),
        ];
        for (total, count) in totals.iter_mut().zip(counts) {
            *total += count;
        }
    }
    let [crashes, errors, held_back, sinks, files] = totals;
    println!(
        "{crashes} crashes, {errors} failed steps of the sink, {held_back} releases held back by it, {sinks} times its files were held to the log, {files} files begun"
    );
    assert!(crashes >= 5 * SEEDS, "only {crashes} crashes");
    assert!(
        errors >= 2 * SEEDS,
        "only {errors} steps of the sink failed"
    );
    assert!(
        held_back >= SEEDS / 4,
        "the sink held the release back only {held_back} times"
    );
    assert!(
        sinks >= 5 * SEEDS,
        "the files were held to the log only {sinks} times"
    );
    assert!(files >= 4 * SEEDS, "only {files} files were begun");
}

#[test]
fn the_run_that_passes_with_the_sink_fails_at_every_seed_when_appends_are_not_synced() {
    // The same seeds, plan and load as the test above. Every crash loses
    // what was not synced.
    let mut only_sink = 0;
    for seed in 41_000..41_000 + SEEDS {
        let mut cfg = cfg(seed);
        cfg.faults.crash_keep = (0, 1);
        let mut world = world(cfg, unsynced);
        let error = match drive(&mut world, &plan(), &mut load) {
            Err(failure) => failure.error,
            Ok(_) => match finish(&mut world) {
                Err(e) => e,
                Ok(_) => {
                    panic!("seed {seed}: the run passed with a sink whose appends are not synced")
                }
            },
        };
        assert!(
            error.breaks(Rule::Sink),
            "seed {seed}: the run failed for another reason: {error}\n{}",
            world.tail(60)
        );
        only_sink += u64::from(error.violations().iter().all(|v| v.rule == Rule::Sink));
    }
    println!("of {SEEDS} seeds, {only_sink} broke no rule but the sink's");
}
