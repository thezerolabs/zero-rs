//! Segments that hold an earlier life of the log in place of zeros.
//!
//! Many seeds, each a run that mixes everything as the long soak does, with
//! segment reuse enabled (`reuse_segments = 2`) on a disk that shapes every
//! renamed segment, or one in two: kept as it was, with 4 KiB blocks replaced
//! by noise, or rotated by whole write units, so that frames of the earlier
//! life lie where the next batches go ([`Faults::earlier_life`]).
//! Crashes keep, lose or tear what was not synced over those bytes. Every
//! rule must hold: nothing acknowledged is lost, nothing comes out early,
//! and no frame of an earlier life is read as part of the present one. The
//! disk damages nothing here, so a log that refuses to open fails the seed.
//!
//! A second test runs the same seeds with reuse and earlier lives off as a
//! control.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each test runs and `ZR_SIM_STEPS` how
//! many steps each takes. `ZR_SIM_SEED` runs one seed alone.

mod common;

use std::collections::BTreeMap;

use common::*;

/// How many seeds each test runs unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 400;
/// How many steps a seed takes unless `ZR_SIM_STEPS` says otherwise.
const STEPS: u64 = 400;

/// The configuration of a seed, with earlier lives or without. The seeds
/// differ in what a crash does to writes that were not synced, in how
/// often a segment holds an earlier life, in the size of the segments and
/// of the write unit, in how often snapshots are taken and in whether the
/// log is released: a segment released is the earlier life of the next.
fn cfg(seed: u64, earlier: bool) -> SimConfig {
    let life = |chance| if earlier { chance } else { (0, 1) };
    let faults = match seed % 4 {
        // Every write that was not synced is lost.
        0 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            earlier_life: life((1, 1)),
            ..Faults::default()
        },
        // Every one is torn, and appends take long.
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            latency: (100_000, 600_000),
            earlier_life: life((1, 1)),
            ..Faults::default()
        },
        // The usual mixture, with an earlier life in every segment.
        2 => Faults {
            earlier_life: life((1, 1)),
            ..Faults::default()
        },
        // The same, in one segment in two.
        _ => Faults {
            earlier_life: life((1, 2)),
            ..Faults::default()
        },
    };
    SimConfig {
        seed,
        faults,
        segment_size: [8192, 16_384, 65_536][(seed / 4 % 3) as usize],
        write_unit: [4096, 512][(seed / 12 % 2) as usize],
        snapshot_every: [0, 6, 25][(seed / 24 % 3) as usize],
        release: !(seed / 72).is_multiple_of(4),
        reuse_segments: if earlier { 2 } else { 0 },
        ..SimConfig::default()
    }
}

/// The usual load, with large records now and then on some seeds, so that
/// batches cover several sectors and segments fill up fast.
struct Heavy {
    load: Load,
    large: bool,
}

impl Workload<Ledger> for Heavy {
    fn step(&mut self, world: &mut World<Ledger>, rng: &mut Rng, step: u64) {
        self.load.step(world, rng, step);
        if self.large && rng.chance(1, 4) {
            let pad = Command::Pad(rng.range(300, 2_500) as usize);
            let key = ACCOUNTS[rng.below(ACCOUNTS.len() as u64) as usize];
            self.load.ask(world, |w| w.command(key, None, pad));
        }
    }

    fn outcome(&mut self, token: u64, outcome: &Outcome<Ledger>) {
        self.load.outcome(token, outcome);
    }

    fn recovered(&mut self, world: &mut World<Ledger>) {
        self.load.recovered(world);
    }
}

/// What one seed gave.
struct Seed {
    /// Crashes, recoveries, records lost and kept by recoveries,
    /// acknowledged commands looked up in the log, segments renamed in,
    /// segments shaped with an earlier life, and sectors of one under a write
    /// torn at a crash. The first five are 0 for a seed that failed.
    counts: [u64; 8],
    /// For a seed that failed: its number, a line, and the whole account.
    failed: Option<(u64, String, String)>,
}

/// Runs every seed, with earlier lives or without.
fn run_seeds(earlier: bool) -> (u64, u64, Vec<Seed>) {
    let all = soak_seeds(50_000, SEEDS);
    let steps = soak_steps(STEPS);
    let count = all.len() as u64;
    let seeds = each(all, |seed| {
        let mut world = world(cfg(seed, earlier));
        let mut heavy = Heavy {
            load: Load::new(Mix::all()),
            large: seed % 2 == 0,
        };
        let plan = Plan {
            steps,
            advance: (10_000, 150_000),
            ..Plan::default()
        };
        let result = drive(&mut world, &plan, &mut heavy);
        let disk = world.disk().stats();
        let lives = [disk.renamed_in, disk.earlier_lives, disk.torn_over_earlier];
        let report = match result {
            Ok(report) => report,
            // A run that fails does not end the test: every seed is run,
            // and the failures are listed together at the end.
            Err(failure) => {
                let line = format!(
                    "seed {} failed at step {}: {}",
                    failure.seed, failure.step, failure.error
                );
                return Seed {
                    counts: [0, 0, 0, 0, 0, lives[0], lives[1], lives[2]],
                    failed: Some((failure.seed, line, failure.to_string())),
                };
            }
        };
        if report.last.replays != 1 {
            fail(&world, "the last check did not compare the state");
        }
        if report
            .transcript
            .iter()
            .any(|line| line.ends_with("settle gave up"))
        {
            fail(&world, "the world did not settle");
        }
        if let Err(e) = heavy.load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = heavy.load.acknowledged_are_in_the_log(&mut world);
        let stats = &report.stats;
        Seed {
            counts: [
                stats.crashes,
                stats.recoveries,
                stats.lost,
                stats.kept,
                looked_up,
                lives[0],
                lives[1],
                lives[2],
            ],
            failed: None,
        }
    });
    (count, steps, seeds)
}

/// What went wrong in a failed seed, with its numbers left out, so that
/// failures of one kind are counted together.
fn kind(line: &str) -> String {
    let what = line.split_once(": ").map_or(line, |(_, what)| what);
    let mut kind = String::new();
    for c in what.chars().take(120) {
        if !c.is_ascii_digit() {
            kind.push(c);
        } else if !kind.ends_with('#') {
            kind.push('#');
        }
    }
    kind
}

/// Prints what the seeds did, fails if any seed failed, and checks that
/// the run was not empty: crashes, recoveries, records lost and kept, and,
/// with earlier lives, segments that held one and writes torn over one.
fn check(count: u64, steps: u64, seeds: &[Seed], earlier: bool) {
    let counts: Vec<[u64; 8]> = seeds.iter().map(|s| s.counts).collect();
    let [
        crashes,
        recoveries,
        lost,
        kept,
        looked_up,
        renamed,
        lives,
        torn,
    ] = total(&counts);
    let failures: Vec<&(u64, String, String)> =
        seeds.iter().filter_map(|s| s.failed.as_ref()).collect();
    println!(
        "{count} seeds of {steps} steps, {}:",
        if earlier {
            "with earlier lives"
        } else {
            "with none"
        }
    );
    println!(
        "  {crashes} crashes, {recoveries} recoveries ({lost} records lost, {kept} kept), {looked_up} acknowledged commands looked up in the log"
    );
    println!(
        "  {renamed} segments renamed in, {lives} shaped with an earlier life, {torn} sectors of one under a write torn at a crash"
    );
    if let Some((seed, _, first)) = failures.first() {
        let mut kinds: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for (seed, line, _) in &failures {
            kinds.entry(kind(line)).or_insert((0, *seed)).0 += 1;
        }
        for (what, (n, first)) in &kinds {
            println!("  {n} seeds: {what} (the first: seed {first})");
        }
        panic!(
            "{} of {count} seeds failed, by kind above. The first of them:\n{first}(ZR_SIM_SEED={seed} ZR_SIM_STEPS={steps} runs that seed alone)",
            failures.len()
        );
    }
    if one_seed() || steps < 100 || count < 20 {
        return;
    }
    assert!(
        crashes >= count && recoveries >= count,
        "only {crashes} crashes and {recoveries} recoveries in {count} seeds"
    );
    assert!(
        lost > 0 && kept > 0,
        "only {lost} records lost and {kept} kept"
    );
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
    if earlier {
        assert!(
            renamed >= count / 2 && lives >= count / 2 && torn > 0,
            "only {renamed} renamed in, {lives} earlier lives and {torn} sectors of one torn in {count} seeds"
        );
    } else {
        assert_eq!(
            renamed + lives + torn,
            0,
            "a segment renamed in or earlier life with reuse and the fault off"
        );
    }
}

#[test]
fn every_rule_holds_over_segments_with_earlier_lives() {
    let (count, steps, seeds) = run_seeds(true);
    check(count, steps, &seeds, true);
}

#[test]
fn every_rule_holds_on_the_same_seeds_with_no_earlier_life() {
    let (count, steps, seeds) = run_seeds(false);
    check(count, steps, &seeds, false);
}
