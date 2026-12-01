//! Partitions that share full flushes: four worlds on one disk, each with a
//! directory of its own, whose write-and-syncs wait for full flushes made
//! for all of them, as the partitions of one storage directory do on macOS
//! with shared full flushes. Flushes fail now and then, as do syncs,
//! writes and saves of snapshots, and the machine crashes and restarts.
//!
//! A failed flush stops every partition that waited for it or was on its
//! way to it, and none of the rules is broken: in particular nothing that
//! was acknowledged is lost at a crash, and nothing is acknowledged before
//! its log says it is durable (DX0608).
//!
//! `ZR_SIM_SEEDS` sets how many seeds run and `ZR_SIM_STEPS` how many steps
//! each takes. `ZR_SIM_SEED` runs one seed alone.

mod common;

use common::*;
use zr_engine::EngineConfig;
use zr_io::{SimClock, SimDisk};

/// How many seeds run unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 120;
/// How many steps a seed takes unless `ZR_SIM_STEPS` says otherwise.
const STEPS: u64 = 300;
/// The partitions that share the disk.
const PARTITIONS: usize = 4;
/// How often a recovery that fails with an I/O error is tried again.
const TRIES: u32 = 8;
/// How many steps a stopped partition is left stopped before it is
/// restarted.
const STOPPED_STEPS: u64 = 4;

/// One partition: its world, its load and the generator of the load.
struct Part {
    world: World<Ledger>,
    load: Load,
    rng: Rng,
    stopped_for: u64,
}

/// How a partition comes back.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Back {
    /// It crashes the machine, and recovers.
    Crash,
    /// Another partition crashed the machine, and it recovers.
    Crashed,
    /// Its process is restarted.
    Restart,
}

/// What the disk does at a crash, how long its flushes take, and how
/// often they fail by chance besides the failures the run makes.
fn faults(seed: u64) -> Faults {
    let crash = match seed % 3 {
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
    Faults {
        flush_fail: [(0, 1), (1, 300)][(seed / 3 % 2) as usize],
        flush_latency: [(50_000, 500_000), (500, 5_000), (1_000_000, 3_000_000)]
            [(seed / 6 % 3) as usize],
        ..crash
    }
}

/// The configuration of partition `p` of a seed.
fn cfg(seed: u64, p: usize) -> SimConfig {
    SimConfig {
        seed: seed * 16 + p as u64,
        engine: EngineConfig {
            partition: p as u32,
            ..EngineConfig::default()
        },
        segment_size: [4096, 8192, 65_536][((seed + p as u64) % 3) as usize],
        snapshot_every: [0, 6, 25][(seed / 18 % 3) as usize],
        release: !(seed / 54).is_multiple_of(3),
        ..SimConfig::default()
    }
}

/// A disk that shares full flushes, and the partitions on it.
fn partitions(seed: u64, rng: &mut Rng) -> (SimDisk, Vec<Part>) {
    let clock = SimClock::new(SimConfig::default().wall_base);
    let disk = SimDisk::new(rng.next_u64(), clock);
    disk.set_faults(faults(seed));
    disk.set_shared_full_flush(true);
    let parts = (0..PARTITIONS)
        .map(|p| {
            let world = World::on_disk(Ledger, cfg(seed, p), &disk, &format!("p{p}"))
                .unwrap_or_else(|e| panic!("seed {seed}: partition {p} could not start: {e}"));
            Part {
                world,
                load: Load::new(Mix::all()),
                rng: rng.fork(),
                stopped_for: 0,
            }
        })
        .collect();
    (disk, parts)
}

/// What a failure of a seed says: the seed, the partition, what went wrong
/// and the end of that partition's transcript.
fn failure(seed: u64, p: usize, world: &World<Ledger>, what: impl std::fmt::Display) -> String {
    format!(
        "seed {seed}, partition {p}: {what}\n--- the last lines of its transcript ---\n{}",
        world.tail(60)
    )
}

/// Brings partition `p` back as `how` says, with restarts after a recovery
/// that an injected failure struck, and checks it.
fn back(seed: u64, p: usize, part: &mut Part, how: Back) -> Result<(), String> {
    let mut recovered = match how {
        Back::Crash => part.world.crash(),
        Back::Crashed => part.world.crashed(),
        Back::Restart => part.world.restart(),
    };
    let mut tries = 0;
    while let Err(e) = &recovered {
        if !e.is_io() || tries == TRIES {
            return Err(failure(seed, p, &part.world, e));
        }
        tries += 1;
        recovered = part.world.restart();
    }
    part.stopped_for = 0;
    part.load.recovered(&mut part.world);
    match part.world.check() {
        Ok(_) => Ok(()),
        Err(e) => Err(failure(seed, p, &part.world, e)),
    }
}

/// Crashes the machine: every partition comes back from it.
fn crash_all(seed: u64, parts: &mut [Part]) -> Result<(), String> {
    for (p, part) in parts.iter_mut().enumerate() {
        let how = if p == 0 { Back::Crash } else { Back::Crashed };
        back(seed, p, part, how)?;
    }
    Ok(())
}

/// What a seed counted.
#[derive(Clone, Copy, Default)]
struct Counts {
    full_flushes: u64,
    failed_full_flushes: u64,
    flush_waits: u64,
    /// Flushes begun after their maker waited for other write-and-syncs.
    flush_gathers: u64,
    /// Of those, the ones begun when the wait ran out.
    flush_gather_timeouts: u64,
    /// Failed flushes after which two or more partitions stopped at once.
    coupled: u64,
    stops: u64,
    crashes: u64,
    restarts: u64,
    acknowledged: u64,
    lost: u64,
    kept: u64,
}

/// Runs one seed for `steps` steps.
fn run(seed: u64, steps: u64) -> Result<Counts, String> {
    let mut rng = Rng::new(seed);
    let (disk, mut parts) = partitions(seed, &mut rng);
    let mut counts = Counts::default();
    for step in 0..steps {
        for (p, part) in parts.iter_mut().enumerate() {
            if !part.world.is_up() {
                back(seed, p, part, Back::Restart)?;
            }
            part.load.step(&mut part.world, &mut part.rng, step);
        }
        if rng.chance(1, 40) {
            parts[0].world.note("the next shared full flush will fail");
            disk.fail_next_full_flushes(1);
        }
        let p = rng.below(PARTITIONS as u64) as usize;
        if rng.chance(1, 120) {
            parts[p].world.fail_next_syncs(1);
        }
        if rng.chance(1, 160) {
            parts[p].world.fail_next_writes(1);
        }
        if rng.chance(1, 160) {
            parts[p].world.note("the next save of a snapshot will fail");
            parts[p].world.snapshots().fail_next_saves(1);
        }
        // One partition moves the clock, which all of them share, and the
        // others take their step at the time it moved it to.
        let failed_before = disk.stats().failed_full_flushes;
        let was_stopped: Vec<bool> = parts
            .iter()
            .map(|part| part.world.engine().is_stopped())
            .collect();
        let nanos = rng.range(10_000, 150_000);
        for (p, part) in parts.iter_mut().enumerate() {
            let outcomes = part.world.advance(if p == 0 { nanos } else { 0 });
            for (token, outcome) in outcomes {
                part.load.outcome(token, &outcome);
            }
        }
        let stopped_now = parts
            .iter()
            .zip(&was_stopped)
            .filter(|(part, was)| !**was && part.world.engine().is_stopped())
            .count();
        if disk.stats().failed_full_flushes > failed_before && stopped_now >= 2 {
            counts.coupled += 1;
        }
        if rng.chance(1, 40) {
            crash_all(seed, &mut parts)?;
            continue;
        }
        if rng.chance(1, 80) {
            for (p, part) in parts.iter_mut().enumerate() {
                back(seed, p, part, Back::Restart)?;
            }
            continue;
        }
        for (p, part) in parts.iter_mut().enumerate() {
            if part.world.engine().is_stopped() {
                part.stopped_for += 1;
                if part.stopped_for > STOPPED_STEPS {
                    back(seed, p, part, Back::Restart)?;
                }
            }
        }
    }
    // The end: let everything become durable, then look once more. A
    // failure that was still waiting to strike may stop a partition on the
    // way, so this is tried a few times.
    for (p, part) in parts.iter_mut().enumerate() {
        for _ in 0..TRIES {
            for (token, outcome) in part.world.settle() {
                part.load.outcome(token, &outcome);
            }
            if !part.world.engine().is_stopped() {
                break;
            }
            back(seed, p, part, Back::Restart)?;
        }
    }
    for (p, part) in parts.iter_mut().enumerate() {
        let world = &mut part.world;
        if world
            .transcript()
            .iter()
            .any(|l| l.ends_with("settle gave up"))
        {
            return Err(failure(seed, p, world, "it did not settle"));
        }
        let last = world.check().map_err(|e| failure(seed, p, world, e))?;
        if last.replays != 1 {
            return Err(failure(
                seed,
                p,
                world,
                "the last check did not compare the state",
            ));
        }
        part.load
            .one_answer_each()
            .map_err(|e| failure(seed, p, world, e))?;
        counts.acknowledged += part.load.acknowledged_are_in_the_log(world);
        let stats = world.stats();
        counts.stops += stats.stops;
        counts.crashes += stats.crashes;
        counts.restarts += stats.restarts;
        counts.lost += stats.lost;
        counts.kept += stats.kept;
    }
    let stats = disk.stats();
    counts.full_flushes = stats.full_flushes;
    counts.failed_full_flushes = stats.failed_full_flushes;
    counts.flush_waits = stats.flush_waits;
    counts.flush_gathers = stats.flush_gathers;
    counts.flush_gather_timeouts = stats.flush_gather_timeouts;
    Ok(counts)
}

#[test]
fn partitions_that_share_full_flushes_keep_every_rule_through_failed_flushes_and_crashes() {
    let all = soak_seeds(77_000, SEEDS);
    let steps = soak_steps(STEPS);
    let count = all.len() as u64;
    let runs = each(all, |seed| run(seed, steps));
    let failures: Vec<&String> = runs.iter().filter_map(|run| run.as_ref().err()).collect();
    if let Some(first) = failures.first() {
        panic!(
            "{} of {count} seeds failed. The first of them:\n{first}\n(ZR_SIM_SEED=<seed> ZR_SIM_STEPS={steps} runs a seed alone)",
            failures.len()
        );
    }
    let mut sum = Counts::default();
    for c in runs.into_iter().flatten() {
        sum.full_flushes += c.full_flushes;
        sum.failed_full_flushes += c.failed_full_flushes;
        sum.flush_waits += c.flush_waits;
        sum.flush_gathers += c.flush_gathers;
        sum.flush_gather_timeouts += c.flush_gather_timeouts;
        sum.coupled += c.coupled;
        sum.stops += c.stops;
        sum.crashes += c.crashes;
        sum.restarts += c.restarts;
        sum.acknowledged += c.acknowledged;
        sum.lost += c.lost;
        sum.kept += c.kept;
    }
    println!(
        "{count} seeds of {steps} steps, {PARTITIONS} partitions each: {} full flushes for {} write-and-syncs, {} of them begun after waiting for others, {} of those when the wait ran out; {} failed, {} of those stopped two partitions or more at once; {} stops, {} crashes, {} restarts; {} acknowledged commands found in their logs; {} records lost and {} kept that were not acknowledged",
        sum.full_flushes,
        sum.flush_waits,
        sum.flush_gathers,
        sum.flush_gather_timeouts,
        sum.failed_full_flushes,
        sum.coupled,
        sum.stops,
        sum.crashes,
        sum.restarts,
        sum.acknowledged,
        sum.lost,
        sum.kept
    );
    if one_seed() {
        return;
    }
    assert!(
        sum.full_flushes < sum.flush_waits,
        "the partitions never shared a flush"
    );
    assert!(
        sum.flush_gathers > 0,
        "no flush waited for the write-and-syncs on their way"
    );
    assert!(sum.failed_full_flushes > 0, "no flush failed");
    assert!(
        sum.coupled > 0,
        "no failed flush stopped more than one partition"
    );
    assert!(sum.crashes > 0 && sum.acknowledged > 0);
}

/// Advances the clock by `nanos` in partition 0, and the others by none,
/// with the outcomes of each.
fn advance_all(parts: &mut [World<Ledger>], nanos: u64) -> Vec<Vec<Out>> {
    parts
        .iter_mut()
        .enumerate()
        .map(|(p, world)| world.advance(if p == 0 { nanos } else { 0 }))
        .collect()
}

#[test]
fn a_failed_shared_flush_stops_every_partition_waiting_for_it_and_loses_nothing_acknowledged() {
    let clock = SimClock::new(SimConfig::default().wall_base);
    let disk = SimDisk::new(5, clock);
    disk.set_faults(Faults {
        latency: (100_000, 100_000),
        flush_latency: (1_000_000, 1_000_000),
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    });
    disk.set_shared_full_flush(true);
    let mut parts: Vec<World<Ledger>> = (0..PARTITIONS)
        .map(|p| {
            let cfg = cfg(1, p);
            World::on_disk(Ledger, cfg, &disk, &format!("p{p}")).unwrap()
        })
        .collect();

    // A deposit in each partition, at once: the first flush is made for
    // the one whose sync ends first, and the others share the next.
    let first: Vec<u64> = parts
        .iter_mut()
        .map(|w| w.command(b"alice", None, Command::Deposit(10)))
        .collect();
    let waits = disk.stats().flush_waits;
    let flushes = disk.stats().full_flushes;
    let mut outcomes: Vec<Vec<Out>> = (0..PARTITIONS).map(|_| Vec::new()).collect();
    for _ in 0..40 {
        for (p, out) in advance_all(&mut parts, 100_000).into_iter().enumerate() {
            outcomes[p].extend(out);
        }
    }
    for (p, world) in parts.iter().enumerate() {
        accepted(world, &outcomes[p], first[p]);
    }
    assert_eq!(disk.stats().flush_waits - waits, 4);
    assert_eq!(disk.stats().full_flushes - flushes, 2);

    // Another deposit in each, and the flush they wait for fails.
    disk.fail_next_full_flushes(1);
    let second: Vec<u64> = parts
        .iter_mut()
        .map(|w| w.command(b"alice", None, Command::Deposit(5)))
        .collect();
    let mut outcomes: Vec<Vec<Out>> = (0..PARTITIONS).map(|_| Vec::new()).collect();
    for _ in 0..40 {
        for (p, out) in advance_all(&mut parts, 100_000).into_iter().enumerate() {
            outcomes[p].extend(out);
        }
    }
    assert_eq!(disk.stats().failed_full_flushes, 1);
    for (p, world) in parts.iter().enumerate() {
        assert!(
            world.engine().is_stopped(),
            "partition {p} did not stop:\n{}",
            world.tail(20)
        );
        let accepted = outcomes[p]
            .iter()
            .any(|(t, o)| *t == second[p] && matches!(o, Outcome::Accepted { .. }));
        assert!(
            !accepted,
            "partition {p} acknowledged a deposit its flush failed"
        );
    }

    // The machine crashes. Every partition holds its first deposit, which
    // was acknowledged, and none holds the second.
    for (p, world) in parts.iter_mut().enumerate() {
        if p == 0 {
            crash(world);
        } else {
            let recovered = world.crashed();
            ok(world, recovered);
            check(world);
        }
        let token = world.query(b"alice", None, &Query::Balance);
        let out = world.settle();
        match answer(world, &out, token) {
            Outcome::Answer {
                answer: Answer(balance),
                ..
            } => assert_eq!(*balance, 10, "partition {p}"),
            other => fail(world, format!("the balance came back as {other:?}")),
        }
    }
}
