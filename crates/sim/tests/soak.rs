//! The long soak: many seeds, each a run that mixes everything. Requests of
//! every kind, time, crashes, restarts in the middle of things and after
//! settling, syncs, writes and snapshot saves that fail, snapshots that are
//! lost or damaged, on disks that keep, lose or tear what was not synced.
//!
//! `ZR_SIM_SEEDS` sets how many seeds run and `ZR_SIM_STEPS` how many steps
//! each takes. `ZR_SIM_SEED` runs one seed alone.

mod common;

use common::*;

/// How many seeds run unless `ZR_SIM_SEEDS` says otherwise.
///
/// Three hundred seeds of three hundred steps did not show the fault in the
/// log that four thousand seeds of six hundred did (the last test of
/// `found.rs`). It showed first at seed 9603 in step 334 and at seed 9733 in
/// step 101. This size is the smallest round one that covers both, and it
/// keeps the whole suite well under a minute.
const SEEDS: u64 = 800;
/// How many steps a seed takes unless `ZR_SIM_STEPS` says otherwise.
const STEPS: u64 = 400;

/// The configuration of a seed. The seeds differ in the size of the
/// segments, in how often snapshots are taken and whether the log is
/// released, and in what a crash does to writes that were not synced.
fn cfg(seed: u64) -> SimConfig {
    let faults = match seed % 4 {
        // Every write that was not synced is lost.
        0 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        },
        // Every one is torn, and appends take long.
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            latency: (100_000, 600_000),
            ..Faults::default()
        },
        // The usual mixture.
        _ => Faults::default(),
    };
    SimConfig {
        seed,
        faults,
        segment_size: [4096, 8192, 65_536][(seed / 4 % 3) as usize],
        snapshot_every: [0, 6, 25][(seed / 12 % 3) as usize],
        release: !(seed / 36).is_multiple_of(3),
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

#[test]
fn many_seeds_of_everything_at_once() {
    let all = soak_seeds(9_000, SEEDS);
    let steps = soak_steps(STEPS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = world(cfg(seed));
        let mut heavy = Heavy {
            load: Load::new(Mix::all()),
            large: seed % 2 == 0,
        };
        // One seed in five moves time in larger steps, so that more comes
        // due and more becomes durable between two looks.
        let advance = if seed % 5 == 0 {
            (10_000, 1_500_000)
        } else {
            (10_000, 150_000)
        };
        let plan = Plan {
            steps,
            advance,
            ..Plan::default()
        };
        // A run that fails does not end the soak: every seed is run, and
        // the failures are listed together at the end.
        let report = match drive(&mut world, &plan, &mut heavy) {
            Ok(report) => report,
            Err(failure) => {
                let line = format!(
                    "seed {} failed at step {}: {}",
                    failure.seed, failure.step, failure.error
                );
                return Err((failure.seed, line, failure.to_string()));
            }
        };
        let load = &heavy.load;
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
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        let (stats, disk, checked) = (&report.stats, &report.disk, &report.checked);
        Ok([
            stats.requests,
            stats.outcomes,
            stats.crashes,
            stats.restarts,
            stats.stops,
            stats.recoveries,
            stats.failed_recoveries,
            stats.from_snapshot,
            load.short_logs,
            stats.mid_append,
            stats.lost,
            stats.kept,
            disk.failed_syncs,
            disk.failed_writes,
            world.snapshots().saved(),
            world.snapshots().failed(),
            load.duplicates,
            load.rejected,
            load.refused_stopped,
            load.refused_overloaded + load.refused_otherwise,
            load.pushes,
            load.ended,
            load.cut_off,
            checked.records,
            checked.acknowledged,
            checked.replays,
            checked.snapshots,
            checked.duplicates,
            looked_up,
        ])
    });
    let failures: Vec<&(u64, String, String)> =
        runs.iter().filter_map(|run| run.as_ref().err()).collect();
    if let Some((seed, _, first)) = failures.first() {
        for (_, line, _) in &failures {
            println!("{line}");
        }
        panic!(
            "{} of {count} seeds failed, listed above. The first of them:\n{first}(ZR_SIM_SEED={seed} ZR_SIM_STEPS={steps} runs that seed alone)",
            failures.len()
        );
    }
    let runs: Vec<[u64; 29]> = runs.into_iter().flatten().collect();
    let [
        requests,
        outcomes,
        crashes,
        restarts,
        stops,
        recoveries,
        failed_recoveries,
        from_snapshot,
        short_logs,
        mid_append,
        lost,
        kept,
        failed_syncs,
        failed_writes,
        saved,
        failed_saves,
        duplicates,
        rejected,
        refused_stopped,
        refused_otherwise,
        pushes,
        ended,
        cut_off,
        records,
        acknowledged,
        replays,
        snapshots,
        sent_again,
        looked_up,
    ] = total(&runs);
    println!("{count} seeds of {steps} steps:");
    println!(
        "  {requests} requests, {outcomes} outcomes, {cut_off} requests cut off by a recovery"
    );
    println!(
        "  {crashes} crashes, {restarts} restarts, {stops} stops ({failed_syncs} failed syncs, {failed_writes} failed writes)"
    );
    println!(
        "  {recoveries} recoveries, {failed_recoveries} more that failed and were tried again: {from_snapshot} from a snapshot, {short_logs} with the start of the log released, {mid_append} with records not yet durable ({lost} records lost, {kept} kept)"
    );
    println!("  {saved} snapshots saved, {failed_saves} saves failed");
    println!(
        "  {duplicates} duplicates, {rejected} rejections, {refused_stopped} refusals by stopped engines, {refused_otherwise} other refusals, {pushes} items pushed, {ended} subscribers told of a stop"
    );
    println!(
        "  checked: {records} records and {acknowledged} acknowledged commands against the history, {replays} states and {snapshots} snapshots against a replay, {sent_again} commands sent again, {looked_up} acknowledged commands looked up in the log"
    );
    if one_seed() || steps < 100 || count < 20 {
        return;
    }
    // A soak in which nothing went wrong would pass too.
    for (what, n) in [
        ("crashes", crashes),
        ("restarts", restarts),
        ("stops", stops),
        ("recoveries from a snapshot", from_snapshot),
        ("recoveries with the start of the log released", short_logs),
        ("recoveries with records not yet durable", mid_append),
        ("failed saves", failed_saves),
        ("duplicates", duplicates),
        ("rejections", rejected),
        ("refusals by stopped engines", refused_stopped),
        ("subscribers told of a stop", ended),
        ("states compared", replays),
        ("snapshots compared", snapshots),
    ] {
        assert!(n >= count, "only {n} {what} in {count} seeds");
    }
    assert!(
        lost >= count && kept >= count,
        "only {lost} records lost and {kept} kept"
    );
    assert!(
        sent_again >= 10 * count,
        "only {sent_again} commands were sent again"
    );
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}
