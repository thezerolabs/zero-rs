//! Engines that hold their next append back for more commands, as they do
//! on a log whose appends wait for a full flush of a device that other logs
//! share (D419): the soak's mixture of requests, time, crashes, restarts
//! and failed syncs, writes and saves, on a log that says it shares its
//! flushes. Appends wait, some until the batch is as large as the last one
//! and some until the wait runs out, and none of the rules is broken.
//!
//! `ZR_SIM_SEEDS` sets how many seeds run and `ZR_SIM_STEPS` how many steps
//! each takes. `ZR_SIM_SEED` runs one seed alone.

mod common;

use std::time::Duration;

use common::*;
use zr_core::{Log, LogError, LogReader, Records};
use zr_io::SimClock;

/// How many seeds run unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 300;
/// How many steps a seed takes unless `ZR_SIM_STEPS` says otherwise.
const STEPS: u64 = 300;

/// The log on the simulated disk, which says that its appends wait for a
/// full flush shared with other logs.
struct Sharing(Box<dyn Log>);

impl Sharing {
    fn wrap(inner: Box<dyn Log>, _clock: &SimClock) -> Box<dyn Log> {
        Box::new(Sharing(inner))
    }
}

impl Log for Sharing {
    fn last(&self) -> Lsn {
        self.0.last()
    }

    fn first(&self) -> Lsn {
        self.0.first()
    }

    fn max_batch(&self) -> usize {
        self.0.max_batch()
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.0.begin_append(records)
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        self.0.begin_change(record)
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.0.poll_append()
    }

    fn wait_append(&mut self, timeout: Duration) {
        self.0.wait_append(timeout);
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.0.wait_ends_on_bell()
    }

    fn shares_full_flushes(&self) -> bool {
        true
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.0.replay(from, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.0.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        self.0.reader()
    }

    fn close(&mut self) -> Result<(), LogError> {
        self.0.close()
    }
}

/// The configuration of a seed: the soak's, with appends that take from a
/// few tens of microseconds to a few milliseconds, so that a wait lasts
/// from less than a step to several.
fn cfg(seed: u64) -> SimConfig {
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
    let latency = [
        (20_000, 200_000),
        (100_000, 600_000),
        (1_000_000, 3_000_000),
    ][(seed / 3 % 3) as usize];
    SimConfig {
        seed,
        faults: Faults { latency, ..crash },
        segment_size: [4096, 8192, 65_536][(seed / 9 % 3) as usize],
        snapshot_every: [0, 6, 25][(seed / 27 % 3) as usize],
        release: !(seed / 81).is_multiple_of(3),
        ..SimConfig::default()
    }
}

/// The usual load, and the waits of every engine the run had: those of
/// the engines before the last recovery, and of the one since, as it last
/// counted them.
struct Gathering {
    load: Load,
    before: (u64, u64),
    since: (u64, u64),
}

impl Gathering {
    fn counts(&self) -> (u64, u64) {
        (self.before.0 + self.since.0, self.before.1 + self.since.1)
    }
}

impl Workload<Ledger> for Gathering {
    fn step(&mut self, world: &mut World<Ledger>, rng: &mut Rng, step: u64) {
        if world.is_up() {
            let stats = world.engine().stats();
            self.since = (stats.gathers, stats.gather_timeouts);
        }
        self.load.step(world, rng, step);
    }

    fn outcome(&mut self, token: u64, outcome: &Outcome<Ledger>) {
        self.load.outcome(token, outcome);
    }

    fn recovered(&mut self, world: &mut World<Ledger>) {
        self.before = self.counts();
        self.since = (0, 0);
        self.load.recovered(world);
    }
}

#[test]
fn engines_that_wait_for_more_commands_keep_every_rule() {
    let all = soak_seeds(120_000, SEEDS);
    let steps = soak_steps(STEPS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let cfg = cfg(seed);
        let mut world = World::with_log(Ledger, cfg, Sharing::wrap)
            .unwrap_or_else(|e| panic!("seed {seed}: the world could not start: {e}"));
        let mut gathering = Gathering {
            load: Load::new(Mix::all()),
            before: (0, 0),
            since: (0, 0),
        };
        let plan = Plan {
            steps,
            ..Plan::default()
        };
        let report = match drive(&mut world, &plan, &mut gathering) {
            Ok(report) => report,
            Err(failure) => {
                return Err((failure.seed, failure.to_string()));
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
        if let Err(e) = gathering.load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = gathering.load.acknowledged_are_in_the_log(&mut world);
        if world.is_up() {
            let stats = world.engine().stats();
            gathering.since = (stats.gathers, stats.gather_timeouts);
        }
        let (gathers, timeouts) = gathering.counts();
        let (stats, checked) = (&report.stats, &report.checked);
        Ok([
            stats.requests,
            stats.outcomes,
            stats.crashes,
            stats.restarts,
            stats.stops,
            checked.records,
            checked.acknowledged,
            checked.replays,
            looked_up,
            gathers,
            timeouts,
        ])
    });
    let failures: Vec<&(u64, String)> = runs.iter().filter_map(|run| run.as_ref().err()).collect();
    if let Some((seed, first)) = failures.first() {
        panic!(
            "{} of {count} seeds failed. The first of them:\n{first}(ZR_SIM_SEED={seed} ZR_SIM_STEPS={steps} runs that seed alone)",
            failures.len()
        );
    }
    let runs: Vec<[u64; 11]> = runs.into_iter().flatten().collect();
    let [
        requests,
        outcomes,
        crashes,
        restarts,
        stops,
        records,
        acknowledged,
        replays,
        looked_up,
        gathers,
        timeouts,
    ] = total(&runs);
    println!("{count} seeds of {steps} steps:");
    println!(
        "  {requests} requests, {outcomes} outcomes; {crashes} crashes, {restarts} restarts, {stops} stops"
    );
    println!(
        "  {gathers} appends held back for more commands, {timeouts} of them until the wait ran out"
    );
    println!(
        "  checked: {records} records and {acknowledged} acknowledged commands against the history, {replays} states against a replay, {looked_up} acknowledged commands looked up in the log"
    );
    if one_seed() || steps < 100 || count < 20 {
        return;
    }
    assert!(
        timeouts > 0 && gathers > timeouts,
        "{gathers} waits, {timeouts} of them until they ran out: both kinds of end are wanted"
    );
    assert!(crashes > 0 && stops > 0 && looked_up > 0);
}
