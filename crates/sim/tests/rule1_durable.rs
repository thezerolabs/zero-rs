//! Rule 1: nothing is acknowledged before it is durable, so nothing that
//! was acknowledged is ever lost.
//!
//! The first test runs the engine and the log as they are. The others put
//! something broken in their place and expect the same check to say so,
//! which is how it is known that the first test can fail.

mod common;

use common::*;
use zr_core::{Log, LogError, LogReader, Records};
use zr_engine::{Durability, EngineConfig};
use zr_io::SimClock;

const SEEDS: u64 = 60;

/// A disk on which an unsynced write never survives a crash whole, and on
/// which a sync takes a few steps. A record that was acknowledged before it
/// was synced is then gone after a crash, and most crashes come while an
/// append is in flight.
fn harsh(seed: u64) -> SimConfig {
    let faults = Faults {
        crash_keep: (0, 1),
        latency: (100_000, 600_000),
        ..Faults::default()
    };
    SimConfig {
        seed,
        faults,
        ..SimConfig::default()
    }
}

/// Load, time, and a crash every dozen steps or so, at whatever moment the
/// seed picks. The check runs after every recovery. A run that breaks a
/// rule goes on to the end, to show everything it breaks.
fn plan() -> Plan {
    Plan {
        crash: (1, 12),
        keep_going: true,
        ..Plan::calm(160)
    }
}

#[test]
fn nothing_acknowledged_is_lost_however_the_crashes_fall() {
    let runs = each(seeds(1_000, SEEDS), |seed| {
        let mut world = world(harsh(seed));
        let mut load = Load::new(Mix::all());
        let report = passed(drive(&mut world, &plan(), &mut load));
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        // The same thing once more without the world's own check: read the
        // log and look for every command this test saw acknowledged.
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        if report.last.replays != 1 {
            fail(&world, "the run did not end with everything durable");
        }
        [
            report.stats.crashes,
            report.stats.mid_append,
            report.stats.lost,
            report.last.acknowledged,
            looked_up,
        ]
    });
    let [crashes, mid_append, lost, acknowledged, looked_up] = total(&runs);
    println!(
        "{crashes} crashes, {mid_append} mid-append, {lost} records lost, {acknowledged} acknowledged"
    );
    if one_seed() {
        return;
    }
    // The run is worth something only if the crashes did hit appends in
    // flight and did take records with them.
    assert!(crashes >= 5 * SEEDS, "only {crashes} crashes");
    assert!(
        mid_append >= SEEDS,
        "only {mid_append} crashes came while records were not durable"
    );
    assert!(lost >= SEEDS, "only {lost} records were lost in all");
    assert!(
        acknowledged >= 20 * SEEDS,
        "only {acknowledged} acknowledged commands were checked"
    );
    assert_eq!(
        looked_up, acknowledged,
        "the test and the world count the acknowledged commands alike"
    );
}

/// A log that says an append is durable as soon as it has begun.
///
/// The append itself goes on behind its back. When the next one begins, it
/// waits for the one before, as a log that queues its writes would.
struct Hasty {
    inner: Box<dyn Log>,
    clock: SimClock,
    last: Lsn,
    /// Whether the log underneath is still writing.
    flying: bool,
    /// What to report at the next poll.
    report: Option<Lsn>,
}

impl Hasty {
    fn wrap(inner: Box<dyn Log>, clock: &SimClock) -> Box<dyn Log> {
        let last = inner.last();
        Box::new(Hasty {
            inner,
            clock: clock.clone(),
            last,
            flying: false,
            report: None,
        })
    }
}

impl Log for Hasty {
    fn last(&self) -> Lsn {
        self.last
    }

    fn first(&self) -> Lsn {
        self.inner.first()
    }

    fn max_batch(&self) -> usize {
        self.inner.max_batch()
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        while self.flying {
            match self.inner.poll_append() {
                Some(result) => {
                    self.flying = false;
                    result?;
                }
                None => self.clock.advance(10_000),
            }
        }
        self.inner.begin_append(records)?;
        self.flying = true;
        self.last = Lsn(self.last.0 + records.len() as u64);
        self.report = Some(self.last);
        Ok(())
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        while self.flying {
            match self.inner.poll_append() {
                Some(result) => {
                    self.flying = false;
                    result?;
                }
                None => self.clock.advance(10_000),
            }
        }
        self.inner.begin_change(record)?;
        self.flying = true;
        self.last = self.last.next();
        self.report = Some(self.last);
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.report.take().map(Ok)
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        self.inner.replay(from, visit)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        self.inner.reader()
    }
}

#[track_caller]
fn hasty_world(cfg: SimConfig) -> World<Ledger> {
    let seed = cfg.seed;
    World::with_log(Ledger, cfg, Hasty::wrap)
        .unwrap_or_else(|e| panic!("seed {seed}: the world could not start: {e}"))
}

/// A few deposits with idempotency keys, offered and not yet waited for.
fn deposits(world: &mut World<Ledger>, rng: &mut Rng) -> Vec<u64> {
    (0..rng.range(1, 6))
        .map(|i| {
            let key = ACCOUNTS[rng.below(ACCOUNTS.len() as u64) as usize];
            world.command(
                key,
                Some(IdemKey(0xACED_0000 + i as u128)),
                Command::Deposit(rng.range(1, 100)),
            )
        })
        .collect()
}

/// The check has to say `Early` and `Lost`, and nothing may have survived.
#[track_caller]
fn expect_caught(world: &mut World<Ledger>, acknowledged: usize) {
    // Before any crash, the outcomes are known to have come out early.
    match world.check() {
        Err(e) if e.breaks(Rule::Early) && !e.breaks(Rule::Lost) => {}
        other => fail(world, format!("before the crash the check said {other:?}")),
    }
    // The crash takes what was acknowledged. Recovery itself goes well.
    let recovery = world.crash();
    let recovery = ok(world, recovery);
    if recovery.last != Lsn::ZERO {
        fail(
            world,
            format!("the log kept records up to {}", recovery.last),
        );
    }
    match world.check() {
        Err(e) if e.breaks(Rule::Lost) => {
            let lost = e
                .violations()
                .iter()
                .filter(|v| v.rule == Rule::Lost)
                .count();
            if lost != acknowledged {
                fail(
                    world,
                    format!(
                        "{acknowledged} acknowledged commands were lost and {lost} were reported: {e}"
                    ),
                );
            }
        }
        other => fail(world, format!("after the crash the check said {other:?}")),
    }
}

#[test]
fn a_log_that_reports_success_before_it_syncs_is_caught() {
    each(seeds(1_100, SEEDS), |seed| {
        // Nothing unsynced survives a crash, and a sync takes a while.
        let faults = Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            latency: (400_000, 900_000),
            ..Faults::default()
        };
        let mut world = hasty_world(SimConfig {
            seed,
            faults,
            ..SimConfig::default()
        });
        let mut rng = Rng::new(seed);
        let tokens = deposits(&mut world, &mut rng);

        // The append begins, and at the next look the log calls it durable.
        let mut outcomes = world.advance(rng.range(1, 50_000));
        outcomes.extend(world.advance(rng.range(1, 50_000)));
        for token in &tokens {
            let (_, _, duplicate) = accepted(&world, &outcomes, *token);
            assert!(!duplicate);
        }
        let durable = world.records();
        if !ok(&world, durable).is_empty() {
            fail(&world, "the log on the disk was durable already");
        }
        expect_caught(&mut world, tokens.len());
    });
}

#[test]
fn the_run_that_passes_with_the_real_log_fails_at_every_seed_with_that_one() {
    // The same seeds, disk, plan and load as the test at the top.
    let runs = each(seeds(1_000, SEEDS), |seed| {
        let mut world = hasty_world(harsh(seed));
        let mut load = Load::new(Mix::all());
        match drive(&mut world, &plan(), &mut load) {
            Err(failure)
                if failure.error.breaks(Rule::Early) || failure.error.breaks(Rule::Lost) =>
            {
                [
                    u64::from(failure.error.breaks(Rule::Early)),
                    u64::from(failure.error.breaks(Rule::Lost)),
                ]
            }
            Err(failure) => panic!("the run failed for another reason: {failure}"),
            Ok(_) => fail(
                &world,
                "the run passed with a log that reports success before it syncs",
            ),
        }
    });
    // Every seed is caught at the release. Nearly all are caught a second
    // time, by a crash that takes an acknowledged record.
    let [early, lost] = total(&runs);
    let all = runs.len() as u64;
    println!(
        "of {all} seeds, {early} released an outcome early and {lost} lost an acknowledged record in a crash"
    );
    if one_seed() {
        return;
    }
    assert_eq!(
        early, all,
        "every seed releases outcomes before they are durable"
    );
    assert!(
        lost * 10 >= all * 9,
        "only {lost} of {all} seeds lost an acknowledged record"
    );
}

#[test]
fn an_engine_that_does_not_wait_for_the_log_is_caught() {
    each(seeds(1_200, SEEDS), |seed| {
        let faults = Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        };
        let engine = EngineConfig {
            durability: Durability::Relaxed,
            ..EngineConfig::default()
        };
        let mut world = world(SimConfig {
            seed,
            faults,
            engine,
            ..SimConfig::default()
        });
        let mut rng = Rng::new(seed);
        let tokens = deposits(&mut world, &mut rng);

        // The outcomes come out at once, with the append in flight.
        let outcomes = world.advance(1);
        for token in &tokens {
            let (_, _, duplicate) = accepted(&world, &outcomes, *token);
            assert!(!duplicate);
        }
        expect_caught(&mut world, tokens.len());
    });
}
