//! Driving a world through a seeded mix of load, time and faults.

use std::fmt;
use std::fmt::Debug;
use std::sync::Arc;

use zr_base::Rng;
use zr_core::{App, Lsn, Nanos};
use zr_engine::Outcome;
use zr_io::SimStats;

use crate::history::Checked;
use crate::world::{World, WorldStats};
use crate::{SimConfig, SimError};

/// How many lines of the transcript a [`Failure`] prints.
const SHOWN: usize = 80;

/// How often a recovery that fails with an I/O error is tried again.
const TRIES: u32 = 8;

/// What issues the requests of a run.
///
/// A closure that takes the world, a generator and the step number is a
/// workload too.
pub trait Workload<A: App> {
    /// Issues the requests of one step through `world`. `rng` is the
    /// workload's own generator, split off the world's at the start of the
    /// run.
    fn step(&mut self, world: &mut World<A>, rng: &mut Rng, step: u64);

    /// Sees every outcome the engine releases, in order, with its token.
    fn outcome(&mut self, _token: u64, _outcome: &Outcome<A>) {}

    /// Told after every recovery, before the check. A request that had no
    /// answer by now never gets one.
    fn recovered(&mut self, _world: &mut World<A>) {}
}

impl<A: App, F: FnMut(&mut World<A>, &mut Rng, u64)> Workload<A> for F {
    fn step(&mut self, world: &mut World<A>, rng: &mut Rng, step: u64) {
        self(world, rng, step)
    }
}

/// What happens in a run besides the workload, and how often. Chances are
/// `(times, out of)`.
#[derive(Clone, Debug)]
pub struct Plan {
    /// How many steps to run. In each step the workload issues requests and
    /// then time passes.
    pub steps: u64,
    /// The shortest and the longest time that passes in one step.
    pub advance: (Nanos, Nanos),
    /// The chance, at each step, that the machine crashes.
    pub crash: (u64, u64),
    /// The chance, at each step, that the process is restarted without a
    /// crash of the machine.
    pub restart: (u64, u64),
    /// The chance that such a restart is a graceful one, before which the
    /// engine is left to settle. Otherwise the process goes at once, with
    /// whatever it had in flight.
    pub graceful: (u64, u64),
    /// The chance, at each step, that the next sync is made to fail.
    pub fail_sync: (u64, u64),
    /// The chance, at each step, that the next write is made to fail.
    pub fail_write: (u64, u64),
    /// The chance, at each step, that the next save of a snapshot is made to
    /// fail.
    pub fail_save: (u64, u64),
    /// The chance, at each step, that the next sync in the directory of a
    /// view or a sink is made to fail. Which one is chosen at random. A
    /// world without views or sinks draws nothing for this.
    pub fail_follower_sync: (u64, u64),
    /// The same for the next write in such a directory.
    pub fail_follower_write: (u64, u64),
    /// The chance, at a recovery that the snapshot before the newest one
    /// can start from, that the newest one is lost first.
    pub lose_snapshot: (u64, u64),
    /// The chance, at a recovery that the snapshot before the newest one
    /// can start from, that the newest one is damaged first.
    pub damage_snapshot: (u64, u64),
    /// How many steps a stopped engine is left stopped, with the workload
    /// still running, before it is recovered by a crash or a restart.
    pub stopped_steps: u64,
    /// Whether to go on when a check after a recovery finds a broken rule,
    /// so that the run shows everything it breaks. It still fails at the
    /// end, with every violation.
    pub keep_going: bool,
}

impl Plan {
    /// A plan with no faults: only load and time.
    pub fn calm(steps: u64) -> Plan {
        Plan {
            steps,
            advance: (10_000, 150_000),
            crash: (0, 1),
            restart: (0, 1),
            graceful: (1, 2),
            fail_sync: (0, 1),
            fail_write: (0, 1),
            fail_save: (0, 1),
            fail_follower_sync: (0, 1),
            fail_follower_write: (0, 1),
            lose_snapshot: (0, 1),
            damage_snapshot: (0, 1),
            stopped_steps: 4,
            keep_going: false,
        }
    }
}

impl Default for Plan {
    /// Two hundred steps with a bit of everything.
    fn default() -> Plan {
        Plan {
            crash: (1, 30),
            restart: (1, 50),
            fail_sync: (1, 60),
            fail_write: (1, 90),
            fail_save: (1, 40),
            fail_follower_sync: (1, 40),
            fail_follower_write: (1, 60),
            lose_snapshot: (1, 5),
            damage_snapshot: (1, 5),
            ..Plan::calm(200)
        }
    }
}

/// What a run that kept every rule leaves behind.
#[derive(Clone, Debug)]
pub struct Report {
    /// The seed of the run.
    pub seed: u64,
    /// The whole transcript.
    pub transcript: Vec<String>,
    /// The engine's state at the end, as snapshot bytes, after everything
    /// was durable.
    pub state: Vec<u8>,
    /// The world's counters.
    pub stats: WorldStats,
    /// The disk's counters.
    pub disk: SimStats,
    /// What the checks looked at, summed over the run.
    pub checked: Checked,
    /// What the last check looked at, the one made at the end. Its
    /// `replays` is 1 if everything was durable by then, so that the state
    /// could be compared with a replay of the log.
    pub last: Checked,
}

/// A run that broke a rule or could not go on.
#[derive(Debug)]
pub struct Failure {
    /// The seed of the run. The same seed, configuration, plan and workload
    /// fail the same way again.
    pub seed: u64,
    /// The step at which it failed.
    pub step: u64,
    /// What went wrong.
    pub error: SimError,
    /// The transcript up to the failure.
    pub transcript: Vec<String>,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "seed {} failed at step {}: {}",
            self.seed, self.step, self.error
        )?;
        let from = self.transcript.len().saturating_sub(SHOWN);
        writeln!(
            f,
            "the last {} lines of the transcript:",
            self.transcript.len() - from
        )?;
        for line in &self.transcript[from..] {
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Failure {}

/// Makes a world from `cfg` and drives it through `plan` with `workload`.
///
/// The check runs after every recovery and once more at the end, when
/// everything has settled. The first failed check, or a recovery that
/// fails, ends the run with a [`Failure`] that carries the seed and the
/// transcript. With [`Plan::keep_going`] a failed check ends the run only
/// at the end.
pub fn run<A, W>(
    app: impl Into<Arc<A>>,
    cfg: SimConfig,
    plan: &Plan,
    workload: &mut W,
) -> Result<Report, Box<Failure>>
where
    A: App,
    A::Command: Clone + Debug,
    A::Query: Debug,
    A::Reply: Debug,
    A::Rejection: Debug,
    A::Answer: Debug,
    W: Workload<A>,
{
    let seed = cfg.seed;
    let mut world = World::new(app, cfg).map_err(|error| {
        Box::new(Failure {
            seed,
            step: 0,
            error,
            transcript: Vec::new(),
        })
    })?;
    drive(&mut world, plan, workload)
}

/// Drives a world that exists already through `plan` with `workload`. See
/// [`run`].
pub fn drive<A, W>(
    world: &mut World<A>,
    plan: &Plan,
    workload: &mut W,
) -> Result<Report, Box<Failure>>
where
    A: App,
    A::Command: Clone + Debug,
    A::Query: Debug,
    A::Reply: Debug,
    A::Rejection: Debug,
    A::Answer: Debug,
    W: Workload<A>,
{
    let seed = world.config().seed;
    let mut rng = world.rng().fork();
    let mut load = world.rng().fork();
    let mut checked = Checked::default();
    let mut last = Checked::default();
    let mut step = 0;
    let done = (|| {
        let mut stopped_for = 0;
        while step < plan.steps {
            if !world.is_up() {
                recover(world, plan, workload, &mut rng, false, &mut checked)?;
            }
            workload.step(world, &mut load, step);
            if rng.chance(plan.fail_sync.0, plan.fail_sync.1) {
                world.fail_next_syncs(1);
            }
            if rng.chance(plan.fail_write.0, plan.fail_write.1) {
                world.fail_next_writes(1);
            }
            if rng.chance(plan.fail_save.0, plan.fail_save.1) {
                world.note("the next save of a snapshot will fail");
                world.snapshots().fail_next_saves(1);
            }
            let dirs = world.follower_dirs();
            if !dirs.is_empty() {
                if rng.chance(plan.fail_follower_sync.0, plan.fail_follower_sync.1) {
                    let dir = &dirs[rng.below(dirs.len() as u64) as usize];
                    world.fail_next_syncs_in(dir, 1);
                }
                if rng.chance(plan.fail_follower_write.0, plan.fail_follower_write.1) {
                    let dir = &dirs[rng.below(dirs.len() as u64) as usize];
                    world.fail_next_writes_in(dir, 1);
                }
            }
            let nanos = rng.range(plan.advance.0.min(plan.advance.1), plan.advance.1);
            for (token, outcome) in world.advance(nanos) {
                workload.outcome(token, &outcome);
            }
            if world.engine().is_stopped() {
                stopped_for += 1;
                if stopped_for > plan.stopped_steps {
                    stopped_for = 0;
                    let crash = rng.chance(1, 2);
                    recover(world, plan, workload, &mut rng, crash, &mut checked)?;
                }
            } else if rng.chance(plan.crash.0, plan.crash.1) {
                recover(world, plan, workload, &mut rng, true, &mut checked)?;
            } else if rng.chance(plan.restart.0, plan.restart.1) {
                if rng.chance(plan.graceful.0, plan.graceful.1) {
                    for (token, outcome) in world.settle() {
                        workload.outcome(token, &outcome);
                    }
                }
                recover(world, plan, workload, &mut rng, false, &mut checked)?;
            }
            step += 1;
        }
        // The end: let everything become durable, then look once more. A
        // failure that was still waiting to strike may stop the engine on
        // the way, so this is tried a few times.
        for _ in 0..TRIES {
            for (token, outcome) in world.settle() {
                workload.outcome(token, &outcome);
            }
            if !world.engine().is_stopped() {
                break;
            }
            recover(world, plan, workload, &mut rng, false, &mut checked)?;
        }
        last = world.check()?;
        checked.absorb(&last);
        Ok(())
    })();
    match done {
        Ok(()) => Ok(Report {
            seed,
            transcript: world.transcript().to_vec(),
            state: world.snapshot_bytes(),
            stats: world.stats().clone(),
            disk: world.disk().stats(),
            checked,
            last,
        }),
        Err(error) => Err(Box::new(Failure {
            seed,
            step,
            error,
            transcript: world.transcript().to_vec(),
        })),
    }
}

/// Recovers the world by a crash or a restart, after losing or damaging the
/// newest snapshot if the plan says so, and checks it.
fn recover<A, W>(
    world: &mut World<A>,
    plan: &Plan,
    workload: &mut W,
    rng: &mut Rng,
    crash: bool,
    checked: &mut Checked,
) -> Result<(), SimError>
where
    A: App,
    A::Command: Clone + Debug,
    A::Query: Debug,
    A::Reply: Debug,
    A::Rejection: Debug,
    A::Answer: Debug,
    W: Workload<A>,
{
    // The log is kept from the snapshot before the newest one, so the
    // newest can go only while that one is there to fall back on. Two
    // intact files are not enough: after a recovery the newest is the one
    // recovered from until the replica saves again, and an old file that a
    // crash brought back is older than what the log reaches back to. Views
    // and sinks can keep more of the log, never less, so what it holds is
    // asked of the log itself.
    let held = world.snapshots().intact().unwrap_or_default();
    let first = world.first_held().unwrap_or(Lsn(u64::MAX));
    if let [.., (before, _), _] = &held[..]
        && first <= before.next()
    {
        let gone = if rng.chance(plan.lose_snapshot.0, plan.lose_snapshot.1) {
            world.snapshots().lose_newest().map(|at| (at, "lost"))
        } else if rng.chance(plan.damage_snapshot.0, plan.damage_snapshot.1) {
            world.snapshots().damage_newest().map(|at| (at, "damaged"))
        } else {
            None
        };
        if let Some((at, how)) = gone {
            world.note(format!("the snapshot at {at} is {how}"));
        }
    }
    let mut tries = 0;
    loop {
        let recovered = if crash {
            world.crash()
        } else {
            world.restart()
        };
        match recovered {
            Ok(_) => break,
            // An injected failure struck while the log was being opened.
            // The process starts again, as it would.
            Err(e) if e.is_io() && tries < TRIES => tries += 1,
            Err(e) => return Err(e),
        }
    }
    workload.recovered(world);
    match world.check() {
        Ok(looked_at) => checked.absorb(&looked_at),
        Err(SimError::Broken(_)) if plan.keep_going => {}
        Err(e) => return Err(e),
    }
    Ok(())
}
