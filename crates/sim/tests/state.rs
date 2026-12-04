//! A partition whose application declares tables, in world W0: the engine's
//! table misses as the seed decides (versions late, loads run at random
//! steps, the table emptied at random moments), crashes and restarts come
//! between, and the oracle runs every command again on a reference built
//! from the log. The state the engine decides on equals the reference at
//! every position, whatever was in memory.

mod common;

use std::collections::BTreeSet;

use common::{IdemKey, Rng, each, one_seed, seeds};
use zero_rs_sim::{Rule, SimConfig, World};
use zr_core::{DecideCtx, Hooks};
use zr_engine::{EngineConfig, Outcome};
use zr_testkit::shelf::{Command, Shelf};

/// The items, few, so that keys meet.
const ITEMS: u64 = 24;

fn cfg(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        snapshot_every: 40,
        engine: EngineConfig {
            state_table_bytes: 8 << 20,
            pin_bytes: 16 << 20,
            ..EngineConfig::default()
        },
        ..SimConfig::default()
    }
}

fn item(n: u64) -> Vec<u8> {
    format!("item-{n:02}").into_bytes()
}

/// A command the seed picks, with its routing key.
fn pick(rng: &mut Rng) -> (Vec<u8>, Command) {
    let a = item(rng.below(ITEMS));
    match rng.below(14) {
        0..=2 => (
            a.clone(),
            Command::Put {
                item: a,
                value: rng.next_u64().to_le_bytes().to_vec(),
            },
        ),
        3..=5 => (a.clone(), Command::Bump { item: a }),
        6 => (a.clone(), Command::Take { item: a }),
        7 => {
            let from = rng.below(ITEMS);
            let to = from + 1 + rng.below(6);
            let command = Command::Clear {
                from: item(from),
                to: item(to),
            };
            (b"range".to_vec(), command)
        }
        8 | 9 => {
            let from = rng.below(ITEMS);
            let to = from + 1 + rng.below(ITEMS);
            let command = Command::Sum {
                from: item(from),
                to: item(to),
                tag: format!("sum-{}", rng.below(4)).into_bytes(),
            };
            (b"range".to_vec(), command)
        }
        10 => {
            let counter = format!("count-{}", rng.below(6)).into_bytes();
            let n = rng.range(1, 100) as i64 - 50;
            (counter.clone(), Command::Add { counter, n })
        }
        11 => {
            let counter = format!("count-{}", rng.below(6)).into_bytes();
            let tag = format!("seen-{}", rng.below(6)).into_bytes();
            (counter.clone(), Command::Count { counter, tag })
        }
        12 => {
            let tag = format!("copy-{}", rng.below(6)).into_bytes();
            (a.clone(), Command::Copy { item: a, tag })
        }
        _ => {
            let command = Command::Remind {
                id: rng.below(8),
                after: rng.range(1, 2_000_000),
                item: a.clone(),
            };
            (a, command)
        }
    }
}

/// What one seed saw: commands run again, rejections run again, timers run
/// again, entries compared, misses, loads, times the table was emptied,
/// crashes.
type Seen = [u64; 8];

fn w0(seed: u64, steps: u64) -> Seen {
    let mut world = World::new(Shelf::new(), cfg(seed)).expect("the world starts");
    let mut idem = (seed as u128) << 64;
    let (mut misses, mut loads) = (0, 0);
    let fail = |world: &World<Shelf>, what: String| -> ! {
        panic!("seed {seed}: {what}\n{}", world.tail(60))
    };
    for step in 0..steps {
        for _ in 0..world.rng().range(1, 4) {
            let (key, command) = pick(world.rng());
            idem += 1;
            world.command(&key, Some(IdemKey(idem)), command);
        }
        let nanos = world.rng().range(10_000, 200_000);
        world.advance(nanos);
        let roll = world.rng().below(400);
        if roll == 0 || roll == 1 {
            let engine = world.engine().stats();
            misses += engine.misses;
            loads += engine.loads;
            let recovered = if roll == 0 {
                world.crash()
            } else {
                world.restart()
            };
            if let Err(e) = recovered {
                fail(&world, format!("the recovery at step {step} failed: {e}"));
            }
        }
        if step % 97 == 96 {
            world.settle();
            if let Err(e) = world.check() {
                fail(&world, format!("the check at step {step} failed: {e:?}"));
            }
        }
    }
    world.settle();
    if let Err(e) = world.check() {
        fail(&world, format!("the last check failed: {e:?}"));
    }
    let engine = world.engine().stats();
    let oracle = world
        .oracle_stats()
        .expect("an application with tables has an oracle");
    let driver = world.driver_stats();
    if oracle.commands == 0 || oracle.entries == 0 {
        fail(&world, format!("the oracle checked too little: {oracle:?}"));
    }
    [
        oracle.commands,
        oracle.rejections,
        oracle.timers,
        oracle.entries,
        misses + engine.misses,
        loads + engine.loads,
        driver.forgotten,
        world.stats().crashes + world.stats().restarts,
    ]
}

#[test]
fn w0_state_equals_the_oracle_at_every_position() {
    let seen = each(seeds(0, 24), |seed| w0(seed, 1_200));
    if one_seed() {
        return;
    }
    let mut total = [0u64; 8];
    for one in &seen {
        for (t, n) in total.iter_mut().zip(one) {
            *t += n;
        }
    }
    let [
        commands,
        rejections,
        timers,
        entries,
        misses,
        loads,
        forgotten,
        recoveries,
    ] = total;
    println!(
        "w0: {commands} commands, {rejections} rejections and {timers} timers run again, \
         {entries} entries compared, {misses} misses, {loads} loads, {forgotten} tables \
         emptied, {recoveries} recoveries"
    );
    // The world made every kind of miss, and the oracle checked each kind
    // of record.
    assert!(misses > 100, "{misses} misses");
    assert!(loads > 10, "{loads} loads");
    assert!(forgotten > 10, "{forgotten} tables emptied");
    assert!(rejections > 10, "{rejections} rejections");
    assert!(timers > 10, "{timers} timers");
    assert!(recoveries > 10, "{recoveries} recoveries");
}

/// A hook that keeps state: it passes a command the first time it sees it
/// and replaces it with a blind put on every later run. The engine runs it
/// once for a command that does not miss; the oracle runs it twice, and
/// the second run counts.
struct Remembers(BTreeSet<String>);

impl Hooks<Shelf> for Remembers {
    fn before_decide(
        &mut self,
        command: &Command,
        _ctx: &DecideCtx<'_>,
    ) -> Result<Option<Command>, String> {
        if self.0.insert(format!("{command:?}")) {
            return Ok(None);
        }
        Ok(Some(Command::Put {
            item: b"hooked".to_vec(),
            value: b"again".to_vec(),
        }))
    }
}

/// A hook that keeps nothing: it turns every take into a delete.
struct Forgets;

impl Hooks<Shelf> for Forgets {
    fn before_decide(
        &mut self,
        command: &Command,
        _ctx: &DecideCtx<'_>,
    ) -> Result<Option<Command>, String> {
        Ok(match command {
            Command::Take { item } => Some(Command::Del { item: item.clone() }),
            _ => None,
        })
    }
}

/// Puts every item blind, then bumps and takes each, with keys resident
/// from the puts and the table never emptied, so the engine's runs never
/// miss. Returns the violations, the engine's misses and the commands the
/// oracle ran again.
fn hooked<H: Hooks<Shelf>>(make: impl FnMut() -> H + 'static) -> (Vec<String>, u64, u64) {
    let mut world = World::with_hooks(Shelf::new(), cfg(7), make).expect("the world starts");
    world.make_misses(false);
    let mut idem = 0u128;
    let mut send = |world: &mut World<Shelf, H>, command: Command, key: Vec<u8>| {
        idem += 1;
        world.command(&key, Some(IdemKey(idem)), command);
    };
    for n in 0..ITEMS {
        let value = n.to_le_bytes().to_vec();
        send(
            &mut world,
            Command::Put {
                item: item(n),
                value,
            },
            item(n),
        );
    }
    world.settle();
    for n in 0..ITEMS {
        send(&mut world, Command::Bump { item: item(n) }, item(n));
        send(&mut world, Command::Take { item: item(n) }, item(n));
    }
    let released = world.settle();
    assert!(
        released
            .iter()
            .all(|(_, o)| matches!(o, Outcome::Accepted { .. })),
        "every command is accepted"
    );
    let violations = match world.check() {
        Ok(_) => Vec::new(),
        Err(_) => world
            .violations()
            .iter()
            .map(|v| {
                assert_eq!(v.rule, Rule::Diverged, "{v}");
                v.detail.clone()
            })
            .collect(),
    };
    let misses = world.engine().stats().misses;
    let commands = world.oracle_stats().map_or(0, |o| o.commands);
    (violations, misses, commands)
}

#[test]
fn a_hook_that_keeps_state_runs_twice_in_the_oracle() {
    let (violations, misses, commands) = hooked(|| Remembers(BTreeSet::new()));
    assert_eq!(misses, 0, "the engine ran each command once");
    assert!(
        !violations.is_empty() && violations.iter().all(|v| v.starts_with("the oracle: ")),
        "the oracle, running the hook twice, disagrees with the engine: {violations:?}"
    );
    // Every command is new to the hook the first time: its second run
    // replaces each, and none agrees with its record.
    assert_eq!(commands, 0, "a command agreed with its record");
    // A hook that keeps nothing agrees with itself however often it runs.
    let (violations, misses, commands) = hooked(|| Forgets);
    assert_eq!(misses, 0);
    assert!(violations.is_empty(), "{violations:?}");
    assert_eq!(commands, 3 * ITEMS);
}
