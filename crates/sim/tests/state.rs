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
            let key_opt = if world.rng().chance(1, 3) {
                None
            } else {
                idem += 1;
                Some(IdemKey(idem))
            };
            world.command(&key, key_opt, command);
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

#[test]
fn an_app_whose_state_depends_on_replay_fails_rule_diverged() {
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecodeOutcome, PartitionId, QueryCtx, SnapshotCtx,
    };

    struct ReplayOnlyStateApp;

    impl App for ReplayOnlyStateApp {
        type Command = u64;
        type Query = ();
        type Fact = u64;
        type Reply = ();
        type Answer = u64;
        type Rejection = ();
        type State = u64;

        fn init(&self, _: PartitionId) -> u64 {
            0
        }

        fn decide(
            &self,
            _: &u64,
            cmd: &u64,
            _: &DecideCtx<'_>,
            facts: &mut Vec<u64>,
        ) -> Result<(), ()> {
            facts.push(*cmd);
            Ok(())
        }

        fn apply(&self, state: &mut u64, fact: &u64, ctx: &mut ApplyCtx<'_>) {
            if ctx.replay {
                *state = state.wrapping_add(*fact);
            }
        }

        fn query(&self, state: &u64, (): &(), _: &QueryCtx<'_>) -> u64 {
            *state
        }

        fn encode_fact(&self, fact: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(&fact.to_le_bytes());
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<u64>, CodecError> {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("bad u64 fact"))?;
            Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
        }

        fn encode_reply(&self, (): &(), _: &CodecCtx<'_>, _: &mut Vec<u8>) {}

        fn decode_reply(
            &self,
            _: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<()>, CodecError> {
            Ok(DecodeOutcome::Value(()))
        }

        fn snapshot(&self, state: &u64, _: SnapshotCtx, out: &mut Vec<u8>) -> bool {
            out.extend_from_slice(&state.to_le_bytes());
            true
        }

        fn restore(&self, bytes: &[u8], _: SnapshotCtx) -> Result<u64, CodecError> {
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| CodecError::new("bad u64 snapshot"))?;
            Ok(u64::from_le_bytes(arr))
        }
    }

    let mut world = World::new(ReplayOnlyStateApp, cfg(1801)).expect("world starts");
    world.command(b"acct", Some(IdemKey(1)), 5);
    world.settle();
    let err = world
        .check()
        .expect_err("replay-dependent App::State must fail check");
    assert!(
        world.violations().iter().any(|v| v.rule == Rule::Diverged),
        "expected Rule::Diverged violation, got err={err:?}, violations={:?}",
        world.violations()
    );
}

#[test]
fn an_app_with_tables_whose_table_write_depends_on_replay_fails_rule_diverged() {
    use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecodeOutcome, PartitionId, QueryCtx, SnapshotCtx,
        TableId, TableSpec,
    };

    struct PrimaryOnlyTableApp([TableSpec; 1]);

    impl App for PrimaryOnlyTableApp {
        type Command = Vec<u8>;
        type Query = ();
        type Fact = Vec<u8>;
        type Reply = ();
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, _: PartitionId) {}

        fn tables(&self) -> &[TableSpec] {
            &self.0
        }

        fn decide(
            &self,
            (): &(),
            cmd: &Vec<u8>,
            _: &DecideCtx<'_>,
            facts: &mut Vec<Vec<u8>>,
        ) -> Result<(), ()> {
            facts.push(cmd.clone());
            Ok(())
        }

        fn apply(&self, (): &mut (), fact: &Vec<u8>, ctx: &mut ApplyCtx<'_>) {
            if !ctx.replay {
                ctx.store.put(TableId(1), ctx.key, fact);
            }
        }

        fn query(&self, (): &(), (): &(), _: &QueryCtx<'_>) {}

        fn encode_fact(&self, fact: &Vec<u8>, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
            out.extend_from_slice(fact);
        }

        fn decode_fact(
            &self,
            bytes: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
            Ok(DecodeOutcome::Value(bytes.to_vec()))
        }

        fn encode_reply(&self, (): &(), _: &CodecCtx<'_>, _: &mut Vec<u8>) {}

        fn decode_reply(
            &self,
            _: &[u8],
            _: &CodecCtx<'_>,
        ) -> Result<DecodeOutcome<()>, CodecError> {
            Ok(DecodeOutcome::Value(()))
        }

        fn snapshot(&self, (): &(), _: SnapshotCtx, _: &mut Vec<u8>) -> bool {
            true
        }

        fn restore(&self, _: &[u8], _: SnapshotCtx) -> Result<(), CodecError> {
            Ok(())
        }
    }

    let app = PrimaryOnlyTableApp([TableSpec::records(TableId(1), "items")]);
    let mut world = World::new(app, cfg(1802)).expect("table world starts");
    world.make_misses(false);
    world.command(b"item-01", Some(IdemKey(1)), b"only-primary".to_vec());
    world.settle();
    let err = world
        .check()
        .expect_err("replay-dependent table write must fail check");
    assert!(
        world.violations().iter().any(|v| v.rule == Rule::Diverged),
        "expected Rule::Diverged violation, got err={err:?}, violations={:?}",
        world.violations()
    );
}

#[test]
fn an_unkeyed_command_whose_facts_are_dropped_fails_the_oracle() {
    let mut world = World::new(Shelf::new(), cfg(1803)).expect("table world starts");
    world.make_misses(false);
    // Seed one valid record first so a fast-path accept lands on a real LSN.
    world.command(
        b"item-01",
        None,
        Command::Put {
            item: b"item-01".to_vec(),
            value: b"ok".to_vec(),
        },
    );
    world.settle();
    world.check().expect("clean before planted defect");

    world.plant_drop_unkeyed_record();
    world.command(
        b"item-02",
        None,
        Command::Put {
            item: b"item-02".to_vec(),
            value: b"dropped".to_vec(),
        },
    );
    world.settle();
    let err = world
        .check()
        .expect_err("dropped unkeyed record must fail check");
    assert!(
        world
            .violations()
            .iter()
            .any(|v| v.rule == Rule::Diverged && v.detail.starts_with("the oracle: ")),
        "expected oracle Rule::Diverged violation, got err={err:?}, violations={:?}",
        world.violations()
    );
}
