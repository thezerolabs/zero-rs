//! Readers of a partition's tables in world W0: the standby's versions are
//! published to them as the runtime's follower publishes them, and at the
//! world's steps views are taken, read, kept and read again, and waits are
//! made, across crashes and restarts. Every row a view reads equals the
//! oracle's reference at the view's position.

mod common;

use common::{IdemKey, Rng, each, one_seed, seeds};
use zero_rs_sim::{ReaderSteps, SimConfig, World};
use zr_engine::EngineConfig;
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

/// A command the seed picks, with its routing key: the writes of each
/// kind a reader reads.
fn pick(rng: &mut Rng) -> (Vec<u8>, Command) {
    let a = item(rng.below(ITEMS));
    match rng.below(10) {
        0..=3 => (
            a.clone(),
            Command::Put {
                item: a,
                value: rng.next_u64().to_le_bytes().to_vec(),
            },
        ),
        4 | 5 => (a.clone(), Command::Bump { item: a }),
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
        8 => {
            let counter = format!("count-{}", rng.below(6)).into_bytes();
            let n = rng.range(1, 100) as i64 - 50;
            (counter.clone(), Command::Add { counter, n })
        }
        _ => {
            let tag = format!("copy-{}", rng.below(6)).into_bytes();
            (a.clone(), Command::Copy { item: a, tag })
        }
    }
}

fn w0(seed: u64, steps: u64) -> ReaderSteps {
    let mut world = World::new(Shelf::new(), cfg(seed)).expect("the world starts");
    let mut idem = (seed as u128) << 64;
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
        if roll < 2 {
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
    let steps = world
        .reader_steps()
        .expect("an application with tables has readers");
    if steps.found > 0 {
        fail(&world, format!("the readers found {steps:?}"));
    }
    steps
}

#[test]
fn w0_readers_read_every_row_as_the_oracle_holds_it_at_the_views_position() {
    let seen = each(seeds(0, 16), |seed| w0(seed, 1_200));
    if one_seed() {
        return;
    }
    let mut total = ReaderSteps::default();
    for one in &seen {
        total.published += one.published;
        total.views += one.views;
        total.compared += one.compared;
        total.scans += one.scans;
        total.reread += one.reread;
        total.expired += one.expired;
        total.behind += one.behind;
    }
    println!("w0 readers: {total:?}");
    // The readers read, and each kind of step was taken.
    assert!(total.views > 100, "{total:?}");
    assert!(total.scans > 16, "{total:?}");
    assert!(total.compared > 1_000, "{total:?}");
    assert!(total.reread > 100, "{total:?}");
    assert!(total.expired > 0, "{total:?}");
    assert!(total.behind > 100, "{total:?}");
}
