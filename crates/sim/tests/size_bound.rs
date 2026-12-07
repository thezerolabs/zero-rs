//! The size bound: a command whose record does not fit in one append is
//! refused as too large, and leaves nothing behind.

mod common;

use common::*;
use zr_core::record::RecordWriter;
use zr_core::{App, CodecCtx, Log, Position, Timestamp};
use zr_io::{SimClock, SimDisk};
use zr_testkit::ledger::Fact;
use zr_wal::{Wal, WalConfig};

const SEEDS: u64 = 60;

/// The most one append to a log with segments of this size takes, as the
/// log itself says.
fn max_batch(segment_size: u64) -> usize {
    let disk = SimDisk::new(0, SimClock::new(0));
    let wal = Wal::open(
        disk.dir("scratch"),
        WalConfig {
            segment_size,
            ..WalConfig::default()
        },
    )
    .expect("an empty log opens");
    wal.max_batch()
}

/// The room the record of `Pad(len)` for `key` takes in a batch: the record
/// and the four bytes of its length.
fn framed(key: &[u8], len: usize) -> usize {
    let mut record = Vec::new();
    let mut writer = RecordWriter::begin(&mut record, Timestamp(0), None, None, key, &[]);
    let cctx = CodecCtx::new(
        0,
        key,
        Position {
            partition: 0,
            lsn: Lsn::ZERO,
        },
    );
    writer.fact(|out| Ledger.encode_fact(&Fact::Padded(vec![0xAB; len]), &cctx, out));
    writer.finish();
    record.len() + 4
}

/// The longest padding for `key` whose record still fits in `room` bytes.
fn longest_that_fits(key: &[u8], room: usize) -> usize {
    let (mut fits, mut too_long) = (0, room);
    while too_long - fits > 1 {
        let middle = fits + (too_long - fits) / 2;
        if framed(key, middle) <= room {
            fits = middle;
        } else {
            too_long = middle;
        }
    }
    fits
}

#[track_caller]
fn refused_as_too_large(world: &World<Ledger>, outcomes: &[Out], token: u64) {
    match answer(world, outcomes, token) {
        Outcome::Refused(refusal) if refusal.code == RefusalCode::TooLarge => {}
        other => fail(
            world,
            format!("the oversized command {token} was answered {other:?}"),
        ),
    }
}

#[test]
fn a_record_that_does_not_fit_is_refused_and_leaves_nothing_behind() {
    each(seeds(7_000, SEEDS), |seed| {
        let mut rng = Rng::new(seed);
        let segment_size = 4096 * rng.range(1, 16);
        let room = max_batch(segment_size);
        let mut world = world(SimConfig {
            seed,
            segment_size,
            ..SimConfig::default()
        });
        let mut load = Load::new(Mix::plain());
        let key = ACCOUNTS[rng.below(ACCOUNTS.len() as u64) as usize];
        let fits = longest_that_fits(key, room);
        assert_eq!(
            framed(key, fits),
            room,
            "the padding can be made to fill an append exactly"
        );

        // Some load, left in the middle of things: there may be an append in
        // flight and a batch being built.
        for _ in 0..rng.range(3, 25) {
            load.one(&mut world, &mut rng);
            if rng.chance(1, 2) {
                let outcomes = world.advance(rng.range(10_000, 100_000));
                load.seen(outcomes);
            }
        }

        // One byte too many, many bytes too many, and with an idempotency
        // key. Each is refused, and nothing has changed.
        let idem = IdemKey(0x51_2E);
        let mut oversized = Vec::new();
        for (extra, idem) in [
            (1, None),
            (1 + rng.below(100_000) as usize, None),
            (1, Some(idem)),
        ] {
            let before = world.snapshot_bytes();
            let assigned = world.engine().assigned();
            oversized.push(load.ask(&mut world, |w| {
                w.command(key, idem, Command::Pad(fits + extra))
            }));
            if world.snapshot_bytes() != before {
                fail(&world, "an oversized command changed the state");
            }
            if world.engine().assigned() != assigned {
                fail(&world, "an oversized command was given a position");
            }
            // The load goes on around it.
            load.one(&mut world, &mut rng);
        }
        let mut outcomes = load.seen(world.settle());
        for token in &oversized {
            refused_as_too_large(&world, &outcomes, *token);
        }
        if world.engine().is_stopped() {
            fail(
                &world,
                "the engine stopped over a command that was too large",
            );
        }
        if world.engine().state().padded != 0 {
            fail(&world, "padding was recorded");
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }

        // The key of the refused command was not remembered: a command that
        // fits is decided under it.
        let token = load.ask(&mut world, |w| {
            w.command(key, Some(idem), Command::Deposit(3))
        });
        outcomes.extend(load.seen(world.settle()));
        let (_, _, duplicate) = accepted(&world, &outcomes, token);
        if duplicate {
            fail(
                &world,
                "the idempotency key of a refused command was remembered",
            );
        }

        // What fills an append exactly is accepted, and is there after a
        // crash.
        let assigned = world.engine().assigned();
        let token = load.ask(&mut world, |w| w.command(key, None, Command::Pad(fits)));
        outcomes.extend(load.seen(world.settle()));
        let (position, _, _) = accepted(&world, &outcomes, token);
        if position != assigned.next() {
            fail(
                &world,
                format!("the padding was accepted at {position}, after {assigned}"),
            );
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let (recovery, _) = crash(&mut world);
        if recovery.last != position {
            fail(
                &world,
                format!(
                    "the log ends at {} and the padding was at {position}",
                    recovery.last
                ),
            );
        }
        if world.engine().state().padded != fits as u64 {
            fail(&world, "the padding is not in the state after the crash");
        }
        load.forget_unanswered();
        load.acknowledged_are_in_the_log(&mut world);

        // The same bound holds after the recovery.
        let before = world.snapshot_bytes();
        let token = world.command(key, None, Command::Pad(fits + 1));
        let outcomes = world.settle();
        refused_as_too_large(&world, &outcomes, token);
        if world.snapshot_bytes() != before {
            fail(
                &world,
                "an oversized command changed the state after a recovery",
            );
        }
        check(&mut world);
    });
}
