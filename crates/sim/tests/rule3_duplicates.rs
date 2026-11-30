//! Rule 3: a command sent again with its idempotency key is not decided
//! again. It gets the answer of the first time, with the position of the
//! first time, and changes nothing.

mod common;

use common::*;

const SEEDS: u64 = 60;

/// Small segments and frequent snapshots that the log is released up to. A
/// command's record is then gone from the log well before the run ends, and
/// only a snapshot remembers the command.
fn cfg(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        segment_size: 4096,
        snapshot_every: 8,
        release: true,
        ..SimConfig::default()
    }
}

/// Some steps of mixed load on the usual accounts. Nothing is waited for.
fn busy(world: &mut World<Ledger>, load: &mut Load, rng: &mut Rng, steps: u64) {
    for _ in 0..steps {
        for _ in 0..rng.below(4) {
            load.one(world, rng);
        }
        let outcomes = world.advance(rng.range(10_000, 150_000));
        load.seen(outcomes);
    }
}

/// A command that is always accepted and leaves a record, of a kind the
/// seed picks.
fn command(seed: u64, rng: &mut Rng) -> Command {
    match seed % 4 {
        0 => Command::Deposit(rng.range(1, 999)),
        1 => Command::Touch,
        // A reminder that does not come due while the test runs.
        2 => Command::Remind {
            id: 1 << 40,
            after: 1 << 50,
            note: b"far off".to_vec(),
        },
        _ => Command::Pad(rng.range(1, 300) as usize),
    }
}

/// Sends a command once more, and fails unless the send by itself changes
/// neither the state nor the positions the engine has given out. Returns
/// the token.
#[track_caller]
fn resend(
    world: &mut World<Ledger>,
    load: &mut Load,
    key: &[u8],
    idem: IdemKey,
    command: &Command,
    when: &str,
) -> u64 {
    let state = world.snapshot_bytes();
    let assigned = world.engine().assigned();
    let token = load.ask(world, |w| w.command(key, Some(idem), command.clone()));
    if world.snapshot_bytes() != state {
        fail(
            world,
            format!("{when}, the command sent again changed the state"),
        );
    }
    if world.engine().assigned() != assigned {
        fail(
            world,
            format!("{when}, the command sent again was given a position of its own"),
        );
    }
    token
}

/// Sends a command once more, lets the engine settle, and fails unless it
/// comes back as a duplicate with the first position and the first reply.
#[track_caller]
fn again(
    world: &mut World<Ledger>,
    load: &mut Load,
    key: &[u8],
    idem: IdemKey,
    command: &Command,
    first: (Lsn, Balance),
    when: &str,
) {
    let token = resend(world, load, key, idem, command, when);
    let outcomes = load.seen(world.settle());
    let (position, reply, duplicate) = accepted(world, &outcomes, token);
    if !duplicate || (position, reply) != first {
        fail(
            world,
            format!(
                "{when}, the command sent again came back with {reply:?} at {position}, duplicate {duplicate}; the first answer was {:?} at {}",
                first.1, first.0
            ),
        );
    }
}

/// The positions of the records in the log that carry this idempotency key
/// for this routing key.
#[track_caller]
fn recorded(world: &mut World<Ledger>, key: &[u8], idem: IdemKey) -> Vec<Lsn> {
    let records = world.records();
    let records = ok(world, records);
    records
        .iter()
        .filter(|(_, record)| {
            RecordView::parse(record).is_ok_and(|view| view.key == key && view.idem == Some(idem))
        })
        .map(|(lsn, _)| *lsn)
        .collect()
}

/// How often `body` was pushed to `token`.
fn pushed(outcomes: &[Out], token: u64, body: &str) -> usize {
    outcomes
        .iter()
        .filter(|(t, outcome)| {
            *t == token
                && matches!(outcome, Outcome::Push { body: b, .. } if &b[..] == body.as_bytes())
        })
        .count()
}

#[test]
fn a_command_sent_again_gets_its_first_answer_at_every_stage() {
    let runs = each(seeds(3_000, SEEDS), |seed| {
        let mut world = world(cfg(seed));
        let mut rng = Rng::new(seed);
        let mut load = Load::new(Mix::all());
        // An account the load leaves alone, and a subscriber to it.
        let key: &[u8] = b"grace";
        let watcher = load.ask(&mut world, |w| w.subscribe(key));
        let steps = rng.range(5, 40);
        busy(&mut world, &mut load, &mut rng, steps);
        let idem = IdemKey(0xB0B_0000 + u128::from(seed));
        let command = command(seed, &mut rng);

        // Before it is durable: the first is decided, and the ones after it
        // are not. One of them comes while the append is in flight.
        let first = load.ask(&mut world, |w| w.command(key, Some(idem), command.clone()));
        let place = world.engine().assigned();
        let second = resend(
            &mut world,
            &mut load,
            key,
            idem,
            &command,
            "before it was durable",
        );
        let mut outcomes = load.seen(world.advance(rng.range(1, 20_000)));
        if world.engine().durable() >= place {
            fail(&world, "the record was durable already");
        }
        let third = resend(
            &mut world,
            &mut load,
            key,
            idem,
            &command,
            "with its append in flight",
        );
        outcomes.extend(load.seen(world.settle()));
        let (position, reply, duplicate) = accepted(&world, &outcomes, first);
        if duplicate || position != place {
            fail(
                &world,
                format!("the first send was accepted at {position}, duplicate {duplicate}"),
            );
        }
        for token in [second, third] {
            if accepted(&world, &outcomes, token) != (position, reply, true) {
                fail(
                    &world,
                    format!("request {token} did not get the first answer back"),
                );
            }
        }
        let order: Vec<u64> = outcomes
            .iter()
            .filter(|(token, outcome)| {
                [first, second, third].contains(token) && outcome.is_answer()
            })
            .map(|(token, _)| *token)
            .collect();
        if order != [first, second, third] {
            fail(
                &world,
                format!("the answers came out in the order {order:?}"),
            );
        }
        if recorded(&mut world, key, idem) != [position] {
            fail(&world, "the command was not recorded exactly once");
        }

        // The balance moves on, so that an answer made up now would not be
        // the first one.
        load.ask(&mut world, |w| {
            w.command(key, None, Command::Deposit(1_000))
        });
        outcomes.extend(load.seen(world.settle()));
        let first = (position, reply);

        // Once it is durable.
        again(
            &mut world,
            &mut load,
            key,
            idem,
            &command,
            first,
            "once it was durable",
        );

        // After a crash at a moment the seed picks.
        let steps = rng.range(1, 30);
        busy(&mut world, &mut load, &mut rng, steps);
        crash(&mut world);
        load.forget_unanswered();
        again(
            &mut world,
            &mut load,
            key,
            idem,
            &command,
            first,
            "after a crash",
        );

        // After a recovery from a snapshot, when the log has let go of the
        // record and only the snapshot remembers the command.
        let mut steps = 0;
        loop {
            let records = world.records();
            let records = ok(&world, records);
            if records.first().is_some_and(|(held, _)| *held > position) {
                break;
            }
            steps += 10;
            if steps > 5_000 {
                fail(&world, "the log never let go of the record");
            }
            busy(&mut world, &mut load, &mut rng, 10);
        }
        let (recovery, _) = crash(&mut world);
        load.forget_unanswered();
        if !recovery.snapshot.is_some_and(|at| at >= position) || recovery.first <= position {
            fail(
                &world,
                format!(
                    "the recovery was not from a snapshot that covers {position}: {recovery:?}"
                ),
            );
        }
        again(
            &mut world,
            &mut load,
            key,
            idem,
            &command,
            first,
            "after a recovery from a snapshot",
        );

        // And after a restart with nothing in flight.
        load.seen(world.settle());
        let (restarted, _) = restart(&mut world);
        load.forget_unanswered();
        again(
            &mut world,
            &mut load,
            key,
            idem,
            &command,
            first,
            "after a restart",
        );

        // It was decided once: one deposit, and one item for the
        // subscriber.
        let amount = match command {
            Command::Deposit(amount) => {
                if pushed(&outcomes, watcher, &format!("deposited {amount}")) != 1 {
                    fail(
                        &world,
                        "the subscriber was not told of the deposit exactly once",
                    );
                }
                amount
            }
            _ => 0,
        };
        if world.engine().state().balance(key) != amount + 1_000 {
            fail(
                &world,
                format!("the balance is {}", world.engine().state().balance(key)),
            );
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        check(&mut world);
        [
            load.duplicates,
            u64::from(restarted.snapshot.is_some()),
            recovery.first.0 - 1,
        ]
    });
    let [duplicates, from_snapshot, released] = total(&runs);
    println!(
        "{duplicates} duplicates answered, {released} records released before the last crashes"
    );
    if one_seed() {
        return;
    }
    assert!(duplicates >= 6 * SEEDS, "only {duplicates} duplicates");
    assert_eq!(
        from_snapshot, SEEDS,
        "every last restart starts from a snapshot"
    );
}

#[test]
fn the_same_key_for_another_routing_key_is_another_command() {
    each(seeds(3_100, SEEDS), |seed| {
        let mut world = world(cfg(seed));
        let mut rng = Rng::new(seed);
        let mut load = Load::new(Mix::all());
        let steps = rng.range(5, 40);
        busy(&mut world, &mut load, &mut rng, steps);

        // Two accounts the load leaves alone, and one key for both.
        let (one, other): (&[u8], &[u8]) = (b"heidi", b"ivan");
        let idem = IdemKey(0xC0C_0000 + u128::from(seed));
        let (first, second) = (
            Command::Deposit(rng.range(1, 500)),
            Command::Deposit(rng.range(501, 999)),
        );
        let (Command::Deposit(x), Command::Deposit(y)) = (first.clone(), second.clone()) else {
            unreachable!()
        };

        // One right after the other, before anything is durable.
        let a = load.ask(&mut world, |w| w.command(one, Some(idem), first.clone()));
        let state = world.snapshot_bytes();
        let b = load.ask(&mut world, |w| w.command(other, Some(idem), second.clone()));
        if world.snapshot_bytes() == state {
            fail(
                &world,
                "the command for the other routing key was not decided",
            );
        }
        let outcomes = load.seen(world.settle());
        let (at_one, reply_one, duplicate) = accepted(&world, &outcomes, a);
        if duplicate || reply_one != Balance(x) {
            fail(
                &world,
                format!("the first command came back with {reply_one:?}, duplicate {duplicate}"),
            );
        }
        let (at_other, reply_other, duplicate) = accepted(&world, &outcomes, b);
        if duplicate || reply_other != Balance(y) || at_other != at_one.next() {
            fail(
                &world,
                format!(
                    "the same key for another routing key came back with {reply_other:?} at {at_other}, duplicate {duplicate}; the first was at {at_one}"
                ),
            );
        }

        // Each is remembered for its own routing key, now and after a
        // crash, whatever the command sent with the key says.
        for when in [
            "once both were durable",
            "after a crash",
            "after a second crash",
        ] {
            again(
                &mut world,
                &mut load,
                one,
                idem,
                &first,
                (at_one, reply_one),
                when,
            );
            again(
                &mut world,
                &mut load,
                other,
                idem,
                &second,
                (at_other, reply_other),
                when,
            );
            again(
                &mut world,
                &mut load,
                one,
                idem,
                &second,
                (at_one, reply_one),
                when,
            );
            let steps = rng.range(1, 30);
            busy(&mut world, &mut load, &mut rng, steps);
            crash(&mut world);
            load.forget_unanswered();
        }
        let state = world.engine().state();
        if (state.balance(one), state.balance(other)) != (x, y) {
            fail(
                &world,
                format!(
                    "the balances are {} and {}",
                    state.balance(one),
                    state.balance(other)
                ),
            );
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
    });
}
