//! Rule 2: after a write or a sync fails, the engine stops. Nothing that was
//! decided on records it cannot vouch for comes out, everything asked of it
//! from then on is refused, and the log is left alone until it is opened
//! again. The replica may still save a snapshot of what is durable, in a
//! directory of its own.

mod common;

use common::*;

const SEEDS: u64 = 60;

/// What is made to fail.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Failing {
    Sync,
    Write,
}

impl Failing {
    fn arm(self, world: &mut World<Ledger>) {
        match self {
            Failing::Sync => world.fail_next_syncs(1),
            Failing::Write => world.fail_next_writes(1),
        }
    }

    /// How many failures of this kind the disk has dealt out to the log.
    fn struck(self, world: &World<Ledger>) -> u64 {
        let stats = world.disk().stats_in(LOG_DIR);
        match self {
            Failing::Sync => stats.failed_syncs,
            Failing::Write => stats.failed_writes,
        }
    }
}

/// Whether the seed gets small segments.
///
/// With one large segment the failure always strikes an append. With small
/// ones the log keeps preparing the next segment, and a failed sync may
/// strike that instead. The log survives it, so the failure is injected
/// again until the engine stops.
fn small(seed: u64) -> bool {
    seed % 2 == 1
}

/// Half of the seeds also take snapshots and let the log go of what they
/// cover, so that the replica is at work while the engine is stopped.
fn cfg(seed: u64) -> SimConfig {
    let segment_size = if small(seed) { 4096 } else { 1 << 20 };
    let (snapshot_every, release) = if seed % 4 >= 2 {
        (10, true)
    } else {
        (0, false)
    };
    SimConfig {
        seed,
        segment_size,
        snapshot_every,
        release,
        ..SimConfig::default()
    }
}

/// The requests of one step. With `padded`, records that fill a small
/// segment quickly are among them.
fn requests(world: &mut World<Ledger>, load: &mut Load, rng: &mut Rng, padded: bool) {
    for _ in 0..rng.below(4) {
        load.one(world, rng);
    }
    if padded && rng.chance(1, 3) {
        let account = ACCOUNTS[rng.below(ACCOUNTS.len() as u64) as usize];
        let len = rng.range(400, 1_500) as usize;
        load.ask(world, |w| w.command(account, None, Command::Pad(len)));
    }
}

/// The position an outcome carries, if it carries one.
fn position(outcome: &Outcome<Ledger>) -> Option<u64> {
    match outcome {
        Outcome::Accepted { position, .. }
        | Outcome::Answer { position, .. }
        | Outcome::Lagged { position, .. } => Some(position.lsn.0),
        Outcome::Subscribed { mark } => Some(mark.lsn().0),
        Outcome::Push { place, .. } => Some(place.lsn().0),
        _ => None,
    }
}

fn refused_as_stopped(outcome: &Outcome<Ledger>) -> bool {
    matches!(outcome, Outcome::Refused(refusal) if refusal.code == RefusalCode::Stopped)
}

/// What an outcome turned out to be.
#[derive(Clone, Copy, PartialEq)]
enum Was {
    /// An answer or an item that rests on durable records only.
    Durable,
    /// Refused because the engine had stopped.
    Stopped,
    /// Refused for want of room, before the engine stopped.
    NoRoom,
    /// The notice that a subscription ended because the engine stopped.
    Ended,
}

/// Sorts one outcome that came out when the log was durable up to `durable`.
///
/// Three things may come out. A refusal, which says nothing about the state.
/// The notice that a subscription ended because the engine stopped. And an
/// answer or an item that rests on nothing beyond `durable`: its request was
/// made when no later position had been given out, and the position it
/// carries is no later either. Anything else fails the test.
#[track_caller]
fn sort(world: &World<Ledger>, seen: &Seen, durable: u64) -> Was {
    let beyond = position(&seen.outcome).is_some_and(|at| at > durable);
    match &seen.outcome {
        Outcome::Refused(refusal) if refusal.code == RefusalCode::Stopped => Was::Stopped,
        Outcome::Refused(_) if !seen.asked_stopped => Was::NoRoom,
        Outcome::Ended { refusal, .. } if refusal.code == RefusalCode::Stopped => Was::Ended,
        Outcome::Push { .. } | Outcome::Lagged { .. } if !beyond => Was::Durable,
        // A repeat's reply rests on its first command alone, whatever was
        // decided before the repeat came (D161).
        Outcome::Accepted {
            duplicate: true, ..
        } if !beyond && !seen.asked_stopped => Was::Durable,
        outcome
            if outcome.is_answer()
                && outcome.refusal().is_none()
                && !beyond
                && !seen.asked_stopped
                && seen.asked_at.is_some_and(|at| at <= durable) =>
        {
            Was::Durable
        }
        outcome => fail(
            world,
            format!(
                "with the log durable up to {durable}, token {} was sent {outcome:?} (its request was made at position {:?}, of {} engine)",
                seen.token,
                seen.asked_at,
                if seen.asked_stopped {
                    "a stopped"
                } else {
                    "a running"
                }
            ),
        ),
    }
}

/// One run: load, a failure at a moment the seed picks, a long time
/// stopped, and a restart. Returns what it counted.
fn one(seed: u64, failing: Failing) -> [u64; 7] {
    let mut world = world(cfg(seed));
    let mut rng = Rng::new(seed);
    let mut load = Load::new(Mix::all());
    let padded = small(seed);

    // A subscriber that is in place long before anything fails.
    let watcher = load.ask(&mut world, |w| w.subscribe(b"alice"));
    let outcomes = load.seen(world.settle());
    if !matches!(
        answer(&world, &outcomes, watcher),
        Outcome::Subscribed { .. }
    ) {
        fail(&world, "the subscription was not put in place");
    }

    // Load, the failure, and more load until the engine stops.
    let calm = rng.range(10, 120);
    // What the disk had dealt out when the failure was armed, if one is.
    let mut armed: Option<u64> = None;
    let mut absorbed = 0;
    let mut step = 0;
    let at_stop: Vec<Seen> = loop {
        step += 1;
        if step > 4_000 {
            fail(&world, "the engine did not stop");
        }
        if step > calm && armed.is_none() {
            armed = Some(failing.struck(&world));
            failing.arm(&mut world);
        }
        requests(&mut world, &mut load, &mut rng, padded);
        let mut seen = load.placed(world.advance(rng.range(10_000, 150_000)));
        let struck = armed.is_some_and(|before| failing.struck(&world) > before);
        if struck && !world.engine().is_stopped() {
            // The failure has struck. If it struck an append, the engine
            // stops when that append is collected. If it struck the
            // preparation of the next segment, the log carries on, and
            // another failure is armed at the next step.
            seen.extend(load.placed(world.settle()));
            if !world.engine().is_stopped() {
                absorbed += 1;
                armed = None;
            }
        }
        let durable = world.engine().durable().0;
        let stopped = world.engine().is_stopped();
        for one in &seen {
            let was = sort(&world, one, durable);
            if !stopped && matches!(was, Was::Stopped | Was::Ended) {
                fail(
                    &world,
                    format!(
                        "token {} was told of a stop by an engine that runs",
                        one.token
                    ),
                );
            }
        }
        if stopped {
            break seen;
        }
    };

    // The engine has stopped, and has said so to everyone at once.
    let durable = world.engine().durable();
    let assigned = world.engine().assigned();
    if assigned <= durable {
        fail(&world, "the engine stopped with nothing in doubt");
    }
    if world.engine().stop_reason().is_none() || world.engine().next_timer().is_some() {
        fail(
            &world,
            "a stopped engine gives no reason, or still has a timer to wait for",
        );
    }
    if world.engine().held() != 0 {
        fail(&world, "the stopped engine still holds outcomes");
    }
    if let Err(e) = load.one_answer_each() {
        fail(&world, format!("when the engine stopped, {e}"));
    }
    let mut counts = [0u64; 4];
    for one in &at_stop {
        counts[sort(&world, one, durable.0) as usize] += 1;
    }
    let [_, refused, _, ended] = counts;
    let told: Vec<&Seen> = at_stop.iter().filter(|one| one.token == watcher).collect();
    match told.last() {
        Some(last) if matches!(last.outcome, Outcome::Ended { .. }) => {}
        _ => fail(
            &world,
            "the subscriber was not told that the engine stopped, or was sent more after it",
        ),
    }
    if told
        .iter()
        .filter(|one| matches!(one.outcome, Outcome::Ended { .. }))
        .count()
        != 1
    {
        fail(
            &world,
            "the subscriber was told more than once that the engine stopped",
        );
    }
    // The log on the disk ends where the engine says it is durable.
    let records = world.records();
    let records = ok(&world, records);
    if records.last().is_some_and(|(last, _)| *last != durable) {
        fail(
            &world,
            format!("the engine is durable up to {durable} and the log is not"),
        );
    }

    let frozen = world.disk().stats_in(LOG_DIR);
    let state = world.snapshot_bytes();

    // One request of every kind: each is refused, and nothing else comes
    // out.
    let mut asked = vec![
        load.ask(&mut world, |w| {
            w.command(b"alice", Some(IdemKey(0x57_0991)), Command::Deposit(5))
        }),
        load.ask(&mut world, |w| {
            w.command(b"bob", None, Command::Withdraw(1))
        }),
        load.ask(&mut world, |w| w.command(b"carol", None, Command::Touch)),
        load.ask(&mut world, |w| w.query(b"alice", None, Query::Balance)),
        load.ask(&mut world, |w| w.signal(b"alice", b"ping")),
        load.ask(&mut world, |w| w.subscribe(b"dave")),
        load.ask(&mut world, |w| {
            w.unsubscribe(watcher, b"alice");
            watcher
        }),
    ];
    // A command the engine remembers is refused too, not answered from
    // memory.
    asked.extend(load.again(&mut world, &mut rng));
    let outcomes = load.seen(world.advance(rng.range(1, 150_000)));
    for token in &asked {
        if !refused_as_stopped(answer(&world, &outcomes, *token)) {
            fail(
                &world,
                format!(
                    "request {token} was made of a stopped engine and was not refused as stopped"
                ),
            );
        }
    }
    if outcomes.len() != asked.len() {
        fail(&world, "a stopped engine sent more than its refusals");
    }

    // However long it is driven: more load, and now and then a long time
    // at once, by which every timer that was pending is long due.
    let mut later = asked.len() as u64;
    for _ in 0..rng.range(30, 120) {
        requests(&mut world, &mut load, &mut rng, padded);
        let nanos = if rng.chance(1, 8) {
            rng.range(1_000_000, 20_000_000_000)
        } else {
            rng.range(10_000, 150_000)
        };
        for one in load.placed(world.advance(nanos)) {
            if !(one.asked_stopped && refused_as_stopped(&one.outcome)) {
                fail(
                    &world,
                    format!(
                        "the stopped engine sent token {} {:?}",
                        one.token, one.outcome
                    ),
                );
            }
            later += 1;
        }
        if world.engine().held() != 0 {
            fail(&world, "the stopped engine holds on to an outcome");
        }
    }
    let now = world.disk().stats_in(LOG_DIR);
    if (now.syncs, now.writes) != (frozen.syncs, frozen.writes) {
        fail(
            &world,
            format!(
                "the log was used after the engine stopped: {} syncs and {} writes became {} and {}",
                frozen.syncs, frozen.writes, now.syncs, now.writes
            ),
        );
    }
    if !world.engine().is_stopped() {
        fail(&world, "the engine came back by itself");
    }
    if (world.engine().durable(), world.engine().assigned()) != (durable, assigned) {
        fail(&world, "the stopped engine moved on");
    }
    if world.snapshot_bytes() != state {
        fail(&world, "the state of the stopped engine changed");
    }
    if let Err(e) = load.one_answer_each() {
        fail(&world, format!("while the engine was stopped, {e}"));
    }
    check(&mut world);

    // The log is opened again: what was acknowledged is there, and the
    // engine works.
    let (recovery, _) = restart(&mut world);
    if recovery.last < durable {
        fail(
            &world,
            format!(
                "the log was durable up to {durable} and ends at {}",
                recovery.last
            ),
        );
    }
    if world.engine().is_stopped() {
        fail(&world, "the engine is stopped after the restart");
    }
    load.forget_unanswered();
    load.acknowledged_are_in_the_log(&mut world);
    let token = load.ask(&mut world, |w| {
        w.command(b"alice", None, Command::Deposit(7))
    });
    let outcomes = load.seen(world.settle());
    let (position, _, duplicate) = accepted(&world, &outcomes, token);
    if duplicate || position != recovery.last.next() {
        fail(
            &world,
            format!("the first command after the restart was accepted at {position}"),
        );
    }
    crash(&mut world);
    load.forget_unanswered();
    let looked_up = load.acknowledged_are_in_the_log(&mut world);
    if let Err(e) = load.one_answer_each() {
        fail(&world, e);
    }
    [
        refused,
        ended,
        later,
        absorbed,
        assigned.0 - durable.0,
        recovery.kept,
        looked_up,
    ]
}

fn every_seed(failing: Failing, base: u64) {
    let runs = each(seeds(base, SEEDS), |seed| one(seed, failing));
    let [refused, ended, later, absorbed, in_doubt, kept, looked_up] = total(&runs);
    println!(
        "{failing:?}: {refused} answers turned into refusals and {ended} subscribers told at the stop, {later} requests refused later, {in_doubt} records in doubt of which {kept} were found at the restart, {absorbed} failures the log survived, {looked_up} acknowledged commands looked up"
    );
    if one_seed() {
        return;
    }
    assert!(
        refused >= SEEDS,
        "only {refused} answers were waiting when the engines stopped"
    );
    assert!(ended >= SEEDS, "only {ended} subscribers were told");
    assert!(
        later >= 30 * SEEDS,
        "only {later} requests were made of stopped engines"
    );
    assert!(
        looked_up >= 10 * SEEDS,
        "only {looked_up} acknowledged commands were looked up"
    );
    if matches!(failing, Failing::Sync) {
        // A sync that fails leaves the batch in the cache, where a restart
        // without a crash finds it. And a sync is also made to prepare a
        // segment, where its failure stops nothing.
        assert!(kept >= 1, "no record in doubt was found at a restart");
        assert!(
            absorbed >= 1,
            "no failed sync struck the preparation of a segment"
        );
    }
}

#[test]
fn a_failed_sync_stops_the_engine_and_it_stays_stopped() {
    every_seed(Failing::Sync, 2_000);
}

#[test]
fn a_failed_write_stops_the_engine_and_it_stays_stopped() {
    every_seed(Failing::Write, 2_100);
}
