//! Timers: one that has fired does not fire again after a crash, one that
//! was set and not yet due fires exactly once after it, and one that sets
//! itself again fires the second time exactly once.
//!
//! Every firing writes a record that names the timer, so the log says how
//! often each timer fired. That is what these tests count.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;

const SEEDS: u64 = 60;

/// What a reminder does when it is due. The ledger tells by its note.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// Reminds.
    Plain,
    /// Is dropped without a command.
    Drop,
    /// Becomes a command that is rejected.
    Reject,
    /// Reminds, and sets itself once more, a millisecond on.
    Again,
}

impl Kind {
    /// The kind of timer `id`: the four take turns.
    fn of(id: u64) -> Kind {
        [Kind::Plain, Kind::Drop, Kind::Reject, Kind::Again][(id % 4) as usize]
    }

    fn note(self, id: u64) -> Vec<u8> {
        match self {
            Kind::Plain => format!("note-{id}").into_bytes(),
            Kind::Drop => b"drop".to_vec(),
            Kind::Reject => b"reject".to_vec(),
            Kind::Again => b"again".to_vec(),
        }
    }

    /// How often a timer of this kind fires in all.
    fn firings(self) -> u64 {
        if self == Kind::Again { 2 } else { 1 }
    }

    /// How often it reminds.
    fn reminders(self) -> u64 {
        match self {
            Kind::Plain => 1,
            Kind::Again => 2,
            Kind::Drop | Kind::Reject => 0,
        }
    }
}

/// The routing key of timer `id`. Each has its own.
fn key(id: u64) -> Vec<u8> {
    format!("timer-{id}").into_bytes()
}

fn remind(id: u64, after: u64) -> Command {
    Command::Remind {
        id,
        after,
        note: Kind::of(id).note(id),
    }
}

/// The disk with its usual faults, and the time an append takes written
/// out, because one test counts on it.
fn faults() -> Faults {
    Faults {
        latency: (20_000, 200_000),
        ..Faults::default()
    }
}

/// Lets `nanos` pass a millisecond at a time, with a tick of the engine at
/// each, and then lets the engine settle.
fn pass(world: &mut World<Ledger>, nanos: u64) -> Vec<Out> {
    let mut outcomes = Vec::new();
    let mut left = nanos;
    while left > 0 {
        let step = left.min(1_000_000);
        outcomes.extend(world.advance(step));
        left -= step;
    }
    outcomes.extend(world.settle());
    outcomes
}

/// How often timer `id` has fired, by the log.
fn fired(counts: &BTreeMap<u64, u64>, id: u64) -> u64 {
    counts.get(&id).copied().unwrap_or(0)
}

/// Fails unless every timer in `ids` has fired as often as its kind says,
/// and no other timer has fired at all.
#[track_caller]
fn all_fired(world: &mut World<Ledger>, ids: &[u64], when: &str) {
    let counts = firings(world);
    for id in ids {
        let (kind, count) = (Kind::of(*id), fired(&counts, *id));
        if count != kind.firings() {
            fail(
                world,
                format!("{when}, timer {id} ({kind:?}) has fired {count} time(s)"),
            );
        }
    }
    if let Some(id) = counts.keys().find(|id| !ids.contains(id)) {
        fail(
            world,
            format!("{when}, timer {id} has fired, and it is not due"),
        );
    }
}

#[test]
fn a_timer_that_fired_does_not_fire_again_and_one_that_was_pending_fires_once() {
    let runs = each(seeds(4_000, SEEDS), |seed| {
        // Odd seeds take snapshots, so that their recoveries get the timers
        // from a snapshot.
        let snapshot_every = if seed % 2 == 1 { 5 } else { 0 };
        let mut world = world(SimConfig {
            seed,
            snapshot_every,
            faults: faults(),
            ..SimConfig::default()
        });
        let mut rng = Rng::new(seed);

        // Early timers come due within half a millisecond, late ones after
        // fifty and more. Each lot has all four kinds.
        let early: Vec<u64> = (1..=rng.range(4, 9)).collect();
        let late: Vec<u64> = (101..=100 + rng.range(4, 9)).collect();
        let start = world.clock().now();
        for id in &early {
            world.command(&key(*id), None, remind(*id, rng.range(50_000, 400_000)));
        }
        for id in &late {
            world.command(
                &key(*id),
                None,
                remind(*id, rng.range(50_000_000, 80_000_000)),
            );
        }
        let mut outcomes = Vec::new();
        while world.clock().now() < start + 450_000 {
            outcomes.extend(world.advance(rng.range(10_000, 60_000)));
        }
        outcomes.extend(world.settle());
        let accepted = outcomes
            .iter()
            .filter(|(_, o)| matches!(o, Outcome::Accepted { .. }))
            .count();
        if accepted != early.len() + late.len() {
            fail(&world, "not every reminder was accepted");
        }

        // Every early timer has fired, and that is durable. A repeating one
        // may or may not have fired its second time.
        let before = firings(&mut world);
        let mut reminded = 0;
        for id in &early {
            let (kind, count) = (Kind::of(*id), fired(&before, *id));
            if count < 1 || count > kind.firings() {
                fail(
                    &world,
                    format!("before the crash, timer {id} ({kind:?}) has fired {count} time(s)"),
                );
            }
            reminded += if kind.reminders() > 0 { count } else { 0 };
        }
        if before.keys().any(|id| late.contains(id)) {
            fail(&world, "a late timer fired early");
        }
        if world.engine().state().reminded != reminded {
            fail(
                &world,
                format!(
                    "the ledger was reminded {} time(s)",
                    world.engine().state().reminded
                ),
            );
        }

        // The crash changes nothing by itself.
        let (first, _) = crash(&mut world);
        if firings(&mut world) != before || world.engine().state().reminded != reminded {
            fail(&world, "the recovery changed what had fired");
        }

        // Five milliseconds on: the second firing of the repeating ones,
        // and nothing else. The ones that had fired did not fire again.
        pass(&mut world, 5_000_000);
        all_fired(&mut world, &early, "after the first crash");

        // The same after another crash and five more.
        let (second, _) = crash(&mut world);
        pass(&mut world, 5_000_000);
        all_fired(&mut world, &early, "after the second crash");

        // The late ones were set before both crashes and are due only now.
        pass(&mut world, 90_000_000);
        let all: Vec<u64> = early.iter().chain(&late).copied().collect();
        all_fired(&mut world, &all, "when all were due");
        let reminded: u64 = all.iter().map(|id| Kind::of(*id).reminders()).sum();
        if world.engine().state().reminded != reminded {
            fail(
                &world,
                format!(
                    "the ledger was reminded {} time(s)",
                    world.engine().state().reminded
                ),
            );
        }

        // And they do not fire again either.
        let (third, _) = crash(&mut world);
        pass(&mut world, 5_000_000);
        all_fired(&mut world, &all, "after the third crash");
        if world.engine().state().reminded != reminded || world.engine().next_timer().is_some() {
            fail(
                &world,
                "a timer is left, or the ledger was reminded once more",
            );
        }
        let token = world.query(b"anyone", None, &Query::Reminded);
        let outcomes = world.settle();
        if !matches!(answer(&world, &outcomes, token), Outcome::Answer { answer: Answer(n), .. } if *n == reminded)
        {
            fail(
                &world,
                "the query does not say how often the ledger was reminded",
            );
        }
        check(&mut world);
        let from_snapshot = [first, second, third]
            .iter()
            .filter(|r| r.snapshot.is_some())
            .count();
        [from_snapshot as u64, all.len() as u64]
    });
    let [from_snapshot, timers] = total(&runs);
    println!("{timers} timers, {from_snapshot} recoveries from a snapshot");
    if one_seed() {
        return;
    }
    assert!(
        from_snapshot >= SEEDS,
        "only {from_snapshot} recoveries started from a snapshot"
    );
}

#[test]
fn the_second_firing_of_a_repeating_timer_happens_once() {
    let runs = each(seeds(4_100, SEEDS), |seed| {
        let snapshot_every = [0, 1, 3][(seed / 3 % 3) as usize];
        let mut world = world(SimConfig {
            seed,
            snapshot_every,
            faults: faults(),
            ..SimConfig::default()
        });
        let mut rng = Rng::new(seed);
        let id = 3;
        assert_eq!(Kind::of(id), Kind::Again);
        let idem = Some(IdemKey(0x71_0000));

        // The crash comes at one of three moments.
        let moment = seed % 3;
        let after = if moment == 2 {
            rng.range(100_000, 600_000)
        } else {
            rng.range(2_000_000, 4_000_000)
        };
        let token = world.command(&key(id), idem, remind(id, after));
        let outcomes = world.settle();
        accepted(&world, &outcomes, token);
        let mut guard = 0;
        let mut step = |world: &World<Ledger>| {
            guard += 1;
            if guard > 10_000 {
                fail(world, "the timer never fired");
            }
        };
        let expected = match moment {
            0 => {
                // Before the first firing.
                world.advance(rng.range(1, 1_000_000));
                0..=0
            }
            1 => {
                // While the record of the first firing is on its way to the
                // disk. Nothing else is, so whatever the engine has given
                // out and is not durable is that record.
                while world.engine().assigned() == world.engine().durable() {
                    step(&world);
                    world.advance(rng.range(5_000, 40_000));
                }
                0..=1
            }
            _ => {
                // Between the two firings: the first is durable, and the
                // second is due a millisecond after the first.
                while fired(&firings(&mut world), id) == 0 {
                    step(&world);
                    world.advance(20_000);
                }
                world.advance(rng.range(0, 250_000));
                1..=1
            }
        };
        let (recovery, _) = crash(&mut world);
        let count = fired(&firings(&mut world), id);
        if !expected.contains(&count) {
            fail(
                &world,
                format!("after the crash the timer has fired {count} time(s)"),
            );
        }
        if world.engine().next_timer().is_none() {
            fail(&world, "after the crash no timer is left");
        }

        // Ten milliseconds on it has fired twice, and it stays that way.
        pass(&mut world, 10_000_000);
        all_fired(&mut world, &[id], "ten milliseconds after the crash");
        let state = world.engine().state();
        if state.reminded != 2 || state.last_note != b"once more" {
            fail(
                &world,
                format!("the ledger was reminded {} time(s)", state.reminded),
            );
        }
        crash(&mut world);
        pass(&mut world, 10_000_000);
        all_fired(&mut world, &[id], "after another crash");

        // The command that set it, sent again, does not set it again.
        let token = world.command(&key(id), idem, remind(id, after));
        let outcomes = pass(&mut world, 10_000_000);
        let (_, _, duplicate) = accepted(&world, &outcomes, token);
        if !duplicate {
            fail(&world, "the reminder sent again was decided again");
        }
        all_fired(&mut world, &[id], "after the reminder was sent again");
        if world.engine().state().reminded != 2 || world.engine().next_timer().is_some() {
            fail(
                &world,
                "a timer is left, or the ledger was reminded once more",
            );
        }
        check(&mut world);
        [
            u64::from(moment == 1 && count == 0),
            u64::from(moment == 1 && count == 1),
            recovery.lost,
        ]
    });
    let [lost, kept, records] = total(&runs);
    println!(
        "crashes in the middle of the first firing: {lost} lost it and {kept} kept it ({records} records lost)"
    );
    if one_seed() {
        return;
    }
    assert!(
        lost >= 1 && kept >= 1,
        "the crash in the middle of a firing went one way only"
    );
}

/// What the test of random crashes knows about its timers.
struct Reminders {
    /// How many timers there are. Their ids count up from 1.
    count: u64,
    /// The delay each was set with.
    delays: BTreeMap<u64, u64>,
    /// Requests to set one that have not been answered, by token.
    waiting: BTreeMap<u64, u64>,
    /// The ones whose setting was acknowledged.
    set: BTreeSet<u64>,
    /// The subscribers to the timers' keys, by token.
    watchers: BTreeMap<u64, u64>,
    /// How often each thing was pushed to the subscriber of a timer's key.
    pushed: BTreeMap<(u64, Vec<u8>), u64>,
}

impl Reminders {
    fn idem(id: u64) -> Option<IdemKey> {
        Some(IdemKey(0x71_0000 + u128::from(id)))
    }

    /// Asks for timer `id` to be set, for the first time or again.
    fn ask(&mut self, world: &mut World<Ledger>, load: &mut Load, id: u64) {
        let command = remind(id, self.delays[&id]);
        let token = load.ask(world, |w| w.command(&key(id), Reminders::idem(id), command));
        self.waiting.insert(token, id);
    }

    /// Subscribes to every timer's key.
    fn watch(&mut self, world: &mut World<Ledger>, load: &mut Load) {
        self.watchers.clear();
        for id in 1..=self.count {
            let token = load.ask(world, |w| w.subscribe(&key(id)));
            self.watchers.insert(token, id);
        }
    }

    fn see(&mut self, world: &World<Ledger>, load: &mut Load, outcomes: Vec<Out>) {
        for (token, outcome) in load.seen(outcomes) {
            match outcome {
                Outcome::Push { body, .. } => {
                    if let Some(id) = self.watchers.get(&token) {
                        *self.pushed.entry((*id, body.to_vec())).or_default() += 1;
                    }
                }
                Outcome::Accepted { .. } => {
                    if let Some(id) = self.waiting.remove(&token) {
                        self.set.insert(id);
                    }
                }
                other => {
                    if self.waiting.contains_key(&token) {
                        fail(
                            world,
                            format!("the reminder of request {token} was answered {other:?}"),
                        );
                    }
                }
            }
        }
    }

    /// After a recovery: what was asked and never answered is asked again,
    /// under the same idempotency key, and the subscribers come back.
    fn recovered(&mut self, world: &mut World<Ledger>, load: &mut Load) {
        load.forget_unanswered();
        for id in std::mem::take(&mut self.waiting).into_values() {
            self.ask(world, load, id);
        }
        self.watch(world, load);
    }
}

#[test]
fn timers_fire_as_often_as_they_should_whenever_the_crashes_come() {
    let runs = each(seeds(4_200, SEEDS), |seed| {
        // A third of the seeds lose every unsynced write in a crash. Odd
        // seeds take snapshots.
        let faults = if seed % 3 == 0 {
            Faults {
                crash_keep: (0, 1),
                ..faults()
            }
        } else {
            faults()
        };
        let snapshot_every = if seed % 2 == 1 { 6 } else { 0 };
        let mut world = world(SimConfig {
            seed,
            faults,
            snapshot_every,
            ..SimConfig::default()
        });
        let mut rng = Rng::new(seed);
        // Load without reminders of its own, on other keys.
        let mut load = Load::new(Mix::plain());
        let count = rng.range(8, 20);
        let mut timers = Reminders {
            count,
            delays: (1..=count)
                .map(|id| (id, rng.range(0, 3_000_000)))
                .collect(),
            waiting: BTreeMap::new(),
            set: BTreeSet::new(),
            watchers: BTreeMap::new(),
            pushed: BTreeMap::new(),
        };
        timers.watch(&mut world, &mut load);

        let (mut fired_before, mut pending_across, mut crashes) = (0, 0, 0);
        let mut next = 1;
        for _ in 0..rng.range(120, 260) {
            if next <= count && rng.chance(1, 4) {
                timers.ask(&mut world, &mut load, next);
                next += 1;
            }
            for _ in 0..rng.below(3) {
                load.one(&mut world, &mut rng);
            }
            let outcomes = world.advance(rng.range(10_000, 300_000));
            timers.see(&world, &mut load, outcomes);
            if rng.chance(1, 18) {
                // What the log says has fired, and what is set and still
                // has firing to do, as the crash finds it.
                let counts = firings(&mut world);
                fired_before += counts.values().sum::<u64>();
                pending_across += timers
                    .set
                    .iter()
                    .filter(|id| fired(&counts, **id) < Kind::of(**id).firings())
                    .count() as u64;
                crashes += 1;
                crash(&mut world);
                timers.recovered(&mut world, &mut load);
            }
        }
        while next <= count {
            timers.ask(&mut world, &mut load, next);
            next += 1;
        }

        // Long enough for the longest delay and the second firing after it.
        let outcomes = pass(&mut world, 8_000_000);
        timers.see(&world, &mut load, outcomes);
        if timers.set.len() as u64 != count || !timers.waiting.is_empty() {
            fail(&world, "not every reminder was acknowledged");
        }
        let all: Vec<u64> = (1..=count).collect();
        all_fired(&mut world, &all, "at the end");
        let reminded: u64 = all.iter().map(|id| Kind::of(*id).reminders()).sum();
        if world.engine().state().reminded != reminded {
            fail(
                &world,
                format!(
                    "the ledger was reminded {} time(s)",
                    world.engine().state().reminded
                ),
            );
        }

        // A subscriber is never told of the same firing twice, and of a
        // dropped or rejected one never.
        for ((id, body), times) in &timers.pushed {
            let quiet = matches!(Kind::of(*id), Kind::Drop | Kind::Reject);
            if *times != 1 || quiet {
                fail(
                    &world,
                    format!(
                        "the subscriber of timer {id} was sent {:?} {times} time(s)",
                        String::from_utf8_lossy(body)
                    ),
                );
            }
        }

        // One more crash, and nothing fires again.
        crash(&mut world);
        timers.recovered(&mut world, &mut load);
        let outcomes = pass(&mut world, 8_000_000);
        timers.see(&world, &mut load, outcomes);
        all_fired(&mut world, &all, "after the last crash");
        if world.engine().state().reminded != reminded || world.engine().next_timer().is_some() {
            fail(
                &world,
                "a timer is left, or the ledger was reminded once more",
            );
        }
        if timers.pushed.values().any(|times| *times != 1) {
            fail(
                &world,
                "a subscriber was told of a firing again after the last crash",
            );
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        check(&mut world);
        [
            crashes,
            fired_before,
            pending_across,
            timers.pushed.len() as u64,
            world.stats().mid_append,
        ]
    });
    let [crashes, fired_before, pending_across, pushed, mid_append] = total(&runs);
    println!(
        "{crashes} crashes ({mid_append} with records not yet durable), which found {fired_before} firings in the log and {pending_across} timers with firing still to do; {pushed} firings reached a subscriber"
    );
    if one_seed() {
        return;
    }
    assert!(crashes >= 3 * SEEDS, "only {crashes} crashes");
    assert!(
        fired_before >= 5 * SEEDS,
        "only {fired_before} firings came before a crash"
    );
    assert!(
        pending_across >= SEEDS,
        "only {pending_across} timers were pending across a crash"
    );
    assert!(
        pushed >= SEEDS,
        "only {pushed} firings reached a subscriber"
    );
}
