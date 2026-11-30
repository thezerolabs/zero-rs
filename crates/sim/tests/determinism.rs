//! Determinism: the seed and the calls decide everything. The same seed
//! gives the same run, line for line and byte for byte, and another seed
//! gives another run.

mod common;

use std::collections::BTreeSet;

use common::*;

const SEEDS: u64 = 50;

/// Small segments and frequent snapshots, so that a run also rolls the log,
/// saves snapshots, lets the log go of what they cover and recovers from
/// them.
fn cfg(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        segment_size: 8192,
        snapshot_every: 12,
        release: true,
        ..SimConfig::default()
    }
}

/// A run with a bit of everything: load, time, crashes, restarts, failed
/// syncs, writes and saves, lost and damaged snapshots.
fn one_run(seed: u64) -> (Report, Load) {
    let mut load = Load::new(Mix::all());
    let report = passed(run(Ledger, cfg(seed), &Plan::default(), &mut load));
    (report, load)
}

/// Fails with the first line at which two transcripts of one seed differ.
#[track_caller]
fn same_transcript(seed: u64, first: &[String], again: &[String]) {
    if let Some(line) = first.iter().zip(again).position(|(a, b)| a != b) {
        let from = line.saturating_sub(12);
        panic!(
            "seed {seed}: two runs differ at line {line} of the transcript:\n  first: {}\n  again: {}\n--- the lines before it ---\n{}\n(ZR_SIM_SEED={seed} runs this seed alone)",
            first[line],
            again[line],
            first[from..line].join("\n")
        );
    }
    assert_eq!(
        first.len(),
        again.len(),
        "seed {seed}: one run of the same seed went on longer than the other"
    );
}

#[test]
fn the_same_seed_gives_the_same_run() {
    let runs = each(seeds(8_000, SEEDS), |seed| {
        let (first, first_load) = one_run(seed);
        let (again, again_load) = one_run(seed);
        same_transcript(seed, &first.transcript, &again.transcript);
        assert_eq!(
            first.state, again.state,
            "seed {seed}: the final states differ"
        );
        assert_eq!(
            first.stats, again.stats,
            "seed {seed}: the worlds counted differently"
        );
        assert_eq!(
            first.disk, again.disk,
            "seed {seed}: the disks counted differently"
        );
        assert_eq!(
            first.checked, again.checked,
            "seed {seed}: the checks looked at different things"
        );
        assert_eq!(
            first.last, again.last,
            "seed {seed}: the last checks looked at different things"
        );
        assert_eq!(
            first_load.asked, again_load.asked,
            "seed {seed}: the requests differ"
        );
        assert_eq!(
            first_load.answered, again_load.answered,
            "seed {seed}: the answers differ"
        );
        assert_eq!(
            first_load.acked, again_load.acked,
            "seed {seed}: the acknowledged commands differ"
        );
        [
            first.stats.crashes,
            first.stats.stops,
            first.stats.from_snapshot,
            first.stats.outcomes,
        ]
    });
    let [crashes, stops, from_snapshot, outcomes] = total(&runs);
    println!(
        "{crashes} crashes, {stops} stops, {from_snapshot} recoveries from a snapshot, {outcomes} outcomes"
    );
    if one_seed() {
        return;
    }
    // Two runs that do nothing are equal too. These did something.
    assert!(crashes >= SEEDS, "only {crashes} crashes");
    assert!(stops >= SEEDS, "only {stops} stops");
    assert!(
        from_snapshot >= SEEDS,
        "only {from_snapshot} recoveries from a snapshot"
    );
    assert!(outcomes >= 100 * SEEDS, "only {outcomes} outcomes");
}

#[test]
fn another_seed_gives_another_run() {
    let all = seeds(8_000, SEEDS);
    let reports = each(all.clone(), |seed| one_run(seed).0);
    let mut transcripts = BTreeSet::new();
    let mut states = BTreeSet::new();
    let mut before: Option<(u64, &[String])> = None;
    for (seed, report) in all.iter().zip(&reports) {
        // The first line names the seed. What follows has to differ too.
        let body = &report.transcript[1..];
        if let Some((neighbour, lines)) = before {
            let same = body.iter().zip(lines).take_while(|(a, b)| a == b).count();
            assert!(
                same < body.len().min(lines.len()),
                "seeds {neighbour} and {seed}: one transcript is the start of the other"
            );
        }
        assert!(
            transcripts.insert(body),
            "seed {seed}: its transcript is that of an earlier seed"
        );
        assert!(
            states.insert(&report.state),
            "seed {seed}: its final state is that of an earlier seed"
        );
        before = Some((*seed, body));
    }
    assert_eq!(transcripts.len(), all.len());
}

#[test]
fn the_same_calls_give_the_same_world_without_the_driver() {
    // A world driven by hand, through a crash in the middle of an append and
    // a stop: the transcript, the state and the disk come out the same.
    let by_hand = |seed: u64| {
        let mut world = world(cfg(seed));
        let mut rng = Rng::new(seed);
        let mut load = Load::new(Mix::all());
        for round in 0..6 {
            for _ in 0..rng.range(5, 30) {
                load.one(&mut world, &mut rng);
                if rng.chance(2, 3) {
                    let outcomes = world.advance(rng.range(1, 200_000));
                    load.seen(outcomes);
                }
            }
            match round % 3 {
                0 => {
                    crash(&mut world);
                }
                1 => {
                    // A deposit needs a record, so the failure strikes now.
                    world.fail_next_syncs(1);
                    load.ask(&mut world, |w| {
                        w.command(b"alice", None, Command::Deposit(1))
                    });
                    let outcomes = world.settle();
                    load.seen(outcomes);
                    let recovery = world.crash();
                    ok(&world, recovery);
                }
                _ => {
                    let outcomes = world.settle();
                    load.seen(outcomes);
                    restart(&mut world);
                }
            }
            load.forget_unanswered();
        }
        let outcomes = world.settle();
        load.seen(outcomes);
        check(&mut world);
        (
            world.transcript().to_vec(),
            world.snapshot_bytes(),
            world.disk().stats(),
            world.stats().clone(),
        )
    };
    each(seeds(8_100, SEEDS), |seed| {
        let first = by_hand(seed);
        let again = by_hand(seed);
        same_transcript(seed, &first.0, &again.0);
        assert_eq!(first.1, again.1, "seed {seed}: the final states differ");
        assert_eq!(
            first.2, again.2,
            "seed {seed}: the disks counted differently"
        );
        assert_eq!(
            first.3, again.3,
            "seed {seed}: the worlds counted differently"
        );
    });
}
