//! The room a replica's log gives back once it has held under a quarter of
//! it for `trim_after`: an idle replica gives it back, one under steady load
//! never trims, one whose log swings above and below a quarter trims at
//! most once a period, and none trims while a batch waits to be committed.

mod support;

use support::{Group, MS};
use zero_rs_cluster::Config;
use zr_core::Lsn;

/// Small bounds, so that the room of the log is a few hundred batches at
/// most: a pipeline and a release step of four batches, the least room a
/// trim leaves.
fn small(c: &mut Config) {
    c.pipeline = 4;
    c.release_step = 4;
    c.trim_after = 50 * MS;
}

/// The same, with a period of a second.
fn slow(c: &mut Config) {
    small(c);
    c.trim_after = 1_000 * MS;
}

/// Has every replica save a snapshot at `lsn` and release its log behind
/// it, stepping the group until each has released as far as it can.
fn release_behind(g: &mut Group, lsn: u64) {
    for i in 0..g.nodes.len() {
        g.nodes[i].store.save_snapshot(lsn, &[7; 64]);
        g.call(i, |r, _, _| r.snapshot_saved(Lsn(lsn)));
    }
    for _ in 0..200 {
        for i in 0..g.nodes.len() {
            g.call(i, |r, now, out| r.release(now, Lsn(lsn), out));
        }
        g.step();
        if (0..g.nodes.len()).all(|i| g.replica(i).base() == Lsn(lsn.min(g.replica(i).commit().0)))
        {
            return;
        }
    }
    panic!("the replicas did not release up to {lsn}");
}

/// The most room a trim leaves a log of `len` batches: twice its length,
/// at least a release step and a pipeline, up to a power of two.
fn bound(len: usize) -> usize {
    (2 * len).max(4).next_power_of_two()
}

fn trims(g: &Group) -> Vec<u64> {
    (0..g.nodes.len())
        .map(|i| g.replica(i).counters().trims)
        .collect()
}

#[test]
fn an_idle_replica_gives_back_the_room_its_log_no_longer_needs() {
    let mut g = Group::tuned(3, 61, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let last = g.commit_batches(100)[99].0.0;
    assert!(g.run_until(1_000, |g| {
        (0..3).all(|i| g.replica(i).commit() == Lsn(last))
    }));
    assert!((0..3).all(|i| g.replica(i).log_room() >= 100));
    release_behind(&mut g, last - 6);
    let kept: Vec<_> = (0..3).map(|i| g.batches(i)).collect();
    assert!(kept.iter().all(|b| b.len() == 6));
    // Under a quarter of its room, but not yet for a whole period.
    let room: Vec<usize> = (0..3).map(|i| g.replica(i).log_room()).collect();
    g.run(10);
    assert_eq!(
        (0..3).map(|i| g.replica(i).log_room()).collect::<Vec<_>>(),
        room
    );
    assert_eq!(trims(&g), vec![0, 0, 0]);
    // Idle for the period: each gives back its room, down to the bound, and
    // keeps every batch as it was.
    g.run(60);
    for (i, kept) in kept.iter().enumerate() {
        assert!(
            g.replica(i).log_room() <= bound(6),
            "replica {i}: room {}",
            g.replica(i).log_room()
        );
        assert_eq!(&g.batches(i), kept);
    }
    assert_eq!(trims(&g), vec![1, 1, 1]);
    // Once given back, the room stays as it is while the log does.
    g.run(200);
    assert_eq!(trims(&g), vec![1, 1, 1]);
    // And the group goes on: the log grows again from there, above a
    // quarter of its room, and is not trimmed again.
    let more = g.commit_batches(20)[19].0;
    assert!(g.run_until(1_000, |g| (0..3).all(|i| g.replica(i).commit() == more)));
    g.run(200);
    assert_eq!(trims(&g), vec![1, 1, 1]);
}

#[test]
fn a_replica_under_steady_load_never_trims_its_log() {
    let mut g = Group::tuned(3, 62, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    // A snapshot every 20 batches, the log released behind the one before
    // the newest, as a runtime does: it holds between 20 and 40 batches,
    // for many times the period.
    // The load is slow, a batch every few milliseconds, so that the replicas
    // are quiet at most ticks: what keeps them from trimming is that the log
    // never falls to a quarter of its room.
    let every = 20;
    let started = g.now;
    for _ in 0..40 {
        for _ in 0..every {
            g.commit_batches(1);
            g.run(5);
        }
        let head = g.replica(p).commit().0;
        if head >= 2 * every as u64 {
            release_behind(&mut g, head - every as u64);
        }
    }
    assert!(
        g.now - started > 10 * 50 * MS,
        "the load ran for {} ms",
        (g.now - started) / MS
    );
    assert!(g.replica(p).log_room() >= 2 * every);
    assert_eq!(trims(&g), vec![0, 0, 0]);
}

#[test]
fn a_log_that_swings_around_a_quarter_of_its_room_trims_at_most_once_a_period() {
    let mut g = Group::tuned(3, 63, slow);
    assert!(g.run_until(5_000, |g| g.settled()));
    let period = g.config(0).trim_after;
    let mut head = g.commit_batches(100)[99].0.0;
    // Released to 10 batches, under a quarter of its room, then filled again
    // to 100, past the room a trim would leave, each low stretch shorter
    // than the period: no trim.
    for _ in 0..4 {
        release_behind(&mut g, head - 10);
        head = g.commit_batches(90)[89].0.0;
    }
    assert_eq!(trims(&g), vec![0, 0, 0]);
    // The same, each low stretch longer than the period: one trim a
    // stretch, so never more than one a period.
    let started = g.now;
    for _ in 0..3 {
        release_behind(&mut g, head - 10);
        g.run((period / MS) as usize + 20);
        head = g.commit_batches(90)[89].0.0;
    }
    let periods = (g.now - started) / period;
    for (i, t) in trims(&g).into_iter().enumerate() {
        assert_eq!(t, 3, "replica {i}");
        assert!(t <= periods, "replica {i}: {t} trims in {periods} periods");
    }
}

#[test]
fn a_replica_does_not_trim_while_a_batch_waits_to_be_committed() {
    let mut g = Group::tuned(3, 64, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let last = g.commit_batches(100)[99].0.0;
    assert!(g.run_until(1_000, |g| {
        (0..3).all(|i| g.replica(i).commit() == Lsn(last))
    }));
    release_behind(&mut g, last - 6);
    // A batch the primary cannot commit while its backups do not hear it.
    g.isolate(p, true);
    let waiting = g.submit(p, &[b"waits"]).unwrap();
    g.run(150);
    assert!(g.replica(p).commit() < waiting);
    assert_eq!(g.replica(p).counters().trims, 0);
    // Once it is committed, the log is trimmed at a tick that follows.
    g.isolate(p, false);
    assert!(g.run_until(1_000, |g| g.replica(p).commit() >= waiting));
    g.run(5);
    assert_eq!(g.replica(p).counters().trims, 1);
    assert!(g.replica(p).log_room() <= bound(g.batches(p).len()));
}
