//! The most batches a log may hold is a bound on what a log holds at once,
//! not on what a group can commit over its life: the log is released behind
//! the snapshots of each replica's standby, and a group runs far past the
//! bound, through view changes and a backup that was away, refusing no
//! command. A group whose logs are not released does stop at the bound.

mod support;

use support::Group;
use zero_rs_cluster::Config;
use zr_core::{Lsn, RefusalCode};

/// The most batches a log may hold here.
const MAX: usize = 8;
/// How many positions a standby lets pass between two snapshots: half of
/// what a log holds, the most a runtime lets a group take.
const EVERY: u64 = 4;

/// Logs of `MAX` batches at most, released two batches at a time, with
/// two batches at most in flight.
fn small_log(c: &mut Config) {
    c.max_batches = MAX;
    c.pipeline = 2;
    c.release_step = 2;
    c.snapshot_chunk = 64;
}

/// The snapshot a standby saves at `lsn`.
fn state_at(lsn: u64) -> Vec<u8> {
    (0..200u64).map(|k| (k ^ lsn) as u8).collect()
}

/// Does for every replica that is up what its standby does: once its log
/// can be read `EVERY` positions past the standby's newest snapshot, or past
/// a snapshot the replica installed from a peer, the standby saves one
/// there; and the replica releases its log behind the newest.
fn standbys(g: &mut Group, newest: &mut [u64]) {
    for (i, at) in newest.iter_mut().enumerate() {
        let Some(r) = g.nodes[i].replica.as_ref() else {
            continue;
        };
        if let Some(lsn) = g.nodes[i].installed.last() {
            *at = (*at).max(lsn.0);
        }
        let readable = r.readable().0;
        if readable >= *at + EVERY {
            g.nodes[i]
                .store
                .save_snapshot(readable, &state_at(readable));
            *at = readable;
        }
        let upto = *at;
        if upto > 0 {
            g.call(i, |r, now, out| {
                r.snapshot_saved(Lsn(upto));
                r.release(now, Lsn(upto), out);
            });
        }
    }
}

/// Steps the group, standbys at work, until `done` holds, at most `limit`
/// times, and checks at each step that no log holds more than `MAX`
/// batches. Returns whether it held.
fn run_until(
    g: &mut Group,
    newest: &mut [u64],
    limit: usize,
    done: impl Fn(&Group) -> bool,
) -> bool {
    for _ in 0..limit {
        if done(g) {
            return true;
        }
        standbys(g, newest);
        g.step();
        for (i, r) in g.up() {
            let held = r.batches().count();
            assert!(held <= MAX, "replica {i} holds {held} batches");
        }
    }
    done(g)
}

/// Submits command `k` at the primary and runs until it is committed.
/// Returns its position and chain hash.
fn commit_one(g: &mut Group, newest: &mut [u64], k: usize) -> (Lsn, u64) {
    let p = g.primary().expect("a primary");
    let payload = format!("record {k}");
    let last = match g.submit(p, &[payload.as_bytes()]) {
        Ok(last) => last,
        Err(refusal) => panic!("command {k} was refused: {refusal:?}"),
    };
    let hash = g.replica(p).hash_at(last).unwrap();
    assert!(
        run_until(g, newest, 2_000, |g| g.replica(p).commit() >= last),
        "command {k} is committed"
    );
    (last, hash)
}

#[test]
fn a_group_that_releases_its_logs_behind_snapshots_runs_far_past_the_most_batches_a_log_holds_and_refuses_no_command()
 {
    let mut g = Group::tuned(3, 91, small_log);
    let mut newest = vec![0; 3];
    assert!(run_until(&mut g, &mut newest, 5_000, |g| g.settled()));
    let total = 20 * MAX;
    let mut committed = Vec::new();
    let mut away = None;
    for k in 0..total {
        match k {
            // A backup goes away, and its peers release past its log.
            40 => {
                let b = (g.primary().unwrap() + 1) % 3;
                g.crash(b);
                away = Some(b);
            }
            // It comes back, and takes their snapshot.
            70 => {
                let b = away.take().unwrap();
                g.start(b);
                assert!(
                    run_until(&mut g, &mut newest, 20_000, |g| g.settled()),
                    "the backup that was away catches up"
                );
                assert!(!g.nodes[b].installed.is_empty());
            }
            // The primary stops, and the others take a view without it.
            100 => {
                let p = g.primary().unwrap();
                g.crash(p);
                away = Some(p);
                let rest: Vec<usize> = (0..3).filter(|&i| i != p).collect();
                assert!(
                    run_until(&mut g, &mut newest, 20_000, |g| g.settled_among(&rest)),
                    "a new view forms"
                );
            }
            // It comes back.
            130 => {
                let p = away.take().unwrap();
                g.start(p);
                assert!(
                    run_until(&mut g, &mut newest, 20_000, |g| g.settled()),
                    "the old primary comes back"
                );
            }
            _ => {}
        }
        committed.push(commit_one(&mut g, &mut newest, k));
    }
    assert!(run_until(&mut g, &mut newest, 5_000, |g| g.settled()));
    assert!(committed.last().unwrap().0.0 >= total as u64);
    for (i, r) in g.up() {
        assert!(
            r.base().0 >= (total - 2 * MAX) as u64,
            "replica {i} released"
        );
        for &(lsn, hash) in committed.iter().filter(|(lsn, _)| *lsn > r.base()) {
            assert_eq!(r.hash_at(lsn), Some(hash), "replica {i} at {lsn:?}");
        }
        assert_eq!(r.counters().anomalies, 0);
    }
}

/// How many commands, each submitted once the one before is committed, a
/// backup that comes back behind its peers' snapshots may take to catch
/// up: the group's logs turn over four times meanwhile.
const CATCH_UP_WITHIN: usize = 4 * MAX;

#[test]
fn a_backup_that_comes_back_behind_its_peers_snapshots_while_commands_keep_coming_catches_up_within_a_bound()
 {
    let mut g = Group::tuned(3, 93, small_log);
    let mut newest = vec![0; 3];
    assert!(run_until(&mut g, &mut newest, 5_000, |g| g.settled()));
    let mut committed = Vec::new();
    for k in 0..2 * MAX {
        committed.push(commit_one(&mut g, &mut newest, k));
    }
    // A backup goes away, and its peers release far past its log.
    let b = (g.primary().unwrap() + 1) % 3;
    g.crash(b);
    for k in 2 * MAX..6 * MAX {
        committed.push(commit_one(&mut g, &mut newest, k));
    }
    // It comes back while commands keep coming. Its peers hold the
    // batches after the snapshot they send it only while their logs have
    // room for them; past that they release them, and it takes a newer
    // snapshot. It has caught up once it is a settled backup of the
    // primary's view holding the command before the last.
    g.start(b);
    let mut caught_up = None;
    for n in 0..CATCH_UP_WITHIN {
        committed.push(commit_one(&mut g, &mut newest, 6 * MAX + n));
        let before = committed[committed.len() - 2].0;
        let p = g.primary().expect("a primary");
        let (r, view) = (g.replica(b), g.replica(p).view());
        if r.settled() && r.view() == view && r.head() >= before && r.faulty() == 0 {
            caught_up = Some(n);
            break;
        }
    }
    assert!(
        caught_up.is_some(),
        "the backup did not catch up within {CATCH_UP_WITHIN} commands; it installed snapshots at {:?}",
        g.nodes[b].installed
    );
    assert!(!g.nodes[b].installed.is_empty());
    assert!(run_until(&mut g, &mut newest, 5_000, |g| g.settled()));
    for (i, r) in g.up() {
        for &(lsn, hash) in committed.iter().filter(|(lsn, _)| *lsn > r.base()) {
            assert_eq!(r.hash_at(lsn), Some(hash), "replica {i} at {lsn:?}");
        }
        assert_eq!(r.counters().anomalies, 0);
    }
}

#[test]
fn a_group_whose_logs_are_not_released_refuses_commands_once_a_log_holds_the_most_batches_and_takes_them_again_once_released()
 {
    let mut g = Group::tuned(3, 92, small_log);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let mut taken = 0;
    let refusal = loop {
        assert!(taken <= MAX, "the log took more than it may hold");
        match g.submit(p, &[b"one more"]) {
            Ok(last) => {
                assert!(g.run_until(2_000, |g| g.replica(p).commit() >= last));
                taken += 1;
            }
            Err(refusal) => break refusal,
        }
    };
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert_eq!(g.replica(p).batches().count(), MAX);
    assert!(g.run_until(1_000, |g| g.settled()));
    // The standbys save snapshots, the logs are released, and the group
    // takes commands again.
    let mut newest = vec![0; 3];
    assert!(
        run_until(&mut g, &mut newest, 2_000, |g| g
            .replica(p)
            .batches()
            .count()
            < MAX),
        "the primary's log is released"
    );
    for k in 0..2 * MAX {
        commit_one(&mut g, &mut newest, k);
    }
    assert!(run_until(&mut g, &mut newest, 5_000, |g| g.settled()));
}
