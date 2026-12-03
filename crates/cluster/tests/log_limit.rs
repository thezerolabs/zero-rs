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

/// Logs as [`small_log`], with snapshots sent in chunks of 16 bytes: a
/// snapshot takes four requests.
fn small_chunks(c: &mut Config) {
    small_log(c);
    c.snapshot_chunk = 16;
}

/// Logs as [`small_log`], with snapshots sent in chunks of 8 bytes: a
/// snapshot takes seven requests.
fn smaller_chunks(c: &mut Config) {
    small_log(c);
    c.snapshot_chunk = 8;
}

/// A group of three tuned by `tune` commits `2 * MAX` commands, a backup
/// goes away, the group commits `4 * MAX` more while its peers release far
/// past the backup's log, and the backup comes back. Returns the group,
/// the standbys' newest snapshots, the backup, and the commands committed.
fn back_behind_snapshots(
    seed: u64,
    tune: fn(&mut Config),
) -> (Group, Vec<u64>, usize, Vec<(Lsn, u64)>) {
    let mut g = Group::tuned(3, seed, tune);
    let mut newest = vec![0; 3];
    assert!(run_until(&mut g, &mut newest, 5_000, |g| g.settled()));
    let mut committed = Vec::new();
    for k in 0..2 * MAX {
        committed.push(commit_one(&mut g, &mut newest, k));
    }
    let b = (g.primary().unwrap() + 1) % 3;
    g.crash(b);
    for k in 2 * MAX..6 * MAX {
        committed.push(commit_one(&mut g, &mut newest, k));
    }
    g.start(b);
    (g, newest, b, committed)
}

/// Submits commands, each once the one before is committed, at most
/// `within` of them, until backup `b` has caught up: it is a settled
/// backup of the primary's view holding the command before the last.
/// Returns how many commands that took.
fn catch_up_under_load(
    g: &mut Group,
    newest: &mut [u64],
    b: usize,
    committed: &mut Vec<(Lsn, u64)>,
    within: usize,
) -> Option<usize> {
    for n in 0..within {
        let k = committed.len();
        committed.push(commit_one(g, newest, k));
        let before = committed[committed.len() - 2].0;
        let p = g.primary().expect("a primary");
        let (r, view) = (g.replica(b), g.replica(p).view());
        if r.settled() && r.view() == view && r.head() >= before && r.faulty() == 0 {
            return Some(n + 1);
        }
    }
    None
}

/// Checks that every replica that is up holds every command committed
/// after the start of its log, and counted no anomaly.
fn all_hold(g: &Group, committed: &[(Lsn, u64)]) {
    for (i, r) in g.up() {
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
    let (mut g, mut newest, b, mut committed) = back_behind_snapshots(93, small_log);
    // It comes back while commands keep coming. Its peers keep the
    // batches after the snapshot they send it only while their logs have
    // room for them. A snapshot here comes in one request, well before the
    // room runs out.
    let caught_up = catch_up_under_load(&mut g, &mut newest, b, &mut committed, CATCH_UP_WITHIN);
    assert!(
        caught_up.is_some(),
        "the backup did not catch up within {CATCH_UP_WITHIN} commands; it installed snapshots at {:?}",
        g.nodes[b].installed
    );
    assert!(!g.nodes[b].installed.is_empty());
    assert!(run_until(&mut g, &mut newest, 5_000, |g| g.settled()));
    all_hold(&g, &committed);
}

/// How many commands a backup whose first snapshot was outrun may take
/// to catch up: the group's logs turn over twelve times meanwhile.
const OUTRUN_ONCE_WITHIN: usize = 12 * MAX;

#[test]
fn a_backup_whose_snapshot_is_outrun_once_by_commands_that_keep_coming_takes_a_newer_one_and_catches_up_within_a_bound()
 {
    let (mut g, mut newest, b, mut committed) = back_behind_snapshots(94, small_chunks);
    // A snapshot takes about as long to come in as the sender's log has
    // room for. Rather than refuse commands, the sender releases past the
    // snapshot it is sending: the backup, finding the batches after it
    // gone, or the snapshot no longer named, takes a newer one.
    let caught_up = catch_up_under_load(&mut g, &mut newest, b, &mut committed, OUTRUN_ONCE_WITHIN);
    assert!(
        caught_up.is_some(),
        "the backup did not catch up within {OUTRUN_ONCE_WITHIN} commands; it installed snapshots at {:?}",
        g.nodes[b].installed
    );
    assert!(
        g.nodes[b].installed.len() >= 2,
        "it took a newer snapshot: {:?}",
        g.nodes[b].installed
    );
    assert!(run_until(&mut g, &mut newest, 5_000, |g| g.settled()));
    all_hold(&g, &committed);
}

#[test]
fn a_backup_whose_snapshot_is_outrun_while_commands_keep_coming_holds_up_none_of_them_and_catches_up_once_they_pause()
 {
    let (mut g, mut newest, b, mut committed) = back_behind_snapshots(95, smaller_chunks);
    // A snapshot takes longer to come in than the sender's log has room
    // for at this rate of commands. Rather than refuse them, the sender
    // releases past the snapshot it is sending; it then no longer names
    // it, and the backup starts over with the newest after a while. While
    // the commands keep coming that happens again and again: the backup
    // does not catch up, and none of the commands is refused. That is the
    // trade the release hold makes.
    for _ in 0..20 * MAX {
        let k = committed.len();
        committed.push(commit_one(&mut g, &mut newest, k));
    }
    // Once they pause, it catches up.
    assert!(
        run_until(&mut g, &mut newest, 1_000, |g| g.settled()),
        "the backup catches up once the commands pause"
    );
    assert!(!g.nodes[b].installed.is_empty());
    all_hold(&g, &committed);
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
