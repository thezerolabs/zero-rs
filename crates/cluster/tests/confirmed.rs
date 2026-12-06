//! The latest time as of which a replica holds what its group had
//! committed: a backup's last word from its primary, a primary's latest
//! answer from a quorum, once its commit point covers its view's start. It
//! moves on while the group hears each other, stops where a replica stops
//! hearing, and is none outside normal status or while a new view's commit
//! point is behind the head it started with.

mod support;

use support::{Group, MS};
use zero_rs_cluster::Role;

#[test]
fn a_replica_knows_its_view_was_the_groups_as_of_its_last_quorum() {
    let mut g = Group::new(3, 71);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(1);
    g.run(200);
    let p = g.primary().expect("a primary");
    let heartbeat = g.config(p).heartbeat;
    let backups: Vec<usize> = (0..3).filter(|&b| b != p).collect();
    // Everyone has heard within a heartbeat and a step or two.
    for i in 0..3 {
        let at = g.replica(i).confirmed().expect("in normal status");
        assert!(
            g.now - at <= heartbeat + 2 * MS,
            "replica {i}: {} behind",
            g.now - at
        );
    }
    let view = g.replica(p).view();

    // The primary cut off: what it knew stops where it last had a quorum,
    // and the backups' stops at their last word from it.
    g.isolate(p, true);
    let cut = g.now;
    g.run(50);
    let primary_at = g.replica(p).confirmed().expect("still in its view");
    assert!(primary_at <= cut, "it heard no quorum after the cut");
    for &b in &backups {
        if g.replica(b).view() == view && g.replica(b).role() == Role::Backup {
            assert!(g.replica(b).confirmed().is_none_or(|at| at <= cut));
        }
    }
    // Once a new view has started among the others, theirs moves on, and
    // the old primary's never passes the cut.
    assert!(
        g.run_until(10_000, |g| backups
            .iter()
            .any(|&b| g.replica(b).role() == Role::Primary)),
        "a new primary among the others"
    );
    g.run(200);
    let q = *backups
        .iter()
        .find(|&&b| g.replica(b).role() == Role::Primary)
        .unwrap();
    assert!(g.replica(q).confirmed().expect("normal") > cut);
    match g.replica(p).role() {
        Role::Primary | Role::Backup => {
            assert!(g.replica(p).confirmed().is_none_or(|at| at <= cut));
        }
        _ => assert_eq!(g.replica(p).confirmed(), None),
    }
}

/// A batch every backup holds but no primary has yet committed may have
/// been committed by the group, its answers lost on the way back: a new
/// view starts with it in its log but with the old commit point. Until its
/// commit point reaches the head the view started with, neither the new
/// primary nor a backup of the new view can say what it holds.
#[test]
fn a_new_view_says_nothing_until_its_commit_point_reaches_its_start() {
    let mut g = Group::new(3, 73);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(1);
    g.run(200);
    let p = g.primary().expect("a primary");
    let view = g.replica(p).view();
    let backups: Vec<usize> = (0..3).filter(|&b| b != p).collect();
    // The backups take the batch; their answers are lost.
    for &b in &backups {
        g.blocked[b][p] = true;
    }
    let held = g.submit(p, &[&b"held"[..]]).expect("taken");
    g.run(5);
    for &b in &backups {
        assert_eq!(g.replica(b).head(), held, "replica {b} holds it");
        assert!(g.replica(b).commit() < held);
    }
    g.isolate(p, true);
    let mut behind = 0;
    let mut done = false;
    for _ in 0..20_000 {
        g.step();
        for &b in &backups {
            let r = g.replica(b);
            if r.view() == view || r.role() != Role::Primary && r.role() != Role::Backup {
                continue;
            }
            if r.commit() < held {
                behind += 1;
                assert_eq!(r.confirmed(), None, "replica {b} in view {}", r.view());
            }
        }
        done = backups.iter().all(|&b| {
            let r = g.replica(b);
            r.view() > view && r.commit() >= held && r.confirmed().is_some()
        });
        if done {
            break;
        }
    }
    assert!(done, "the new view commits the batch and says so");
    assert!(behind > 0, "the new view was seen behind its start");
}

#[test]
fn a_group_of_one_is_its_own_quorum() {
    let mut g = Group::new(1, 72);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(0).role(), Role::Primary);
    assert_eq!(g.replica(0).confirmed(), Some(u64::MAX));
}
