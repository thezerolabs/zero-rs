//! A replica whose wait for its primary runs out asks its peers before it
//! raises its view, and raises it only when enough of them have not heard
//! from the primary either: a replica that is cut off alone, or with fewer
//! than a quorum, never moves the group to a new view when it comes back.

mod support;

use support::{CLUSTER, Group};
use zero_rs_cluster::{Body, Message, Role};

/// Steps enough for several waits for a primary to run out: a wait is at
/// most two election timeouts, and a step is a millisecond.
const SEVERAL_WAITS: usize = 5_000;

fn settled_group(n: u16, seed: u64) -> (Group, usize, u64) {
    let mut g = Group::new(n, seed);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    g.commit_batches(2);
    (g, p, view)
}

/// Commits a batch now and then while `steps` steps pass.
fn go_on(g: &mut Group, steps: usize) {
    for _ in 0..steps / 500 {
        g.commit_batches(1);
        g.run(500);
    }
}

#[test]
fn a_backup_that_was_cut_off_and_is_healed_does_not_depose_a_primary_that_kept_its_quorum() {
    let (mut g, p, view) = settled_group(3, 51);
    let b = (p + 1) % 3;
    let raised = g.replica(b).counters().view_changes;

    // One backup hears no one for several waits. The primary and the other
    // backup go on.
    g.isolate(b, true);
    go_on(&mut g, SEVERAL_WAITS);
    assert_eq!(g.replica(p).role(), Role::Primary);
    assert_eq!(g.replica(p).view(), view);

    // It hears everyone again.
    g.isolate(b, false);
    go_on(&mut g, SEVERAL_WAITS);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    assert_eq!(
        (g.primary(), g.replica(p).view()),
        (Some(p), view),
        "the primary that kept its quorum is still the primary of its view"
    );
    assert_eq!(
        (g.replica(b).view(), g.replica(b).counters().view_changes),
        (view, raised),
        "the backup never raised its view"
    );
}

#[test]
fn a_backup_that_cannot_hear_its_primary_keeps_its_view_while_a_peer_still_hears_it() {
    let (mut g, p, view) = settled_group(3, 52);
    let b = (p + 1) % 3;
    let c = (p + 2) % 3;

    // The link between one backup and the primary is cut; both still reach
    // the other backup, which hears the primary as before.
    g.cut(p, b, true);
    go_on(&mut g, SEVERAL_WAITS);
    assert_eq!(
        (g.primary(), g.replica(p).view()),
        (Some(p), view),
        "the primary that kept its quorum is still the primary of its view"
    );
    assert_eq!(
        g.replica(b).view(),
        view,
        "the backup did not raise its view"
    );
    assert_eq!(g.replica(c).view(), view);

    g.cut(p, b, false);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    assert_eq!((g.primary(), g.replica(p).view()), (Some(p), view));
}

#[test]
fn two_of_five_cut_off_together_do_not_raise_their_view_between_them() {
    let (mut g, p, view) = settled_group(5, 53);
    let apart = [(p + 1) % 5, (p + 2) % 5];
    let rest = [p, (p + 3) % 5, (p + 4) % 5];

    // Two backups hear each other and no one else: each has one peer that
    // has not heard from the primary, where two are needed.
    for &a in &apart {
        for &r in &rest {
            g.cut(a, r, true);
        }
    }
    go_on(&mut g, SEVERAL_WAITS);
    for &a in &apart {
        assert_eq!(g.replica(a).view(), view, "replica {a} raised its view");
    }

    for &a in &apart {
        for &r in &rest {
            g.cut(a, r, false);
        }
    }
    go_on(&mut g, SEVERAL_WAITS);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    assert_eq!(
        (g.primary(), g.replica(p).view()),
        (Some(p), view),
        "the primary that kept its quorum is still the primary of its view"
    );
}

#[test]
fn backups_that_lost_their_primary_choose_a_new_one_once_they_can_ask_each_other() {
    let (mut g, p, view) = settled_group(3, 54);
    let b = (p + 1) % 3;
    let c = (p + 2) % 3;
    assert!(g.run_until(1_000, |g| g.settled()));

    // The primary stops, and the two backups cannot reach each other: what
    // one asks the other is lost, and neither raises its view alone.
    g.crash(p);
    g.cut(b, c, true);
    g.run(SEVERAL_WAITS);
    assert_eq!(g.primary(), None);
    assert_eq!(
        (g.replica(b).view(), g.replica(c).view()),
        (view, view),
        "neither raised its view with no one to agree"
    );

    // Once they reach each other they agree that the primary is gone, and a
    // new view starts.
    g.cut(b, c, false);
    assert!(
        g.run_until(SEVERAL_WAITS, |g| g.settled_among(&[b, c])),
        "the two backups form a view"
    );
    assert!(g.replica(b).view() > view);
    g.commit_batches(1);
}

#[test]
fn a_backup_that_hears_its_primary_says_no_to_a_peer_and_yes_to_that_primary_when_it_asks() {
    let (mut g, p, view) = settled_group(3, 55);
    let (b, c) = ((p + 1) % 3, (p + 2) % 3);
    g.run(20);
    g.recording = true;
    let mut asked = |from: usize, view: u64, nonce: u64| {
        g.call(b, |r, now, out| {
            let question = Message {
                cluster_id: CLUSTER,
                partition: 0,
                from: from as u16,
                view,
                body: Body::PreVote { nonce },
            };
            r.receive(now, question, out)
        });
    };
    // The other backup asks: this one heard from the primary a moment ago.
    asked(c, view, 7);
    // The primary asks, as one that left its view and cannot bring the
    // next about would: no one is left to wait for.
    asked(p, view + 1, 8);
    let answers: Vec<(usize, u64, bool)> = g
        .sent
        .iter()
        .filter_map(|(from, to, m, _)| match m.body {
            Body::PreVoteAnswer { nonce, yes } if *from as usize == b => {
                Some((*to as usize, nonce, yes))
            }
            _ => None,
        })
        .collect();
    assert_eq!(answers, vec![(c, 7, false), (p, 8, true)]);
    assert_eq!(g.replica(b).view(), view, "an answer changed its view");
    assert_eq!(g.replica(b).role(), Role::Backup);
}
