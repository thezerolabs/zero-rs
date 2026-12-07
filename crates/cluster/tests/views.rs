//! A view is a number that only grows, and a replica that took up the
//! highest one its field can hold could never leave it. So that number is
//! no view: a frame that carries it is refused, whoever sent it, and
//! nothing is written for it; a superblock that holds it is refused at a
//! start; and a group in the last view there is stays in it. A frame that
//! names a log view after its own view is refused as well. Frames that
//! change the view count only when a member of the group sent them.

mod support;

use support::{CLUSTER, Group};
use zero_rs_cluster::{Body, Message, Role, StorePosition};

/// The last view a replica can be in.
const LAST: u64 = u64::MAX - 1;

fn settled_group(n: u16, seed: u64) -> (Group, usize, u64) {
    let mut g = Group::new(n, seed);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    g.run(60);
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    (g, p, view)
}

/// Hands replica `to` a frame of `view` as if `from` had sent it. Returns
/// how many frames it sent in answer.
fn hand(g: &mut Group, to: usize, from: u16, view: u64, body: Body) -> usize {
    g.sent.clear();
    g.recording = true;
    g.call(to, |r, now, out| {
        let message = Message::new(CLUSTER, 0, from, view, body);
        r.receive(now, message, out)
    });
    g.recording = false;
    g.sent.len()
}

/// The log view and the view of the superblock a disk holds, if it holds
/// one.
type Stored = Option<(u64, u64)>;

/// What is seen of one replica: its view, its role, and what its disk
/// holds.
type Seen = (u64, Role, Stored);

/// Of each replica: its view, its role, and the log view and the view of
/// the superblock its disk holds.
fn state(g: &Group) -> Vec<Seen> {
    (0..g.nodes.len())
        .map(|i| {
            let stored = g.nodes[i]
                .store
                .superblock
                .as_ref()
                .map(|s| (s.view, s.voted_view));
            (g.replica(i).view(), g.replica(i).role(), stored)
        })
        .collect()
}

/// One frame of each kind that needs no batch.
fn frames() -> Vec<Body> {
    vec![
        Body::StartViewChange,
        Body::DoViewChange {
            log_view: 0,
            commit: 0,
            head: 0,
            head_hash: 0,
            whole: true,
            flags: 0,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
        },
        Body::StartView {
            commit: 0,
            head: 0,
            incarnation: 0,
            incarnation_at: 0,
        },
        Body::Commit {
            commit: 0,
            commit_mem: 0,
            head: 0,
            round: 1,
        },
        Body::PrepareOk {
            head: 0,
            hash: 0,
            round: 1,
            lease: 0,
            memory: 0,
            memory_hash: 0,
            low_water: 0,
            store: StorePosition::NONE,
        },
        Body::PreVote { nonce: 1 },
        Body::PreVoteAnswer {
            nonce: 1,
            yes: true,
        },
        Body::HeadersRequest { after: 0 },
        Body::RepairRequest { first: 1, hash: 0 },
        Body::Recovery { nonce: 1 },
        Body::RecoveryResponse {
            nonce: 1,
            commit: 0,
            head: 0,
            incarnation: 0,
            incarnation_at: 0,
            normal: true,
            log_view: 0,
            head_hash: 0,
        },
    ]
}

#[test]
fn a_frame_of_the_view_that_cannot_be_raised_is_refused_and_nothing_is_written_for_it() {
    let (mut g, p, view) = settled_group(3, 71);
    let before = state(&g);
    for to in 0..3 {
        assert_eq!(g.replica(to).counters().anomalies, 0);
        let mut handed = 0;
        for from in (0..3u16).filter(|&from| from as usize != to) {
            for body in frames() {
                let what = format!("{body:?} from {from} to {to}");
                let answers = hand(&mut g, to, from, u64::MAX, body);
                handed += 1;
                assert_eq!(answers, 0, "an answer to {what}");
                assert_eq!(state(&g), before, "after {what}");
            }
        }
        assert_eq!(
            g.replica(to).counters().anomalies,
            handed,
            "each frame counts as one the protocol rules out"
        );
    }

    // The group goes on as it was.
    g.run(3_000);
    assert_eq!(state(&g), before);
    assert_eq!((g.primary(), g.replica(p).view()), (Some(p), view));
    g.commit_batches(1);

    // And every replica starts again from a disk that never held that
    // view: in the view it had, or, as the primary it was, in the next.
    for i in 0..3 {
        g.crash(i);
    }
    for i in 0..3 {
        g.start(i);
        assert!(g.replica(i).view() <= view + 1);
    }
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(1);
}

#[test]
fn a_do_view_change_that_names_a_log_view_after_its_own_view_is_refused() {
    for log_view in [u64::MAX, LAST, 0] {
        let (mut g, p, view) = settled_group(3, 72);
        let before = state(&g);
        // The next view's primary, and the other backup as the sender. A
        // log view is never after the view its replica is in: the last of
        // the three, which names an earlier one, is taken.
        let (to, from) = ((p + 1) % 3, (p + 2) % 3);
        let body = Body::DoViewChange {
            log_view,
            commit: 0,
            head: 0,
            head_hash: 0,
            whole: true,
            flags: 0,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
        };
        hand(&mut g, to, from as u16, view + 1, body);
        if log_view > view + 1 {
            assert_eq!(state(&g), before, "log view {log_view}");
            assert_eq!(g.replica(to).counters().anomalies, 1);
        } else {
            assert_eq!(g.replica(to).view(), view + 1, "it joined the view change");
            assert_eq!(g.replica(to).counters().anomalies, 0);
        }
    }
}

#[test]
fn a_superblock_of_the_view_that_cannot_be_raised_is_refused_at_a_start() {
    let (mut g, p, _) = settled_group(3, 73);
    let b = (p + 1) % 3;
    g.crash(b);
    let stored = g.nodes[b].store.superblock.as_mut().expect("a superblock");
    let kept = stored.voted_view;
    stored.voted_view = u64::MAX;
    assert!(g.try_start(b).is_err(), "it started in that view");

    // With the last view there is, it starts.
    g.nodes[b].store.superblock.as_mut().unwrap().voted_view = LAST;
    assert!(g.try_start(b).is_ok());
    assert_eq!(g.replica(b).view(), LAST);
    g.crash(b);

    // And with the view it had it joins its group again.
    g.nodes[b].store.superblock.as_mut().unwrap().voted_view = kept;
    g.start(b);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
}

#[test]
fn a_group_in_the_last_view_stays_in_it_whatever_runs_out() {
    let (mut g, _, _) = settled_group(3, 74);
    // A member may name any view below the one that is refused: each
    // replica is told of a change to the last view by a peer.
    for to in 0..3 {
        hand(
            &mut g,
            to,
            ((to + 1) % 3) as u16,
            LAST,
            Body::StartViewChange,
        );
    }
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    let p = g.primary().unwrap();
    assert_eq!(p as u64, LAST % 3);
    let in_last = |g: &Group| {
        (0..3).all(|i| {
            let stored = g.nodes[i].store.superblock.as_ref().map(|s| s.voted_view);
            g.replica(i).view() == LAST && stored == Some(LAST)
        })
    };
    assert!(in_last(&g));
    g.commit_batches(2);

    // The primary hears no one and no one hears it, for many election
    // timeouts: every wait in the group runs out, the backups' for their
    // primary and the primary's for its quorum. No one raises its view, for
    // there is no view to raise it to, and the primary keeps the view.
    g.isolate(p, true);
    for _ in 0..10 {
        g.run(500);
        assert!(in_last(&g), "a replica left the last view");
        assert_eq!(g.replica(p).role(), Role::Primary);
    }
    g.isolate(p, false);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    assert!(in_last(&g));
    g.commit_batches(1);

    // A backup started again finds its primary in the same view.
    let b = (p + 1) % 3;
    g.crash(b);
    g.start(b);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    assert!(in_last(&g));
    g.commit_batches(1);

    // The primary started again cannot hand the view on, as a primary
    // started again does in any other view. It stays in the last view,
    // and so do the others.
    g.crash(p);
    g.start(p);
    g.run(5_000);
    assert!(in_last(&g), "a replica left the last view");
}

#[test]
fn a_primary_started_again_in_the_last_view_never_leads_it_a_second_time() {
    let (mut g, _, _) = settled_group(3, 76);
    for to in 0..3 {
        hand(
            &mut g,
            to,
            ((to + 1) % 3) as u16,
            LAST,
            Body::StartViewChange,
        );
    }
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    let p = g.primary().unwrap();
    assert_eq!((p as u64, g.replica(p).view()), (LAST % 3, LAST));
    g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()), "the group settles");
    let (a, b) = ((p + 1) % 3, (p + 2) % 3);
    let head = g.replica(p).head();

    // One backup starts again where no one hears it: it takes the last view
    // up again, in a view change, for it was not its primary.
    g.isolate(a, true);
    g.crash(a);
    g.start(a);
    assert_eq!(
        (g.replica(a).view(), g.replica(a).role()),
        (LAST, Role::ViewChange)
    );

    // The primary takes Y. The other backup holds it; the primary's own
    // write of it is still with its store when the primary stops, and is
    // lost. Y is committed nowhere.
    g.nodes[p].store.paused = true;
    let y = g.submit(p, &[b"Y"]).expect("the primary takes Y");
    assert_eq!(y.0, head.0 + 1);
    let y_hash = g.replica(p).hash_at(y).expect("a chain hash");
    g.run(20);
    assert_eq!(g.replica(b).hash_at(y), Some(y_hash), "the backup holds Y");
    assert_eq!(g.replica(p).commit(), head, "Y is not committed");
    g.crash(p);
    g.nodes[p].store.paused = false;
    assert!(!g.nodes[p].store.batches.contains_key(&y.0));

    // The first backup hears its peers again, and the primary starts again
    // with its log as it was before Y.
    g.isolate(a, false);
    let since = g.nodes[p].roles.len();
    g.start(p);
    assert_eq!(g.replica(p).head(), head);
    if g.run_until(3_000, |g| g.replica(p).role() == Role::Primary) {
        // Leading the view again, it takes Z where Y was, and commits it
        // with the first backup.
        let z = g.submit(p, &[b"Z"]).expect("the primary takes Z");
        assert_eq!(z, y);
        g.run(500);
    } else {
        g.run(2_000);
    }

    // Wherever the position of Y is committed, it is committed with one
    // batch.
    let at_y: Vec<(usize, Option<u64>)> = (0..3)
        .filter(|&i| g.replica(i).commit() >= y)
        .map(|i| (i, g.replica(i).hash_at(y)))
        .collect();
    assert!(
        at_y.windows(2).all(|w| w[0].1 == w[1].1),
        "one position committed with two batches: {at_y:?}"
    );
    // The primary that started again never leads its view a second time;
    // no replica leaves the last view, and Y stays uncommitted.
    assert!(
        g.nodes[p].roles[since..]
            .iter()
            .all(|&(_, role)| role != Role::Primary),
        "it led the last view again: {:?}",
        &g.nodes[p].roles[since..]
    );
    assert_eq!(g.replica(p).role(), Role::ViewChange);
    assert!((0..3).all(|i| g.replica(i).view() == LAST));
    assert_eq!(g.replica(b).commit(), head);
    assert_eq!(g.replica(p).counters().anomalies, 0);
}

#[test]
fn a_frame_that_changes_the_view_counts_only_from_a_member_of_the_group() {
    let (mut g, _, view) = settled_group(3, 75);
    let before = state(&g);
    let changes = || {
        vec![
            Body::StartViewChange,
            Body::DoViewChange {
                log_view: view,
                commit: 0,
                head: 0,
                head_hash: 0,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::StartView {
                commit: 0,
                head: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::Commit {
                commit: 0,
                commit_mem: 0,
                head: 0,
                round: 1,
            },
            Body::PreVote { nonce: 1 },
            Body::PreVoteAnswer {
                nonce: 1,
                yes: true,
            },
            Body::RecoveryResponse {
                nonce: 1,
                commit: 0,
                head: 0,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 0,
                head_hash: 0,
            },
        ]
    };
    for to in 0..3 {
        // Numbers no replica of this group has, and the replica's own.
        for from in [3, 4, 15, 16, u16::MAX, to as u16] {
            for later in [view + 1, view + 2, view + 3] {
                for body in changes() {
                    let what = format!("{body:?} of view {later} from {from} to {to}");
                    let answers = hand(&mut g, to, from, later, body);
                    assert_eq!(answers, 0, "an answer to {what}");
                    assert_eq!(state(&g), before, "after {what}");
                }
            }
        }
    }
    g.run(1_000);
    assert_eq!(state(&g), before);
    g.commit_batches(1);
}
