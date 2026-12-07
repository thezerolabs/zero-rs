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

/// Hands replica `to` a message of `view` as if `from` had sent it.
fn hand(g: &mut Group, to: usize, from: usize, view: u64, body: Body) {
    g.call(to, |r, now, out| {
        let message = Message::new(CLUSTER, 0, from as u16, view, body);
        r.receive(now, message, out)
    });
}

/// Hands replica `to` a pre-vote of `from` and returns what it answers.
fn answer(g: &mut Group, to: usize, from: usize, nonce: u64) -> Option<bool> {
    let view = g.replica(to).view();
    g.sent.clear();
    g.recording = true;
    hand(g, to, from, view, Body::PreVote { nonce });
    g.recording = false;
    g.sent.iter().find_map(|(s, t, m, _)| match m.body {
        Body::PreVoteAnswer { nonce: n, yes }
            if (*s as usize, *t as usize, n) == (to, from, nonce) =>
        {
            Some(yes)
        }
        _ => None,
    })
}

#[test]
fn a_peer_says_no_until_it_has_itself_waited_an_election_timeout_whatever_a_new_primary_sends_it() {
    let (mut g, p, view) = settled_group(3, 55);
    // The primary of the next view is `c`. An election timeout is 500
    // steps.
    let (c, b) = ((p + 1) % 3, (p + 2) % 3);
    g.run(20);

    // A backup that hears its primary says no.
    assert_eq!(answer(&mut g, b, c, 1), Some(false));

    // Cut off, it says no until an election timeout has passed since it
    // last heard from its primary, and yes after that.
    g.isolate(b, true);
    g.run(400);
    assert_eq!(answer(&mut g, b, c, 2), Some(false));
    g.run(200);
    assert_eq!(answer(&mut g, b, c, 3), Some(true));
    assert_eq!(
        (g.replica(b).view(), g.replica(b).role()),
        (view, Role::Backup),
        "an answer changed it"
    );

    // It takes the next view up, and says no again: that view may yet come
    // about.
    hand(&mut g, b, c, view + 1, Body::StartViewChange);
    assert_eq!(g.replica(b).view(), view + 1);
    assert_eq!(answer(&mut g, b, p, 4), Some(false));

    // The new view's primary goes on sending, which puts this replica's own
    // wait off: it asks no one. But the view has not come about an election
    // timeout after it took it up, and a peer that asks then is told yes: a
    // primary that never finishes does not hold the group.
    let asked = g.replica(b).counters().pre_votes;
    for _ in 0..6 {
        g.run(100);
        hand(&mut g, b, c, view + 1, Body::StartViewChange);
    }
    assert_eq!(
        g.replica(b).counters().pre_votes,
        asked,
        "its own wait was put off"
    );
    assert_eq!(answer(&mut g, b, p, 5), Some(true));
    assert_eq!(g.replica(b).view(), view + 1);
}

/// Cuts replica `b` off and steps until it asks its peers. Returns the
/// number of its round and the time it asked.
fn asks(g: &mut Group, b: usize) -> (u64, u64) {
    g.isolate(b, true);
    g.sent.clear();
    g.recording = true;
    let asked = |g: &Group| {
        g.sent.iter().find_map(|(from, _, m, _)| match m.body {
            Body::PreVote { nonce } if *from as usize == b => Some(nonce),
            _ => None,
        })
    };
    assert!(g.run_until(2_000, |g| asked(g).is_some()), "it asks");
    g.recording = false;
    (asked(g).unwrap(), g.now)
}

#[test]
fn a_yes_to_a_pre_vote_counts_only_while_its_round_lasts() {
    let (mut g, p, view) = settled_group(5, 56);
    let (b, c, d) = ((p + 1) % 5, (p + 2) % 5, (p + 3) % 5);
    let election = g.config(b).election_timeout;
    g.run(20);

    // A backup that hears no one asks, and one peer says yes: with two
    // needed, it waits for another.
    let (nonce, since) = asks(&mut g, b);
    let raised = g.replica(b).counters().view_changes;
    hand(&mut g, b, c, view, Body::PreVoteAnswer { nonce, yes: true });
    assert_eq!(g.replica(b).view(), view);

    // The round is an election timeout old, and the replica has not run
    // its timers since: a yes in it comes too late to count, and the one
    // given at its start no longer counts either.
    g.now = since + election;
    hand(&mut g, b, d, view, Body::PreVoteAnswer { nonce, yes: true });
    assert_eq!(
        (g.replica(b).view(), g.replica(b).counters().view_changes),
        (view, raised),
        "it raised its view on a round that had run out"
    );
}

#[test]
fn a_backup_that_hears_its_primary_through_headers_counts_no_yes_of_the_round_before() {
    let (mut g, p, view) = settled_group(5, 57);
    let (b, c, d) = ((p + 1) % 5, (p + 2) % 5, (p + 3) % 5);
    let election = g.config(b).election_timeout;
    g.run(20);

    // It asks, and one peer says yes.
    let (nonce, _) = asks(&mut g, b);
    let raised = g.replica(b).counters().view_changes;
    hand(&mut g, b, c, view, Body::PreVoteAnswer { nonce, yes: true });
    assert_eq!(g.replica(b).view(), view);

    // Then it hears its primary, through the headers of its log alone.
    let (head, hash) = {
        let r = g.replica(p);
        (r.head().0, r.hash_at(r.head()).unwrap())
    };
    let after = g.replica(b).head();
    let after_hash = g.replica(b).hash_at(after).unwrap();
    let headers = Body::Headers {
        normal: true,
        log_view: view,
        head,
        head_hash: hash,
        after: after.0,
        after_hash,
        base: 0,
        base_hash: 0,
        headers: Vec::new(),
    };
    hand(&mut g, b, p, view, headers);

    // Its wait runs out again, at most two election timeouts later, and
    // before its timers run an answer of the earlier round arrives: it
    // does not count with the yes that round had.
    g.now += 2 * election + 1_000_000;
    hand(&mut g, b, d, view, Body::PreVoteAnswer { nonce, yes: true });
    assert_eq!(
        (g.replica(b).view(), g.replica(b).counters().view_changes),
        (view, raised),
        "it raised its view on yes answers of a round from before it heard its primary"
    );
}

#[test]
fn a_new_primary_that_can_never_take_its_view_up_is_let_go_once_its_own_wait_runs_out() {
    let (mut g, p, view) = settled_group(3, 58);
    // The primary of the next view is `q`.
    let (q, r) = ((p + 1) % 3, (p + 2) % 3);

    // `q` is cut off from the primary and falls behind: the primary
    // commits with `r` alone.
    g.cut(p, q, true);
    let committed = g.commit_batches(3);
    assert!(g.replica(q).head() < g.replica(r).head());

    // The primary stops. The others take the next view up, and `q`, its
    // primary, chooses the longer log, `r`'s, and asks `r` for it.
    g.crash(p);
    g.cut(p, q, false);
    g.sent.clear();
    g.recording = true;
    let asked = |g: &Group| {
        g.sent.iter().any(|(from, to, m, _)| {
            (*from as usize, *to as usize, m.view) == (q, r, view + 1)
                && matches!(m.body, Body::HeadersRequest { .. })
        })
    };
    assert!(g.run_until(5_000, asked), "it takes the log of r up");
    g.recording = false;

    // `r` stops before it answers: `q` can never finish. The old primary
    // starts again and takes the view up as well. What `q` sends it puts
    // its wait off; `q`'s own wait is put off by nothing, for nothing
    // comes, and when it runs out `q` asks, and is told yes once the other
    // has had the view for an election timeout.
    g.crash(r);
    g.start(p);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    let lead = g.primary().unwrap();
    assert!(g.replica(lead).view() > view + 1);
    assert!(
        !g.nodes[q].roles.contains(&(view + 1, Role::Primary)),
        "it took the view up"
    );
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(lead).hash_at(lsn), Some(hash));
        assert_eq!(g.replica(q).hash_at(lsn), Some(hash));
    }
    g.commit_batches(1);
}

#[test]
fn on_headers_from_primary_drops_pre_vote_round_while_non_normal_and_non_primary_keep_it() {
    let empty_headers = |g: &Group, p: usize, b: usize, view: u64, normal: bool| {
        let (head, head_hash) = {
            let r = g.replica(p);
            (r.head().0, r.hash_at(r.head()).unwrap())
        };
        let after = g.replica(b).head();
        let after_hash = g.replica(b).hash_at(after).unwrap();
        Body::Headers {
            normal,
            log_view: view,
            head,
            head_hash,
            after: after.0,
            after_hash,
            base: 0,
            base_hash: 0,
            headers: Vec::new(),
        }
    };

    // Normal headers from the primary drop the round before its election
    // timeout expires: no resend occurs inside the window, a second yes for
    // the old nonce is ignored before the timeout, and the next round uses a
    // fresh nonce that requires two new yes answers.
    let (mut g, p, view) = settled_group(5, 59);
    let (b, c, d) = ((p + 1) % 5, (p + 2) % 5, (p + 3) % 5);
    let election = g.config(b).election_timeout;
    g.run(20);
    let (n1, since) = asks(&mut g, b);
    let raised = g.replica(b).counters().view_changes;
    hand(
        &mut g,
        b,
        c,
        view,
        Body::PreVoteAnswer {
            nonce: n1,
            yes: true,
        },
    );
    let hdr = empty_headers(&g, p, b, view, true);
    hand(&mut g, b, p, view, hdr);

    let half_ms = (election / 2 / 1_000_000) as usize;
    g.sent.clear();
    g.recording = true;
    g.run(half_ms);
    let resent = g
        .sent
        .iter()
        .any(|(from, _, m, _)| *from as usize == b && matches!(m.body, Body::PreVote { .. }));
    assert!(!resent, "dropped pre-vote round must not be resent");
    assert!(
        g.now < since + election,
        "still inside original round timeout"
    );

    hand(
        &mut g,
        b,
        d,
        view,
        Body::PreVoteAnswer {
            nonce: n1,
            yes: true,
        },
    );
    assert_eq!(
        (g.replica(b).view(), g.replica(b).counters().view_changes),
        (view, raised),
        "stale yes before round timeout must not raise view after primary headers"
    );

    g.sent.clear();
    let next_nonce = |g: &Group| {
        g.sent.iter().find_map(|(from, _, m, _)| match m.body {
            Body::PreVote { nonce } if *from as usize == b => Some(nonce),
            _ => None,
        })
    };
    assert!(
        g.run_until(2_000, |g| next_nonce(g).is_some()),
        "backup eventually starts a fresh round"
    );
    let n2 = next_nonce(&g).unwrap();
    g.recording = false;
    assert_ne!(n2, n1, "fresh round must carry a new nonce");
    hand(
        &mut g,
        b,
        c,
        view,
        Body::PreVoteAnswer {
            nonce: n2,
            yes: true,
        },
    );
    assert_eq!(
        g.replica(b).view(),
        view,
        "one yes in new round is not enough"
    );
    hand(
        &mut g,
        b,
        d,
        view,
        Body::PreVoteAnswer {
            nonce: n2,
            yes: true,
        },
    );
    assert_eq!(
        g.replica(b).view(),
        view + 1,
        "two yeses in new round raise view"
    );

    // Negative contrast 1: `normal: false` headers from the primary keep the round alive.
    let (mut g, p, view) = settled_group(5, 60);
    let (b, c, d) = ((p + 1) % 5, (p + 2) % 5, (p + 3) % 5);
    let election = g.config(b).election_timeout;
    g.run(20);
    let (n1, since) = asks(&mut g, b);
    hand(
        &mut g,
        b,
        c,
        view,
        Body::PreVoteAnswer {
            nonce: n1,
            yes: true,
        },
    );
    let hdr = empty_headers(&g, p, b, view, false);
    hand(&mut g, b, p, view, hdr);
    assert!(g.now < since + election);
    hand(
        &mut g,
        b,
        d,
        view,
        Body::PreVoteAnswer {
            nonce: n1,
            yes: true,
        },
    );
    assert_eq!(
        g.replica(b).view(),
        view + 1,
        "non-normal headers must not drop the active round"
    );

    // Negative contrast 2: `normal: true` headers from a non-primary keep the round alive.
    let (mut g, p, view) = settled_group(5, 61);
    let (b, c, d) = ((p + 1) % 5, (p + 2) % 5, (p + 3) % 5);
    let election = g.config(b).election_timeout;
    g.run(20);
    let (n1, since) = asks(&mut g, b);
    hand(
        &mut g,
        b,
        c,
        view,
        Body::PreVoteAnswer {
            nonce: n1,
            yes: true,
        },
    );
    let hdr = empty_headers(&g, p, b, view, true);
    hand(&mut g, b, c, view, hdr);
    assert!(g.now < since + election);
    hand(
        &mut g,
        b,
        d,
        view,
        Body::PreVoteAnswer {
            nonce: n1,
            yes: true,
        },
    );
    assert_eq!(
        g.replica(b).view(),
        view + 1,
        "non-primary headers must not drop the active round"
    );
}
