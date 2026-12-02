//! A primary that no longer hears from a quorum gives its view up. A backup
//! that still hears its primary tells a peer that asks to wait, so a
//! primary whose messages arrive while the answers to it are lost, or one
//! left with fewer backups than it needs, would hold its group still for as
//! long as the links stay as they are. It stops instead, once it has heard
//! from fewer than a quorum for as long as any backup waits, and the rest
//! of the group chooses a new primary without a link being restored. Under
//! leases it never stops before the leases it counts on have run out.

mod support;

use support::{Group, MS};
use zero_rs_cluster::{Config, QueryMode, Role};

/// Steps in an election timeout of the groups here: a step is a
/// millisecond.
const TIMEOUT: usize = 500;

/// The steps within which a group must have a working primary again: a
/// bounded number of election timeouts.
const BOUND: usize = 10 * TIMEOUT;

type Tune = fn(&mut Config);

fn plain(_: &mut Config) {}

fn leases(c: &mut Config) {
    c.query_mode = QueryMode::Lease;
}

/// Leases that last longer than a primary waits for its backups' answers.
fn long_leases(c: &mut Config) {
    c.query_mode = QueryMode::Lease;
    c.lease_duration = 3 * c.election_timeout;
}

/// A settled group with two batches committed and its heartbeats answered.
fn settled_group(n: u16, seed: u64, tune: Tune) -> (Group, usize, u64) {
    let mut g = Group::tuned(n, seed, tune);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    g.run(60);
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    (g, p, view)
}

/// Waits for a primary other than `old` in a view after `view`, and for a
/// batch it takes to be committed. Returns it, if all of that came about
/// within the bound.
fn goes_on_without(g: &mut Group, old: usize, view: u64) -> Option<usize> {
    let leads = |g: &Group| {
        g.primary()
            .filter(|&q| q != old && g.replica(q).view() > view)
    };
    if !g.run_until(BOUND, |g| leads(g).is_some()) {
        return None;
    }
    let q = leads(g)?;
    let last = g.submit(q, &[&b"after the cut"[..]]).ok()?;
    g.run_until(2_000, |g| g.replica(q).commit() >= last)
        .then_some(q)
}

#[test]
fn a_primary_that_no_answer_reaches_gives_its_view_up_and_the_others_go_on() {
    let modes: [Tune; 2] = [plain, leases];
    for tune in modes {
        let (mut g, p, view) = settled_group(3, 61, tune);
        // What the primary sends arrives. What is sent to it is lost.
        for b in (0..3).filter(|&b| b != p) {
            g.blocked[b][p] = true;
        }
        let q = goes_on_without(&mut g, p, view).expect("a new primary without a heal");
        assert_ne!(q, p);
        assert_ne!(g.replica(p).role(), Role::Primary);
        assert_eq!(g.replica(p).counters().step_downs, 1);
        for b in (0..3).filter(|&b| b != p) {
            assert!(g.blocked[b][p], "no link was restored");
        }
    }
}

#[test]
fn a_primary_left_with_one_backup_it_cannot_hear_gives_its_view_up_though_that_backup_hears_it() {
    // Either backup may be the one that still hears the primary.
    for k in [1, 2] {
        let (mut g, p, view) = settled_group(3, 62, plain);
        let hears = (p + k) % 3;
        let lost = (p + 3 - k) % 3;
        // One backup hears the primary and is not heard by it. The other
        // neither hears it nor is heard. The two backups reach each other.
        g.blocked[hears][p] = true;
        g.cut(p, lost, true);
        let q = goes_on_without(&mut g, p, view).expect("a new primary without a heal");
        assert_ne!(q, p);
        assert!(g.blocked[hears][p] && g.blocked[p][lost] && g.blocked[lost][p]);
    }
}

#[test]
fn a_primary_of_five_that_reaches_one_backup_gives_its_view_up_where_the_rest_cannot_agree() {
    // The backup the primary still reaches is the next view's primary, or
    // the one that reaches no one else is: then that view cannot form, and
    // the one after it does.
    for k in [1, 4] {
        let (mut g, p, view) = settled_group(5, 63, plain);
        let near = (p + k) % 5;
        let alone = (p + 5 - k) % 5;
        let pair = [(p + 2) % 5, (p + 3) % 5];
        // Every link is cut both ways or not at all. The primary reaches
        // one backup only: with it, fewer than a quorum. Of the three that
        // lost the primary, two reach each other and one reaches neither
        // of them: no two of them can add a third that has stopped hearing
        // the primary. The backup the primary reaches reaches everyone.
        for lost in pair.into_iter().chain([alone]) {
            g.cut(p, lost, true);
        }
        for other in pair {
            g.cut(alone, other, true);
        }
        let q = goes_on_without(&mut g, p, view).expect("a new primary without a heal");
        assert!(q == near || pair.contains(&q), "replica {q} cannot lead");
        assert!(g.blocked[p][alone] && g.blocked[alone][pair[0]] && g.blocked[pair[1]][p]);
    }
}

#[test]
fn a_primary_that_keeps_hearing_a_quorum_keeps_its_view() {
    // One backup of three, and two of five, hear no one for many election
    // timeouts: the primary still hears a quorum, itself counted.
    for (n, away) in [(3_usize, 1_usize), (5, 2)] {
        let (mut g, p, view) = settled_group(n as u16, 64, plain);
        for k in 1..=away {
            g.isolate((p + k) % n, true);
        }
        for _ in 0..20 {
            g.commit_batches(1);
            g.run(TIMEOUT);
            assert_eq!(g.primary(), Some(p));
            assert_eq!(g.replica(p).view(), view);
        }
        for (i, r) in g.up() {
            assert_eq!(r.counters().step_downs, 0, "replica {i} gave a view up");
        }
    }
}

#[test]
fn a_primary_under_leases_gives_its_view_up_only_once_the_leases_it_counts_on_have_run_out() {
    let (mut g, p, view) = settled_group(3, 65, long_leases);
    let c = g.config(p);
    assert!(c.lease_duration > 2 * c.election_timeout);
    for b in (0..3).filter(|&b| b != p) {
        g.blocked[b][p] = true;
    }
    let cut = g.now;
    // A read at every step: answered at once while f leases last by the
    // primary's count. The primary must be the primary of its view for as
    // long as it answers so, and must have given the view up within the
    // bound after that.
    let mut last_leased = None;
    let mut gave_up = None;
    for id in 1..=BOUND as u64 {
        let asked = g.read(p, id).is_ok();
        let at_once = g.nodes[p].reads.iter().any(|(r, a)| *r == id && a.is_ok());
        if asked && at_once {
            assert_eq!(g.replica(p).role(), Role::Primary);
            assert_eq!(g.replica(p).view(), view);
            last_leased = Some(g.now);
        }
        g.step();
        if g.replica(p).role() != Role::Primary {
            gave_up = Some(g.now);
            break;
        }
    }
    let last_leased = last_leased.expect("it answered under its leases at first");
    let gave_up = gave_up.expect("it gave its view up without a heal");
    // The leases lasted as long as they do without this rule: from the last
    // round answered before the cut, less the margin for drift.
    assert!(last_leased + c.heartbeat + 5 * MS >= cut + c.lease_duration - c.max_clock_drift);
    assert!(last_leased < gave_up, "{last_leased} {gave_up}");
    assert!(gave_up >= cut + 2 * c.election_timeout, "{gave_up} {cut}");
    // And the others go on.
    let q = goes_on_without(&mut g, p, view).expect("a new primary without a heal");
    assert_ne!(q, p);
}
