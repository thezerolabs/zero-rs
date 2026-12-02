//! Reads under leases, each step under exact control: a backup promises in
//! every answer to take no part in a view change for `lease_duration`,
//! keeps the promise across a restart, and is freed of it only by its
//! primary leaving the view; the primary answers reads at once while f
//! backups' leases last by its own clock, less `max_clock_drift`, and with
//! a round of heartbeats once they lapse. Every replica's clock here is the
//! same one.

mod support;

use support::{CLUSTER, Group, MS};
use zero_rs_cluster::{Body, Config, Message, QueryMode, Role};

/// A change to every replica's configuration.
type Tune = fn(&mut Config);

fn leases(c: &mut Config) {
    c.query_mode = QueryMode::Lease;
}

fn quorum(_: &mut Config) {}

/// A group of three, settled, with two batches committed and a heartbeat
/// answered in its view.
fn settled(seed: u64, tune: Tune) -> (Group, usize) {
    let mut g = Group::tuned(3, seed, tune);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(2);
    g.run(60);
    let p = g.primary().expect("a settled group has a primary");
    (g, p)
}

/// A StartViewChange for `view` from replica `from`.
fn start_view_change(from: usize, view: u64) -> Message {
    Message {
        cluster_id: CLUSTER,
        partition: 0,
        from: from as u16,
        view,
        body: Body::StartViewChange,
    }
}

/// Gives replica `to` a StartViewChange for `view` from `from` at every
/// step, for at most `steps` steps, until it takes that view. Returns when
/// it did, if it did.
fn asked_until_it_joins(
    g: &mut Group,
    to: usize,
    from: usize,
    view: u64,
    steps: usize,
) -> Option<u64> {
    for _ in 0..steps {
        g.call(to, |r, now, out| {
            r.receive(now, start_view_change(from, view), out)
        });
        if g.replica(to).view() >= view {
            return Some(g.now);
        }
        g.step();
    }
    None
}

#[test]
fn a_primary_under_leases_answers_a_read_at_once_without_a_round_of_heartbeats() {
    let (mut g, p) = settled(21, leases);
    let head = g.replica(p).head();
    g.recording = true;
    g.read(p, 1).unwrap();
    assert_eq!(g.nodes[p].reads, vec![(1, Ok(head))]);
    assert!(g.sent.is_empty(), "nothing was sent for the read");
    assert_eq!(g.replica(p).counters().leased_reads, 1);

    // Without leases, the read waits for a round of its own.
    let (mut g, p) = settled(21, quorum);
    g.recording = true;
    g.read(p, 1).unwrap();
    assert!(g.nodes[p].reads.is_empty());
    let rounds = g
        .sent
        .iter()
        .filter(|(from, _, m, _)| *from as usize == p && matches!(m.body, Body::Commit { .. }))
        .count();
    assert_eq!(rounds, 2, "a round to each backup");
    assert!(g.run_until(100, |g| !g.nodes[p].reads.is_empty()));
    assert_eq!(g.replica(p).counters().leased_reads, 0);
}

#[test]
fn a_primary_whose_backups_fell_silent_answers_under_their_leases_only_until_they_lapse() {
    let (mut g, p) = settled(22, leases);
    // Every round it sends from now on goes unanswered, and every answer
    // still on its way is lost.
    g.isolate(p, true);
    let cut = g.now;
    let mut last_answered = None;
    let mut id = 0;
    while id < 1_000 {
        id += 1;
        g.read(p, id).unwrap();
        if !g.nodes[p].reads.iter().any(|(r, _)| *r == id) {
            break;
        }
        last_answered = Some(g.now);
        g.step();
    }
    // Every round answered was sent before the cut, and a lease lasts from
    // when its round was sent, less the margin for drift: never past the
    // cut plus the lease less the drift. A round goes out every heartbeat,
    // so the leases lasted at least that long less one heartbeat.
    let c = g.config(p);
    let last = last_answered.expect("it answered under its leases at first");
    assert!(
        last < cut + c.lease_duration - c.max_clock_drift,
        "{last} {cut}"
    );
    assert!(last + c.heartbeat + 3 * MS >= cut + c.lease_duration - c.max_clock_drift);
    // Once they lapse, nothing more is answered while it is cut off: the
    // read that found them lapsed sent its round, which no one answers.
    g.run(300);
    assert!(g.nodes[p].reads.iter().all(|(r, _)| *r < id));
    // Heard again, it answers that read.
    g.isolate(p, false);
    assert!(g.run_until(2_000, |g| g.nodes[p].reads.iter().any(|(r, _)| *r == id)));
}

#[test]
fn a_read_taken_under_a_lease_that_lapses_waits_for_the_commit_point_and_answers_as_of_its_arrival()
{
    let (mut g, p) = settled(23, leases);
    g.isolate(p, true);
    // A batch the backups never see, then a read that must wait for it.
    let last = g.submit(p, &[b"late"]).unwrap();
    g.read(p, 1).unwrap();
    assert!(g.nodes[p].reads.is_empty(), "the commit point is behind it");
    g.run(300);
    assert!(g.nodes[p].reads.is_empty(), "it waits while cut off");
    g.isolate(p, false);
    assert!(g.run_until(2_000, |g| !g.nodes[p].reads.is_empty()));
    // The backups waited at least an election timeout for it: it is still
    // their primary.
    assert_eq!(g.nodes[p].reads, vec![(1, Ok(last))]);
}

#[test]
fn a_backup_that_answered_its_primary_under_a_lease_joins_no_view_change_until_the_lease_lapses() {
    let (mut g, p) = settled(24, leases);
    let (b, c) = ((p + 1) % 3, (p + 2) % 3);
    let view = g.replica(b).view();
    // The other backup asks for a view change, as one cut off from the
    // primary would: this one keeps its promise.
    g.call(b, |r, now, out| {
        r.receive(now, start_view_change(c, view + 1), out)
    });
    assert_eq!(g.replica(b).view(), view);
    assert_eq!(g.replica(b).role(), Role::Backup);
    // Cut off from its primary, it promises nothing more, and joins once
    // its last promise lapsed: one at most a heartbeat older than the cut.
    g.cut(p, b, true);
    let cut = g.now;
    let joined = asked_until_it_joins(&mut g, b, c, view + 1, 500).expect("it joins in the end");
    let cfg = g.config(b);
    assert!(
        joined + cfg.heartbeat + 2 * MS >= cut + cfg.lease_duration,
        "{joined} {cut}"
    );
    assert!(joined <= cut + cfg.lease_duration + MS, "{joined} {cut}");

    // Without leases, it joins at once.
    let (mut g, p) = settled(24, quorum);
    let (b, c) = ((p + 1) % 3, (p + 2) % 3);
    let view = g.replica(b).view();
    let now = g.now;
    assert_eq!(asked_until_it_joins(&mut g, b, c, view + 1, 1), Some(now));
}

#[test]
fn a_backup_whose_primary_asks_for_a_later_view_is_freed_of_its_promise_and_joins_at_once() {
    let (mut g, p) = settled(27, leases);
    let (b, c) = ((p + 1) % 3, (p + 2) % 3);
    let view = g.replica(b).view();
    // Asked by the other backup, it keeps its promise.
    g.call(b, |r, now, out| {
        r.receive(now, start_view_change(c, view + 1), out)
    });
    assert_eq!(g.replica(b).view(), view);
    // Its primary asking for a later view has left its own, and answers no
    // read in it any more.
    let now = g.now;
    assert_eq!(asked_until_it_joins(&mut g, b, p, view + 1, 1), Some(now));
    assert_eq!(g.replica(b).role(), Role::ViewChange);
}

#[test]
fn a_backup_started_again_keeps_the_promise_it_may_have_made_before_it_stopped() {
    let (mut g, p) = settled(25, leases);
    let (b, c) = ((p + 1) % 3, (p + 2) % 3);
    let view = g.replica(b).view();
    // Kept from its primary, so that it promises nothing anew once up.
    g.cut(p, b, true);
    g.crash(b);
    g.start(b);
    let started = g.now;
    let lease = g.config(b).lease_duration;
    let joined = asked_until_it_joins(&mut g, b, c, view + 1, 500).expect("it joins in the end");
    assert_eq!(joined, started + lease);

    // Back with its primary, which then asks for a later view: that frees
    // it of what it promised since it started, and not of what it may
    // have promised before.
    let (mut g, p) = settled(25, leases);
    let (b, view) = ((p + 1) % 3, g.replica(p).view());
    g.crash(b);
    g.start(b);
    let started = g.now;
    assert!(g.run_until(90, |g| g.replica(b).role() == Role::Backup));
    let joined = asked_until_it_joins(&mut g, b, p, view + 1, 500).expect("it joins in the end");
    assert_eq!(joined, started + lease);

    // A replica that was the primary of the view it voted in starts a view
    // change at once, as no later view can have formed without it while
    // its backups kept their promises; but it helps no view after that
    // one form while what it may have promised before it stopped holds.
    let (mut g, p) = settled(25, leases);
    let (c, view) = ((p + 2) % 3, g.replica(p).view());
    g.crash(p);
    g.start(p);
    let started = g.now;
    assert_eq!(g.replica(p).view(), view + 1);
    assert_eq!(g.replica(p).role(), Role::ViewChange);
    g.isolate(p, true);
    let joined = asked_until_it_joins(&mut g, p, c, view + 2, 500).expect("it joins in the end");
    assert_eq!(joined, started + lease);
}

#[test]
fn a_backup_cut_off_from_its_primary_cannot_take_the_group_from_it_while_the_other_holds_its_lease()
{
    let modes: [(Tune, bool); 2] = [(leases, true), (quorum, false)];
    for (tune, keeps) in modes {
        let (mut g, p) = settled(26, tune);
        let (b, c) = ((p + 1) % 3, (p + 2) % 3);
        let view = g.replica(p).view();
        g.cut(p, c, true);
        // The backup cut off asks its peer, its wait run out, and is told
        // no, for the peer hears from the primary: it raises no view.
        g.run(3_000);
        assert!(g.replica(c).counters().pre_votes > 0, "it asked its peer");
        assert_eq!(g.replica(c).view(), view, "it raised its view alone");
        assert_eq!(g.replica(b).view(), view);
        // A replica that raises its view without asking, as one that does
        // not know the question would, asks again and again for a view
        // change. The other, which hears from the primary and promises in
        // every answer, joins none of them under leases: the primary keeps
        // its group, and commits with it.
        let joined = asked_until_it_joins(&mut g, b, c, view + 1, 3_000);
        assert_eq!(joined.is_none(), keeps);
        assert_eq!(g.replica(b).view() == view, keeps);
        if keeps {
            assert_eq!(g.primary(), Some(p));
            assert_eq!(g.replica(p).view(), view);
            let before = g.replica(p).commit();
            g.commit_batches(2);
            assert!(g.replica(p).commit() > before);
            assert_eq!(g.replica(p).view(), view);
        }
        g.cut(p, c, false);
        assert!(g.run_until(20_000, |g| g.settled()));
    }
}
