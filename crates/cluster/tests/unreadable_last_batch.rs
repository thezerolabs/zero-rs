//! A replica whose last batch cannot be read, above the commit point its
//! superblock records, in a view change where the only other member up
//! holds that batch whole.
//!
//! Its disk kept no header for the batch, so the replica knows neither the
//! batch's chain hash nor where the batch ends, and it cannot stand behind
//! its log. The third member is down. A view must still start, from the log
//! that holds the batch whole, and the replica must then hold the very
//! batch its peer holds.

mod support;

use support::Group;
use zero_rs_cluster::{Body, Role};
use zr_core::Lsn;

/// A settled group of three whose last batch, of three records, every
/// replica holds and the group committed. Returns the group, its primary,
/// and the batch's first position, last position and chain hash.
fn three_records_committed_last(seed: u64) -> (Group, usize, u64, Lsn, u64) {
    committed_last(seed, &[b"one", b"two", b"three"])
}

/// The same, with a last batch of `records`.
fn committed_last(seed: u64, records: &[&[u8]]) -> (Group, usize, u64, Lsn, u64) {
    let mut g = Group::new(3, seed);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let last = g.submit(p, records).unwrap();
    let hash = g.replica(p).hash_at(last).unwrap();
    assert!(
        g.run_until(2_000, |g| g.settled()),
        "every replica holds the batch and the group committed it"
    );
    let first = last.0 + 1 - records.len() as u64;
    (g, p, first, last, hash)
}

/// Stops every replica, destroys the header of replica `damaged`'s copy of
/// the batch at `first`, and starts `damaged` and `whole` again. The third
/// stays down.
fn restart_two(g: &mut Group, damaged: usize, whole: usize, first: u64) {
    for i in 0..3 {
        g.crash(i);
    }
    let recorded = g.nodes[damaged].store.superblock.unwrap().commit_lsn;
    assert!(
        recorded.0 < first,
        "the superblock does not vouch for the batch"
    );
    g.nodes[damaged].store.damage_header(first);
    g.start(damaged);
    g.start(whole);
    assert_eq!(
        g.replica(damaged).faulty(),
        1,
        "the batch is found faulty, not absent"
    );
}

/// The two members up start a view and settle on a log that holds the
/// batch, and the replica that could not read it holds the very bytes its
/// peer holds. It cut nothing from its log: the batch it could not read was
/// written over where it lay.
fn settles_with_the_batch(
    g: &mut Group,
    damaged: usize,
    whole: usize,
    first: u64,
    last: Lsn,
    hash: u64,
) {
    assert!(
        g.run_until(30_000, |g| g.settled_among(&[damaged, whole])),
        "a view starts with the two members up"
    );
    for i in [damaged, whole] {
        assert_eq!(
            g.replica(i).hash_at(last),
            Some(hash),
            "replica {i} holds the batch"
        );
        assert_eq!(g.replica(i).faulty(), 0, "replica {i}");
        assert_eq!(g.replica(i).counters().anomalies, 0, "replica {i}");
    }
    assert_eq!(
        g.nodes[damaged].store.batches[&first],
        g.nodes[whole].store.batches[&first]
    );
    assert!(
        g.nodes[damaged].store.truncated.is_empty(),
        "the replica cut its log: {:?}",
        g.nodes[damaged].store.truncated
    );
}

#[test]
fn a_replica_that_cannot_read_its_last_batch_starts_a_view_with_the_one_peer_up_that_holds_it_whole()
 {
    // The old primary cannot read the batch. It hands its view on as it
    // starts, and the peer that holds the batch leads the next view.
    let (mut g, p, first, last, hash) = three_records_committed_last(61);
    let (damaged, whole) = (p, (p + 1) % 3);
    restart_two(&mut g, damaged, whole, first);
    settles_with_the_batch(&mut g, damaged, whole, first, last, hash);
    assert_eq!(
        g.replica(whole).role(),
        Role::Primary,
        "the peer that holds the batch leads"
    );
    // A backup cannot read the batch, and the old primary stays down. The
    // backup leads the next view, and takes the log its peer offers.
    let (mut g, p, first, last, hash) = three_records_committed_last(62);
    let (damaged, whole) = ((p + 1) % 3, (p + 2) % 3);
    restart_two(&mut g, damaged, whole, first);
    settles_with_the_batch(&mut g, damaged, whole, first, last, hash);
    assert_eq!(
        g.replica(damaged).role(),
        Role::Primary,
        "the replica that could not read the batch leads"
    );
}

#[test]
fn a_replica_that_cannot_read_its_last_batch_starts_a_view_with_the_one_peer_up_whose_log_view_is_later()
 {
    let (mut g, p, first, last, hash) = three_records_committed_last(63);
    let view = g.replica(p).view();
    let (damaged, whole) = ((p + 1) % 3, (p + 2) % 3);
    // A backup stops. The other two go on into a later view without it and
    // commit one more batch there.
    g.crash(damaged);
    g.crash(p);
    g.start(p);
    assert!(
        g.run_until(30_000, |g| g.settled_among(&[p, whole])),
        "the other two start a later view"
    );
    let next = g.commit_batches(1);
    assert!(g.run_until(2_000, |g| g.settled_among(&[p, whole])));
    // Every replica stops. The backup that stopped first cannot read its
    // last batch, and starts with the peer whose log view is later; the old
    // primary stays down. The backup's log is the older one, so the view
    // starts from its peer's.
    restart_two(&mut g, damaged, whole, first);
    assert_eq!(g.replica(damaged).log_view(), view);
    assert!(g.replica(whole).log_view() > view);
    settles_with_the_batch(&mut g, damaged, whole, first, last, hash);
    for &(lsn, h) in &next {
        assert_eq!(g.replica(damaged).hash_at(lsn), Some(h));
    }
}

#[test]
fn a_new_primary_that_cannot_read_its_last_batch_of_one_record_starts_its_view_from_the_peer_whose_log_ends_where_its_own_does()
 {
    // A batch of one record ends where it starts, so the log of the
    // replica that cannot read it ends where its peer's does, in the same
    // log view. It leads the next view, and of two logs that end at the
    // same place it takes the one it can stand behind, its peer's.
    let (mut g, p, first, last, hash) = committed_last(66, &[b"one"]);
    assert_eq!(first, last.0);
    let (damaged, whole) = ((p + 1) % 3, (p + 2) % 3);
    restart_two(&mut g, damaged, whole, first);
    assert_eq!(g.replica(damaged).head(), g.replica(whole).head());
    assert_eq!(g.replica(damaged).log_view(), g.replica(whole).log_view());
    settles_with_the_batch(&mut g, damaged, whole, first, last, hash);
    assert_eq!(
        g.replica(damaged).role(),
        Role::Primary,
        "the replica that could not read the batch leads"
    );
}

#[test]
fn no_view_starts_while_the_log_that_ends_last_is_not_whole_until_f_plus_one_whole_logs_are_offered()
 {
    let mut g = Group::new(3, 65);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (r, q) = ((p + 1) % 3, (p + 2) % 3);
    // The primary writes a batch that no backup receives.
    g.isolate(p, true);
    let last = g.submit(p, &[b"one", b"two", b"three"]).unwrap();
    let first = last.0 - 2;
    assert!(
        g.run_until(100, |g| g.nodes[p].store.batches.contains_key(&first)),
        "the primary writes the batch"
    );
    for i in 0..3 {
        g.crash(i);
    }
    g.isolate(p, false);
    let recorded = g.nodes[p].store.superblock.unwrap().commit_lsn;
    assert!(
        recorded.0 < first,
        "the superblock does not vouch for the batch"
    );
    g.nodes[p].store.damage_header(first);
    // The old primary's log ends last, and it cannot stand behind it. The
    // only other log offered is whole and ends before the batch, which,
    // for all the group can tell, may be committed: no view starts.
    g.start(p);
    g.start(r);
    assert_eq!(g.replica(p).faulty(), 1, "the batch is found faulty");
    for _ in 0..3_000 {
        g.step();
        assert_eq!(g.primary(), None, "a view started");
    }
    assert!(g.nodes[p].store.truncated.is_empty());
    assert_eq!(g.replica(p).faulty(), 1);
    // The third member comes back with a whole log. Two whole logs are
    // f + 1 of them: the view starts from them, and the batch that no
    // other replica ever held is cut.
    g.start(q);
    assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
    for i in 0..3 {
        assert_eq!(g.replica(i).head(), Lsn(first - 1), "replica {i}");
        assert_eq!(g.replica(i).faulty(), 0, "replica {i}");
        assert_eq!(g.replica(i).counters().anomalies, 0, "replica {i}");
    }
    assert!(
        g.nodes[p].store.batches.range(first..).next().is_none(),
        "the batch is gone from the disk"
    );
}

/// Whether replica `from` has offered its log to replica `to`, saying it is
/// not whole, of the messages kept.
fn offered_not_whole(g: &Group, from: usize, to: usize) -> bool {
    g.sent.iter().any(|(f, t, m, _)| {
        *f as usize == from
            && *t as usize == to
            && matches!(m.body, Body::DoViewChange { whole: false, .. })
    })
}

#[test]
fn a_replica_whose_log_becomes_whole_in_a_view_change_offers_it_again_and_the_view_starts() {
    let mut g = Group::new(3, 64);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    let (r, q) = ((p + 1) % 3, (p + 2) % 3);
    // The backup that leads the next view is cut off, and the group
    // commits two more batches without it.
    g.isolate(r, true);
    let next = g.commit_batches(2);
    let (x, _) = next[0];
    let (y, _) = next[1];
    assert!(g.run_until(100, |g| g.replica(q).hash_at(y) == Some(next[1].1)));
    for i in 0..3 {
        g.crash(i);
    }
    g.isolate(r, false);
    let recorded = g.nodes[p].store.superblock.unwrap().commit_lsn;
    assert!(
        recorded < x,
        "the superblock does not vouch for the batches"
    );
    // The old primary cannot read the body of the first of them: its header
    // says what it is, and the replica can ask for it again by its chain
    // hash.
    g.nodes[p].store.damage_body(x.0);
    g.cut(q, r, true);
    g.start(p);
    g.start(r);
    assert_eq!(g.replica(p).faulty(), 1, "the batch is found faulty");
    // The old primary's log ends last and is not whole: it offers it as
    // such to the backup that leads the next view, whose own log is whole
    // and ends before both batches. No view starts.
    g.sent.clear();
    g.recording = true;
    assert!(
        g.run_until(1_000, |g| offered_not_whole(g, p, r)),
        "the old primary offers its log, not whole"
    );
    for _ in 0..20 {
        g.step();
        assert_eq!(g.primary(), None, "a view started");
    }
    g.recording = false;
    // The third member, which holds both batches, starts again, cut off
    // from the leader of the view. The old primary takes the batch it
    // could not read from it, offers its log again, whole, and the view
    // starts from it.
    g.start(q);
    assert!(
        g.run_until(5_000, |g| g.settled_among(&[p, r])),
        "the view starts"
    );
    assert_eq!(g.replica(r).role(), Role::Primary);
    assert_eq!(
        g.replica(r).view(),
        view + 1,
        "in the view it first offered"
    );
    for i in [p, r] {
        for &(lsn, h) in &next {
            assert_eq!(g.replica(i).hash_at(lsn), Some(h), "replica {i}");
        }
        assert_eq!(g.replica(i).counters().anomalies, 0, "replica {i}");
    }
    assert!(g.nodes[p].store.truncated.is_empty());
    g.cut(q, r, false);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
}
