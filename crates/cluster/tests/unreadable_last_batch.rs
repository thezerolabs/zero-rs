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

use support::{Group, MS};
use zero_rs_cluster::{Body, Config, Message, Role};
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

/// How a replica's disk damaged the last three batches of its log.
#[derive(Clone, Copy, Debug)]
enum Damage {
    /// The header of each is gone, and the store reports each by itself.
    Headers,
    /// The header of each is gone, and the store reports the first two as
    /// one batch without a header: it tells where a batch starts only by
    /// its header. The last is reported by itself.
    HeadersRunAsOne,
    /// As `HeadersRunAsOne`, beside a superblock that records the commit
    /// point at the end of the first: the run reported is cut there when
    /// the replica starts.
    HeadersRunAcrossCommit,
    /// The body of the last is damaged; its header is kept.
    LastBody,
}

/// The head of every log replica `i` offered in a view change, and whether
/// it said the log is whole, of the messages kept.
fn offers(g: &Group, i: usize) -> Vec<(u64, bool)> {
    g.sent
        .iter()
        .filter(|(from, ..)| *from as usize == i)
        .filter_map(|(_, _, m, _)| match m.body {
            Body::DoViewChange { head, whole, .. } => Some((head, whole)),
            _ => None,
        })
        .collect()
}

/// A replica whose disk damaged the last batches of its log in the way
/// `damage` says offers no log that ends before the last batch it
/// acknowledged, and no view starts without the one replica up that holds
/// that batch whole.
fn offers_no_log_that_ends_before_the_last_it_acknowledged(seed: u64, damage: Damage) {
    // Three batches of two records each. Every replica holds the first
    // two; the last is committed with the acknowledgement of one backup,
    // the other cut off.
    let mut g = Group::new(3, seed);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (r, t) = ((p + 1) % 3, (p + 2) % 3);
    let mut tail = Vec::new();
    for k in 0..3u8 {
        if k == 2 {
            g.isolate(t, true);
        }
        let (a, b) = ([b'a', k], [b'b', k]);
        let last = g.submit(p, &[&a, &b]).unwrap();
        let hash = g.replica(p).hash_at(last).unwrap();
        if k < 2 {
            assert!(g.run_until(2_000, |g| g.settled()), "batch {k} everywhere");
        } else {
            assert!(
                g.run_until(2_000, |g| g.replica(p).commit() == last),
                "the last batch is committed with one backup's acknowledgement"
            );
        }
        tail.push((last.0 - 1, last, hash));
    }
    let (x, y, z) = (tail[0].0, tail[1].0, tail[2].0);
    for i in 0..3 {
        g.crash(i);
    }
    g.isolate(t, false);
    let recorded = g.nodes[r].store.superblock.unwrap().commit_lsn;
    assert!(
        recorded.0 < x,
        "{damage:?}: the superblock vouches for none"
    );
    let found = match damage {
        Damage::Headers | Damage::HeadersRunAsOne | Damage::HeadersRunAcrossCommit => {
            for &(first, ..) in &tail {
                g.nodes[r].store.damage_header(first);
            }
            g.nodes[r].store.runs_as_one = !matches!(damage, Damage::Headers);
            match damage {
                Damage::HeadersRunAsOne => 2,
                _ => 3,
            }
        }
        Damage::LastBody => {
            g.nodes[r].store.damage_body(z);
            1
        }
    };
    if matches!(damage, Damage::HeadersRunAcrossCommit) {
        // The replica learned that the first was committed before it
        // stopped, and wrote that to its superblock, as it does once
        // enough batches are committed past what the superblock records.
        let sb = g.nodes[r].store.superblock.as_mut().unwrap();
        sb.commit_lsn = tail[0].1;
        sb.commit_chain_hash = tail[0].2;
    }
    // The primary stays down. The backup that holds every batch cannot
    // stand behind its log; the other holds a whole log that ends before
    // the last batch.
    g.start(r);
    g.start(t);
    assert_eq!(g.replica(r).faulty(), found, "{damage:?}");
    match damage {
        Damage::HeadersRunAsOne => {
            let run = g.replica(r).batch_holding(Lsn(y)).unwrap();
            assert_eq!(run.first, Lsn(x), "the first two are found as one");
            assert_eq!(run.last, Lsn(z - 1));
        }
        Damage::HeadersRunAcrossCommit => {
            assert_eq!(g.replica(r).commit(), tail[0].1);
            let first = g.replica(r).batch_holding(Lsn(x)).unwrap();
            assert_eq!(first.last, tail[0].1, "the run is cut at the commit point");
            let rest = g.replica(r).batch_holding(Lsn(y)).unwrap();
            assert_eq!((rest.first, rest.last), (Lsn(y), Lsn(z - 1)));
        }
        _ => {}
    }
    assert!(
        g.replica(r).head().0 >= z,
        "{damage:?}: the log is known to reach the last batch"
    );
    // Its log is the only one up that holds the last batch, which is
    // committed: no view starts, and every log it offers says it is not
    // whole and ends no earlier than where the last batch starts.
    g.sent.clear();
    g.recording = true;
    for _ in 0..3_000 {
        g.step();
        assert_eq!(g.primary(), None, "{damage:?}: a view started");
    }
    g.recording = false;
    let offered = offers(&g, r);
    assert!(!offered.is_empty(), "{damage:?}: it offers its log");
    for (head, whole) in offered {
        assert!(!whole && head >= z, "{damage:?}: offered {head} {whole}");
    }
    for (head, whole) in offers(&g, t) {
        assert!(
            whole && head == tail[1].1.0,
            "{damage:?}: offered {head} {whole}"
        );
    }
    assert!(g.nodes[r].store.truncated.is_empty(), "{damage:?}");
    // The primary starts again, with the last batch whole. The view
    // starts from its log, and every replica holds every batch.
    g.start(p);
    assert!(
        g.run_until(30_000, |g| g.settled()),
        "{damage:?}: the group settles"
    );
    for i in 0..3 {
        for &(first, last, hash) in &tail {
            assert_eq!(
                g.replica(i).hash_at(last),
                Some(hash),
                "{damage:?}: replica {i} holds the batch at {first}"
            );
        }
        assert_eq!(g.replica(i).faulty(), 0, "{damage:?}: replica {i}");
        assert_eq!(
            g.replica(i).counters().anomalies,
            0,
            "{damage:?}: replica {i}"
        );
    }
    for &(first, ..) in &tail {
        assert_eq!(
            g.nodes[r].store.batches[&first], g.nodes[p].store.batches[&first],
            "{damage:?}: the batch at {first}"
        );
    }
    assert!(
        g.nodes[r].store.truncated.is_empty(),
        "{damage:?}: the replica cut its log: {:?}",
        g.nodes[r].store.truncated
    );
}

#[test]
fn a_replica_that_lost_the_headers_of_its_last_batches_offers_no_log_that_ends_before_the_last_it_acknowledged()
 {
    offers_no_log_that_ends_before_the_last_it_acknowledged(67, Damage::Headers);
}

#[test]
fn a_replica_whose_store_reports_two_batches_without_headers_as_one_offers_no_log_that_ends_before_the_last_it_acknowledged()
 {
    offers_no_log_that_ends_before_the_last_it_acknowledged(68, Damage::HeadersRunAsOne);
}

#[test]
fn a_replica_whose_run_without_headers_is_cut_at_the_commit_point_offers_no_log_that_ends_before_the_last_it_acknowledged()
 {
    offers_no_log_that_ends_before_the_last_it_acknowledged(69, Damage::HeadersRunAcrossCommit);
}

#[test]
fn a_replica_that_cannot_read_the_body_of_its_last_batch_offers_no_log_that_ends_before_the_last_it_acknowledged()
 {
    offers_no_log_that_ends_before_the_last_it_acknowledged(70, Damage::LastBody);
}

/// A replica whose last batch lost its header, where its superblock records
/// the commit point at that batch's end, starts a view with the one peer up,
/// whose log ends before the batch. The commit point ends the batch, so the
/// replica's log is whole, with its head exact, and the view starts from
/// it. `leads` says whether that replica leads the view, or its peer does.
fn the_commit_point_ends_the_last_batch_without_a_header(seed: u64, leads: bool) {
    // Each replica writes the commit point to its superblock as each batch
    // is committed.
    let mut g = Group::tuned(3, seed, |c| c.commit_every = 1);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    // The next view's primary is p + 1.
    let (r, t) = if leads {
        ((p + 1) % 3, (p + 2) % 3)
    } else {
        ((p + 2) % 3, (p + 1) % 3)
    };
    // The last batch is committed with r's acknowledgement, t cut off, and
    // r writes to its superblock that it is committed.
    g.isolate(t, true);
    let last = g.submit(p, &[b"one", b"two", b"three"]).unwrap();
    let first = last.0 - 2;
    let hash = g.replica(p).hash_at(last).unwrap();
    assert!(
        g.run_until(2_000, |g| g.nodes[r]
            .store
            .superblock
            .is_some_and(|sb| sb.commit_lsn == last)),
        "leads {leads}: the superblock records the commit point at the batch's end"
    );
    for i in 0..3 {
        g.crash(i);
    }
    g.isolate(t, false);
    g.nodes[r].store.damage_header(first);
    // The old primary stays down.
    g.start(r);
    g.start(t);
    assert_eq!(
        g.replica(r).faulty(),
        1,
        "leads {leads}: the batch is faulty"
    );
    assert_eq!(
        g.replica(r).commit(),
        last,
        "leads {leads}: the superblock is trusted"
    );
    assert_eq!(
        g.replica(r).head(),
        last,
        "leads {leads}: the batch ends at the commit point"
    );
    assert_eq!(g.replica(t).head(), Lsn(first - 1));
    if leads {
        // Its own log and its peer's are both whole, and its own ends
        // last: it chooses its own, and leads the view, before it can read
        // the batch. A log that was not whole would wait for a second whole
        // one.
        assert!(
            g.run_until(30_000, |g| g.primary().is_some()),
            "a view starts with the old primary down"
        );
        assert_eq!(g.primary(), Some(r), "from the log that ends last");
        assert_eq!(g.replica(r).head(), last);
        assert_eq!(g.replica(r).commit(), last);
    } else {
        // It offers its log to its peer, whole, ending at the commit point.
        g.sent.clear();
        g.recording = true;
        assert!(
            g.run_until(30_000, |g| !offers(g, r).is_empty()),
            "it offers its log"
        );
        g.recording = false;
        for (head, whole) in offers(&g, r) {
            assert!(whole && head == last.0, "offered {head} {whole}");
        }
    }
    // The old primary starts again, with the batch whole. Every replica
    // ends up holding it, and the replica that could not read it cut
    // nothing from its log.
    g.start(p);
    assert!(
        g.run_until(30_000, |g| g.settled()),
        "leads {leads}: the group settles"
    );
    for i in 0..3 {
        assert_eq!(
            g.replica(i).hash_at(last),
            Some(hash),
            "leads {leads}: replica {i} holds the batch"
        );
        assert_eq!(g.replica(i).faulty(), 0, "leads {leads}: replica {i}");
        assert_eq!(
            g.replica(i).counters().anomalies,
            0,
            "leads {leads}: replica {i}"
        );
    }
    assert_eq!(
        g.nodes[r].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
    assert!(
        g.nodes[r].store.truncated.is_empty(),
        "leads {leads}: the replica cut its log: {:?}",
        g.nodes[r].store.truncated
    );
}

#[test]
fn a_replica_whose_last_batch_lost_its_header_where_its_superblock_records_the_commit_point_leads_a_view_from_its_log()
 {
    the_commit_point_ends_the_last_batch_without_a_header(71, true);
}

#[test]
fn a_replica_whose_last_batch_lost_its_header_where_its_superblock_records_the_commit_point_offers_its_log_whole()
 {
    the_commit_point_ends_the_last_batch_without_a_header(72, false);
}

/// Waits ten times the usual for a view, so that the steps a test takes by
/// hand in one view change all fall within it.
fn patient(c: &mut Config) {
    c.election_timeout = 5_000 * MS;
}

/// The DoViewChange messages replica `from` sent replica `to`, of the
/// messages kept, in the order sent.
fn offers_to(g: &Group, from: usize, to: usize) -> Vec<Message> {
    g.sent
        .iter()
        .filter(|(f, t, m, _)| {
            *f as usize == from && *t as usize == to && matches!(m.body, Body::DoViewChange { .. })
        })
        .map(|(_, _, m, _)| m.clone())
        .collect()
}

/// Whether `m` offers a log as whole.
fn offered_whole(m: &Message) -> bool {
    matches!(m.body, Body::DoViewChange { whole: true, .. })
}

#[test]
fn an_offer_not_whole_that_arrives_after_the_whole_one_its_sender_made_since_holds_the_view_back_at_most_a_heartbeat()
 {
    // Five replicas: the new primary needs three logs.
    let mut g = Group::tuned(5, 73, patient);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    let (r, a, b, c) = ((p + 1) % 5, (p + 2) % 5, (p + 3) % 5, (p + 4) % 5);
    // The backup that leads the next view, and one other, are cut off, and
    // the group commits two more batches without them.
    g.isolate(r, true);
    g.isolate(a, true);
    let next = g.commit_batches(2);
    let (x, _) = next[0];
    let (y, _) = next[1];
    for i in 0..5 {
        g.crash(i);
    }
    g.isolate(r, false);
    g.isolate(a, false);
    let recorded = g.nodes[p].store.superblock.unwrap().commit_lsn;
    assert!(
        recorded < x,
        "the superblock does not vouch for the batches"
    );
    // The old primary cannot read the body of the first of them. Of the
    // others, only what the old primary sends reaches the new primary, and
    // the last replica stays down.
    g.nodes[p].store.damage_body(x.0);
    g.blocked[a][r] = true;
    g.blocked[b][r] = true;
    g.sent.clear();
    g.recording = true;
    g.start(p);
    g.start(r);
    g.start(a);
    assert_eq!(g.replica(p).faulty(), 1, "the batch is found faulty");
    // No replica up holds the batch: the old primary offers its log, not
    // whole.
    assert!(
        g.run_until(1_000, |g| !offers_to(g, p, r).is_empty()),
        "the old primary offers its log"
    );
    let stale = offers_to(&g, p, r)[0].clone();
    assert!(!offered_whole(&stale), "{stale:?}");
    assert_eq!(stale.view, view + 1);
    // A replica that holds the batch starts. The old primary takes the
    // batch from it, and offers its log again, whole. The new primary
    // takes that offer.
    g.start(b);
    assert!(
        g.run_until(5_000, |g| offers_to(g, p, r).iter().any(offered_whole)),
        "the old primary offers its log again, whole"
    );
    g.exchange();
    let from_a = offers_to(&g, a, r)
        .last()
        .cloned()
        .expect("the other backup offers its log");
    assert!(offered_whole(&from_a), "{from_a:?}");
    assert_eq!(from_a.view, view + 1);
    // The old primary's first offer was held up on its way. It reaches the
    // new primary now, after the whole one, and then the other backup's
    // offer does. The offer that came last from each is the one taken:
    // three logs are offered, the one that ends last is not whole, and the
    // new primary waits.
    let asked = |g: &Group, to: usize| {
        g.sent.iter().any(|(f, t, m, _)| {
            *f as usize == r && *t as usize == to && matches!(m.body, Body::HeadersRequest { .. })
        })
    };
    assert!(
        (0..5).all(|i| !asked(&g, i)),
        "the new primary chose a log before the last offer reached it"
    );
    g.sent.clear();
    g.call(r, |rep, now, out| rep.receive(now, stale.clone(), out));
    g.call(r, |rep, now, out| rep.receive(now, from_a.clone(), out));
    assert!(
        (0..5).all(|i| !asked(&g, i)),
        "the new primary chose a log at once: the offer that came last was not taken"
    );
    // The old primary sends the offer it made last again each heartbeat:
    // within one, the new primary takes it, and the view starts from its
    // log.
    let heartbeat = (g.config(p).heartbeat / MS) as usize;
    assert!(
        g.run_until(heartbeat + 30, |g| g.primary() == Some(r)),
        "the view starts within a heartbeat"
    );
    g.recording = false;
    assert!(asked(&g, p), "the view starts from the old primary's log");
    assert_eq!(g.replica(r).view(), view + 1, "in the view first offered");
    assert_eq!(g.replica(r).head(), y);
    g.blocked[a][r] = false;
    g.blocked[b][r] = false;
    g.start(c);
    assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
    for i in 0..5 {
        for &(lsn, h) in &next {
            assert_eq!(g.replica(i).hash_at(lsn), Some(h), "replica {i}");
        }
        assert_eq!(g.replica(i).counters().anomalies, 0, "replica {i}");
    }
    assert!(g.nodes[p].store.truncated.is_empty());
}

/// A replica whose store finds the last batches of its log, their headers
/// and the marks between them gone, as one batch without a header at the
/// first of them, open at its end: the report of a store that tells where
/// a batch starts only by its header and the marks that copy it, as the
/// segment store does. It cannot show that batch to be one batch at its own
/// first position (the second rule of the contract on `Found`), so it
/// reports no superblock beside it (the third), and marks the one it holds
/// as recovering before any step. The last of those batches was committed
/// with this replica's acknowledgement; the primary is down, and the only
/// other member up holds all but that one. The replica does not vouch for
/// its log and takes part in no view change until it has followed a
/// primary, so no view starts without the primary; once it is back, every
/// replica holds the committed batch. Beside a superblock it trusted, the
/// replica's log would seem to end where the run starts, and a view would
/// start from the peer's log without the batch.
#[test]
fn a_batch_committed_with_a_replica_whose_store_reports_its_last_batches_without_headers_as_one_is_never_lost()
 {
    for seed in [81, 82, 83] {
        // Three batches of two records each. Every replica holds the first
        // two; the last is committed with the acknowledgement of one
        // backup, the other cut off.
        let mut g = Group::new(3, seed);
        assert!(
            g.run_until(5_000, |g| g.settled()),
            "seed {seed}: the group settles"
        );
        g.commit_batches(2);
        assert!(g.run_until(2_000, |g| g.settled()));
        let p = g.primary().unwrap();
        let (r, t) = ((p + 1) % 3, (p + 2) % 3);
        let mut tail = Vec::new();
        for k in 0..3u8 {
            if k == 2 {
                g.isolate(t, true);
            }
            let (a, b) = ([b'a', k], [b'b', k]);
            let last = g.submit(p, &[&a, &b]).unwrap();
            let hash = g.replica(p).hash_at(last).unwrap();
            if k < 2 {
                assert!(
                    g.run_until(2_000, |g| g.settled()),
                    "seed {seed}: batch {k} everywhere"
                );
            } else {
                assert!(
                    g.run_until(2_000, |g| g.replica(p).commit() == last),
                    "seed {seed}: the last batch is committed with one backup's acknowledgement"
                );
            }
            tail.push((last.0 - 1, last, hash));
        }
        let (x, z) = (tail[0].0, tail[2].0);
        let (_, z_last, z_hash) = tail[2];
        assert_eq!(g.replica(r).hash_at(z_last), Some(z_hash), "seed {seed}");
        for i in 0..3 {
            g.crash(i);
        }
        g.isolate(t, false);
        let recorded = g.nodes[r].store.superblock.unwrap().commit_lsn;
        assert!(
            recorded.0 < x,
            "seed {seed}: the superblock vouches for none"
        );
        // The three are reported as one batch at the first, without a
        // header: the store finds no start of a batch after it.
        g.nodes[r].store.lose_the_end_from(x);
        // The primary stays down.
        g.start(r);
        assert_eq!(
            g.nodes[r].store.boot().superblock,
            None,
            "seed {seed}: the store reports no superblock beside an end it cannot show"
        );
        assert!(
            g.nodes[r].store.superblock.is_some_and(|sb| sb.recovering),
            "seed {seed}: the superblock it held is marked as recovering"
        );
        g.start(t);
        g.sent.clear();
        g.recording = true;
        let started = g.run_until(30_000, |g| g.settled_among(&[r, t]));
        g.recording = false;
        if started {
            let q = g.primary().unwrap();
            assert_eq!(
                g.replica(q).hash_at(z_last),
                Some(z_hash),
                "seed {seed}: a view started from a log without the batch committed at {z}; offered by {r}: {:?}, by {t}: {:?}",
                offers(&g, r),
                offers(&g, t)
            );
        }
        assert!(
            !started,
            "seed {seed}: a view started without the primary, though one of the two up does not vouch for its log"
        );
        g.start(p);
        assert!(
            g.run_until(30_000, |g| g.settled()),
            "seed {seed}: the group settles"
        );
        for i in 0..3 {
            assert_eq!(
                g.replica(i).hash_at(z_last),
                Some(z_hash),
                "seed {seed}: replica {i} holds the batch committed at {z}"
            );
        }
    }
}
