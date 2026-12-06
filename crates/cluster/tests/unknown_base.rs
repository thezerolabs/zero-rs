//! A replica that starts beside no superblock it can trust, from a log
//! released behind a snapshot whose first batch lost its header, does not
//! know the chain hash where its log starts. It learns it from its
//! primary's headers before it takes its primary's log as its view's
//! (D369). Where its log goes on past the primary's head, with batches no
//! quorum holds from a view that is over, those batches are not committed:
//! the primary's log holds every committed batch (D316). They are dropped
//! once the primary's log shows they are not in it, also while no command
//! comes and the primary's head stays where it is.

mod support;

use bytes::Bytes;
use support::Group;
use zero_rs_cluster::Role;
use zr_core::{Lsn, Records};
use zr_wal::batch::encode_batch;

/// A batch at `first` holding one record, written in view 1 after the
/// batch whose chain hash is `parent`.
fn batch(first: u64, parent: u64, record: &[u8]) -> (Bytes, u64) {
    let mut records = Records::new();
    records.push(record);
    let mut frame = Vec::new();
    let hash = encode_batch(&mut frame, Lsn(first), 1, parent, &records);
    (Bytes::from(frame), hash)
}

/// A settled group of `n` with a batch of one record committed at each of
/// the positions 1 to `count`, and a backup stopped whose store holds no
/// superblock it can trust and whose log was released up to position 10.
/// Returns the group, the backup, and the positions and chain hashes
/// committed.
fn backup_beside_no_superblock(n: u16, seed: u64, count: usize) -> (Group, usize, Vec<(Lsn, u64)>) {
    let mut g = Group::new(n, seed);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(count);
    assert!(g.run_until(1_000, |g| g.settled()));
    g.run(20);
    let b = (g.primary().unwrap() + 1) % n as usize;
    g.crash(b);
    let store = &mut g.nodes[b].store;
    store.superblock = None;
    store.save_snapshot(10, b"the state at 10");
    for first in 1..=10 {
        store.batches.remove(&first);
    }
    (g, b, committed)
}

/// Checks that every replica that is up holds every batch committed from
/// where its log starts, and saw nothing the protocol rules out.
fn all_hold(g: &Group, committed: &[(Lsn, u64)]) {
    for (i, r) in g.up() {
        for &(lsn, hash) in committed.iter().filter(|&&(lsn, _)| lsn >= r.base()) {
            assert_eq!(r.hash_at(lsn), Some(hash), "replica {i} at {lsn:?}");
        }
        assert_eq!(r.counters().anomalies, 0, "replica {i}");
    }
}

#[test]
fn a_replica_whose_log_starts_at_an_unknown_chain_hash_where_its_primarys_log_ends_drops_the_batches_past_it_and_settles()
 {
    for n in [3, 5] {
        let (mut g, b, committed) = backup_beside_no_superblock(n, 130 + u64::from(n), 10);
        // Batches 11 to 13 of a view that is over, which only this backup
        // wrote; the header of the first is lost.
        let mut parent = committed[9].1;
        for first in 11..=13 {
            let (frame, hash) = batch(first, parent, b"never committed");
            g.nodes[b].store.batches.insert(first, frame);
            parent = hash;
        }
        g.nodes[b].store.damage_header(11);
        g.try_start(b).expect("it starts");
        assert_eq!(g.nodes[b].roles.last().map(|r| r.1), Some(Role::Recovering));
        assert_eq!(g.replica(b).head(), Lsn(13));
        assert!(g.replica(b).hash_at(Lsn(10)).is_none());
        // No command comes: the primary's head stays at 10.
        assert!(
            g.run_until(20_000, |g| g.settled()),
            "the group of {n} settles: the backup is {:?}, head {:?}, {} faulty",
            g.replica(b).role(),
            g.replica(b).head(),
            g.replica(b).faulty()
        );
        assert_eq!(g.replica(b).head(), Lsn(10));
        assert!(g.nodes[b].store.truncated.contains(&10));
        assert!(!g.nodes[b].store.superblock.unwrap().recovering);
        let more = g.commit_batches(2);
        assert!(g.run_until(1_000, |g| g.settled()));
        all_hold(&g, &committed);
        all_hold(&g, &more);
    }
}

/// Steps the group until it settles, at most `limit` times, checking at
/// every step that no primary leads with a log that does not know the
/// chain hash at its base. Returns whether it settled.
fn settle_leading_only_with_a_known_base(g: &mut Group, limit: usize) -> bool {
    for _ in 0..limit {
        for (i, r) in g.up() {
            if r.role() == Role::Primary {
                assert!(
                    r.hash_at(r.base()).is_some(),
                    "replica {i} leads view {} without the chain hash at its base",
                    r.view()
                );
            }
        }
        if g.settled() {
            return true;
        }
        g.step();
    }
    g.settled()
}

#[test]
fn a_replica_that_booted_without_its_base_hash_does_not_lead_until_it_has_learned_it() {
    let (mut g, b, committed) = backup_beside_no_superblock(5, 150, 20);
    g.nodes[b].store.damage_header(11);
    g.try_start(b).expect("it starts");
    assert!(g.replica(b).hash_at(Lsn(10)).is_none());
    // The primary stops as the backup starts: the group chooses another
    // while the backup does not know the chain hash where its log starts.
    let p = g.primary().unwrap();
    g.crash(p);
    assert!(
        settle_leading_only_with_a_known_base(&mut g, 20_000),
        "the group settles without its primary"
    );
    assert!(g.replica(b).hash_at(Lsn(10)).is_some());
    all_hold(&g, &committed);
    // Each primary that follows knows the chain hash at its base too.
    for _ in 0..2 {
        let p = g.primary().unwrap();
        g.crash(p);
        g.run(1);
        g.start(p);
        assert!(
            settle_leading_only_with_a_known_base(&mut g, 20_000),
            "the group settles once replica {p} is back"
        );
    }
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    all_hold(&g, &committed);
    all_hold(&g, &more);
}

#[test]
fn a_replica_whose_log_starts_at_an_unknown_chain_hash_below_its_primarys_head_keeps_the_batches_its_primary_holds()
 {
    for n in [3, 5] {
        let (mut g, b, committed) = backup_beside_no_superblock(n, 140 + u64::from(n), 13);
        g.nodes[b].store.damage_header(11);
        g.try_start(b).expect("it starts");
        assert_eq!(g.nodes[b].roles.last().map(|r| r.1), Some(Role::Recovering));
        assert!(
            g.run_until(20_000, |g| g.settled()),
            "the group of {n} settles"
        );
        assert!(g.nodes[b].store.truncated.iter().all(|&after| after >= 13));
        assert!(g.replica(b).counters().repaired >= 1);
        let more = g.commit_batches(2);
        assert!(g.run_until(1_000, |g| g.settled()));
        all_hold(&g, &committed);
        all_hold(&g, &more);
    }
}
