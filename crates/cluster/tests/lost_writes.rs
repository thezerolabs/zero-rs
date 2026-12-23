//! A replica whose disk lost or misplaced writes it had reported durable,
//! where its log shows it: the log has a hole, or ends before the commit
//! point its superblock records. It may have acknowledged what it lost, so
//! it cannot vouch for that log and takes no part in a view change with
//! it. It recovers from its peers, as one whose disk was lost does, and
//! catches up; its superblock says it is recovering before anything in its
//! log changes, so that a stop on the way finds it recovering still. Beside
//! this check, the segment store records its durable tail marker in `meta`
//! and restarts confirm their state with peers before voting or answering
//! recovery, so up to f lying disks cannot lose committed batches.

mod support;

use bytes::Bytes;
use support::Group;
use zero_rs_cluster::{BootError, Config, DiskOp, Role};
use zr_core::{Lsn, Records};
use zr_wal::batch::encode_batch;

/// The commit point is written to the superblock at each commit.
fn every_commit(c: &mut Config) {
    c.commit_every = 1;
}

/// A settled group of `n` with a batch of one record committed at each of
/// the positions 1 to 10, and a backup stopped. Returns the group, the
/// backup, and the positions and chain hashes committed.
fn stopped_backup(n: u16, seed: u64, tune: fn(&mut Config)) -> (Group, usize, Vec<(Lsn, u64)>) {
    let mut g = Group::tuned(n, seed, tune);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(10);
    assert_eq!((committed[0].0, committed[9].0), (Lsn(1), Lsn(10)));
    assert!(g.run_until(1_000, |g| g.settled()));
    g.run(20);
    let b = (g.primary().unwrap() + 1) % n as usize;
    g.crash(b);
    assert!(!g.nodes[b].store.superblock.unwrap().recovering);
    (g, b, committed)
}

/// The role replica `i` last took.
fn role(g: &Group, i: usize) -> Option<Role> {
    g.nodes[i].roles.last().map(|&(_, role)| role)
}

/// Whether the disk operations replica `i` was given and has not yet
/// carried out start with a superblock marked as recovering, and issue no
/// boot-time truncation when `after` is `None`.
fn marks_itself_recovering_first(g: &Group, i: usize, after: Option<u64>) -> bool {
    let pending = &g.nodes[i].store.pending;
    let first_is_mark = pending
        .front()
        .and_then(DiskOp::superblock_state)
        .is_some_and(|s| s.recovering);
    let cut = match after {
        Some(a) => pending
            .iter()
            .skip(1)
            .any(|op| *op == DiskOp::Truncate { after: a }),
        None => !pending
            .iter()
            .skip(1)
            .any(|op| matches!(op, DiskOp::Truncate { .. })),
    };
    first_is_mark && cut
}

/// A batch at `first` holding `records`, written in view 1 after the batch
/// whose chain hash is `parent`, that no replica of the group wrote there:
/// what an older write to that place, or one meant for another log, left.
fn stray(first: u64, parent: u64, records: &[&[u8]]) -> Bytes {
    let mut batch = Records::new();
    for record in records {
        batch.push(record);
    }
    let mut frame = Vec::new();
    encode_batch(&mut frame, Lsn(first), 1, parent, &batch);
    Bytes::from(frame)
}

/// Checks that every replica that is up holds every batch committed, and
/// saw nothing the protocol rules out.
fn all_hold(g: &Group, committed: &[(Lsn, u64)]) {
    for (i, r) in g.up() {
        for &(lsn, hash) in committed {
            assert_eq!(r.hash_at(lsn), Some(hash), "replica {i} at {lsn:?}");
        }
        assert_eq!(r.counters().anomalies, 0, "replica {i}");
    }
}

#[test]
fn a_replica_whose_log_lost_a_batch_below_its_commit_point_recovers_from_its_peers_and_catches_up()
{
    for n in [3, 5] {
        let (mut g, b, committed) = stopped_backup(n, 100 + u64::from(n), every_commit);
        assert_eq!(g.nodes[b].store.superblock.unwrap().commit_lsn, Lsn(10));
        g.nodes[b].store.batches.remove(&5);
        g.try_start(b).expect("it starts");
        assert_eq!(role(&g, b), Some(Role::Recovering));
        assert!(marks_itself_recovering_first(&g, b, None));
        assert!(g.nodes[b].store.batches.contains_key(&6));
        assert!(
            g.run_until(20_000, |g| g.settled()),
            "the group of {n} settles"
        );
        assert!(g.nodes[b].store.removed.contains(&(5, 5)));
        assert!(!g.nodes[b].store.superblock.unwrap().recovering);
        let more = g.commit_batches(2);
        assert!(g.run_until(1_000, |g| g.settled()));
        all_hold(&g, &committed);
        all_hold(&g, &more);
    }
}

#[test]
fn a_replica_whose_log_lost_a_batch_above_its_commit_point_recovers_from_its_peers_and_catches_up()
{
    // The commit point is written to the superblock every 16 commits: here
    // it stands below the hole.
    let (mut g, b, committed) = stopped_backup(3, 104, |_| {});
    assert!(g.nodes[b].store.superblock.unwrap().commit_lsn < Lsn(5));
    g.nodes[b].store.batches.remove(&5);
    g.try_start(b).expect("it starts");
    assert_eq!(role(&g, b), Some(Role::Recovering));
    assert!(marks_itself_recovering_first(&g, b, None));
    assert!(g.nodes[b].store.batches.contains_key(&6));
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].store.removed.contains(&(5, 5)));
    all_hold(&g, &committed);
}

#[test]
fn a_replica_whose_log_ends_before_its_commit_point_recovers_from_its_peers_and_catches_up() {
    for n in [3, 5] {
        let (mut g, b, committed) = stopped_backup(n, 106 + u64::from(n), every_commit);
        for first in 7..=10 {
            g.nodes[b].store.batches.remove(&first);
        }
        g.try_start(b).expect("it starts");
        assert_eq!(role(&g, b), Some(Role::Recovering));
        assert!(marks_itself_recovering_first(&g, b, None));
        assert!(
            g.run_until(20_000, |g| g.settled()),
            "the group of {n} settles"
        );
        all_hold(&g, &committed);
    }
}

#[test]
fn a_replica_that_lost_batches_it_acknowledged_forms_no_view_with_a_peer_that_never_had_them() {
    let mut g = Group::tuned(3, 111, every_commit);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (b, q) = ((p + 1) % 3, (p + 2) % 3);
    let mut committed = g.commit_batches(2);

    // `q` is cut off from the primary and falls behind: the primary commits
    // with `b` alone, which acknowledges every batch.
    g.cut(p, q, true);
    committed.extend(g.commit_batches(6));
    assert!(g.run_until(1_000, |g| g.replica(b).commit() == Lsn(8)));
    g.run(20);
    assert_eq!(g.replica(q).head(), Lsn(2));
    assert_eq!(g.nodes[b].store.superblock.unwrap().commit_lsn, Lsn(8));

    // `b` stops, and its disk lost the batch at 5. It starts again, learns
    // the view from the primary and `q`, and is the primary's backup
    // again; then the primary stops before `b` has followed its log. Only
    // the primary's disk holds every batch committed now.
    g.crash(b);
    g.nodes[b].store.batches.remove(&5);
    g.try_start(b).expect("it starts");
    assert!(g.run_until(1_000, |g| g.replica(b).role() == Role::Backup));
    assert_eq!(
        g.replica(b).head(),
        Lsn(4),
        "it has not followed the primary's log yet"
    );
    g.crash(p);
    g.cut(p, q, false);

    // With `q`, which never had the batches after 2, `b` forms no view: a
    // view chosen from their logs would lose what was committed.
    for _ in 0..5_000 {
        g.step();
        assert!(
            g.up().all(|(_, r)| r.role() != Role::Primary),
            "a view formed without the batches only the stopped primary holds"
        );
    }

    // The primary comes back, and the group settles with every batch.
    g.start(p);
    assert!(g.run_until(20_000, |g| g.settled()));
    all_hold(&g, &committed);
}

#[test]
fn a_replica_that_stops_while_it_recovers_from_a_lost_write_starts_again_as_recovering() {
    let (mut g, b, committed) = stopped_backup(3, 121, every_commit);
    g.nodes[b].store.batches.remove(&5);

    // It cannot reach its peers, so it cannot recover yet. Of what it gives
    // its disk, only the first operation is carried out before it stops:
    // the superblock that says it is recovering. The cut of its log after
    // the hole is lost.
    g.isolate(b, true);
    g.try_start(b).expect("it starts");
    assert!(marks_itself_recovering_first(&g, b, None));
    let first = g.nodes[b].store.pending.pop_front().unwrap();
    g.nodes[b].store.pending.clear();
    g.nodes[b].store.pending.push_back(first);
    g.step();
    g.crash(b);
    assert!(g.nodes[b].store.superblock.unwrap().recovering);
    assert!(
        g.nodes[b].store.batches.contains_key(&6),
        "the batches after the hole stay on disk"
    );

    // It starts again, recovering, and still keeps every batch past the hole
    // until it hears from its primary.
    g.try_start(b).expect("it starts again");
    assert_eq!(role(&g, b), Some(Role::Recovering));
    assert_eq!(g.replica(b).counters().distrusted_logs, 1);
    g.run(200);
    assert!(g.nodes[b].store.batches.contains_key(&6));
    g.crash(b);
    g.try_start(b).expect("it starts once more");
    assert_eq!(role(&g, b), Some(Role::Recovering));
    assert_eq!(g.replica(b).counters().distrusted_logs, 1);

    // Once it reaches its peers, it fills the hole without cutting the tail.
    g.isolate(b, false);
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].store.truncated.is_empty());
    assert!(g.nodes[b].store.removed.contains(&(5, 5)));
    all_hold(&g, &committed);
}

#[test]
fn a_replica_whose_disk_put_a_batch_in_the_place_of_another_recovers_from_its_peers_and_catches_up()
{
    for n in [3, 5] {
        let (mut g, b, committed) = stopped_backup(n, 130 + u64::from(n), every_commit);
        // The batch at 6 was written to the place of the one at 5: the
        // store finds there a batch whose header says it starts at 6.
        // Today's `BatchStore` reports such a header as lost, so with it
        // this is a faulty batch without a header, repaired in place while
        // the replica trusts its log; the store here reports the header,
        // as another store may.
        let six = g.nodes[b].store.batches[&6].clone();
        g.nodes[b].store.batches.insert(5, six);
        g.try_start(b).expect("it starts");
        assert_eq!(role(&g, b), Some(Role::Recovering));
        assert!(marks_itself_recovering_first(&g, b, None));
        assert!(
            g.run_until(20_000, |g| g.settled()),
            "the group of {n} settles"
        );
        assert!(g.nodes[b].store.truncated.is_empty());
        assert!(g.nodes[b].store.written_over.contains(&5));
        all_hold(&g, &committed);
    }
}

#[test]
fn a_replica_whose_log_holds_a_batch_that_does_not_chain_onto_the_one_before_recovers_from_its_peers_and_catches_up()
 {
    let (mut g, b, committed) = stopped_backup(3, 140, every_commit);
    g.nodes[b]
        .store
        .batches
        .insert(5, stray(5, 99, &[b"of another log"]));
    g.try_start(b).expect("it starts");
    assert_eq!(role(&g, b), Some(Role::Recovering));
    assert!(marks_itself_recovering_first(&g, b, None));
    assert!(g.nodes[b].store.batches.contains_key(&6));
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].store.removed.contains(&(5, 5)));
    all_hold(&g, &committed);
}

#[test]
fn a_replica_whose_batch_without_a_header_lies_just_before_a_misplaced_batch_keeps_both_for_repair()
{
    let (mut g, b, committed) = stopped_backup(3, 150, every_commit);
    // The batch at 5 holds a header that names 6. Today's `BatchStore`
    // reports such a header as lost, and the log is then whole, with two
    // faulty batches repaired in place; the store here reports it, as
    // another store may.
    g.nodes[b].store.damage_header(4);
    let six = g.nodes[b].store.batches[&6].clone();
    g.nodes[b].store.batches.insert(5, six);
    g.try_start(b).expect("it starts");
    assert_eq!(role(&g, b), Some(Role::Recovering));
    // Where the batch at 4 ends is known only from where the batch after
    // it starts, and that batch is not one the log can take: the log stops
    // at 3 and keeps 4 onward on disk to overwrite in place once the primary
    // shows their headers.
    assert!(marks_itself_recovering_first(&g, b, None));
    assert_eq!(g.replica(b).head(), Lsn(3));
    assert!(g.nodes[b].store.batches.contains_key(&4));
    assert!(g.nodes[b].store.batches.contains_key(&5));
    assert!(g.nodes[b].store.batches.contains_key(&6));
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].store.truncated.is_empty());
    assert!(g.nodes[b].store.written_over.contains(&4));
    assert!(g.nodes[b].store.written_over.contains(&5));
    all_hold(&g, &committed);
}

#[test]
fn a_replica_whose_batch_at_its_commit_point_is_not_the_one_its_superblock_records_recovers_from_its_peers_and_catches_up()
 {
    let (mut g, b, committed) = stopped_backup(3, 160, every_commit);
    assert_eq!(g.nodes[b].store.superblock.unwrap().commit_lsn, Lsn(10));
    // It follows on from the batch at 9, as the group's does, and holds
    // another record.
    g.nodes[b]
        .store
        .batches
        .insert(10, stray(10, committed[8].1, &[b"of another log"]));
    g.try_start(b).expect("it starts");
    assert_eq!(role(&g, b), Some(Role::Recovering));
    assert!(marks_itself_recovering_first(&g, b, None));
    assert!(g.run_until(20_000, |g| g.settled()));
    all_hold(&g, &committed);
}

#[test]
fn a_replica_whose_batch_at_its_commit_point_goes_on_past_it_recovers_from_its_peers_and_catches_up()
 {
    let (mut g, b, committed) = stopped_backup(3, 170, every_commit);
    // It follows on from the batch at 9 and holds two records, so no
    // batch of the log ends at 10.
    g.nodes[b]
        .store
        .batches
        .insert(10, stray(10, committed[8].1, &[b"one", b"two"]));
    g.try_start(b).expect("it starts");
    assert_eq!(role(&g, b), Some(Role::Recovering));
    assert!(marks_itself_recovering_first(&g, b, None));
    assert!(g.run_until(20_000, |g| g.settled()));
    all_hold(&g, &committed);
}

#[test]
fn a_replica_alone_whose_disk_lost_or_misplaced_a_write_does_not_start_and_names_the_damage() {
    let damage = [
        "the log's batches do not follow each other",
        "a batch's header names another position",
        "the log's chain hashes do not follow each other",
        "the log ends before the superblock's commit point",
        "no batch ends at the superblock's commit point",
        "the chain hash at the commit point is not the superblock's",
    ];
    for (case, named) in damage.into_iter().enumerate() {
        let mut g = Group::tuned(1, 180 + case as u64, every_commit);
        assert!(g.run_until(5_000, |g| g.settled()));
        let committed = g.commit_batches(10);
        g.run(20);
        g.crash(0);
        assert_eq!(g.nodes[0].store.superblock.unwrap().commit_lsn, Lsn(10));
        let batches = &mut g.nodes[0].store.batches;
        match case {
            0 => {
                batches.remove(&5);
            }
            1 => {
                // Today's `BatchStore` reports a header that names another
                // position as lost; the store here reports it, as another
                // store may.
                let six = batches[&6].clone();
                batches.insert(5, six);
            }
            2 => {
                batches.insert(5, stray(5, 99, &[b"of another log"]));
            }
            3 => {
                for first in 7..=10 {
                    batches.remove(&first);
                }
            }
            4 => {
                batches.insert(10, stray(10, committed[8].1, &[b"one", b"two"]));
            }
            _ => {
                batches.insert(10, stray(10, committed[8].1, &[b"of another log"]));
            }
        }
        assert_eq!(g.try_start(0).err(), Some(BootError(named)));
    }
}

#[test]
fn a_start_that_does_not_trust_its_log_is_counted_and_one_that_trusts_it_is_not() {
    let (mut g, b, committed) = stopped_backup(3, 195, every_commit);
    g.start(b);
    assert_eq!(g.replica(b).counters().distrusted_logs, 0);
    assert!(g.run_until(20_000, |g| g.settled()));
    g.crash(b);
    g.nodes[b].store.batches.remove(&5);
    g.try_start(b).expect("it starts");
    assert_eq!(g.replica(b).counters().distrusted_logs, 1);
    assert!(g.run_until(20_000, |g| g.settled()));
    all_hold(&g, &committed);
    // Once it has caught up, its next start trusts its log again.
    g.crash(b);
    g.try_start(b).expect("it starts again");
    assert_eq!(g.replica(b).counters().distrusted_logs, 0);
    assert!(g.run_until(20_000, |g| g.settled()));
    all_hold(&g, &committed);
}

#[test]
fn a_replica_alone_beside_a_superblock_marked_as_recovering_does_not_start_from_a_log_its_disk_damaged()
 {
    let mut g = Group::tuned(1, 190, every_commit);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(10);
    g.run(20);
    g.crash(0);
    // A replica alone writes no superblock marked as recovering today. One
    // that finds such a superblock beside a log whose batches do not
    // follow each other has no peer to recover from either.
    g.nodes[0].store.superblock.as_mut().unwrap().recovering = true;
    g.nodes[0].store.batches.remove(&5);
    assert_eq!(
        g.try_start(0).err(),
        Some(BootError("the log's batches do not follow each other"))
    );
}
