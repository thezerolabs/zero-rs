//! A batch a replica can no longer read is not a batch shown to differ.
//!
//! A replica truncates its log only at a batch shown to differ from the log
//! it follows (D316). A batch whose header its disk destroyed shows nothing:
//! it may be the very batch the replica acknowledged, and that batch may be
//! committed. So it stays on disk until the batch of the log followed has
//! been written over it, and until then the replica offers no log in a view
//! change. A log that ended before the batch, offered at the log view the
//! batch was acknowledged in, could be chosen with the vote of a replica
//! that never held the batch, and the position would be committed a second
//! time, with another batch.

mod support;

use support::Group;
use zero_rs_cluster::{Body, Role};
use zr_core::Lsn;

/// A group of three, and a committed batch one of its backups cannot read.
struct Scene {
    g: Group,
    /// The primary, which holds the batch.
    p: usize,
    /// The backup that acknowledged the batch and can no longer read it. It
    /// is stopped. It is the primary of the next view.
    y: usize,
    /// The backup that never received the batch. It is cut off.
    z: usize,
    /// The view the batch was committed in.
    view: u64,
    /// The first and the last position of the batch, and its chain hash.
    first: u64,
    last: Lsn,
    hash: u64,
}

/// A group of three whose primary and one backup hold a committed batch of
/// three records that the other backup, cut off, never received. The backup
/// that holds it is then stopped and the header of its copy destroyed. The
/// commit point its superblock records lies before the batch, so nothing on
/// its disk says what the batch is, nor where it ends.
fn a_committed_batch_one_backup_cannot_read(seed: u64) -> Scene {
    let mut g = Group::new(3, seed);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    let (y, z) = ((p + 1) % 3, (p + 2) % 3);
    g.isolate(z, true);
    let last = g.submit(p, &[b"one", b"two", b"three"]).unwrap();
    let hash = g.replica(p).hash_at(last).unwrap();
    assert!(
        g.run_until(2_000, |g| g.replica(p).commit() == last),
        "the batch is committed with the backup's acknowledgement"
    );
    let first = last.0 - 2;
    g.crash(y);
    let recorded = g.nodes[y].store.superblock.unwrap().commit_lsn;
    assert!(
        recorded.0 < first,
        "the backup's superblock does not vouch for the batch"
    );
    g.nodes[y].store.damage_header(first);
    Scene {
        g,
        p,
        y,
        z,
        view,
        first,
        last,
        hash,
    }
}

/// Steps until replica `i` has asked a peer for the batch that starts at
/// `first`: the request is then on its way. Every message is kept from
/// here on.
fn asks_for(g: &mut Group, i: usize, first: u64) -> bool {
    g.sent.clear();
    g.recording = true;
    for _ in 0..5_000 {
        g.step();
        let asked = g.sent.iter().any(|(from, _, m, _)| {
            *from as usize == i
                && matches!(m.body, Body::RepairRequest { first: f, .. } if f == first)
        });
        if asked {
            return true;
        }
    }
    false
}

/// The head of every log replica `i` offered in a view change, of the
/// messages kept.
fn offered(g: &Group, i: usize) -> Vec<u64> {
    g.sent
        .iter()
        .filter(|(from, ..)| *from as usize == i)
        .filter_map(|(_, _, m, _)| match m.body {
            Body::DoViewChange { head, .. } => Some(head),
            _ => None,
        })
        .collect()
}

/// Whether every primary there is holds the batch that ends at `last` with
/// chain hash `hash`.
fn every_primary_holds(g: &Group, last: Lsn, hash: u64) -> bool {
    g.up()
        .all(|(_, r)| r.role() != Role::Primary || r.hash_at(last) == Some(hash))
}

/// The group, whole again, settles on a log that holds the batch: every
/// replica has it, and none saw anything the protocol rules out.
fn settles_with_the_batch(g: &mut Group, last: Lsn, hash: u64) {
    assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
    for i in 0..3 {
        assert_eq!(
            g.replica(i).hash_at(last),
            Some(hash),
            "replica {i} holds the committed batch"
        );
        assert_eq!(g.replica(i).counters().anomalies, 0, "replica {i}");
    }
}

#[test]
fn a_backup_that_cannot_read_its_last_batch_has_the_batch_of_its_primary_written_over_it() {
    let Scene {
        mut g,
        p,
        y,
        first,
        last,
        hash,
        ..
    } = a_committed_batch_one_backup_cannot_read(41);
    g.start(y);
    assert_eq!(
        g.replica(y).faulty(),
        1,
        "the batch is found faulty, not absent"
    );
    assert!(
        g.run_until(10_000, |g| g.settled_among(&[p, y])),
        "the backup is whole again"
    );
    assert!(
        g.nodes[y].store.truncated.is_empty(),
        "nothing was truncated: {:?}",
        g.nodes[y].store.truncated
    );
    assert_eq!(g.replica(y).hash_at(last), Some(hash));
    assert_eq!(
        g.nodes[y].store.batches[&first], g.nodes[p].store.batches[&first],
        "the disk holds the very bytes the primary holds"
    );
}

#[test]
fn a_backup_stopped_before_the_batch_of_its_primary_arrives_still_holds_the_batch_it_cannot_read() {
    let Scene {
        mut g,
        p,
        y,
        first,
        last,
        hash,
        ..
    } = a_committed_batch_one_backup_cannot_read(42);
    g.start(y);
    assert!(
        asks_for(&mut g, y, first),
        "the backup asks its primary for the batch"
    );
    g.crash(y);
    assert!(
        g.nodes[y].store.batches.contains_key(&first),
        "the batch it cannot read is still on its disk"
    );
    g.start(y);
    assert_eq!(g.replica(y).faulty(), 1, "and is found again, faulty");
    assert!(
        g.run_until(10_000, |g| g.settled_among(&[p, y])),
        "the backup is whole again"
    );
    assert!(g.nodes[y].store.truncated.is_empty());
    assert_eq!(g.replica(y).hash_at(last), Some(hash));
    assert_eq!(
        g.nodes[y].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
}

#[test]
fn no_view_starts_from_a_log_that_ends_before_a_committed_batch_a_backup_cannot_read() {
    let Scene {
        mut g,
        p,
        y,
        z,
        first,
        last,
        hash,
        ..
    } = a_committed_batch_one_backup_cannot_read(43);
    g.start(y);
    // The backup follows its primary, whose log holds the batch, and asks
    // for it. The primary stops before it answers, and the backup that
    // never held the batch is heard again: the two are a quorum.
    assert!(
        asks_for(&mut g, y, first),
        "the backup asks its primary for the batch"
    );
    g.crash(p);
    g.isolate(z, false);
    for _ in 0..5_000 {
        g.step();
        assert!(
            every_primary_holds(&g, last, hash),
            "a view started from a log without the committed batch"
        );
    }
    let heads = offered(&g, y);
    assert!(
        heads.iter().all(|&head| head >= last.0),
        "the backup offered a log that ends before the batch: {heads:?}"
    );
    g.recording = false;
    // The only whole copy of the batch comes back.
    g.start(p);
    settles_with_the_batch(&mut g, last, hash);
    assert_eq!(
        g.nodes[y].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
}

#[test]
fn a_new_primary_that_cannot_read_a_batch_of_the_log_it_chose_offers_no_log_that_ends_before_it() {
    let Scene {
        mut g,
        p,
        y,
        z,
        view,
        first,
        last,
        hash,
    } = a_committed_batch_one_backup_cannot_read(44);
    // The two backups hear each other and not the primary: they leave its
    // view, and the backup that cannot read the batch is to lead the next.
    g.isolate(z, false);
    g.isolate(p, true);
    g.start(y);
    assert!(
        g.run_until(10_000, |g| {
            g.replica(y).view() > view || g.replica(z).view() > view
        }),
        "the backups leave the view"
    );
    // The old primary is heard again as the view change starts. Its log,
    // which holds the batch, is the one chosen, and the new primary asks it
    // for the batch. It stops before it answers.
    g.isolate(p, false);
    assert!(
        asks_for(&mut g, y, first),
        "the new primary asks for the batch of the log it chose"
    );
    assert_eq!(g.replica(y).view(), view + 1);
    assert_eq!(
        g.replica(y).role(),
        Role::ViewChange,
        "it has not started its view"
    );
    g.crash(p);
    for _ in 0..5_000 {
        g.step();
        assert!(
            every_primary_holds(&g, last, hash),
            "a view started from a log without the committed batch"
        );
    }
    let heads = offered(&g, y);
    assert!(
        heads.iter().all(|&head| head >= last.0),
        "it offered a log that ends before the batch: {heads:?}"
    );
    g.recording = false;
    g.start(p);
    settles_with_the_batch(&mut g, last, hash);
    assert_eq!(
        g.nodes[y].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
}
