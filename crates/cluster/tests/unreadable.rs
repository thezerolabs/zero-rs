//! A batch a replica can no longer read is not a batch shown to differ.
//!
//! A replica truncates its log only at a batch shown to differ from the log
//! it follows (D316). A batch whose header its disk destroyed shows nothing:
//! it may be the very batch the replica acknowledged, and that batch may be
//! committed. So it stays on disk until the batch of the log followed has
//! been written over it, and until then the replica offers no whole log in
//! a view change: the log it offers says it is not whole, and is never the
//! one chosen. A whole log that ended before the batch, offered at the log
//! view the batch was acknowledged in, could be chosen with the vote of a
//! replica that never held the batch, and the position would be committed a
//! second time, with another batch.
//!
//! The batch written over it counts for nothing until the store has
//! answered: it is not held, not acknowledged, not served to a peer and not
//! readable. Where the store shows that the batch on disk held other
//! positions than the batch of the log followed, it is shown to differ after
//! all, and the log is cut before it; so it is where the log followed ends
//! before it.

mod support;

use support::{CLUSTER, Group, MS};
use zero_rs_cluster::{Body, DiskOp, Message, Role};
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

/// Every log replica `i` offered in a view change, of the messages kept:
/// its head, and whether it said the log is whole.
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

/// The head of every log replica `i` offered as whole in a view change, of
/// the messages kept. A log offered as not whole is never chosen, and its
/// head is only where it ends at least.
fn offered(g: &Group, i: usize) -> Vec<u64> {
    offers(g, i)
        .into_iter()
        .filter_map(|(head, whole)| whole.then_some(head))
        .collect()
}

/// No log replica `i` offered, of the messages kept, ends before the batch
/// from `first` to `last` that it acknowledged: one offered as whole
/// reaches `last`, and one offered as not whole reaches `first` at least.
fn no_offer_ends_before(g: &Group, i: usize, first: u64, last: Lsn) {
    for (head, whole) in offers(g, i) {
        assert!(
            head >= first && (!whole || head >= last.0),
            "replica {i} offered a log that ends before the batch: {head}, whole {whole}"
        );
    }
}

/// Whether every primary there is holds the batch that ends at `last` with
/// chain hash `hash`.
fn every_primary_holds(g: &Group, last: Lsn, hash: u64) -> bool {
    g.up()
        .all(|(_, r)| r.role() != Role::Primary || r.hash_at(last) == Some(hash))
}

/// Goes on through changes of view, every message kept, until replica `i`
/// has offered a log in one: the primary stops, the other two choose a
/// view, and it starts again. Returns the head of every log `i` offered.
fn offers_in_later_views(g: &mut Group, i: usize) -> Vec<u64> {
    g.sent.clear();
    g.recording = true;
    for _ in 0..6 {
        let p = g.primary().expect("a primary");
        g.crash(p);
        let others: Vec<usize> = (0..3).filter(|&j| j != p).collect();
        assert!(
            g.run_until(30_000, |g| g.settled_among(&others)),
            "the other two choose a view"
        );
        g.start(p);
        assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
        if !offered(g, i).is_empty() {
            break;
        }
    }
    g.recording = false;
    offered(g, i)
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
    no_offer_ends_before(&g, y, first, last);
    g.recording = false;
    // The only whole copy of the batch comes back.
    g.start(p);
    settles_with_the_batch(&mut g, last, hash);
    assert_eq!(
        g.nodes[y].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
    assert!(g.nodes[y].store.truncated.is_empty());
    // Once it holds the batch again it offers its log, and the log it
    // offers holds the batch.
    let heads = offers_in_later_views(&mut g, y);
    assert!(
        !heads.is_empty(),
        "the backup offered its log in a later view"
    );
    assert!(
        heads.iter().all(|&head| head >= last.0),
        "the backup offered a log that ends before the batch: {heads:?}"
    );
    no_offer_ends_before(&g, y, first, last);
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
    no_offer_ends_before(&g, y, first, last);
    g.recording = false;
    g.start(p);
    settles_with_the_batch(&mut g, last, hash);
    assert_eq!(
        g.nodes[y].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
    assert!(g.nodes[y].store.truncated.is_empty());
    let heads = offers_in_later_views(&mut g, y);
    assert!(!heads.is_empty(), "it offered its log in a later view");
    assert!(
        heads.iter().all(|&head| head >= last.0),
        "it offered a log that ends before the batch: {heads:?}"
    );
    no_offer_ends_before(&g, y, first, last);
}

#[test]
fn a_batch_given_to_the_store_to_be_written_over_one_that_cannot_be_read_counts_for_nothing_until_the_store_answers()
 {
    let Scene {
        mut g,
        p,
        y,
        first,
        last,
        hash,
        ..
    } = a_committed_batch_one_backup_cannot_read(45);
    g.start(y);
    assert!(
        asks_for(&mut g, y, first),
        "the backup asks its primary for the batch"
    );
    // From here on its store takes what it is given and answers nothing.
    g.nodes[y].store.paused = true;
    let given = |g: &Group| {
        let ops = &g.nodes[y].store.pending;
        ops.iter()
            .any(|op| matches!(op, DiskOp::Overwrite { first: f, .. } if *f == first))
    };
    assert!(
        g.run_until(2_000, given),
        "the batch of its primary is given to its store, to be written over the batch"
    );
    // The primary takes one more batch, which only this backup could
    // acknowledge: the other one is cut off.
    let next = g.submit(p, &[b"four"]).unwrap();
    g.sent.clear();
    for _ in 0..300 {
        g.step();
        let r = g.replica(y);
        assert!(r.held() < Lsn(first), "it holds the batch: {:?}", r.held());
        assert!(r.readable() < Lsn(first), "the batch can be read from it");
        assert!(r.commit() < Lsn(first), "the batch is committed on it");
        let b = r
            .batch_holding(Lsn(first))
            .expect("the batch is in its log");
        assert!(
            !b.intact && b.hash.is_none(),
            "its log holds the batch as written: {b:?}"
        );
        assert_eq!(r.faulty(), 1);
    }
    let acknowledged: Vec<u64> = g
        .sent
        .iter()
        .filter(|(from, ..)| *from as usize == y)
        .filter_map(|(_, _, m, _)| match m.body {
            Body::PrepareOk { head, .. } => Some(head),
            _ => None,
        })
        .collect();
    assert!(
        acknowledged.iter().all(|&head| head < first),
        "it acknowledged the batch: {acknowledged:?}"
    );
    assert_eq!(
        g.replica(p).commit(),
        last,
        "nothing is committed on its word"
    );
    // A peer that asks it for the batch is told that it does not hold it.
    let ask = Message {
        cluster_id: CLUSTER,
        partition: 0,
        from: p as u16,
        view: g.replica(p).view(),
        body: Body::RepairRequest { first, hash },
    };
    g.sent.clear();
    g.call(y, |r, now, out| r.receive(now, ask, out));
    let answers: Vec<bool> = g
        .sent
        .iter()
        .filter(|(from, ..)| *from as usize == y)
        .filter_map(|(_, _, m, _)| match &m.body {
            Body::Repair {
                first: f, frame, ..
            } if *f == first => Some(frame.is_some()),
            _ => None,
        })
        .collect();
    assert_eq!(answers, [false], "it serves the batch to a peer");
    g.recording = false;
    // Its store answers: the batch is its own now, and counts.
    g.nodes[y].store.paused = false;
    assert!(
        g.run_until(10_000, |g| g.settled_among(&[p, y])),
        "the backup is whole again"
    );
    assert_eq!(g.replica(p).commit(), next);
    assert_eq!(g.nodes[y].store.written_over, [first]);
    assert!(g.nodes[y].store.refused.is_empty());
    assert!(g.nodes[y].store.truncated.is_empty());
    assert_eq!(g.replica(y).hash_at(last), Some(hash));
    assert_eq!(
        g.nodes[y].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
    assert_eq!(g.replica(y).counters().anomalies, 0);
}

/// A group of three and a run of committed batches one backup cannot read.
struct Run {
    g: Group,
    /// The primary, which holds the batches.
    p: usize,
    /// The backup that acknowledged them and can no longer read the first
    /// three. It is stopped.
    y: usize,
    /// The first position of the run: four batches of one record each
    /// start here, and the backup can read the last of them.
    first: u64,
}

/// A group of three whose primary and one backup hold four committed
/// batches of one record each that the other backup, cut off, never
/// received. The backup that holds them is then stopped, the headers of its
/// copies of the first three destroyed, and its store reports the three as
/// one batch. The commit point its superblock records lies before them.
fn a_run_of_committed_batches_one_backup_cannot_read(seed: u64) -> Run {
    let mut g = Group::new(3, seed);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (y, z) = ((p + 1) % 3, (p + 2) % 3);
    g.isolate(z, true);
    let first = g.replica(p).head().0 + 1;
    for k in 0..4 {
        let payload = format!("run {k}");
        let last = g.submit(p, &[payload.as_bytes()]).unwrap();
        assert_eq!(last, Lsn(first + k));
    }
    assert!(
        g.run_until(2_000, |g| g.replica(p).commit() == Lsn(first + 3)),
        "the batches are committed with the backup's acknowledgement"
    );
    g.crash(y);
    let recorded = g.nodes[y].store.superblock.unwrap().commit_lsn;
    assert!(
        recorded.0 < first,
        "the backup's superblock does not vouch for the batches"
    );
    for at in first..first + 3 {
        g.nodes[y].store.damage_header(at);
    }
    g.nodes[y].store.runs_as_one = true;
    Run { g, p, y, first }
}

#[test]
fn a_run_of_batches_that_cannot_be_read_above_the_commit_point_is_written_over_batch_by_batch() {
    let Run { mut g, p, y, first } = a_run_of_committed_batches_one_backup_cannot_read(46);
    let found: Vec<u64> = g.nodes[y]
        .store
        .boot()
        .batches
        .iter()
        .map(|b| b.first)
        .filter(|&at| at >= first)
        .collect();
    assert_eq!(
        found,
        [first, first + 3],
        "the run is reported as one batch"
    );
    g.start(y);
    assert!(
        g.run_until(10_000, |g| g.settled_among(&[p, y])),
        "the backup is whole again"
    );
    // The first two are written over where the batch of the primary ends
    // inside the run. What is left then ends where the primary's batch
    // ends, with the chain hash the batch after it names: it is that very
    // batch, and is written again as any damaged batch is.
    assert_eq!(g.nodes[y].store.written_over, [first, first + 1]);
    assert!(g.nodes[y].store.refused.is_empty());
    assert!(
        g.nodes[y].store.truncated.is_empty(),
        "nothing was truncated: {:?}",
        g.nodes[y].store.truncated
    );
    assert_eq!(g.nodes[y].store.batches, g.nodes[p].store.batches);
    let c = g.replica(y).counters();
    assert_eq!((c.splits, c.repaired, c.anomalies), (2, 3, 0));
}

/// A group of three and a batch one replica holds alone and cannot read,
/// where the log of the others holds a batch of other positions.
struct Other {
    g: Group,
    /// The replica that holds the batch alone: the primary it was taken
    /// by. It is stopped.
    x: usize,
    /// The primary of the view the others chose.
    q: usize,
    /// Where the batch starts. On the replica that holds it alone it takes
    /// three positions, and a batch of one position follows it. In the log
    /// of the others a batch of one position starts here.
    first: u64,
}

/// A group of three whose primary, cut off, takes a batch of three records
/// and one of one record, which its store writes, and stops. The others
/// choose a view and commit two batches of one record each over the same
/// positions. The header of the first batch the old primary took alone is
/// then destroyed: nothing on its disk says what the batch is, and the
/// batch after it shows where it ends.
fn a_batch_of_other_positions_one_replica_cannot_read(seed: u64) -> Other {
    let mut g = Group::new(3, seed);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let x = g.primary().unwrap();
    let first = g.replica(x).head().0 + 1;
    g.isolate(x, true);
    g.submit(x, &[b"x one", b"x two", b"x three"]).unwrap();
    g.submit(x, &[b"x four"]).unwrap();
    g.exchange();
    g.crash(x);
    let files: Vec<u64> = g.nodes[x]
        .store
        .batches
        .range(first..)
        .map(|b| *b.0)
        .collect();
    assert_eq!(files, [first, first + 3], "its store wrote both batches");
    let others: Vec<usize> = (0..3).filter(|&i| i != x).collect();
    assert!(
        g.run_until(10_000, |g| g.settled_among(&others)),
        "the others choose a view"
    );
    let q = g.primary().unwrap();
    for payload in [b"y one", b"y two"] {
        g.submit(q, &[payload]).unwrap();
    }
    assert!(g.run_until(2_000, |g| g.settled_among(&others)));
    assert_eq!(g.replica(q).head(), Lsn(first + 1));
    g.nodes[x].store.damage_header(first);
    g.isolate(x, false);
    Other { g, x, q, first }
}

#[test]
fn a_batch_that_cannot_be_read_is_cut_once_its_store_shows_that_it_held_other_positions() {
    let Other { mut g, x, q, first } = a_batch_of_other_positions_one_replica_cannot_read(47);
    g.start(x);
    assert_eq!(g.replica(x).faulty(), 1);
    assert!(g.run_until(10_000, |g| g.settled()), "the group settles");
    // The batch of the primary ends inside the positions the batch took,
    // which only the store can judge. It was asked, and refused: no batch
    // starts where the primary's ends. So the batch is shown to differ,
    // and the log is cut before it.
    assert_eq!(g.nodes[x].store.refused, [first]);
    assert!(g.nodes[x].store.written_over.is_empty());
    assert_eq!(g.nodes[x].store.truncated, [first - 1]);
    assert_eq!(g.nodes[x].store.batches, g.nodes[q].store.batches);
    assert_eq!(g.replica(x).counters().anomalies, 0);
}

#[test]
fn a_refusal_that_comes_after_the_view_it_was_asked_in_cuts_nothing_and_the_batch_is_judged_again()
{
    let Other { mut g, x, q, first } = a_batch_of_other_positions_one_replica_cannot_read(48);
    g.start(x);
    assert!(
        asks_for(&mut g, x, first),
        "it asks its primary for the batch"
    );
    g.recording = false;
    let view = g.replica(x).view();
    // Its store takes the batch and does not answer. Meanwhile the primary
    // is heard by no one, and the two others leave its view.
    g.nodes[x].store.paused = true;
    let given = |g: &Group| {
        let ops = &g.nodes[x].store.pending;
        ops.iter()
            .any(|op| matches!(op, DiskOp::Overwrite { first: f, .. } if *f == first))
    };
    assert!(
        g.run_until(2_000, given),
        "the batch of its primary is given to its store"
    );
    g.isolate(q, true);
    assert!(
        g.run_until(10_000, |g| g.replica(x).view() > view),
        "it leaves the view"
    );
    // The store answers now, and refuses: the batch on disk held other
    // positions than the batch of the view that is over. Nothing is cut on
    // that: the log followed next says what stands there.
    let head = g.replica(x).head();
    g.nodes[x].store.paused = false;
    assert!(
        g.run_until(50, |g| !g.nodes[x].store.refused.is_empty()),
        "the store answers"
    );
    assert_eq!(g.nodes[x].store.refused, [first]);
    assert!(
        g.nodes[x].store.truncated.is_empty(),
        "the log was cut: {:?}",
        g.nodes[x].store.truncated
    );
    assert!(
        !g.nodes[x]
            .store
            .pending
            .iter()
            .any(|op| matches!(op, DiskOp::Truncate { .. })),
        "the log is being cut"
    );
    assert_eq!(g.replica(x).head(), head);
    let b = g.replica(x).batch_holding(Lsn(first)).expect("the batch");
    assert!(!b.intact, "{b:?}");
    // A view starts, with the primary or without it: with its write
    // answered the replica offers its log, as not whole, and the third,
    // whose log is whole, may choose its own. The log of that view holds
    // the same batch of one position there; it is asked for in that view,
    // the store refuses it again, and now the batch is shown to differ
    // from the log followed.
    g.isolate(q, false);
    assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
    assert_eq!(g.nodes[x].store.refused, [first, first]);
    assert!(g.nodes[x].store.written_over.is_empty());
    assert_eq!(g.nodes[x].store.truncated, [first - 1]);
    assert_eq!(g.nodes[x].store.batches, g.nodes[q].store.batches);
    assert_eq!(g.replica(x).counters().anomalies, 0);
}

#[test]
fn a_batch_that_cannot_be_read_past_the_end_of_the_log_followed_is_cut_when_that_log_is_taken() {
    let mut g = Group::new(3, 49);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let x = g.primary().unwrap();
    let first = g.replica(x).head().0 + 1;
    // The primary, cut off, takes a batch that reaches no one, its store
    // writes it, and it stops. The others choose a view and take nothing
    // more: their log ends before the batch.
    g.isolate(x, true);
    g.submit(x, &[b"alone"]).unwrap();
    g.exchange();
    g.crash(x);
    assert!(g.nodes[x].store.batches.contains_key(&first));
    let others: Vec<usize> = (0..3).filter(|&i| i != x).collect();
    assert!(
        g.run_until(10_000, |g| g.settled_among(&others)),
        "the others choose a view"
    );
    let q = g.primary().unwrap();
    assert_eq!(g.replica(q).head(), Lsn(first - 1));
    g.nodes[x].store.damage_header(first);
    g.isolate(x, false);
    g.start(x);
    assert_eq!(g.replica(x).faulty(), 1);
    assert!(g.run_until(10_000, |g| g.settled()), "the group settles");
    // The log of a view holds every batch committed before the view. One
    // that ends before the batch shows that no batch was committed there:
    // the batch is not in the log followed, which is to differ from it.
    // No batch of that log stands at the position to be written over the
    // batch, and none is asked for.
    assert_eq!(g.nodes[x].store.truncated, [first - 1]);
    assert!(g.nodes[x].store.written_over.is_empty());
    assert!(g.nodes[x].store.refused.is_empty());
    assert_eq!(g.nodes[x].store.batches, g.nodes[q].store.batches);
    assert_eq!(g.replica(x).counters().anomalies, 0);
}

/// Has each replica in `set` save a snapshot at `lsn`, tell its replica,
/// and release its log behind it, stepping the group until each has.
fn release_on(g: &mut Group, set: &[usize], lsn: u64) {
    for &i in set {
        g.nodes[i].store.save_snapshot(lsn, &[0x5a; 1000]);
        g.call(i, |r, _, _| r.snapshot_saved(Lsn(lsn)));
    }
    for _ in 0..100 {
        for &i in set {
            g.call(i, |r, now, out| r.release(now, Lsn(lsn), out));
        }
        g.step();
        if set.iter().all(|&i| g.replica(i).base() == Lsn(lsn)) {
            return;
        }
    }
    panic!("the replicas did not release up to {lsn}");
}

#[test]
fn a_batch_that_cannot_be_read_and_that_every_peer_has_released_gives_way_to_a_snapshot() {
    let Scene {
        mut g,
        p,
        y,
        z,
        first,
        ..
    } = a_committed_batch_one_backup_cannot_read(50);
    // The backup that never received the batch is heard again, and takes
    // it.
    g.isolate(z, false);
    assert!(
        g.run_until(10_000, |g| g.settled_among(&[p, z])),
        "the other backup takes the batch"
    );
    g.start(y);
    assert!(
        asks_for(&mut g, y, first),
        "the backup asks its primary for the batch"
    );
    g.recording = false;
    // The request is lost, and the backup is heard by no one while the two
    // others take more batches than a replica keeps at hand for its peers,
    // save a snapshot at the end of them and release their logs behind it.
    g.isolate(y, true);
    let isolated = g.now;
    let kept = 2 * g.config(p).pipeline + 64;
    g.commit_batches(kept + 1);
    assert!(g.run_until(2_000, |g| g.settled_among(&[p, z])));
    let end = g.replica(p).head();
    // What the two kept of their logs for the backup ends a hold timeout
    // after they last heard from it at the latest: four tries at the
    // back-off's cap of sixteen request timeouts, and at least an election
    // timeout. Once that has passed, they release their logs within the
    // steps `release_on` gives them.
    let config = g.config(p);
    let hold = (64 * config.request_timeout).max(config.election_timeout);
    g.run(((isolated + hold).saturating_sub(g.now) / MS) as usize);
    release_on(&mut g, &[p, z], end.0);
    g.isolate(y, false);
    // Whoever it asks next no longer holds the batch, and says where its
    // log starts now. The snapshot takes the place of the batch: its
    // positions are released, not cut.
    assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
    // The store carries out the release that follows the superblock.
    g.run(20);
    assert_eq!(g.nodes[y].installed, [end]);
    assert_eq!(g.replica(y).base(), end);
    assert!(
        g.nodes[y].store.truncated.is_empty(),
        "the log was cut: {:?}",
        g.nodes[y].store.truncated
    );
    assert!(g.nodes[y].store.written_over.is_empty());
    assert!(g.nodes[y].store.refused.is_empty());
    assert_eq!(g.nodes[y].store.released, [end.0]);
    assert!(!g.nodes[y].store.batches.contains_key(&first));
    assert_eq!(g.replica(y).counters().anomalies, 0);
}

#[test]
fn a_request_for_the_batch_of_a_view_that_is_over_does_not_hold_back_the_log_followed_next() {
    let mut g = Group::new(3, 51);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled()));
    let x = g.primary().unwrap();
    let first = g.replica(x).head().0 + 1;
    // The primary, cut off, takes a batch that reaches no one, its store
    // writes it, and it stops. The header of the batch is then destroyed.
    g.isolate(x, true);
    g.submit(x, &[b"alone"]).unwrap();
    g.exchange();
    g.crash(x);
    assert!(g.nodes[x].store.batches.contains_key(&first));
    g.nodes[x].store.damage_header(first);
    g.isolate(x, false);
    let others: Vec<usize> = (0..3).filter(|&i| i != x).collect();
    assert!(
        g.run_until(10_000, |g| g.settled_among(&others)),
        "the others choose a view"
    );
    // Their primary takes a batch at the same position that reaches only
    // the replica that starts now, and that its own store never writes.
    let q = g.primary().unwrap();
    let w = others[0] + others[1] - q;
    let view = g.replica(q).view();
    g.cut(q, w, true);
    g.nodes[q].store.paused = true;
    g.submit(q, &[b"lost"]).unwrap();
    g.start(x);
    assert!(
        asks_for(&mut g, x, first),
        "it asks its primary for the batch of the view"
    );
    g.recording = false;
    assert_eq!(g.replica(x).view(), view);
    // The primary stops before it answers, and the batch is lost with it.
    g.crash(q);
    g.nodes[q].store.paused = false;
    g.cut(q, w, false);
    // The two others, alone, choose the next view from a log that ends
    // before the position, and take another batch there.
    g.isolate(x, true);
    g.start(q);
    assert!(
        g.run_until(30_000, |g| g.settled_among(&others)),
        "the others choose the next view"
    );
    let q = g.primary().unwrap();
    assert!(g.replica(q).view() > view);
    assert_eq!(g.replica(q).head(), Lsn(first - 1), "the batch is lost");
    let last = g.submit(q, &[b"next"]).unwrap();
    assert_eq!(last, Lsn(first));
    assert!(g.run_until(2_000, |g| g.settled_among(&others)));
    // The request of the view that is over still stands, for a batch no
    // one holds. The log followed now is asked what stands there all the
    // same, shows another batch, and that one is written over the batch.
    g.isolate(x, false);
    assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
    assert_eq!(g.nodes[x].store.written_over, [first]);
    assert!(g.nodes[x].store.refused.is_empty());
    assert!(
        g.nodes[x].store.truncated.is_empty(),
        "the log was cut: {:?}",
        g.nodes[x].store.truncated
    );
    assert_eq!(g.nodes[x].store.batches, g.nodes[q].store.batches);
    assert_eq!(g.replica(x).counters().anomalies, 0);
}

#[test]
fn a_backup_that_asked_for_the_batch_is_given_it_while_no_view_is_chosen_and_votes_again() {
    let Scene {
        mut g,
        p,
        y,
        z,
        view,
        first,
        last,
        hash,
    } = a_committed_batch_one_backup_cannot_read(52);
    g.start(y);
    assert!(
        asks_for(&mut g, y, first),
        "the backup asks its primary for the batch"
    );
    g.recording = false;
    // The primary stops before it answers, and the two backups leave its
    // view. They choose none: one never held the batch, and the other
    // offers no log while it cannot read it.
    g.crash(p);
    g.isolate(z, false);
    assert!(
        g.run_until(10_000, |g| g.replica(y).view() > view),
        "the backups leave the view"
    );
    // The old primary starts again and the backup that never held the
    // batch is cut off: the two that are left are a quorum only if both
    // offer their logs. What the backup asked for it still asks for, of
    // every peer in turn, whatever view it is in. The old primary holds a
    // batch of that chain hash and gives it. Written over the batch that
    // cannot be read, it makes the backup's log one it can offer.
    g.isolate(z, true);
    g.start(p);
    assert!(
        g.run_until(30_000, |g| g.settled_among(&[p, y])),
        "the two choose a view"
    );
    assert!(g.replica(y).view() > view);
    assert_eq!(g.nodes[y].store.written_over, [first]);
    assert!(g.nodes[y].store.refused.is_empty());
    assert!(
        g.nodes[y].store.truncated.is_empty(),
        "the log was cut: {:?}",
        g.nodes[y].store.truncated
    );
    assert_eq!(g.replica(y).hash_at(last), Some(hash));
    assert_eq!(
        g.nodes[y].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
    assert_eq!(g.replica(y).counters().anomalies, 0);
}
