//! What a backup tells its primary it holds: its log as far as its own
//! store has answered every write, with every batch whole, and no further,
//! wherever the commit point stands; and that what a backup acknowledged
//! stops counting once it starts again without its log.

mod support;

use support::{Group, MS, Store};
use zero_rs_cluster::{Body, DiskOp, Role};

/// The position each acknowledgement that replica `i` sent while the group
/// recorded reported, in the order they were sent.
fn acknowledged(g: &Group, i: usize) -> Vec<u64> {
    g.sent
        .iter()
        .filter(|(from, ..)| *from as usize == i)
        .filter_map(|(_, _, m, _)| match m.body {
            Body::PrepareOk { head, .. } => Some(head),
            _ => None,
        })
        .collect()
}

#[test]
fn a_backup_acknowledges_a_batch_only_once_its_own_write_of_it_has_completed() {
    let mut g = Group::new(3, 41);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    let p = g.primary().unwrap();
    let slow = (p + 1) % 3;
    g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));

    // The store of one backup stops answering. The primary commits the next
    // batch with the other backup, and its heartbeats carry the new commit
    // point to the slow one.
    g.nodes[slow].store.paused = true;
    g.recording = true;
    let last = g.submit(p, &[b"held"]).unwrap().0;
    assert!(
        g.run_until(1_000, |g| g.replica(p).commit().0 >= last),
        "the primary commits with the other backup"
    );
    g.run(300);
    assert!(
        g.replica(slow).commit().0 >= last,
        "the slow backup knows the batch is committed"
    );
    let waiting = |g: &Group| {
        g.nodes[slow]
            .store
            .pending
            .iter()
            .any(|op| matches!(op, DiskOp::Append { first, .. } if *first == last))
    };
    assert!(waiting(&g), "its append is still with its store");
    let heads = acknowledged(&g, slow);
    assert!(!heads.is_empty(), "it answers the primary's heartbeats");
    assert!(
        heads.iter().all(|&head| head < last),
        "it acknowledged up to {:?} with its write of the batch at {last} outstanding",
        heads.iter().max()
    );

    // Once its store answers, it acknowledges the batch.
    g.nodes[slow].store.paused = false;
    assert!(
        g.run_until(1_000, |g| acknowledged(g, slow).iter().max() == Some(&last)),
        "it acknowledged up to {:?} once its store had answered",
        acknowledged(&g, slow).iter().max()
    );
}

#[test]
fn a_backup_does_not_acknowledge_a_damaged_batch_until_it_has_written_it_again() {
    let mut g = Group::new(3, 42);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let done = g.commit_batches(3);
    assert!(g.run_until(1_000, |g| g.settled()));
    let damaged = done[1].0.0;
    let head = done[2].0.0;

    // The backup starts again with its second batch damaged, and its store
    // holds every write it is given: the repair of that batch stays with it.
    g.crash(b);
    g.nodes[b].store.damage_body(damaged);
    g.nodes[b].store.paused = true;
    g.recording = true;
    g.start(b);
    let repairing = |g: &Group| {
        g.nodes[b]
            .store
            .pending
            .iter()
            .any(|op| matches!(op, DiskOp::Replace { first, .. } if *first == damaged))
    };
    assert!(
        g.run_until(2_000, repairing),
        "it asks a peer for the batch and writes it again"
    );
    g.run(300);
    assert!(
        g.replica(b).commit().0 >= head,
        "it knows the whole log is committed"
    );
    let heads = acknowledged(&g, b);
    assert!(!heads.is_empty(), "it answers the primary's heartbeats");
    assert!(
        heads.iter().all(|&h| h < damaged),
        "it acknowledged up to {:?} with its repair of the batch at {damaged} outstanding",
        heads.iter().max()
    );

    // Once the repair is on its disk, it acknowledges the whole log.
    g.nodes[b].store.paused = false;
    assert!(
        g.run_until(2_000, |g| acknowledged(g, b).iter().max() == Some(&head)),
        "it acknowledged up to {:?} once its repair was on its disk",
        acknowledged(&g, b).iter().max()
    );
}

#[test]
fn a_backup_that_starts_again_without_its_log_no_longer_counts_for_what_it_acknowledged_before() {
    let mut g = Group::new(3, 44);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(3);
    assert!(g.run_until(1_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let away = (p + 2) % 3;

    // The third replica is cut off and the primary's own store is slow: the
    // next batch is acknowledged by the backup alone.
    g.isolate(away, true);
    g.nodes[p].store.paused = true;
    g.recording = true;
    let last = g.submit(p, &[b"held"]).unwrap().0;
    for _ in 0..4 {
        g.exchange();
    }
    assert!(
        acknowledged(&g, b).contains(&last),
        "the backup acknowledged the batch"
    );
    assert!(
        g.replica(p).commit().0 < last,
        "the primary has not written it"
    );

    // The backup loses its disk and starts again, recovering; the primary
    // hears it, and then its own write completes.
    g.crash(b);
    g.nodes[b].store = Store::default();
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    g.exchange();
    g.nodes[p].store.paused = false;
    g.exchange();

    // One copy of the batch is not enough: it is committed only once another
    // replica holds it again.
    assert!(
        g.replica(p).commit().0 < last,
        "the primary committed {last}, which only it holds"
    );
    g.isolate(away, false);
    for _ in 0..20_000 {
        if g.replica(p).commit().0 >= last {
            break;
        }
        g.step();
    }
    assert!(g.replica(p).commit().0 >= last, "the batch is committed");
    let holds = |i: usize| g.nodes[i].store.batches.contains_key(&last);
    assert!(
        holds(b) || holds(away),
        "it is committed while only the primary holds it"
    );
}

#[test]
fn an_acknowledgement_sent_before_a_backup_lost_its_log_that_arrives_late_is_not_counted() {
    let mut g = Group::new(3, 45);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(3);
    assert!(g.run_until(1_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let away = (p + 2) % 3;

    g.isolate(away, true);
    g.nodes[p].store.paused = true;
    g.recording = true;
    let last = g.submit(p, &[b"held"]).unwrap().0;
    for _ in 0..4 {
        g.exchange();
    }
    let old = g
        .sent
        .iter()
        .find(|(from, to, m, _)| {
            *from as usize == b
                && *to as usize == p
                && matches!(m.body, Body::PrepareOk { head, .. } if head == last)
        })
        .map(|(_, _, m, _)| m.clone())
        .expect("the backup acknowledged the batch");
    assert!(
        g.replica(p).commit().0 < last,
        "the primary has not written it"
    );

    // The backup loses its disk and starts again; the primary hears it
    // recover. Then the acknowledgement it sent before reaches the primary
    // once more, late, as a network that holds a message back delivers it,
    // and the primary's own write completes.
    g.crash(b);
    g.nodes[b].store = Store::default();
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    g.exchange();
    g.call(p, |r, now, out| r.receive(now, old, out));
    g.nodes[p].store.paused = false;
    g.exchange();

    assert!(
        g.replica(p).commit().0 < last,
        "the primary committed {last}, which only it holds"
    );
    g.isolate(away, false);
    for _ in 0..20_000 {
        if g.replica(p).commit().0 >= last {
            break;
        }
        g.step();
    }
    assert!(g.replica(p).commit().0 >= last, "the batch is committed");
    let holds = |i: usize| g.nodes[i].store.batches.contains_key(&last);
    assert!(
        holds(b) || holds(away),
        "it is committed while only the primary holds it"
    );
}

#[test]
fn a_backup_that_lost_its_log_counts_again_within_one_heartbeat_of_holding_a_batch_again() {
    let mut g = Group::new(3, 46);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    g.commit_batches(3);
    assert!(g.run_until(1_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let away = (p + 2) % 3;

    // The third replica hears nothing from the primary, but can still
    // answer the backup's recovery; the primary's own store is slow.
    g.cut(p, away, true);
    g.nodes[p].store.paused = true;
    let last = g.submit(p, &[b"held"]).unwrap().0;
    for _ in 0..4 {
        g.exchange();
    }
    g.crash(b);
    g.nodes[b].store = Store::default();
    g.start(b);
    g.exchange();
    g.nodes[p].store.paused = false;
    g.exchange();
    assert!(
        g.replica(p).commit().0 < last,
        "nothing counts for the backup"
    );

    // The backup recovers and writes the batch again. Its acknowledgement
    // counts once it carries a heartbeat round sent after its recovery
    // began: the cost of not counting what it sent before is one heartbeat
    // at most.
    let beat = g.config(p).heartbeat;
    let mut held_at = None;
    for _ in 0..20_000 {
        if g.replica(p).commit().0 >= last {
            break;
        }
        if held_at.is_none() && g.nodes[b].store.batches.contains_key(&last) {
            held_at = Some(g.now);
        }
        g.step();
    }
    assert!(g.replica(p).commit().0 >= last, "the batch is committed");
    let held_at = held_at.expect("the backup held the batch again first");
    assert!(
        g.now <= held_at + beat + 5 * MS,
        "committed {} ms after the backup held the batch again, a heartbeat is {} ms",
        (g.now - held_at) / MS,
        beat / MS
    );
}
