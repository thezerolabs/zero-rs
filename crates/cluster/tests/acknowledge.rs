//! What a backup tells its primary it holds: its log as far as its own
//! store has answered every write, with every batch whole, and no further,
//! wherever the commit point stands.

mod support;

use support::Group;
use zero_rs_cluster::{Body, DiskOp};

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
