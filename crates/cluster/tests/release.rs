//! Releasing the log behind snapshots, and the snapshots sent to replicas
//! that need what their peers released: one that was away, one that lost
//! its disk, one with a damaged batch its peers released, and transfers cut
//! short by damaged chunks and by a store that refuses what it was sent.
//! Also where the log of a replica that cannot trust its superblock, or
//! that is still recovering, starts; that a primary takes no snapshot past
//! its commit point, and commits up to its standby's own; and what the
//! install of a snapshot keeps of the batches after its base that lost
//! their headers.

mod support;

use bytes::Bytes;
use support::{CLUSTER, Group, MS, Store};
use zero_rs_cluster::{Body, Config, DiskOp, Message, Role};
use zr_core::{Lsn, Records};
use zr_wal::SuperblockState;
use zr_wal::batch::{check_batch, encode_batch};

/// Small chunks, windows and release steps, so that a snapshot takes many
/// chunks and windows, and a release several steps.
fn small(c: &mut Config) {
    c.snapshot_chunk = 64;
    c.snapshot_window = 2;
    c.release_step = 3;
}

/// The snapshot a standby would save at `lsn`: long enough to take several
/// chunks, and different at every position.
fn state_at(lsn: u64) -> Vec<u8> {
    (0..1000u64)
        .map(|k| (k ^ lsn.wrapping_mul(31)) as u8)
        .collect()
}

/// Has every replica that is up save a snapshot at `lsn`, tell its replica,
/// and release its log behind it, stepping the group until each has
/// released as far as it can.
fn release_behind(g: &mut Group, lsn: u64) {
    let all: Vec<usize> = (0..g.nodes.len()).collect();
    release_on(g, &all, lsn);
}

/// The same, for the replicas in `set` only.
fn release_on(g: &mut Group, set: &[usize], lsn: u64) {
    for &i in set {
        if g.nodes[i].replica.is_some() {
            g.nodes[i].store.save_snapshot(lsn, &state_at(lsn));
            g.call(i, |r, _, _| r.snapshot_saved(Lsn(lsn)));
        }
    }
    for _ in 0..100 {
        for &i in set {
            g.call(i, |r, now, out| r.release(now, Lsn(lsn), out));
        }
        g.step();
        let done = |i: &usize| {
            g.nodes[*i]
                .replica
                .as_ref()
                .is_none_or(|r| r.base() == Lsn(lsn.min(r.commit().0)))
        };
        if set.iter().all(done) {
            return;
        }
    }
    panic!("the replicas did not release up to {lsn}");
}

/// The replica that sent the chunks of snapshots, while recording.
fn snapshot_sources(g: &Group) -> Vec<u16> {
    let mut from: Vec<u16> = g
        .sent
        .iter()
        .filter(
            |(_, _, m, _)| matches!(&m.body, Body::InstallSnap { chunk, .. } if !chunk.is_empty()),
        )
        .map(|(from, _, _, _)| *from)
        .collect();
    from.sort_unstable();
    from.dedup();
    from
}

#[test]
fn a_replica_releases_behind_its_snapshot_in_bounded_steps_writing_its_superblock_first() {
    let mut g = Group::tuned(3, 41, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(10);
    let p = g.primary().unwrap();
    g.nodes[p].store.save_snapshot(8, &state_at(8));
    g.call(p, |r, _, _| r.snapshot_saved(Lsn(8)));
    let before = g.nodes[p].store.pending.len();
    g.call(p, |r, now, out| r.release(now, Lsn(8), out));
    // One step of three batches, and the superblock that says the log now
    // starts after them is written before their files go.
    assert_eq!(g.replica(p).base(), Lsn(3));
    let pending: Vec<&DiskOp> = g.nodes[p].store.pending.iter().skip(before).collect();
    let superblock = pending
        .iter()
        .position(|op| op.superblock_state().is_some_and(|s| s.base == Lsn(3)))
        .expect("a superblock with the new start");
    let release = pending
        .iter()
        .position(|op| matches!(op, DiskOp::Release { upto: 3 }))
        .expect("the release of the files");
    assert!(superblock < release);
    // One release at a time.
    g.call(p, |r, now, out| r.release(now, Lsn(8), out));
    assert_eq!(g.replica(p).base(), Lsn(3));
    g.step();
    assert_eq!(g.nodes[p].store.released, vec![3]);
    assert_eq!(g.nodes[p].store.batches.keys().next(), Some(&4));
    for _ in 0..20 {
        g.call(p, |r, now, out| r.release(now, Lsn(8), out));
        g.step();
    }
    assert_eq!(g.nodes[p].store.released, vec![3, 6, 8]);
    assert_eq!(g.replica(p).base(), Lsn(8));
    assert_eq!(g.nodes[p].store.superblock.unwrap().base, Lsn(8));
    assert_eq!(
        g.nodes[p].store.superblock.unwrap().base_chain_hash,
        committed[7].1
    );
    // Never past the commit point, whatever the driver says.
    let last = g.submit(p, &[b"not yet committed"]).unwrap();
    for _ in 0..10 {
        g.call(p, |r, now, out| r.release(now, Lsn(1_000), out));
    }
    assert!(g.replica(p).base() <= g.replica(p).commit());
    assert!(g.run_until(1_000, |g| g.settled() && g.replica(p).commit() == last));
    // The group goes on, and agrees on what each log still holds.
    let more = g.commit_batches(3);
    assert!(g.run_until(1_000, |g| g.settled()));
    for &(lsn, hash) in committed.iter().skip(8).chain(&more) {
        for (_, r) in g.up().filter(|(_, r)| lsn >= r.base()) {
            assert_eq!(r.hash_at(lsn), Some(hash));
        }
    }
}

#[test]
fn a_backup_away_while_its_peers_released_rejoins_through_a_snapshot() {
    let mut g = Group::tuned(3, 42, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.commit_batches(2);
    g.crash(b);
    let committed = g.commit_batches(10);
    release_behind(&mut g, 10);
    assert!(g.up().all(|(_, r)| r.base() == Lsn(10)));
    g.recording = true;
    g.start(b);
    assert!(g.run_until(5_000, |g| {
        g.replica(b).receiving() && !snapshot_sources(g).is_empty()
    }));
    // The peer that sends it keeps its log while it does.
    let source = snapshot_sources(&g)[0] as usize;
    g.nodes[source].store.save_snapshot(12, &state_at(12));
    g.call(source, |r, _, _| r.snapshot_saved(Lsn(12)));
    g.call(source, |r, now, out| r.release(now, Lsn(12), out));
    assert_eq!(g.replica(source).base(), Lsn(10));
    assert!(g.run_until(20_000, |g| g.settled()));
    assert_eq!(g.nodes[b].installed, vec![Lsn(10)]);
    assert_eq!(g.replica(b).base(), Lsn(10));
    assert_eq!(g.replica(b).counters().installed, 1);
    assert_eq!(
        g.nodes[b].store.snapshots.get(&10),
        Some(&Bytes::from(state_at(10)))
    );
    assert_eq!(g.nodes[b].store.superblock.unwrap().base, Lsn(10));
    for &(lsn, hash) in committed.iter().filter(|(lsn, _)| lsn.0 >= 10) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    // 1000 bytes, 64 at a time.
    let sent: u64 = g.up().map(|(_, r)| r.counters().chunks_sent).sum();
    assert!(sent >= 16, "{sent} chunks sent");
    // Once the transfer is long over, the sender releases again.
    g.run(1_000);
    for _ in 0..10 {
        g.call(source, |r, now, out| r.release(now, Lsn(12), out));
        g.step();
    }
    assert_eq!(g.replica(source).base(), Lsn(12));
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    for &(lsn, hash) in &more {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_replica_that_lost_its_disk_rejoins_through_a_snapshot() {
    let mut g = Group::tuned(3, 43, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(6);
    release_behind(&mut g, 5);
    let committed = g.commit_batches(3);
    let p = g.primary().unwrap();
    let b = (p + 2) % 3;
    g.crash(b);
    g.nodes[b].store = Store::default();
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    assert!(g.run_until(20_000, |g| g.settled()));
    assert_eq!(g.nodes[b].installed, vec![Lsn(5)]);
    assert_eq!(g.replica(b).base(), Lsn(5));
    assert_eq!(
        g.nodes[b].store.snapshots.get(&5),
        Some(&Bytes::from(state_at(5)))
    );
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    // Once it follows the primary, its superblock says where its log
    // starts.
    g.run(5);
    assert_eq!(g.nodes[b].store.superblock.unwrap().base, Lsn(5));
    // It takes part again: the group survives the loss of another replica.
    let other = (b + 1) % 3;
    g.crash(other);
    let rest: Vec<usize> = (0..3).filter(|&i| i != other).collect();
    assert!(g.run_until(20_000, |g| g.settled_among(&rest)));
    let more = g.commit_batches(2);
    for &(lsn, hash) in &more {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

/// Small release steps, logs of ten batches at most, and one batch fetched
/// at a time.
fn tight(c: &mut Config) {
    small(c);
    c.max_batches = 10;
    c.fetch_window = 1;
}

/// The number of batches in replica `i`'s log, one record each.
fn held(g: &Group, i: usize) -> u64 {
    g.replica(i).head().0 - g.replica(i).base().0
}

/// Commits batches until the primary's log is full.
fn fill(g: &mut Group) {
    let p = g.primary().unwrap();
    let room = g.config(p).max_batches as u64 - held(g, p);
    g.commit_batches(room as usize);
}

#[test]
fn a_recovering_replica_whose_log_fills_before_it_has_followed_its_primary_releases_it_and_catches_up()
 {
    let mut g = Group::tuned(3, 49, tight);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (b, c) = ((p + 1) % 3, (p + 2) % 3);
    // A backup loses its disk, and is kept away while the group commits.
    g.crash(b);
    g.nodes[b].store = Store::default();
    g.start(b);
    g.isolate(b, true);
    let start = g.replica(p).head().0;
    g.commit_batches(4);
    // It follows its primary for two batches, then hears from it no more.
    g.isolate(b, false);
    assert!(g.run_until(1_000, |g| g.replica(b).head().0 >= start + 2));
    g.cut(p, b, true);
    let kept = g.replica(b).head().0;
    assert!(!g.replica(b).settled());
    assert_eq!(g.replica(b).base(), Lsn(0));
    // Its peers fill their logs, release them up to where its log ends,
    // and fill them again.
    fill(&mut g);
    release_on(&mut g, &[p, c], kept);
    fill(&mut g);
    let head = g.replica(p).head();
    assert_eq!(head.0, kept + 10);
    // Back with its primary, it takes what it can of the rest, and its log
    // is full before it has all of it.
    g.cut(p, b, false);
    g.run(1_000);
    assert_eq!(held(&g, b), 10, "its log is full");
    assert_eq!(g.replica(b).head(), Lsn(10));
    assert!(!g.replica(b).settled());
    // Behind its standby's snapshot, it releases its log as any replica
    // does, under a superblock marked as recovering, which says only where
    // its log starts: it has not followed a primary yet.
    let at = g.replica(b).commit().0;
    assert_eq!(at, 10);
    g.nodes[b].store.save_snapshot(at, &state_at(at));
    g.call(b, |r, _, _| r.snapshot_saved(Lsn(at)));
    let before = g.nodes[b].store.pending.len();
    g.call(b, |r, now, out| r.release(now, Lsn(at), out));
    assert_eq!(g.replica(b).base(), Lsn(3));
    let pending: Vec<&DiskOp> = g.nodes[b].store.pending.iter().skip(before).collect();
    let superblock = pending
        .iter()
        .position(|op| {
            op.superblock_state()
                .is_some_and(|s| s.recovering && s.base == Lsn(3))
        })
        .expect("a superblock marked as recovering with the new start");
    let release = pending
        .iter()
        .position(|op| matches!(op, DiskOp::Release { upto: 3 }))
        .expect("the release of the files");
    assert!(superblock < release);
    release_on(&mut g, &[b], at);
    // With room in its log, it takes the rest, and takes part again.
    assert!(g.run_until(5_000, |g| g.settled()));
    assert_eq!(g.replica(b).head(), head);
    for lsn in at + 1..=head.0 {
        assert_eq!(
            g.replica(b).hash_at(Lsn(lsn)),
            g.replica(p).hash_at(Lsn(lsn))
        );
    }
    let sb = g.nodes[b].store.superblock.unwrap();
    assert!(!sb.recovering);
    assert_eq!(sb.base, Lsn(at));
    assert_eq!(sb.view, g.replica(b).view());
    // The group goes on with it and without another replica.
    release_on(&mut g, &[p, b, c], head.0);
    g.crash(c);
    assert!(g.run_until(20_000, |g| g.settled_among(&[p, b])));
    let more = g.commit_batches(2);
    for &(lsn, hash) in &more {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_damaged_batch_its_peers_released_is_replaced_by_their_snapshot_not_lost() {
    let mut g = Group::tuned(3, 44, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(8);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.crash(b);
    release_behind(&mut g, 6);
    // The batches its peers keep for a while after they prepare them go
    // with a restart: what they released, only their snapshots hold. Their
    // standbys tell them of those snapshots once they start.
    for i in (0..3).filter(|&i| i != b) {
        g.crash(i);
        g.start(i);
        g.call(i, |r, _, _| r.snapshot_saved(Lsn(6)));
    }
    g.nodes[b].store.damage_body(4);
    g.start(b);
    assert_eq!(g.replica(b).faulty(), 1);
    assert!(g.run_until(20_000, |g| g.settled()));
    assert_eq!(g.replica(b).faulty(), 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(6)]);
    assert!(g.replica(b).base() >= Lsn(6));
    for &(lsn, hash) in committed.iter().filter(|(lsn, _)| lsn.0 >= 6) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    g.run(5);
    assert!(!g.nodes[b].store.batches.contains_key(&4));
}

#[test]
fn a_transfer_drops_damaged_chunks_and_asks_for_them_again() {
    let mut g = Group::tuned(3, 45, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 2) % 3;
    g.crash(b);
    let committed = g.commit_batches(9);
    release_behind(&mut g, 8);
    g.damage_chunks = 3;
    g.start(b);
    assert!(g.run_until(20_000, |g| g.settled()));
    assert_eq!(g.damage_chunks, 0);
    assert!(g.replica(b).counters().chunks_dropped >= 3);
    assert_eq!(g.nodes[b].installed, vec![Lsn(8)]);
    assert_eq!(
        g.nodes[b].store.snapshots.get(&8),
        Some(&Bytes::from(state_at(8)))
    );
    for &(lsn, hash) in committed.iter().filter(|(lsn, _)| lsn.0 >= 8) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_snapshot_the_store_refuses_at_its_install_is_asked_for_again() {
    let mut g = Group::tuned(3, 46, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.crash(b);
    let committed = g.commit_batches(7);
    release_behind(&mut g, 7);
    g.nodes[b].store.refuse_install = true;
    g.start(b);
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(!g.nodes[b].store.refuse_install, "an install was refused");
    assert!(g.replica(b).counters().transfers_restarted >= 1);
    assert_eq!(g.nodes[b].installed, vec![Lsn(7)]);
    assert_eq!(
        g.nodes[b].store.snapshots.get(&7),
        Some(&Bytes::from(state_at(7)))
    );
    for &(lsn, hash) in &committed {
        if lsn.0 >= 7 {
            assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
        }
    }
}

#[test]
fn a_replica_that_cannot_trust_its_superblock_keeps_its_log_from_where_its_files_follow_on() {
    let mut g = Group::tuned(3, 47, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(8);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let stray = g.nodes[b].store.batches[&2].clone();
    release_behind(&mut g, 5);
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    g.crash(b);
    // Its log starts at 6, and a crash cut its release short: the file of
    // batch 2 came back. Nothing but the superblock said where it starts.
    assert_eq!(g.nodes[b].store.batches.keys().next(), Some(&6));
    g.nodes[b].store.batches.insert(2, stray);
    g.nodes[b].store.superblock = None;
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    // It keeps every batch after the gap, each of which it acknowledged,
    // and the stray file goes once a superblock marked as recovering says
    // where the log starts.
    assert_eq!(g.replica(b).base(), Lsn(5));
    assert_eq!(g.replica(b).head(), more[1].0);
    let given: Vec<&DiskOp> = g.nodes[b].store.pending.iter().collect();
    assert!(
        given.len() >= 2
            && given[0].superblock_state().is_some_and(|sb| {
                sb.recovering && sb.base == Lsn(5) && sb.base_chain_hash == committed[4].1
            })
            && matches!(given[1], DiskOp::Release { upto: 5 })
    );
    g.step();
    assert!(!g.nodes[b].store.batches.contains_key(&2));
    assert!(g.nodes[b].store.truncated.is_empty());
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].installed.is_empty(), "it needed no snapshot");
    assert!(!g.nodes[b].store.superblock.unwrap().recovering);
    for &(lsn, hash) in committed.iter().skip(5).chain(&more) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_replica_that_cannot_trust_its_superblock_leaves_out_files_its_log_does_not_chain_onto() {
    let mut g = Group::tuned(3, 49, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(8);
    release_behind(&mut g, 5);
    let p = g.primary().unwrap();
    let b = (p + 2) % 3;
    g.crash(b);
    // A batch at 5 that the log after it does not chain onto, as one left
    // by a crash from a log that a snapshot from a peer replaced would be.
    let mut records = Records::new();
    records.push(b"of another log");
    let mut frame = Vec::new();
    encode_batch(&mut frame, Lsn(5), 1, 99, &records);
    g.nodes[b].store.batches.insert(5, Bytes::from(frame));
    g.nodes[b].store.superblock = None;
    g.start(b);
    assert_eq!(g.replica(b).base(), Lsn(5));
    assert_eq!(g.replica(b).hash_at(Lsn(5)), Some(committed[4].1));
    g.step();
    assert!(!g.nodes[b].store.batches.contains_key(&5));
    assert!(g.run_until(20_000, |g| g.settled()));
    for &(lsn, hash) in committed.iter().skip(5) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_replica_that_took_a_snapshot_before_it_followed_a_primary_starts_again_where_it_left_off() {
    let mut g = Group::tuned(3, 51, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(6);
    release_behind(&mut g, 5);
    let committed = g.commit_batches(3);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.crash(b);
    g.nodes[b].store = Store::default();
    g.start(b);
    assert!(g.run_until(20_000, |g| !g.nodes[b].installed.is_empty()));
    g.step();
    // It does not follow the primary yet: its superblock says where its
    // log starts, and nothing it could take for views it vouches for.
    let sb = g.nodes[b].store.superblock.expect("a superblock");
    assert!(sb.recovering);
    assert_eq!((sb.base, sb.view, sb.voted_view), (Lsn(5), 0, 0));
    g.crash(b);
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    assert_eq!(g.replica(b).base(), Lsn(5));
    assert!(g.run_until(20_000, |g| g.settled()));
    assert_eq!(g.nodes[b].installed, vec![Lsn(5)], "it needed no other");
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    assert!(!g.nodes[b].store.superblock.unwrap().recovering);
}

#[test]
fn a_recovering_replica_whose_first_batch_lost_its_header_starts_where_its_superblock_says() {
    let mut g = Group::tuned(3, 53, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(8);
    release_behind(&mut g, 5);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.crash(b);
    // What a replica that took the snapshot at 5 from a peer and appended
    // after it, before it followed a primary, would find: the batch after
    // the base lost its header, which no other batch says the start of.
    let hash = committed[4].1;
    g.nodes[b].store.superblock = Some(SuperblockState {
        cluster_id: CLUSTER,
        commit_lsn: Lsn(5),
        commit_chain_hash: hash,
        base: Lsn(5),
        base_chain_hash: hash,
        recovering: true,
        ..SuperblockState::default()
    });
    g.nodes[b].store.damage_header(6);
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    // Its standby's snapshot at 5 is where the log follows on from.
    assert_eq!(g.replica(b).base(), Lsn(5));
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].installed.is_empty(), "it needed no snapshot");
    for &(lsn, hash) in committed.iter().skip(5) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    assert!(g.batches(b).iter().all(|s| s.intact));
}

#[test]
fn a_replica_that_cannot_trust_its_superblock_keeps_a_first_batch_that_lost_its_header() {
    let mut g = Group::tuned(3, 57, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(8);
    release_behind(&mut g, 5);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.crash(b);
    // Its standby restores from the snapshot at 5, and the batch after it
    // lost its header: nothing on its disk says what that batch follows.
    g.nodes[b].store.superblock = None;
    g.nodes[b].store.damage_header(6);
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    assert_eq!(g.replica(b).base(), Lsn(5));
    assert_eq!(g.replica(b).hash_at(Lsn(5)), None);
    let first = g.batches(b)[0];
    assert_eq!((first.first, first.intact), (Lsn(6), false));
    assert_eq!(first.hash, Some(committed[5].1));
    // It writes no superblock while it does not know what to write in it.
    assert!(!g.nodes[b].store.pending.iter().any(|op| {
        matches!(
            op,
            DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _) | DiskOp::Release { .. }
        )
    }));
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].installed.is_empty(), "it needed no snapshot");
    assert_eq!(g.replica(b).hash_at(Lsn(5)), Some(committed[4].1));
    assert!(g.batches(b).iter().all(|s| s.intact));
    for &(lsn, hash) in committed.iter().skip(5) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    let sb = g.nodes[b].store.superblock.expect("a superblock");
    assert_eq!(
        (sb.base, sb.base_chain_hash, sb.recovering),
        (Lsn(5), committed[4].1, false)
    );
}

#[test]
fn a_first_batch_that_lost_its_header_and_that_the_peers_released_is_replaced_by_their_snapshot() {
    let mut g = Group::tuned(3, 59, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(9);
    release_behind(&mut g, 5);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.crash(b);
    release_behind(&mut g, 8);
    // The peers restart, so that only their snapshots hold what they
    // released.
    for i in (0..3).filter(|&i| i != b) {
        g.crash(i);
        g.start(i);
        g.call(i, |r, _, _| r.snapshot_saved(Lsn(8)));
    }
    g.nodes[b].store.superblock = None;
    g.nodes[b].store.damage_header(6);
    g.start(b);
    assert_eq!(g.replica(b).base(), Lsn(5));
    assert_eq!(g.replica(b).hash_at(Lsn(5)), None);
    assert!(g.run_until(20_000, |g| g.settled()));
    assert_eq!(g.nodes[b].installed, vec![Lsn(8)]);
    assert_eq!(g.replica(b).base(), Lsn(8));
    for &(lsn, hash) in committed.iter().skip(7) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    let sb = g.nodes[b].store.superblock.expect("a superblock");
    assert_eq!(
        (sb.base, sb.base_chain_hash, sb.recovering),
        (Lsn(8), committed[7].1, false)
    );
}

#[test]
fn a_primary_cut_off_from_a_later_view_takes_no_snapshot_past_its_commit_point() {
    let mut g = Group::tuned(3, 61, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(4);
    let old = g.primary().unwrap();
    let before = g.replica(old).commit();
    g.isolate(old, true);
    // A write the old primary takes alone, which it can never commit.
    let alone = g.submit(old, &[b"never committed"]).unwrap();
    let alone_hash = g.replica(old).hash_at(alone).unwrap();
    let rest: Vec<usize> = (0..3).filter(|&i| i != old).collect();
    assert!(g.run_until(20_000, |g| g.settled_among(&rest)));
    let new = g.primary().unwrap();
    assert_ne!(new, old);
    let committed = g.commit_batches(6);
    release_on(&mut g, &rest, 8);
    // The old primary finds its write damaged, and hears from the backup of
    // the later view only, which released past it.
    g.nodes[old].store.damage_body(alone.0);
    g.call(old, |r, _, out| r.suspect(alone, out));
    let other = rest.iter().copied().find(|&i| i != new).unwrap();
    g.recording = true;
    g.cut(old, other, false);
    let mut led = 0;
    for _ in 0..3_000 {
        g.step();
        if g.replica(old).role() != Role::Primary {
            break;
        }
        led += 1;
        assert!(
            g.nodes[old].installed.is_empty(),
            "a primary took a snapshot"
        );
        assert_eq!(g.replica(old).commit(), before);
        assert_eq!(g.replica(old).hash_at(alone), Some(alone_hash));
    }
    assert!(led > 0);
    let released = g.sent.iter().any(|(from, to, m, _)| {
        (*from as usize, *to as usize) == (other, old)
            && matches!(
                m.body,
                Body::Repair {
                    frame: None,
                    base: 8,
                    ..
                }
            )
    });
    assert!(released, "the backup said it released the batch");
    // Once it hears from the later view, it takes the snapshot as any
    // other replica would, and its write is gone.
    g.isolate(old, false);
    assert!(g.run_until(30_000, |g| g.settled()));
    assert_eq!(g.nodes[old].installed, vec![Lsn(8)]);
    for &(lsn, hash) in committed.iter().filter(|(lsn, _)| lsn.0 >= 8) {
        assert_eq!(g.replica(old).hash_at(lsn), Some(hash));
    }
    assert!(g.replica(old).hash_at(alone).is_none());
}

#[test]
fn a_primary_whose_superblock_lags_its_standbys_snapshot_commits_up_to_it_and_sends_it() {
    let mut g = Group::tuned(3, 63, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(2);
    let a = g.primary().unwrap();
    let (b, c) = ((a + 1) % 3, (a + 2) % 3);
    g.crash(c);
    g.commit_batches(8);
    release_on(&mut g, &[a, b], 8);
    let committed = g.commit_batches(4);
    // The standby saves a snapshot at 14, and the superblock still says
    // the commit point is 10: it is written every so many batches.
    g.nodes[a].store.save_snapshot(14, &state_at(14));
    g.call(a, |r, _, _| r.snapshot_saved(Lsn(14)));
    let sb = g.nodes[a].store.superblock.unwrap();
    assert_eq!((sb.base, sb.commit_lsn), (Lsn(8), Lsn(10)));
    // Only `a` holds what was committed after 2, and it holds no snapshot
    // at or below the commit point it starts again with.
    g.crash(b);
    g.nodes[b].store = Store::default();
    g.crash(a);
    g.start(a);
    assert_eq!(
        (g.replica(a).base(), g.replica(a).commit()),
        (Lsn(8), Lsn(10))
    );
    g.call(a, |r, _, _| r.snapshot_saved(Lsn(14)));
    g.start(b);
    g.start(c);
    g.recording = true;
    assert!(g.run_until(30_000, |g| g.settled()));
    assert_eq!(g.nodes[c].installed, vec![Lsn(14)]);
    assert_eq!(g.nodes[b].installed, vec![Lsn(14)]);
    assert_eq!(snapshot_sources(&g), vec![a as u16]);
    assert!(g.replica(a).commit() >= Lsn(14));
    for i in [b, c] {
        assert_eq!(g.replica(i).hash_at(Lsn(14)), Some(committed[3].1));
    }
    let more = g.commit_batches(2);
    for (_, r) in g.up() {
        for &(lsn, hash) in &more {
            assert_eq!(r.hash_at(lsn), Some(hash));
        }
    }
}

#[test]
fn a_new_primary_whose_peers_released_what_it_lacks_takes_a_snapshot_to_lead() {
    let mut g = Group::tuned(3, 48, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let old = g.primary().unwrap();
    let away = (old + 1) % 3;
    let third = (old + 2) % 3;
    g.commit_batches(2);
    g.crash(away);
    let committed = g.commit_batches(8);
    release_behind(&mut g, 9);
    // The old primary fails, and the replica that was away comes back: the
    // view change must take the third replica's log, which starts after
    // what the one that was away holds.
    g.crash(old);
    g.start(away);
    let rest = [away, third];
    assert!(g.run_until(30_000, |g| g.settled_among(&rest)));
    assert_eq!(g.nodes[away].installed, vec![Lsn(9)]);
    for &(lsn, hash) in committed.iter().filter(|(lsn, _)| lsn.0 >= 9) {
        assert_eq!(g.replica(away).hash_at(lsn), Some(hash));
        assert_eq!(g.replica(third).hash_at(lsn), Some(hash));
    }
    let more = g.commit_batches(2);
    for &(lsn, hash) in &more {
        assert_eq!(g.replica(away).hash_at(lsn), Some(hash));
    }
}

/// Small transfers, and the commit point written to the superblock at each
/// commit.
fn small_every(c: &mut Config) {
    small(c);
    c.commit_every = 1;
}

/// A settled group of three with a batch of one record committed at each
/// of the positions 1 to 8, and a backup stopped with the headers of the
/// batches that start at `lost` unreadable on its disk. Its store reports
/// neighbouring batches that lost their headers as one when `runs` is set,
/// and each by itself, as the store of today does, when not. Returns the
/// group, the backup, and the positions and chain hashes committed.
fn lost_headers(seed: u64, lost: &[u64], runs: bool) -> (Group, usize, Vec<(Lsn, u64)>) {
    let mut g = Group::tuned(3, seed, small_every);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(8);
    assert_eq!((committed[0].0, committed[7].0), (Lsn(1), Lsn(8)));
    assert!(g.run_until(1_000, |g| g.settled()));
    g.run(20);
    let b = (g.primary().unwrap() + 1) % 3;
    g.crash(b);
    assert_eq!(g.nodes[b].store.superblock.unwrap().commit_lsn, Lsn(8));
    for &first in lost {
        g.nodes[b].store.damage_header(first);
    }
    g.nodes[b].store.runs_as_one = runs;
    (g, b, committed)
}

/// Has the replicas other than `b` release their logs up to `lsn` and
/// start again, so that only their snapshots hold what they released, and
/// waits for them to settle. Returns them.
fn peers_release(g: &mut Group, b: usize, lsn: u64) -> Vec<usize> {
    let peers: Vec<usize> = (0..3).filter(|&i| i != b).collect();
    release_on(g, &peers, lsn);
    for &i in &peers {
        g.crash(i);
        g.start(i);
        g.call(i, |r, _, _| r.snapshot_saved(Lsn(lsn)));
    }
    assert!(g.run_until(20_000, |g| g.settled_among(&peers)));
    peers
}

#[test]
fn a_run_without_headers_its_peers_released_up_to_a_position_inside_takes_no_snapshot_it_would_refuse_and_takes_theirs_once_it_is_cut_there()
 {
    // The batches at 4 and 5 lost their headers, and the store reports them
    // as one batch over 4 and 5; the peers released up to 4, and release no
    // further.
    let (mut g, b, committed) = lost_headers(65, &[4, 5], true);
    peers_release(&mut g, b, 4);
    g.start(b);
    let run = g.replica(b).batch_holding(Lsn(4)).unwrap();
    assert_eq!((run.first, run.last, run.intact), (Lsn(4), Lsn(5), false));
    assert_eq!(g.replica(b).hash_at(Lsn(4)), None);

    // A snapshot at 4 would leave committed batches after it that this log
    // cannot show to follow it, and would be refused: it is not asked for.
    // A peer's log starts at 4 with its chain hash there, and its header
    // of the batch at 5 links that chain hash to the one this log knows at
    // 5: a batch ends at 4. The run is cut there, and the peers' snapshot
    // at 4 takes the place of the part up to 4.
    g.recording = true;
    assert!(
        g.run_until(20_000, |g| g.settled()),
        "the group settles: {} faulty",
        g.replica(b).faulty()
    );
    g.recording = false;
    assert_eq!(
        g.replica(b).counters().anomalies,
        0,
        "it took a snapshot it could not install"
    );
    assert_eq!(g.replica(b).counters().transfers_restarted, 0);
    assert!(g.replica(b).counters().probed > 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(4)]);
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    for &(lsn, hash) in committed.iter().skip(3).chain(&more) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_position_a_peer_names_inside_a_run_without_headers_is_taken_only_once_its_headers_lead_to_the_chain_hash_known_at_the_run_end()
 {
    let (mut g, b, committed) = lost_headers(73, &[4, 5], true);
    peers_release(&mut g, b, 4);
    g.start(b);
    g.recording = true;

    // Its requests for headers, in the order sent: to whom, and after what.
    let requests = |g: &Group| -> Vec<(usize, u64)> {
        g.sent
            .iter()
            .filter_map(|(from, to, m, _)| match m.body {
                Body::HeadersRequest { after } if *from as usize == b => {
                    Some((*to as usize, after))
                }
                _ => None,
            })
            .collect()
    };
    // Its sync asks after 3 first, below the run; once the primary's answer
    // took it above the run, the request after 3 is the probe's. Wait for
    // that one, and take the peer it went to.
    let probed = |g: &Group| {
        let sent = requests(g);
        let above = sent.iter().position(|&(_, after)| after > 3)?;
        sent[above..]
            .iter()
            .find(|&&(_, after)| after == 3)
            .map(|&(to, _)| to)
    };
    assert!(
        g.run_until(2_000, |g| probed(g).is_some()),
        "it asks a peer"
    );
    let q = probed(&g).unwrap();
    g.sent.clear();
    let asked = |g: &Group, after: u64| requests(g).contains(&(q, after));

    // The peer says its log starts at 4 with a chain hash there that is not
    // the committed one, and then hands headers that follow that chain
    // hash: the last does not end with the chain hash this log knows at 5.
    let view = g.replica(b).view();
    let (h4, h5) = (committed[3].1, committed[4].1);
    let false_hash = h4 ^ 1;
    let mut header = check_batch(&g.nodes[q].store.batches[&5]).unwrap();
    assert_eq!((header.parent, header.hash()), (h4, h5));
    header.parent = false_hash;
    let answer = |g: &mut Group, after: u64, after_hash: u64, headers| {
        let body = Body::Headers {
            normal: true,
            log_view: view,
            head: 8,
            head_hash: committed[7].1,
            after,
            after_hash,
            base: 4,
            base_hash: false_hash,
            headers,
        };
        g.call(b, |r, now, out| {
            let message = Message::new(CLUSTER, 0, q as u16, view, body);
            r.receive(now, message, out)
        });
    };
    answer(&mut g, 3, 0, vec![]);
    assert!(
        asked(&g, 4),
        "it asks for the headers after the peer's start"
    );
    answer(
        &mut g,
        4,
        false_hash,
        vec![zero_rs_cluster::MarkedHeader::plain(header)],
    );
    let run = g.replica(b).batch_holding(Lsn(4)).unwrap();
    assert_eq!((run.first, run.last), (Lsn(4), Lsn(5)), "nothing was cut");
    assert_eq!(g.replica(b).hash_at(Lsn(4)), None);
    assert_eq!(g.replica(b).counters().splits, 0);
    assert_eq!(g.replica(b).counters().probed, 0);
    assert_eq!(g.replica(b).counters().anomalies, 0);

    // The peers' own answers are taken: the run is cut at 4, and their
    // snapshot there takes the place of the part up to 4.
    g.recording = false;
    assert!(
        g.run_until(20_000, |g| g.settled()),
        "the group settles: {} faulty",
        g.replica(b).faulty()
    );
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(4)]);
    for &(lsn, hash) in committed.iter().skip(3) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_replica_whose_peers_released_into_a_higher_run_without_headers_cuts_that_run_where_their_logs_start_and_takes_their_snapshot()
 {
    // The batches at 2 and 3 lost their headers, and those at 6 and 7: the
    // store reports two runs, over 2 and 3 and over 6 and 7. The peers
    // released up to 6, inside the higher run, and release no further.
    let (mut g, b, committed) = lost_headers(77, &[2, 3, 6, 7], true);
    peers_release(&mut g, b, 6);
    g.start(b);
    let low = g.replica(b).batch_holding(Lsn(2)).unwrap();
    assert_eq!((low.first, low.last, low.intact), (Lsn(2), Lsn(3), false));
    let high = g.replica(b).batch_holding(Lsn(6)).unwrap();
    assert_eq!(
        (high.first, high.last, high.intact),
        (Lsn(6), Lsn(7), false)
    );
    assert_eq!(g.replica(b).hash_at(Lsn(6)), None);

    // No peer holds the batches of the lower run any more, and their
    // snapshot at 6 would be refused while the higher run is whole. A
    // peer's log starts at 6 with its chain hash there, and its header of
    // the batch at 7 links that chain hash to the one this log knows at 7:
    // a batch ends at 6. The higher run is cut there, and the peers'
    // snapshot at 6 takes the place of everything up to 6.
    g.recording = true;
    assert!(
        g.run_until(20_000, |g| g.settled()),
        "the group settles: {} faulty",
        g.replica(b).faulty()
    );
    g.recording = false;
    assert_eq!(
        g.replica(b).counters().anomalies,
        0,
        "it took a snapshot it could not install"
    );
    assert_eq!(g.replica(b).counters().transfers_restarted, 0);
    assert!(g.replica(b).counters().probed > 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(6)]);
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    for &(lsn, hash) in committed.iter().skip(5).chain(&more) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

/// The group of `lost_headers` with the batches at 4 and 5 without headers,
/// the body of the batch at 2 damaged as well, and the peers released up to
/// `released`. The backup is started. Returns the group, the backup, the
/// peers and the positions and chain hashes committed.
fn damaged_below_lost_headers(
    seed: u64,
    runs: bool,
    released: u64,
) -> (Group, usize, Vec<usize>, Vec<(Lsn, u64)>) {
    let (mut g, b, committed) = lost_headers(seed, &[4, 5], runs);
    g.nodes[b].store.damage_body(2);
    let peers = peers_release(&mut g, b, released);
    g.start(b);
    assert_eq!(g.replica(b).hash_at(Lsn(2)), Some(committed[1].1));
    assert_eq!(g.replica(b).hash_at(Lsn(4)), None);
    (g, b, peers, committed)
}

#[test]
fn a_damaged_batch_below_a_run_without_headers_takes_no_snapshot_from_peers_that_released_to_a_position_inside_the_run_until_the_run_is_cut_there()
 {
    let (mut g, b, _, committed) = damaged_below_lost_headers(69, true, 4);
    let run = g.replica(b).batch_holding(Lsn(4)).unwrap();
    assert_eq!((run.first, run.last, run.intact), (Lsn(4), Lsn(5), false));
    assert_eq!(g.replica(b).faulty(), 2);

    // The peers released the damaged batch at 2, and their log starts after
    // 4, inside the run. A snapshot from 2 on would take the batch's place,
    // and theirs is at 4: installed while the run is whole, it would leave
    // committed batches after it that this log cannot show to follow it, so
    // it is not asked for then. Once a peer's headers show that a batch
    // ends at 4, the run is cut there, and their snapshot at 4 takes the
    // place of the batches up to 4; the batch at 5 is written again.
    g.recording = true;
    assert!(
        g.run_until(20_000, |g| g.settled()),
        "the group settles: {} faulty",
        g.replica(b).faulty()
    );
    g.recording = false;
    assert_eq!(
        g.replica(b).counters().anomalies,
        0,
        "it took a snapshot it could not install"
    );
    assert_eq!(g.replica(b).counters().transfers_restarted, 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(4)]);
    for &(lsn, hash) in committed.iter().skip(3) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_snapshot_a_peer_names_past_the_position_it_released_to_and_inside_a_run_without_headers_is_not_taken()
 {
    // The peers released up to 3, where this log knows the chain hash, and
    // took a snapshot at 4 since, inside the run. The backup hears only the
    // peer that is not the primary, so it follows no log, and the run stays
    // as it is.
    let (mut g, b, committed) = lost_headers(71, &[4, 5], true);
    g.nodes[b].store.damage_body(2);
    let peers = peers_release(&mut g, b, 3);
    for &i in &peers {
        g.nodes[i].store.save_snapshot(4, &state_at(4));
        g.call(i, |r, _, _| r.snapshot_saved(Lsn(4)));
    }
    let p = g.primary().unwrap();
    let q = peers.iter().copied().find(|&i| i != p).unwrap();
    g.cut(b, p, true);
    g.start(b);
    assert_eq!(g.replica(b).hash_at(Lsn(4)), None);
    assert_eq!(g.replica(b).faulty(), 2);

    // A snapshot from 2 on is asked for, and the peer names its newest, at
    // 4: it is dropped where it is named.
    g.recording = true;
    g.run(5_000);
    g.recording = false;
    assert_eq!(
        g.replica(b).counters().anomalies,
        0,
        "it took a snapshot it could not install"
    );
    assert!(g.nodes[b].installed.is_empty());
    assert!(!snapshot_sources(&g).is_empty(), "no snapshot was named");
    assert!(g.replica(b).counters().transfers_restarted > 0);
    assert_eq!(g.replica(b).faulty(), 2);

    // The backup keeps asking the peer it hears for what it cannot use, and
    // makes no progress. For a hold timeout more, four tries at the
    // back-off's cap of sixteen request timeouts, it goes on asking; by then
    // what that peer keeps of its log for it has given way, counted.
    let config = g.config(q);
    let hold = (64 * config.request_timeout).max(config.election_timeout);
    g.sent.clear();
    g.recording = true;
    g.run((hold / MS) as usize);
    g.recording = false;
    assert!(
        g.sent
            .iter()
            .any(|(from, to, ..)| (*from as usize, *to as usize) == (b, q)),
        "the backup stopped asking"
    );

    // The peers release up to their snapshot, and it hears the primary
    // again; once they released past the run, their snapshot at 5 takes the
    // place of both.
    release_on(&mut g, &peers, 4);
    assert!(
        g.replica(q).counters().holds_yielded > 0,
        "the hold did not give way"
    );
    g.run(5_000);
    g.cut(b, p, false);
    release_on(&mut g, &peers, 5);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.nodes[b].installed, vec![Lsn(5)]);
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in committed.iter().skip(5) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn with_the_store_of_today_a_snapshot_named_where_a_batch_without_a_header_ends_is_taken_once_its_chain_hash_is_known()
 {
    // Each batch is reported by itself. The chain hash at 4 is not known at
    // the start: the header that would tell it is the one of the batch at 5,
    // which the peers still hold.
    let (mut g, b, _, committed) = damaged_below_lost_headers(70, false, 4);
    assert_eq!(g.replica(b).faulty(), 3);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(4)]);
    for &(lsn, hash) in committed.iter().skip(3) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_backup_whose_primary_released_into_its_run_without_headers_learns_where_its_batches_end_from_another_peer()
 {
    // The batches at 4, 5 and 6 lost their headers, and the store reports
    // them as one batch over 4 to 6. The primary released up to 5, inside
    // it; the other backup released nothing.
    let (mut g, b, committed) = lost_headers(72, &[4, 5, 6], true);
    let p = g.primary().unwrap();
    release_on(&mut g, &[p], 5);
    g.start(b);
    let run = g.replica(b).batch_holding(Lsn(4)).unwrap();
    assert_eq!((run.first, run.last, run.intact), (Lsn(4), Lsn(6), false));

    // It follows the primary from above the run, since the primary's log
    // can no longer show where the run's batches end; the other backup's
    // can.
    assert!(
        g.run_until(20_000, |g| g.settled()),
        "the group settles: {} faulty",
        g.replica(b).faulty()
    );
    assert_eq!(g.replica(b).counters().splits, 2);
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in committed.iter().skip(4) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_run_without_headers_its_peers_released_past_is_replaced_by_their_snapshot() {
    let (mut g, b, committed) = lost_headers(66, &[4, 5], true);
    peers_release(&mut g, b, 6);
    g.start(b);
    assert_eq!(g.replica(b).faulty(), 1);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.nodes[b].installed, vec![Lsn(6)]);
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in committed.iter().skip(5) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_single_batch_without_a_header_its_peers_released_is_replaced_by_their_snapshot() {
    // The store of today reports each batch by itself. A peer's log starts
    // where one of its batches ends, and committed batches end at the same
    // positions everywhere: never inside this one.
    let (mut g, b, committed) = lost_headers(67, &[4], false);
    peers_release(&mut g, b, 4);
    g.start(b);
    assert_eq!(g.replica(b).faulty(), 1);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.nodes[b].installed, vec![Lsn(4)]);
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in committed.iter().skip(3) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn two_neighbouring_batches_without_headers_whose_first_its_peers_released_learn_its_chain_hash_from_them()
 {
    // The store of today reports both by themselves. The chain hash of the
    // first is not known: the header that would tell it is the second's.
    let (mut g, b, committed) = lost_headers(68, &[4, 5], false);
    peers_release(&mut g, b, 4);
    g.start(b);
    assert_eq!(g.replica(b).hash_at(Lsn(4)), None);
    assert_eq!(g.replica(b).faulty(), 2);

    // The peers' logs start after the first, and say what its chain hash
    // is: their snapshot takes its place, and the second is repaired.
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(4)]);
    for &(lsn, hash) in committed.iter().skip(3) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

/// Steps the group while the run without headers over 4 and 5 of replica
/// b is whole, and checks at every step that no snapshot was sent to it,
/// that it installed none and receives none, and that it has as many
/// faulty batches as it started with. Stops once the run is cut, and
/// checks that the replica followed its primary meanwhile, which is when
/// it could have asked for a snapshot.
fn no_snapshot_while_the_run_is_whole(g: &mut Group, b: usize) {
    let faulty = g.replica(b).faulty();
    let whole = |g: &Group| {
        g.replica(b)
            .batch_holding(Lsn(4))
            .is_some_and(|s| (s.first, s.last) == (Lsn(4), Lsn(5)))
    };
    let mut followed = false;
    g.recording = true;
    for _ in 0..20_000 {
        if !whole(g) {
            break;
        }
        assert!(snapshot_sources(g).is_empty(), "a snapshot was sent to it");
        assert!(g.nodes[b].installed.is_empty());
        assert!(!g.replica(b).receiving());
        assert_eq!(g.replica(b).faulty(), faulty);
        followed |= g.replica(b).role() == Role::Backup;
        g.step();
    }
    g.recording = false;
    assert!(!whole(g), "the run is never cut");
    assert!(
        followed,
        "it never followed its primary while the run was whole"
    );
}

#[test]
fn a_run_without_headers_its_peers_released_up_to_a_position_inside_is_sent_no_snapshot_and_stays_faulty_until_it_is_cut_there()
 {
    let (mut g, b, committed) = lost_headers(78, &[4, 5], true);
    peers_release(&mut g, b, 4);
    g.start(b);
    assert_eq!(g.replica(b).faulty(), 1);
    no_snapshot_while_the_run_is_whole(&mut g, b);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(4)]);
    for &(lsn, hash) in committed.iter().skip(3) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_damaged_batch_below_a_run_without_headers_is_sent_no_snapshot_and_both_stay_faulty_until_the_run_is_cut_there()
 {
    let (mut g, b, _, committed) = damaged_below_lost_headers(79, true, 4);
    assert_eq!(g.replica(b).faulty(), 2);
    no_snapshot_while_the_run_is_whole(&mut g, b);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(4)]);
    for &(lsn, hash) in committed.iter().skip(3) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_damaged_batch_below_a_run_without_headers_its_peers_released_past_is_replaced_with_the_run_by_their_snapshot()
 {
    // The peers released up to 5, where the run ends: their snapshot there
    // takes the place of the damaged batch at 2 and of the run.
    let (mut g, b, _, committed) = damaged_below_lost_headers(80, true, 5);
    assert_eq!(g.replica(b).faulty(), 2);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.replica(b).counters().transfers_restarted, 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(5)]);
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    for &(lsn, hash) in committed.iter().skip(5).chain(&more) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_replica_beside_no_superblock_whose_first_batch_lost_its_header_and_whose_peers_released_into_a_higher_run_takes_their_snapshot()
 {
    // The backup released its log up to 2 and stopped. Its superblock can
    // no longer be trusted, its first batch, at 3, lost its header, so the
    // chain hash where its log starts is not known, and the batches at 5
    // and 6 lost theirs and are reported as one. Its peers released up to
    // 5, inside that run.
    let mut g = Group::tuned(3, 81, small_every);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(8);
    assert!(g.run_until(1_000, |g| g.settled()));
    g.run(20);
    let b = (g.primary().unwrap() + 1) % 3;
    release_on(&mut g, &[b], 2);
    g.crash(b);
    assert_eq!(g.nodes[b].store.batches.keys().next(), Some(&3));
    for first in [3, 5, 6] {
        g.nodes[b].store.damage_header(first);
    }
    g.nodes[b].store.runs_as_one = true;
    g.nodes[b].store.superblock = None;
    peers_release(&mut g, b, 5);
    g.start(b);
    assert_eq!(g.replica(b).base(), Lsn(2));
    assert_eq!(g.replica(b).hash_at(Lsn(2)), None);
    let run = g.replica(b).batch_holding(Lsn(5)).unwrap();
    assert_eq!((run.first, run.last, run.intact), (Lsn(5), Lsn(6), false));

    // No probe can ask about the run at 3, nor so about the one the peers
    // released into; but its commit point is where its log starts, so the
    // peers' snapshot at 5 is not one it would refuse, and it takes it.
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.nodes[b].installed, vec![Lsn(5)]);
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in committed.iter().skip(5) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

/// A group as [`lost_headers`] leaves it, whose stopped backup's superblock
/// records the commit point at 3, below the batches that lost their
/// headers, and whose other replicas released their logs up to 6 and
/// started again. Returns the group, the backup, and the positions and
/// chain hashes committed.
fn below_the_peers_base(seed: u64, lost: &[u64], runs: bool) -> (Group, usize, Vec<(Lsn, u64)>) {
    let (mut g, b, committed) = lost_headers(seed, lost, runs);
    let sb = g.nodes[b].store.superblock.expect("a superblock");
    g.nodes[b].store.superblock = Some(SuperblockState {
        commit_lsn: Lsn(3),
        commit_chain_hash: committed[2].1,
        ..sb
    });
    peers_release(&mut g, b, 6);
    (g, b, committed)
}

/// Starts the backup and steps the group until it has installed its
/// peers' snapshot at 6, which it does from its commit point at 3.
fn install_at_6(g: &mut Group, b: usize) {
    g.start(b);
    assert_eq!(g.replica(b).commit(), Lsn(3));
    assert!(
        g.run_until(20_000, |g| !g.nodes[b].installed.is_empty()),
        "it takes its peers' snapshot"
    );
    assert_eq!(g.nodes[b].installed, vec![Lsn(6)]);
    assert_eq!(g.replica(b).base(), Lsn(6));
}

/// Where the log of replica `i` was cut: the truncations its store carried
/// out, and those given to it and not yet carried out.
fn cuts(g: &Group, i: usize) -> Vec<u64> {
    let store = &g.nodes[i].store;
    let given = store.pending.iter().filter_map(|op| match op {
        DiskOp::Truncate { after } => Some(*after),
        _ => None,
    });
    store.truncated.iter().copied().chain(given).collect()
}

/// Checks that the backup's log was kept after the base of the snapshot it
/// installed, with the batch at 7 faulty and nothing acknowledged,
/// committed or read past 6; then that the group settles, with nothing cut
/// and the committed batches after 6 in the backup's log.
fn kept_after_6(g: &mut Group, b: usize, committed: &[(Lsn, u64)]) {
    assert_eq!(g.replica(b).head(), Lsn(8), "the batches after 6 stay");
    assert_eq!(cuts(g, b), Vec::<u64>::new());
    assert_eq!(g.replica(b).first_faulty(), Some(Lsn(7)));
    assert_eq!(g.replica(b).commit(), Lsn(6));
    assert_eq!(g.replica(b).readable(), Lsn(6));
    assert!(g.replica(b).held() <= Lsn(6));

    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(cuts(g, b), Vec::<u64>::new());
    assert_eq!(g.replica(b).counters().anomalies, 0);
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    for &(lsn, hash) in committed.iter().skip(6).chain(&more) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_snapshot_whose_base_ends_a_batch_of_unknown_chain_hash_keeps_the_batches_after_it() {
    // The batches at 5 to 8 lost their headers, and the store of today
    // reports each by itself. The chain hash at 6 is not known: the header
    // that would tell it is the one 7 lost. Nor is any after it, so no
    // batch is repaired by its chain hash before the install, which would
    // tell it.
    let (mut g, b, committed) = below_the_peers_base(90, &[5, 6, 7, 8], false);
    install_at_6(&mut g, b);

    // Nothing shows that the batches after 6 are not the committed ones,
    // and the backup may have acknowledged them before it stopped: they
    // stay, untrusted until its catch-up from 6 has judged them.
    kept_after_6(&mut g, b, &committed);
}

#[test]
fn a_snapshot_whose_base_lies_inside_a_run_without_headers_keeps_the_part_of_the_run_after_it() {
    // The batches at 5, 6 and 7 lost their headers, and the store reports
    // them as one batch over 5 to 7, inside which the snapshot's base lies.
    // The store holds a batch that starts at 7: a batch ends at 6.
    let (mut g, b, committed) = below_the_peers_base(91, &[5, 6, 7], true);
    install_at_6(&mut g, b);
    let rest = g.replica(b).batch_holding(Lsn(7)).unwrap();
    assert_eq!(
        (rest.first, rest.last, rest.intact),
        (Lsn(7), Lsn(7), false)
    );
    kept_after_6(&mut g, b, &committed);
}

#[test]
fn a_snapshot_whose_base_lies_inside_one_batch_without_a_header_keeps_the_log_after_its_base_until_a_primary_shows_it_differs()
 {
    // After 4 the backup's disk holds one batch over 5 to 7, of a view that
    // is over, which only it wrote, and a batch at 8 that chains onto it;
    // the first lost its header. The committed batches end at 5, 6 and 7.
    let (mut g, b, committed) = below_the_peers_base(92, &[], false);
    let store = &mut g.nodes[b].store;
    for first in 5..=8 {
        store.batches.remove(&first);
    }
    let mut records = Records::new();
    records.push(b"of another log");
    records.push(b"never");
    records.push(b"committed");
    let mut frame = Vec::new();
    let hash = encode_batch(&mut frame, Lsn(5), 1, committed[3].1, &records);
    store.batches.insert(5, Bytes::from(frame));
    let mut records = Records::new();
    records.push(b"after it");
    let mut frame = Vec::new();
    encode_batch(&mut frame, Lsn(8), 1, hash, &records);
    store.batches.insert(8, Bytes::from(frame));
    store.damage_header(5);
    install_at_6(&mut g, b);

    // The store holds no batch that starts at 7, but that shows nothing: a
    // name a failed sync of the directory left in doubt can be gone while
    // the batches after it are there. Only a header shows that a batch
    // differs from the committed log, and neither the batch across 6 nor
    // the part of it after 6 has one. So nothing is cut at the install: the
    // part after 6 stays, faulty, and the batch at 8 with it.
    assert_eq!(g.replica(b).head(), Lsn(8), "the batches after 6 stay");
    assert_eq!(cuts(&g, b), Vec::<u64>::new());
    assert_eq!(g.replica(b).first_faulty(), Some(Lsn(7)));
    assert_eq!(g.replica(b).commit(), Lsn(6));
    assert!(g.replica(b).held() <= Lsn(6));

    // Cut off from its peers, it carries out what the install gave its
    // store: the superblock that says its log starts after 6, and the
    // release of the batches up to 6, which takes the one batch across 6.
    // Then it stops. The next start finds the batch at 8 right after a base
    // of 6: its disk does not hold what the log said it did, so it does not
    // vouch for its log, and recovers.
    g.isolate(b, true);
    assert!(g.run_until(20, |g| g.nodes[b].store.released.contains(&6)));
    assert_eq!(
        g.nodes[b].store.batches.keys().copied().collect::<Vec<_>>(),
        vec![8]
    );
    assert_eq!(cuts(&g, b), Vec::<u64>::new());
    g.crash(b);
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    assert_eq!(g.replica(b).head(), Lsn(6));

    // Heard again, it recovers from its peers and follows the primary,
    // whose log is the committed one.
    g.isolate(b, false);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in committed.iter().skip(6) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

/// As [`a_snapshot_whose_base_lies_inside_one_batch_without_a_header_keeps_the_log_after_its_base_until_a_primary_shows_it_differs`],
/// with the backup up and heard: the catch-up from its primary, which
/// shows the batch at 7 to differ, cuts the log after 6, and nothing else
/// does.
#[test]
fn a_backup_whose_batch_across_a_snapshots_base_is_of_another_history_cuts_it_once_its_primary_shows_it_differs()
 {
    let (mut g, b, committed) = below_the_peers_base(96, &[], false);
    let store = &mut g.nodes[b].store;
    for first in 5..=8 {
        store.batches.remove(&first);
    }
    let mut records = Records::new();
    records.push(b"of another log");
    records.push(b"never");
    records.push(b"committed");
    let mut frame = Vec::new();
    let hash = encode_batch(&mut frame, Lsn(5), 1, committed[3].1, &records);
    store.batches.insert(5, Bytes::from(frame));
    let mut records = Records::new();
    records.push(b"after it");
    let mut frame = Vec::new();
    encode_batch(&mut frame, Lsn(8), 1, hash, &records);
    store.batches.insert(8, Bytes::from(frame));
    store.damage_header(5);
    install_at_6(&mut g, b);
    assert_eq!(cuts(&g, b), Vec::<u64>::new());
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    let made = cuts(&g, b);
    assert!(
        !made.is_empty() && made.iter().all(|&after| after >= 6),
        "cut after {made:?}"
    );
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in committed.iter().skip(6) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

/// A group of three with a batch of one record committed at each of the
/// positions 1 to 8. The primary `p` and `c`, the primary of the next view,
/// saved a snapshot at 6 and released their logs up to there; `c` stopped
/// before 7 and 8, which `b` acknowledged. Then every replica stops. On
/// `b`'s disk the batch at 5 is damaged and the batches at 6 and 7 lost
/// their headers, beside a superblock whose commit point is 3: the chain
/// hash at 6 is not known. With `other`, the batches at 7 and 8 on its disk
/// are of another history, which goes on from 6. Returns the group, `p`,
/// `b` and `c`, the positions and chain hashes committed, and the chain
/// hash at 8 on `b`'s disk.
fn acknowledged_after_a_lost_header(
    seed: u64,
    runs: bool,
    other: bool,
) -> (Group, [usize; 3], Vec<(Lsn, u64)>, u64) {
    let mut g = Group::tuned(3, seed, small_every);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (c, b) = ((p + 1) % 3, (p + 2) % 3);
    let mut committed = g.commit_batches(6);
    assert!(g.run_until(1_000, |g| g.settled()));
    release_on(&mut g, &[p, c], 6);
    g.crash(c);
    committed.extend(g.commit_batches(2));
    assert_eq!((committed[0].0, committed[7].0), (Lsn(1), Lsn(8)));
    g.run(20);
    g.crash(p);
    g.crash(b);
    let store = &mut g.nodes[b].store;
    let mut head_hash = committed[7].1;
    if other {
        let mut records = Records::new();
        records.push(b"of another history");
        let mut frame = Vec::new();
        let hash = encode_batch(&mut frame, Lsn(7), 1, committed[5].1, &records);
        store.batches.insert(7, Bytes::from(frame));
        let mut records = Records::new();
        records.push(b"after it");
        let mut frame = Vec::new();
        head_hash = encode_batch(&mut frame, Lsn(8), 1, hash, &records);
        store.batches.insert(8, Bytes::from(frame));
    }
    store.damage_body(5);
    store.damage_header(6);
    store.damage_header(7);
    store.runs_as_one = runs;
    let sb = store.superblock.expect("a superblock");
    store.superblock = Some(SuperblockState {
        commit_lsn: Lsn(3),
        commit_chain_hash: committed[2].1,
        ..sb
    });
    (g, [p, b, c], committed, head_hash)
}

/// Starts the replicas again with `p` cut off, so that `b` and `c` can form
/// a view only with each other, and steps them until `b`, in a view
/// change, has installed `c`'s snapshot at 6, which the repair of its
/// damaged batch at 5 asked for. Then `p` and `b` hear each other again:
/// `p` still holds 7 and 8, and what it says in a view change still does
/// not reach `c`.
fn install_in_a_view_change(g: &mut Group, [p, b, c]: [usize; 3]) {
    g.isolate(p, true);
    g.start(p);
    g.start(c);
    for i in [p, c] {
        g.call(i, |r, _, _| r.snapshot_saved(Lsn(6)));
    }
    g.start(b);
    assert_eq!(g.replica(b).commit(), Lsn(3));
    assert_eq!(g.replica(b).hash_at(Lsn(6)), None);
    g.recording = true;
    assert!(
        g.run_until(20_000, |g| !g.nodes[b].installed.is_empty()),
        "it takes the snapshot"
    );
    assert_eq!(g.nodes[b].installed, vec![Lsn(6)]);
    assert_eq!(g.replica(b).role(), Role::ViewChange);
    g.cut(p, b, false);
}

/// The head and the chain hash there of every DoViewChange replica `i`
/// sent while recording.
fn offered(g: &Group, i: usize) -> Vec<(u64, u64)> {
    g.sent
        .iter()
        .filter(|(from, ..)| *from as usize == i)
        .filter_map(|(_, _, m, _)| match &m.body {
            Body::DoViewChange {
                head, head_hash, ..
            } => Some((*head, *head_hash)),
            _ => None,
        })
        .collect()
}

/// As [`offered`], with whether the sender offered its log as whole: one a
/// view may start from.
fn offered_as(g: &Group, i: usize) -> Vec<(u64, u64, bool)> {
    g.sent
        .iter()
        .filter(|(from, ..)| *from as usize == i)
        .filter_map(|(_, _, m, _)| match &m.body {
            Body::DoViewChange {
                head,
                head_hash,
                whole,
                ..
            } => Some((*head, *head_hash, *whole)),
            _ => None,
        })
        .collect()
}

/// Checks that the batches `b` acknowledged after 6 reach every
/// DoViewChange it sends and the view it forms with `c` while `p` is cut
/// off from `c`, that nothing of its log after 6 was cut, and that the
/// group then settles with them.
fn acknowledged_reach_the_next_view(seed: u64, runs: bool) {
    let (mut g, [p, b, c], committed, _) = acknowledged_after_a_lost_header(seed, runs, false);
    install_in_a_view_change(&mut g, [p, b, c]);
    assert!(
        g.run_until(30_000, |g| g.settled_among(&[b, c])),
        "a view forms without the primary of the last"
    );
    let heads = offered(&g, b);
    assert!(
        !heads.is_empty() || g.replica(b).role() == Role::Primary,
        "it took part"
    );
    assert!(
        heads
            .iter()
            .all(|&(head, hash)| (head, hash) == (8, committed[7].1)),
        "it offered {heads:?}"
    );
    for &(lsn, hash) in &committed[6..] {
        assert_eq!(g.replica(c).hash_at(lsn), Some(hash));
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    assert_eq!(cuts(&g, b), Vec::<u64>::new());
    g.cut(p, c, false);
    assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in &committed[6..] {
        for i in 0..3 {
            assert_eq!(g.replica(i).hash_at(lsn), Some(hash), "replica {i}");
        }
    }
}

#[test]
fn a_backup_that_acknowledged_batches_after_a_lost_header_installs_a_snapshot_in_a_view_change_and_offers_them_to_the_next_view()
 {
    // The batch that ends at the snapshot's base lost its header, and so
    // did the one after it: nothing tells the chain hash at the base, and
    // nothing shows the batches after it to differ from the committed log.
    acknowledged_reach_the_next_view(93, false);
}

#[test]
fn a_backup_that_acknowledged_batches_after_a_run_without_headers_installs_a_snapshot_in_a_view_change_and_offers_them_to_the_next_view()
 {
    // The store reports the two batches without headers as one, across the
    // snapshot's base.
    acknowledged_reach_the_next_view(94, true);
}

#[test]
fn a_backup_whose_batches_after_a_lost_header_are_of_another_history_offers_them_to_no_view_change()
{
    // The batch at 7 lost its header and is not the committed one, nor is
    // the batch at 8, which goes on from it. The install keeps them, faulty;
    // no peer holds a batch at 7 with their chain hash, so no repair makes
    // the log whole, and it is offered to no view change as a log a view
    // may start from: only as one that is not whole.
    let (mut g, [p, b, c], committed, other) = acknowledged_after_a_lost_header(95, false, true);
    assert_ne!(other, committed[7].1);
    install_in_a_view_change(&mut g, [p, b, c]);
    g.run(5_000);
    g.cut(p, c, false);
    assert!(g.run_until(30_000, |g| g.settled()), "the group settles");
    let heads = offered_as(&g, b);
    assert!(
        heads
            .iter()
            .all(|&(head, hash, whole)| head < 7 || hash != other || !whole),
        "it offered {heads:?}"
    );
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in &committed[6..] {
        for i in 0..3 {
            assert_eq!(g.replica(i).hash_at(lsn), Some(hash), "replica {i}");
        }
    }
}

#[test]
fn a_damaged_batch_below_a_run_without_headers_stays_faulty_without_snapshot_then_is_replaced_when_peers_release_strictly_past()
 {
    // Phase 1: peers hold at 4, inside the headerless run [4, 5], while
    // backup `b` also has a damaged batch body at 2 below it. While the
    // run is whole no snapshot is sent and both faulty entries remain.
    let (mut g, b, peers, committed) = damaged_below_lost_headers(96, true, 4);
    assert_eq!(g.replica(b).faulty(), 2);
    let whole = |g: &Group| {
        g.replica(b)
            .batch_holding(Lsn(4))
            .is_some_and(|s| (s.first, s.last) == (Lsn(4), Lsn(5)))
    };
    let mut saw_refused_headers = false;
    let mut asked_probe = false;
    g.recording = true;
    for _ in 0..20_000 {
        assert!(whole(&g), "the run was cut before phase 2");
        assert!(snapshot_sources(&g).is_empty(), "a snapshot was sent to it");
        assert!(g.nodes[b].installed.is_empty());
        assert!(!g.replica(b).receiving());
        assert_eq!(g.replica(b).faulty(), 2);
        assert_eq!(g.replica(b).counters().transfers_restarted, 0);
        saw_refused_headers |= g.sent.iter().any(|(_, to, m, _)| {
            *to as usize == b && matches!(m.body, Body::Headers { base: 4, .. })
        });
        asked_probe |= g.sent.iter().any(|(from, _, m, _)| {
            *from as usize == b && matches!(m.body, Body::HeadersRequest { after: 3 })
        });
        if saw_refused_headers && asked_probe && g.replica(b).role() == Role::Backup {
            break;
        }
        g.step();
    }
    g.recording = false;
    assert!(saw_refused_headers, "peer never reported refused base 4");
    assert!(asked_probe, "backup never advanced past refused base 4");
    assert_eq!(g.replica(b).role(), Role::Backup);

    // Phase 2: freeze `b` while the run is still uncut, clear peer holds
    // and release peers strictly past [4, 5] to 6, then reconnect `b`.
    g.isolate(b, true);
    for &i in &peers {
        g.crash(i);
        g.start(i);
    }
    assert!(g.run_until(20_000, |g| g.settled_among(&peers)));
    peers_release(&mut g, b, 6);
    assert!(whole(&g), "the run stayed whole during peer release");
    assert!(g.nodes[b].installed.is_empty());
    assert_eq!(g.replica(b).faulty(), 2);

    g.isolate(b, false);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.nodes[b].installed, vec![Lsn(6)]);
    assert_eq!(g.replica(b).base(), Lsn(6));
    assert_eq!(g.replica(b).faulty(), 0);
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.replica(b).counters().transfers_restarted, 0);
    assert_eq!(g.replica(b).counters().probed, 0);
    let more = g.commit_batches(2);
    assert!(g.run_until(1_000, |g| g.settled()));
    for &(lsn, hash) in committed.iter().skip(5).chain(&more) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_replica_whose_lowest_run_lacks_base_hash_cuts_a_higher_run_from_refused_base() {
    // Backup `b` released to 2, lost its trusted superblock, lost the header
    // of batch 3 (leaving the chain hash at base 2 unknown so its lowest run
    // cannot be probed), and lost the headers of batches 6 and 7 reported as
    // one run [6, 7]. It first raises its commit point to 8 through `lead`
    // (which holds intact base 8, known to `b`), then `lead` crashes leaving
    // only `other` at base 6 inside [6, 7]. With no new commits, `b` proves
    // and cuts [6, 7] directly from `other`'s refused base 6 and installs
    // `other`'s snapshot there.
    let mut g = Group::tuned(3, 97, small_every);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(9);
    assert!(g.run_until(1_000, |g| g.settled()));
    g.run(20);
    let b = (g.primary().unwrap() + 1) % 3;
    release_on(&mut g, &[b], 2);
    g.crash(b);
    for first in [3, 6, 7] {
        g.nodes[b].store.damage_header(first);
    }
    g.nodes[b].store.runs_as_one = true;
    g.nodes[b].store.superblock = None;

    let peers = peers_release(&mut g, b, 6);
    let lead = g.primary().unwrap();
    let other = peers.iter().copied().find(|&i| i != lead).unwrap();
    release_on(&mut g, &[lead], 8);

    g.start(b);
    assert_eq!(g.replica(b).base(), Lsn(2));
    assert_eq!(g.replica(b).hash_at(Lsn(2)), None);
    let run = g.replica(b).batch_holding(Lsn(6)).unwrap();
    assert_eq!((run.first, run.last, run.intact), (Lsn(6), Lsn(7), false));

    assert!(
        g.run_until(5_000, |g| g.replica(b).role() == Role::Backup),
        "backup recovers"
    );
    g.cut(b, other, true);
    let lead_view = g.replica(lead).view();
    for _ in 0..100 {
        let msg = Message::new(
            CLUSTER,
            0,
            lead as u16,
            lead_view,
            Body::Commit {
                commit: 9,
                commit_mem: 9,
                head: 9,
                round: 0,
            },
        );
        g.call(b, |r, now, out| r.receive(now, msg, out));
        if g.replica(b).commit() >= Lsn(8) {
            break;
        }
        g.step();
    }
    assert!(
        g.replica(b).commit() >= Lsn(8),
        "backup advances commit past 6 while retaining base 2"
    );
    assert_eq!(g.replica(b).base(), Lsn(2));
    assert_eq!(g.replica(b).hash_at(Lsn(2)), None);
    assert!(g.nodes[b].installed.is_empty());
    let run = g.replica(b).batch_holding(Lsn(6)).unwrap();
    assert_eq!((run.first, run.last), (Lsn(6), Lsn(7)));

    g.crash(lead);
    g.cut(b, other, false);
    assert!(
        g.run_until(10_000, |g| {
            g.replica(b).base() == Lsn(6) && g.replica(b).faulty() == 0
        }),
        "backup cuts [6, 7] and heals from other's snapshot at 6 without new commits"
    );
    assert_eq!(g.nodes[b].installed, vec![Lsn(6)]);
    assert!(
        g.replica(b).counters().probed > 0,
        "higher run was cut via direct probe"
    );
    assert_eq!(g.replica(b).counters().anomalies, 0);
    for &(lsn, hash) in committed.iter().skip(5) {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }

    // Bringing `lead` back gives the group a full recovery quorum so `b`
    // anchors and all three replicas settle cleanly.
    g.start(lead);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).counters().anomalies, 0);
    assert_eq!(g.nodes[b].installed, vec![Lsn(6)]);
}

#[test]
fn a_backup_rotates_snapshot_source_when_the_primary_cannot_serve_one() {
    let mut g = Group::tuned(3, 81, small);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let other = (p + 2) % 3;
    g.crash(b);
    let committed = g.commit_batches(7);
    release_on(&mut g, &[p, other], 7);
    // Simulate a primary whose snapshot read fails transiently (`total == 0`):
    // the backup must rotate to `other` rather than staying pinned to `p`,
    // and `p` must keep its advertised snapshot LSN.
    g.nodes[p].store.snapshots.remove(&7);
    g.start(b);
    assert!(
        g.run_until(20_000, |g| g.settled()),
        "backup rotates snapshot source to healthy sibling backup"
    );
    assert!(
        g.replica(b).counters().transfers_restarted >= 1,
        "expected rotation restart away from primary"
    );
    assert_eq!(g.nodes[b].installed, vec![Lsn(7)]);
    assert_eq!(g.replica(p).snapshot(), Lsn(7));
    assert_eq!(
        g.nodes[b].store.snapshots.get(&7),
        Some(&Bytes::from(state_at(7)))
    );
    for &(lsn, hash) in &committed {
        if lsn.0 >= 7 {
            assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
        }
    }
}
