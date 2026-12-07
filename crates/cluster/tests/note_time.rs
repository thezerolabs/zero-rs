//! Tests of `Replica::set_wall`, `Replica::wall_ms`, `Replica::note_time`,
//! base incarnation derivation from snapshot incarnation lists, and the
//! `unnoted_base` counter when a replica with `base > 0` steps before being
//! noted.

mod support;

use support::Group;
use zero_rs_cluster::Config;
use zr_core::{Lsn, Timestamp};

fn small_release(c: &mut Config) {
    c.release_step = 4;
}

fn release_all(g: &mut Group, lsn: u64, time: Timestamp, list: &[(u32, Lsn, u64)]) {
    let payload = vec![0xabu8; 64];
    for i in 0..g.nodes.len() {
        if g.nodes[i].replica.is_some() {
            g.nodes[i].store.save_snapshot(lsn, &payload);
            g.call(i, |r, _, _| {
                r.snapshot_saved(Lsn(lsn));
                r.note_time(Lsn(lsn), time, list);
            });
        }
    }
    for _ in 0..100 {
        for i in 0..g.nodes.len() {
            g.call(i, |r, now, out| r.release(now, Lsn(lsn), out));
        }
        g.step();
        if g.nodes.iter().all(|n| {
            n.replica
                .as_ref()
                .is_none_or(|r| r.base() == Lsn(lsn.min(r.commit().0)))
        }) {
            return;
        }
    }
    panic!("replicas did not release up to {lsn}");
}

#[test]
fn note_time_derives_base_incarnation_and_tracks_unnoted_base_before_first_step() {
    let mut g = Group::tuned(3, 71, small_release);
    assert!(g.run_until(5_000, |g| g.settled()));

    // At base 0, even an incarnation ending at boundary 0 lies at LSN 1 (above base 0).
    g.call(0, |r, _, _| {
        assert_eq!(r.wall_ms(), 0);
        r.set_wall(1_700_000_123_456);
        assert_eq!(r.wall_ms(), 1_700_000_123_456);
        assert_eq!(r.base(), Lsn::ZERO);
        r.note_time(Lsn::ZERO, Timestamp(10), &[(0, Lsn::ZERO, 777)]);
        assert_eq!(r.base_incarnation(), (0, 0));
        assert_eq!(r.counters().unnoted_base, 0);
    });

    let committed = g.commit_batches(10);
    assert_eq!(committed.len(), 10);
    let snap_lsn = committed[5].0.0;
    assert!(snap_lsn >= 6);
    let snap_time = Timestamp(42_000_000_000);
    release_all(&mut g, snap_lsn, snap_time, &[]);

    for node in &g.nodes {
        let r = node.replica.as_ref().unwrap();
        assert_eq!(r.base(), Lsn(snap_lsn));
        assert_eq!(r.noted_time(), Some((Lsn(snap_lsn), snap_time)));
        assert_eq!(r.base_incarnation(), (0, 0));
        assert_eq!(r.counters().unnoted_base, 0);
    }

    // Restart node 0 and call `note_time` BEFORE its first step: `unnoted_base` stays 0.
    // Boundary H_0 = 3 < base (6), while H_1 = 6 is NOT strictly below base (6),
    // because incarnation 2's entry sits at LSN 7 (still above base 6).
    g.crash(0);
    g.start(0);
    g.call(0, |r, _, _| {
        assert_eq!(r.base(), Lsn(snap_lsn));
        assert_eq!(r.noted_time(), None);
        r.note_time(
            Lsn(snap_lsn),
            snap_time,
            &[(0, Lsn(snap_lsn - 3), 1_000), (1, Lsn(snap_lsn), 2_000)],
        );
        assert_eq!(r.noted_time(), Some((Lsn(snap_lsn), snap_time)));
        assert_eq!(r.base_incarnation(), (1, 1_000));
    });
    for _ in 0..5 {
        g.step();
    }
    assert_eq!(
        g.nodes[0].replica.as_ref().unwrap().counters().unnoted_base,
        0
    );

    // Restart node 1 and step WITHOUT calling `note_time` first: `unnoted_base` counts it.
    g.crash(1);
    g.start(1);
    assert_eq!(g.nodes[1].replica.as_ref().unwrap().base(), Lsn(snap_lsn));
    g.step();
    let unnoted_before = g.nodes[1].replica.as_ref().unwrap().counters().unnoted_base;
    assert!(
        unnoted_before > 0,
        "stepping with base > 0 before note_time must increment unnoted_base"
    );

    // Noting with H_1 = 5 < base (6) yields base incarnation (2, 2_500) and stops counting.
    g.call(1, |r, _, _| {
        r.note_time(
            Lsn(snap_lsn),
            snap_time,
            &[(0, Lsn(snap_lsn - 3), 1_000), (1, Lsn(snap_lsn - 1), 2_500)],
        );
        assert_eq!(r.base_incarnation(), (2, 2_500));
        // An older snapshot must not overwrite a newer note or base incarnation.
        r.note_time(Lsn(snap_lsn - 1), Timestamp(1), &[]);
        assert_eq!(r.noted_time(), Some((Lsn(snap_lsn), snap_time)));
        assert_eq!(r.base_incarnation(), (2, 2_500));
    });
    for _ in 0..5 {
        g.step();
    }
    assert_eq!(
        g.nodes[1].replica.as_ref().unwrap().counters().unnoted_base,
        unnoted_before
    );

    // Boundary H_0 = 0 < base (6) gives base incarnation (1, 777).
    g.call(1, |r, _, _| {
        r.note_time(Lsn(snap_lsn), Timestamp(99), &[(0, Lsn::ZERO, 777)]);
        assert_eq!(r.base_incarnation(), (1, 777));
    });
}
