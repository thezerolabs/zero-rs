//! Middle-log repair tests: keeping batches past the first fault on disk,
//! judging each against the primary's headers, enforcing store repair
//! capability, verifying the recorded commit point, and preserving past
//! entries across cuts and snapshot installs.

mod support;

use bytes::Bytes;
use support::{CLUSTER, Group};
use zero_rs_cluster::{
    Body, Boot, BootError, Config, DiskDone, DiskOp, Found, Message, Output, Replica, Role,
};
use zr_core::{Lsn, Records};
use zr_wal::SuperblockState;
use zr_wal::batch::{decode_batch_header, encode_batch};

fn every_commit(c: &mut Config) {
    c.commit_every = 1;
}

fn stopped_backup(
    seed: u64,
    tune: impl Fn(&mut Config) + 'static,
) -> (Group, usize, Vec<(Lsn, u64)>) {
    let mut g = Group::tuned(3, seed, tune);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let committed = g.commit_batches(10);
    assert!(g.run_until(1_000, |g| g.settled()));
    g.crash(b);
    (g, b, committed)
}

fn stray(first: u64, parent: u64, records: &[&[u8]]) -> Bytes {
    let mut recs = Records::new();
    for r in records {
        recs.push(r);
    }
    let mut buf = Vec::new();
    encode_batch(&mut buf, Lsn(first), 1, parent, &recs);
    Bytes::from(buf)
}

fn all_hold(g: &Group, committed: &[(Lsn, u64)]) {
    for (i, r) in g.up() {
        for &(lsn, hash) in committed {
            assert_eq!(r.hash_at(lsn), Some(hash), "replica {i} at {lsn:?}");
        }
        assert_eq!(r.counters().anomalies, 0, "replica {i}");
    }
}

#[test]
fn a_replica_refuses_to_start_on_a_store_that_cannot_repair_in_the_middle() {
    let cfg = Config::new(CLUSTER, 0, 0, 3, 1);
    let boot = Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            ..SuperblockState::default()
        }),
        area: None,
        batches: Vec::new(),
        repairs: false,
    };
    let mut out = Vec::new();
    assert_eq!(
        Replica::new(cfg, boot, 0, &mut out).err(),
        Some(BootError("the store cannot repair a log in the middle"))
    );
    assert!(out.is_empty());
}

#[test]
fn a_stray_file_inside_a_multi_record_batch_is_removed_alone_and_waits_for_completion() {
    let mut g = Group::tuned(3, 401, every_commit);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let _ = g.submit(p, &[b"r1"]).unwrap();
    assert!(g.run_until(1_000, |g| g.settled()));
    let end2 = g.submit(p, &[b"r2", b"r3", b"r4"]).unwrap();
    assert_eq!(end2, Lsn(4));
    assert!(g.run_until(1_000, |g| g.settled()));
    let end5 = g.submit(p, &[b"r5"]).unwrap();
    assert_eq!(end5, Lsn(5));
    assert!(g.run_until(1_000, |g| g.settled()));
    let want: Vec<(Lsn, u64)> = [1, 4, 5]
        .into_iter()
        .map(|n| (Lsn(n), g.replica(p).hash_at(Lsn(n)).unwrap()))
        .collect();

    g.crash(b);
    // Plant a stray batch inside the multi-record batch 2..=4.
    g.nodes[b]
        .store
        .batches
        .insert(3, stray(3, 0xbad, &[b"stray"]));
    g.try_start(b).expect("starts unanchored");
    assert_eq!(g.replica(b).role(), Role::Recovering);
    assert_eq!(g.replica(b).head(), Lsn(1));
    assert!(g.nodes[b].store.batches.contains_key(&2));
    assert!(g.nodes[b].store.batches.contains_key(&3));
    assert!(g.nodes[b].store.batches.contains_key(&5));

    // Pause `b`'s store so Remove(3, 4) stays pending when Headers arrive,
    // letting us assert `held` and `readable` do not pass batch 2..=4 before
    // the removal completes.
    g.nodes[b].store.paused = true;
    let mut saw_pending_remove = false;
    for _ in 0..5_000 {
        if g.nodes[b]
            .store
            .pending
            .iter()
            .any(|op| *op == DiskOp::Remove { first: 3, last: 4 })
        {
            saw_pending_remove = true;
            assert!(g.replica(b).held() < Lsn(4));
            assert!(g.replica(b).readable() < Lsn(4));
            break;
        }
        g.step();
    }
    assert!(
        saw_pending_remove,
        "expected Remove {{ first: 3, last: 4 }}"
    );
    g.nodes[b].store.paused = false;
    assert!(g.run_until(10_000, |g| g.settled()
        && g.nodes[b].store.pending.is_empty()));
    assert!(!g.nodes[b].store.batches.contains_key(&3));
    assert_eq!(g.replica(b).held(), Lsn(5));
    assert_eq!(g.replica(b).readable(), Lsn(5));
    assert!(g.nodes[b].store.truncated.is_empty());
    all_hold(&g, &want);

    // Next restart trusts the superblock cleanly with zero distrusted logs.
    g.crash(b);
    g.try_start(b).expect("restarts trusted");
    assert_eq!(g.replica(b).counters().distrusted_logs, 0);
    assert!(g.run_until(10_000, |g| g.settled()));
    all_hold(&g, &want);
}

#[test]
fn a_gap_fetches_only_the_missing_batch_and_keeps_later_ones_without_refetch() {
    for (seed, every) in [(402, true), (403, false)] {
        let (mut g, b, committed) = if every {
            stopped_backup(seed, every_commit)
        } else {
            stopped_backup(seed, |_| {})
        };
        g.nodes[b].store.batches.remove(&5);
        g.recording = true;
        g.try_start(b).expect("starts");
        assert!(g.run_until(20_000, |g| g.settled()));
        let fetched: Vec<u64> = g
            .sent
            .iter()
            .filter(|(from, ..)| *from as usize == b)
            .filter_map(|(_, _, msg, _)| match msg.body {
                Body::RepairRequest { first, .. } => Some(first),
                _ => None,
            })
            .collect();
        assert!(fetched.contains(&5), "seed {seed}: must fetch 5");
        assert!(
            fetched.iter().all(|&f| f == 5),
            "seed {seed}: should not re-fetch kept tail batches: {fetched:?}"
        );
        assert!(g.nodes[b].store.truncated.is_empty());
        assert!(g.nodes[b].store.removed.contains(&(5, 5)));
        all_hold(&g, &committed);
    }
}

#[test]
fn a_differing_batch_is_replaced_alone_below_and_above_recorded_commit() {
    for (seed, every) in [(404, true), (405, false)] {
        let (mut g, b, committed) = if every {
            stopped_backup(seed, every_commit)
        } else {
            stopped_backup(seed, |_| {})
        };
        g.nodes[b]
            .store
            .batches
            .insert(5, stray(5, 0x555, &[b"wrong"]));
        g.recording = true;
        g.try_start(b).expect("starts");
        assert!(g.run_until(20_000, |g| g.settled()));
        let fetched: Vec<u64> = g
            .sent
            .iter()
            .filter(|(from, ..)| *from as usize == b)
            .filter_map(|(_, _, msg, _)| match msg.body {
                Body::RepairRequest { first, .. } => Some(first),
                _ => None,
            })
            .collect();
        assert!(fetched.iter().all(|&f| f == 5), "seed {seed}: {fetched:?}");
        assert!(g.nodes[b].store.removed.contains(&(5, 5)));
        assert!(g.nodes[b].store.truncated.is_empty());
        all_hold(&g, &committed);
    }
}

#[test]
fn a_headerless_or_misplaced_batch_is_overwritten_in_place_or_replaced_beside_a_gap() {
    // Exact place (rule 4a): misplaced header at 5 with batch 6 right after.
    {
        let (mut g, b, committed) = stopped_backup(406, every_commit);
        let six = g.nodes[b].store.batches[&6].clone();
        g.nodes[b].store.batches.insert(5, six);
        g.try_start(b).expect("starts");
        assert!(g.run_until(20_000, |g| g.settled()));
        assert!(g.nodes[b].store.written_over.contains(&5));
        assert!(!g.nodes[b].store.removed.contains(&(5, 5)));
        assert!(g.nodes[b].store.truncated.is_empty());
        all_hold(&g, &committed);
    }

    // Beside a gap (rule 4b): misplaced header at 5 (normalized to headerless
    // in `past`) with batch 6 missing and 7 present.
    {
        let (mut g, b, committed) = stopped_backup(407, every_commit);
        let seven = g.nodes[b].store.batches[&7].clone();
        g.nodes[b].store.batches.insert(5, seven);
        g.nodes[b].store.batches.remove(&6);
        g.try_start(b).expect("starts");
        assert!(g.run_until(20_000, |g| g.settled()));
        assert!(g.nodes[b].store.removed.contains(&(5, 5)));
        assert!(g.nodes[b].store.removed.contains(&(6, 6)));
        assert!(!g.nodes[b].store.written_over.contains(&5));
        assert!(g.nodes[b].store.truncated.is_empty());
        all_hold(&g, &committed);
    }
}

#[test]
fn a_superblock_with_a_lower_base_beside_a_later_log_keeps_later_batches() {
    let (mut g, b, committed) = stopped_backup(408, every_commit);
    for k in 1..=3 {
        g.nodes[b].store.batches.remove(&k);
    }
    g.try_start(b).expect("starts");
    assert_eq!(g.replica(b).role(), Role::Recovering);
    for k in 4..=10 {
        assert!(g.nodes[b].store.batches.contains_key(&k));
    }
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].store.truncated.is_empty());
    all_hold(&g, &committed);
}

#[test]
fn a_stop_between_remove_and_append_fills_the_gap_on_next_start() {
    let (mut g, b, committed) = stopped_backup(409, every_commit);
    g.nodes[b]
        .store
        .batches
        .insert(5, stray(5, 0x999, &[b"wrong"]));
    g.try_start(b).expect("starts");
    // Pause `b`'s store until Remove(5, 5) is queued ahead of Append(5), then
    // carry out everything through Remove(5, 5) and crash before Append(5).
    g.nodes[b].store.paused = true;
    let mut crashed_between = false;
    for _ in 0..5_000 {
        if let Some(pos) = g.nodes[b]
            .store
            .pending
            .iter()
            .position(|op| *op == DiskOp::Remove { first: 5, last: 5 })
        {
            g.nodes[b].store.pending.truncate(pos + 1);
            g.nodes[b].store.paused = false;
            g.step();
            g.crash(b);
            crashed_between = true;
            break;
        }
        g.step();
    }
    assert!(crashed_between, "did not observe Remove(5, 5)");
    assert!(!g.nodes[b].store.batches.contains_key(&5));
    assert!(g.nodes[b].store.batches.contains_key(&6));
    g.try_start(b).expect("restarts after gap");
    assert!(g.run_until(20_000, |g| g.settled()));
    all_hold(&g, &committed);
}

#[test]
fn a_cut_above_recorded_commit_uses_remove_to_preserve_past_entries() {
    let (mut g, b, committed) = stopped_backup(410, |_| {});
    // Superblock commit is 0 (default commit_every = 16). Replace 4 with a
    // batch chaining onto 3 (so 1..=4 stays in `log`), remove 5 so 6..=10 sit
    // in `past`, and let the primary's header at 4 trigger cut_after(3).
    let h3 = committed[2].1;
    g.nodes[b]
        .store
        .batches
        .insert(4, stray(4, h3, &[b"forked-4"]));
    g.nodes[b].store.batches.remove(&5);
    g.try_start(b).expect("starts");
    assert_eq!(g.replica(b).head(), Lsn(4));
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.nodes[b].store.removed.contains(&(4, 4)));
    assert!(g.nodes[b].store.truncated.is_empty());
    all_hold(&g, &committed);
}

#[test]
fn an_install_on_an_unanchored_replica_keeps_entries_past_base_without_truncating() {
    let mut g = Group::tuned(3, 411, |c| {
        c.commit_every = 1;
        c.release_step = 4;
    });
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let q = (p + 2) % 3;
    let committed = g.commit_batches(10);
    assert!(g.run_until(1_000, |g| g.settled()));
    g.crash(b);
    // Corrupt 2 on `b` (chain break) while leaving 6..=10 intact on disk.
    g.nodes[b]
        .store
        .batches
        .insert(2, stray(2, 0x222, &[b"bad"]));
    // Peers snapshot at 5 and release through 5 so `b` must install a snapshot.
    for peer in [p, q] {
        g.nodes[peer].store.save_snapshot(5, b"snap-5");
        g.call(peer, |r, now, out| {
            r.snapshot_saved(Lsn(5));
            r.release(now, Lsn(5), out);
        });
    }
    assert!(g.run_until(2_000, |g| g.replica(p).base() >= Lsn(4)));
    let more = g.commit_batches(2);
    assert!(g.run_until(2_000, |g| g.settled_among(&[p, q])));

    g.try_start(b).expect("starts unanchored");
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.replica(b).counters().installed >= 1);
    assert!(g.nodes[b].store.truncated.is_empty());
    let base = g.replica(b).base().0;
    let check: Vec<(Lsn, u64)> = committed
        .into_iter()
        .chain(more)
        .filter(|(lsn, _)| lsn.0 >= base)
        .collect();
    all_hold(&g, &check);
}

#[test]
fn a_log_contradicting_the_recorded_commit_hash_never_anchors_and_stops_removing() {
    let (mut g, b, _) = stopped_backup(412, every_commit);
    // Give `b` a recorded commit point at 4 with a different hash than the
    // group's actual batch 4, plus a gap at 2 so `b` boots unanchored.
    let mut sb = g.nodes[b].store.superblock.unwrap();
    sb.commit_lsn = Lsn(4);
    sb.commit_chain_hash ^= 0xdead_beef;
    g.nodes[b].store.superblock = Some(sb);
    g.nodes[b].store.batches.remove(&2);
    // Put a differing batch at 7 past C_r = 4: it must NOT be removed once the
    // check at 4 fails.
    g.nodes[b]
        .store
        .batches
        .insert(7, stray(7, 0x777, &[b"keep-me"]));
    g.try_start(b).expect("starts unanchored");
    g.run(3_000);
    assert_eq!(g.replica(b).counters().anomalies, 1);
    assert!(g.nodes[b].store.superblock.unwrap().recovering);
    assert!(
        g.nodes[b].store.batches.contains_key(&7),
        "batch 7 must stay untouched after recorded commit mismatch"
    );
    assert!(!g.nodes[b].store.removed.contains(&(7, 7)));
}

#[test]
fn two_of_three_replicas_with_a_gap_keep_every_batch_file_while_waiting() {
    let (mut g, b, _) = stopped_backup(413, every_commit);
    let p = g.primary().unwrap();
    let q = (b + 1) % 3;
    let second = if q == p { (p + 2) % 3 } else { q };
    g.crash(second);
    g.nodes[b].store.batches.remove(&5);
    g.nodes[second].store.batches.remove(&5);
    let before_b: Vec<u64> = g.nodes[b].store.batches.keys().copied().collect();
    let before_s: Vec<u64> = g.nodes[second].store.batches.keys().copied().collect();
    g.try_start(b).expect("b starts");
    g.try_start(second).expect("second starts");
    g.run(2_000);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    assert_eq!(g.replica(second).role(), Role::Recovering);
    assert_eq!(
        g.nodes[b].store.batches.keys().copied().collect::<Vec<_>>(),
        before_b
    );
    assert_eq!(
        g.nodes[second]
            .store
            .batches
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        before_s
    );
    assert!(g.nodes[b].store.removed.is_empty());
    assert!(g.nodes[second].store.removed.is_empty());
}

#[test]
fn recovery_does_not_accept_a_view_below_the_recorded_log_view() {
    let f1 = stray(1, 0, &[b"one"]);
    let h1 = decode_batch_header(&f1).unwrap();
    let cfg = Config::new(CLUSTER, 0, 2, 3, 1);
    let boot = Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 5,
            voted_view: 5,
            commit_lsn: Lsn(2),
            commit_chain_hash: 0x1234,
            ..SuperblockState::default()
        }),
        area: None,
        batches: vec![Found {
            first: 1,
            header: Some(h1),
            intact: true,
            marked: false,
        }],
        repairs: true,
    };
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, boot, 0, &mut out).expect("starts unanchored");
    let nonce = out
        .iter()
        .find_map(|o| match o {
            Output::Send { message, .. } => match message.body {
                Body::Recovery { nonce } => Some(nonce),
                _ => None,
            },
            _ => None,
        })
        .expect("recovery sent");
    for _ in 0..2 {
        out.clear();
        for from in [0u16, 1u16] {
            r.receive(
                10,
                Message::new(
                    CLUSTER,
                    0,
                    from,
                    3,
                    Body::RecoveryResponse {
                        nonce,
                        commit: 1,
                        head: 1,
                        incarnation: 0,
                        incarnation_at: 0,
                        normal: true,
                        log_view: 0,
                        head_hash: 0,
                    },
                ),
                &mut out,
            );
        }
    }
    assert_eq!(r.role(), Role::Recovering);
    assert_eq!(r.counters().anomalies, 1);
}

#[test]
fn every_unanchored_catch_up_append_is_preceded_by_a_range_removal() {
    let (mut g, b, committed) = stopped_backup(414, every_commit);
    // Wipe b's entire log so `past` is empty, forcing pure unanchored catch-up.
    g.nodes[b].store.batches.clear();
    g.try_start(b).expect("starts empty");
    assert!(g.run_until(20_000, |g| g.settled()));
    for lsn in 1..=10u64 {
        assert!(
            g.nodes[b].store.removed.contains(&(lsn, lsn)),
            "expected Remove({lsn}, {lsn}) before unanchored Append"
        );
    }
    all_hold(&g, &committed);
}

#[test]
fn in_view_zero_a_distrusting_replica_acknowledges_only_durable_matched_batches() {
    let batch_v0 = |first: u64, parent: u64, data: &[u8]| -> Bytes {
        let mut recs = Records::new();
        recs.push(data);
        let mut buf = Vec::new();
        encode_batch(&mut buf, Lsn(first), 0, parent, &recs);
        Bytes::from(buf)
    };
    let f1 = batch_v0(1, 0, b"one");
    let h1 = decode_batch_header(&f1).unwrap();
    let f2 = batch_v0(2, h1.hash(), b"two");
    let h2 = decode_batch_header(&f2).unwrap();
    let cfg = Config::new(CLUSTER, 0, 1, 3, 1);
    let boot = Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        }),
        area: None,
        batches: Vec::new(),
        repairs: true,
    };
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, boot, 0, &mut out).expect("starts recovering");
    let nonce = out
        .iter()
        .find_map(|o| match o {
            Output::Send { message, .. } => match message.body {
                Body::Recovery { nonce } => Some(nonce),
                _ => None,
            },
            _ => None,
        })
        .unwrap();
    out.clear();
    for from in [0u16, 2u16] {
        r.receive(
            1,
            Message::new(
                CLUSTER,
                0,
                from,
                0,
                Body::RecoveryResponse {
                    nonce,
                    commit: 0,
                    head: 2,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 0,
                    head_hash: 0,
                },
            ),
            &mut out,
        );
    }
    assert_eq!(r.role(), Role::Backup);
    assert_eq!(r.view(), 0);
    // Deliver Prepare for batch 1 and batch 2 while holding disk completions.
    out.clear();
    r.receive(
        2,
        Message::new(
            CLUSTER,
            0,
            0,
            0,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: f1,
            },
        ),
        &mut out,
    );
    r.receive(
        3,
        Message::new(
            CLUSTER,
            0,
            0,
            0,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: f2,
            },
        ),
        &mut out,
    );
    // Nothing durable yet -> no PrepareOk past 0.
    let acked = |ev: &[Output]| -> u64 {
        ev.iter()
            .filter_map(|o| match o {
                Output::Send { message, .. } => match message.body {
                    Body::PrepareOk { head, .. } => Some(head),
                    _ => None,
                },
                _ => None,
            })
            .max()
            .unwrap_or(0)
    };
    assert_eq!(acked(&out), 0);
    // Complete Remove(1,1) and Append(1): ack rises to 1, not 2.
    out.clear();
    r.disk_done(4, DiskDone::Done, &mut out);
    r.disk_done(5, DiskDone::Done, &mut out);
    assert_eq!(r.held(), Lsn(1));
    assert_eq!(acked(&out), 1);
    // Complete Remove(2,2) and Append(2): ack rises to 2.
    out.clear();
    r.disk_done(6, DiskDone::Done, &mut out);
    r.disk_done(7, DiskDone::Done, &mut out);
    assert_eq!(r.held(), Lsn(h2.last().0));
    assert_eq!(acked(&out), 2);
}

#[test]
fn a_contradicting_log_neither_commits_divergent_batches_nor_removes_the_recorded_commit_file() {
    // Subcase 1: local batch at recorded commit differs from the primary's batch
    // ending at the same LSN; append_arrived flags failure before Remove/Append
    // and follow_commit stays at 0.
    {
        let (mut g, b, committed) = stopped_backup(420, every_commit);
        let h3 = committed[2].1;
        let local4 = stray(4, h3, &[b"local-commit-4"]);
        let hl4 = decode_batch_header(&local4).unwrap().hash();
        let mut sb = g.nodes[b].store.superblock.unwrap();
        sb.commit_lsn = Lsn(4);
        sb.commit_chain_hash = hl4;
        g.nodes[b].store.superblock = Some(sb);
        g.nodes[b].store.batches.remove(&2);
        g.nodes[b].store.batches.insert(4, local4.clone());

        g.try_start(b).expect("starts unanchored");
        g.run(3_000);
        assert_eq!(g.replica(b).counters().anomalies, 1);
        assert_eq!(g.replica(b).commit(), Lsn(0));
        assert_eq!(g.replica(b).readable(), Lsn(0));
        assert!(g.nodes[b].store.superblock.unwrap().recovering);
        assert_eq!(g.nodes[b].store.batches.get(&4), Some(&local4));
        assert!(!g.nodes[b].store.removed.contains(&(4, 4)));
    }

    // Subcase 2: primary's multi-record batch 3..=5 spans past recorded commit 4
    // with no batch boundary at 4; local file at 4 stays intact and commit stays 0.
    {
        let mut g = Group::tuned(3, 421, every_commit);
        assert!(g.run_until(5_000, |g| g.settled()));
        let p = g.primary().unwrap();
        let b = (p + 1) % 3;
        let _ = g.submit(p, &[b"r1"]).unwrap();
        assert!(g.run_until(1_000, |g| g.settled()));
        let _ = g.submit(p, &[b"r2"]).unwrap();
        assert!(g.run_until(1_000, |g| g.settled()));
        let end = g.submit(p, &[b"r3", b"r4", b"r5"]).unwrap();
        assert_eq!(end, Lsn(5));
        assert!(g.run_until(1_000, |g| g.settled()));

        g.crash(b);
        let local4 = stray(4, 0x444, &[b"local-at-4"]);
        let hl4 = decode_batch_header(&local4).unwrap().hash();
        let mut sb = g.nodes[b].store.superblock.unwrap();
        sb.commit_lsn = Lsn(4);
        sb.commit_chain_hash = hl4;
        g.nodes[b].store.superblock = Some(sb);
        g.nodes[b].store.batches.remove(&2);
        g.nodes[b].store.batches.remove(&3);
        g.nodes[b].store.batches.insert(4, local4.clone());

        g.try_start(b).expect("starts unanchored");
        g.run(3_000);
        assert_eq!(g.replica(b).counters().anomalies, 1);
        assert_eq!(g.replica(b).commit(), Lsn(0));
        assert_eq!(g.replica(b).readable(), Lsn(0));
        assert!(g.nodes[b].store.superblock.unwrap().recovering);
        assert_eq!(g.nodes[b].store.batches.get(&4), Some(&local4));
        assert!(!g.nodes[b].store.removed.contains(&(3, 5)));
    }

    // Subcase 3: matching header from `past` triggers commit check failure in
    // check_recorded; follow_commit must not advance commit to 4.
    {
        let (mut g, b, _) = stopped_backup(422, every_commit);
        let mut sb = g.nodes[b].store.superblock.unwrap();
        sb.commit_lsn = Lsn(4);
        sb.commit_chain_hash ^= 0xdead_beef;
        g.nodes[b].store.superblock = Some(sb);
        g.nodes[b].store.batches.remove(&2);

        g.try_start(b).expect("starts unanchored");
        g.run(3_000);
        assert_eq!(g.replica(b).counters().anomalies, 1);
        assert_eq!(g.replica(b).commit(), Lsn(0));
        assert_eq!(g.replica(b).readable(), Lsn(0));
    }
}

#[test]
fn a_cross_view_prepare_while_overwriting_a_headerless_past_entry_does_not_wedge() {
    let make = |first: u64, view: u64, parent: u64, recs_in: &[&[u8]]| -> Bytes {
        let mut recs = Records::new();
        for r in recs_in {
            recs.push(r);
        }
        let mut buf = Vec::new();
        encode_batch(&mut buf, Lsn(first), view, parent, &recs);
        Bytes::from(buf)
    };
    let f1 = make(1, 0, 0, &[b"one"]);
    let h1 = decode_batch_header(&f1).unwrap();
    let f2_v0 = make(2, 0, h1.hash(), &[b"two-v0"]);
    let h2_v0 = decode_batch_header(&f2_v0).unwrap();
    let f3_v0 = make(3, 0, h2_v0.hash(), &[b"three-v0"]);
    let h3_v0 = decode_batch_header(&f3_v0).unwrap();
    let f23_v2 = make(2, 2, h1.hash(), &[b"two-v2", b"three-v2"]);
    let h23_v2 = decode_batch_header(&f23_v2).unwrap();

    let cfg = Config::new(CLUSTER, 0, 1, 3, 1);
    let boot = Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        }),
        area: None,
        // Misplaced header at 2 splits the log after 1 and normalizes 2 to
        // headerless in `past` directly ahead of 3.
        batches: vec![
            Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            },
            Found {
                first: 2,
                header: Some(h3_v0),
                intact: false,
                marked: false,
            },
            Found {
                first: 3,
                header: Some(h3_v0),
                intact: true,
                marked: false,
            },
        ],
        repairs: true,
    };
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, boot, 0, &mut out).expect("starts recovering");
    let nonce = out
        .iter()
        .find_map(|o| match o {
            Output::Send { message, .. } => match message.body {
                Body::Recovery { nonce } => Some(nonce),
                _ => None,
            },
            _ => None,
        })
        .unwrap();
    out.clear();
    for from in [0u16, 2u16] {
        r.receive(
            1,
            Message::new(
                CLUSTER,
                0,
                from,
                0,
                Body::RecoveryResponse {
                    nonce,
                    commit: 0,
                    head: 3,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 0,
                    head_hash: 0,
                },
            ),
            &mut out,
        );
    }
    assert_eq!(r.role(), Role::Backup);
    assert_eq!(r.view(), 0);

    // Match 1 and offer 2 in view 0 to start an in-place OverwritePast on 2.
    out.clear();
    r.receive(
        2,
        Message::new(
            CLUSTER,
            0,
            0,
            0,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: f1.clone(),
            },
        ),
        &mut out,
    );
    r.receive(
        3,
        Message::new(
            CLUSTER,
            0,
            0,
            0,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: f2_v0.clone(),
            },
        ),
        &mut out,
    );
    out.clear();
    r.receive(
        4,
        Message::new(
            CLUSTER,
            0,
            0,
            0,
            Body::Repair {
                first: 2,
                hash: h2_v0.hash(),
                base: 0,
                frame: Some(f2_v0.clone()),
            },
        ),
        &mut out,
    );
    let pending_ops: Vec<DiskOp> = out
        .iter()
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        pending_ops,
        vec![DiskOp::Overwrite {
            first: 2,
            frame: f2_v0,
        }]
    );

    // Before OverwritePast completes, move to view 2 (primary = 2) and offer a
    // multi-record batch 2..=3 whose exact_place is false because 3 is in past.
    out.clear();
    r.receive(
        5,
        Message::new(
            CLUSTER,
            0,
            2,
            2,
            Body::StartView {
                commit: 0,
                head: 3,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
        &mut out,
    );
    r.receive(
        6,
        Message::new(
            CLUSTER,
            0,
            2,
            2,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: f1,
            },
        ),
        &mut out,
    );
    r.receive(
        7,
        Message::new(
            CLUSTER,
            0,
            2,
            2,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: f23_v2.clone(),
            },
        ),
        &mut out,
    );
    // Complete view 0's OverwritePast: must NOT wedge or count an anomaly.
    out.clear();
    r.disk_done(8, DiskDone::Done, &mut out);
    assert_eq!(r.counters().anomalies, 0);
    assert_eq!(r.head(), Lsn(2));

    // Re-offering 2..=3 in view 2 replaces 2 and advances cleanly to 3.
    out.clear();
    r.receive(
        9,
        Message::new(
            CLUSTER,
            0,
            2,
            2,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: f23_v2,
            },
        ),
        &mut out,
    );
    let mut now = 10u64;
    let mut queued = out.iter().filter(|o| matches!(o, Output::Disk(_))).count();
    while queued > 0 {
        out.clear();
        r.disk_done(now, DiskDone::Done, &mut out);
        now += 1;
        queued -= 1;
        queued += out.iter().filter(|o| matches!(o, Output::Disk(_))).count();
    }
    assert_eq!(r.counters().anomalies, 0);
    assert_eq!(r.head(), Lsn(3));
    assert_eq!(r.hash_at(Lsn(3)), Some(h23_v2.hash()));
}

#[test]
fn a_headerless_past_entry_with_an_internal_stray_uses_remove_then_append_and_refused_remove_counts_anomaly()
 {
    // Subcase 1: headerless entry at 2 with stray at 3 inside multi-record batch
    // 2..=4 before headed 5 routes to Remove(2, 4) + Append instead of Overwrite.
    {
        let mut g = Group::tuned(3, 423, every_commit);
        assert!(g.run_until(5_000, |g| g.settled()));
        let p = g.primary().unwrap();
        let b = (p + 1) % 3;
        let _ = g.submit(p, &[b"r1"]).unwrap();
        assert!(g.run_until(1_000, |g| g.settled()));
        let end2 = g.submit(p, &[b"r2", b"r3", b"r4"]).unwrap();
        assert_eq!(end2, Lsn(4));
        assert!(g.run_until(1_000, |g| g.settled()));
        let end5 = g.submit(p, &[b"r5"]).unwrap();
        assert_eq!(end5, Lsn(5));
        assert!(g.run_until(1_000, |g| g.settled()));
        let want: Vec<(Lsn, u64)> = [1, 4, 5]
            .into_iter()
            .map(|n| (Lsn(n), g.replica(p).hash_at(Lsn(n)).unwrap()))
            .collect();

        g.crash(b);
        let five = g.nodes[b].store.batches[&5].clone();
        // Misplaced header at 2 normalizes to headerless in `past`, with stray 3
        // inside `(2 + 1)..=4`.
        g.nodes[b].store.batches.insert(2, five);
        g.nodes[b]
            .store
            .batches
            .insert(3, stray(3, 0xbad, &[b"stray"]));
        g.try_start(b).expect("starts unanchored");
        assert!(g.run_until(20_000, |g| g.settled()));
        assert!(
            !g.nodes[b].store.written_over.contains(&2),
            "must not attempt in-place Overwrite with internal stray 3"
        );
        assert!(g.nodes[b].store.removed.contains(&(2, 4)));
        assert!(!g.nodes[b].store.batches.contains_key(&3));
        assert!(g.nodes[b].store.truncated.is_empty());
        all_hold(&g, &want);
    }

    // Subcase 2: an unexpected DiskDone::Refused on Pending::Remove increments anomalies.
    {
        let mut recs = Records::new();
        recs.push(b"one");
        let mut raw = Vec::new();
        encode_batch(&mut raw, Lsn(1), 0, 0, &recs);
        let f1 = Bytes::from(raw);
        let cfg = Config::new(CLUSTER, 0, 1, 3, 1);
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let mut r = Replica::new(cfg, boot, 0, &mut out).expect("starts recovering");
        let nonce = out
            .iter()
            .find_map(|o| match o {
                Output::Send { message, .. } => match message.body {
                    Body::Recovery { nonce } => Some(nonce),
                    _ => None,
                },
                _ => None,
            })
            .unwrap();
        out.clear();
        for from in [0u16, 2u16] {
            r.receive(
                1,
                Message::new(
                    CLUSTER,
                    0,
                    from,
                    0,
                    Body::RecoveryResponse {
                        nonce,
                        commit: 0,
                        head: 1,
                        incarnation: 0,
                        incarnation_at: 0,
                        normal: true,
                        log_view: 0,
                        head_hash: 0,
                    },
                ),
                &mut out,
            );
        }
        out.clear();
        r.receive(
            2,
            Message::new(
                CLUSTER,
                0,
                0,
                0,
                Body::Prepare {
                    commit: 0,
                    commit_mem: 0,
                    want: 0,
                    frame: f1,
                },
            ),
            &mut out,
        );
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Disk(DiskOp::Remove { first: 1, last: 1 })))
        );
        out.clear();
        r.disk_done(3, DiskDone::Refused, &mut out);
        assert_eq!(r.counters().anomalies, 1);
    }
}

#[test]
fn a_snapshot_install_at_the_recorded_commit_lsn_with_a_differing_hash_fails_the_commit_check() {
    let mut g = Group::tuned(3, 424, |c| {
        c.commit_every = 1;
        c.release_step = 8;
    });
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let q = (p + 2) % 3;
    let committed = g.commit_batches(8);
    assert!(g.run_until(1_000, |g| g.settled()));
    let h5 = committed[4].1;

    g.crash(b);
    let mut sb = g.nodes[b].store.superblock.unwrap();
    sb.commit_lsn = Lsn(5);
    sb.commit_chain_hash = h5 ^ 0xbeef_cafe;
    g.nodes[b].store.superblock = Some(sb);
    // Corrupt 2 so `b` starts unanchored and must install the peer snapshot at 5.
    g.nodes[b]
        .store
        .batches
        .insert(2, stray(2, 0x222, &[b"bad"]));
    let keep7 = stray(7, 0x777, &[b"keep-me"]);
    g.nodes[b].store.batches.insert(7, keep7.clone());

    for peer in [p, q] {
        g.nodes[peer].store.save_snapshot(5, b"snap-5");
        g.call(peer, |r, now, out| {
            r.snapshot_saved(Lsn(5));
            r.release(now, Lsn(5), out);
        });
    }
    assert!(g.run_until(2_000, |g| g.replica(p).base() == Lsn(5)));
    assert!(g.run_until(2_000, |g| g.replica(q).base() == Lsn(5)));

    g.try_start(b).expect("starts unanchored");
    g.run(5_000);
    assert!(g.replica(b).counters().installed >= 1);
    assert_eq!(g.replica(b).base(), Lsn(5));
    assert_eq!(g.replica(b).counters().anomalies, 1);
    assert_eq!(g.replica(b).commit(), Lsn(5));
    assert!(g.nodes[b].store.superblock.unwrap().recovering);
    assert_eq!(g.nodes[b].store.batches.get(&7), Some(&keep7));
    assert!(!g.nodes[b].store.removed.contains(&(7, 7)));
}

#[test]
fn a_headed_past_match_contradicting_pending_recorded_commit_does_not_remove_internal_stray() {
    for (seed, rec_lsn, xor_hash) in [(425u64, 3u64, 0u64), (426u64, 4u64, 0xdead_u64)] {
        let mut g = Group::tuned(3, seed, every_commit);
        assert!(g.run_until(5_000, |g| g.settled()));
        let p = g.primary().unwrap();
        let b = (p + 1) % 3;
        let _ = g.submit(p, &[b"r1"]).unwrap();
        assert!(g.run_until(1_000, |g| g.settled()));
        let end2 = g.submit(p, &[b"r2", b"r3", b"r4"]).unwrap();
        assert_eq!(end2, Lsn(4));
        assert!(g.run_until(1_000, |g| g.settled()));
        let end5 = g.submit(p, &[b"r5"]).unwrap();
        assert_eq!(end5, Lsn(5));
        assert!(g.run_until(1_000, |g| g.settled()));
        let h4 = g.replica(p).hash_at(Lsn(4)).unwrap();

        g.crash(b);
        let local3 = stray(3, 0x333, &[b"local-3"]);
        let hl3 = decode_batch_header(&local3).unwrap().hash();
        g.nodes[b].store.batches.insert(3, local3.clone());
        let mut sb = g.nodes[b].store.superblock.unwrap();
        sb.commit_lsn = Lsn(rec_lsn);
        sb.commit_chain_hash = if rec_lsn == 3 { hl3 } else { h4 ^ xor_hash };
        g.nodes[b].store.superblock = Some(sb);

        g.try_start(b).expect("starts unanchored");
        g.run(3_000);
        assert_eq!(g.replica(b).counters().anomalies, 1, "seed {seed}");
        assert_eq!(g.replica(b).commit(), Lsn(0), "seed {seed}");
        assert!(
            g.nodes[b].store.superblock.unwrap().recovering,
            "seed {seed}"
        );
        assert_eq!(
            g.nodes[b].store.batches.get(&3),
            Some(&local3),
            "seed {seed}: internal stray 3 must stay untouched on recorded commit mismatch"
        );
        assert!(
            !g.nodes[b].store.removed.contains(&(3, 4)),
            "seed {seed}: must not issue Remove(3, 4) before verifying recorded commit"
        );
    }
}
