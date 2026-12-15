//! Scenarios on a small group of replicas, each step under exact control:
//! normal operation, failover, a restarted primary, recovery without a
//! superblock, repair of damaged batches, reads, and the logs a replica
//! refuses to start from.

mod support;

use support::{CLUSTER, Group, Store};
use zero_rs_cluster::{
    Body, Boot, BootError, Config, DiskOp, Found, Message, Output, Replica, Role,
};
use zr_core::{Lsn, RefusalCode};
use zr_wal::SuperblockState;

#[test]
fn three_replicas_elect_a_primary_and_commit_on_a_majority() {
    let mut g = Group::new(3, 1);
    assert!(g.run_until(5_000, |g| g.settled()), "the group settles");
    let p = g.primary().unwrap();
    let last = g.submit(p, &[b"one", b"two"]).unwrap();
    assert_eq!(last, Lsn(2));
    let hash = g.replica(p).hash_at(last).unwrap();
    assert!(g.run_until(1_000, |g| g.settled() && g.replica(p).commit() == last));
    for (_, r) in g.up() {
        assert_eq!(r.hash_at(last), Some(hash));
    }
}

#[test]
fn a_backup_refuses_appends_and_names_the_primary() {
    let mut g = Group::new(3, 2);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    let refusal = g.submit(b, &[b"x"]).unwrap_err();
    assert_eq!(refusal.code, RefusalCode::NotLeader);
    assert_eq!(refusal.leader, Some(p as u16));
    assert_eq!(g.read(b, 1).unwrap_err().code, RefusalCode::NotLeader);
}

#[test]
fn a_new_primary_keeps_every_committed_batch_when_the_old_one_fails() {
    let mut g = Group::new(3, 3);
    assert!(g.run_until(5_000, |g| g.settled()));
    let old = g.primary().unwrap();
    let committed = g.commit_batches(5);
    g.crash(old);
    let rest: Vec<usize> = (0..3).filter(|&i| i != old).collect();
    assert!(
        g.run_until(10_000, |g| g.settled_among(&rest)),
        "the others take over"
    );
    let new = g.primary().unwrap();
    assert_ne!(new, old);
    for &(lsn, hash) in &committed {
        for &i in &rest {
            assert_eq!(
                g.replica(i).hash_at(lsn),
                Some(hash),
                "replica {i} keeps {lsn:?}"
            );
        }
    }
    let more = g.commit_batches(3);
    g.start(old);
    assert!(
        g.run_until(10_000, |g| g.settled()),
        "the old primary catches up"
    );
    for &(lsn, hash) in committed.iter().chain(&more) {
        assert_eq!(g.replica(old).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_restarted_primary_does_not_take_up_its_old_view_again() {
    let mut g = Group::new(3, 4);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    g.commit_batches(2);
    g.crash(p);
    g.nodes[p].roles.clear();
    g.start(p);
    // It starts a view change at once, before anyone else noticed.
    assert_eq!(g.replica(p).role(), Role::ViewChange);
    assert_eq!(g.replica(p).view(), view + 1);
    assert!(g.run_until(10_000, |g| g.settled()));
    assert!(
        !g.nodes[p].roles.contains(&(view, Role::Primary)),
        "it never acted as primary of its old view"
    );
    assert!(g.replica(p).view() > view);
}

#[test]
fn a_replica_without_a_trusted_superblock_recovers_before_it_takes_part() {
    let mut g = Group::new(3, 5);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(4);
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.crash(b);
    g.nodes[b].store.superblock = None;
    g.recording = true;
    g.start(b);
    assert_eq!(g.replica(b).role(), Role::Recovering);
    assert!(g.run_until(5_000, |g| g.replica(b).role() != Role::Recovering));
    // While it recovered, it asked and said nothing else.
    let said = g.sent_as(b, Role::Recovering);
    assert!(!said.is_empty());
    assert!(said.iter().all(|m| matches!(m, Body::Recovery { .. })));
    assert_eq!(g.replica(b).counters().recoveries, 1);
    assert!(g.run_until(10_000, |g| g.settled()));
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_recovering_replica_does_not_take_its_own_old_view_for_the_groups() {
    // The primary loses its superblock: the others must move to a later view
    // before it can learn the group's view, since a recovering replica takes
    // its answer from the primary of the highest view it hears of.
    let mut g = Group::new(3, 6);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(3);
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    g.crash(p);
    g.nodes[p].store.superblock = None;
    g.start(p);
    assert_eq!(g.replica(p).role(), Role::Recovering);
    assert!(g.run_until(20_000, |g| g.settled()));
    assert!(g.replica(p).view() > view);
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(p).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_replica_that_recovered_takes_no_part_in_a_view_change_until_it_has_followed_a_primary() {
    let mut g = Group::new(3, 13);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (b, c) = ((p + 1) % 3, (p + 2) % 3);
    // The batches are committed by the primary and `b` alone.
    g.crash(c);
    let committed = g.commit_batches(3);
    let first = committed[0].0;
    // `b` loses its superblock but keeps its log, which holds them.
    g.crash(b);
    g.nodes[b].store.superblock = None;
    // `c` comes back hearing the primary but unable to reach it, so it
    // follows the view without fetching what it missed.
    g.blocked[c][p] = true;
    g.start(c);
    assert!(g.run_until(1_000, |g| g.replica(c).role() == Role::Backup));
    assert!(g.replica(c).head() < first);
    // `b` recovers into the view; before it can bring its log into line,
    // the primary is cut off.
    g.start(b);
    assert!(g.run_until(1_000, |g| g.replica(b).role() == Role::Backup));
    g.isolate(p, true);
    g.recording = true;
    let roles = (g.nodes[b].roles.len(), g.nodes[c].roles.len());
    g.run(5_000);
    // Offered with no log view, `b`'s log would rank below `c`'s, which
    // lacks the committed batches, and a view of the two would lose them.
    // It says nothing in a view change, and leads none.
    let spoke = g.sent.iter().any(|(from, _, m, _)| {
        *from as usize == b && matches!(m.body, Body::StartViewChange | Body::DoViewChange { .. })
    });
    assert!(
        !spoke,
        "the replica that recovered took part in a view change"
    );
    let led = g.nodes[b].roles[roles.0..]
        .iter()
        .chain(&g.nodes[c].roles[roles.1..])
        .any(|&(_, role)| role == Role::Primary);
    assert!(!led, "a view started without the batches");
    g.isolate(p, false);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    for &(lsn, hash) in &committed {
        for i in 0..3 {
            assert_eq!(g.replica(i).hash_at(lsn), Some(hash), "replica {i}");
        }
    }
}

#[test]
fn a_replica_that_lost_its_disk_takes_no_part_in_a_view_change_and_leads_none_until_it_has_recovered()
 {
    let mut g = Group::new(3, 15);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let (b, c) = ((p + 1) % 3, (p + 2) % 3);
    let mut committed = g.commit_batches(2);
    // `b` is away while the primary and `c` commit three more batches.
    g.crash(b);
    committed.extend(g.commit_batches(3));
    // `c` loses its disk, and the primary stops: only the primary's disk
    // holds the last three batches.
    g.crash(c);
    g.nodes[c].store = Store::default();
    g.crash(p);
    g.start(b);
    g.start(c);
    assert_eq!(g.replica(c).role(), Role::Recovering);
    assert_eq!(g.replica(c).head(), Lsn(0));
    let roles = (g.nodes[b].roles.len(), g.nodes[c].roles.len());
    g.recording = true;
    g.run(5_000);
    // Offered as a log, `c`'s empty one would be the second of a view with
    // `b`, whose log lacks the last three batches, and that view would
    // start without them. It says nothing in a view change, and leads none.
    let spoke = g.sent.iter().any(|(from, _, m, _)| {
        *from as usize == c && matches!(m.body, Body::StartViewChange | Body::DoViewChange { .. })
    });
    assert!(
        !spoke,
        "the replica that lost its disk took part in a view change"
    );
    let led = g.nodes[b].roles[roles.0..]
        .iter()
        .chain(&g.nodes[c].roles[roles.1..])
        .any(|&(_, role)| role == Role::Primary);
    assert!(!led, "a view started without the batches");
    g.start(p);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    for &(lsn, hash) in &committed {
        for i in 0..3 {
            assert_eq!(g.replica(i).hash_at(lsn), Some(hash), "replica {i}");
        }
    }
}

#[test]
fn a_primary_alone_with_a_damaged_batch_steps_down_so_that_the_group_goes_on() {
    let mut g = Group::new(3, 14);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(3);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let view = g.replica(p).view();
    // A batch only the primary ever holds.
    g.isolate(p, true);
    let only = g.submit(p, &[b"only here"]).unwrap();
    g.run(5);
    // Every replica goes down. The primary comes back alone, and alone it
    // raises no view after the one it left. It is asked for the view that
    // is its own again, as a peer that raises its view without asking
    // would ask it; then the others come back, and its log, the longest,
    // is chosen.
    for i in 0..3 {
        g.crash(i);
    }
    g.isolate(p, false);
    g.start(p);
    let again = view + 3;
    g.run(3_000);
    assert_eq!(g.replica(p).view(), view + 1, "it raised its view alone");
    let peer = ((p + 1) % 3) as u16;
    g.call(p, |r, now, out| {
        let asks = Message::new(CLUSTER, 0, peer, again, Body::StartViewChange);
        r.receive(now, asks, out)
    });
    assert!(g.run_until(20_000, |g| g.replica(p).view() == again));
    for i in (0..3).filter(|&i| i != p) {
        g.start(i);
    }
    assert!(g.run_until(5_000, |g| g.replica(p).role() == Role::Primary));
    assert_eq!(g.replica(p).view(), again);
    // Now the batch is damaged on its disk, and it is in no replica's
    // memory: no peer can supply it, nothing after it can commit, and the
    // backups hear their primary and never time out.
    g.nodes[p].store.damage_body(only.0);
    assert!(g.run_until(20_000, |g| g.settled()), "the group settles");
    assert!(g.replica(p).counters().found_faulty >= 1);
    assert_ne!(g.primary(), Some(p), "the primary stepped down");
    let last = committed[2].0;
    for i in 0..3 {
        assert_eq!(g.replica(i).head(), last, "replica {i}");
        for &(lsn, hash) in &committed {
            assert_eq!(g.replica(i).hash_at(lsn), Some(hash));
        }
    }
    assert!(g.nodes[p].store.truncated.contains(&last.0));
}

#[test]
fn a_damaged_committed_batch_is_repaired_from_a_peer_and_never_truncated() {
    let mut g = Group::new(3, 7);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(6);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    // Damage two committed batches on a backup's disk, one of them the
    // last, and start it again.
    g.crash(b);
    let (second, _) = committed[1];
    let (last, _) = committed[5];
    g.nodes[b].store.damage_body(second.0);
    g.nodes[b].store.damage_body(last.0);
    g.start(b);
    assert_eq!(
        g.replica(b).faulty(),
        2,
        "both are found faulty, not absent"
    );
    assert_eq!(
        g.replica(b).head(),
        last,
        "the log still ends at the last batch"
    );
    assert!(g.run_until(10_000, |g| g.settled()), "the group settles");
    assert_eq!(g.replica(b).faulty(), 0);
    assert!(g.replica(b).counters().repaired >= 2);
    assert!(
        g.nodes[b].store.truncated.is_empty(),
        "nothing was truncated: {:?}",
        g.nodes[b].store.truncated
    );
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    }
    // The disk holds the very bytes the primary holds.
    for &(lsn, _) in &committed {
        assert_eq!(
            g.nodes[b].store.batches[&lsn.0],
            g.nodes[p].store.batches[&lsn.0]
        );
    }
}

#[test]
fn a_batch_damaged_while_the_replica_runs_is_found_by_reading_back_and_repaired() {
    let mut g = Group::new(3, 8);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(4);
    assert!(g.run_until(2_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 2) % 3;
    let (lsn, hash) = committed[2];
    g.nodes[b].store.damage_body(lsn.0);
    assert!(
        g.run_until(5_000, |g| g.replica(b).counters().found_faulty >= 1),
        "reading back finds it"
    );
    assert!(g.run_until(5_000, |g| g.settled() && g.replica(b).faulty() == 0));
    assert!(g.replica(b).counters().repaired >= 1);
    assert!(g.nodes[b].store.truncated.is_empty());
    assert_eq!(g.replica(b).hash_at(lsn), Some(hash));
    assert_eq!(
        g.nodes[b].store.batches[&lsn.0],
        g.nodes[p].store.batches[&lsn.0]
    );
}

#[test]
fn a_last_batch_whose_header_is_lost_is_repaired_when_the_superblock_vouches_for_it() {
    let mut g = Group::tuned(3, 9, |c| c.commit_every = 1);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(2);
    let p = g.primary().unwrap();
    let last = g.submit(p, &[b"three", b"four", b"five"]).unwrap();
    let hash = g.replica(p).hash_at(last).unwrap();
    assert!(g.run_until(2_000, |g| g.settled() && g.replica(p).commit() == last));
    let b = (p + 1) % 3;
    g.crash(b);
    assert_eq!(g.nodes[b].store.superblock.unwrap().commit_lsn, last);
    let first = last.0 - 2;
    g.nodes[b].store.damage_header(first);
    g.start(b);
    assert_eq!(g.replica(b).head(), last, "the superblock gives its end");
    assert_eq!(g.replica(b).hash_at(last), Some(hash), "and its chain hash");
    assert!(g.run_until(10_000, |g| g.settled()));
    assert!(g.nodes[b].store.truncated.is_empty());
    assert_eq!(
        g.nodes[b].store.batches[&first],
        g.nodes[p].store.batches[&first]
    );
}

#[test]
fn a_backup_drops_an_uncommitted_suffix_the_new_primary_does_not_have() {
    let mut g = Group::new(3, 10);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(2);
    let old = g.primary().unwrap();
    g.isolate(old, true);
    // The old primary appends batches no one else will ever hold.
    let stray = g.submit(old, &[b"stray one"]).unwrap();
    g.submit(old, &[b"stray two"]).unwrap();
    let rest: Vec<usize> = (0..3).filter(|&i| i != old).collect();
    assert!(g.run_until(10_000, |g| g.settled_among(&rest)));
    let more = g.commit_batches(3);
    assert_eq!(
        g.replica(old).commit(),
        committed[1].0,
        "the stray batches never commit"
    );
    g.isolate(old, false);
    assert!(g.run_until(10_000, |g| g.settled()));
    let cuts = &g.nodes[old].store.truncated;
    assert!(!cuts.is_empty(), "the stray batches are dropped");
    assert!(
        cuts.iter().all(|&a| a >= committed[1].0.0),
        "never at or below the commit point"
    );
    assert!(stray.0 > committed[1].0.0);
    for &(lsn, hash) in committed.iter().chain(&more) {
        assert_eq!(g.replica(old).hash_at(lsn), Some(hash));
    }
}

#[test]
fn a_read_waits_for_a_round_of_heartbeats_and_fails_if_the_primary_leaves_its_view() {
    let mut g = Group::new(3, 11);
    assert!(g.run_until(5_000, |g| g.settled()));
    g.commit_batches(2);
    let p = g.primary().unwrap();
    let head = g.replica(p).head();
    g.read(p, 1).unwrap();
    assert!(g.nodes[p].reads.is_empty(), "not before the backups answer");
    assert!(g.run_until(100, |g| !g.nodes[p].reads.is_empty()));
    assert_eq!(g.nodes[p].reads, vec![(1, Ok(head))]);

    // Cut off from the backups, the primary cannot answer a read: another
    // primary may already have taken over.
    g.isolate(p, true);
    g.read(p, 2).unwrap();
    let rest: Vec<usize> = (0..3).filter(|&i| i != p).collect();
    assert!(g.run_until(10_000, |g| g.settled_among(&rest)));
    assert_eq!(g.nodes[p].reads.len(), 1, "the read waits");
    g.isolate(p, false);
    assert!(g.run_until(10_000, |g| g.settled()));
    let (id, answer) = g.nodes[p].reads[1].clone();
    assert_eq!(id, 2);
    assert_eq!(answer.unwrap_err().code, RefusalCode::NotLeader);
}

#[test]
fn a_replica_whose_disk_fails_stops_and_the_others_go_on() {
    let mut g = Group::new(3, 12);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let b = (p + 1) % 3;
    g.nodes[b].store.fail_next = true;
    g.commit_batches(3);
    assert_eq!(g.replica(b).role(), Role::Stopped);
    assert_eq!(g.read(b, 1).unwrap_err().code, RefusalCode::Stopped);
    g.crash(b);
    g.start(b);
    assert!(g.run_until(10_000, |g| g.settled()));
}

#[test]
fn a_single_replica_commits_on_its_own() {
    let mut g = Group::new(1, 13);
    assert!(g.run_until(5_000, |g| g.settled()));
    let committed = g.commit_batches(3);
    g.crash(0);
    g.start(0);
    assert!(g.run_until(5_000, |g| g.settled()));
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(0).hash_at(lsn), Some(hash));
    }
}

#[test]
fn five_replicas_go_on_with_two_lost_and_catch_up_when_they_return() {
    let mut g = Group::new(5, 14);
    assert!(g.run_until(5_000, |g| g.settled()));
    let p = g.primary().unwrap();
    let a = (p + 1) % 5;
    let b = (p + 2) % 5;
    g.crash(a);
    g.crash(b);
    let committed = g.commit_batches(4);
    g.crash(p);
    let rest: Vec<usize> = (0..5).filter(|&i| i != a && i != b && i != p).collect();
    g.start(p);
    let mut three = rest.clone();
    three.push(p);
    assert!(g.run_until(20_000, |g| g.settled_among(&three)));
    g.start(a);
    g.start(b);
    assert!(g.run_until(20_000, |g| g.settled()));
    for (_, r) in g.up() {
        for &(lsn, hash) in &committed {
            assert_eq!(r.hash_at(lsn), Some(hash));
        }
    }
}

fn superblock(commit: u64, hash: u64) -> SuperblockState {
    SuperblockState {
        cluster_id: CLUSTER,
        partition: 0,
        view: 1,
        voted_view: 1,
        commit_lsn: Lsn(commit),
        commit_chain_hash: hash,
        base: Lsn::ZERO,
        base_chain_hash: 0,
        recovering: false,
        exposed: false,
        q_rec: 0,
        incarnation: 0,
        incarnation_at: 0,
        read_only_fence: Default::default(),
    }
}

#[test]
fn a_log_that_ends_before_its_superblocks_commit_point_is_not_trusted_and_a_replica_alone_refuses_it()
 {
    let boot = Boot {
        superblock: Some(superblock(5, 99)),
        area: None,
        batches: Vec::new(),
        repairs: true,
    };
    // In a group, the replica recovers from its peers, and the first thing
    // it writes says so.
    let mut out = Vec::new();
    let config = Config::new(CLUSTER, 0, 1, 3, 1);
    let r = Replica::new(config, boot.clone(), 0, &mut out).expect("it starts");
    assert_eq!(r.role(), Role::Recovering);
    let first = out.iter().find_map(|o| match o {
        Output::Disk(op) => Some(op.clone()),
        _ => None,
    });
    assert!(
        first
            .as_ref()
            .and_then(DiskOp::superblock_state)
            .is_some_and(|s| s.recovering)
    );
    // Alone, it has no peer to recover from.
    let alone = Config::new(CLUSTER, 0, 0, 1, 1);
    assert_eq!(
        Replica::new(alone, boot, 0, &mut Vec::new()).err(),
        Some(BootError(
            "the log ends before the superblock's commit point"
        ))
    );
}

#[test]
fn a_log_with_a_gap_or_another_clusters_superblock_is_refused() {
    let gap = Boot {
        superblock: None,
        area: None,
        batches: vec![
            Found {
                first: 1,
                header: None,
                intact: false,
                marked: false,
            },
            Found {
                first: 1,
                header: None,
                intact: false,
                marked: false,
            },
        ],
        repairs: true,
    };
    let mut out = Vec::new();
    assert!(Replica::new(Config::new(CLUSTER, 0, 1, 3, 1), gap, 0, &mut out).is_err());
    let other = Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER + 1,
            ..superblock(0, 0)
        }),
        area: None,
        batches: Vec::new(),
        repairs: true,
    };
    assert!(Replica::new(Config::new(CLUSTER, 0, 1, 3, 1), other, 0, &mut out).is_err());
}
