//! Deterministic simulation acceptance tests for replicated blob storage and
//! leader-only sinks in a consensus group.
//!
//! Environment overrides for the multi-seed chaos test:
//! `ZR_SIM_SEED` runs one seed alone; `ZR_SIM_SEEDS` sets how many seeds run
//! (default 20); `ZR_SIM_STEPS` sets how many steps each seed runs (default
//! 400).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use zero_rs_sim::{
    BlobChunkDamage, BlobWorldConfig, CLUSTER_BLOB_DIR, ClusterConfig, ClusterWorld, NetFaults,
};
use zr_base::Rng;
use zr_blob::verify_blobs;
use zr_core::{
    BlobRef, Committed, IdemKey, Lsn, Nanos, PartitionId, Refusal, RefusalCode, Sink, SinkError,
    SinkEvent, SinkMode, Timestamp,
};
use zr_engine::Outcome;
use zr_testkit::inbox::Command;

const MS: Nanos = 1_000_000;
const DEFAULT_SEEDS: u64 = 20;
const DEFAULT_STEPS: u64 = 400;

fn calm_config(seed: u64, replicas: u16, latency: (Nanos, Nanos)) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults {
        latency,
        ..NetFaults::none()
    };
    cfg.max_drift_ppm = 0;
    cfg.max_offset = 0;
    cfg.snapshot_every = u64::MAX;
    cfg
}

fn fast_release_tune(c: &mut zr_cluster::Config) {
    c.release_step = 1;
    c.snapshot_chunk = 256;
    c.snapshot_window = 4;
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

fn make_body(tag: u8, len: usize) -> Bytes {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(tag.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8));
    }
    Bytes::from(out)
}

fn wait_primary(world: &mut ClusterWorld, within: Nanos) -> usize {
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(p) = world.primary() {
            return p;
        }
        world.advance(2 * MS);
    }
    panic!("no primary elected within {} ms", within / MS);
}

fn upload_ok(world: &mut ClusterWorld, node: usize, data: Bytes, within: Nanos) -> BlobRef {
    let id = world.store_blob(node, data).expect("offer accepted");
    match wait_upload(world, id, within) {
        Ok(blob) => blob,
        Err(r) => panic!("upload on replica {node} failed: {r:?}"),
    }
}

fn wait_upload(world: &mut ClusterWorld, id: u64, within: Nanos) -> Result<BlobRef, Refusal> {
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(res) = world.take_blob_stored(id) {
            return res;
        }
        world.advance(2 * MS);
    }
    panic!("upload {id} did not finish within {} ms", within / MS);
}

fn load_bytes(world: &mut ClusterWorld, node: usize, blob: BlobRef, within: Nanos) -> Bytes {
    let id = world.load_blob(node, blob).expect("load accepted");
    let deadline = world.now() + within;
    while world.now() < deadline {
        if let Some(res) = world.take_blob_loaded(id) {
            return res.unwrap_or_else(|r| panic!("load on replica {node} failed: {r:?}"));
        }
        world.advance(2 * MS);
    }
    panic!("load {id} on replica {node} timed out");
}

fn commit_deliver(
    world: &mut ClusterWorld,
    mailbox: &[u8],
    idem: u128,
    blob: BlobRef,
    within: Nanos,
) -> (usize, Lsn) {
    let deadline = world.now() + within;
    while world.now() < deadline {
        let Some(p) = world.primary() else {
            world.advance(2 * MS);
            continue;
        };
        let Some(tok) =
            world.deliver_inbox(p, mailbox, Some(IdemKey(idem)), Command::Deliver(blob))
        else {
            world.advance(2 * MS);
            continue;
        };
        let step_deadline = (world.now() + 500 * MS).min(deadline);
        while world.now() < step_deadline {
            if let Some(out) = world.take_inbox_outcome(tok) {
                match out {
                    Outcome::Accepted { position, .. } => return (p, position.lsn),
                    Outcome::Refused(r)
                        if matches!(
                            r.code,
                            RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Stopped
                        ) =>
                    {
                        break;
                    }
                    other => panic!("unexpected inbox outcome: {other:?}"),
                }
            }
            world.advance(2 * MS);
        }
        world.advance(5 * MS);
    }
    panic!("deliver {blob} did not commit within {} ms", within / MS);
}

fn assert_all_blob_dirs_clean(world: &ClusterWorld, replicas: usize) {
    for i in 0..replicas {
        let report = verify_blobs(world.disk(i).dir(CLUSTER_BLOB_DIR).as_ref(), false)
            .unwrap_or_else(|e| panic!("verify_blobs on replica {i} failed: {e}"));
        assert!(
            report.is_clean(),
            "replica {i} blob store not clean: {:?}",
            report.findings
        );
    }
}

#[derive(Default)]
struct SharedSinkState {
    position: Lsn,
    records: BTreeMap<Lsn, (Vec<u8>, Vec<Vec<u8>>)>,
    deliveries: Vec<(usize, Lsn)>,
    repeats: Vec<(usize, usize, Lsn)>,
    first_sender: BTreeMap<Lsn, usize>,
}

struct SharedSink {
    node: usize,
    state: Arc<Mutex<SharedSinkState>>,
}

impl Sink for SharedSink {
    fn name(&self) -> &str {
        "shared-outbox"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(self.state.lock().unwrap().position)
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut s = self.state.lock().unwrap();
        for rec in batch {
            let entry = (
                rec.key.to_vec(),
                rec.facts.iter().map(|f| f.to_vec()).collect::<Vec<_>>(),
            );
            if let Some(prev) = s.records.get(&rec.lsn) {
                assert_eq!(prev, &entry, "sink saw conflicting record at {}", rec.lsn);
                let orig = s.first_sender[&rec.lsn];
                s.repeats.push((orig, self.node, rec.lsn));
            } else {
                s.records.insert(rec.lsn, entry);
                s.first_sender.insert(rec.lsn, self.node);
            }
            s.deliveries.push((self.node, rec.lsn));
            if rec.lsn > s.position {
                s.position = rec.lsn;
            }
        }
        Ok(())
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        match event {
            SinkEvent::ReseedRequired { .. } => Ok(()),
            _ => Ok(()),
        }
    }
}

#[derive(Default)]
struct EveryNodeSinkState {
    records: BTreeMap<Lsn, (Vec<u8>, Vec<Vec<u8>>)>,
    high: Lsn,
    reseeded: bool,
}

struct EveryNodeSink {
    state: Arc<Mutex<EveryNodeSinkState>>,
}

impl Sink for EveryNodeSink {
    fn name(&self) -> &str {
        "every-node-outbox"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        let s = self.state.lock().unwrap();
        Ok(if s.reseeded { Lsn::ZERO } else { s.high })
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut s = self.state.lock().unwrap();
        for rec in batch {
            if !s.reseeded {
                assert_eq!(
                    rec.lsn,
                    s.high.next(),
                    "every-node sink saw out-of-order/gap lsn {} after {}",
                    rec.lsn,
                    s.high
                );
            }
            let entry = (
                rec.key.to_vec(),
                rec.facts.iter().map(|f| f.to_vec()).collect::<Vec<_>>(),
            );
            if let Some(prev) = s.records.get(&rec.lsn) {
                assert_eq!(
                    prev, &entry,
                    "every-node sink saw conflicting record at {}",
                    rec.lsn
                );
            } else {
                s.records.insert(rec.lsn, entry);
            }
            if rec.lsn > s.high {
                s.high = rec.lsn;
            }
        }
        Ok(())
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        match event {
            SinkEvent::ReseedRequired { .. } => {
                self.state.lock().unwrap().reseeded = true;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

#[test]
fn a_group_of_three_with_blobs_runs_a_leader_only_sink_on_its_primary_alone_and_the_next_primary_takes_it_over()
 {
    let cfg = calm_config(101, 3, (200_000, 500_000));
    let bcfg = BlobWorldConfig {
        blob_ttl: 30_000 * MS,
        sweep_every: 2_000 * MS,
        sink_poll: Duration::from_millis(20),
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    world.set_blob_auto_stamp(false);

    let sink_state = Arc::new(Mutex::new(SharedSinkState::default()));
    let state_for_factory = sink_state.clone();
    world.attach_blob_sink(SinkMode::LeaderOnly, move |node| {
        Box::new(SharedSink {
            node,
            state: state_for_factory.clone(),
        })
    });

    let p1 = wait_primary(&mut world, 2_000 * MS);
    let backup1 = (p1 + 1) % 3;
    let refused = world
        .store_blob(backup1, make_body(0xee, 128))
        .expect_err("backup must refuse uploads");
    assert_eq!(refused.code, RefusalCode::NotLeader);
    let mut expected: Vec<(BlobRef, Bytes)> = Vec::new();
    let mut last_before = Lsn::ZERO;
    for k in 0..4usize {
        let body = make_body(k as u8 + 1, 1024 + k * 517);
        let blob = upload_ok(&mut world, p1, body.clone(), 2_000 * MS);
        let (leader, lsn) = commit_deliver(&mut world, b"alice", (k + 1) as u128, blob, 2_000 * MS);
        assert_eq!(leader, p1);
        last_before = lsn;
        expected.push((blob, body));
    }

    let deadline = world.now() + 2_000 * MS;
    while sink_state.lock().unwrap().position < last_before && world.now() < deadline {
        world.advance(5 * MS);
    }
    // Let backups run several poll intervals to confirm they never deliver.
    for _ in 0..20 {
        world.advance(10 * MS);
    }
    let before_count = {
        let s = sink_state.lock().unwrap();
        assert_eq!(s.position, last_before);
        let senders: BTreeSet<usize> = s.deliveries.iter().map(|&(n, _)| n).collect();
        assert_eq!(
            senders,
            BTreeSet::from([p1]),
            "only primary {p1} may deliver before failover, saw {:?}",
            s.deliveries
        );
        s.deliveries.len()
    };

    // Crash the primary and verify the next primary resumes from Sink::position.
    world.crash(p1);
    let p2 = wait_primary(&mut world, 3_000 * MS);
    assert_ne!(p2, p1);

    let backup2 = (0..3).find(|&i| i != p1 && i != p2).unwrap();
    let refused = world
        .store_blob(backup2, make_body(0xef, 128))
        .expect_err("backup must refuse uploads after failover");
    assert_eq!(refused.code, RefusalCode::NotLeader);
    let mut last_after = last_before;
    for k in 4..8usize {
        let body = make_body(k as u8 + 1, 2048 + k * 313);
        let blob = upload_ok(&mut world, p2, body.clone(), 2_000 * MS);
        let (leader, lsn) = commit_deliver(&mut world, b"bob", (k + 1) as u128, blob, 3_000 * MS);
        assert_eq!(leader, p2);
        last_after = lsn;
        expected.push((blob, body));
    }

    let deadline = world.now() + 3_000 * MS;
    while sink_state.lock().unwrap().position < last_after && world.now() < deadline {
        world.advance(5 * MS);
    }
    {
        let s = sink_state.lock().unwrap();
        assert_eq!(s.position, last_after);
        let after_senders: BTreeSet<usize> = s.deliveries[before_count..]
            .iter()
            .map(|&(n, _)| n)
            .collect();
        assert_eq!(
            after_senders,
            BTreeSet::from([p2]),
            "only new primary {p2} may deliver after failover, saw {:?}",
            &s.deliveries[before_count..]
        );
    }

    // Bring the former primary back; settle and check every record and blob.
    world.restart(p1);
    world.settle_blobs(10_000 * MS).expect("group settles");
    let head = world.replica(p2).unwrap().head();
    let deadline = world.now() + 2_000 * MS;
    while sink_state.lock().unwrap().position < head && world.now() < deadline {
        world.advance(5 * MS);
    }
    {
        let s = sink_state.lock().unwrap();
        for lsn in 1..=head.0 {
            assert!(
                s.records.contains_key(&Lsn(lsn)),
                "shared sink missing committed record {lsn}"
            );
        }
        for &(orig, again, lsn) in &s.repeats {
            assert_ne!(
                orig, again,
                "same replica {orig} repeated record {lsn} without failover"
            );
        }
    }

    for (blob, body) in &expected {
        for i in 0..3 {
            let got = load_bytes(&mut world, i, *blob, 2_000 * MS);
            assert_eq!(&got, body, "replica {i} blob mismatch for {blob}");
        }
    }
    assert_all_blob_dirs_clean(&world, 3);
    world.check().expect("all cluster and blob rules hold");
}

#[test]
fn an_upload_is_answered_only_once_two_of_three_replicas_hold_its_body() {
    let mut cfg = calm_config(202, 3, (200_000, 500_000));
    cfg.tune = |c| c.election_timeout = 500 * MS;
    let bcfg = BlobWorldConfig {
        offer_timeout: 300 * MS,
        retry: 20 * MS,
        pause: 80 * MS,
        blob_ttl: 10_000 * MS,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    let p = wait_primary(&mut world, 2_000 * MS);
    let peer = (p + 1) % 3;
    let cut = (p + 2) % 3;

    // Cut the primary from both peers: upload must time out as Overloaded, not
    // succeed on a single replica.
    world.isolate(p, true);
    let body1 = make_body(0x11, 6_000);
    let id1 = world.store_blob(p, body1).expect("offer accepted");
    for _ in 0..50 {
        world.advance(5 * MS);
        assert!(
            world.take_blob_stored(id1).is_none(),
            "upload finished before offer_timeout while isolated"
        );
    }
    let res1 = wait_upload(&mut world, id1, 300 * MS);
    match res1 {
        Err(r) => assert_eq!(r.code, RefusalCode::Overloaded, "got {r:?}"),
        Ok(b) => panic!("upload {b} succeeded with only 1 of 3 replicas reachable"),
    }
    assert_eq!(world.blob_staged_count(p), 1);
    assert_eq!(world.blob_staged_count(peer), 0);
    assert_eq!(world.blob_staged_count(cut), 0);

    // Heal p <-> peer while keeping `cut` off: 2 of 3 is quorum (f + 1).
    world.heal_links();
    world.isolate(cut, true);
    let p2 = wait_primary(&mut world, 2_000 * MS);
    assert_ne!(p2, cut);
    let other = (0..3).find(|&i| i != p2 && i != cut).unwrap();
    let body2 = make_body(0x22, 6_000);
    let blob2 = upload_ok(&mut world, p2, body2.clone(), 1_000 * MS);
    assert!(world.blob_stat_local(p2, &blob2).is_some());
    assert!(world.blob_stat_local(other, &blob2).is_some());
    assert!(world.blob_stat_local(cut, &blob2).is_none());

    // Heal everything and confirm a commit spreads the body to `cut`.
    world.heal_links();
    commit_deliver(&mut world, b"alice", 1, blob2, 2_000 * MS);
    world.settle_blobs(10_000 * MS).expect("group settles");
    assert_eq!(load_bytes(&mut world, cut, blob2, 2_000 * MS), body2);
    assert_all_blob_dirs_clean(&world, 3);
    world.check().expect("rules hold");
}

#[test]
fn a_replica_that_crashes_during_a_blob_copy_never_keeps_half_a_body() {
    let cfg = calm_config(303, 3, (4 * MS, 4 * MS));
    let bcfg = BlobWorldConfig {
        chunk: 2048,
        window: 1,
        incoming: 4,
        retry: 20 * MS,
        pause: 80 * MS,
        offer_timeout: 2_000 * MS,
        blob_ttl: 30_000 * MS,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    let p = wait_primary(&mut world, 2_000 * MS);
    let recv = (p + 1) % 3;
    let cut = (p + 2) % 3;

    // Force `recv` to be the only peer receiving the multi-chunk body.
    world.isolate(cut, true);
    let body = make_body(0x33, 32 * 1024);
    let id = world.store_blob(p, body.clone()).expect("offer accepted");

    let deadline = world.now() + 200 * MS;
    while world.blob_active_transfers(recv) == 0 && world.now() < deadline {
        world.advance(MS);
    }
    assert!(
        world.blob_active_transfers(recv) > 0,
        "replica {recv} never started incoming transfer"
    );
    // Let a couple of chunks land on `recv` before crashing mid-copy.
    for _ in 0..16 {
        world.advance(MS);
    }
    assert!(
        world.blob_active_transfers(recv) > 0,
        "transfer completed too early before crash"
    );
    assert_eq!(world.blob_staged_count(recv), 0);
    let live_tmp: Vec<String> = world
        .disk(recv)
        .dir(CLUSTER_BLOB_DIR)
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.starts_with("write-") && n.ends_with(".tmp"))
        .collect();
    assert!(
        !live_tmp.is_empty(),
        "expected active temp file on replica {recv}"
    );

    world.crash(recv);

    // Also plant an uncleaned partial write temp file on `recv`'s disk to
    // verify FileBlobStore::open removes torn temp files on recovery.
    {
        let dir = world.disk(recv).dir(CLUSTER_BLOB_DIR);
        let mut partial = dir.create("write-00000000000000000099.tmp").unwrap();
        partial.write_at(0, b"half-a-body").unwrap();
        partial.sync().unwrap();
        dir.sync().unwrap();
        let before = verify_blobs(dir.as_ref(), false).unwrap();
        assert!(!before.is_clean(), "expected leftover temp file finding");
    }

    world.restart(recv);
    {
        let dir = world.disk(recv).dir(CLUSTER_BLOB_DIR);
        assert!(!dir.exists("write-00000000000000000099.tmp").unwrap());
        let report = verify_blobs(dir.as_ref(), false).unwrap();
        assert!(
            report.is_clean(),
            "findings after restart: {:?}",
            report.findings
        );
        assert_eq!(report.blobs_checked, 0);
        assert_eq!(report.staged_checked, 0);
    }
    assert_eq!(world.blob_staged_count(recv), 0);

    // Re-open all links; the upload completes whole on retry.
    world.heal_links();
    let blob = wait_upload(&mut world, id, 3_000 * MS).expect("upload completes after restart");
    commit_deliver(&mut world, b"alice", 1, blob, 2_000 * MS);
    world.settle_blobs(10_000 * MS).expect("group settles");
    for i in 0..3 {
        assert_eq!(load_bytes(&mut world, i, blob, 2_000 * MS), body);
    }
    assert_all_blob_dirs_clean(&world, 3);
    world.check().expect("rules hold");
}

#[test]
fn a_partition_during_a_blob_copy_delays_the_answer_and_loses_nothing() {
    let mut cfg = calm_config(404, 3, (4 * MS, 4 * MS));
    cfg.tune = |c| c.election_timeout = 500 * MS;
    let bcfg = BlobWorldConfig {
        chunk: 2048,
        window: 1,
        incoming: 4,
        retry: 20 * MS,
        pause: 80 * MS,
        offer_timeout: 900 * MS,
        blob_ttl: 30_000 * MS,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    let p = wait_primary(&mut world, 2_000 * MS);
    let r1 = (p + 1) % 3;
    let r2 = (p + 2) % 3;

    let body = make_body(0x44, 24 * 1024);
    let id = world.store_blob(p, body.clone()).expect("offer accepted");

    let deadline = world.now() + 200 * MS;
    while world.blob_active_transfers(r1) == 0
        && world.blob_active_transfers(r2) == 0
        && world.now() < deadline
    {
        world.advance(MS);
    }
    assert!(
        world.blob_active_transfers(r1) > 0 || world.blob_active_transfers(r2) > 0,
        "no peer started transfer before partition"
    );

    // Isolate the uploader shorter than offer_timeout and step-down; answer must wait.
    world.isolate(p, true);
    for _ in 0..50 {
        world.advance(5 * MS);
        assert!(
            world.take_blob_stored(id).is_none(),
            "upload resolved while uploader was partitioned"
        );
    }

    world.heal_links();
    let blob = wait_upload(&mut world, id, 2_000 * MS).expect("upload recovers after heal");
    commit_deliver(&mut world, b"alice", 1, blob, 2_000 * MS);
    world.settle_blobs(10_000 * MS).expect("group settles");
    for i in 0..3 {
        assert_eq!(load_bytes(&mut world, i, blob, 2_000 * MS), body);
    }
    assert_all_blob_dirs_clean(&world, 3);
    world.check().expect("rules hold");
}

#[test]
fn a_damaged_chunk_is_refused_and_asked_for_again() {
    let cfg = calm_config(505, 3, (500_000, 1_000_000));
    let bcfg = BlobWorldConfig {
        chunk: 1024,
        window: 2,
        incoming: 4,
        retry: 15 * MS,
        pause: 60 * MS,
        offer_timeout: 3_000 * MS,
        blob_ttl: 30_000 * MS,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    let p = wait_primary(&mut world, 2_000 * MS);
    let recv = (p + 1) % 3;
    let cut = (p + 2) % 3;

    // Part A: bit flip without updating CRC-32C is caught on chunk receive.
    world.isolate(cut, true);
    world.damage_blob_chunks((1, 2), BlobChunkDamage::BadCrc);
    let body_a = make_body(0x55, 16 * 1024);
    let id_a = world.store_blob(p, body_a.clone()).expect("offer a");
    let deadline = world.now() + 1_000 * MS;
    while world.blob_chunks_damaged() < 2 && world.now() < deadline {
        world.advance(MS);
    }
    assert!(world.blob_chunks_damaged() >= 2);
    world.damage_blob_chunks((0, 1), BlobChunkDamage::BadCrc);
    let blob_a = wait_upload(&mut world, id_a, 2_000 * MS).expect("upload a recovers");
    let c1 = world.blob_copier_counters(recv).unwrap();
    assert!(
        c1.bad_chunks > 0,
        "expected replica {recv} to reject bad-CRC chunks, got {c1:?}"
    );

    // Part B: bit flip with recomputed valid CRC-32C is caught by finish_copy
    // SHA-256 verification and the whole body is fetched again.
    let damaged_before = world.blob_chunks_damaged();
    world.damage_blob_chunks((1, 1), BlobChunkDamage::BadSha256);
    let body_b = make_body(0x66, 8 * 1024);
    let id_b = world.store_blob(p, body_b.clone()).expect("offer b");
    let deadline = world.now() + 1_000 * MS;
    while world.blob_chunks_damaged() == damaged_before && world.now() < deadline {
        world.advance(MS);
    }
    assert!(world.blob_chunks_damaged() > damaged_before);
    world.damage_blob_chunks((0, 1), BlobChunkDamage::BadSha256);
    let blob_b = wait_upload(&mut world, id_b, 2_000 * MS).expect("upload b recovers");
    let c1 = world.blob_copier_counters(recv).unwrap();
    assert!(
        c1.bad_bodies > 0,
        "expected replica {recv} to reject bad-SHA-256 body, got {c1:?}"
    );

    world.heal_links();
    commit_deliver(&mut world, b"alice", 1, blob_a, 2_000 * MS);
    commit_deliver(&mut world, b"alice", 2, blob_b, 2_000 * MS);
    world.settle_blobs(10_000 * MS).expect("group settles");
    for i in 0..3 {
        assert_eq!(load_bytes(&mut world, i, blob_a, 2_000 * MS), body_a);
        assert_eq!(load_bytes(&mut world, i, blob_b, 2_000 * MS), body_b);
    }
    assert_all_blob_dirs_clean(&world, 3);
    world.check().expect("rules hold");
}

#[test]
fn a_replica_that_lost_its_disk_holds_every_pinned_and_staged_blob_before_it_is_whole() {
    let mut cfg = calm_config(606, 3, (200_000, 500_000));
    cfg.snapshot_every = 4;
    cfg.tune = fast_release_tune;
    let bcfg = BlobWorldConfig {
        blob_ttl: 60_000 * MS,
        sweep_every: 2_000 * MS,
        pin_slack: 1,
        retry: 20 * MS,
        pause: 80 * MS,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    world.set_blob_auto_stamp(false);
    let p0 = wait_primary(&mut world, 2_000 * MS);
    let peer = (p0 + 1) % 3;
    let victim = (p0 + 2) % 3;

    let pinned_body = make_body(0x77, 10_000);
    let pinned_ref = upload_ok(&mut world, p0, pinned_body.clone(), 2_000 * MS);
    for k in 1..=14u128 {
        commit_deliver(&mut world, b"alice", k, pinned_ref, 2_000 * MS);
    }

    // Advance until both surviving replicas have saved snapshots and released
    // their logs past LSN 1, forcing a peer snapshot skip on `victim`.
    let deadline = world.now() + 5_000 * MS;
    while (world.replica(p0).unwrap().base() < Lsn(1)
        || world.replica(peer).unwrap().base() < Lsn(1))
        && world.now() < deadline
    {
        world.advance(5 * MS);
    }
    assert!(
        world.replica(p0).unwrap().base() >= Lsn(1)
            && world.replica(peer).unwrap().base() >= Lsn(1),
        "peers did not release log prefix"
    );

    // Wipe `victim`'s disk, then upload a staged blob (unnamed by any fact)
    // so both survivors hold it durably before `victim` returns.
    world.lose_disk(victim);
    let p = wait_primary(&mut world, 2_000 * MS);
    let q = (0..3).find(|&i| i != p && i != victim).unwrap();
    let staged_body = make_body(0x88, 7_500);
    let staged_ref = upload_ok(&mut world, p, staged_body.clone(), 2_000 * MS);
    assert!(
        world
            .blob_stat_local(p, &pinned_ref)
            .is_some_and(|s| s.staged.is_none())
    );
    assert!(
        world
            .blob_stat_local(q, &pinned_ref)
            .is_some_and(|s| s.staged.is_none())
    );
    assert!(
        world
            .blob_stat_local(p, &staged_ref)
            .is_some_and(|s| s.staged.is_some())
    );
    assert!(
        world
            .blob_stat_local(q, &staged_ref)
            .is_some_and(|s| s.staged.is_some())
    );

    // Restart `victim` with only the primary reachable (one whole peer): it
    // installs the snapshot, yet must NOT become whole until f + 1 = 2 other
    // whole replicas answer its list.
    world.cut(q, victim, true);
    world.cut(victim, q, true);
    world.restart(victim);
    for _ in 0..100 {
        world.advance(5 * MS);
        assert!(
            !world.blob_whole(victim),
            "replica {victim} became whole with only one other whole replica reachable"
        );
    }

    // Heal q <-> victim and stop on the very step `victim` becomes whole.
    world.heal_links();
    let deadline = world.now() + 10_000 * MS;
    while !world.blob_whole(victim) && world.now() < deadline {
        world.advance(2 * MS);
    }
    assert!(
        world.blob_whole(victim),
        "replica {victim} never became whole"
    );
    assert!(
        world.replica(victim).unwrap().base() >= Lsn(1),
        "replica {victim} should have installed a snapshot skipping LSN 1"
    );

    let st_pinned = world
        .blob_stat_local(victim, &pinned_ref)
        .expect("whole replica missing pinned blob");
    assert!(
        st_pinned.staged.is_none(),
        "pinned blob on replica {victim} should be permanent"
    );
    assert!(
        world.blob_stat_local(victim, &staged_ref).is_some(),
        "whole replica {victim} missing staged blob"
    );

    // Now the original uploader (`p`) loses its disk; both blobs still
    // load byte-for-byte intact from `victim`.
    world.lose_disk(p);
    assert_eq!(
        load_bytes(&mut world, victim, pinned_ref, 2_000 * MS),
        pinned_body
    );
    assert_eq!(
        load_bytes(&mut world, victim, staged_ref, 2_000 * MS),
        staged_body
    );

    world.restart(p);
    world.settle_blobs(10_000 * MS).expect("group settles");
    assert_eq!(
        load_bytes(&mut world, p, pinned_ref, 2_000 * MS),
        pinned_body
    );
    assert_eq!(
        load_bytes(&mut world, p, staged_ref, 2_000 * MS),
        staged_body
    );
    assert_all_blob_dirs_clean(&world, 3);
    world.check().expect("rules hold");
}

#[test]
fn a_fact_that_names_a_blob_nobody_stored_is_counted_missing_once_two_whole_replicas_say_so() {
    let cfg = calm_config(707, 3, (20 * MS, 20 * MS));
    let bcfg = BlobWorldConfig {
        retry: 25 * MS,
        pause: 80 * MS,
        blob_ttl: 30_000 * MS,
        pin_slack: 1,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    world.set_blob_auto_stamp(false);

    // Wipe replica 2 so it restarts NotWhole.
    world.lose_disk(2);
    let p = wait_primary(&mut world, 3_000 * MS);
    let q = if p == 0 { 1 } else { 0 };

    let ghost = BlobRef {
        hash: [0xAB; 32],
        len: 123,
    };
    let tok = world
        .deliver_inbox(p, b"alice", Some(IdemKey(1)), Command::Deliver(ghost))
        .expect("deliver submitted");

    // Step finely until primary p commits LSN 1; at that instant p's Get to q
    // is still in flight (~20 ms away), so isolating q blocks q's BlobNone.
    let deadline = world.now() + 2_000 * MS;
    while world.replica(p).unwrap().commit() < Lsn(1) && world.now() < deadline {
        world.advance(MS);
    }
    assert!(world.replica(p).unwrap().commit() >= Lsn(1));
    assert!(matches!(
        world.take_inbox_outcome(tok),
        Some(Outcome::Accepted { .. })
    ));

    world.isolate(q, true);
    world.restart(2);

    // Primary p is Whole (1 vote) and replica 2 is NotWhole (0 votes). Neither
    // may declare the ghost missing until a second whole replica confirms it.
    for _ in 0..60 {
        world.advance(5 * MS);
    }
    assert!(world.blob_whole(p));
    assert!(!world.blob_whole(2));
    assert_eq!(world.blob_missing(p), 0);
    assert_eq!(world.blob_wanted(p), 1);
    assert_eq!(world.blob_pinned_to(p), Lsn::ZERO);
    assert_eq!(world.blob_missing(2), 0);
    assert_eq!(world.blob_pinned_to(2), Lsn::ZERO);

    // Heal q: two whole replicas now confirm absence, missing increments once,
    // and every replica's pin checkpoint moves past LSN 1.
    world.heal_links();
    world.settle_blobs(10_000 * MS).expect("group settles");
    for i in 0..3 {
        assert_eq!(world.blob_missing(i), 1, "replica {i} missing count");
        assert_eq!(world.blob_wanted(i), 0, "replica {i} wanted count");
        assert!(world.blob_pinned_to(i) >= Lsn(1), "replica {i} pinned_to");
    }
    assert_all_blob_dirs_clean(&world, 3);
    world.check().expect("rules hold");
}

#[test]
fn a_staged_blob_no_fact_names_is_swept_on_every_replica_though_a_partition_is_idle() {
    let cfg = calm_config(808, 3, (200_000, 500_000));
    let bcfg = BlobWorldConfig {
        blob_ttl: 200 * MS,
        sweep_every: 80 * MS,
        pin_slack: 1,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    let p = wait_primary(&mut world, 2_000 * MS);

    let body = make_body(0x99, 4_096);
    let blob = upload_ok(&mut world, p, body, 1_000 * MS);
    let holders = (0..3)
        .filter(|&i| world.blob_stat_local(i, &blob).is_some())
        .count();
    assert!(holders >= 2);
    let head_before = world.replica(p).unwrap().head();

    // Send no client commands at all; idle stamping advances the commit-stamp
    // horizon so every replica sweeps the unnamed staged body.
    for _ in 0..60 {
        world.advance(20 * MS);
    }

    for i in 0..3 {
        assert!(
            world.replica(i).unwrap().head() > head_before,
            "replica {i} did not receive idle stamp records"
        );
        assert!(
            world.blob_horizon(i) > Timestamp(0),
            "replica {i} horizon stayed at zero"
        );
        assert_eq!(
            world.blob_staged_count(i),
            0,
            "replica {i} still holds staged blob"
        );
        assert!(
            world.blob_stat_local(i, &blob).is_none(),
            "replica {i} still stats swept blob"
        );
    }
    world.settle_blobs(10_000 * MS).expect("group settles");
    assert_all_blob_dirs_clean(&world, 3);
    world.check().expect("rules hold");
}

fn run_chaos_seed(seed: u64, steps: u64) -> Result<(), String> {
    let mut rng = Rng::new(seed ^ 0xb10b_c4a0_5eed_0001);
    let replicas = if seed.is_multiple_of(4) { 5 } else { 3 };
    let n = replicas as usize;
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.max_offset = 500 * MS;
    cfg.snapshot_every = rng.range(6, 20);
    let blob_ttl = rng.range(300 * MS, 1_500 * MS);
    let bcfg = BlobWorldConfig {
        chunk: [512, 1024, 4096][rng.below(3) as usize],
        window: [1, 2, 4][rng.below(3) as usize],
        incoming: rng.range(2, 4) as usize,
        retry: 20 * MS,
        pause: 100 * MS,
        offer_timeout: 600 * MS,
        load_timeout: 600 * MS,
        blob_ttl,
        sweep_every: rng.range(60 * MS, 200 * MS),
        pin_slack: rng.range(1, 4),
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    let leader_sink_state = Arc::new(Mutex::new(SharedSinkState::default()));
    let every_sink_states: Vec<Arc<Mutex<EveryNodeSinkState>>> = (0..n)
        .map(|_| Arc::new(Mutex::new(EveryNodeSinkState::default())))
        .collect();
    {
        let ls = leader_sink_state.clone();
        world.attach_blob_sink(SinkMode::LeaderOnly, move |node| {
            Box::new(SharedSink {
                node,
                state: ls.clone(),
            })
        });
    }
    {
        let es = every_sink_states.clone();
        world.attach_blob_sink(SinkMode::Every, move |node| {
            Box::new(EveryNodeSink {
                state: es[node].clone(),
            })
        });
    }
    world.damage_blob_chunks((1, 25), BlobChunkDamage::Mixed);
    let f = world.faults();
    let damaged = world.mark_damaged(f);

    let mut next_idem = 1u128;
    let mut pending_uploads: Vec<(u64, Bytes, Option<u64>)> = Vec::new();
    let mut answered: Vec<(BlobRef, Bytes, Option<u64>)> = Vec::new();
    let mut pending_cmds: Vec<(u64, BlobRef, Bytes, Option<u64>)> = Vec::new();
    let mut committed_live: Vec<(BlobRef, Bytes)> = Vec::new();
    let mut pending_loads: Vec<(u64, BlobRef, Bytes)> = Vec::new();
    let mut partition_until: Option<(Nanos, usize)> = None;

    for step in 0..steps {
        let dt = if step.is_multiple_of(90) {
            rng.range(40 * MS, 120 * MS)
        } else {
            rng.range(MS, 15 * MS)
        };
        world.advance(dt);

        // Drain completed uploads.
        let mut keep_up = Vec::new();
        for (id, body, min_exp) in pending_uploads.drain(..) {
            match world.take_blob_stored(id) {
                Some(Ok(blob)) => {
                    if answered.len() < 128 {
                        answered.push((blob, body, min_exp));
                    }
                }
                Some(Err(_)) => {}
                None => keep_up.push((id, body, min_exp)),
            }
        }
        pending_uploads = keep_up;

        // Drain completed commands; record ones guaranteed in-time on every clock.
        let mut keep_cmd = Vec::new();
        for (tok, blob, body, exp_opt) in pending_cmds.drain(..) {
            match world.take_inbox_outcome(tok) {
                Some(Outcome::Accepted { .. }) => {
                    let guaranteed_in_time = match exp_opt {
                        None => true,
                        Some(exp) => (0..n).all(|i| world.clock(i) <= exp),
                    };
                    if guaranteed_in_time && committed_live.len() < 64 {
                        committed_live.push((blob, body));
                    }
                }
                Some(_) => {}
                None => keep_cmd.push((tok, blob, body, exp_opt)),
            }
        }
        pending_cmds = keep_cmd;

        // Drain completed loads for guaranteed in-time committed blobs: they
        // must never return NotFound or wrong bytes.
        let mut keep_load = Vec::new();
        for (id, blob, body) in pending_loads.drain(..) {
            match world.take_blob_loaded(id) {
                Some(Ok(got)) => {
                    if got != body {
                        return Err(format!("seed {seed}: load {blob} returned wrong bytes"));
                    }
                }
                Some(Err(r)) if r.code == RefusalCode::NotFound => {
                    return Err(format!(
                        "seed {seed}: committed in-time blob {blob} returned NotFound: {r:?}"
                    ));
                }
                Some(Err(_)) => {}
                None => keep_load.push((id, blob, body)),
            }
        }
        pending_loads = keep_load;

        let up: Vec<usize> = (0..n).filter(|&i| !world.is_down(i)).collect();

        // Issue a new upload (mix of default staged, permanent, short-TTL late, empty).
        // Most uploads target the primary; occasional uploads hit a backup to
        // verify non-primary refusal.
        if pending_uploads.len() < 12 && !up.is_empty() && rng.chance(1, 5) {
            let node = if rng.chance(4, 5) {
                world
                    .primary()
                    .unwrap_or_else(|| up[rng.below(up.len() as u64) as usize])
            } else {
                up[rng.below(up.len() as u64) as usize]
            };
            let is_non_primary = world
                .replica(node)
                .is_some_and(|r| r.role() != zr_cluster::Role::Primary);
            let len = if rng.chance(1, 10) {
                0
            } else {
                rng.range(1, 6144) as usize
            };
            let body = make_body(rng.below(256) as u8, len);
            let mode = rng.below(5);
            let res = match mode {
                0 => {
                    let r = world.store_blob_with_expiry(node, body.clone(), None);
                    r.map(|id| (id, None))
                }
                1 => {
                    let short = Timestamp(world.clock(node).saturating_add(30 * MS).max(1));
                    let r = world.store_blob_with_expiry(node, body.clone(), Some(short));
                    r.map(|id| (id, Some(short.0)))
                }
                _ => {
                    let exp_floor = world.clock(node).saturating_add(blob_ttl).max(1);
                    let r = world.store_blob(node, body.clone());
                    r.map(|id| (id, Some(exp_floor)))
                }
            };
            if let Ok((id, exp_opt)) = res {
                if is_non_primary {
                    return Err(format!(
                        "seed {seed}: non-primary replica {node} accepted upload {id}"
                    ));
                }
                pending_uploads.push((id, body, exp_opt));
            }
        }

        // Issue an Inbox command (in-time, closed mailbox, or ghost blob).
        if pending_cmds.len() < 16
            && let Some(p) = world.primary()
            && rng.chance(1, 3)
        {
            let choice = rng.below(10);
            if choice == 0 {
                let mut hash = [0u8; 32];
                hash[0] = (step & 0xff) as u8;
                hash[1] = (seed & 0xff) as u8;
                hash[2] = 0xfe;
                let ghost = BlobRef { hash, len: 77 };
                let idem = next_idem;
                next_idem += 1;
                let _ =
                    world.deliver_inbox(p, b"alice", Some(IdemKey(idem)), Command::Deliver(ghost));
            } else if !answered.is_empty() {
                let (blob, body, exp_opt) =
                    answered[rng.below(answered.len() as u64) as usize].clone();
                let mailbox: &[u8] = if choice == 1 { b"nobody" } else { b"alice" };
                let idem = next_idem;
                next_idem += 1;
                if let Some(tok) =
                    world.deliver_inbox(p, mailbox, Some(IdemKey(idem)), Command::Deliver(blob))
                    && mailbox != b"nobody"
                {
                    pending_cmds.push((tok, blob, body, exp_opt));
                }
            }
        }

        // Randomly load a committed in-time blob from any up replica.
        if pending_loads.len() < 8
            && !committed_live.is_empty()
            && !up.is_empty()
            && rng.chance(1, 6)
        {
            let node = up[rng.below(up.len() as u64) as usize];
            let (blob, body) =
                committed_live[rng.below(committed_live.len() as u64) as usize].clone();
            if let Ok(id) = world.load_blob(node, blob) {
                pending_loads.push((id, blob, body));
            }
        }

        // Faults within the f-replica fault model: keep at least f + 1 healthy,
        // whole, caught-up replicas so absence quorums and wholeness sync can
        // complete, and restrict full disk loss to the marked f replicas.
        if partition_until.is_some_and(|(t, _)| world.now() >= t) {
            partition_until = None;
            world.heal_links();
        }
        let isolated = partition_until.map(|(_, v)| v);
        let max_base = (0..n)
            .filter_map(|i| world.replica(i).map(zr_cluster::Replica::base))
            .max()
            .unwrap_or(Lsn::ZERO);
        let is_healthy_whole = |w: &ClusterWorld, i: usize| -> bool {
            isolated != Some(i)
                && w.blob_whole(i)
                && w.blob_pinned_to(i) >= max_base
                && w.replica(i).is_some_and(|r| {
                    !matches!(
                        r.role(),
                        zr_cluster::Role::Recovering | zr_cluster::Role::Stopped
                    ) && r.commit() >= max_base
                })
        };
        let healthy_count = (0..n).filter(|&i| is_healthy_whole(&world, i)).count();
        let faultable_up: Vec<usize> = up
            .iter()
            .copied()
            .filter(|&i| !is_healthy_whole(&world, i) || healthy_count > f + 1)
            .collect();

        if !faultable_up.is_empty() && rng.chance(1, 45) {
            let target = faultable_up[rng.below(faultable_up.len() as u64) as usize];
            if rng.chance(1, 2) {
                world.crash(target);
            } else {
                world.kill(target);
            }
            world.restart_after(target, rng.range(10 * MS, 120 * MS));
        } else if !faultable_up.is_empty() && rng.chance(1, 60) {
            let target = faultable_up[rng.below(faultable_up.len() as u64) as usize];
            world.stall(target, rng.range(10 * MS, 80 * MS));
        } else if !damaged.is_empty() && healthy_count == n && rng.chance(1, 90) {
            let target = damaged[rng.below(damaged.len() as u64) as usize];
            if !world.is_down(target) {
                world.lose_disk(target);
                world.restart_after(target, rng.range(20 * MS, 120 * MS));
            }
        }

        if partition_until.is_none() && rng.chance(1, 40) {
            let healthy_now = (0..n).filter(|&i| is_healthy_whole(&world, i)).count();
            let candidates: Vec<usize> = (0..n)
                .filter(|&i| !is_healthy_whole(&world, i) || healthy_now > f + 1)
                .collect();
            if !candidates.is_empty() {
                let victim = candidates[rng.below(candidates.len() as u64) as usize];
                world.isolate(victim, true);
                partition_until = Some((world.now() + rng.range(20 * MS, 200 * MS), victim));
            }
        }
    }

    world
        .settle_blobs(30_000 * MS)
        .map_err(|v| format!("seed {seed}: {v}"))?;
    world.check().map_err(|f| format!("{f}"))?;
    let head = (0..n)
        .filter_map(|i| world.replica(i).map(zr_cluster::Replica::head))
        .max()
        .unwrap_or(Lsn::ZERO);
    let drain_deadline = world.now() + 2_000 * MS;
    while leader_sink_state.lock().unwrap().position < head && world.now() < drain_deadline {
        world.advance(5 * MS);
    }
    {
        let ls = leader_sink_state.lock().unwrap();
        for lsn in 1..=head.0 {
            if !ls.records.contains_key(&Lsn(lsn)) {
                return Err(format!(
                    "seed {seed}: leader-only sink missing settled record {lsn} (head {head})"
                ));
            }
        }
        for (i, state) in every_sink_states.iter().enumerate() {
            let es = state.lock().unwrap();
            for (&lsn, entry) in &es.records {
                match ls.records.get(&lsn) {
                    Some(expected) if expected == entry => {}
                    other => {
                        return Err(format!(
                            "seed {seed} replica {i}: every-node sink record at {lsn} differs from leader-only sink (expected {other:?}, got {entry:?})"
                        ));
                    }
                }
            }
            if !es.reseeded {
                for lsn in 1..=es.high.0 {
                    if !es.records.contains_key(&Lsn(lsn)) {
                        return Err(format!(
                            "seed {seed} replica {i}: every-node sink missing record {lsn}"
                        ));
                    }
                }
            }
        }
    }
    for i in 0..n {
        let report = verify_blobs(world.disk(i).dir(CLUSTER_BLOB_DIR).as_ref(), false)
            .map_err(|e| format!("seed {seed} replica {i}: verify_blobs error: {e}"))?;
        if !report.is_clean() {
            return Err(format!(
                "seed {seed} replica {i}: blob dir not clean: {:?}",
                report.findings
            ));
        }
    }
    Ok(())
}

#[test]
fn seeded_cluster_blob_chaos_keeps_every_answered_in_time_blob_intact() {
    let steps = env_u64("ZR_SIM_STEPS").unwrap_or(DEFAULT_STEPS);
    if let Some(one) = env_u64("ZR_SIM_SEED") {
        run_chaos_seed(one, steps).unwrap_or_else(|e| panic!("{e}"));
        return;
    }
    let count = env_u64("ZR_SIM_SEEDS").unwrap_or(DEFAULT_SEEDS);
    let mut failed = 0u64;
    let mut first = String::new();
    for seed in 1..=count {
        if let Err(err) = run_chaos_seed(seed, steps) {
            if failed == 0 {
                first = err;
            }
            failed += 1;
        }
    }
    assert_eq!(
        failed, 0,
        "{failed} of {count} seeds failed. The first of them:\n{first}\n\
         (ZR_SIM_SEED=<seed> ZR_SIM_STEPS={steps} runs a seed alone)"
    );
}

#[test]
fn corrupt_stored_blob_on_one_replica_is_quarantined_and_repaired_on_peer_want_and_client_load() {
    let cfg = calm_config(9164, 3, (200_000, 500_000));
    let bcfg = BlobWorldConfig {
        chunk: 4096,
        blob_ttl: 30_000 * MS,
        sweep_every: 5_000 * MS,
        retry: 20 * MS,
        pause: 80 * MS,
        offer_timeout: 1_000 * MS,
        load_timeout: 1_000 * MS,
        ..BlobWorldConfig::default()
    };
    let mut world = ClusterWorld::served_blobs(cfg, bcfg);
    world.set_blob_auto_stamp(false);

    let p = wait_primary(&mut world, 2_000 * MS);
    let holder = (p + 1) % 3;
    let missing = (p + 2) % 3;

    // Keep `missing` isolated so `p` and `holder` are the two holders of all
    // three blobs and promote them to permanent files via committed deliveries.
    world.isolate(missing, true);
    let body_serve = make_body(0x41, 70_000);
    let body_healthy = make_body(0x42, 16_000);
    let body_client = make_body(0x43, 70_000);

    let blob_serve = upload_ok(&mut world, p, body_serve.clone(), 2_000 * MS);
    let blob_healthy = upload_ok(&mut world, p, body_healthy.clone(), 2_000 * MS);
    let blob_client = upload_ok(&mut world, p, body_client.clone(), 2_000 * MS);

    let (_, _) = commit_deliver(&mut world, b"alice", 1, blob_serve, 2_000 * MS);
    let (_, _) = commit_deliver(&mut world, b"alice", 2, blob_healthy, 2_000 * MS);
    let (_, last_lsn) = commit_deliver(&mut world, b"alice", 3, blob_client, 2_000 * MS);

    let deadline = world.now() + 2_000 * MS;
    while (world.blob_pinned_to(p) < last_lsn || world.blob_pinned_to(holder) < last_lsn)
        && world.now() < deadline
    {
        world.advance(5 * MS);
    }
    assert!(world.blob_pinned_to(p) >= last_lsn);
    assert!(world.blob_pinned_to(holder) >= last_lsn);
    assert!(world.blob_stat_local(missing, &blob_serve).is_none());

    // Damage chunk 1 of `blob_serve` and chunk 0 of `blob_client` on `holder`'s
    // disk while leaving `blob_healthy` intact on `holder`.
    let shard_serve = format!("{CLUSTER_BLOB_DIR}/{}", &blob_serve.hex()[..2]);
    let name_serve = format!("{}-{}.blob", blob_serve.hex(), blob_serve.len);
    assert!(
        world
            .disk(holder)
            .corrupt(&shard_serve, &name_serve, 52 + 65_536 + 4 + 32, 0x20)
    );
    let shard_client = format!("{CLUSTER_BLOB_DIR}/{}", &blob_client.hex()[..2]);
    let name_client = format!("{}-{}.blob", blob_client.hex(), blob_client.len);
    assert!(
        world
            .disk(holder)
            .corrupt(&shard_client, &name_client, 52 + 32, 0x40)
    );
    let bad_report = verify_blobs(world.disk(holder).dir(CLUSTER_BLOB_DIR).as_ref(), false)
        .expect("verify_blobs runs");
    assert_eq!(bad_report.findings.len(), 2, "{:?}", bad_report.findings);

    // Connect `missing` to `holder` first (keeping `p <-> missing` cut) so
    // `missing` sends `Want` for `blob_serve` and `blob_healthy` to `holder`.
    world.heal_links();
    world.cut(p, missing, true);
    world.cut(missing, p, true);

    let id_serve = world
        .load_blob(missing, blob_serve)
        .expect("load blob_serve accepted");
    let got_healthy = load_bytes(&mut world, missing, blob_healthy, 1_000 * MS);
    assert_eq!(
        got_healthy, body_healthy,
        "holder must keep serving healthy blobs after encountering a corrupt peer-wanted blob"
    );
    // Advance so `holder` definitely processes `missing`'s `Want` on the second
    // chunk of `blob_serve`; `holder` must neither stop nor vote `BlobBody::None`.
    world.advance(80 * MS);
    if let Some(res) = world.take_blob_loaded(id_serve) {
        panic!("missing resolved blob_serve without p reachable: {res:?}");
    }

    // Reconnect `p <-> missing`: `missing` completes `blob_serve` from `p`, and
    // `holder` repairs `blob_serve` in the background from `p`.
    world.heal_links();
    let deadline = world.now() + 2_000 * MS;
    let got_serve = loop {
        if let Some(res) = world.take_blob_loaded(id_serve) {
            break res.expect("missing must fetch blob_serve from healthy peer p");
        }
        assert!(world.now() < deadline, "load of blob_serve timed out");
        world.advance(5 * MS);
    };
    assert_eq!(got_serve, body_serve);

    // Client load directly on `holder` for corrupt `blob_client` must quarantine
    // the local copy, fetch from a healthy peer, and repair the local file.
    let got_client = load_bytes(&mut world, holder, blob_client, 2_000 * MS);
    assert_eq!(got_client, body_client);

    world
        .settle_blobs(10_000 * MS)
        .expect("group settles and finishes background blob repair");
    assert!(
        world.blob_copier_counters(holder).unwrap().damaged_local >= 2,
        "damaged_local should count both quarantined blobs on holder"
    );
    assert!(
        world
            .disk(holder)
            .dir(CLUSTER_BLOB_DIR)
            .exists("joined.mark")
            .unwrap(),
        "joined.mark must be restored once background repairs finish"
    );
    assert_all_blob_dirs_clean(&world, 3);
    assert_eq!(
        load_bytes(&mut world, holder, blob_serve, 1_000 * MS),
        body_serve
    );
    world.check().expect("all cluster and blob rules hold");
}
