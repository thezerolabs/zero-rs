//! VSR `Replica` consensus, log release, torn-write crash, and recovery test
//! over `BlockStore<SimBlockDevice>` (`#271`).

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use bytes::Bytes;
use zr_cluster::{Boot, Config, DiskDone, DiskOp, Found, Message, Output, Replica, Role, Versions};
use zr_core::{Lsn, Nanos, Promise, Records};
use zr_store::block::{BlockConfig, BlockStore, ClusterMeta, SimBlockDevice};
use zr_wal::{LogSecret, SuperblockState};

const CLUSTER_ID: u64 = 0xB10C_570E_0041;
const PARTITION: u32 = 0;
const UNIT_BYTES: u32 = 4096;
const SEGMENT_UNITS: u32 = 16;
const SEGMENT_COUNT: u32 = 16;
const MS: Nanos = 1_000_000;

struct BlockNode {
    id: u16,
    secret: LogSecret,
    store: Option<BlockStore<SimBlockDevice>>,
    replica: Option<Replica>,
}

impl BlockNode {
    fn format(id: u16, net: &mut VecDeque<(u16, Bytes)>) -> Self {
        let cfg = BlockConfig::new(
            UNIT_BYTES,
            SEGMENT_UNITS,
            SEGMENT_COUNT,
            CLUSTER_ID,
            PARTITION,
            0xF00D_0000 + u64::from(id),
        );
        let total_units = cfg.required_units().expect("geometry");
        let mut dev = SimBlockDevice::new(UNIT_BYTES, total_units).expect("sim block device");
        dev.set_recording(true).expect("enable write recording");
        let secret = LogSecret::new(0x5EC0_0000 + u64::from(id));
        let store = BlockStore::format(dev, cfg, secret).expect("format block store");
        let mut r_cfg = Config::new(CLUSTER_ID, PARTITION, id, 3, 0x9900 + u64::from(id));
        r_cfg.heartbeat = 10 * MS;
        r_cfg.election_timeout = 80 * MS;
        r_cfg.request_timeout = 20 * MS;
        r_cfg.release_step = 2;
        let mut init_out = Vec::new();
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER_ID,
                partition: PARTITION,
                ..SuperblockState::default()
            }),
            area: None,
            batches: Vec::new(),
            repairs: true,
        };
        let replica = Replica::new(r_cfg, boot, 0, &mut init_out).expect("new replica");
        let mut node = Self {
            id,
            secret,
            store: Some(store),
            replica: Some(replica),
        };
        node.drain_outputs(0, init_out, net);
        node
    }

    fn boot_from_device(
        &mut self,
        dev: SimBlockDevice,
        now: Nanos,
        net: &mut VecDeque<(u16, Bytes)>,
    ) {
        let store = BlockStore::open(dev, self.secret).expect("recover BlockStore after crash");
        let sb = store.superblock();
        let superblock = (sb.generation >= 1).then(|| SuperblockState {
            cluster_id: sb.cluster_id,
            partition: sb.partition,
            view: sb.meta.view,
            voted_view: sb.meta.voted_view,
            commit_lsn: sb.meta.commit_lsn,
            commit_chain_hash: sb.meta.commit_chain_hash,
            base: store.base_lsn(),
            base_chain_hash: store.base_chain_hash(),
            recovering: false,
            ..SuperblockState::default()
        });
        let batches = store
            .batch_infos()
            .into_iter()
            .map(|b| Found {
                first: b.header.first.0,
                header: Some(b.header),
                intact: true,
                marked: b.mark.is_group(),
            })
            .collect();
        let boot = Boot {
            superblock,
            area: None,
            batches,
            repairs: true,
        };
        let mut r_cfg = Config::new(
            CLUSTER_ID,
            PARTITION,
            self.id,
            3,
            0xAA00 + u64::from(self.id) + now,
        );
        r_cfg.heartbeat = 10 * MS;
        r_cfg.election_timeout = 80 * MS;
        r_cfg.request_timeout = 20 * MS;
        r_cfg.release_step = 2;
        let mut outs = Vec::new();
        let replica =
            Replica::new(r_cfg, boot, now, &mut outs).expect("restart replica on BlockStore");
        self.store = Some(store);
        self.replica = Some(replica);
        self.drain_outputs(now, outs, net);
    }

    fn drain_outputs(
        &mut self,
        now: Nanos,
        initial: Vec<Output>,
        net: &mut VecDeque<(u16, Bytes)>,
    ) {
        let ver = Versions::RELEASED.highest();
        let mut queue: VecDeque<Output> = initial.into();
        while let Some(out) = queue.pop_front() {
            match out {
                Output::Send { to, message } => {
                    let mut raw = Vec::new();
                    message.encode_at(ver, &mut raw).expect("encode message");
                    net.push_back((to, Bytes::from(raw)));
                }
                Output::Disk(op) => {
                    let store = self.store.as_mut().expect("store present");
                    let done = match op {
                        DiskOp::Append { frame, .. } => match store.append(&frame) {
                            Ok(_) => DiskDone::Done,
                            Err(_) => DiskDone::Failed,
                        },
                        DiskOp::Read { first } => match store.read_batch(Lsn(first)) {
                            Ok(bytes) => DiskDone::Read(Some(Bytes::from(bytes))),
                            Err(_) => DiskDone::Read(None),
                        },
                        DiskOp::Truncate { after } => match store.truncate_after(Lsn(after)) {
                            Ok(_) => DiskDone::Done,
                            Err(_) => DiskDone::Failed,
                        },
                        DiskOp::Release { upto } => match store.release(Lsn(upto)) {
                            Ok(_) => DiskDone::Done,
                            Err(_) => DiskDone::Failed,
                        },
                        DiskOp::Superblock(state) | DiskOp::SuperblockWithArea(state, _) => {
                            let meta = ClusterMeta {
                                view: state.view,
                                voted_view: state.voted_view,
                                commit_lsn: state.commit_lsn,
                                commit_chain_hash: state.commit_chain_hash,
                            };
                            match store.update_cluster_meta(meta) {
                                Ok(_) => DiskDone::Done,
                                Err(_) => DiskDone::Failed,
                            }
                        }
                        _ => DiskDone::Failed,
                    };
                    let mut next = Vec::new();
                    if let Some(r) = self.replica.as_mut() {
                        r.disk_done(now, done, &mut next);
                    }
                    queue.extend(next);
                }
                _ => {}
            }
        }
    }
}

fn step_cluster(nodes: &mut [BlockNode; 3], now: &mut Nanos, steps: usize) {
    let ver = Versions::RELEASED.highest();
    let mut net: VecDeque<(u16, Bytes)> = VecDeque::new();
    for _ in 0..steps {
        *now += 2 * MS;
        for node in nodes.iter_mut() {
            if let Some(r) = node.replica.as_mut() {
                let mut outs = Vec::new();
                r.tick(*now, &mut outs);
                node.drain_outputs(*now, outs, &mut net);
            }
        }
        while let Some((to, raw)) = net.pop_front() {
            let idx = usize::from(to);
            if let Some(r) = nodes[idx].replica.as_mut() {
                let msg = Message::decode_at(ver, &raw).expect("decode message");
                let mut outs = Vec::new();
                r.receive(*now, msg, &mut outs);
                nodes[idx].drain_outputs(*now, outs, &mut net);
            }
        }
    }
}

#[test]
fn three_replicas_on_sim_block_device_block_store_survive_rotation_release_torn_crash_and_recover()
{
    let mut boot_net = VecDeque::new();
    let mut nodes = [
        BlockNode::format(0, &mut boot_net),
        BlockNode::format(1, &mut boot_net),
        BlockNode::format(2, &mut boot_net),
    ];
    let mut now: Nanos = 0;
    while let Some((to, raw)) = boot_net.pop_front() {
        let idx = usize::from(to);
        if let Some(r) = nodes[idx].replica.as_mut() {
            let msg = Message::decode_at(Versions::RELEASED.highest(), &raw).unwrap();
            let mut outs = Vec::new();
            r.receive(now, msg, &mut outs);
            nodes[idx].drain_outputs(now, outs, &mut boot_net);
        }
    }

    // 1. Elect a primary and commit 14 multi-kilobyte batches so segments rotate.
    step_cluster(&mut nodes, &mut now, 120);
    let primary = nodes
        .iter()
        .position(|n| {
            n.replica
                .as_ref()
                .is_some_and(|r| r.role() == Role::Primary)
        })
        .expect("elected primary");

    let mut net = VecDeque::new();
    let mut last_committed = Lsn(0);
    for seq in 1..=14u64 {
        let payload = format!("block-replica-batch-{seq:04}-{}", "x".repeat(2200)).into_bytes();
        let mut recs = Records::new();
        recs.push(&payload);
        let mut outs = Vec::new();
        let lsn = nodes[primary]
            .replica
            .as_mut()
            .unwrap()
            .submit_with_promise(&recs, Promise::Durable, &mut outs)
            .expect("submit batch");
        nodes[primary].drain_outputs(now, outs, &mut net);
        while let Some((to, raw)) = net.pop_front() {
            let idx = usize::from(to);
            if let Some(r) = nodes[idx].replica.as_mut() {
                let msg = Message::decode_at(Versions::RELEASED.highest(), &raw).unwrap();
                let mut r_outs = Vec::new();
                r.receive(now, msg, &mut r_outs);
                nodes[idx].drain_outputs(now, r_outs, &mut net);
            }
        }
        step_cluster(&mut nodes, &mut now, 15);
        last_committed = lsn;
    }
    assert_eq!(last_committed, Lsn(14));
    for n in &nodes {
        assert_eq!(n.replica.as_ref().unwrap().commit(), Lsn(14));
        assert!(
            n.store.as_ref().unwrap().stats().rotations >= 1,
            "batches must rotate across multiple BlockStore segment slots"
        );
    }

    // 2. Save snapshot floor at LSN 6 on all 3 nodes and release log segments
    //    below LSN 6 across `BlockStore`.
    for idx in 0..3usize {
        let r = nodes[idx].replica.as_mut().unwrap();
        r.snapshot_saved(Lsn(6));
    }
    step_cluster(&mut nodes, &mut now, 10);
    for idx in 0..3usize {
        let mut outs = Vec::new();
        nodes[idx]
            .replica
            .as_mut()
            .unwrap()
            .release(now, Lsn(6), &mut outs);
        nodes[idx].drain_outputs(now, outs, &mut net);
    }
    step_cluster(&mut nodes, &mut now, 20);
    assert!(nodes[0].store.as_ref().unwrap().base_lsn() >= Lsn(2));

    // 3. Submit 2 more batches so backup replica writes frames and superblock
    //    updates, then reconstruct a torn-prefix crash mid-write on backup!
    let backup = (0..3).find(|&i| i != primary).expect("backup node");

    for seq in 15..=16u64 {
        let payload = format!("post-record-batch-{seq:04}-{}", "y".repeat(1800)).into_bytes();
        let mut recs = Records::new();
        recs.push(&payload);
        let mut outs = Vec::new();
        let _ = nodes[primary]
            .replica
            .as_mut()
            .unwrap()
            .submit_with_promise(&recs, Promise::Durable, &mut outs)
            .expect("submit batch");
        nodes[primary].drain_outputs(now, outs, &mut net);
        step_cluster(&mut nodes, &mut now, 10);
    }

    let taken_store = nodes[backup].store.take().unwrap();
    nodes[backup].replica = None;
    let dev = taken_store.into_device();
    let recorded_len = dev.recorded_writes().len();
    assert!(recorded_len >= 2, "expected recorded FUA writes on backup");
    // Tear the final write halfway through a 512-byte sector boundary!
    let crashed_dev = dev
        .snapshot_torn_prefix(recorded_len - 1, 512)
        .expect("reconstruct torn-prefix crash image");

    // While backup is crashed, commit batches 17..=20 on the surviving 2-node quorum.
    for seq in 17..=20u64 {
        let payload = format!("quorum-while-down-{seq:04}-{}", "z".repeat(1500)).into_bytes();
        let mut recs = Records::new();
        recs.push(&payload);
        let p = nodes
            .iter()
            .position(|n| {
                n.replica
                    .as_ref()
                    .is_some_and(|r| r.role() == Role::Primary)
            })
            .expect("quorum primary");
        let mut outs = Vec::new();
        let _ = nodes[p]
            .replica
            .as_mut()
            .unwrap()
            .submit_with_promise(&recs, Promise::Durable, &mut outs)
            .expect("quorum commit");
        nodes[p].drain_outputs(now, outs, &mut net);
        step_cluster(&mut nodes, &mut now, 15);
    }

    // 4. Restart the crashed backup on `crashed_dev`: `BlockStore::open` recovers
    //    the torn tail/superblock copy, boots `Replica`, fetches missing batches
    //    `..=20` from the quorum, and converges byte-for-byte!
    nodes[backup].boot_from_device(crashed_dev, now, &mut net);
    while let Some((to, raw)) = net.pop_front() {
        let idx = usize::from(to);
        if let Some(r) = nodes[idx].replica.as_mut() {
            let msg = Message::decode_at(Versions::RELEASED.highest(), &raw).unwrap();
            let mut r_outs = Vec::new();
            r.receive(now, msg, &mut r_outs);
            nodes[idx].drain_outputs(now, r_outs, &mut net);
        }
    }
    step_cluster(&mut nodes, &mut now, 120);

    for (idx, n) in nodes.iter().enumerate() {
        let r = n.replica.as_ref().unwrap();
        let s = n.store.as_ref().unwrap();
        assert_eq!(
            r.commit(),
            Lsn(20),
            "replica {idx} must converge to committed LSN 20"
        );
        assert_eq!(s.last_lsn(), Some(Lsn(20)));
        let b20 = s
            .read_batch(Lsn(20))
            .expect("read batch 20 from BlockStore");
        let b20_primary = nodes[primary]
            .store
            .as_ref()
            .unwrap()
            .read_batch(Lsn(20))
            .unwrap();
        assert_eq!(
            b20, b20_primary,
            "batch 20 bytes must match across BlockStore replicas"
        );
    }
}
