//! Deterministic integration tests for peer placement gossip, multi-hop push
//! propagation, periodic and link-up digest/diff anti-entropy, unheld-partition
//! `NotLeader` TLV refusals, zero-partition fleet-formatted nodes, primary
//! corrections, throttled `fleet.hints` restart persistence, and admin
//! placement snapshots.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use bytes::Bytes;
use zero_rs_runtime::fleet::{
    FLEET_HINTS_NAME, FleetBlock, FleetError, FleetHintStats, FleetMember, format_fleet_block,
    save_fleet_hints,
};
use zero_rs_runtime::gossip::{
    DEFAULT_TABLE_INTERVAL_NS, GossipConfig, GossipDropReason, GossipOutbound, PlacementGossip,
};
use zero_rs_runtime::message_class_for_tag;
use zr_cluster::{Body, Boot, Config, DiskDone, Message, Output, Replica, Role};
use zr_core::placement::{
    Address, Entries, Entry, Member, Merged, NodeEntry, NodeId, PlacementError, Source, Table,
    USE_ADMIN, USE_CLIENT, USE_PEER, answer_limit, digest_len,
};
use zr_core::record::put_var;
use zr_core::{PartitionRule, RefusalCode, RoutingSeed};
use zr_io::{SimClock, SimDisk};
use zr_wal::SuperblockState;

fn fleet_members(count: u16) -> Vec<FleetMember> {
    (0..count)
        .map(|n| {
            FleetMember::new(
                n,
                format!("127.0.0.1:{}", 7100 + n),
                Some(format!("127.0.0.1:{}", 8100 + n)),
                Some(format!("127.0.0.1:{}", 9100 + n)),
            )
            .unwrap()
        })
        .collect()
}

fn build_fleet(
    cluster_id: u64,
    node_id: NodeId,
    node_count: u16,
    partitions: u32,
    replicas: usize,
) -> FleetBlock {
    let nodes = fleet_members(node_count);
    let formation = FleetBlock::formation_from_ring(&nodes, partitions, replicas).unwrap();
    FleetBlock {
        generation: 1,
        cluster_id,
        node_id,
        partitions,
        routing_seed: RoutingSeed::from_bytes([0x42; 16]),
        partition_rule: PartitionRule::WholeKey,
        formatted_at_ms: 1_700_000_000_000,
        formation,
    }
}

fn make_entry(
    partition: u32,
    count: u64,
    epoch: u64,
    view: Option<u64>,
    leader: Option<NodeId>,
    nodes: &[NodeId],
) -> Entry {
    let members = nodes
        .iter()
        .map(|&n| {
            Member::new(
                n,
                epoch + 1,
                vec![
                    Address::new(USE_PEER, &format!("127.0.0.1:{}", 7100 + n)).unwrap(),
                    Address::new(USE_CLIENT, &format!("127.0.0.1:{}", 8100 + n)).unwrap(),
                    Address::new(USE_ADMIN, &format!("127.0.0.1:{}", 9100 + n)).unwrap(),
                ],
            )
            .unwrap()
        })
        .collect();
    Entry::new(partition, count, epoch, view, leader, members).unwrap()
}

fn make_entry_without_client_addr(
    partition: u32,
    count: u64,
    epoch: u64,
    view: Option<u64>,
    leader: Option<NodeId>,
    nodes: &[NodeId],
) -> Entry {
    let members = nodes
        .iter()
        .map(|&n| {
            Member::new(
                n,
                epoch + 1,
                vec![Address::new(USE_PEER, &format!("127.0.0.1:{}", 7100 + n)).unwrap()],
            )
            .unwrap()
        })
        .collect();
    Entry::new(partition, count, epoch, view, leader, members).unwrap()
}

/// Builds the exact partition-sharing neighbor graph from `fleet.formation`:
/// two nodes share a link if and only if they hold at least one partition
/// together.
fn co_holder_neighbors(fleet: &FleetBlock, node_count: u16) -> BTreeMap<NodeId, Vec<NodeId>> {
    let mut adj: BTreeMap<NodeId, BTreeSet<NodeId>> =
        (0..node_count).map(|n| (n, BTreeSet::new())).collect();
    for members in &fleet.formation {
        for a in members {
            for b in members {
                if a.node_id != b.node_id {
                    adj.entry(a.node_id).or_default().insert(b.node_id);
                }
            }
        }
    }
    adj.into_iter()
        .map(|(n, set)| (n, set.into_iter().collect()))
        .collect()
}

/// Encodes `msg` at peer protocol version 2, verifies its link traffic class
/// is control (`1`), and decodes it back zero-copy.
fn wire_roundtrip_control(msg: &Message) -> Message {
    let mut wire = Vec::new();
    msg.encode_at(2, &mut wire).unwrap();
    let tag = wire[0];
    assert!(
        tag == Body::GOSSIP_PUSH_TAG
            || tag == Body::GOSSIP_DIGEST_TAG
            || tag == Body::GOSSIP_DIFF_TAG,
        "unexpected gossip wire tag {tag}"
    );
    assert_eq!(
        message_class_for_tag(tag),
        1,
        "gossip tag {tag} must route on the control traffic class"
    );
    let buf = Bytes::from(wire);
    let decoded = Message::decode_at(2, &buf).unwrap();
    assert_eq!(&decoded, msg);
    decoded
}

/// Delivers all queued `GossipOutbound` frames across `nodes` through real
/// version-2 wire encode/decode until quiescence, returning total frames
/// delivered. Fails if message routing loops past `max_deliveries`.
fn deliver_all(
    nodes: &mut BTreeMap<NodeId, PlacementGossip>,
    neighbors: &BTreeMap<NodeId, Vec<NodeId>>,
    queue: &mut VecDeque<GossipOutbound>,
    now_ns: u64,
    max_deliveries: usize,
) -> usize {
    let mut delivered = 0usize;
    while let Some(out) = queue.pop_front() {
        delivered += 1;
        assert!(
            delivered <= max_deliveries,
            "gossip flood exceeded {max_deliveries} deliveries (possible ping-pong loop)"
        );
        let decoded = wire_roundtrip_control(&out.message);
        let peers = neighbors.get(&out.to).map(Vec::as_slice).unwrap_or(&[]);
        let target = nodes.get_mut(&out.to).expect("target node exists");
        let outcome = target.handle_peer_message(&decoded, now_ns, peers);
        assert_eq!(
            outcome.rejected, None,
            "valid peer gossip message rejected on node {}",
            out.to
        );
        for next in outcome.outbound {
            queue.push_back(next);
        }
    }
    delivered
}

// ---------------------------------------------------------------------------
// 1. 5-node & 7-node sparse meshes: multi-hop push, digest/diff repair,
//    wire control-class routing, and Replica::receive zero-side-effect ignore
// ---------------------------------------------------------------------------

#[test]
fn five_node_and_seven_node_sparse_mesh_push_propagation_and_digest_repair() {
    // Verify Replica::receive treats gossip tags 20..=22 as zero-side-effect
    // no-ops even on a live Primary replica (boot a 1-replica group and drive
    // its emitted disk completions until it enters Role::Primary).
    let mut pending_out: Vec<Output> = Vec::new();
    let replica_cfg = Config::new(77, 0, 0, 1, 1);
    let boot = Boot {
        superblock: Some(SuperblockState {
            cluster_id: 77,
            ..SuperblockState::default()
        }),
        area: None,
        batches: Vec::new(),
        repairs: true,
    };
    let mut replica = Replica::new(replica_cfg, boot, 1_000, &mut pending_out).unwrap();
    let mut step_now = 1_000u64;
    while !pending_out.is_empty() {
        let batch = std::mem::take(&mut pending_out);
        for item in batch {
            if matches!(item, Output::Disk(_)) {
                step_now += 1;
                replica.disk_done(step_now, DiskDone::Done, &mut pending_out);
            }
        }
    }
    assert_eq!(replica.role(), Role::Primary);
    let before_anomalies = replica.counters().anomalies;
    let gossip_samples = [
        Message::new(
            77,
            0,
            1,
            0,
            Body::GossipPush {
                payload: Bytes::from_static(b"replica-ignore-push"),
            },
        ),
        Message::new(
            77,
            0,
            1,
            0,
            Body::GossipDigest {
                partitions: 10,
                digest: Bytes::from(vec![0u8; digest_len(10)]),
            },
        ),
        Message::new(
            77,
            0,
            1,
            0,
            Body::GossipDiff {
                payload: Bytes::from_static(b"replica-ignore-diff"),
            },
        ),
    ];
    for sample in gossip_samples {
        let decoded = wire_roundtrip_control(&sample);
        let mut out = Vec::new();
        replica.receive(2_000, decoded, &mut out);
        assert!(
            out.is_empty(),
            "Replica::receive must emit zero outputs for gossip tag"
        );
    }
    assert_eq!(replica.counters().anomalies, before_anomalies);

    // Part A: 7-node fleet (R = 3, P = 14) using the exact co-holder sharing graph.
    // Node 0 shares partitions with {1, 2, 5, 6} and has NO direct link to 3 or 4.
    let cluster_id = 9001;
    let fleet7 = build_fleet(cluster_id, 0, 7, 14, 3);
    let neighbors7 = co_holder_neighbors(&fleet7, 7);
    assert!(!neighbors7[&0].contains(&3));
    assert!(!neighbors7[&0].contains(&4));

    let mut nodes7: BTreeMap<NodeId, PlacementGossip> = BTreeMap::new();
    for n in 0..7u16 {
        let mut node_fleet = fleet7.clone();
        node_fleet.node_id = n;
        let g = PlacementGossip::from_fleet(
            n,
            &node_fleet,
            Vec::new(),
            None,
            None,
            GossipConfig::default(),
        )
        .unwrap();
        nodes7.insert(n, g);
    }

    // Node 0 learns a new committed membership/view for partition 0 and pushes.
    let updated_p0 = make_entry(0, 0, 2, Some(7), Some(1), &[0, 1, 2]);
    let (merged, initial_pushes) = nodes7
        .get_mut(&0)
        .unwrap()
        .note_own_partition(updated_p0.clone(), &neighbors7[&0])
        .unwrap();
    assert_eq!(merged, Merged::Adopted);
    assert_eq!(initial_pushes.len(), neighbors7[&0].len());

    let mut queue: VecDeque<GossipOutbound> = initial_pushes.into_iter().collect();
    let deliveries = deliver_all(&mut nodes7, &neighbors7, &mut queue, 10_000_000_000, 64);
    assert!(deliveries >= 6, "multi-hop relay must reach distant nodes");

    // Every node — including 3 and 4 with no direct link to 0 — converged.
    for n in 0..7u16 {
        let slot = nodes7[&n].table().get(0).unwrap();
        assert_eq!(slot.entry(), &updated_p0, "node {n} missed p0 update");
        if n == 0 {
            assert_eq!(slot.source(), Source::Own);
        } else {
            assert_eq!(slot.source(), Source::Sent);
        }
    }

    // Now simulate dropped pushes: Node 3 learns an update for partition 3 AND
    // drops all initial pushes; Node 0 learns an update for partition 7 AND
    // drops all initial pushes. Periodic digest/diff + Table::back anti-entropy
    // must heal both directions across the 7-node sparse mesh.
    let dropped_p3 = make_entry(3, 0, 3, Some(11), Some(4), &[3, 4, 5]);
    let (m3, _dropped_pushes_3) = nodes7
        .get_mut(&3)
        .unwrap()
        .note_own_partition(dropped_p3.clone(), &neighbors7[&3])
        .unwrap();
    assert_eq!(m3, Merged::Adopted);

    let dropped_p7 = make_entry(7, 0, 4, Some(2), Some(0), &[0, 1, 2]);
    let (m7, _dropped_pushes_7) = nodes7
        .get_mut(&0)
        .unwrap()
        .note_own_partition(dropped_p7.clone(), &neighbors7[&0])
        .unwrap();
    assert_eq!(m7, Merged::Adopted);

    // Run digest rounds advancing time by `DEFAULT_TABLE_INTERVAL_NS` per round.
    let mut now_ns = 20_000_000_000u64;
    for _round in 0..4 {
        let mut round_q = VecDeque::new();
        for n in 0..7u16 {
            let peers = neighbors7[&n].clone();
            if let Some(dig) = nodes7.get_mut(&n).unwrap().next_digest_peer(&peers) {
                round_q.push_back(dig);
            }
        }
        deliver_all(&mut nodes7, &neighbors7, &mut round_q, now_ns, 256);
        now_ns += DEFAULT_TABLE_INTERVAL_NS;
    }

    for n in 0..7u16 {
        assert_eq!(
            nodes7[&n].table().get(3).unwrap().entry(),
            &dropped_p3,
            "node {n} must converge on dropped p3 via digest/diff"
        );
        assert_eq!(
            nodes7[&n].table().get(7).unwrap().entry(),
            &dropped_p7,
            "node {n} must converge on dropped p7 via digest/diff"
        );
    }

    // Once converged, sending a digest produces zero GossipDiff replies (zero ping-pong).
    let quiet_dig = nodes7.get_mut(&0).unwrap().build_digest(1);
    let quiet_decoded = wire_roundtrip_control(&quiet_dig.message);
    let quiet_out =
        nodes7
            .get_mut(&1)
            .unwrap()
            .handle_peer_message(&quiet_decoded, now_ns, &neighbors7[&1]);
    assert!(quiet_out.outbound.is_empty());
    assert_eq!(quiet_out.rejected, None);

    // Part B: 5-node sparse ring mesh (R = 3, P = 10, each node linked only to
    // its two ring neighbors `(i - 1) % 5` and `(i + 1) % 5`).
    let fleet5 = build_fleet(9002, 0, 5, 10, 3);
    let mut ring5_neighbors: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    let mut nodes5: BTreeMap<NodeId, PlacementGossip> = BTreeMap::new();
    for n in 0..5u16 {
        let prev = (n + 4) % 5;
        let next = (n + 1) % 5;
        ring5_neighbors.insert(n, vec![prev, next]);
        let mut nf = fleet5.clone();
        nf.node_id = n;
        nodes5.insert(
            n,
            PlacementGossip::from_fleet(n, &nf, Vec::new(), None, None, GossipConfig::default())
                .unwrap(),
        );
    }
    let p5_entry = make_entry(5, 0, 5, Some(19), Some(2), &[0, 1, 2]);
    let (_, pushes5) = nodes5
        .get_mut(&0)
        .unwrap()
        .note_own_partition(p5_entry.clone(), &ring5_neighbors[&0])
        .unwrap();
    let mut q5: VecDeque<GossipOutbound> = pushes5.into_iter().collect();
    deliver_all(&mut nodes5, &ring5_neighbors, &mut q5, 30_000_000_000, 32);
    for n in 0..5u16 {
        assert_eq!(nodes5[&n].table().get(5).unwrap().entry(), &p5_entry);
    }
}

// ---------------------------------------------------------------------------
// 2. Unheld-partition NotLeader TLV responder & zero-partition fleet node
// ---------------------------------------------------------------------------

#[test]
fn unheld_partition_not_leader_tlv_and_empty_zero_partition_fleet_node() {
    let fleet = build_fleet(4242, 4, 5, 10, 3);
    // Node 4 is formatted into the fleet holding ZERO local partitions.
    let mut empty_node =
        PlacementGossip::from_fleet(4, &fleet, Vec::new(), None, None, GossipConfig::default())
            .unwrap();
    assert!(empty_node.held_partitions().is_empty());
    assert!(!empty_node.is_held(0));

    // Even before any peer link comes up, Node 4 answers unheld partition 0
    // from formation placement (`own = false`, full member list, legacy text).
    let form_refusal = empty_node.refusal_for_unheld_partition(0, &BTreeMap::new());
    assert_eq!(form_refusal.code, RefusalCode::NotLeader);
    assert_eq!(form_refusal.partition, Some(0));
    assert_eq!(form_refusal.leader, None);
    let form_route = form_refusal.route.as_ref().expect("route TLV present");
    assert!(!form_route.own);
    assert_eq!(form_route.epoch, Some(0));
    assert_eq!(form_route.view, None);
    assert_eq!(form_route.count, 0);
    assert_eq!(form_route.members.len(), 3);
    assert!(form_refusal.detail.contains("127.0.0.1:8100"));
    assert!(form_refusal.detail.contains("127.0.0.1:8101"));
    assert!(form_refusal.detail.contains("127.0.0.1:8102"));

    // Legacy code-2 fallback preserves the human-readable member list in detail.
    let legacy = empty_node.refusal_for_legacy_client(0, &BTreeMap::new());
    assert_eq!(legacy.code, RefusalCode::Stopped);
    assert_eq!(legacy.detail, form_refusal.detail);

    // Deterministic feeder selection ignores self (4), reserved (u16::MAX), and
    // non-holder candidates (99), returning a real partition holder.
    let feeder = empty_node
        .pick_feeder(&[4, u16::MAX, 99, 0, 1, 2])
        .expect("must pick one holder");
    assert!([0, 1, 2].contains(&feeder));
    assert_eq!(
        empty_node.pick_feeder(&[2, 0, 4, 1, 99]),
        Some(feeder),
        "feeder selection must be deterministic regardless of candidate order"
    );

    // Build the feeder node holding fresh committed state for partition 0.
    let mut feeder_fleet = fleet.clone();
    feeder_fleet.node_id = feeder;
    let live_p0 = make_entry(0, 1, 4, Some(12), Some(2), &[0, 1, 2]);
    let mut feeder_gossip = PlacementGossip::from_fleet(
        feeder,
        &feeder_fleet,
        vec![live_p0.clone()],
        None,
        None,
        GossipConfig::default(),
    )
    .unwrap();
    assert!(feeder_gossip.is_held(0));

    // Empty node opens link to feeder and immediately sends a link-up digest.
    let link_up_digest = empty_node.on_link_up(feeder);
    assert_eq!(link_up_digest.to, feeder);
    let dig_wire = wire_roundtrip_control(&link_up_digest.message);
    let feeder_reply = feeder_gossip.handle_peer_message(&dig_wire, 5_000_000_000, &[4]);
    assert_eq!(feeder_reply.rejected, None);
    assert_eq!(feeder_reply.outbound.len(), 1);

    let diff_wire = wire_roundtrip_control(&feeder_reply.outbound[0].message);
    let empty_outcome = empty_node.handle_peer_message(&diff_wire, 5_000_000_000, &[feeder]);
    assert_eq!(empty_outcome.rejected, None);
    assert!(empty_outcome.adopted_partitions.contains(&0));
    assert_eq!(empty_node.table().get(0).unwrap().source(), Source::Sent);

    // Unheld refusal now carries the gossiped primary, view, epoch, count, and
    // client addresses in RefusalRoute TLV fields 1–7 with `own = false`.
    let live_refusal = empty_node.refusal_for_unheld_partition(0, &BTreeMap::new());
    assert_eq!(live_refusal.code, RefusalCode::NotLeader);
    assert_eq!(live_refusal.partition, Some(0));
    assert_eq!(live_refusal.leader, Some(2));
    let route = live_refusal.route.as_ref().expect("route TLV present");
    assert_eq!(route.address.as_deref(), Some("127.0.0.1:8102"));
    assert_eq!(route.epoch, Some(4));
    assert_eq!(route.view, Some(12));
    assert_eq!(route.count, 1);
    assert!(!route.own);
    assert_eq!(
        route.members,
        vec![
            (0, "127.0.0.1:8100".to_owned()),
            (1, "127.0.0.1:8101".to_owned()),
            (2, "127.0.0.1:8102".to_owned()),
        ]
    );
    assert!(
        live_refusal
            .detail
            .contains("leader node 2 (127.0.0.1:8102)")
    );

    // Verify fallback `known_client_addrs` when an entry omits `USE_CLIENT`.
    let no_client_p1 = make_entry_without_client_addr(1, 0, 2, Some(3), Some(1), &[1, 2, 3]);
    let (m_fb, _) = empty_node.note_own_partition(no_client_p1, &[]).unwrap();
    assert_eq!(m_fb, Merged::Adopted);
    let mut fallback = BTreeMap::new();
    fallback.insert(1, "10.9.0.1:7000".to_owned());
    fallback.insert(2, "10.9.0.2:7000".to_owned());
    let fb_refusal = empty_node.refusal_for_unheld_partition(1, &fallback);
    let fb_route = fb_refusal.route.as_ref().unwrap();
    assert_eq!(fb_route.address.as_deref(), Some("10.9.0.1:7000"));
    assert_eq!(fb_route.members[0], (1, "10.9.0.1:7000".to_owned()));
    assert_eq!(fb_route.members[1], (2, "10.9.0.2:7000".to_owned()));
    assert_eq!(fb_route.members[2], (3, String::new()));
}

// ---------------------------------------------------------------------------
// 3. Stale rejection, Source::Own preservation, primary correction, conflicts
// ---------------------------------------------------------------------------

#[test]
fn stale_entries_never_downgrade_own_or_sent_and_primary_correction_outranks_wrong_entry() {
    let fleet = build_fleet(555, 0, 5, 8, 3);
    let mut n0 =
        PlacementGossip::from_fleet(0, &fleet, Vec::new(), None, None, GossipConfig::default())
            .unwrap();
    let mut f1 = fleet.clone();
    f1.node_id = 1;
    let mut n1 =
        PlacementGossip::from_fleet(1, &f1, Vec::new(), None, None, GossipConfig::default())
            .unwrap();

    // Node 0 writes its own entry for partition 2 at (count=0, epoch=3, view=5).
    let own_p2 = make_entry(2, 0, 3, Some(5), Some(0), &[0, 1, 2]);
    let (m, pushes) = n0.note_own_partition(own_p2.clone(), &[1]).unwrap();
    assert_eq!(m, Merged::Adopted);
    assert_eq!(pushes.len(), 1);
    let out1 = n1.handle_peer_message(&wire_roundtrip_control(&pushes[0].message), 1_000, &[]);
    assert_eq!(out1.adopted_partitions, vec![2]);

    // A stale push from Node 1 at lower epoch (epoch=2, view=99) is rejected as
    // Kept and never downgrades Node 0's Source::Own entry.
    let stale_p2 = make_entry(2, 0, 2, Some(99), Some(1), &[0, 1, 2]);
    let mut stale_sender =
        PlacementGossip::from_fleet(2, &fleet, Vec::new(), None, None, GossipConfig::default())
            .unwrap();
    let (_, stale_pushes) = stale_sender.note_own_partition(stale_p2, &[0]).unwrap();
    let stale_outcome = n0.handle_peer_message(
        &wire_roundtrip_control(&stale_pushes[0].message),
        2_000,
        &[1],
    );
    assert_eq!(stale_outcome.rejected, None);
    assert!(stale_outcome.adopted_partitions.is_empty());
    assert!(stale_outcome.outbound.is_empty());
    assert_eq!(n0.table().get(2).unwrap().entry(), &own_p2);
    assert_eq!(n0.table().get(2).unwrap().source(), Source::Own);

    // Equal-rank remote push from Node 1 must NOT downgrade Source::Own to Sent.
    let eq_push = Message::new(555, 0, 1, 0, pushes[0].message.body.clone());
    let eq_outcome = n0.handle_peer_message(&wire_roundtrip_control(&eq_push), 3_000, &[]);
    assert!(eq_outcome.adopted_partitions.is_empty());
    assert_eq!(n0.table().get(2).unwrap().source(), Source::Own);

    // Same-epoch differing-member conflict is detected and counted.
    let conflict_p2 = make_entry(2, 0, 3, Some(6), Some(3), &[0, 3, 4]);
    let (_, conflict_pushes) = stale_sender
        .note_own_partition(conflict_p2.clone(), &[0])
        .unwrap();
    let conflict_outcome = n0.handle_peer_message(
        &wire_roundtrip_control(&conflict_pushes[0].message),
        4_000,
        &[],
    );
    assert_eq!(conflict_outcome.conflicts, vec![2]);
    assert_eq!(n0.stats().conflicts, 1);

    // Wrong high-epoch entry overrides the slot and arms `disagrees_with_own`.
    let wrong_high = make_entry(2, 0, 99, Some(1), Some(4), &[2, 3, 4]);
    let (_, wrong_pushes) = stale_sender
        .note_own_partition(wrong_high.clone(), &[0, 1])
        .unwrap();
    for p in wrong_pushes {
        let wire = wire_roundtrip_control(&p.message);
        if p.to == 0 {
            n0.handle_peer_message(&wire, 5_000, &[]);
        } else {
            n1.handle_peer_message(&wire, 5_000, &[]);
        }
    }
    assert!(n0.disagrees_with_own(&own_p2));
    assert_eq!(n0.table().get(2).unwrap().entry(), &wrong_high);

    // Primary confirms no higher epoch exists and issues `correct_own_partition`:
    // count rises from 0 -> 1, overriding the wrong epoch-99 entry on both nodes.
    let (corr_merged, corr_pushes) = n0.correct_own_partition(own_p2.clone(), &[1]).unwrap();
    assert_eq!(corr_merged, Merged::Adopted);
    assert_eq!(n0.table().get(2).unwrap().entry().count(), 1);
    assert_eq!(n0.table().get(2).unwrap().entry().epoch(), 3);
    assert_eq!(n0.table().get(2).unwrap().source(), Source::Own);
    assert!(!n0.disagrees_with_own(&own_p2));

    let n1_corr =
        n1.handle_peer_message(&wire_roundtrip_control(&corr_pushes[0].message), 6_000, &[]);
    assert_eq!(n1_corr.adopted_partitions, vec![2]);
    assert_eq!(n1.table().get(2).unwrap().entry().count(), 1);
    assert_eq!(n1.table().get(2).unwrap().entry().epoch(), 3);

    // Subsequent ordinary `note_own_partition` at (epoch=4, view=1) inherits count 1.
    let next_own = make_entry(2, 0, 4, Some(1), Some(0), &[0, 1, 2]);
    let (next_merged, _) = n0.note_own_partition(next_own, &[1]).unwrap();
    assert_eq!(next_merged, Merged::Adopted);
    assert_eq!(n0.table().get(2).unwrap().entry().count(), 1);
    assert_eq!(n0.table().get(2).unwrap().entry().epoch(), 4);
}

// ---------------------------------------------------------------------------
// 4. Malformed, oversized, cross-cluster, self, and rate-limited rejections
// ---------------------------------------------------------------------------

#[test]
fn malformed_oversized_cross_cluster_and_rate_limited_frames_rejected_safely() {
    let fleet = build_fleet(888, 0, 4, 8, 3);
    let cfg = GossipConfig {
        table_interval_ns: 1_000_000_000,
        hint_flush_interval_ns: 10_000_000_000,
        push_max_payload_bytes: 64 * 1024,
        ..GossipConfig::default()
    };
    let mut node = PlacementGossip::from_fleet(0, &fleet, Vec::new(), None, None, cfg).unwrap();
    let initial_version = node.table().version();

    // Wrong cluster_id.
    let wrong_cluster = Message::new(
        999,
        0,
        1,
        0,
        Body::GossipPush {
            payload: Bytes::from_static(b"bad"),
        },
    );
    let o = node.handle_peer_message(&wrong_cluster, 100, &[1]);
    assert_eq!(o.rejected, Some(GossipDropReason::WrongCluster));
    assert_eq!(node.stats().dropped_wrong_cluster, 1);

    // From self and from reserved node u16::MAX.
    for bad_from in [0u16, u16::MAX] {
        let msg = Message::new(
            888,
            0,
            bad_from,
            0,
            Body::GossipPush {
                payload: Bytes::from_static(b"self"),
            },
        );
        let o = node.handle_peer_message(&msg, 100, &[1]);
        assert_eq!(o.rejected, Some(GossipDropReason::FromSelf));
    }
    assert_eq!(node.stats().dropped_self, 2);

    // Non-gossip body passed to gossip handler.
    let non_gossip = Message::new(888, 0, 1, 0, Body::StartViewChange);
    assert_eq!(
        node.handle_peer_message(&non_gossip, 100, &[1]).rejected,
        Some(GossipDropReason::NotGossipMessage)
    );

    // Malformed GossipPush and GossipDiff payloads.
    let bad_push = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipPush {
            payload: Bytes::from_static(b"\xff\xff"),
        },
    );
    assert!(matches!(
        node.handle_peer_message(&bad_push, 100, &[1]).rejected,
        Some(GossipDropReason::Malformed(_))
    ));
    let bad_diff = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipDiff {
            payload: Bytes::from_static(b"\x01\x02\x03"),
        },
    );
    assert!(matches!(
        node.handle_peer_message(&bad_diff, 100, &[1]).rejected,
        Some(GossipDropReason::Malformed(_))
    ));

    // Oversized GossipPush (> GOSSIP_MAX_PAYLOAD_BYTES) and GossipDiff (> answer_limit(8)).
    let huge_push = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipPush {
            payload: Bytes::from(vec![0u8; Body::GOSSIP_MAX_PAYLOAD_BYTES + 1]),
        },
    );
    assert_eq!(
        node.handle_peer_message(&huge_push, 100, &[1]).rejected,
        Some(GossipDropReason::Oversized)
    );
    let huge_diff = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipDiff {
            payload: Bytes::from(vec![0u8; answer_limit(8) + 1]),
        },
    );
    assert_eq!(
        node.handle_peer_message(&huge_diff, 100, &[1]).rejected,
        Some(GossipDropReason::Oversized)
    );
    assert_eq!(node.stats().dropped_oversized, 2);

    // Digest with mismatched partition count and bad byte length.
    let bad_p_dig = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipDigest {
            partitions: 16,
            digest: Bytes::from(vec![0u8; digest_len(16)]),
        },
    );
    assert_eq!(
        node.handle_peer_message(&bad_p_dig, 100, &[1]).rejected,
        Some(GossipDropReason::PartitionCountMismatch)
    );
    let short_dig = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipDigest {
            partitions: 8,
            digest: Bytes::from_static(b"short"),
        },
    );
    assert!(matches!(
        node.handle_peer_message(&short_dig, 100, &[1]).rejected,
        Some(GossipDropReason::Malformed(_))
    ));

    // Per-peer digest rate limiting: 1 per `table_interval_ns` per peer.
    let valid_dig_from_1 = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipDigest {
            partitions: 8,
            digest: Bytes::from(vec![0u8; digest_len(8)]),
        },
    );
    let first = node.handle_peer_message(&valid_dig_from_1, 10_000_000_000, &[1, 2]);
    assert_eq!(first.rejected, None);
    assert_eq!(first.outbound.len(), 1);

    // Second digest from peer 1 within 1s is rate-limited.
    let second = node.handle_peer_message(&valid_dig_from_1, 10_500_000_000, &[1, 2]);
    assert_eq!(second.rejected, Some(GossipDropReason::RateLimited));
    assert!(second.outbound.is_empty());
    assert_eq!(node.stats().digests_rate_limited, 1);

    // Digest from a different peer (2) at the same timestamp is NOT blocked.
    let valid_dig_from_2 = Message::new(
        888,
        0,
        2,
        0,
        Body::GossipDigest {
            partitions: 8,
            digest: Bytes::from(vec![0u8; digest_len(8)]),
        },
    );
    let peer2 = node.handle_peer_message(&valid_dig_from_2, 10_500_000_000, &[1, 2]);
    assert_eq!(peer2.rejected, None);
    assert_eq!(peer2.outbound.len(), 1);

    // Once `table_interval_ns` elapses, peer 1 is answered again.
    let third = node.handle_peer_message(&valid_dig_from_1, 11_000_000_000, &[1, 2]);
    assert_eq!(third.rejected, None);
    assert_eq!(third.outbound.len(), 1);

    // None of the rejected frames mutated the table.
    assert_eq!(node.table().version(), initial_version);

    // Reserved node_id == u16::MAX is rejected at both constructors.
    assert!(matches!(
        PlacementGossip::from_fleet(u16::MAX, &fleet, Vec::new(), None, None, cfg),
        Err(FleetError::Invalid("node_id 65535 is reserved"))
    ));
    assert!(matches!(
        PlacementGossip::new(
            u16::MAX,
            888,
            fleet.routing_seed,
            Table::new(8).unwrap(),
            cfg,
        ),
        Err(PlacementError::Invalid("node_id 65535 is reserved"))
    ));

    // Unsolicited span-carrying GossipDiff (when we never sent a digest to peer 1)
    // must NOT trigger Table::back or overwrite `digest_resume[1]`.
    let mut forged_diff = Vec::new();
    forged_diff.extend_from_slice(&0u32.to_le_bytes()); // start = 0
    forged_diff.extend_from_slice(&5u32.to_le_bytes()); // forged cut = 5
    put_var(&mut forged_diff, 1); // 1 span
    put_var(&mut forged_diff, 0); // span unit 0
    put_var(&mut forged_diff, 0); // 0 entries
    put_var(&mut forged_diff, 0); // 0 nodes
    let unsolicited_diff = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipDiff {
            payload: Bytes::from(forged_diff),
        },
    );
    let unsol_out = node.handle_peer_message(&unsolicited_diff, 12_000_000_000, &[1, 2]);
    assert_eq!(unsol_out.rejected, None);
    assert!(
        unsol_out.outbound.is_empty(),
        "unsolicited GossipDiff must not trigger Table::back reply"
    );
    // Resume point for peer 1 must still be 0 (not hijacked to forged cut 5).
    let dig_after_unsol = node.build_digest(1);
    let Body::GossipDigest { ref digest, .. } = dig_after_unsol.message.body else {
        panic!("expected GossipDigest");
    };
    assert_eq!(
        u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]),
        0,
        "unsolicited GossipDiff must not overwrite digest_resume"
    );
    // Now that we sent a digest to peer 1, ONE span-carrying diff IS solicited
    // (advancing resume to 5 and sending Table::back), while a duplicate replay is not.
    let solicited_out = node.handle_peer_message(&unsolicited_diff, 13_000_000_000, &[1, 2]);
    assert_eq!(solicited_out.outbound.len(), 1);
    let replay_out = node.handle_peer_message(&unsolicited_diff, 13_100_000_000, &[1, 2]);
    assert!(
        replay_out.outbound.is_empty(),
        "duplicate span-carrying diff after solicited reply must not trigger another Table::back"
    );
    let dig_after_sol = node.build_digest(1);
    let Body::GossipDigest { ref digest, .. } = dig_after_sol.message.body else {
        panic!("expected GossipDigest");
    };
    assert_eq!(
        u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]),
        5,
        "solicited GossipDiff must advance digest_resume to cut point"
    );

    // Intra-batch ascending-epoch & node-mark deduplication: a push batch
    // carrying 3 ascending epochs for partition 0 and 2 ascending entries for
    // node 2 must relay ONLY the final winning entry of each (zero amplification).
    let e1 = make_entry(0, 0, 1, Some(1), Some(0), &[0, 1, 2]);
    let e2 = make_entry(0, 0, 2, Some(1), Some(1), &[0, 1, 2]);
    let e3 = make_entry(0, 0, 3, Some(2), Some(2), &[0, 1, 2]);
    let n_v1 = NodeEntry::new(2, 1, 1, true, false, Vec::new()).unwrap();
    let n_v2 = NodeEntry::new(2, 2, 2, false, true, Vec::new()).unwrap();
    let mut multi_raw = Vec::new();
    multi_raw.extend_from_slice(&0u32.to_le_bytes());
    multi_raw.extend_from_slice(&u32::MAX.to_le_bytes());
    put_var(&mut multi_raw, 0); // 0 spans
    put_var(&mut multi_raw, 3); // 3 partition entries for partition 0
    for e in [&e1, &e2, &e3] {
        put_var(&mut multi_raw, e.bytes().len() as u64);
        multi_raw.extend_from_slice(e.bytes());
    }
    put_var(&mut multi_raw, 2); // 2 node entries for node 2
    for n in [&n_v1, &n_v2] {
        put_var(&mut multi_raw, n.bytes().len() as u64);
        multi_raw.extend_from_slice(n.bytes());
    }
    let multi_push = Message::new(
        888,
        0,
        1,
        0,
        Body::GossipPush {
            payload: Bytes::from(multi_raw),
        },
    );
    let dedup_out = node.handle_peer_message(&multi_push, 14_000_000_000, &[1, 3]);
    assert_eq!(dedup_out.rejected, None);
    assert_eq!(dedup_out.adopted_partitions, vec![0]);
    assert_eq!(dedup_out.adopted_nodes, vec![2]);
    assert_eq!(dedup_out.outbound.len(), 1);
    assert_eq!(dedup_out.outbound[0].to, 3);
    let Body::GossipPush { ref payload } = dedup_out.outbound[0].message.body else {
        panic!("expected relayed GossipPush");
    };
    let relayed = Entries::decode(payload).unwrap();
    assert_eq!(relayed.entries(), &[e3]);
    assert_eq!(relayed.nodes(), &[n_v2]);
}

/// A push from node 1 that carries `entries` and `nodes`.
fn push_of(cluster_id: u64, entries: &[&Entry], nodes: &[&NodeEntry]) -> Message {
    push_from(cluster_id, 1, entries, nodes)
}

/// A push from node `from` that carries `entries` and `nodes`.
fn push_from(cluster_id: u64, from: NodeId, entries: &[&Entry], nodes: &[&NodeEntry]) -> Message {
    let mut raw = Vec::new();
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(&u32::MAX.to_le_bytes());
    put_var(&mut raw, 0);
    put_var(&mut raw, entries.len() as u64);
    for e in entries {
        put_var(&mut raw, e.bytes().len() as u64);
        raw.extend_from_slice(e.bytes());
    }
    put_var(&mut raw, nodes.len() as u64);
    for n in nodes {
        put_var(&mut raw, n.bytes().len() as u64);
        raw.extend_from_slice(n.bytes());
    }
    let payload = Bytes::from(raw);
    Message::new(cluster_id, 0, from, 0, Body::GossipPush { payload })
}

fn marks(node: NodeId, version: u64) -> NodeEntry {
    NodeEntry::new(node, version, 0, false, true, Vec::new()).unwrap()
}

#[test]
fn node_entries_are_kept_for_link_peers_and_named_members_and_pruned_after() {
    let table = Table::new(2).unwrap();
    let mut node =
        PlacementGossip::new(0, 5, RoutingSeed::NONE, table, GossipConfig::default()).unwrap();
    let own_p0 = make_entry(0, 0, 1, Some(1), Some(0), &[0, 1, 2]);
    node.note_own_partition(own_p0, &[1]).unwrap();

    // Node 1 is a link peer, node 2 a member partition 0 names; nothing
    // names node 7.
    let (n1, n2, n7) = (marks(1, 1), marks(2, 1), marks(7, 1));
    let out = node.handle_peer_message(&push_of(5, &[], &[&n1, &n2, &n7]), 1_000, &[1, 3]);
    assert_eq!(out.rejected, None);
    assert_eq!(out.adopted_nodes, vec![1, 2]);
    assert!(node.table().node(7).is_none());
    assert_eq!(node.stats().nodes_dropped_unknown, 1);
    // What was dropped is not sent on.
    assert_eq!(out.outbound.len(), 1);
    let Body::GossipPush { ref payload } = out.outbound[0].message.body else {
        panic!("expected a relayed push");
    };
    assert_eq!(Entries::decode(payload).unwrap().nodes(), &[n1, n2]);

    // An entry of the same batch that names node 7 lets its entry in.
    let p1 = make_entry(1, 0, 1, Some(1), Some(1), &[1, 2, 7]);
    let out = node.handle_peer_message(&push_of(5, &[&p1], &[&n7]), 2_000, &[1, 3]);
    assert_eq!(out.adopted_partitions, vec![1]);
    assert_eq!(out.adopted_nodes, vec![7]);
    assert_eq!(node.prune_nodes(&[1, 3]), 0);

    // Partition 1 moves off node 7: nothing names it, and it is pruned. The
    // link peer and the named member stay.
    let version = node.table().version();
    let p1_moved = make_entry(1, 0, 2, Some(1), Some(1), &[1, 2, 3]);
    node.handle_peer_message(&push_of(5, &[&p1_moved], &[]), 3_000, &[1, 3]);
    assert_eq!(node.prune_nodes(&[1, 3]), 1);
    assert!(node.table().node(7).is_none());
    assert!(node.table().node(1).is_some());
    assert!(node.table().node(2).is_some());
    assert_eq!(node.stats().nodes_pruned, 1);
    assert!(node.table().version() > version + 1);
    assert_eq!(node.prune_nodes(&[1, 3]), 0);

    // A member that leaves the links and every partition's entry goes too.
    let own_alone = make_entry(0, 0, 2, Some(1), Some(0), &[0, 1, 3]);
    node.note_own_partition(own_alone, &[1]).unwrap();
    assert_eq!(
        node.prune_nodes(&[1, 3]),
        0,
        "partition 1 still names node 2"
    );
    let p1_again = make_entry(1, 0, 3, Some(1), Some(1), &[1, 3, 4]);
    node.handle_peer_message(&push_of(5, &[&p1_again], &[]), 4_000, &[1, 3]);
    assert_eq!(node.prune_nodes(&[1, 3]), 1);
    assert!(node.table().node(2).is_none());
}

#[test]
fn node_entries_stop_at_the_configured_limit() {
    let cfg = GossipConfig {
        max_nodes: 3,
        ..GossipConfig::default()
    };
    let table = Table::new(1).unwrap();
    let mut node = PlacementGossip::new(0, 5, RoutingSeed::NONE, table, cfg).unwrap();
    node.note_own_node(marks(0, 1), false, &[]);
    let peers = [1, 2, 3, 4];

    // Each link peer sends its own entry.
    let (n1, n2, n3, n4) = (marks(1, 1), marks(2, 1), marks(3, 1), marks(4, 1));
    let mut adopted = Vec::new();
    for (from, entry) in [(1, &n1), (2, &n2), (3, &n3), (4, &n4)] {
        let out = node.handle_peer_message(&push_from(5, from, &[], &[entry]), 1_000, &peers);
        adopted.extend(out.adopted_nodes);
    }
    assert_eq!(adopted, vec![1, 2]);
    assert_eq!(node.table().node_count(), 3);
    assert_eq!(node.stats().nodes_dropped_at_limit, 2);
    assert_eq!(node.stats().nodes_dropped_unknown, 0);

    // A node that has an entry still takes a newer one at the limit.
    let out = node.handle_peer_message(&push_of(5, &[], &[&marks(1, 2)]), 2_000, &peers);
    assert_eq!(out.adopted_nodes, vec![1]);
    assert_eq!(node.table().node(1).unwrap().entry().version(), 2);
    assert_eq!(node.table().node_count(), 3);

    // Once a node leaves the links, its place is free.
    assert_eq!(node.prune_nodes(&[2, 3, 4]), 1);
    let out = node.handle_peer_message(&push_from(5, 3, &[], &[&n3]), 3_000, &[2, 3, 4]);
    assert_eq!(out.adopted_nodes, vec![3]);
    assert_eq!(node.table().node_count(), 3);
}

#[test]
fn a_peer_cannot_overwrite_this_nodes_entry_or_a_link_peers() {
    let table = Table::new(1).unwrap();
    let mut node =
        PlacementGossip::new(0, 5, RoutingSeed::NONE, table, GossipConfig::default()).unwrap();
    let own = marks(0, 1);
    node.note_own_node(own.clone(), false, &[]);
    let own_p0 = make_entry(0, 0, 1, Some(1), Some(0), &[0, 1, 3]);
    node.note_own_partition(own_p0, &[1, 2]).unwrap();
    let peers = [1, 2];

    // Node 2, a link peer, sends its own entry.
    let from_2 = marks(2, 1);
    let out = node.handle_peer_message(&push_from(5, 2, &[], &[&from_2]), 1_000, &peers);
    assert_eq!(out.adopted_nodes, vec![2]);

    // Node 1 sends entries for this node and for node 2 at the highest
    // version there is, marked draining and behind.
    let forged_self = NodeEntry::new(0, u64::MAX, 0, true, false, vec![1]).unwrap();
    let forged_2 = NodeEntry::new(2, u64::MAX, 0, true, false, Vec::new()).unwrap();
    let out = node.handle_peer_message(&push_of(5, &[], &[&forged_self, &forged_2]), 2_000, &peers);
    assert_eq!(out.rejected, None);
    assert!(out.adopted_nodes.is_empty(), "{:?}", out.adopted_nodes);
    assert!(out.outbound.is_empty(), "nothing is sent on");
    assert_eq!(node.table().node(0).unwrap().entry(), &own);
    assert_eq!(node.table().node(2).unwrap().entry(), &from_2);
    assert_eq!(node.stats().nodes_dropped_not_owner, 2);
    // Within a window above the version this node holds.
    assert_eq!(node.own_version_offered(), 1 + (1u64 << 32));

    // A relay of an entry the table already holds, or of the same version
    // with a later heartbeat count, as peers that share a link peer pass on,
    // is counted as kept.
    let kept = node.stats().entries_kept;
    let later_count_2 = NodeEntry::new(2, 1, 5, false, true, Vec::new()).unwrap();
    node.handle_peer_message(&push_of(5, &[], &[&from_2]), 2_500, &peers);
    node.handle_peer_message(&push_of(5, &[], &[&later_count_2]), 2_600, &peers);
    assert_eq!(node.stats().entries_kept, kept + 2);
    assert_eq!(node.stats().nodes_dropped_not_owner, 2);
    assert_eq!(node.table().node(2).unwrap().entry(), &from_2);

    // What node 2 says of itself next is still taken.
    let newer_2 = marks(2, 2);
    let out = node.handle_peer_message(&push_from(5, 2, &[], &[&newer_2]), 3_000, &peers);
    assert_eq!(out.adopted_nodes, vec![2]);
    assert_eq!(node.table().node(2).unwrap().entry(), &newer_2);

    // A member this node has no link to is still learned through a relay.
    let n3 = marks(3, 1);
    let out = node.handle_peer_message(&push_of(5, &[], &[&n3]), 4_000, &peers);
    assert_eq!(out.adopted_nodes, vec![3]);
}

#[test]
fn a_restarted_node_learns_the_version_its_peers_hold_and_they_take_its_next_entry() {
    // Node 1 holds node 0's entry from before node 0 restarted.
    let fleet_table = || Table::new(1).unwrap();
    let mut peer = PlacementGossip::new(
        1,
        5,
        RoutingSeed::NONE,
        fleet_table(),
        GossipConfig::default(),
    )
    .unwrap();
    let before = NodeEntry::new(0, 50, 7, true, false, Vec::new()).unwrap();
    peer.handle_peer_message(&push_from(5, 0, &[], &[&before]), 1_000, &[0]);
    assert_eq!(peer.table().node(0).unwrap().entry(), &before);

    // Node 0 starts again at version 1 and asks node 1 what differs.
    let mut node = PlacementGossip::new(
        0,
        5,
        RoutingSeed::NONE,
        fleet_table(),
        GossipConfig::default(),
    )
    .unwrap();
    node.note_own_node(marks(0, 1), false, &[1]);
    let digest = node.on_link_up(1);
    let answer = peer.handle_peer_message(&digest.message, 2_000, &[0]);
    assert_eq!(answer.outbound.len(), 1);
    node.handle_peer_message(&answer.outbound[0].message, 3_000, &[1]);
    assert_eq!(node.table().node(0).unwrap().entry().version(), 1);
    assert_eq!(node.own_version_offered(), 50);

    // Its next entry, published past that version, is taken by node 1.
    let next =
        NodeEntry::new(0, node.own_version_offered() + 1, 8, true, true, Vec::new()).unwrap();
    let (_, push) = node.note_own_node(next.clone(), true, &[1]);
    assert_eq!(push.len(), 1);
    let out = peer.handle_peer_message(&push[0].message, 4_000, &[0]);
    assert_eq!(out.adopted_nodes, vec![0]);
    assert_eq!(peer.table().node(0).unwrap().entry(), &next);
}

#[test]
fn an_own_entry_offered_far_ahead_raises_this_nodes_version_only_within_a_window() {
    let table = Table::new(1).unwrap();
    let mut node =
        PlacementGossip::new(0, 5, RoutingSeed::NONE, table, GossipConfig::default()).unwrap();
    node.note_own_node(marks(0, 1), false, &[]);
    let peers = [1];
    let window = 1u64 << 32;

    // A peer offers this node's entry at the highest version there is: it
    // raises the version this node publishes past by the window at most.
    let at_end = NodeEntry::new(0, u64::MAX, u64::MAX, true, false, vec![1]).unwrap();
    node.handle_peer_message(&push_from(5, 1, &[], &[&at_end]), 1_000, &peers);
    assert_eq!(node.own_version_offered(), 1 + window);

    // Once this node publishes past it, the next offer raises it by the
    // window again, and no more.
    node.note_own_node(marks(0, 2 + window), false, &[]);
    node.handle_peer_message(&push_from(5, 1, &[], &[&at_end]), 2_000, &peers);
    assert_eq!(node.own_version_offered(), 2 + 2 * window);

    // It never comes within the window of the highest version, so this node
    // always has versions left to publish its own changes at.
    node.note_own_node(marks(0, u64::MAX - window - 10), false, &[]);
    node.handle_peer_message(&push_from(5, 1, &[], &[&at_end]), 3_000, &peers);
    assert_eq!(node.own_version_offered(), u64::MAX - window);
    node.note_own_node(marks(0, u64::MAX - window + 1), false, &[]);
    node.handle_peer_message(&push_from(5, 1, &[], &[&at_end]), 4_000, &peers);
    assert_eq!(node.own_version_offered(), u64::MAX - window);
    assert_eq!(
        node.table().node(0).unwrap().entry().version(),
        u64::MAX - window + 1
    );
}

// ---------------------------------------------------------------------------
// 5. Restart persistence, throttled fleet.hints flushes, and node mark pushes
// ---------------------------------------------------------------------------

#[test]
fn restart_persistence_and_throttled_fleet_hints_round_trip() {
    let clock = SimClock::new(1_000_000_000);
    let sim = SimDisk::new(33, clock);
    let dir = sim.dir("node0");

    let fleet = build_fleet(777, 0, 4, 6, 3);
    format_fleet_block(&*dir, &fleet).unwrap();

    let cfg = GossipConfig {
        table_interval_ns: 1_000_000_000,
        hint_flush_interval_ns: 10_000_000_000,
        push_max_payload_bytes: 64 * 1024,
        ..GossipConfig::default()
    };
    let own_p0 = make_entry(0, 0, 2, Some(4), Some(0), &[0, 1, 2]);
    let mut node =
        PlacementGossip::from_fleet(0, &fleet, vec![own_p0.clone()], Some(&*dir), None, cfg)
            .unwrap();
    assert!(node.is_dirty());

    // Pure heartbeat node entry (version=0, default marks) stays digest-only.
    let hb1 = NodeEntry::new(0, 0, 1, false, false, Vec::new()).unwrap();
    let (m_hb1, pushes_hb1) = node.note_own_node(hb1, true, &[1, 2]);
    assert_eq!(m_hb1, Merged::Adopted);
    assert!(pushes_hb1.is_empty());

    // Counter-only bump also stays digest-only.
    let hb2 = NodeEntry::new(0, 0, 2, false, false, Vec::new()).unwrap();
    let (m_hb2, pushes_hb2) = node.note_own_node(hb2, true, &[1, 2]);
    assert_eq!(m_hb2, Merged::Adopted);
    assert!(pushes_hb2.is_empty());

    // Mark change (`draining = true`, `unheard = [3]`) emits GossipPush to peers.
    let drained = NodeEntry::new(0, 1, 3, true, true, vec![3]).unwrap();
    let (m_drain, pushes_drain) = node.note_own_node(drained.clone(), true, &[1, 2]);
    assert_eq!(m_drain, Merged::Adopted);
    assert_eq!(pushes_drain.len(), 2);

    // First throttled flush writes `fleet.hints`.
    assert!(node.flush_hints(&*dir, 10_000_000_000).unwrap());
    assert!(!node.is_dirty());
    assert_eq!(node.stats().hint_saves, 1);

    // Adopt a remote partition entry for partition 4 so the table becomes dirty.
    let remote_p4 = make_entry(4, 0, 5, Some(8), Some(2), &[1, 2, 3]);
    let mut sender = PlacementGossip::from_fleet(2, &fleet, Vec::new(), None, None, cfg).unwrap();
    let (_, remote_push) = sender.note_own_partition(remote_p4.clone(), &[0]).unwrap();
    node.handle_peer_message(
        &wire_roundtrip_control(&remote_push[0].message),
        12_000_000_000,
        &[],
    );
    assert!(node.is_dirty());

    // Within 10s throttle window, `flush_hints` skips.
    assert!(!node.flush_hints(&*dir, 15_000_000_000).unwrap());
    assert!(node.is_dirty());
    assert_eq!(node.stats().hint_saves, 1);

    // After 10s elapsed, `flush_hints` writes.
    assert!(node.flush_hints(&*dir, 20_000_000_000).unwrap());
    assert!(!node.is_dirty());
    assert_eq!(node.stats().hint_saves, 2);

    // Clean shutdown flush (`flush_hints_now`) bypasses throttle when dirty.
    let remote_p5 = make_entry(5, 0, 3, Some(2), Some(3), &[2, 3, 0]);
    let (_, push5) = sender.note_own_partition(remote_p5.clone(), &[0]).unwrap();
    node.handle_peer_message(
        &wire_roundtrip_control(&push5[0].message),
        21_000_000_000,
        &[],
    );
    assert!(node.flush_hints_now(&*dir, 21_500_000_000).unwrap());
    assert!(!node.is_dirty());
    assert_eq!(node.stats().hint_saves, 3);

    // Restart with identical `own_records`: restores Own > Hint > Formation and
    // marks the table clean because `hints.digest(0) == table.digest(0)`.
    let stats_ok = FleetHintStats::new();
    let restarted = PlacementGossip::from_fleet(
        0,
        &fleet,
        vec![own_p0.clone()],
        Some(&*dir),
        Some(&stats_ok),
        cfg,
    )
    .unwrap();
    assert_eq!(stats_ok.ignored_total(), 0);
    assert!(!restarted.is_dirty());
    assert_eq!(restarted.table().get(0).unwrap().source(), Source::Own);
    assert_eq!(restarted.table().get(0).unwrap().entry(), &own_p0);
    assert_eq!(restarted.table().get(4).unwrap().source(), Source::Hint);
    assert_eq!(restarted.table().get(4).unwrap().entry(), &remote_p4);
    assert_eq!(restarted.table().get(5).unwrap().source(), Source::Hint);
    assert_eq!(restarted.table().get(5).unwrap().entry(), &remote_p5);
    assert_eq!(restarted.table().node(0).unwrap().entry(), &drained);

    // Restart with a NEWER local `own_records` entry: table is dirty so the
    // newer own entry will be persisted on the next hint flush.
    let newer_p0 = make_entry(0, 0, 3, Some(1), Some(0), &[0, 1, 2]);
    let restarted_dirty =
        PlacementGossip::from_fleet(0, &fleet, vec![newer_p0.clone()], Some(&*dir), None, cfg)
            .unwrap();
    assert!(restarted_dirty.is_dirty());
    assert_eq!(restarted_dirty.table().get(0).unwrap().entry(), &newer_p0);

    // Corrupt `fleet.hints` on disk: restart still succeeds from formation + own
    // and increments `ignored_corrupt`.
    assert!(sim.corrupt("node0", FLEET_HINTS_NAME, 20, 0xFF));
    let stats_corrupt = FleetHintStats::new();
    let recovered = PlacementGossip::from_fleet(
        0,
        &fleet,
        vec![own_p0.clone()],
        Some(&*dir),
        Some(&stats_corrupt),
        cfg,
    )
    .unwrap();
    assert_eq!(stats_corrupt.ignored_corrupt(), 1);
    assert_eq!(recovered.table().get(0).unwrap().source(), Source::Own);
    assert_eq!(
        recovered.table().get(4).unwrap().source(),
        Source::Formation
    );
}

// ---------------------------------------------------------------------------
// 6. Admin / CLI PlacementSnapshot export (`/admin/placement`, `zr-ctl placement`)
// ---------------------------------------------------------------------------

#[test]
fn placement_snapshot_exports_members_lag_sources_and_node_health() {
    let fleet = build_fleet(31415, 1, 4, 4, 3);
    let own_p1 = make_entry(1, 0, 2, Some(6), Some(1), &[1, 2, 3]);
    let mut node = PlacementGossip::from_fleet(
        1,
        &fleet,
        vec![own_p1.clone()],
        None,
        None,
        GossipConfig::default(),
    )
    .unwrap();

    // Learn partition 0 from a peer so snapshot spans Own, Sent, and Formation.
    let mut peer0 =
        PlacementGossip::from_fleet(0, &fleet, Vec::new(), None, None, GossipConfig::default())
            .unwrap();
    let sent_p0 = make_entry(0, 2, 4, Some(9), Some(0), &[0, 1, 2]);
    let (_, push0) = peer0.note_own_partition(sent_p0, &[1]).unwrap();
    node.handle_peer_message(&wire_roundtrip_control(&push0[0].message), 1_000, &[]);

    let health = NodeEntry::new(1, 4, 99, false, true, vec![3]).unwrap();
    node.note_own_node(health, false, &[]);

    let mut lag = BTreeMap::new();
    lag.insert((1, 2), (7, 4096));
    lag.insert((1, 3), (0, 0));

    let snap = node.placement_snapshot(&lag);
    assert_eq!(snap.cluster_id, 31415);
    assert_eq!(snap.node_id, 1);
    assert_eq!(snap.partitions, 4);
    assert_eq!(snap.routing_seed, fleet.routing_seed);
    assert_eq!(snap.table_version, node.table().version());
    assert_eq!(snap.entries.len(), 4);

    // Partition 0: Source::Sent, unheld locally.
    let s0 = &snap.entries[0];
    assert_eq!(s0.partition, 0);
    assert_eq!(s0.count, 2);
    assert_eq!(s0.epoch, 4);
    assert_eq!(s0.view, Some(9));
    assert_eq!(s0.primary, Some(0));
    assert_eq!(s0.source, Source::Sent);
    assert!(!s0.held_locally);

    // Partition 1: Source::Own, held locally, lag annotations attached.
    let s1 = &snap.entries[1];
    assert_eq!(s1.partition, 1);
    assert_eq!(s1.primary, Some(1));
    assert_eq!(s1.source, Source::Own);
    assert!(s1.held_locally);
    assert_eq!(s1.members.len(), 3);
    assert_eq!(s1.members[0].node, 1);
    assert_eq!(s1.members[0].client_addr.as_deref(), Some("127.0.0.1:8101"));
    assert_eq!(s1.members[0].peer_addr.as_deref(), Some("127.0.0.1:7101"));
    assert_eq!(s1.members[0].admin_addr.as_deref(), Some("127.0.0.1:9101"));
    assert_eq!(s1.members[0].lag_batches, None);
    assert_eq!(s1.members[1].node, 2);
    assert_eq!(s1.members[1].lag_batches, Some(7));
    assert_eq!(s1.members[1].lag_bytes, Some(4096));
    assert_eq!(s1.members[2].node, 3);
    assert_eq!(s1.members[2].lag_batches, Some(0));
    assert_eq!(s1.members[2].lag_bytes, Some(0));

    // Partition 2: still Formation.
    assert_eq!(snap.entries[2].source, Source::Formation);
    assert!(!snap.entries[2].held_locally);

    // Node entry health exported.
    assert_eq!(snap.nodes.len(), 1);
    assert_eq!(snap.nodes[0].node, 1);
    assert_eq!(snap.nodes[0].version, 4);
    assert_eq!(snap.nodes[0].counter, 99);
    assert!(!snap.nodes[0].draining);
    assert!(snap.nodes[0].caught_up);
    assert_eq!(snap.nodes[0].unheard, vec![3]);
    assert_eq!(snap.nodes[0].source, Source::Own);

    // Basic snapshot omits lag fields cleanly.
    let basic = node.placement_snapshot_basic();
    assert_eq!(basic.entries[1].members[1].lag_batches, None);
    assert_eq!(basic.entries[1].members[1].lag_bytes, None);
}

// ---------------------------------------------------------------------------
// 7. Sender authority and remote u64::MAX correction-count headroom
// ---------------------------------------------------------------------------

#[test]
fn non_member_high_and_max_count_entries_are_refused_and_primary_correction_converges() {
    const MAX_REMOTE_COUNT: u64 = u64::MAX - (1 << 32);

    let all_members = fleet_members(6);
    let formation = vec![all_members[0..3].to_vec(); 4];
    let fleet = FleetBlock {
        generation: 1,
        cluster_id: 209209,
        node_id: 0,
        partitions: 4,
        routing_seed: RoutingSeed::from_bytes([0x42; 16]),
        partition_rule: PartitionRule::WholeKey,
        formatted_at_ms: 1_700_000_000_000,
        formation,
    };
    // Explicit membership `[0, 1, 2]` for every formation partition; 3, 4, 5 are non-members.
    let own_p0 = make_entry(0, 0, 3, Some(5), Some(0), &[0, 1, 2]);
    let mut f0 = fleet.clone();
    f0.node_id = 0;
    let mut holder0 = PlacementGossip::from_fleet(
        0,
        &f0,
        vec![own_p0.clone()],
        None,
        None,
        GossipConfig::default(),
    )
    .unwrap();

    // Node 3 is a 1-hop non-holder linked to all members `[0, 1, 2]` plus attacker `4`.
    let mut f3 = fleet.clone();
    f3.node_id = 3;
    let mut peer3 =
        PlacementGossip::from_fleet(3, &f3, Vec::new(), None, None, GossipConfig::default())
            .unwrap();
    let one_hop_peers = [0u16, 1, 2, 4];

    // Node 5 is a distant empty/multi-hop node linked only to relay `3` (not all members).
    let mut f5 = fleet.clone();
    f5.node_id = 5;
    let mut empty5 =
        PlacementGossip::from_fleet(5, &f5, Vec::new(), None, None, GossipConfig::default())
            .unwrap();
    let empty5_peers = [3u16];

    // Seed node 3 and node 5 with holder 0's valid entry.
    let seed_msg = push_from(209209, 0, &[&own_p0], &[]);
    let out3 = peer3.handle_peer_message(&wire_roundtrip_control(&seed_msg), 1_000, &one_hop_peers);
    assert_eq!(out3.adopted_partitions, vec![0]);
    let out5 = empty5.handle_peer_message(
        &wire_roundtrip_control(&push_from(209209, 3, &[&own_p0], &[])),
        1_000,
        &empty5_peers,
    );
    assert_eq!(out5.adopted_partitions, vec![0]);

    // Attacker node 4 (not a member of partition 0) pushes count = u64::MAX.
    let at_max = make_entry(0, u64::MAX, 99, Some(1), Some(4), &[4, 5, 1]);
    let max_push = wire_roundtrip_control(&push_from(209209, 4, &[&at_max], &[]));

    let h_max = holder0.handle_peer_message(&max_push, 2_000, &[1, 2, 3, 4]);
    assert!(h_max.adopted_partitions.is_empty());
    assert!(h_max.outbound.is_empty());
    assert_eq!(holder0.table().get(0).unwrap().entry(), &own_p0);
    assert_eq!(holder0.stats().entries_dropped_count_limit, 1);

    let p3_max = peer3.handle_peer_message(&max_push, 2_000, &one_hop_peers);
    assert!(p3_max.adopted_partitions.is_empty());
    assert!(p3_max.outbound.is_empty());
    assert_eq!(peer3.table().get(0).unwrap().entry(), &own_p0);
    assert_eq!(peer3.stats().entries_dropped_count_limit, 1);

    let e5_max = empty5.handle_peer_message(&max_push, 2_000, &empty5_peers);
    assert!(e5_max.adopted_partitions.is_empty());
    assert!(e5_max.outbound.is_empty());
    assert_eq!(empty5.table().get(0).unwrap().entry(), &own_p0);
    assert_eq!(empty5.stats().entries_dropped_count_limit, 1);

    // Attacker node 4 pushes a high count (above MAX_REMOTE_COUNT, below u64::MAX).
    let over_headroom = make_entry(0, MAX_REMOTE_COUNT + 50, 99, Some(1), Some(4), &[4, 5, 1]);
    let over_push = wire_roundtrip_control(&push_from(209209, 4, &[&over_headroom], &[]));

    let h_over = holder0.handle_peer_message(&over_push, 3_000, &[1, 2, 3, 4]);
    assert!(h_over.adopted_partitions.is_empty());
    assert!(h_over.outbound.is_empty());
    assert_eq!(holder0.table().get(0).unwrap().entry(), &own_p0);
    assert_eq!(holder0.stats().entries_dropped_not_member, 1);
    assert!(
        holder0.disagrees_with_own(&own_p0),
        "holder must record bounded disagreement offered by non-member"
    );

    let p3_over = peer3.handle_peer_message(&over_push, 3_000, &one_hop_peers);
    assert!(p3_over.adopted_partitions.is_empty());
    assert!(p3_over.outbound.is_empty());
    assert_eq!(peer3.table().get(0).unwrap().entry(), &own_p0);
    assert_eq!(peer3.stats().entries_dropped_count_limit, 2);

    // Moderate forged high count from non-member 4 is also refused on holder and 1-hop peer 3.
    let high_ok_range = make_entry(0, 50, 99, Some(1), Some(4), &[4, 5, 1]);
    let high_push = wire_roundtrip_control(&push_from(209209, 4, &[&high_ok_range], &[]));
    let h_high = holder0.handle_peer_message(&high_push, 3_500, &[1, 2, 3, 4]);
    assert!(h_high.adopted_partitions.is_empty());
    assert_eq!(holder0.table().get(0).unwrap().entry(), &own_p0);
    assert_eq!(holder0.stats().entries_dropped_not_member, 2);

    let p3_high = peer3.handle_peer_message(&high_push, 3_500, &one_hop_peers);
    assert!(p3_high.adopted_partitions.is_empty());
    assert_eq!(peer3.table().get(0).unwrap().entry(), &own_p0);
    assert_eq!(peer3.stats().entries_dropped_not_member, 1);

    // Multi-hop / empty-feeder node 5 still accepts valid relays up to MAX_REMOTE_COUNT.
    let at_cap = make_entry(0, MAX_REMOTE_COUNT, 99, Some(1), Some(0), &[0, 1, 2]);
    let e5_cap = empty5.handle_peer_message(
        &wire_roundtrip_control(&push_from(209209, 3, &[&at_cap], &[])),
        4_000,
        &empty5_peers,
    );
    assert_eq!(e5_cap.adopted_partitions, vec![0]);
    assert_eq!(
        empty5.table().get(0).unwrap().entry().count(),
        MAX_REMOTE_COUNT
    );

    // Primary correction on holder 0 raises count from bounded disagreement
    // (`MAX_REMOTE_COUNT`) to `MAX_REMOTE_COUNT + 1` (never reaching `AtLimit`).
    let (corr_merged, corr_pushes) = holder0
        .correct_own_partition(own_p0.clone(), &[1, 2, 3])
        .unwrap();
    assert_eq!(corr_merged, Merged::Adopted);
    let corrected = holder0.table().get(0).unwrap().entry().clone();
    assert_eq!(corrected.count(), MAX_REMOTE_COUNT + 1);
    assert_eq!(corrected.epoch(), own_p0.epoch());
    assert!(!holder0.disagrees_with_own(&own_p0));

    // Seed 1-hop peer 3 at MAX_REMOTE_COUNT via a member push so we verify the
    // exact `+1` member correction at MAX_REMOTE_COUNT + 1 is accepted while a
    // non-member sender or `+2` jump is refused.
    let from_member_cap = wire_roundtrip_control(&push_from(209209, 0, &[&at_cap], &[]));
    let p3_cap = peer3.handle_peer_message(&from_member_cap, 4_100, &one_hop_peers);
    assert_eq!(p3_cap.adopted_partitions, vec![0]);
    let bad_step = peer3.handle_peer_message(
        &wire_roundtrip_control(&push_from(209209, 4, &[&corrected], &[])),
        4_200,
        &one_hop_peers,
    );
    assert!(bad_step.adopted_partitions.is_empty());
    assert_eq!(peer3.stats().entries_dropped_count_limit, 3);
    let plus_two = own_p0.with_count(MAX_REMOTE_COUNT + 2);
    let bad_jump = peer3.handle_peer_message(
        &wire_roundtrip_control(&push_from(209209, 0, &[&plus_two], &[])),
        4_250,
        &one_hop_peers,
    );
    assert!(bad_jump.adopted_partitions.is_empty());
    assert_eq!(peer3.stats().entries_dropped_count_limit, 4);
    // Primary 0 pushing MAX_REMOTE_COUNT + 1 is accepted on 1-hop peer 3.
    let corr_to_3 = corr_pushes
        .iter()
        .find(|m| m.to == 3)
        .expect("push to 1-hop peer 3");
    let p3_corr = peer3.handle_peer_message(
        &wire_roundtrip_control(&corr_to_3.message),
        4_300,
        &one_hop_peers,
    );
    assert_eq!(p3_corr.adopted_partitions, vec![0]);
    assert_eq!(peer3.table().get(0).unwrap().entry(), &corrected);

    // Multi-hop / empty-feeder relay convergence for normal primary correction
    // (`count = 5 -> 6`) across a non-holder relay chain `0 -> 3 -> 5`.
    let own_p1 = make_entry(1, 0, 2, Some(3), Some(0), &[0, 1, 2]);
    let (m1, p1_pushes) = holder0.note_own_partition(own_p1.clone(), &[3]).unwrap();
    assert_eq!(m1, Merged::Adopted);
    let p3_p1 = peer3.handle_peer_message(
        &wire_roundtrip_control(&p1_pushes[0].message),
        5_000,
        &[0, 1, 2, 5],
    );
    assert_eq!(p3_p1.adopted_partitions, vec![1]);
    let e5_p1 = empty5.handle_peer_message(
        &wire_roundtrip_control(&p3_p1.outbound[0].message),
        5_000,
        &empty5_peers,
    );
    assert_eq!(e5_p1.adopted_partitions, vec![1]);

    // Poison empty5 and peer3 (via member 2 sending wrong high entry with count = 5).
    let wrong_p1 = make_entry(1, 5, 9, Some(1), Some(2), &[0, 1, 2]);
    let p3_poison = peer3.handle_peer_message(
        &wire_roundtrip_control(&push_from(209209, 2, &[&wrong_p1], &[])),
        5_100,
        &[0, 1, 2, 5],
    );
    assert_eq!(p3_poison.adopted_partitions, vec![1]);
    empty5.handle_peer_message(
        &wire_roundtrip_control(&p3_poison.outbound[0].message),
        5_100,
        &empty5_peers,
    );
    // Primary 0 learns wrong_p1 from non-member 4 -> refused on holder, arms disagreement.
    holder0.handle_peer_message(
        &wire_roundtrip_control(&push_from(209209, 4, &[&wrong_p1], &[])),
        5_200,
        &[1, 2, 3, 4],
    );
    assert_eq!(holder0.table().get(1).unwrap().entry(), &own_p1);
    assert!(holder0.disagrees_with_own(&own_p1));
    let (c1, c1_pushes) = holder0.correct_own_partition(own_p1.clone(), &[3]).unwrap();
    assert_eq!(c1, Merged::Adopted);
    assert_eq!(holder0.table().get(1).unwrap().entry().count(), 6);
    // Propagates cleanly 0 -> 3 -> 5 (empty multi-hop feeder).
    let p3_healed = peer3.handle_peer_message(
        &wire_roundtrip_control(&c1_pushes[0].message),
        5_300,
        &[0, 1, 2, 5],
    );
    assert_eq!(p3_healed.adopted_partitions, vec![1]);
    let e5_healed = empty5.handle_peer_message(
        &wire_roundtrip_control(&p3_healed.outbound[0].message),
        5_300,
        &empty5_peers,
    );
    assert_eq!(e5_healed.adopted_partitions, vec![1]);
    assert_eq!(empty5.table().get(1).unwrap().entry().count(), 6);
    assert_eq!(
        empty5.table().get(1).unwrap().entry().epoch(),
        own_p1.epoch()
    );

    // Dropping a held partition via set_held_partitions clears holder authority.
    holder0.set_held_partitions(BTreeSet::new());
    let after_release = holder0.handle_peer_message(
        &wire_roundtrip_control(&push_from(
            209209,
            4,
            &[&make_entry(1, 7, 10, Some(1), Some(4), &[4, 5])],
            &[],
        )),
        6_000,
        &[3, 4],
    );
    assert_eq!(after_release.adopted_partitions, vec![1]);

    // Persisted fleet.hints entries above MAX_REMOTE_COUNT are dropped at load time.
    let sim = SimDisk::new(209, SimClock::new(0));
    let dir = sim.dir("hints");
    let mut poisoned_hints = Table::new(fleet.partitions).unwrap();
    let bad_hint = make_entry(2, MAX_REMOTE_COUNT + 1, 9, Some(1), Some(4), &[4, 5, 0]);
    let good_hint = make_entry(3, 2, 4, Some(2), Some(1), &[1, 2, 3]);
    poisoned_hints.merge(bad_hint, Source::Sent).unwrap();
    poisoned_hints
        .merge(good_hint.clone(), Source::Sent)
        .unwrap();
    save_fleet_hints(&*dir, fleet.cluster_id, &poisoned_hints).unwrap();

    let loaded = PlacementGossip::from_fleet(
        0,
        &f0,
        Vec::new(),
        Some(&*dir),
        None,
        GossipConfig::default(),
    )
    .unwrap();
    assert_eq!(loaded.stats().entries_dropped_count_limit, 1);
    assert_eq!(loaded.table().get(2).unwrap().source(), Source::Formation);
    assert_eq!(loaded.table().get(3).unwrap().entry(), &good_hint);
    assert_eq!(loaded.table().get(3).unwrap().source(), Source::Hint);
    assert!(loaded.is_dirty());
}
