//! Deterministic simulation tests for the transport-switching network profile.
//!
//! `NetFaults::switching()` models the delivery contract of switching across
//! TCP and RDMA lanes: no random packet loss or duplication, periodic holds
//! up to the 100 ms hand-over bound, and independent per-lane delays with
//! FIFO ordering within each `(from, to, lane)` stream and crash-only in-flight
//! loss.
//!
//! `ZR_SIM_SEEDS` overrides the seed count, `ZR_SIM_STEPS` overrides cluster
//! steps per seed, `ZR_SIM_SEED` runs a single seed, and `ZR_SIM_SKIP` skips
//! the first seeds of each range.

mod common;

use bytes::Bytes;
use common::{each, one_seed, soak_seeds, soak_steps};
use zero_rs_sim::{ClusterConfig, ClusterPlan, NetFaults, SimNet, run_cluster};
use zr_base::Rng;
use zr_core::Nanos;

const MS: Nanos = 1_000_000;
const HANDOVER_BOUND_NS: Nanos = 100 * MS;

/// Default seed count for the pure network-profile simulation.
const NET_SEEDS: u64 = 10_000;
/// Default seed count for three-replica cluster chaos under the switching profile.
const CLUSTER_THREE_SEEDS: u64 = 32;
/// Default seed count for five-replica cluster chaos under the switching profile.
const CLUSTER_FIVE_SEEDS: u64 = 16;
/// Default cluster steps per seed unless `ZR_SIM_STEPS` overrides it.
const CLUSTER_STEPS: u64 = 1_500;

/// Sample wire tags for each traffic lane matching the peer protocol header:
/// `0` protocol (`Prepare`), `1` control (`RepairRequest`), `2` bulk (`Repair`).
const LANE_TAGS: [u8; 3] = [1, 9, 10];

fn encode_tagged(lane: usize, seq: u64) -> Bytes {
    let mut buf = [0u8; 16];
    buf[0] = LANE_TAGS[lane];
    buf[1..9].copy_from_slice(&seq.to_le_bytes());
    Bytes::copy_from_slice(&buf)
}

fn decode_tagged(bytes: &[u8]) -> (usize, u64) {
    let lane = match bytes[0] {
        1 => 0,
        9 => 1,
        10 => 2,
        other => panic!("unexpected tag {other}"),
    };
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[1..9]);
    (lane, u64::from_le_bytes(raw))
}

#[test]
fn switching_network_ten_thousand_seeds() {
    let seeds = soak_seeds(40_000_000, NET_SEEDS);
    let results = each(seeds, |seed| {
        let mut rng = Rng::new(seed ^ 0x9E37_79B9_7F4A_7C15);
        let nodes = 3usize;
        let mut net = SimNet::new(seed, nodes, NetFaults::switching());
        net.set_in_order_lanes(true);
        let ctrl_hi = rng.range(100_000, 4 * MS);
        let bulk_hi = rng.range(500_000, 20 * MS);
        net.set_control_delay((50_000, ctrl_hi));
        net.set_bulk_delay((200_000, bulk_hi));

        // Every fifth seed injects a process crash on one node mid-flight.
        let crash_node = if seed.is_multiple_of(5) {
            Some(rng.below(nodes as u64) as u16)
        } else {
            None
        };
        let crash_step = 45usize;

        let mut next_seq = [[[0u64; 3]; 3]; 3];
        let mut expected_seq = [[[0u64; 3]; 3]; 3];
        let mut now: Nanos = 1_000;
        let mut total_sent = 0u64;
        let mut total_delivered = 0u64;
        let mut crashed_lost = 0u64;
        let mut cross_lane_reorders = 0u64;
        let mut bulk_pending = [[0u64; 3]; 3];

        for step in 0..90usize {
            if step == crash_step
                && let Some(dead) = crash_node
            {
                crashed_lost += net.drop_in_flight_for(dead);
            }

            // Send three messages per step across random distinct pairs and lanes.
            for _ in 0..3 {
                let from = rng.below(nodes as u64) as usize;
                let offset = 1 + rng.below((nodes - 1) as u64) as usize;
                let to = (from + offset) % nodes;
                let lane = rng.below(3) as usize;
                let seq = next_seq[from][to][lane];
                next_seq[from][to][lane] += 1;
                if lane == 2 {
                    bulk_pending[from][to] += 1;
                }
                net.send(now, from as u16, to as u16, 1, encode_tagged(lane, seq));
                total_sent += 1;
            }

            now = now.saturating_add(rng.range(50_000, 3 * MS));
            while let Some((from, to, version, bytes)) = net.take_due(now) {
                assert_eq!(version, 1, "seed {seed}: version preserved");
                let (f, t) = (usize::from(from), usize::from(to));
                let (lane, seq) = decode_tagged(&bytes);
                if lane == 0 && bulk_pending[f][t] > 0 {
                    cross_lane_reorders += 1;
                }
                if lane == 2 {
                    bulk_pending[f][t] = bulk_pending[f][t].saturating_sub(1);
                }
                let exp = expected_seq[f][t][lane];
                if crash_node.is_some_and(|d| d == from || d == to) {
                    // Crashes may drop in-flight messages touching the dead node,
                    // never duplicate or reorder surviving ones.
                    assert!(
                        seq >= exp,
                        "seed {seed}: duplicate/reorder on crashed pair ({from}->{to} lane {lane}): got {seq} < {exp}"
                    );
                    expected_seq[f][t][lane] = seq + 1;
                } else {
                    assert_eq!(
                        seq, exp,
                        "seed {seed}: gap/dup/reorder on live pair ({from}->{to} lane {lane}): got {seq}, expected {exp}"
                    );
                    expected_seq[f][t][lane] = exp + 1;
                }
                total_delivered += 1;
            }
        }

        // Drain everything still in flight and verify bounded hand-over hold behavior.
        while let Some(due) = net.next_due() {
            now = now.max(due);
            while let Some((from, to, version, bytes)) = net.take_due(now) {
                assert_eq!(version, 1, "seed {seed}: version preserved on drain");
                let (f, t) = (usize::from(from), usize::from(to));
                let (lane, seq) = decode_tagged(&bytes);
                if lane == 0 && bulk_pending[f][t] > 0 {
                    cross_lane_reorders += 1;
                }
                if lane == 2 {
                    bulk_pending[f][t] = bulk_pending[f][t].saturating_sub(1);
                }
                let exp = expected_seq[f][t][lane];
                if crash_node.is_some_and(|d| d == from || d == to) {
                    assert!(
                        seq >= exp,
                        "seed {seed}: duplicate/reorder on crashed drain ({from}->{to} lane {lane}): got {seq} < {exp}"
                    );
                    expected_seq[f][t][lane] = seq + 1;
                } else {
                    assert_eq!(
                        seq, exp,
                        "seed {seed}: gap/dup/reorder on live drain ({from}->{to} lane {lane}): got {seq}, expected {exp}"
                    );
                    expected_seq[f][t][lane] = exp + 1;
                }
                total_delivered += 1;
            }
        }

        let stats = net.stats();
        assert_eq!(
            stats.duplicated, 0,
            "seed {seed}: switching profile never duplicates"
        );
        assert_eq!(stats.overflow, 0, "seed {seed}: no queue overflow");
        assert_eq!(stats.cut, 0, "seed {seed}: no cuts configured");
        assert_eq!(
            stats.dropped, crashed_lost,
            "seed {seed}: only crash drops occur"
        );
        assert_eq!(
            total_delivered + crashed_lost,
            total_sent,
            "seed {seed}: every sent message either arrived or was dropped by crash"
        );
        if crash_node.is_none() {
            assert_eq!(
                expected_seq, next_seq,
                "seed {seed}: exact live delivery per lane"
            );
        } else {
            for f in 0..nodes {
                for t in 0..nodes {
                    if Some(f as u16) != crash_node && Some(t as u16) != crash_node {
                        assert_eq!(
                            expected_seq[f][t], next_seq[f][t],
                            "seed {seed}: unaffected pair ({f}->{t}) loses nothing on crash"
                        );
                    }
                }
            }
        }
        (stats.held, crashed_lost, cross_lane_reorders)
    });

    if !one_seed() {
        let mut held = 0u64;
        let mut lost = 0u64;
        let mut reorders = 0u64;
        for (h, l, r) in results {
            held += h;
            lost += l;
            reorders += r;
        }
        assert!(held > 0, "switching profile must exercise holds");
        assert!(lost > 0, "crash seeds must exercise crash-only loss");
        assert!(
            reorders > 0,
            "protocol messages must overtake delayed bulk messages across lanes"
        );
    }
    assert_eq!(NetFaults::switching().max_hold, HANDOVER_BOUND_NS);
    assert_eq!(NetFaults::switching().drop, (0, 1));
    assert_eq!(NetFaults::switching().duplicate, (0, 1));
}

#[test]
fn switching_profile_calm_group_loses_nothing() {
    let mut cfg = ClusterConfig::new(40_100_000, 3);
    cfg.net = NetFaults::switching();
    let plan = ClusterPlan::calm(1_000);
    let report = run_cluster(cfg, &plan).unwrap_or_else(|failure| panic!("{failure}"));
    assert_eq!(report.net.dropped, 0);
    assert_eq!(report.net.duplicated, 0);
    assert!(report.net.held > 0);
    assert!(report.writes[2] > 0);
}

#[test]
fn cluster_rules_hold_under_switching_profile_of_three() {
    let seeds = soak_seeds(40_200_000, CLUSTER_THREE_SEEDS);
    let steps = soak_steps(CLUSTER_STEPS);
    let reports = each(seeds, |seed| {
        let mut cfg = ClusterConfig::new(seed, 3);
        cfg.net = NetFaults::switching();
        let plan = ClusterPlan {
            steps,
            ..ClusterPlan::default()
        };
        run_cluster(cfg, &plan).unwrap_or_else(|failure| {
            panic!(
                "{failure}(ZR_SIM_SEED={} runs that seed alone)",
                failure.seed
            )
        })
    });
    if !one_seed() {
        let total_held: u64 = reports.iter().map(|r| r.net.held).sum();
        let total_dropped: u64 = reports.iter().map(|r| r.net.dropped).sum();
        let total_dups: u64 = reports.iter().map(|r| r.net.duplicated).sum();
        assert!(total_held > 0);
        assert_eq!(total_dropped, 0);
        assert_eq!(total_dups, 0);
    }
}

#[test]
fn cluster_rules_hold_under_switching_profile_of_five() {
    let seeds = soak_seeds(40_300_000, CLUSTER_FIVE_SEEDS);
    let steps = soak_steps(CLUSTER_STEPS);
    let reports = each(seeds, |seed| {
        let mut cfg = ClusterConfig::new(seed, 5);
        cfg.net = NetFaults::switching();
        let plan = ClusterPlan {
            steps,
            ..ClusterPlan::default()
        };
        run_cluster(cfg, &plan).unwrap_or_else(|failure| {
            panic!(
                "{failure}(ZR_SIM_SEED={} runs that seed alone)",
                failure.seed
            )
        })
    });
    if !one_seed() {
        let total_held: u64 = reports.iter().map(|r| r.net.held).sum();
        let total_dropped: u64 = reports.iter().map(|r| r.net.dropped).sum();
        let total_dups: u64 = reports.iter().map(|r| r.net.duplicated).sum();
        assert!(total_held > 0);
        assert_eq!(total_dropped, 0);
        assert_eq!(total_dups, 0);
    }
}
