//! Determinism and source-of-time checks for the replica wall clock: two runs
//! of the same simulator seed produce identical digests and replica wall-clock
//! readings, and `replica.rs` never reads an operating-system clock directly.

use zero_rs_sim::{ClusterConfig, ClusterPlan, ClusterWorld, NetFaults, run_cluster};
use zr_core::Nanos;

const MS: Nanos = 1_000_000;

#[test]
fn the_wall_clock_comes_through_the_replicas_time_source_and_the_simulator_fixes_it() {
    // 1. `replica.rs` must never call `SystemTime` or `Instant` directly.
    let replica_src = include_str!("../../cluster/src/replica.rs");
    assert!(
        !replica_src.contains("SystemTime"),
        "replica.rs must obtain wall-clock time from its driver, not SystemTime"
    );
    assert!(
        !replica_src.contains("Instant"),
        "replica.rs must obtain time from its driver, not Instant"
    );

    // 2. Two cluster chaos runs with the same seed yield identical digests.
    let make_cfg = |seed| {
        let mut cfg = ClusterConfig::new(seed, 3);
        cfg.max_offset = 500 * MS;
        cfg.max_drift_ppm = 20_000;
        cfg.net = NetFaults {
            drop: (1, 10),
            duplicate: (1, 20),
            hold: (1, 8),
            ..NetFaults::default()
        };
        cfg
    };
    let plan = ClusterPlan {
        steps: 400,
        ..ClusterPlan::default()
    };
    let first = run_cluster(make_cfg(0x25_0095), &plan).expect("first simulated run holds");
    let second = run_cluster(make_cfg(0x25_0095), &plan).expect("second simulated run holds");
    assert_eq!(first.digest, second.digest);

    // 3. Per-replica `wall_ms()` advances from the simulated clock and matches
    //    bit-for-bit between two worlds created with the same seed.
    let mut w1 = ClusterWorld::new(make_cfg(0x25_0096));
    let mut w2 = ClusterWorld::new(make_cfg(0x25_0096));
    for _ in 0..20 {
        w1.advance(50 * MS);
        w2.advance(50 * MS);
        let walls1: Vec<Option<u64>> = (0..3).map(|i| w1.replica(i).map(|r| r.wall_ms())).collect();
        let walls2: Vec<Option<u64>> = (0..3).map(|i| w2.replica(i).map(|r| r.wall_ms())).collect();
        assert_eq!(walls1, walls2);
    }
    for i in 0..3 {
        let wall = w1.replica(i).expect("replica up").wall_ms();
        assert_eq!(wall, w1.clock(i) / MS);
        assert!(wall > 0, "replica {i} wall clock did not advance: {wall}");
    }
}
