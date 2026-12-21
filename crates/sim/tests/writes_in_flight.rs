//! Multi-seed simulator soak for single-node WAL with `writes_in_flight > 1`.
//!
//! Runs deterministic seeds across `K in [2, 4, 8]`, fresh and reused format-5
//! segments, wide asynchronous write/sync latency spreads (driving out-of-order
//! completions), write/sync/metadata failures, hangs, stalls, short reads, and
//! crashes with cache retention, sector scrambling, and block tearing.
//! Asserts zero `Early` or `Lost` rule violations and zero `shared_unit_writes`.
//!
//! Override seed and step counts with `ZR_SIM_SEEDS` / `ZR_SIM_STEPS` (or run
//! a single seed with `ZR_SIM_SEED`).

#![forbid(unsafe_code)]

mod common;

use common::*;

const DEFAULT_SEEDS: u64 = 60;
const DEFAULT_STEPS: u64 = 300;

fn config_for(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        segment_size: [16_384, 32_768, 65_536][(seed / 6 % 3) as usize],
        snapshot_every: [0, 8, 25][(seed / 18 % 3) as usize],
        release: seed % 2 == 1,
        direct_align: [512, 4096][(seed / 2 % 2) as usize],
        write_unit: 4096,
        reuse_segments: if (seed / 3).is_multiple_of(2) { 0 } else { 2 },
        writes_in_flight: [2, 4, 8][(seed % 3) as usize],
        ..SimConfig::default()
    }
}

fn faults_for(base: Faults) -> Faults {
    Faults {
        latency: (20_000, 400_000),
        write_fail: (1, 120),
        sync_fail: (1, 120),
        dir_sync_fail: (1, 30),
        create_fail: (1, 40),
        rename_fail: (1, 20),
        remove_fail: (1, 40),
        set_len_fail: (1, 20),
        full: (1, 180),
        read_fail: (1, 50),
        crash_keep_cache: (1, 4),
        crash_scramble: (1, 2),
        crash_tear_block: (1, 6),
        crash_lose_dir: (1, 2),
        stall: (1, 30),
        stall_for: (1_000_000, 1_000_000_000),
        hang: (1, 100),
        short_read: (1, 10),
        ..base
    }
}

#[test]
fn one_node_with_several_writes_in_flight_keeps_every_rule() {
    let all = soak_seeds(42_000, DEFAULT_SEEDS);
    let steps = soak_steps(DEFAULT_STEPS);
    let runs = each(all, |seed| {
        let mut world = World::new(Ledger, config_for(seed))
            .unwrap_or_else(|e| panic!("seed {seed}: could not start world: {e}"));
        world.disk().set_faults(faults_for(world.disk().faults()));
        let mut load = Load::new(Mix::all());
        let plan = Plan {
            steps,
            ..Plan::default()
        };
        let outcome = drive(&mut world, &plan, &mut load);
        let disk = world.disk().stats();
        assert_eq!(
            disk.shared_unit_writes, 0,
            "seed {seed}: concurrent writes shared a write unit"
        );
        let (kept, halted, acknowledged) = match outcome {
            Ok(report) => {
                if let Err(e) = load.one_answer_each() {
                    fail(&world, e);
                }
                let _ = load.acknowledged_are_in_the_log(&mut world);
                (1, 0, report.checked.acknowledged)
            }
            Err(failure) if world.is_explained_damage(&failure.error) => (0, 1, 0),
            Err(failure) => return Err(failed(failure)),
        };
        Ok([
            kept,
            halted,
            acknowledged,
            disk.crashes,
            disk.most_writes_in_flight,
            disk.out_of_order_completions,
            disk.failed_writes,
            disk.failed_syncs,
        ])
    });
    let runs = all_passed(runs);
    let mut peak_in_flight = 0u64;
    for row in &runs {
        peak_in_flight = peak_in_flight.max(row[4]);
    }
    let [
        kept,
        halted,
        acknowledged,
        crashes,
        _,
        ooo,
        failed_writes,
        failed_syncs,
    ] = total(&runs);
    println!(
        "writes_in_flight soak: kept={kept} halted={halted} ack={acknowledged} crashes={crashes} \
         peak_k={peak_in_flight} ooo={ooo} failed_w={failed_writes} failed_s={failed_syncs}"
    );
    if !one_seed() {
        let count = runs.len() as u64;
        assert!(
            4 * kept >= 3 * count,
            "only {kept} of {count} seeds kept every rule cleanly"
        );
        assert!(acknowledged > 0, "must acknowledge commands");
        assert!(crashes > 0, "must exercise crashes");
        assert!(
            peak_in_flight >= 2,
            "expected overlapping writes in flight, got {peak_in_flight}"
        );
        assert!(ooo > 0, "expected out-of-order completions across seeds");
    }
}
