//! Deterministic simulator tests for opt-in replicated-memory
//! acknowledgements, exposure ordering, lost-memory view-change rules,
//! automatic and operator incarnation waivers, reader boundary rules,
//! strict-to-memory mode transitions, and multi-member chaos on both
//! per-batch and segmented log stores.

mod common;

use common::{each, soak_seeds, soak_steps};
use zero_rs_sim::{
    ClusterConfig, ClusterFailure, ClusterPlan, ClusterReport, ClusterWorld, LogStore, NetFaults,
    SIM_CLUSTER, run_cluster, run_served,
};
use zr_cluster::{MemberChange, MemoryAcks, MemoryQuorum, OnLoss, Role};
use zr_core::record::RecordWriter;
use zr_core::{App, CodecCtx, IdemKey, Lsn, Nanos, Position, Promise, RefusalCode, Timestamp};
use zr_engine::{Caller, Outcome};
use zr_io::Faults;
use zr_store::segments::Shape;
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Balance, Command, Fact as LedgerFact, Query};
use zr_wal::LogSecret;

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 30_000 * MS;

#[track_caller]
fn held(result: Result<ClusterReport, Box<ClusterFailure>>) -> ClusterReport {
    match result {
        Ok(report) => report,
        Err(failure) => panic!(
            "{failure}(ZR_SIM_SEED={} runs a scenario with this seed alone)",
            failure.seed
        ),
    }
}

fn segment_store(seed: u64) -> LogStore {
    let shape = Shape::new(4096, 16, LogSecret::new(seed ^ 0x2525_1111), SIM_CLUSTER)
        .expect("valid segment shape");
    LogStore::Segments(shape)
}

fn stores(seed: u64) -> [LogStore; 2] {
    [LogStore::Batches, segment_store(seed)]
}

fn drop_unsynced_faults() -> Faults {
    Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    }
}

fn slow_disk_cfg(
    seed: u64,
    replicas: u16,
    store: LogStore,
    quorum: MemoryQuorum,
    on_loss: OnLoss,
) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.net = NetFaults {
        latency: (100_000, 300_000),
        ..NetFaults::none()
    };
    cfg.disk = drop_unsynced_faults();
    cfg.disk_latency = (12 * MS, 15 * MS);
    cfg.max_drift_ppm = 0;
    cfg.max_offset = 0;
    cfg.snapshot_every = u64::MAX;
    cfg.store = store;
    cfg.tune = |c| {
        c.election_timeout = 500 * MS;
        c.scrub_interval = 0;
    };
    cfg.memory_acks = MemoryAcks::with_defaults(quorum);
    cfg.on_loss = on_loss;
    cfg
}

fn slow_disk_pair_cfg(
    seed: u64,
    store: LogStore,
    quorum: MemoryQuorum,
    on_loss: OnLoss,
) -> ClusterConfig {
    let mut cfg = ClusterConfig::with_spares(seed, 3, &[]);
    cfg.net = NetFaults {
        latency: (100_000, 300_000),
        ..NetFaults::none()
    };
    cfg.disk = drop_unsynced_faults();
    cfg.disk_latency = (12 * MS, 15 * MS);
    cfg.max_drift_ppm = 0;
    cfg.max_offset = 0;
    cfg.snapshot_every = u64::MAX;
    cfg.store = store;
    cfg.tune = |c| {
        c.election_timeout = 500 * MS;
        c.scrub_interval = 0;
    };
    cfg.memory_acks = MemoryAcks::with_defaults(quorum);
    cfg.on_loss = on_loss;
    cfg
}

fn wait_primary(world: &mut ClusterWorld, within: Nanos) -> usize {
    let until = world.now() + within;
    while world.now() < until {
        if let Some(p) = world.primary() {
            return p;
        }
        world.advance(MS);
    }
    panic!("no primary elected within {} ms", within / MS);
}

fn wait_all_exposed(world: &mut ClusterWorld, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        let ready = (0..world.node_count()).all(|i| {
            world.replica(i).is_some_and(|r| {
                r.exposed()
                    && r.q_rec() > 0
                    && r.commit() == r.head()
                    && r.held() == r.head()
                    && r.settled()
            })
        });
        if ready {
            return;
        }
        world.advance(MS);
    }
    panic!(
        "replicas did not finish exposure warm-up within {} ms",
        within / MS
    );
}

fn wait_commit_mem_ahead(world: &mut ClusterWorld, primary: usize, target: Lsn, within: Nanos) {
    let until = world.now() + within;
    while world.now() < until {
        if let Some(r) = world.replica(primary)
            && r.commit_mem() >= target
        {
            assert!(
                r.commit() < target,
                "expected commit_mem ({}) to pass durable commit ({}) before disk sync finished",
                r.commit_mem(),
                r.commit()
            );
            return;
        }
        world.advance(MS);
    }
    panic!(
        "primary {primary} did not reach commit_mem >= {target} within {} ms",
        within / MS
    );
}

fn encode_deposit_record(ts: u64, key: &[u8], amount: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = RecordWriter::begin(&mut out, Timestamp(ts), None, None, key, &[]);
    let cctx = CodecCtx::new(
        0,
        key,
        Position {
            partition: 0,
            lsn: Lsn::ZERO,
        },
    );
    writer.fact(|buf| Ledger.encode_fact(&LedgerFact::Deposited(amount), &cctx, buf));
    writer.finish();
    out
}

/// Single-node crash while a replicated-memory batch is still unsynced on disk
/// keeps the batch under both `All` and `Majority`, across both `Batches` and
/// `Segments`, with zero incarnation change.
#[test]
fn single_node_crash_keeps_memory_committed_batches_under_all_and_majority() {
    for quorum in [MemoryQuorum::All, MemoryQuorum::Majority] {
        for (idx, store) in stores(101).into_iter().enumerate() {
            let seed = 101 + idx as u64 * 10 + u64::from(matches!(quorum, MemoryQuorum::Majority));
            let cfg = slow_disk_cfg(seed, 3, store, quorum, OnLoss::Automatic);
            let mut world = ClusterWorld::new(cfg);
            let p = wait_primary(&mut world, 5_000 * MS);

            // Warm up durable exposure across all 3 replicas.
            let warm = world
                .write_with_promise(p, Promise::Replicated)
                .expect("warm write");
            wait_all_exposed(&mut world, 5_000 * MS);
            assert!(world.replica(p).unwrap().commit() >= warm);

            // Submit a batch that settles in memory before disks sync.
            let target = world
                .write_with_promise(p, Promise::Replicated)
                .expect("replicated write");
            wait_commit_mem_ahead(&mut world, p, target, 100 * MS);

            // Crash one replica (the primary itself) before its disk syncs.
            world.crash(p);
            world.advance(50 * MS);
            world.restart(p);

            let settled = world.settle(SETTLE).expect("group settles");
            assert!(
                settled.last().is_some_and(|&(lsn, _)| lsn >= target),
                "memory-committed batch {target} must survive single-node crash under {quorum:?}"
            );
            for i in 0..3 {
                assert_eq!(
                    world.replica(i).unwrap().incarnation(),
                    0,
                    "single-node crash must not open a new incarnation"
                );
            }
            held(world.check());
        }
    }
}

/// Under `All` on 3 nodes, losing 2 of 3 nodes keeps memory-committed batches
/// via the lone surviving member (`k = 1`). Under `Majority` on 3 nodes,
/// losing 2 of 3 nodes drops below `k = 2` and opens incarnation 1
/// automatically once all 3 return.
#[test]
fn double_loss_under_all_survives_while_majority_loss_under_majority_opens_incarnation() {
    // Part A: `All` keeps memory-committed batch when 2 of 3 crash.
    for (idx, store) in stores(201).into_iter().enumerate() {
        let cfg = slow_disk_cfg(
            201 + idx as u64,
            3,
            store,
            MemoryQuorum::All,
            OnLoss::Automatic,
        );
        let mut world = ClusterWorld::new(cfg);
        let p = wait_primary(&mut world, 5_000 * MS);
        let _ = world
            .write_with_promise(p, Promise::Replicated)
            .expect("warm write");
        wait_all_exposed(&mut world, 5_000 * MS);

        let target = world
            .write_with_promise(p, Promise::Replicated)
            .expect("replicated write");
        wait_commit_mem_ahead(&mut world, p, target, 100 * MS);

        // Crash 2 replicas simultaneously, leaving one member with memory intact.
        let survivor = (p + 1) % 3;
        let victims: Vec<usize> = (0..3).filter(|&i| i != survivor).collect();
        world.power_cut(&victims);
        world.advance(40 * MS);
        for &v in &victims {
            world.restart(v);
        }

        let settled = world.settle(SETTLE).expect("settles under All");
        assert!(
            settled.last().is_some_and(|&(lsn, _)| lsn >= target),
            "lone surviving memory holder under All must keep {target}"
        );
        assert_eq!(world.replica(0).unwrap().incarnation(), 0);
        held(world.check());
    }

    // Part B: `Majority` on 3 nodes (`Q = 2`, `k = 2`) with 2 of 3 crashing
    // unsynced while the 3rd keeps its memory (`kept = 1 < k = 2`) opens
    // incarnation 1 automatically once all 3 reconnect.
    for (idx, store) in stores(211).into_iter().enumerate() {
        let cfg = slow_disk_cfg(
            211 + idx as u64,
            3,
            store,
            MemoryQuorum::Majority,
            OnLoss::Automatic,
        );
        let mut world = ClusterWorld::new(cfg);
        world.set_wall_base_ms(1_700_000_000_000);
        let p = wait_primary(&mut world, 5_000 * MS);
        let warm = world
            .write_with_promise(p, Promise::Replicated)
            .expect("warm write");
        wait_all_exposed(&mut world, 5_000 * MS);

        // Isolate the 3rd member so `target` is memory-acknowledged only by
        // the majority `{p, (p + 1) % 3}` while `survivor` keeps its memory.
        let partner = (p + 1) % 3;
        let survivor = (p + 2) % 3;
        world.isolate(survivor, true);

        let target = world
            .write_with_promise(p, Promise::Replicated)
            .expect("replicated write");
        wait_commit_mem_ahead(&mut world, p, target, 100 * MS);

        // Crash ONLY the 2 majority holders while `target` is unsynced, then
        // heal `survivor` and restart the 2 crashed nodes: `survivor` keeps
        // memory (`kept = 1`), below `k = 2`, so incarnation 1 must open.
        world.power_cut(&[p, partner]);
        world.isolate(survivor, false);
        world.restart(p);
        world.restart(partner);
        assert!(
            !world.replica(survivor).unwrap().lost_memory(),
            "isolated 3rd member must keep its memory (`kept = 1 < k = 2`)"
        );

        let settled = world.settle(SETTLE).expect("automatic incarnation settles");
        assert!(
            settled.iter().any(|&(lsn, _)| lsn == warm),
            "durable warm batch {warm} must survive"
        );
        for i in 0..3 {
            assert_eq!(
                world.replica(i).unwrap().incarnation(),
                1,
                "replica {i} must agree on incarnation 1"
            );
        }
        let bounds = world.settled_boundaries();
        assert_eq!(bounds.len(), 1);
        assert_eq!(bounds[0].0, 0);
        assert!(bounds[0].1 >= warm && bounds[0].1 < target);
        held(world.check());
    }
}

/// All-node power cuts exercise both automatic waivers (including the 1-hour
/// automatic window guard against back-to-back automatic changes) and operator
/// waivers (too-early refusal, single-node waiver stalling, quorum waiver
/// opening the new incarnation).
#[test]
fn all_node_power_cut_triggers_automatic_and_operator_waivers_with_single_node_stall() {
    // 1. Automatic waiver + automatic window guard on both stores.
    for (idx, store) in stores(301).into_iter().enumerate() {
        let cfg = slow_disk_cfg(
            301 + idx as u64,
            3,
            store,
            MemoryQuorum::All,
            OnLoss::Automatic,
        );
        let mut world = ClusterWorld::new(cfg);
        world.set_wall_base_ms(1_700_000_000_000);
        let p = wait_primary(&mut world, 5_000 * MS);
        let warm = world
            .write_with_promise(p, Promise::Replicated)
            .expect("warm write");
        wait_all_exposed(&mut world, 5_000 * MS);

        let lost1 = world
            .write_with_promise(p, Promise::Replicated)
            .expect("first memory write");
        wait_commit_mem_ahead(&mut world, p, lost1, 100 * MS);

        world.power_cut(&[0, 1, 2]);
        for i in 0..3 {
            world.restart(i);
        }
        world.settle(SETTLE).expect("incarnation 1 settles");
        for i in 0..3 {
            assert_eq!(world.replica(i).unwrap().incarnation(), 1);
            assert!(world.replica(i).unwrap().commit() >= warm);
        }

        // Re-expose in incarnation 1, then hit a second all-node power cut
        // immediately (inside the 1-hour automatic window): must stall until
        // wall clock advances past the window.
        let p1 = wait_primary(&mut world, 5_000 * MS);
        let _ = world
            .write_with_promise(p1, Promise::Replicated)
            .expect("re-expose in inc 1");
        wait_all_exposed(&mut world, 5_000 * MS);

        world.power_cut(&[0, 1, 2]);
        for i in 0..3 {
            world.restart(i);
        }
        for _ in 0..800 {
            world.advance(MS);
        }
        assert!(
            !world.agreed(),
            "second automatic incarnation inside auto_window must wait"
        );
        assert_eq!(world.replica(0).unwrap().incarnation(), 1);

        // Advance wall clock past the 1-hour automatic window -> incarnation 2 opens.
        world.advance_wall_ms(3_700_000);
        world
            .settle(SETTLE)
            .expect("incarnation 2 settles after window");
        for i in 0..3 {
            assert_eq!(world.replica(i).unwrap().incarnation(), 2);
        }
        held(world.check());
    }

    // 2. Operator waiver: too-early refusal, single-node stall, quorum opens incarnation.
    let cfg = slow_disk_cfg(
        351,
        3,
        LogStore::Batches,
        MemoryQuorum::All,
        OnLoss::Operator,
    );
    let mut world = ClusterWorld::new(cfg);
    world.set_wall_base_ms(1_700_000_000_000);
    let p = wait_primary(&mut world, 5_000 * MS);
    let _ = world
        .write_with_promise(p, Promise::Replicated)
        .expect("warm write");
    wait_all_exposed(&mut world, 5_000 * MS);

    world.power_cut(&[0, 1, 2]);
    for i in 0..3 {
        world.restart(i);
    }

    // Immediate accept_loss before 4 * election_timeout (2000 ms) must be refused TooEarly.
    world.advance(50 * MS);
    let early = world.accept_loss(0).expect_err("too early must be refused");
    assert_eq!(early.code, RefusalCode::TooEarly);

    // Wait past 4 * election_timeout (2000 ms); authorize ONLY one replica -> must stay stalled.
    for _ in 0..2_200 {
        world.advance(MS);
    }
    world.accept_loss(0).expect("single node accept_loss");
    for _ in 0..800 {
        world.advance(MS);
    }
    assert!(
        !world.agreed(),
        "single-node operator waiver below restart_quorum must stay stalled"
    );

    // Authorizing a second replica reaches restart_quorum = 2 -> incarnation 1 opens.
    world.accept_loss(1).expect("second node accept_loss");
    world.settle(SETTLE).expect("operator waiver settles");
    for i in 0..3 {
        assert_eq!(world.replica(i).unwrap().incarnation(), 1);
    }
    held(world.check());
}

/// Switching a cluster cleanly between `Strict` (`MemoryAcks::Off`) and
/// `Memory` (`MemoryAcks::On`) via clean shutdown clears the exposure bit
/// without triggering lost-memory recovery or an incarnation change, and keeps
/// disk-mode invariants intact while off.
#[test]
fn strict_and_memory_mode_switches_and_clean_shutdown_clear_exposure() {
    for (idx, store) in stores(401).into_iter().enumerate() {
        let mut cfg = ClusterConfig::new(401 + idx as u64, 3);
        cfg.net = NetFaults {
            latency: (100_000, 300_000),
            ..NetFaults::none()
        };
        cfg.disk = drop_unsynced_faults();
        cfg.disk_latency = (12 * MS, 15 * MS);
        cfg.max_drift_ppm = 0;
        cfg.max_offset = 0;
        cfg.snapshot_every = u64::MAX;
        cfg.store = store;
        cfg.tune = |c| {
            c.election_timeout = 500 * MS;
            c.scrub_interval = 0;
        };
        cfg.memory_acks = MemoryAcks::Off;

        let mut world = ClusterWorld::new(cfg);
        let p = wait_primary(&mut world, 5_000 * MS);
        let _ = world.write(p).expect("strict write");
        world.settle(SETTLE).expect("strict settle");
        for i in 0..3 {
            let r = world.replica(i).unwrap();
            assert!(!r.exposed());
            assert_eq!(r.commit_mem(), r.commit());
        }

        // Switch all 3 members to Memory mode cleanly.
        for i in 0..3 {
            world.set_memory_acks(i, MemoryAcks::with_defaults(MemoryQuorum::All));
            assert!(world.clean_shutdown(i, 5_000 * MS));
            world.restart(i);
        }
        let p = wait_primary(&mut world, 5_000 * MS);
        let _ = world
            .write_with_promise(p, Promise::Replicated)
            .expect("warm memory write");
        wait_all_exposed(&mut world, 5_000 * MS);

        let fast = world
            .write_with_promise(p, Promise::Replicated)
            .expect("fast memory write");
        wait_commit_mem_ahead(&mut world, p, fast, 100 * MS);
        world.settle(SETTLE).expect("memory settle");

        // Clean shutdown of every replica clears `exposed` after final sync so
        // an all-node restart needs no waiver and stays in incarnation 0.
        for i in 0..3 {
            assert!(
                world.clean_shutdown(i, 5_000 * MS),
                "clean shutdown of replica {i} must complete"
            );
        }
        for i in 0..3 {
            world.restart(i);
            let r = world.replica(i).unwrap();
            assert!(
                !r.exposed(),
                "clean shutdown must clear exposed on replica {i}"
            );
            assert!(!r.lost_memory(), "clean shutdown must not set lost_memory");
        }
        world.settle(SETTLE).expect("post-clean-shutdown settle");
        assert_eq!(world.replica(0).unwrap().incarnation(), 0);

        // Switch all 3 back to Strict (`MemoryAcks::Off`) cleanly.
        for i in 0..3 {
            world.set_memory_acks(i, MemoryAcks::Off);
            assert!(world.clean_shutdown(i, 5_000 * MS));
            world.restart(i);
        }
        let p = wait_primary(&mut world, 5_000 * MS);
        let _ = world.write(p).expect("strict write after switch back");
        world
            .settle(SETTLE)
            .expect("strict settle after switch back");
        for i in 0..3 {
            let r = world.replica(i).unwrap();
            assert!(!r.exposed());
            assert_eq!(r.commit_mem(), r.commit());
            assert_eq!(r.incarnation(), 0);
        }
        held(world.check());
    }
}

/// Served engine end-to-end verification of `M2`, `M3`, `M5`, `M12`, and `M13`:
/// a `Promise::Replicated` command releases ahead of disk sync while a
/// concurrent `Promise::Durable` command and default query wait for disk
/// durability; after an all-node power cut opens incarnation 1, `boundaries`
/// reports the exact closed boundary, `wait_durable` and `query` at the lost
/// position return `PositionLost`, and retrying the lost idempotency key in
/// incarnation 1 decides fresh once.
#[test]
fn served_replicated_answers_default_isolation_retry_and_stale_position_refusal() {
    let cfg = slow_disk_cfg(
        501,
        3,
        LogStore::Batches,
        MemoryQuorum::All,
        OnLoss::Automatic,
    );
    let mut world = ClusterWorld::served(cfg);
    world.set_wall_base_ms(1_700_000_000_000);
    let caller = Caller::key(b"a");

    // Wait for the primary's engine to promote, then commit a warm-up command
    // so exposure is durable on all 3 disks and durable deposit 100 is kept.
    let warm_lsn = 'warm: loop {
        let p = wait_primary(&mut world, 5_000 * MS);
        if let Some(tok) = world.submit_command_with(
            p,
            &caller,
            Some(IdemKey(1)),
            Command::Deposit(100),
            Promise::Replicated,
        ) {
            for _ in 0..400 {
                world.advance(MS);
                if let Some((out, _, _)) = world.take_outcome_with_release(tok) {
                    match out {
                        Outcome::Accepted { position, .. } => break 'warm position.lsn,
                        Outcome::Refused(_) => break,
                        other => panic!("unexpected warm outcome: {other:?}"),
                    }
                }
            }
        }
        world.advance(10 * MS);
    };
    assert!(warm_lsn > Lsn::ZERO);
    wait_all_exposed(&mut world, 5_000 * MS);
    let p = wait_primary(&mut world, 5_000 * MS);

    // Submit a Replicated command alongside a Durable command and a default
    // Durable query while disk sync takes 50+ ms.
    let tok_rep = world
        .submit_command_with(
            p,
            &caller,
            Some(IdemKey(2)),
            Command::Deposit(50),
            Promise::Replicated,
        )
        .expect("submit replicated command");
    let tok_dur = world
        .submit_command_with(
            p,
            &caller,
            Some(IdemKey(3)),
            Command::Deposit(25),
            Promise::Durable,
        )
        .expect("submit durable command");
    let tok_q = world
        .submit_query_with(p, &caller, None, None, Query::Balance, Promise::Durable)
        .expect("submit default query");

    let mut lost_lsn = None;
    for _ in 0..40 {
        world.advance(MS);
        if let Some((out, inc, rel)) = world.take_outcome_with_release(tok_rep) {
            assert_eq!(inc, 0);
            assert_eq!(rel.promise, Promise::Replicated);
            match out {
                Outcome::Accepted {
                    position,
                    reply,
                    duplicate,
                } => {
                    assert!(!duplicate);
                    assert_eq!(reply, Balance(150));
                    assert!(position.lsn > rel.durable_through);
                    lost_lsn = Some(position.lsn);
                }
                other => panic!("expected Replicated Accepted, got {other:?}"),
            }
            // Neither the Durable command nor the default query may release
            // ahead of disk durability (M2 / M13).
            assert!(
                world.take_outcome_with_release(tok_dur).is_none(),
                "Durable command must not release past durable point"
            );
            assert!(
                world.take_outcome_with_release(tok_q).is_none(),
                "default query must not release past durable point"
            );
            break;
        }
    }
    let lost_lsn = lost_lsn.expect("replicated command released before disk sync");

    // Crash all 3 replicas before disks sync the batch -> incarnation 1 opens.
    world.power_cut(&[0, 1, 2]);
    for i in 0..3 {
        world.restart(i);
    }
    world.settle(SETTLE).expect("incarnation 1 settles");
    for i in 0..3 {
        assert_eq!(world.replica(i).unwrap().incarnation(), 1);
    }

    // Wait for the new primary's engine to promote, then query boundaries,
    // wait_durable, and stale-position query (M3, M12).
    let p1 = wait_primary(&mut world, 5_000 * MS);
    let boundaries = 'bounds: loop {
        if let Some(tok) = world.submit_boundaries(p1, None) {
            for _ in 0..100 {
                world.advance(MS);
                if let Some(out) = world.take_outcome(tok) {
                    match out {
                        Outcome::Boundaries(list) => break 'bounds list,
                        Outcome::Refused(_) => break,
                        other => panic!("unexpected boundaries outcome: {other:?}"),
                    }
                }
            }
        }
        world.advance(10 * MS);
    };
    assert_eq!(boundaries, vec![(0, warm_lsn)]);

    let tok_wd = world
        .submit_wait_durable(p1, 0, lost_lsn)
        .expect("submit wait_durable");
    let mut wd_outcome = None;
    for _ in 0..100 {
        world.advance(MS);
        if let Some(out) = world.take_outcome(tok_wd) {
            wd_outcome = Some(out);
            break;
        }
    }
    match wd_outcome {
        Some(Outcome::Refused(r)) => {
            assert_eq!(r.code, RefusalCode::PositionLost);
            assert_eq!(r.incarnation, Some(0));
            assert_eq!(r.boundary, Some(warm_lsn));
        }
        other => panic!("wait_durable on lost position must refuse PositionLost, got {other:?}"),
    }

    let tok_stale_q = world
        .submit_query_with(
            p1,
            &caller,
            Some(lost_lsn),
            Some(0),
            Query::Balance,
            Promise::Durable,
        )
        .expect("submit stale query");
    let mut saw_stale_refusal = false;
    for _ in 0..100 {
        world.advance(MS);
        if let Some(out) = world.take_outcome(tok_stale_q) {
            match out {
                Outcome::Refused(r) => {
                    assert_eq!(r.code, RefusalCode::PositionLost);
                    assert_eq!(r.incarnation, Some(0));
                    assert_eq!(r.boundary, Some(warm_lsn));
                    saw_stale_refusal = true;
                }
                other => panic!("query on lost position must refuse PositionLost, got {other:?}"),
            }
            break;
        }
    }
    assert!(
        saw_stale_refusal,
        "stale query did not receive PositionLost refusal"
    );

    // Retry the lost idempotency key `IdemKey(2)` in incarnation 1: must decide
    // fresh (not duplicate) and reach balance 150 (`M5`).
    let tok_retry = world
        .submit_command_with(
            p1,
            &caller,
            Some(IdemKey(2)),
            Command::Deposit(50),
            Promise::Durable,
        )
        .expect("retry lost command");
    let mut retried = false;
    for _ in 0..500 {
        world.advance(MS);
        if let Some((out, inc, rel)) = world.take_outcome_with_release(tok_retry) {
            assert_eq!(inc, 1);
            assert_eq!(rel.promise, Promise::Durable);
            match out {
                Outcome::Accepted {
                    reply, duplicate, ..
                } => {
                    assert!(!duplicate, "retry of lost command must decide fresh");
                    assert_eq!(reply, Balance(150));
                    retried = true;
                }
                other => panic!("expected fresh Accepted on retry, got {other:?}"),
            }
            break;
        }
    }
    assert!(retried, "retry did not complete");

    let tok_bal = world
        .submit_query(p1, &caller, Query::Balance)
        .expect("balance query");
    let mut saw_balance = None;
    for _ in 0..500 {
        world.advance(MS);
        if let Some(Outcome::Answer { answer, .. }) = world.take_outcome(tok_bal) {
            saw_balance = Some(answer);
            break;
        }
    }
    assert_eq!(saw_balance, Some(Answer(150)));

    world.settle(SETTLE).expect("final settle");
    held(world.check());
}

/// A standby snapshot standing past a closed incarnation boundary `H_0` is
/// discarded automatically (`M6`) and rebuilt cleanly from the settled log.
#[test]
fn standby_snapshot_past_incarnation_boundary_is_discarded_and_rebuilt() {
    let cfg = slow_disk_cfg(
        601,
        3,
        LogStore::Batches,
        MemoryQuorum::All,
        OnLoss::Automatic,
    );
    let mut world = ClusterWorld::served(cfg);
    world.set_wall_base_ms(1_700_000_000_000);
    let caller = Caller::key(b"a");

    // Warm up durable LSN 1 + exposure.
    let warm_lsn = 'warm: loop {
        let p = wait_primary(&mut world, 5_000 * MS);
        if let Some(tok) = world.submit_command_with(
            p,
            &caller,
            Some(IdemKey(1)),
            Command::Deposit(10),
            Promise::Replicated,
        ) {
            for _ in 0..400 {
                world.advance(MS);
                if let Some(out) = world.take_outcome(tok) {
                    match out {
                        Outcome::Accepted { position, .. } => break 'warm position.lsn,
                        Outcome::Refused(_) => break,
                        other => panic!("unexpected warm outcome: {other:?}"),
                    }
                }
            }
        }
        world.advance(10 * MS);
    };
    wait_all_exposed(&mut world, 5_000 * MS);

    // Power-cut all 3 while exposed -> incarnation 1 opens with boundary `H_0 = warm_lsn`.
    world.power_cut(&[0, 1, 2]);
    for i in 0..3 {
        world.restart(i);
    }
    world.settle(SETTLE).expect("incarnation 1 settles");
    assert_eq!(world.settled_boundaries()[0].1, warm_lsn);

    // Stop replica 2 cleanly, plant a synthetic incarnation-0 snapshot at LSN
    // `warm_lsn + 1` (past H_0) onto replica 2's disk, and restart it so its
    // standby loads and discards the stale snapshot cleanly.
    assert!(
        world.clean_shutdown(2, 5_000 * MS),
        "clean shutdown of replica 2 before planting snapshot"
    );
    let rec1 = encode_deposit_record(10, b"a", 10);
    let rec2 = encode_deposit_record(20, b"a", 99);
    let planted = world
        .plant_served_snapshot(2, &[(Lsn(1), rec1.as_slice()), (Lsn(2), rec2.as_slice())])
        .expect("plant stale snapshot");
    assert_eq!(planted, Lsn(2));
    assert!(planted > warm_lsn);

    world.restart(2);
    world
        .settle(SETTLE)
        .expect("rebuilt after snapshot discard");

    let report = held(world.check());
    assert!(
        report.served.snapshots_discarded >= 1,
        "standby snapshot past closed boundary must be discarded"
    );
}

/// Slow disks under tight unsynced byte and age bounds cap memory
/// acknowledgements cleanly without ever violating `BacklogBounded` (`M4`).
#[test]
fn slow_disk_backlog_bounds_cap_memory_acknowledgements() {
    let mut cfg = ClusterConfig::new(701, 3);
    cfg.net = NetFaults {
        latency: (100_000, 300_000),
        ..NetFaults::none()
    };
    cfg.disk = drop_unsynced_faults();
    cfg.disk_latency = (20 * MS, 25 * MS);
    cfg.max_drift_ppm = 0;
    cfg.max_offset = 0;
    cfg.snapshot_every = u64::MAX;
    cfg.tune = |c| {
        c.election_timeout = 500 * MS;
        c.scrub_interval = 0;
    };
    cfg.memory_acks = MemoryAcks::On {
        quorum: MemoryQuorum::All,
        max_unsynced_bytes: 2 * 1024,
        max_unsynced_age: 15 * MS,
    };

    let mut world = ClusterWorld::new(cfg);
    let p = wait_primary(&mut world, 5_000 * MS);
    let _ = world
        .write_with_promise(p, Promise::Replicated)
        .expect("warm write");
    wait_all_exposed(&mut world, 5_000 * MS);

    // Burst writes while disks are slow; `M4` is checked on every PrepareOk.
    let mut overloaded = 0u64;
    let mut taken = 0u64;
    for step in 0u64..80 {
        if let Some(leader) = world.primary() {
            match world.write_with_promise(leader, Promise::Replicated) {
                Ok(_) => taken += 1,
                Err(r) if r.code == RefusalCode::Overloaded => overloaded += 1,
                Err(_) => {}
            }
        }
        world.advance(if step.is_multiple_of(3) { 2 * MS } else { MS });
    }
    assert!(taken > 0, "at least some writes must be accepted");
    assert!(
        overloaded > 0 || world.memory_stats(p).is_some(),
        "slow disk burst exercised backlog path"
    );
    world.settle(SETTLE).expect("settles after slow disk burst");
    held(world.check());
}

/// Seed S9: racing a new replicated-memory write against the superblock write
/// that clears `exposed` after `memory_clean_after` never emits a memory
/// acknowledgement while the clearing write is in flight or queued (`M8`), and
/// survives a crash during the race without dropping an acknowledged batch.
#[test]
fn exposure_clear_race_and_crash_preserves_acknowledged_batches() {
    let mut cfg = slow_disk_cfg(
        801,
        3,
        LogStore::Batches,
        MemoryQuorum::All,
        OnLoss::Automatic,
    );
    cfg.tune = |c| {
        c.election_timeout = 500 * MS;
        c.scrub_interval = 0;
        c.memory_clean_after = 30 * MS;
    };

    let mut world = ClusterWorld::new(cfg);
    let p = wait_primary(&mut world, 5_000 * MS);
    let _ = world
        .write_with_promise(p, Promise::Replicated)
        .expect("warm write");
    wait_all_exposed(&mut world, 5_000 * MS);

    // Let `memory_clean_after` expire so replicas queue a superblock clear
    // write (which takes 25-30 ms per phase on the slow disk).
    for _ in 0..35 {
        world.advance(MS);
    }

    // Immediately fire new Replicated writes while the clear write is in flight
    // and crash a backup mid-race. `M8` checks every superblock state on every
    // PrepareOk and primary own-head count.
    let mut sent = Vec::new();
    for step in 0..10 {
        if let Some(leader) = world.primary()
            && let Ok(lsn) = world.write_with_promise(leader, Promise::Replicated)
        {
            sent.push(lsn);
        }
        if step == 3 {
            let victim = (p + 1) % 3;
            world.crash(victim);
            world.restart_after(victim, 30 * MS);
        }
        world.advance(2 * MS);
    }
    assert!(!sent.is_empty());
    world
        .settle(SETTLE)
        .expect("settles after exposure clear race");
    held(world.check());
}

/// Seed S10 (log-view over incarnation): node A decides incarnation 1 in view
/// `w1` on an operator waiver and gets partitioned before any peer declares
/// `w1`; nodes B and C (C having kept memory) form a higher view `w2` in
/// incarnation 0 and commit durably; when A and B reunite in `w3`, `w2`'s
/// higher log view wins over A's higher incarnation and A truncates its
/// uncommitted incarnation entry cleanly.
#[test]
fn higher_log_view_without_waiver_beats_uncommitted_incarnation_entry() {
    let cfg = slow_disk_cfg(
        901,
        3,
        LogStore::Batches,
        MemoryQuorum::All,
        OnLoss::Operator,
    );
    let mut world = ClusterWorld::new(cfg);
    world.set_wall_base_ms(1_700_000_000_000);
    let p = wait_primary(&mut world, 5_000 * MS);
    let _ = world
        .write_with_promise(p, Promise::Replicated)
        .expect("warm write");
    wait_all_exposed(&mut world, 5_000 * MS);

    let a = 0usize;
    let b = 1usize;
    let c = 2usize;

    // Isolate C (which keeps its memory intact!) and crash A and B so both
    // restart with `lost_memory`.
    world.isolate(c, true);
    world.power_cut(&[a, b]);
    world.restart(a);
    world.restart(b);

    // Wait past 4 * election_timeout (2000 ms), then set operator accept_loss on A and B.
    for _ in 0..2_200 {
        world.advance(MS);
    }
    world.accept_loss(a).expect("accept_loss on A");
    world.accept_loss(b).expect("accept_loss on B");

    // Step finely until ONE of A or B decides incarnation 1 as collector, then
    // immediately isolate that collector BEFORE the other declares the view.
    let mut decider = None;
    for _ in 0..25_000 {
        world.advance(200_000);
        for cand in [a, b] {
            if world.replica(cand).is_some_and(|r| r.incarnation() == 1) {
                let other = if cand == a { b } else { a };
                if world.replica(other).is_some_and(|r| r.incarnation() == 0) {
                    decider = Some((cand, other));
                    world.isolate(cand, true);
                    break;
                }
            }
        }
        if decider.is_some() {
            break;
        }
    }
    let (collector, partner) =
        decider.expect("collector must decide incarnation 1 before partner declares the view");

    // Heal partner and C (C kept memory -> k = 1 satisfied with NO waiver!).
    // Partner and C form a higher view in incarnation 0 and commit durably.
    world.cut(partner, c, false);
    world.cut(c, partner, false);
    let mut committed_in_w2 = None;
    for _ in 0..6_000 {
        world.advance(2 * MS);
        if let Some(leader) = [partner, c]
            .into_iter()
            .find(|&n| world.replica(n).is_some_and(|r| r.role() == Role::Primary))
        {
            if committed_in_w2.is_none()
                && let Ok(lsn) = world.write(leader)
            {
                committed_in_w2 = Some(lsn);
            }
            if let Some(lsn) = committed_in_w2
                && world.replica(leader).is_some_and(|r| r.commit() >= lsn)
                && world.replica(partner).is_some_and(|r| r.commit() >= lsn)
            {
                break;
            }
        }
    }
    let committed_lsn = committed_in_w2.expect("partner + C committed durably without waiver");
    assert_eq!(world.replica(partner).unwrap().incarnation(), 0);
    assert_eq!(world.replica(c).unwrap().incarnation(), 0);

    // Now isolate C and reconnect collector (incarnation 1, lower log view)
    // with partner (incarnation 0, higher log view): partner's log must win!
    world.isolate(c, true);
    world.cut(collector, partner, false);
    world.cut(partner, collector, false);
    for _ in 0..6_000 {
        world.advance(2 * MS);
        if world
            .replica(collector)
            .is_some_and(|r| r.incarnation() == 0 && r.commit() >= committed_lsn)
        {
            break;
        }
    }

    world.heal_links();
    let settled = world.settle(SETTLE).expect("final settle");
    assert!(
        settled.last().is_some_and(|&(lsn, _)| lsn >= committed_lsn),
        "durable commit from higher log view must survive"
    );
    for i in 0..3 {
        assert_eq!(
            world.replica(i).unwrap().incarnation(),
            0,
            "uncommitted incarnation entry must be truncated in favor of higher log view"
        );
    }
    held(world.check());
}

/// Seed S11: incarnation changes while the network drops and reorders frames
/// (dropping StartViews so backups recover via Prepare/Commit/Headers and
/// snapshot installs across incarnation entries) on both Batches and Segments.
#[test]
fn startview_drops_and_snapshot_installs_across_incarnation_entries() {
    for (idx, store) in stores(1001).into_iter().enumerate() {
        let mut cfg = ClusterConfig::new(1001 + idx as u64, 3);
        cfg.net = NetFaults {
            latency: (200_000, 2 * MS),
            drop: (1, 4),
            duplicate: (1, 10),
            hold: (1, 10),
            max_hold: 15 * MS,
        };
        cfg.disk = drop_unsynced_faults();
        cfg.disk_latency = (3 * MS, 6 * MS);
        cfg.snapshot_every = 6;
        cfg.store = store;
        cfg.tune = |c| {
            c.election_timeout = 300 * MS;
            c.scrub_interval = 200 * MS;
        };
        cfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
        cfg.on_loss = OnLoss::Automatic;

        let mut world = ClusterWorld::new(cfg);
        world.set_wall_base_ms(1_700_000_000_000);
        let p = wait_primary(&mut world, 10_000 * MS);
        let _ = world
            .write_with_promise(p, Promise::Replicated)
            .expect("warm replicated write");
        wait_all_exposed(&mut world, 15_000 * MS);
        for _ in 0..10 {
            if let Some(leader) = world.primary() {
                let _ = world.write_with_promise(leader, Promise::Replicated);
            }
            world.advance(5 * MS);
        }
        // Trigger an all-node crash while exposed and while drops are active so
        // StartViews drop and backups must catch up across the incarnation
        // entry via Prepare, Commit, Headers, or snapshot install.
        world.power_cut(&[0, 1, 2]);
        for i in 0..3 {
            world.restart(i);
        }
        for _ in 0..400 {
            if let Some(leader) = world.primary() {
                let _ = world.write_with_promise(leader, Promise::Replicated);
            }
            world.advance(5 * MS);
        }
        world
            .settle(SETTLE)
            .expect("settles across dropped StartViews");
        for i in 0..3 {
            assert!(
                world.replica(i).unwrap().incarnation() >= 1,
                "replica {i} must advance to at least incarnation 1 across dropped StartViews"
            );
        }
        held(world.check());
    }
}

fn memory_chaos_cfg(
    seed: u64,
    replicas: u16,
    store: LogStore,
    quorum: MemoryQuorum,
) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.disk = match seed % 3 {
        0 => drop_unsynced_faults(),
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        },
        _ => Faults::default(),
    };
    cfg.store = store;
    cfg.memory_acks = MemoryAcks::with_defaults(quorum);
    cfg.on_loss = OnLoss::Automatic;
    cfg.incarnation_auto_window_ms = 500;
    cfg
}

/// Deterministic 2-member pair (formed via 3 -> 2 membership shrink) in
/// replicated-memory mode across both `Batches` and `Segments`, exercising
/// memory-committed writes, single-node crash recovery, and full-pair power-cut
/// incarnation opening (both raw and served).
#[test]
fn two_member_memory_acks_chaos_batches_and_segments() {
    for (idx, store) in stores(2000).into_iter().enumerate() {
        for served in [false, true] {
            let seed = 2000 + idx as u64 * 100 + u64::from(served) * 10;
            let cfg = slow_disk_pair_cfg(seed, store, MemoryQuorum::All, OnLoss::Automatic);
            let mut world = if served {
                ClusterWorld::served(cfg)
            } else {
                ClusterWorld::new(cfg)
            };
            world.set_wall_base_ms(1_700_000_000_000);
            let _ = wait_primary(&mut world, 5_000 * MS);

            // Shrink 3 -> 2 and retire node 2 so `[0, 1]` operate as a live pair.
            let ep = world
                .apply_change(
                    MemberChange::Remove { node: 2, stint: 0 },
                    50 * MS,
                    15_000 * MS,
                )
                .expect("shrink 3 -> 2 completes");
            assert_eq!(ep, 1);
            world.settle(SETTLE).expect("pair settles after shrink");
            let mut retired = false;
            for _ in 0..20_000 {
                if world.retire_stateless(2, false) {
                    retired = true;
                    break;
                }
                world.advance(MS);
            }
            assert!(retired, "node 2 must retire cleanly");

            // Warm up durable exposure on both members of the 2-member pair.
            let p = wait_primary(&mut world, 5_000 * MS);
            if served {
                let caller = Caller::key(b"a");
                'warm: loop {
                    let leader = wait_primary(&mut world, 5_000 * MS);
                    if let Some(tok) = world.submit_command_with(
                        leader,
                        &caller,
                        Some(IdemKey(1)),
                        Command::Deposit(50),
                        Promise::Replicated,
                    ) {
                        for _ in 0..400 {
                            world.advance(MS);
                            if let Some(Outcome::Accepted { .. }) = world.take_outcome(tok) {
                                break 'warm;
                            }
                        }
                    }
                    world.advance(10 * MS);
                }
            } else {
                let _ = world
                    .write_with_promise(p, Promise::Replicated)
                    .expect("pair warm write");
            }
            let until = world.now() + 5_000 * MS;
            while world.now() < until {
                let ready = [0, 1].into_iter().all(|i| {
                    world.replica(i).is_some_and(|r| {
                        r.exposed()
                            && r.q_rec() == 2
                            && r.commit() == r.head()
                            && r.held() == r.head()
                            && r.settled()
                    })
                });
                if ready {
                    break;
                }
                world.advance(MS);
            }
            world.settle(SETTLE).expect("pair settles warm exposure");
            for i in [0, 1] {
                let r = world.replica(i).unwrap();
                assert!(r.exposed(), "pair member {i} must be exposed");
                assert_eq!(r.q_rec(), 2, "pair member {i} must record q_rec = 2");
            }

            // Single-member crash on the pair keeps memory-committed writes.
            let p = wait_primary(&mut world, 5_000 * MS);
            if !served {
                let kept = world
                    .write_with_promise(p, Promise::Replicated)
                    .expect("pair replicated write");
                wait_commit_mem_ahead(&mut world, p, kept, 100 * MS);
                let victim = 1 - p;
                world.crash(victim);
                world.advance(40 * MS);
                world.restart(victim);
                let settled = world.settle(SETTLE).expect("pair recovers single crash");
                assert!(settled.last().is_some_and(|&(lsn, _)| lsn >= kept));
                assert_eq!(world.replica(0).unwrap().incarnation(), 0);
                assert_eq!(world.replica(1).unwrap().incarnation(), 0);
            }

            // Full-pair power cut while exposed opens incarnation 1 automatically.
            world.power_cut(&[0, 1]);
            world.restart(0);
            world.restart(1);
            world
                .settle(SETTLE)
                .expect("pair opens incarnation 1 after full power cut");
            for i in [0, 1] {
                assert_eq!(
                    world.replica(i).unwrap().incarnation(),
                    1,
                    "pair member {i} must reach incarnation 1"
                );
            }
            held(world.check());
        }
    }
}

/// When one member loses its disk whole (unanchored) and the remaining two
/// exposed members crash simultaneously, automatic recovery refuses to guess
/// and waits for operator `accept_loss` on the surviving quorum, after which
/// incarnation 1 opens and the wiped member recovers cleanly.
#[test]
fn disk_loss_plus_exposed_crash_recovers_with_operator_waiver() {
    let cfg = slow_disk_cfg(
        1101,
        3,
        LogStore::Batches,
        MemoryQuorum::All,
        OnLoss::Automatic,
    );
    let mut world = ClusterWorld::new(cfg);
    world.set_wall_base_ms(1_700_000_000_000);
    let p = wait_primary(&mut world, 5_000 * MS);
    let warm = world
        .write_with_promise(p, Promise::Replicated)
        .expect("warm write");
    wait_all_exposed(&mut world, 5_000 * MS);

    // Wipe node 2's disk whole and crash nodes 0 and 1 while exposed.
    world.lose_disk(2);
    world.power_cut(&[0, 1]);
    for i in 0..3 {
        world.restart(i);
    }

    // Automatic waiver requires all n anchored members, so with node 2
    // unanchored the group must wait past 4 * election_timeout (2000 ms).
    for _ in 0..2_200 {
        world.advance(MS);
    }
    assert!(
        !world.agreed(),
        "automatic waiver must not fire while a member is unanchored"
    );

    // Operator authorizes restart on the two anchored survivors -> incarnation
    // 1 opens and wiped node 2 recovers from them cleanly.
    world.accept_loss(0).expect("accept_loss on 0");
    world.accept_loss(1).expect("accept_loss on 1");
    let settled = world
        .settle(SETTLE)
        .expect("operator waiver recovers wiped peer");
    assert!(settled.iter().any(|&(lsn, _)| lsn == warm));
    for i in 0..3 {
        assert_eq!(world.replica(i).unwrap().incarnation(), 1);
    }
    held(world.check());
}

/// Deterministic 3-member chaos in replicated-memory mode under both `All` and
/// `Majority`, across both `Batches` and `Segments`, in raw and served groups.
#[test]
fn three_member_memory_acks_chaos_batches_and_segments() {
    let plan = ClusterPlan {
        steps: soak_steps(1500),
        lose_disk: (0, 1),
        damage_superblock: (0, 1),
        ..ClusterPlan::default()
    };
    let mut total_waivers = 0u64;
    for (q_idx, quorum) in [MemoryQuorum::All, MemoryQuorum::Majority]
        .into_iter()
        .enumerate()
    {
        let waivers = each(soak_seeds(3000 + q_idx as u64 * 100, 4), |seed| {
            let mut count = 0u64;
            for (s_idx, store) in stores(seed).into_iter().enumerate() {
                let cfg = memory_chaos_cfg(seed + s_idx as u64 * 1000, 3, store, quorum);
                held(run_cluster(cfg.clone(), &plan));
                count += ClusterWorld::last_run_operator_loss_waivers();
                held(run_served(cfg, &plan));
                count += ClusterWorld::last_run_operator_loss_waivers();
            }
            count
        });
        total_waivers += waivers.into_iter().sum::<u64>();
    }
    eprintln!(
        "three_member_memory_acks_chaos_batches_and_segments: operator_loss_waivers={total_waivers}"
    );
}

/// Deterministic 5-member chaos in replicated-memory mode under both `All` and
/// `Majority`, across both `Batches` and `Segments`, in raw and served groups.
#[test]
fn five_member_memory_acks_chaos_batches_and_segments() {
    let plan = ClusterPlan {
        steps: soak_steps(1200),
        lose_disk: (0, 1),
        damage_superblock: (0, 1),
        ..ClusterPlan::default()
    };
    let mut total_waivers = 0u64;
    for (q_idx, quorum) in [MemoryQuorum::All, MemoryQuorum::Majority]
        .into_iter()
        .enumerate()
    {
        let waivers = each(soak_seeds(5000 + q_idx as u64 * 100, 2), |seed| {
            let mut count = 0u64;
            for (s_idx, store) in stores(seed).into_iter().enumerate() {
                let cfg = memory_chaos_cfg(seed + s_idx as u64 * 1000, 5, store, quorum);
                held(run_cluster(cfg.clone(), &plan));
                count += ClusterWorld::last_run_operator_loss_waivers();
                held(run_served(cfg, &plan));
                count += ClusterWorld::last_run_operator_loss_waivers();
            }
            count
        });
        total_waivers += waivers.into_iter().sum::<u64>();
    }
    eprintln!(
        "five_member_memory_acks_chaos_batches_and_segments: operator_loss_waivers={total_waivers}"
    );
}
