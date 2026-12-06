//! Principal-scoped idempotency acceptance tests in a three-node replicated
//! simulated cluster across failovers, crashes, snapshot install, and legacy
//! version-1 entry age-out.

use zero_rs_sim::{ClusterConfig, ClusterWorld, LogStore, NetFaults};
use zr_core::{IdemKey, Lsn, Nanos, RefusalCode};
use zr_engine::{Caller, Outcome};
use zr_testkit::ledger::{Answer, Balance, Command, Query};

const MS: Nanos = 1_000_000;
const SETTLE: Nanos = 30_000 * MS;
const SHARED_KEY: &[u8] = b"shared-acct";
const SHARED_IDEM: IdemKey = IdemKey(0xCAFE_BABE_1234_5678_9ABC_DEF0_1122_3344);

fn caller<'a>(key: &'a [u8], tenant: &'a [u8], principal: &'a [u8]) -> Caller<'a> {
    Caller {
        key,
        principal,
        tenant,
    }
}

fn settle(world: &mut ClusterWorld) {
    if let Err(v) = world.settle(SETTLE) {
        panic!("group did not settle: {v}\n{}", world.tail(60));
    }
}

fn finish(world: &mut ClusterWorld) {
    settle(world);
    world.answer_all();
    settle(world);
    if let Err(failure) = world.check() {
        panic!("{failure}");
    }
}

/// Advances until `world.primary()` returns a node matching `pred`.
fn wait_primary(world: &mut ClusterWorld, pred: impl Fn(usize) -> bool) -> usize {
    let deadline = world.now() + SETTLE;
    while world.now() < deadline {
        if let Some(p) = world.primary()
            && pred(p)
        {
            return p;
        }
        world.advance(5 * MS);
    }
    panic!("no matching primary elected\n{}", world.tail(60));
}

/// Submits `command` on `caller` to `target` (or the current primary when
/// `pinned` is `None`), retrying transient `NotLeader`, `Overloaded`, or
/// `Stopped` refusals until the command is accepted.
fn accept(
    world: &mut ClusterWorld,
    pinned: Option<usize>,
    who: &Caller<'_>,
    idem: Option<IdemKey>,
    command: Command,
) -> (Lsn, u64, bool) {
    let deadline = world.now() + SETTLE;
    while world.now() < deadline {
        let node = match pinned {
            Some(n) => {
                assert_eq!(
                    world.primary(),
                    Some(n),
                    "expected replica {n} to remain primary\n{}",
                    world.tail(60)
                );
                n
            }
            None => wait_primary(world, |_| true),
        };
        let Some(token) = world.submit_command(node, who, idem, command.clone()) else {
            world.advance(5 * MS);
            continue;
        };
        let wait_until = (world.now() + 2_000 * MS).min(deadline);
        while world.now() < wait_until {
            if let Some(outcome) = world.take_outcome(token) {
                match outcome {
                    Outcome::Accepted {
                        position,
                        reply: Balance(bal),
                        duplicate,
                    } => return (position.lsn, bal, duplicate),
                    Outcome::Refused(r)
                        if matches!(
                            r.code,
                            RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Stopped
                        ) =>
                    {
                        world.advance(5 * MS);
                        break;
                    }
                    other => panic!("unexpected command outcome: {other:?}\n{}", world.tail(60)),
                }
            }
            if world.is_down(node) {
                break;
            }
            world.advance(MS);
        }
    }
    panic!("command was not accepted in time\n{}", world.tail(60));
}

/// Queries the balance of `key` on the current primary (or `pinned`).
fn balance(world: &mut ClusterWorld, pinned: Option<usize>, key: &[u8]) -> u64 {
    let deadline = world.now() + SETTLE;
    let who = Caller::key(key);
    while world.now() < deadline {
        let node = pinned.unwrap_or_else(|| wait_primary(world, |_| true));
        let Some(token) = world.submit_query(node, &who, Query::Balance) else {
            world.advance(5 * MS);
            continue;
        };
        let wait_until = (world.now() + 2_000 * MS).min(deadline);
        while world.now() < wait_until {
            if let Some(outcome) = world.take_outcome(token) {
                match outcome {
                    Outcome::Answer {
                        answer: Answer(bal),
                        ..
                    } => return bal,
                    Outcome::Refused(r)
                        if matches!(
                            r.code,
                            RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Stopped
                        ) =>
                    {
                        world.advance(5 * MS);
                        break;
                    }
                    other => panic!("unexpected query outcome: {other:?}\n{}", world.tail(60)),
                }
            }
            world.advance(MS);
        }
    }
    panic!("query was not answered in time\n{}", world.tail(60));
}

/// Isolates whichever non-target replica currently leads until `target` becomes
/// the primary of a majority quorum.
fn promote_target(world: &mut ClusterWorld, target: usize) {
    let deadline = world.now() + 2 * SETTLE;
    let mut isolated: Option<usize> = None;
    while world.now() < deadline {
        if world.primary() == Some(target) {
            // Confirm it can answer and its engine has been promoted.
            world.advance(10 * MS);
            if world.primary() == Some(target) {
                return;
            }
        }
        if let Some(cur) = world.primary()
            && cur != target
        {
            if let Some(prev) = isolated.take() {
                world.isolate(prev, false);
            }
            world.isolate(cur, true);
            isolated = Some(cur);
        }
        world.advance(10 * MS);
    }
    panic!(
        "could not elect replica {target} as primary\n{}",
        world.tail(60)
    );
}

#[test]
fn multi_user_shared_idem_key_survives_failover_crash_and_snapshot_install() {
    for (idx, store) in [LogStore::Batches, LogStore::segments(404)]
        .into_iter()
        .enumerate()
    {
        let seed = 900 + idx as u64;
        let mut cfg = ClusterConfig::new(seed, 3);
        cfg.net = NetFaults::none();
        cfg.snapshot_every = 8;
        cfg.store = store;
        let mut world = ClusterWorld::served(cfg);
        settle(&mut world);

        let alice = caller(SHARED_KEY, b"t1", b"alice");
        let bob = caller(SHARED_KEY, b"t1", b"bob");
        let anon = caller(SHARED_KEY, b"", b"");
        let alice_t2 = caller(SHARED_KEY, b"t2", b"alice");
        let eve = caller(SHARED_KEY, b"t1", b"eve");

        // All four callers submit the exact same IdemKey on the same routing key.
        // Each must execute independently with its own record and reply.
        let p0 = wait_primary(&mut world, |_| true);
        let (lsn_a, bal_a, dup_a) = accept(
            &mut world,
            Some(p0),
            &alice,
            Some(SHARED_IDEM),
            Command::Deposit(10),
        );
        let (lsn_b, bal_b, dup_b) = accept(
            &mut world,
            Some(p0),
            &bob,
            Some(SHARED_IDEM),
            Command::Deposit(25),
        );
        let (lsn_c, bal_c, dup_c) = accept(
            &mut world,
            Some(p0),
            &anon,
            Some(SHARED_IDEM),
            Command::Deposit(7),
        );
        let (lsn_d, bal_d, dup_d) = accept(
            &mut world,
            Some(p0),
            &alice_t2,
            Some(SHARED_IDEM),
            Command::Deposit(3),
        );
        assert_eq!((bal_a, dup_a), (10, false));
        assert_eq!((bal_b, dup_b), (35, false));
        assert_eq!((bal_c, dup_c), (42, false));
        assert_eq!((bal_d, dup_d), (45, false));
        assert!(lsn_a < lsn_b && lsn_b < lsn_c && lsn_c < lsn_d);

        let expected = [
            (&alice, lsn_a, 10u64),
            (&bob, lsn_b, 35u64),
            (&anon, lsn_c, 42u64),
            (&alice_t2, lsn_d, 45u64),
        ];
        let assert_retries = |world: &mut ClusterWorld, pinned: Option<usize>| {
            for (who, want_lsn, want_bal) in expected {
                let got = accept(world, pinned, who, Some(SHARED_IDEM), Command::Deposit(999));
                assert_eq!(got, (want_lsn, want_bal, true), "caller {who:?}");
            }
            assert_eq!(balance(world, pinned, SHARED_KEY), 45);
        };

        // 1. Retries on the initial primary return each caller's own reply.
        assert_retries(&mut world, Some(p0));

        // 2. Leader failover via network isolation.
        world.isolate(p0, true);
        let p1 = wait_primary(&mut world, |p| p != p0);
        assert_retries(&mut world, Some(p1));
        world.heal_links();
        settle(&mut world);

        // 3. Primary crash and failover, followed by full-cluster crash recovery.
        world.crash(p1);
        world.restart_after(p1, 200 * MS);
        let p2 = wait_primary(&mut world, |p| p != p1);
        assert_retries(&mut world, Some(p2));
        settle(&mut world);

        world.crash_all();
        settle(&mut world);
        let recovered = wait_primary(&mut world, |_| true);
        assert_retries(&mut world, Some(recovered));

        // 4. Snapshot install: append unrelated commands so every replica saves
        // version-3 snapshots and releases its log past `lsn_d`, wipe a follower's
        // disk, wait for snapshot install, then promote that follower to primary.
        let filler = caller(b"filler", b"t1", b"worker");
        let mut next_fill = 1u128;
        let release_deadline = world.now() + SETTLE;
        while (0..3).any(|i| world.replica(i).is_none_or(|r| r.base() < lsn_d)) {
            assert!(
                world.now() < release_deadline,
                "logs did not release past {lsn_d}\n{}",
                world.tail(60)
            );
            let _ = accept(
                &mut world,
                None,
                &filler,
                Some(IdemKey(10_000 + next_fill)),
                Command::Deposit(1),
            );
            next_fill += 1;
            world.advance(10 * MS);
        }

        let cur = wait_primary(&mut world, |_| true);
        let victim = (cur + 1) % 3;
        world.lose_disk(victim);
        world.restart_after(victim, 20 * MS);

        let install_deadline = world.now() + SETTLE;
        while world.counters(victim).installed == 0
            || world.replica(victim).is_none_or(|r| r.base() < lsn_d)
        {
            assert!(
                world.now() < install_deadline,
                "replica {victim} did not install snapshot\n{}",
                world.tail(60)
            );
            let _ = accept(
                &mut world,
                None,
                &filler,
                Some(IdemKey(10_000 + next_fill)),
                Command::Deposit(1),
            );
            next_fill += 1;
            world.advance(20 * MS);
        }
        settle(&mut world);

        // Promote the replica that rebuilt strictly from an installed v3 snapshot.
        promote_target(&mut world, victim);
        assert_retries(&mut world, Some(victim));

        // A fifth caller using the same IdemKey on the snapshot-installed leader
        // still executes independently and caches its own reply.
        let (lsn_e, bal_e, dup_e) = accept(
            &mut world,
            Some(victim),
            &eve,
            Some(SHARED_IDEM),
            Command::Deposit(5),
        );
        assert_eq!((bal_e, dup_e), (50, false));
        assert!(lsn_e > lsn_d);
        assert_eq!(
            accept(
                &mut world,
                Some(victim),
                &eve,
                Some(SHARED_IDEM),
                Command::Deposit(999),
            ),
            (lsn_e, 50, true)
        );
        assert_eq!(balance(&mut world, Some(victim), SHARED_KEY), 50);

        world.heal_links();
        finish(&mut world);
    }
}

#[test]
fn a_served_cluster_ages_out_legacy_v1_keys_across_replicas_and_failover() {
    let mut cfg = ClusterConfig::new(911, 3);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = 64;
    let mut world = ClusterWorld::served(cfg);

    // Start all three replicas with scoping disabled to write a legacy v1 record.
    world.tune_engine(|c| {
        c.idem_scope = false;
        c.idem_legacy_max_records = Some(4);
    });
    world.crash_all();
    settle(&mut world);

    let alice = caller(SHARED_KEY, b"t1", b"alice");
    let bob = caller(SHARED_KEY, b"t1", b"bob");
    let carol = caller(SHARED_KEY, b"t1", b"carol");
    let other = caller(b"other", b"t1", b"alice");

    let (lsn_legacy, bal_legacy, dup_legacy) = accept(
        &mut world,
        None,
        &alice,
        Some(SHARED_IDEM),
        Command::Deposit(10),
    );
    assert_eq!((bal_legacy, dup_legacy), (10, false));
    // While unscoped, Bob receives Alice's legacy reply.
    assert_eq!(
        accept(
            &mut world,
            None,
            &bob,
            Some(SHARED_IDEM),
            Command::Deposit(99),
        ),
        (lsn_legacy, 10, true)
    );

    // Enable scoping with a deterministic 4-record legacy age-out across the group.
    world.tune_engine(|c| {
        c.idem_scope = true;
        c.idem_legacy_max_records = Some(4);
    });
    world.crash_all();
    settle(&mut world);

    // Before 4 subsequent records commit, Carol still hits the legacy entry.
    for _ in 0..3 {
        let _ = accept(&mut world, None, &other, None, Command::Deposit(1));
    }
    assert_eq!(
        accept(
            &mut world,
            None,
            &carol,
            Some(SHARED_IDEM),
            Command::Deposit(50),
        ),
        (lsn_legacy, 10, true)
    );

    // The 4th record ages out the legacy entry on every replica deterministically.
    let _ = accept(&mut world, None, &other, None, Command::Deposit(1));

    // Bob now executes independently as a scoped v2 record.
    let p_before = wait_primary(&mut world, |_| true);
    let (lsn_bob, bal_bob, dup_bob) = accept(
        &mut world,
        Some(p_before),
        &bob,
        Some(SHARED_IDEM),
        Command::Deposit(20),
    );
    assert_eq!((bal_bob, dup_bob), (30, false));
    assert!(lsn_bob > lsn_legacy);

    // Fail over to another replica: Bob's retry gets Bob's reply, and Carol is
    // decided independently (neither the aged-out legacy reply nor Bob's).
    world.isolate(p_before, true);
    let p_after = wait_primary(&mut world, |p| p != p_before);
    assert_eq!(
        accept(
            &mut world,
            Some(p_after),
            &bob,
            Some(SHARED_IDEM),
            Command::Deposit(999),
        ),
        (lsn_bob, 30, true)
    );
    let (lsn_carol, bal_carol, dup_carol) = accept(
        &mut world,
        Some(p_after),
        &carol,
        Some(SHARED_IDEM),
        Command::Deposit(5),
    );
    assert_eq!((bal_carol, dup_carol), (35, false));
    assert!(lsn_carol > lsn_bob);
    assert_eq!(balance(&mut world, Some(p_after), SHARED_KEY), 35);

    world.heal_links();
    finish(&mut world);
}

#[test]
fn shared_idem_keys_stay_isolated_under_lossy_network_and_failovers() {
    for seed in 920..923 {
        let mut cfg = ClusterConfig::new(seed, 3);
        cfg.net = NetFaults {
            drop: (1, 8),
            duplicate: (1, 16),
            hold: (1, 5),
            ..NetFaults::default()
        };
        cfg.snapshot_every = 16;
        let mut world = ClusterWorld::served(cfg);
        settle(&mut world);

        let alice = caller(SHARED_KEY, b"t1", b"alice");
        let bob = caller(SHARED_KEY, b"t1", b"bob");
        let anon = caller(SHARED_KEY, b"", b"");

        let mut expected_total = 0u64;
        let mut seen = Vec::new();
        for round in 1..=4u128 {
            let key = IdemKey(round);
            let (la, ba, _) = accept(&mut world, None, &alice, Some(key), Command::Deposit(10));
            let (lb, bb, _) = accept(&mut world, None, &bob, Some(key), Command::Deposit(20));
            let (lc, bc, _) = accept(&mut world, None, &anon, Some(key), Command::Deposit(5));
            assert_eq!(ba, expected_total + 10);
            assert_eq!(bb, expected_total + 30);
            assert_eq!(bc, expected_total + 35);
            assert_ne!(la, lb);
            assert_ne!(lb, lc);
            assert_ne!(la, lc);
            expected_total += 35;
            seen.push((key, la, ba, lb, bb, lc, bc));

            if round == 2
                && let Some(p) = world.primary()
            {
                world.isolate(p, true);
                let _ = wait_primary(&mut world, |q| q != p);
                world.heal_links();
            }
        }

        for (key, la, ba, lb, bb, lc, bc) in seen {
            assert_eq!(
                accept(&mut world, None, &alice, Some(key), Command::Deposit(777)),
                (la, ba, true)
            );
            assert_eq!(
                accept(&mut world, None, &bob, Some(key), Command::Deposit(777)),
                (lb, bb, true)
            );
            assert_eq!(
                accept(&mut world, None, &anon, Some(key), Command::Deposit(777)),
                (lc, bc, true)
            );
        }
        assert_eq!(balance(&mut world, None, SHARED_KEY), expected_total);
        finish(&mut world);
    }
}
