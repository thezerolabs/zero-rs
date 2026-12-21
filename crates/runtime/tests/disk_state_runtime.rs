//! Single-node integration tests for the disk-backed table store and shared
//! reader view pool wired into [`Runtime`].

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_runtime::{DirStorage, Runtime, RuntimeConfig, RuntimeError, Storage};
use zr_core::{Lsn, PartitionId, RefusalCode};
use zr_engine::Outcome;
use zr_io::{Faults, SimClock, SimDisk};
use zr_state::format::FileId;
use zr_state::merge::DeviceMeasureMode;
use zr_state::{DiskStoreConfig, ExpiredReason, ReadError, Settings};
use zr_testkit::shelf::{Answer, Command, ITEMS, Query, Shelf, TAGS};

const WAIT_TIMEOUT: Duration = Duration::from_secs(15);

fn fast_sim_disk(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(seed);
    let disk = SimDisk::new(seed, clock.clone());
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    (disk, clock)
}

fn small_disk_config(table_bytes: u64, snapshot_every: u64, cache_bytes: u64) -> DiskStoreConfig {
    DiskStoreConfig {
        settings: Settings {
            block_size: 4096,
            table_bytes,
            snapshot_every,
            tier_ratio: 2,
            piece_bytes: 64 * 1024,
            ..Settings::default()
        },
        stated_device_rate: Some(6_000_000_000),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: Some(cache_bytes),
        cache_account_bytes: cache_bytes,
        cache_shards: 1,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(2));
    }
    panic!("timed out waiting for: {what}");
}

fn send_cmd(rt: &Runtime<Shelf>, routing: &[u8], cmd: Command) -> (Lsn, u64) {
    match rt.handle().command(routing.to_vec(), cmd).wait() {
        Outcome::Accepted {
            position, reply, ..
        } => (position.lsn, reply),
        other => panic!("expected command Accepted, got {other:?}"),
    }
}

fn query_item(rt: &Runtime<Shelf>, key: &[u8]) -> Option<Vec<u8>> {
    match rt
        .handle()
        .query(key.to_vec(), Query::Item(key.to_vec()))
        .wait()
    {
        Outcome::Answer {
            answer: Answer::Value(v),
            ..
        } => v,
        other => panic!("expected Answer::Value, got {other:?}"),
    }
}

fn key_for_partition(
    rt: &Runtime<Shelf>,
    target: PartitionId,
    prefix: &str,
    idx: usize,
) -> Vec<u8> {
    let handle = rt.handle();
    for salt in 0u64..10_000 {
        let candidate = format!("{prefix}-{idx:04}-{salt}").into_bytes();
        if handle.partition_of(&candidate) == target {
            return candidate;
        }
    }
    panic!("could not find routing key for partition {target}");
}

fn patterned_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let head = seed.to_le_bytes();
    let take = head.len().min(len);
    out[..take].copy_from_slice(&head[..take]);
    for (i, byte) in out.iter_mut().enumerate().skip(take) {
        *byte = ((seed.wrapping_mul(31).wrapping_add(i as u64)) & 0xff) as u8;
    }
    out
}

fn tune_fast_tables(cfg: &mut RuntimeConfig, snapshot_every: u64, state_table_bytes: usize) {
    cfg.snapshot_every = snapshot_every;
    cfg.publish_gap = Duration::from_millis(1);
    cfg.publish_floor = Duration::from_millis(1);
    cfg.follower_idle = Duration::from_millis(1);
    cfg.engine.state_table_bytes = state_table_bytes;
    cfg.engine.pin_bytes = 0;
}

#[test]
fn default_runtime_config_leaves_disk_state_disabled() {
    let cfg = RuntimeConfig::default();
    assert!(cfg.disk_state.is_none());
    assert!(cfg.view_pool_bytes.is_none());
    assert!(cfg.export_bytes.is_none());
    assert!(cfg.disk_log_max_batches.is_none());
    assert!(cfg.max_state_memory_bytes.is_none());
}

#[test]
fn cache_miss_command_loads_via_grouped_reads_and_matches_mem_store() {
    let (sim_disk, clock) = fast_sim_disk(11);
    let mem_rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .configure(|cfg| tune_fast_tables(cfg, 20, 4 * 1024))
        .memory()
        .start()
        .expect("mem runtime starts");

    let disk_rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock))
        .configure(|cfg| {
            tune_fast_tables(cfg, 20, 4 * 1024);
            cfg.disk_state = Some(small_disk_config(2 * 1024, 20, 8 * 1024));
        })
        .storage(DirStorage::new(sim_disk.dir("root")))
        .start()
        .expect("disk runtime starts");

    let mut seed_disk_lsn = Lsn::ZERO;

    // Seed 20 numeric keys interleaved with 60 padding items so early numeric keys
    // flush into distinct run files and evict out of both the engine's table cache
    // and the 8 KiB shared block cache (4 KiB pinned half = 1 block).
    for i in 0u64..20 {
        let key = format!("num-{i:04}").into_bytes();
        let val = (100 + i).to_le_bytes().to_vec();
        let (_, mr) = send_cmd(
            &mem_rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val.clone(),
            },
        );
        let (_, dr) = send_cmd(
            &disk_rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
        assert_eq!(mr, dr);

        for p in 0u64..3 {
            let pkey = format!("pad-{i:04}-{p}").into_bytes();
            let pval = patterned_bytes(i * 10 + p, 512);
            let _ = send_cmd(
                &mem_rt,
                &pkey,
                Command::Put {
                    item: pkey.clone(),
                    value: pval.clone(),
                },
            );
            let (dl, _) = send_cmd(
                &disk_rt,
                &pkey,
                Command::Put {
                    item: pkey.clone(),
                    value: pval,
                },
            );
            seed_disk_lsn = dl;
        }
    }

    wait_until("disk standby flushes runs and seals checkpoint", || {
        disk_rt
            .disk_store_health(0)
            .is_some_and(|h| h.sealed_frontier > 0 && h.frozen_tables == 0)
    });
    let _ = disk_rt
        .handle()
        .reader(0)
        .expect("disk reader")
        .wait(seed_disk_lsn, WAIT_TIMEOUT)
        .expect("disk reader caught up");

    // Issue two rounds of cold `Bump` commands, counter ops, and a range `Sum`.
    for _round in 0..2 {
        for i in 0u64..20 {
            let key = format!("num-{i:04}").into_bytes();
            let (_, mr) = send_cmd(&mem_rt, &key, Command::Bump { item: key.clone() });
            let (_, dr) = send_cmd(&disk_rt, &key, Command::Bump { item: key.clone() });
            assert_eq!(mr, dr, "bump reply diverged for num-{i:04}");
        }
    }

    for delta in [7i64, -2, 15, 4] {
        let ctr = b"ctr-main".to_vec();
        let (_, mr) = send_cmd(
            &mem_rt,
            &ctr,
            Command::Add {
                counter: ctr.clone(),
                n: delta,
            },
        );
        let (_, dr) = send_cmd(
            &disk_rt,
            &ctr,
            Command::Add {
                counter: ctr.clone(),
                n: delta,
            },
        );
        assert_eq!(mr, dr);
    }

    let (_, mr) = send_cmd(
        &mem_rt,
        b"ctr-main",
        Command::Count {
            counter: b"ctr-main".to_vec(),
            tag: b"tag-ctr".to_vec(),
        },
    );
    let (_, dr) = send_cmd(
        &disk_rt,
        b"ctr-main",
        Command::Count {
            counter: b"ctr-main".to_vec(),
            tag: b"tag-ctr".to_vec(),
        },
    );
    assert_eq!(mr, dr);

    let (last_mem, mr) = send_cmd(
        &mem_rt,
        b"num-0000",
        Command::Sum {
            from: b"num-0000".to_vec(),
            to: b"num-9999".to_vec(),
            tag: b"tag-sum".to_vec(),
        },
    );
    let (last_disk, dr) = send_cmd(
        &disk_rt,
        b"num-0000",
        Command::Sum {
            from: b"num-0000".to_vec(),
            to: b"num-9999".to_vec(),
            tag: b"tag-sum".to_vec(),
        },
    );
    assert_eq!(mr, dr);

    let mem_view = mem_rt
        .handle()
        .reader(0)
        .expect("mem reader")
        .wait(last_mem, WAIT_TIMEOUT)
        .expect("mem view");
    let disk_view = disk_rt
        .handle()
        .reader(0)
        .expect("disk reader")
        .wait(last_disk, WAIT_TIMEOUT)
        .expect("disk view");

    let mut mv = Vec::new();
    let mut dv = Vec::new();
    for i in 0u64..20 {
        let key = format!("num-{i:04}").into_bytes();
        assert_eq!(
            mem_view.get(ITEMS, &key, &mut mv).expect("mem get"),
            disk_view.get(ITEMS, &key, &mut dv).expect("disk get"),
        );
        assert_eq!(mv, dv, "value mismatch for num-{i:04}");
    }
    for tag in [&b"tag-ctr"[..], &b"tag-sum"[..]] {
        assert_eq!(
            mem_view.get(TAGS, tag, &mut mv).expect("mem tag"),
            disk_view.get(TAGS, tag, &mut dv).expect("disk tag"),
        );
        assert_eq!(mv, dv);
    }

    let stats = disk_rt.handle().stats(0).wait().expect("stats");
    assert!(
        stats.loads > 0,
        "expected off-thread loader misses, got {}",
        stats.loads
    );
    assert!(
        sim_disk.stats().read_batches > 0,
        "expected grouped multi-range reads on simulated disk"
    );
    assert!(disk_rt.health().is_ok(), "{:?}", disk_rt.health());

    drop(mem_view);
    drop(disk_view);
    mem_rt.shutdown();
    disk_rt.shutdown();
}

#[test]
fn state_larger_than_cache_restarts_from_checkpoint_and_wal_tail() {
    let (sim_disk, clock) = fast_sim_disk(22);
    let cache_bytes = 16 * 1024;
    let total_checkpointed = 200u64;
    let total_items = 217u64; // 17 uncheckpointed tail records past LSN 200.

    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            tune_fast_tables(cfg, 40, 8 * 1024);
            cfg.snapshot_on_shutdown = false;
            cfg.disk_state = Some(small_disk_config(8 * 1024, 40, cache_bytes));
        })
        .storage(DirStorage::new(sim_disk.dir("root")))
        .start()
        .expect("initial disk runtime starts");

    // Write 200 * 1 KiB (~200 KiB > 12x the 16 KiB block cache).
    let mut at_200 = Lsn::ZERO;
    for i in 0..total_checkpointed {
        let key = format!("big-{i:04}").into_bytes();
        let val = patterned_bytes(1_000 + i, 1024);
        let (lsn, _) = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
        at_200 = lsn;
    }

    wait_until("multiple checkpoints sealed covering 200 items", || {
        rt.disk_store_health(0)
            .is_some_and(|h| h.floor >= 160 && h.frozen_tables == 0)
    });
    let _ = rt
        .handle()
        .reader(0)
        .expect("reader")
        .wait(at_200, WAIT_TIMEOUT)
        .expect("reader at 200");
    assert!(rt.disk_cache_declared_bytes().unwrap_or(0) > 0);

    // Append 17 uncheckpointed WAL tail records before shutting down without a shutdown seal.
    for i in total_checkpointed..total_items {
        let key = format!("big-{i:04}").into_bytes();
        let val = patterned_bytes(1_000 + i, 1024);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
    }
    rt.shutdown();

    // Reopen on the same simulated disk root: recovers newest checkpoint + replays WAL tail.
    let rt2 = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock))
        .configure(|cfg| {
            tune_fast_tables(cfg, 40, 8 * 1024);
            cfg.disk_state = Some(small_disk_config(8 * 1024, 40, cache_bytes));
        })
        .storage(DirStorage::new(sim_disk.dir("root")))
        .start()
        .expect("reopened disk runtime starts");

    assert!(rt2.health().is_ok(), "{:?}", rt2.health());
    let view = rt2
        .handle()
        .reader(0)
        .expect("reader")
        .view()
        .expect("view");
    let mut got = Vec::new();
    for i in 0..total_items {
        let key = format!("big-{i:04}").into_bytes();
        let expected = patterned_bytes(1_000 + i, 1024);
        assert!(
            view.get(ITEMS, &key, &mut got).expect("view get"),
            "missing item big-{i:04} after restart"
        );
        assert_eq!(got, expected, "corrupt item big-{i:04} after restart");
    }
    drop(view);

    // Verify cold command reads & mutations work immediately post-restart.
    let cold_key = b"big-0005".to_vec();
    assert_eq!(
        query_item(&rt2, &cold_key),
        Some(patterned_bytes(1_005, 1024))
    );
    let (_, prev_cold) = send_cmd(
        &rt2,
        &cold_key,
        Command::Bump {
            item: cold_key.clone(),
        },
    );
    assert_eq!(prev_cold, 1_005);

    let tail_key = format!("big-{:04}", total_items - 1).into_bytes();
    let (_, prev_tail) = send_cmd(
        &rt2,
        &tail_key,
        Command::Bump {
            item: tail_key.clone(),
        },
    );
    assert_eq!(prev_tail, 1_000 + total_items - 1);

    assert!(rt2.health().is_ok(), "{:?}", rt2.health());
    rt2.shutdown();
}

#[test]
fn damaged_newest_checkpoint_falls_back_to_older_checkpoint_and_wal_tail() {
    let (sim_disk, clock) = fast_sim_disk(33);
    let root = sim_disk.dir("root");
    let state_path = "root/p0000/state";

    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            tune_fast_tables(cfg, 25, 4 * 1024);
            cfg.snapshot_on_shutdown = false;
            cfg.disk_state = Some(small_disk_config(4 * 1024, 25, 16 * 1024));
        })
        .storage(DirStorage::new(root.clone()).segment_size(4 << 20))
        .start()
        .expect("initial runtime starts");

    for i in 0u64..60 {
        let key = format!("fb-{i:04}").into_bytes();
        let val = patterned_bytes(2_000 + i, 256);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
    }

    wait_until("at least two checkpoint seals persisted", || {
        rt.disk_store_health(0).is_some_and(|h| h.floor >= 25)
            && sim_disk
                .dir(state_path)
                .list()
                .map(|names| names.iter().filter(|n| n.ends_with(".seal")).count() >= 2)
                .unwrap_or(false)
    });

    // Append 10 more tail records past the newest checkpoint.
    for i in 60u64..70 {
        let key = format!("fb-{i:04}").into_bytes();
        let val = patterned_bytes(2_000 + i, 256);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
    }
    rt.shutdown();

    // Corrupt the newest `cp-*.seal` file completely so recovery must fall back to the older seal.
    let state_dir = sim_disk.dir(state_path);
    let mut seals: Vec<String> = state_dir
        .list()
        .expect("list state dir")
        .into_iter()
        .filter(|name| name.ends_with(".seal"))
        .collect();
    seals.sort();
    assert!(seals.len() >= 2, "expected >= 2 seals, found {seals:?}");
    let newest_seal = seals.pop().expect("newest seal");
    let mut file = state_dir.open(&newest_seal).expect("open newest seal");
    let len = file.len().expect("seal len") as usize;
    let mut raw = vec![0u8; len];
    let n = file.read_at(0, &mut raw).expect("read seal");
    assert_eq!(n, len);
    for byte in &mut raw {
        *byte ^= 0xa5;
    }
    file.write_at(0, &raw).expect("corrupt seal");
    file.sync().expect("sync corrupt seal");
    drop(file);

    // Reopen: recovery falls back to the older kept seal and replays the WAL tail cleanly.
    let rt2 = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock))
        .configure(|cfg| {
            tune_fast_tables(cfg, 25, 4 * 1024);
            cfg.disk_state = Some(small_disk_config(4 * 1024, 25, 16 * 1024));
        })
        .storage(DirStorage::new(root).segment_size(4 << 20))
        .start()
        .expect("fallback reopen succeeds");

    assert!(rt2.health().is_ok(), "{:?}", rt2.health());
    let view = rt2
        .handle()
        .reader(0)
        .expect("reader")
        .view()
        .expect("view");
    let mut got = Vec::new();
    for i in 0u64..70 {
        let key = format!("fb-{i:04}").into_bytes();
        let expected = patterned_bytes(2_000 + i, 256);
        assert!(
            view.get(ITEMS, &key, &mut got).expect("view get"),
            "missing item fb-{i:04} after fallback recovery"
        );
        assert_eq!(got, expected);
    }
    drop(view);
    assert_eq!(
        query_item(&rt2, b"fb-0069"),
        Some(patterned_bytes(2_069, 256))
    );
    rt2.shutdown();
}

#[test]
fn log_release_respects_disk_store_floor_and_log_room_check() {
    // Part A: `check_disk_log_room` uses factor `3 + l0_max`.
    {
        let (disk, clock) = fast_sim_disk(44);
        let bad = Runtime::builder(Shelf::new())
            .partitions(1)
            .clock(Arc::new(clock.clone()))
            .configure(|cfg| {
                cfg.snapshot_every = 100;
                cfg.disk_state = Some(small_disk_config(8 * 1024, 100, 16 * 1024));
                // Default l0_max = 4 -> minimum is (3 + 4) * 100 = 700.
                cfg.disk_log_max_batches = Some(699);
            })
            .storage(DirStorage::new(disk.dir("bad-default")))
            .start();
        assert!(
            matches!(bad, Err(RuntimeError::Config(_))),
            "expected Config error for disk_log_max_batches = 699"
        );

        let ok = Runtime::builder(Shelf::new())
            .partitions(1)
            .clock(Arc::new(clock.clone()))
            .configure(|cfg| {
                cfg.snapshot_every = 100;
                cfg.disk_state = Some(small_disk_config(8 * 1024, 100, 16 * 1024));
                cfg.disk_log_max_batches = Some(700);
            })
            .storage(DirStorage::new(disk.dir("ok-default")))
            .start()
            .expect("700 batches meets (3 + 4) * 100");
        ok.shutdown();

        let bad_custom = Runtime::builder(Shelf::new())
            .partitions(1)
            .clock(Arc::new(clock.clone()))
            .configure(|cfg| {
                cfg.snapshot_every = 100;
                let mut dc = small_disk_config(8 * 1024, 100, 16 * 1024);
                dc.l0_max = 6; // factor = 3 + 6 = 9 -> min 900.
                cfg.disk_state = Some(dc);
                cfg.disk_log_max_batches = Some(899);
            })
            .storage(DirStorage::new(disk.dir("bad-custom")))
            .start();
        assert!(
            matches!(bad_custom, Err(RuntimeError::Config(_))),
            "expected Config error for l0_max = 6, max_batches = 899"
        );

        let ok_custom = Runtime::builder(Shelf::new())
            .partitions(1)
            .clock(Arc::new(clock))
            .configure(|cfg| {
                cfg.snapshot_every = 100;
                let mut dc = small_disk_config(8 * 1024, 100, 16 * 1024);
                dc.l0_max = 6;
                cfg.disk_state = Some(dc);
                cfg.disk_log_max_batches = Some(900);
            })
            .storage(DirStorage::new(disk.dir("ok-custom")))
            .start()
            .expect("900 batches meets (3 + 6) * 100");
        ok_custom.shutdown();
    }

    // Part B: log release holds LSN 1 while fewer than 2 seals exist, then tracks `floor`.
    let (sim_disk, clock) = fast_sim_disk(45);
    let root = sim_disk.dir("root");
    let seg_size = 16 * 1024;
    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock))
        .configure(|cfg| {
            tune_fast_tables(cfg, 20, 4 * 1024);
            cfg.snapshot_on_shutdown = false;
            cfg.disk_state = Some(small_disk_config(8 * 1024, 20, 16 * 1024));
        })
        .storage(DirStorage::new(root.clone()).segment_size(seg_size))
        .start()
        .expect("runtime starts");

    // Cross exactly one checkpoint boundary (20) with enough bytes to roll past segment 1.
    let mut at_25 = Lsn::ZERO;
    for i in 0u64..25 {
        let key = format!("rel-{i:04}").into_bytes();
        let val = patterned_bytes(3_000 + i, 1024);
        let (lsn, _) = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
        at_25 = lsn;
    }
    wait_until("first checkpoint sealed", || {
        rt.disk_store_health(0)
            .is_some_and(|h| h.sealed_frontier > 0 && h.frozen_tables == 0)
    });
    let _ = rt
        .handle()
        .reader(0)
        .expect("reader")
        .wait(at_25, WAIT_TIMEOUT)
        .expect("caught up at 25");

    let health_one_seal = rt.disk_store_health(0).expect("disk health");
    assert_eq!(
        health_one_seal.floor, 0,
        "floor must stay 0 while fewer than two seals are kept"
    );
    let log_dir = sim_disk.dir("root/p0000/log");
    let segs_before: Vec<String> = log_dir
        .list()
        .expect("list log dir")
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .collect();
    assert!(
        segs_before.len() >= 2,
        "expected multiple WAL segments rolled, got {segs_before:?}"
    );
    let first_seg_name = segs_before.iter().min().cloned().expect("first seg");

    // Give the follower a few idle rounds; segment 1 must remain retained while floor == 0.
    thread::sleep(Duration::from_millis(25));
    assert!(
        log_dir.exists(&first_seg_name).expect("exists first seg"),
        "log segment {first_seg_name} was released while floor == 0"
    );

    // Now write records up to 120 so several seals complete and `floor` advances well past 1.
    for i in 25u64..120 {
        let key = format!("rel-{i:04}").into_bytes();
        let val = patterned_bytes(3_000 + i, 1024);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
    }
    wait_until("floor advances and earliest segment releases", || {
        rt.disk_store_health(0).is_some_and(|h| h.floor >= 80)
            && !log_dir.exists(&first_seg_name).unwrap_or(true)
    });
    let handle = rt.handle();
    rt.shutdown();
    // Read `floor` after shutdown joins the follower so any final seal completed
    // while draining shutdown is reflected without racing the assertion.
    let final_floor = handle.disk_store_health(0).expect("disk health").floor;
    assert!(
        (80..=100).contains(&final_floor),
        "expected older kept checkpoint floor in 80..=100, got {final_floor}"
    );

    let mut storage = DirStorage::new(root).segment_size(seg_size);
    let log = storage.log(0).expect("reopen log");
    let first = log.first().0;
    assert!(first > 1, "expected old log segments to be released");
    assert!(
        first <= final_floor + 1,
        "log first ({first}) advanced past disk store floor ({final_floor}) + 1"
    );
}

#[test]
fn multi_partition_shared_cache_write_accounting_and_view_pool_cleanup() {
    let (sim_disk, clock) = fast_sim_disk(55);
    let root = sim_disk.dir("root");

    // Plant a leftover orphan hard-link file under p0000/state/exports before startup.
    let p0 = root.subdir("p0000").expect("p0000");
    let p0_state = p0.subdir("state").expect("state");
    let p0_exports = p0_state.subdir("exports").expect("exports");
    let mut orphan = p0_exports.create("orphan-0001.run").expect("create orphan");
    orphan.write_at(0, b"stale export").expect("write orphan");
    orphan.sync().expect("sync orphan");
    drop(orphan);
    p0_exports.sync().expect("sync exports");
    p0_state.sync().expect("sync state");
    p0.sync().expect("sync p0000");
    root.sync().expect("sync root");

    let rt = Runtime::builder(Shelf::new())
        .partitions(2)
        .clock(Arc::new(clock))
        .configure(|cfg| {
            tune_fast_tables(cfg, 15, 4 * 1024);
            // Leave `stated_device_rate` as `None` to verify missing device record warning.
            cfg.disk_state = Some(DiskStoreConfig {
                settings: Settings {
                    block_size: 4096,
                    table_bytes: 2 * 1024,
                    snapshot_every: 15,
                    tier_ratio: 2,
                    piece_bytes: 64 * 1024,
                    ..Settings::default()
                },
                stated_device_rate: None,
                device_measure: DeviceMeasureMode::Never,
                block_cache_bytes: None,
                cache_account_bytes: 64 << 20,
                cache_shards: 2,
                log_reserve_bytes: 0,
                ..DiskStoreConfig::default()
            });
            cfg.view_pool_bytes = Some(1);
            cfg.export_bytes = Some(4 << 20);
        })
        .storage(DirStorage::new(root))
        .start()
        .expect("2-partition disk runtime starts");

    // Startup cleanup removed the orphan file from p0000/state/exports.
    assert!(
        !p0_exports
            .exists("orphan-0001.run")
            .expect("check orphan removed"),
        "startup cleanup should remove leftover exports/ files"
    );

    // Partition 0 opened without a persisted device record, reporting a non-fatal warning.
    let h0 = rt.health();
    assert!(h0.is_ok(), "{h0:?}");
    assert!(
        !h0.device_record_missing.is_empty(),
        "expected device_record_missing warning on fresh device dir"
    );

    // Write strictly to partition 0 while partition 1 stays untouched.
    let mut p0_keys = Vec::new();
    for i in 0..32usize {
        let key = key_for_partition(&rt, 0, "p0", i);
        let val = patterned_bytes(4_000 + i as u64, 512);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
        p0_keys.push(key);
    }
    wait_until("partition 0 flushes and installs runs", || {
        rt.disk_store_health(0)
            .is_some_and(|h| h.sealed_frontier > 0 && h.frozen_tables == 0 && h.runs_owed == 0)
    });
    let p0_health = rt.disk_store_health(0).expect("p0 health");
    let p1_health = rt.disk_store_health(1).expect("p1 health");
    assert!(p0_health.writes.store_device_bytes_written > 0);
    assert_eq!(
        p1_health.writes.store_device_bytes_written, 0,
        "partition 0 writes must not leak into partition 1 write totals"
    );
    let declared_p0 = rt.disk_cache_declared_bytes().expect("declared bytes");
    assert!(declared_p0 > 0);

    // Now write strictly to partition 1 and confirm shared cache aggregates both partitions.
    for i in 0..32usize {
        let key = key_for_partition(&rt, 1, "p1", i);
        let val = patterned_bytes(5_000 + i as u64, 512);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
    }
    wait_until("partition 1 flushes and installs runs", || {
        rt.disk_store_health(1)
            .is_some_and(|h| h.sealed_frontier > 0 && h.frozen_tables == 0 && h.runs_owed == 0)
    });
    assert!(
        rt.disk_store_health(1)
            .expect("p1 health")
            .writes
            .store_device_bytes_written
            > 0
    );
    let declared_both = rt.disk_cache_declared_bytes().expect("declared bytes");
    assert!(
        declared_both > declared_p0,
        "shared cache tracker must sum declared bytes across partitions ({declared_both} <= {declared_p0})"
    );

    // Emit one marker write on partition 0 so `v0` is guaranteed to hold the flushed RunList.
    let marker0 = key_for_partition(&rt, 0, "m0", 0);
    let (v0_lsn, _) = send_cmd(
        &rt,
        &marker0,
        Command::Put {
            item: marker0.clone(),
            value: b"m0".to_vec(),
        },
    );
    let reader0 = rt.handle().reader(0).expect("reader 0");
    let v0 = reader0.wait(v0_lsn, WAIT_TIMEOUT).expect("v0 view");
    let watch_key = p0_keys[0].clone();
    let original_val = patterned_bytes(4_000, 512);

    // Overwrite on partition 0 to force compactions that retire v0's runs.
    for round in 0..3u64 {
        for (i, key) in p0_keys.iter().enumerate() {
            let val = patterned_bytes(6_000 + round * 100 + i as u64, 512);
            let _ = send_cmd(
                &rt,
                key,
                Command::Put {
                    item: key.clone(),
                    value: val,
                },
            );
        }
    }
    wait_until("view pool promotes v0 into exports/", || {
        rt.health().views_made_exports >= 1
    });

    // Promoted view keeps reading its original snapshot transparently via `exports/`.
    let mut buf = Vec::new();
    assert!(v0.get(ITEMS, &watch_key, &mut buf).expect("v0 get"));
    assert_eq!(buf, original_val);

    // Lower export budget to 0 so the next view holding retired runs is revoked for budget.
    let pool = rt.view_pool().expect("view pool");
    pool.set_partition_export_bytes(0, 0);
    wait_until("partition 0 drains before opening v1", || {
        rt.disk_store_health(0)
            .is_some_and(|h| h.frozen_tables == 0 && h.runs_owed == 0)
    });
    let marker1 = key_for_partition(&rt, 0, "m1", 0);
    let (v1_lsn, _) = send_cmd(
        &rt,
        &marker1,
        Command::Put {
            item: marker1.clone(),
            value: b"m1".to_vec(),
        },
    );
    let v1 = reader0.wait(v1_lsn, WAIT_TIMEOUT).expect("v1 view");
    for round in 3..6u64 {
        for (i, key) in p0_keys.iter().enumerate() {
            let val = patterned_bytes(6_000 + round * 100 + i as u64, 512);
            let _ = send_cmd(
                &rt,
                key,
                Command::Put {
                    item: key.clone(),
                    value: val,
                },
            );
        }
    }
    wait_until("view pool revokes v1 for budget", || {
        rt.health().views_revoked_for_budget >= 1
    });
    match v1.get(ITEMS, &watch_key, &mut buf) {
        Err(ReadError::Expired(exp)) => assert_eq!(exp.reason, ExpiredReason::Budget),
        other => panic!("expected Expired(Budget) on v1, got {other:?}"),
    }

    drop(v1);
    drop(v0);
    assert!(
        p0_exports.list().expect("list exports").is_empty(),
        "export links should be unlinked once all exported views drop"
    );
    rt.shutdown();
}

#[test]
fn failed_write_stops_store_and_refuses_further_changes_until_reopened() {
    let (sim_disk, clock) = fast_sim_disk(66);
    let root = sim_disk.dir("root");
    let state_path = "root/p0000/state";

    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            tune_fast_tables(cfg, 10, 4 * 1024);
            cfg.snapshot_on_shutdown = false;
            cfg.disk_state = Some(small_disk_config(2 * 1024, 10, 16 * 1024));
        })
        .storage(DirStorage::new(root.clone()))
        .start()
        .expect("runtime starts");

    let mut accepted: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for i in 0u64..4 {
        let key = format!("ok-{i:04}").into_bytes();
        let val = patterned_bytes(7_000 + i, 128);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val.clone(),
            },
        );
        accepted.push((key, val));
    }

    // Fail writes inside partition 0's state directory so the next flush fails fatally.
    sim_disk.fail_next_writes_in(state_path, 64);

    for i in 0u64..40 {
        let key = format!("flt-{i:04}").into_bytes();
        let val = patterned_bytes(8_000 + i, 512);
        match rt
            .handle()
            .command(
                key.clone(),
                Command::Put {
                    item: key.clone(),
                    value: val.clone(),
                },
            )
            .wait()
        {
            Outcome::Accepted { .. } => accepted.push((key, val)),
            Outcome::Refused(refusal) if refusal.code == RefusalCode::Stopped => break,
            other => panic!("unexpected outcome while inducing flush failure: {other:?}"),
        }
    }

    wait_until("disk store and partition latch stopped", || {
        let h = rt.health();
        !h.is_ok()
            && h.stopped.iter().any(|(p, _)| *p == 0)
            && rt
                .disk_store_health(0)
                .is_some_and(|dh| dh.stopped.is_some())
    });

    // Any further command after stop must be refused with Stopped.
    match rt
        .handle()
        .command(
            b"after-stop".to_vec(),
            Command::Put {
                item: b"after-stop".to_vec(),
                value: b"nope".to_vec(),
            },
        )
        .wait()
    {
        Outcome::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Stopped),
        other => panic!("expected Refused(Stopped) after disk failure, got {other:?}"),
    }

    rt.shutdown();

    // Clear injected disk write faults and reopen: every accepted record recovers from WAL.
    sim_disk.fail_next_writes_in(state_path, 0);
    let rt2 = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock))
        .configure(|cfg| {
            tune_fast_tables(cfg, 10, 4 * 1024);
            cfg.disk_state = Some(small_disk_config(2 * 1024, 10, 16 * 1024));
        })
        .storage(DirStorage::new(root))
        .start()
        .expect("reopen succeeds after clearing fault");

    assert!(rt2.health().is_ok(), "{:?}", rt2.health());
    let view = rt2
        .handle()
        .reader(0)
        .expect("reader")
        .view()
        .expect("view");
    let mut got = Vec::new();
    for (key, expected) in &accepted {
        assert!(
            view.get(ITEMS, key, &mut got).expect("view get"),
            "missing previously accepted key {:?}",
            String::from_utf8_lossy(key)
        );
        assert_eq!(got, *expected);
    }
    drop(view);

    // New commands succeed again after reopening.
    let _ = send_cmd(
        &rt2,
        b"recovered",
        Command::Put {
            item: b"recovered".to_vec(),
            value: b"yes".to_vec(),
        },
    );
    assert_eq!(query_item(&rt2, b"recovered"), Some(b"yes".to_vec()));
    rt2.shutdown();
}

#[test]
fn multi_partition_lowered_device_rate_stays_lowered_on_shared_view_pool() {
    use zr_state::listing::{DeviceRecord, RateSource};
    use zr_state::merge::{default_view_pool_bytes, write_device_record};
    use zr_state::run::Reads;

    let (sim_disk, clock) = fast_sim_disk(77);
    let root = sim_disk.dir("root");
    let dev_dir = root.subdir("state-device").expect("state-device");
    let rec = DeviceRecord {
        rate: 6_000_000_000,
        source: RateSource::Measured {
            window_ms: 60_000,
            run_ms: 600_000,
        },
        found_ms: 1_000,
        provisional: false,
        background_bytes: 0,
        lowered: 500_000_000,
        lowered_ms: 2_000,
    };
    write_device_record(&*dev_dir, &rec, Reads::Direct).expect("write device record");
    root.sync().expect("sync root");

    let rt = Runtime::builder(Shelf::new())
        .partitions(2)
        .clock(Arc::new(clock))
        .configure(|cfg| {
            tune_fast_tables(cfg, 15, 4 * 1024);
            cfg.disk_state = Some(DiskStoreConfig {
                settings: Settings {
                    block_size: 4096,
                    table_bytes: 4 * 1024,
                    snapshot_every: 15,
                    tier_ratio: 2,
                    piece_bytes: 64 * 1024,
                    ..Settings::default()
                },
                stated_device_rate: None,
                device_measure: DeviceMeasureMode::Never,
                block_cache_bytes: Some(16 * 1024),
                cache_account_bytes: 16 * 1024,
                cache_shards: 1,
                log_reserve_bytes: 0,
                ..DiskStoreConfig::default()
            });
            cfg.view_pool_bytes = None;
        })
        .storage(DirStorage::new(root))
        .start()
        .expect("2-partition runtime starts");

    let expected_pool = default_view_pool_bytes(500_000_000);
    assert_eq!(
        rt.view_pool_stats().expect("pool stats").limit_bytes,
        expected_pool
    );

    // Exercise partition 0 while partition 1 stays idle across multiple follower rounds.
    for i in 0..20usize {
        let key = key_for_partition(&rt, 0, "lr", i);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: patterned_bytes(9_000 + i as u64, 256),
            },
        );
    }
    wait_until("partition 0 flushes under lowered rate", || {
        rt.disk_store_health(0)
            .is_some_and(|h| h.sealed_frontier > 0 && h.frozen_tables == 0)
    });
    assert_eq!(
        rt.view_pool_stats().expect("pool stats").limit_bytes,
        expected_pool,
        "idle partition must not raise shared view pool above lowered L"
    );
    assert!(rt.health().device_record_missing.is_empty());
    rt.shutdown();
}

/// The config of [`partitions_sharing_the_cache_read_their_own_blocks`]: two partitions whose
/// stores share one block cache large enough to hold every block, and an engine that keeps few
/// records in memory, so that decides and queries load from the stores.
fn shared_cache_config(cfg: &mut RuntimeConfig) {
    tune_fast_tables(cfg, 15, 4 * 1024);
    cfg.disk_state = Some(DiskStoreConfig {
        settings: Settings {
            block_size: 4096,
            table_bytes: 2 * 1024,
            snapshot_every: 15,
            tier_ratio: 2,
            piece_bytes: 64 * 1024,
            ..Settings::default()
        },
        stated_device_rate: Some(6_000_000_000),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: None,
        cache_account_bytes: 64 << 20,
        cache_shards: 2,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    });
}

/// A routing key for `target` of one length whatever the salt, so that two partitions given
/// the same writes fill their tables alike and flush and merge at the same boundaries.
fn even_key_for_partition(rt: &Runtime<Shelf>, target: PartitionId, idx: usize) -> Vec<u8> {
    let handle = rt.handle();
    for salt in 0u64..100_000 {
        let candidate = format!("k{target}-{idx:04}-{salt:05}").into_bytes();
        if handle.partition_of(&candidate) == target {
            return candidate;
        }
    }
    panic!("could not find routing key for partition {target}");
}

/// The run files in a partition's state directory, by id.
fn run_files(root: &Arc<dyn zr_io::Dir>, partition: PartitionId) -> BTreeSet<u64> {
    let state = root
        .subdir(&format!("p{partition:04}"))
        .and_then(|p| p.subdir("state"))
        .expect("state dir");
    state
        .list()
        .expect("list state dir")
        .iter()
        .filter_map(|name| name.strip_suffix(".run"))
        .map(|stem| u64::from_str_radix(stem, 16).expect("run file id"))
        .collect()
}

fn settled(rt: &Runtime<Shelf>, partition: PartitionId) -> bool {
    rt.health()
        .follower_lag
        .iter()
        .all(|f| f.partition != partition || f.records == 0)
        && rt
            .disk_store_health(partition)
            .is_some_and(|h| h.sealed_frontier > 0 && h.frozen_tables == 0 && h.runs_owed == 0)
}

/// Reads every key back through each partition's reader view and through queries, and
/// expects `items`, by partition.
fn read_back(rt: &Runtime<Shelf>, items: &[Vec<(Vec<u8>, Vec<u8>)>], at: &[Lsn], when: &str) {
    for (partition, keys) in items.iter().enumerate() {
        let partition = partition as PartitionId;
        let view = rt
            .handle()
            .reader(partition)
            .expect("reader")
            .wait(at[partition as usize], WAIT_TIMEOUT)
            .expect("view");
        let mut got = Vec::new();
        for (key, value) in keys {
            let name = String::from_utf8_lossy(key);
            assert!(
                view.get(ITEMS, key, &mut got).expect("view get"),
                "{when}: partition {partition}'s view misses {name}"
            );
            assert_eq!(
                &got, value,
                "{when}: partition {partition}'s view of {name}"
            );
            assert_eq!(
                query_item(rt, key).as_ref(),
                Some(value),
                "{when}: a query of partition {partition}'s {name}"
            );
        }
    }
}

/// Bumps every key, expecting each decide to read the number its value holds, and returns
/// the values the bumps wrote and the last position of each partition.
fn bump_all(rt: &Runtime<Shelf>, items: &mut [Vec<(Vec<u8>, Vec<u8>)>], when: &str) -> Vec<Lsn> {
    let mut at = vec![Lsn::ZERO; items.len()];
    for (partition, keys) in items.iter_mut().enumerate() {
        for (key, value) in keys.iter_mut() {
            let number = zr_testkit::shelf::number(value);
            let (lsn, read) = send_cmd(rt, key, Command::Bump { item: key.clone() });
            assert_eq!(
                read,
                number,
                "{when}: partition {partition}'s decide read {}",
                String::from_utf8_lossy(key)
            );
            *value = (number + 1).to_le_bytes().to_vec();
            at[partition] = lsn;
        }
    }
    at
}

#[test]
fn partitions_sharing_the_cache_read_their_own_blocks() {
    // Two partitions share the node's block cache. Each is given the same writes, of keys of its
    // own, one partition after the other, so that both flush and merge at the same boundaries
    // and write run files of the same ids. Every key of both must read back as written, through
    // decides, queries and reader views, before a restart and after it.
    let (sim_disk, clock) = fast_sim_disk(163);
    let clock: Arc<SimClock> = Arc::new(clock);
    let root = sim_disk.dir("root");
    let start = || {
        Runtime::builder(Shelf::new())
            .partitions(2)
            .clock(clock.clone())
            .configure(shared_cache_config)
            .storage(DirStorage::new(sim_disk.dir("root")))
            .start()
            .expect("disk runtime starts")
    };
    let rt = start();

    const KEYS: usize = 48;
    let mut items: Vec<Vec<(Vec<u8>, Vec<u8>)>> = Vec::new();
    let mut at = Vec::new();
    for partition in 0..2 {
        let keys: Vec<(Vec<u8>, Vec<u8>)> = (0..KEYS)
            .map(|i| {
                let key = even_key_for_partition(&rt, partition, i);
                let value = patterned_bytes(10_000 * u64::from(partition + 1) + i as u64, 256);
                (key, value)
            })
            .collect();
        // In three passes over the keys, so that the flushed runs' key ranges overlap and are
        // merged, not moved.
        let mut last = Lsn::ZERO;
        for pass in 0..3 {
            for (key, value) in keys.iter().skip(pass).step_by(3) {
                let (lsn, _) = send_cmd(
                    &rt,
                    key,
                    Command::Put {
                        item: key.clone(),
                        value: value.clone(),
                    },
                );
                last = lsn;
            }
        }
        let _ = rt
            .handle()
            .reader(partition)
            .expect("reader")
            .wait(last, WAIT_TIMEOUT)
            .expect("view");
        wait_until("the partition flushes, merges and settles", || {
            settled(&rt, partition)
        });
        items.push(keys);
        at.push(last);
    }

    // The two partitions hold run files of the same ids: flushes and merge pieces alike.
    let p0_runs = run_files(&root, 0);
    let p1_runs = run_files(&root, 1);
    let shared: Vec<FileId> = p0_runs
        .intersection(&p1_runs)
        .map(|&raw| FileId::from_u64(raw).expect("file id"))
        .collect();
    assert!(
        shared.iter().any(|f| f.job() == 0) && shared.iter().any(|f| f.job() != 0),
        "expected flushes and merge pieces of the same ids, got {p0_runs:x?} and {p1_runs:x?}"
    );

    // The views read through the stores and the cache. The engines still hold every record
    // they wrote, and answer these decides from memory.
    read_back(&rt, &items, &at, "as written");
    let at = bump_all(&rt, &mut items, "before a restart");
    read_back(&rt, &items, &at, "before a restart");
    wait_until("both partitions settle", || {
        settled(&rt, 0) && settled(&rt, 1)
    });
    rt.shutdown();

    // After each restart the engines hold nothing: each decide, then each query, loads its
    // record from its store through the cache, which both stores read their files' blocks
    // ahead into as they open.
    for when in ["after the first restart", "after the second restart"] {
        let rt = start();
        assert!(rt.health().is_ok(), "{when}: {:?}", rt.health());
        let at = bump_all(&rt, &mut items, when);
        for partition in 0..2 {
            let stats = rt.handle().stats(partition).wait().expect("stats");
            assert!(
                stats.loads > 0,
                "{when}: partition {partition}'s decides loaded nothing: {stats:?}"
            );
        }
        read_back(&rt, &items, &at, when);
        wait_until("both partitions settle", || {
            settled(&rt, 0) && settled(&rt, 1)
        });
        assert!(rt.health().is_ok(), "{when}: {:?}", rt.health());
        rt.shutdown();
    }
}

#[test]
fn shared_cache_tracker_guards_stale_drop_and_replacement() {
    use zr_core::{StateStore, TableSpec};
    use zr_state::DiskStore;
    use zr_state::cache::BlockCache;
    use zr_state::disk::SharedCacheTracker;
    use zr_state::merge::DeviceCounters;

    let (sim_disk, clock) = fast_sim_disk(88);
    let clock_arc = Arc::new(clock);
    let p0_dir = sim_disk.dir("p0");
    let p1_dir = sim_disk.dir("p1");
    let dev_dir = sim_disk.dir("dev");
    let tables = vec![TableSpec::records(ITEMS, "items")];
    let cache = Arc::new(BlockCache::new(64 << 20, 1));
    let counters = Arc::new(DeviceCounters::default());
    let tracker_a = Arc::new(SharedCacheTracker::new());
    let tracker_b = Arc::new(SharedCacheTracker::new());

    let make_cfg = || DiskStoreConfig {
        settings: Settings {
            block_size: 4096,
            table_bytes: 2048,
            snapshot_every: 4,
            tier_ratio: 2,
            piece_bytes: 64 * 1024,
            ..Settings::default()
        },
        stated_device_rate: Some(6_000_000_000),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: None,
        cache_account_bytes: 64 << 20,
        cache_shards: 1,
        log_reserve_bytes: 0,
        run_merges_in_step: false,
        ..DiskStoreConfig::default()
    };

    let mut store_old = DiskStore::open_with_shared_tracked(
        p0_dir.clone(),
        dev_dir.clone(),
        &tables,
        make_cfg(),
        clock_arc.clone(),
        1_000,
        cache.clone(),
        counters.clone(),
        0,
        tracker_a.clone(),
    )
    .expect("open old p0");

    for seq in 1u64..=12 {
        let w = store_old.record(Lsn(seq)).expect("record");
        w.put(ITEMS, format!("k-{seq:04}").as_bytes(), &[seq as u8; 400]);
        let _ = store_old.end_record(vec![1]);
        while store_old.frozen_count() > 0 {
            let _ = store_old.flush_next().expect("flush");
        }
    }
    // With `run_merges_in_step == false` and all frozen memtables flushed,
    // `has_step_work` stays false even while merge pieces are queued.
    assert!(!store_old.has_step_work());
    let d0 = store_old.declared_part_bytes();
    assert!(d0 > 0);
    assert_eq!(tracker_a.total_declared(), d0);
    assert_eq!(cache.declared(), d0);

    // Open a newer instance of partition 0 on the same tracker before dropping `store_old`.
    let mut store_new = DiskStore::open_with_shared_tracked(
        p0_dir,
        dev_dir.clone(),
        &tables,
        make_cfg(),
        clock_arc.clone(),
        2_000,
        cache.clone(),
        counters.clone(),
        0,
        tracker_a.clone(),
    )
    .expect("reopen p0");
    let d0_new = store_new.declared_part_bytes();
    assert!(d0_new > 0);
    assert_eq!(tracker_a.total_declared(), d0_new);

    // Dropping the stale instance must NOT remove `store_new`'s registration.
    drop(store_old);
    assert_eq!(tracker_a.total_declared(), d0_new);
    assert_eq!(cache.declared(), d0_new);

    // Replacing `store_new`'s tracker detaches `tracker_a` and updates `tracker_b`.
    let _ = store_new.set_shared_cache_tracker(0, tracker_b.clone());
    assert_eq!(tracker_a.total_declared(), 0);
    assert_eq!(tracker_b.total_declared(), d0_new);
    assert_eq!(cache.declared(), d0_new);

    // Opening and then dropping partition 1 updates both `tracker_b` and `cache.declared()`.
    let mut store_p1 = DiskStore::open_with_shared_tracked(
        p1_dir,
        dev_dir,
        &tables,
        make_cfg(),
        clock_arc,
        3_000,
        cache.clone(),
        counters,
        1,
        tracker_b.clone(),
    )
    .expect("open p1");
    for seq in 1u64..=4 {
        let w = store_p1.record(Lsn(seq)).expect("record p1");
        w.put(ITEMS, format!("p1-{seq:04}").as_bytes(), &[seq as u8; 400]);
        let _ = store_p1.end_record(vec![1]);
        while store_p1.frozen_count() > 0 {
            let _ = store_p1.flush_next().expect("flush p1");
        }
    }
    let d1 = store_p1.declared_part_bytes();
    assert!(d1 > 0);
    assert_eq!(tracker_b.total_declared(), d0_new + d1);
    assert_eq!(cache.declared(), d0_new + d1);

    drop(store_p1);
    assert_eq!(tracker_b.total_declared(), d0_new);
    assert_eq!(cache.declared(), d0_new);
    drop(store_new);
    assert_eq!(tracker_b.total_declared(), 0);
    assert_eq!(cache.declared(), 0);
}

#[test]
fn background_measure_stays_idle_or_abandons_when_nonzero_partition_flushes() {
    use zr_state::merge::{MEASURE_TEMP_NAME, MeasureConfig};
    use zr_state::run::Reads;

    let (sim_disk, clock) = fast_sim_disk(901);
    let root = sim_disk.dir("root");

    let rt = Runtime::builder(Shelf::new())
        .partitions(2)
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            tune_fast_tables(cfg, 15, 4 * 1024);
            cfg.follower_idle = Duration::from_millis(2);
            cfg.disk_state = Some(DiskStoreConfig {
                settings: Settings {
                    block_size: 4096,
                    table_bytes: 2 * 1024,
                    snapshot_every: 15,
                    tier_ratio: 2,
                    piece_bytes: 64 * 1024,
                    ..Settings::default()
                },
                stated_device_rate: None,
                device_measure: DeviceMeasureMode::Background,
                measure_config: MeasureConfig {
                    ring_bytes: 128 * 1024,
                    chunk_bytes: 16 * 1024,
                    duration_ms: 60_000,
                    window_ms: 10_000,
                    quick: false,
                    reads: Reads::ThroughCache,
                    max_background_bytes: None,
                },
                read_back_through_cache: true,
                block_cache_bytes: None,
                cache_account_bytes: 32 << 20,
                cache_shards: 2,
                log_reserve_bytes: 0,
                ..DiskStoreConfig::default()
            });
        })
        .storage(DirStorage::new(root.clone()))
        .start()
        .expect("2-partition background-measure runtime starts");

    let state_device = root.subdir("state-device").expect("state-device");

    // 1. Keep partition 0 completely idle while partition 1 flushes every 15 simulated
    //    seconds across 90 simulated seconds (> 60 s quiet threshold). Because partition 1
    //    shares the device, the background run must NOT start.
    let mut seq = 0usize;
    for _ in 0..6 {
        let prev_written = rt
            .disk_store_health(1)
            .map_or(0, |h| h.writes.store_device_bytes_written);
        for _ in 0..8 {
            let key = key_for_partition(&rt, 1, "busy", seq);
            let val = patterned_bytes(80_000 + seq as u64, 512);
            seq += 1;
            let _ = send_cmd(
                &rt,
                &key,
                Command::Put {
                    item: key.clone(),
                    value: val,
                },
            );
        }
        wait_until("partition 1 flushes batch", || {
            rt.disk_store_health(1).is_some_and(|h| {
                h.writes.store_device_bytes_written > prev_written && h.frozen_tables == 0
            })
        });
        clock.advance(15_000_000_000);
        thread::sleep(Duration::from_millis(12));
        let p0_health = rt.disk_store_health(0).expect("p0 health");
        assert_eq!(
            p0_health.device_record.background_bytes, 0,
            "background measurement must not start while partition 1 flushes"
        );
        assert!(
            !state_device.exists(MEASURE_TEMP_NAME).unwrap(),
            "measure.tmp must not exist while partition 1 flushes"
        );
    }

    // 2. Now let BOTH partitions sit genuinely quiet for >= 60 simulated seconds:
    //    advance the simulated clock in 2 s steps so follower threads observe
    //    post-flush quiet before the 60 s quiet window elapses even under heavy
    //    OS scheduling load, while staying well within the 60 s measurement run.
    wait_until(
        "background measurement starts during device-wide quiet",
        || {
            let started = rt
                .disk_store_health(0)
                .is_some_and(|h| h.device_record.background_bytes > 0)
                && state_device.exists(MEASURE_TEMP_NAME).unwrap_or(false);
            if !started {
                clock.advance(2_000_000_000);
                thread::sleep(Duration::from_millis(3));
            }
            started
        },
    );

    // 3. Trigger a flush on partition 1 while the background run is active:
    //    partition 0 must abandon the active background run immediately and remove measure.tmp.
    for _ in 0..8 {
        let key = key_for_partition(&rt, 1, "interrupt", seq);
        let val = patterned_bytes(90_000 + seq as u64, 512);
        seq += 1;
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val,
            },
        );
    }
    wait_until(
        "partition 1 flush abandons active background measurement",
        || !state_device.exists(MEASURE_TEMP_NAME).unwrap_or(true),
    );
    assert!(
        rt.disk_store_health(0)
            .expect("p0 health")
            .device_record
            .provisional,
        "abandoned background measurement must leave B provisional"
    );

    rt.shutdown();
}

struct SyncClockFile {
    inner: Box<dyn zr_io::File>,
    clock: SimClock,
    sync_advance_ns: u64,
}

impl zr_io::File for SyncClockFile {
    fn len(&self) -> std::io::Result<u64> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read_at(offset, buf)
    }
    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read_direct(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.inner.write_at(offset, data)
    }
    fn sync(&mut self) -> std::io::Result<()> {
        self.clock.advance(self.sync_advance_ns);
        self.inner.sync()
    }
    fn set_len(&mut self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }
    fn begin_write_sync(&mut self, offset: u64, buf: zr_io::IoBuf) -> std::io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }
    fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, std::io::Result<()>)> {
        self.inner.poll_write_sync()
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct SyncClockDir {
    inner: Arc<dyn zr_io::Dir>,
    clock: SimClock,
    sync_advance_ns: u64,
}

impl SyncClockDir {
    fn wrap(
        inner: Arc<dyn zr_io::Dir>,
        clock: SimClock,
        sync_advance_ns: u64,
    ) -> Arc<dyn zr_io::Dir> {
        Arc::new(SyncClockDir {
            inner,
            clock,
            sync_advance_ns,
        })
    }
}

impl zr_io::Dir for SyncClockDir {
    fn list(&self) -> std::io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> std::io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
        Ok(Box::new(SyncClockFile {
            inner: self.inner.open(name)?,
            clock: self.clock.clone(),
            sync_advance_ns: self.sync_advance_ns,
        }))
    }
    fn create(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
        Ok(Box::new(SyncClockFile {
            inner: self.inner.create(name)?,
            clock: self.clock.clone(),
            sync_advance_ns: self.sync_advance_ns,
        }))
    }
    fn remove(&self, name: &str) -> std::io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }
    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> std::io::Result<()> {
        self.inner.rename_from_subdir(subdir, from, to)
    }
    fn free_bytes(&self) -> Option<u64> {
        self.inner.free_bytes()
    }
    fn sync(&self) -> std::io::Result<()> {
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> std::io::Result<Arc<dyn zr_io::Dir>> {
        Ok(SyncClockDir::wrap(
            self.inner.subdir(name)?,
            self.clock.clone(),
            self.sync_advance_ns,
        ))
    }
    fn open_subdir(&self, name: &str) -> std::io::Result<Option<Arc<dyn zr_io::Dir>>> {
        Ok(self
            .inner
            .open_subdir(name)?
            .map(|d| SyncClockDir::wrap(d, self.clock.clone(), self.sync_advance_ns)))
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
        self.inner.begin_prepare(name, len)
    }
    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }
    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

#[test]
fn sustained_merge_backlog_for_over_thirty_windows_keeps_lowered_rate_unset() {
    use zr_state::merge::read_device_record;
    use zr_state::run::Reads;

    let (sim_disk, clock) = fast_sim_disk(3030);
    let root_dir = SyncClockDir::wrap(sim_disk.dir("root"), clock.clone(), 1_000_000);
    let stated_b = 6_000_000_000u64;

    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            // `snapshot_every = 2` freezes a checkpoint boundary every 2 records so an
            // 8-record burst pushes `runs_owed` to 4 (> 2) inside every simulated window.
            tune_fast_tables(cfg, 2, 16 * 1024);
            let mut dcfg = small_disk_config(2 * 1024, 2, 64 * 1024);
            dcfg.stated_device_rate = Some(stated_b);
            cfg.disk_state = Some(dcfg);
        })
        .storage(DirStorage::new(root_dir))
        .start()
        .expect("runtime starts");

    let mut seq = 0usize;
    let mut last_lsn = Lsn::ZERO;
    // Drive 36 backlogged simulated 2-minute windows (72 simulated minutes > 1-hour L evaluation).
    for win in 0..36u64 {
        let prev_sealed = rt.disk_store_health(0).map_or(0, |h| h.sealed_frontier);
        for _ in 0..8 {
            let key = format!("backlog-{win:02}-{seq:05}").into_bytes();
            let val = patterned_bytes(seq as u64 + 1, 256);
            seq += 1;
            let (lsn, _) = send_cmd(
                &rt,
                &key,
                Command::Put {
                    item: key.clone(),
                    value: val,
                },
            );
            last_lsn = lsn;
        }
        // Advance 2 simulated minutes so the follower closes this backlogged window once it steps.
        clock.advance(120_000_000_000);
        wait_until(
            "standby drains burst boundaries across simulated window",
            || {
                rt.disk_store_health(0)
                    .is_some_and(|h| h.sealed_frontier >= prev_sealed + 4 && h.runs_owed == 0)
            },
        );
    }

    let _ = rt
        .handle()
        .reader(0)
        .expect("reader")
        .wait(last_lsn, WAIT_TIMEOUT)
        .expect("caught up");

    let health = rt.disk_store_health(0).expect("disk store health");
    assert_eq!(
        health.device_record.lowered, 0,
        "inline standby samples without merge-pool thread-time split must never lower L"
    );
    assert_eq!(health.device_record.lowered_ms, 0);
    assert_eq!(health.effective_rate_bps, stated_b);
    assert!(health.device_rate_low.is_none());

    let state_dev = sim_disk
        .dir("root")
        .open_subdir("state-device")
        .unwrap()
        .expect("state-device exists");
    let persisted =
        read_device_record(&*state_dev, Reads::Direct).expect("persisted device record");
    assert_eq!(persisted.rate, stated_b);
    assert_eq!(persisted.lowered, 0);
    assert_eq!(persisted.lowered_ms, 0);

    rt.shutdown();
}

#[test]
fn size_limited_device_refuses_flushes_and_merge_pieces_at_log_reserve_while_wal_keeps_appending() {
    let (sim_disk, clock) = fast_sim_disk(3480);
    let log_reserve = 512 * 1024u64;
    let mut storage = DirStorage::new(sim_disk.dir("root"));
    storage.segment_size = 256 * 1024;

    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            tune_fast_tables(cfg, 8, 16 * 1024);
            let mut dcfg = small_disk_config(4 * 1024, 8, 64 * 1024);
            dcfg.log_reserve_bytes = log_reserve;
            dcfg.settings.tier_ratio = 2;
            cfg.disk_state = Some(dcfg);
        })
        .storage(storage)
        .start()
        .expect("runtime starts");

    // Warm up the first WAL segment, then measure the exact disk footprint of one 8-record L0 flush.
    let mut seq = 0usize;
    let warm_key = b"warm-0000".to_vec();
    let _ = send_cmd(
        &rt,
        &warm_key,
        Command::Put {
            item: warm_key.clone(),
            value: patterned_bytes(1, 512),
        },
    );
    let used_before_first_flush = sim_disk.used();
    for _ in 0..8 {
        let key = format!("burst1-{seq:05}").into_bytes();
        seq += 1;
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: patterned_bytes(seq as u64 + 10, 512),
            },
        );
    }
    wait_until("first L0 checkpoint flush seals", || {
        rt.disk_store_health(0)
            .is_some_and(|h| h.sealed_frontier >= 1 && h.frozen_tables == 0 && h.runs_owed == 0)
    });
    let one_flush_bytes = sim_disk
        .used()
        .saturating_sub(used_before_first_flush)
        .max(16 * 1024);

    // Cap remaining free room to `log_reserve + one_flush_bytes + 2 KiB`: enough for the second
    // L0 flush to land and plan a `tier_ratio = 2` merge piece (`~2 * one_flush_bytes`), while
    // leaving neither enough room above `log_reserve` for that merge piece nor for a third L0 flush.
    sim_disk.set_room(Some(log_reserve + one_flush_bytes + 2 * 1024));

    for _ in 0..8 {
        let key = format!("burst2-{seq:05}").into_bytes();
        seq += 1;
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: patterned_bytes(seq as u64 + 100, 512),
            },
        );
    }
    wait_until(
        "second L0 flush lands and planned merge piece is refused with Full + merges_stalled",
        || {
            rt.disk_store_full_guard(0)
                .is_some_and(|(_flushes, pieces, stalled)| pieces >= 1 && stalled)
        },
    );
    assert!(
        sim_disk.room().unwrap() >= log_reserve.saturating_sub(8 * 1024),
        "merge piece refusal must leave log_reserve intact (room = {})",
        sim_disk.room().unwrap()
    );

    // Freeze a third L0 table so `flush_next` is also refused with `StoreError::Full`.
    for _ in 0..8 {
        let key = format!("burst3-{seq:05}").into_bytes();
        seq += 1;
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: patterned_bytes(seq as u64 + 200, 512),
            },
        );
    }
    wait_until("third L0 flush is refused with Full", || {
        rt.disk_store_full_guard(0)
            .is_some_and(|(flushes, pieces, stalled)| flushes >= 1 && pieces >= 1 && stalled)
    });

    let health_at_guard = rt.disk_store_health(0).expect("disk store health");
    assert!(
        health_at_guard.stopped.is_none(),
        "StoreError::Full must be retryable refusal, never stopping the replica"
    );
    let room_before_wal_tail = sim_disk.room().expect("capped SimDisk room");
    assert!(
        room_before_wal_tail >= log_reserve.saturating_sub(16 * 1024),
        "store must stop before consuming log_reserve (room = {room_before_wal_tail}, reserve = {log_reserve})"
    );

    // While flushes and merge pieces are paused at `log_reserve`, the WAL keeps appending cleanly.
    let mut prev_lsn = Lsn::ZERO;
    let mut wal_keys = Vec::new();
    for i in 0..12u64 {
        let key = format!("wal-reserve-{i:04}").into_bytes();
        let val = patterned_bytes(9_000 + i, 512);
        let (lsn, _) = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val.clone(),
            },
        );
        assert!(
            lsn > prev_lsn,
            "WAL LSN must advance ({lsn:?} <= {prev_lsn:?})"
        );
        prev_lsn = lsn;
        assert_eq!(query_item(&rt, &key), Some(val.clone()));
        wal_keys.push((key, val));
    }
    assert!(rt.disk_store_health(0).unwrap().stopped.is_none());

    // Restoring device headroom unstalls merges and drains all queued flushes and pieces.
    sim_disk.set_room(Some(16 << 20));
    clock.advance(200_000_000);
    // Nudge standby loop with one final command so it observes the expanded free space immediately.
    let final_key = b"post-recovery-key".to_vec();
    let (final_lsn, _) = send_cmd(
        &rt,
        &final_key,
        Command::Put {
            item: final_key.clone(),
            value: patterned_bytes(99_999, 256),
        },
    );
    wait_until(
        "merges unstall and flushes/merges drain after room returns",
        || {
            clock.advance(200_000_000);
            rt.disk_store_full_guard(0)
                .is_some_and(|(_flushes, _pieces, stalled)| !stalled)
                && rt.disk_store_health(0).is_some_and(|h| {
                    h.stopped.is_none() && h.frozen_tables == 0 && h.runs_owed == 0
                })
        },
    );
    let _ = rt
        .handle()
        .reader(0)
        .expect("reader")
        .wait(final_lsn, WAIT_TIMEOUT)
        .expect("caught up after room restored");
    for (k, expected) in &wal_keys {
        assert_eq!(query_item(&rt, k), Some(expected.clone()));
    }

    rt.shutdown();
}

#[test]
fn background_state_scrub_repairs_corrupted_cold_last_level_run_from_parity_and_counts_passes() {
    use zr_state::format::Parity;
    use zr_state::run::Reads;
    use zr_state::scrub::{read_damage_marks, verify_run};

    let (sim_disk, clock) = fast_sim_disk(3360);
    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .clock(Arc::new(clock))
        .configure(|cfg| {
            tune_fast_tables(cfg, 8, 4 * 1024);
            cfg.scrub_interval = Duration::from_millis(40);
            cfg.scrub_rate = 1 << 30;
            let mut dcfg = small_disk_config(4 * 1024, 8, 8 * 1024);
            dcfg.settings.tier_ratio = 2;
            cfg.disk_state = Some(dcfg);
        })
        .storage(DirStorage::new(sim_disk.dir("root")))
        .start()
        .expect("runtime starts");

    // Seed two overlapping 8-record checkpoints (`i % 8`) so the two L0 runs cannot be
    // trivial-moved and instead merge into a new cold last-level (`job >= 1`) run file.
    let mut cold_items = std::collections::BTreeMap::new();
    for i in 0..16u64 {
        let key = format!("cold-last-level-{:04}", i % 8).into_bytes();
        let val = patterned_bytes(336 + i, 512);
        let _ = send_cmd(
            &rt,
            &key,
            Command::Put {
                item: key.clone(),
                value: val.clone(),
            },
        );
        cold_items.insert(key, val);
    }

    let state_dir = sim_disk.dir("root/p0000/state");
    let mut cold_id = None;
    wait_until("two L0 runs merge into a cold last-level run file", || {
        if !rt
            .disk_store_health(0)
            .is_some_and(|h| h.sealed_frontier >= 2 && h.frozen_tables == 0 && h.runs_owed == 0)
        {
            return false;
        }
        cold_id = state_dir
            .list()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|name| FileId::parse_file_name(&name))
            .find(|id| id.job() > 0);
        cold_id.is_some()
    });
    let cold_id = cold_id.expect("merged last-level run file exists");
    let cold_name = cold_id.file_name();

    let read_whole = |name: &str| -> Vec<u8> {
        let f = state_dir.open(name).expect("open cold run");
        let len = usize::try_from(f.len().unwrap()).unwrap();
        let mut buf = vec![0u8; len];
        let n = f.read_at(0, &mut buf).unwrap();
        assert_eq!(n, len);
        buf
    };

    let orig_bytes = read_whole(&cold_name);
    let (pre_marks, _) = verify_run(
        &*state_dir,
        cold_id,
        4096,
        Parity::OneInSixteen,
        None,
        Reads::Direct,
    );
    assert!(pre_marks.is_empty(), "cold run must start clean");

    let stats_before = rt
        .disk_store_scrub_stats()
        .expect("state scrub stats available when scrub_rate > 0");

    // Flip 1 byte in data block slot 0 of the cold last-level run file; issue NO commands or reads.
    assert!(sim_disk.corrupt("root/p0000/state", &cold_name, 64, 0xFF));
    let (rot_marks, _) = verify_run(
        &*state_dir,
        cold_id,
        4096,
        Parity::OneInSixteen,
        None,
        Reads::Direct,
    );
    assert_eq!(rot_marks.len(), 1);
    assert_eq!(rot_marks[0].block, 0);

    wait_until(
        "background state scrub completes a pass and repairs the cold run from parity",
        || {
            rt.disk_store_scrub_stats().is_some_and(|s| {
                s.passes_completed > stats_before.passes_completed
                    && s.runs_repaired > stats_before.runs_repaired
                    && s.blocks_repaired > stats_before.blocks_repaired
            })
        },
    );

    let (post_marks, _) = verify_run(
        &*state_dir,
        cold_id,
        4096,
        Parity::OneInSixteen,
        None,
        Reads::Direct,
    );
    assert!(
        post_marks.is_empty(),
        "cold run must verify clean after background parity repair: {post_marks:?}"
    );
    assert_eq!(
        read_whole(&cold_name),
        orig_bytes,
        "parity repair must restore exact original run bytes"
    );
    assert!(
        read_damage_marks(&*state_dir).unwrap().is_empty(),
        "no standing .damage marks should remain after parity repair"
    );
    assert!(rt.disk_store_health(0).unwrap().stopped.is_none());

    for (k, expected) in &cold_items {
        assert_eq!(query_item(&rt, k), Some(expected.clone()));
    }

    rt.shutdown();
}

#[test]
fn startup_refuses_when_summed_tables_memory_exceeds_max_state_memory_bytes_before_opening_partitions()
 {
    // 1. In-memory tables application with 2 partitions (~1.2 GiB summed defaults) capped at 1 GiB
    // fails with `RuntimeError::Config` before locking or opening any storage file or partition.
    let (sim_disk, _clock) = fast_sim_disk(3180);
    let root = sim_disk.dir("root");
    let res = Runtime::builder(Shelf::new())
        .partitions(2)
        .max_state_memory_bytes(1 << 30)
        .storage(DirStorage::new(root.clone()))
        .start();
    match res {
        Err(RuntimeError::Config(msg)) => {
            assert!(
                msg.contains("max_state_memory_bytes"),
                "expected max_state_memory_bytes in error, got: {msg}"
            );
        }
        Ok(rt) => {
            rt.shutdown();
            panic!("expected RuntimeError::Config when summed defaults exceed limit");
        }
        Err(other) => panic!("expected RuntimeError::Config, got {other:?}"),
    }
    assert_eq!(
        sim_disk.used(),
        0,
        "no files may be written before memory check"
    );
    assert!(!root.exists("p0000").unwrap());
    assert!(!root.exists("partitions").unwrap());

    // 2. Disk-backed tables application with 1 partition + default 1 GiB BlockCache (~1.8 GiB sum)
    // also refuses at 1 GiB before opening any partition, and starts once the limit accommodates
    // `estimated_state_memory_bytes`.
    let res_disk = Runtime::builder(Shelf::new())
        .partitions(1)
        .max_state_memory_bytes(1 << 30)
        .configure(|cfg| {
            cfg.disk_state = Some(DiskStoreConfig {
                stated_device_rate: Some(1_000_000_000),
                device_measure: DeviceMeasureMode::Never,
                ..DiskStoreConfig::default()
            });
        })
        .storage(DirStorage::new(root.clone()))
        .start();
    assert!(matches!(res_disk, Err(RuntimeError::Config(_))));
    assert_eq!(sim_disk.used(), 0);
    assert!(!root.exists("p0000").unwrap());

    let mut small_cfg = RuntimeConfig::default();
    tune_fast_tables(&mut small_cfg, 8, 4 * 1024);
    small_cfg.readers.view_bytes = 64 * 1024;
    small_cfg.engine.parked_commands_bytes = 64 * 1024;
    small_cfg.disk_state = Some(small_disk_config(4 * 1024, 8, 64 * 1024));
    let exact_need = small_cfg.estimated_state_memory_bytes();

    let rt_ok = Runtime::builder(Shelf::new())
        .partitions(1)
        .max_state_memory_bytes(exact_need)
        .configure(|cfg| {
            tune_fast_tables(cfg, 8, 4 * 1024);
            cfg.readers.view_bytes = 64 * 1024;
            cfg.engine.parked_commands_bytes = 64 * 1024;
            cfg.disk_state = Some(small_disk_config(4 * 1024, 8, 64 * 1024));
        })
        .storage(DirStorage::new(root))
        .start()
        .expect("runtime starts when summed memory fits max_state_memory_bytes");
    rt_ok.shutdown();

    // 3. `docs/STATE_STORE.md` must not name nonexistent configuration keys.
    let doc = include_str!("../../../docs/STATE_STORE.md");
    for absent in [
        "`state_memory`",
        "`operand_slots`",
        "`named_bytes`",
        "`quick_format`",
        "`parked_bytes`",
        "`parked_max`",
        "`load_wait_max`",
    ] {
        assert!(
            !doc.contains(absent),
            "docs/STATE_STORE.md still references nonexistent setting {absent}"
        );
    }
}

struct MergeProbeState {
    merge_writer_threads: std::sync::Mutex<Vec<String>>,
    pause_first_piece: std::sync::atomic::AtomicBool,
    entered_tx: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    release_rx: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl MergeProbeState {
    fn is_merge_temp_file(name: &str) -> bool {
        let Some(hex) = name.strip_suffix(".tmp") else {
            return false;
        };
        if hex.len() != 16 {
            return false;
        }
        let Ok(raw) = u64::from_str_radix(hex, 16) else {
            return false;
        };
        FileId::from_u64(raw).is_ok_and(|id| id.job() > 0)
    }

    fn note_create(&self, name: &str) {
        if !Self::is_merge_temp_file(name) {
            return;
        }
        let thread_name = thread::current().name().unwrap_or("unnamed").to_string();
        self.merge_writer_threads.lock().unwrap().push(thread_name);
        if self
            .pause_first_piece
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
    }
}

struct MergeProbeDir {
    inner: Arc<dyn zr_io::Dir>,
    probe: Arc<MergeProbeState>,
}

impl MergeProbeDir {
    fn wrap(inner: Arc<dyn zr_io::Dir>, probe: Arc<MergeProbeState>) -> Arc<dyn zr_io::Dir> {
        Arc::new(MergeProbeDir { inner, probe })
    }
}

impl zr_io::Dir for MergeProbeDir {
    fn list(&self) -> std::io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> std::io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
        self.inner.open(name)
    }
    fn create(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
        self.probe.note_create(name);
        self.inner.create(name)
    }
    fn remove(&self, name: &str) -> std::io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }
    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> std::io::Result<()> {
        self.inner.rename_from_subdir(subdir, from, to)
    }
    fn free_bytes(&self) -> Option<u64> {
        self.inner.free_bytes()
    }
    fn sync(&self) -> std::io::Result<()> {
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> std::io::Result<Arc<dyn zr_io::Dir>> {
        Ok(MergeProbeDir::wrap(
            self.inner.subdir(name)?,
            self.probe.clone(),
        ))
    }
    fn open_subdir(&self, name: &str) -> std::io::Result<Option<Arc<dyn zr_io::Dir>>> {
        Ok(self
            .inner
            .open_subdir(name)?
            .map(|d| MergeProbeDir::wrap(d, self.probe.clone())))
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
        self.inner.begin_prepare(name, len)
    }
    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }
    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

#[test]
fn two_disk_state_partitions_run_paced_merges_on_pool_threads_without_stalling_reader_publication()
{
    // 1. Two `disk_state` partitions share a single follower thread (`follower_threads = 1`)
    //    and a 2-worker per-device `MergePool` paced to `2 MiB/s` (`stated_device_rate = 4 MiB/s`,
    //    `merge_write_rate = 0.5 * B = 2 MiB/s`).
    let (sim_disk, _sim_clock) = fast_sim_disk(0x0351_0001);
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let probe = Arc::new(MergeProbeState {
        merge_writer_threads: std::sync::Mutex::new(Vec::new()),
        pause_first_piece: std::sync::atomic::AtomicBool::new(true),
        entered_tx: std::sync::Mutex::new(Some(entered_tx)),
        release_rx: std::sync::Mutex::new(Some(release_rx)),
    });
    let root = MergeProbeDir::wrap(sim_disk.dir("root"), probe.clone());

    let rt = Runtime::builder(Shelf::new())
        .partitions(2)
        .configure(|cfg| {
            tune_fast_tables(cfg, 8, 512 * 1024);
            cfg.follower_threads = 1;
            cfg.follower_idle = Duration::from_millis(2);
            cfg.disk_state = Some(DiskStoreConfig {
                settings: Settings {
                    block_size: 4096,
                    table_bytes: 128 * 1024,
                    snapshot_every: 8,
                    tier_ratio: 2,
                    piece_bytes: 256 * 1024,
                    ..Settings::default()
                },
                // 4 MiB/s stated device rate -> `default_merge_write_rate` = 2 MiB/s Pacer cap.
                stated_device_rate: Some(4 << 20),
                explicit_merge_threads: Some(2),
                device_measure: DeviceMeasureMode::Never,
                read_back_through_cache: true,
                block_cache_bytes: Some(8 << 20),
                cache_account_bytes: 8 << 20,
                cache_shards: 2,
                log_reserve_bytes: 0,
                ..DiskStoreConfig::default()
            });
        })
        .storage(DirStorage::new(root))
        .start()
        .expect("2-partition disk_state runtime starts with MergePool");

    let p0_keys: Vec<Vec<u8>> = (0..24).map(|i| even_key_for_partition(&rt, 0, i)).collect();
    let p1_keys: Vec<Vec<u8>> = (0..24).map(|i| even_key_for_partition(&rt, 1, i)).collect();

    // 2. Drive two overlapping 8-record checkpoint boundaries on partition 0 so `tier_ratio = 2`
    //    plans a merge piece on `MergePool`, which pauses mid-create on `entered_rx`.
    let mut expected = [
        std::collections::BTreeMap::<Vec<u8>, Vec<u8>>::new(),
        std::collections::BTreeMap::<Vec<u8>, Vec<u8>>::new(),
    ];
    for round in 0..2u64 {
        for (i, p0_key) in p0_keys.iter().enumerate().take(8) {
            let key = p0_key.clone();
            let val = patterned_bytes(10_000 + round * 100 + i as u64, 16 * 1024);
            let _ = send_cmd(
                &rt,
                &key,
                Command::Put {
                    item: key.clone(),
                    value: val.clone(),
                },
            );
            expected[0].insert(key, val);
        }
    }
    entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("merge piece started on MergePool worker thread");

    // 3. While the merge piece is actively blocked on its pool thread, write fresh records to
    //    BOTH partitions and verify cross-thread reader version publication (`reader.wait`)
    //    completes immediately without stalling behind the in-flight merge piece!
    let live_k0 = p0_keys[16].clone();
    let live_v0 = patterned_bytes(77_000, 1024);
    let (live_lsn0, _) = send_cmd(
        &rt,
        &live_k0,
        Command::Put {
            item: live_k0.clone(),
            value: live_v0.clone(),
        },
    );
    expected[0].insert(live_k0.clone(), live_v0.clone());

    let live_k1 = p1_keys[16].clone();
    let live_v1 = patterned_bytes(88_000, 1024);
    let (live_lsn1, _) = send_cmd(
        &rt,
        &live_k1,
        Command::Put {
            item: live_k1.clone(),
            value: live_v1.clone(),
        },
    );
    expected[1].insert(live_k1.clone(), live_v1.clone());

    let view0 = rt
        .handle()
        .reader(0)
        .expect("p0 reader")
        .wait(live_lsn0, Duration::from_secs(3))
        .expect("p0 reader publishes fresh version while merge piece runs on MergePool");
    let mut got0 = Vec::new();
    assert!(view0.get(ITEMS, &live_k0, &mut got0).unwrap());
    assert_eq!(got0, live_v0);
    drop(view0);

    let view1 = rt
        .handle()
        .reader(1)
        .expect("p1 reader")
        .wait(live_lsn1, Duration::from_secs(3))
        .expect("p1 reader publishes fresh version while p0 merge piece runs on MergePool");
    let mut got1 = Vec::new();
    assert!(view1.get(ITEMS, &live_k1, &mut got1).unwrap());
    assert_eq!(got1, live_v1);
    drop(view1);

    // Release the paused merge piece and time sustained overlapping writes across both partitions
    // (> 2.5 MiB of merged output across `1 MiB` `PACE_CHUNK_BYTES` reservations at 2 MiB/s).
    let sustained_start = Instant::now();
    release_tx.send(()).expect("release paused merge piece");

    let mut last_lsns = [live_lsn0, live_lsn1];
    for round in 0..6u64 {
        for (part_idx, keys) in [&p0_keys, &p1_keys].into_iter().enumerate() {
            for i in 0..8usize {
                let key = keys[(i + (round as usize * 3)) % 16].clone();
                let val = patterned_bytes(
                    200_000 + (part_idx as u64) * 10_000 + round * 100 + i as u64,
                    20 * 1024,
                );
                let (lsn, _) = send_cmd(
                    &rt,
                    &key,
                    Command::Put {
                        item: key.clone(),
                        value: val.clone(),
                    },
                );
                last_lsns[part_idx] = lsn;
                expected[part_idx].insert(key, val);
            }
        }
    }

    wait_until(
        "both disk_state partitions drain flushes and paced merges",
        || settled(&rt, 0) && settled(&rt, 1),
    );
    let sustained_elapsed = sustained_start.elapsed();

    // 4. Verify every merge piece executed on `state-merge-*` pool threads (never on follower
    //    or partition threads) and that `MergePool`'s `Pacer` actively rate-limited merge writes.
    let writer_threads = probe.merge_writer_threads.lock().unwrap().clone();
    assert!(
        writer_threads.len() >= 2,
        "expected merge pieces across sustained writes, saw {writer_threads:?}"
    );
    for tname in &writer_threads {
        assert!(
            tname.starts_with("state-merge-"),
            "merge piece ran on non-pool thread {tname:?} (all: {writer_threads:?})"
        );
    }

    let pool_stats = rt
        .disk_store_merge_pool_stats()
        .expect("merge pool stats present on disk_state runtime");
    assert_eq!(pool_stats.threads, 2);
    assert!(
        pool_stats.pieces_completed >= 2,
        "expected >= 2 completed merge pieces, got {pool_stats:?}"
    );
    assert!(
        pool_stats.time_split.on_pace_ns > 0,
        "expected MergePool Pacer to throttle merge write bytes/s, got {pool_stats:?}"
    );
    assert!(
        sustained_elapsed >= Duration::from_millis(400),
        "sustained merges over > 2 MiB at 2 MiB/s Pacer must take >= 400 ms, took {sustained_elapsed:?} ({pool_stats:?})"
    );
    assert!(rt.health().is_ok(), "health ok: {:?}", rt.health());

    for (part_idx, map) in expected.iter().enumerate() {
        let view = rt
            .handle()
            .reader(part_idx as PartitionId)
            .expect("reader")
            .wait(last_lsns[part_idx], WAIT_TIMEOUT)
            .expect("latest view");
        let mut buf = Vec::new();
        for (k, v) in map {
            assert!(view.get(ITEMS, k, &mut buf).unwrap());
            assert_eq!(&buf, v);
            assert_eq!(query_item(&rt, k).as_ref(), Some(v));
        }
    }

    rt.shutdown();
}
