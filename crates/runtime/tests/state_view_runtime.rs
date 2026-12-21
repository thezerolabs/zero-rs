//! Runtime integration tests verifying node-wide `StateViewResources` sharing
//! across multiple `StateBack` views, sharing with `disk_state`'s `BlockCache`,
//! and startup `max_state_memory_bytes` enforcement (issue #330, D814).

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_runtime::{DirStorage, Runtime, RuntimeConfig, RuntimeError, StateViewResources};
use zr_core::{Lsn, PartitionId, Projection, Timestamp, ViewBatch};
use zr_engine::Outcome;
use zr_io::{Faults, SimClock, SimDisk};
use zr_state::merge::DeviceMeasureMode;
use zr_state::{DiskStoreConfig, Settings};
use zr_store::dview::{DiskViewConfig, DiskViewStore};
use zr_testkit::ledger::{Command, Fact, Ledger};
use zr_testkit::shelf::{Command as ShelfCommand, Shelf};

const WAIT_TIMEOUT: Duration = Duration::from_secs(15);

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

struct LedgerBalanceView;

impl Projection<Ledger> for LedgerBalanceView {
    fn name(&self) -> &str {
        "balances"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(n) = fact {
            let acct = String::from_utf8_lossy(key);
            out.put(format!("acct/{acct}"), format!("{lsn}:{n}"));
        }
    }
}

struct ShelfItemView;

impl Projection<Shelf> for ShelfItemView {
    fn name(&self) -> &str {
        "shelf_items"
    }

    fn project(
        &mut self,
        _lsn: Lsn,
        _at: Timestamp,
        _key: &[u8],
        fact: &zr_testkit::shelf::Fact,
        out: &mut ViewBatch,
    ) {
        if let zr_testkit::shelf::Fact::Item(key, value) = fact {
            out.put(key.clone(), value.clone());
        }
    }
}

fn small_view_cfg(partition: PartitionId, projection: &str) -> DiskViewConfig {
    DiskViewConfig {
        partition,
        projection: projection.into(),
        table_bytes: 2 << 10,
        block_bytes: 4096,
        run_bytes: 64 << 10,
        journal_segment_bytes: 64 * 4096,
        max_batch_bytes: 64 << 10,
        ..DiskViewConfig::default()
    }
}

fn open_state_view_for_part(
    disk: &SimDisk,
    partition: PartitionId,
    name: &str,
    res: &StateViewResources,
) -> DiskViewStore {
    let dir_name = format!("view-{name}-p{partition}");
    DiskViewStore::open_state_with_resources(
        disk.dir(&dir_name),
        small_view_cfg(partition, name),
        res,
    )
    .expect("open state view")
}

#[test]
fn multiple_state_views_across_partitions_share_one_cache_budget() {
    let clock = SimClock::new(33_010);
    let disk = SimDisk::new(33_010, clock.clone());
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let cache_limit = 64 << 10;
    let storage = DirStorage::new(disk.dir("data"));
    let view_disk = disk.clone();

    let rt = Runtime::builder(Ledger)
        .storage(storage)
        .clock(Arc::new(clock))
        .partitions(2)
        .view_cache_bytes(cache_limit)
        .view_merge_write_rate_bps(128 << 20)
        .state_view(move |part, res| {
            let store = open_state_view_for_part(&view_disk, part, "balances", res);
            Ok((Box::new(LedgerBalanceView), store))
        })
        .start()
        .expect("start runtime with state views");

    let res = rt
        .state_view_resources()
        .expect("shared state_view_resources must be present");
    assert_eq!(res.cache_limit(), cache_limit);

    let h = rt.handle();
    for i in 0..80u64 {
        let acct = format!("acct-{i:04}-{}", "x".repeat(48));
        match h.command(acct, Command::Deposit(i + 1)).wait() {
            Outcome::Accepted { .. } => {}
            other => panic!("unexpected command outcome: {other:?}"),
        }
    }

    let view = h.view("balances").expect("balances view");
    wait_until("all 80 deposits projected into StateBack views", || {
        (0..80u64).all(|i| {
            let key = format!("acct/acct-{i:04}-{}", "x".repeat(48));
            (0..2).any(|p| view.get(p, key.as_bytes()).ok().flatten().is_some())
        })
    });

    assert!(
        res.cache_bytes() <= cache_limit,
        "shared view cache exceeded configured limit: {} > {}",
        res.cache_bytes(),
        cache_limit
    );
    rt.shutdown();
}

#[test]
fn state_views_share_disk_state_block_cache_when_view_cache_bytes_is_unset() {
    let clock = SimClock::new(33_011);
    let disk = SimDisk::new(33_011, clock.clone());
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let shared_limit = 2 << 20;
    let storage = DirStorage::new(disk.dir("data"));
    let view_disk = disk.clone();
    let dc = DiskStoreConfig {
        settings: Settings {
            block_size: 4096,
            table_bytes: 32 << 10,
            snapshot_every: 100,
            tier_ratio: 2,
            piece_bytes: 64 * 1024,
            ..Settings::default()
        },
        stated_device_rate: Some(6_000_000_000),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: Some(shared_limit),
        cache_account_bytes: shared_limit,
        cache_shards: 1,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    };

    let rt = Runtime::builder(Shelf::new())
        .storage(storage)
        .clock(Arc::new(clock))
        .partitions(2)
        .configure(|c| {
            c.snapshot_every = 100;
            c.disk_state = Some(dc);
        })
        .state_view(move |part, res| {
            let store = open_state_view_for_part(&view_disk, part, "shelf_items", res);
            Ok((Box::new(ShelfItemView), store))
        })
        .start()
        .expect("start runtime sharing disk_state BlockCache with state_view");

    let res = rt
        .state_view_resources()
        .expect("shared state_view_resources must be present");
    assert_eq!(res.cache_limit(), shared_limit);

    let h = rt.handle();
    for i in 0..40u64 {
        let k = format!("item-{i:04}").into_bytes();
        let v = vec![(i as u8).wrapping_add(1); 128];
        match h
            .command(k.clone(), ShelfCommand::Put { item: k, value: v })
            .wait()
        {
            Outcome::Accepted { .. } => {}
            other => panic!("unexpected shelf command outcome: {other:?}"),
        }
    }

    let view = h.view("shelf_items").expect("shelf_items view");
    wait_until("all 40 shelf items projected into StateBack views", || {
        (0..40u64).all(|i| {
            let k = format!("item-{i:04}");
            (0..2).any(|p| view.get(p, k.as_bytes()).ok().flatten().is_some())
        })
    });

    assert!(res.cache_bytes() <= shared_limit);
    rt.shutdown();
}

#[test]
fn max_state_memory_bytes_refuses_oversized_view_cache_bytes_at_startup() {
    let clock = SimClock::new(33_012);
    let disk = SimDisk::new(33_012, clock.clone());
    let view_disk = disk.clone();

    let err = match Runtime::builder(Ledger)
        .storage(DirStorage::new(disk.dir("data")))
        .clock(Arc::new(clock))
        .view_cache_bytes(16 << 20)
        .max_state_memory_bytes(8 << 20)
        .state_view(move |part, res| {
            let store = open_state_view_for_part(&view_disk, part, "balances", res);
            Ok((Box::new(LedgerBalanceView), store))
        })
        .start()
    {
        Ok(_) => panic!("expected max_state_memory_bytes refusal"),
        Err(err) => err,
    };
    assert!(
        matches!(err, RuntimeError::Config(ref msg) if msg.contains("max_state_memory_bytes")),
        "unexpected error: {err:?}"
    );

    // Combined disk_state + explicit view_cache_bytes refusal for a table app.
    let dc = DiskStoreConfig {
        block_cache_bytes: Some(4 << 20),
        cache_account_bytes: 4 << 20,
        ..DiskStoreConfig::default()
    };
    let mut cfg = RuntimeConfig {
        disk_state: Some(dc),
        view_cache_bytes: Some(8 << 20),
        ..RuntimeConfig::default()
    };
    let est_without = {
        cfg.view_cache_bytes = None;
        cfg.estimated_state_memory_bytes()
    };
    cfg.view_cache_bytes = Some(8 << 20);
    assert_eq!(cfg.estimated_state_memory_bytes(), est_without + (8 << 20));
    cfg.max_state_memory_bytes = Some(est_without + (4 << 20));
    let combined_err = match Runtime::builder(Shelf::new())
        .storage(DirStorage::new(disk.dir("data2")))
        .configure(|c| *c = cfg)
        .start()
    {
        Ok(_) => panic!("expected combined disk_state + view_cache_bytes refusal"),
        Err(err) => err,
    };
    assert!(
        matches!(combined_err, RuntimeError::Config(ref msg) if msg.contains("max_state_memory_bytes")),
        "unexpected combined error: {combined_err:?}"
    );
}
