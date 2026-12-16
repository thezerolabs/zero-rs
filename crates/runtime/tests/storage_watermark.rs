//! End-to-end runtime storage watermark tests (`#174` / `D653`):
//! 1. Single-node and 3-node replicated group runtimes built through
//!    `Runtime::builder` with `SimDisk` + `SimDiskUsage` + `EvictableBlobCache`:
//!    - crossing `80%` automatically evicts cached blobs while keeping pinned
//!      blobs intact and reports `StorageWatermarkLevel::Warn` in `Health`;
//!    - crossing `90%` enters `StorageWatermarkLevel::Shed` (`!health.is_ok()`),
//!      refusing external client commands and client blob uploads with
//!      `RefusalCode::Overloaded` naming the storage watermark while VSR
//!      replication, snapshots, and WAL/replica log release continue unblocked
//!      and disk usage stays strictly `< 100%`;
//!    - dropping below `88%` recovers `Health` and restores client writes.
//! 2. Automatic `PathDiskUsage` derivation on filesystem-backed `DirStorage::open`
//!    (with or without explicit `total_bytes`) and clean `RuntimeError::Config`
//!    refusal when `storage_watermark` is enabled on non-filesystem storage
//!    without `Builder::disk_usage_source`.

#![forbid(unsafe_code)]

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    AddressUse, BlobCacheEvictor, DirStorage, EvictableBlobCache, FollowerKind, GroupConfig,
    LinkConfig, Member, MemberAddress, Outcome, PathDiskUsage, ReplicaConfig, Runtime,
    RuntimeError, RuntimeWatermarkConfig, SimDiskUsage, StorageWatermarkLevel, TcpLinks,
    usage_percent,
};
use zr_base::{KeyScopeId, NamespaceId};
use zr_blob::FileBlobStore;
use zr_cluster::Role;
use zr_core::{IdemKey, RefusalCode, RoutingSeed};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const PATIENCE: Duration = Duration::from_secs(20);
const POLL_MS: Duration = Duration::from_millis(15);

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn write_ballast(disk: &SimDisk, name: &str, bytes: usize) {
    let dir = disk.dir("ballast");
    let mut file = dir.create(name).expect("create ballast");
    file.write_at(0, &vec![0x5a; bytes]).expect("write ballast");
    file.sync().expect("sync ballast");
    dir.sync().expect("sync ballast dir");
}

fn remove_ballast(disk: &SimDisk, name: &str) {
    disk.dir("ballast").remove(name).expect("remove ballast");
    disk.dir("ballast").sync().expect("sync ballast dir");
}

fn group_deposit(
    nodes: &[Runtime<Ledger>],
    primary: &mut usize,
    key: &str,
    idem: u128,
    amount: u64,
) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    let mut attempt = 0usize;
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out committing group deposit (idem={idem})"
        );
        let idx = (*primary + attempt) % nodes.len();
        attempt = attempt.wrapping_add(1);
        match nodes[idx]
            .handle()
            .command_once(key, IdemKey(idem), Command::Deposit(amount))
            .wait()
        {
            Outcome::Accepted {
                reply: Balance(b), ..
            } => {
                *primary = idx;
                return b;
            }
            Outcome::Refused(r)
                if r.code == RefusalCode::NotLeader
                    || (r.code == RefusalCode::Overloaded
                        && !r.detail.contains("shedding watermark")) =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            other => panic!("unexpected group deposit outcome (idem={idem}): {other:?}"),
        }
    }
}

fn group_expect_shed_command(nodes: &[Runtime<Ledger>], primary: &mut usize, key: &str) {
    let deadline = Instant::now() + PATIENCE;
    let mut attempt = 0usize;
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out observing group watermark shed refusal"
        );
        let idx = (*primary + attempt) % nodes.len();
        attempt = attempt.wrapping_add(1);
        match nodes[idx].handle().command(key, Command::Deposit(5)).wait() {
            Outcome::Refused(r) if r.code == RefusalCode::NotLeader => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Outcome::Refused(r)
                if r.code == RefusalCode::Overloaded
                    && !r.detail.contains("shedding watermark") =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Outcome::Refused(r) => {
                assert_eq!(r.code, RefusalCode::Overloaded);
                assert!(r.detail.contains("shedding watermark"), "{:?}", r.detail);
                *primary = idx;
                return;
            }
            other => panic!("expected primary command shed at >= 90%, got {other:?}"),
        }
    }
}

#[test]
fn runtime_watermark_evicts_blob_cache_at_80_pct_sheds_client_writes_at_90_pct_and_recovers_below_88_pct()
 {
    const TOTAL_BYTES: u64 = 16 << 20; // 16 MiB device quota
    const SEGMENT_BYTES: u64 = 256 << 10; // 256 KiB WAL segments

    // ---------------------------------------------------------------------
    // Part A: Single-node `Runtime::builder` with `SimDisk` + `SimDiskUsage`
    //         + `EvictableBlobCache` + `FileBlobStore`.
    // ---------------------------------------------------------------------
    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(0x0174_0001, clock);
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk.set_room(Some(TOTAL_BYTES));
    let cache = Arc::new(EvictableBlobCache::open(disk.dir("blob_cache")));
    let blob_store = FileBlobStore::new(disk.dir("blobs")).expect("open FileBlobStore");
    let wm_cfg = RuntimeWatermarkConfig::new()
        .with_total_bytes(TOTAL_BYTES)
        .with_poll_interval(POLL_MS);

    let mut single_storage = DirStorage::new(disk.dir("data"));
    single_storage.segment_size = SEGMENT_BYTES;
    single_storage.keep_snapshots = 2;
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(single_storage)
        .blobs(blob_store)
        .configure(|c| {
            c.snapshot_every = 4;
            c.scrub_rate = 0;
        })
        .storage_watermark(wm_cfg)
        .disk_usage_source(Arc::new(SimDiskUsage::new(disk.clone(), TOTAL_BYTES)))
        .blob_cache_evictor(Arc::clone(&cache) as Arc<dyn BlobCacheEvictor>)
        .start()
        .expect("start single-node runtime with watermark");

    let handle = rt.handle();
    let ns = NamespaceId::new(11);
    let ks = KeyScopeId::new(3);

    // Phase 1 (< 80% Normal): client commands and blob uploads succeed.
    let h0 = rt.health();
    assert!(h0.is_ok());
    let wm0 = h0
        .storage_watermark
        .expect("storage_watermark populated on Health");
    assert_eq!(wm0.level, StorageWatermarkLevel::Normal);

    for i in 0..6u64 {
        let out = handle.command("acct-a", Command::Deposit(10 + i)).wait();
        assert!(matches!(out, Outcome::Accepted { .. }), "got {out:?}");
    }
    let initial_blob = handle
        .store_blob(Bytes::from(vec![0x33; 4096]))
        .wait()
        .expect("client blob upload below 80% succeeds");
    assert_eq!(
        handle
            .load_blob(initial_blob)
            .wait()
            .expect("client blob load succeeds")
            .len(),
        4096
    );

    let pinned_payload = vec![0x77; 128 << 10];
    let pinned_ref = cache
        .put_pinned(ns, ks, 1, &pinned_payload)
        .expect("put pinned blob");
    for idx in 0..8u32 {
        let mut cached = vec![0x44; 128 << 10];
        cached[0..4].copy_from_slice(&idx.to_be_bytes());
        cache
            .put_cached(ns, ks, 1, &cached)
            .expect("put cached blob");
    }
    assert!(cache.stats().evictable_bytes >= 1 << 20);

    // Push non-evictable usage to ~79% so total with ~1 MiB cached blobs is ~85%:
    // crossing 80% triggers eviction down to ~79% (inside [78%, 90%) hysteresis),
    // keeping `StorageWatermarkLevel::Warn` visible deterministically!
    let target_non_evictable = (TOTAL_BYTES * 79) / 100;
    let current_non_evictable = disk.used().saturating_sub(cache.stats().evictable_bytes);
    let warn_ballast_bytes =
        usize::try_from(target_non_evictable.saturating_sub(current_non_evictable)).unwrap();
    assert!(
        usage_percent(
            disk.used().saturating_add(warn_ballast_bytes as u64),
            TOTAL_BYTES
        ) >= 80
    );
    write_ballast(&disk, "b-warn", warn_ballast_bytes);

    wait_for(
        "80% Warn reported in Health and cached blobs evicted",
        || {
            let h = rt.health();
            h.storage_watermark
                .is_some_and(|wm| wm.level == StorageWatermarkLevel::Warn)
                && h.storage_watermark_evictions >= 1
                && h.storage_watermark_reclaimed_bytes > 0
                && cache.stats().evictable_bytes == 0
        },
    );
    assert!(rt.health().is_ok(), "Warn keeps Health::is_ok() true");
    // Pinned blob survived eviction untouched.
    assert_eq!(
        zr_blob::OffWalBlobSource::get_verified(cache.as_ref(), &pinned_ref).unwrap(),
        pinned_payload
    );

    // Phase 3 (Cross 90% Shed): push usage to 92% while leaving headroom < 100%.
    let shed_target = (TOTAL_BYTES * 92) / 100;
    let shed_extra = usize::try_from(shed_target.saturating_sub(disk.used())).unwrap();
    write_ballast(&disk, "b-shed", shed_extra);
    assert!(usage_percent(disk.used(), TOTAL_BYTES) >= 90);

    wait_for("90% Shed reported in Health", || {
        rt.health()
            .storage_watermark
            .is_some_and(|wm| wm.level == StorageWatermarkLevel::Shed)
    });
    assert!(
        !rt.health().is_ok(),
        "Shed marks Health::is_ok() false (degraded)"
    );

    // External client command is shed with `Overloaded` naming watermark.
    match handle.command("acct-a", Command::Deposit(1)).wait() {
        Outcome::Refused(r) => {
            assert_eq!(r.code, RefusalCode::Overloaded);
            assert!(
                r.detail.contains("shedding watermark"),
                "expected watermark detail, got {:?}",
                r.detail
            );
        }
        other => panic!("expected Overloaded refusal at >= 90%, got {other:?}"),
    }

    // External client blob upload is shed with `Overloaded` naming watermark.
    let blob_err = handle
        .store_blob(Bytes::from(vec![0x99; 4096]))
        .wait()
        .expect_err("client blob upload at >= 90% must be shed");
    assert_eq!(blob_err.code, RefusalCode::Overloaded);
    assert!(
        blob_err.detail.contains("shedding watermark"),
        "expected watermark detail, got {:?}",
        blob_err.detail
    );

    // Client reads (queries and blob loads) and background snapshots / WAL
    // segment release remain completely unblocked, and disk usage stays < 100%!
    assert_eq!(handle.load_blob(initial_blob).wait().unwrap().len(), 4096);
    assert!(matches!(
        handle.query("acct-a", Query::Balance).wait(),
        Outcome::Answer {
            answer: Answer(75),
            ..
        }
    ));
    wait_for("snapshot follower caught up while in Shed", || {
        rt.health()
            .follower_lag
            .iter()
            .any(|f| f.kind == FollowerKind::Snapshot && f.records == 0)
    });
    assert!(
        usage_percent(disk.used(), TOTAL_BYTES) < 100,
        "disk usage must stay < 100%"
    );

    // Phase 4 (Drop below 88% hysteresis threshold -> recover and accept writes):
    remove_ballast(&disk, "b-shed");
    remove_ballast(&disk, "b-warn");
    assert!(usage_percent(disk.used(), TOTAL_BYTES) < 78);

    wait_for("recovery to Normal below 78%", || {
        let h = rt.health();
        h.is_ok()
            && h.storage_watermark.is_some_and(|wm| {
                wm.level == StorageWatermarkLevel::Normal && wm.recovery_transitions >= 1
            })
    });

    assert!(matches!(
        handle.command("acct-a", Command::Deposit(25)).wait(),
        Outcome::Accepted {
            reply: Balance(100),
            ..
        }
    ));
    assert!(
        handle
            .store_blob(Bytes::from(vec![0xab; 2048]))
            .wait()
            .is_ok()
    );
    assert!(matches!(
        handle.query("acct-a", Query::Balance).wait(),
        Outcome::Answer {
            answer: Answer(100),
            ..
        }
    ));
    rt.shutdown();

    // ---------------------------------------------------------------------
    // Part B: 3-node replicated group `Runtime::builder` — verify 90% Shed on
    //         primary refuses client commands & blob uploads while VSR
    //         replication, snapshots, and replica log release continue!
    // ---------------------------------------------------------------------
    const GROUP_TOTAL: u64 = 16 << 20;
    let seed = RoutingSeed::from_bytes([0x74; 16]);
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let members: Vec<Member> = addrs
        .iter()
        .enumerate()
        .map(|(i, a)| {
            Member::new(
                i as u16,
                0,
                vec![MemberAddress {
                    use_kind: AddressUse::Peer,
                    address: a.to_string(),
                }],
            )
            .unwrap()
        })
        .collect();

    let disks: Vec<SimDisk> = (0..3)
        .map(|i| {
            let d = SimDisk::new(
                0x0174_0100 + i as u64,
                SimClock::new(1_700_000_000_000_000_000),
            );
            d.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            d.set_room(Some(GROUP_TOTAL));
            d
        })
        .collect();
    let caches: Vec<Arc<EvictableBlobCache>> = disks
        .iter()
        .map(|d| Arc::new(EvictableBlobCache::open(d.dir("blob_cache"))))
        .collect();

    fn quick_group(c: &mut ReplicaConfig) {
        let ms = 1_000_000u64;
        c.heartbeat = 30 * ms;
        c.election_timeout = 1_500 * ms;
        c.request_timeout = 80 * ms;
        c.max_batches = 32;
        c.release_step = 2;
    }

    let mut nodes = Vec::new();
    for (i, listener) in listeners.into_iter().enumerate() {
        let me = i as u16;
        let links = Arc::new(TcpLinks::listen(me, listener, LinkConfig::default()).unwrap());
        let mut gcfg = GroupConfig::new(17401, me, 3, seed)
            .with_formation_members(members.clone())
            .with_peer_address(addrs[i].to_string());
        gcfg.new_group = true;
        gcfg.tune = quick_group;
        let blob_store = FileBlobStore::new(disks[i].dir("blobs")).unwrap();
        let mut node_storage = DirStorage::new(disks[i].dir("data"));
        node_storage.keep_snapshots = 2;
        let node = Runtime::builder(Ledger)
            .partitions(1)
            .storage(node_storage)
            .blobs(blob_store)
            .configure(|c| {
                c.snapshot_every = 4;
                c.scrub_rate = 0;
            })
            .storage_watermark(
                RuntimeWatermarkConfig::new()
                    .with_total_bytes(GROUP_TOTAL)
                    .with_poll_interval(POLL_MS),
            )
            .disk_usage_source(Arc::new(SimDiskUsage::new(disks[i].clone(), GROUP_TOTAL)))
            .blob_cache_evictor(Arc::clone(&caches[i]) as Arc<dyn BlobCacheEvictor>)
            .group(gcfg, links)
            .start()
            .expect("start group node with watermark");
        nodes.push(node);
    }

    let mut primary = 0usize;
    wait_for("group primary elected", || {
        for (i, n) in nodes.iter().enumerate() {
            if n.members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.consensus_role == Role::Primary)
            {
                primary = i;
                return true;
            }
        }
        false
    });

    for seq in 1..=8u128 {
        let bal = group_deposit(&nodes, &mut primary, "g-acct", seq, 5);
        assert_eq!(bal, (seq as u64) * 5);
    }

    // Drive primary across 80% -> evict cached blobs -> drive all 3 replicas across 90% Shed!
    caches[primary]
        .put_cached(ns, ks, 1, &vec![0x55; 512 << 10])
        .unwrap();
    let p_warn_target = (GROUP_TOTAL * 79) / 100;
    let p_non_evict = disks[primary]
        .used()
        .saturating_sub(caches[primary].stats().evictable_bytes);
    write_ballast(
        &disks[primary],
        "g-warn",
        usize::try_from(p_warn_target.saturating_sub(p_non_evict)).unwrap(),
    );
    wait_for("group primary 80% eviction", || {
        nodes[primary].health().storage_watermark_evictions >= 1
            && caches[primary].stats().evictable_bytes == 0
    });

    let p_shed_target = (GROUP_TOTAL * 92) / 100;
    for disk in &disks {
        write_ballast(
            disk,
            "g-shed",
            usize::try_from(p_shed_target.saturating_sub(disk.used())).unwrap(),
        );
    }
    wait_for("all 3 group replicas 90% Shed", || {
        nodes.iter().all(|n| {
            n.health()
                .storage_watermark
                .is_some_and(|wm| wm.level == StorageWatermarkLevel::Shed)
        })
    });

    group_expect_shed_command(&nodes, &mut primary, "g-acct");
    let g_blob_err = nodes[primary]
        .handle()
        .store_blob(Bytes::from(vec![0xee; 2048]))
        .wait()
        .expect_err("group blob upload at >= 90% must shed");
    assert_eq!(g_blob_err.code, RefusalCode::Overloaded);
    assert!(g_blob_err.detail.contains("shedding watermark"));

    // All 3 replicas remain healthy in VSR consensus, catch up to LSN 8, take
    // snapshots, release old batches, and stay < 100% disk usage!
    wait_for(
        "all 3 group nodes caught up and snapshotted under Shed",
        || {
            nodes.iter().enumerate().all(|(i, n)| {
                usage_percent(disks[i].used(), GROUP_TOTAL) < 100
                    && n.health().stopped.is_empty()
                    && n.health()
                        .follower_lag
                        .iter()
                        .any(|f| f.kind == FollowerKind::Snapshot && f.records == 0)
            })
        },
    );

    // Drop all replicas below 88% -> commands succeed again!
    for disk in &disks {
        remove_ballast(disk, "g-shed");
    }
    wait_for("all group replicas recover below 88%", || {
        nodes.iter().all(|n| n.health().is_ok())
    });
    assert_eq!(group_deposit(&nodes, &mut primary, "g-acct", 99, 10), 50);

    for node in nodes {
        node.shutdown();
    }
}

#[test]
fn filesystem_watermark_derivation_and_missing_source_config_refusal() {
    // 1. In-memory storage without `disk_usage_source` fails startup cleanly with
    //    `RuntimeError::Config`.
    let err = match Runtime::builder(Ledger)
        .memory()
        .storage_watermark(RuntimeWatermarkConfig::new())
        .start()
    {
        Ok(_) => panic!("memory storage without disk_usage_source must refuse storage_watermark"),
        Err(err) => err,
    };
    assert!(
        matches!(&err, RuntimeError::Config(msg) if msg.contains("storage_watermark")),
        "expected RuntimeError::Config, got {err:?}"
    );

    // 2. Filesystem-backed `DirStorage::open` derives `PathDiskUsage::from_filesystem`
    //    automatically without explicit `total_bytes` or `disk_usage_source`.
    let mut dir: PathBuf = std::env::temp_dir();
    dir.push(format!(
        "zr-wm-fs-{}-{}",
        std::process::id(),
        zr_io::system::total_bytes(std::env::temp_dir().as_path()).expect("temp_dir total_bytes")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let fs_probe = PathDiskUsage::from_filesystem(&dir).expect("from_filesystem");
    assert!(fs_probe.total_bytes() > 0);

    let rt = Runtime::builder(Ledger)
        .dir(&dir)
        .storage_watermark(RuntimeWatermarkConfig::new().with_poll_interval(POLL_MS))
        .start()
        .expect("filesystem DirStorage derives PathDiskUsage automatically");
    let wm = rt
        .health()
        .storage_watermark
        .expect("filesystem watermark populated at startup");
    assert_eq!(wm.total_bytes, fs_probe.total_bytes());
    rt.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn runtime_file_blob_store_uploads_fill_past_90_pct_refuse_with_overloaded_before_enospc_and_store_keeps_running()
 {
    const TOTAL_BYTES: u64 = 4 << 20; // 4 MiB simulated disk quota
    const BLOB_BYTES: usize = 128 << 10; // 128 KiB per upload
    const SEGMENT_BYTES: u64 = 128 << 10;

    let clock = SimClock::new(1_700_000_000_000_000_000);
    let disk = SimDisk::new(0x0350_0001, clock);
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk.set_room(Some(TOTAL_BYTES));

    let blob_store = FileBlobStore::new(disk.dir("blobs")).expect("open FileBlobStore");
    let mut storage = DirStorage::new(disk.dir("data"));
    storage.segment_size = SEGMENT_BYTES;
    storage.keep_snapshots = 2;

    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(storage)
        .blobs(blob_store)
        .configure(|c| {
            c.snapshot_every = 8;
            c.scrub_rate = 0;
        })
        .storage_watermark(
            RuntimeWatermarkConfig::new()
                .with_total_bytes(TOTAL_BYTES)
                .with_poll_interval(Duration::from_millis(5)),
        )
        .disk_usage_source(Arc::new(SimDiskUsage::new(disk.clone(), TOTAL_BYTES)))
        .start()
        .expect("start runtime with FileBlobStore and storage watermark");

    let handle = rt.handle();
    assert!(matches!(
        handle.command("acct-blob", Command::Deposit(42)).wait(),
        Outcome::Accepted {
            reply: Balance(42),
            ..
        }
    ));

    // Fill the simulated disk past the 90% shedding threshold purely via product
    // `Handle::store_blob` (`FileBlobStore`) uploads — with zero artificial ballast.
    let mut uploaded = Vec::new();
    let mut shed_refusal = None;
    for idx in 0..40u32 {
        let mut body = vec![0xa5u8; BLOB_BYTES];
        body[..4].copy_from_slice(&idx.to_be_bytes());
        match handle.store_blob(Bytes::from(body.clone())).wait() {
            Ok(blob_ref) => {
                uploaded.push((blob_ref, body));
                if usage_percent(disk.used(), TOTAL_BYTES) >= 90 {
                    // Let `zr-watch` observe the post-upload disk usage >= 90%.
                    wait_for("zr-watch enters 90% Shed after blob uploads", || {
                        rt.health()
                            .storage_watermark
                            .is_some_and(|wm| wm.level == StorageWatermarkLevel::Shed)
                    });
                }
            }
            Err(refusal) => {
                shed_refusal = Some(refusal);
                break;
            }
        }
    }

    let refusal = shed_refusal.expect("uploads past 90% must be refused before ENOSPC");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert!(
        refusal.detail.contains("shedding watermark"),
        "expected shedding watermark refusal, got {:?}",
        refusal.detail
    );
    assert!(
        !uploaded.is_empty(),
        "must accept uploads below 90% before shedding"
    );
    assert!(
        disk.used() < TOTAL_BYTES,
        "uploads must shed before exhausting disk room ({} / {})",
        disk.used(),
        TOTAL_BYTES
    );

    // Neither the runtime nor FileBlobStore has stopped (`ENOSPC` was prevented);
    // every previously stored blob and partition state remains readable.
    let health = rt.health();
    assert!(
        health.stopped.is_empty(),
        "no partition may stop: {health:?}"
    );
    assert!(
        health.blob_workers.is_empty(),
        "FileBlobStore workers must keep running without error: {health:?}"
    );
    for (blob_ref, expected) in &uploaded {
        let got = handle
            .load_blob(*blob_ref)
            .wait()
            .expect("earlier FileBlobStore upload remains readable while shedding");
        assert_eq!(got.as_ref(), expected.as_slice());
    }
    assert!(matches!(
        handle.query("acct-blob", Query::Balance).wait(),
        Outcome::Answer {
            answer: Answer(42),
            ..
        }
    ));

    rt.shutdown();
}
