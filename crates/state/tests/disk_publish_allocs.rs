//! Verifies that [`DiskStore::publish`] shares its active memtable by
//! reference-counted copy-on-write (`Tree`) rather than deep-copying entries,
//! so allocations and elapsed time per publish remain `O(1)` across 1,000,000
//! applied records published every 64 records.
//!
//! Because this binary measures heap allocations through a global allocator,
//! it contains a single test.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use zero_rs_state::disk::{DiskStore, DiskStoreConfig, settings_for_tables};
use zero_rs_state::format::{Parity, Settings};
use zr_base::alloc::Counting;
use zr_core::{Lsn, StateStore, StateVersion, TableId, TableSpec};
use zr_io::{Faults, SimClock, SimDisk};

#[global_allocator]
static ALLOCATOR: Counting = Counting::keeping_bytes();

const RECORDS: TableId = TableId(1);
const TOTAL_RECORDS: u64 = 1_000_000;
const PUBLISH_EVERY: u64 = 64;
const WINDOW_BATCHES: u64 = 200;

#[test]
fn disk_store_1m_records_publish_every_64_keeps_constant_allocations_and_time() {
    let clock = Arc::new(SimClock::new(0));
    let disk = SimDisk::new(333, (*clock).clone());
    disk.set_faults(Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    let tables = vec![TableSpec::records(RECORDS, "records").filter_bits(10)];
    let settings = settings_for_tables(
        &tables,
        Settings {
            block_size: 4096,
            // Keep all 1,000,000 entries (48 B each = ~48 MiB) inside the active memtable
            // so the active table grows monotonically from 64 to 1,000,000 entries.
            table_bytes: 128 << 20,
            snapshot_every: TOTAL_RECORDS + 100_000,
            tier_ratio: 3,
            piece_bytes: 32 * 4096,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    let cfg = DiskStoreConfig {
        settings,
        stated_device_rate: Some(6_000_000_000),
        cache_account_bytes: 256 << 20,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    };

    let mut store = DiskStore::open(disk.dir("part"), disk.dir("device"), &tables, cfg, clock, 1)
        .expect("open DiskStore");

    // Retain the most recent published versions across subsequent 64-record batches
    // (mirroring live Engine + reader slots holding prior published versions) so every
    // batch exercises copy-on-write sharing against an externally-held snapshot.
    let mut held_versions: VecDeque<Arc<dyn StateVersion>> = VecDeque::with_capacity(5);
    let value = [0x5au8; 32];

    let early_start_batch: u64 = 20;
    let early_end_batch: u64 = early_start_batch + WINDOW_BATCHES;
    let total_batches: u64 = TOTAL_RECORDS / PUBLISH_EVERY;
    let late_start_batch: u64 = total_batches - WINDOW_BATCHES;
    let late_end_batch: u64 = total_batches;

    let mut early_publish_allocs: u64 = 0;
    let mut early_publish_bytes: isize = 0;
    let mut early_publish_ns: u128 = 0;
    let mut early_batch_allocs: u64 = 0;

    let mut late_publish_allocs: u64 = 0;
    let mut late_publish_bytes: isize = 0;
    let mut late_publish_ns: u128 = 0;
    let mut late_batch_allocs: u64 = 0;

    let mut lsn = 0u64;
    for batch in 0..total_batches {
        let in_early = (early_start_batch..early_end_batch).contains(&batch);
        let in_late = (late_start_batch..late_end_batch).contains(&batch);

        if in_early || in_late {
            ALLOCATOR.start();
        }
        for _ in 0..PUBLISH_EVERY {
            lsn += 1;
            // Pseudo-random permutation over 16-byte keys so updates spread across the tree
            // rather than appending monotonically at the rightmost leaf only.
            let mixed = lsn.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut key = [0u8; 16];
            key[..8].copy_from_slice(&mixed.to_be_bytes());
            key[8..].copy_from_slice(&lsn.to_be_bytes());
            store
                .record(Lsn(lsn))
                .expect("advance record position")
                .put(RECORDS, &key, &value);
            let _ = store.end_record(Vec::new());
        }
        if in_early {
            early_batch_allocs += ALLOCATOR.stop();
        } else if in_late {
            late_batch_allocs += ALLOCATOR.stop();
        }

        if in_early || in_late {
            let before_bytes = ALLOCATOR.bytes() as isize;
            ALLOCATOR.start();
            let t0 = Instant::now();
            let ver = store.publish().expect("dirty active table must publish");
            let elapsed_ns = t0.elapsed().as_nanos();
            let allocs = ALLOCATOR.stop();
            let after_bytes = ALLOCATOR.bytes() as isize;
            let added_bytes = (after_bytes - before_bytes).max(0);
            if in_early {
                early_publish_allocs += allocs;
                early_publish_bytes += added_bytes;
                early_publish_ns += elapsed_ns;
            } else {
                late_publish_allocs += allocs;
                late_publish_bytes += added_bytes;
                late_publish_ns += elapsed_ns;
            }
            if held_versions.len() == 4 {
                held_versions.pop_front();
            }
            held_versions.push_back(ver);
        } else {
            let ver = store.publish().expect("dirty active table must publish");
            if held_versions.len() == 4 {
                held_versions.pop_front();
            }
            held_versions.push_back(ver);
        }
    }

    assert_eq!(lsn, TOTAL_RECORDS);
    assert_eq!(
        store.frozen_count(),
        0,
        "all 1M records must remain in active table"
    );
    assert_eq!(store.active_bytes(), TOTAL_RECORDS * (2 + 16 + 32));

    let early_allocs_per_pub = early_publish_allocs as f64 / WINDOW_BATCHES as f64;
    let late_allocs_per_pub = late_publish_allocs as f64 / WINDOW_BATCHES as f64;
    let early_bytes_per_pub = early_publish_bytes as f64 / WINDOW_BATCHES as f64;
    let late_bytes_per_pub = late_publish_bytes as f64 / WINDOW_BATCHES as f64;
    let early_ns_per_pub = early_publish_ns as f64 / WINDOW_BATCHES as f64;
    let late_ns_per_pub = late_publish_ns as f64 / WINDOW_BATCHES as f64;
    let early_apply_allocs = early_batch_allocs as f64 / (WINDOW_BATCHES * PUBLISH_EVERY) as f64;
    let late_apply_allocs = late_batch_allocs as f64 / (WINDOW_BATCHES * PUBLISH_EVERY) as f64;

    // 1. Exact O(1) allocation invariant on `publish()`:
    //    `rebuild_newest_version` allocates only `Arc<MemTable>` + `Arc<DiskVersion>` (2 allocs)
    //    regardless of whether the active table holds ~1,280 entries or ~1,000,000 entries.
    assert!(
        late_allocs_per_pub <= 4.0,
        "publish() at 1M active entries performed {late_allocs_per_pub:.2} allocations (expected <= 4)"
    );
    assert_eq!(
        early_publish_allocs, late_publish_allocs,
        "publish() allocations grew with active table size: early={early_allocs_per_pub:.2}, late={late_allocs_per_pub:.2}"
    );
    assert!(
        late_bytes_per_pub <= early_bytes_per_pub + 64.0 && late_bytes_per_pub <= 512.0,
        "publish() bytes grew with active table size: early={early_bytes_per_pub:.1} B, late={late_bytes_per_pub:.1} B"
    );

    // 2. CoW path allocations per applied write between publishes remain bounded by O(log_32 N)
    //    path copies (~4-5 tree levels at 1M entries), never O(N).
    assert!(
        late_apply_allocs <= 16.0 && late_apply_allocs <= early_apply_allocs * 3.0,
        "CoW write allocations per record grew unexpectedly: early={early_apply_allocs:.2}, late={late_apply_allocs:.2}"
    );

    // 3. Per-publish elapsed time remains O(1) (an ~800x smaller table in early window vs 1M
    //    entries in late window would be ~800x slower under deep-copy; assert sub-50us mean and
    //    bounded within 4x + 5us scheduling jitter).
    assert!(
        late_ns_per_pub < 50_000.0 && late_ns_per_pub <= early_ns_per_pub * 4.0 + 5_000.0,
        "publish() duration scaled with active table size: early={early_ns_per_pub:.0} ns, late={late_ns_per_pub:.0} ns"
    );

    // Spot-check lookups on the final 1,000,000-entry published snapshot.
    let newest = held_versions.back().expect("published version");
    assert_eq!(newest.position(), Lsn(TOTAL_RECORDS));
    for probe in [1u64, 64, 500_000, 999_999, 1_000_000] {
        let mixed = probe.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&mixed.to_be_bytes());
        key[8..].copy_from_slice(&probe.to_be_bytes());
        assert_eq!(
            newest.get_in_memory(RECORDS, &key),
            Ok(Some(value.as_slice())),
            "missing probe LSN {probe}"
        );
    }
}
