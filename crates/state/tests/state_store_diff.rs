//! Differential random-operations and crash-recovery verification for
//! [`DiskStore`] against an independent in-memory crash-consistent reference
//! model (`RefStore`).
//!
//! Covers point puts, deletes, range deletions, 2-lane counter additions,
//! point reads (`StateVersion::get` and `DiskVersion::lookup_grouped`),
//! bounded/unbounded/prefix forward and reverse range scans (both
//! `StateVersion::range` and paged `DiskSnapshot::scan`), pinned historical
//! snapshots across compaction and checkpoints, and injected `SimDisk` crash
//! and reopen cycles with WAL tail replay.
//!
//! `ZR_SIM_SEEDS` sets the seed count (default 32), `ZR_SIM_SEED` runs a
//! single seed, and `ZR_SIM_SKIP` skips leading seeds.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zero_rs_state::damage::LoaderPool;
use zero_rs_state::disk::{DiskStore, DiskStoreConfig, DiskVersion, settings_for_tables};
use zero_rs_state::format::{FileId, Parity, Settings};
use zero_rs_state::reader::{DiskSnapshot, Page, Snapshot};
use zr_base::Rng;
use zr_core::{KeyRange, Lsn, StateStore, StateVersion, TableId, TableSpec};
use zr_io::{Faults, SimClock, SimDisk};

const DEFAULT_SEEDS: u64 = 32;
const RECORDS: TableId = TableId(1);
const COUNTERS: TableId = TableId(2);
const GB: u64 = 1_000_000_000;

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|s| s.parse().ok())
}

fn seed_list(base: u64, default_count: u64) -> Vec<u64> {
    if let Some(one) = env_u64("ZR_SIM_SEED") {
        return vec![one];
    }
    let skip = env_u64("ZR_SIM_SKIP").unwrap_or(0);
    let count = env_u64("ZR_SIM_SEEDS").unwrap_or(default_count);
    let start = base.wrapping_add(skip);
    (0..count).map(|i| start.wrapping_add(i)).collect()
}

fn run_seeds_parallel<T: Send>(seeds: Vec<u64>, f: impl Fn(u64) -> T + Sync) -> Vec<T> {
    let workers = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(seeds.len())
        .max(1);
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let out: Vec<Mutex<Option<T>>> = seeds.iter().map(|_| Mutex::new(None)).collect();

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    while !failed.load(Ordering::Relaxed) {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&seed) = seeds.get(idx) else {
                            break;
                        };
                        let res =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(seed)));
                        match res {
                            Ok(val) => {
                                *out[idx].lock().unwrap_or_else(|p| p.into_inner()) = Some(val);
                            }
                            Err(payload) => {
                                failed.store(true, Ordering::Relaxed);
                                std::panic::resume_unwind(payload);
                            }
                        }
                    }
                })
            })
            .collect();
        let mut err = None;
        for h in handles {
            if let Err(payload) = h.join() {
                err.get_or_insert(payload);
            }
        }
        if let Some(payload) = err {
            std::panic::resume_unwind(payload);
        }
    });

    out.into_iter()
        .map(|slot| {
            slot.into_inner()
                .unwrap_or_else(|p| p.into_inner())
                .expect("seed completed")
        })
        .collect()
}

// ---- independent crash-consistent reference model

#[derive(Clone, Debug)]
enum DiffOp {
    Put {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        table: TableId,
        key: Vec<u8>,
    },
    DeleteRange {
        table: TableId,
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Add {
        key: Vec<u8>,
        delta: [i128; 2],
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct RefState {
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    counters: BTreeMap<Vec<u8>, [i128; 2]>,
}

impl RefState {
    fn apply_op(&mut self, op: &DiffOp) {
        match op {
            DiffOp::Put { key, value } => {
                self.records.insert(key.clone(), value.clone());
            }
            DiffOp::Delete { table, key } => {
                if *table == RECORDS {
                    self.records.remove(key);
                } else if *table == COUNTERS {
                    self.counters.remove(key);
                }
            }
            DiffOp::DeleteRange { table, from, to } => {
                if from >= to {
                    return;
                }
                if *table == RECORDS {
                    let remove: Vec<Vec<u8>> = self
                        .records
                        .range::<[u8], _>((
                            Bound::Included(from.as_slice()),
                            Bound::Excluded(to.as_slice()),
                        ))
                        .map(|(k, _)| k.clone())
                        .collect();
                    for k in remove {
                        self.records.remove(&k);
                    }
                } else if *table == COUNTERS {
                    let remove: Vec<Vec<u8>> = self
                        .counters
                        .range::<[u8], _>((
                            Bound::Included(from.as_slice()),
                            Bound::Excluded(to.as_slice()),
                        ))
                        .map(|(k, _)| k.clone())
                        .collect();
                    for k in remove {
                        self.counters.remove(&k);
                    }
                }
            }
            DiffOp::Add { key, delta } => {
                let entry = self.counters.entry(key.clone()).or_insert([0, 0]);
                entry[0] = entry[0].wrapping_add(delta[0]);
                entry[1] = entry[1].wrapping_add(delta[1]);
            }
        }
    }

    fn encode_counter(lanes: &[i128; 2]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&lanes[0].to_le_bytes());
        out.extend_from_slice(&lanes[1].to_le_bytes());
        out
    }

    fn get(&self, table: TableId, key: &[u8]) -> Option<Vec<u8>> {
        if table == RECORDS {
            self.records.get(key).cloned()
        } else {
            self.counters.get(key).map(Self::encode_counter)
        }
    }

    fn table_entries(&self, table: TableId) -> BTreeMap<Vec<u8>, Vec<u8>> {
        if table == RECORDS {
            self.records.clone()
        } else {
            self.counters
                .iter()
                .map(|(k, v)| (k.clone(), Self::encode_counter(v)))
                .collect()
        }
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
    ) -> (Vec<(Vec<u8>, Vec<u8>)>, bool) {
        let map = self.table_entries(table);
        let matches: Vec<(Vec<u8>, Vec<u8>)> = if range.is_reverse() {
            map.into_iter()
                .rev()
                .filter(|(k, _)| in_bounds(k, range.start(), range.end()))
                .collect()
        } else {
            map.into_iter()
                .filter(|(k, _)| in_bounds(k, range.start(), range.end()))
                .collect()
        };
        if limit == 0 {
            return (Vec::new(), matches.is_empty());
        }
        let complete = matches.len() <= limit;
        let taken = matches.into_iter().take(limit).collect();
        (taken, complete)
    }
}

fn in_bounds(key: &[u8], start: Bound<&[u8]>, end: Bound<&[u8]>) -> bool {
    let ok_start = match start {
        Bound::Unbounded => true,
        Bound::Included(s) => key >= s,
        Bound::Excluded(s) => key > s,
    };
    let ok_end = match end {
        Bound::Unbounded => true,
        Bound::Included(e) => key <= e,
        Bound::Excluded(e) => key < e,
    };
    ok_start && ok_end
}

struct RefStore {
    state: RefState,
    lsn: Lsn,
    wal: Vec<(Lsn, Vec<DiffOp>)>,
}

impl RefStore {
    fn new() -> RefStore {
        RefStore {
            state: RefState::default(),
            lsn: Lsn::ZERO,
            wal: Vec::new(),
        }
    }

    fn apply_record(&mut self, lsn: Lsn, ops: Vec<DiffOp>) {
        assert_eq!(lsn.0, self.lsn.0 + 1);
        for op in &ops {
            self.state.apply_op(op);
        }
        self.lsn = lsn;
        self.wal.push((lsn, ops));
    }

    fn state_at(&self, upto: Lsn) -> RefState {
        let mut st = RefState::default();
        for (rec_lsn, ops) in &self.wal {
            if *rec_lsn > upto {
                break;
            }
            for op in ops {
                st.apply_op(op);
            }
        }
        st
    }
}

// ---- store helpers

fn diff_tables() -> Vec<TableSpec> {
    vec![
        TableSpec::records(RECORDS, "records").filter_bits(10),
        TableSpec::counters(COUNTERS, "counters", 2).filter_bits(10),
    ]
}

fn diff_config(tables: &[TableSpec], snapshot_every: u64) -> DiskStoreConfig {
    let settings = settings_for_tables(
        tables,
        Settings {
            block_size: 4096,
            table_bytes: 4096,
            snapshot_every,
            tier_ratio: 2,
            piece_bytes: 16 * 4096,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    DiskStoreConfig {
        settings,
        stated_device_rate: Some(2 * GB),
        // Tiny 16 KiB cache (4 blocks): state quickly exceeds cache size.
        block_cache_bytes: Some(16 * 1024),
        cache_account_bytes: 16 * 1024,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn write_ops_to_store(store: &mut DiskStore, lsn: Lsn, ops: &[DiffOp]) {
    let w = store.record(lsn).expect("next sequential lsn accepted");
    for op in ops {
        match op {
            DiffOp::Put { key, value } => w.put(RECORDS, key, value),
            DiffOp::Delete { table, key } => w.delete(*table, key),
            DiffOp::DeleteRange { table, from, to } => w.delete_range(*table, from, to),
            DiffOp::Add { key, delta } => w.add(COUNTERS, key, delta),
        }
    }
    let small = lsn.0.to_le_bytes().to_vec();
    store.end_record(small);
}

fn drain_steps(store: &mut DiskStore) {
    let mut guard = 0usize;
    while store.step().expect("store step succeeds") {
        guard += 1;
        assert!(guard < 4_000, "unexpected infinite step loop");
    }
}

fn assert_version_matches(
    seed: u64,
    label: &str,
    ver: &Arc<DiskVersion>,
    expected: &RefState,
    sample_keys: &[Vec<u8>],
    rng: &mut Rng,
) {
    let mut pool = LoaderPool::new(ver.block_size(), ver.read_align());

    // 1. Full forward & reverse scans for both tables.
    for table in [RECORDS, COUNTERS] {
        let (want_fwd, want_done) = expected.range(table, KeyRange::all(), usize::MAX);
        let mut got_fwd = Vec::new();
        let got_done = ver
            .range(table, KeyRange::all(), usize::MAX, &mut |k, v| {
                got_fwd.push((k.to_vec(), v.to_vec()));
            })
            .expect("forward scan succeeds");
        assert_eq!(
            (got_done, &got_fwd),
            (want_done, &want_fwd),
            "seed {seed} ({label}): full forward scan mismatch on {table:?}"
        );

        let (want_rev, want_rev_done) = expected.range(table, KeyRange::all().rev(), usize::MAX);
        let mut got_rev = Vec::new();
        let got_rev_done = ver
            .range(table, KeyRange::all().rev(), usize::MAX, &mut |k, v| {
                got_rev.push((k.to_vec(), v.to_vec()));
            })
            .expect("reverse scan succeeds");
        assert_eq!(
            (got_rev_done, &got_rev),
            (want_rev_done, &want_rev),
            "seed {seed} ({label}): full reverse scan mismatch on {table:?}"
        );

        // 2. Limit = 0 semantics.
        let (want_z, want_z_done) = expected.range(table, KeyRange::all(), 0);
        let mut got_z = Vec::new();
        let got_z_done = ver
            .range(table, KeyRange::all(), 0, &mut |k, v| {
                got_z.push((k.to_vec(), v.to_vec()));
            })
            .expect("limit-0 scan succeeds");
        assert_eq!(
            (got_z_done, got_z),
            (want_z_done, want_z),
            "seed {seed} ({label}): limit=0 mismatch on {table:?}"
        );

        // 3. Random bounded forward and reverse scans (including empty and tight limits).
        for _ in 0..3 {
            let k1 = &sample_keys[rng.below(sample_keys.len() as u64) as usize];
            let k2 = &sample_keys[rng.below(sample_keys.len() as u64) as usize];
            let (lo, hi) = if k1 <= k2 { (k1, k2) } else { (k2, k1) };
            let start = match rng.below(3) {
                0 => Bound::Unbounded,
                1 => Bound::Included(lo.as_slice()),
                _ => Bound::Excluded(lo.as_slice()),
            };
            let end = match rng.below(3) {
                0 => Bound::Unbounded,
                1 => Bound::Included(hi.as_slice()),
                _ => Bound::Excluded(hi.as_slice()),
            };
            let mut kr = KeyRange::new(start, end);
            if rng.chance(1, 2) {
                kr = kr.rev();
            }
            let lim = match rng.below(4) {
                0 => 1,
                1 => 3,
                2 => 7,
                _ => usize::MAX,
            };
            let (want_r, want_r_done) = expected.range(table, kr, lim);
            let mut got_r = Vec::new();
            let got_r_done = ver
                .range(table, kr, lim, &mut |k, v| {
                    got_r.push((k.to_vec(), v.to_vec()));
                })
                .expect("bounded scan succeeds");
            assert_eq!(
                (got_r_done, got_r),
                (want_r_done, want_r),
                "seed {seed} ({label}): bounded range mismatch on {table:?}"
            );
        }

        // 4. Paged DiskSnapshot::scan (forward and reverse).
        let snap = DiskSnapshot::new(Arc::clone(ver));
        for reverse in [false, true] {
            let kr = if reverse {
                KeyRange::all().rev()
            } else {
                KeyRange::all()
            };
            let (want_all, _) = expected.range(table, kr, usize::MAX);
            let mut got_all = Vec::new();
            let mut after: Option<Vec<u8>> = None;
            let mut page = Page::new(3, 512);
            loop {
                let done = snap
                    .scan(table, kr, after.as_deref(), &mut page)
                    .expect("paged snapshot scan succeeds");
                for (k, v) in page.iter() {
                    got_all.push((k.to_vec(), v.to_vec()));
                }
                if done {
                    break;
                }
                after = page.last_key().map(<[u8]>::to_vec);
                assert!(after.is_some(), "incomplete page must carry last_key");
            }
            assert_eq!(
                got_all, want_all,
                "seed {seed} ({label}): paged snapshot scan mismatch (reverse={reverse}) on {table:?}"
            );
        }
    }

    // 5. Point reads via BOTH `StateVersion::get` and `DiskVersion::lookup_grouped`.
    let mut buf = Vec::new();
    for key in sample_keys {
        for table in [RECORDS, COUNTERS] {
            let want = expected.get(table, key);
            buf.clear();
            let found = ver.get(table, key, &mut buf).expect("point get succeeds");
            let got = found.then(|| buf.clone());
            assert_eq!(
                got,
                want,
                "seed {seed} ({label}): get mismatch on {table:?} key len={}",
                key.len()
            );

            let grouped = ver
                .lookup_grouped(table, key, &mut pool)
                .expect("lookup_grouped succeeds");
            assert!(
                grouped.resolved && grouped.damaged.is_empty(),
                "seed {seed} ({label}): unexpected damage in clean store: {:?}",
                grouped.damaged
            );
            assert_eq!(
                grouped.value, want,
                "seed {seed} ({label}): lookup_grouped mismatch on {table:?}"
            );
        }
    }
}

fn build_key_pool(seed: u64) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    // Dense short keys for frequent overwrites and range deletions.
    for i in 0..36u32 {
        keys.push(format!("k-{i:03}").into_bytes());
    }
    // Keys differing only in the last byte.
    for tail in [0u8, 1, 2, 3, 254, 255] {
        let mut k = b"last-byte-prefix-".to_vec();
        k.push(tail);
        keys.push(k);
    }
    // Long keys up to 1,024 bytes.
    for tag in 0..4u8 {
        let mut k = vec![b'L'; 1024];
        k[0] = b'a' + (seed as u8 % 16);
        k[1023] = tag;
        keys.push(k);
    }
    keys.sort();
    keys.dedup();
    keys
}

fn pick_value(rng: &mut Rng, step: u64) -> Vec<u8> {
    match rng.below(10) {
        0 => Vec::new(), // empty value
        1 => {
            // Oversized value larger than a 4 KiB block.
            let len = 4_200 + rng.below(1_200) as usize;
            let fill = (step as u8).wrapping_mul(31).wrapping_add(1);
            vec![fill; len]
        }
        2..=5 => {
            let len = 32 + rng.below(224) as usize;
            let mut v = vec![0u8; len];
            for (i, b) in v.iter_mut().enumerate() {
                *b = ((step as usize + i * 17) & 0xff) as u8;
            }
            v
        }
        _ => format!("v-{step}-{}", rng.next_u64()).into_bytes(),
    }
}

fn run_diff_seed(seed: u64) {
    let mut rng = Rng::new(seed ^ 0xD1FF_28F0);
    let clock = Arc::new(SimClock::new(1_000));
    let disk = SimDisk::new(seed, (*clock).clone());
    // Enable simulated crash faults on unsynced writes and directory entries.
    disk.set_faults(Faults {
        latency: (0, 0),
        crash_keep: (1, 3),
        crash_tear: (1, 2),
        crash_tear_block: (1, 2),
        crash_scramble: (1, 2),
        crash_lose_dir: (1, 3),
        ..Faults::default()
    });

    let dir = disk.dir("part");
    let dev_dir = disk.dir("dev");
    let tables = diff_tables();
    let snap_every = 10 + rng.below(8);
    let cfg = diff_config(&tables, snap_every);
    let keys = build_key_pool(seed);

    let mut store = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .expect("initial DiskStore open");
    let mut reference = RefStore::new();
    let mut pinned_snaps: Vec<(Arc<DiskVersion>, RefState)> = Vec::new();
    let mut last_sealed_lsn = Lsn::ZERO;
    let mut next_lsn = 1u64;

    for step in 0..72u64 {
        // Generate 1..=3 mixed operations in one logical record.
        let op_count = 1 + rng.below(3);
        let mut ops = Vec::with_capacity(op_count as usize);
        for _ in 0..op_count {
            let k = keys[rng.below(keys.len() as u64) as usize].clone();
            match rng.below(10) {
                0..=3 => ops.push(DiffOp::Put {
                    key: k,
                    value: pick_value(&mut rng, step),
                }),
                4 | 5 => {
                    let table = if rng.chance(3, 4) { RECORDS } else { COUNTERS };
                    ops.push(DiffOp::Delete { table, key: k });
                }
                6 => {
                    let i1 = rng.below(keys.len() as u64) as usize;
                    let i2 = rng.below(keys.len() as u64) as usize;
                    let table = if rng.chance(3, 4) { RECORDS } else { COUNTERS };
                    ops.push(DiffOp::DeleteRange {
                        table,
                        from: keys[i1].clone(),
                        to: keys[i2].clone(),
                    });
                }
                _ => {
                    let d0 = (rng.next_u64() as i64) as i128;
                    let d1 = if rng.chance(1, 5) {
                        -d0
                    } else {
                        (rng.next_u64() as i32) as i128
                    };
                    ops.push(DiffOp::Add {
                        key: k,
                        delta: [d0, d1],
                    });
                }
            }
        }

        let lsn = Lsn(next_lsn);
        next_lsn += 1;
        write_ops_to_store(&mut store, lsn, &ops);
        reference.apply_record(lsn, ops);
        let _ = store.publish();

        // Interleave partial background steps (flush/merge/checkpoint) or drain when forced.
        if store.must_wait() || rng.chance(1, 4) {
            let steps = if store.must_wait() {
                8
            } else {
                1 + rng.below(4) as usize
            };
            for _ in 0..steps {
                if !store.step().expect("step succeeds") {
                    break;
                }
            }
            let _ = store.publish();
            let sealed_pos = Lsn(store.levels().kept_seals().last().map_or(0, |s| s.position));
            if sealed_pos > last_sealed_lsn {
                last_sealed_lsn = sealed_pos;
            }
        }

        // Pin a historical snapshot periodically and keep its files pinned across compactions.
        if step % 19 == 5 && pinned_snaps.len() < 3 {
            let ver = store.disk_version();
            pinned_snaps.push((ver, reference.state.clone()));
            let mut pins = BTreeSet::<FileId>::new();
            for (v, _) in &pinned_snaps {
                v.extend_file_ids(&mut pins);
            }
            store.set_reader_pins(pins);
        }

        // Periodic full differential read check.
        if step % 15 == 14 {
            let ver = store.disk_version();
            assert_version_matches(seed, "live", &ver, &reference.state, &keys, &mut rng);
            for (i, (snap_ver, snap_ref)) in pinned_snaps.iter().enumerate() {
                assert_version_matches(
                    seed,
                    &format!("pinned-{i}"),
                    snap_ver,
                    snap_ref,
                    &keys,
                    &mut rng,
                );
            }
        }

        // Inject simulated crashes and verify recovery + WAL tail replay.
        if step == 27 || step == 53 {
            if rng.chance(1, 2) {
                store.freeze_boundary(true, reference.lsn.0.to_le_bytes().to_vec());
                if rng.chance(1, 2) {
                    drain_steps(&mut store);
                    let sealed_pos =
                        Lsn(store.levels().kept_seals().last().map_or(0, |s| s.position));
                    if sealed_pos > last_sealed_lsn {
                        last_sealed_lsn = sealed_pos;
                    }
                } else {
                    // Crash mid-checkpoint after 1 step!
                    let _ = store.step();
                }
            }

            // Release pinned snapshots across crash (process restart).
            pinned_snaps.clear();
            drop(store);
            disk.crash();

            // Reopen and verify exact recovery to a valid durable checkpoint boundary.
            store = DiskStore::open(
                dir.clone(),
                dev_dir.clone(),
                &tables,
                cfg.clone(),
                clock.clone(),
                2_000 + step,
            )
            .expect("DiskStore recovers cleanly after crash");
            let recovered = store.recovered_position();
            assert!(
                recovered >= last_sealed_lsn && recovered <= reference.lsn,
                "seed {seed}: invalid recovered position {recovered:?} (last_sealed={last_sealed_lsn:?}, cur={:?})",
                reference.lsn
            );
            let expected_at_cp = reference.state_at(recovered);
            let ver_at_cp = store.disk_version();
            assert_version_matches(
                seed,
                "post-crash-cp",
                &ver_at_cp,
                &expected_at_cp,
                &keys,
                &mut rng,
            );

            // Replay committed WAL tail after `recovered`.
            for (wal_lsn, wal_ops) in &reference.wal {
                if *wal_lsn <= recovered {
                    continue;
                }
                write_ops_to_store(&mut store, *wal_lsn, wal_ops);
                if store.must_wait() {
                    drain_steps(&mut store);
                }
            }
            let _ = store.publish();
            let ver_replayed = store.disk_version();
            assert_version_matches(
                seed,
                "post-crash-replayed",
                &ver_replayed,
                &reference.state,
                &keys,
                &mut rng,
            );
        }
    }

    // Final checkpoint, drain all merges, verify pinned snapshots & final state.
    store.freeze_boundary(true, reference.lsn.0.to_le_bytes().to_vec());
    drain_steps(&mut store);
    let _ = store.publish();
    let final_ver = store.disk_version();
    assert_version_matches(seed, "final", &final_ver, &reference.state, &keys, &mut rng);
    for (i, (snap_ver, snap_ref)) in pinned_snaps.iter().enumerate() {
        assert_version_matches(
            seed,
            &format!("final-pinned-{i}"),
            snap_ver,
            snap_ref,
            &keys,
            &mut rng,
        );
    }

    // Clean close + reopen without WAL tail must match final checkpoint exactly.
    pinned_snaps.clear();
    store.set_reader_pins(BTreeSet::new());
    drop(store);
    let reopened = DiskStore::open(dir, dev_dir, &tables, cfg, clock, 9_000)
        .expect("final clean reopen succeeds");
    assert_eq!(reopened.recovered_position(), reference.lsn);
    assert_eq!(
        reopened.recovered_small(),
        reference.lsn.0.to_le_bytes().as_slice()
    );
    let reopened_ver = reopened.disk_version();
    assert_version_matches(
        seed,
        "final-reopened",
        &reopened_ver,
        &reference.state,
        &keys,
        &mut rng,
    );
}

#[test]
fn differential_random_ops_and_crashes_against_ref_store() {
    let seeds = seed_list(0x28F0_0000, DEFAULT_SEEDS);
    let _ = run_seeds_parallel(seeds, run_diff_seed);
}

#[test]
fn differential_edge_keys_oversized_values_and_block_cutting_erases() {
    let clock = Arc::new(SimClock::new(500));
    let disk = SimDisk::new(777, (*clock).clone());
    let dir = disk.dir("edge-part");
    let dev_dir = disk.dir("edge-dev");
    let tables = diff_tables();
    let cfg = diff_config(&tables, 8);

    let mut store = DiskStore::open(
        dir.clone(),
        dev_dir.clone(),
        &tables,
        cfg.clone(),
        clock.clone(),
        500,
    )
    .expect("open edge store");
    let mut reference = RefStore::new();
    let mut lsn = 1u64;

    let mut apply = |store: &mut DiskStore, reference: &mut RefStore, ops: Vec<DiffOp>| {
        let cur = Lsn(lsn);
        lsn += 1;
        write_ops_to_store(store, cur, &ops);
        reference.apply_record(cur, ops);
        let _ = store.publish();
    };

    // Empty value, block-boundary values (4095, 4096, 4097, 9000), 1024-byte keys,
    // and keys differing only in the last byte.
    let mut long_a = vec![b'x'; 1024];
    long_a[1023] = 0;
    let mut long_b = vec![b'x'; 1024];
    long_b[1023] = 1;

    let edge_ops = vec![
        DiffOp::Put {
            key: b"a-empty".to_vec(),
            value: Vec::new(),
        },
        DiffOp::Put {
            key: b"b-4095".to_vec(),
            value: vec![0x11; 4095],
        },
        DiffOp::Put {
            key: b"b-4096".to_vec(),
            value: vec![0x22; 4096],
        },
        DiffOp::Put {
            key: b"b-4097".to_vec(),
            value: vec![0x33; 4097],
        },
        DiffOp::Put {
            key: b"b-9000".to_vec(),
            value: vec![0x44; 9000],
        },
        DiffOp::Put {
            key: long_a.clone(),
            value: b"long-zero".to_vec(),
        },
        DiffOp::Put {
            key: long_b.clone(),
            value: b"long-one".to_vec(),
        },
        DiffOp::Add {
            key: b"cnt-wrap".to_vec(),
            delta: [i128::MAX, i128::MIN],
        },
        DiffOp::Add {
            key: b"cnt-zero".to_vec(),
            delta: [42, -99],
        },
    ];
    apply(&mut store, &mut reference, edge_ops);
    store.freeze_boundary(true, reference.lsn.0.to_le_bytes().to_vec());
    drain_steps(&mut store);

    // Populate a dense span of keys across multiple 4 KiB blocks, flush, then
    // cut across the middle of the blocks with a range deletion + counter wrap.
    for i in 0..48u32 {
        let key = format!("span-{i:03}").into_bytes();
        let val = vec![(i as u8).wrapping_add(1); 256];
        apply(
            &mut store,
            &mut reference,
            vec![
                DiffOp::Put {
                    key: key.clone(),
                    value: val,
                },
                DiffOp::Add {
                    key,
                    delta: [i128::from(i) + 1, -i128::from(i)],
                },
            ],
        );
    }
    store.freeze_boundary(true, reference.lsn.0.to_le_bytes().to_vec());
    drain_steps(&mut store);

    // Range deletion cutting across flushed blocks + counter cancellation & wrap.
    apply(
        &mut store,
        &mut reference,
        vec![
            DiffOp::DeleteRange {
                table: RECORDS,
                from: b"span-010".to_vec(),
                to: b"span-037".to_vec(),
            },
            DiffOp::DeleteRange {
                table: COUNTERS,
                from: b"span-015".to_vec(),
                to: b"span-030".to_vec(),
            },
            DiffOp::Add {
                key: b"cnt-wrap".to_vec(),
                delta: [2, -2],
            },
            DiffOp::Add {
                key: b"cnt-zero".to_vec(),
                delta: [-42, 99],
            },
            // Point-delete an existing flushed counter and re-add in the same
            // memtable to exercise tombstone-to-Put conversion without folding
            // the older flushed run value.
            DiffOp::Delete {
                table: COUNTERS,
                key: b"span-009".to_vec(),
            },
            DiffOp::Add {
                key: b"span-009".to_vec(),
                delta: [5, -3],
            },
            // Re-insert a counter inside the range-deleted window after the erase.
            DiffOp::Add {
                key: b"span-020".to_vec(),
                delta: [7, 11],
            },
        ],
    );
    store.freeze_boundary(true, reference.lsn.0.to_le_bytes().to_vec());
    drain_steps(&mut store);

    let sample_keys = vec![
        b"a-empty".to_vec(),
        b"b-4095".to_vec(),
        b"b-4096".to_vec(),
        b"b-4097".to_vec(),
        b"b-9000".to_vec(),
        long_a,
        long_b,
        b"cnt-wrap".to_vec(),
        b"cnt-zero".to_vec(),
        b"span-009".to_vec(),
        b"span-010".to_vec(),
        b"span-020".to_vec(),
        b"span-036".to_vec(),
        b"span-037".to_vec(),
    ];
    let mut rng = Rng::new(999);
    assert_version_matches(
        777,
        "edge-live",
        &store.disk_version(),
        &reference.state,
        &sample_keys,
        &mut rng,
    );

    // Crash + reopen and verify byte-exact state across every edge key.
    drop(store);
    disk.crash();
    let reopened =
        DiskStore::open(dir, dev_dir, &tables, cfg, clock, 1_500).expect("reopen edge store");
    assert_eq!(reopened.recovered_position(), reference.lsn);
    assert_version_matches(
        777,
        "edge-reopened",
        &reopened.disk_version(),
        &reference.state,
        &sample_keys,
        &mut rng,
    );
}
