//! Exhaustive single-step crash enumerator matrix for `DiskStore`.
//!
//! Drives a 6-stage workload across checkpoint 1, two non-checkpoint flushes,
//! a multi-file L0->L1 merge piece, checkpoint 2, and checkpoint 3 (which
//! writes a run file, intent, and seal, AND evicts `cp-1` plus obsolete run
//! files in a single `flush_next()`), then crashes at every mutating I/O call
//! `1..=total_steps` across sector-tear and block-tear + `crash_lose_dir` seeds.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use zero_rs_state::checkpoint::{parse_seal_file_name, read_seal};
use zero_rs_state::disk::{DiskStore, DiskStoreConfig, settings_for_tables};
use zero_rs_state::format::{Parity, Settings};
use zero_rs_state::run::Reads;
use zr_core::{KeyRange, Lsn, StateStore, StateVersion, TableId, TableSpec};
use zr_io::{Dir, Faults, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

const RECORDS: TableId = TableId(1);
const COUNTERS: TableId = TableId(2);
const GB: u64 = 1_000_000_000;

fn test_tables() -> Vec<TableSpec> {
    vec![
        TableSpec::records(RECORDS, "records").filter_bits(10),
        TableSpec::counters(COUNTERS, "counters", 2).filter_bits(10),
    ]
}

fn test_config(tables: &[TableSpec]) -> DiskStoreConfig {
    let settings = settings_for_tables(
        tables,
        Settings {
            block_size: 4096,
            table_bytes: 8 * 1024,
            snapshot_every: 2,
            tier_ratio: 2,
            piece_bytes: 32 * 1024,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    DiskStoreConfig {
        settings,
        stated_device_rate: Some(6 * GB),
        read_back_through_cache: true,
        cache_account_bytes: 64 << 20,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn key(i: u64) -> Vec<u8> {
    format!("k-{i:04}").into_bytes()
}

fn ckey(i: u64) -> Vec<u8> {
    format!("c-{i:04}").into_bytes()
}

#[derive(Clone)]
enum Op {
    Put(Vec<u8>, Vec<u8>),
    Del(Vec<u8>),
    Add(Vec<u8>, [i128; 2]),
}

#[derive(Clone, Default)]
struct Model {
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    counters: BTreeMap<Vec<u8>, [i128; 2]>,
}

impl Model {
    fn apply(&mut self, ops: &[Op]) {
        for op in ops {
            match op {
                Op::Put(k, v) => {
                    self.records.insert(k.clone(), v.clone());
                }
                Op::Del(k) => {
                    self.records.remove(k);
                }
                Op::Add(k, d) => {
                    let e = self.counters.entry(k.clone()).or_insert([0, 0]);
                    e[0] = e[0].wrapping_add(d[0]);
                    e[1] = e[1].wrapping_add(d[1]);
                }
            }
        }
    }

    fn counter_bytes(lanes: &[i128; 2]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&lanes[0].to_le_bytes());
        out.extend_from_slice(&lanes[1].to_le_bytes());
        out
    }
}

fn apply_record(store: &mut DiskStore, lsn: u64, ops: &[Op]) {
    let w = store.record(Lsn(lsn)).expect("accept ascending lsn");
    for op in ops {
        match op {
            Op::Put(k, v) => w.put(RECORDS, k, v),
            Op::Del(k) => w.delete(RECORDS, k),
            Op::Add(k, d) => w.add(COUNTERS, k, d),
        }
    }
}

#[derive(Clone)]
struct Stage {
    records: Vec<(u64, Vec<Op>)>,
    checkpoint: bool,
    drain_merges: bool,
}

type Workload = (Vec<Stage>, BTreeMap<u64, Model>, Vec<(u64, Vec<Op>)>);

fn build_workload() -> Workload {
    let mut stages = Vec::new();
    let mut lsn = 0u64;
    let mut all_records = Vec::new();
    let mut model = Model::default();
    let mut snapshots = BTreeMap::new();
    snapshots.insert(0, model.clone());

    let mut make_batch =
        |n_puts: u64, base_key: u64, tag: u8, del_first: bool, cp: bool, merge: bool| -> Stage {
            let mut recs = Vec::new();
            for i in 0..n_puts {
                lsn += 1;
                let k = key(base_key + i);
                let mut ops = vec![
                    Op::Put(k.clone(), vec![tag; 160]),
                    Op::Add(
                        ckey((base_key + i) % 8),
                        [i128::from(tag), -i128::from(i + 1)],
                    ),
                ];
                if del_first && i == 0 {
                    ops.push(Op::Del(key(0)));
                }
                model.apply(&ops);
                snapshots.insert(lsn, model.clone());
                all_records.push((lsn, ops.clone()));
                recs.push((lsn, ops));
            }
            Stage {
                records: recs,
                checkpoint: cp,
                drain_merges: merge,
            }
        };

    // Stage 1: checkpoint 1 flush.
    stages.push(make_batch(60, 0, 1, false, true, false));
    // Stage 2: non-checkpoint flush 1 (overlapping and new keys).
    stages.push(make_batch(60, 30, 2, false, false, false));
    // Stage 3: non-checkpoint flush 2.
    stages.push(make_batch(60, 60, 3, true, false, false));
    // Stage 4: multi-file L0->L1 merge piece(s).
    stages.push(Stage {
        records: Vec::new(),
        checkpoint: false,
        drain_merges: true,
    });
    // Stage 5: checkpoint 2 flush.
    stages.push(make_batch(50, 10, 4, false, true, true));
    // Stage 6: checkpoint 3 flush (writes run file, intent, seal, evicts cp-1, removes obsolete runs).
    stages.push(make_batch(50, 20, 5, false, true, false));

    (stages, snapshots, all_records)
}

struct CleanSummary {
    total_steps: u64,
    wrote_run: bool,
    wrote_intent: bool,
    counted_seal: bool,
    evicted_and_removed: bool,
}

fn drive_workload(store: &mut DiskStore, stages: &[Stage]) -> Result<CleanSummary, String> {
    let mut wrote_run = false;
    let mut wrote_intent = false;
    let mut counted_seal = false;
    let mut evicted_and_removed = false;

    for (idx, stage) in stages.iter().enumerate() {
        for (lsn, ops) in &stage.records {
            apply_record(store, *lsn, ops);
        }
        if !stage.records.is_empty() {
            store.freeze_boundary(stage.checkpoint, Vec::new());
            wrote_run = false;
            wrote_intent = false;
            counted_seal = false;
            evicted_and_removed = false;
            match store.flush_next() {
                Ok(Some(out)) => {
                    wrote_run = out.file.is_some();
                    wrote_intent = out.intent_written.is_some();
                    counted_seal = !out.seals_counted.is_empty();
                    for s in &out.seals_counted {
                        if s.evicted_boundary.is_some() && !s.removed_runs.is_empty() {
                            evicted_and_removed = true;
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => return Err(format!("flush stage {idx}: {e}")),
            }
        }
        if stage.drain_merges {
            let mut guard = 0usize;
            loop {
                match store.run_next_piece() {
                    Ok(Some(p)) => {
                        for s in &p.seals_counted {
                            if s.evicted_boundary.is_some() && !s.removed_runs.is_empty() {
                                evicted_and_removed = true;
                            }
                        }
                        guard += 1;
                        assert!(guard < 200, "unexpected merge loop");
                    }
                    Ok(None) => break,
                    Err(e) => return Err(format!("merge stage {idx}: {e}")),
                }
            }
        }
    }

    Ok(CleanSummary {
        total_steps: 0,
        wrote_run,
        wrote_intent,
        counted_seal,
        evicted_and_removed,
    })
}

fn verify_model(store: &DiskStore, expected: &Model) {
    let ver = store.checkpoint_version();
    let mut buf = Vec::new();
    // Point gets on records.
    for i in 0..140u64 {
        let k = key(i);
        buf.clear();
        let found = ver.get(RECORDS, &k, &mut buf).unwrap();
        let got = found.then(|| buf.clone());
        assert_eq!(got, expected.records.get(&k).cloned(), "record key {i}");
    }
    // Forward and reverse scans on records.
    let mut fwd = Vec::new();
    assert!(
        ver.range(RECORDS, KeyRange::all(), usize::MAX, &mut |k, v| {
            fwd.push((k.to_vec(), v.to_vec()));
        })
        .unwrap()
    );
    let exp_fwd: Vec<_> = expected
        .records
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(fwd, exp_fwd, "forward scan mismatch");

    let mut rev = Vec::new();
    assert!(
        ver.range(RECORDS, KeyRange::all().rev(), usize::MAX, &mut |k, v| rev
            .push((k.to_vec(), v.to_vec())),)
            .unwrap()
    );
    let mut exp_rev = exp_fwd.clone();
    exp_rev.reverse();
    assert_eq!(rev, exp_rev, "reverse scan mismatch");

    // 2-lane counters: point gets and bounded scan.
    for i in 0..8u64 {
        let k = ckey(i);
        let want = expected.counters.get(&k).map(Model::counter_bytes);
        buf.clear();
        let found = ver.get(COUNTERS, &k, &mut buf).unwrap();
        let got = found.then(|| buf.clone());
        assert_eq!(got, want, "counter key {i}");
    }
    let start = ckey(2);
    let end = ckey(6);
    let sub = KeyRange::between(&start, &end);
    let mut cscan = Vec::new();
    assert!(
        ver.range(COUNTERS, sub, usize::MAX, &mut |k, v| {
            cscan.push((k.to_vec(), v.to_vec()));
        })
        .unwrap()
    );
    let exp_cscan: Vec<_> = expected
        .counters
        .range(start..end)
        .map(|(k, v)| (k.clone(), Model::counter_bytes(v)))
        .collect();
    assert_eq!(cscan, exp_cscan, "counter bounded scan mismatch");
}

fn check_seals_complete(dir: &dyn Dir) {
    let entries = dir.list().unwrap();
    for name in &entries {
        if let Some(boundary) = parse_seal_file_name(name) {
            let (seal, _) = read_seal(dir, boundary, Reads::Direct)
                .unwrap_or_else(|e| panic!("readable seal {name}: {e}"));
            for sf in &seal.files {
                let run_name = sf.id.file_name();
                assert!(
                    dir.exists(&run_name).unwrap(),
                    "seal {name} references missing run file {run_name}"
                );
            }
        }
    }
}

fn run_matrix(faults: Faults, seed_base: u64, label: &str) {
    let (stages, snapshots, all_records) = build_workload();
    let tables = test_tables();
    let final_lsn = all_records.last().unwrap().0;
    let final_model = &snapshots[&final_lsn];

    // Clean pass to capture total step count and assert stage 6 performed all 4 sub-actions.
    let clean_disk = SimDisk::new(seed_base, SimClock::new(0));
    let root = clean_disk.dir("root");
    let state_raw = root.subdir("state").unwrap();
    let dev_raw = root.subdir("dev").unwrap();
    root.sync().unwrap();
    let steps = IoSteps::new();
    let state_wrapped = steps.wrap(state_raw);
    let mut clean_store = DiskStore::open(
        state_wrapped,
        dev_raw,
        &tables,
        test_config(&tables),
        Arc::new(SimClock::new(0)),
        0,
    )
    .unwrap();
    let mut summary = drive_workload(&mut clean_store, &stages).expect("clean pass must succeed");
    summary.total_steps = steps.count();
    assert!(summary.wrote_run, "{label}: stage 6 must write a run file");
    assert!(
        summary.wrote_intent,
        "{label}: stage 6 must write an intent"
    );
    assert!(
        summary.counted_seal,
        "{label}: stage 6 must write & count a seal"
    );
    assert!(
        summary.evicted_and_removed,
        "{label}: stage 6 must evict cp-1 and remove obsolete run files"
    );
    assert!(summary.total_steps > 0);
    drop(clean_store);

    let total_steps = summary.total_steps;
    let clean_trace = steps.trace();
    let first_sync = clean_trace
        .iter()
        .position(|k| *k == StepKind::DirSync)
        .map(|i| i as u64 + 1)
        .unwrap_or(u64::MAX);

    // Track the highest seal position observed after its sync completed on the clean pass.
    // Specifically verify `recovered_position >= last_counted_seal_lsn` once all steps up to
    // the clean pass have synced the state directory past stage 6.
    for crash_step in 1..=total_steps {
        let disk = SimDisk::new(seed_base + crash_step, SimClock::new(0));
        disk.set_faults(faults.clone());
        let root = disk.dir("root");
        let state_raw = root.subdir("state").unwrap();
        let dev_raw = root.subdir("dev").unwrap();
        root.sync().unwrap();

        let disk_for_crash = disk.clone();
        let steps = IoSteps::crash_at(crash_step, move || disk_for_crash.crash());
        let state_wrapped = steps.wrap(state_raw);
        let mut store = DiskStore::open(
            state_wrapped,
            dev_raw.clone(),
            &tables,
            test_config(&tables),
            Arc::new(SimClock::new(0)),
            0,
        )
        .unwrap();
        let _ = drive_workload(&mut store, &stages);
        assert!(
            steps.crashed(),
            "{label}: crash_step {crash_step} was not reached (total {total_steps})"
        );
        drop(store);

        // On-disk invariant: every live cp-*.seal must have 100% of its .run files present.
        let recovered_dir = disk.dir("root").subdir("state").unwrap();
        check_seals_complete(&*recovered_dir);

        // Reopen and verify consistency against reference model at recovered_position.
        let mut reopened = DiskStore::open(
            recovered_dir,
            dev_raw,
            &tables,
            test_config(&tables),
            Arc::new(SimClock::new(0)),
            0,
        )
        .unwrap_or_else(|e| panic!("{label}: reopen failed at step {crash_step}: {e}"));
        let rec_pos = reopened.position().0;
        if crash_step > first_sync {
            // Once a seal has been durably persisted and synced, recovery cannot drop below
            // the highest counted seal present on disk.
            let dir_now = disk.dir("root").subdir("state").unwrap();
            let mut max_seal_pos = 0u64;
            for name in dir_now.list().unwrap() {
                if let Some(boundary) = parse_seal_file_name(&name) {
                    let (seal, _) = read_seal(&*dir_now, boundary, Reads::Direct).unwrap();
                    max_seal_pos = max_seal_pos.max(seal.position);
                }
            }
            assert!(
                rec_pos >= max_seal_pos,
                "{label} step {crash_step}: recovered_position {rec_pos} < durable seal {max_seal_pos}"
            );
        }
        let model_at = snapshots.get(&rec_pos).unwrap_or_else(|| {
            panic!("{label} step {crash_step}: unexpected recovered lsn {rec_pos}")
        });
        verify_model(&reopened, model_at);

        // Replay remaining records to final agreement.
        for (lsn, ops) in &all_records {
            if *lsn > rec_pos {
                apply_record(&mut reopened, *lsn, ops);
            }
        }
        reopened.freeze_boundary(true, Vec::new());
        while reopened.flush_next().unwrap().is_some() {}
        while reopened.run_next_piece().unwrap().is_some() {}
        verify_model(&reopened, final_model);
    }
}

#[test]
fn disk_store_crash_matrix_sector_tear() {
    let faults = Faults {
        latency: (0, 0),
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_tear_block: (0, 1),
        crash_scramble: (1, 2),
        crash_lose_dir: (0, 1),
        ..Faults::default()
    };
    run_matrix(faults, 0x2400_0000, "sector-tear");
}

#[test]
fn disk_store_crash_matrix_block_tear_and_lose_dir() {
    let faults = Faults {
        latency: (0, 0),
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_tear_block: (1, 1),
        crash_scramble: (1, 2),
        crash_lose_dir: (1, 2),
        ..Faults::default()
    };
    run_matrix(faults, 0x2401_0000, "block-tear+lose-dir");
}
