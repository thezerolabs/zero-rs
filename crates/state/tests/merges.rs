//! Integration tests for streaming merges, lazy levelling, logical lists, historical snapshots,
//! cross-replica determinism, counter folding, `appended` tables, parallel per-device merge
//! pools, early-piece holding, core affinity, priority counters, and id-by-place limits.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use zero_rs_state::block::Op;
use zero_rs_state::erase::{self, KeyRange};
use zero_rs_state::format::{
    BOUNDARY_MAX, FileId, FormatError, Parity, Settings, TableSettings, UPPER_LEVEL_BITS,
};
use zero_rs_state::levels::{
    FileMeta, LevelSlot, Levels, PieceKind, PlannedPiece, RunGroup, RunList,
};
use zero_rs_state::listing::{self, Piece, Seal};
use zero_rs_state::merge::{
    self, BoundReason, DeviceCounters, DeviceScheduler, DirRunSource, MergeOptions, MergePool,
    MergePoolConfig, SweepHold,
};
use zero_rs_state::rule::{self, FILE_CUT_LIMIT, MAX_PIECES_PER_BOUNDARY};
use zero_rs_state::run::{FileBlocks, Reads, Run, RunBuilder, RunSpec, RunWriter};
use zr_io::{Dir, SimClock, SimDisk, SystemClock};

const BS: usize = 4096;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next()) * u128::from(n)) >> 64) as u64
    }
}

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

fn key(table: u16, n: u64) -> Vec<u8> {
    let mut k = table.to_be_bytes().to_vec();
    k.extend_from_slice(&n.to_be_bytes());
    k
}

fn encode_lanes(vals: &[i128]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 16);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn write_flush(
    dir: &Arc<dyn Dir>,
    settings: &Settings,
    boundary: u64,
    position: u64,
    entries: &BTreeMap<Vec<u8>, (Op, Vec<u8>)>,
    ranges: &[(Vec<u8>, Vec<u8>)],
) -> Option<FileMeta> {
    if entries.is_empty() && ranges.is_empty() {
        return None;
    }
    let spec = RunSpec {
        id: FileId::new(boundary, 0, 0).unwrap(),
        level: 0,
        last_level: false,
        last: true,
        first_position: position,
        last_position: position,
        inputs: Vec::new(),
    };
    let mut b = RunBuilder::with_capacity(spec, settings, 64 * 1024);
    for (k, (op, v)) in entries {
        b.add(*op, k, v).unwrap();
    }
    for (s, e) in ranges {
        b.add_range(s, e).unwrap();
    }
    let built = b.finish().unwrap();
    let meta = FileMeta::from_built(&built, ranges.to_vec());
    let mut writer = RunWriter::new(dir.clone(), Reads::Direct);
    writer.write(&built).unwrap();
    for c in writer.finish() {
        c.outcome.unwrap();
    }
    Some(meta)
}

#[derive(Clone)]
struct LogBoundary {
    boundary: u64,
    position: u64,
    entries: BTreeMap<Vec<u8>, (Op, Vec<u8>)>,
    ranges: Vec<(Vec<u8>, Vec<u8>)>,
    is_checkpoint: bool,
}

/// Applies one boundary's active-table batch (range deletions first, then point entries since a
/// point entry is newer than any range deletion in the same run) to the reference `BTreeMap`.
fn apply_to_oracle(
    oracle: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    settings: &Settings,
    entries: &BTreeMap<Vec<u8>, (Op, Vec<u8>)>,
    ranges: &[(Vec<u8>, Vec<u8>)],
) {
    for (s, e) in ranges {
        let to_del: Vec<Vec<u8>> = oracle
            .range(s.clone()..e.clone())
            .map(|(k, _)| k.clone())
            .collect();
        for k in to_del {
            oracle.remove(&k);
        }
    }
    for (k, (op, v)) in entries {
        let tid = u16::from_be_bytes([k[0], k[1]]);
        let lanes = usize::from(settings.table(tid).unwrap().kind);
        match op {
            Op::Put => {
                oracle.insert(k.clone(), v.clone());
            }
            Op::Delete => {
                oracle.remove(k);
            }
            Op::Add => {
                let mut add = [0i128; 4];
                zr_core::counter_lanes(v, &mut add[..lanes]);
                let entry = oracle.entry(k.clone()).or_default();
                zr_core::counter_add(entry, lanes, &add[..lanes]);
            }
        }
    }
}

/// Seeded differential oracle comparing `Levels` + streaming merges + range deletions + counter
/// folding + large entries + 1,024-byte keys + empty values + restarts from seals against a
/// simple `BTreeMap` at EVERY historical reader snapshot stamp.
#[test]
fn differential_oracle_matches_reference_at_every_stamp() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 8 * 1024,
        snapshot_every: 4,
        tier_ratio: 3,
        piece_bytes: 16 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings::records(1),
            TableSettings {
                id: 2,
                bits: 0,
                kind: 0,
                appended: false,
            },
            TableSettings {
                id: 3,
                bits: 12,
                kind: 2, // 2-lane counters
                appended: false,
            },
            TableSettings {
                id: 4,
                bits: 10,
                kind: 0,
                appended: true,
            },
        ],
    };

    let disk = sim_disk(0x5EED_0001);
    let dir: Arc<dyn Dir> = disk.dir("runs");
    let mut levels = Levels::new(settings.clone()).unwrap();
    type OracleMap = BTreeMap<Vec<u8>, Vec<u8>>;
    let mut oracle = OracleMap::new();
    let mut history: Vec<(Arc<RunList>, OracleMap)> = Vec::new();
    let mut rng = Rng(0xCAFE_BABE_1234_5678);

    for b in 1..=28u64 {
        let mut entries: BTreeMap<Vec<u8>, (Op, Vec<u8>)> = BTreeMap::new();
        let mut raw_ranges: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

        // Occasional range deletions covering partial blocks or adjacent keys.
        if b % 5 == 0 {
            let t = [1u16, 2, 3][(rng.below(3)) as usize];
            let s = rng.below(40);
            let e = s + 1 + rng.below(20);
            raw_ranges.push((key(t, s), key(t, e)));
        }
        // Exercise range deletion to the end of table 2 on boundary 17.
        if b == 17 {
            raw_ranges.push((key(2, 50), 3u16.to_be_bytes().to_vec()));
        }
        let ranges = erase::coalesce(raw_ranges);

        let n_ops = 18 + rng.below(22);
        for _ in 0..n_ops {
            let t = [1u16, 2, 3, 4][rng.below(4) as usize];
            let k = if t == 1 && rng.below(25) == 0 {
                // 1,024-byte key edge case, differing in the last byte.
                let mut long = t.to_be_bytes().to_vec();
                long.resize(1023, b'x');
                long.push((rng.below(8)) as u8);
                long
            } else if t == 4 {
                key(4, b * 100 + rng.below(80))
            } else {
                key(t, rng.below(70))
            };

            if t == 3 {
                match rng.below(10) {
                    0 => {
                        entries.insert(k, (Op::Delete, Vec::new()));
                    }
                    1 => {
                        let a = (rng.next() as i64) as i128;
                        let c = -(rng.next() as i64 as i128);
                        entries.insert(k, (Op::Put, encode_lanes(&[a, c])));
                    }
                    _ => {
                        // Include wrapping extremes and zero-sum pairs.
                        let a = match rng.below(12) {
                            0 => i128::MAX,
                            1 => i128::MIN,
                            2 => 0,
                            _ => (rng.next() as i32) as i128,
                        };
                        let c = (rng.next() as i32) as i128;
                        let prev = entries.remove(&k);
                        match prev {
                            Some((Op::Put, mut buf)) => {
                                zr_core::counter_add(&mut buf, 2, &[a, c]);
                                entries.insert(k, (Op::Put, buf));
                            }
                            Some((Op::Add, mut buf)) => {
                                zr_core::counter_add(&mut buf, 2, &[a, c]);
                                entries.insert(k, (Op::Add, buf));
                            }
                            Some((Op::Delete, _)) => {
                                entries.insert(k, (Op::Put, encode_lanes(&[a, c])));
                            }
                            None => {
                                entries.insert(k, (Op::Add, encode_lanes(&[a, c])));
                            }
                        }
                    }
                }
            } else {
                match rng.below(8) {
                    0 => {
                        entries.insert(k, (Op::Delete, Vec::new()));
                    }
                    _ => {
                        let vlen = match rng.below(30) {
                            0 => 0,                                   // empty value
                            1 => BS + 512 + rng.below(2000) as usize, // large value
                            _ => 12 + rng.below(140) as usize,
                        };
                        let val: Vec<u8> = (0..vlen).map(|_| rng.next() as u8).collect();
                        entries.insert(k, (Op::Put, val));
                    }
                }
            }
        }

        // Keep ranges strictly non-touching within each table for the run builder.
        let mut clean_ranges = Vec::new();
        for (s, e) in ranges {
            if clean_ranges
                .last()
                .is_some_and(|(_, pe): &(Vec<u8>, Vec<u8>)| pe.as_slice() >= s.as_slice())
            {
                continue;
            }
            clean_ranges.push((s, e));
        }

        apply_to_oracle(&mut oracle, &settings, &entries, &clean_ranges);
        let meta = write_flush(&dir, &settings, b, b * 10, &entries, &clean_ranges);
        let flushed_bytes = meta.as_ref().map_or(0, FileMeta::logical_bytes);
        let is_cp = b % 4 == 0;
        let res = levels
            .on_flush(
                b,
                b * 10,
                meta,
                flushed_bytes,
                is_cp,
                format!("s{b}").into_bytes(),
            )
            .unwrap();
        if let Some(intent) = res.intent {
            let encoded = intent.encode().unwrap();
            assert_eq!(listing::Intent::decode(&encoded).unwrap(), intent);
        }
        for s in res.newly_sealed {
            let _ = levels.record_counted_seal(s);
        }

        // Execute a random subset of pending pieces in randomized (possibly early/held!) order.
        let steps = 1 + rng.below(4);
        for _ in 0..steps {
            let pending = levels.pending_pieces();
            if pending.is_empty() {
                break;
            }
            let pick = (rng.below(pending.len() as u64)) as usize;
            let p = &pending[pick];
            let out = merge::execute_piece(
                dir.clone(),
                p,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            let ir = levels.complete_piece(out).unwrap();
            for s in ir.newly_sealed {
                let _ = levels.record_counted_seal(s);
            }
        }

        // Pin this historical snapshot for verification after later merges & GC!
        history.push((levels.installed(), oracle.clone()));

        // Run GC respecting all retained historical reader snapshots.
        let mut pinned = BTreeSet::new();
        for (snap, _) in &history {
            pinned.extend(snap.file_ids());
        }
        let on_disk: Vec<FileId> = dir
            .list()
            .unwrap()
            .into_iter()
            .filter_map(|n| FileId::parse_file_name(&n))
            .collect();
        for dead in levels.reclaimable_files(on_disk, &pinned) {
            dir.remove(&dead.file_name()).unwrap();
        }
    }

    // Drain every remaining pending piece and check the final list AND every single historical
    // snapshot stamp against its exact `BTreeMap`!
    while !levels.pending_pieces().is_empty() {
        for p in levels.pending_pieces() {
            let out = merge::execute_piece(
                dir.clone(),
                &p,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            let ir = levels.complete_piece(out).unwrap();
            for s in ir.newly_sealed {
                let _ = levels.record_counted_seal(s);
            }
        }
    }
    assert_eq!(levels.runs_owed(), 0);
    history.push((levels.installed(), oracle.clone()));

    let src = DirRunSource::new(dir.clone(), &settings, Reads::Direct, None);
    for (idx, (snap, expected)) in history.iter().enumerate() {
        let fwd = snap.scan_forward(&src, &settings, &[], None).unwrap();
        let want_fwd: Vec<(Vec<u8>, Vec<u8>)> = expected
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(fwd, want_fwd, "forward scan mismatch at snapshot {idx}");

        let bwd = snap
            .scan_backward(&src, &settings, &key(1, 0), Some(&key(3, 50)))
            .unwrap();
        let mut want_bwd: Vec<(Vec<u8>, Vec<u8>)> = expected
            .range(key(1, 0)..key(3, 50))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        want_bwd.reverse();
        assert_eq!(bwd, want_bwd, "backward scan mismatch at snapshot {idx}");

        // Sample point lookups (both present and absent keys).
        for t in 1..=3u16 {
            for id in (0..70u64).step_by(7) {
                let k = key(t, id);
                let got = snap.get(&src, &settings, &k).unwrap();
                assert_eq!(
                    got.as_ref(),
                    expected.get(&k),
                    "point lookup mismatch at snapshot {idx} table {t} key {id}"
                );
            }
        }
    }

    // Restart from the newest counted seal and verify identical reads.
    let seal = levels.kept_seals().last().unwrap().clone();
    let mut metas = Vec::new();
    for sf in &seal.files {
        let f = dir.open(&sf.id.file_name()).unwrap();
        let blocks = FileBlocks::new(&*f, BS, Reads::Direct);
        let run = Run::open(&blocks, sf.id, sf.len, BS, settings.parity).unwrap();
        let hash = run.footer_hash(&blocks).unwrap();
        assert_eq!(hash, sf.footer_hash);
        metas.push(FileMeta::from_run(&run, &blocks, sf.level, hash).unwrap());
    }
    let reopened = Levels::from_seal(&seal, metas, &settings).unwrap();
    let got = reopened
        .installed()
        .scan_forward(&src, &settings, &[], None)
        .unwrap();
    let want: Vec<(Vec<u8>, Vec<u8>)> = oracle.into_iter().collect();
    assert_eq!(got, want);
}

/// Three replicas fed the exact same log with completely different merge scheduling orders write
/// byte-identical run files and byte-identical checkpoint seals (while intents' small parts differ).
#[test]
fn replicas_write_the_same_files_and_seals_on_three_replicas() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 8 * 1024,
        snapshot_every: 4,
        tier_ratio: 3,
        piece_bytes: 12 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings::records(1), // spread keys + range delete
            TableSettings {
                id: 2,
                bits: 0,
                kind: 0,
                appended: false,
            }, // growing keys (moved without rewrite)
            TableSettings {
                id: 3,
                bits: 16,
                kind: 1,
                appended: false,
            }, // counters
            TableSettings {
                id: 4,
                bits: 8,
                kind: 0,
                appended: true,
            }, // appended table
        ],
    };

    let mut rng = Rng(0xA1B2_C3D4);
    let mut log = Vec::new();
    for b in 1..=18u64 {
        let mut entries = BTreeMap::new();
        for i in 0..20u64 {
            entries.insert(key(1, rng.below(50)), (Op::Put, vec![(b + i) as u8; 160]));
            entries.insert(key(2, b * 100 + i), (Op::Put, vec![b as u8; 120]));
            entries.insert(
                key(3, rng.below(20)),
                (Op::Add, encode_lanes(&[(i as i128) - 5])),
            );
            entries.insert(key(4, b * 100 + i), (Op::Put, vec![(i as u8) ^ 0x33; 100]));
        }
        let ranges = if b == 11 {
            vec![(key(1, 10), key(1, 25))]
        } else {
            Vec::new()
        };
        log.push(LogBoundary {
            boundary: b,
            position: b * 100,
            entries,
            ranges,
            is_checkpoint: b % 3 == 0,
        });
    }

    #[derive(Clone, Copy)]
    enum Schedule {
        Immediate,
        RandomDelayed(u64),
        ReverseStalled,
    }

    let run_replica =
        |tag: &str, sched: Schedule| -> (SimDisk, BTreeMap<u64, Seal>, Vec<Vec<u8>>) {
            let disk = sim_disk(900);
            let dir: Arc<dyn Dir> = disk.dir("runs");
            let mut levels = Levels::new(settings.clone()).unwrap();
            let mut seals = BTreeMap::new();
            let mut intents = Vec::new();
            let mut r = Rng(match sched {
                Schedule::RandomDelayed(s) => s,
                _ => 1,
            });
            for item in &log {
                let meta = write_flush(
                    &dir,
                    &settings,
                    item.boundary,
                    item.position,
                    &item.entries,
                    &item.ranges,
                );
                let fb = meta.as_ref().map_or(0, FileMeta::logical_bytes);
                let small = format!("replica-{tag}-b-{}", item.boundary).into_bytes();
                let fr = levels
                    .on_flush(
                        item.boundary,
                        item.position,
                        meta,
                        fb,
                        item.is_checkpoint,
                        small,
                    )
                    .unwrap();
                if let Some(intent) = fr.intent {
                    intents.push(intent.encode().unwrap());
                }
                for s in fr.newly_sealed {
                    seals.insert(s.boundary, s);
                }
                match sched {
                    Schedule::Immediate => {
                        while !levels.pending_pieces().is_empty() {
                            for p in levels.pending_pieces() {
                                let out = merge::execute_piece(
                                    dir.clone(),
                                    &p,
                                    &settings,
                                    Reads::Direct,
                                    &MergeOptions::default(),
                                )
                                .unwrap();
                                for s in levels.complete_piece(out).unwrap().newly_sealed {
                                    seals.insert(s.boundary, s);
                                }
                            }
                        }
                    }
                    Schedule::RandomDelayed(_) => {
                        let k = r.below(3);
                        for _ in 0..k {
                            let pend = levels.pending_pieces();
                            if pend.is_empty() {
                                break;
                            }
                            let idx = r.below(pend.len() as u64) as usize;
                            let out = merge::execute_piece(
                                dir.clone(),
                                &pend[idx],
                                &settings,
                                Reads::Direct,
                                &MergeOptions::default(),
                            )
                            .unwrap();
                            for s in levels.complete_piece(out).unwrap().newly_sealed {
                                seals.insert(s.boundary, s);
                            }
                        }
                    }
                    Schedule::ReverseStalled => {
                        if item.boundary % 5 == 0 {
                            let mut pend = levels.pending_pieces();
                            pend.reverse();
                            for p in pend.into_iter().take(2) {
                                let out = merge::execute_piece(
                                    dir.clone(),
                                    &p,
                                    &settings,
                                    Reads::Direct,
                                    &MergeOptions::default(),
                                )
                                .unwrap();
                                for s in levels.complete_piece(out).unwrap().newly_sealed {
                                    seals.insert(s.boundary, s);
                                }
                            }
                        }
                    }
                }
            }
            // Finish all remaining work in reverse order on ReverseStalled.
            while !levels.pending_pieces().is_empty() {
                let mut pend = levels.pending_pieces();
                if matches!(sched, Schedule::ReverseStalled) {
                    pend.reverse();
                }
                for p in pend {
                    let out = merge::execute_piece(
                        dir.clone(),
                        &p,
                        &settings,
                        Reads::Direct,
                        &MergeOptions::default(),
                    )
                    .unwrap();
                    for s in levels.complete_piece(out).unwrap().newly_sealed {
                        seals.insert(s.boundary, s);
                    }
                }
            }
            (disk, seals, intents)
        };

    let (d_a, seals_a, intents_a) = run_replica("alpha", Schedule::Immediate);
    let (d_b, seals_b, intents_b) = run_replica("beta", Schedule::RandomDelayed(77));
    let (d_c, seals_c, intents_c) = run_replica("gamma", Schedule::ReverseStalled);

    // Intents differ because of replica-local small parts.
    assert_ne!(intents_a[0], intents_b[0]);
    assert_ne!(intents_b[0], intents_c[0]);

    // Every single checkpoint boundary's seal bytes and 16-byte hash match across all 3 replicas.
    assert_eq!(seals_a.len(), 6);
    assert_eq!(
        seals_a.keys().collect::<Vec<_>>(),
        seals_b.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        seals_a.keys().collect::<Vec<_>>(),
        seals_c.keys().collect::<Vec<_>>()
    );
    for (&b, sa) in &seals_a {
        let pa = sa.encode().unwrap();
        let pb = seals_b[&b].encode().unwrap();
        let pc = seals_c[&b].encode().unwrap();
        assert_eq!(pa, pb, "seal mismatch alpha vs beta at boundary {b}");
        assert_eq!(pa, pc, "seal mismatch alpha vs gamma at boundary {b}");
        assert_eq!(listing::seal_hash(&pa), listing::seal_hash(&pb));
        assert_eq!(listing::seal_hash(&pa), listing::seal_hash(&pc));
    }

    // Every `.run` file shared by any two replicas is byte-for-byte identical (parity + trailer).
    let names_a: BTreeSet<String> = d_a
        .dir("runs")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".run"))
        .collect();
    let names_b: BTreeSet<String> = d_b
        .dir("runs")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".run"))
        .collect();
    let names_c: BTreeSet<String> = d_c
        .dir("runs")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".run"))
        .collect();
    assert_eq!(names_a, names_b);
    assert_eq!(names_a, names_c);
    for name in &names_a {
        let ba = d_a.read_file("runs", name).unwrap();
        assert_eq!(ba, d_b.read_file("runs", name).unwrap(), "file {name} a!=b");
        assert_eq!(ba, d_c.read_file("runs", name).unwrap(), "file {name} a!=c");
    }
}

/// With every merge stalled, 15 (`l0_hard - 1`) flushes install immediately, readers see every
/// record, intents are written, no checkpoint seals after merges begin until the stall ends, and
/// once unstalled every seal matches a replica that never stalled.
#[test]
fn a_flushed_run_is_installed_at_once() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 8 * 1024,
        snapshot_every: 5,
        tier_ratio: 4,
        piece_bytes: 64 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let d_stall = sim_disk(10);
    let d_clean = sim_disk(10);
    let dir_s = d_stall.dir("runs");
    let dir_c = d_clean.dir("runs");
    let mut lv_s = Levels::new(settings.clone()).unwrap();
    let mut lv_c = Levels::new(settings.clone()).unwrap();
    let src_s = DirRunSource::new(dir_s.clone(), &settings, Reads::Direct, None);

    let mut seals_s = BTreeMap::new();
    let mut seals_c = BTreeMap::new();

    for b in 1..=15u64 {
        let mut entries = BTreeMap::new();
        for i in 0..10u64 {
            entries.insert(key(1, b * 10 + i), (Op::Put, vec![b as u8; 100]));
        }
        let ms = write_flush(&dir_s, &settings, b, b, &entries, &[]);
        let mc = write_flush(&dir_c, &settings, b, b, &entries, &[]);
        let fb = ms.as_ref().unwrap().logical_bytes();
        let is_cp = b % 5 == 0;

        let rs = lv_s.on_flush(b, b, ms, fb, is_cp, vec![1]).unwrap();
        if is_cp {
            assert!(rs.intent.is_some());
            assert!(
                rs.newly_sealed.is_empty(),
                "checkpoint {b} must wait while merges stall"
            );
        }
        // Readers immediately see the flushed key even though no merge ran.
        assert_eq!(
            rs.installed
                .get(&src_s, &settings, &key(1, b * 10))
                .unwrap(),
            Some(vec![b as u8; 100])
        );

        let rc = lv_c.on_flush(b, b, mc, fb, is_cp, vec![1]).unwrap();
        for s in rc.newly_sealed {
            seals_c.insert(s.boundary, s);
        }
        while !lv_c.pending_pieces().is_empty() {
            for p in lv_c.pending_pieces() {
                let out = merge::execute_piece(
                    dir_c.clone(),
                    &p,
                    &settings,
                    Reads::Direct,
                    &MergeOptions::default(),
                )
                .unwrap();
                for s in lv_c.complete_piece(out).unwrap().newly_sealed {
                    seals_c.insert(s.boundary, s);
                }
            }
        }
    }

    assert!(lv_s.runs_owed() >= 12);
    assert_eq!(lv_s.waiting_checkpoint_count(), 3);
    assert!(seals_s.is_empty());

    // Lift the stall.
    while !lv_s.pending_pieces().is_empty() {
        for p in lv_s.pending_pieces() {
            let out = merge::execute_piece(
                dir_s.clone(),
                &p,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            for s in lv_s.complete_piece(out).unwrap().newly_sealed {
                seals_s.insert(s.boundary, s);
            }
        }
    }
    assert_eq!(lv_s.runs_owed(), 0);
    assert_eq!(seals_s.len(), 3);
    for (b, sc) in &seals_c {
        assert_eq!(seals_s[b].encode().unwrap(), sc.encode().unwrap());
    }
}

/// Stopping after every piece of a multi-piece merge, every counter key reads exact sums once,
/// and `candidate_files` never consults both an input and an output for the same key.
#[test]
fn a_piece_hides_its_inputs_below_the_cursor() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 16 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 12 * 1024, // force multiple pieces per merge
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings {
            id: 1,
            bits: 10,
            kind: 1,
            appended: false,
        }],
    };
    let disk = sim_disk(22);
    let dir = disk.dir("runs");
    let mut levels = Levels::new(settings.clone()).unwrap();
    let mut expected = BTreeMap::<u64, i128>::new();

    for b in 1..=2u64 {
        let mut entries = BTreeMap::new();
        for i in 0..400u64 {
            let delta = (b * 10 + (i % 7)) as i128;
            *expected.entry(i).or_insert(0) += delta;
            entries.insert(key(1, i), (Op::Add, encode_lanes(&[delta])));
        }
        let m = write_flush(&dir, &settings, b, b, &entries, &[]).unwrap();
        let fb = m.logical_bytes();
        levels
            .on_flush(b, b, Some(m), fb, false, Vec::new())
            .unwrap();
    }

    let pieces = levels.pending_pieces();
    assert!(
        pieces.len() >= 3,
        "expected >= 3 pieces, got {}",
        pieces.len()
    );
    let src = DirRunSource::new(dir.clone(), &settings, Reads::Direct, None);

    for p in pieces {
        let out = merge::execute_piece(
            dir.clone(),
            &p,
            &settings,
            Reads::Direct,
            &MergeOptions::default(),
        )
        .unwrap();
        let ir = levels.complete_piece(out).unwrap();
        assert!(!ir.held);
        let list = ir.installed;

        // Check active merge cursor exclusivity: no key sees both input and output files.
        let mut input_ids = BTreeSet::new();
        let mut output_ids = BTreeSet::new();
        for lvl in &list.levels {
            for slot in lvl {
                if let LevelSlot::Merging(mv) = slot {
                    for g in &mv.inputs {
                        input_ids.extend(g.files.iter().map(|f| f.id));
                    }
                    output_ids.extend(mv.outputs.iter().map(|f| f.id));
                }
            }
        }
        for i in 0..400u64 {
            let k = key(1, i);
            let cands: BTreeSet<FileId> =
                list.candidate_files(&k).into_iter().map(|f| f.id).collect();
            let hits_in = cands.iter().any(|id| input_ids.contains(id));
            let hits_out = cands.iter().any(|id| output_ids.contains(id));
            assert!(
                !(hits_in && hits_out),
                "key {i} hit both inputs and outputs"
            );
            let got = list.get_counter(&src, &settings, &k).unwrap().unwrap()[0];
            assert_eq!(got, expected[&i], "counter mismatch for key {i}");
        }
    }
}

/// Counter `Add` operands (mixed with `Put`, `Delete`, and `RangeDelete`) fold to the exact same
/// sums and final bottommost entries whatever tree order merges execute in.
#[test]
fn adds_fold_to_the_same_sums_whatever_the_order_of_merges() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 64 * 1024,
        snapshot_every: 100,
        tier_ratio: 6,
        piece_bytes: 256 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings {
            id: 1,
            bits: 10,
            kind: 2,
            appended: false,
        }],
    };
    let make_runs = |dir: &Arc<dyn Dir>| -> Vec<FileMeta> {
        let mut out = Vec::new();
        for b in 1..=4u64 {
            let mut m = BTreeMap::new();
            m.insert(
                key(1, 1),
                (Op::Add, encode_lanes(&[10 * b as i128, -(b as i128)])),
            );
            m.insert(
                key(1, 2),
                if b == 2 {
                    (Op::Delete, Vec::new())
                } else {
                    (Op::Add, encode_lanes(&[100 * b as i128, 1]))
                },
            );
            m.insert(
                key(1, 3),
                if b == 3 {
                    (Op::Put, encode_lanes(&[7, 9]))
                } else {
                    (Op::Add, encode_lanes(&[5, 6]))
                },
            );
            // Key 4: add on top of same-run range deletion at boundary 3.
            m.insert(
                key(1, 4),
                (Op::Add, encode_lanes(&[b as i128, 2 * b as i128])),
            );
            let ranges = if b == 3 {
                vec![(key(1, 4), key(1, 5))]
            } else {
                Vec::new()
            };
            out.push(write_flush(dir, &settings, b, b, &m, &ranges).unwrap());
        }
        out // oldest [0] .. newest [3]
    };

    let merge_pair =
        |dir: &Arc<dyn Dir>, b: u64, newer: FileMeta, older: FileMeta, bottom: bool| {
            let p = PlannedPiece {
                id: Piece {
                    boundary: b,
                    job: 1,
                },
                estimated_bytes: newer.len + older.len,
                kind: PieceKind::Merge {
                    merge_id: b,
                    seq: 0,
                    started_boundary: b,
                    src_level: 0,
                    dst_level: if bottom { 2 } else { 1 },
                    last_level: bottom,
                    bottommost: bottom,
                    is_sweep: bottom,
                    input_runs: vec![
                        RunGroup::single(newer.clone(), None),
                        RunGroup::single(older.clone(), None),
                    ],
                    inputs: vec![older, newer],
                    erased: Vec::new(),
                    range: KeyRange::all(),
                    is_final: true,
                    appended_table: None,
                },
            };
            merge::execute_piece(
                dir.clone(),
                &p,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap()
            .written
            .pop()
            .unwrap()
        };

    let read_entries = |dir: &Arc<dyn Dir>, meta: &FileMeta| {
        let f = dir.open(&meta.id.file_name()).unwrap();
        let blocks = FileBlocks::new(&*f, BS, Reads::Direct);
        let run = Run::open(&blocks, meta.id, meta.len, BS, settings.parity).unwrap();
        run.cursor(&blocks, &[])
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>()
    };

    // Order 1: left-fold (((r3+r2)+r1)+r0).
    let d1 = sim_disk(1);
    let dir1 = d1.dir("runs");
    let r = make_runs(&dir1);
    let a = merge_pair(&dir1, 10, r[3].clone(), r[2].clone(), false);
    let b = merge_pair(&dir1, 11, a, r[1].clone(), false);
    let res1 = read_entries(&dir1, &merge_pair(&dir1, 12, b, r[0].clone(), true));

    // Order 2: right-fold (r3+(r2+(r1+r0))).
    let d2 = sim_disk(2);
    let dir2 = d2.dir("runs");
    let r = make_runs(&dir2);
    let a = merge_pair(&dir2, 10, r[1].clone(), r[0].clone(), false);
    let b = merge_pair(&dir2, 11, r[2].clone(), a, false);
    let res2 = read_entries(&dir2, &merge_pair(&dir2, 12, r[3].clone(), b, true));

    // Order 3: balanced ((r3+r2)+(r1+r0)).
    let d3 = sim_disk(3);
    let dir3 = d3.dir("runs");
    let r = make_runs(&dir3);
    let hi = merge_pair(&dir3, 10, r[3].clone(), r[2].clone(), false);
    let lo = merge_pair(&dir3, 11, r[1].clone(), r[0].clone(), false);
    let res3 = read_entries(&dir3, &merge_pair(&dir3, 12, hi, lo, true));

    assert_eq!(res1, res2);
    assert_eq!(res2, res3);
    // Expected sums:
    // key 1: (10+20+30+40, -1-2-3-4) = (100, -10)
    // key 2: reset at b=2 -> b=3 (300,1) + b=4 (400,1) = (700, 2)
    // key 3: put (7,9) at b=3 + b=4 (5,6) = (12, 15)
    // key 4: range del at b=3 kills b=1,2, then b=3 add (3,6) + b=4 add (4,8) = (7, 14)
    assert_eq!(res1[0].value, encode_lanes(&[100, -10]));
    assert_eq!(res1[1].value, encode_lanes(&[700, 2]));
    assert_eq!(res1[2].value, encode_lanes(&[12, 15]));
    assert_eq!(res1[3].value, encode_lanes(&[7, 14]));
}

/// Every file below level 0 holds entries of strictly one table; a table declared with 0 bits has
/// no filter parts; files written for levels above the last carry `bits + 6` bits a key, and
/// files written for the last level carry `bits`.
#[test]
fn files_below_the_first_level_hold_one_table() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 4 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 64 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings {
                id: 1,
                bits: 10,
                kind: 0,
                appended: false,
            },
            TableSettings {
                id: 2,
                bits: 0,
                kind: 0,
                appended: false,
            },
            TableSettings {
                id: 3,
                bits: 14,
                kind: 0,
                appended: false,
            },
        ],
    };
    let disk = sim_disk(33);
    let dir = disk.dir("runs");
    let mut levels = Levels::new(settings.clone()).unwrap();
    let mut checked_upper = 0usize;
    let mut checked_last = 0usize;

    for b in 1..=8u64 {
        let mut entries = BTreeMap::new();
        for i in 0..15u64 {
            for t in [1u16, 2, 3] {
                entries.insert(key(t, (b * 3 + i) % 30), (Op::Put, vec![b as u8; 100]));
            }
        }
        let m = write_flush(&dir, &settings, b, b, &entries, &[]).unwrap();
        let fb = m.logical_bytes();
        levels
            .on_flush(b, b, Some(m), fb, false, Vec::new())
            .unwrap();
        while !levels.pending_pieces().is_empty() {
            for p in levels.pending_pieces() {
                let out = merge::execute_piece(
                    dir.clone(),
                    &p,
                    &settings,
                    Reads::Direct,
                    &MergeOptions::default(),
                )
                .unwrap();
                for f in &out.written {
                    assert_eq!(f.tables.len(), 1, "file below L0 must hold one table");
                    let tid = f.tables[0].table;
                    let decl = settings.table(tid).unwrap().bits;
                    let fh = dir.open(&f.id.file_name()).unwrap();
                    let blocks = FileBlocks::new(&*fh, BS, Reads::Direct);
                    let run = Run::open(&blocks, f.id, f.len, BS, settings.parity).unwrap();
                    if decl == 0 {
                        assert!(run.footer().parts.is_empty());
                    } else if f.written_level == levels.last_level() {
                        checked_last += 1;
                        assert!(run.footer().parts.iter().all(|pt| pt.bits == decl));
                    } else {
                        checked_upper += 1;
                        assert!(
                            run.footer()
                                .parts
                                .iter()
                                .all(|pt| pt.bits == decl + UPPER_LEVEL_BITS)
                        );
                    }
                }
                levels.complete_piece(out).unwrap();
            }
        }
    }
    assert!(checked_upper > 0 && checked_last > 0);
}

/// Strictly growing keys move down through levels without rewriting, keeping total bytes written
/// at most 3x the logical entry bytes.
#[test]
fn growing_keys_move_down_unwritten() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 24 * 1024,
        snapshot_every: 100,
        tier_ratio: 3,
        piece_bytes: 256 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let disk = sim_disk(44);
    let dir = disk.dir("runs");
    let mut levels = Levels::new(settings.clone()).unwrap();
    let mut total_logical = 0u64;
    let mut total_merge_written = 0u64;
    let mut total_moved = 0u64;

    for b in 1..=24u64 {
        let mut entries = BTreeMap::new();
        for i in 0..120u64 {
            let k = key(1, b * 1000 + i);
            let v = vec![b as u8; 200];
            total_logical += (k.len() + v.len()) as u64;
            entries.insert(k, (Op::Put, v));
        }
        let m = write_flush(&dir, &settings, b, b, &entries, &[]).unwrap();
        let fb = m.logical_bytes();
        levels
            .on_flush(b, b, Some(m), fb, false, Vec::new())
            .unwrap();
        while !levels.pending_pieces().is_empty() {
            for p in levels.pending_pieces() {
                let out = merge::execute_piece(
                    dir.clone(),
                    &p,
                    &settings,
                    Reads::Direct,
                    &MergeOptions::default(),
                )
                .unwrap();
                total_merge_written += out.stats.bytes_written;
                total_moved += out.stats.files_moved;
                levels.complete_piece(out).unwrap();
            }
        }
    }
    assert!(
        total_moved >= 18,
        "expected growing runs to move unwritten, moved={total_moved}"
    );
    assert_eq!(
        total_merge_written, 0,
        "single-table growing runs should rewrite zero bytes"
    );
    let total_disk_bytes = disk.used();
    assert!(
        total_disk_bytes <= total_logical * 3,
        "written {total_disk_bytes} exceeded 3x logical {total_logical}"
    );
}

/// Checks lazy-levelling write amplification and point-read run count bound (`<= 3T + 1 + owed`)
/// on a store overwritten evenly across a state ~64x `table_bytes`.
#[test]
fn lazy_levelling_writes_as_derived() {
    let tb = 4096u64;
    let t = 4u8;
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: tb,
        snapshot_every: 1000,
        tier_ratio: t,
        piece_bytes: 256 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let disk = sim_disk(55);
    let dir = disk.dir("runs");
    let mut levels = Levels::new(settings.clone()).unwrap();
    let num_keys = 1240u64; // 1240 * 210 B = 260,400 B <= 64 * 4 KiB (n = 1)
    let mut b = 0u64;

    // Fill phase (62 flushes of 20 spread keys = every key once) plus 16 warm-up overwrite flushes
    // so the last level settles near full size V before measuring steady-state amplification.
    for chunk in 0..78u64 {
        b += 1;
        let mut entries = BTreeMap::new();
        for i in 0..20u64 {
            let id = (chunk + i * 62) % num_keys;
            entries.insert(key(1, id), (Op::Put, vec![1u8; 200]));
        }
        let m = write_flush(&dir, &settings, b, b, &entries, &[]).unwrap();
        let fb = m.logical_bytes();
        levels
            .on_flush(b, b, Some(m), fb, false, Vec::new())
            .unwrap();
        while !levels.pending_pieces().is_empty() {
            for p in levels.pending_pieces() {
                let out = merge::execute_piece(
                    dir.clone(),
                    &p,
                    &settings,
                    Reads::Direct,
                    &MergeOptions::default(),
                )
                .unwrap();
                levels.complete_piece(out).unwrap();
            }
        }
    }

    // Overwrite phase: 128 flushes (8 full sweep cycles) spreading keys evenly across the whole
    // key space so every last-level file participates in every sweep.
    let mut changed_logical = 0u64;
    let mut merge_logical_written = 0u64;
    let src = DirRunSource::new(dir.clone(), &settings, Reads::Direct, None);
    for round in 0..128u64 {
        b += 1;
        let mut entries = BTreeMap::new();
        for i in 0..20u64 {
            let id = (round + i * 62) % num_keys;
            let k = key(1, id);
            let v = vec![(round as u8).wrapping_add(2); 200];
            changed_logical += (k.len() + v.len()) as u64;
            entries.insert(k, (Op::Put, v));
        }
        let m = write_flush(&dir, &settings, b, b, &entries, &[]).unwrap();
        let fb = m.logical_bytes();
        levels
            .on_flush(b, b, Some(m), fb, false, Vec::new())
            .unwrap();
        while !levels.pending_pieces().is_empty() {
            for p in levels.pending_pieces() {
                let out = merge::execute_piece(
                    dir.clone(),
                    &p,
                    &settings,
                    Reads::Direct,
                    &MergeOptions::default(),
                )
                .unwrap();
                for f in &out.written {
                    merge_logical_written += f.logical_bytes();
                }
                levels.complete_piece(out).unwrap();
            }
        }
        let asked = levels
            .installed()
            .get_counted(&src, &settings, &key(1, round * 13 % num_keys))
            .unwrap()
            .runs_asked;
        let bound = 3 * usize::from(t) + 1 + levels.runs_owed() as usize;
        assert!(asked <= bound, "asked {asked} runs, bound {bound}");
    }

    // With n = 1 tiered level and T = 4, rule write amplification (logical) is
    // 1 (flush) + 1 (L1) + T (sweep = 4) = 6.0x (within 10%: 5.4..=6.6).
    let ratio = (changed_logical + merge_logical_written) as f64 / changed_logical as f64;
    assert!(
        (5.4..=6.6).contains(&ratio),
        "unexpected lazy-levelling write ratio {ratio:.2} (expected ~6.0 for T=4, n=1)"
    );
}

/// Checks `appended` tables write at most half as many merge bytes as non-`appended` tables under
/// evenly spread appends, and count merge cancellations above 1% with warnings naming the table.
#[test]
fn appended_tables_write_less_and_count_what_cancels() {
    let run_workload = |appended: bool| -> (u64, Levels, Arc<dyn Dir>, Settings) {
        let settings = Settings {
            block_size: BS as u32,
            table_bytes: 8 * 1024,
            snapshot_every: 1000,
            tier_ratio: 6,
            piece_bytes: 512 * 1024,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: vec![TableSettings {
                id: 1,
                bits: 10,
                kind: 0,
                appended,
            }],
        };
        let disk = sim_disk(77);
        let dir = disk.dir("runs");
        let mut levels = Levels::new(settings.clone()).unwrap();
        let mut rng = Rng(0x9988_7766);
        let counters = DeviceCounters::default();

        for b in 1..=144u64 {
            let mut entries = BTreeMap::new();
            for _ in 0..20u64 {
                // Spread unique keys across the key space.
                let k = key(1, rng.next());
                entries.insert(k, (Op::Put, vec![b as u8; 390]));
            }
            let m = write_flush(&dir, &settings, b, b, &entries, &[]).unwrap();
            let fb = m.logical_bytes();
            counters.add_written(m.len);
            levels
                .on_flush(b, b, Some(m), fb, false, Vec::new())
                .unwrap();
            while !levels.pending_pieces().is_empty() {
                for p in levels.pending_pieces() {
                    let opts = MergeOptions {
                        counters: Some(&counters),
                        ..MergeOptions::default()
                    };
                    let out =
                        merge::execute_piece(dir.clone(), &p, &settings, Reads::Direct, &opts)
                            .unwrap();
                    levels.complete_piece(out).unwrap();
                }
            }
        }
        (counters.bytes_written(), levels, dir, settings)
    };

    let (bytes_normal, lv_norm, dir_norm, s_norm) = run_workload(false);
    let (bytes_app, lv_app, dir_app, s_app) = run_workload(true);
    assert!(
        bytes_app * 2 <= bytes_normal,
        "appended table wrote {bytes_app} vs normal {bytes_normal} (expected <= half)"
    );
    // Purely appended table must raise zero warnings.
    assert!(lv_app.appended_warnings().is_empty());

    // Identical logical contents on both stores.
    let sn = DirRunSource::new(dir_norm, &s_norm, Reads::Direct, None);
    let sa = DirRunSource::new(dir_app, &s_app, Reads::Direct, None);
    assert_eq!(
        lv_norm
            .installed()
            .scan_forward(&sn, &s_norm, &[], None)
            .unwrap(),
        lv_app
            .installed()
            .scan_forward(&sa, &s_app, &[], None)
            .unwrap()
    );

    // Now test `appended_tables_count_what_cancels`: table 1 overwritten at ~5% warns; table 2
    // purely appended does not.
    let s2 = Settings {
        block_size: BS as u32,
        table_bytes: 4096,
        snapshot_every: 1000,
        tier_ratio: 3,
        piece_bytes: 128 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings {
                id: 1,
                bits: 10,
                kind: 0,
                appended: true,
            },
            TableSettings {
                id: 2,
                bits: 10,
                kind: 0,
                appended: true,
            },
        ],
    };
    let disk = sim_disk(78);
    let dir = disk.dir("runs");
    let mut lv = Levels::new(s2.clone()).unwrap();
    for b in 1..=6u64 {
        let mut entries = BTreeMap::new();
        for i in 0..100u64 {
            // 10 keys out of 100 repeat on every boundary (~5-8% cancellation).
            let k1 = if i < 10 {
                key(1, i)
            } else {
                key(1, b * 1000 + i)
            };
            entries.insert(k1, (Op::Put, vec![b as u8; 40]));
            entries.insert(key(2, b * 1000 + i), (Op::Put, vec![b as u8; 40]));
        }
        let m = write_flush(&dir, &s2, b, b, &entries, &[]).unwrap();
        let fb = m.logical_bytes();
        lv.on_flush(b, b, Some(m), fb, false, Vec::new()).unwrap();
        while !lv.pending_pieces().is_empty() {
            for p in lv.pending_pieces() {
                let out = merge::execute_piece(
                    dir.clone(),
                    &p,
                    &s2,
                    Reads::Direct,
                    &MergeOptions::default(),
                )
                .unwrap();
                lv.complete_piece(out).unwrap();
            }
        }
    }
    let warnings = lv.appended_warnings();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].table, 1);
    assert!(warnings[0].entries_cancelled * 100 > warnings[0].entries_read);
}

/// Tests all three id-by-place limits: 5,000 catalogue tables cut at <= 4,000, > 255 range
/// deletion cut pieces spilling cleanly to the next boundary, and boundary overflow at `2^44 - 1`.
#[test]
fn ids_by_place_at_their_limits() {
    // 1. 5,000 tables cut at <= 4,000.
    let s_big = Settings {
        tables: (1..=5_000).map(TableSettings::records).collect(),
        ..Settings::default()
    };
    let d_big = sim_disk(81);
    let dir_big = d_big.dir("runs");
    let mut e_big = BTreeMap::new();
    e_big.insert(key(1, 1), (Op::Put, b"a".to_vec()));
    e_big.insert(key(5_000, 1), (Op::Put, b"b".to_vec()));
    let f_big = write_flush(&dir_big, &s_big, 1, 1, &e_big, &[]).unwrap();
    let c1 = rule::cut_next_piece(&[&f_big], None, &s_big);
    assert!(c1.end.is_some());
    assert!(c1.estimated_files <= FILE_CUT_LIMIT);
    let c2 = rule::cut_next_piece(&[&f_big], c1.end.as_deref(), &s_big);
    assert!(c2.end.is_none());
    assert!(c2.estimated_files <= FILE_CUT_LIMIT);

    // 2. Range deletion cutting 280 existing files (> 255): 255 picked at boundary b, 25 spill to
    //    boundary b + 1 ahead of normal merges.
    let s_cut = Settings {
        block_size: BS as u32,
        table_bytes: 1024 * 1024,
        snapshot_every: 1000,
        tier_ratio: 64,
        piece_bytes: 4 * 1024 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let d_cut = sim_disk(82);
    let dir_cut = d_cut.dir("runs");
    // Build a synthetic seal holding 280 files at L1 (actually L0-like via seal at L1/L2) that
    // all straddle key 50.
    let mut sealed_files = Vec::new();
    let mut metas = Vec::new();
    for i in 1..=280u64 {
        let mut m = BTreeMap::new();
        m.insert(key(1, 1), (Op::Put, b"keep".to_vec()));
        m.insert(key(1, 50), (Op::Put, b"erase".to_vec()));
        let mut meta = write_flush(&dir_cut, &s_cut, i, i, &m, &[]).unwrap();
        meta.level = 1;
        sealed_files.push(meta.to_sealed_file());
        metas.push(meta);
    }
    let seal = Seal {
        settings: s_cut.clone(),
        boundary: 280,
        position: 280,
        files: sealed_files,
    };
    let mut lv = Levels::from_seal(&seal, metas, &s_cut).unwrap();
    let del_meta = write_flush(
        &dir_cut,
        &s_cut,
        281,
        281,
        &BTreeMap::new(),
        &[(key(1, 40), key(1, 60))],
    );
    let r281 = lv
        .on_flush(281, 281, del_meta, 64, false, Vec::new())
        .unwrap();
    assert_eq!(
        r281.newly_planned.len(),
        usize::from(MAX_PIECES_PER_BOUNDARY)
    );
    assert!(r281.newly_planned.iter().all(PlannedPiece::is_erase_cut));
    assert_eq!(lv.overflow_cut_count(), 25);

    // Complete boundary 281's 255 cuts, then flush boundary 282 to drain the remaining 25 cuts.
    for p in r281.newly_planned {
        let out = merge::execute_piece(
            dir_cut.clone(),
            &p,
            &s_cut,
            Reads::Direct,
            &MergeOptions::default(),
        )
        .unwrap();
        lv.complete_piece(out).unwrap();
    }
    let r282 = lv.on_flush(282, 282, None, 0, true, Vec::new()).unwrap();
    assert_eq!(r282.newly_planned.len(), 25);
    assert!(r282.newly_planned.iter().all(PlannedPiece::is_erase_cut));
    assert_eq!(lv.overflow_cut_count(), 0);

    // 3. Boundary limit at 2^44 - 1 refuses boundary 2^44.
    let mut lv_max = Levels::new_at_boundary(s_cut, BOUNDARY_MAX).unwrap();
    let err = lv_max
        .on_flush(BOUNDARY_MAX + 1, 1, None, 0, false, Vec::new())
        .unwrap_err();
    assert!(matches!(
        err,
        FormatError::OutOfRange {
            what: "boundary",
            ..
        }
    ));
}

/// Both cases of a piece that writes zero files: every input moved unwritten, and every entry
/// cancelled in a bottommost sweep.
#[test]
fn a_piece_that_writes_no_file() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 8 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 128 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };

    // Case 1: every input moved unwritten.
    let d1 = sim_disk(91);
    let dir1 = d1.dir("runs");
    let mut lv1 = Levels::new(settings.clone()).unwrap();
    let m1 = write_flush(
        &dir1,
        &settings,
        1,
        1,
        &BTreeMap::from([(key(1, 1), (Op::Put, b"a".to_vec()))]),
        &[],
    )
    .unwrap();
    let m2 = write_flush(
        &dir1,
        &settings,
        2,
        2,
        &BTreeMap::from([(key(1, 100), (Op::Put, b"b".to_vec()))]),
        &[],
    )
    .unwrap();
    lv1.on_flush(1, 1, Some(m1), 10, false, Vec::new()).unwrap();
    let fr = lv1.on_flush(2, 2, Some(m2), 10, true, Vec::new()).unwrap();
    assert_eq!(fr.newly_planned.len(), 1);
    let out = merge::execute_piece(
        dir1.clone(),
        &fr.newly_planned[0],
        &settings,
        Reads::Direct,
        &MergeOptions::with_adoption(),
    )
    .unwrap();
    assert!(out.written.is_empty());
    assert_eq!(out.moved.len(), 2);
    let ir = lv1.complete_piece(out).unwrap();
    assert_eq!(ir.newly_sealed.len(), 1);
    assert_eq!(ir.newly_sealed[0].files.len(), 2);

    // Case 2: every entry cancelled at bottommost.
    let d2 = sim_disk(92);
    let dir2 = d2.dir("runs");
    let f1 = write_flush(
        &dir2,
        &settings,
        1,
        1,
        &BTreeMap::from([(key(1, 5), (Op::Put, b"gone".to_vec()))]),
        &[],
    )
    .unwrap();
    let f2 = write_flush(
        &dir2,
        &settings,
        2,
        2,
        &BTreeMap::from([(key(1, 5), (Op::Delete, Vec::new()))]),
        &[],
    )
    .unwrap();
    let p = PlannedPiece {
        id: Piece {
            boundary: 3,
            job: 1,
        },
        estimated_bytes: f1.len + f2.len,
        kind: PieceKind::Merge {
            merge_id: 1,
            seq: 0,
            started_boundary: 3,
            src_level: 1,
            dst_level: 2,
            last_level: true,
            bottommost: true,
            is_sweep: true,
            input_runs: vec![
                RunGroup::single(f2.clone(), None),
                RunGroup::single(f1.clone(), None),
            ],
            inputs: vec![f1, f2],
            erased: Vec::new(),
            range: KeyRange::all(),
            is_final: true,
            appended_table: None,
        },
    };
    let out = merge::execute_piece(
        dir2.clone(),
        &p,
        &settings,
        Reads::Direct,
        &MergeOptions::with_adoption(),
    )
    .unwrap();
    assert!(out.written.is_empty());
    assert!(out.moved.is_empty());
    // Replaying again agrees (no file written, still empty).
    let replay = merge::execute_piece(
        dir2,
        &p,
        &settings,
        Reads::Direct,
        &MergeOptions::with_adoption(),
    )
    .unwrap();
    assert!(replay.written.is_empty());
}

/// Piece `j + 1` finishing before piece `j` is held aside, counters read each operand once, a
/// crash adopts the held file whole on replay, and the scheduler enforces both early-piece bounds
/// while always letting the lowest uninstalled piece start.
#[test]
fn a_piece_written_early_waits_for_the_one_below() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 16 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 12 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings {
            id: 1,
            bits: 10,
            kind: 1,
            appended: false,
        }],
    };
    let disk = sim_disk(111);
    let dir = disk.dir("runs");
    let mut levels = Levels::new(settings.clone()).unwrap();
    let mut expected = BTreeMap::<u64, i128>::new();

    for b in 1..=2u64 {
        let mut entries = BTreeMap::new();
        for i in 0..320u64 {
            let d = (b * 5 + (i % 3)) as i128;
            *expected.entry(i).or_insert(0) += d;
            entries.insert(key(1, i), (Op::Add, encode_lanes(&[d])));
        }
        let m = write_flush(&dir, &settings, b, b, &entries, &[]).unwrap();
        let fb = m.logical_bytes();
        levels
            .on_flush(b, b, Some(m), fb, b == 2, Vec::new())
            .unwrap();
    }
    let pieces = levels.pending_pieces();
    assert!(pieces.len() >= 3);

    // Finish piece 1 BEFORE piece 0.
    let out1 = merge::execute_piece(
        dir.clone(),
        &pieces[1],
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    let ir1 = levels.complete_piece(out1.clone()).unwrap();
    assert!(ir1.held, "piece 1 must wait for piece 0");
    assert!(ir1.installed_pieces.is_empty());
    assert!(levels.held_bytes() > 0);
    assert!(levels.held_pieces().contains_key(&pieces[1].id));

    // Held file must be retained by GC.
    let on_disk: Vec<FileId> = dir
        .list()
        .unwrap()
        .into_iter()
        .filter_map(|n| FileId::parse_file_name(&n))
        .collect();
    let dead = levels.reclaimable_files(on_disk, &BTreeSet::new());
    for f in &out1.written {
        assert!(
            !dead.contains(&f.id),
            "held piece file must not be reclaimed"
        );
    }

    // Counter lookups in piece 1's range still count each operand exactly once.
    let src = DirRunSource::new(dir.clone(), &settings, Reads::Direct, None);
    for i in 0..320u64 {
        let got = levels
            .installed()
            .get_counter(&src, &settings, &key(1, i))
            .unwrap()
            .unwrap()[0];
        assert_eq!(got, expected[&i]);
    }

    // Simulated crash: replay adopts piece 1's files whole without rewriting!
    disk.crash();
    let dir = disk.dir("runs");
    let adopted1 = merge::execute_piece(
        dir.clone(),
        &pieces[1],
        &settings,
        Reads::Direct,
        &MergeOptions::with_adoption(),
    )
    .unwrap();
    assert_eq!(adopted1.stats.files_adopted, out1.written.len() as u64);
    assert_eq!(adopted1.stats.bytes_written, 0);

    // Now finish piece 0: BOTH piece 0 and held piece 1 install in key order!
    let out0 = merge::execute_piece(
        dir.clone(),
        &pieces[0],
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    let ir0 = levels.complete_piece(out0).unwrap();
    assert!(!ir0.held);
    assert_eq!(ir0.installed_pieces, vec![pieces[0].id, pieces[1].id]);
    assert_eq!(levels.held_bytes(), 0);

    // Verify DeviceScheduler enforces both the window bound and held-bytes bound while always
    // allowing seq == lowest_uninstalled to start.
    let mut sched = DeviceScheduler::new(2, 1024);
    for p in &pieces {
        sched.enqueue(1, p.clone());
    }
    let (_, p0) = sched.pop_next(0).unwrap();
    assert_eq!(p0.id, pieces[0].id);
    let (_, p1) = sched.pop_next(0).unwrap();
    assert_eq!(p1.id, pieces[1].id);
    // Piece 2 is at seq = 2 >= lowest(0) + threads(2) -> blocked by window bound!
    assert!(sched.pop_next(0).is_none());

    // Even when held bytes exceed `threads * piece_bytes`, lowest uninstalled piece may start.
    let mut sched2 = DeviceScheduler::new(2, 100);
    sched2.enqueue(1, pieces[0].clone());
    sched2.enqueue(1, pieces[1].clone());
    sched2.update_partition_state(1, Some((1, Some(0))), 500);
    let (_, first) = sched2.pop_next(0).unwrap();
    assert_eq!(first.id, pieces[0].id);
    assert!(
        sched2.pop_next(0).is_none(),
        "non-lowest piece blocked past held bound"
    );
}

/// One partition alone saturates an 8-thread `MergePool` (`merge_threads = 8`,
/// `merge_threads_max = 8`) writing pieces of one merge concurrently, and produces byte-identical
/// files and checkpoint seal to a 1-thread run.
#[test]
fn one_partition_uses_every_merge_thread() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 32 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 4 * 1024, // produce >= 16 pieces across the 2 runs
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };

    let seed_inputs = |dir: &Arc<dyn Dir>| -> Levels {
        let mut lv = Levels::new(settings.clone()).unwrap();
        for b in 1..=2u64 {
            let mut entries = BTreeMap::new();
            for i in 0..320u64 {
                entries.insert(key(1, i), (Op::Put, vec![(b as u8).wrapping_mul(17); 220]));
            }
            let m = write_flush(dir, &settings, b, b, &entries, &[]).unwrap();
            let fb = m.logical_bytes();
            lv.on_flush(b, b, Some(m), fb, b == 2, Vec::new()).unwrap();
        }
        lv
    };

    // 1-thread reference run.
    let d1 = sim_disk(201);
    let dir1 = d1.dir("runs");
    let mut lv1 = seed_inputs(&dir1);
    let initial_pieces = lv1.pending_pieces().len();
    assert!(
        initial_pieces >= 12,
        "expected >= 12 parallel pieces, got {initial_pieces}"
    );
    let mut seal1 = None;
    while !lv1.pending_pieces().is_empty() {
        for p in lv1.pending_pieces() {
            let out = merge::execute_piece(
                dir1.clone(),
                &p,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            for s in lv1.complete_piece(out).unwrap().newly_sealed {
                seal1 = Some(s);
            }
        }
    }
    let seal1 = seal1.unwrap();

    // 8-thread concurrent pool run on one partition.
    let d8 = sim_disk(201);
    let dir8 = d8.dir("runs");
    let lv8 = Arc::new(Mutex::new(seed_inputs(&dir8)));
    let seal8: Arc<Mutex<Option<Seal>>> = Arc::new(Mutex::new(None));
    let pool_slot: Arc<Mutex<Option<Arc<MergePool>>>> = Arc::new(Mutex::new(None));

    // Synchronize the first wave of 8 pieces at a barrier to prove all 8 threads execute pieces
    // of the single merge simultaneously without deadlock or lock contention.
    let barrier = Arc::new(Barrier::new(8));
    let arrived = Arc::new(AtomicUsize::new(0));
    let b_clone = barrier.clone();
    let a_clone = arrived.clone();
    let executor = Arc::new(
        move |dir: Arc<dyn Dir>,
              piece: &PlannedPiece,
              s: &Settings,
              reads: Reads,
              opts: &MergeOptions<'_>| {
            if a_clone.fetch_add(1, Ordering::SeqCst) < 8 {
                b_clone.wait();
                std::thread::sleep(Duration::from_millis(80));
            }
            merge::execute_piece(dir, piece, s, reads, opts)
        },
    );

    let lv_cb = lv8.clone();
    let s_cb = seal8.clone();
    let ps_cb = pool_slot.clone();
    let on_complete = Arc::new(
        move |part, res: Result<zero_rs_state::levels::PieceOutput, _>| {
            let out = res.unwrap();
            let (lowest, held_b, next_pieces) = {
                let mut lv = lv_cb.lock().unwrap();
                let ir = lv.complete_piece(out).unwrap();
                for s in ir.newly_sealed {
                    *s_cb.lock().unwrap() = Some(s);
                }
                (
                    lv.lowest_uninstalled_seq(1),
                    lv.held_bytes(),
                    ir.newly_planned,
                )
            };
            if let Some(pool) = ps_cb.lock().unwrap().as_ref() {
                pool.update_partition_state(part, Some((1, lowest)), held_b);
                if !next_pieces.is_empty() {
                    pool.enqueue(part, next_pieces);
                }
            }
        },
    );

    let pool = Arc::new(
        MergePool::start(
            MergePoolConfig {
                threads: 8,
                bound_reason: BoundReason::Cap,
                piece_bytes: settings.piece_bytes,
                write_rate_bps: 0,
                reads: Reads::Direct,
                shared_cores: None,
                lower_priority: None,
                cache: None,
                clock: Arc::new(SystemClock::new()),
                adopt_existing: false,
                executor: Some(executor),
            },
            on_complete,
        )
        .unwrap(),
    );
    *pool_slot.lock().unwrap() = Some(pool.clone());
    pool.register_partition(1, dir8.clone(), settings.clone());
    let to_run = lv8.lock().unwrap().pending_pieces();
    pool.enqueue(1, to_run);

    assert!(pool.wait_idle(Duration::from_secs(15)), "pool timed out");
    let stats = pool.stats();
    assert_eq!(stats.peak_busy_threads, 8);
    assert!(
        stats.avg_busy_threads() >= 6.0,
        "expected >= 6 avg busy threads, got {:.2}",
        stats.avg_busy_threads()
    );
    assert!(stats.store_device_bytes_written > 0);
    assert_eq!(stats.bound_reason, BoundReason::Cap);

    // Clear self-reference cycle before dropping pool.
    *pool_slot.lock().unwrap() = None;
    drop(pool);

    let seal8 = seal8.lock().unwrap().clone().unwrap();
    assert_eq!(seal8.encode().unwrap(), seal1.encode().unwrap());
    for sf in &seal1.files {
        let name = sf.id.file_name();
        assert_eq!(
            d8.read_file("runs", &name).unwrap(),
            d1.read_file("runs", &name).unwrap(),
            "file {name} differed between 8-thread and 1-thread runs"
        );
    }
}

/// Checks core affinity confinement off cores set aside (on Linux when >= 2 cores are available),
/// and verifies refused priority lowering is counted in `merge_priority_unset` without refusing
/// startup. Also covers flush priority, `ViewHold`, `SweepHold`, and multi-partition scheduling.
#[test]
fn merge_threads_keep_off_the_cores_set_aside() {
    #[cfg(target_os = "linux")]
    {
        if let Some(allowed) = zr_io::thread::allowed_cores()
            && allowed.len() >= 2
        {
            let cores: Vec<usize> = allowed.iter().collect();
            let set_aside = cores[0];
            let mut shared = zr_io::thread::CoreSet::new();
            for &c in &cores[1..] {
                shared.insert(c);
            }
            let seen_bad = Arc::new(AtomicUsize::new(0));
            let sb = seen_bad.clone();
            let pool = MergePool::start(
                MergePoolConfig {
                    threads: 2,
                    bound_reason: BoundReason::DeviceCount,
                    piece_bytes: 64 * 1024,
                    write_rate_bps: 0,
                    reads: Reads::Direct,
                    shared_cores: Some(shared),
                    lower_priority: Some(Arc::new(move || {
                        if let Some(cur) = zr_io::thread::allowed_cores()
                            && cur.contains(set_aside)
                        {
                            sb.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(())
                    })),
                    cache: None,
                    clock: Arc::new(SystemClock::new()),
                    adopt_existing: false,
                    executor: None,
                },
                Arc::new(|_, _| {}),
            )
            .unwrap();
            assert!(pool.wait_started(Duration::from_secs(5)));
            assert_eq!(seen_bad.load(Ordering::Relaxed), 0);
            assert_eq!(pool.stats().merge_affinity_unset, 0);
            assert_eq!(pool.stats().merge_priority_unset, 0);
            pool.shutdown();
        }
    }

    // Refused priority change is counted, never fatal.
    let pool = MergePool::start(
        MergePoolConfig {
            threads: 3,
            bound_reason: BoundReason::Cap,
            piece_bytes: 64 * 1024,
            write_rate_bps: 0,
            reads: Reads::Direct,
            shared_cores: None,
            lower_priority: Some(Arc::new(|| {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            })),
            cache: None,
            clock: Arc::new(SystemClock::new()),
            adopt_existing: false,
            executor: None,
        },
        Arc::new(|_, _| {}),
    )
    .unwrap();
    assert!(pool.wait_started(Duration::from_secs(5)));
    assert_eq!(pool.stats().merge_priority_unset, 3);
    pool.shutdown();

    // Scheduler checks: flush priority, ViewHold, SweepHold, and oldest-boundary across partitions.
    let dummy_sweep = |b: u64, seq: u32, start: Option<Vec<u8>>, end: Option<Vec<u8>>| {
        let is_final = end.is_none();
        PlannedPiece {
            id: Piece {
                boundary: b,
                job: (seq + 1) as u8,
            },
            estimated_bytes: 1024,
            kind: PieceKind::Merge {
                merge_id: 1,
                seq,
                started_boundary: b,
                src_level: 1,
                dst_level: 2,
                last_level: true,
                bottommost: true,
                is_sweep: true,
                input_runs: Vec::new(),
                inputs: Vec::new(),
                erased: Vec::new(),
                range: KeyRange::new(start, end),
                is_final,
                appended_table: None,
            },
        }
    };
    let mut sched = DeviceScheduler::new(4, 4096);
    sched.enqueue(10, dummy_sweep(5, 0, None, Some(key(1, 50))));
    sched.enqueue(20, dummy_sweep(3, 0, None, Some(key(1, 50))));

    // Flush suppresses merge pieces.
    sched.begin_flush();
    assert!(sched.pop_next(0).is_none());
    sched.end_flush();

    // ViewHold suppresses merges up to 10 s, then releases automatically.
    assert!(sched.view_hold_mut().begin(0));
    assert!(sched.pop_next(5_000_000_000).is_none());
    // At 10 s hold expires; oldest boundary (partition 20, b=3) runs first!
    let (p, _) = sched.pop_next(10_000_000_000).unwrap();
    assert_eq!(p, 20);

    // SweepHold blocks partition 10's piece overlapping >= key(1, 25).
    sched.set_sweep_hold(
        10,
        SweepHold {
            hold_from: Some(key(1, 25)),
        },
    );
    assert!(sched.pop_next(10_000_000_000).is_none());
    sched.set_sweep_hold(10, SweepHold { hold_from: None });
    let (p, _) = sched.pop_next(10_000_000_000).unwrap();
    assert_eq!(p, 10);
}

/// Ensures written merge outputs (both point entries and retained range deletions) close before
/// crossing an unwritten moved file so combined `RunGroup` files stay strictly disjoint and
/// binary-searchable.
#[test]
fn written_output_splits_around_moved_file() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 64 * 1024,
        snapshot_every: 100,
        tier_ratio: 4,
        piece_bytes: 256 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let disk = sim_disk(303);
    let dir = disk.dir("runs");

    let build = |b: u64, entries: &[(u64, &[u8])], ranges: &[(u64, u64)]| {
        let mut map = BTreeMap::new();
        for &(id, val) in entries {
            map.insert(key(1, id), (Op::Put, val.to_vec()));
        }
        let rvec: Vec<(Vec<u8>, Vec<u8>)> = ranges
            .iter()
            .map(|&(s, e)| (key(1, s), key(1, e)))
            .collect();
        write_flush(&dir, &settings, b, b, &map, &rvec)
            .unwrap()
            .at_level(1)
    };

    // Run 0 overlaps left [10, 20] (with retained range [25, 30)) and right [70, 80] (with range
    // [85, 90)), leaving a clean gap containing Run 1's disjoint file [40, 50].
    let r0_left = build(1, &[(10, b"new-10"), (20, b"new-20")], &[(25, 30)]);
    let r0_right = build(2, &[(70, b"new-70"), (80, b"new-80")], &[(85, 90)]);
    let r1_left = build(3, &[(10, b"old-10")], &[]);
    let r1_mid = build(4, &[(40, b"mid-40"), (50, b"mid-50")], &[]);
    let r1_right = build(5, &[(70, b"old-70")], &[]);

    let all_inputs = vec![
        r0_left.clone(),
        r0_right.clone(),
        r1_left.clone(),
        r1_mid.clone(),
        r1_right.clone(),
    ];
    let planned = PlannedPiece {
        id: Piece {
            boundary: 6,
            job: 1,
        },
        estimated_bytes: 0,
        kind: PieceKind::Merge {
            merge_id: 1,
            seq: 0,
            started_boundary: 6,
            src_level: 1,
            dst_level: 2,
            last_level: false,
            bottommost: false,
            is_sweep: false,
            input_runs: vec![
                RunGroup::new(vec![r0_left, r0_right], None),
                RunGroup::new(vec![r1_left, r1_mid.clone(), r1_right], None),
            ],
            inputs: all_inputs,
            erased: Vec::new(),
            range: KeyRange::all(),
            is_final: true,
            appended_table: None,
        },
    };
    let out = merge::execute_piece(
        dir.clone(),
        &planned,
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    assert_eq!(out.moved.len(), 1);
    assert_eq!(out.moved[0].id, r1_mid.id);
    assert_eq!(
        out.written.len(),
        2,
        "must split written output around moved file"
    );

    let mut combined = out.written;
    combined.extend(out.moved);
    let group = RunGroup::new(combined, None);
    assert_eq!(group.files.len(), 3);
    assert_eq!(group.files[1].id, r1_mid.id);
    assert!(group.find_file(&key(1, 10)).is_some());
    assert_eq!(group.find_file(&key(1, 40)).unwrap().id, r1_mid.id);
    assert!(group.find_file(&key(1, 70)).is_some());
    assert_eq!(group.files[0].ranges, vec![(key(1, 25), key(1, 30))]);
    assert_eq!(group.files[2].ranges, vec![(key(1, 85), key(1, 90))]);

    // Also verify a subsequent merge over `group` succeeds with strictly ascending keys.
    let remerge = PlannedPiece {
        id: Piece {
            boundary: 7,
            job: 1,
        },
        estimated_bytes: 0,
        kind: PieceKind::Merge {
            merge_id: 2,
            seq: 0,
            started_boundary: 7,
            src_level: 2,
            dst_level: 2,
            last_level: true,
            bottommost: true,
            is_sweep: false,
            input_runs: vec![group.clone()],
            inputs: group.files.clone(),
            erased: Vec::new(),
            range: KeyRange::all(),
            is_final: true,
            appended_table: None,
        },
    };
    merge::execute_piece(
        dir,
        &remerge,
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
}
