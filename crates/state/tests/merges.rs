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
use zero_rs_state::listing::{self, Intent, MergeUnderWay, Piece, Seal};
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
    let mut intents_by_boundary: BTreeMap<u64, Intent> = BTreeMap::new();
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
            intents_by_boundary.insert(intent.boundary, intent);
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
            for intent in ir.newly_intents {
                let encoded = intent.encode().unwrap();
                assert_eq!(listing::Intent::decode(&encoded).unwrap(), intent);
                intents_by_boundary.insert(intent.boundary, intent);
            }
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
            for intent in ir.newly_intents {
                let encoded = intent.encode().unwrap();
                assert_eq!(listing::Intent::decode(&encoded).unwrap(), intent);
                intents_by_boundary.insert(intent.boundary, intent);
            }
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

    // Restart from the newest counted seal (and its companion intent) and verify identical reads.
    let seal = levels.kept_seals().last().unwrap().clone();
    let companion = &intents_by_boundary[&seal.boundary];
    let mut metas = Vec::new();
    for sf in &seal.files {
        let f = dir.open(&sf.id.file_name()).unwrap();
        let blocks = FileBlocks::new(&*f, BS, Reads::Direct);
        let run = Run::open(&blocks, sf.id, sf.len, BS, settings.parity).unwrap();
        let hash = run.footer_hash(&blocks).unwrap();
        assert_eq!(hash, sf.footer_hash);
        metas.push(FileMeta::from_run(&run, &blocks, sf.level, hash).unwrap());
    }
    let reopened = Levels::from_checkpoint(&seal, companion, metas.clone(), &settings).unwrap();
    let got = reopened
        .installed()
        .scan_forward(&src, &settings, &[], None)
        .unwrap();
    let want: Vec<(Vec<u8>, Vec<u8>)> = oracle.into_iter().collect();
    assert_eq!(got, want);
    if companion.merges.is_empty() {
        let reopened_plain = Levels::from_seal(&seal, metas, &settings).unwrap();
        assert_eq!(
            reopened_plain
                .installed()
                .scan_forward(&src, &settings, &[], None)
                .unwrap(),
            want
        );
    }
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
                                let ir = levels.complete_piece(out).unwrap();
                                for intent in ir.newly_intents {
                                    intents.push(intent.encode().unwrap());
                                }
                                for s in ir.newly_sealed {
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
                            let ir = levels.complete_piece(out).unwrap();
                            for intent in ir.newly_intents {
                                intents.push(intent.encode().unwrap());
                            }
                            for s in ir.newly_sealed {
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
                                let ir = levels.complete_piece(out).unwrap();
                                for intent in ir.newly_intents {
                                    intents.push(intent.encode().unwrap());
                                }
                                for s in ir.newly_sealed {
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
                    let ir = levels.complete_piece(out).unwrap();
                    for intent in ir.newly_intents {
                        intents.push(intent.encode().unwrap());
                    }
                    for s in ir.newly_sealed {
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
    let mut sched = DeviceScheduler::new(2, settings.piece_bytes);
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
        piece_bytes: 8 * 1024, // produce >= 12 two-run 8 KiB pieces across the 2 runs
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
                std::thread::sleep(Duration::from_millis(300));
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

#[allow(clippy::too_many_arguments)]
fn write_custom_run(
    dir: &Arc<dyn Dir>,
    settings: &Settings,
    id: FileId,
    level: u8,
    first_position: u64,
    last_position: u64,
    entries: &[(Vec<u8>, Op, Vec<u8>)],
    ranges: &[(Vec<u8>, Vec<u8>)],
) -> FileMeta {
    let spec = RunSpec {
        id,
        level,
        last_level: false,
        last: true,
        first_position,
        last_position,
        inputs: Vec::new(),
    };
    let mut b = RunBuilder::with_capacity(spec, settings, 64 * 1024);
    for (k, op, v) in entries {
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
    meta
}

fn open_seal_metas(dir: &Arc<dyn Dir>, seal: &Seal, settings: &Settings) -> Vec<FileMeta> {
    let mut metas = Vec::with_capacity(seal.files.len());
    for sf in &seal.files {
        let f = dir.open(&sf.id.file_name()).unwrap();
        let blocks = FileBlocks::new(&*f, BS, Reads::Direct);
        let run = Run::open(&blocks, sf.id, sf.len, BS, settings.parity).unwrap();
        let hash = run.footer_hash(&blocks).unwrap();
        assert_eq!(hash, sf.footer_hash);
        metas.push(FileMeta::from_run(&run, &blocks, sf.level, hash).unwrap());
    }
    metas
}

/// `Levels::from_seal` orders both level 0 and lower levels newest-first by log position (not raw
/// `FileId`), and `pack_runs` never places an older file above an overlapping middle file.
#[test]
fn from_seal_orders_by_log_position_and_pack_runs_preserves_chain() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 64 * 1024,
        snapshot_every: 100,
        tier_ratio: 6,
        piece_bytes: 256 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };

    // 1. L0 range-cut inversion: older flush rewritten with a higher FileId must stay below the
    //    newer flush.
    {
        let disk = sim_disk(501);
        let dir = disk.dir("runs");
        let f_old_cut = write_custom_run(
            &dir,
            &settings,
            FileId::new(3, 1, 0).unwrap(),
            0,
            1,
            1,
            &[(key(1, 10), Op::Put, b"old".to_vec())],
            &[],
        );
        let f_new = write_custom_run(
            &dir,
            &settings,
            FileId::new(2, 0, 0).unwrap(),
            0,
            2,
            2,
            &[(key(1, 10), Op::Put, b"new".to_vec())],
            &[],
        );
        let seal = Seal {
            settings: settings.clone(),
            boundary: 3,
            position: 3,
            files: vec![f_new.to_sealed_file(), f_old_cut.to_sealed_file()],
        };
        let lv = Levels::from_seal(&seal, vec![f_old_cut, f_new], &settings).unwrap();
        let src = DirRunSource::new(dir, &settings, Reads::Direct, None);
        assert_eq!(
            lv.installed().get(&src, &settings, &key(1, 10)).unwrap(),
            Some(b"new".to_vec())
        );
    }

    // 2. L1 multi-piece merge output (higher FileId, older log positions) vs unwritten moved flush
    //    (lower FileId, newer log position).
    {
        let disk = sim_disk(502);
        let dir = disk.dir("runs");
        let m_old = write_custom_run(
            &dir,
            &settings,
            FileId::new(5, 1, 0).unwrap(),
            1,
            1,
            2,
            &[(key(1, 10), Op::Put, b"older-merged".to_vec())],
            &[],
        );
        let f_moved = write_custom_run(
            &dir,
            &settings,
            FileId::new(3, 0, 0).unwrap(),
            1,
            3,
            3,
            &[(key(1, 10), Op::Put, b"newer-moved".to_vec())],
            &[],
        );
        let seal = Seal {
            settings: settings.clone(),
            boundary: 5,
            position: 5,
            files: vec![f_moved.to_sealed_file(), m_old.to_sealed_file()],
        };
        let lv = Levels::from_seal(&seal, vec![m_old, f_moved], &settings).unwrap();
        let src = DirRunSource::new(dir, &settings, Reads::Direct, None);
        assert_eq!(
            lv.installed().get(&src, &settings, &key(1, 10)).unwrap(),
            Some(b"newer-moved".to_vec())
        );
    }

    // 3. Overlapping triangle F3 [10, 20] (newest), F2 [15, 35] (mid), F1 [30, 40] (oldest):
    //    F1 is disjoint from F3 but overlaps F2, so F1 must go strictly below F2 (3 runs).
    {
        let disk = sim_disk(503);
        let dir = disk.dir("runs");
        let f1 = write_custom_run(
            &dir,
            &settings,
            FileId::new(1, 0, 0).unwrap(),
            1,
            10,
            10,
            &[
                (key(1, 30), Op::Put, b"f1-30".to_vec()),
                (key(1, 32), Op::Put, b"f1-32".to_vec()),
                (key(1, 40), Op::Put, b"f1-40".to_vec()),
            ],
            &[],
        );
        let f2 = write_custom_run(
            &dir,
            &settings,
            FileId::new(2, 0, 0).unwrap(),
            1,
            20,
            20,
            &[
                (key(1, 15), Op::Put, b"f2-15".to_vec()),
                (key(1, 18), Op::Put, b"f2-18".to_vec()),
                (key(1, 32), Op::Put, b"f2-32".to_vec()),
                (key(1, 35), Op::Put, b"f2-35".to_vec()),
            ],
            &[],
        );
        let f3 = write_custom_run(
            &dir,
            &settings,
            FileId::new(3, 0, 0).unwrap(),
            1,
            30,
            30,
            &[
                (key(1, 10), Op::Put, b"f3-10".to_vec()),
                (key(1, 18), Op::Put, b"f3-18".to_vec()),
                (key(1, 20), Op::Put, b"f3-20".to_vec()),
            ],
            &[],
        );
        let seal = Seal {
            settings: settings.clone(),
            boundary: 3,
            position: 30,
            files: vec![
                f1.to_sealed_file(),
                f2.to_sealed_file(),
                f3.to_sealed_file(),
            ],
        };
        let lv = Levels::from_seal(&seal, vec![f1, f2, f3], &settings).unwrap();
        assert_eq!(lv.installed().levels[1].len(), 3);
        let src = DirRunSource::new(dir, &settings, Reads::Direct, None);
        assert_eq!(
            lv.installed().get(&src, &settings, &key(1, 18)).unwrap(),
            Some(b"f3-18".to_vec())
        );
        assert_eq!(
            lv.installed().get(&src, &settings, &key(1, 32)).unwrap(),
            Some(b"f2-32".to_vec())
        );
        assert_eq!(
            lv.installed().get(&src, &settings, &key(1, 40)).unwrap(),
            Some(b"f1-40".to_vec())
        );
    }
}

/// Restarting from a mid-merge checkpoint via `Levels::from_checkpoint` restores the active merge
/// cursor so straddling inputs never revert puts, resurrect deletes, or double-count counter adds;
/// `Levels::from_seal` without the companion intent refuses the mid-merge seal.
#[test]
fn from_checkpoint_restores_mid_merge_cursor_and_from_seal_refuses() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 32 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 8 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings::records(1),
            TableSettings {
                id: 2,
                bits: 10,
                kind: 1,
                appended: false,
            },
            TableSettings::records(3),
        ],
    };
    let disk = sim_disk(504);
    let dir = disk.dir("runs");
    let src = DirRunSource::new(dir.clone(), &settings, Reads::Direct, None);
    let mut levels = Levels::new(settings.clone()).unwrap();

    // Flush 1 spans both sides of the first piece cut.
    let mut e1 = BTreeMap::new();
    e1.insert(key(1, 1), (Op::Put, b"old-val".to_vec()));
    e1.insert(key(1, 2), (Op::Put, b"to-delete".to_vec()));
    e1.insert(key(2, 1), (Op::Add, encode_lanes(&[10])));
    for i in 0..200u64 {
        e1.insert(key(3, i), (Op::Put, vec![b'z'; 200]));
    }
    let f1 = write_flush(&dir, &settings, 1, 10, &e1, &[]).unwrap();
    let f1_bytes = f1.logical_bytes();
    levels
        .on_flush(1, 10, Some(f1.clone()), f1_bytes, false, Vec::new())
        .unwrap();

    // Flush 2 is tiny (wholly below the first piece cut), so the 16x budget schedules only piece 0.
    let mut e2 = BTreeMap::new();
    e2.insert(key(1, 1), (Op::Put, b"new-val".to_vec()));
    e2.insert(key(1, 2), (Op::Delete, Vec::new()));
    e2.insert(key(2, 1), (Op::Add, encode_lanes(&[5])));
    let f2 = write_flush(&dir, &settings, 2, 20, &e2, &[]).unwrap();
    let f2_bytes = f2.logical_bytes();
    let r2 = levels
        .on_flush(2, 20, Some(f2), f2_bytes, true, b"mid".to_vec())
        .unwrap();
    assert_eq!(r2.newly_planned.len(), 1, "only piece 0 should fit budget");
    let intent2 = r2.intent.expect("checkpoint 2 planned immediately");
    assert_eq!(intent2.merges.len(), 1);
    assert_eq!(intent2.merges[0].inputs, vec![f1.id]);
    assert!(!intent2.merges[0].cursor.is_empty());

    let out0 = merge::execute_piece(
        dir.clone(),
        &r2.newly_planned[0],
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    let ir0 = levels.complete_piece(out0).unwrap();
    assert_eq!(ir0.newly_sealed.len(), 1);
    let seal2 = ir0.newly_sealed[0].clone();
    assert!(
        seal2.files.iter().any(|sf| sf.id == f1.id),
        "straddling input must remain in mid-merge seal"
    );

    let metas = open_seal_metas(&dir, &seal2, &settings);
    assert!(matches!(
        Levels::from_seal(&seal2, metas.clone(), &settings),
        Err(FormatError::Refused { .. })
    ));

    let mut reopened = Levels::from_checkpoint(&seal2, &intent2, metas, &settings).unwrap();
    let snap = reopened.installed();
    assert_eq!(
        snap.get(&src, &settings, &key(1, 1)).unwrap(),
        Some(b"new-val".to_vec()),
        "put must not revert to older straddling input"
    );
    assert_eq!(
        snap.get(&src, &settings, &key(1, 2)).unwrap(),
        None,
        "deleted key must not resurrect from older straddling input"
    );
    assert_eq!(
        snap.get_counter(&src, &settings, &key(2, 1)).unwrap(),
        Some([15, 0, 0, 0]),
        "counter operand must not be double-counted across merge cursor"
    );
    assert_eq!(
        snap.get(&src, &settings, &key(3, 199)).unwrap(),
        Some(vec![b'z'; 200])
    );

    let live_want = levels
        .installed()
        .scan_forward(&src, &settings, &[], None)
        .unwrap();
    assert_eq!(
        snap.scan_forward(&src, &settings, &[], None).unwrap(),
        live_want
    );

    // Continue past restart and finish the remaining merge pieces cleanly.
    let r3 = reopened
        .on_flush(3, 30, None, 1 << 20, true, b"done".to_vec())
        .unwrap();
    assert!(!r3.newly_planned.is_empty());
    let mut seal3 = r3.newly_sealed.into_iter().next();
    while !reopened.pending_pieces().is_empty() {
        for p in reopened.pending_pieces() {
            let out = merge::execute_piece(
                dir.clone(),
                &p,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            let ir = reopened.complete_piece(out).unwrap();
            if let Some(s) = ir.newly_sealed.into_iter().next() {
                seal3 = Some(s);
            }
        }
    }
    assert_eq!(
        reopened
            .installed()
            .scan_forward(&src, &settings, &[], None)
            .unwrap(),
        live_want
    );
    let seal3 = seal3.expect("final checkpoint must seal");
    let metas3 = open_seal_metas(&dir, &seal3, &settings);
    let reopened3 = Levels::from_seal(&seal3, metas3, &settings).unwrap();
    assert_eq!(
        reopened3
            .installed()
            .scan_forward(&src, &settings, &[], None)
            .unwrap(),
        live_want
    );
}

/// A range-deletion cut targeting an active merge's realized output blocks scheduling the merge's
/// remaining pieces until the cut installs, ensuring the erased output cannot slip into settled
/// runs uncut.
#[test]
fn erase_cut_on_active_merge_output_blocks_final_piece_until_cut_installs() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 32 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 8 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1), TableSettings::records(3)],
    };
    let disk = sim_disk(505);
    let dir = disk.dir("runs");
    let src = DirRunSource::new(dir.clone(), &settings, Reads::Direct, None);
    let mut levels = Levels::new(settings.clone()).unwrap();

    // `f1` starts at key(1, 10) so the later range deletion [4, 6) hits ONLY the realized output
    // `t1_out_id` (not `f1` in `remaining_inputs`).
    let mut e1 = BTreeMap::new();
    e1.insert(key(1, 10), (Op::Put, b"old-10".to_vec()));
    for i in 0..200u64 {
        e1.insert(key(3, i), (Op::Put, vec![b'y'; 200]));
    }
    let f1 = write_flush(&dir, &settings, 1, 10, &e1, &[]).unwrap();
    let f1_b = f1.logical_bytes();
    levels
        .on_flush(1, 10, Some(f1), f1_b, false, Vec::new())
        .unwrap();

    let mut e2 = BTreeMap::new();
    e2.insert(key(1, 1), (Op::Put, b"keep".to_vec()));
    e2.insert(key(1, 5), (Op::Put, b"erase-me".to_vec()));
    e2.insert(key(1, 10), (Op::Put, b"new-10".to_vec()));
    let f2 = write_flush(&dir, &settings, 2, 20, &e2, &[]).unwrap();
    let f2_b = f2.logical_bytes();
    let r2 = levels
        .on_flush(2, 20, Some(f2), f2_b, false, Vec::new())
        .unwrap();
    assert_eq!(r2.newly_planned.len(), 1);
    let out0 = merge::execute_piece(
        dir.clone(),
        &r2.newly_planned[0],
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    let t1_out_id = out0
        .written
        .iter()
        .find(|f| f.single_table() == Some(1))
        .expect("table 1 output from piece 0")
        .id;
    levels.complete_piece(out0).unwrap();

    // Flush a range deletion hitting ONLY `t1_out_id` with a huge byte budget: the active merge
    // must NOT schedule its remaining merge pieces alongside the output EraseCut.
    let del = write_flush(
        &dir,
        &settings,
        3,
        30,
        &BTreeMap::new(),
        &[(key(1, 4), key(1, 6))],
    );
    let r3 = levels
        .on_flush(3, 30, del, 1 << 20, false, Vec::new())
        .unwrap();
    assert_eq!(
        r3.newly_planned.len(),
        1,
        "only the output EraseCut may be scheduled while waiting_cuts is non-empty, got {:?}",
        r3.newly_planned
    );
    assert!(matches!(
        &r3.newly_planned[0].kind,
        PieceKind::EraseCut {
            target,
            merge_owner: Some((_, true)),
            ..
        } if target.id == t1_out_id
    ));

    for p in r3.newly_planned {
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

    // Once the cut finishes, boundary 4 completes the merge cleanly without the uncut output id.
    let r4 = levels
        .on_flush(4, 40, None, 1 << 20, false, Vec::new())
        .unwrap();
    assert!(!r4.newly_planned.is_empty());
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
    let final_snap = levels.installed();
    assert!(!final_snap.file_ids().contains(&t1_out_id));
    assert_eq!(
        final_snap.get(&src, &settings, &key(1, 1)).unwrap(),
        Some(b"keep".to_vec())
    );
    assert_eq!(final_snap.get(&src, &settings, &key(1, 5)).unwrap(), None);
}

/// Files named only by an emitted-but-uncounted seal remain in `retained_files()` even after an
/// earlier ready seal is counted and a newer boundary removes the file from `installed`.
#[test]
fn uncounted_seal_retains_superseded_files_until_counted() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 32 * 1024,
        snapshot_every: 100,
        tier_ratio: 3,
        piece_bytes: 64 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let disk = sim_disk(506);
    let dir = disk.dir("runs");
    let mut levels = Levels::new(settings.clone()).unwrap();

    // Boundaries 1..=3 trigger L0->L1 merge piece (3, 1), left stalled.
    let mut stalled = None;
    for b in 1..=3u64 {
        let mut e = BTreeMap::new();
        e.insert(key(1, b), (Op::Put, vec![b as u8; 32]));
        let m = write_flush(&dir, &settings, b, b, &e, &[]).unwrap();
        let fb = m.logical_bytes();
        let r = levels
            .on_flush(b, b, Some(m), fb, false, Vec::new())
            .unwrap();
        if let Some(p) = r.newly_planned.into_iter().next() {
            stalled = Some(p);
        }
    }
    let stalled = stalled.expect("boundary 3 should open L0 merge");

    // Checkpoints 4 and 5 both wait on (3, 1); `f5` exists only in seal 5.
    let mut e4 = BTreeMap::new();
    e4.insert(key(1, 4), (Op::Put, b"four".to_vec()));
    let f4 = write_flush(&dir, &settings, 4, 4, &e4, &[]).unwrap();
    let f4_b = f4.logical_bytes();
    assert!(
        levels
            .on_flush(4, 4, Some(f4), f4_b, true, Vec::new())
            .unwrap()
            .newly_sealed
            .is_empty()
    );

    let mut e5 = BTreeMap::new();
    e5.insert(key(1, 50), (Op::Put, b"only-in-five".to_vec()));
    let f5 = write_flush(&dir, &settings, 5, 5, &e5, &[]).unwrap();
    let f5_id = f5.id;
    let f5_b = f5.logical_bytes();
    assert!(
        levels
            .on_flush(5, 5, Some(f5), f5_b, true, Vec::new())
            .unwrap()
            .newly_sealed
            .is_empty()
    );

    // Completing (3, 1) emits [seal_4, seal_5] together and increments RunList::stamp.
    let stamp_before = levels.installed().stamp;
    let out3 = merge::execute_piece(
        dir.clone(),
        &stalled,
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    let ir = levels.complete_piece(out3).unwrap();
    assert!(levels.installed().stamp > stamp_before);
    assert_eq!(ir.newly_sealed.len(), 2);
    let seal4 = ir.newly_sealed[0].clone();
    let seal5 = ir.newly_sealed[1].clone();
    assert!(!seal4.files.iter().any(|sf| sf.id == f5_id));
    assert!(seal5.files.iter().any(|sf| sf.id == f5_id));

    // Boundary 6 drops `f5` completely from `installed`.
    let del6 = write_flush(
        &dir,
        &settings,
        6,
        6,
        &BTreeMap::new(),
        &[(key(1, 40), key(1, 60))],
    );
    levels.on_flush(6, 6, del6, 64, false, Vec::new()).unwrap();
    assert!(!levels.installed().file_ids().contains(&f5_id));

    // Counting only `seal_4` must still keep `f5` retained for uncounted `seal_5`.
    assert!(levels.record_counted_seal(seal4).is_none());
    let empty = BTreeSet::new();
    assert!(
        levels.retained_files(&empty).contains(&f5_id),
        "seal_5-only file must stay retained until seal_5 is counted"
    );
    assert!(levels.reclaimable_files([f5_id], &empty).is_empty());

    // Count `seal_5`, then two newer seals to evict `seal_5`, making `f5` reclaimable.
    assert!(levels.record_counted_seal(seal5).is_none());
    assert!(levels.retained_files(&empty).contains(&f5_id));

    for b in 7..=8u64 {
        let r = levels.on_flush(b, b, None, 0, true, Vec::new()).unwrap();
        for s in r.newly_sealed {
            let _ = levels.record_counted_seal(s);
        }
    }
    assert_eq!(levels.reclaimable_files([f5_id], &empty), vec![f5_id]);
}

/// Upgrading a coalesced overflow `PendingCut` to `Drop` removes the dropped file from the owning
/// merge's `waiting_cuts` and `input_runs` so the merge completes instead of wedging forever.
#[test]
fn coalesced_overflow_cut_upgraded_to_drop_unblocks_active_merge() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 32 * 1024,
        snapshot_every: 100,
        tier_ratio: 6,
        piece_bytes: 64 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1), TableSettings::records(2)],
    };
    let disk = sim_disk(507);
    let dir = disk.dir("runs");

    let mut sealed_files = Vec::new();
    let mut known_files = Vec::new();
    let mut metas = Vec::new();
    for i in 1..=256u64 {
        let m = write_custom_run(
            &dir,
            &settings,
            FileId::new(i, 0, 0).unwrap(),
            1,
            i,
            i,
            &[
                (key(1, 1), Op::Put, b"k".to_vec()),
                (key(1, 50), Op::Put, b"c".to_vec()),
            ],
            &[],
        );
        sealed_files.push(m.to_sealed_file());
        known_files.push(m.to_known_file());
        metas.push(m);
    }
    let f_merge = write_custom_run(
        &dir,
        &settings,
        FileId::new(257, 0, 0).unwrap(),
        2,
        257,
        257,
        &[
            (key(2, 1), Op::Put, b"lo".to_vec()),
            (key(2, 100), Op::Put, b"hi".to_vec()),
        ],
        &[],
    );
    let f_merge_id = f_merge.id;
    sealed_files.push(f_merge.to_sealed_file());
    known_files.push(f_merge.to_known_file());
    metas.push(f_merge);

    let seal = Seal {
        settings: settings.clone(),
        boundary: 257,
        position: 257,
        files: sealed_files,
    };
    let intent = Intent {
        settings: settings.clone(),
        boundary: 257,
        position: 257,
        places: vec![Vec::new(); 3],
        merges: vec![MergeUnderWay {
            inputs: vec![f_merge_id],
            cursor: key(2, 5),
        }],
        files: known_files,
        pieces: Vec::new(),
        small: Vec::new(),
    };
    let mut lv = Levels::from_checkpoint(&seal, &intent, metas, &settings).unwrap();

    // Boundary 258 cuts all 256 L1 files plus `f_merge` (at L2, so `f_merge` overflows slot 255).
    let d1 = write_flush(
        &dir,
        &settings,
        258,
        258,
        &BTreeMap::new(),
        &[(key(1, 40), key(1, 60)), (key(2, 1), key(2, 60))],
    );
    let r258 = lv.on_flush(258, 258, d1, 64, false, Vec::new()).unwrap();
    assert_eq!(
        r258.newly_planned.len(),
        usize::from(MAX_PIECES_PER_BOUNDARY)
    );
    assert_eq!(lv.overflow_cut_count(), 2);

    for p in r258.newly_planned {
        let out = merge::execute_piece(
            dir.clone(),
            &p,
            &settings,
            Reads::Direct,
            &MergeOptions::default(),
        )
        .unwrap();
        lv.complete_piece(out).unwrap();
    }

    // Boundary 259 erases [50, 200) on table 2; coalesced with [1, 60) it wholly drops `f_merge`.
    let d2 = write_flush(
        &dir,
        &settings,
        259,
        259,
        &BTreeMap::new(),
        &[(key(2, 50), key(2, 200))],
    );
    let _ = lv.on_flush(259, 259, d2, 64, false, Vec::new()).unwrap();
    assert_eq!(lv.overflow_cut_count(), 0);

    while !lv.pending_pieces().is_empty() {
        for p in lv.pending_pieces() {
            let out = merge::execute_piece(
                dir.clone(),
                &p,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            lv.complete_piece(out).unwrap();
        }
    }
    let _ = lv.on_flush(260, 260, None, 64, false, Vec::new()).unwrap();
    while !lv.pending_pieces().is_empty() {
        for p in lv.pending_pieces() {
            let out = merge::execute_piece(
                dir.clone(),
                &p,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            lv.complete_piece(out).unwrap();
        }
    }
    assert!(!lv.installed().file_ids().contains(&f_merge_id));
    assert!(
        lv.installed()
            .levels
            .iter()
            .flatten()
            .all(|s| !matches!(s, LevelSlot::Merging(_))),
        "active merge must finalize rather than wedge after overflow cut upgraded to Drop"
    );
}

/// `Levels::from_seal` counts `appended` files in last-level depth growth and shifts levels >= 1
/// down (inserting empty level 1) rather than leaving `levels[last_level]` empty.
#[test]
fn from_seal_grows_depth_including_appended_and_shifts_levels_down() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 4096,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 64 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings::records(1),
            TableSettings {
                id: 2,
                bits: 10,
                kind: 0,
                appended: true,
            },
        ],
    };
    let disk = sim_disk(508);
    let dir = disk.dir("runs");

    let f_l0 = write_custom_run(
        &dir,
        &settings,
        FileId::new(1, 0, 0).unwrap(),
        0,
        1,
        1,
        &[(key(1, 1), Op::Put, b"l0".to_vec())],
        &[],
    );
    let f_l1 = write_custom_run(
        &dir,
        &settings,
        FileId::new(2, 0, 0).unwrap(),
        1,
        2,
        2,
        &[(key(1, 2), Op::Put, b"l1".to_vec())],
        &[],
    );
    // T^3 * table_bytes = 8 * 4096 = 32,768; 200 * 210 = 42,000 > 32,768 -> depth grows to 3.
    let app_entries: Vec<(Vec<u8>, Op, Vec<u8>)> = (0..200u64)
        .map(|i| (key(2, i), Op::Put, vec![b'a'; 200]))
        .collect();
    let f_l2_app = write_custom_run(
        &dir,
        &settings,
        FileId::new(3, 0, 0).unwrap(),
        2,
        3,
        3,
        &app_entries,
        &[],
    );
    let seal = Seal {
        settings: settings.clone(),
        boundary: 3,
        position: 3,
        files: vec![
            f_l0.to_sealed_file(),
            f_l1.to_sealed_file(),
            f_l2_app.to_sealed_file(),
        ],
    };
    let mut lv =
        Levels::from_seal(&seal, vec![f_l0, f_l1.clone(), f_l2_app.clone()], &settings).unwrap();
    assert_eq!(lv.last_level(), 3);
    let snap = lv.installed();
    assert!(snap.stamp >= 2, "depth growth must advance RunList::stamp");
    assert_eq!(snap.levels[0].len(), 1);
    assert!(snap.levels[1].is_empty(), "empty level 1 must be inserted");
    match &snap.levels[2][0] {
        LevelSlot::Run(g) => {
            assert_eq!(g.files[0].id, f_l1.id);
            assert_eq!(g.files[0].level, 2);
        }
        other => panic!("expected settled L2 run, got {other:?}"),
    }
    match &snap.levels[3][0] {
        LevelSlot::Run(g) => {
            assert_eq!(g.files[0].id, f_l2_app.id);
            assert_eq!(g.files[0].level, 3);
        }
        other => panic!("expected settled L3 appended run, got {other:?}"),
    }

    // Subsequent boundary planning must not double-shift.
    lv.on_flush(4, 4, None, 0, false, Vec::new()).unwrap();
    assert_eq!(lv.last_level(), 3);
}

/// `DeviceScheduler::set_threads` keeps `bound_threads` elevated until every pre-shrink piece is
/// installed (not merely when any post-shrink piece finishes), and held-bytes gating includes
/// already-dispatched non-lowest pieces' estimated bytes.
#[test]
fn device_scheduler_shrink_waits_for_install_and_counts_inflight_non_lowest() {
    let mk_piece =
        |boundary: u64, job: u8, merge_id: u64, seq: u32, estimated_bytes: u64| PlannedPiece {
            id: Piece { boundary, job },
            estimated_bytes,
            kind: PieceKind::Merge {
                merge_id,
                seq,
                started_boundary: boundary,
                src_level: 0,
                dst_level: 1,
                last_level: false,
                bottommost: false,
                is_sweep: false,
                input_runs: Vec::new(),
                inputs: Vec::new(),
                erased: Vec::new(),
                range: KeyRange::all(),
                is_final: false,
                appended_table: None,
            },
        };

    // 1. Pre-shrink piece tracking across post-shrink finishes and early held completion.
    let mut sched = DeviceScheduler::new(4, 1024);
    let p0 = mk_piece(1, 1, 1, 0, 100);
    let p1 = mk_piece(1, 2, 1, 1, 100);
    let p2 = mk_piece(1, 3, 1, 2, 100);
    sched.enqueue(1, p0.clone());
    sched.enqueue(1, p1.clone());
    sched.enqueue(1, p2.clone());

    assert_eq!(sched.pop_next(0).unwrap().1.id, p0.id);
    assert_eq!(sched.pop_next(0).unwrap().1.id, p1.id);
    sched.set_threads(2);
    assert_eq!(sched.threads(), 2);
    assert_eq!(sched.bound_threads(), 4);

    // Pop and finish a post-shrink piece: must NOT release pre-shrink bound_threads.
    assert_eq!(sched.pop_next(0).unwrap().1.id, p2.id);
    sched.mark_finished(1, p2.id);
    assert_eq!(sched.bound_threads(), 4);

    // Finish pre-shrink p1 early (held) and p0 before install notification: still 4.
    sched.mark_finished(1, p1.id);
    assert_eq!(sched.bound_threads(), 4);
    sched.mark_finished(1, p0.id);
    assert_eq!(sched.bound_threads(), 4);

    // Installing only p0 leaves held pre-shrink p1 uninstalled: still 4.
    sched.update_partition_state(1, Some((1, Some(1))), 100);
    assert_eq!(sched.bound_threads(), 4);

    // Installing through p2 (including pre-shrink p1) drops bound_threads to 2.
    sched.update_partition_state(1, Some((1, Some(3))), 0);
    assert_eq!(sched.bound_threads(), 2);

    // 2. Held-bytes limit accounts for already-dispatched non-lowest pieces.
    let mut s2 = DeviceScheduler::new(4, 100); // held_bytes_limit = 400
    for (part, non_lowest_est) in [(1u64, 200u64), (2, 200), (3, 100)] {
        s2.enqueue(part, mk_piece(1, 1, 1, 0, 100));
        s2.enqueue(part, mk_piece(1, 2, 1, 1, non_lowest_est));
    }
    // Pop all three lowest pieces (seq 0): none count as non-lowest held bytes.
    for _ in 0..3 {
        assert_eq!(s2.pop_next(0).unwrap().1.merge_seq(), Some((1, 0)));
    }
    assert_eq!(s2.inflight_non_lowest_bytes(), 0);
    assert_eq!(s2.pop_next(0).unwrap().0, 1);
    assert_eq!(s2.inflight_non_lowest_bytes(), 200);
    assert_eq!(s2.pop_next(0).unwrap().0, 2);
    assert_eq!(s2.inflight_non_lowest_bytes(), 400);
    // Partition 3's seq 1 (est 100) would push committed bytes to 500 > 400 -> blocked.
    assert!(s2.pop_next(0).is_none());
}

/// `MergePool` notifies `wait_idle` when dequeuing pieces for an unregistered partition and wakes
/// sleeping paced workers immediately on shutdown.
#[test]
fn merge_pool_wakes_on_shutdown_and_notifies_idle_for_unregistered() {
    let mk_dummy = |job: u8, seq: u32| PlannedPiece {
        id: Piece { boundary: 1, job },
        estimated_bytes: 0,
        kind: PieceKind::Merge {
            merge_id: 1,
            seq,
            started_boundary: 1,
            src_level: 0,
            dst_level: 1,
            last_level: false,
            bottommost: false,
            is_sweep: false,
            input_runs: Vec::new(),
            inputs: Vec::new(),
            erased: Vec::new(),
            range: KeyRange::all(),
            is_final: seq == 2,
            appended_table: None,
        },
    };

    // 1. Unregistered partition pieces discard cleanly and signal `wait_idle`.
    let pool = MergePool::start(
        MergePoolConfig {
            threads: 2,
            bound_reason: BoundReason::None,
            piece_bytes: 4096,
            write_rate_bps: 0,
            reads: Reads::ThroughCache,
            shared_cores: None,
            lower_priority: None,
            cache: None,
            clock: Arc::new(SystemClock::new()),
            adopt_existing: false,
            executor: None,
        },
        Arc::new(|_, _| {}),
    )
    .unwrap();
    assert!(pool.wait_started(Duration::from_secs(2)));
    pool.enqueue(999, [mk_dummy(1, 0), mk_dummy(2, 1), mk_dummy(3, 2)]);
    assert!(
        pool.wait_idle(Duration::from_secs(2)),
        "wait_idle must wake when unregistered partition pieces are discarded"
    );
    pool.shutdown();

    // 2. Worker sleeping inside pool-supplied `pace_sleep` wakes immediately on shutdown (even for
    //    `Duration::MAX` without panicking on `Instant` overflow).
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 16 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 64 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let disk = sim_disk(509);
    let dir = disk.dir("runs");
    let entered = Arc::new(Barrier::new(2));
    let entered_w = entered.clone();
    let executor = Arc::new(
        move |_dir: Arc<dyn Dir>,
              piece: &PlannedPiece,
              _s: &Settings,
              _reads: Reads,
              opts: &MergeOptions<'_>| {
            entered_w.wait();
            let sleep_fn = opts
                .sleep
                .expect("MergePool must inject interruptible sleep");
            sleep_fn(Duration::from_secs(3600));
            sleep_fn(Duration::MAX);
            Ok(zero_rs_state::levels::PieceOutput {
                piece: piece.id,
                written: Vec::new(),
                moved: Vec::new(),
                stats: zero_rs_state::levels::PieceStats::default(),
            })
        },
    );
    let pool2 = MergePool::start(
        MergePoolConfig {
            threads: 1,
            bound_reason: BoundReason::None,
            piece_bytes: 4096,
            write_rate_bps: 1,
            reads: Reads::ThroughCache,
            shared_cores: None,
            lower_priority: None,
            cache: None,
            clock: Arc::new(SystemClock::new()),
            adopt_existing: false,
            executor: Some(executor),
        },
        Arc::new(|_, _| {}),
    )
    .unwrap();
    pool2.register_partition(1, dir, settings);
    pool2.enqueue(1, [mk_dummy(1, 0)]);
    entered.wait();
    let t0 = std::time::Instant::now();
    pool2.shutdown();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "shutdown must interrupt paced wait promptly, took {:?}",
        t0.elapsed()
    );
}

/// Direct `execute_piece` calls with `dst_level == 0` split cleanly around moved files and
/// cross-table touching range deletions, and honor `MergeOptions::drop_tombstones` when deciding
/// whether a file may move without rewriting.
#[test]
fn execute_merge_piece_dst0_moved_touching_ranges_and_drop_override() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 64 * 1024,
        snapshot_every: 100,
        tier_ratio: 4,
        piece_bytes: 256 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1), TableSettings::records(2)],
    };
    let disk = sim_disk(510);
    let dir = disk.dir("runs");
    let t2 = 2u16.to_be_bytes().to_vec();

    // 1. dst_level == 0 with moved file + preceding range + cross-table touching ranges.
    let r0_left = write_custom_run(
        &dir,
        &settings,
        FileId::new(1, 0, 0).unwrap(),
        0,
        10,
        10,
        &[(key(1, 10), Op::Put, b"new-10".to_vec())],
        &[(key(1, 25), key(1, 30))],
    );
    let r0_right = write_custom_run(
        &dir,
        &settings,
        FileId::new(2, 0, 0).unwrap(),
        0,
        10,
        10,
        &[(key(1, 70), Op::Put, b"new-70".to_vec())],
        &[(key(1, 80), t2.clone())],
    );
    let r0_t2 = write_custom_run(
        &dir,
        &settings,
        FileId::new(3, 0, 0).unwrap(),
        0,
        10,
        10,
        &[(key(2, 20), Op::Put, b"new-t2".to_vec())],
        &[(t2.clone(), key(2, 10))],
    );
    let r1_left = write_custom_run(
        &dir,
        &settings,
        FileId::new(4, 0, 0).unwrap(),
        0,
        5,
        5,
        &[(key(1, 10), Op::Put, b"old-10".to_vec())],
        &[],
    );
    let r1_mid = write_custom_run(
        &dir,
        &settings,
        FileId::new(5, 0, 0).unwrap(),
        0,
        5,
        5,
        &[
            (key(1, 40), Op::Put, b"mid-40".to_vec()),
            (key(1, 50), Op::Put, b"mid-50".to_vec()),
        ],
        &[],
    );
    let r1_right = write_custom_run(
        &dir,
        &settings,
        FileId::new(6, 0, 0).unwrap(),
        0,
        5,
        5,
        &[(key(1, 70), Op::Put, b"old-70".to_vec())],
        &[],
    );
    let r1_t2 = write_custom_run(
        &dir,
        &settings,
        FileId::new(7, 0, 0).unwrap(),
        0,
        5,
        5,
        &[(key(2, 20), Op::Put, b"old-t2".to_vec())],
        &[],
    );
    let piece = PlannedPiece {
        id: Piece {
            boundary: 7,
            job: 1,
        },
        estimated_bytes: 0,
        kind: PieceKind::Merge {
            merge_id: 1,
            seq: 0,
            started_boundary: 7,
            src_level: 0,
            dst_level: 0,
            last_level: false,
            bottommost: false,
            is_sweep: false,
            input_runs: vec![
                RunGroup::new(vec![r0_left.clone(), r0_right.clone(), r0_t2.clone()], None),
                RunGroup::new(
                    vec![
                        r1_left.clone(),
                        r1_mid.clone(),
                        r1_right.clone(),
                        r1_t2.clone(),
                    ],
                    None,
                ),
            ],
            inputs: vec![
                r0_left,
                r0_right,
                r0_t2,
                r1_left,
                r1_mid.clone(),
                r1_right,
                r1_t2,
            ],
            erased: Vec::new(),
            range: KeyRange::all(),
            is_final: true,
            appended_table: None,
        },
    };
    let out = merge::execute_piece(
        dir.clone(),
        &piece,
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    assert_eq!(out.moved.len(), 1);
    assert_eq!(out.moved[0].id, r1_mid.id);
    assert!(out.written.len() >= 3);
    let mut combined = out.written;
    combined.extend(out.moved);
    let group = RunGroup::new(combined, None);
    assert_eq!(group.find_file(&key(1, 40)).unwrap().id, r1_mid.id);
    assert!(group.find_file(&key(1, 27)).is_some());
    assert!(group.find_file(&t2).is_some());

    // 2. `opts.drop_tombstones` override governs move-without-rewrite eligibility.
    let f_del = write_custom_run(
        &dir,
        &settings,
        FileId::new(8, 0, 0).unwrap(),
        1,
        8,
        8,
        &[
            (key(1, 1), Op::Put, b"live".to_vec()),
            (key(1, 2), Op::Delete, Vec::new()),
        ],
        &[],
    );
    let mk_drop_piece = |boundary: u64, bottommost: bool| PlannedPiece {
        id: Piece { boundary, job: 1 },
        estimated_bytes: f_del.len,
        kind: PieceKind::Merge {
            merge_id: boundary,
            seq: 0,
            started_boundary: boundary,
            src_level: 1,
            dst_level: 2,
            last_level: true,
            bottommost,
            is_sweep: false,
            input_runs: vec![RunGroup::single(f_del.clone(), None)],
            inputs: vec![f_del.clone()],
            erased: Vec::new(),
            range: KeyRange::all(),
            is_final: true,
            appended_table: None,
        },
    };
    let force_drop = MergeOptions {
        drop_tombstones: Some(true),
        ..MergeOptions::default()
    };
    let out_drop = merge::execute_piece(
        dir.clone(),
        &mk_drop_piece(9, false),
        &settings,
        Reads::Direct,
        &force_drop,
    )
    .unwrap();
    assert!(
        out_drop.moved.is_empty(),
        "file with tombstone must not move when drop_tombstones = Some(true)"
    );
    assert_eq!(out_drop.written.len(), 1);
    assert_eq!(out_drop.written[0].counts.deletes, 0);

    let force_keep = MergeOptions {
        drop_tombstones: Some(false),
        ..MergeOptions::default()
    };
    let out_keep = merge::execute_piece(
        dir,
        &mk_drop_piece(10, true),
        &settings,
        Reads::Direct,
        &force_keep,
    )
    .unwrap();
    assert_eq!(out_keep.moved.len(), 1);
    assert_eq!(out_keep.moved[0].id, f_del.id);
    assert!(out_keep.written.is_empty());
}

/// When causal planning pauses at a checkpoint boundary, `on_flush` returns `intent: None`,
/// `build_intent` refuses the unplanned boundary, and `complete_piece` emits the exact post-plan
/// `Intent` in `newly_intents` once unblocked.
#[test]
fn on_flush_defers_intent_while_causal_planning_paused() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 32 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 64 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let disk = sim_disk(511);
    let dir = disk.dir("runs");
    let mut levels = Levels::new(settings.clone()).unwrap();

    let mut e1 = BTreeMap::new();
    e1.insert(key(1, 10), (Op::Put, b"a".to_vec()));
    let f1 = write_flush(&dir, &settings, 1, 1, &e1, &[]).unwrap();
    let f1_b = f1.logical_bytes();
    levels
        .on_flush(1, 1, Some(f1), f1_b, false, Vec::new())
        .unwrap();

    let mut e2 = BTreeMap::new();
    e2.insert(key(1, 20), (Op::Put, b"b".to_vec()));
    e2.insert(key(1, 50), (Op::Put, b"erase".to_vec()));
    let f2 = write_flush(&dir, &settings, 2, 2, &e2, &[]).unwrap();
    let f2_b = f2.logical_bytes();
    let r2 = levels
        .on_flush(2, 2, Some(f2), f2_b, false, Vec::new())
        .unwrap();
    assert_eq!(r2.newly_planned.len(), 1);

    // Boundary 3 carries a range deletion while (2, 1) is still uninstalled -> pauses planning.
    let del3 = write_flush(
        &dir,
        &settings,
        3,
        3,
        &BTreeMap::new(),
        &[(key(1, 40), key(1, 60))],
    );
    let r3 = levels
        .on_flush(3, 3, del3, 64, true, b"cp3".to_vec())
        .unwrap();
    assert_eq!(levels.planned_boundary(), 2);
    assert!(
        r3.intent.is_none(),
        "paused checkpoint must not emit a pre-plan intent"
    );
    assert!(matches!(
        levels.build_intent(3, 3, b"cp3".to_vec()),
        Err(FormatError::Refused { .. })
    ));

    // Completing (2, 1) unblocks boundary 3 and emits its post-plan intent with its cut piece.
    let out2 = merge::execute_piece(
        dir,
        &r2.newly_planned[0],
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    let ir = levels.complete_piece(out2).unwrap();
    assert_eq!(levels.planned_boundary(), 3);
    assert_eq!(ir.newly_intents.len(), 1);
    let int3 = &ir.newly_intents[0];
    assert_eq!(int3.boundary, 3);
    assert_eq!(int3.small, b"cp3");
    assert!(
        int3.pieces.iter().any(|p| p.boundary == 3),
        "post-plan intent must include boundary 3's planned cut piece, got {:?}",
        int3.pieces
    );
    let encoded = int3.encode().unwrap();
    assert_eq!(Intent::decode(&encoded).unwrap(), *int3);
}

#[allow(clippy::too_many_arguments)]
fn write_run_with_inputs(
    dir: &Arc<dyn Dir>,
    settings: &Settings,
    id: FileId,
    written_level: u8,
    logical_level: u8,
    positions: (u64, u64),
    inputs: Vec<FileId>,
    entries: &[(Vec<u8>, Op, Vec<u8>)],
) -> FileMeta {
    let spec = RunSpec {
        id,
        level: written_level,
        last_level: false,
        last: true,
        first_position: positions.0,
        last_position: positions.1,
        inputs,
    };
    let mut b = RunBuilder::with_capacity(spec, settings, 64 * 1024);
    for (k, op, v) in entries {
        b.add(*op, k, v).unwrap();
    }
    let built = b.finish().unwrap();
    let meta = FileMeta::from_built(&built, Vec::new()).at_level(logical_level);
    let mut writer = RunWriter::new(dir.clone(), Reads::Direct);
    writer.write(&built).unwrap();
    for c in writer.finish() {
        c.outcome.unwrap();
    }
    meta
}

/// `Levels::from_checkpoint` Pass 2 refuses to lift older files above newer overlapping remaining
/// files (when `src_level < dst_level`), refuses to push newer files below older overlapping
/// remaining files (when `src_level == dst_level`), and refuses unlinked written outputs whose
/// inputs neither intersect the merge's inputs nor reside at `dst_level` in the intent.
#[test]
fn from_checkpoint_pass2_guards_overlapping_order_and_unlinked_inputs() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 64 * 1024,
        snapshot_every: 100,
        tier_ratio: 4,
        piece_bytes: 256 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings::records(1),
            TableSettings {
                id: 2,
                bits: 10,
                kind: 0,
                appended: true,
            },
        ],
    };

    // 1. `src_level < dst_level` (L0 -> L1): reject older overlapping files and unlinked outputs.
    {
        let disk = sim_disk(512);
        let dir = disk.dir("runs");
        let f_in = write_run_with_inputs(
            &dir,
            &settings,
            FileId::new(4, 0, 0).unwrap(),
            0,
            0,
            (20, 20),
            Vec::new(),
            &[
                (key(1, 10), Op::Put, b"in-10".to_vec()),
                (key(1, 100), Op::Put, b"in-100".to_vec()),
            ],
        );
        let r_newer = write_run_with_inputs(
            &dir,
            &settings,
            FileId::new(5, 1, 0).unwrap(),
            1,
            1,
            (30, 30),
            Vec::new(),
            &[
                (key(1, 10), Op::Put, b"r-new-10".to_vec()),
                (key(1, 15), Op::Put, b"r-new-15".to_vec()),
                (key(1, 30), Op::Put, b"r-new-30".to_vec()),
                (key(1, 80), Op::Put, b"r-new-80".to_vec()),
            ],
        );
        let f_older_inflight = write_run_with_inputs(
            &dir,
            &settings,
            FileId::new(5, 2, 0).unwrap(),
            1,
            1,
            (15, 15),
            vec![FileId::new(1, 0, 0).unwrap()],
            &[
                (key(1, 10), Op::Put, b"stale-10".to_vec()),
                (key(1, 15), Op::Put, b"stale-15".to_vec()),
                (key(1, 20), Op::Put, b"stale-20".to_vec()),
            ],
        );
        let f_older_moved = write_run_with_inputs(
            &dir,
            &settings,
            FileId::new(3, 0, 0).unwrap(),
            0,
            1,
            (20, 20),
            Vec::new(),
            &[
                (key(1, 25), Op::Put, b"stale-25".to_vec()),
                (key(1, 30), Op::Put, b"stale-30".to_vec()),
                (key(1, 35), Op::Put, b"stale-35".to_vec()),
            ],
        );
        let f_unlinked_disjoint = write_run_with_inputs(
            &dir,
            &settings,
            FileId::new(5, 3, 0).unwrap(),
            1,
            1,
            (10, 10),
            vec![FileId::new(2, 0, 0).unwrap()],
            &[
                (key(1, 1), Op::Put, b"other-1".to_vec()),
                (key(1, 2), Op::Put, b"other-2".to_vec()),
                (key(1, 5), Op::Put, b"other-5".to_vec()),
            ],
        );
        let metas = vec![
            f_older_moved.clone(),
            f_in.clone(),
            r_newer.clone(),
            f_older_inflight,
            f_unlinked_disjoint,
        ];
        let seal = Seal {
            settings: settings.clone(),
            boundary: 5,
            position: 30,
            files: metas.iter().map(FileMeta::to_sealed_file).collect(),
        };
        let intent = Intent {
            settings: settings.clone(),
            boundary: 5,
            position: 30,
            places: vec![Vec::new(); 3],
            merges: vec![MergeUnderWay {
                inputs: vec![f_in.id],
                cursor: key(1, 50),
            }],
            files: vec![
                f_older_moved.to_known_file(),
                f_in.to_known_file(),
                r_newer.to_known_file(),
            ],
            pieces: vec![
                Piece {
                    boundary: 5,
                    job: 2,
                },
                Piece {
                    boundary: 5,
                    job: 3,
                },
            ],
            small: Vec::new(),
        };
        let lv = Levels::from_checkpoint(&seal, &intent, metas, &settings).unwrap();
        let snap = lv.installed();
        match &snap.levels[1][0] {
            LevelSlot::Merging(mv) => assert!(
                mv.outputs.is_empty(),
                "older overlapping and unlinked files must not be lifted into mv.outputs: {:?}",
                mv.outputs
            ),
            other => panic!("expected active L0->L1 merge slot at levels[1][0], got {other:?}"),
        }
        let src = DirRunSource::new(dir, &settings, Reads::Direct, None);
        assert_eq!(
            snap.get(&src, &settings, &key(1, 15)).unwrap(),
            Some(b"r-new-15".to_vec())
        );
        assert_eq!(
            snap.get(&src, &settings, &key(1, 30)).unwrap(),
            Some(b"r-new-30".to_vec())
        );
        assert_eq!(
            snap.get(&src, &settings, &key(1, 2)).unwrap(),
            Some(b"other-2".to_vec())
        );
    }

    // 2. `src_level == dst_level` (L2 -> L2 appended): reject pushing `f_mid` below `r_older`.
    {
        let disk = sim_disk(513);
        let dir = disk.dir("runs");
        let r_older = write_run_with_inputs(
            &dir,
            &settings,
            FileId::new(1, 0, 0).unwrap(),
            2,
            2,
            (5, 5),
            Vec::new(),
            &[
                (key(2, 10), Op::Put, b"older-10".to_vec()),
                (key(2, 15), Op::Put, b"older-15".to_vec()),
                (key(2, 80), Op::Put, b"older-80".to_vec()),
            ],
        );
        let f_in = write_run_with_inputs(
            &dir,
            &settings,
            FileId::new(4, 0, 0).unwrap(),
            2,
            2,
            (20, 20),
            Vec::new(),
            &[
                (key(2, 10), Op::Put, b"in-10".to_vec()),
                (key(2, 100), Op::Put, b"in-100".to_vec()),
            ],
        );
        let f_mid = write_run_with_inputs(
            &dir,
            &settings,
            FileId::new(5, 1, 0).unwrap(),
            2,
            2,
            (15, 15),
            Vec::new(),
            &[
                (key(2, 10), Op::Put, b"mid-10".to_vec()),
                (key(2, 15), Op::Put, b"mid-15".to_vec()),
                (key(2, 20), Op::Put, b"mid-20".to_vec()),
            ],
        );
        let metas = vec![r_older.clone(), f_in.clone(), f_mid];
        let seal = Seal {
            settings: settings.clone(),
            boundary: 5,
            position: 20,
            files: metas.iter().map(FileMeta::to_sealed_file).collect(),
        };
        let intent = Intent {
            settings: settings.clone(),
            boundary: 5,
            position: 20,
            places: vec![Vec::new(); 3],
            merges: vec![MergeUnderWay {
                inputs: vec![f_in.id],
                cursor: key(2, 50),
            }],
            files: vec![r_older.to_known_file(), f_in.to_known_file()],
            pieces: vec![Piece {
                boundary: 5,
                job: 1,
            }],
            small: Vec::new(),
        };
        let lv = Levels::from_checkpoint(&seal, &intent, metas, &settings).unwrap();
        let snap = lv.installed();
        match snap.levels[2].last().expect("same-level merge at back") {
            LevelSlot::Merging(mv) => assert!(
                mv.outputs.is_empty(),
                "newer overlapping file must not be pushed below older remaining run: {:?}",
                mv.outputs
            ),
            other => panic!("expected active L2->L2 merge slot at back, got {other:?}"),
        }
        let src = DirRunSource::new(dir, &settings, Reads::Direct, None);
        assert_eq!(
            snap.get(&src, &settings, &key(2, 15)).unwrap(),
            Some(b"mid-15".to_vec())
        );
    }
}

/// `Levels::from_checkpoint` infers a shifted `dst_level > 1` for an active L0 merge whose
/// destination level moved down during depth growth.
#[test]
fn from_checkpoint_infers_shifted_l0_merge_dst_level() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 4096,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 8 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings::records(1)],
    };
    let disk = sim_disk(514);
    let dir = disk.dir("runs");

    let f_in = write_run_with_inputs(
        &dir,
        &settings,
        FileId::new(1, 0, 0).unwrap(),
        0,
        0,
        (10, 10),
        Vec::new(),
        &[
            (key(1, 1), Op::Put, b"old-1".to_vec()),
            (key(1, 10), Op::Put, b"old-10".to_vec()),
            (key(1, 90), Op::Put, b"tail".to_vec()),
        ],
    );
    let f_l3 = write_run_with_inputs(
        &dir,
        &settings,
        FileId::new(1, 1, 0).unwrap(),
        2,
        3,
        (1, 1),
        Vec::new(),
        &[(key(1, 1), Op::Put, b"l3".to_vec())],
    );
    let f_out = write_run_with_inputs(
        &dir,
        &settings,
        FileId::new(2, 1, 0).unwrap(),
        1,
        2,
        (10, 20),
        vec![f_in.id],
        &[
            (key(1, 1), Op::Put, b"new-1".to_vec()),
            (key(1, 10), Op::Put, b"new-10".to_vec()),
            (key(1, 20), Op::Put, b"new-20".to_vec()),
        ],
    );
    let f_l1_newer = write_run_with_inputs(
        &dir,
        &settings,
        FileId::new(4, 1, 0).unwrap(),
        1,
        1,
        (40, 40),
        Vec::new(),
        &[(key(1, 1), Op::Put, b"newer-l1".to_vec())],
    );
    let f_in_id = f_in.id;
    let f_out_id = f_out.id;
    let metas = vec![f_in, f_l3, f_out, f_l1_newer];
    let seal = Seal {
        settings: settings.clone(),
        boundary: 4,
        position: 40,
        files: metas.iter().map(FileMeta::to_sealed_file).collect(),
    };
    let intent = Intent {
        settings: settings.clone(),
        boundary: 4,
        position: 40,
        places: vec![Vec::new(); 4],
        merges: vec![MergeUnderWay {
            inputs: vec![f_in_id],
            cursor: key(1, 30),
        }],
        files: metas.iter().map(FileMeta::to_known_file).collect(),
        pieces: Vec::new(),
        small: Vec::new(),
    };

    let lv = Levels::from_checkpoint(&seal, &intent, metas, &settings).unwrap();
    assert_eq!(lv.last_level(), 3);
    let snap = lv.installed();
    assert!(
        snap.levels[1]
            .iter()
            .all(|s| !matches!(s, LevelSlot::Merging(_))),
        "shifted L0 merge must not be restored at level 1"
    );
    match &snap.levels[2][0] {
        LevelSlot::Merging(mv) => {
            assert_eq!(mv.src_level, 0);
            assert_eq!(mv.dst_level, 2);
            assert_eq!(mv.outputs.len(), 1);
            assert_eq!(mv.outputs[0].id, f_out_id);
        }
        other => panic!("expected shifted L0->L2 merge slot at levels[2][0], got {other:?}"),
    }
    let src = DirRunSource::new(dir, &settings, Reads::Direct, None);
    assert_eq!(
        snap.get(&src, &settings, &key(1, 1)).unwrap(),
        Some(b"newer-l1".to_vec())
    );
    assert_eq!(
        snap.get(&src, &settings, &key(1, 10)).unwrap(),
        Some(b"new-10".to_vec())
    );
    assert_eq!(
        snap.get(&src, &settings, &key(1, 90)).unwrap(),
        Some(b"tail".to_vec())
    );
}

/// Live `start_due_merges` and `Levels::from_checkpoint` agree that compacting the oldest `T` runs
/// of an `appended` table at `last_level` is `bottommost` when only strictly newer runs remain.
#[test]
fn appended_same_level_last_level_merge_matches_bottommost_across_restart() {
    let settings = Settings {
        block_size: BS as u32,
        table_bytes: 64 * 1024,
        snapshot_every: 100,
        tier_ratio: 2,
        piece_bytes: 8 * 1024,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![TableSettings {
            id: 1,
            bits: 10,
            kind: 0,
            appended: true,
        }],
    };
    let disk = sim_disk(515);
    let dir = disk.dir("runs");

    let mut old_entries = vec![
        (key(1, 1), Op::Put, b"old".to_vec()),
        (key(1, 2), Op::Delete, Vec::new()),
    ];
    for i in 10..210u64 {
        old_entries.push((key(1, i), Op::Put, vec![b'x'; 200]));
    }
    let f_oldest = write_run_with_inputs(
        &dir,
        &settings,
        FileId::new(1, 0, 0).unwrap(),
        2,
        2,
        (1, 1),
        Vec::new(),
        &old_entries,
    );
    let f_mid = write_run_with_inputs(
        &dir,
        &settings,
        FileId::new(2, 0, 0).unwrap(),
        2,
        2,
        (2, 2),
        Vec::new(),
        &[
            (key(1, 1), Op::Put, b"mid".to_vec()),
            (key(1, 2), Op::Put, b"mid-2".to_vec()),
        ],
    );
    let f_newest = write_run_with_inputs(
        &dir,
        &settings,
        FileId::new(3, 0, 0).unwrap(),
        2,
        2,
        (3, 3),
        Vec::new(),
        &[(key(1, 1), Op::Put, b"top".to_vec())],
    );
    let seal3 = Seal {
        settings: settings.clone(),
        boundary: 3,
        position: 3,
        files: vec![
            f_oldest.to_sealed_file(),
            f_mid.to_sealed_file(),
            f_newest.to_sealed_file(),
        ],
    };
    let mut lv_live =
        Levels::from_seal(&seal3, vec![f_oldest, f_mid, f_newest], &settings).unwrap();
    assert_eq!(lv_live.last_level(), 2);

    // Small flush budget schedules only piece 0 of the same-level L2->L2 compaction of
    // `[f_mid, f_oldest]`, leaving strictly newer `f_newest` at level 2.
    let r4 = lv_live
        .on_flush(4, 4, None, 64, true, b"app-mid".to_vec())
        .unwrap();
    assert_eq!(r4.newly_planned.len(), 1);
    assert!(matches!(
        &r4.newly_planned[0].kind,
        PieceKind::Merge {
            src_level: 2,
            dst_level: 2,
            bottommost: true,
            is_final: false,
            appended_table: Some(1),
            ..
        }
    ));
    let intent4 = r4.intent.expect("checkpoint 4 planned immediately");
    let out0 = merge::execute_piece(
        dir.clone(),
        &r4.newly_planned[0],
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    let seal4 = lv_live
        .complete_piece(out0)
        .unwrap()
        .newly_sealed
        .into_iter()
        .next()
        .expect("checkpoint 4 seals after piece 0");

    let metas4 = open_seal_metas(&dir, &seal4, &settings);
    let mut lv_restarted = Levels::from_checkpoint(&seal4, &intent4, metas4, &settings).unwrap();

    let live_next = lv_live
        .on_flush(5, 5, None, 1 << 20, false, Vec::new())
        .unwrap()
        .newly_planned;
    let restart_next = lv_restarted
        .on_flush(5, 5, None, 1 << 20, false, Vec::new())
        .unwrap()
        .newly_planned;
    assert!(!live_next.is_empty());
    assert_eq!(live_next.len(), restart_next.len());
    for (lp, rp) in live_next.iter().zip(&restart_next) {
        match (&lp.kind, &rp.kind) {
            (
                PieceKind::Merge {
                    bottommost: lb,
                    range: lr,
                    src_level: ls,
                    dst_level: ld,
                    ..
                },
                PieceKind::Merge {
                    bottommost: rb,
                    range: rr,
                    src_level: rs,
                    dst_level: rd,
                    ..
                },
            ) => {
                assert!(
                    *lb && *rb,
                    "both live and restarted pieces must be bottommost"
                );
                assert_eq!((ls, ld, lr), (rs, rd, rr));
            }
            other => panic!("expected matching Merge pieces, got {other:?}"),
        }
    }
}
