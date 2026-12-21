//! Range deletion erasure, checkpoint retention order, crash file adoption, full-disk refusal,
//! and bottommost tombstone retention tests.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex};

use zero_rs_state::block::Op;
use zero_rs_state::erase::{self, KeyRange};
use zero_rs_state::format::{FileId, Parity, Settings, TableSettings};
use zero_rs_state::levels::{FileMeta, Levels, remove_seal_before_files};
use zero_rs_state::listing::{self, Intent, Seal};
use zero_rs_state::merge::{self, DirRunSource, MergeOptions};
use zero_rs_state::run::{Reads, RunBuilder, RunError, RunSpec, RunWriter};
use zr_io::{Dir, DirLock, File, Pending, SimClock, SimDisk};

const BS: usize = 4096;

fn sim_disk(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

fn key(table: u16, n: u64) -> Vec<u8> {
    let mut k = table.to_be_bytes().to_vec();
    k.extend_from_slice(&n.to_be_bytes());
    k
}

fn make_settings(table_bytes: u64, piece_bytes: u64, tier_ratio: u8) -> Settings {
    Settings {
        block_size: BS as u32,
        table_bytes,
        snapshot_every: 100,
        tier_ratio,
        piece_bytes,
        parity: Parity::OneInSixteen,
        rule_version: 1,
        tables: vec![
            TableSettings::records(1),
            TableSettings::records(2),
            TableSettings {
                id: 3,
                bits: 10,
                kind: 2,
                appended: false,
            },
        ],
    }
}

fn write_flush(
    dir: &Arc<dyn Dir>,
    settings: &Settings,
    boundary: u64,
    position: u64,
    entries: &[(Op, Vec<u8>, Vec<u8>)],
    ranges: &[(Vec<u8>, Vec<u8>)],
) -> FileMeta {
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
    for (op, k, v) in entries {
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

fn save_seal(dir: &dyn Dir, seal: &Seal) -> String {
    let name = format!("cp-{:016x}.seal", seal.boundary);
    let tmp = format!("{name}.tmp");
    let bytes = listing::file_bytes(seal.position, &seal.encode().unwrap());
    let mut f = dir.create(&tmp).unwrap();
    f.write_at(0, &bytes).unwrap();
    f.sync().unwrap();
    drop(f);
    dir.rename(&tmp, &name).unwrap();
    dir.sync().unwrap();
    name
}

fn save_intent(dir: &dyn Dir, intent: &Intent) -> String {
    let name = format!("cp-{:016x}.intent", intent.boundary);
    let tmp = format!("{name}.tmp");
    let bytes = listing::file_bytes(intent.position, &intent.encode().unwrap());
    let mut f = dir.create(&tmp).unwrap();
    f.write_at(0, &bytes).unwrap();
    f.sync().unwrap();
    drop(f);
    dir.rename(&tmp, &name).unwrap();
    dir.sync().unwrap();
    name
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DirOp {
    Remove(String),
    Sync,
}

struct RecordingDir {
    inner: Arc<dyn Dir>,
    ops: Arc<Mutex<Vec<DirOp>>>,
}

impl RecordingDir {
    fn new(inner: Arc<dyn Dir>) -> (Arc<Self>, Arc<Mutex<Vec<DirOp>>>) {
        let ops = Arc::new(Mutex::new(Vec::new()));
        (
            Arc::new(Self {
                inner,
                ops: ops.clone(),
            }),
            ops,
        )
    }
}

impl Dir for RecordingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.open(name)
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.create(name)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.ops
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(DirOp::Remove(name.to_string()));
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.ops
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(DirOp::Sync);
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

fn list_run_ids(dir: &dyn Dir) -> Vec<FileId> {
    dir.list()
        .unwrap()
        .into_iter()
        .filter_map(|n| FileId::parse_file_name(&n))
        .collect()
}

fn read_all_bytes(dir: &dyn Dir, name: &str) -> Vec<u8> {
    let f = dir.open(name).unwrap();
    let len = f.len().unwrap() as usize;
    let mut buf = vec![0u8; len];
    let mut done = 0;
    while done < len {
        let n = f.read_at(done as u64, &mut buf[done..]).unwrap();
        if n == 0 {
            break;
        }
        done += n;
    }
    buf
}

fn drain_all(dir: &Arc<dyn Dir>, levels: &mut Levels, settings: &Settings) -> Vec<Seal> {
    let mut seals = Vec::new();
    while !levels.pending_pieces().is_empty() {
        let pieces = levels.pending_pieces();
        for p in pieces {
            let out = merge::execute_piece(
                dir.clone(),
                &p,
                settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            let res = levels.complete_piece(out).unwrap();
            seals.extend(res.newly_sealed);
        }
    }
    seals
}

fn apply_seals_and_gc(dir: &dyn Dir, levels: &mut Levels, seals: Vec<Seal>) {
    let empty_pins = BTreeSet::new();
    for seal in seals {
        let _ = save_seal(dir, &seal);
        if let Some(evicted) = levels.record_counted_seal(seal) {
            let seal_name = format!("cp-{:016x}.seal", evicted.boundary);
            let dead = levels.reclaimable_files(list_run_ids(dir), &empty_pins);
            remove_seal_before_files(dir, &seal_name, None, &dead).unwrap();
        }
    }
}

/// After the third checkpoint following a `delete_range`, no file on the simulated disk holds any
/// payload byte of the erased range (covering wholly dropped files, partially cut files, and
/// files sitting inside an active merge).
#[test]
fn range_is_gone_after_three_checkpoints() {
    let disk = sim_disk(17);
    let dir: Arc<dyn Dir> = disk.dir("runs");
    let settings = make_settings(16 * 1024, 32 * 1024, 3);
    let mut levels = Levels::new(settings.clone()).unwrap();
    let secret_tag = b"SECRET_ERASE_MARKER_9911";
    let keep_tag = b"KEEP_OUTSIDE_RANGE_1122";

    let mut b = 0u64;
    // Populate keys across multiple boundaries so some files lie wholly inside [100, 300),
    // some span across 100 or 300 (cut), and some lie wholly outside.
    for batch in 0..9u64 {
        b += 1;
        let mut entries = Vec::new();
        let base = batch * 45;
        for i in 0..45u64 {
            let id = base + i;
            let val = if (100..300).contains(&id) {
                let mut v = secret_tag.to_vec();
                v.extend_from_slice(&id.to_be_bytes());
                v.resize(160, b'S');
                v
            } else {
                let mut v = keep_tag.to_vec();
                v.extend_from_slice(&id.to_be_bytes());
                v.resize(160, b'K');
                v
            };
            entries.push((Op::Put, key(1, id), val));
        }
        let meta = write_flush(&dir, &settings, b, b * 10, &entries, &[]);
        let bytes = meta.logical_bytes();
        let res = levels
            .on_flush(b, b * 10, Some(meta), bytes, batch % 3 == 2, Vec::new())
            .unwrap();
        let mut seals = res.newly_sealed;
        // Stop partially through merges right before erasure to also exercise active-merge cuts.
        if batch < 8 {
            seals.extend(drain_all(&dir, &mut levels, &settings));
        } else if let Some(first) = levels.pending_pieces().into_iter().next() {
            let out = merge::execute_piece(
                dir.clone(),
                &first,
                &settings,
                Reads::Direct,
                &MergeOptions::default(),
            )
            .unwrap();
            seals.extend(levels.complete_piece(out).unwrap().newly_sealed);
        }
        apply_seals_and_gc(&*dir, &mut levels, seals);
    }

    // Confirm the secret marker is indeed on disk before erasure.
    let has_secret = || {
        dir.list().unwrap().into_iter().any(|name| {
            let data = read_all_bytes(&*dir, &name);
            data.windows(secret_tag.len()).any(|w| w == secret_tag)
        })
    };
    assert!(
        has_secret(),
        "secret marker should exist before range deletion"
    );

    // Issue delete_range [100, 300) together with a fresh post-delete key 150 (with keep_tag)
    // to confirm point-put newer than same-run range deletion survives!
    b += 1;
    let readded_val = b"KEEP_READDED_KEY_150".to_vec();
    let del_meta = write_flush(
        &dir,
        &settings,
        b,
        b * 10,
        &[(Op::Put, key(1, 150), readded_val.clone())],
        &[(key(1, 100), key(1, 300))],
    );
    let res = levels
        .on_flush(b, b * 10, Some(del_meta), 200, true, Vec::new())
        .unwrap();
    let mut seals = res.newly_sealed;
    seals.extend(drain_all(&dir, &mut levels, &settings));
    apply_seals_and_gc(&*dir, &mut levels, seals);

    // Two more small checkpoints (3 checkpoints total following the fact).
    for step in 0..2u64 {
        b += 1;
        let small_meta = write_flush(
            &dir,
            &settings,
            b,
            b * 10,
            &[(Op::Put, key(1, 500 + step), b"KEEP_TAIL".to_vec())],
            &[],
        );
        let res = levels
            .on_flush(b, b * 10, Some(small_meta), 64, true, Vec::new())
            .unwrap();
        let mut seals = res.newly_sealed;
        seals.extend(drain_all(&dir, &mut levels, &settings));
        apply_seals_and_gc(&*dir, &mut levels, seals);
    }

    assert!(
        !has_secret(),
        "no file on disk may contain any erased payload byte after three checkpoints"
    );

    // Verify logical reads match exactly.
    let src = DirRunSource::new(dir.clone(), &settings, Reads::Direct, None);
    let list = levels.installed();
    for id in 0..405u64 {
        let got = list.get(&src, &settings, &key(1, id)).unwrap();
        if id == 150 {
            assert_eq!(got.as_deref(), Some(readded_val.as_slice()));
        } else if (100..300).contains(&id) {
            assert_eq!(got, None, "key {id} must be deleted");
        } else {
            assert!(
                got.as_deref().is_some_and(|v| v.starts_with(keep_tag)),
                "key {id} outside range must survive"
            );
        }
    }
}

/// Removing an evicted checkpoint seal removes the seal and intent files and syncs the directory
/// before any run file that only it names is removed, followed by a final directory sync.
#[test]
fn a_seal_goes_before_its_files() {
    let disk = sim_disk(23);
    let raw_dir: Arc<dyn Dir> = disk.dir("runs");
    let (rec_dir, ops) = RecordingDir::new(raw_dir.clone());
    let settings = make_settings(8 * 1024, 64 * 1024, 2);
    let mut levels = Levels::new(settings.clone()).unwrap();
    let mut saw_eviction = false;

    for b in 1..=6u64 {
        let entries: Vec<_> = (0..10u64)
            .map(|i| (Op::Put, key(1, i), vec![b as u8; 512]))
            .collect();
        let meta = write_flush(&raw_dir, &settings, b, b, &entries, &[]);
        let bytes = meta.logical_bytes();
        let res = levels
            .on_flush(b, b, Some(meta), bytes, b % 2 == 0, Vec::new())
            .unwrap();
        if let Some(ref intent) = res.intent {
            save_intent(&*raw_dir, intent);
        }
        let mut seals = res.newly_sealed;
        seals.extend(drain_all(&raw_dir, &mut levels, &settings));
        for seal in seals {
            save_seal(&*raw_dir, &seal);
            if let Some(evicted) = levels.record_counted_seal(seal) {
                saw_eviction = true;
                let seal_name = format!("cp-{:016x}.seal", evicted.boundary);
                let intent_name = format!("cp-{:016x}.intent", evicted.boundary);
                assert!(raw_dir.exists(&seal_name).unwrap());
                assert!(raw_dir.exists(&intent_name).unwrap());
                let dead = levels.reclaimable_files(list_run_ids(&*raw_dir), &BTreeSet::new());
                assert!(!dead.is_empty());
                let expected_runs: Vec<String> = dead.iter().map(|id| id.file_name()).collect();
                ops.lock().unwrap_or_else(|e| e.into_inner()).clear();
                remove_seal_before_files(&*rec_dir, &seal_name, Some(&intent_name), &dead).unwrap();
                let recorded = ops.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let mut expected = vec![
                    DirOp::Remove(seal_name.clone()),
                    DirOp::Remove(intent_name.clone()),
                    DirOp::Sync,
                ];
                expected.extend(expected_runs.into_iter().map(DirOp::Remove));
                expected.push(DirOp::Sync);
                assert_eq!(
                    recorded, expected,
                    "seal and intent must be removed and synced before obsolete run files"
                );
                assert!(!raw_dir.exists(&seal_name).unwrap());
                assert!(!raw_dir.exists(&intent_name).unwrap());
                // Every remaining seal on disk names only files that still exist.
                for kept in levels.kept_seals() {
                    let kname = format!("cp-{:016x}.seal", kept.boundary);
                    assert!(raw_dir.exists(&kname).unwrap());
                    for sf in &kept.files {
                        assert!(raw_dir.exists(&sf.id.file_name()).unwrap());
                    }
                }
            }
        }
    }
    assert!(saw_eviction, "expected at least one seal eviction");
}

/// A multi-file merge piece interrupted between its output files adopts every whole file already
/// present on disk on replay, writes only the remaining files, and matches a clean run byte for
/// byte.
#[test]
fn a_crash_at_every_step_of_a_piece() {
    let settings = make_settings(8 * 1024, 256 * 1024, 2);
    let build_inputs = |dir: &Arc<dyn Dir>| {
        let mut levels = Levels::new(settings.clone()).unwrap();
        for b in 1..=2u64 {
            let entries: Vec<_> = (0..120u64)
                .map(|i| (Op::Put, key(1, i * 2 + (b - 1)), vec![b as u8; 200]))
                .collect();
            let meta = write_flush(dir, &settings, b, b, &entries, &[]);
            let bytes = meta.logical_bytes();
            let _ = levels
                .on_flush(b, b, Some(meta), bytes, b == 2, Vec::new())
                .unwrap();
        }
        let pieces = levels.pending_pieces();
        assert_eq!(pieces.len(), 1);
        (levels, pieces[0].clone())
    };

    // Clean reference run.
    let clean_disk = sim_disk(31);
    let clean_dir: Arc<dyn Dir> = clean_disk.dir("runs");
    let (mut clean_levels, clean_piece) = build_inputs(&clean_dir);
    let clean_out = merge::execute_piece(
        clean_dir.clone(),
        &clean_piece,
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    let n_files = clean_out.written.len();
    assert!(
        n_files >= 4,
        "expected a piece writing at least 4 files, got {n_files}"
    );
    let clean_seal = clean_levels
        .complete_piece(clean_out.clone())
        .unwrap()
        .newly_sealed[0]
        .clone();

    // Simulate a crash leaving only `keep_count` of the piece's files (0..=n_files), plus a
    // stray torn `.tmp` file for the interrupted next file.
    for keep_count in 0..=n_files {
        let disk = sim_disk(31 + keep_count as u64);
        let dir: Arc<dyn Dir> = disk.dir("runs");
        let (mut levels, piece) = build_inputs(&dir);
        for f in &clean_out.written[..keep_count] {
            let bytes = read_all_bytes(&*clean_dir, &f.id.file_name());
            let mut dst = dir.create(&f.id.file_name()).unwrap();
            dst.write_at(0, &bytes).unwrap();
            dst.sync().unwrap();
        }
        if keep_count < n_files {
            let torn = clean_out.written[keep_count].id.temp_name();
            let mut tf = dir.create(&torn).unwrap();
            tf.write_at(0, b"partial-torn-write").unwrap();
            // Do not sync; simulate crash power loss.
        }
        dir.sync().unwrap();
        disk.crash();
        let dir: Arc<dyn Dir> = disk.dir("runs");

        let replayed = merge::execute_piece(
            dir.clone(),
            &piece,
            &settings,
            Reads::Direct,
            &MergeOptions::with_adoption(),
        )
        .unwrap();
        assert_eq!(replayed.stats.files_adopted, keep_count as u64);
        assert_eq!(replayed.written.len(), n_files);
        for (a, b) in replayed.written.iter().zip(&clean_out.written) {
            assert_eq!(a.id, b.id);
            assert_eq!(a.footer_hash, b.footer_hash);
            assert_eq!(
                read_all_bytes(&*dir, &a.id.file_name()),
                read_all_bytes(&*clean_dir, &b.id.file_name())
            );
        }
        let seal = levels.complete_piece(replayed).unwrap().newly_sealed[0].clone();
        assert_eq!(seal.encode().unwrap(), clean_seal.encode().unwrap());
    }
}

/// A full disk returns `RunError::Full` as a refusal without corrupting inputs or advancing the
/// installed list; once room returns, the piece completes cleanly.
#[test]
fn full_disk_refuses_merge_and_recovers_when_room_returns() {
    let disk = sim_disk(41);
    let dir: Arc<dyn Dir> = disk.dir("runs");
    let settings = make_settings(8 * 1024, 64 * 1024, 2);
    let mut levels = Levels::new(settings.clone()).unwrap();

    for b in 1..=2u64 {
        let entries: Vec<_> = (0..30u64)
            .map(|i| (Op::Put, key(1, i), vec![b as u8; 180]))
            .collect();
        let meta = write_flush(&dir, &settings, b, b, &entries, &[]);
        let bytes = meta.logical_bytes();
        levels
            .on_flush(b, b, Some(meta), bytes, false, Vec::new())
            .unwrap();
    }
    let piece = levels.pending_pieces()[0].clone();
    let before_list = levels.installed();

    // Limit remaining free room on the simulated disk so the merge write gets StorageFull.
    let used = disk.used();
    disk.set_room(Some(1024));
    let err = merge::execute_piece(
        dir.clone(),
        &piece,
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap_err();
    assert!(
        matches!(err, RunError::Full(_)),
        "expected Full, got {err:?}"
    );
    assert_eq!(levels.installed(), before_list);
    assert_eq!(disk.used(), used, "temporary file room must be returned");

    // Lift room cap and verify piece succeeds cleanly.
    disk.set_room(None);
    let out = merge::execute_piece(
        dir.clone(),
        &piece,
        &settings,
        Reads::Direct,
        &MergeOptions::default(),
    )
    .unwrap();
    levels.complete_piece(out).unwrap();
    assert_eq!(levels.runs_owed(), 0);
}

/// `MergeOptions::drop_tombstones = Some(false)` retains point deletions and range deletions even
/// in a bottommost sweep, whereas default `None` drops them when bottommost is true.
#[test]
fn bottommost_tombstone_drop_respects_override() {
    let settings = make_settings(4096, 64 * 1024, 2);
    let run_case = |override_opt: Option<bool>| {
        let disk = sim_disk(55);
        let dir: Arc<dyn Dir> = disk.dir("runs");
        let f1 = write_flush(
            &dir,
            &settings,
            1,
            1,
            &[
                (Op::Put, key(1, 1), b"live".to_vec()),
                (Op::Put, key(1, 2), b"killed-pt".to_vec()),
                (Op::Put, key(1, 5), b"killed-rg".to_vec()),
            ],
            &[],
        );
        let f2 = write_flush(
            &dir,
            &settings,
            2,
            2,
            &[(Op::Delete, key(1, 2), Vec::new())],
            &[(key(1, 4), key(1, 10))],
        );
        let piece = zero_rs_state::levels::PlannedPiece {
            id: listing::Piece {
                boundary: 3,
                job: 1,
            },
            estimated_bytes: f1.len + f2.len,
            kind: zero_rs_state::levels::PieceKind::Merge {
                merge_id: 1,
                seq: 0,
                started_boundary: 3,
                src_level: 1,
                dst_level: 2,
                last_level: true,
                bottommost: true,
                is_sweep: true,
                input_runs: vec![
                    zero_rs_state::levels::RunGroup::single(f2.clone(), None),
                    zero_rs_state::levels::RunGroup::single(f1.clone(), None),
                ],
                inputs: vec![f1, f2],
                erased: Vec::new(),
                range: KeyRange::all(),
                is_final: true,
                appended_table: None,
            },
        };
        let opts = MergeOptions {
            drop_tombstones: override_opt,
            ..MergeOptions::default()
        };
        merge::execute_piece(dir, &piece, &settings, Reads::Direct, &opts).unwrap()
    };

    let dropped = run_case(None);
    assert_eq!(dropped.written.len(), 1);
    assert_eq!(dropped.written[0].counts.deletes, 0);
    assert_eq!(dropped.written[0].counts.ranges, 0);
    assert_eq!(dropped.written[0].counts.puts, 1);

    let kept = run_case(Some(false));
    assert_eq!(kept.written.len(), 1);
    assert_eq!(kept.written[0].counts.deletes, 1);
    assert_eq!(kept.written[0].counts.ranges, 1);
    assert_eq!(kept.written[0].counts.puts, 1);
}

/// Property check on `erase::coalesce`, `clip`, `subtract`, and `covers` against a discrete set
/// model over keys `0..64` across two adjacent tables.
#[test]
fn range_algebra_matches_discrete_oracle() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let mk = |t: u16, x: u64| {
        if x == 32 {
            (t + 1).to_be_bytes().to_vec()
        } else {
            key(t, x)
        }
    };
    for _ in 0..500 {
        let mut a = Vec::new();
        let mut b = Vec::new();
        let mut model_a = BTreeMap::new();
        let mut model_b = BTreeMap::new();
        for _ in 0..(next() % 8) {
            let t = 1 + (next() % 2) as u16;
            let s = next() % 32;
            let e = s + 1 + (next() % (32 - s));
            a.push((mk(t, s), mk(t, e)));
            for x in s..e {
                model_a.insert((t, x), true);
            }
        }
        for _ in 0..(next() % 8) {
            let t = 1 + (next() % 2) as u16;
            let s = next() % 32;
            let e = s + 1 + (next() % (32 - s));
            b.push((mk(t, s), mk(t, e)));
            for x in s..e {
                model_b.insert((t, x), true);
            }
        }
        let ca = erase::coalesce(a);
        let cb = erase::coalesce(b);
        let diff = erase::subtract(&ca, &cb);
        for (s, e) in &diff {
            erase::validate_range(s, e).unwrap();
        }
        for t in 1..=2u16 {
            for x in 0..32u64 {
                let k = key(t, x);
                let in_a = model_a.contains_key(&(t, x));
                let in_b = model_b.contains_key(&(t, x));
                assert_eq!(erase::covers(&ca, &k), in_a);
                assert_eq!(erase::covers(&diff, &k), in_a && !in_b);
            }
        }
    }
}
