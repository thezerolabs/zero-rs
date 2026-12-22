//! Integration tests for disk-backed view backups by hard links, full two-table
//! flushes before linking, offline and online uncached integrity checks, restore
//! paths (a), (b), (b'), and (c) including idempotent crash recovery and peer
//! refusal checks, and offline damage-mark clearing with durable counting.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use zero_rs_store::dview::backup::{BACKUP_INDEX_NAME, BACKUP_RECORD_NAME};
use zero_rs_store::dview::manifest::{
    MANIFEST_HEADER_SEALED_BYTES, Manifest, journal_secret_bytes, manifest_file_name,
    parse_manifest_name,
};
use zero_rs_store::dview::run::run_file_name;
use zero_rs_store::dview::{
    BackupRecord, CheckFileKind, DiskViewConfig, DiskViewStore, LogAnchor, LogPositionConfirmation,
    PEER_AHEAD_GUIDANCE, RestorePath, StaticLogOracle, backup_dir_name, is_complete_backup,
    list_complete_backups,
};
use zr_base::crc32c;
use zr_core::{Lsn, StoreError, ViewBatch, ViewStore};
use zr_io::{Dir, DirLock, Faults, File, Pending, SimClock, SimDisk, StdDir, StdOptions, SyncMode};
use zr_testkit::stores::{IoSteps, StepKind};
use zr_wal::batch::BATCH_HEADER;

const DIR: &str = "view";
const JOURNAL: &str = "view/journal";
const SEG1: &str = "00000000000000000001.jseg";

type DirSnapshot = BTreeMap<String, Vec<u8>>;
type ModelMap = BTreeMap<Vec<u8>, Vec<u8>>;

fn config_for_unit(unit: usize) -> DiskViewConfig {
    let u = unit as u64;
    DiskViewConfig {
        partition: 3,
        projection: "orders".into(),
        app_version: "2.1.0".into(),
        cluster: 42,
        reads_only_through_step: true,
        journal_secret: 0x1122_3344_5566_7788,
        filter_key: *b"0123456789abcdef",
        table_bytes: 512,
        scan_page_bytes: 256,
        max_batch_bytes: unit,
        journal_segment_bytes: u * 32,
        block_bytes: unit,
        run_bytes: u * 4,
        filter_bits: 10,
        l0_stop: 12,
        level0_runs: 12,
        level_ratio: 2,
        step_bytes: unit,
        step_cap_bytes: u * 16,
        cache_bytes: u * 8,
        cache_meta_share: 75,
        open_files: 16,
        ..DiskViewConfig::default()
    }
}

fn anchor_for(pos: Lsn, salt: u64) -> LogAnchor {
    LogAnchor {
        first: pos,
        count: 1,
        chain_hash: pos.0.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ salt ^ 0xa5a5_5a5a_f0f0_0f0f,
    }
}

fn put_batch(key: impl AsRef<[u8]>, val: impl AsRef<[u8]>) -> ViewBatch {
    let mut b = ViewBatch::new();
    b.put(key.as_ref().to_vec(), val.as_ref().to_vec());
    b
}

fn del_batch(key: impl AsRef<[u8]>) -> ViewBatch {
    let mut b = ViewBatch::new();
    b.delete(key.as_ref().to_vec());
    b
}

fn apply_model(model: &mut ModelMap, batch: &ViewBatch) {
    for (k, v) in &batch.puts {
        model.insert(k.clone(), v.clone());
    }
    for k in &batch.deletes {
        model.remove(k);
    }
}

fn read_all(store: &DiskViewStore) -> ModelMap {
    let mut out = ModelMap::new();
    store
        .scan(b"", &mut |k, v| {
            out.insert(k.to_vec(), v.to_vec());
            true
        })
        .expect("scan");
    out
}

fn read_file_bytes(dir: &dyn Dir, name: &str) -> Vec<u8> {
    let file = dir.open(name).expect("open");
    let len = file.len().expect("len") as usize;
    let mut buf = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let n = file.read_at(off as u64, &mut buf[off..]).expect("read");
        assert!(n > 0, "unexpected EOF reading {name}");
        off += n;
    }
    buf
}

fn write_file_bytes(dir: &dyn Dir, name: &str, bytes: &[u8]) {
    if dir.exists(name).expect("exists") {
        dir.remove(name).expect("remove");
    }
    let mut file = dir.create(name).expect("create");
    file.write_at(0, bytes).expect("write");
    file.sync().expect("sync");
    drop(file);
    dir.sync().expect("dir sync");
}

fn copy_dir_files(src: &dyn Dir, dst: &dyn Dir) {
    let mut names = src.list().expect("list src");
    names.sort();
    for name in names {
        let bytes = read_file_bytes(src, &name);
        write_file_bytes(dst, &name, &bytes);
    }
}

fn snapshot_tree(root: &dyn Dir, probe_backups: &[u64]) -> DirSnapshot {
    let mut snap = DirSnapshot::new();
    let mut names = root.list().expect("list root");
    names.sort();
    for name in names {
        snap.insert(name.clone(), read_file_bytes(root, &name));
    }
    if let Some(jdir) = root.open_subdir("journal").expect("open journal") {
        let mut jnames = jdir.list().expect("list journal");
        jnames.sort();
        for name in jnames {
            snap.insert(format!("journal/{name}"), read_file_bytes(&*jdir, &name));
        }
    }
    for &g in probe_backups {
        let bname = backup_dir_name(g);
        if let Some(bdir) = root.open_subdir(&bname).expect("open backup") {
            let mut bnames = bdir.list().expect("list backup");
            bnames.sort();
            for name in bnames {
                snap.insert(format!("{bname}/{name}"), read_file_bytes(&*bdir, &name));
            }
        }
    }
    snap
}

fn highest_manifest(dir: &dyn Dir) -> (u64, Manifest) {
    let highest = dir
        .list()
        .expect("list")
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .max()
        .expect("at least one manifest");
    let raw = read_file_bytes(dir, &manifest_file_name(highest));
    let manifest = Manifest::decode(&raw, Some(highest)).expect("decode manifest");
    (highest, manifest)
}

fn flip_byte_in_file(dir: &dyn Dir, name: &str, offset: u64, mask: u8) {
    let mut file = dir.open(name).expect("open for flip");
    let mut b = [0u8; 1];
    assert_eq!(file.read_at(offset, &mut b).expect("read byte"), 1);
    b[0] ^= mask;
    file.write_at(offset, &b).expect("write flipped");
    file.sync().expect("sync flipped");
}

fn plant_damage_mark(dir: &dyn Dir, name: &str, len: usize) {
    if dir.exists(name).expect("exists") {
        dir.remove(name).expect("remove");
    }
    let mut f = dir.create(name).expect("create mark");
    if len > 0 {
        f.write_at(0, &vec![0x5a; len]).expect("write mark");
    }
    f.sync().expect("sync mark");
    drop(f);
    dir.sync().expect("sync dir");
}

fn rewrite_manifest_and_resign_backup(bk_dir: &dyn Dir, mutate: impl FnOnce(&mut Manifest)) -> u64 {
    let (gen_num, mut manifest) = highest_manifest(bk_dir);
    mutate(&mut manifest);
    let encoded = manifest.encode().expect("re-encode manifest");
    write_file_bytes(bk_dir, &manifest_file_name(gen_num), &encoded);
    gen_num
}

/// Directory wrapper reporting a larger write unit to exercise alignment checks.
struct LargeUnitDir {
    inner: Arc<dyn Dir>,
    unit: usize,
}

impl Dir for LargeUnitDir {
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
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.inner.link_into(name, subdir, to)
    }
    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(LargeUnitDir {
            inner: self.inner.subdir(name)?,
            unit: self.unit,
        }))
    }
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self.inner.open_subdir(name)?.map(|d| {
            Arc::new(LargeUnitDir {
                inner: d,
                unit: self.unit,
            }) as Arc<dyn Dir>
        }))
    }
    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.inner.remove_empty_subdir(name)
    }
    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.inner.list_subdirs()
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
        self.unit
    }
}

#[test]
fn backup_by_hardlinks_writes_record_sync_order_pin_and_replaces_older() {
    let disk = SimDisk::new(101, SimClock::new(1_700_000_000_000_000_000));
    let unit = disk.dir(DIR).write_unit();
    let cfg = config_for_unit(unit);

    // Offline backup refuses an empty directory without creating any file.
    let empty_dir = disk.dir("empty");
    let err = DiskViewStore::backup_offline(Arc::clone(&empty_dir), &cfg, 1, |_| None)
        .expect_err("empty dir refused");
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    assert!(empty_dir.list().expect("list").is_empty());

    // Offline backup also refuses a directory holding only unrelated files without creating any view file.
    let foreign_dir = disk.dir("unrelated");
    write_file_bytes(&*foreign_dir, "notes.txt", b"not a view");
    let err = DiskViewStore::backup_offline(Arc::clone(&foreign_dir), &cfg, 1, |_| None)
        .expect_err("unrelated dir refused");
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    assert_eq!(foreign_dir.list().expect("list"), vec!["notes.txt"]);
    assert!(foreign_dir.open_subdir("journal").expect("j").is_none());

    let steps = IoSteps::new();
    let wrapped = steps.wrap(disk.dir(DIR));
    let mut store =
        DiskViewStore::open_runs_with_clock(wrapped, cfg.clone(), Arc::new(disk.clock()))
            .expect("open");
    let handle = store.handle();
    assert_eq!(store.pin(), None);
    assert_eq!(handle.pin(), None);

    for i in 1..=4u64 {
        store
            .commit(&put_batch(format!("k/{i:02}"), vec![i as u8; 400]), Lsn(i))
            .expect("commit");
    }

    // Invalid anchor (does not contain checkpoint 4) is refused before linking.
    let bad_anchor = LogAnchor {
        first: Lsn(10),
        count: 1,
        chain_hash: 0xdead,
    };
    let err = store
        .backup_linked(1, Some(bad_anchor))
        .expect_err("bad anchor refused");
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    assert!(!store.is_failed());
    assert_eq!(store.pin(), None);

    // Flush explicitly so trace isolates the pure linking sequence.
    let a4 = anchor_for(Lsn(4), 1);
    let trace_start = steps.trace().len();
    let res1 = store.backup_linked(1, Some(a4)).expect("backup 1");
    let full_trace = steps.trace();
    let trace = &full_trace[trace_start..];
    assert_eq!(res1.position, Lsn(4));
    assert_eq!(res1.replica, 1);
    assert_eq!(res1.anchor, Some(a4));
    assert_eq!(res1.journal_epoch, 1);
    assert!(res1.runs >= 1);
    let bk1_name = res1.dir_name.clone().expect("linked dir name");
    assert_eq!(bk1_name, backup_dir_name(res1.generation));

    // Verify strict sync order: all run Links -> DirSync -> BACKUP rename/DirSync -> manifest Link -> DirSync.
    let link_positions: Vec<usize> = trace
        .iter()
        .enumerate()
        .filter_map(|(i, k)| matches!(k, StepKind::Link).then_some(i))
        .collect();
    assert_eq!(
        link_positions.len(),
        res1.runs as usize + 1,
        "expected links for every run plus manifest: {trace:?}"
    );
    let last_run_link = link_positions[link_positions.len() - 2];
    let manifest_link = *link_positions.last().expect("manifest link");
    let between = &trace[last_run_link + 1..manifest_link];
    assert!(
        between.contains(&StepKind::DirSync),
        "missing DirSync between run links and manifest link: {between:?}"
    );
    assert!(
        between.contains(&StepKind::Rename),
        "BACKUP record must be renamed atomically before linking manifest: {between:?}"
    );
    assert!(
        trace[manifest_link + 1..].contains(&StepKind::DirSync),
        "missing DirSync after manifest link: {trace:?}"
    );

    // Check BACKUP record content and manifest journal identity/epoch.
    let bk1_dir = disk
        .dir(DIR)
        .open_subdir(&bk1_name)
        .expect("open bk1")
        .expect("bk1 exists");
    let rec1 = BackupRecord::read_from(&*bk1_dir, Some(unit)).expect("read BACKUP");
    let (bk1_gen, bk1_mf) = highest_manifest(&*bk1_dir);
    assert_eq!(bk1_gen, res1.generation);
    assert_eq!(
        bk1_mf.header.journal_secret,
        journal_secret_bytes(cfg.journal_secret)
    );
    assert_eq!(bk1_mf.header.journal_epoch, 1);
    assert_eq!(rec1.generation, res1.generation);
    assert_eq!(rec1.replica, 1);
    assert_eq!(rec1.position, Lsn(4));
    assert_eq!(rec1.journal_epoch, 1);
    assert_eq!(rec1.anchor, Some(a4));
    assert_eq!(store.pin(), Some(Lsn(4)));
    assert_eq!(handle.pin(), Some(Lsn(4)));
    assert!(
        DiskViewStore::check_backup(&*bk1_dir)
            .expect("check bk1")
            .is_clean()
    );

    // Taking a second backup (with anchor = None) clears the older backup and advances the pin.
    for i in 5..=8u64 {
        store
            .commit(&put_batch(format!("k/{i:02}"), vec![i as u8; 400]), Lsn(i))
            .expect("commit 2");
    }
    let res2 = store.backup_linked(1, None).expect("backup 2");
    assert!(res2.generation > res1.generation);
    assert_eq!(res2.position, Lsn(8));
    assert_eq!(res2.anchor, None);
    assert_eq!(store.pin(), Some(Lsn(8)));
    assert_eq!(
        is_complete_backup(&*bk1_dir, res1.generation).expect("old backup check"),
        None,
        "older backup manifest must be cleared once newer backup completes"
    );
    assert!(
        disk.dir(DIR)
            .open_subdir(&bk1_name)
            .expect("open old bk")
            .is_none(),
        "older backup directory must be removed once newer backup completes"
    );
    let complete = list_complete_backups(&*disk.dir(DIR)).expect("list complete");
    assert_eq!(complete.len(), 1);
    assert_eq!(complete[0].generation, res2.generation);
    assert_eq!(complete[0].anchor, None);

    // Pin survives reopen, including marked reopen.
    drop(store);
    let reopened =
        DiskViewStore::open_runs_with_clock(disk.dir(DIR), cfg.clone(), Arc::new(disk.clock()))
            .expect("reopen");
    assert_eq!(reopened.pin(), Some(Lsn(8)));
    drop(reopened);

    // Corrupt a run in the view dir -> hard link in backup-2 shares the same inode!
    let bk2_name = backup_dir_name(res2.generation);
    let bk2_dir = disk
        .dir(DIR)
        .open_subdir(&bk2_name)
        .expect("open bk2")
        .expect("bk2 exists");
    let (_, m2) = highest_manifest(&*disk.dir(DIR));
    let shared_run = run_file_name(m2.runs[0].meta.header.run);
    assert!(disk.corrupt(DIR, &shared_run, unit as u64 + 40, 0x01));
    let bk_check = DiskViewStore::check_backup(&*bk2_dir).expect("check shared bk2");
    assert!(
        !bk_check.is_clean(),
        "hard-linked backup must share the corrupted inode with the view"
    );

    // Mark the view damaged; reopening still reports pin `Some(Lsn(8))` without reading runs.
    let report =
        DiskViewStore::check_dir_with_clock(&*disk.dir(DIR), &disk.clock()).expect("check_dir");
    assert!(report.mark_written);
    let mut marked =
        DiskViewStore::open_runs_with_clock(disk.dir(DIR), cfg.clone(), Arc::new(disk.clock()))
            .expect("marked open");
    let marked_text = marked.damage().expect("marked damage text");
    assert_eq!(marked.pin(), Some(Lsn(8)));
    // On a damaged store, backup_linked and backup_copy refuse with Corrupt BEFORE validating anchor.
    let err_lnk = marked
        .backup_linked(1, Some(bad_anchor))
        .expect_err("damaged store refuses backup_linked");
    assert!(
        matches!(err_lnk, StoreError::Corrupt(ref t) if t == &marked_text),
        "{err_lnk:?}"
    );
    let err_cp = marked
        .backup_copy(&*disk.dir("unused_cp"), 1, Some(bad_anchor))
        .expect_err("damaged store refuses backup_copy");
    assert!(
        matches!(err_cp, StoreError::Corrupt(ref t) if t == &marked_text),
        "{err_cp:?}"
    );
    drop(marked);

    // If the newest backup's manifest header itself is corrupt, marked open still succeeds with
    // pin == None and appends a diagnostic note to damage().
    let bk2_path = format!("{DIR}/{bk2_name}");
    assert!(disk.corrupt(&bk2_path, &manifest_file_name(res2.generation), 16, 0x80));
    let marked2 = DiskViewStore::open_runs_with_clock(disk.dir(DIR), cfg, Arc::new(disk.clock()))
        .expect("marked open with corrupt backup header must not fail");
    assert_eq!(marked2.pin(), None);
    let dmg_text = marked2.damage().expect("damage text");
    assert!(
        dmg_text.contains("gives no pin"),
        "expected backup pin diagnostic note in damage(): {dmg_text}"
    );
}

#[test]
fn backup_crash_at_every_step_leaves_either_no_complete_backup_or_whole_one() {
    let crash_modes = [
        (
            "lose",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..Faults::default()
            },
        ),
        (
            "keep_cache",
            Faults {
                crash_keep_cache: (1, 1),
                crash_keep: (1, 2),
                ..Faults::default()
            },
        ),
        (
            "tear_scramble",
            Faults {
                crash_keep: (1, 2),
                crash_tear: (1, 2),
                crash_tear_block: (1, 1),
                crash_scramble: (1, 1),
                ..Faults::default()
            },
        ),
        (
            "lose_dir",
            Faults {
                crash_keep_cache: (1, 1),
                crash_keep: (1, 2),
                crash_lose_dir: (1, 2),
                ..Faults::default()
            },
        ),
    ];

    let setup = |seed: u64,
                 with_first_backup: bool|
     -> (SimDisk, DiskViewConfig, ModelMap, Option<u64>) {
        let disk = SimDisk::new(seed, SimClock::new(0));
        let cfg = config_for_unit(disk.dir(DIR).write_unit());
        let mut model = ModelMap::new();
        let mut store =
            DiskViewStore::open_runs_with_clock(disk.dir(DIR), cfg.clone(), Arc::new(disk.clock()))
                .expect("open");
        for i in 1..=4u64 {
            let b = put_batch(format!("a/{i:02}"), vec![i as u8; 420]);
            apply_model(&mut model, &b);
            store.commit(&b, Lsn(i)).expect("commit");
        }
        let first_gen = if with_first_backup {
            let r = store
                .backup_linked(1, Some(anchor_for(Lsn(4), 7)))
                .expect("first backup");
            for i in 5..=7u64 {
                let b = put_batch(format!("b/{i:02}"), vec![i as u8; 420]);
                apply_model(&mut model, &b);
                store.commit(&b, Lsn(i)).expect("commit 2");
            }
            Some(r.generation)
        } else {
            None
        };
        drop(store);
        (disk, cfg, model, first_gen)
    };

    for with_first in [false, true] {
        // Count exact I/O steps of backup_linked.
        let (probe_disk, cfg, expected_model, first_gen) = setup(200, with_first);
        let probe_steps = IoSteps::new();
        let mut store =
            DiskViewStore::open_runs(probe_steps.wrap(probe_disk.dir(DIR)), cfg.clone())
                .expect("reopen probe");
        let start = probe_steps.count();
        let target_pos = store.checkpoint();
        let target_res = store
            .backup_linked(1, Some(anchor_for(target_pos, 7)))
            .expect("probe backup");
        let end = probe_steps.count();
        let target_gen = target_res.generation;
        assert!(end > start + 5, "too few steps: {start}..{end}");

        for (mode_idx, (mode_name, faults)) in crash_modes.iter().enumerate() {
            let mut saw_incomplete = false;
            let mut saw_complete = false;
            for step in (start + 1)..=end {
                let seed =
                    10_000 + (u64::from(with_first) * 1_000) + (mode_idx as u64 * 200) + step;
                let (disk, cfg, _, _) = setup(seed, with_first);
                disk.set_faults(faults.clone());
                let crash_disk = disk.clone();
                let steps = IoSteps::crash_at(step, move || crash_disk.crash());
                let mut store = DiskViewStore::open_runs(steps.wrap(disk.dir(DIR)), cfg.clone())
                    .expect("reopen");
                let _ = store.backup_linked(1, Some(anchor_for(target_pos, 7)));
                assert!(
                    steps.crashed(),
                    "with_first={with_first} {mode_name} step {step} did not fire"
                );
                drop(store);
                disk.set_faults(Faults::default());

                let root = disk.dir(DIR);
                let new_complete = match root
                    .open_subdir(&backup_dir_name(target_gen))
                    .expect("open target subdir")
                {
                    None => None,
                    Some(bk_dir) => {
                        let rec = is_complete_backup(&*bk_dir, target_gen).unwrap_or_else(|e| {
                            panic!(
                                "with_first={with_first} {mode_name} step {step}: corrupt partial \
                                 backup: {e}"
                            )
                        });
                        if rec.is_some() {
                            let chk = DiskViewStore::check_backup(&*bk_dir).expect("check_backup");
                            assert!(
                                chk.is_clean(),
                                "with_first={with_first} {mode_name} step {step}: {chk}"
                            );
                        }
                        rec
                    }
                };
                if new_complete.is_some() {
                    saw_complete = true;
                } else {
                    saw_incomplete = true;
                }

                if let Some(g1) = first_gen {
                    let old_complete = root
                        .open_subdir(&backup_dir_name(g1))
                        .expect("open old subdir")
                        .and_then(|d| {
                            let r = is_complete_backup(&*d, g1).unwrap_or_else(|e| {
                                panic!(
                                    "with_first={with_first} {mode_name} step {step}: corrupt old \
                                     backup: {e}"
                                )
                            });
                            if r.is_some() {
                                assert!(
                                    DiskViewStore::check_backup(&*d)
                                        .expect("check old")
                                        .is_clean()
                                );
                            }
                            r
                        });
                    assert!(
                        old_complete.is_some() || new_complete.is_some(),
                        "with_first={with_first} {mode_name} step {step}: lost both old and new \
                         backups"
                    );
                }

                // Store reopens cleanly and can complete the backup on retry.
                let mut reopened =
                    DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("reopen after");
                assert_eq!(reopened.damage(), None);
                assert_eq!(read_all(&reopened), expected_model);
                let retry = reopened
                    .backup_linked(1, Some(anchor_for(target_pos, 7)))
                    .expect("retry backup");
                assert_eq!(retry.position, target_pos);
                let final_bk = disk
                    .dir(DIR)
                    .open_subdir(&backup_dir_name(retry.generation))
                    .expect("open final")
                    .expect("final exists");
                assert!(
                    DiskViewStore::check_backup(&*final_bk)
                        .expect("check final")
                        .is_clean()
                );
            }
            assert!(
                saw_incomplete,
                "with_first={with_first} {mode_name}: expected at least one incomplete step"
            );
            assert!(
                saw_complete || !with_first,
                "with_first={with_first} {mode_name}: expected at least one complete step"
            );
        }
    }
}

#[test]
fn backup_flushes_both_tables_online_and_offline_before_linking() {
    // Subtest A: Direct backup_linked with changes in BOTH frozen and active tables.
    // With table_bytes = 2 * unit, journal_bound = 3 * unit; each 1-unit frame plus
    // its mark takes 2 * unit, so two small commits freeze a table and one following
    // commit fits strictly in the active table without waiting on the frozen table.
    let disk = SimDisk::new(301, SimClock::new(0));
    let unit = disk.dir(DIR).write_unit();
    let cfg = DiskViewConfig {
        pace: 0, // Hold flushes in frozen table until waited.
        table_bytes: (unit as u64) * 2,
        ..config_for_unit(unit)
    };
    let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
    let mut model = ModelMap::new();

    // Base commits frozen and flushed explicitly via step() into a run.
    let mut b1 = ViewBatch::new();
    b1.put(b"base/keep".to_vec(), vec![0x11; 350]);
    b1.put(b"base/drop_in_frozen".to_vec(), vec![0x22; 300]);
    apply_model(&mut model, &b1);
    store.commit(&b1, Lsn(1)).expect("c1");
    let b1b = put_batch("base/drop_in_active", vec![0x33; 100]);
    apply_model(&mut model, &b1b);
    store.commit(&b1b, Lsn(2)).expect("c2");
    while store.step().expect("step") > 0 {}
    assert_eq!(store.stats().frozen_bytes, 0);
    assert_eq!(store.stats().active_bytes, 0);

    // Two commits reach journal_bound (4 * unit >= 3 * unit) and freeze (pace = 0 holds them).
    let b2a = put_batch("frozen/a", vec![0x44; 350]);
    apply_model(&mut model, &b2a);
    store.commit(&b2a, Lsn(3)).expect("c3");
    let mut b2b = ViewBatch::new();
    b2b.put(b"frozen/b".to_vec(), vec![0x55; 350]);
    b2b.delete(b"base/drop_in_frozen".to_vec());
    apply_model(&mut model, &b2b);
    store.commit(&b2b, Lsn(4)).expect("c4");
    assert!(
        store.stats().frozen_bytes > 0,
        "expected non-empty frozen table"
    );

    // Next commit (2 * unit < 3 * unit) stays in active table without waiting on frozen.
    let mut b3 = ViewBatch::new();
    b3.put(b"active/x".to_vec(), b"from-active".to_vec());
    b3.put(b"frozen/a".to_vec(), b"overridden-in-active".to_vec());
    b3.delete(b"base/drop_in_active".to_vec());
    apply_model(&mut model, &b3);
    store.commit(&b3, Lsn(5)).expect("c5");
    let st_before = store.stats();
    assert!(st_before.frozen_bytes > 0, "frozen table must hold changes");
    assert!(st_before.active_bytes > 0, "active table must hold changes");

    let a5 = anchor_for(Lsn(5), 33);
    let res = store.backup_linked(0, Some(a5)).expect("backup_linked");
    assert_eq!(res.position, Lsn(5));
    let st_after = store.stats();
    assert_eq!(st_after.frozen_bytes, 0, "frozen table must be flushed");
    assert_eq!(st_after.active_bytes, 0, "active table must be flushed");

    // Copy backup off-device and restore into a brand-new directory; verify EVERY key.
    let bk_src = disk
        .dir(DIR)
        .open_subdir(&backup_dir_name(res.generation))
        .expect("open bk")
        .expect("bk exists");
    let copy_disk = SimDisk::new(302, SimClock::new(0));
    copy_dir_files(&*bk_src, &*copy_disk.dir("copy"));
    let target_dir = copy_disk.dir("restored");
    let oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(5)).with_anchor(Lsn(5), a5);
    DiskViewStore::restore_from_copy(&*target_dir, &*copy_disk.dir("copy"), &cfg, 0, &oracle)
        .expect("restore copy");
    let restored = DiskViewStore::open_runs(target_dir, cfg.clone()).expect("open restored");
    assert_eq!(restored.checkpoint(), Lsn(5));
    assert_eq!(read_all(&restored), model);

    // Subtest B: Online backup via DiskViewHandle (single-threaded ticket AND multi-threaded wait).
    let handle = store.handle();
    assert!(
        store
            .serve(|_| Some(anchor_for(Lsn(5), 1)))
            .expect("idle serve")
            .is_none(),
        "serve must return Ok(None) when no backup is pending"
    );

    let b4a = put_batch("frozen/c", vec![0x66; 350]);
    apply_model(&mut model, &b4a);
    store.commit(&b4a, Lsn(6)).expect("c6");
    let b4b = put_batch("frozen/d", vec![0x67; 350]);
    apply_model(&mut model, &b4b);
    store.commit(&b4b, Lsn(7)).expect("c7");
    let b5 = put_batch("active/y", b"online-active");
    apply_model(&mut model, &b5);
    store.commit(&b5, Lsn(8)).expect("c8");
    assert!(store.stats().frozen_bytes > 0);
    assert!(store.stats().active_bytes > 0);

    let mut ticket = handle.request_backup(0).expect("queue online backup");
    assert!(handle.has_pending_backup());
    assert!(ticket.try_take().is_none());
    // Second concurrent request is rejected while the single slot is occupied.
    assert!(matches!(
        handle.request_backup(0),
        Err(StoreError::Invalid(_))
    ));

    let a8 = anchor_for(Lsn(8), 55);
    let mut queried = None;
    let served = store
        .serve(|p| {
            queried = Some(p);
            Some(a8)
        })
        .expect("serve")
        .expect("served backup");
    assert_eq!(queried, Some(Lsn(8)));
    assert_eq!(served.position, Lsn(8));
    let from_ticket = ticket.try_take().expect("ticket ready").expect("ticket ok");
    assert_eq!(from_ticket, served);

    let bk8_src = disk
        .dir(DIR)
        .open_subdir(&backup_dir_name(served.generation))
        .expect("open bk8")
        .expect("bk8");
    copy_dir_files(&*bk8_src, &*copy_disk.dir("copy8"));
    let oracle8 = StaticLogOracle::new(Some(Lsn(1)), Lsn(8)).with_anchor(Lsn(8), a8);
    DiskViewStore::restore_from_copy(
        &*copy_disk.dir("restored8"),
        &*copy_disk.dir("copy8"),
        &cfg,
        0,
        &oracle8,
    )
    .expect("restore online backup");
    let r8 = DiskViewStore::open_runs(copy_disk.dir("restored8"), cfg.clone()).expect("open r8");
    assert_eq!(r8.checkpoint(), Lsn(8));
    assert_eq!(read_all(&r8), model);

    // Blocking handle.backup() served from another OS thread, with empty-batch checkpoint advance!
    store
        .commit(&ViewBatch::new(), Lsn(12))
        .expect("empty batch checkpoint advance");
    assert_eq!(store.stats().active_bytes, 0);
    let bg_handle = store.handle();
    let worker = thread::spawn(move || bg_handle.backup(0));
    while !handle.has_pending_backup() {
        thread::sleep(Duration::from_millis(1));
    }
    let a12 = anchor_for(Lsn(12), 12);
    store.serve(|p| Some(anchor_for(p, 12))).expect("serve 12");
    let bg_res = worker.join().expect("join").expect("bg backup");
    assert_eq!(bg_res.position, Lsn(12));
    assert_eq!(bg_res.anchor, Some(a12));

    // Pending ticket wakes with BrokenPipe if store is dropped before serve().
    let orphan_ticket = handle.request_backup(0).expect("queue orphan");
    drop(store);
    let err = orphan_ticket.wait().expect_err("closed store error");
    assert!(
        matches!(err, StoreError::Io(ref io) if io.kind() == io::ErrorKind::BrokenPipe),
        "{err:?}"
    );

    // Subtest C: Offline backup flushes both journal-replayed frozen and active data.
    let off_disk = SimDisk::new(303, SimClock::new(0));
    let mut off_model = ModelMap::new();
    {
        let mut s = DiskViewStore::open_runs(off_disk.dir(DIR), cfg.clone()).expect("open off");
        let c1 = put_batch("off/1", vec![0x77; 350]);
        apply_model(&mut off_model, &c1);
        s.commit(&c1, Lsn(1)).expect("off c1");
        let c2 = put_batch("off/2", vec![0x88; 350]);
        apply_model(&mut off_model, &c2);
        s.commit(&c2, Lsn(2)).expect("off c2");
        let c3 = put_batch("off/3", b"in-active-at-close");
        apply_model(&mut off_model, &c3);
        s.commit(&c3, Lsn(3)).expect("off c3");
        assert!(s.stats().frozen_bytes > 0);
        assert!(s.stats().active_bytes > 0);
    }
    let a3 = anchor_for(Lsn(3), 99);
    let off_res = DiskViewStore::backup_offline(off_disk.dir(DIR), &cfg, 0, |p| {
        assert_eq!(p, Lsn(3));
        Some(a3)
    })
    .expect("offline backup");
    assert_eq!(off_res.position, Lsn(3));
    let off_bk = off_disk
        .dir(DIR)
        .open_subdir(&backup_dir_name(off_res.generation))
        .expect("open off bk")
        .expect("off bk");
    let off_copy = SimDisk::new(304, SimClock::new(0));
    copy_dir_files(&*off_bk, &*off_copy.dir("copy"));
    let off_oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(3)).with_anchor(Lsn(3), a3);
    DiskViewStore::restore_from_copy(
        &*off_copy.dir("restored"),
        &*off_copy.dir("copy"),
        &cfg,
        0,
        &off_oracle,
    )
    .expect("restore off backup");
    let off_restored =
        DiskViewStore::open_runs(off_copy.dir("restored"), cfg).expect("open off restored");
    assert_eq!(off_restored.checkpoint(), Lsn(3));
    assert_eq!(read_all(&off_restored), off_model);
}

#[test]
fn offline_and_online_check_read_outside_cache_report_counts_and_write_mark() {
    let disk = SimDisk::new(401, SimClock::new(1_700_000_000_000_000_000));
    let unit = disk.dir(DIR).write_unit();
    let cfg = config_for_unit(unit);
    // table_bytes = 4 * unit gives journal_bound = 6 * unit: every 3 small commits
    // freeze cleanly into a run, leaving 2 trailing commits unflushed in the journal.
    let chk_cfg = DiskViewConfig {
        table_bytes: (unit as u64) * 4,
        ..cfg.clone()
    };
    let mut store =
        DiskViewStore::open_runs_with_clock(disk.dir(DIR), chk_cfg.clone(), Arc::new(disk.clock()))
            .expect("open");
    for i in 1..=5u64 {
        store
            .commit(
                &put_batch(format!("item/{i:02}"), vec![i as u8; 320]),
                Lsn(i),
            )
            .expect("commit");
    }
    store.commit(&del_batch("item/01"), Lsn(6)).expect("del");
    while store.step().expect("step") > 0 {}
    assert_eq!(store.stats().frozen_bytes, 0);
    assert_eq!(store.stats().active_bytes, 0);
    // Keep two un-flushed commits in the journal so journal_records_read >= 2.
    store
        .commit(&put_batch("tail/1", b"t1"), Lsn(7))
        .expect("tail 1");
    store
        .commit(&put_batch("tail/2", b"t2"), Lsn(8))
        .expect("tail 2");
    assert!(store.stats().active_bytes > 0);

    // Warm the block cache and snapshot all cache/handle counters.
    assert!(store.get(b"item/02").expect("get").is_some());
    let before = store.stats();
    assert!(before.cache_bytes > 0, "cache should be warm");

    // Online check via DiskViewHandle must bypass both block cache and handle cache.
    let handle = store.handle();
    let online = handle.check().expect("online check");
    assert!(online.is_clean(), "{online}");
    assert!(!online.has_whole_view_proof());
    assert_eq!(online.manifests_read, 1);
    assert!(online.manifest_bytes_read >= unit as u64);
    assert!(online.runs_read >= 1);
    assert!(online.blocks_read >= online.runs_read * 4);
    assert!(online.data_blocks_read >= 1);
    assert!(online.index_blocks_read >= 1);
    assert!(online.filter_blocks_read >= 1);
    assert!(online.entries_read >= 5);
    assert!(online.deletes_read >= 1);
    assert!(online.journal_segments_read >= 1);
    assert!(online.journal_records_read >= 2);
    assert!(online.total_bytes_read > online.run_bytes_read);
    assert!(online.to_string().starts_with("clean:"));

    let after = store.stats();
    assert_eq!(after.cache_bytes, before.cache_bytes);
    assert_eq!(after.cache_hits, before.cache_hits);
    assert_eq!(after.cache_misses, before.cache_misses);
    assert_eq!(after.open_files, before.open_files);
    assert_eq!(after.open_file_evictions, before.open_file_evictions);

    // Transient read I/O error returns Io and does NOT write a DAMAGE mark.
    disk.fail_next_reads_in(DIR, 1);
    assert!(matches!(handle.check(), Err(StoreError::Io(_))));
    assert_eq!(store.damage(), None);
    assert!(!disk.dir(DIR).exists("DAMAGE").expect("exists"));

    // Offline check on an unmarked stopped clean view is clean and does NOT grant a mark-clearing proof.
    drop(store);
    let offline =
        DiskViewStore::check_dir_with_clock(&*disk.dir(DIR), &disk.clock()).expect("offline check");
    assert!(offline.is_clean(), "{offline}");
    assert!(!offline.has_whole_view_proof());
    assert!(!offline.already_marked);
    assert!(!offline.mark_written);
    assert_eq!(offline.checkpoint, Lsn(8));
    assert!(offline.journal_records_read >= 2);

    // Already-marked clean view is STILL checked completely and mark is NOT removed.
    plant_damage_mark(&*disk.dir(DIR), "DAMAGE", 32);
    let marked_clean = DiskViewStore::check_dir_with_clock(&*disk.dir(DIR), &disk.clock())
        .expect("check marked clean");
    assert!(marked_clean.is_clean());
    assert!(marked_clean.already_marked);
    assert!(!marked_clean.mark_written);
    assert!(marked_clean.has_whole_view_proof());
    assert!(disk.dir(DIR).exists("DAMAGE").expect("mark preserved"));
    disk.dir(DIR).remove("DAMAGE").expect("cleanup");
    disk.dir(DIR).sync().expect("sync");

    // Online check catches a rotted run block, writes DAMAGE, and refuses subsequent calls.
    let (_, manifest) = highest_manifest(&*disk.dir(DIR));
    let r1 = run_file_name(manifest.runs[0].meta.header.run);
    let store = DiskViewStore::open_runs_with_clock(disk.dir(DIR), chk_cfg, Arc::new(disk.clock()))
        .expect("reopen");
    let handle = store.handle();
    // Corrupt data block unit 1 after warming cache so cached reads wouldn't see it.
    let _ = store.get(b"item/02");
    assert!(disk.corrupt(DIR, &r1, unit as u64 + 40, 0x04));
    let bad_online = handle.check().expect("online check returns report");
    assert!(!bad_online.is_clean());
    assert!(bad_online.mark_written);
    let f = bad_online.first_finding.as_ref().expect("finding");
    assert_eq!(f.kind, CheckFileKind::Run);
    assert_eq!(f.file, r1);
    assert_eq!(f.unit, 1);
    assert_ne!(f.expected_crc, f.found_crc);
    assert!(bad_online.to_string().starts_with("damaged:"));
    let dmg_text = store.damage().expect("store marked");
    assert!(disk.durable_names(DIR).iter().any(|n| n == "DAMAGE"));
    assert!(matches!(handle.check(), Err(StoreError::Corrupt(t)) if t == dmg_text));
    assert!(matches!(store.get(b"item/02"), Err(StoreError::Corrupt(t)) if t == dmg_text));
    drop(store);

    // Offline check reports run, manifest, vouched journal, last journal, and orphan-runs findings.
    // (a) Manifest corruption
    let d_mf = SimDisk::new(402, SimClock::new(0));
    {
        let mut s = DiskViewStore::open_runs(d_mf.dir(DIR), cfg.clone()).expect("open");
        s.commit(&put_batch("k", vec![1u8; 400]), Lsn(1))
            .expect("c1");
    }
    let (g, _) = highest_manifest(&*d_mf.dir(DIR));
    assert!(d_mf.corrupt(DIR, &manifest_file_name(g), 120, 0x20));
    let r_mf = DiskViewStore::check_dir_with_clock(&*d_mf.dir(DIR), &d_mf.clock()).expect("chk");
    assert!(r_mf.mark_written);
    assert_eq!(
        r_mf.first_finding.as_ref().expect("finding").kind,
        CheckFileKind::Manifest
    );
    assert!(d_mf.durable_names(DIR).iter().any(|n| n == "DAMAGE"));

    // (b) Very last unvouched journal record corruption (1 commit only).
    let d_j = SimDisk::new(403, SimClock::new(0));
    let jcfg = DiskViewConfig {
        table_bytes: 128 << 10,
        ..cfg.clone()
    };
    {
        let mut s = DiskViewStore::open_runs(d_j.dir(DIR), jcfg.clone()).expect("open");
        s.commit(&put_batch("only", b"value"), Lsn(1)).expect("c1");
    }
    // Unit 0 = header, unit 1 = mark(0), unit 2 = frame(1).
    assert!(d_j.corrupt(
        JOURNAL,
        SEG1,
        2 * unit as u64 + BATCH_HEADER as u64 + 6,
        0x40
    ));
    let r_j = DiskViewStore::check_dir_with_clock(&*d_j.dir(DIR), &d_j.clock()).expect("chk j");
    assert!(r_j.mark_written);
    let fj = r_j.first_finding.as_ref().expect("journal finding");
    assert_eq!(fj.kind, CheckFileKind::Journal);
    assert_eq!(fj.unit, 2);

    // (c) Runs with no manifest.
    let d_nomf = SimDisk::new(404, SimClock::new(0));
    {
        let mut s = DiskViewStore::open_runs(d_nomf.dir(DIR), cfg.clone()).expect("open");
        s.commit(&put_batch("k", vec![9u8; 600]), Lsn(1))
            .expect("c1");
    }
    for name in d_nomf.dir(DIR).list().expect("list") {
        if parse_manifest_name(&name).is_some() {
            d_nomf.dir(DIR).remove(&name).expect("rm manifest");
        }
    }
    d_nomf.dir(DIR).sync().expect("sync");
    let r_nomf =
        DiskViewStore::check_dir_with_clock(&*d_nomf.dir(DIR), &d_nomf.clock()).expect("chk nomf");
    assert!(r_nomf.mark_written);
    assert_eq!(
        r_nomf.first_finding.as_ref().expect("finding").kind,
        CheckFileKind::Directory
    );

    // (d) Online check catches rotted committed journal record.
    let d_jo = SimDisk::new(405, SimClock::new(0));
    let mut s_jo = DiskViewStore::open_runs_with_clock(d_jo.dir(DIR), jcfg, Arc::new(d_jo.clock()))
        .expect("open jo");
    s_jo.commit(&put_batch("j1", b"one"), Lsn(1)).expect("j1");
    let h_jo = s_jo.handle();
    assert!(d_jo.corrupt(
        JOURNAL,
        SEG1,
        2 * unit as u64 + BATCH_HEADER as u64 + 6,
        0x08
    ));
    let r_jo = h_jo.check().expect("online journal check");
    assert!(!r_jo.is_clean());
    assert!(r_jo.mark_written);
    assert_eq!(
        r_jo.first_finding.as_ref().expect("finding").kind,
        CheckFileKind::Journal
    );
    assert!(s_jo.damage().is_some());
}

#[test]
fn restore_paths_a_b_and_b_prime_with_refusals_and_new_epoch() {
    let disk = SimDisk::new(501, SimClock::new(0));
    let unit = disk.dir(DIR).write_unit();
    let cfg = DiskViewConfig {
        table_bytes: (unit as u64) * 2,
        ..config_for_unit(unit)
    };
    let mut model_at_bk = ModelMap::new();
    let mut model_full = ModelMap::new();

    let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
    for i in 1..=3u64 {
        let b = put_batch(format!("k/{i:02}"), vec![i as u8; 560]);
        apply_model(&mut model_at_bk, &b);
        apply_model(&mut model_full, &b);
        store.commit(&b, Lsn(i)).expect("commit");
    }
    let a3 = anchor_for(Lsn(3), 501);
    let bk = store.backup_linked(1, Some(a3)).expect("backup at 3");

    // Copy backup off-device before any corruption.
    let off_disk = SimDisk::new(502, SimClock::new(0));
    let bk_dir = disk
        .dir(DIR)
        .open_subdir(&backup_dir_name(bk.generation))
        .expect("open bk")
        .expect("bk");
    copy_dir_files(&*bk_dir, &*off_disk.dir("copy"));

    // Commit two batches to freeze and flush a new run AFTER the backup, plus
    // one small commit kept unflushed in the active table and journal.
    let b4a = put_batch("k/04", vec![4u8; 560]);
    apply_model(&mut model_full, &b4a);
    store.commit(&b4a, Lsn(4)).expect("commit 4");
    let b4b = put_batch("k/04b", vec![0x4b; 560]);
    apply_model(&mut model_full, &b4b);
    store.commit(&b4b, Lsn(5)).expect("commit 5");
    while store.step().expect("step") > 0 {}
    assert_eq!(store.stats().frozen_bytes, 0);
    assert_eq!(store.stats().active_bytes, 0);
    let b5 = put_batch("k/05_journal", b"tail-kept-by-put-run");
    apply_model(&mut model_full, &b5);
    store.commit(&b5, Lsn(6)).expect("commit 6");
    assert!(store.stats().active_bytes > 0);
    drop(store);

    let (_, mf_full) = highest_manifest(&*disk.dir(DIR));
    let (_, mf_bk) = highest_manifest(&*off_disk.dir("copy"));
    let bk_run_ids: BTreeSet<u64> = mf_bk.runs.iter().map(|r| r.meta.header.run).collect();
    let shared_run_id = *bk_run_ids.iter().next().expect("shared run");
    let newer_run_id = mf_full
        .runs
        .iter()
        .map(|r| r.meta.header.run)
        .find(|id| !bk_run_ids.contains(id))
        .expect("newer run not in backup");

    // Case 1: Path (a) SUCCEEDS with genuine hard links when damage is ONLY in `newer_run_id`.
    let d_a_ok = SimDisk::new(503, SimClock::new(0));
    copy_dir_files(&*disk.dir(DIR), &*d_a_ok.dir(DIR));
    let j_dst = d_a_ok.dir(DIR).subdir("journal").expect("j");
    copy_dir_files(&*disk.dir(JOURNAL), &*j_dst);
    let bk_sub_name = backup_dir_name(bk.generation);
    let bk_dst = d_a_ok.dir(DIR).subdir(&bk_sub_name).expect("bk");
    for &rid in &bk_run_ids {
        let rname = run_file_name(rid);
        d_a_ok
            .dir(DIR)
            .link_into(&rname, &bk_sub_name, &rname)
            .expect("link shared run");
    }
    write_file_bytes(
        &*bk_dst,
        BACKUP_RECORD_NAME,
        &read_file_bytes(&*off_disk.dir("copy"), BACKUP_RECORD_NAME),
    );
    let bk_mname = manifest_file_name(bk.generation);
    write_file_bytes(
        &*bk_dst,
        &bk_mname,
        &read_file_bytes(&*off_disk.dir("copy"), &bk_mname),
    );
    d_a_ok.dir(DIR).sync().expect("sync");
    assert!(d_a_ok.corrupt(DIR, &run_file_name(newer_run_id), unit as u64 + 40, 0x01));
    assert!(
        DiskViewStore::check_dir(&*d_a_ok.dir(DIR))
            .expect("check")
            .mark_written
    );
    let oracle_3 = StaticLogOracle::new(Some(Lsn(1)), Lsn(6)).with_anchor(Lsn(3), a3);
    let rep_a =
        DiskViewStore::restore_from_backup(&*d_a_ok.dir(DIR), bk.generation, &cfg, 1, &oracle_3)
            .expect("path (a) succeeds when newer run damaged");
    assert_eq!(rep_a.path, RestorePath::OwnBackup);
    assert_eq!(rep_a.position, Lsn(3));
    assert_eq!(rep_a.new_epoch, 2);
    assert!(!d_a_ok.dir(DIR).exists("DAMAGE").expect("exists"));
    assert!(
        !d_a_ok
            .dir(DIR)
            .exists(&run_file_name(newer_run_id))
            .expect("newer run swept")
    );
    let mut s_a = DiskViewStore::open_runs(d_a_ok.dir(DIR), cfg.clone()).expect("open a");
    assert_eq!(s_a.checkpoint(), Lsn(3));
    assert_eq!(read_all(&s_a), model_at_bk);
    // Commit after restore in the new epoch, crash, and reopen: no new record is skipped.
    s_a.commit(&put_batch("after/a", b"v4"), Lsn(4))
        .expect("commit after restore");
    s_a.commit(&put_batch("after/b", b"v5"), Lsn(5))
        .expect("commit 2 after restore");
    drop(s_a);
    d_a_ok.crash();
    let s_a2 = DiskViewStore::open_runs(d_a_ok.dir(DIR), cfg.clone()).expect("reopen a2");
    assert_eq!(s_a2.checkpoint(), Lsn(5));
    assert_eq!(s_a2.get(b"after/a").expect("g"), Some(b"v4".to_vec()));
    assert_eq!(s_a2.get(b"after/b").expect("g"), Some(b"v5".to_vec()));

    // Case 2: Corrupt `shared_run_id` (hard-linked inside backup-<gen>/) -> path (a) MUST BE REFUSED!
    assert!(disk.corrupt(DIR, &run_file_name(shared_run_id), unit as u64 + 40, 0x02));
    assert!(
        DiskViewStore::check_dir(&*disk.dir(DIR))
            .expect("check shared")
            .mark_written
    );
    let before_a_refuse = snapshot_tree(&*disk.dir(DIR), &[bk.generation]);
    let err_a =
        DiskViewStore::restore_from_backup(&*disk.dir(DIR), bk.generation, &cfg, 1, &oracle_3)
            .expect_err("path (a) must refuse shared bad block");
    assert!(matches!(err_a, StoreError::Corrupt(_)), "{err_a:?}");
    assert_eq!(
        snapshot_tree(&*disk.dir(DIR), &[bk.generation]),
        before_a_refuse,
        "refused path (a) must leave directory byte-identical"
    );

    // Case 3: Path (b') `put_run` refusals leave directory byte-identical, then real copy succeeds
    // and preserves `k/04` AND unflushed journal record `k/05_journal` with NO log needed!
    let err_missing_num = DiskViewStore::put_run(&*disk.dir(DIR), &*off_disk.dir("copy"), 9999)
        .expect_err("unknown run refused");
    assert!(matches!(err_missing_num, StoreError::Invalid(_)));
    let bad_copy = SimDisk::new(504, SimClock::new(0));
    copy_dir_files(&*off_disk.dir("copy"), &*bad_copy.dir("bad"));
    // Corrupt block in replacement run.
    assert!(bad_copy.corrupt("bad", &run_file_name(shared_run_id), unit as u64 + 40, 0x10));
    assert!(matches!(
        DiskViewStore::put_run(&*disk.dir(DIR), &*bad_copy.dir("bad"), shared_run_id),
        Err(StoreError::Corrupt(_))
    ));
    // Wrong run (different header CRC) placed under shared_run_id's file name.
    let other_run = bk_run_ids
        .iter()
        .copied()
        .find(|&id| id != shared_run_id)
        .unwrap_or(newer_run_id);
    let wrong_bytes = read_file_bytes(&*disk.dir(DIR), &run_file_name(other_run));
    write_file_bytes(
        &*bad_copy.dir("wrong"),
        &run_file_name(shared_run_id),
        &wrong_bytes,
    );
    assert!(matches!(
        DiskViewStore::put_run(&*disk.dir(DIR), &*bad_copy.dir("wrong"), shared_run_id),
        Err(StoreError::Corrupt(_))
    ));
    assert_eq!(
        snapshot_tree(&*disk.dir(DIR), &[bk.generation]),
        before_a_refuse,
        "refused put_run must leave directory byte-identical"
    );

    // If a second run is also damaged, put_run replaces run 1 but keeps DAMAGE until run 2 is fixed.
    let second_run_bytes = read_file_bytes(&*disk.dir(DIR), &run_file_name(newer_run_id));
    write_file_bytes(
        &*off_disk.dir("extra"),
        &run_file_name(newer_run_id),
        &second_run_bytes,
    );
    assert!(disk.corrupt(DIR, &run_file_name(newer_run_id), unit as u64 + 40, 0x04));
    let err_partial =
        DiskViewStore::put_run(&*disk.dir(DIR), &*off_disk.dir("copy"), shared_run_id)
            .expect_err("second damaged run must keep DAMAGE");
    assert!(matches!(err_partial, StoreError::Corrupt(_)));
    assert!(disk.dir(DIR).exists("DAMAGE").expect("DAMAGE kept"));

    let rep_bp = DiskViewStore::put_run(&*disk.dir(DIR), &*off_disk.dir("extra"), newer_run_id)
        .expect("put_run succeeds once second run is replaced");
    assert_eq!(rep_bp.path, RestorePath::SingleRun);
    assert_eq!(rep_bp.position, Lsn(6));
    assert!(!disk.dir(DIR).exists("DAMAGE").expect("DAMAGE cleared"));
    let s_bp = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open after b'");
    assert_eq!(s_bp.checkpoint(), Lsn(6));
    assert_eq!(read_all(&s_bp), model_full);
    drop(s_bp);

    // Case 4: Path (b) from off-device copy passes after another corruption, and checks refusals.
    assert!(disk.corrupt(DIR, &run_file_name(shared_run_id), unit as u64 + 40, 0x80));
    assert!(
        DiskViewStore::check_dir(&*disk.dir(DIR))
            .expect("check before b")
            .mark_written
    );
    // Log released past P + 1 (= 4) -> refused.
    let short_log = StaticLogOracle::new(Some(Lsn(5)), Lsn(6)).with_anchor(Lsn(3), a3);
    assert!(matches!(
        DiskViewStore::restore_from_copy(
            &*disk.dir(DIR),
            &*off_disk.dir("copy"),
            &cfg,
            1,
            &short_log
        ),
        Err(StoreError::Invalid(_))
    ));
    // Wrong local replica -> refused.
    assert!(matches!(
        DiskViewStore::restore_from_copy(
            &*disk.dir(DIR),
            &*off_disk.dir("copy"),
            &cfg,
            2,
            &oracle_3
        ),
        Err(StoreError::Invalid(_))
    ));
    // Backup missing BACKUP record -> refused.
    let no_rec = SimDisk::new(505, SimClock::new(0));
    copy_dir_files(&*off_disk.dir("copy"), &*no_rec.dir("nr"));
    no_rec
        .dir("nr")
        .remove(BACKUP_RECORD_NAME)
        .expect("rm BACKUP");
    no_rec.dir("nr").sync().expect("sync");
    assert!(matches!(
        DiskViewStore::restore_from_copy(&*disk.dir(DIR), &*no_rec.dir("nr"), &cfg, 1, &oracle_3),
        Err(StoreError::Corrupt(_))
    ));
    // Valid path (b) passes.
    let rep_b = DiskViewStore::restore_from_copy(
        &*disk.dir(DIR),
        &*off_disk.dir("copy"),
        &cfg,
        1,
        &oracle_3,
    )
    .expect("path (b) succeeds");
    assert_eq!(rep_b.path, RestorePath::OffDeviceCopy);
    assert_eq!(rep_b.position, Lsn(3));
    assert_eq!(rep_b.new_epoch, 2);
    let s_b = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open after b");
    assert_eq!(s_b.checkpoint(), Lsn(3));
    assert_eq!(read_all(&s_b), model_at_bk);
    drop(s_b);

    // Backup with anchor = None repairs its OWN replica (1), and is refused for replica 2.
    let no_anc_disk = SimDisk::new(506, SimClock::new(0));
    let mut s_na = DiskViewStore::open_runs(no_anc_disk.dir(DIR), cfg.clone()).expect("open na");
    s_na.commit(&put_batch("solo", b"ok"), Lsn(1)).expect("c1");
    let na_bk = s_na
        .backup_copy(&*no_anc_disk.dir("cp"), 1, None)
        .expect("copy");
    assert_eq!(na_bk.anchor, None);
    drop(s_na);
    let oracle_1 = StaticLogOracle::new(Some(Lsn(1)), Lsn(1));
    let err_wrong_rep = DiskViewStore::restore_from_copy(
        &*no_anc_disk.dir(DIR),
        &*no_anc_disk.dir("cp"),
        &cfg,
        2,
        &oracle_1,
    )
    .expect_err("unanchored backup refused on another replica");
    assert!(
        err_wrong_rep.to_string().contains("no chain hash"),
        "{err_wrong_rep}"
    );
    DiskViewStore::restore_from_copy(
        &*no_anc_disk.dir(DIR),
        &*no_anc_disk.dir("cp"),
        &cfg,
        1,
        &oracle_1,
    )
    .expect("unanchored backup accepted on own replica");
}

#[test]
fn restore_path_c_peer_all_refusals_leave_directory_byte_identical_and_success() {
    let unit = 4096usize;
    let peer_cfg = DiskViewConfig {
        journal_secret: 0xbbbb_bbbb_bbbb_bbbb,
        ..config_for_unit(unit)
    };
    let recv_cfg = DiskViewConfig {
        journal_secret: 0xaaaa_aaaa_aaaa_aaaa,
        ..config_for_unit(unit)
    };

    // Build peer view (replica 2) up to Lsn(4) and take anchored backup.
    let peer_disk = SimDisk::new(601, SimClock::new(0));
    let mut peer_model = ModelMap::new();
    let a4 = anchor_for(Lsn(4), 601);
    {
        let mut peer = DiskViewStore::open_runs(peer_disk.dir(DIR), peer_cfg.clone()).expect("p");
        for i in 1..=4u64 {
            let b = put_batch(format!("peer/{i:02}"), vec![i as u8; 500]);
            apply_model(&mut peer_model, &b);
            peer.commit(&b, Lsn(i)).expect("pc");
        }
        peer.backup_copy(&*peer_disk.dir("good_bk"), 2, Some(a4))
            .expect("peer backup");
        peer.backup_copy(&*peer_disk.dir("no_anchor_bk"), 2, None)
            .expect("peer backup no anchor");
    }

    // Build receiver view (replica 1), corrupt its run, mark DAMAGE + leftover DAMAGE.tmp.
    let recv_disk = SimDisk::new(602, SimClock::new(0));
    {
        let mut recv = DiskViewStore::open_runs(recv_disk.dir(DIR), recv_cfg.clone()).expect("r");
        for i in 1..=2u64 {
            recv.commit(&put_batch(format!("old/{i:02}"), vec![0x99; 500]), Lsn(i))
                .expect("rc");
        }
    }
    let (_, recv_mf) = highest_manifest(&*recv_disk.dir(DIR));
    let recv_run = run_file_name(recv_mf.runs[0].meta.header.run);
    assert!(recv_disk.corrupt(DIR, &recv_run, unit as u64 + 40, 0x01));
    assert!(
        DiskViewStore::check_dir(&*recv_disk.dir(DIR))
            .expect("mark recv")
            .mark_written
    );
    plant_damage_mark(&*recv_disk.dir(DIR), "DAMAGE.tmp", 16);

    let baseline = snapshot_tree(&*recv_disk.dir(DIR), &[]);
    let good_oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(5)).with_anchor(Lsn(4), a4);

    let clone_good = |tag: u64| -> (SimDisk, Arc<dyn Dir>) {
        let d = SimDisk::new(620 + tag, SimClock::new(0));
        let dir = d.dir("bk");
        copy_dir_files(&*peer_disk.dir("good_bk"), &*dir);
        (d, dir)
    };

    let assert_refused = |label: &str, res: Result<_, StoreError>, needle: &str| {
        let Err(err) = res else {
            panic!("{label}: expected refusal");
        };
        let msg = err.to_string();
        assert!(
            msg.contains(needle),
            "{label}: expected {needle:?} in {msg:?}"
        );
        assert_eq!(
            snapshot_tree(&*recv_disk.dir(DIR), &[]),
            baseline,
            "{label}: receiver directory mutated on refusal!"
        );
    };

    // 1. Cluster altered.
    let (_d, bk) = clone_good(1);
    rewrite_manifest_and_resign_backup(&*bk, |m| m.identity.cluster = 999);
    assert_refused(
        "cluster mismatch",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "cluster",
    );

    // 2. Cluster == 0 on backup.
    let (_d, bk) = clone_good(2);
    rewrite_manifest_and_resign_backup(&*bk, |m| m.identity.cluster = 0);
    assert_refused(
        "zero cluster on backup",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "cluster",
    );

    // 3. Partition altered.
    let (_d, bk) = clone_good(3);
    rewrite_manifest_and_resign_backup(&*bk, |m| m.identity.partition = 77);
    assert_refused(
        "partition mismatch",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "partition",
    );

    // 4. Projection name altered.
    let (_d, bk) = clone_good(4);
    rewrite_manifest_and_resign_backup(&*bk, |m| m.identity.name = "invoices".into());
    assert_refused(
        "projection name mismatch",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "projection",
    );

    // 5. app_version altered.
    let (_d, bk) = clone_good(5);
    rewrite_manifest_and_resign_backup(&*bk, |m| m.identity.app_version = "9.9.9".into());
    assert_refused(
        "app_version mismatch",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "app_version",
    );

    // 6. app_version empty on backup.
    let (_d, bk) = clone_good(6);
    rewrite_manifest_and_resign_backup(&*bk, |m| m.identity.app_version.clear());
    assert_refused(
        "empty app_version on backup",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "app_version",
    );

    // 7. reads_only_through_step cleared on backup.
    let (_d, bk) = clone_good(7);
    rewrite_manifest_and_resign_backup(&*bk, |m| m.identity.declared = 0);
    assert_refused(
        "backup lacks reads_only_through_step",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "reads_only_through_step",
    );

    // 8. reads_only_through_step false in receiver config (and separately in receiver manifest).
    let undeclared_cfg = DiskViewConfig {
        reads_only_through_step: false,
        ..recv_cfg.clone()
    };
    assert_refused(
        "config lacks reads_only_through_step",
        DiskViewStore::restore_from_peer(
            &*recv_disk.dir(DIR),
            &*peer_disk.dir("good_bk"),
            &undeclared_cfg,
            &good_oracle,
        ),
        "reads_only_through_step",
    );

    // 9. filter_key altered.
    let (_d, bk) = clone_good(9);
    rewrite_manifest_and_resign_backup(&*bk, |m| m.header.filter_key = [0xff; 16]);
    assert_refused(
        "filter_key mismatch",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "filter_key",
    );

    // 10. Device write unit larger than backup unit.
    let big_unit_view = LargeUnitDir {
        inner: recv_disk.dir(DIR),
        unit: unit * 2,
    };
    assert_refused(
        "device unit too large",
        DiskViewStore::restore_from_peer(
            &big_unit_view,
            &*peer_disk.dir("good_bk"),
            &recv_cfg,
            &good_oracle,
        ),
        "unit",
    );

    // 11. Manifest format version altered from 1 to 2 (with valid header CRC).
    let (_d, bk) = clone_good(11);
    let (g11, _) = highest_manifest(&*bk);
    let mname11 = manifest_file_name(g11);
    let mut raw11 = read_file_bytes(&*bk, &mname11);
    raw11[4..8].copy_from_slice(&2u32.to_le_bytes());
    let new_crc = crc32c(&raw11[..MANIFEST_HEADER_SEALED_BYTES]);
    raw11[MANIFEST_HEADER_SEALED_BYTES..MANIFEST_HEADER_SEALED_BYTES + 4]
        .copy_from_slice(&new_crc.to_le_bytes());
    write_file_bytes(&*bk, &mname11, &raw11);
    assert_refused(
        "format version 2",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        "version",
    );

    // 12. P above local commit position -> refusal text names the exact required order.
    let behind_oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(3)).with_anchor(Lsn(4), a4);
    let s4_err = DiskViewStore::restore_from_peer(
        &*recv_disk.dir(DIR),
        &*peer_disk.dir("good_bk"),
        &recv_cfg,
        &behind_oracle,
    )
    .expect_err("peer ahead must be refused");
    let s4_msg = s4_err.to_string();
    assert!(s4_msg.contains(PEER_AHEAD_GUIDANCE), "{s4_msg}");
    assert!(s4_msg.contains("online first"), "{s4_msg}");
    assert!(s4_msg.contains("DiskViewHandle"), "{s4_msg}");
    assert!(s4_msg.contains("out of service"), "{s4_msg}");
    assert!(
        s4_msg.contains("stop this receiver and restore"),
        "{s4_msg}"
    );
    assert_eq!(snapshot_tree(&*recv_disk.dir(DIR), &[]), baseline);

    // 13. Local log does not reach P + 1 (= 5).
    let unreached = StaticLogOracle::new(Some(Lsn(6)), Lsn(8)).with_anchor(Lsn(4), a4);
    assert_refused(
        "log does not reach P + 1",
        DiskViewStore::restore_from_peer(
            &*recv_disk.dir(DIR),
            &*peer_disk.dir("good_bk"),
            &recv_cfg,
            &unreached,
        ),
        "no longer reaches",
    );

    // 14. Missing BACKUP record.
    let (_d, bk) = clone_good(14);
    bk.remove(BACKUP_RECORD_NAME).expect("rm BACKUP");
    bk.sync().expect("sync");
    assert_refused(
        "missing BACKUP",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk, &recv_cfg, &good_oracle),
        BACKUP_RECORD_NAME,
    );

    // 15. Backup without anchor.
    assert_refused(
        "missing anchor",
        DiskViewStore::restore_from_peer(
            &*recv_disk.dir(DIR),
            &*peer_disk.dir("no_anchor_bk"),
            &recv_cfg,
            &good_oracle,
        ),
        "carries no chain hash",
    );

    // 16. Local log missing batch anchor at P.
    let no_local_anchor = StaticLogOracle::new(Some(Lsn(1)), Lsn(5));
    assert_refused(
        "missing local anchor",
        DiskViewStore::restore_from_peer(
            &*recv_disk.dir(DIR),
            &*peer_disk.dir("good_bk"),
            &recv_cfg,
            &no_local_anchor,
        ),
        "does not hold the batch",
    );

    // 17-19. Differing anchor fields: first, count, and chain_hash one at a time.
    for (label, bad_a) in [
        (
            "anchor first differs",
            LogAnchor {
                first: Lsn(3),
                count: 2,
                chain_hash: a4.chain_hash,
            },
        ),
        (
            "anchor count differs",
            LogAnchor {
                first: a4.first,
                count: 2,
                chain_hash: a4.chain_hash,
            },
        ),
        (
            "anchor chain_hash differs",
            LogAnchor {
                chain_hash: a4.chain_hash ^ 1,
                ..a4
            },
        ),
    ] {
        let bad_oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(5)).with_anchor(Lsn(4), bad_a);
        assert_refused(
            label,
            DiskViewStore::restore_from_peer(
                &*recv_disk.dir(DIR),
                &*peer_disk.dir("good_bk"),
                &recv_cfg,
                &bad_oracle,
            ),
            "differs from this replica's log",
        );
    }

    // 20. Corrupt data block in peer backup run.
    let (d20, bk20) = clone_good(20);
    let (_, m20) = highest_manifest(&*bk20);
    assert!(d20.corrupt(
        "bk",
        &run_file_name(m20.runs[0].meta.header.run),
        unit as u64 + 40,
        0x01
    ));
    assert_refused(
        "corrupt peer run block",
        DiskViewStore::restore_from_peer(&*recv_disk.dir(DIR), &*bk20, &recv_cfg, &good_oracle),
        "peer backup check failed",
    );

    // 21. Receiver-side missing cluster / app_version / reads_only_through_step / corrupt manifest.
    for case in [
        "zero_cluster",
        "empty_ver",
        "undeclared",
        "corrupt_manifest",
    ] {
        let d_loc = SimDisk::new(660, SimClock::new(0));
        let mut lcfg = recv_cfg.clone();
        match case {
            "zero_cluster" => lcfg.cluster = 0,
            "empty_ver" => lcfg.app_version.clear(),
            "undeclared" => lcfg.reads_only_through_step = false,
            _ => {}
        }
        {
            let mut s = DiskViewStore::open_runs(d_loc.dir(DIR), lcfg.clone()).expect("open");
            s.commit(&put_batch("x", b"y"), Lsn(1)).expect("c1");
        }
        if case == "corrupt_manifest" {
            let (gl, _) = highest_manifest(&*d_loc.dir(DIR));
            assert!(d_loc.corrupt(DIR, &manifest_file_name(gl), 16, 0x01));
        }
        let snap = snapshot_tree(&*d_loc.dir(DIR), &[]);
        let Err(err) = DiskViewStore::restore_from_peer(
            &*d_loc.dir(DIR),
            &*peer_disk.dir("good_bk"),
            &recv_cfg,
            &good_oracle,
        ) else {
            panic!("{case}: expected refusal");
        };
        assert!(matches!(err, StoreError::Invalid(_)), "{case}: {err:?}");
        assert_eq!(snapshot_tree(&*d_loc.dir(DIR), &[]), snap, "{case}");
    }

    // Finally: valid path (c) restore succeeds, removes BOTH DAMAGE and DAMAGE.tmp,
    // starts a new local journal epoch with receiver's own secret, and replays Lsn(5).
    let rep = DiskViewStore::restore_from_peer(
        &*recv_disk.dir(DIR),
        &*peer_disk.dir("good_bk"),
        &recv_cfg,
        &good_oracle,
    )
    .expect("peer restore succeeds");
    assert_eq!(rep.path, RestorePath::PeerBackup);
    assert_eq!(rep.position, Lsn(4));
    assert!(rep.new_epoch >= 2);
    assert!(!recv_disk.dir(DIR).exists("DAMAGE").expect("no DAMAGE"));
    assert!(
        !recv_disk
            .dir(DIR)
            .exists("DAMAGE.tmp")
            .expect("no DAMAGE.tmp")
    );

    let mut reopened = DiskViewStore::open_runs(recv_disk.dir(DIR), recv_cfg.clone())
        .expect("reopen with receiver secret");
    assert_eq!(reopened.damage(), None);
    assert_eq!(reopened.checkpoint(), Lsn(4));
    assert_eq!(read_all(&reopened), peer_model);

    reopened
        .commit(&put_batch("replayed/05", b"from-local-log"), Lsn(5))
        .expect("replay commit");
    drop(reopened);
    recv_disk.crash();
    let reopened2 =
        DiskViewStore::open_runs(recv_disk.dir(DIR), recv_cfg).expect("reopen after crash");
    assert_eq!(reopened2.checkpoint(), Lsn(5));
    assert_eq!(
        reopened2.get(b"replayed/05").expect("g"),
        Some(b"from-local-log".to_vec())
    );
}

#[test]
fn restore_removes_damage_tmp_alone_and_with_damage() {
    let unit = 4096usize;
    let cfg = config_for_unit(unit);
    let a2 = anchor_for(Lsn(2), 700);
    let oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(2)).with_anchor(Lsn(2), a2);

    for only_tmp in [false, true] {
        let disk = SimDisk::new(700 + u64::from(only_tmp), SimClock::new(0));
        let mut s = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
        s.commit(&put_batch("k1", vec![1u8; 560]), Lsn(1))
            .expect("c1");
        s.commit(&put_batch("k2", vec![2u8; 560]), Lsn(2))
            .expect("c2");
        let bk = s.backup_linked(1, Some(a2)).expect("bk");
        drop(s);

        let root = disk.dir(DIR);
        if !only_tmp {
            plant_damage_mark(&*root, "DAMAGE", 64);
        }
        plant_damage_mark(&*root, "DAMAGE.tmp", 20);
        // Confirm marked before restore.
        let before = DiskViewStore::open_runs(Arc::clone(&root), cfg.clone()).expect("marked");
        assert!(before.damage().is_some());
        drop(before);

        DiskViewStore::restore_from_backup(&*root, bk.generation, &cfg, 1, &oracle)
            .expect("restore clears marks");
        assert!(!root.exists("DAMAGE").expect("no DAMAGE"));
        assert!(!root.exists("DAMAGE.tmp").expect("no DAMAGE.tmp"));
        let after = DiskViewStore::open_runs(root, cfg.clone()).expect("unmarked");
        assert_eq!(after.damage(), None);
        assert_eq!(after.checkpoint(), Lsn(2));
    }
}

#[test]
fn restore_crash_at_every_step_and_halfway_rerun_always_recovers() {
    let unit = 4096usize;
    let cfg = config_for_unit(unit);
    let a3 = anchor_for(Lsn(3), 801);
    let oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(4)).with_anchor(Lsn(3), a3);

    let crash_faults = [
        (
            "lose",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..Faults::default()
            },
        ),
        (
            "keep_tear",
            Faults {
                crash_keep_cache: (1, 1),
                crash_keep: (1, 2),
                crash_tear_block: (1, 1),
                crash_scramble: (1, 1),
                ..Faults::default()
            },
        ),
        (
            "lose_dir",
            Faults {
                crash_keep_cache: (1, 1),
                crash_keep: (1, 2),
                crash_lose_dir: (1, 2),
                ..Faults::default()
            },
        ),
    ];

    #[derive(Clone, Copy)]
    enum Mode {
        PathA,
        PathB,
        PathBPrime,
        PathC,
        UnmarkedPathB,
    }

    let modes = [
        ("path_a", Mode::PathA),
        ("path_b", Mode::PathB),
        ("path_b_prime", Mode::PathBPrime),
        ("path_c", Mode::PathC),
        ("unmarked_b", Mode::UnmarkedPathB),
    ];

    for (m_idx, (m_name, mode)) in modes.into_iter().enumerate() {
        let build = |seed: u64| -> (SimDisk, SimDisk, u64, u64, ModelMap, ModelMap, Lsn) {
            let disk = SimDisk::new(seed, SimClock::new(0));
            let copy = SimDisk::new(seed + 50_000, SimClock::new(0));
            let mut m_bk = ModelMap::new();
            let mut m_full = ModelMap::new();
            let peer_cfg = DiskViewConfig {
                journal_secret: if matches!(mode, Mode::PathC) {
                    0xcccc_dddd
                } else {
                    cfg.journal_secret
                },
                ..cfg.clone()
            };
            let mut s = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
            for i in 1..=3u64 {
                let b = put_batch(format!("k/{i:02}"), vec![i as u8; 560]);
                apply_model(&mut m_bk, &b);
                apply_model(&mut m_full, &b);
                s.commit(&b, Lsn(i)).expect("c");
            }
            let replica = if matches!(mode, Mode::PathC) { 2 } else { 1 };
            let bk = s.backup_linked(1, Some(a3)).expect("bk");
            let bk_sub = disk
                .dir(DIR)
                .open_subdir(&backup_dir_name(bk.generation))
                .expect("open bk")
                .expect("bk");
            copy_dir_files(&*bk_sub, &*copy.dir("src"));
            if matches!(mode, Mode::PathC) {
                let mut ps = DiskViewStore::open_runs(copy.dir("peer"), peer_cfg).expect("peer");
                for i in 1..=3u64 {
                    ps.commit(&put_batch(format!("k/{i:02}"), vec![i as u8; 560]), Lsn(i))
                        .expect("pc");
                }
                ps.backup_copy(&*copy.dir("peer_bk"), replica, Some(a3))
                    .expect("pbk");
            }
            let b4 = put_batch("k/04", vec![4u8; 560]);
            apply_model(&mut m_full, &b4);
            s.commit(&b4, Lsn(4)).expect("c4");
            while s.step().expect("step") > 0 {}
            drop(s);

            let (_, mf_full) = highest_manifest(&*disk.dir(DIR));
            let (_, mf_bk) = highest_manifest(&*copy.dir("src"));
            let bk_ids: BTreeSet<u64> = mf_bk.runs.iter().map(|r| r.meta.header.run).collect();
            let shared_run = *bk_ids.iter().next().expect("shared");
            let newer_run = mf_full
                .runs
                .iter()
                .map(|r| r.meta.header.run)
                .find(|id| !bk_ids.contains(id))
                .expect("newer");

            match mode {
                Mode::PathA => {
                    assert!(disk.corrupt(DIR, &run_file_name(newer_run), unit as u64 + 40, 1));
                    assert!(
                        DiskViewStore::check_dir(&*disk.dir(DIR))
                            .expect("mark")
                            .mark_written
                    );
                    (disk, copy, bk.generation, shared_run, m_bk, m_full, Lsn(3))
                }
                Mode::PathB | Mode::PathC => {
                    assert!(disk.corrupt(DIR, &run_file_name(shared_run), unit as u64 + 40, 1));
                    assert!(
                        DiskViewStore::check_dir(&*disk.dir(DIR))
                            .expect("mark")
                            .mark_written
                    );
                    plant_damage_mark(&*disk.dir(DIR), "DAMAGE.tmp", 12);
                    (disk, copy, bk.generation, shared_run, m_bk, m_full, Lsn(3))
                }
                Mode::PathBPrime => {
                    assert!(disk.corrupt(DIR, &run_file_name(shared_run), unit as u64 + 40, 1));
                    assert!(
                        DiskViewStore::check_dir(&*disk.dir(DIR))
                            .expect("mark")
                            .mark_written
                    );
                    let expected = m_full.clone();
                    (
                        disk,
                        copy,
                        bk.generation,
                        shared_run,
                        expected,
                        m_full,
                        Lsn(4),
                    )
                }
                Mode::UnmarkedPathB => {
                    (disk, copy, bk.generation, shared_run, m_bk, m_full, Lsn(3))
                }
            }
        };

        let run_restore = |view: &dyn Dir, copy: &SimDisk, bk_gen: u64, run_id: u64| match mode {
            Mode::PathA => DiskViewStore::restore_from_backup(view, bk_gen, &cfg, 1, &oracle),
            Mode::PathB | Mode::UnmarkedPathB => {
                DiskViewStore::restore_from_copy(view, &*copy.dir("src"), &cfg, 1, &oracle)
            }
            Mode::PathBPrime => DiskViewStore::put_run(view, &*copy.dir("src"), run_id),
            Mode::PathC => {
                DiskViewStore::restore_from_peer(view, &*copy.dir("peer_bk"), &cfg, &oracle)
            }
        };

        let (p_disk, p_copy, p_gen, p_run, expected_model, full_model, expected_cp) = build(800);
        let probe = IoSteps::new();
        run_restore(&*probe.wrap(p_disk.dir(DIR)), &p_copy, p_gen, p_run).expect("probe restore");
        let total = probe.count();
        assert!(total >= 5, "{m_name}: too few restore steps ({total})");

        for (f_idx, (f_name, faults)) in crash_faults.iter().enumerate() {
            let mut saw_marked = 0u64;
            let mut saw_repaired = 0u64;
            for step in 1..=total {
                let seed = 20_000 + (m_idx as u64 * 2_000) + (f_idx as u64 * 500) + step;
                let (disk, copy, bk_gen, run_id, _, _, _) = build(seed);
                disk.set_faults(faults.clone());
                let cd = disk.clone();
                let steps = IoSteps::crash_at(step, move || cd.crash());
                let _ = run_restore(&*steps.wrap(disk.dir(DIR)), &copy, bk_gen, run_id);
                assert!(
                    steps.crashed(),
                    "{m_name}/{f_name} step {step}/{total} did not fire"
                );
                disk.set_faults(Faults::default());

                let opened =
                    DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open after crash");
                if let Some(dmg_text) = opened.damage() {
                    if matches!(mode, Mode::UnmarkedPathB) {
                        assert!(
                            !dmg_text.contains("record 0 of epoch 0"),
                            "restore guard mark must not use journal-mark wording: {dmg_text}"
                        );
                    }
                    saw_marked += 1;
                    drop(opened);
                    // Re-running a stopped-halfway restore must accept earlier steps and finish repaired.
                    let rep =
                        run_restore(&*disk.dir(DIR), &copy, bk_gen, run_id).unwrap_or_else(|e| {
                            panic!("{m_name}/{f_name} step {step}/{total}: rerun failed: {e}")
                        });
                    assert_eq!(rep.position, expected_cp);
                    assert!(!rep.marks_cleared_reset);
                    assert!(
                        DiskViewStore::check_dir(&*disk.dir(DIR))
                            .expect("chk fixed")
                            .is_clean()
                    );
                    let mut fixed =
                        DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open fixed");
                    assert_eq!(fixed.damage(), None, "{m_name}/{f_name} step {step}");
                    assert_eq!(fixed.checkpoint(), expected_cp);
                    assert_eq!(read_all(&fixed), expected_model);
                    fixed
                        .commit(&put_batch("post/key", b"ok"), Lsn(expected_cp.0 + 1))
                        .expect("commit post rerun");
                    drop(fixed);
                } else {
                    saw_repaired += 1;
                    // For an originally unmarked view crashing before the guard mark lands,
                    // the view must remain intact at Lsn(4); once repaired, it matches expected_cp.
                    let contents = read_all(&opened);
                    let cp = opened.checkpoint();
                    drop(opened);
                    let ok = (cp == expected_cp && contents == expected_model)
                        || (matches!(mode, Mode::UnmarkedPathB)
                            && cp == Lsn(4)
                            && contents == full_model);
                    assert!(
                        ok,
                        "{m_name}/{f_name} step {step}: unmarked inconsistent view at {cp}",
                    );
                    assert!(
                        DiskViewStore::check_dir(&*disk.dir(DIR))
                            .expect("chk repaired")
                            .is_clean()
                    );
                }
            }
            assert!(
                saw_marked > 0,
                "{m_name}/{f_name}: expected marked intermediate steps (repaired={saw_repaired})"
            );
        }
    }
}

#[test]
fn clear_damage_mark_requires_whole_check_and_persists_count_across_reopen() {
    let disk = SimDisk::new(901, SimClock::new(0));
    let unit = disk.dir(DIR).write_unit();
    let cfg = config_for_unit(unit);
    let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
    assert_eq!(store.marks_cleared(), 0);
    assert_eq!(store.stats().marks_cleared, 0);
    assert_eq!(store.handle().marks_cleared(), 0);
    for i in 1..=3u64 {
        store
            .commit(&put_batch(format!("k/{i:02}"), vec![i as u8; 400]), Lsn(i))
            .expect("commit");
    }
    let a3 = anchor_for(Lsn(3), 901);
    let bk = store.backup_linked(1, Some(a3)).expect("bk");
    let online_report = store.handle().check().expect("online check");
    assert!(online_report.is_clean());
    drop(store);

    let root = disk.dir(DIR);
    let clean_report = DiskViewStore::check_dir(&*root).expect("offline check");
    assert!(clean_report.is_clean());
    // Unmarked check does NOT grant a mark-clearing proof.
    assert!(!clean_report.has_whole_view_proof());
    let good_confirm = LogPositionConfirmation::ChainHashMatched {
        checkpoint: Lsn(3),
        anchor: a3,
    };

    // Refused when directory is NOT marked (never inflates counter).
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &clean_report, good_confirm),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(DiskViewStore::marks_cleared_at(&*root).expect("at"), 0);

    // Plant a false/transient mark (both DAMAGE and DAMAGE.tmp).
    plant_damage_mark(&*root, "DAMAGE", 64);
    plant_damage_mark(&*root, "DAMAGE.tmp", 16);

    // Pre-damage unmarked CheckReport CANNOT be replayed to clear a later mark.
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &clean_report, good_confirm),
        Err(StoreError::Invalid(_))
    ));

    // Refused with an online CheckReport.
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &online_report, good_confirm),
        Err(StoreError::Invalid(_))
    ));

    // Refused with a backup CheckReport.
    let bk_dir = root
        .open_subdir(&backup_dir_name(bk.generation))
        .expect("open bk")
        .expect("bk");
    let bk_report = DiskViewStore::check_backup(&*bk_dir).expect("bk check");
    assert!(bk_report.is_clean());
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &bk_report, good_confirm),
        Err(StoreError::Invalid(_))
    ));

    // Take a clean proof on the marked view, then test mismatched confirmation and altered mark.
    let marked_proof = DiskViewStore::check_dir(&*root).expect("marked check");
    assert!(marked_proof.is_clean());
    assert!(marked_proof.has_whole_view_proof());
    let wrong_cp = LogPositionConfirmation::ChainHashMatched {
        checkpoint: Lsn(2),
        anchor: anchor_for(Lsn(2), 901),
    };
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &marked_proof, wrong_cp),
        Err(StoreError::Invalid(_))
    ));
    let wrong_anchor = LogPositionConfirmation::ChainHashMatched {
        checkpoint: Lsn(3),
        anchor: LogAnchor {
            first: Lsn(9),
            count: 1,
            chain_hash: 1,
        },
    };
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &marked_proof, wrong_anchor),
        Err(StoreError::Invalid(_))
    ));
    // Mutating DAMAGE bytes invalidates the earlier proof.
    plant_damage_mark(&*root, "DAMAGE", 72);
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &marked_proof, good_confirm),
        Err(StoreError::Invalid(_))
    ));
    plant_damage_mark(&*root, "DAMAGE", 64);

    // Refused when the view actually has a damaged block (check report has first_finding).
    let (_, mf) = highest_manifest(&*root);
    let rname = run_file_name(mf.runs[0].meta.header.run);
    assert!(disk.corrupt(DIR, &rname, unit as u64 + 40, 0x01));
    let bad_report = DiskViewStore::check_dir(&*root).expect("bad check");
    assert!(!bad_report.is_clean());
    assert!(!bad_report.has_whole_view_proof());
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &bad_report, good_confirm),
        Err(StoreError::Invalid(_))
    ));
    // Restore the flipped bit (simulating a passing read error that cleared on retry).
    assert!(disk.corrupt(DIR, &rname, unit as u64 + 40, 0x01));

    // Clean full offline check + confirmation clears BOTH DAMAGE and DAMAGE.tmp and increments to 1.
    let whole1 = DiskViewStore::check_dir(&*root).expect("whole check 1");
    assert!(whole1.is_clean());
    assert!(whole1.already_marked);
    assert!(whole1.has_whole_view_proof());
    let c1 = DiskViewStore::clear_damage_mark(&*root, &whole1, good_confirm).expect("clear 1");
    assert_eq!(c1, 1);
    assert!(!root.exists("DAMAGE").expect("no DAMAGE"));
    assert!(!root.exists("DAMAGE.tmp").expect("no DAMAGE.tmp"));

    // Re-planting byte-identical DAMAGE + DAMAGE.tmp still rejects replaying `whole1`
    // because MARKS_CLEARED changed from 0 to 1.
    plant_damage_mark(&*root, "DAMAGE", 64);
    plant_damage_mark(&*root, "DAMAGE.tmp", 16);
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &whole1, good_confirm),
        Err(StoreError::Invalid(_))
    ));
    root.remove("DAMAGE").expect("rm");
    root.remove("DAMAGE.tmp").expect("rm tmp");
    root.sync().expect("sync");

    // Survives crash and reopen, visible on store, stats, handle, and marks_cleared_at.
    disk.crash();
    let s1 = DiskViewStore::open_runs(Arc::clone(&root), cfg.clone()).expect("reopen 1");
    assert_eq!(s1.damage(), None);
    assert_eq!(s1.marks_cleared(), 1);
    assert_eq!(s1.stats().marks_cleared, 1);
    assert_eq!(s1.handle().marks_cleared(), 1);
    assert_eq!(DiskViewStore::marks_cleared_at(&*root).expect("at 1"), 1);

    // Appending a journal record without changing the manifest also invalidates a prior proof.
    drop(s1);
    plant_damage_mark(&*root, "DAMAGE", 48);
    let before_j_append = DiskViewStore::check_dir(&*root).expect("chk before j append");
    assert!(before_j_append.has_whole_view_proof());
    root.remove("DAMAGE").expect("rm temp");
    root.sync().expect("sync");
    let big_tbl_cfg = DiskViewConfig {
        table_bytes: (unit as u64) * 8,
        ..cfg.clone()
    };
    {
        let mut sj = DiskViewStore::open_runs(Arc::clone(&root), big_tbl_cfg).expect("open sj");
        sj.commit(&put_batch("jtail/only", b"unflushed"), Lsn(4))
            .expect("journal-only commit");
    }
    plant_damage_mark(&*root, "DAMAGE", 48);
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &before_j_append, good_confirm),
        Err(StoreError::Invalid(_))
    ));
    root.remove("DAMAGE").expect("rm temp 2");
    root.sync().expect("sync");

    // Advance manifest (commit + flush) -> stale `whole1` report is refused!
    let mut s1 = DiskViewStore::open_runs(Arc::clone(&root), cfg.clone()).expect("reopen 1b");
    s1.commit(&put_batch("k/05", vec![5u8; 600]), Lsn(5))
        .expect("c5");
    while s1.step().expect("step") > 0 {}
    drop(s1);
    plant_damage_mark(&*root, "DAMAGE", 40);
    assert!(matches!(
        DiskViewStore::clear_damage_mark(&*root, &whole1, good_confirm),
        Err(StoreError::Invalid(_))
    ));

    // Even while marked, reopen reads `marks_cleared() == 1`.
    let sm = DiskViewStore::open_runs(Arc::clone(&root), cfg.clone()).expect("marked open");
    assert!(sm.damage().is_some());
    assert_eq!(sm.marks_cleared(), 1);
    drop(sm);

    // Second clear using `LogDoesNotReach` increments to 2 and survives reopen.
    let whole2 = DiskViewStore::check_dir(&*root).expect("whole check 2");
    let c2 = DiskViewStore::clear_damage_mark(
        &*root,
        &whole2,
        LogPositionConfirmation::LogDoesNotReach { checkpoint: Lsn(5) },
    )
    .expect("clear 2");
    assert_eq!(c2, 2);
    disk.crash();
    let s2 = DiskViewStore::open_runs(Arc::clone(&root), cfg.clone()).expect("reopen 2");
    assert_eq!(s2.marks_cleared(), 2);
    assert_eq!(s2.stats().marks_cleared, 2);
    drop(s2);

    // Restore preserves `marks_cleared() == 2` without incrementing it.
    let oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(5)).with_anchor(Lsn(3), a3);
    let rep_keep = DiskViewStore::restore_from_backup(&*root, bk.generation, &cfg, 1, &oracle)
        .expect("restore preserves marks_cleared");
    assert!(!rep_keep.marks_cleared_reset);
    let s3 = DiskViewStore::open_runs(Arc::clone(&root), cfg.clone()).expect("reopen 3");
    assert_eq!(s3.marks_cleared(), 2);
    drop(s3);

    // Corrupting MARKS_CLEARED is caught by both open and check_dir.
    assert!(disk.corrupt(DIR, "MARKS_CLEARED", 8, 0x01));
    let chk_bad = DiskViewStore::check_dir(&*root).expect("check corrupt counter");
    assert!(!chk_bad.is_clean());
    assert!(!chk_bad.has_whole_view_proof());
    assert!(chk_bad.mark_written);
    let f = chk_bad.first_finding.as_ref().expect("counter finding");
    assert_eq!(f.kind, CheckFileKind::MarksCleared);
    assert_eq!(f.file, "MARKS_CLEARED");
    assert_ne!(f.expected_crc, f.found_crc);
    let s_bad = DiskViewStore::open_runs(Arc::clone(&root), cfg).expect("corrupt counter open");
    assert!(s_bad.damage().is_some());
}

#[test]
fn real_std_dir_backup_check_restore_and_mark_clear() {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("dview_backup_std_dir");
    let _ = std::fs::remove_dir_all(&base);
    let opts = StdOptions {
        sync: SyncMode::Os,
        uring: false,
        ..StdOptions::default()
    };
    let view_path = base.join("view");
    let copy_path = base.join("copy");
    let peer_path = base.join("peer");
    let os_dir: Arc<dyn Dir> = StdDir::open(&view_path, opts).expect("open view dir");
    let copy_dir: Arc<dyn Dir> = StdDir::open(&copy_path, opts).expect("open copy dir");
    let peer_dir: Arc<dyn Dir> = StdDir::open(&peer_path, opts).expect("open peer dir");

    // Size every parameter directly from the host directory's write unit (4/16/64 KiB portable).
    let unit = os_dir.write_unit();
    let cfg = DiskViewConfig {
        pace: 0,
        ..config_for_unit(unit)
    };
    let mut model = ModelMap::new();
    let mut store = DiskViewStore::open_runs(Arc::clone(&os_dir), cfg.clone()).expect("open");
    for i in 1..=3u64 {
        let b = put_batch(format!("os/{i:02}"), vec![i as u8; 400]);
        apply_model(&mut model, &b);
        store.commit(&b, Lsn(i)).expect("commit");
    }
    let a3 = anchor_for(Lsn(3), 999);
    let handle = store.handle();
    let mut ticket = handle.request_backup(1).expect("queue");
    store
        .serve(|p| {
            assert_eq!(p, Lsn(3));
            Some(a3)
        })
        .expect("serve");
    let bk = ticket.try_take().expect("ready").expect("ok");
    assert!(os_dir.exists(BACKUP_INDEX_NAME).expect("BACKUPS exists"));

    // Verify online check and copy backup off-device.
    assert!(handle.check().expect("online check").is_clean());
    let bk_sub = os_dir
        .open_subdir(&backup_dir_name(bk.generation))
        .expect("open bk")
        .expect("bk exists");
    copy_dir_files(&*bk_sub, &*copy_dir);
    drop(store);

    // Flip a byte in data block unit 1 on the real filesystem -> shared hard link sees it!
    let (_, mf) = highest_manifest(&*os_dir);
    let run_id = mf.runs[0].meta.header.run;
    let rname = run_file_name(run_id);
    let flip_offset = unit as u64 + 40;
    flip_byte_in_file(&*os_dir, &rname, flip_offset, 0x01);
    assert!(
        !DiskViewStore::check_backup(&*bk_sub)
            .expect("check bk")
            .is_clean(),
        "real OS hard link must share corrupted inode"
    );
    let bad = DiskViewStore::check_dir(&*os_dir).expect("offline check");
    assert!(bad.mark_written);
    let oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(3)).with_anchor(Lsn(3), a3);
    assert!(matches!(
        DiskViewStore::restore_from_backup(&*os_dir, bk.generation, &cfg, 1, &oracle),
        Err(StoreError::Corrupt(_))
    ));

    // Path (b') repairs from off-device copy and preserves all keys.
    plant_damage_mark(&*os_dir, "DAMAGE.tmp", 8);
    DiskViewStore::put_run(&*os_dir, &*copy_dir, run_id).expect("put_run on StdDir");
    assert!(!os_dir.exists("DAMAGE").expect("no DAMAGE"));
    assert!(!os_dir.exists("DAMAGE.tmp").expect("no DAMAGE.tmp"));

    // Path (b) full restore on StdDir.
    DiskViewStore::restore_from_copy(&*os_dir, &*copy_dir, &cfg, 1, &oracle)
        .expect("restore copy on StdDir");
    let reopened = DiskViewStore::open_runs(Arc::clone(&os_dir), cfg.clone()).expect("reopen");
    assert_eq!(read_all(&reopened), model);
    drop(reopened);

    // Path (c) peer restore on StdDir with distinct local journal secret.
    let peer_cfg = DiskViewConfig {
        journal_secret: 0xdead_beef_cafe_babe,
        ..cfg.clone()
    };
    {
        let mut peer =
            DiskViewStore::open_runs(Arc::clone(&peer_dir), peer_cfg.clone()).expect("p");
        peer.commit(&put_batch("os/00", b"seed"), Lsn(1))
            .expect("c");
    }
    plant_damage_mark(&*peer_dir, "DAMAGE", 32);
    DiskViewStore::restore_from_peer(&*peer_dir, &*copy_dir, &peer_cfg, &oracle)
        .expect("peer restore on StdDir");
    let peer_open = DiskViewStore::open_runs(Arc::clone(&peer_dir), peer_cfg).expect("open peer");
    assert_eq!(read_all(&peer_open), model);
    drop(peer_open);

    // Offline mark clearing increments and persists MARKS_CLEARED across reopen on StdDir.
    plant_damage_mark(&*os_dir, "DAMAGE", 32);
    let clean = DiskViewStore::check_dir(&*os_dir).expect("clean check");
    let cleared = DiskViewStore::clear_damage_mark(
        &*os_dir,
        &clean,
        LogPositionConfirmation::ChainHashMatched {
            checkpoint: Lsn(3),
            anchor: a3,
        },
    )
    .expect("clear mark");
    assert_eq!(cleared, 1);
    let final_open = DiskViewStore::open_runs(os_dir, cfg).expect("final open");
    assert_eq!(final_open.marks_cleared(), 1);
    assert_eq!(read_all(&final_open), model);
    drop(final_open);

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn corrupt_marks_cleared_detected_by_check_and_repaired_by_all_restore_paths() {
    let unit = 4096usize;
    let cfg = config_for_unit(unit);
    let peer_cfg = DiskViewConfig {
        journal_secret: 0x2233_4455_6677_8899,
        ..cfg.clone()
    };
    let a2 = anchor_for(Lsn(2), 1101);
    let oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(2)).with_anchor(Lsn(2), a2);

    // Prepare a clean peer backup for path (c).
    let peer_disk = SimDisk::new(1100, SimClock::new(0));
    {
        let mut ps = DiskViewStore::open_runs(peer_disk.dir(DIR), peer_cfg).expect("open peer");
        ps.commit(&put_batch("k1", vec![1u8; 560]), Lsn(1))
            .expect("pc1");
        ps.commit(&put_batch("k2", vec![2u8; 560]), Lsn(2))
            .expect("pc2");
        ps.backup_copy(&*peer_disk.dir("peer_bk"), 2, Some(a2))
            .expect("peer backup");
    }

    // Online check also catches a rotted MARKS_CLEARED counter file.
    let online_disk = SimDisk::new(1101, SimClock::new(0));
    {
        let mut s = DiskViewStore::open_runs(online_disk.dir(DIR), cfg.clone()).expect("open");
        s.commit(&put_batch("k1", vec![1u8; 560]), Lsn(1))
            .expect("c1");
    }
    plant_damage_mark(&*online_disk.dir(DIR), "DAMAGE", 32);
    let r = DiskViewStore::check_dir(&*online_disk.dir(DIR)).expect("chk");
    DiskViewStore::clear_damage_mark(
        &*online_disk.dir(DIR),
        &r,
        LogPositionConfirmation::LogDoesNotReach { checkpoint: Lsn(1) },
    )
    .expect("seed MARKS_CLEARED");
    let s_live = DiskViewStore::open_runs(online_disk.dir(DIR), cfg.clone()).expect("reopen live");
    assert_eq!(s_live.marks_cleared(), 1);
    assert!(online_disk.corrupt(DIR, "MARKS_CLEARED", 8, 0x04));
    let bad_online = s_live.handle().check().expect("online check");
    assert!(!bad_online.is_clean());
    assert!(bad_online.mark_written);
    assert_eq!(
        bad_online.first_finding.as_ref().expect("finding").kind,
        CheckFileKind::MarksCleared
    );
    drop(s_live);

    // Verify all four restore paths (a), (b), (b'), and (c) repair a corrupt
    // MARKS_CLEARED so subsequent open_runs succeeds cleanly unmarked.
    for (idx, path_name) in ["a", "b", "b_prime", "c"].into_iter().enumerate() {
        let disk = SimDisk::new(1110 + idx as u64, SimClock::new(0));
        let copy = SimDisk::new(1150 + idx as u64, SimClock::new(0));
        let mut model = ModelMap::new();
        let bk_gen = {
            let mut s = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
            let c1 = put_batch("k1", vec![1u8; 560]);
            let c2 = put_batch("k2", vec![2u8; 560]);
            apply_model(&mut model, &c1);
            apply_model(&mut model, &c2);
            s.commit(&c1, Lsn(1)).expect("c1");
            s.commit(&c2, Lsn(2)).expect("c2");
            let bk = s.backup_linked(1, Some(a2)).expect("bk");
            let bk_sub = disk
                .dir(DIR)
                .open_subdir(&backup_dir_name(bk.generation))
                .expect("open bk")
                .expect("bk");
            copy_dir_files(&*bk_sub, &*copy.dir("cp"));
            bk.generation
        };
        // Create valid MARKS_CLEARED == 1, then corrupt a byte inside its count.
        plant_damage_mark(&*disk.dir(DIR), "DAMAGE", 32);
        let clean = DiskViewStore::check_dir(&*disk.dir(DIR)).expect("clean");
        DiskViewStore::clear_damage_mark(
            &*disk.dir(DIR),
            &clean,
            LogPositionConfirmation::ChainHashMatched {
                checkpoint: Lsn(2),
                anchor: a2,
            },
        )
        .expect("clear to create MARKS_CLEARED");
        assert!(disk.corrupt(DIR, "MARKS_CLEARED", 8, 0x10));

        // Unmarked open writes DAMAGE because MARKS_CLEARED failed its CRC.
        let bad_open = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open bad");
        assert!(bad_open.damage().is_some(), "{path_name}");
        drop(bad_open);

        // Offline check reports CheckFileKind::MarksCleared and withholds proof.
        let chk = DiskViewStore::check_dir(&*disk.dir(DIR)).expect("chk bad");
        assert!(!chk.is_clean());
        assert!(!chk.has_whole_view_proof());
        assert_eq!(
            chk.first_finding.as_ref().expect("f").kind,
            CheckFileKind::MarksCleared
        );
        assert!(matches!(
            DiskViewStore::clear_damage_mark(
                &*disk.dir(DIR),
                &chk,
                LogPositionConfirmation::ChainHashMatched {
                    checkpoint: Lsn(2),
                    anchor: a2,
                },
            ),
            Err(StoreError::Invalid(_))
        ));

        // A refused restore must leave corrupt MARKS_CLEARED untouched.
        let snap = snapshot_tree(&*disk.dir(DIR), &[bk_gen]);
        let bad_oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(1));
        assert!(
            DiskViewStore::restore_from_copy(
                &*disk.dir(DIR),
                &*copy.dir("cp"),
                &cfg,
                1,
                &bad_oracle,
            )
            .is_err()
        );
        assert_eq!(snapshot_tree(&*disk.dir(DIR), &[bk_gen]), snap);

        let (_, mf) = highest_manifest(&*disk.dir(DIR));
        let run_id = mf.runs[0].meta.header.run;
        let rep = match path_name {
            "a" => DiskViewStore::restore_from_backup(&*disk.dir(DIR), bk_gen, &cfg, 1, &oracle)
                .expect("restore a"),
            "b" => DiskViewStore::restore_from_copy(
                &*disk.dir(DIR),
                &*copy.dir("cp"),
                &cfg,
                1,
                &oracle,
            )
            .expect("restore b"),
            "b_prime" => DiskViewStore::put_run(&*disk.dir(DIR), &*copy.dir("cp"), run_id)
                .expect("restore b'"),
            _ => DiskViewStore::restore_from_peer(
                &*disk.dir(DIR),
                &*peer_disk.dir("peer_bk"),
                &cfg,
                &oracle,
            )
            .expect("restore c"),
        };
        assert!(
            rep.marks_cleared_reset,
            "{path_name}: expected marks_cleared_reset == true"
        );
        assert!(
            rep.to_string().contains("corrupt MARKS_CLEARED reset"),
            "{rep}"
        );
        assert!(
            DiskViewStore::check_dir(&*disk.dir(DIR))
                .expect("post check")
                .is_clean(),
            "{path_name}"
        );
        let reopened =
            DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("reopen repaired");
        assert_eq!(reopened.damage(), None, "{path_name}: must not re-mark!");
        assert_eq!(reopened.marks_cleared(), 0, "{path_name}");
        assert_eq!(read_all(&reopened), model, "{path_name}");
    }
}

#[test]
fn backup_copy_refuses_overwrite_of_different_generation_and_corrupt_index_recovers() {
    let disk = SimDisk::new(1201, SimClock::new(0));
    let unit = disk.dir(DIR).write_unit();
    let cfg = config_for_unit(unit);
    let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
    store
        .commit(&put_batch("k1", vec![1u8; 560]), Lsn(1))
        .expect("c1");
    let copy_dir = disk.dir("off_copy");
    let a1 = anchor_for(Lsn(1), 12);
    let c1 = store.backup_copy(&*copy_dir, 1, Some(a1)).expect("copy 1");
    let snap_c1 = snapshot_tree(&*copy_dir, &[]);

    // Advance generation and try to copy into the same target dir: must refuse
    // without touching a single byte of generation 1's complete backup.
    store
        .commit(&put_batch("k2", vec![2u8; 560]), Lsn(2))
        .expect("c2");
    let a2 = anchor_for(Lsn(2), 12);
    let err = store
        .backup_copy(&*copy_dir, 1, Some(a2))
        .expect_err("overwrite different generation refused");
    assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    assert!(!store.is_failed());
    assert_eq!(snapshot_tree(&*copy_dir, &[]), snap_c1);
    assert!(
        DiskViewStore::check_backup(&*copy_dir)
            .expect("prior backup intact")
            .is_clean()
    );

    // Take hard-linked backup, then corrupt BACKUPS index: next backup_linked recovers cleanly.
    let bk1 = store.backup_linked(1, Some(a2)).expect("linked 1");
    assert!(bk1.generation > c1.generation);
    assert!(disk.corrupt(DIR, BACKUP_INDEX_NAME, 8, 0x01));
    assert!(matches!(
        list_complete_backups(&*disk.dir(DIR)),
        Err(StoreError::Corrupt(_))
    ));
    store
        .commit(&put_batch("k3", vec![3u8; 560]), Lsn(3))
        .expect("c3");
    let a3 = anchor_for(Lsn(3), 12);
    let bk2 = store
        .backup_linked(1, Some(a3))
        .expect("backup_linked recovers corrupt BACKUPS index");
    let listed = list_complete_backups(&*disk.dir(DIR)).expect("index repaired");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].generation, bk2.generation);

    // Tamper with a stray BACKUP.tmp inside backup-<bk2.generation> and corrupt its
    // manifest body -> re-running backup_linked detects the mismatch and rebuilds cleanly.
    let bk2_name = backup_dir_name(bk2.generation);
    let bk2_dir = disk
        .dir(DIR)
        .open_subdir(&bk2_name)
        .expect("open bk2")
        .expect("bk2");
    write_file_bytes(&*bk2_dir, "BACKUP.tmp", b"stale");
    // Replace backup's manifest link with a separate tampered file (so the view's
    // own hard-linked manifest inode stays intact).
    let bk2_mname = manifest_file_name(bk2.generation);
    let mut bad_mf = read_file_bytes(&*bk2_dir, &bk2_mname);
    bad_mf[120] ^= 0x40;
    write_file_bytes(&*bk2_dir, &bk2_mname, &bad_mf);
    let bk2_rebuilt = store
        .backup_linked(1, Some(a3))
        .expect("rebuild mismatched backup");
    assert_eq!(bk2_rebuilt.generation, bk2.generation);
    assert!(!bk2_dir.exists("BACKUP.tmp").expect("stray tmp cleaned"));
    assert!(
        DiskViewStore::check_backup(&*bk2_dir)
            .expect("rebuilt clean")
            .is_clean()
    );
    drop(store);

    // Remove local manifests so only BACKUPS records bk2.generation, proving
    // restore advances restored_generation strictly past BACKUPS's maximum.
    for name in disk.dir(DIR).list().expect("list view") {
        if parse_manifest_name(&name).is_some() {
            disk.dir(DIR).remove(&name).expect("remove local manifest");
        }
    }
    disk.dir(DIR).sync().expect("sync view");
    let oracle = StaticLogOracle::new(Some(Lsn(1)), Lsn(3)).with_anchor(Lsn(1), a1);
    let rep = DiskViewStore::restore_from_copy(&*disk.dir(DIR), &*copy_dir, &cfg, 1, &oracle)
        .expect("restore earlier copy");
    assert!(
        rep.restored_generation > bk2.generation,
        "restored gen {} must exceed indexed backup gen {}",
        rep.restored_generation,
        bk2.generation
    );
}

#[test]
fn panicking_anchor_callback_wakes_waiting_backup_ticket() {
    let disk = SimDisk::new(1301, SimClock::new(0));
    let cfg = config_for_unit(disk.dir(DIR).write_unit());
    let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg).expect("open");
    store
        .commit(&put_batch("p/1", b"val"), Lsn(1))
        .expect("commit");
    let handle = store.handle();
    let bg = store.handle();
    let worker = thread::spawn(move || bg.backup(0));
    while !handle.has_pending_backup() {
        thread::sleep(Duration::from_millis(1));
    }
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _ = store.serve(|_| panic!("simulated anchor lookup panic"));
    }));
    assert!(panicked.is_err());
    let err = worker
        .join()
        .expect("worker thread must not deadlock")
        .expect_err("aborted backup returns BrokenPipe");
    assert!(
        matches!(err, StoreError::Io(ref io) if io.kind() == io::ErrorKind::BrokenPipe),
        "{err:?}"
    );
}

#[test]
fn concurrent_online_check_under_commits_flushes_merges_and_journal_releases() {
    let disk = SimDisk::new(1401, SimClock::new(1_700_000_000_000_000_000));
    let unit = disk.dir(DIR).write_unit();
    let u = unit as u64;
    let cfg = DiskViewConfig {
        table_bytes: u,
        journal_segment_bytes: u * 12,
        level0_runs: 2,
        l0_stop: 6,
        run_bytes: u * 4,
        ..config_for_unit(unit)
    };
    let mut store = DiskViewStore::open_runs_with_clock(disk.dir(DIR), cfg, Arc::new(disk.clock()))
        .expect("open");
    let done = Arc::new(AtomicBool::new(false));
    let clean_count = Arc::new(AtomicU64::new(0));
    let interrupted_count = Arc::new(AtomicU64::new(0));

    let mut checkers = Vec::new();
    for _ in 0..2 {
        let h = store.handle();
        let d = Arc::clone(&done);
        let ok_n = Arc::clone(&clean_count);
        let int_n = Arc::clone(&interrupted_count);
        checkers.push(thread::spawn(move || {
            while !d.load(Ordering::Acquire) {
                match h.check() {
                    Ok(rep) => {
                        assert!(rep.is_clean(), "false damage during online check: {rep}");
                        assert!(!rep.mark_written);
                        ok_n.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(StoreError::Io(e)) if e.kind() == io::ErrorKind::Interrupted => {
                        int_n.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("unexpected online check error: {other:?}"),
                }
            }
        }));
    }

    for i in 1..=90u64 {
        let key = format!("k/{:02}", i % 25);
        let val = vec![(i & 0xff) as u8; 280];
        store.commit(&put_batch(key, val), Lsn(i)).expect("commit");
        if i.is_multiple_of(5) {
            let _ = store.step().expect("step");
        }
    }
    while store.step().expect("drain step") > 0 {}
    // Run at least a few checks against the settled view too so clean_count > 0.
    for _ in 0..5 {
        let rep = store.check_online().expect("final online check");
        assert!(rep.is_clean(), "{rep}");
        clean_count.fetch_add(1, Ordering::Relaxed);
    }
    done.store(true, Ordering::Release);
    for t in checkers {
        t.join().expect("checker joined");
    }
    assert_eq!(store.damage(), None, "healthy concurrency must never mark");
    assert!(clean_count.load(Ordering::Relaxed) >= 5);
    let _ = interrupted_count.load(Ordering::Relaxed);
    drop(store);
    assert!(
        DiskViewStore::check_dir(&*disk.dir(DIR))
            .expect("final offline check")
            .is_clean()
    );
}

#[test]
fn clear_damage_mark_crash_at_every_step_never_leaves_uncounted_clear() {
    let unit = 4096usize;
    let cfg = config_for_unit(unit);
    let a2 = anchor_for(Lsn(2), 1501);
    let confirm = LogPositionConfirmation::ChainHashMatched {
        checkpoint: Lsn(2),
        anchor: a2,
    };
    let crash_faults = [
        (
            "lose",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..Faults::default()
            },
        ),
        (
            "keep_tear",
            Faults {
                crash_keep_cache: (1, 1),
                crash_keep: (1, 2),
                crash_tear_block: (1, 1),
                crash_scramble: (1, 1),
                ..Faults::default()
            },
        ),
        (
            "lose_dir",
            Faults {
                crash_keep_cache: (1, 1),
                crash_keep: (1, 2),
                crash_lose_dir: (1, 2),
                ..Faults::default()
            },
        ),
    ];

    let build = |seed: u64| -> SimDisk {
        let disk = SimDisk::new(seed, SimClock::new(0));
        {
            let mut s = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
            s.commit(&put_batch("k1", vec![1u8; 400]), Lsn(1))
                .expect("c1");
            s.commit(&put_batch("k2", vec![2u8; 400]), Lsn(2))
                .expect("c2");
        }
        plant_damage_mark(&*disk.dir(DIR), "DAMAGE", 64);
        plant_damage_mark(&*disk.dir(DIR), "DAMAGE.tmp", 16);
        disk
    };

    let p_disk = build(1500);
    let p_rep = DiskViewStore::check_dir(&*p_disk.dir(DIR)).expect("probe chk");
    let probe = IoSteps::new();
    let cleared = DiskViewStore::clear_damage_mark(&*probe.wrap(p_disk.dir(DIR)), &p_rep, confirm)
        .expect("probe clear");
    assert_eq!(cleared, 1);
    let total = probe.count();
    assert!(total >= 6, "too few clear_damage_mark steps: {total}");

    for (f_idx, (f_name, faults)) in crash_faults.iter().enumerate() {
        for step in 1..=total {
            let disk = build(30_000 + f_idx as u64 * 100 + step);
            let rep = DiskViewStore::check_dir(&*disk.dir(DIR)).expect("chk");
            disk.set_faults(faults.clone());
            let cd = disk.clone();
            let steps = IoSteps::crash_at(step, move || cd.crash());
            let _ = DiskViewStore::clear_damage_mark(&*steps.wrap(disk.dir(DIR)), &rep, confirm);
            assert!(steps.crashed(), "{f_name} step {step}/{total} did not fire");
            disk.set_faults(Faults::default());

            let count = DiskViewStore::marks_cleared_at(&*disk.dir(DIR)).unwrap_or_else(|e| {
                panic!("{f_name} step {step}: corrupt MARKS_CLEARED after crash: {e}")
            });
            assert!(count <= 1, "{f_name} step {step}: unexpected count {count}");
            let opened =
                DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("reopen after crash");
            if opened.damage().is_some() {
                assert_eq!(opened.marks_cleared(), count);
                drop(opened);
                // Re-running offline check + clear finishes cleanly unmarked.
                let retry_rep = DiskViewStore::check_dir(&*disk.dir(DIR)).expect("retry chk");
                assert!(retry_rep.is_clean());
                assert!(retry_rep.has_whole_view_proof());
                let final_c =
                    DiskViewStore::clear_damage_mark(&*disk.dir(DIR), &retry_rep, confirm)
                        .expect("retry clear");
                assert_eq!(final_c, count + 1);
                let ok_open =
                    DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open cleared");
                assert_eq!(ok_open.damage(), None);
                assert_eq!(ok_open.marks_cleared(), final_c);
            } else {
                // An unmarked view MUST have durably recorded count == 1 (never uncounted!).
                assert_eq!(
                    count, 1,
                    "{f_name} step {step}: mark removed without durable MARKS_CLEARED increment!"
                );
                assert_eq!(opened.marks_cleared(), 1);
            }
        }
    }
}

#[test]
fn later_format_versions_refuse_naming_version_without_damage_or_directory_change() {
    let unit = 4096usize;
    let cfg = config_for_unit(unit);

    // 1. MANIFEST of version 2 with valid header CRC.
    {
        let disk = SimDisk::new(32901, SimClock::new(0));
        let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
        store
            .commit(&put_batch(b"k1", b"v1"), Lsn(1))
            .expect("commit");
        drop(store);

        let dir = disk.dir(DIR);
        let (mgen, _) = highest_manifest(&*dir);
        let mname = manifest_file_name(mgen);
        let mut mraw = read_file_bytes(&*dir, &mname);
        mraw[4..8].copy_from_slice(&2u32.to_le_bytes());
        let hcrc = crc32c(&mraw[..MANIFEST_HEADER_SEALED_BYTES]);
        mraw[MANIFEST_HEADER_SEALED_BYTES..MANIFEST_HEADER_SEALED_BYTES + 4]
            .copy_from_slice(&hcrc.to_le_bytes());
        write_file_bytes(&*dir, &mname, &mraw);

        let before = snapshot_tree(&*dir, &[]);
        let err = match DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()) {
            Ok(_) => panic!("v2 manifest must be refused, not opened marked as damage"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains('2'),
            "manifest refusal must name version 2: {msg}"
        );
        assert!(!dir.exists("DAMAGE").unwrap());
        assert!(!dir.exists("DAMAGE.tmp").unwrap());
        assert_eq!(snapshot_tree(&*dir, &[]), before);
    }

    // 2. MARKS_CLEARED of version 2 with valid CRC.
    {
        let disk = SimDisk::new(32902, SimClock::new(0));
        let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
        store
            .commit(&put_batch(b"k1", b"v1"), Lsn(1))
            .expect("commit");
        drop(store);

        let dir = disk.dir(DIR);
        let mut mc = vec![0u8; unit];
        mc[0..4].copy_from_slice(b"ZRVC");
        mc[4..8].copy_from_slice(&2u32.to_le_bytes());
        mc[8..16].copy_from_slice(&1u64.to_le_bytes());
        let mc_crc = crc32c(&mc[..16]);
        mc[16..20].copy_from_slice(&mc_crc.to_le_bytes());
        write_file_bytes(&*dir, "MARKS_CLEARED", &mc);

        let before = snapshot_tree(&*dir, &[]);
        let err = match DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()) {
            Ok(_) => panic!("v2 MARKS_CLEARED must be refused, not opened marked as damage"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains('2'),
            "MARKS_CLEARED refusal must name version 2: {msg}"
        );
        assert!(!dir.exists("DAMAGE").unwrap());
        assert!(!dir.exists("DAMAGE.tmp").unwrap());
        assert_eq!(snapshot_tree(&*dir, &[]), before);
    }

    // 3. BACKUPS of version 2 with valid CRC (online linked backup and offline linked backup).
    {
        let disk = SimDisk::new(32903, SimClock::new(0));
        let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
        store
            .commit(&put_batch(b"k1", b"v1"), Lsn(1))
            .expect("commit");
        let bk1 = store
            .backup_linked(7, Some(anchor_for(Lsn(1), 7)))
            .expect("bk1");
        store
            .commit(&put_batch(b"k2", b"v2"), Lsn(2))
            .expect("commit 2");

        let dir = disk.dir(DIR);
        let bk_gens = [bk1.generation];
        let mut idx = read_file_bytes(&*dir, BACKUP_INDEX_NAME);
        idx[4..8].copy_from_slice(&2u32.to_le_bytes());
        let count = u32::from_le_bytes(idx[8..12].try_into().unwrap()) as usize;
        let sealed = 16 + count * 8;
        let idx_crc = crc32c(&idx[..sealed]);
        idx[sealed..sealed + 4].copy_from_slice(&idx_crc.to_le_bytes());
        write_file_bytes(&*dir, BACKUP_INDEX_NAME, &idx);

        let before_online = snapshot_tree(&*dir, &bk_gens);
        let err_online = store
            .backup_linked(7, Some(anchor_for(Lsn(2), 7)))
            .expect_err("online backup over v2 BACKUPS must fail");
        assert!(
            err_online.to_string().contains('2'),
            "online BACKUPS refusal must name version 2: {err_online}"
        );
        assert!(!dir.exists("DAMAGE").unwrap());
        assert!(!dir.exists("DAMAGE.tmp").unwrap());
        assert_eq!(snapshot_tree(&*dir, &bk_gens), before_online);

        drop(store);
        let before_offline = snapshot_tree(&*dir, &bk_gens);
        let err_offline =
            DiskViewStore::backup_offline(disk.dir(DIR), &cfg, 7, |pos| Some(anchor_for(pos, 7)))
                .expect_err("offline backup over v2 BACKUPS must fail");
        assert!(
            err_offline.to_string().contains('2'),
            "offline BACKUPS refusal must name version 2: {err_offline}"
        );
        assert!(!dir.exists("DAMAGE").unwrap());
        assert!(!dir.exists("DAMAGE.tmp").unwrap());
        assert_eq!(snapshot_tree(&*dir, &bk_gens), before_offline);

        // 4. BACKUP record of version 2 with valid CRC.
        let bk_dir = dir
            .subdir(&backup_dir_name(bk1.generation))
            .expect("bk subdir");
        let mut bk_raw = read_file_bytes(&*bk_dir, BACKUP_RECORD_NAME);
        bk_raw[4..8].copy_from_slice(&2u32.to_le_bytes());
        let bk_crc = crc32c(&bk_raw[..72]);
        bk_raw[72..76].copy_from_slice(&bk_crc.to_le_bytes());
        write_file_bytes(&*bk_dir, BACKUP_RECORD_NAME, &bk_raw);
        let rec_err = BackupRecord::read_from(&*bk_dir, Some(unit))
            .expect_err("v2 BACKUP record must be refused");
        assert!(
            rec_err.to_string().contains('2'),
            "BACKUP record refusal must name version 2: {rec_err}"
        );
        let chk_bk_err = DiskViewStore::check_backup(&*bk_dir)
            .expect_err("check_backup on v2 BACKUP record must refuse");
        assert!(
            chk_bk_err.to_string().contains('2'),
            "check_backup refusal must name version 2: {chk_bk_err}"
        );

        // Run header of version 2 with valid CRC names version 2.
        let run_name = zero_rs_store::dview::run::run_file_name(1);
        let mut run_hdr = read_file_bytes(&*dir, &run_name)[..unit].to_vec();
        run_hdr[4..8].copy_from_slice(&2u32.to_le_bytes());
        let run_crc = crc32c(&run_hdr[..62]);
        run_hdr[62..66].copy_from_slice(&run_crc.to_le_bytes());
        let run_err = zero_rs_store::dview::run::RunHeader::decode(&run_hdr, Some(1), unit)
            .expect_err("v2 run header must be refused");
        assert!(
            run_err.to_string().contains('2'),
            "run header refusal must name version 2: {run_err}"
        );
    }

    // 5. Bit flip in version field (version 2 with invalid CRC) is still treated as damage.
    {
        let disk = SimDisk::new(32904, SimClock::new(0));
        let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
        store
            .commit(&put_batch(b"k1", b"v1"), Lsn(1))
            .expect("commit");
        drop(store);

        let dir = disk.dir(DIR);
        let (mgen, _) = highest_manifest(&*dir);
        let mname = manifest_file_name(mgen);
        let mut mraw = read_file_bytes(&*dir, &mname);
        mraw[4..8].copy_from_slice(&2u32.to_le_bytes()); // CRC NOT updated -> bit flip!
        write_file_bytes(&*dir, &mname, &mraw);

        let reopened = DiskViewStore::open_runs(disk.dir(DIR), cfg)
            .expect("bit-flipped manifest marks damage");
        assert!(reopened.damage().is_some());
        assert!(dir.exists("DAMAGE").unwrap());
    }
}

#[test]
fn ten_backups_leave_only_newest_backup_dir_and_journal() {
    fn exercise(dir: Arc<dyn Dir>, use_state: bool) {
        let unit = dir.write_unit();
        let cfg = config_for_unit(unit);
        let mut store = if use_state {
            DiskViewStore::open_state(Arc::clone(&dir), cfg).expect("open state")
        } else {
            DiskViewStore::open_runs(Arc::clone(&dir), cfg).expect("open runs")
        };
        // Pre-plant an empty orphan backup directory.
        drop(
            dir.subdir("backup-999999")
                .expect("plant empty orphan backup"),
        );
        dir.sync().expect("sync orphan");

        let mut last_gen = 0u64;
        for round in 1..=10u64 {
            let base_lsn = (round - 1) * 2;
            for step in 1..=2u64 {
                let lsn = base_lsn + step;
                store
                    .commit(
                        &put_batch(format!("k/{lsn:03}"), vec![round as u8; 256]),
                        Lsn(lsn),
                    )
                    .expect("commit");
            }
            let res = store.backup_linked(1, None).expect("backup_linked");
            last_gen = res.generation;
        }
        let mut subdirs = dir.list_subdirs().expect("list_subdirs");
        subdirs.sort();
        let mut expected = vec![backup_dir_name(last_gen), "journal".to_string()];
        expected.sort();
        assert_eq!(subdirs, expected, "unexpected backup dirs left behind");
        drop(store);
    }

    let sim_runs = SimDisk::new(48201, SimClock::new(0));
    exercise(sim_runs.dir(DIR), false);
    let sim_state = SimDisk::new(48202, SimClock::new(0));
    exercise(sim_state.dir(DIR), true);

    let root = std::env::temp_dir().join(format!("zr-bk-sweep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let runs_path = root.join("runs");
    let state_path = root.join("state");
    std::fs::create_dir_all(&runs_path).expect("mkdir runs");
    std::fs::create_dir_all(&state_path).expect("mkdir state");
    let opts = StdOptions {
        sync: SyncMode::Full,
        ..StdOptions::default()
    };
    let os_runs: Arc<dyn Dir> = StdDir::open(&runs_path, opts).expect("open std runs");
    exercise(os_runs, false);
    let os_state: Arc<dyn Dir> = StdDir::open(&state_path, opts).expect("open std state");
    exercise(os_state, true);
    let _ = std::fs::remove_dir_all(&root);
}
