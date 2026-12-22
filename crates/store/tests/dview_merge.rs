//! Integration tests for leveled sorted-run merging, manifest-only promotion,
//! commit pacing and per-commit work caps, hard-bound waits, full-disk and
//! transient read-error recovery, removal while running, amplification byte
//! counts, multi-seed randomized models, and crash/fault matrices covering
//! commits, flushes, merges, and opens.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use zero_rs_store::dview::manifest::{
    MANIFEST_TMP, Manifest, manifest_file_name, parse_manifest_name,
};
use zero_rs_store::dview::run::{
    RunReader, parse_run_name, parse_run_tmp_name, run_file_name, run_tmp_name,
};
use zero_rs_store::dview::{
    DEFAULT_L0_STOP, DEFAULT_LEVEL_RATIO, DEFAULT_LEVEL0_RUNS, DEFAULT_PACE, DiskViewConfig,
    DiskViewStore,
};
use zr_base::Rng;
use zr_core::{Lsn, StoreError, ViewBatch, ViewReader, ViewStore};
use zr_io::{Dir, DirLock, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_testkit::stores::{IoSteps, StepKind};

const DIR: &str = "view";
const UNIT: u64 = 4096;

type ModelState = (BTreeMap<Vec<u8>, Vec<u8>>, u64);

fn small_merge_config() -> DiskViewConfig {
    DiskViewConfig {
        partition: 1,
        projection: "ledger".into(),
        app_version: "1.0.0".into(),
        cluster: 0,
        table_bytes: 1 << 10,
        scan_page_bytes: 128,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 19 * UNIT,
        block_bytes: 4096,
        run_bytes: 16 << 10,
        filter_bits: 10,
        filter_key: *b"merge-test-key!!",
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        pace: DEFAULT_PACE,
        step_bytes: 4096,
        step_cap_bytes: 24 << 10,
        // Set, so that two runs from one seed write the same bytes: a view
        // made under none draws its secret at random.
        journal_secret: 0x6d65_7267_6573_3131,
        ..DiskViewConfig::default()
    }
}

fn open_store(disk: &SimDisk, cfg: &DiskViewConfig) -> DiskViewStore {
    DiskViewStore::open_runs_with_clock(disk.dir(DIR), cfg.clone(), Arc::new(disk.clock()))
        .expect("open_runs")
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

fn apply_model(model: &mut BTreeMap<Vec<u8>, Vec<u8>>, batch: &ViewBatch) {
    for (k, v) in &batch.puts {
        model.insert(k.clone(), v.clone());
    }
    for k in &batch.deletes {
        model.remove(k);
    }
}

fn read_all(store: &DiskViewStore) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    store
        .scan(b"", &mut |k, v| {
            out.insert(k.to_vec(), v.to_vec());
            true
        })
        .expect("scan");
    out
}

fn read_active_manifest(disk: &SimDisk) -> Manifest {
    let names = disk.dir(DIR).list().expect("list");
    let gen_num = names
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .max()
        .expect("at least one manifest");
    let raw = disk
        .read_file(DIR, &manifest_file_name(gen_num))
        .expect("manifest bytes");
    Manifest::decode(&raw, Some(gen_num)).expect("decode manifest")
}

fn assert_no_orphans(disk: &SimDisk, what: &str) -> Manifest {
    let names = disk.dir(DIR).list().expect("list");
    let mut manifests = Vec::new();
    let mut runs = BTreeSet::new();
    for name in &names {
        assert_ne!(
            name, MANIFEST_TMP,
            "{what}: leftover {MANIFEST_TMP} in {names:?}"
        );
        assert!(
            parse_run_tmp_name(name).is_none(),
            "{what}: leftover temp run {name} in {names:?}"
        );
        if let Some(g) = parse_manifest_name(name) {
            manifests.push(g);
        } else if let Some(r) = parse_run_name(name) {
            runs.insert(r);
        }
    }
    assert_eq!(
        manifests.len(),
        1,
        "{what}: expected exactly one manifest, found {names:?}"
    );
    let gen_num = manifests[0];
    let raw = disk
        .read_file(DIR, &manifest_file_name(gen_num))
        .expect("manifest bytes");
    let decoded = Manifest::decode(&raw, Some(gen_num)).expect("decode manifest");
    let expected: BTreeSet<u64> = decoded.runs.iter().map(|r| r.meta.header.run).collect();
    assert_eq!(
        runs, expected,
        "{what}: disk runs {runs:?} differ from manifest {expected:?}"
    );
    decoded
}

fn assert_manifest_levels_ordered(manifest: &Manifest, what: &str) {
    let mut prev_l0_run: Option<u64> = None;
    let mut prev_by_level: BTreeMap<u8, &[u8]> = BTreeMap::new();
    for entry in &manifest.runs {
        if entry.level == 0 {
            if let Some(prev) = prev_l0_run {
                assert!(
                    entry.meta.header.run > prev,
                    "{what}: L0 runs not strictly ascending"
                );
            }
            prev_l0_run = Some(entry.meta.header.run);
        } else {
            if let Some(prev_last) = prev_by_level.get(&entry.level) {
                assert!(
                    *prev_last < entry.meta.first_key.as_slice(),
                    "{what}: level {} runs overlap or are out of order",
                    entry.level
                );
            }
            prev_by_level.insert(entry.level, entry.meta.last_key.as_slice());
        }
    }
}

fn drain_steps(store: &mut DiskViewStore, max_steps: usize) -> usize {
    let mut steps = 0;
    while store.step().expect("step") > 0 {
        steps += 1;
        assert!(steps < max_steps, "background work did not converge");
    }
    steps
}

fn is_no_room_err(err: &StoreError) -> bool {
    match err {
        StoreError::Full(_) => true,
        StoreError::Io(io) => matches!(
            io.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
        ),
        _ => false,
    }
}

fn assert_refuses_with(store: &mut DiskViewStore, expected: &str, what: &str) {
    assert_eq!(store.damage().as_deref(), Some(expected), "{what}");
    match store.get(b"k") {
        Err(StoreError::Corrupt(msg)) => assert_eq!(msg, expected, "{what}: get"),
        other => panic!("{what}: expected Corrupt on get, got {other:?}"),
    }
    match store.step() {
        Err(StoreError::Corrupt(msg)) => assert_eq!(msg, expected, "{what}: step"),
        other => panic!("{what}: expected Corrupt on step, got {other:?}"),
    }
    let next = Lsn(store.checkpoint().0 + 1);
    match store.commit(&put_batch("late", "v"), next) {
        Err(StoreError::Corrupt(msg)) => assert_eq!(msg, expected, "{what}: commit"),
        other => panic!("{what}: expected Corrupt on commit, got {other:?}"),
    }
}

#[derive(Default)]
struct IoCounters {
    run_read_bytes: AtomicU64,
    run_written_bytes: AtomicU64,
    manifest_written_bytes: AtomicU64,
    journal_written_bytes: AtomicU64,
    journal_writes: AtomicU64,
    journal_syncs: AtomicU64,
    run_read_calls: AtomicUsize,
    fail_run_read_at: AtomicUsize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct IoSnap {
    run_read: u64,
    run_written: u64,
    manifest_written: u64,
    journal_written: u64,
    journal_writes: u64,
    journal_syncs: u64,
}

impl IoCounters {
    fn snap(&self) -> IoSnap {
        IoSnap {
            run_read: self.run_read_bytes.load(Ordering::SeqCst),
            run_written: self.run_written_bytes.load(Ordering::SeqCst),
            manifest_written: self.manifest_written_bytes.load(Ordering::SeqCst),
            journal_written: self.journal_written_bytes.load(Ordering::SeqCst),
            journal_writes: self.journal_writes.load(Ordering::SeqCst),
            journal_syncs: self.journal_syncs.load(Ordering::SeqCst),
        }
    }

    fn arm_fail_run_read_after(&self, count: usize) {
        self.run_read_calls.store(0, Ordering::SeqCst);
        self.fail_run_read_at.store(count, Ordering::SeqCst);
    }

    fn disarm_fail_run_read(&self) {
        self.fail_run_read_at.store(0, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy)]
enum FileRole {
    Run,
    Manifest,
    Journal,
    Other,
}

struct CountingFile {
    inner: Box<dyn File>,
    role: FileRole,
    counters: Arc<IoCounters>,
}

impl File for CountingFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if matches!(self.role, FileRole::Run) {
            let call = self.counters.run_read_calls.fetch_add(1, Ordering::SeqCst) + 1;
            let target = self.counters.fail_run_read_at.load(Ordering::SeqCst);
            if target > 0 && call == target {
                self.counters.fail_run_read_at.store(0, Ordering::SeqCst);
                return Err(io::Error::other("injected transient run read error"));
            }
        }
        let n = self.inner.read_at(offset, buf)?;
        if matches!(self.role, FileRole::Run) {
            self.counters
                .run_read_bytes
                .fetch_add(n as u64, Ordering::SeqCst);
        }
        Ok(n)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)?;
        let len = data.len() as u64;
        match self.role {
            FileRole::Run => {
                self.counters
                    .run_written_bytes
                    .fetch_add(len, Ordering::SeqCst);
            }
            FileRole::Manifest => {
                self.counters
                    .manifest_written_bytes
                    .fetch_add(len, Ordering::SeqCst);
            }
            FileRole::Journal => {
                self.counters
                    .journal_written_bytes
                    .fetch_add(len, Ordering::SeqCst);
                self.counters.journal_writes.fetch_add(1, Ordering::SeqCst);
            }
            FileRole::Other => {}
        }
        Ok(())
    }
    fn sync(&mut self) -> io::Result<()> {
        let res = self.inner.sync();
        if matches!(self.role, FileRole::Journal) {
            self.counters.journal_syncs.fetch_add(1, Ordering::SeqCst);
        }
        res
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        let len = buf.len() as u64;
        self.inner.begin_write_sync(offset, buf)?;
        if matches!(self.role, FileRole::Run) {
            self.counters
                .run_written_bytes
                .fetch_add(len, Ordering::SeqCst);
        } else if matches!(self.role, FileRole::Journal) {
            self.counters
                .journal_written_bytes
                .fetch_add(len, Ordering::SeqCst);
            self.counters.journal_writes.fetch_add(1, Ordering::SeqCst);
            self.counters.journal_syncs.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct CountingDir {
    inner: Arc<dyn Dir>,
    in_journal: bool,
    counters: Arc<IoCounters>,
}

impl CountingDir {
    fn wrap(inner: Arc<dyn Dir>, counters: Arc<IoCounters>) -> Arc<dyn Dir> {
        Arc::new(Self {
            inner,
            in_journal: false,
            counters,
        })
    }

    fn classify(&self, name: &str) -> FileRole {
        if self.in_journal {
            FileRole::Journal
        } else if parse_run_name(name).is_some() || parse_run_tmp_name(name).is_some() {
            FileRole::Run
        } else if name == MANIFEST_TMP || parse_manifest_name(name).is_some() {
            FileRole::Manifest
        } else {
            FileRole::Other
        }
    }
}

impl Dir for CountingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let file = self.inner.open(name)?;
        Ok(Box::new(CountingFile {
            inner: file,
            role: self.classify(name),
            counters: Arc::clone(&self.counters),
        }))
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let file = self.inner.create(name)?;
        Ok(Box::new(CountingFile {
            inner: file,
            role: self.classify(name),
            counters: Arc::clone(&self.counters),
        }))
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
        Ok(Arc::new(Self {
            inner: self.inner.subdir(name)?,
            in_journal: self.in_journal || name == "journal",
            counters: Arc::clone(&self.counters),
        }))
    }
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self.inner.open_subdir(name)?.map(|sub| {
            Arc::new(Self {
                inner: sub,
                in_journal: self.in_journal || name == "journal",
                counters: Arc::clone(&self.counters),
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
        self.inner.write_unit()
    }
}

#[test]
fn config_defaults_and_validation_for_merging_and_pacing() {
    let def = DiskViewConfig::default();
    assert_eq!(DEFAULT_LEVEL0_RUNS, 4);
    assert_eq!(DEFAULT_LEVEL_RATIO, 10);
    assert_eq!(DEFAULT_PACE, 96);
    assert_eq!(DEFAULT_L0_STOP, 12);
    assert_eq!(def.level0_runs, 4);
    assert_eq!(def.level_ratio, 10);
    assert_eq!(def.pace, 96);
    assert_eq!(def.l0_stop, 12);
    assert_eq!(def.step_cap_bytes, 32 << 20);
    assert_eq!(def.block_bytes, 16 << 10);
    assert_eq!(def.run_bytes, 64 << 20);
    assert_eq!(def.table_bytes, 64 << 20);

    for (label, bad) in [
        (
            "level0_runs=0",
            DiskViewConfig {
                level0_runs: 0,
                ..small_merge_config()
            },
        ),
        (
            "level_ratio=0",
            DiskViewConfig {
                level_ratio: 0,
                ..small_merge_config()
            },
        ),
        (
            "level_ratio=1",
            DiskViewConfig {
                level_ratio: 1,
                ..small_merge_config()
            },
        ),
    ] {
        let disk = SimDisk::new(10, SimClock::new(0));
        let err = DiskViewStore::open_runs(disk.dir(DIR), bad).err();
        assert!(
            matches!(err, Some(StoreError::Invalid(_))),
            "{label}: expected Invalid, got {err:?}"
        );
        assert!(
            disk.dir(DIR).list().expect("list").is_empty(),
            "{label}: refusal left files behind"
        );
    }

    let ok_cfg = DiskViewConfig {
        level0_runs: 1,
        level_ratio: 2,
        pace: 0,
        ..small_merge_config()
    };
    let disk = SimDisk::new(11, SimClock::new(0));
    let _store = open_store(&disk, &ok_cfg);
}

#[test]
fn manifest_move_respects_older_l0_overlap_and_preserves_deletes_at_lowest_level() {
    // Part A: Level 1 initially empty with heavily overlapping level-0 runs.
    let cfg = DiskViewConfig {
        step_cap_bytes: 32 << 20,
        ..small_merge_config()
    };
    let mut total_moves = 0u64;
    let mut total_merges = 0u64;
    let mut saw_l2 = false;

    for seed in 0..10u64 {
        let disk = SimDisk::new(100 + seed, SimClock::new(0));
        disk.record_rewrites();
        let mut store = open_store(&disk, &cfg);
        let mut rng = Rng::new(seed ^ 0x56_0001);
        let mut model = BTreeMap::new();

        // Explicit sequence with L1 empty and overlapping L0 runs: older "old" vs newer "new".
        let mut b1 = ViewBatch::new();
        b1.put("k/01", "old-1");
        b1.put("k/05", "old-5");
        store.commit(&b1, Lsn(1)).expect("c1");
        apply_model(&mut model, &b1);

        let mut b2 = ViewBatch::new();
        b2.put("k/01", "new-1");
        b2.delete("k/05");
        b2.put("k/09", "new-9");
        store.commit(&b2, Lsn(2)).expect("c2");
        apply_model(&mut model, &b2);
        // Only the oldest run may move to L1; newer values in L0 must win every lookup.
        assert_eq!(store.get(b"k/01").unwrap(), Some(b"new-1".to_vec()));
        assert_eq!(store.get(b"k/05").unwrap(), None);
        assert_eq!(store.get(b"k/09").unwrap(), Some(b"new-9".to_vec()));
        assert_manifest_levels_ordered(&read_active_manifest(&disk), "seed overlap init");

        for lsn in 3..=40u64 {
            let mut b = ViewBatch::new();
            let count = rng.range(1, 5);
            for _ in 0..count {
                let key = format!("k/{:02}", rng.below(16)).into_bytes();
                if rng.chance(1, 3) {
                    b.delete(key);
                } else {
                    let mut val = vec![0u8; rng.range(20, 600) as usize];
                    rng.fill(&mut val);
                    b.put(key, val);
                }
            }
            store.commit(&b, Lsn(lsn)).expect("commit");
            apply_model(&mut model, &b);

            let manifest = read_active_manifest(&disk);
            assert_manifest_levels_ordered(&manifest, &format!("seed {seed} lsn {lsn}"));
            for k_idx in 0..16u32 {
                let probe = format!("k/{k_idx:02}").into_bytes();
                assert_eq!(
                    store.get(&probe).expect("get"),
                    model.get(&probe).cloned(),
                    "seed {seed} lsn {lsn} key {k_idx}"
                );
            }
            assert_eq!(read_all(&store), model, "seed {seed} lsn {lsn} scan");
        }
        drain_steps(&mut store, 256);
        let st = store.stats();
        total_moves += st.moves;
        total_merges += st.merges;
        if st.level_runs[2..].iter().any(|&c| c > 0) {
            saw_l2 = true;
        }
        assert_no_orphans(&disk, &format!("seed {seed} end"));
        assert_eq!(read_all(&store), model);
        assert_eq!(disk.take_rewrites(), []);
    }
    assert!(total_moves > 0, "expected manifest-only moves");
    assert!(total_merges > 0, "expected rewriting merges");
    assert!(saw_l2, "expected runs promoted or merged into level 2+");

    // Part B: Delete mark moved down by manifest to the lowest level (L1, then L2) stays intact
    // and reads as absent; a subsequent rewriting merge at the deepest level drops it.
    let disk = SimDisk::new(200, SimClock::new(0));
    let mut store = open_store(&disk, &cfg);
    store.commit(&del_batch("a/ghost"), Lsn(1)).expect("del");
    store
        .commit(&put_batch("m/other", vec![1u8; 120]), Lsn(2))
        .expect("put other");
    let st = store.stats();
    assert_eq!(st.moves, 1, "delete-only run should move to L1");
    assert_eq!(st.merges, 0, "no rewrite should occur for move");
    assert_eq!(st.work_read_bytes, 0, "manifest move reads zero run bytes");

    let mf = assert_no_orphans(&disk, "after L0->L1 delete move");
    let ghost_entry = mf
        .runs
        .iter()
        .find(|r| r.meta.first_key == b"a/ghost")
        .expect("moved delete run present");
    assert_eq!(ghost_entry.level, 1);
    assert_eq!(ghost_entry.meta.header.deletes, 1);
    let reader = RunReader::open(&*disk.dir(DIR), ghost_entry.meta.header.run, UNIT as usize)
        .expect("open moved run");
    assert_eq!(reader.header().deletes, 1);
    drop(reader);
    assert_eq!(store.get(b"a/ghost").unwrap(), None);
    assert_eq!(store.get(b"m/other").unwrap(), Some(vec![1u8; 120]));

    // Add disjoint runs so L1 (target 32 KiB) overflows and promotes `a/ghost` to L2 (lowest).
    store
        .commit(&put_batch("z/one", vec![2u8; 120]), Lsn(3))
        .expect("put z/one");
    store
        .commit(&put_batch("z/two", vec![3u8; 120]), Lsn(4))
        .expect("put z/two");
    drain_steps(&mut store, 64);
    let mf = assert_no_orphans(&disk, "after L1->L2 delete move");
    let ghost_l2 = mf
        .runs
        .iter()
        .find(|r| r.meta.first_key == b"a/ghost")
        .expect("moved delete run present in L2");
    assert_eq!(ghost_l2.level, 2, "expected a/ghost moved to level 2");
    assert_eq!(ghost_l2.meta.header.deletes, 1);
    assert_eq!(store.stats().merges, 0);
    assert_eq!(store.stats().work_read_bytes, 0);
    assert_eq!(store.get(b"a/ghost").unwrap(), None);

    drop(store);
    disk.crash();
    let mut store = open_store(&disk, &cfg);
    assert_eq!(store.get(b"a/ghost").unwrap(), None);
    assert!(!read_all(&store).contains_key(&b"a/ghost"[..]));

    // Now force a rewriting merge across `a/ghost` at the deepest level: tombstone is dropped.
    store.commit(&del_batch("a/ghost"), Lsn(5)).expect("d5");
    store.commit(&del_batch("a/ghost"), Lsn(6)).expect("d6");
    store.commit(&del_batch("a/ghost"), Lsn(7)).expect("d7");
    store
        .commit(&put_batch("a/keep", vec![4u8; 120]), Lsn(8))
        .expect("k8");
    store
        .commit(&put_batch("a/keep2", vec![5u8; 120]), Lsn(9))
        .expect("k9");
    drain_steps(&mut store, 128);
    assert_eq!(store.get(b"a/ghost").unwrap(), None);
    assert!(store.stats().merges >= 1);
    let mf = assert_no_orphans(&disk, "after deepest rewrite drops delete mark");
    assert!(
        !mf.runs.iter().any(|r| r.meta.first_key == b"a/ghost"),
        "deepest-level rewriting merge should drop tombstone-only run"
    );

    // Part C: Delete shadowing a live key in L2 survives L0->L1 move AND L0->L1 rewrite.
    let disk = SimDisk::new(201, SimClock::new(0));
    let mut store = open_store(&disk, &cfg);
    store.commit(&put_batch("a/live", "alive"), Lsn(1)).unwrap();
    store.commit(&put_batch("m/pad1", "p1"), Lsn(2)).unwrap();
    store.commit(&put_batch("x/pad2", "p2"), Lsn(3)).unwrap();
    store.commit(&put_batch("z/pad3", "p3"), Lsn(4)).unwrap();
    drain_steps(&mut store, 64);
    let mf = read_active_manifest(&disk);
    assert!(
        mf.runs
            .iter()
            .any(|r| r.meta.first_key == b"a/live" && r.level >= 2),
        "expected a/live in level >= 2: {:?}",
        mf.runs
            .iter()
            .map(|r| (
                r.level,
                String::from_utf8_lossy(&r.meta.first_key).into_owned()
            ))
            .collect::<Vec<_>>()
    );
    // Write `a/live` delete twice in L0 -> L1 rewrite while L2 still holds "alive".
    store.commit(&put_batch("a/live", "temp"), Lsn(5)).unwrap();
    store.commit(&del_batch("a/live"), Lsn(6)).unwrap();
    store.commit(&del_batch("a/live"), Lsn(7)).unwrap();
    assert!(
        store.stats().merges >= 1,
        "expected L0->L1 rewrite before drain"
    );
    assert_eq!(store.get(b"a/live").unwrap(), None);
    drain_steps(&mut store, 64);
    assert_eq!(store.get(b"a/live").unwrap(), None);
    assert!(!read_all(&store).contains_key(&b"a/live"[..]));
    drop(store);
    disk.crash();
    let store = open_store(&disk, &cfg);
    assert_eq!(store.get(b"a/live").unwrap(), None);
    assert!(!read_all(&store).contains_key(&b"a/live"[..]));
}

#[test]
fn interleaved_flush_during_paused_merge_preserves_single_job_and_outputs() {
    let disk = SimDisk::new(300, SimClock::new(0));
    disk.record_rewrites();
    // Prepare 2 overlapping L0 runs against 1 matching L1 run using level0_runs = 3 first.
    let setup_cfg = DiskViewConfig {
        table_bytes: 8 << 10,
        run_bytes: 20 << 10,
        level0_runs: 4,
        level_ratio: 4,
        l0_stop: 16,
        step_cap_bytes: 32 << 20,
        ..small_merge_config()
    };
    let mut model = BTreeMap::new();
    {
        let mut s = open_store(&disk, &setup_cfg);
        // Four rounds flush 12 runs (3 per round): rounds 2..=4 promote round 1's
        // three runs into L1, leaving 9 overlapping L0 runs ready to rewrite.
        for round in 1..=4u64 {
            let mut b = ViewBatch::new();
            for i in 0..6u32 {
                let k = format!("row/{i:02}").into_bytes();
                let v = vec![(round * 17 + u64::from(i)) as u8; 1600];
                b.put(k, v);
            }
            s.commit(&b, Lsn(round)).expect("seed");
            apply_model(&mut model, &b);
        }
        let st = s.stats();
        assert!(
            st.level_runs[0] >= 2,
            "expected overlapping L0 runs: {st:?}"
        );
        assert!(st.level_runs[1] >= 1, "expected promoted L1 runs: {st:?}");
        assert_eq!(st.merges, 0, "expected no rewrite yet during setup");
    }

    // Reopen with tight step_cap_bytes and level0_runs = 2 so the rewriting merge pauses mid-job.
    let tight_cfg = DiskViewConfig {
        table_bytes: 1 << 10,
        run_bytes: 20 << 10,
        level0_runs: 2,
        level_ratio: 4,
        l0_stop: 32,
        step_bytes: 4096,
        step_cap_bytes: 12 << 10,
        ..small_merge_config()
    };
    let mut store = open_store(&disk, &tight_cfg);
    let mut saw_paused_tmp = false;
    for _ in 0..64 {
        let owed = store.step().expect("step into merge");
        assert!(owed > 0);
        let names = disk.dir(DIR).list().expect("list");
        if names.iter().any(|n| parse_run_tmp_name(n).is_some()) {
            saw_paused_tmp = true;
            break;
        }
    }
    assert!(
        saw_paused_tmp,
        "expected merge to pause with an active .run.tmp"
    );

    let tmp_before: BTreeSet<u64> = disk
        .dir(DIR)
        .list()
        .unwrap()
        .iter()
        .filter_map(|n| parse_run_tmp_name(n))
        .collect();
    assert_eq!(tmp_before.len(), 1, "at most one merge writer at a time");
    let merge_tmp = *tmp_before.first().unwrap();
    let gen_before = read_active_manifest(&disk).header.generation;

    // Commit a new freezing batch and finish its flush while the merge stays paused!
    let mut fresh = ViewBatch::new();
    fresh.put("row/00", vec![0xee; 1600]);
    fresh.put("row/99", vec![0xff; 200]);
    store.commit(&fresh, Lsn(5)).expect("interleaved commit");
    apply_model(&mut model, &fresh);
    while store.stats().frozen_bytes > 0 {
        store.step().expect("flush step");
    }
    let gen_after_flush = read_active_manifest(&disk).header.generation;
    assert!(
        gen_after_flush > gen_before,
        "interleaved flush must commit a new manifest"
    );
    // Sweep after the flush manifest MUST NOT have deleted the paused merge's temp file!
    let names_mid = disk.dir(DIR).list().unwrap();
    assert!(
        names_mid.contains(&run_tmp_name(merge_tmp))
            || names_mid.contains(&run_file_name(merge_tmp)),
        "flush manifest sweep deleted paused merge file {merge_tmp}: {names_mid:?}"
    );

    // Finish the paused merge and verify both merged data and the newer interleaved flush.
    drain_steps(&mut store, 512);
    assert!(store.stats().merges >= 1);
    assert_no_orphans(&disk, "after interleaved flush and paused merge");
    assert_eq!(read_all(&store), model);
    drop(store);
    disk.crash();
    let reopened = open_store(&disk, &tight_cfg);
    assert_eq!(read_all(&reopened), model);
    assert_eq!(disk.take_rewrites(), []);
}

#[test]
fn counting_dir_enforces_step_cap_bytes_and_spreads_64_mib_batch() {
    // Subtest A: Multi-level random workload under strict step_cap_bytes = 24 KiB.
    {
        let disk = SimDisk::new(400, SimClock::new(0));
        let counters = Arc::new(IoCounters::default());
        let dir = CountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
        let cfg = DiskViewConfig {
            table_bytes: 2 << 10,
            run_bytes: 16 << 10,
            level0_runs: 2,
            level_ratio: 2,
            l0_stop: 24,
            step_bytes: 4096,
            step_cap_bytes: 24 << 10,
            pace: DEFAULT_PACE,
            ..small_merge_config()
        };
        let mut store =
            DiskViewStore::open_runs_with_clock(dir, cfg.clone(), Arc::new(disk.clock()))
                .expect("open");
        let mut rng = Rng::new(0x57_cafe);
        let mut model = BTreeMap::new();
        let mut saw_carried = false;
        let mut non_wait_commits = 0u64;

        for lsn in 1..=45u64 {
            let mut b = ViewBatch::new();
            for _ in 0..4 {
                let k = format!("k/{:03}", rng.below(40)).into_bytes();
                let mut v = vec![0u8; rng.range(100, 700) as usize];
                rng.fill(&mut v);
                b.put(k, v);
            }
            if rng.chance(1, 4) {
                b.delete(format!("k/{:03}", rng.below(40)));
            }
            let waits_before = store.stats().waits;
            let snap_before = counters.snap();
            store.commit(&b, Lsn(lsn)).expect("commit");
            let snap_after = counters.snap();
            let st = store.stats();
            apply_model(&mut model, &b);

            if st.waits == waits_before {
                non_wait_commits += 1;
                let work = (snap_after.run_read - snap_before.run_read)
                    + (snap_after.run_written - snap_before.run_written);
                assert!(
                    work <= cfg.step_cap_bytes,
                    "commit {lsn} performed {work} bytes of run work (read={}, written={}), \
                     exceeding step_cap_bytes={}",
                    snap_after.run_read - snap_before.run_read,
                    snap_after.run_written - snap_before.run_written,
                    cfg.step_cap_bytes
                );
            }
            if st.carried_work_bytes > 0 {
                saw_carried = true;
            }
        }
        assert!(non_wait_commits >= 10, "expected non-waiting paced commits");
        assert!(saw_carried, "expected unpaid credit carried across commits");

        // Before issuing any user lookup/scan, internal work counters match CountingDir exactly.
        let snap = counters.snap();
        let st = store.stats();
        assert_eq!(
            st.work_read_bytes, snap.run_read,
            "read work byte accounting"
        );
        assert_eq!(
            st.work_written_bytes, snap.run_written,
            "write work byte accounting"
        );
        drain_steps(&mut store, 1024);
        let final_st = store.stats();
        assert!(final_st.merges > 0, "expected rewriting merges");
        assert!(final_st.moves > 0, "expected manifest moves");
        assert_eq!(read_all(&store), model);
        assert_no_orphans(&disk, "subtest A");
    }

    // Subtest B: Real ~64 MiB batch under default step_cap_bytes (32 MiB) and pace (96)
    // spreads its background work across subsequent tiny commits without exceeding 32 MiB.
    {
        let disk = SimDisk::new(401, SimClock::new(0));
        let counters = Arc::new(IoCounters::default());
        let dir = CountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
        let cfg = DiskViewConfig::default();
        let mut store =
            DiskViewStore::open_runs_with_clock(dir, cfg.clone(), Arc::new(disk.clock()))
                .expect("open default");

        // Seed 4 KiB so the following ~64 MiB batch fills the 64 MiB table without waiting.
        store
            .commit(&put_batch("seed", vec![0x11; 4096]), Lsn(1))
            .expect("seed");
        assert_eq!(store.stats().frozen_bytes, 0);

        let mut big = ViewBatch::new();
        for i in 0..64u32 {
            big.put(format!("b/{i:06}"), vec![i as u8; 1_048_500]);
        }
        let s0 = counters.snap();
        store.commit(&big, Lsn(2)).expect("64 MiB batch commit");
        let s1 = counters.snap();
        let st1 = store.stats();
        let c2_work = (s1.run_read - s0.run_read) + (s1.run_written - s0.run_written);
        assert_eq!(st1.waits, 0, "first freeze must not wait");
        assert!(c2_work > 0, "expected commit to pay its capped slice");
        assert!(
            c2_work <= cfg.step_cap_bytes,
            "64 MiB batch did {c2_work} bytes > step_cap_bytes {}",
            cfg.step_cap_bytes
        );
        assert!(
            st1.frozen_bytes > 0,
            "64 MiB flush must spread past commit 2 under 32 MiB cap"
        );
        assert!(
            st1.carried_work_bytes > 0,
            "unpaid credit from 64 MiB batch must carry forward"
        );

        let mut follow_ups = 0u64;
        while store.stats().frozen_bytes > 0 {
            follow_ups += 1;
            assert!(
                follow_ups <= 8,
                "64 MiB flush did not finish over follow-up commits"
            );
            let lsn = Lsn(2 + follow_ups);
            let before = counters.snap();
            store
                .commit(&put_batch(format!("tiny/{follow_ups}"), "ok"), lsn)
                .expect("tiny follow-up");
            let after = counters.snap();
            let work =
                (after.run_read - before.run_read) + (after.run_written - before.run_written);
            assert_eq!(store.stats().waits, 0, "follow-up {follow_ups} waited");
            assert!(
                work <= cfg.step_cap_bytes,
                "follow-up {follow_ups} did {work} > {}",
                cfg.step_cap_bytes
            );
        }
        assert!(
            follow_ups >= 2,
            "expected work spread over >= 2 follow-up commits"
        );
        assert_eq!(
            store.stats().carried_work_bytes,
            0,
            "credit clears when idle"
        );
        assert_eq!(store.get(b"seed").unwrap(), Some(vec![0x11; 4096]));
        assert_eq!(store.get(b"b/000000").unwrap(), Some(vec![0u8; 1_048_500]));
        assert_eq!(store.get(b"b/000063").unwrap(), Some(vec![63u8; 1_048_500]));
        assert_eq!(store.get(b"tiny/1").unwrap(), Some(b"ok".to_vec()));
        assert_no_orphans(&disk, "after 64 MiB batch");
    }

    // Subtest C: Small `pace` limits per-commit work below `step_cap_bytes`.
    {
        let disk = SimDisk::new(402, SimClock::new(0));
        let counters = Arc::new(IoCounters::default());
        let dir = CountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
        let cfg = DiskViewConfig {
            table_bytes: 20 << 10,
            run_bytes: 64 << 10,
            step_bytes: 4096,
            step_cap_bytes: 1 << 20,
            pace: 1,
            ..small_merge_config()
        };
        let mut store =
            DiskViewStore::open_runs_with_clock(dir, cfg, Arc::new(disk.clock())).expect("open");
        let mut batch = ViewBatch::new();
        for i in 0..8u32 {
            batch.put(format!("p/{i:02}"), vec![i as u8; 2800]);
        }
        // Record size is 1 mark + 6 data units = 28 KiB, so pace=1 grants at most 28 KiB (< 1 MiB cap),
        // while the full run is 8 data blocks + trailer + header (48 KiB).
        let b0 = counters.snap();
        store.commit(&batch, Lsn(1)).expect("paced commit");
        let b1 = counters.snap();
        let spent = (b1.run_read - b0.run_read) + (b1.run_written - b0.run_written);
        assert!(
            spent <= 32 << 10,
            "expected pace=1 cap near 28 KiB, got {spent}"
        );
        assert!(
            store.stats().frozen_bytes > 0,
            "expected flush paused by pace=1"
        );
        drain_steps(&mut store, 32);
        assert_eq!(store.stats().frozen_bytes, 0);
        assert_no_orphans(&disk, "subtest C");
    }
}

#[test]
fn work_cap_joins_front_bound_and_l0_stop_to_bound_memory_and_journal() {
    for (label, pace, step_cap_bytes) in [
        ("cap_zero", DEFAULT_PACE, 0u64),
        ("cap_4k", DEFAULT_PACE, 4096u64),
        ("pace_zero", 0u32, 32 << 20),
    ] {
        let disk = SimDisk::new(500 + step_cap_bytes + u64::from(pace), SimClock::new(0));
        let cfg = DiskViewConfig {
            table_bytes: 16 << 10,
            run_bytes: 16 << 10,
            max_batch_bytes: 64 << 10,
            journal_segment_bytes: 19 * UNIT,
            level0_runs: 2,
            level_ratio: 2,
            l0_stop: 4,
            pace,
            step_bytes: 4096,
            step_cap_bytes,
            ..small_merge_config()
        };
        let mut store = open_store(&disk, &cfg);
        let mut model = BTreeMap::new();
        let val_len = 3000usize;
        for i in 0..45u64 {
            let k = format!("k/{:02}", i % 15).into_bytes();
            let v = vec![i as u8; val_len];
            let waits_before = store.stats().waits;
            let b = put_batch(&k, &v);
            store.commit(&b, Lsn(i + 1)).expect("commit");
            apply_model(&mut model, &b);
            let st = store.stats();
            if st.waits > waits_before {
                assert!(
                    st.level_runs[0] <= cfg.l0_stop as u64,
                    "{label}: L0 exceeded stop bound: {}",
                    st.level_runs[0]
                );
            }
        }
        let st = store.stats();
        let entry = 8 + 4 + val_len as u64;
        let record = 2 * UNIT;
        let journal_bound = cfg.table_bytes + cfg.table_bytes / 2;
        let max_table = 2 * (cfg.table_bytes + entry);
        let max_journal = 2 * (journal_bound + record) + cfg.journal_segment_bytes;
        assert!(
            st.peak_table_bytes <= max_table,
            "{label}: peak_table_bytes {} > {max_table}",
            st.peak_table_bytes
        );
        assert!(
            st.peak_journal_bytes <= max_journal,
            "{label}: peak_journal_bytes {} > {max_journal}",
            st.peak_journal_bytes
        );
        assert!(st.waits >= 1, "{label}: expected hard-bound waits");

        // Reopen with normal step cap to drain owed work and check zero orphans.
        drop(store);
        let drain_cfg = DiskViewConfig {
            step_cap_bytes: 32 << 20,
            pace: DEFAULT_PACE,
            ..cfg
        };
        let mut store = open_store(&disk, &drain_cfg);
        drain_steps(&mut store, 256);
        assert_no_orphans(&disk, label);
        assert_eq!(read_all(&store), model, "{label}");
    }

    // Paused L1->L2 merge when L0 hits l0_stop: wait() finishes the active merge first
    // (one merge job at a time), then merges L0->L1 below l0_stop.
    let disk = SimDisk::new(599, SimClock::new(0));
    let setup_cfg = DiskViewConfig {
        table_bytes: 1 << 10,
        run_bytes: 16 << 10,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 16,
        step_cap_bytes: 32 << 20,
        ..small_merge_config()
    };
    let mut model = BTreeMap::new();
    let mut lsn = 0u64;
    {
        let mut s = open_store(&disk, &setup_cfg);
        // Push overlapping runs into L2 and L1 so L1->L2 needs a rewriting merge.
        for i in 0..10u32 {
            lsn += 1;
            let k = format!("m/{:02}", i % 5).into_bytes();
            let v = vec![i as u8; 1800];
            let b = put_batch(&k, &v);
            s.commit(&b, Lsn(lsn)).unwrap();
            apply_model(&mut model, &b);
        }
        drain_steps(&mut s, 128);
    }
    let tight = DiskViewConfig {
        table_bytes: 1 << 10,
        run_bytes: 16 << 10,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 3,
        step_cap_bytes: 8 << 10,
        ..small_merge_config()
    };
    let mut store = open_store(&disk, &tight);
    for i in 0..16u32 {
        lsn += 1;
        let k = format!("m/{:02}", i % 6).into_bytes();
        let v = vec![(i + 50) as u8; 1800];
        let b = put_batch(&k, &v);
        store.commit(&b, Lsn(lsn)).unwrap();
        apply_model(&mut model, &b);
    }
    assert!(store.stats().waits >= 1);
    drain_steps(&mut store, 512);
    assert_no_orphans(&disk, "paused L1->L2 wait");
    assert_eq!(read_all(&store), model);
}

fn prepare_overlapping_l0_and_l1(
    seed: u64,
) -> (SimDisk, DiskViewConfig, BTreeMap<Vec<u8>, Vec<u8>>) {
    let disk = SimDisk::new(seed, SimClock::new(0));
    let mut model = BTreeMap::new();
    let base_cfg = DiskViewConfig {
        table_bytes: 12 << 10,
        run_bytes: 20 << 10,
        level0_runs: 4,
        level_ratio: 4,
        l0_stop: 16,
        step_bytes: 4096,
        step_cap_bytes: 32 << 20,
        pace: DEFAULT_PACE,
        ..small_merge_config()
    };
    // Batch 1: 8 entries x 1800 B -> 4 disjoint runs of 20 KiB each -> move all 4 into L1.
    let mut b1 = ViewBatch::new();
    for i in 0..8u32 {
        b1.put(format!("k/{i:02}"), vec![i as u8 + 1; 1800]);
    }
    {
        let mut s = open_store(&disk, &base_cfg);
        s.commit(&b1, Lsn(1)).expect("b1");
        apply_model(&mut model, &b1);
        // Reopen below with level0_runs = 1 to move all four runs into L1.
        assert_eq!(s.stats().frozen_bytes, 0);
    }
    {
        let move_all = DiskViewConfig {
            level0_runs: 1,
            level_ratio: 10,
            ..base_cfg.clone()
        };
        let mut s = open_store(&disk, &move_all);
        // Move only until L0 is empty; stop before L1 overflows since level0_runs = 1 shrinks L1 target.
        while s.stats().level_runs[0] > 0 {
            let _ = s.step().expect("move to L1");
        }
        assert_eq!(s.stats().level_runs[1], 4);
    }
    // Batch 2: overwrite the exact same 8 keys with level0_runs = 5 so all 4 new runs sit in L0.
    let mut b2 = ViewBatch::new();
    for i in 0..8u32 {
        b2.put(format!("k/{i:02}"), vec![i as u8 + 0x40; 1800]);
    }
    {
        let hold_l0 = DiskViewConfig {
            level0_runs: 5,
            ..base_cfg.clone()
        };
        let mut s = open_store(&disk, &hold_l0);
        s.commit(&b2, Lsn(2)).expect("b2");
        apply_model(&mut model, &b2);
        assert_eq!(s.stats().frozen_bytes, 0);
        assert_eq!(s.stats().level_runs[0], 4);
        assert_eq!(s.stats().level_runs[1], 4);
        assert_eq!(s.stats().merges, 0);
    }
    (disk, base_cfg, model)
}

#[test]
fn full_disk_and_read_fail_mid_merge_clean_up_and_recover_without_restart() {
    // Subtest A: Full disk across output run 1, run 2, run 3, run 4, and MANIFEST.tmp of a merge.
    for extra_room in [0u64, 4096, 12288, 24576, 45056, 65536, 81920] {
        let what = format!("merge extra_room={extra_room}");
        let (disk, cfg, model) = prepare_overlapping_l0_and_l1(600 + extra_room);
        let before_mf = assert_no_orphans(&disk, &format!("{what} before"));
        let before_next_run = before_mf.header.next_run;
        let mut store = open_store(&disk, &cfg);

        disk.set_room(Some(extra_room));
        let Err(err) = store.step() else {
            panic!("{what}: expected merge to hit full disk");
        };
        assert!(is_no_room_err(&err), "{what}: unexpected error {err:?}");
        assert!(!store.is_failed(), "{what}: full disk must not stop store");
        assert_eq!(store.damage(), None, "{what}: full disk is not damage");
        // ZERO orphan .run / .run.tmp / MANIFEST.tmp left on disk while still full!
        assert_no_orphans(&disk, &format!("{what} immediately after failure"));

        // Restore room: merge completes cleanly without restart using strictly higher run numbers.
        disk.set_room(None);
        drain_steps(&mut store, 64);
        assert_eq!(store.stats().merges, 1, "{what}");
        assert_eq!(store.stats().level_runs[0], 0, "{what}");
        let after_mf = assert_no_orphans(&disk, &format!("{what} after recovery"));
        assert!(
            after_mf.header.next_run > before_next_run + 4,
            "{what}: aborted run numbers were reused ({before_next_run} -> {})",
            after_mf.header.next_run
        );
        assert_eq!(read_all(&store), model, "{what}");
        drop(store);
        disk.crash();
        let reopened = open_store(&disk, &cfg);
        assert_eq!(read_all(&reopened), model, "{what} after crash");
    }

    // Subtest B: Full disk during manifest-only move never deletes the existing source run.
    {
        let disk = SimDisk::new(690, SimClock::new(0));
        let setup_cfg = DiskViewConfig {
            level0_runs: 3,
            step_cap_bytes: 32 << 20,
            ..small_merge_config()
        };
        {
            let mut s = open_store(&disk, &setup_cfg);
            s.commit(&put_batch("a", "1"), Lsn(1)).unwrap();
            s.commit(&put_batch("z", "2"), Lsn(2)).unwrap();
        }
        let move_cfg = DiskViewConfig {
            level0_runs: 2,
            step_cap_bytes: 32 << 20,
            ..small_merge_config()
        };
        let mut store = open_store(&disk, &move_cfg);
        disk.set_room(Some(0));
        let err = store.step().expect_err("move manifest write must hit full");
        assert!(is_no_room_err(&err), "{err:?}");
        assert!(!store.is_failed());
        assert_no_orphans(&disk, "after full disk during manifest move");
        assert_eq!(store.get(b"a").unwrap(), Some(b"1".to_vec()));
        assert_eq!(store.get(b"z").unwrap(), Some(b"2".to_vec()));

        disk.set_room(None);
        drain_steps(&mut store, 16);
        assert_eq!(store.stats().moves, 1);
        assert_no_orphans(&disk, "after manifest move recovery");
        assert_eq!(store.get(b"a").unwrap(), Some(b"1".to_vec()));
        assert_eq!(store.get(b"z").unwrap(), Some(b"2".to_vec()));
    }

    // Subtest C: If `remove` fails while aborting a full-disk merge, the next manifest sweeps it.
    {
        let (disk, cfg, model) = prepare_overlapping_l0_and_l1(691);
        let mut store = open_store(&disk, &cfg);
        disk.set_room(Some(4096));
        disk.fail_next_removes_in(DIR, 2);
        let err = store.step().expect_err("expected full");
        assert!(is_no_room_err(&err), "{err:?}");
        assert!(!store.is_failed());
        assert!(
            disk.dir(DIR)
                .list()
                .unwrap()
                .iter()
                .any(|n| parse_run_tmp_name(n).is_some()),
            "expected injected remove failure to leave temp orphan before sweep"
        );
        disk.set_room(None);
        drain_steps(&mut store, 64);
        assert_no_orphans(&disk, "after sweep of failed-abort merge orphan");
        assert_eq!(read_all(&store), model);
    }

    // Subtest D: Transient read_fail mid-merge (both at open and mid-stream after output creation)
    // aborts cleanly, deletes outputs, writes NO DAMAGE mark, does not stop, and retries cleanly.
    for fail_at in [1usize, 6, 12] {
        let (disk, cfg, model) = prepare_overlapping_l0_and_l1(692 + fail_at as u64);
        let counters = Arc::new(IoCounters::default());
        let dir = CountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
        let mut store =
            DiskViewStore::open_runs_with_clock(dir, cfg.clone(), Arc::new(disk.clock()))
                .expect("open");
        counters.arm_fail_run_read_after(fail_at);
        let err = store.step().expect_err("expected read_fail");
        assert_eq!(
            counters.fail_run_read_at.load(Ordering::SeqCst),
            0,
            "fail_at={fail_at}: injected read error did not fire"
        );
        counters.disarm_fail_run_read();
        assert!(
            matches!(err, StoreError::Io(_)),
            "fail_at={fail_at}: {err:?}"
        );
        assert_eq!(store.damage(), None, "read_fail must not write DAMAGE");
        assert!(!disk.dir(DIR).exists("DAMAGE").unwrap());
        assert!(
            !store.is_failed(),
            "read_fail mid-merge must not stop store"
        );
        assert_no_orphans(&disk, &format!("after read_fail at read {fail_at}"));

        drain_steps(&mut store, 64);
        assert_eq!(store.stats().merges, 1);
        assert_no_orphans(&disk, &format!("after read_fail recovery {fail_at}"));
        assert_eq!(read_all(&store), model);
    }

    // Subtest E: Corruption (rot, lost_write, misdirected_write) hit mid-merge removes outputs,
    // writes no partial manifest, persists DAMAGE (Ok in C7, Corrupt in step), and refuses after crash.
    for (idx, via_commit_c7) in [(0u64, false), (1, true)] {
        let (disk, cfg, _) = prepare_overlapping_l0_and_l1(700 + idx);
        let mf_before = read_active_manifest(&disk);
        let l1_run = mf_before
            .runs
            .iter()
            .find(|r| r.level == 1)
            .expect("L1 run")
            .meta
            .header
            .run;
        // Corrupt data block at unit 1 of an L1 run.
        assert!(disk.corrupt(DIR, &run_file_name(l1_run), UNIT + 40, 0x40));
        let mut store = open_store(&disk, &cfg);
        let text = if via_commit_c7 {
            // Commit C7 is already durable, so commit returns Ok(()) while marking DAMAGE!
            store
                .commit(&put_batch("extra", "ok"), Lsn(3))
                .expect("c7 ok");
            store
                .damage()
                .expect("DAMAGE must be recorded during C7 merge")
        } else {
            match store.step() {
                Err(StoreError::Corrupt(text)) => text,
                other => panic!("expected Corrupt in step, got {other:?}"),
            }
        };
        assert!(
            text.contains(&format!("file {l1_run} at unit 1")),
            "unexpected mark text: {text}"
        );
        // No unmanifested output run remains on disk, and manifest generation did not advance.
        let mf_after = assert_no_orphans(&disk, "after corrupt merge");
        assert_eq!(mf_after.header.generation, mf_before.header.generation);
        assert_refuses_with(&mut store, &text, "immediately after corrupt merge");
        drop(store);
        disk.crash();
        let mut reopened = open_store(&disk, &cfg);
        assert_refuses_with(&mut reopened, &text, "after crash on corrupt merge");
    }
}

#[test]
fn sleeping_scan_does_not_pin_retired_runs_across_paced_merges() {
    let (disk, cfg, model) = prepare_overlapping_l0_and_l1(750);
    let old_mf = assert_no_orphans(&disk, "before scan");
    let old_runs: Vec<u64> = old_mf.runs.iter().map(|r| r.meta.header.run).collect();
    assert_eq!(old_runs.len(), 8);

    let scan_cfg = DiskViewConfig {
        scan_page_bytes: 100,
        ..cfg
    };
    let mut store = open_store(&disk, &scan_cfg);
    let reader: Arc<dyn ViewReader> = store.reader().expect("reader");
    let (entered_tx, entered_rx) = mpsc::channel();
    let (wake_tx, wake_rx) = mpsc::channel::<()>();
    let scanner = thread::spawn(move || {
        let mut seen = BTreeMap::new();
        reader
            .scan(b"k/", &mut |k, v| {
                if seen.is_empty() {
                    entered_tx.send(()).unwrap();
                    let _ = wake_rx.recv();
                }
                seen.insert(k.to_vec(), v.to_vec());
                true
            })
            .expect("scan");
        seen
    });
    entered_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("visitor entered");

    // While the visitor sleeps, run the full rewriting merge retiring all 8 input runs.
    drain_steps(&mut store, 64);
    assert_eq!(store.stats().merges, 1);

    let names_while_sleeping = disk.dir(DIR).list().unwrap();
    for old_run in &old_runs {
        assert!(
            !names_while_sleeping.contains(&run_file_name(*old_run)),
            "retired merge input run {old_run} stayed on disk while scan visitor slept: \
             {names_while_sleeping:?}"
        );
    }

    drop(wake_tx);
    let seen = scanner.join().expect("scanner join");
    assert_eq!(seen, model);
}

struct AmpReport {
    changed_bytes: u64,
    journal_written: u64,
    run_written: u64,
    run_read: u64,
    manifest_written: u64,
    moves: u64,
    merges: u64,
    level_runs: [u64; 8],
}

fn measure_amplification(
    seed: u64,
    cfg: &DiskViewConfig,
    batches: u64,
    entries_per_batch: u64,
    key_space: u64,
    sequential: bool,
) -> AmpReport {
    let disk = SimDisk::new(seed, SimClock::new(0));
    let counters = Arc::new(IoCounters::default());
    let dir = CountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
    let mut store = DiskViewStore::open_runs_with_clock(dir, cfg.clone(), Arc::new(disk.clock()))
        .expect("open");
    let mut rng = Rng::new(seed ^ 0xa491_0001);
    let mut changed_bytes = 0u64;
    let mut seq_key = 0u64;

    for step in 1..=batches {
        let mut b = ViewBatch::new();
        for _ in 0..entries_per_batch {
            let id = if sequential {
                seq_key += 1;
                seq_key
            } else {
                rng.below(key_space)
            };
            // 32-byte key + 200-byte value + 8-byte entry overhead = 240 bytes changed.
            let key = format!("key/{id:028}").into_bytes();
            let mut val = vec![0u8; 200];
            rng.fill(&mut val);
            changed_bytes += (8 + key.len() + val.len()) as u64;
            b.put(key, val);
        }
        store.commit(&b, Lsn(step)).expect("commit");
    }
    drain_steps(&mut store, 2048);
    let snap = counters.snap();
    let st = store.stats();
    AmpReport {
        changed_bytes,
        journal_written: snap.journal_written,
        run_written: snap.run_written,
        run_read: snap.run_read,
        manifest_written: snap.manifest_written,
        moves: st.moves,
        merges: st.merges,
        level_runs: st.level_runs,
    }
}

#[test]
fn amplification_and_work_counts_against_level_model() {
    let cases = [
        (
            "small_1k_r2",
            DiskViewConfig {
                table_bytes: 1 << 10,
                block_bytes: 4096,
                run_bytes: 16 << 10,
                level0_runs: 2,
                level_ratio: 2,
                l0_stop: 12,
                filter_bits: 10,
                step_bytes: 4096,
                step_cap_bytes: 32 << 20,
                ..small_merge_config()
            },
            32u64,
            5u64,
            80u64,
        ),
        (
            "leveled_16k_r2",
            DiskViewConfig {
                table_bytes: 16 << 10,
                block_bytes: 4096,
                run_bytes: 16 << 10,
                level0_runs: 2,
                level_ratio: 2,
                l0_stop: 12,
                filter_bits: 10,
                step_bytes: 4096,
                step_cap_bytes: 32 << 20,
                max_batch_bytes: 64 << 10,
                journal_segment_bytes: 24 * UNIT,
                ..small_merge_config()
            },
            24u64,
            64u64,
            600u64,
        ),
        (
            "default_ratio_64k_r10",
            DiskViewConfig {
                table_bytes: 64 << 10,
                block_bytes: 16 << 10,
                run_bytes: 64 << 10,
                level0_runs: DEFAULT_LEVEL0_RUNS,
                level_ratio: DEFAULT_LEVEL_RATIO,
                l0_stop: DEFAULT_L0_STOP,
                filter_bits: 10,
                pace: DEFAULT_PACE,
                step_bytes: 64 << 10,
                step_cap_bytes: 32 << 20,
                max_batch_bytes: 128 << 10,
                journal_segment_bytes: 64 * UNIT,
                ..small_merge_config()
            },
            20u64,
            256u64,
            2000u64,
        ),
    ];

    for (idx, (label, cfg, batches, per_batch, key_space)) in cases.into_iter().enumerate() {
        let rand_rep = measure_amplification(
            800 + idx as u64 * 10,
            &cfg,
            batches,
            per_batch,
            key_space,
            false,
        );
        let seq_rep = measure_amplification(
            801 + idx as u64 * 10,
            &cfg,
            batches,
            per_batch,
            key_space,
            true,
        );
        let ratio = |num: u64, den: u64| num as f64 / den.max(1) as f64;
        println!(
            "{label} RANDOM: changed={} j_wr={} r_wr={} r_rd={} mf_wr={} moves={} merges={} \
             write_amp={:.2}x read_amp={:.2}x work_amp={:.2}x levels={:?}",
            rand_rep.changed_bytes,
            rand_rep.journal_written,
            rand_rep.run_written,
            rand_rep.run_read,
            rand_rep.manifest_written,
            rand_rep.moves,
            rand_rep.merges,
            ratio(
                rand_rep.journal_written + rand_rep.run_written,
                rand_rep.changed_bytes
            ),
            ratio(rand_rep.run_read, rand_rep.changed_bytes),
            ratio(
                rand_rep.run_read + rand_rep.run_written,
                rand_rep.changed_bytes
            ),
            rand_rep.level_runs,
        );
        println!(
            "{label} SEQ:    changed={} j_wr={} r_wr={} r_rd={} mf_wr={} moves={} merges={} \
             write_amp={:.2}x read_amp={:.2}x work_amp={:.2}x levels={:?}",
            seq_rep.changed_bytes,
            seq_rep.journal_written,
            seq_rep.run_written,
            seq_rep.run_read,
            seq_rep.manifest_written,
            seq_rep.moves,
            seq_rep.merges,
            ratio(
                seq_rep.journal_written + seq_rep.run_written,
                seq_rep.changed_bytes
            ),
            ratio(seq_rep.run_read, seq_rep.changed_bytes),
            ratio(
                seq_rep.run_read + seq_rep.run_written,
                seq_rep.changed_bytes
            ),
            seq_rep.level_runs,
        );

        // Keys in order move strictly by manifest with zero merge reads or rewrites.
        assert!(seq_rep.moves > 0, "{label}: sequential expected moves");
        assert_eq!(seq_rep.merges, 0, "{label}: sequential should not rewrite");
        assert_eq!(
            seq_rep.run_read, 0,
            "{label}: sequential should read 0 run bytes"
        );

        // Random keys trigger real rewriting merges with sequential input reads.
        assert!(rand_rep.merges > 0, "{label}: random expected merges");
        assert!(
            rand_rep.run_read > 0,
            "{label}: random expected merge reads"
        );
        assert!(
            rand_rep.run_written > seq_rep.run_written,
            "{label}: random write volume should exceed sequential"
        );
        if label != "small_1k_r2" {
            // Unpadded work amplification stays well below DEFAULT_PACE (96).
            let work_amp = (rand_rep.run_read + rand_rep.run_written) / rand_rep.changed_bytes;
            assert!(
                work_amp < u64::from(DEFAULT_PACE),
                "{label}: work_amp {work_amp}x reached DEFAULT_PACE {DEFAULT_PACE}"
            );
        }
    }

    // Default settings steady commit check: 1 journal write and 1 journal sync per commit.
    let disk = SimDisk::new(899, SimClock::new(0));
    let counters = Arc::new(IoCounters::default());
    let dir = CountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
    let mut store =
        DiskViewStore::open_runs_with_clock(dir, DiskViewConfig::default(), Arc::new(disk.clock()))
            .expect("open default");
    for n in 1..=8u64 {
        let before = counters.snap();
        store
            .commit(&put_batch(format!("d/{n:04}"), vec![n as u8; 200]), Lsn(n))
            .expect("commit");
        let after = counters.snap();
        assert_eq!(after.journal_writes - before.journal_writes, 1);
        assert_eq!(after.journal_syncs - before.journal_syncs, 1);
        assert_eq!(after.run_written - before.run_written, 0);
        assert_eq!(after.run_read - before.run_read, 0);
    }
}

fn next_small_batch(rng: &mut Rng, cp: u64) -> (ViewBatch, u64) {
    let mut b = ViewBatch::new();
    if rng.below(10) > 0 {
        for _ in 0..rng.range(1, 5) {
            let k = format!("k/{:02}", rng.below(10)).into_bytes();
            let len = match rng.below(5) {
                0 => 0,
                1 => rng.range(800, 1800) as usize,
                _ => rng.range(40, 400) as usize,
            };
            let mut v = vec![0u8; len];
            rng.fill(&mut v);
            b.put(k, v);
        }
        if rng.chance(1, 3) {
            b.delete(format!("k/{:02}", rng.below(10)));
        }
    }
    (b, cp + rng.below(3))
}

fn crash_faults(pick: u64) -> Faults {
    let base = Faults {
        crash_tear_block: (1, 1),
        crash_scramble: (1, 1),
        ..Faults::default()
    };
    match pick % 5 {
        0 => Faults {
            crash_keep: (1, 1),
            ..base
        },
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..base
        },
        2 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..base
        },
        3 => Faults {
            crash_lose_dir: (1, 2),
            ..base
        },
        _ => Faults {
            crash_keep_cache: (1, 2),
            ..base
        },
    }
}

#[test]
fn crash_at_every_storage_step_covers_commit_flush_merge_and_open() {
    let cfg = small_merge_config();
    const COMMITS: usize = 16;

    // Dry run: confirm 16 commits at small settings exercise flushes, moves, merges, and level 2+.
    let total_steps = {
        let disk = SimDisk::new(900, SimClock::new(0));
        let steps = IoSteps::new();
        let mut store =
            DiskViewStore::open_runs(steps.wrap(disk.dir(DIR)), cfg.clone()).expect("open");
        let mut rng = Rng::new(0x00c0_ffee);
        let mut cp = 0u64;
        for i in 0..COMMITS {
            let (b, next_cp) = next_small_batch(&mut rng, cp);
            store.commit(&b, Lsn(next_cp)).expect("commit");
            cp = next_cp;
            if i % 3 == 2 {
                let _ = store.step().expect("step");
            }
        }
        let st = store.stats();
        assert!(st.installs >= 6, "expected >= 6 flushes: {st:?}");
        assert!(st.moves >= 1, "expected >= 1 manifest move: {st:?}");
        assert!(st.merges >= 1, "expected >= 1 rewriting merge: {st:?}");
        steps.count()
    };
    assert!(
        total_steps >= 80,
        "expected rich step trace, got {total_steps}"
    );

    // Crash at EVERY storage step 1..=total_steps (covering open, commit, flush, move, merge, sweep).
    for at in 1..=total_steps {
        let what = format!("exhaustive step {at}/{total_steps}");
        let disk = SimDisk::new(1000 + at, SimClock::new(0));
        disk.record_rewrites();
        disk.set_faults(crash_faults(at));
        let crash_disk = disk.clone();
        let steps = IoSteps::crash_at(at, move || crash_disk.crash());

        let mut acked = BTreeMap::new();
        let mut acked_cp = 0u64;
        let mut in_doubt: Option<ModelState> = None;

        if let Ok(mut store) = DiskViewStore::open_runs(steps.wrap(disk.dir(DIR)), cfg.clone()) {
            assert_eq!(store.damage(), None, "{what}");
            if !steps.crashed() {
                let mut rng = Rng::new(0x00c0_ffee);
                for i in 0..COMMITS {
                    let (b, next_cp) = next_small_batch(&mut rng, acked_cp);
                    match store.commit(&b, Lsn(next_cp)) {
                        Ok(()) => {
                            apply_model(&mut acked, &b);
                            acked_cp = next_cp;
                            if steps.crashed() {
                                break;
                            }
                        }
                        Err(e) => {
                            assert!(steps.crashed(), "{what}: commit failed without crash: {e}");
                            let mut next = acked.clone();
                            apply_model(&mut next, &b);
                            in_doubt = Some((next, next_cp));
                            break;
                        }
                    }
                    if i % 3 == 2 {
                        if let Err(e) = store.step() {
                            assert!(steps.crashed(), "{what}: step failed without crash: {e}");
                            break;
                        }
                        if steps.crashed() {
                            break;
                        }
                    }
                }
            }
        } else {
            assert!(steps.crashed(), "{what}: open failed without crash");
        }
        assert!(steps.crashed(), "{what}: crash hook did not fire");

        // Reopen cleanly after crash: unmarked, zero orphans, whole batches only.
        disk.set_faults(Faults::default());
        let mut reopened = open_store(&disk, &cfg);
        assert_eq!(reopened.damage(), None, "{what}: reopened marked");
        let found = read_all(&reopened);
        let found_cp = reopened.checkpoint().0;
        let (mut model, mut cp) = if in_doubt
            .as_ref()
            .is_some_and(|(m, c)| *m == found && *c == found_cp)
        {
            in_doubt.unwrap()
        } else {
            assert_eq!((found, found_cp), (acked.clone(), acked_cp), "{what}");
            (acked, acked_cp)
        };
        assert_no_orphans(&disk, &format!("{what} after reopen"));

        // Store keeps taking commits cleanly after recovery.
        cp += 1;
        let tail = put_batch("after/crash", vec![0x5a; 300]);
        reopened.commit(&tail, Lsn(cp)).expect("post-crash commit");
        apply_model(&mut model, &tail);
        drain_steps(&mut reopened, 256);
        drop(reopened);
        disk.crash();
        let final_store = open_store(&disk, &cfg);
        assert_eq!(final_store.damage(), None, "{what}: final marked");
        assert_eq!(final_store.checkpoint().0, cp, "{what}");
        assert_eq!(read_all(&final_store), model, "{what}");
        assert_no_orphans(&disk, &format!("{what} final"));
        assert_eq!(disk.take_rewrites(), [], "{what}: unexpected rewrites");
    }
}

#[derive(Default)]
struct MatrixCounts {
    survived: u64,
    lost: u64,
    open: u64,
    installs: u64,
    merges: u64,
    moves: u64,
}

#[test]
fn multi_seed_crash_matrix_with_leveled_merges() {
    let seeds: u64 = std::env::var("ZR_SIM_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(240, |n: u64| n.max(240));
    const ROUNDS: usize = 3;
    const COMMITS_PER_ROUND: usize = 14;
    let cfg = small_merge_config();

    let mut total_crashes = 0u64;
    let mut totals = MatrixCounts::default();
    let mut hit_kinds = BTreeSet::new();

    for seed in 0..seeds {
        let mut pick = Rng::new(seed ^ 0x5eed_9911);
        let faults = crash_faults(seed);

        let run_scenario = |crashes: &[u64],
                            rounds: usize,
                            record: bool|
         -> (Vec<StepKind>, MatrixCounts) {
            let disk = SimDisk::new(50_000 + seed, SimClock::new(0));
            disk.set_faults(faults.clone());
            disk.record_rewrites();
            let mut acked = BTreeMap::new();
            let mut acked_cp = 0u64;
            let mut in_doubt: Option<ModelState> = None;
            let mut trace = Vec::new();
            let mut counts = MatrixCounts::default();

            for round in 0..rounds {
                let what = format!("seed {seed} round {round}");
                let mut rng = Rng::new(seed.wrapping_mul(997).wrapping_add(round as u64));
                let steps = match crashes.get(round) {
                    Some(&at) => {
                        let d = disk.clone();
                        IoSteps::crash_at(at, move || d.crash())
                    }
                    None => IoSteps::new(),
                };
                match DiskViewStore::open_runs(steps.wrap(disk.dir(DIR)), cfg.clone()) {
                    Err(e) => {
                        assert!(steps.crashed(), "{what}: open err without crash: {e}");
                        counts.open += 1;
                    }
                    Ok(mut store) => {
                        assert_eq!(store.damage(), None, "{what}: opened marked");
                        if steps.crashed() {
                            counts.open += 1;
                        } else {
                            let had_doubt = in_doubt.is_some();
                            let found = read_all(&store);
                            let found_cp = store.checkpoint().0;
                            if let Some((dm, dcp)) = in_doubt.take()
                                && found == dm
                                && found_cp == dcp
                            {
                                acked = dm;
                                acked_cp = dcp;
                                counts.survived += 1;
                            } else {
                                assert_eq!((found, found_cp), (acked.clone(), acked_cp), "{what}");
                                if had_doubt {
                                    counts.lost += 1;
                                }
                            }
                            for i in 0..COMMITS_PER_ROUND {
                                let (b, next_cp) = next_small_batch(&mut rng, acked_cp);
                                match store.commit(&b, Lsn(next_cp)) {
                                    Ok(()) => {
                                        apply_model(&mut acked, &b);
                                        acked_cp = next_cp;
                                        if steps.crashed() {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        assert!(steps.crashed(), "{what}: commit err: {e}");
                                        let mut dm = acked.clone();
                                        apply_model(&mut dm, &b);
                                        in_doubt = Some((dm, next_cp));
                                        break;
                                    }
                                }
                                if i.is_multiple_of(3) {
                                    if let Err(e) = store.step() {
                                        assert!(steps.crashed(), "{what}: step err: {e}");
                                        break;
                                    }
                                    if steps.crashed() {
                                        break;
                                    }
                                }
                            }
                            let st = store.stats();
                            counts.installs += st.installs;
                            counts.merges += st.merges;
                            counts.moves += st.moves;
                        }
                    }
                }
                trace = steps.trace();
            }
            if record {
                disk.crash();
                disk.set_faults(Faults::default());
                let store = open_store(&disk, &cfg);
                assert_eq!(store.damage(), None, "seed {seed} final marked");
                let found = read_all(&store);
                let found_cp = store.checkpoint().0;
                if let Some((dm, dcp)) = in_doubt.take() {
                    if found == dm && found_cp == dcp {
                        counts.survived += 1;
                    } else {
                        assert_eq!(
                            (found, found_cp),
                            (acked, acked_cp),
                            "seed {seed} final mismatch"
                        );
                        counts.lost += 1;
                    }
                } else {
                    assert_eq!(
                        (found, found_cp),
                        (acked, acked_cp),
                        "seed {seed} final mismatch"
                    );
                }
                assert_no_orphans(&disk, &format!("seed {seed} final"));
                assert_eq!(disk.take_rewrites(), [], "seed {seed} rewrites");
            }
            (trace, counts)
        };

        let mut crashes = Vec::new();
        for round in 0..ROUNDS {
            let (trace, _) = run_scenario(&crashes, round + 1, false);
            assert!(!trace.is_empty(), "seed {seed} round {round} empty trace");
            let at = 1 + pick.below(trace.len() as u64);
            hit_kinds.insert(format!("{:?}", trace[at as usize - 1]));
            crashes.push(at);
        }
        let (_, counts) = run_scenario(&crashes, ROUNDS, true);
        total_crashes += ROUNDS as u64;
        totals.survived += counts.survived;
        totals.lost += counts.lost;
        totals.open += counts.open;
        totals.installs += counts.installs;
        totals.merges += counts.merges;
        totals.moves += counts.moves;
    }

    assert_eq!(total_crashes, seeds * ROUNDS as u64);
    assert!(
        totals.survived > 0 && totals.lost > 0,
        "expected both survived ({}) and lost ({}) in-doubt batches",
        totals.survived,
        totals.lost
    );
    assert!(totals.open > 0, "expected crashes during open");
    assert!(totals.installs >= seeds, "installs={}", totals.installs);
    assert!(totals.merges > 0, "expected rewriting merges during matrix");
    assert!(totals.moves > 0, "expected manifest moves during matrix");
    for kind in ["Create", "Write", "FileSync", "Rename", "DirSync", "Remove"] {
        assert!(
            hit_kinds.contains(kind),
            "missing crash on {kind}: {hit_kinds:?}"
        );
    }
}

#[test]
fn every_fault_alone_and_combined_with_leveled_merges() {
    let base_tear = Faults {
        crash_tear_block: (1, 1),
        crash_scramble: (1, 1),
        ..Faults::default()
    };
    let clean_cases = [
        (
            "crash_keep",
            Faults {
                crash_keep: (1, 1),
                ..base_tear.clone()
            },
        ),
        (
            "crash_tear",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                ..base_tear.clone()
            },
        ),
        (
            "crash_lose",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..base_tear.clone()
            },
        ),
        (
            "crash_lose_dir",
            Faults {
                crash_lose_dir: (1, 2),
                ..base_tear.clone()
            },
        ),
        (
            "crash_keep_cache",
            Faults {
                crash_keep_cache: (1, 2),
                ..base_tear.clone()
            },
        ),
        (
            "sync_fail",
            Faults {
                sync_fail: (1, 16),
                ..base_tear.clone()
            },
        ),
        (
            "write_fail",
            Faults {
                write_fail: (1, 16),
                ..base_tear.clone()
            },
        ),
        (
            "dir_sync_fail",
            Faults {
                dir_sync_fail: (1, 16),
                ..base_tear.clone()
            },
        ),
        (
            "create_fail",
            Faults {
                create_fail: (1, 16),
                ..base_tear.clone()
            },
        ),
        (
            "rename_fail",
            Faults {
                rename_fail: (1, 16),
                ..base_tear.clone()
            },
        ),
        (
            "remove_fail",
            Faults {
                remove_fail: (1, 12),
                ..base_tear.clone()
            },
        ),
        (
            "set_len_fail",
            Faults {
                set_len_fail: (1, 12),
                ..base_tear.clone()
            },
        ),
        (
            "full",
            Faults {
                full: (1, 14),
                ..base_tear.clone()
            },
        ),
        (
            "read_fail",
            Faults {
                read_fail: (1, 10),
                ..base_tear.clone()
            },
        ),
        (
            "stall",
            Faults {
                stall: (1, 10),
                stall_for: (1_000, 8_000),
                ..base_tear.clone()
            },
        ),
        (
            "all_non_corrupting",
            Faults {
                crash_lose_dir: (1, 4),
                crash_keep_cache: (1, 4),
                sync_fail: (1, 30),
                write_fail: (1, 30),
                dir_sync_fail: (1, 30),
                create_fail: (1, 30),
                rename_fail: (1, 30),
                remove_fail: (1, 24),
                set_len_fail: (1, 24),
                full: (1, 24),
                read_fail: (1, 18),
                stall: (1, 16),
                stall_for: (1_000, 5_000),
                ..base_tear.clone()
            },
        ),
    ];

    let cfg = small_merge_config();
    let mut saw_merges = 0u64;
    let mut saw_moves = 0u64;

    for (cidx, (label, faults)) in clean_cases.into_iter().enumerate() {
        for seed in 0..8u64 {
            let what = format!("{label} seed {seed}");
            let disk = SimDisk::new(70_000 + cidx as u64 * 100 + seed, SimClock::new(0));
            disk.record_rewrites();
            let mut rng = Rng::new(seed ^ 0xf001_0000 ^ cidx as u64);
            let mut acked = BTreeMap::new();
            let mut acked_cp = 0u64;
            let mut in_doubt: Option<ModelState> = None;

            for _ in 0..3 {
                disk.set_room(None);
                disk.set_faults(faults.clone());
                let mut store = match DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()) {
                    Ok(s) => s,
                    Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                        disk.crash();
                        continue;
                    }
                    Err(e) => panic!("{what}: unexpected open error: {e}"),
                };
                assert_eq!(store.damage(), None, "{what}: opened marked");

                disk.set_faults(Faults {
                    read_fail: (0, 1),
                    ..faults.clone()
                });
                let found = read_all(&store);
                let found_cp = store.checkpoint().0;
                if let Some((dm, dcp)) = &in_doubt
                    && found == *dm
                    && found_cp == *dcp
                {
                    acked = dm.clone();
                    acked_cp = *dcp;
                } else {
                    assert_eq!((found, found_cp), (acked.clone(), acked_cp), "{what}");
                }
                in_doubt = None;
                disk.set_faults(faults.clone());

                for _ in 0..16 {
                    let (b, next_cp) = next_small_batch(&mut rng, acked_cp);
                    match store.commit(&b, Lsn(next_cp)) {
                        Ok(()) => {
                            apply_model(&mut acked, &b);
                            acked_cp = next_cp;
                            if store.is_failed() {
                                break;
                            }
                            if rng.chance(1, 2) {
                                match store.step() {
                                    Ok(_) => {}
                                    Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                                        if store.is_failed() {
                                            break;
                                        }
                                    }
                                    Err(e) => panic!("{what}: unexpected step error: {e}"),
                                }
                            }
                        }
                        Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                            if store.is_failed() {
                                let mut dm = acked.clone();
                                apply_model(&mut dm, &b);
                                in_doubt = Some((dm, next_cp));
                                break;
                            }
                            disk.set_room(None);
                        }
                        Err(e) => panic!("{what}: unexpected commit error: {e}"),
                    }
                }
                let st = store.stats();
                saw_merges += st.merges;
                saw_moves += st.moves;
                drop(store);
                disk.crash();
            }

            disk.set_room(None);
            disk.set_faults(Faults::default());
            let store = open_store(&disk, &cfg);
            assert_eq!(store.damage(), None, "{what}: final open marked");
            let found = read_all(&store);
            let found_cp = store.checkpoint().0;
            let ok = (found == acked && found_cp == acked_cp)
                || in_doubt
                    .as_ref()
                    .is_some_and(|(dm, dcp)| found == *dm && found_cp == *dcp);
            assert!(ok, "{what}: final state mismatch");
            assert_no_orphans(&disk, &format!("{what} final"));
            assert_eq!(disk.take_rewrites(), [], "{what}");
        }
    }
    assert!(saw_merges > 0, "fault suite must trigger rewriting merges");
    assert!(saw_moves > 0, "fault suite must trigger manifest moves");

    // Corrupting faults alone and combined: never serve wrong data silently.
    let corrupt_cases = [
        (
            "rot",
            Faults {
                rot: (1, 18),
                ..base_tear.clone()
            },
        ),
        (
            "lost_write",
            Faults {
                lost_write: (1, 18),
                ..base_tear.clone()
            },
        ),
        (
            "misdirected",
            Faults {
                misdirected_write: (1, 18),
                ..base_tear.clone()
            },
        ),
        (
            "all_combined",
            Faults {
                rot: (1, 32),
                lost_write: (1, 32),
                misdirected_write: (1, 32),
                sync_fail: (1, 40),
                write_fail: (1, 40),
                dir_sync_fail: (1, 40),
                create_fail: (1, 40),
                rename_fail: (1, 40),
                remove_fail: (1, 32),
                full: (1, 32),
                read_fail: (1, 28),
                crash_lose_dir: (1, 6),
                crash_keep_cache: (1, 6),
                ..base_tear
            },
        ),
    ];
    let saw_mark = AtomicBool::new(false);
    for (cidx, (label, faults)) in corrupt_cases.into_iter().enumerate() {
        for seed in 0..6u64 {
            let what = format!("{label} seed {seed}");
            let disk = SimDisk::new(80_000 + cidx as u64 * 100 + seed, SimClock::new(0));
            disk.set_faults(faults.clone());
            let mut rng = Rng::new(seed ^ 0xdead_0000 ^ cidx as u64);
            let mut acked_cp = 0u64;
            let mut history: Vec<ModelState> = vec![(BTreeMap::new(), 0)];
            let mut in_doubt: Option<ModelState> = None;

            'rounds: for _ in 0..3 {
                disk.set_room(None);
                let mut store = match DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()) {
                    Ok(s) => s,
                    Err(StoreError::Corrupt(_)) => {
                        saw_mark.store(true, Ordering::Relaxed);
                        break 'rounds;
                    }
                    Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                        disk.crash();
                        continue;
                    }
                    Err(e) => panic!("{what}: unexpected open error: {e}"),
                };
                if store.damage().is_some() {
                    saw_mark.store(true, Ordering::Relaxed);
                    break 'rounds;
                }
                let mut scanned = BTreeMap::new();
                let mut acked = match store.scan(b"", &mut |k, v| {
                    scanned.insert(k.to_vec(), v.to_vec());
                    true
                }) {
                    Ok(()) => {
                        let cp = store.checkpoint().0;
                        let settled = if let Some((dm, dcp)) = &in_doubt
                            && cp == *dcp
                            && scanned == *dm
                        {
                            acked_cp = *dcp;
                            history.push((dm.clone(), acked_cp));
                            dm.clone()
                        } else if let Some(pos) =
                            history.iter().rposition(|(m, c)| *c == cp && *m == scanned)
                        {
                            history.truncate(pos + 1);
                            acked_cp = cp;
                            scanned
                        } else {
                            panic!(
                                "{what}: wrong or unacknowledged state served silently (cp={cp}, acked_cp={acked_cp})"
                            );
                        };
                        in_doubt = None;
                        settled
                    }
                    Err(StoreError::Corrupt(_)) => {
                        saw_mark.store(true, Ordering::Relaxed);
                        break 'rounds;
                    }
                    Err(StoreError::Io(_)) => {
                        drop(store);
                        disk.crash();
                        continue;
                    }
                    Err(e) => panic!("{what}: unexpected scan error: {e}"),
                };
                for _ in 0..14 {
                    let (b, next_cp) = next_small_batch(&mut rng, acked_cp);
                    match store.commit(&b, Lsn(next_cp)) {
                        Ok(()) => {
                            apply_model(&mut acked, &b);
                            acked_cp = next_cp;
                            history.push((acked.clone(), acked_cp));
                            if store.damage().is_some() {
                                saw_mark.store(true, Ordering::Relaxed);
                                break 'rounds;
                            }
                            if store.is_failed() {
                                break;
                            }
                            if rng.chance(1, 2) {
                                match store.step() {
                                    Ok(_) => {}
                                    Err(StoreError::Corrupt(_)) => {
                                        saw_mark.store(true, Ordering::Relaxed);
                                        break 'rounds;
                                    }
                                    Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                                        if store.is_failed() {
                                            break;
                                        }
                                    }
                                    Err(e) => panic!("{what}: unexpected step err: {e}"),
                                }
                            }
                        }
                        Err(StoreError::Corrupt(_)) => {
                            saw_mark.store(true, Ordering::Relaxed);
                            break 'rounds;
                        }
                        Err(StoreError::Io(_)) | Err(StoreError::Full(_)) => {
                            if store.is_failed() {
                                let mut dm = acked.clone();
                                apply_model(&mut dm, &b);
                                in_doubt = Some((dm, next_cp));
                                break;
                            }
                            disk.set_room(None);
                        }
                        Err(e) => panic!("{what}: unexpected commit err: {e}"),
                    }
                }
                drop(store);
                disk.crash();
            }
        }
    }
    assert!(
        saw_mark.load(Ordering::Relaxed),
        "expected corrupting faults to trigger DAMAGE"
    );
}

#[test]
fn randomized_multi_level_model_and_determinism() {
    let cfg = small_merge_config();
    let mut reached_level3 = false;

    for seed in 0..12u64 {
        let disk = SimDisk::new(90_000 + seed, SimClock::new(0));
        disk.record_rewrites();
        let mut store = open_store(&disk, &cfg);
        let mut rng = Rng::new(seed ^ 0x1357_2468);
        let mut model = BTreeMap::new();
        let mut cp = 0u64;

        for step in 0..50u32 {
            let mut b = ViewBatch::new();
            for _ in 0..rng.range(1, 5) {
                let prefix = ["a", "b", "c", "d"][rng.below(4) as usize];
                let k = format!("{prefix}/{:02}", rng.below(20)).into_bytes();
                if rng.chance(1, 4) {
                    b.delete(k);
                } else {
                    let mut v = vec![0u8; rng.range(50, 900) as usize];
                    rng.fill(&mut v);
                    b.put(k, v);
                }
            }
            cp += rng.below(3);
            store.commit(&b, Lsn(cp)).expect("commit");
            apply_model(&mut model, &b);

            if rng.chance(1, 3) {
                let _ = store.step().expect("step");
            }
            // Random point lookups and prefix scan check.
            for _ in 0..4 {
                let prefix = ["a", "b", "c", "d"][rng.below(4) as usize];
                let probe = format!("{prefix}/{:02}", rng.below(20)).into_bytes();
                assert_eq!(
                    store.get(&probe).expect("get"),
                    model.get(&probe).cloned(),
                    "seed {seed} step {step}"
                );
            }
            let pfx = format!("{}/", ["a", "b", "c", "d"][rng.below(4) as usize]).into_bytes();
            let mut got = Vec::new();
            store
                .scan(&pfx, &mut |k, v| {
                    got.push((k.to_vec(), v.to_vec()));
                    true
                })
                .expect("prefix scan");
            let want: Vec<(Vec<u8>, Vec<u8>)> = model
                .iter()
                .filter(|(k, _)| k.starts_with(&pfx))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(got, want, "seed {seed} step {step} prefix scan");

            if step % 17 == 16 {
                drop(store);
                disk.crash();
                store = open_store(&disk, &cfg);
                assert_eq!(store.checkpoint().0, cp);
                assert_eq!(read_all(&store), model);
                assert_no_orphans(&disk, &format!("seed {seed} reopen {step}"));
            }
        }
        drain_steps(&mut store, 512);
        let st = store.stats();
        if st.level_runs[3..].iter().any(|&c| c > 0) {
            reached_level3 = true;
        }
        assert_eq!(read_all(&store), model);
        assert_no_orphans(&disk, &format!("seed {seed} end"));
        assert_eq!(disk.take_rewrites(), []);
    }
    assert!(
        reached_level3,
        "expected randomized model to populate level 3+"
    );

    // Same seed twice produces byte-identical manifests and sorted run files across merges.
    let run_once = || -> BTreeMap<String, Vec<u8>> {
        let disk = SimDisk::new(99_999, SimClock::new(0));
        let mut store = open_store(&disk, &cfg);
        let mut rng = Rng::new(0xabcd_ef01);
        for lsn in 1..=36u64 {
            let (b, _) = next_small_batch(&mut rng, lsn);
            store.commit(&b, Lsn(lsn)).expect("commit");
            if lsn.is_multiple_of(4) {
                let _ = store.step().expect("step");
            }
        }
        drain_steps(&mut store, 512);
        assert!(store.stats().merges > 0);
        drop(store);
        let mut files = BTreeMap::new();
        for name in disk.dir(DIR).list().unwrap() {
            if let Some(bytes) = disk.read_file(DIR, &name) {
                files.insert(name, bytes);
            }
        }
        files
    };
    assert_eq!(run_once(), run_once(), "merges must be deterministic");
}

#[test]
fn commit_only_via_view_store_bounds_l1_and_owed_work_under_sustained_random_batches() {
    fn commit_only(view: &mut dyn ViewStore, batch: &ViewBatch, lsn: Lsn) {
        view.commit(batch, lsn).expect("commit via ViewStore");
    }

    let disk = SimDisk::new(784, SimClock::new(0));
    let cfg = DiskViewConfig {
        table_bytes: 1 << 20,
        run_bytes: 1 << 20,
        max_batch_bytes: 2 << 20,
        journal_segment_bytes: 4 << 20,
        block_bytes: 4096,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 4,
        pace: DEFAULT_PACE,
        step_bytes: 64 << 10,
        step_cap_bytes: 32 << 20,
        ..small_merge_config()
    };
    let target_l1 = (cfg.level0_runs as u64) * cfg.run_bytes;
    let hard_l1 = target_l1
        .saturating_mul(3)
        .max((cfg.l0_stop as u64).saturating_mul(cfg.run_bytes));
    let max_l1_allowed = hard_l1.saturating_add(2 * cfg.run_bytes);
    let max_owed_allowed = 64u64 << 20;

    let mut store = open_store(&disk, &cfg);
    let mut rng = Rng::new(0x0784_5eed);
    let mut peak_l1 = 0u64;
    let mut peak_owed = 0u64;
    let mut sample_keys = Vec::new();

    for lsn in 1..=40u64 {
        let mut batch = ViewBatch::new();
        for idx in 0..264u32 {
            let mut key = [0u8; 16];
            rng.fill(&mut key);
            let mut val = vec![0u8; 4000];
            val[0..4].copy_from_slice(&lsn.to_le_bytes()[0..4]);
            val[4..8].copy_from_slice(&idx.to_le_bytes());
            if idx == 0 {
                sample_keys.push((key.to_vec(), val.clone()));
            }
            batch.put(key.to_vec(), val);
        }
        commit_only(&mut store, &batch, Lsn(lsn));
        let st = store.stats();
        peak_l1 = peak_l1.max(st.level_bytes[1]);
        peak_owed = peak_owed.max(st.owed_bytes);
        assert!(
            st.level_bytes[1] <= max_l1_allowed,
            "commit {lsn}: level_bytes[1]={} exceeded bound {max_l1_allowed} (target_l1={target_l1}, hard_l1={hard_l1})",
            st.level_bytes[1]
        );
        assert!(
            st.owed_bytes <= max_owed_allowed,
            "commit {lsn}: owed_bytes={} exceeded bound {max_owed_allowed}",
            st.owed_bytes
        );
    }

    let final_st = store.stats();
    assert!(
        final_st.installs >= 30,
        "expected dozens of L0 flushes, got {}",
        final_st.installs
    );
    assert!(final_st.merges > 0, "expected rewriting merges");
    assert!(
        final_st.level_runs[2..].iter().any(|&c| c > 0),
        "expected data to drain past L1 into deeper levels: {:?}",
        final_st.level_runs
    );
    assert!(
        peak_l1 <= max_l1_allowed && peak_owed <= max_owed_allowed,
        "peak_l1={peak_l1}, peak_owed={peak_owed}"
    );
    for (k, v) in sample_keys {
        assert_eq!(store.get(&k).expect("get"), Some(v));
    }
    assert_no_orphans(&disk, "d784 commit-only sustained random batches");
}
