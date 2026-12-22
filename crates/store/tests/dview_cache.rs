//! Integration tests for the two-share sorted-run block cache, Bloom filters
//! on the point-lookup read path, bounded open-file handle caching, strict
//! cache memory accounting, cache-bypass rules for merges and integrity checks,
//! warm-cache retention across manifest-only promotions, deterministic eviction,
//! and multi-threaded concurrent readers verified against a position-indexed model.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use zero_rs_store::dview::manifest::{Manifest, manifest_file_name, parse_manifest_name};
use zero_rs_store::dview::run::{RunReader, parse_run_name};
use zero_rs_store::dview::{
    DEFAULT_CACHE_BYTES, DEFAULT_CACHE_META_SHARE, DEFAULT_OPEN_FILES, DEFAULT_PACE,
    DiskViewConfig, DiskViewStats, DiskViewStore,
};
use zr_base::Rng;
use zr_core::{Lsn, StoreError, ViewBatch, ViewReader, ViewStore};
use zr_io::{Dir, DirLock, File, IoBuf, Pending, SimClock, SimDisk, StdDir, StdOptions, SyncMode};

const DIR: &str = "view";
const UNIT: u64 = 4096;

#[derive(Clone, Copy, Debug)]
struct RunLayout {
    unit_bytes: u64,
    units: u32,
    data_end_unit: u32,
    first_index_unit: u32,
    top_unit: u32,
    top_units: u16,
    has_filters: bool,
    index_blocks: usize,
    data_blocks: usize,
}

impl RunLayout {
    fn meta_bytes(&self) -> u64 {
        let meta_units = u64::from(self.units.saturating_sub(self.data_end_unit));
        meta_units.saturating_mul(self.unit_bytes)
    }

    fn data_bytes(&self) -> u64 {
        let data_units = u64::from(self.data_end_unit.saturating_sub(1));
        data_units.saturating_mul(self.unit_bytes)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ReadSnap {
    run_opens: usize,
    live_run_files: usize,
    peak_live_run_files: usize,
    run_reads: usize,
    run_read_bytes: u64,
    header_reads: usize,
    data_reads: usize,
    filter_reads: usize,
    index_reads: usize,
    top_reads: usize,
}

#[derive(Default)]
struct ReadCounters {
    run_opens: AtomicUsize,
    live_run_files: AtomicUsize,
    peak_live_run_files: AtomicUsize,
    run_reads: AtomicUsize,
    run_read_bytes: AtomicU64,
    header_reads: AtomicUsize,
    data_reads: AtomicUsize,
    filter_reads: AtomicUsize,
    index_reads: AtomicUsize,
    top_reads: AtomicUsize,
    layouts: Mutex<BTreeMap<u64, RunLayout>>,
}

impl ReadCounters {
    fn register_layouts(&self, map: BTreeMap<u64, RunLayout>) {
        let mut guard = self
            .layouts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.extend(map);
    }

    fn reset_counts(&self) {
        self.run_opens.store(0, Ordering::SeqCst);
        let live = self.live_run_files.load(Ordering::SeqCst);
        self.peak_live_run_files.store(live, Ordering::SeqCst);
        self.run_reads.store(0, Ordering::SeqCst);
        self.run_read_bytes.store(0, Ordering::SeqCst);
        self.header_reads.store(0, Ordering::SeqCst);
        self.data_reads.store(0, Ordering::SeqCst);
        self.filter_reads.store(0, Ordering::SeqCst);
        self.index_reads.store(0, Ordering::SeqCst);
        self.top_reads.store(0, Ordering::SeqCst);
    }

    fn snap(&self) -> ReadSnap {
        ReadSnap {
            run_opens: self.run_opens.load(Ordering::SeqCst),
            live_run_files: self.live_run_files.load(Ordering::SeqCst),
            peak_live_run_files: self.peak_live_run_files.load(Ordering::SeqCst),
            run_reads: self.run_reads.load(Ordering::SeqCst),
            run_read_bytes: self.run_read_bytes.load(Ordering::SeqCst),
            header_reads: self.header_reads.load(Ordering::SeqCst),
            data_reads: self.data_reads.load(Ordering::SeqCst),
            filter_reads: self.filter_reads.load(Ordering::SeqCst),
            index_reads: self.index_reads.load(Ordering::SeqCst),
            top_reads: self.top_reads.load(Ordering::SeqCst),
        }
    }

    fn record_run_read(&self, run: u64, offset: u64, bytes: u64) {
        self.run_reads.fetch_add(1, Ordering::SeqCst);
        self.run_read_bytes.fetch_add(bytes, Ordering::SeqCst);
        let layout = {
            let guard = self
                .layouts
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.get(&run).copied()
        };
        if let Some(l) = layout {
            let unit = (offset / l.unit_bytes) as u32;
            if unit == 0 {
                self.header_reads.fetch_add(1, Ordering::SeqCst);
            } else if unit < l.data_end_unit {
                self.data_reads.fetch_add(1, Ordering::SeqCst);
            } else if l.has_filters && unit < l.first_index_unit {
                self.filter_reads.fetch_add(1, Ordering::SeqCst);
            } else if unit < l.top_unit {
                self.index_reads.fetch_add(1, Ordering::SeqCst);
            } else if unit < l.top_unit.saturating_add(u32::from(l.top_units)) {
                self.top_reads.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

struct ReadCountingFile {
    inner: Box<dyn File>,
    run: Option<u64>,
    counters: Arc<ReadCounters>,
}

impl Drop for ReadCountingFile {
    fn drop(&mut self) {
        if self.run.is_some() {
            self.counters.live_run_files.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl File for ReadCountingFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf)?;
        if let Some(run) = self.run {
            self.counters.record_run_read(run, offset, n as u64);
        }
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct ReadCountingDir {
    inner: Arc<dyn Dir>,
    in_journal: bool,
    counters: Arc<ReadCounters>,
}

impl ReadCountingDir {
    fn wrap(inner: Arc<dyn Dir>, counters: Arc<ReadCounters>) -> Arc<dyn Dir> {
        Arc::new(Self {
            inner,
            in_journal: false,
            counters,
        })
    }
}

impl Dir for ReadCountingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let file = self.inner.open(name)?;
        let run = if self.in_journal {
            None
        } else {
            parse_run_name(name)
        };
        if run.is_some() {
            self.counters.run_opens.fetch_add(1, Ordering::SeqCst);
            let now = self.counters.live_run_files.fetch_add(1, Ordering::SeqCst) + 1;
            self.counters
                .peak_live_run_files
                .fetch_max(now, Ordering::SeqCst);
        }
        Ok(Box::new(ReadCountingFile {
            inner: file,
            run,
            counters: Arc::clone(&self.counters),
        }))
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

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        let sub = self.inner.subdir(name)?;
        Ok(Arc::new(Self {
            inner: sub,
            in_journal: self.in_journal || name == "journal",
            counters: Arc::clone(&self.counters),
        }))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        let Some(sub) = self.inner.open_subdir(name)? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(Self {
            inner: sub,
            in_journal: self.in_journal || name == "journal",
            counters: Arc::clone(&self.counters),
        })))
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

fn inspect_run_layouts(disk: &SimDisk) -> BTreeMap<u64, RunLayout> {
    let dir = disk.dir(DIR);
    let names = dir.list().expect("list");
    let highest = names
        .iter()
        .filter_map(|n| parse_manifest_name(n))
        .max()
        .expect("manifest");
    let raw = disk
        .read_file(DIR, &manifest_file_name(highest))
        .expect("read manifest");
    let manifest = Manifest::decode(&raw, Some(highest)).expect("decode manifest");
    let unit_bytes = manifest.header.unit_bytes as usize;
    let mut out = BTreeMap::new();
    for entry in &manifest.runs {
        let run_id = entry.meta.header.run;
        let reader = RunReader::open_expected(&*dir, &entry.meta, unit_bytes).expect("open run");
        let top = reader.top_index();
        let first_index_unit = top.entry(0).expect("first top entry").index_unit;
        let mut data_blocks = 0usize;
        for te in top.iter() {
            let idx = reader
                .read_index_block(te.index_unit, te.index_units)
                .expect("read index");
            data_blocks += idx.len();
        }
        out.insert(
            run_id,
            RunLayout {
                unit_bytes: unit_bytes as u64,
                units: entry.meta.header.units,
                data_end_unit: top.data_end_unit(),
                first_index_unit,
                top_unit: entry.meta.header.top_unit,
                top_units: entry.meta.header.top_units,
                has_filters: top.has_filters(),
                index_blocks: top.len(),
                data_blocks,
            },
        );
    }
    out
}

fn meta_limit_for(cfg: &DiskViewConfig) -> u64 {
    ((u128::from(cfg.cache_bytes) * u128::from(cfg.cache_meta_share)) / 100) as u64
}

fn assert_cache_bounds(st: &DiskViewStats, cfg: &DiskViewConfig, what: &str) {
    let meta_limit = meta_limit_for(cfg);
    assert_eq!(
        st.cache_bytes,
        st.cache_meta_bytes + st.cache_data_bytes,
        "{what}: split mismatch: {st:?}"
    );
    assert!(
        st.cache_meta_bytes <= meta_limit,
        "{what}: meta {} > limit {meta_limit} ({st:?})",
        st.cache_meta_bytes
    );
    assert!(
        st.cache_bytes <= cfg.cache_bytes,
        "{what}: cache {} > budget {} ({st:?})",
        st.cache_bytes,
        cfg.cache_bytes
    );
    assert!(
        st.peak_cache_bytes <= cfg.cache_bytes,
        "{what}: peak {} > budget {} ({st:?})",
        st.peak_cache_bytes,
        cfg.cache_bytes
    );
    assert!(
        st.open_files <= cfg.open_files as u64,
        "{what}: open_files {} > limit {} ({st:?})",
        st.open_files,
        cfg.open_files
    );
}

fn drain_steps(store: &mut DiskViewStore, max_steps: usize) {
    for _ in 0..max_steps {
        if store.step().expect("step") == 0 {
            return;
        }
    }
    panic!("background work did not finish within {max_steps} steps");
}

fn scan_all(reader: &dyn ViewReader, prefix: &[u8]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut prev: Option<Vec<u8>> = None;
    reader
        .scan(prefix, &mut |k, v| {
            assert!(k.starts_with(prefix), "key outside prefix");
            if let Some(p) = &prev {
                assert!(p.as_slice() < k, "scan keys not strictly ascending");
            }
            prev = Some(k.to_vec());
            out.insert(k.to_vec(), v.to_vec());
            true
        })
        .expect("scan");
    out
}

fn scan_store_all(store: &DiskViewStore) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    store
        .scan(b"", &mut |k, v| {
            out.insert(k.to_vec(), v.to_vec());
            true
        })
        .expect("scan");
    out
}

fn base_config() -> DiskViewConfig {
    DiskViewConfig {
        partition: 1,
        projection: "cache_suite".into(),
        app_version: "1.0.0".into(),
        cluster: 0,
        table_bytes: 64 << 10,
        scan_page_bytes: 4 << 10,
        max_batch_bytes: 256 << 10,
        journal_segment_bytes: 512 << 10,
        block_bytes: 4096,
        run_bytes: 512 << 10,
        filter_bits: 10,
        filter_key: *b"cache-suite-key!",
        level0_runs: 16,
        level_ratio: 4,
        l0_stop: 16,
        pace: DEFAULT_PACE,
        step_bytes: 16 << 10,
        step_cap_bytes: 1 << 20,
        ..DiskViewConfig::default()
    }
}

#[test]
fn config_defaults_and_validation_for_cache_and_open_files() {
    let def = DiskViewConfig::default();
    assert_eq!(DEFAULT_CACHE_BYTES, 256 << 20);
    assert_eq!(DEFAULT_CACHE_META_SHARE, 75);
    assert_eq!(DEFAULT_OPEN_FILES, 512);
    assert_eq!(def.cache_bytes, DEFAULT_CACHE_BYTES);
    assert_eq!(def.cache_meta_share, DEFAULT_CACHE_META_SHARE);
    assert_eq!(def.open_files, DEFAULT_OPEN_FILES);

    for bad_share in [101u8, 150, u8::MAX] {
        let disk = SimDisk::new(u64::from(bad_share), SimClock::new(0));
        let cfg = DiskViewConfig {
            cache_meta_share: bad_share,
            ..base_config()
        };
        let err = DiskViewStore::open_runs(disk.dir(DIR), cfg).err();
        assert!(
            matches!(err, Some(StoreError::Invalid(_))),
            "share={bad_share}: expected Invalid, got {err:?}"
        );
        assert!(
            disk.dir(DIR).list().expect("list").is_empty(),
            "share={bad_share}: invalid config created files"
        );
    }

    // Valid edge settings open, serve reads, and can change freely on reopen.
    let disk = SimDisk::new(2, SimClock::new(0));
    let edge_cases = [
        (0u64, 75u8, 0usize),
        (16 << 10, 0, 1),
        (16 << 10, 100, 2),
        (64 << 10, 75, 512),
    ];
    for (idx, (cache_bytes, share, open_files)) in edge_cases.into_iter().enumerate() {
        let cfg = DiskViewConfig {
            cache_bytes,
            cache_meta_share: share,
            open_files,
            table_bytes: 1 << 10,
            ..base_config()
        };
        let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("open");
        let mut batch = ViewBatch::new();
        let key = format!("edge/{idx:02}").into_bytes();
        let val = vec![idx as u8; 1200];
        batch.put(key.clone(), val.clone());
        store.commit(&batch, Lsn((idx + 1) as u64)).expect("commit");
        drain_steps(&mut store, 64);
        assert_eq!(store.get(&key).expect("get"), Some(val));
        assert_cache_bounds(&store.stats(), &cfg, "edge reopen");
    }
}

#[test]
fn full_scan_never_evicts_metadata_blocks_and_lookups_stay_one_read() {
    // Subtest A: 4 filtered runs (72 data blocks = 288 KiB; 12 metadata blocks = 48 KiB).
    let disk = SimDisk::new(10, SimClock::new(0));
    let build_cfg = base_config();
    let mut store = DiskViewStore::open_runs_with_clock(
        disk.dir(DIR),
        build_cfg.clone(),
        Arc::new(disk.clock()),
    )
    .expect("open");
    let mut model = BTreeMap::new();
    let mut first_keys = Vec::new();
    for r in 0..4u32 {
        let mut batch = ViewBatch::new();
        for i in 0..36u32 {
            let key = format!("k/{r:02}/{i:04}").into_bytes();
            let val = vec![((r * 41 + i) & 0xff) as u8; 1900];
            if i == 0 {
                first_keys.push(key.clone());
            }
            model.insert(key.clone(), val.clone());
            batch.put(key, val);
        }
        store.commit(&batch, Lsn(u64::from(r + 1))).expect("commit");
        drain_steps(&mut store, 128);
    }
    assert_eq!(store.stats().level_runs[0], 4);
    assert_eq!(store.stats().active_bytes, 0);
    assert_eq!(store.stats().frozen_bytes, 0);
    drop(store);

    let layouts = inspect_run_layouts(&disk);
    assert_eq!(layouts.len(), 4);
    let total_meta: u64 = layouts.values().map(RunLayout::meta_bytes).sum();
    let total_data: u64 = layouts.values().map(RunLayout::data_bytes).sum();
    let total_data_blocks: usize = layouts.values().map(|l| l.data_blocks).sum();
    assert!(
        total_data >= total_meta * 4,
        "expected data ({total_data}) >> meta ({total_meta})"
    );
    // Size the cache so all metadata fits in the 75% share while total cache is
    // strictly less than half the view's data blocks (a single LRU wipes metadata).
    let cache_bytes = (total_meta * 4).div_ceil(3) + 4 * UNIT;
    assert!(
        cache_bytes < total_data / 2,
        "{cache_bytes} vs {total_data}"
    );
    let read_cfg = DiskViewConfig {
        cache_bytes,
        cache_meta_share: 75,
        open_files: 16,
        ..build_cfg
    };
    let counters = Arc::new(ReadCounters::default());
    counters.register_layouts(layouts);
    let wrapped = ReadCountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
    let store =
        DiskViewStore::open_runs_with_clock(wrapped, read_cfg.clone(), Arc::new(disk.clock()))
            .expect("reopen");
    assert_eq!(
        counters.snap().run_opens,
        0,
        "open must not open any run file"
    );

    // Warm every run's top, filter, and index blocks via one lookup per run.
    for key in &first_keys {
        assert_eq!(store.get(key).expect("warm get"), model.get(key).cloned());
    }
    let warm_stats = store.stats();
    assert_eq!(warm_stats.cache_meta_bytes, total_meta);
    assert_cache_bounds(&warm_stats, &read_cfg, "after warmup");

    // Perform 3 full scans of the whole view, overflowing the data share repeatedly.
    counters.reset_counts();
    for pass in 0..3 {
        let got = scan_store_all(&store);
        assert_eq!(got, model, "full scan pass {pass} mismatch");
        assert_cache_bounds(&store.stats(), &read_cfg, "after full scan");
    }
    let scan_snap = counters.snap();
    let post_scan = store.stats();
    assert_eq!(scan_snap.header_reads, 0, "unexpected header reads in scan");
    assert_eq!(scan_snap.top_reads, 0, "scan re-read evicted top block");
    assert_eq!(scan_snap.filter_reads, 0, "scan must not read filters");
    assert_eq!(scan_snap.index_reads, 0, "scan re-read evicted index block");
    assert!(
        scan_snap.data_reads >= 2 * total_data_blocks,
        "expected scan to overflow data share: {scan_snap:?}"
    );
    assert_eq!(
        post_scan.cache_meta_evictions, 0,
        "data scan evicted metadata: {post_scan:?}"
    );
    assert!(post_scan.cache_data_evictions > 0);
    assert_eq!(post_scan.cache_meta_bytes, total_meta);

    // Point lookups of evicted keys from run 0 must each take exactly 1 data read
    // and 0 top/filter/index/header reads; repeating the same key takes 0 reads.
    let multi_before = post_scan.multi_read_lookups;
    let probe_indices = [0u32, 4, 10, 18, 26, 34];
    let mut cold_lookup_reads = 0usize;
    for &i in &probe_indices {
        let key = format!("k/00/{i:04}").into_bytes();
        counters.reset_counts();
        let val = store.get(&key).expect("cold lookup");
        assert_eq!(val, model.get(&key).cloned());
        let snap = counters.snap();
        assert_eq!(snap.header_reads, 0, "key {i}: header read");
        assert_eq!(snap.top_reads, 0, "key {i}: top read");
        assert_eq!(snap.filter_reads, 0, "key {i}: filter read");
        assert_eq!(snap.index_reads, 0, "key {i}: index read");
        assert_eq!(
            snap.data_reads, 1,
            "key {i}: expected 1 data read: {snap:?}"
        );
        cold_lookup_reads += snap.run_reads;

        counters.reset_counts();
        assert_eq!(store.get(&key).expect("hot lookup"), val);
        assert_eq!(counters.snap().run_reads, 0, "repeat lookup must hit cache");
    }
    assert_eq!(
        store.stats().multi_read_lookups,
        multi_before,
        "warm lookups must not exceed one disk read"
    );
    eprintln!(
        "TWO_SHARE_FILTERED: runs=4 data_blocks={total_data_blocks} meta_bytes={total_meta} \
         cache_bytes={cache_bytes} scan_data_reads_per_pass={} warm_cold_data_reads_per_lookup={}",
        scan_snap.data_reads / 3,
        cold_lookup_reads / probe_indices.len()
    );

    // Subtest B: single unfiltered run spanning >= 2 index blocks; cold scan -> scan -> lookup.
    let disk_b = SimDisk::new(11, SimClock::new(0));
    let cfg_b = DiskViewConfig {
        filter_bits: 0,
        ..base_config()
    };
    let mut store_b = DiskViewStore::open_runs_with_clock(
        disk_b.dir(DIR),
        cfg_b.clone(),
        Arc::new(disk_b.clock()),
    )
    .expect("open b");
    let mut model_b = BTreeMap::new();
    let shared_prefix = "p".repeat(120);
    let mut batch_b = ViewBatch::new();
    for i in 0..40u32 {
        let key = format!("{shared_prefix}/{i:04}").into_bytes();
        let val = vec![(i & 0xff) as u8; 2500];
        model_b.insert(key.clone(), val.clone());
        batch_b.put(key, val);
    }
    store_b.commit(&batch_b, Lsn(1)).expect("commit b");
    drain_steps(&mut store_b, 128);
    drop(store_b);

    let layouts_b = inspect_run_layouts(&disk_b);
    assert_eq!(layouts_b.len(), 1);
    let only = layouts_b.values().next().expect("single run");
    assert!(
        only.index_blocks >= 2,
        "expected >= 2 index blocks, got {}",
        only.index_blocks
    );
    let meta_b = only.meta_bytes();
    let cache_b = (meta_b * 4).div_ceil(3) + UNIT;
    assert!(cache_b < only.data_bytes() / 4);
    let read_cfg_b = DiskViewConfig {
        cache_bytes: cache_b,
        cache_meta_share: 75,
        ..cfg_b
    };
    let counters_b = Arc::new(ReadCounters::default());
    counters_b.register_layouts(layouts_b);
    let wrapped_b = ReadCountingDir::wrap(disk_b.dir(DIR), Arc::clone(&counters_b));
    let store_b = DiskViewStore::open_runs_with_clock(
        wrapped_b,
        read_cfg_b.clone(),
        Arc::new(disk_b.clock()),
    )
    .expect("reopen b");

    // Cold scan populates top + all index blocks while overflowing the data share.
    assert_eq!(scan_store_all(&store_b), model_b);
    assert_eq!(store_b.stats().cache_meta_bytes, meta_b);
    assert_eq!(store_b.stats().cache_meta_evictions, 0);

    counters_b.reset_counts();
    assert_eq!(scan_store_all(&store_b), model_b);
    let scan2 = counters_b.snap();
    assert_eq!(scan2.top_reads, 0);
    assert_eq!(scan2.index_reads, 0);

    for i in [0u32, 12, 29] {
        let key = format!("{shared_prefix}/{i:04}").into_bytes();
        counters_b.reset_counts();
        assert_eq!(
            store_b.get(&key).expect("get b"),
            model_b.get(&key).cloned()
        );
        let snap = counters_b.snap();
        assert_eq!(snap.top_reads, 0);
        assert_eq!(snap.index_reads, 0);
        assert_eq!(snap.data_reads, 1);
    }
    assert_cache_bounds(&store_b.stats(), &read_cfg_b, "subtest b");
}

#[test]
fn bloom_filters_skip_data_reads_for_absent_keys_at_expected_rate() {
    let build_dataset = |filter_bits: u32, seed: u64| -> (SimDisk, BTreeMap<Vec<u8>, Vec<u8>>) {
        let disk = SimDisk::new(seed, SimClock::new(0));
        let cfg = DiskViewConfig {
            filter_bits,
            filter_key: *b"filter-fpr-key!!",
            ..base_config()
        };
        let mut store = DiskViewStore::open_runs(disk.dir(DIR), cfg).expect("open");
        let mut model = BTreeMap::new();
        let mut batch = ViewBatch::new();
        for i in 0..2000u32 {
            let key = format!("k/{:06}", i * 5).into_bytes();
            let val = vec![(i & 0xff) as u8; 32];
            model.insert(key.clone(), val.clone());
            batch.put(key, val);
        }
        store.commit(&batch, Lsn(1)).expect("commit");
        drain_steps(&mut store, 128);
        assert_eq!(store.stats().level_runs[0], 1);
        drop(store);
        (disk, model)
    };

    // With 10 bits/key (7 probes), theoretical FPR is (1 - e^(-7/10))^7 ~= 0.82%.
    let (disk, model) = build_dataset(10, 20);
    let layouts = inspect_run_layouts(&disk);
    let only = layouts.values().next().expect("run");
    assert!(only.has_filters);
    let meta_bytes = only.meta_bytes();
    let cfg = DiskViewConfig {
        filter_bits: 10,
        filter_key: *b"filter-fpr-key!!",
        cache_bytes: (meta_bytes * 4).div_ceil(3),
        cache_meta_share: 75,
        ..base_config()
    };
    let counters = Arc::new(ReadCounters::default());
    counters.register_layouts(layouts);
    let wrapped = ReadCountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
    let store = DiskViewStore::open_runs(wrapped, cfg.clone()).expect("reopen");

    // Warm top, filter, and index block with one present key.
    assert_eq!(
        store.get(b"k/000000").expect("warm"),
        model.get(&b"k/000000"[..]).cloned()
    );
    counters.reset_counts();
    let rejects_before = store.stats().filter_rejects;

    const ABSENT_QUERIES: usize = 4000;
    for i in 0..1000u32 {
        for off in 1..=4u32 {
            let key = format!("k/{:06}", i * 5 + off).into_bytes();
            assert_eq!(store.get(&key).expect("absent get"), None);
        }
    }
    let snap = counters.snap();
    let rejects = (store.stats().filter_rejects - rejects_before) as usize;
    let false_positives = ABSENT_QUERIES - rejects;
    assert_eq!(snap.header_reads, 0);
    assert_eq!(snap.top_reads, 0);
    assert_eq!(snap.filter_reads, 0);
    assert_eq!(snap.index_reads, 0);
    assert!(
        false_positives <= 120,
        "false positives {false_positives}/{ABSENT_QUERIES} far above 0.82% expectation"
    );
    assert!(
        snap.data_reads <= false_positives,
        "data_reads {} exceeded false_positives {false_positives}",
        snap.data_reads
    );
    eprintln!(
        "FILTER_FPR: queries={ABSENT_QUERIES} rejects={rejects} fp={false_positives} \
         fp_pct={:.3}% data_reads={}",
        (false_positives as f64) * 100.0 / (ABSENT_QUERIES as f64),
        snap.data_reads
    );

    // Zero false negatives across all 2,000 present keys.
    for (k, v) in &model {
        assert_eq!(store.get(k).expect("present get").as_ref(), Some(v));
    }
    assert_cache_bounds(&store.stats(), &cfg, "filtered run");

    // Control: with filter_bits = 0 and no data cache room, every absent key reads 1 data block.
    let (disk_nf, _) = build_dataset(0, 21);
    let layouts_nf = inspect_run_layouts(&disk_nf);
    let meta_nf = layouts_nf.values().next().expect("run").meta_bytes();
    let cfg_nf = DiskViewConfig {
        filter_bits: 0,
        filter_key: *b"filter-fpr-key!!",
        cache_bytes: meta_nf,
        cache_meta_share: 100,
        ..base_config()
    };
    let counters_nf = Arc::new(ReadCounters::default());
    counters_nf.register_layouts(layouts_nf);
    let wrapped_nf = ReadCountingDir::wrap(disk_nf.dir(DIR), Arc::clone(&counters_nf));
    let store_nf = DiskViewStore::open_runs(wrapped_nf, cfg_nf.clone()).expect("reopen nf");
    assert!(store_nf.get(b"k/000000").expect("warm nf").is_some());
    counters_nf.reset_counts();
    for i in 0..125u32 {
        for off in 1..=4u32 {
            let key = format!("k/{:06}", i * 5 + off).into_bytes();
            assert_eq!(store_nf.get(&key).expect("absent nf"), None);
        }
    }
    assert_eq!(store_nf.stats().filter_rejects, 0);
    assert_eq!(counters_nf.snap().data_reads, 500);
    assert_cache_bounds(&store_nf.stats(), &cfg_nf, "unfiltered control");

    // Multi-run overlapping L0: absent keys are filtered across all 4 runs with minimal data reads.
    let disk_m = SimDisk::new(22, SimClock::new(0));
    let cfg_m = DiskViewConfig {
        table_bytes: 2 << 10,
        cache_bytes: 128 << 10,
        filter_bits: 10,
        filter_key: *b"multi-run-bloom!",
        ..base_config()
    };
    let counters_m = Arc::new(ReadCounters::default());
    let wrapped_m = ReadCountingDir::wrap(disk_m.dir(DIR), Arc::clone(&counters_m));
    let mut store_m = DiskViewStore::open_runs(wrapped_m, cfg_m).expect("open m");
    for r in 0..4u32 {
        let mut b = ViewBatch::new();
        for i in 0..64u32 {
            let key = format!("m/{:05}", i * 10 + r).into_bytes();
            b.put(key, vec![r as u8; 40]);
        }
        store_m.commit(&b, Lsn(u64::from(r + 1))).expect("commit m");
        drain_steps(&mut store_m, 64);
    }
    assert_eq!(store_m.stats().level_runs[0], 4);
    counters_m.register_layouts(inspect_run_layouts(&disk_m));
    // Warm top and filter of all 4 runs with one absent key inside every run's range.
    assert_eq!(store_m.get(b"m/00009").expect("warm absent"), None);
    counters_m.reset_counts();
    let before_rej = store_m.stats().filter_rejects;
    for i in 1..=100u32 {
        let key = format!("m/{:05}", i * 5 + 4).into_bytes();
        assert_eq!(store_m.get(&key).expect("probe"), None);
    }
    let rej = store_m.stats().filter_rejects - before_rej;
    assert!(
        rej >= 340,
        "expected most of 400 probes rejected, got {rej}"
    );
    assert!(
        counters_m.snap().data_reads <= 20,
        "too many data reads across 4 filtered runs: {:?}",
        counters_m.snap()
    );
}

#[test]
fn open_files_limit_of_two_across_twenty_live_runs() {
    let disk = SimDisk::new(30, SimClock::new(0));
    let build_cfg = DiskViewConfig {
        table_bytes: 2 << 10,
        scan_page_bytes: 512,
        max_batch_bytes: 32 << 10,
        journal_segment_bytes: 64 << 10,
        run_bytes: 64 << 10,
        level0_runs: 32,
        l0_stop: 32,
        open_files: 2,
        ..base_config()
    };
    let mut store = DiskViewStore::open_runs(disk.dir(DIR), build_cfg.clone()).expect("open");
    let mut model = BTreeMap::new();
    for r in 0..20u32 {
        let mut batch = ViewBatch::new();
        for k in 0..2u32 {
            let key = format!("shared/{k:02}").into_bytes();
            let val = vec![(r + k) as u8; 400];
            model.insert(key.clone(), val.clone());
            batch.put(key, val);
        }
        for k in 0..4u32 {
            let key = format!("unique/{r:02}/{k:02}").into_bytes();
            let val = vec![((r * 7 + k) & 0xff) as u8; 400];
            model.insert(key.clone(), val.clone());
            batch.put(key, val);
        }
        store.commit(&batch, Lsn(u64::from(r + 1))).expect("commit");
        drain_steps(&mut store, 128);
    }
    assert_eq!(store.stats().level_runs[0], 20);
    assert_eq!(store.stats().active_bytes, 0);
    drop(store);

    let layouts = inspect_run_layouts(&disk);
    assert_eq!(layouts.len(), 20);

    // Phase 1: open_files = 2 with cache_bytes = 0 (every block read requires an open handle).
    let uncached_cfg = DiskViewConfig {
        cache_bytes: 0,
        open_files: 2,
        ..build_cfg.clone()
    };
    let counters = Arc::new(ReadCounters::default());
    counters.register_layouts(layouts.clone());
    let wrapped = ReadCountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
    let store = DiskViewStore::open_runs(wrapped, uncached_cfg.clone()).expect("reopen uncached");

    for (k, v) in &model {
        assert_eq!(store.get(k).expect("get"), Some(v.clone()));
    }
    assert_eq!(store.get(b"shared/99").expect("absent"), None);
    let snap = counters.snap();
    assert!(
        snap.peak_live_run_files <= 2,
        "lookups exceeded open_files=2: {snap:?}"
    );
    assert!(store.stats().open_file_evictions > 0);
    assert_cache_bounds(&store.stats(), &uncached_cfg, "20 runs lookups");

    // Full 20-way overlapping merge scan across multiple small pages must never exceed 2 live files.
    counters.reset_counts();
    assert_eq!(scan_store_all(&store), model);
    let scan_snap = counters.snap();
    assert!(
        scan_snap.peak_live_run_files <= 2,
        "20-way merge scan exceeded open_files=2: {scan_snap:?}"
    );
    assert_cache_bounds(&store.stats(), &uncached_cfg, "20 runs scan");
    drop(store);
    assert_eq!(counters.snap().live_run_files, 0);

    // Phase 2: open_files = 2 with warm block cache serves repeat reads with 0 opens and 0 reads.
    let warm_cfg = DiskViewConfig {
        cache_bytes: 512 << 10,
        open_files: 2,
        ..build_cfg.clone()
    };
    let counters_w = Arc::new(ReadCounters::default());
    counters_w.register_layouts(layouts.clone());
    let wrapped_w = ReadCountingDir::wrap(disk.dir(DIR), Arc::clone(&counters_w));
    let store_w = DiskViewStore::open_runs(wrapped_w, warm_cfg.clone()).expect("reopen warm");
    assert_eq!(scan_store_all(&store_w), model);
    for (k, v) in &model {
        assert_eq!(store_w.get(k).expect("warm get"), Some(v.clone()));
    }
    assert!(counters_w.snap().peak_live_run_files <= 2);
    assert_cache_bounds(&store_w.stats(), &warm_cfg, "20 runs warm");
    counters_w.reset_counts();
    for (k, v) in &model {
        assert_eq!(store_w.get(k).expect("hot get"), Some(v.clone()));
    }
    assert_eq!(scan_store_all(&store_w), model);
    let hot_snap = counters_w.snap();
    assert_eq!(hot_snap.run_opens, 0, "warm cache should not reopen files");
    assert_eq!(hot_snap.run_reads, 0, "warm cache should not read disk");
    drop(store_w);

    // Phase 3: 4 concurrent OS reader threads sharing open_files = 2 and tight 16 KiB cache.
    let tight_cfg = DiskViewConfig {
        cache_bytes: 16 << 10,
        open_files: 2,
        ..build_cfg.clone()
    };
    let counters_c = Arc::new(ReadCounters::default());
    counters_c.register_layouts(layouts);
    let wrapped_c = ReadCountingDir::wrap(disk.dir(DIR), Arc::clone(&counters_c));
    let store_c = DiskViewStore::open_runs(wrapped_c, tight_cfg.clone()).expect("reopen conc");
    let model_arc = Arc::new(model.clone());
    let keys_arc: Arc<Vec<Vec<u8>>> = Arc::new(model.keys().cloned().collect());
    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let reader = store_c.reader().expect("reader");
        let expected = Arc::clone(&model_arc);
        let keys = Arc::clone(&keys_arc);
        handles.push(thread::spawn(move || {
            let mut rng = Rng::new(300 + tid);
            for step in 0..80usize {
                let idx = rng.below(keys.len() as u64) as usize;
                let k = &keys[idx];
                assert_eq!(reader.get(k).expect("conc get").as_ref(), expected.get(k));
                if step.is_multiple_of(20) {
                    assert_eq!(scan_all(&*reader, b""), *expected);
                }
            }
        }));
    }
    for _ in 0..32 {
        assert_cache_bounds(&store_c.stats(), &tight_cfg, "concurrent 20 runs");
        thread::yield_now();
    }
    for h in handles {
        h.join().expect("reader thread");
    }
    assert!(counters_c.snap().live_run_files <= 2);
    assert_cache_bounds(&store_c.stats(), &tight_cfg, "after concurrent 20 runs");
    drop(store_c);
    assert_eq!(counters_c.snap().live_run_files, 0);

    // Phase 4: open_files = 0 closes every handle immediately when idle.
    let zero_cfg = DiskViewConfig {
        cache_bytes: 0,
        open_files: 0,
        ..build_cfg
    };
    let counters_z = Arc::new(ReadCounters::default());
    let wrapped_z = ReadCountingDir::wrap(disk.dir(DIR), Arc::clone(&counters_z));
    let store_z = DiskViewStore::open_runs(wrapped_z, zero_cfg.clone()).expect("reopen zero");
    assert_eq!(scan_store_all(&store_z), model);
    assert_eq!(
        store_z.get(b"unique/00/00").expect("get zero"),
        model.get(&b"unique/00/00"[..]).cloned()
    );
    let snap_z = counters_z.snap();
    assert_eq!(snap_z.live_run_files, 0);
    assert!(snap_z.peak_live_run_files <= 1);
    assert_cache_bounds(&store_z.stats(), &zero_cfg, "open_files=0");
}

#[test]
fn memory_account_stays_within_cache_bound_under_mixed_load_and_edge_cases() {
    let disk = SimDisk::new(40, SimClock::new(0));
    let build_cfg = DiskViewConfig {
        table_bytes: 8 << 10,
        scan_page_bytes: 2 << 10,
        run_bytes: 128 << 10,
        level0_runs: 8,
        l0_stop: 12,
        ..base_config()
    };
    let mut store = DiskViewStore::open_runs(disk.dir(DIR), build_cfg.clone()).expect("open");
    let mut model = BTreeMap::new();
    let mut lsn = 1u64;
    for r in 0..6u32 {
        let mut b = ViewBatch::new();
        for i in 0..16u32 {
            let key = format!("row/{r:02}/{i:03}").into_bytes();
            let val = vec![((r + i) & 0xff) as u8; 700];
            model.insert(key.clone(), val.clone());
            b.put(key, val);
        }
        store.commit(&b, Lsn(lsn)).expect("commit");
        lsn += 1;
        drain_steps(&mut store, 128);
    }
    // Insert an oversized single-entry data block (21_000-byte value -> 6 units = 24 KiB block).
    let big_key = b"row/big/000".to_vec();
    let big_val = vec![0xABu8; 21_000];
    let mut big_batch = ViewBatch::new();
    big_batch.put(big_key.clone(), big_val.clone());
    model.insert(big_key.clone(), big_val.clone());
    store.commit(&big_batch, Lsn(lsn)).expect("commit big");
    drain_steps(&mut store, 128);
    drop(store);

    let keys: Vec<Vec<u8>> = model.keys().cloned().collect();
    let regimes = [
        ("disabled", 0u64, 75u8, 4usize),
        ("tight_oversized", 16 << 10, 75, 4),
        ("half_split", 24 << 10, 50, 3),
        ("zero_meta", 32 << 10, 0, 4),
        ("full_meta", 32 << 10, 100, 4),
        ("mixed_48k", 48 << 10, 75, 4),
    ];
    for (label, cache_bytes, share, open_files) in regimes {
        let cfg = DiskViewConfig {
            cache_bytes,
            cache_meta_share: share,
            open_files,
            ..build_cfg.clone()
        };
        let store = DiskViewStore::open_runs(disk.dir(DIR), cfg.clone()).expect("reopen");
        let mut rng = Rng::new(400 + cache_bytes + u64::from(share));
        // Read the oversized 24 KiB block explicitly.
        assert_eq!(store.get(&big_key).expect("big get"), Some(big_val.clone()));
        let st = store.stats();
        assert_cache_bounds(&st, &cfg, &format!("{label}: after big get"));
        if cache_bytes < 24 << 10 {
            assert!(
                st.cache_bypasses >= 1,
                "{label}: oversized block must be recorded as bypassed"
            );
        }
        if share == 0 {
            assert_eq!(st.cache_meta_bytes, 0, "{label}: 0% meta share held meta");
        }
        // Mixed point lookups (present + absent) and prefix/full scans.
        for step in 0..80usize {
            let k = if step.is_multiple_of(3) {
                format!("row/00/missing-{step:03}").into_bytes()
            } else {
                keys[rng.below(keys.len() as u64) as usize].clone()
            };
            assert_eq!(store.get(&k).expect("mix get"), model.get(&k).cloned());
            if step.is_multiple_of(16) {
                let prefix = format!("row/{:02}/", rng.below(6)).into_bytes();
                let mut seen = BTreeMap::new();
                store
                    .scan(&prefix, &mut |sk, sv| {
                        seen.insert(sk.to_vec(), sv.to_vec());
                        true
                    })
                    .expect("prefix scan");
                let expected: BTreeMap<_, _> = model
                    .iter()
                    .filter(|(mk, _)| mk.starts_with(&prefix))
                    .map(|(mk, mv)| (mk.clone(), mv.clone()))
                    .collect();
                assert_eq!(seen, expected, "{label}: prefix scan mismatch");
            }
            if step % 40 == 39 {
                assert_eq!(scan_store_all(&store), model, "{label}: full scan mismatch");
            }
            assert_cache_bounds(&store.stats(), &cfg, &format!("{label}: step {step}"));
        }
        if cache_bytes == 0 {
            assert_eq!(store.stats().peak_cache_bytes, 0);
            assert!(store.stats().cache_bypasses > 0);
        } else if cache_bytes >= 24 << 10 {
            assert!(store.stats().cache_bytes > 0);
        }
    }

    // Retired-run eviction: when a rewriting merge replaces every warm run,
    // both cached blocks and cached file handles for those runs are reclaimed.
    let disk_r = SimDisk::new(41, SimClock::new(0));
    let cfg_r = DiskViewConfig {
        table_bytes: 1 << 10,
        run_bytes: 32 << 10,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        pace: 0,
        cache_bytes: 256 << 10,
        open_files: 16,
        ..base_config()
    };
    let mut store_r = DiskViewStore::open_runs(disk_r.dir(DIR), cfg_r.clone()).expect("open r");
    for seq in 1..=3u64 {
        let mut b = ViewBatch::new();
        b.put(b"hot".to_vec(), vec![seq as u8; 1200]);
        store_r.commit(&b, Lsn(seq)).expect("commit");
        // Flush this table only (1 step completes the small flush; on seq 2 it also promotes run 1).
        if seq == 1 {
            let _ = store_r.step().expect("flush 1");
            assert_eq!(store_r.get(b"hot").expect("warm 1"), Some(vec![1u8; 1200]));
        } else if seq == 2 {
            drain_steps(&mut store_r, 32);
            assert_eq!(store_r.get(b"hot").expect("warm 2"), Some(vec![2u8; 1200]));
        }
    }
    assert!(store_r.stats().cache_bytes > 0);
    assert!(store_r.stats().open_files > 0);
    // Drain flushes run 3 and rewrites {run 1, run 2, run 3} into run 4, evicting all old runs.
    drain_steps(&mut store_r, 64);
    let st_after = store_r.stats();
    assert_eq!(st_after.merges, 1);
    assert_eq!(
        st_after.cache_bytes, 0,
        "retired run blocks must be evicted on reap: {st_after:?}"
    );
    assert_eq!(
        st_after.open_files, 0,
        "retired run handles must be evicted on reap: {st_after:?}"
    );
    assert_cache_bounds(&st_after, &cfg_r, "after retired eviction");
    assert_eq!(store_r.get(b"hot").expect("get 3"), Some(vec![3u8; 1200]));
}

#[test]
fn merge_and_check_reads_bypass_block_cache_and_manifest_move_retains_warm_cache() {
    let disk = SimDisk::new(50, SimClock::new(0));
    let cfg = DiskViewConfig {
        table_bytes: 1 << 10,
        run_bytes: 32 << 10,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        pace: 0,
        // Fits exactly one small run's metadata (3 * 4 KiB = 12 KiB) and data (4 KiB).
        cache_bytes: 20 << 10,
        cache_meta_share: 75,
        open_files: 16,
        ..base_config()
    };
    let counters = Arc::new(ReadCounters::default());
    let wrapped = ReadCountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
    let mut store = DiskViewStore::open_runs(wrapped, cfg.clone()).expect("open");

    // Flush run 1 ("a/01") to L0 and warm its handle, top, filter, index, and data block.
    let val_a = vec![0x11u8; 1200];
    let mut b1 = ViewBatch::new();
    b1.put(b"a/01".to_vec(), val_a.clone());
    store.commit(&b1, Lsn(1)).expect("c1");
    drain_steps(&mut store, 32);
    assert_eq!(store.stats().level_runs[0], 1);
    assert_eq!(store.get(b"a/01").expect("warm a"), Some(val_a.clone()));
    counters.reset_counts();
    assert_eq!(store.get(b"a/01").expect("hit a"), Some(val_a.clone()));
    assert_eq!(counters.snap().run_opens, 0);
    assert_eq!(counters.snap().run_reads, 0);

    // Part A: store.check() reads directly from disk and does not touch cache counters or blocks.
    let before_check = store.stats();
    counters.reset_counts();
    assert_eq!(store.check().expect("check"), Lsn(1));
    assert!(counters.snap().run_reads > 0, "check must read run blocks");
    let after_check = store.stats();
    assert_eq!(after_check.cache_hits, before_check.cache_hits);
    assert_eq!(after_check.cache_misses, before_check.cache_misses);
    assert_eq!(
        after_check.cache_meta_evictions,
        before_check.cache_meta_evictions
    );
    assert_eq!(
        after_check.cache_data_evictions,
        before_check.cache_data_evictions
    );
    assert_eq!(after_check.cache_bytes, before_check.cache_bytes);
    counters.reset_counts();
    assert_eq!(
        store.get(b"a/01").expect("still warm after check"),
        Some(val_a.clone())
    );
    assert_eq!(counters.snap().run_reads, 0);

    // Part B: manifest-only promotion L0 -> L1 retains run 1's cached blocks and open file handle.
    let mut b2 = ViewBatch::new();
    b2.put(b"m/01".to_vec(), vec![0x22u8; 1200]);
    store.commit(&b2, Lsn(2)).expect("c2");
    drain_steps(&mut store, 64);
    assert_eq!(store.stats().moves, 1);
    assert_eq!(store.stats().merges, 0);
    assert_eq!(store.stats().level_runs[1], 1);
    let hits_before_move_get = store.stats().cache_hits;
    counters.reset_counts();
    assert_eq!(
        store.get(b"a/01").expect("warm after move"),
        Some(val_a.clone())
    );
    assert_eq!(
        counters.snap().run_opens,
        0,
        "manifest-promoted run must retain its open handle"
    );
    assert_eq!(
        counters.snap().run_reads,
        0,
        "manifest-promoted run must retain its cached blocks"
    );
    assert!(store.stats().cache_hits > hits_before_move_get);

    // Part C: rewriting merge over disjoint keys ("m/01") bypasses the block cache completely.
    let before_merge = store.stats();
    for seq in 3..=4u64 {
        let mut b = ViewBatch::new();
        b.put(b"m/01".to_vec(), vec![seq as u8; 1200]);
        store.commit(&b, Lsn(seq)).expect("commit m");
        drain_steps(&mut store, 64);
    }
    let after_merge = store.stats();
    assert!(
        after_merge.merges >= 1,
        "expected rewriting merge on m/01: {after_merge:?}"
    );
    assert_eq!(after_merge.cache_hits, before_merge.cache_hits);
    assert_eq!(after_merge.cache_misses, before_merge.cache_misses);
    assert_eq!(
        after_merge.cache_meta_evictions,
        before_merge.cache_meta_evictions
    );
    assert_eq!(
        after_merge.cache_data_evictions,
        before_merge.cache_data_evictions
    );
    assert_eq!(after_merge.cache_bytes, before_merge.cache_bytes);
    counters.reset_counts();
    assert_eq!(
        store.get(b"a/01").expect("still warm after merge"),
        Some(val_a)
    );
    assert_eq!(
        counters.snap().run_opens,
        0,
        "merge must not evict hot run handle"
    );
    assert_eq!(
        counters.snap().run_reads,
        0,
        "merge must not evict hot run blocks"
    );
    assert_cache_bounds(&store.stats(), &cfg, "after bypass checks");
}

#[test]
fn single_threaded_cache_eviction_and_reads_are_deterministic() {
    let run_once = || -> (ReadSnap, DiskViewStats) {
        let disk = SimDisk::new(60, SimClock::new(0));
        let cfg = DiskViewConfig {
            table_bytes: 2 << 10,
            scan_page_bytes: 256,
            run_bytes: 16 << 10,
            level0_runs: 3,
            level_ratio: 2,
            l0_stop: 8,
            cache_bytes: 24 << 10,
            cache_meta_share: 75,
            open_files: 2,
            ..base_config()
        };
        let counters = Arc::new(ReadCounters::default());
        let wrapped = ReadCountingDir::wrap(disk.dir(DIR), Arc::clone(&counters));
        let mut store =
            DiskViewStore::open_runs_with_clock(wrapped, cfg.clone(), Arc::new(disk.clock()))
                .expect("open");
        let mut rng = Rng::new(0x00C0_FFEE_2026);
        for lsn in 1..=24u64 {
            let mut b = ViewBatch::new();
            for _ in 0..4 {
                let k = format!("d/{:03}", rng.below(40)).into_bytes();
                let v = vec![(rng.below(251)) as u8; 250];
                b.put(k, v);
            }
            if lsn.is_multiple_of(5) {
                b.delete(format!("d/{:03}", rng.below(40)).into_bytes());
            }
            store.commit(&b, Lsn(lsn)).expect("commit");
            counters.register_layouts(inspect_run_layouts(&disk));
            for _ in 0..8 {
                let k = format!("d/{:03}", rng.below(55)).into_bytes();
                let _ = store.get(&k).expect("get");
            }
            if lsn.is_multiple_of(4) {
                let _ = scan_store_all(&store);
            }
        }
        drain_steps(&mut store, 128);
        counters.register_layouts(inspect_run_layouts(&disk));
        for i in 0..55u32 {
            let _ = store
                .get(format!("d/{i:03}").as_bytes())
                .expect("final get");
        }
        let mut st = store.stats();
        // Zero wall-clock wait_nanos (waits should already be 0 here).
        st.wait_nanos = 0;
        (counters.snap(), st)
    };

    let (snap1, st1) = run_once();
    let (snap2, st2) = run_once();
    assert_eq!(snap1, snap2, "disk read/open traces diverged");
    assert_eq!(st1, st2, "cache and store stats diverged");
    assert!(st1.cache_hits > 0 && st1.cache_misses > 0);
    assert!(st1.open_file_evictions > 0);
}

type ModelMap = BTreeMap<Vec<u8>, Vec<u8>>;

#[derive(Default)]
struct PositionHistory {
    /// Committed reference states indexed directly by `Lsn.0` (`0..=commits`).
    /// Each state is inserted before `store.commit` starts so any reader that
    /// observes it under the store lock is guaranteed to find it in `maps`.
    maps: Mutex<Vec<ModelMap>>,
    done: AtomicUsize,
    stop: AtomicBool,
}

impl PositionHistory {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            maps: Mutex::new(vec![BTreeMap::new()]),
            done: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
        })
    }

    fn lock_maps(&self) -> std::sync::MutexGuard<'_, Vec<ModelMap>> {
        self.maps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn verify_multipage_scan(got: &ModelMap, maps: &[ModelMap], lo: usize, hi: usize) {
    // Each yielded (k, v) must come from a monotonically non-decreasing commit position.
    let mut pos = lo;
    for (k, v) in got {
        let matched = (pos..=hi).find(|&p| maps[p].get(k) == Some(v));
        assert!(
            matched.is_some(),
            "key {:?} yielded value not present in any commit {pos}..={hi}",
            String::from_utf8_lossy(k)
        );
        if let Some(p) = matched {
            pos = p;
        }
    }
    // Every key present across the entire [lo, hi] window must appear in the scan.
    for k in maps[lo].keys() {
        if (lo..=hi).all(|p| maps[p].contains_key(k)) {
            assert!(
                got.contains_key(k),
                "invariant key {:?} missing from scan over window {lo}..={hi}",
                String::from_utf8_lossy(k)
            );
        }
    }
}

fn verify_single_page_prefix_scan(
    prefix: &[u8],
    got: &ModelMap,
    maps: &[ModelMap],
    lo: usize,
    hi: usize,
) {
    let ok = (lo..=hi).any(|p| {
        let expected = maps[p]
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.as_slice(), v.as_slice()));
        let actual = got.iter().map(|(k, v)| (k.as_slice(), v.as_slice()));
        expected.eq(actual)
    });
    assert!(
        ok,
        "single-page prefix {:?} scan ({} keys) matched no commit in {lo}..={hi}",
        String::from_utf8_lossy(prefix),
        got.len()
    );
}

fn run_concurrent_readers_scenario(
    dir: Arc<dyn Dir>,
    cfg: DiskViewConfig,
    commits: u64,
    seed: u64,
) {
    let mut store = DiskViewStore::open_runs(dir, cfg.clone()).expect("open");
    let history = PositionHistory::new();

    let mut reader_threads = Vec::new();
    for tid in 0..4u64 {
        let reader = store.reader().expect("reader");
        let hist = Arc::clone(&history);
        reader_threads.push(thread::spawn(move || -> (u64, u64) {
            let mut rng = Rng::new(seed ^ (tid.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
            let mut gets = 0u64;
            let mut scans = 0u64;
            let mut round = 0u64;
            while !hist.stop.load(Ordering::Acquire) || round < 12 {
                let ckpt_before = reader.checkpoint().0 as usize;
                let lo = hist.done.load(Ordering::Acquire).max(ckpt_before);
                let key = match rng.below(3) {
                    0 => format!("g0/{:02}", rng.below(4)).into_bytes(),
                    1 => format!("k/{:03}", rng.below(60)).into_bytes(),
                    _ => format!("absent/{:03}", rng.below(40)).into_bytes(),
                };
                let found = reader.get(&key).expect("concurrent get");
                {
                    let maps = hist.lock_maps();
                    let hi = maps.len() - 1;
                    assert!(
                        (lo..=hi).any(|p| maps[p].get(&key) == found.as_ref()),
                        "tid {tid}: get({:?}) matched no commit in {lo}..={hi}",
                        String::from_utf8_lossy(&key)
                    );
                }
                gets += 1;

                if round.is_multiple_of(5) {
                    // Single-page narrow prefix scan: at most 4 keys * <= 48 B < scan_page_bytes (512).
                    let ckpt_b = reader.checkpoint().0 as usize;
                    let slo = hist.done.load(Ordering::Acquire).max(ckpt_b);
                    let got = scan_all(&*reader, b"g0/");
                    let maps = hist.lock_maps();
                    let shi = maps.len() - 1;
                    verify_single_page_prefix_scan(b"g0/", &got, &maps, slo, shi);
                    scans += 1;
                } else if round.is_multiple_of(11) {
                    // Full multi-page scan spanning active table, frozen table, and multi-level runs.
                    let ckpt_b = reader.checkpoint().0 as usize;
                    let slo = hist.done.load(Ordering::Acquire).max(ckpt_b);
                    let got = scan_all(&*reader, b"");
                    let maps = hist.lock_maps();
                    let shi = maps.len() - 1;
                    verify_multipage_scan(&got, &maps, slo, shi);
                    scans += 1;
                }
                round += 1;
                if round.is_multiple_of(4) {
                    thread::yield_now();
                }
            }
            (gets, scans)
        }));
    }

    let mut rng = Rng::new(seed);
    let mut current = BTreeMap::new();
    for seq in 1..=commits {
        let mut batch = ViewBatch::new();
        // Keep g0/ values <= 32 B so the entire g0/ prefix (4 keys) always fits inside one 512 B page.
        let gk = format!("g0/{:02}", rng.below(4)).into_bytes();
        if rng.below(4) == 0 {
            batch.delete(gk);
        } else {
            let gv = format!("s{seq:04}-r{:04}", rng.below(10_000)).into_bytes();
            batch.put(gk, gv);
        }
        for _ in 0..4 {
            let k = format!("k/{:03}", rng.below(60)).into_bytes();
            if rng.below(5) == 0 {
                batch.delete(k);
            } else {
                let len = 140 + (rng.below(180) as usize);
                let v = vec![((seq + rng.below(200)) & 0xff) as u8; len];
                batch.put(k, v);
            }
        }
        // Apply puts before deletes to match `ViewStore::commit` batch semantics exactly.
        for (k, v) in &batch.puts {
            current.insert(k.clone(), v.clone());
        }
        for k in &batch.deletes {
            current.remove(k);
        }
        {
            let mut maps = history.lock_maps();
            maps.push(current.clone());
        }
        store.commit(&batch, Lsn(seq)).expect("writer commit");
        history.done.store(seq as usize, Ordering::Release);
        if seq.is_multiple_of(8) {
            let _ = store.step().expect("writer step");
            assert_cache_bounds(&store.stats(), &cfg, "writer periodic check");
        }
    }
    drain_steps(&mut store, 512);
    history.stop.store(true, Ordering::Release);

    let mut total_gets = 0u64;
    let mut total_scans = 0u64;
    for h in reader_threads {
        let (g, s) = h.join().expect("reader join");
        assert!(g >= 8, "reader made too few lookups: {g}");
        assert!(s >= 1, "reader made too few scans: {s}");
        total_gets += g;
        total_scans += s;
    }

    let final_st = store.stats();
    assert_eq!(store.damage(), None);
    assert!(
        final_st.installs >= 4,
        "expected multiple flushes: {final_st:?}"
    );
    assert!(
        final_st.merges >= 1,
        "expected concurrent merges: {final_st:?}"
    );
    assert_cache_bounds(&final_st, &cfg, "final concurrent check");
    assert_eq!(scan_store_all(&store), current);
    eprintln!(
        "CONCURRENT_READERS: commits={commits} total_gets={total_gets} total_scans={total_scans} \
         installs={} merges={} moves={} peak_cache={} open_file_evictions={}",
        final_st.installs,
        final_st.merges,
        final_st.moves,
        final_st.peak_cache_bytes,
        final_st.open_file_evictions
    );
}

#[test]
fn concurrent_multithreaded_readers_match_position_indexed_model() {
    // Subtest A: SimDisk with tight 24 KiB block cache, open_files = 2, and frequent merges.
    let disk = SimDisk::new(70, SimClock::new(0));
    let sim_cfg = DiskViewConfig {
        table_bytes: 2 << 10,
        scan_page_bytes: 512,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: 128 << 10,
        run_bytes: 16 << 10,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        step_bytes: 4096,
        step_cap_bytes: 32 << 10,
        cache_bytes: 24 << 10,
        cache_meta_share: 75,
        open_files: 2,
        ..base_config()
    };
    run_concurrent_readers_scenario(disk.dir(DIR), sim_cfg, 160, 0x1357_2468);

    // Subtest B: Real OS directory (StdDir) exercising real file descriptors under eviction & reap.
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("dview_cache_mt_readers");
    let _ = std::fs::remove_dir_all(&path);
    let opts = StdOptions {
        sync: SyncMode::Os,
        uring: false,
        ..StdOptions::default()
    };
    let os_dir: Arc<dyn Dir> = StdDir::open(&path, opts).expect("open std dir");
    let u = os_dir.write_unit();
    let os_cfg = DiskViewConfig {
        table_bytes: 2 << 10,
        scan_page_bytes: 512,
        max_batch_bytes: 64 << 10,
        journal_segment_bytes: ((64 << 10) + (u as u64) * 2)
            .max(128 << 10)
            .max((u as u64) * 6),
        block_bytes: u,
        run_bytes: (u as u64) * 4,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        step_bytes: u,
        step_cap_bytes: (u as u64) * 16,
        cache_bytes: (u as u64) * 8,
        cache_meta_share: 75,
        open_files: 2,
        ..base_config()
    };
    run_concurrent_readers_scenario(os_dir, os_cfg, 48, 0x2468_1357);
    let _ = std::fs::remove_dir_all(&path);
}
