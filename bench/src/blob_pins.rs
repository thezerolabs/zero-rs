//! `zr-bench blob-pins`: constant-I/O scaling benchmark for placement-keyed
//! blob pinning (`FileBlobStore::pin_batch_for_keys` over the append-only
//! `ZRPL` / `ZRPB` delta log).
//!
//! ```text
//! zr-bench blob-pins [--count 1000000] [--batch 1024] [--windows 4] [--dir PATH]
//! ```

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zr_blob::{BlobConfig, FileBlobStore};
use zr_core::{BlobPin, BlobRef, BlobStore};
use zr_io::{Dir, DirLock, File, IoBuf, Pending, Ready, StdDir, StdOptions};

const SHARDS: usize = 256;
const WRITE_UNIT: usize = 4096;
const DEFAULT_COUNT: usize = 1_000_000;
const DEFAULT_BATCH: usize = 1_024;
const DEFAULT_WINDOWS: usize = 4;
const KEY_LEN: usize = 24;

/// I/O counters recorded for `pins-*` files and root directory syncs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinIoSnapshot {
    /// Number of `write_at` calls on `pins-*` files.
    pub pin_writes: u64,
    /// Total bytes written across `write_at` calls on `pins-*` files.
    pub pin_bytes: u64,
    /// Number of `sync` calls on `pins-*` files.
    pub pin_syncs: u64,
    /// Number of `create` calls on `pins-*` files.
    pub pin_creates: u64,
    /// Number of `rename` calls targeting `pins-*` files.
    pub pin_renames: u64,
    /// Number of `sync` calls on the root directory.
    pub dir_syncs: u64,
}

impl PinIoSnapshot {
    fn since(self, earlier: Self) -> Self {
        Self {
            pin_writes: self.pin_writes.saturating_sub(earlier.pin_writes),
            pin_bytes: self.pin_bytes.saturating_sub(earlier.pin_bytes),
            pin_syncs: self.pin_syncs.saturating_sub(earlier.pin_syncs),
            pin_creates: self.pin_creates.saturating_sub(earlier.pin_creates),
            pin_renames: self.pin_renames.saturating_sub(earlier.pin_renames),
            dir_syncs: self.dir_syncs.saturating_sub(earlier.dir_syncs),
        }
    }
}

/// Metrics for one measurement window (quartile by default).
#[derive(Clone, Debug, PartialEq)]
pub struct PinWindowReport {
    /// Zero-based window index.
    pub window: usize,
    /// Exclusive upper pin index of this window.
    pub end_pin: usize,
    /// Number of pins recorded in this window.
    pub pins: usize,
    /// Number of `pin_batch_for_keys` / `pin_for_key` calls in this window.
    pub steps: u64,
    /// Wall-clock time spent in this window.
    pub elapsed: Duration,
    /// Throughput in pins per second.
    pub pins_per_sec: f64,
    /// Average elapsed nanoseconds per pin.
    pub ns_per_pin: f64,
    /// Average `pins-*` bytes written per pin.
    pub bytes_per_pin: f64,
    /// Average `pins-*` writes per step.
    pub writes_per_step: f64,
    /// Average `pins-*` syncs per step.
    pub syncs_per_step: f64,
    /// Raw I/O delta for this window.
    pub io: PinIoSnapshot,
}

/// Summary of a complete `blob-pins` benchmark run.
#[derive(Clone, Debug, PartialEq)]
pub struct BlobPinsResult {
    /// Total pins executed.
    pub count: usize,
    /// Placement keys pinned per store call.
    pub batch: usize,
    /// Total wall-clock elapsed time.
    pub elapsed: Duration,
    /// Overall average bytes written per pin.
    pub bytes_per_pin: f64,
    /// Overall throughput in pins per second.
    pub pins_per_sec: f64,
    /// Ratio of last window's `bytes_per_pin` to first window's `bytes_per_pin`.
    pub last_vs_first_bytes_ratio: f64,
    /// Per-window measurements.
    pub windows: Vec<PinWindowReport>,
    /// Cumulative I/O counters.
    pub io: PinIoSnapshot,
}

#[derive(Default)]
struct PinIoCounters {
    pin_writes: AtomicU64,
    pin_bytes: AtomicU64,
    pin_syncs: AtomicU64,
    pin_creates: AtomicU64,
    pin_renames: AtomicU64,
    dir_syncs: AtomicU64,
}

impl PinIoCounters {
    fn snapshot(&self) -> PinIoSnapshot {
        PinIoSnapshot {
            pin_writes: self.pin_writes.load(Ordering::Acquire),
            pin_bytes: self.pin_bytes.load(Ordering::Acquire),
            pin_syncs: self.pin_syncs.load(Ordering::Acquire),
            pin_creates: self.pin_creates.load(Ordering::Acquire),
            pin_renames: self.pin_renames.load(Ordering::Acquire),
            dir_syncs: self.dir_syncs.load(Ordering::Acquire),
        }
    }
}

/// Directory wrapping a real [`StdDir`] root for `pins-*` persistence paired
/// with 256 synthetic read-only shard dirs holding `count` distinct blobs.
struct RealPinBenchDir {
    root: Arc<dyn Dir>,
    shards: Vec<Arc<SyntheticShardDir>>,
    counters: Arc<PinIoCounters>,
}

impl RealPinBenchDir {
    fn new(count: usize, real_root: Arc<dyn Dir>) -> Arc<Self> {
        let counters = Arc::new(PinIoCounters::default());
        let shards = synthetic_shards(count);
        Arc::new(Self {
            root: real_root,
            shards,
            counters,
        })
    }

    fn reset_counters(&self) {
        self.counters.reset();
    }

    fn snapshot(&self) -> PinIoSnapshot {
        self.counters.snapshot()
    }
}

fn synthetic_shards(count: usize) -> Vec<Arc<SyntheticShardDir>> {
    let base = count / SHARDS;
    let rem = count % SHARDS;
    (0..SHARDS)
        .map(|s| {
            let len = base + usize::from(s < rem);
            Arc::new(SyntheticShardDir {
                shard: s as u8,
                len,
            })
        })
        .collect()
}

fn synthetic_hash(shard: u8, idx: usize) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0] = shard;
    h[1..9].copy_from_slice(&(idx as u64).to_be_bytes());
    let mix = (idx as u64)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(shard as u64);
    h[9..17].copy_from_slice(&mix.to_le_bytes());
    h
}

fn blob_ref_at(i: usize) -> BlobRef {
    let shard = (i % SHARDS) as u8;
    let idx = i / SHARDS;
    BlobRef {
        hash: synthetic_hash(shard, idx),
        len: 0,
    }
}

fn write_key(i: usize, out: &mut [u8; KEY_LEN]) {
    out[..3].copy_from_slice(b"pk-");
    let mut n = i;
    let mut pos = KEY_LEN;
    while pos > 3 {
        pos -= 1;
        out[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
}

fn parse_shard_dir(name: &str) -> Option<usize> {
    if name.len() != 2 {
        return None;
    }
    let bytes = name.as_bytes();
    let hex_val = |b: u8| match b {
        b'0'..=b'9' => Some((b - b'0') as usize),
        b'a'..=b'f' => Some((b - b'a' + 10) as usize),
        _ => None,
    };
    Some((hex_val(bytes[0])? << 4) | hex_val(bytes[1])?)
}

fn lock_map(
    map: &Mutex<HashMap<String, Vec<u8>>>,
) -> std::sync::MutexGuard<'_, HashMap<String, Vec<u8>>> {
    map.lock().unwrap_or_else(|e| e.into_inner())
}

impl PinIoCounters {
    fn reset(&self) {
        self.pin_writes.store(0, Ordering::Release);
        self.pin_bytes.store(0, Ordering::Release);
        self.pin_syncs.store(0, Ordering::Release);
        self.pin_creates.store(0, Ordering::Release);
        self.pin_renames.store(0, Ordering::Release);
        self.dir_syncs.store(0, Ordering::Release);
    }
}

impl Dir for RealPinBenchDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.root.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.root.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let track = name.starts_with("pins-");
        Ok(Box::new(CountedFile {
            inner: self.root.open(name)?,
            track,
            counters: Arc::clone(&self.counters),
        }))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let track = name.starts_with("pins-");
        if track {
            self.counters.pin_creates.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Box::new(CountedFile {
            inner: self.root.create(name)?,
            track,
            counters: Arc::clone(&self.counters),
        }))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.root.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if from.starts_with("pins-") || to.starts_with("pins-") {
            self.counters.pin_renames.fetch_add(1, Ordering::Relaxed);
        }
        self.root.rename(from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.counters.dir_syncs.fetch_add(1, Ordering::Relaxed);
        self.root.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        let Some(idx) = parse_shard_dir(name) else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unexpected subdir {name}"),
            ));
        };
        Ok(Arc::clone(&self.shards[idx]) as Arc<dyn Dir>)
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(parse_shard_dir(name).map(|idx| Arc::clone(&self.shards[idx]) as Arc<dyn Dir>))
    }

    fn begin_prepare(&self, _name: &str, _len: u64) -> Box<dyn Pending> {
        Box::new(Ready(Some(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "begin_prepare not used by blob-pins",
        )))))
    }

    fn lock(&self, _name: &str) -> io::Result<Option<DirLock>> {
        Ok(None)
    }

    fn lock_anywhere(&self, _name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        Ok((None, None))
    }

    fn write_unit(&self) -> usize {
        self.root.write_unit()
    }
}

struct MemPinBenchDir {
    map: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    shards: Vec<Arc<SyntheticShardDir>>,
    counters: Arc<PinIoCounters>,
}

impl MemPinBenchDir {
    fn new(count: usize) -> Arc<Self> {
        let counters = Arc::new(PinIoCounters::default());
        let shards = synthetic_shards(count);
        Arc::new(Self {
            map: Arc::new(Mutex::new(HashMap::new())),
            shards,
            counters,
        })
    }

    fn reset_counters(&self) {
        self.counters.reset();
    }

    fn snapshot(&self) -> PinIoSnapshot {
        self.counters.snapshot()
    }
}

impl Dir for MemPinBenchDir {
    fn list(&self) -> io::Result<Vec<String>> {
        Ok(lock_map(&self.map).keys().cloned().collect())
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        Ok(lock_map(&self.map).contains_key(name))
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        if !lock_map(&self.map).contains_key(name) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing file {name}"),
            ));
        }
        Ok(Box::new(CountedFile {
            inner: Box::new(MemRootFile {
                map: Arc::clone(&self.map),
                name: name.to_string(),
            }),
            track: name.starts_with("pins-"),
            counters: Arc::clone(&self.counters),
        }))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let track = name.starts_with("pins-");
        if track {
            self.counters.pin_creates.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = lock_map(&self.map);
        if guard.contains_key(name) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("file already exists: {name}"),
            ));
        }
        guard.insert(name.to_string(), Vec::new());
        drop(guard);
        Ok(Box::new(CountedFile {
            inner: Box::new(MemRootFile {
                map: Arc::clone(&self.map),
                name: name.to_string(),
            }),
            track,
            counters: Arc::clone(&self.counters),
        }))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        if lock_map(&self.map).remove(name).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing file {name}"),
            ));
        }
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if from.starts_with("pins-") || to.starts_with("pins-") {
            self.counters.pin_renames.fetch_add(1, Ordering::Relaxed);
        }
        let mut guard = lock_map(&self.map);
        let Some(bytes) = guard.remove(from) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing file {from}"),
            ));
        };
        guard.insert(to.to_string(), bytes);
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        self.counters.dir_syncs.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        let Some(idx) = parse_shard_dir(name) else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unexpected subdir {name}"),
            ));
        };
        Ok(Arc::clone(&self.shards[idx]) as Arc<dyn Dir>)
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(parse_shard_dir(name).map(|idx| Arc::clone(&self.shards[idx]) as Arc<dyn Dir>))
    }

    fn begin_prepare(&self, _name: &str, _len: u64) -> Box<dyn Pending> {
        Box::new(Ready(Some(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "begin_prepare not used by blob-pins",
        )))))
    }

    fn lock(&self, _name: &str) -> io::Result<Option<DirLock>> {
        Ok(None)
    }

    fn lock_anywhere(&self, _name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        Ok((None, None))
    }

    fn write_unit(&self) -> usize {
        WRITE_UNIT
    }
}

struct SyntheticShardDir {
    shard: u8,
    len: usize,
}

impl SyntheticShardDir {
    fn contains_name(&self, name: &str) -> bool {
        let Some(hex) = name.strip_suffix("-0.blob") else {
            return false;
        };
        if hex.len() != 64 {
            return false;
        }
        let Some(blob) = BlobRef::from_hex(hex, 0) else {
            return false;
        };
        if blob.hash[0] != self.shard {
            return false;
        }
        let idx = u64::from_be_bytes([
            blob.hash[1],
            blob.hash[2],
            blob.hash[3],
            blob.hash[4],
            blob.hash[5],
            blob.hash[6],
            blob.hash[7],
            blob.hash[8],
        ]);
        if idx >= self.len as u64 {
            return false;
        }
        blob.hash == synthetic_hash(self.shard, idx as usize)
    }
}

impl Dir for SyntheticShardDir {
    fn list(&self) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        Ok(self.contains_name(name))
    }

    fn open(&self, _name: &str) -> io::Result<Box<dyn File>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic shard is read-only",
        ))
    }

    fn create(&self, _name: &str) -> io::Result<Box<dyn File>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic shard is read-only",
        ))
    }

    fn remove(&self, _name: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic shard is read-only",
        ))
    }

    fn rename(&self, _from: &str, _to: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic shard is read-only",
        ))
    }

    fn sync(&self) -> io::Result<()> {
        Ok(())
    }

    fn subdir(&self, _name: &str) -> io::Result<Arc<dyn Dir>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic shard has no subdirectories",
        ))
    }

    fn begin_prepare(&self, _name: &str, _len: u64) -> Box<dyn Pending> {
        Box::new(Ready(Some(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic shard is read-only",
        )))))
    }

    fn lock(&self, _name: &str) -> io::Result<Option<DirLock>> {
        Ok(None)
    }

    fn lock_anywhere(&self, _name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        Ok((None, None))
    }

    fn write_unit(&self) -> usize {
        WRITE_UNIT
    }
}

struct MemRootFile {
    map: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    name: String,
}

impl File for MemRootFile {
    fn len(&self) -> io::Result<u64> {
        let map = lock_map(&self.map);
        let bytes = map.get(&self.name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing {}", self.name))
        })?;
        Ok(bytes.len() as u64)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let map = lock_map(&self.map);
        let bytes = map.get(&self.name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing {}", self.name))
        })?;
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= bytes.len() {
            return Ok(0);
        }
        let take = buf.len().min(bytes.len() - start);
        buf[..take].copy_from_slice(&bytes[start..start + take]);
        Ok(take)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut map = lock_map(&self.map);
        let bytes = map.get_mut(&self.name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing {}", self.name))
        })?;
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
        if bytes.len() < end {
            bytes.resize(end, 0);
        }
        bytes[start..end].copy_from_slice(data);
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        let mut map = lock_map(&self.map);
        let bytes = map.get_mut(&self.name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing {}", self.name))
        })?;
        let len = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
        bytes.resize(len, 0);
        Ok(())
    }

    fn begin_write_sync(&mut self, _offset: u64, _buf: IoBuf) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "async write_sync not used by blob-pins",
        ))
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        None
    }

    fn write_unit(&self) -> usize {
        WRITE_UNIT
    }
}

struct CountedFile {
    inner: Box<dyn File>,
    track: bool,
    counters: Arc<PinIoCounters>,
}

impl File for CountedFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        if self.track {
            self.counters.pin_writes.fetch_add(1, Ordering::Relaxed);
            self.counters
                .pin_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
        }
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        if self.track {
            self.counters.pin_syncs.fetch_add(1, Ordering::Relaxed);
        }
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

/// Runs the `blob-pins` benchmark against an in-memory root overlay (or real
/// `dir` root when provided) with `count` distinct 24-byte placement keys
/// pinned in batches of `batch`, reporting metrics across `windows` windows.
pub fn run_blob_pins(
    count: usize,
    batch: usize,
    windows: usize,
    dir_path: Option<&Path>,
) -> Result<BlobPinsResult, String> {
    if count == 0 {
        return Err("--count must be greater than zero".to_string());
    }
    if batch == 0 {
        return Err("--batch must be greater than zero".to_string());
    }
    if windows == 0 {
        return Err("--windows must be greater than zero".to_string());
    }
    let windows = windows.min(count);

    type BenchRoot = (Arc<dyn Dir>, Box<dyn Fn() -> PinIoSnapshot>, Box<dyn Fn()>);
    let (root_dir, snapshot_fn, reset_fn): BenchRoot = match dir_path {
        Some(path) => {
            let real = StdDir::open(path, StdOptions::default())
                .map_err(|e| format!("failed to open --dir {}: {e}", path.display()))?;
            let wrapped = RealPinBenchDir::new(count, real);
            let s = Arc::clone(&wrapped);
            let r = Arc::clone(&wrapped);
            (
                wrapped,
                Box::new(move || s.snapshot()),
                Box::new(move || r.reset_counters()),
            )
        }
        None => {
            let wrapped = MemPinBenchDir::new(count);
            let s = Arc::clone(&wrapped);
            let r = Arc::clone(&wrapped);
            (
                wrapped,
                Box::new(move || s.snapshot()),
                Box::new(move || r.reset_counters()),
            )
        }
    };

    let mut store = FileBlobStore::open(root_dir, BlobConfig::default())
        .map_err(|e| format!("FileBlobStore::open failed: {e}"))?;
    reset_fn();

    let mut key_bufs: Vec<[u8; KEY_LEN]> = vec![[0u8; KEY_LEN]; batch];
    let mut refs: Vec<BlobRef> = vec![
        BlobRef {
            hash: [0; 32],
            len: 0
        };
        batch
    ];
    let mut out: Vec<BlobPin> = Vec::with_capacity(batch);
    let mut window_reports = Vec::with_capacity(windows);

    let total_started = Instant::now();
    let mut done = 0usize;
    for w in 0..windows {
        let target = count.saturating_mul(w + 1) / windows;
        let w_start_pin = done;
        let w_start_io = snapshot_fn();
        let w_started = Instant::now();
        let mut steps = 0u64;

        while done < target {
            let step = (target - done).min(batch);
            for slot in 0..step {
                let idx = done + slot;
                write_key(idx, &mut key_bufs[slot]);
                refs[slot] = blob_ref_at(idx);
            }
            out.clear();
            if step == 1 {
                store
                    .pin_for_key(0, &key_bufs[0], &refs[..1], &mut out)
                    .map_err(|e| format!("pin_for_key failed at {done}: {e}"))?;
            } else {
                let groups: Vec<(&[u8], &[BlobRef])> = (0..step)
                    .map(|slot| (key_bufs[slot].as_slice(), &refs[slot..slot + 1]))
                    .collect();
                store
                    .pin_batch_for_keys(0, &groups, &mut out)
                    .map_err(|e| format!("pin_batch_for_keys failed at {done}: {e}"))?;
            }
            if out.iter().any(|p| *p != BlobPin::Kept) {
                return Err(format!("expected all synthetic blobs to be Kept at {done}"));
            }
            done += step;
            steps += 1;
        }

        let w_elapsed = w_started.elapsed();
        let w_io = snapshot_fn().since(w_start_io);
        let w_pins = done - w_start_pin;
        let secs = w_elapsed.as_secs_f64().max(1e-9);
        window_reports.push(PinWindowReport {
            window: w,
            end_pin: done,
            pins: w_pins,
            steps,
            elapsed: w_elapsed,
            pins_per_sec: w_pins as f64 / secs,
            ns_per_pin: w_elapsed.as_nanos() as f64 / w_pins.max(1) as f64,
            bytes_per_pin: w_io.pin_bytes as f64 / w_pins.max(1) as f64,
            writes_per_step: w_io.pin_writes as f64 / steps.max(1) as f64,
            syncs_per_step: w_io.pin_syncs as f64 / steps.max(1) as f64,
            io: w_io,
        });
    }

    let elapsed = total_started.elapsed();
    let io = snapshot_fn();
    let first_bpp = window_reports.first().map_or(0.0, |w| w.bytes_per_pin);
    let last_bpp = window_reports.last().map_or(0.0, |w| w.bytes_per_pin);
    let ratio = if first_bpp > 0.0 {
        last_bpp / first_bpp
    } else {
        1.0
    };

    Ok(BlobPinsResult {
        count,
        batch,
        elapsed,
        bytes_per_pin: io.pin_bytes as f64 / count as f64,
        pins_per_sec: count as f64 / elapsed.as_secs_f64().max(1e-9),
        last_vs_first_bytes_ratio: ratio,
        windows: window_reports,
        io,
    })
}

/// CLI entrypoint for `zr-bench blob-pins`.
pub fn run_cli(args: impl IntoIterator<Item = String>) -> i32 {
    let mut count = DEFAULT_COUNT;
    let mut batch = DEFAULT_BATCH;
    let mut windows = DEFAULT_WINDOWS;
    let mut dir: Option<std::path::PathBuf> = None;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "usage: zr-bench blob-pins [--count 1000000] [--batch 1024] [--windows 4] [--dir PATH]"
                );
                return 0;
            }
            "--count" => {
                let Some(val) = iter.next() else {
                    eprintln!("blob-pins: missing value for --count");
                    return 1;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => count = n,
                    _ => {
                        eprintln!("blob-pins: invalid --count {val:?}");
                        return 1;
                    }
                }
            }
            "--batch" => {
                let Some(val) = iter.next() else {
                    eprintln!("blob-pins: missing value for --batch");
                    return 1;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => batch = n,
                    _ => {
                        eprintln!("blob-pins: invalid --batch {val:?}");
                        return 1;
                    }
                }
            }
            "--windows" => {
                let Some(val) = iter.next() else {
                    eprintln!("blob-pins: missing value for --windows");
                    return 1;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => windows = n,
                    _ => {
                        eprintln!("blob-pins: invalid --windows {val:?}");
                        return 1;
                    }
                }
            }
            "--dir" => {
                let Some(val) = iter.next() else {
                    eprintln!("blob-pins: missing value for --dir");
                    return 1;
                };
                dir = Some(std::path::PathBuf::from(val));
            }
            other => {
                eprintln!("blob-pins: unknown option {other:?}");
                return 1;
            }
        }
    }

    match run_blob_pins(count, batch, windows, dir.as_deref()) {
        Ok(res) => {
            for w in &res.windows {
                println!(
                    "blob-pins: window={}/{} end_pin={} pins={} elapsed_ms={:.3} \
                     pins_per_sec={:.0} ns_per_pin={:.1} bytes_per_pin={:.2} \
                     writes_per_step={:.2} syncs_per_step={:.2}",
                    w.window + 1,
                    res.windows.len(),
                    w.end_pin,
                    w.pins,
                    w.elapsed.as_secs_f64() * 1_000.0,
                    w.pins_per_sec,
                    w.ns_per_pin,
                    w.bytes_per_pin,
                    w.writes_per_step,
                    w.syncs_per_step,
                );
            }
            println!(
                "blob-pins: count={} batch={} elapsed_ms={:.3} pins_per_sec={:.0} \
                 bytes_per_pin={:.2} last_vs_first_bytes_ratio={:.4} \
                 pin_writes={} pin_syncs={} pin_creates={} pin_renames={} dir_syncs={}",
                res.count,
                res.batch,
                res.elapsed.as_secs_f64() * 1_000.0,
                res.pins_per_sec,
                res.bytes_per_pin,
                res.last_vs_first_bytes_ratio,
                res.io.pin_writes,
                res.io.pin_syncs,
                res.io.pin_creates,
                res.io.pin_renames,
                res.io.dir_syncs,
            );
            0
        }
        Err(err) => {
            eprintln!("blob-pins: failed: {err}");
            1
        }
    }
}
