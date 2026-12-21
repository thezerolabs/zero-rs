//! `zr-bench blob-sync`: linear-scaling benchmark for `FileBlobStore::names`
//! driving a real `BlobStart::NotWhole` [`BlobCopier`] against a
//! `BlobStart::Whole` serving [`FileBlobStore`] backed by a compact synthetic
//! [`SeededBlobDir`].
//!
//! ```text
//! zr-bench blob-sync [--counts 1000000,10000000] [--names-page 256]
//! ```

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zr_base::crc32c;
use zr_blob::{BlobConfig as FileBlobConfig, FileBlobStore};
use zr_cluster::{
    BlobBody, BlobConfig, BlobCopier, BlobDone, BlobMembers, BlobMessage, BlobName, BlobOp,
    BlobOutput, BlobStart, BlobStat,
};
use zr_core::{BlobRef, BlobStore, Timestamp};
use zr_io::{Dir, DirLock, File, IoBuf, Pending, Ready};

const SHARDS: usize = 256;
const ZRBL_MAGIC: [u8; 4] = *b"ZRBL";
const ZRBL_VERSION: u32 = 1;
const HEADER_LEN: usize = 52;
const WRITE_UNIT: usize = 4096;
const DEFAULT_COUNTS: &[usize] = &[1_000_000, 10_000_000];
const DEFAULT_NAMES_PAGE: usize = 256;
const HEX: &[u8; 16] = b"0123456789abcdef";

/// Summary of one `blob-sync` scaling run.
#[derive(Clone, Debug, PartialEq)]
pub struct BlobSyncResult {
    /// Number of synthetic blobs seeded across the 256 shards.
    pub count: usize,
    /// Wall-clock duration of the sync loop (excluding synthetic directory setup).
    pub elapsed: Duration,
    /// Elapsed nanoseconds per blob (`elapsed_ns / count.max(1)`).
    pub ns_per_blob: f64,
    /// Number of `BlobBody::List` pages exchanged.
    pub list_pages: u64,
    /// Total `Dir::list()` calls across root and all shard directories during sync.
    pub dir_list_calls: u64,
    /// `Dir::list()` calls on shard directories during sync.
    pub shard_list_calls: u64,
    /// `Dir::list()` calls on the root directory during sync.
    pub root_list_calls: u64,
    /// Whether the joining [`BlobCopier`] emitted [`BlobOutput::Whole`].
    pub reached_whole: bool,
}

/// Compact in-memory [`Dir`] holding `N` sorted 32-byte blob hashes across 256
/// shard subdirectories (~32 bytes/blob, ~320 MB RAM for 10^7 blobs) plus an
/// in-memory root overlay for mark files (`swept.time`, `expiry.time`, etc.).
pub struct SeededBlobDir {
    overlay: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    shards: Vec<Arc<SeededShardDir>>,
    root_list_calls: Arc<AtomicU64>,
    shard_list_calls: Arc<AtomicU64>,
}

impl SeededBlobDir {
    /// Creates a synthetic blob store directory seeded with `count` distinct
    /// 0-byte blobs spread evenly across all 256 shards, pre-sorted within each
    /// shard.
    pub fn new(count: usize) -> Arc<Self> {
        let root_list_calls = Arc::new(AtomicU64::new(0));
        let shard_list_calls = Arc::new(AtomicU64::new(0));
        let base = count / SHARDS;
        let rem = count % SHARDS;
        let mut shards = Vec::with_capacity(SHARDS);
        for s in 0..SHARDS {
            let n = base + usize::from(s < rem);
            let mut hashes = Vec::with_capacity(n);
            for i in 0..n {
                let mut h = [0u8; 32];
                h[0] = s as u8;
                h[1..9].copy_from_slice(&(i as u64).to_be_bytes());
                let mix = (i as u64)
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    .wrapping_add(s as u64);
                h[9..17].copy_from_slice(&mix.to_le_bytes());
                hashes.push(h);
            }
            shards.push(Arc::new(SeededShardDir {
                shard: s as u8,
                hashes,
                list_calls: Arc::clone(&shard_list_calls),
            }));
        }
        Arc::new(Self {
            overlay: Arc::new(Mutex::new(HashMap::new())),
            shards,
            root_list_calls,
            shard_list_calls,
        })
    }

    /// Resets root and shard `Dir::list()` counters to zero.
    pub fn reset_list_calls(&self) {
        self.root_list_calls.store(0, Ordering::Release);
        self.shard_list_calls.store(0, Ordering::Release);
    }

    /// Returns `(root_list_calls, shard_list_calls)`.
    pub fn list_calls(&self) -> (u64, u64) {
        (
            self.root_list_calls.load(Ordering::Acquire),
            self.shard_list_calls.load(Ordering::Acquire),
        )
    }
}

fn lock_overlay(
    overlay: &Mutex<HashMap<String, Vec<u8>>>,
) -> std::sync::MutexGuard<'_, HashMap<String, Vec<u8>>> {
    overlay.lock().unwrap_or_else(|e| e.into_inner())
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

fn format_empty_blob_name(hash: &[u8; 32]) -> String {
    let mut buf = [0u8; 71];
    for (i, &b) in hash.iter().enumerate() {
        buf[i * 2] = HEX[(b >> 4) as usize];
        buf[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    buf[64..71].copy_from_slice(b"-0.blob");
    String::from_utf8(buf.to_vec()).expect("ASCII blob name")
}

fn make_header(blob: &BlobRef) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..4].copy_from_slice(&ZRBL_MAGIC);
    hdr[4..8].copy_from_slice(&ZRBL_VERSION.to_le_bytes());
    hdr[8..16].copy_from_slice(&blob.len.to_le_bytes());
    hdr[16..48].copy_from_slice(&blob.hash);
    let crc = crc32c(&hdr[..48]);
    hdr[48..52].copy_from_slice(&crc.to_le_bytes());
    hdr
}

impl Dir for SeededBlobDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.root_list_calls.fetch_add(1, Ordering::Relaxed);
        Ok(lock_overlay(&self.overlay).keys().cloned().collect())
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        Ok(lock_overlay(&self.overlay).contains_key(name))
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        if !lock_overlay(&self.overlay).contains_key(name) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing file {name}"),
            ));
        }
        Ok(Box::new(MemOverlayFile {
            overlay: Arc::clone(&self.overlay),
            name: name.to_string(),
        }))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let mut map = lock_overlay(&self.overlay);
        if map.contains_key(name) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("file already exists: {name}"),
            ));
        }
        map.insert(name.to_string(), Vec::new());
        Ok(Box::new(MemOverlayFile {
            overlay: Arc::clone(&self.overlay),
            name: name.to_string(),
        }))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        if lock_overlay(&self.overlay).remove(name).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing file {name}"),
            ));
        }
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let mut map = lock_overlay(&self.overlay);
        let Some(bytes) = map.remove(from) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing file {from}"),
            ));
        };
        map.insert(to.to_string(), bytes);
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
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

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        let mut map = lock_overlay(&self.overlay);
        if map.contains_key(name) {
            return Box::new(Ready(Some(Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("file already exists: {name}"),
            )))));
        }
        let Ok(len) = usize::try_from(len) else {
            return Box::new(Ready(Some(Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "prepare length too large",
            )))));
        };
        map.insert(name.to_string(), vec![0; len]);
        Box::new(Ready(Some(Ok(()))))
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

struct SeededShardDir {
    shard: u8,
    hashes: Vec<[u8; 32]>,
    list_calls: Arc<AtomicU64>,
}

impl SeededShardDir {
    fn find_blob(&self, name: &str) -> Option<BlobRef> {
        let hex = name.strip_suffix("-0.blob")?;
        if hex.len() != 64 {
            return None;
        }
        let blob = BlobRef::from_hex(hex, 0)?;
        if blob.hash[0] != self.shard {
            return None;
        }
        self.hashes.binary_search(&blob.hash).ok()?;
        Some(blob)
    }
}

impl Dir for SeededShardDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.list_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.hashes.iter().map(format_empty_blob_name).collect())
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        Ok(self.find_blob(name).is_some())
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let Some(blob) = self.find_blob(name) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing blob {name}"),
            ));
        };
        Ok(Box::new(SyntheticBlobFile {
            header: make_header(&blob),
        }))
    }

    fn create(&self, _name: &str) -> io::Result<Box<dyn File>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "seeded shard is read-only",
        ))
    }

    fn remove(&self, _name: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "seeded shard is read-only",
        ))
    }

    fn rename(&self, _from: &str, _to: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "seeded shard is read-only",
        ))
    }

    fn sync(&self) -> io::Result<()> {
        Ok(())
    }

    fn subdir(&self, _name: &str) -> io::Result<Arc<dyn Dir>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "seeded shard has no subdirectories",
        ))
    }

    fn begin_prepare(&self, _name: &str, _len: u64) -> Box<dyn Pending> {
        Box::new(Ready(Some(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "seeded shard is read-only",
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

struct SyntheticBlobFile {
    header: [u8; HEADER_LEN],
}

impl File for SyntheticBlobFile {
    fn len(&self) -> io::Result<u64> {
        Ok(HEADER_LEN as u64)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= HEADER_LEN {
            return Ok(0);
        }
        let take = buf.len().min(HEADER_LEN - start);
        buf[..take].copy_from_slice(&self.header[start..start + take]);
        Ok(take)
    }

    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic blob file is read-only",
        ))
    }

    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn set_len(&mut self, _len: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic blob file is read-only",
        ))
    }

    fn begin_write_sync(&mut self, _offset: u64, _buf: IoBuf) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "synthetic blob file is read-only",
        ))
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        None
    }

    fn write_unit(&self) -> usize {
        WRITE_UNIT
    }
}

struct MemOverlayFile {
    overlay: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    name: String,
}

impl File for MemOverlayFile {
    fn len(&self) -> io::Result<u64> {
        let map = lock_overlay(&self.overlay);
        let bytes = map.get(&self.name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing {}", self.name))
        })?;
        Ok(bytes.len() as u64)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let map = lock_overlay(&self.overlay);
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
        let mut map = lock_overlay(&self.overlay);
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
        let mut map = lock_overlay(&self.overlay);
        let bytes = map.get_mut(&self.name).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing {}", self.name))
        })?;
        let len = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "length overflow"))?;
        bytes.resize(len, 0);
        Ok(())
    }

    fn begin_write_sync(&mut self, _offset: u64, _buf: IoBuf) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "overlay file supports synchronous writes only",
        ))
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        None
    }

    fn write_unit(&self) -> usize {
        WRITE_UNIT
    }
}

/// Runs one `blob-sync` benchmark with `count` synthetic blobs and `names_page`
/// entries per `BlobBody::List` page, driving a real `BlobStart::NotWhole`
/// [`BlobCopier`] against a `BlobStart::Whole` serving [`FileBlobStore`].
pub fn run_blob_sync(count: usize, names_page: usize) -> Result<BlobSyncResult, String> {
    if names_page == 0 || names_page > BlobMessage::MAX_NAMES {
        return Err(format!(
            "names_page {names_page} out of range 1..={}",
            BlobMessage::MAX_NAMES
        ));
    }
    let dir = SeededBlobDir::new(count);
    let server_store =
        FileBlobStore::open(Arc::clone(&dir) as Arc<dyn Dir>, FileBlobConfig::default())
            .map_err(|e| format!("failed to open serving FileBlobStore: {e}"))?;
    dir.reset_list_calls();

    let members = BlobMembers::single([0, 1]).map_err(str::to_string)?;
    let mut server_cfg = BlobConfig::new(1, 0, 1);
    server_cfg.names_page = names_page;
    let mut joiner_cfg = BlobConfig::new(1, 1, 2);
    joiner_cfg.names_page = names_page;

    let mut server = BlobCopier::new(server_cfg, 0, members.clone(), BlobStart::Whole)
        .map_err(str::to_string)?;
    server
        .set_pin(0, 1)
        .map_err(|r| format!("failed to set server pin: {r}"))?;
    let mut joiner = BlobCopier::new(
        joiner_cfg,
        0,
        members,
        BlobStart::NotWhole { pins: vec![(0, 1)] },
    )
    .map_err(str::to_string)?;

    let mut j_out: Vec<BlobOutput> = Vec::new();
    let mut s_out: Vec<BlobOutput> = Vec::new();
    let mut to_server: VecDeque<BlobMessage> = VecDeque::new();
    let mut to_joiner: VecDeque<BlobMessage> = VecDeque::new();
    let mut page_buf: Vec<(BlobRef, Option<Timestamp>)> = Vec::with_capacity(names_page);
    let mut list_pages = 0u64;
    let mut reached_whole = false;
    let mut now = 1u64;

    let started = Instant::now();
    joiner.tick(now, &mut j_out);

    loop {
        let mut progressed = false;

        if !j_out.is_empty() {
            progressed = true;
            let batch = std::mem::take(&mut j_out);
            for item in batch {
                match item {
                    BlobOutput::Send { to: 0, message } => {
                        if matches!(message.body, BlobBody::List { .. }) {
                            list_pages += 1;
                        }
                        to_server.push_back(message);
                    }
                    BlobOutput::Store {
                        id,
                        op: BlobOp::Stat { blob },
                    } => {
                        joiner.store_done(
                            now,
                            id,
                            BlobDone::Stat(Some(BlobStat {
                                sha256: blob.hash,
                                expires: 0,
                            })),
                            &mut j_out,
                        );
                    }
                    BlobOutput::Store {
                        id,
                        op: BlobOp::Names { .. },
                    } => {
                        joiner.store_done(
                            now,
                            id,
                            BlobDone::Names {
                                entries: Vec::new(),
                                end: true,
                            },
                            &mut j_out,
                        );
                    }
                    BlobOutput::Whole => {
                        reached_whole = true;
                    }
                    BlobOutput::Stopped => {
                        return Err("joining BlobCopier stopped unexpectedly".to_string());
                    }
                    _ => {}
                }
            }
        }

        while let Some(msg) = to_server.pop_front() {
            progressed = true;
            server.receive(now, msg, &mut s_out);
        }

        if !s_out.is_empty() {
            progressed = true;
            let batch = std::mem::take(&mut s_out);
            for item in batch {
                match item {
                    BlobOutput::Send { to: 1, message } => {
                        to_joiner.push_back(message);
                    }
                    BlobOutput::Store {
                        id,
                        op: BlobOp::Names { after, max },
                    } => {
                        page_buf.clear();
                        let end = server_store
                            .names(after.as_ref(), max, &mut page_buf)
                            .map_err(|e| format!("FileBlobStore::names failed: {e}"))?;
                        let entries = page_buf
                            .drain(..)
                            .map(|(blob, staged)| BlobName {
                                blob,
                                expires: staged.map_or(0, |t| t.0),
                            })
                            .collect();
                        server.store_done(now, id, BlobDone::Names { entries, end }, &mut s_out);
                    }
                    BlobOutput::Stopped => {
                        return Err("serving BlobCopier stopped unexpectedly".to_string());
                    }
                    _ => {}
                }
            }
        }

        while let Some(msg) = to_joiner.pop_front() {
            progressed = true;
            joiner.receive(now, msg, &mut j_out);
        }

        if reached_whole || joiner.is_whole() {
            reached_whole = true;
            break;
        }
        if !progressed {
            now = now.saturating_add(100_000_000);
            joiner.tick(now, &mut j_out);
            server.tick(now, &mut s_out);
            if j_out.is_empty() && s_out.is_empty() {
                return Err("blob-sync stalled before reaching BlobOutput::Whole".to_string());
            }
        }
    }

    let elapsed = started.elapsed();
    let (root_list_calls, shard_list_calls) = dir.list_calls();
    let dir_list_calls = root_list_calls + shard_list_calls;
    let ns_per_blob = elapsed.as_nanos() as f64 / count.max(1) as f64;
    Ok(BlobSyncResult {
        count,
        elapsed,
        ns_per_blob,
        list_pages,
        dir_list_calls,
        shard_list_calls,
        root_list_calls,
        reached_whole,
    })
}

fn parse_counts(raw: &str) -> Result<Vec<usize>, String> {
    if raw.trim().is_empty() {
        return Err("--counts must not be empty".to_string());
    }
    let mut counts = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        let n = trimmed
            .parse::<usize>()
            .map_err(|_| format!("invalid count {trimmed:?}"))?;
        counts.push(n);
    }
    Ok(counts)
}

/// CLI entrypoint for `zr-bench blob-sync`.
pub fn run_cli(args: impl IntoIterator<Item = String>) -> i32 {
    let mut counts: Vec<usize> = DEFAULT_COUNTS.to_vec();
    let mut names_page: usize = DEFAULT_NAMES_PAGE;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "usage: zr-bench blob-sync [--counts 1000000,10000000] [--names-page 256]"
                );
                return 0;
            }
            "--counts" => {
                let Some(val) = iter.next() else {
                    eprintln!("blob-sync: missing value for --counts");
                    return 1;
                };
                match parse_counts(&val) {
                    Ok(parsed) => counts = parsed,
                    Err(msg) => {
                        eprintln!("blob-sync: {msg}");
                        return 1;
                    }
                }
            }
            "--names-page" => {
                let Some(val) = iter.next() else {
                    eprintln!("blob-sync: missing value for --names-page");
                    return 1;
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 && n <= BlobMessage::MAX_NAMES => names_page = n,
                    _ => {
                        eprintln!(
                            "blob-sync: invalid --names-page {val:?} (expected 1..={})",
                            BlobMessage::MAX_NAMES
                        );
                        return 1;
                    }
                }
            }
            other => {
                eprintln!("blob-sync: unknown option {other:?}");
                return 1;
            }
        }
    }

    for count in counts {
        match run_blob_sync(count, names_page) {
            Ok(res) => {
                println!(
                    "blob-sync: count={} elapsed_ms={:.3} ns_per_blob={:.1} list_pages={} \
                     dir_list_calls={} shard_list_calls={} root_list_calls={} whole={}",
                    res.count,
                    res.elapsed.as_secs_f64() * 1_000.0,
                    res.ns_per_blob,
                    res.list_pages,
                    res.dir_list_calls,
                    res.shard_list_calls,
                    res.root_list_calls,
                    res.reached_whole,
                );
            }
            Err(err) => {
                eprintln!("blob-sync: count={count} failed: {err}");
                return 1;
            }
        }
    }
    0
}
