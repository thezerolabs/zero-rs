//! Watermark-aware cached blob eviction and write shedding for off-WAL blob
//! storage.
//!
//! When storage utilization crosses the `80%` warning watermark, callers invoke
//! [`BlobCacheEvictor::evict_to_reclaim`] on [`EvictableBlobCache`] to remove
//! least-recently-used unpinned cached blobs from disk while preserving pinned
//! critical blobs intact. Once utilization reaches the `90%` shedding
//! watermark, [`WatermarkedBlobStore`] sheds non-critical blob writes with
//! [`BlobWatermarkError::Shed`] while keeping critical pinned blob writes alive.
//!
//! [`EvictableBlobCache`] plugs directly into `zero-rs-runtime`'s
//! `Builder::blob_cache_evictor` alongside `FileBlobStore` upload shedding;
//! [`WatermarkedBlobStore`] is a standalone wrapper around
//! [`ContentAddressedBlobStore`] for embedders using [`crate::off_wal`]
//! outside `Runtime`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, RwLock};

use zr_base::{KeyScopeId, NamespaceId, crc32c};
use zr_io::Dir;

use crate::off_wal::{
    BlobRef, ContentAddressedBlobStore, OFF_WAL_BLOB_HEADER_LEN, OffWalBlobError, OffWalBlobReader,
    OffWalBlobSink, OffWalBlobSource, decode_blob_header, parse_scope_dir_name, read_exact_at,
};

const PINNED_FILE: &str = "pinned_blobs.bin";
const PINNED_TMP: &str = "pinned_blobs.tmp";
const PINNED_MAGIC: [u8; 4] = *b"ZROP";
const PINNED_VERSION: u32 = 1;
const PINNED_HEADER_LEN: usize = 4 + 4 + 8;
const PINNED_TRAILER_LEN: usize = 4;
const PINNED_MIN_LEN: usize = PINNED_HEADER_LEN + PINNED_TRAILER_LEN;

/// Default blob warning utilization threshold (`80%`).
pub const DEFAULT_BLOB_WARN_PCT: u8 = 80;

/// Default blob shedding utilization threshold (`90%`).
pub const DEFAULT_BLOB_SHED_PCT: u8 = 90;

/// Default target utilization percentage (`70%`) reclaimed down to during
/// warning-triggered eviction so storage drops cleanly below hysteresis.
pub const DEFAULT_BLOB_EVICT_TARGET_PCT: u8 = 70;

/// Summary returned by [`BlobCacheEvictor::evict_to_reclaim`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobEvictionReport {
    /// Number of evictable cached blobs removed from storage.
    pub evicted_blobs: u64,
    /// Total on-disk bytes reclaimed (payload plus envelope header).
    pub reclaimed_bytes: u64,
    /// Remaining evictable cached bytes still retained after this pass.
    pub remaining_evictable_bytes: u64,
}

/// Callback interface implemented by blob caches that reclaim cached
/// (non-pinned) blobs in response to storage warning watermarks (`>= 80%`).
pub trait BlobCacheEvictor: Send + Sync {
    /// Evicts least-recently-used unpinned cached blobs until at least
    /// `target_reclaim_bytes` have been reclaimed or no evictable blobs remain.
    fn evict_to_reclaim(&self, target_reclaim_bytes: u64) -> io::Result<BlobEvictionReport>;

    /// Total on-disk bytes currently held by evictable (non-pinned) cached blobs.
    fn evictable_bytes(&self) -> u64;
}

impl<T: BlobCacheEvictor + ?Sized> BlobCacheEvictor for Arc<T> {
    fn evict_to_reclaim(&self, target_reclaim_bytes: u64) -> io::Result<BlobEvictionReport> {
        (**self).evict_to_reclaim(target_reclaim_bytes)
    }

    fn evictable_bytes(&self) -> u64 {
        (**self).evictable_bytes()
    }
}

/// Cumulative occupancy and eviction metrics for [`EvictableBlobCache`] and
/// [`WatermarkedBlobStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobCacheStats {
    /// Currently retained unpinned (evictable) cached blobs.
    pub evictable_blobs: usize,
    /// Currently retained pinned (critical / non-evictable) blobs.
    pub pinned_blobs: usize,
    /// Total on-disk bytes occupied by evictable cached blobs.
    pub evictable_bytes: u64,
    /// Total on-disk bytes occupied by pinned blobs.
    pub pinned_bytes: u64,
    /// Cumulative number of cached blobs evicted.
    pub evicted_blobs_total: u64,
    /// Cumulative on-disk bytes reclaimed by cached blob eviction.
    pub reclaimed_bytes_total: u64,
    /// Cumulative verified cache reads that refreshed LRU recency.
    pub cache_hits: u64,
    /// Cumulative non-critical blob writes shed at or above `shed_pct`.
    pub writes_shed_total: u64,
    /// Cumulative critical blob writes admitted.
    pub critical_writes_total: u64,
    /// Cumulative non-critical blob writes admitted.
    pub non_critical_writes_total: u64,
}

#[derive(Clone, Copy, Debug)]
struct CacheEntryMeta {
    pinned: bool,
    disk_bytes: u64,
    lru_seq: u64,
}

#[derive(Default)]
struct LruCacheState {
    next_seq: u64,
    entries: HashMap<BlobRef, CacheEntryMeta>,
    /// Ordered oldest-first map of evictable (unpinned) blobs only.
    lru_order: BTreeMap<u64, BlobRef>,
    evictable_blobs: usize,
    pinned_blobs: usize,
    evictable_bytes: u64,
    pinned_bytes: u64,
    evicted_blobs_total: u64,
    reclaimed_bytes_total: u64,
    cache_hits: u64,
    writes_shed_total: u64,
    critical_writes_total: u64,
    non_critical_writes_total: u64,
}

impl LruCacheState {
    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    fn record_write(&mut self, blob_ref: BlobRef, pinned: bool) {
        let disk_bytes = on_disk_blob_bytes(blob_ref.size);
        if pinned {
            self.critical_writes_total += 1;
        } else {
            self.non_critical_writes_total += 1;
        }
        if let Some(existing) = self.entries.get_mut(&blob_ref) {
            if existing.pinned {
                // Never downgrade an already pinned critical blob to evictable.
                return;
            }
            if pinned {
                self.lru_order.remove(&existing.lru_seq);
                existing.pinned = true;
                self.evictable_blobs = self.evictable_blobs.saturating_sub(1);
                self.evictable_bytes = self.evictable_bytes.saturating_sub(existing.disk_bytes);
                self.pinned_blobs += 1;
                self.pinned_bytes = self.pinned_bytes.saturating_add(existing.disk_bytes);
            } else {
                self.lru_order.remove(&existing.lru_seq);
                let seq = self.next_seq;
                self.next_seq = self.next_seq.wrapping_add(1);
                existing.lru_seq = seq;
                self.lru_order.insert(seq, blob_ref);
            }
            return;
        }

        let seq = self.alloc_seq();
        self.entries.insert(
            blob_ref,
            CacheEntryMeta {
                pinned,
                disk_bytes,
                lru_seq: seq,
            },
        );
        if pinned {
            self.pinned_blobs += 1;
            self.pinned_bytes = self.pinned_bytes.saturating_add(disk_bytes);
        } else {
            self.lru_order.insert(seq, blob_ref);
            self.evictable_blobs += 1;
            self.evictable_bytes = self.evictable_bytes.saturating_add(disk_bytes);
        }
    }

    fn record_recovered(&mut self, blob_ref: BlobRef, pinned: bool) {
        if self.entries.contains_key(&blob_ref) {
            return;
        }
        let disk_bytes = on_disk_blob_bytes(blob_ref.size);
        let seq = self.alloc_seq();
        self.entries.insert(
            blob_ref,
            CacheEntryMeta {
                pinned,
                disk_bytes,
                lru_seq: seq,
            },
        );
        if pinned {
            self.pinned_blobs += 1;
            self.pinned_bytes = self.pinned_bytes.saturating_add(disk_bytes);
        } else {
            self.lru_order.insert(seq, blob_ref);
            self.evictable_blobs += 1;
            self.evictable_bytes = self.evictable_bytes.saturating_add(disk_bytes);
        }
    }

    fn pinned_snapshot(&self, include: Option<BlobRef>, exclude: Option<BlobRef>) -> Vec<BlobRef> {
        let mut refs: Vec<BlobRef> = self
            .entries
            .iter()
            .filter_map(|(&blob_ref, meta)| {
                if meta.pinned && exclude != Some(blob_ref) {
                    Some(blob_ref)
                } else {
                    None
                }
            })
            .collect();
        if let Some(extra) = include
            && !refs.contains(&extra)
        {
            refs.push(extra);
        }
        refs.sort_by_key(BlobRef::encode);
        refs
    }

    fn touch(&mut self, blob_ref: &BlobRef) {
        self.cache_hits += 1;
        if let Some(meta) = self.entries.get_mut(blob_ref)
            && !meta.pinned
        {
            self.lru_order.remove(&meta.lru_seq);
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1);
            meta.lru_seq = seq;
            self.lru_order.insert(seq, *blob_ref);
        }
    }

    fn pin(&mut self, blob_ref: &BlobRef) -> bool {
        let Some(meta) = self.entries.get_mut(blob_ref) else {
            return false;
        };
        if meta.pinned {
            return true;
        }
        self.lru_order.remove(&meta.lru_seq);
        meta.pinned = true;
        self.evictable_blobs = self.evictable_blobs.saturating_sub(1);
        self.evictable_bytes = self.evictable_bytes.saturating_sub(meta.disk_bytes);
        self.pinned_blobs += 1;
        self.pinned_bytes = self.pinned_bytes.saturating_add(meta.disk_bytes);
        true
    }

    fn unpin(&mut self, blob_ref: &BlobRef) -> bool {
        let Some(meta) = self.entries.get_mut(blob_ref) else {
            return false;
        };
        if !meta.pinned {
            return true;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        meta.pinned = false;
        meta.lru_seq = seq;
        self.lru_order.insert(seq, *blob_ref);
        self.pinned_blobs = self.pinned_blobs.saturating_sub(1);
        self.pinned_bytes = self.pinned_bytes.saturating_sub(meta.disk_bytes);
        self.evictable_blobs += 1;
        self.evictable_bytes = self.evictable_bytes.saturating_add(meta.disk_bytes);
        true
    }

    fn restore_unpin(&mut self, blob_ref: &BlobRef, old_seq: u64) {
        let Some(meta) = self.entries.get_mut(blob_ref) else {
            return;
        };
        if !meta.pinned {
            return;
        }
        meta.pinned = false;
        meta.lru_seq = old_seq;
        self.lru_order.insert(old_seq, *blob_ref);
        self.pinned_blobs = self.pinned_blobs.saturating_sub(1);
        self.pinned_bytes = self.pinned_bytes.saturating_sub(meta.disk_bytes);
        self.evictable_blobs += 1;
        self.evictable_bytes = self.evictable_bytes.saturating_add(meta.disk_bytes);
    }

    fn pop_lru_victims(&mut self, target_reclaim_bytes: u64) -> Vec<(BlobRef, CacheEntryMeta)> {
        let mut victims = Vec::new();
        let mut planned = 0u64;
        while planned < target_reclaim_bytes {
            let Some((_seq, blob_ref)) = self.lru_order.pop_first() else {
                break;
            };
            if let Some(meta) = self.entries.remove(&blob_ref) {
                self.evictable_blobs = self.evictable_blobs.saturating_sub(1);
                self.evictable_bytes = self.evictable_bytes.saturating_sub(meta.disk_bytes);
                planned = planned.saturating_add(meta.disk_bytes);
                victims.push((blob_ref, meta));
            }
        }
        victims
    }

    fn restore_victims(&mut self, victims: &[(BlobRef, CacheEntryMeta)]) {
        for &(blob_ref, meta) in victims {
            if self.entries.contains_key(&blob_ref) {
                continue;
            }
            let restored = CacheEntryMeta {
                pinned: false,
                ..meta
            };
            self.entries.insert(blob_ref, restored);
            self.lru_order.insert(restored.lru_seq, blob_ref);
            self.evictable_blobs += 1;
            self.evictable_bytes = self.evictable_bytes.saturating_add(restored.disk_bytes);
        }
    }

    fn stats(&self) -> BlobCacheStats {
        BlobCacheStats {
            evictable_blobs: self.evictable_blobs,
            pinned_blobs: self.pinned_blobs,
            evictable_bytes: self.evictable_bytes,
            pinned_bytes: self.pinned_bytes,
            evicted_blobs_total: self.evicted_blobs_total,
            reclaimed_bytes_total: self.reclaimed_bytes_total,
            cache_hits: self.cache_hits,
            writes_shed_total: self.writes_shed_total,
            critical_writes_total: self.critical_writes_total,
            non_critical_writes_total: self.non_critical_writes_total,
        }
    }
}

fn encode_pinned_blobs(refs: &[BlobRef]) -> Vec<u8> {
    let mut sorted = refs.to_vec();
    sorted.sort_by_key(BlobRef::encode);
    let mut out = Vec::with_capacity(PINNED_MIN_LEN + sorted.len() * BlobRef::ENCODED_LEN);
    out.extend_from_slice(&PINNED_MAGIC);
    out.extend_from_slice(&PINNED_VERSION.to_le_bytes());
    out.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
    for blob_ref in &sorted {
        blob_ref.encode_into(&mut out);
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn decode_pinned_blobs(bytes: &[u8]) -> Result<HashSet<BlobRef>, String> {
    if bytes.len() < PINNED_MIN_LEN {
        return Err(format!(
            "{PINNED_FILE} truncated to {} bytes (minimum {PINNED_MIN_LEN})",
            bytes.len()
        ));
    }
    let body_end = bytes.len() - PINNED_TRAILER_LEN;
    let stored_crc = u32::from_le_bytes(bytes[body_end..].try_into().expect("4 bytes"));
    let actual_crc = crc32c(&bytes[..body_end]);
    if actual_crc != stored_crc {
        return Err(format!(
            "{PINNED_FILE} CRC-32C mismatch: expected {stored_crc:#010x}, computed {actual_crc:#010x}"
        ));
    }
    if bytes[0..4] != PINNED_MAGIC {
        return Err(format!("{PINNED_FILE} has invalid magic bytes"));
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
    if version != PINNED_VERSION {
        return Err(format!(
            "{PINNED_FILE} has format version {version}; this code reads version {PINNED_VERSION}"
        ));
    }
    let count = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
    let expected_len = count
        .checked_mul(BlobRef::ENCODED_LEN as u64)
        .and_then(|n| n.checked_add(PINNED_MIN_LEN as u64));
    if expected_len != Some(bytes.len() as u64) {
        return Err(format!(
            "{PINNED_FILE} length {} does not match count {count}",
            bytes.len()
        ));
    }
    let mut out = HashSet::with_capacity(usize::try_from(count).unwrap_or(0));
    let mut pos = PINNED_HEADER_LEN;
    while pos < body_end {
        let blob_ref = BlobRef::decode(&bytes[pos..pos + BlobRef::ENCODED_LEN])
            .map_err(|e| format!("{PINNED_FILE} contains invalid BlobRef: {e}"))?;
        out.insert(blob_ref);
        pos += BlobRef::ENCODED_LEN;
    }
    Ok(out)
}

fn read_pinned_file(root: &dyn Dir) -> Result<Option<Vec<u8>>, String> {
    let file = match root.open(PINNED_FILE) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot open {PINNED_FILE}: {err}")),
    };
    let len = file
        .len()
        .map_err(|err| format!("cannot stat {PINNED_FILE}: {err}"))?;
    let len_usize =
        usize::try_from(len).map_err(|_| format!("{PINNED_FILE} length {len} exceeds usize"))?;
    let mut bytes = vec![0u8; len_usize];
    if !bytes.is_empty() {
        let got = read_exact_at(file.as_ref(), 0, &mut bytes)
            .map_err(|err| format!("cannot read {PINNED_FILE}: {err}"))?;
        if got != len_usize {
            return Err(format!(
                "{PINNED_FILE} short read: got {got} of {len_usize} bytes"
            ));
        }
    }
    Ok(Some(bytes))
}

fn write_pinned_blobs(root: &dyn Dir, refs: &[BlobRef]) -> io::Result<()> {
    let bytes = encode_pinned_blobs(refs);
    match root.remove(PINNED_TMP) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut file = root.create(PINNED_TMP)?;
    if let Err(err) = file.write_at(0, &bytes).and_then(|()| file.sync()) {
        drop(file);
        let _ = root.remove(PINNED_TMP);
        return Err(err);
    }
    drop(file);
    if let Err(err) = root.rename(PINNED_TMP, PINNED_FILE) {
        let _ = root.remove(PINNED_TMP);
        return Err(err);
    }
    root.sync()
}

fn sweep_pinned_tmp(root: &dyn Dir) {
    match root.remove(PINNED_TMP) {
        Ok(()) => {
            let _ = root.sync();
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::Unsupported
            ) => {}
        Err(_) => {}
    }
}

fn recover_cache_state(
    root: &dyn Dir,
    pinned_refs: &HashSet<BlobRef>,
    fail_closed: bool,
) -> (LruCacheState, Vec<BlobRef>) {
    let mut state = LruCacheState::default();
    let mut live_pins = Vec::new();
    let Ok(subdirs) = root.list_subdirs() else {
        return (state, live_pins);
    };
    for dir_name in subdirs {
        let Some((ns, ks)) = parse_scope_dir_name(&dir_name) else {
            continue;
        };
        let Ok(Some(subdir)) = root.open_subdir(&dir_name) else {
            continue;
        };
        let Ok(mut entries) = subdir.list() else {
            continue;
        };
        entries.sort();
        for entry in entries {
            if !entry.ends_with(".blob") {
                continue;
            }
            let Ok(file) = subdir.open(&entry) else {
                continue;
            };
            let Ok(file_len) = file.len() else {
                continue;
            };
            if file_len < OFF_WAL_BLOB_HEADER_LEN as u64 {
                continue;
            }
            let mut header = [0u8; OFF_WAL_BLOB_HEADER_LEN];
            let Ok(got) = read_exact_at(file.as_ref(), 0, &mut header) else {
                continue;
            };
            if got != OFF_WAL_BLOB_HEADER_LEN {
                continue;
            }
            let Ok(blob_ref) = decode_blob_header(&header) else {
                continue;
            };
            if blob_ref.namespace_id != ns
                || blob_ref.key_scope != ks
                || ContentAddressedBlobStore::blob_file_name(&blob_ref.hash, blob_ref.key_gen)
                    != entry
                || file_len != on_disk_blob_bytes(blob_ref.size)
            {
                continue;
            }
            let in_pin_set = pinned_refs.contains(&blob_ref);
            if in_pin_set {
                live_pins.push(blob_ref);
            }
            state.record_recovered(blob_ref, fail_closed || in_pin_set);
        }
    }
    (state, live_pins)
}

/// Computes exact on-disk size in bytes of a committed off-WAL blob file
/// (`OFF_WAL_BLOB_HEADER_LEN + payload_size`).
#[inline]
pub const fn on_disk_blob_bytes(payload_size: u64) -> u64 {
    (OFF_WAL_BLOB_HEADER_LEN as u64).saturating_add(payload_size)
}

/// LRU-evictable cache wrapper around [`ContentAddressedBlobStore`].
///
/// Tracks unpinned cached blobs in least-recently-used order so
/// [`BlobCacheEvictor::evict_to_reclaim`] durably deletes the oldest cached
/// blob files from disk when storage crosses the `80%` warning watermark,
/// while pinned critical blobs are persisted in `pinned_blobs.bin` and never
/// evicted.
pub struct EvictableBlobCache {
    root: Arc<dyn Dir>,
    store: ContentAddressedBlobStore,
    /// Coordinates concurrent blob commits/registrations (shared read lock)
    /// against watermark eviction unlinks (exclusive write lock) so an
    /// in-flight eviction can never remove a content-addressed file being
    /// concurrently committed or pinned.
    evict_gate: RwLock<()>,
    pins_io_lock: Mutex<()>,
    pin_recovery_error: Option<String>,
    state: Mutex<LruCacheState>,
}

impl fmt::Debug for EvictableBlobCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvictableBlobCache")
            .field("max_blob_bytes", &self.store.max_blob_bytes())
            .field("pin_recovery_error", &self.pin_recovery_error)
            .field("stats", &self.stats())
            .finish()
    }
}

impl EvictableBlobCache {
    /// Opens an evictable off-WAL blob cache rooted at `root`.
    pub fn open(root: Arc<dyn Dir>) -> Self {
        Self::open_with_limit(root, crate::MAX_BLOB_BYTES)
    }

    /// Opens an evictable off-WAL blob cache rooted at `root` enforcing
    /// `max_blob_bytes` per blob.
    ///
    /// Sweeps any leftover `pinned_blobs.tmp`, recovers persisted pins from
    /// `pinned_blobs.bin` (failing closed with all recovered blobs pinned if
    /// unreadable, corrupt, or from another format version), scans scope
    /// subdirectories reading only 88-byte `ZROB` headers to rebuild LRU state,
    /// and prunes stale entries from `pinned_blobs.bin`.
    pub fn open_with_limit(root: Arc<dyn Dir>, max_blob_bytes: u64) -> Self {
        let store = ContentAddressedBlobStore::open_with_limit(Arc::clone(&root), max_blob_bytes);
        sweep_pinned_tmp(root.as_ref());

        let (pinned_refs, pin_recovery_error) = match read_pinned_file(root.as_ref()) {
            Ok(None) => (HashSet::new(), None),
            Ok(Some(bytes)) => match decode_pinned_blobs(&bytes) {
                Ok(refs) => (refs, None),
                Err(reason) => (HashSet::new(), Some(reason)),
            },
            Err(reason) => (HashSet::new(), Some(reason)),
        };

        let (state, live_pins) =
            recover_cache_state(root.as_ref(), &pinned_refs, pin_recovery_error.is_some());
        if pin_recovery_error.is_none() && live_pins.len() < pinned_refs.len() {
            let _ = write_pinned_blobs(root.as_ref(), &live_pins);
        }

        Self {
            root,
            store,
            evict_gate: RwLock::new(()),
            pins_io_lock: Mutex::new(()),
            pin_recovery_error,
            state: Mutex::new(state),
        }
    }

    fn put_stream_with_pin(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        reader: &mut dyn io::Read,
        pinned: bool,
    ) -> Result<BlobRef, OffWalBlobError> {
        let staged = self
            .store
            .stage_stream(namespace_id, key_scope, key_gen, reader)?;
        let _io = self.evict_gate.read().unwrap_or_else(|e| e.into_inner());
        let blob_ref = self.store.commit_staged(staged)?;
        if pinned {
            let _pins_io = self.pins_io_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(reason) = &self.pin_recovery_error {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_write(blob_ref, true);
                return Err(OffWalBlobError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    reason.clone(),
                )));
            }
            let (already_pinned, snapshot) = {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let already = guard.entries.get(&blob_ref).is_some_and(|meta| meta.pinned);
                let snap = if already {
                    Vec::new()
                } else {
                    guard.pinned_snapshot(Some(blob_ref), None)
                };
                (already, snap)
            };
            if !already_pinned {
                write_pinned_blobs(self.root.as_ref(), &snapshot)?;
            }
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_write(blob_ref, true);
        } else {
            let effective_pinned = self.pin_recovery_error.is_some();
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_write(blob_ref, effective_pinned);
        }
        Ok(blob_ref)
    }

    /// Persists an evictable cached blob under `(namespace_id, key_scope, key_gen)`.
    pub fn put_cached(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        bytes: &[u8],
    ) -> Result<BlobRef, OffWalBlobError> {
        let mut cursor = io::Cursor::new(bytes);
        self.put_stream_with_pin(namespace_id, key_scope, key_gen, &mut cursor, false)
    }

    /// Persists a pinned (non-evictable critical) blob under
    /// `(namespace_id, key_scope, key_gen)`.
    pub fn put_pinned(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        bytes: &[u8],
    ) -> Result<BlobRef, OffWalBlobError> {
        let mut cursor = io::Cursor::new(bytes);
        self.put_stream_with_pin(namespace_id, key_scope, key_gen, &mut cursor, true)
    }

    /// Registers an already-committed on-disk [`BlobRef`] (for instance after
    /// crash recovery) as either pinned or evictable. Returns `Ok(false)` if
    /// the blob file is not present on disk.
    pub fn register_existing(
        &self,
        blob_ref: BlobRef,
        pinned: bool,
    ) -> Result<bool, OffWalBlobError> {
        let _io = self.evict_gate.read().unwrap_or_else(|e| e.into_inner());
        if !self.store.contains(&blob_ref)? {
            return Ok(false);
        }
        if pinned {
            let _pins_io = self.pins_io_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(reason) = &self.pin_recovery_error {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_write(blob_ref, true);
                return Err(OffWalBlobError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    reason.clone(),
                )));
            }
            let (already_pinned, snapshot) = {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let already = guard.entries.get(&blob_ref).is_some_and(|meta| meta.pinned);
                let snap = if already {
                    Vec::new()
                } else {
                    guard.pinned_snapshot(Some(blob_ref), None)
                };
                (already, snap)
            };
            if !already_pinned {
                write_pinned_blobs(self.root.as_ref(), &snapshot)?;
            }
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_write(blob_ref, true);
        } else {
            let effective_pinned = self.pin_recovery_error.is_some();
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_write(blob_ref, effective_pinned);
        }
        Ok(true)
    }

    /// Pins an existing cached blob so watermark eviction will not remove it,
    /// persisting the updated pin set to `pinned_blobs.bin`. Returns `false`
    /// if `blob_ref` is not tracked in this cache or persistence fails.
    pub fn pin(&self, blob_ref: &BlobRef) -> bool {
        let _io = self.evict_gate.read().unwrap_or_else(|e| e.into_inner());
        let _pins_io = self.pins_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (old_seq, snapshot) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(&meta) = guard.entries.get(blob_ref) else {
                return false;
            };
            if meta.pinned {
                return true;
            }
            if self.pin_recovery_error.is_some() {
                return false;
            }
            let old_seq = meta.lru_seq;
            guard.pin(blob_ref);
            let snapshot = guard.pinned_snapshot(None, None);
            (old_seq, snapshot)
        };
        if write_pinned_blobs(self.root.as_ref(), &snapshot).is_err() {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore_unpin(blob_ref, old_seq);
            return false;
        }
        true
    }

    /// Unpins a tracked blob, persisting the updated pin set before making it
    /// eligible for LRU watermark eviction. Returns `false` if `blob_ref` is not
    /// tracked, pin recovery failed closed, or persistence fails.
    pub fn unpin(&self, blob_ref: &BlobRef) -> bool {
        let _io = self.evict_gate.read().unwrap_or_else(|e| e.into_inner());
        let _pins_io = self.pins_io_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.pin_recovery_error.is_some() {
            return false;
        }
        let snapshot = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(&meta) = guard.entries.get(blob_ref) else {
                return false;
            };
            if !meta.pinned {
                return true;
            }
            guard.pinned_snapshot(None, Some(*blob_ref))
        };
        if write_pinned_blobs(self.root.as_ref(), &snapshot).is_err() {
            return false;
        }
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unpin(blob_ref)
    }

    /// Returns `true` if `blob_ref` is currently tracked as pinned.
    pub fn is_pinned(&self, blob_ref: &BlobRef) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(blob_ref)
            .is_some_and(|meta| meta.pinned)
    }

    /// Returns a point-in-time snapshot of cache occupancy and eviction stats.
    pub fn stats(&self) -> BlobCacheStats {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).stats()
    }

    /// Read-only access to the underlying off-WAL blob store.
    #[inline]
    pub fn store(&self) -> OffWalBlobReader<'_> {
        OffWalBlobReader::new(&self.store)
    }

    fn note_write_shed(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .writes_shed_total += 1;
    }
}

impl OffWalBlobSink for EvictableBlobCache {
    fn put_stream(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        reader: &mut dyn io::Read,
    ) -> Result<BlobRef, OffWalBlobError> {
        self.put_stream_with_pin(namespace_id, key_scope, key_gen, reader, false)
    }
}

impl OffWalBlobSource for EvictableBlobCache {
    fn get_verified(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, OffWalBlobError> {
        let payload = self.store.get_verified(blob_ref)?;
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .touch(blob_ref);
        Ok(payload)
    }

    fn read_verified_into(
        &self,
        blob_ref: &BlobRef,
        writer: &mut dyn io::Write,
    ) -> Result<u64, OffWalBlobError> {
        let n = self.store.read_verified_into(blob_ref, writer)?;
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .touch(blob_ref);
        Ok(n)
    }

    fn contains(&self, blob_ref: &BlobRef) -> Result<bool, OffWalBlobError> {
        self.store.contains(blob_ref)
    }
}

impl BlobCacheEvictor for EvictableBlobCache {
    fn evict_to_reclaim(&self, target_reclaim_bytes: u64) -> io::Result<BlobEvictionReport> {
        if let Some(reason) = &self.pin_recovery_error {
            return Err(io::Error::new(io::ErrorKind::InvalidData, reason.clone()));
        }
        if target_reclaim_bytes == 0 {
            return Ok(BlobEvictionReport {
                evicted_blobs: 0,
                reclaimed_bytes: 0,
                remaining_evictable_bytes: self.evictable_bytes(),
            });
        }

        let _io = self.evict_gate.write().unwrap_or_else(|e| e.into_inner());
        let (victims, remaining_if_empty) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let victims = guard.pop_lru_victims(target_reclaim_bytes);
            let remaining = guard.evictable_bytes;
            (victims, remaining)
        };

        if victims.is_empty() {
            return Ok(BlobEvictionReport {
                evicted_blobs: 0,
                reclaimed_bytes: 0,
                remaining_evictable_bytes: remaining_if_empty,
            });
        }

        let mut evicted_blobs = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut touched_subdirs: HashMap<String, Arc<dyn Dir>> = HashMap::new();

        for (idx, &(blob_ref, meta)) in victims.iter().enumerate() {
            let scope_name = ContentAddressedBlobStore::scope_dir_name(
                blob_ref.namespace_id,
                blob_ref.key_scope,
            );
            let subdir = if let Some(dir) = touched_subdirs.get(&scope_name) {
                Some(Arc::clone(dir))
            } else {
                match self.root.open_subdir(&scope_name) {
                    Ok(Some(dir)) => {
                        touched_subdirs.insert(scope_name.clone(), Arc::clone(&dir));
                        Some(dir)
                    }
                    Ok(None) => None,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                    Err(err) => {
                        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        guard.evicted_blobs_total += evicted_blobs;
                        guard.reclaimed_bytes_total =
                            guard.reclaimed_bytes_total.saturating_add(reclaimed_bytes);
                        guard.restore_victims(&victims[idx..]);
                        return Err(err);
                    }
                }
            };

            if let Some(dir) = subdir {
                let file_name =
                    ContentAddressedBlobStore::blob_file_name(&blob_ref.hash, blob_ref.key_gen);
                match dir.remove(&file_name) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        guard.evicted_blobs_total += evicted_blobs;
                        guard.reclaimed_bytes_total =
                            guard.reclaimed_bytes_total.saturating_add(reclaimed_bytes);
                        guard.restore_victims(&victims[idx..]);
                        return Err(err);
                    }
                }
            }

            evicted_blobs += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(meta.disk_bytes);
        }

        // Sync every scope directory we removed files from so evictions survive
        // a sudden crash or power loss.
        let sync_result = touched_subdirs.values().try_for_each(|dir| dir.sync());

        let remaining_evictable_bytes = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.evicted_blobs_total += evicted_blobs;
            guard.reclaimed_bytes_total =
                guard.reclaimed_bytes_total.saturating_add(reclaimed_bytes);
            guard.evictable_bytes
        };

        sync_result?;

        Ok(BlobEvictionReport {
            evicted_blobs,
            reclaimed_bytes,
            remaining_evictable_bytes,
        })
    }

    fn evictable_bytes(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evictable_bytes
    }
}

/// Watermark policy governing [`WatermarkedBlobStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobWatermarkPolicy {
    /// Utilization percentage (`1..=99`, default `80`) at which cached blob
    /// eviction is triggered prior to admitting writes.
    pub warn_pct: u8,
    /// Utilization percentage (`warn_pct + 1..=100`, default `90`) at which
    /// non-critical blob writes are shed while critical pinned writes remain
    /// admitted.
    pub shed_pct: u8,
    /// Target utilization percentage (`< warn_pct`, default `70`) that eviction
    /// attempts to reclaim down to once `warn_pct` is reached.
    pub evict_target_pct: u8,
    /// Total monitored storage capacity in bytes.
    pub total_bytes: u64,
}

impl BlobWatermarkPolicy {
    /// Creates a policy for `total_bytes` using the default `80%` warn, `90%`
    /// shed, and `70%` post-eviction target thresholds.
    pub const fn new(total_bytes: u64) -> Self {
        Self {
            warn_pct: DEFAULT_BLOB_WARN_PCT,
            shed_pct: DEFAULT_BLOB_SHED_PCT,
            evict_target_pct: DEFAULT_BLOB_EVICT_TARGET_PCT,
            total_bytes,
        }
    }

    /// Validates that `total_bytes > 0`, `0 < warn_pct < shed_pct <= 100`, and
    /// `evict_target_pct < warn_pct`.
    pub const fn validate(&self) -> Result<(), &'static str> {
        if self.total_bytes == 0 {
            return Err("blob watermark total_bytes must be greater than zero");
        }
        if self.warn_pct == 0 || self.shed_pct > 100 || self.warn_pct >= self.shed_pct {
            return Err("blob watermark thresholds must satisfy 0 < warn_pct < shed_pct <= 100");
        }
        if self.evict_target_pct >= self.warn_pct {
            return Err("blob watermark evict_target_pct must be strictly below warn_pct");
        }
        Ok(())
    }

    /// Target occupancy in bytes that warning-triggered eviction aims to reach.
    pub const fn evict_target_bytes(&self) -> u64 {
        ((self.total_bytes as u128 * self.evict_target_pct as u128) / 100) as u64
    }
}

/// Typed error returned by [`WatermarkedBlobStore`].
#[derive(Debug)]
pub enum BlobWatermarkError {
    /// Non-critical blob write shed at or above [`BlobWatermarkPolicy::shed_pct`].
    Shed {
        /// Observed storage usage in bytes before the rejected write.
        used_bytes: u64,
        /// Configured total capacity in bytes.
        total_bytes: u64,
        /// Observed or projected utilization percentage (`0..=100`).
        usage_pct: u8,
        /// Configured shedding watermark percentage.
        shed_pct: u8,
        /// Pending blob size (including header) that was shed.
        pending_bytes: u64,
    },
    /// Underlying off-WAL content-addressed blob store error.
    OffWal(OffWalBlobError),
    /// Filesystem or simulated disk I/O error during eviction.
    Io(io::Error),
}

impl fmt::Display for BlobWatermarkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shed {
                used_bytes,
                total_bytes,
                usage_pct,
                shed_pct,
                pending_bytes,
            } => write!(
                f,
                "non-critical blob write of {pending_bytes} bytes shed at {usage_pct}% storage \
                 watermark ({used_bytes}/{total_bytes} bytes used, shed threshold {shed_pct}%)"
            ),
            Self::OffWal(err) => fmt::Display::fmt(err, f),
            Self::Io(err) => write!(f, "blob watermark eviction I/O error: {err}"),
        }
    }
}

impl std::error::Error for BlobWatermarkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Shed { .. } => None,
            Self::OffWal(err) => Some(err),
            Self::Io(err) => Some(err),
        }
    }
}

impl From<OffWalBlobError> for BlobWatermarkError {
    fn from(err: OffWalBlobError) -> Self {
        Self::OffWal(err)
    }
}

impl From<io::Error> for BlobWatermarkError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Watermark-enforcing off-WAL blob store combining [`EvictableBlobCache`] and
/// [`BlobWatermarkPolicy`].
///
/// * Below `warn_pct` (`< 80%`): admits cached and critical blobs without eviction.
/// * Between `warn_pct` and `shed_pct` (`80%..90%`): evicts LRU cached blobs to
///   reclaim space down toward `evict_target_pct` while continuing to admit writes.
/// * At or above `shed_pct` (`>= 90%`): sheds non-critical cached blob writes
///   with [`BlobWatermarkError::Shed`] while keeping critical pinned blob writes
///   alive in the reserved headroom.
#[derive(Debug)]
pub struct WatermarkedBlobStore {
    cache: Arc<EvictableBlobCache>,
    policy: BlobWatermarkPolicy,
}

impl WatermarkedBlobStore {
    /// Creates a watermark-enforcing blob store after validating `policy`.
    pub fn new(
        cache: Arc<EvictableBlobCache>,
        policy: BlobWatermarkPolicy,
    ) -> Result<Self, &'static str> {
        policy.validate()?;
        Ok(Self { cache, policy })
    }

    /// Returns the configured [`BlobWatermarkPolicy`].
    #[inline]
    pub const fn policy(&self) -> BlobWatermarkPolicy {
        self.policy
    }

    /// Returns the underlying [`EvictableBlobCache`].
    #[inline]
    pub fn cache(&self) -> &Arc<EvictableBlobCache> {
        &self.cache
    }

    /// Returns cumulative cache and shedding counters.
    pub fn stats(&self) -> BlobCacheStats {
        self.cache.stats()
    }

    /// Attempts a non-critical cached blob write given `current_used_bytes`.
    ///
    /// * At or above `shed_pct`: sheds immediately with [`BlobWatermarkError::Shed`].
    /// * At `warn_pct..shed_pct`: evicts LRU cached blobs before storing.
    /// * Below `warn_pct`: stores directly.
    pub fn put_non_critical(
        &self,
        current_used_bytes: u64,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        bytes: &[u8],
    ) -> Result<(BlobRef, BlobEvictionReport), BlobWatermarkError> {
        let pending = on_disk_blob_bytes(bytes.len() as u64);
        let projected = current_used_bytes.saturating_add(pending);
        let current_pct = blob_usage_pct(current_used_bytes, self.policy.total_bytes);
        let projected_pct = blob_usage_pct(projected, self.policy.total_bytes);

        if current_pct >= self.policy.shed_pct || projected_pct >= self.policy.shed_pct {
            self.cache.note_write_shed();
            return Err(BlobWatermarkError::Shed {
                used_bytes: current_used_bytes,
                total_bytes: self.policy.total_bytes,
                usage_pct: projected_pct.max(current_pct),
                shed_pct: self.policy.shed_pct,
                pending_bytes: pending,
            });
        }

        let eviction =
            if current_pct >= self.policy.warn_pct || projected_pct >= self.policy.warn_pct {
                let reclaim_needed = projected.saturating_sub(self.policy.evict_target_bytes());
                self.cache.evict_to_reclaim(reclaim_needed)?
            } else {
                BlobEvictionReport {
                    evicted_blobs: 0,
                    reclaimed_bytes: 0,
                    remaining_evictable_bytes: self.cache.evictable_bytes(),
                }
            };

        let blob_ref = self
            .cache
            .put_cached(namespace_id, key_scope, key_gen, bytes)?;
        Ok((blob_ref, eviction))
    }

    /// Performs a critical pinned blob write given `current_used_bytes`.
    ///
    /// Critical writes are never shed by the `90%` watermark; if usage is at or
    /// above `warn_pct` and evictable cached blobs exist, they are evicted
    /// first to preserve headroom.
    pub fn put_critical(
        &self,
        current_used_bytes: u64,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        bytes: &[u8],
    ) -> Result<(BlobRef, BlobEvictionReport), BlobWatermarkError> {
        let pending = on_disk_blob_bytes(bytes.len() as u64);
        let projected = current_used_bytes.saturating_add(pending);
        let projected_pct = blob_usage_pct(projected, self.policy.total_bytes);

        let eviction = if projected_pct >= self.policy.warn_pct && self.cache.evictable_bytes() > 0
        {
            let reclaim_needed = projected.saturating_sub(self.policy.evict_target_bytes());
            self.cache.evict_to_reclaim(reclaim_needed)?
        } else {
            BlobEvictionReport {
                evicted_blobs: 0,
                reclaimed_bytes: 0,
                remaining_evictable_bytes: self.cache.evictable_bytes(),
            }
        };

        let blob_ref = self
            .cache
            .put_pinned(namespace_id, key_scope, key_gen, bytes)?;
        Ok((blob_ref, eviction))
    }

    /// Verified read delegating to the underlying [`EvictableBlobCache`].
    pub fn get_verified(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, OffWalBlobError> {
        self.cache.get_verified(blob_ref)
    }

    /// Streaming verified read delegating to the underlying [`EvictableBlobCache`].
    pub fn read_verified_into(
        &self,
        blob_ref: &BlobRef,
        writer: &mut dyn io::Write,
    ) -> Result<u64, OffWalBlobError> {
        self.cache.read_verified_into(blob_ref, writer)
    }

    /// Returns `true` if `blob_ref` is present on disk.
    pub fn contains(&self, blob_ref: &BlobRef) -> Result<bool, OffWalBlobError> {
        self.cache.contains(blob_ref)
    }
}

impl BlobCacheEvictor for WatermarkedBlobStore {
    fn evict_to_reclaim(&self, target_reclaim_bytes: u64) -> io::Result<BlobEvictionReport> {
        self.cache.evict_to_reclaim(target_reclaim_bytes)
    }

    fn evictable_bytes(&self) -> u64 {
        self.cache.evictable_bytes()
    }
}

#[inline]
const fn blob_usage_pct(used_bytes: u64, total_bytes: u64) -> u8 {
    if total_bytes == 0 {
        return 100;
    }
    let pct = (used_bytes as u128).saturating_mul(100) / (total_bytes as u128);
    if pct > 100 { 100 } else { pct as u8 }
}

#[cfg(test)]
mod tests {
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::*;
    use zr_io::{DirLock, File, Pending, SimClock, SimDisk};

    struct HookedDir {
        inner: Arc<dyn Dir>,
        on_blob_remove: Arc<dyn Fn() + Send + Sync>,
    }

    impl Dir for HookedDir {
        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }

        fn list_subdirs(&self) -> io::Result<Vec<String>> {
            self.inner.list_subdirs()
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
            if name.ends_with(".blob") {
                (self.on_blob_remove)();
            }
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn sync(&self) -> io::Result<()> {
            self.inner.sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            let child = self.inner.subdir(name)?;
            Ok(Arc::new(Self {
                inner: child,
                on_blob_remove: Arc::clone(&self.on_blob_remove),
            }))
        }

        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            Ok(self.inner.open_subdir(name)?.map(|child| {
                Arc::new(Self {
                    inner: child,
                    on_blob_remove: Arc::clone(&self.on_blob_remove),
                }) as Arc<dyn Dir>
            }))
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
    fn evictable_cache_evicts_lru_unpinned_and_preserves_pinned_blobs() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(77, clock);
        let cache = EvictableBlobCache::open(disk.dir("blobs"));
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(2);

        let pinned = cache.put_pinned(ns, ks, 1, &[0xaa; 4096]).unwrap();
        let c1 = cache.put_cached(ns, ks, 1, &[0x11; 4096]).unwrap();
        let c2 = cache.put_cached(ns, ks, 1, &[0x22; 4096]).unwrap();
        let c3 = cache.put_cached(ns, ks, 1, &[0x33; 4096]).unwrap();

        // Touch c1 so c2 becomes the least-recently-used evictable blob.
        assert_eq!(cache.get_verified(&c1).unwrap(), vec![0x11; 4096]);
        let used_before = disk.used();

        let one_blob = on_disk_blob_bytes(4096);
        let report = cache.evict_to_reclaim(one_blob).unwrap();
        assert_eq!(report.evicted_blobs, 1);
        assert_eq!(report.reclaimed_bytes, one_blob);
        assert_eq!(disk.used(), used_before - one_blob);

        // c2 (LRU) is gone; c1 (recently read), c3, and pinned survive intact.
        assert!(!cache.contains(&c2).unwrap());
        assert!(cache.contains(&c1).unwrap());
        assert!(cache.contains(&c3).unwrap());
        assert!(cache.contains(&pinned).unwrap());
        assert_eq!(cache.get_verified(&pinned).unwrap(), vec![0xaa; 4096]);

        // Requesting huge eviction removes remaining cached blobs but never pinned.
        let report2 = cache.evict_to_reclaim(u64::MAX).unwrap();
        assert_eq!(report2.evicted_blobs, 2);
        assert_eq!(report2.remaining_evictable_bytes, 0);
        assert!(cache.contains(&pinned).unwrap());
        assert_eq!(cache.stats().pinned_blobs, 1);
        assert_eq!(cache.stats().evictable_blobs, 0);
    }

    #[test]
    fn watermarked_blob_store_evicts_at_warn_and_sheds_non_critical_at_90() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(78, clock);
        let total = 100_000u64;
        disk.set_room(Some(total));
        let cache = Arc::new(EvictableBlobCache::open(disk.dir("blobs")));
        let store =
            WatermarkedBlobStore::new(Arc::clone(&cache), BlobWatermarkPolicy::new(total)).unwrap();
        let ns = NamespaceId::new(10);
        let ks = KeyScopeId::new(20);

        // Fill cached blobs up to ~75%.
        for i in 0..7u8 {
            let payload = vec![i + 1; 10_000];
            let (_, ev) = store
                .put_non_critical(disk.used(), ns, ks, 1, &payload)
                .unwrap();
            assert_eq!(ev.evicted_blobs, 0);
        }
        assert!(disk.used() < 80_000);

        // Next write crosses 80% -> triggers LRU eviction while admitting write.
        let (warn_ref, ev) = store
            .put_non_critical(disk.used(), ns, ks, 1, &[0x55; 10_000])
            .unwrap();
        assert!(ev.evicted_blobs >= 1);
        assert!(ev.reclaimed_bytes >= on_disk_blob_bytes(10_000));
        assert!(store.contains(&warn_ref).unwrap());

        // At >= 90%, non-critical sheds cleanly while critical stays admitted.
        let err = store
            .put_non_critical(90_000, ns, ks, 1, &[0x66; 2048])
            .expect_err("non-critical sheds at 90%");
        assert!(matches!(err, BlobWatermarkError::Shed { shed_pct: 90, .. }));

        let (crit_ref, _) = store
            .put_critical(90_000, ns, ks, 1, &[0x77; 2048])
            .expect("critical write stays alive at >= 90%");
        assert_eq!(store.get_verified(&crit_ref).unwrap(), vec![0x77; 2048]);
    }

    #[test]
    fn restore_victims_skips_reinserted_or_pinned_entries_without_corrupting_counters() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(2);
        let b1 = BlobRef::new([0x11; 32], 100, ns, ks, 1);
        let b2 = BlobRef::new([0x22; 32], 200, ns, ks, 1);
        let b3 = BlobRef::new([0x33; 32], 300, ns, ks, 1);

        let mut state = LruCacheState::default();
        state.record_write(b1, false);
        state.record_write(b2, false);
        state.record_write(b3, false);

        let victims = state.pop_lru_victims(u64::MAX);
        assert_eq!(victims.len(), 3);
        assert_eq!(state.evictable_blobs, 0);
        assert_eq!(state.evictable_bytes, 0);

        // Concurrently re-insert b1 as pinned and b2 as cached before restore.
        state.record_write(b1, true);
        state.record_write(b2, false);
        let b2_new_seq = state.entries[&b2].lru_seq;

        state.restore_victims(&victims);

        // b1 remains pinned, b2 keeps its newer cached meta, only b3 was restored.
        assert!(state.entries[&b1].pinned);
        assert!(!state.entries[&b2].pinned);
        assert_eq!(state.entries[&b2].lru_seq, b2_new_seq);
        assert!(!state.entries[&b3].pinned);
        assert_eq!(state.entries.len(), 3);
        assert_eq!(state.lru_order.len(), 2);
        assert_eq!(state.pinned_blobs, 1);
        assert_eq!(state.pinned_bytes, on_disk_blob_bytes(100));
        assert_eq!(state.evictable_blobs, 2);
        assert_eq!(
            state.evictable_bytes,
            on_disk_blob_bytes(200) + on_disk_blob_bytes(300)
        );
    }

    #[test]
    fn concurrent_eviction_never_deletes_concurrently_pinned_blob() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(79, clock);
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let fired = Arc::new(AtomicBool::new(false));

        let hook_started = Arc::clone(&started);
        let hook_fired = Arc::clone(&fired);
        let root: Arc<dyn Dir> = Arc::new(HookedDir {
            inner: disk.dir("blobs"),
            on_blob_remove: Arc::new(move || {
                if !hook_fired.swap(true, Ordering::SeqCst) {
                    let (lock, cvar) = &*hook_started;
                    *lock.lock().unwrap() = true;
                    cvar.notify_all();
                    // Hold inside remove briefly so a racing put_pinned without
                    // eviction coordination would deduplicate and lose its file.
                    std::thread::sleep(Duration::from_millis(25));
                }
            }),
        });

        let cache = Arc::new(EvictableBlobCache::open(root));
        let ns = NamespaceId::new(3);
        let ks = KeyScopeId::new(4);
        let payload = vec![0x42; 4096];

        let cached_ref = cache.put_cached(ns, ks, 1, &payload).unwrap();
        assert!(!cache.is_pinned(&cached_ref));

        let evict_cache = Arc::clone(&cache);
        let evictor = std::thread::spawn(move || evict_cache.evict_to_reclaim(u64::MAX).unwrap());

        let (lock, cvar) = &*started;
        let mut ready = lock.lock().unwrap();
        while !*ready {
            ready = cvar.wait(ready).unwrap();
        }
        drop(ready);

        let pinned_ref = cache.put_pinned(ns, ks, 1, &payload).unwrap();
        assert_eq!(pinned_ref, cached_ref);

        let report = evictor.join().unwrap();
        assert_eq!(report.evicted_blobs, 1);

        // The concurrently pinned blob must remain intact and verified on disk.
        assert!(cache.is_pinned(&pinned_ref));
        assert!(cache.contains(&pinned_ref).unwrap());
        assert_eq!(cache.get_verified(&pinned_ref).unwrap(), payload);
        assert_eq!(cache.stats().pinned_blobs, 1);
        assert_eq!(cache.stats().evictable_blobs, 0);
    }

    #[test]
    fn stalled_put_stream_does_not_block_eviction_or_concurrent_puts() {
        struct GatedReader {
            data: Vec<u8>,
            sent: usize,
            started: Arc<(Mutex<bool>, Condvar)>,
            release: Arc<(Mutex<bool>, Condvar)>,
        }

        impl io::Read for GatedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.sent == 0 {
                    let (lock, cvar) = &*self.started;
                    *lock.lock().unwrap() = true;
                    cvar.notify_all();

                    let (rlock, rcvar) = &*self.release;
                    let mut go = rlock.lock().unwrap();
                    while !*go {
                        go = rcvar.wait(go).unwrap();
                    }
                }
                let rem = &self.data[self.sent..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.sent += n;
                Ok(n)
            }
        }

        let clock = SimClock::new(0);
        let disk = SimDisk::new(4880, clock);
        let cache = Arc::new(EvictableBlobCache::open(disk.dir("blobs")));
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(2);

        let old_cached = cache.put_cached(ns, ks, 1, &[0x10; 2048]).unwrap();
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));

        let put_cache = Arc::clone(&cache);
        let r_started = Arc::clone(&started);
        let r_release = Arc::clone(&release);
        let stalled_thread = std::thread::spawn(move || {
            let mut reader = GatedReader {
                data: vec![0x99; 4096],
                sent: 0,
                started: r_started,
                release: r_release,
            };
            put_cache.put_stream(ns, ks, 1, &mut reader).unwrap()
        });

        let (lock, cvar) = &*started;
        let mut is_started = lock.lock().unwrap();
        while !*is_started {
            is_started = cvar.wait(is_started).unwrap();
        }
        drop(is_started);

        // Eviction and concurrent puts must complete while put_stream is stalled reading.
        let report = cache.evict_to_reclaim(u64::MAX).unwrap();
        assert_eq!(report.evicted_blobs, 1);
        assert!(!cache.contains(&old_cached).unwrap());

        let concurrent = cache.put_cached(ns, ks, 1, &[0x55; 1024]).unwrap();
        assert!(cache.contains(&concurrent).unwrap());

        // Release the stalled reader and confirm it commits cleanly.
        {
            let (rlock, rcvar) = &*release;
            *rlock.lock().unwrap() = true;
            rcvar.notify_all();
        }
        let stalled_ref = stalled_thread.join().unwrap();
        assert!(cache.store().contains(&stalled_ref).unwrap());
    }

    #[test]
    fn restarted_cache_rebuilds_lru_and_preserves_pins_and_unpins() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(4881, clock);
        let ns = NamespaceId::new(7);
        let ks = KeyScopeId::new(8);

        let (pinned_keep, unpinned_after, cached_ref) = {
            let cache = EvictableBlobCache::open(disk.dir("blobs"));
            let p1 = cache.put_pinned(ns, ks, 1, b"pinned-keep").unwrap();
            let p2 = cache
                .put_pinned(ns, ks, 1, b"pinned-then-unpinned")
                .unwrap();
            let c1 = cache.put_cached(ns, ks, 1, b"cached-only").unwrap();
            assert!(cache.unpin(&p2));
            (p1, p2, c1)
        };

        let reopened = EvictableBlobCache::open(disk.dir("blobs"));
        assert_eq!(reopened.stats().critical_writes_total, 0);
        assert_eq!(reopened.stats().non_critical_writes_total, 0);
        assert!(reopened.is_pinned(&pinned_keep));
        assert!(!reopened.is_pinned(&unpinned_after));
        assert!(!reopened.is_pinned(&cached_ref));
        assert_eq!(reopened.stats().pinned_blobs, 1);
        assert_eq!(reopened.stats().evictable_blobs, 2);

        let rep = reopened.evict_to_reclaim(u64::MAX).unwrap();
        assert_eq!(rep.evicted_blobs, 2);
        assert!(reopened.contains(&pinned_keep).unwrap());
        assert!(!reopened.contains(&unpinned_after).unwrap());
        assert!(!reopened.contains(&cached_ref).unwrap());
    }

    #[test]
    fn corrupt_or_later_version_pinned_blobs_file_fails_closed() {
        let ns = NamespaceId::new(9);
        let ks = KeyScopeId::new(10);

        for mode in ["corrupt-crc", "version-2"] {
            let clock = SimClock::new(0);
            let disk = SimDisk::new(4882, clock);
            let root = disk.dir("blobs");
            let c1 = {
                let cache = EvictableBlobCache::open(Arc::clone(&root));
                let _p = cache.put_pinned(ns, ks, 1, b"pin-a").unwrap();
                cache.put_cached(ns, ks, 1, b"cache-b").unwrap()
            };

            let mut bytes = encode_pinned_blobs(&[]);
            if mode == "corrupt-crc" {
                bytes[0] ^= 0xff;
            } else {
                bytes[4..8].copy_from_slice(&2u32.to_le_bytes());
                let body_end = bytes.len() - PINNED_TRAILER_LEN;
                let crc = crc32c(&bytes[..body_end]);
                bytes[body_end..].copy_from_slice(&crc.to_le_bytes());
            }
            let _ = root.remove(PINNED_FILE);
            let mut f = root.create(PINNED_FILE).unwrap();
            f.write_at(0, &bytes).unwrap();
            f.sync().unwrap();
            drop(f);
            root.sync().unwrap();

            let reopened = EvictableBlobCache::open(Arc::clone(&root));
            assert_eq!(reopened.evictable_bytes(), 0, "mode={mode}");
            assert!(reopened.is_pinned(&c1), "mode={mode}");
            let err = reopened.evict_to_reclaim(1).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "mode={mode}");
            if mode == "version-2" {
                assert!(
                    err.to_string().contains(
                        "pinned_blobs.bin has format version 2; this code reads version 1"
                    ),
                    "err={err}"
                );
            }
            assert!(reopened.contains(&c1).unwrap());
        }
    }
}
