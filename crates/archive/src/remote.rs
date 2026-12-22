//! Optional second-copy backend abstraction (such as an object store), an
//! in-memory implementation for deterministic tests, and a directory-backed
//! write-once implementation over [`zr_io::Dir`].

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::{Lsn, PartitionId};
use zr_io::{Dir, ReadOnlyDir, StdDir, StdOptions};

use crate::error::ArchiveError;
use crate::format::{
    Digest, MANIFEST_FILE, MAX_MANIFEST_BYTES, Manifest, decode_manifest, hex_digest,
    read_exact_len_file, read_whole_bounded,
};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Content- and position-addressed key naming one immutable segment in a
/// [`SecondCopy`] store.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecondCopyKey {
    /// Partition identifier.
    pub partition: PartitionId,
    /// First record [`Lsn`] in the segment.
    pub first_lsn: Lsn,
    /// SHA-256 digest of the closed segment.
    pub digest: Digest,
}

impl SecondCopyKey {
    /// Returns the canonical per-partition directory prefix: `p{partition:06}`.
    pub fn partition_dir_name(partition: PartitionId) -> String {
        format!("p{partition:06}")
    }

    /// Returns the canonical segment object file name within its partition
    /// directory: `seg-{first_lsn:020}-{digest_hex}.zra`.
    pub fn segment_object_file_name(&self) -> String {
        format!(
            "seg-{:020}-{}.zra",
            self.first_lsn.0,
            hex_digest(&self.digest)
        )
    }

    /// Formats the canonical object name:
    /// `p{partition:06}/seg-{first_lsn:020}-{digest_hex}.zra`.
    pub fn object_name(&self) -> String {
        format!(
            "{}/{}",
            Self::partition_dir_name(self.partition),
            self.segment_object_file_name()
        )
    }

    /// Parses a canonical segment object file name
    /// (`seg-{first_lsn:020}-{digest_hex}.zra`) belonging to `partition`.
    ///
    /// Rejects zero `first_lsn`, non-20-digit LSNs, uppercase hex digits, and
    /// unexpected prefixes or suffixes.
    pub fn parse_segment_file_name(partition: PartitionId, name: &str) -> Option<Self> {
        let rest = name.strip_prefix("seg-")?.strip_suffix(".zra")?;
        let (lsn_str, digest_str) = rest.split_once('-')?;
        if lsn_str.len() != 20 || !lsn_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let first_lsn = lsn_str.parse::<u64>().ok()?;
        if first_lsn == 0 {
            return None;
        }
        let digest = parse_lower_hex_digest(digest_str)?;
        Some(SecondCopyKey {
            partition,
            first_lsn: Lsn(first_lsn),
            digest,
        })
    }

    /// Parses a canonical object name
    /// (`p{partition:06}/seg-{first_lsn:020}-{digest_hex}.zra`).
    pub fn parse_object_name(name: &str) -> Option<Self> {
        let (dir_name, file_name) = name.split_once('/')?;
        let part_str = dir_name.strip_prefix('p')?;
        if part_str.len() < 6 || !part_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let partition = part_str.parse::<PartitionId>().ok()?;
        if Self::partition_dir_name(partition) != dir_name {
            return None;
        }
        Self::parse_segment_file_name(partition, file_name)
    }
}

fn parse_lower_hex_digest(text: &str) -> Option<Digest> {
    if text.len() != 64 {
        return None;
    }
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble_lower(bytes[i * 2])?;
        let lo = hex_nibble_lower(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble_lower(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// External immutable store holding verified second copies of closed segments.
///
/// Because every replica produces byte-identical segments with identical
/// SHA-256 digests, [`SecondCopy::put`] may be called idempotently by any
/// member for the same [`SecondCopyKey`], and implementations must refuse
/// overwriting an existing key with differing bytes.
pub trait SecondCopy: Send + Sync {
    /// Stores the complete bytes of a closed segment under `key`.
    ///
    /// Re-putting byte-identical content for an existing key succeeds
    /// idempotently; attempting to overwrite an existing key with different
    /// bytes returns `Err(ArchiveError::SecondCopy(_))`.
    fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError>;

    /// Reads back the complete bytes stored under `key`.
    fn get(&self, key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError>;

    /// Reads back the bytes stored under `key`, rejecting objects larger than
    /// `max_bytes` with [`ArchiveError::Corrupt`].
    fn get_bounded(&self, key: &SecondCopyKey, max_bytes: u64) -> Result<Vec<u8>, ArchiveError> {
        let bytes = self.get(key)?;
        if bytes.len() as u64 > max_bytes {
            return Err(ArchiveError::Corrupt(format!(
                "second copy object {} length {} exceeds bound {max_bytes}",
                key.object_name(),
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    /// Returns `true` if an object is currently stored under `key`.
    fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError>;

    /// Lists all segment keys currently stored for `partition`, sorted by
    /// `(first_lsn, object_name)`.
    fn list(&self, partition: PartitionId) -> Result<Vec<SecondCopyKey>, ArchiveError>;

    /// Stores a remote-normalized `manifest.zrm` snapshot for `partition`.
    ///
    /// Backends that support manifest snapshots validate the manifest and
    /// ignore stale snapshots so a lagging replica never regresses a newer
    /// remote head.
    fn put_manifest(&self, partition: PartitionId, bytes: &[u8]) -> Result<(), ArchiveError> {
        let _ = (partition, bytes);
        Ok(())
    }

    /// Reads the latest uploaded `manifest.zrm` snapshot for `partition`, if
    /// present.
    fn get_manifest(&self, partition: PartitionId) -> Result<Option<Vec<u8>>, ArchiveError> {
        let _ = partition;
        Ok(None)
    }
}

/// Validates an uploaded manifest snapshot and confirms its partition matches.
fn validate_uploaded_manifest(
    partition: PartitionId,
    bytes: &[u8],
) -> Result<Manifest, ArchiveError> {
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(ArchiveError::SecondCopy(format!(
            "manifest length {} exceeds limit {MAX_MANIFEST_BYTES}",
            bytes.len()
        )));
    }
    let manifest = decode_manifest(bytes)?;
    if manifest.partition != partition {
        return Err(ArchiveError::SecondCopy(format!(
            "manifest partition {} != expected {partition}",
            manifest.partition
        )));
    }
    Ok(manifest)
}

/// Monotonic ordering key preventing a lagging replica from overwriting a newer
/// uploaded manifest snapshot.
fn manifest_progress_key(manifest: &Manifest) -> (u64, u64, u64, u64) {
    (
        manifest.incarnation,
        manifest.highest_lsn().0,
        manifest.total_segment_count(),
        manifest.generation,
    )
}

fn sort_segment_keys(keys: &mut [SecondCopyKey]) {
    keys.sort_by(|a, b| {
        a.first_lsn
            .cmp(&b.first_lsn)
            .then_with(|| a.digest.cmp(&b.digest))
    });
}

/// Thread-safe in-memory [`SecondCopy`] store enforcing WORM immutability on
/// segment objects and keeping uploaded manifests separate from segment counts.
#[derive(Debug, Default)]
pub struct MemSecondCopy {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    manifests: Mutex<BTreeMap<PartitionId, Vec<u8>>>,
}

impl MemSecondCopy {
    /// Creates an empty in-memory second copy store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored segment objects (excluding manifests).
    pub fn len(&self) -> usize {
        self.lock_unpoisoned().len()
    }

    /// Returns `true` when no segment objects are stored (excluding manifests).
    pub fn is_empty(&self) -> bool {
        self.lock_unpoisoned().is_empty()
    }

    /// Returns the total byte count across all stored segment objects
    /// (excluding manifests).
    pub fn total_bytes(&self) -> u64 {
        self.lock_unpoisoned()
            .values()
            .fold(0u64, |acc, v| acc.saturating_add(v.len() as u64))
    }

    /// Removes the object stored under `key`, returning `true` if it existed.
    pub fn remove(&self, key: &SecondCopyKey) -> bool {
        self.lock_unpoisoned().remove(&key.object_name()).is_some()
    }

    /// Removes any uploaded manifest snapshot for `partition`, returning `true`
    /// if one was present.
    pub fn remove_manifest(&self, partition: PartitionId) -> bool {
        self.lock_manifests_unpoisoned()
            .remove(&partition)
            .is_some()
    }

    /// Test fault-injection helper that overwrites the stored bytes at `key`
    /// bypassing [`SecondCopy::put`]'s WORM immutability check.
    ///
    /// Returns `true` if an object already existed under `key`.
    pub fn tamper(&self, key: &SecondCopyKey, bytes: &[u8]) -> bool {
        self.lock_unpoisoned()
            .insert(key.object_name(), bytes.to_vec())
            .is_some()
    }

    fn lock(&self) -> Result<MutexGuard<'_, BTreeMap<String, Vec<u8>>>, ArchiveError> {
        self.objects
            .lock()
            .map_err(|_| ArchiveError::SecondCopy("in-memory second copy lock poisoned".into()))
    }

    fn lock_unpoisoned(&self) -> MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        match self.objects.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_manifests(
        &self,
    ) -> Result<MutexGuard<'_, BTreeMap<PartitionId, Vec<u8>>>, ArchiveError> {
        self.manifests.lock().map_err(|_| {
            ArchiveError::SecondCopy("in-memory second copy manifest lock poisoned".into())
        })
    }

    fn lock_manifests_unpoisoned(&self) -> MutexGuard<'_, BTreeMap<PartitionId, Vec<u8>>> {
        match self.manifests.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl SecondCopy for MemSecondCopy {
    fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError> {
        let name = key.object_name();
        let mut map = self.lock()?;
        if let Some(existing) = map.get(&name) {
            if existing.as_slice() == bytes {
                return Ok(());
            }
            return Err(ArchiveError::SecondCopy(format!(
                "immutable object already exists with different bytes: {name}"
            )));
        }
        map.insert(name, bytes.to_vec());
        Ok(())
    }

    fn get(&self, key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
        let name = key.object_name();
        let map = self.lock()?;
        map.get(&name)
            .cloned()
            .ok_or_else(|| ArchiveError::SecondCopy(format!("object not found: {name}")))
    }

    fn get_bounded(&self, key: &SecondCopyKey, max_bytes: u64) -> Result<Vec<u8>, ArchiveError> {
        let name = key.object_name();
        let map = self.lock()?;
        let Some(existing) = map.get(&name) else {
            return Err(ArchiveError::SecondCopy(format!(
                "object not found: {name}"
            )));
        };
        if existing.len() as u64 > max_bytes {
            return Err(ArchiveError::Corrupt(format!(
                "second copy object {name} length {} exceeds bound {max_bytes}",
                existing.len()
            )));
        }
        Ok(existing.clone())
    }

    fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError> {
        let map = self.lock()?;
        Ok(map.contains_key(&key.object_name()))
    }

    fn list(&self, partition: PartitionId) -> Result<Vec<SecondCopyKey>, ArchiveError> {
        let prefix = format!("{}/", SecondCopyKey::partition_dir_name(partition));
        let map = self.lock()?;
        let mut keys = Vec::new();
        for name in map.range(prefix.clone()..).map(|(k, _)| k) {
            if !name.starts_with(&prefix) {
                break;
            }
            if let Some(parsed) = SecondCopyKey::parse_object_name(name)
                && parsed.partition == partition
            {
                keys.push(parsed);
            }
        }
        sort_segment_keys(&mut keys);
        Ok(keys)
    }

    fn put_manifest(&self, partition: PartitionId, bytes: &[u8]) -> Result<(), ArchiveError> {
        let incoming = validate_uploaded_manifest(partition, bytes)?;
        let incoming_key = manifest_progress_key(&incoming);
        let mut manifests = self.lock_manifests()?;
        if let Some(existing_bytes) = manifests.get(&partition) {
            let existing = validate_uploaded_manifest(partition, existing_bytes)?;
            let existing_key = manifest_progress_key(&existing);
            if incoming_key < existing_key
                || (incoming_key == existing_key && existing_bytes.as_slice() == bytes)
            {
                return Ok(());
            }
        }
        manifests.insert(partition, bytes.to_vec());
        Ok(())
    }

    fn get_manifest(&self, partition: PartitionId) -> Result<Option<Vec<u8>>, ArchiveError> {
        let manifests = self.lock_manifests()?;
        let Some(bytes) = manifests.get(&partition) else {
            return Ok(None);
        };
        let _ = validate_uploaded_manifest(partition, bytes)?;
        Ok(Some(bytes.clone()))
    }
}

struct StageCleanup<'a> {
    dir: &'a dyn Dir,
    name: Option<String>,
}

impl<'a> StageCleanup<'a> {
    fn new(dir: &'a dyn Dir, name: String) -> Self {
        Self {
            dir,
            name: Some(name),
        }
    }

    fn defuse(&mut self) {
        self.name = None;
    }
}

impl Drop for StageCleanup<'_> {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let _ = self.dir.remove(&name);
        }
    }
}

/// Directory-backed write-once [`SecondCopy`] store over [`zr_io::Dir`].
///
/// Stores immutable segments at
/// `p{partition:06}/seg-{first_lsn:020}-{digest_hex}.zra` via temporary staging,
/// `sync`, and race-safe [`Dir::link_into`] publication (never overwriting an
/// existing file), and stores the latest monotonic manifest snapshot at
/// `p{partition:06}/manifest.zrm`.
pub struct DirSecondCopy {
    root: Arc<dyn Dir>,
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for DirSecondCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirSecondCopy").finish_non_exhaustive()
    }
}

impl DirSecondCopy {
    /// Wraps an arbitrary [`zr_io::Dir`] as a write-once second copy store.
    pub fn new(root: Arc<dyn Dir>) -> Self {
        Self {
            root,
            write_lock: Mutex::new(()),
        }
    }

    /// Opens a writable local filesystem directory as a second copy store.
    pub fn open_local(path: impl AsRef<Path>) -> Result<Self, ArchiveError> {
        let dir = StdDir::open(path, StdOptions::default()).map_err(ArchiveError::from_io)?;
        Ok(Self::new(dir))
    }

    /// Opens an existing local filesystem directory strictly read-only.
    ///
    /// Reading, listing, and checking existence never create subdirectories or
    /// mutate metadata; mutating calls fail with permission denied.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, ArchiveError> {
        let dir = ReadOnlyDir::open(path).map_err(ArchiveError::from_io)?;
        Ok(Self::new(dir))
    }

    fn lock_writes(&self) -> Result<MutexGuard<'_, ()>, ArchiveError> {
        self.write_lock
            .lock()
            .map_err(|_| ArchiveError::SecondCopy("directory second copy lock poisoned".into()))
    }

    fn next_stage_name(prefix: &str) -> String {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(".{prefix}-{}-{seq}.tmp", std::process::id())
    }
}

fn verify_existing_worm_bytes(
    part_dir: &dyn Dir,
    file_name: &str,
    expected: &[u8],
    object_name: &str,
) -> Result<(), ArchiveError> {
    let file = part_dir.open(file_name).map_err(ArchiveError::from_io)?;
    let existing_len = file.len().map_err(ArchiveError::from_io)?;
    if existing_len != expected.len() as u64 {
        return Err(ArchiveError::SecondCopy(format!(
            "immutable object already exists with different length: {object_name} ({existing_len} != {})",
            expected.len()
        )));
    }
    let existing = read_exact_len_file(file.as_ref(), existing_len, object_name)?;
    if existing.as_slice() == expected {
        Ok(())
    } else {
        Err(ArchiveError::SecondCopy(format!(
            "immutable object already exists with different bytes: {object_name}"
        )))
    }
}

fn write_and_sync_file(dir: &dyn Dir, name: &str, bytes: &[u8]) -> Result<(), ArchiveError> {
    let mut file = dir.create(name).map_err(ArchiveError::from_io)?;
    if !bytes.is_empty() {
        file.write_at(0, bytes).map_err(ArchiveError::from_io)?;
    }
    file.sync().map_err(ArchiveError::from_io)?;
    Ok(())
}

impl SecondCopy for DirSecondCopy {
    fn put(&self, key: &SecondCopyKey, bytes: &[u8]) -> Result<(), ArchiveError> {
        if key.first_lsn == Lsn::ZERO {
            return Err(ArchiveError::SecondCopy(
                "segment key first_lsn cannot be zero".into(),
            ));
        }
        let object_name = key.object_name();
        let part_name = SecondCopyKey::partition_dir_name(key.partition);
        let file_name = key.segment_object_file_name();

        if let Some(part_dir) = self
            .root
            .open_subdir(&part_name)
            .map_err(ArchiveError::from_io)?
            && part_dir.exists(&file_name).map_err(ArchiveError::from_io)?
        {
            return verify_existing_worm_bytes(part_dir.as_ref(), &file_name, bytes, &object_name);
        }

        let part_dir = self
            .root
            .subdir(&part_name)
            .map_err(ArchiveError::from_io)?;
        self.root.sync().map_err(ArchiveError::from_io)?;

        let stage_name = Self::next_stage_name("seg-stage");
        let mut stage_guard = StageCleanup::new(self.root.as_ref(), stage_name.clone());
        write_and_sync_file(self.root.as_ref(), &stage_name, bytes)?;

        match self.root.link_into(&stage_name, &part_name, &file_name) {
            Ok(()) => {
                // Sync the partition directory before removing the staging link
                // so the object always has at least one durable directory entry.
                part_dir.sync().map_err(ArchiveError::from_io)?;
                self.root
                    .remove(&stage_name)
                    .map_err(ArchiveError::from_io)?;
                stage_guard.defuse();
                self.root.sync().map_err(ArchiveError::from_io)?;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                let _ = self.root.remove(&stage_name);
                stage_guard.defuse();
                verify_existing_worm_bytes(part_dir.as_ref(), &file_name, bytes, &object_name)
            }
            Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                let _ = self.root.remove(&stage_name);
                stage_guard.defuse();
                let _guard = self.lock_writes()?;
                if part_dir.exists(&file_name).map_err(ArchiveError::from_io)? {
                    return verify_existing_worm_bytes(
                        part_dir.as_ref(),
                        &file_name,
                        bytes,
                        &object_name,
                    );
                }
                let inner_tmp = Self::next_stage_name("seg-stage");
                let mut inner_guard = StageCleanup::new(part_dir.as_ref(), inner_tmp.clone());
                write_and_sync_file(part_dir.as_ref(), &inner_tmp, bytes)?;
                part_dir
                    .rename(&inner_tmp, &file_name)
                    .map_err(ArchiveError::from_io)?;
                inner_guard.defuse();
                part_dir.sync().map_err(ArchiveError::from_io)?;
                Ok(())
            }
            Err(err) => Err(ArchiveError::from_io(err)),
        }
    }

    fn get(&self, key: &SecondCopyKey) -> Result<Vec<u8>, ArchiveError> {
        let object_name = key.object_name();
        let part_name = SecondCopyKey::partition_dir_name(key.partition);
        let file_name = key.segment_object_file_name();
        let Some(part_dir) = self
            .root
            .open_subdir(&part_name)
            .map_err(ArchiveError::from_io)?
        else {
            return Err(ArchiveError::SecondCopy(format!(
                "object not found: {object_name}"
            )));
        };
        let file = match part_dir.open(&file_name) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(ArchiveError::SecondCopy(format!(
                    "object not found: {object_name}"
                )));
            }
            Err(err) => return Err(ArchiveError::from_io(err)),
        };
        let len = file.len().map_err(ArchiveError::from_io)?;
        read_exact_len_file(file.as_ref(), len, &object_name)
    }

    fn get_bounded(&self, key: &SecondCopyKey, max_bytes: u64) -> Result<Vec<u8>, ArchiveError> {
        let object_name = key.object_name();
        let part_name = SecondCopyKey::partition_dir_name(key.partition);
        let file_name = key.segment_object_file_name();
        let Some(part_dir) = self
            .root
            .open_subdir(&part_name)
            .map_err(ArchiveError::from_io)?
        else {
            return Err(ArchiveError::SecondCopy(format!(
                "object not found: {object_name}"
            )));
        };
        let file = match part_dir.open(&file_name) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(ArchiveError::SecondCopy(format!(
                    "object not found: {object_name}"
                )));
            }
            Err(err) => return Err(ArchiveError::from_io(err)),
        };
        read_whole_bounded(file.as_ref(), max_bytes, &object_name)
    }

    fn exists(&self, key: &SecondCopyKey) -> Result<bool, ArchiveError> {
        let part_name = SecondCopyKey::partition_dir_name(key.partition);
        let file_name = key.segment_object_file_name();
        let Some(part_dir) = self
            .root
            .open_subdir(&part_name)
            .map_err(ArchiveError::from_io)?
        else {
            return Ok(false);
        };
        part_dir.exists(&file_name).map_err(ArchiveError::from_io)
    }

    fn list(&self, partition: PartitionId) -> Result<Vec<SecondCopyKey>, ArchiveError> {
        let part_name = SecondCopyKey::partition_dir_name(partition);
        let Some(part_dir) = self
            .root
            .open_subdir(&part_name)
            .map_err(ArchiveError::from_io)?
        else {
            return Ok(Vec::new());
        };
        let mut keys = Vec::new();
        for name in part_dir.list().map_err(ArchiveError::from_io)? {
            if let Some(parsed) = SecondCopyKey::parse_segment_file_name(partition, &name) {
                keys.push(parsed);
            }
        }
        sort_segment_keys(&mut keys);
        Ok(keys)
    }

    fn put_manifest(&self, partition: PartitionId, bytes: &[u8]) -> Result<(), ArchiveError> {
        let incoming = validate_uploaded_manifest(partition, bytes)?;
        let incoming_key = manifest_progress_key(&incoming);
        let part_name = SecondCopyKey::partition_dir_name(partition);

        let _guard = self.lock_writes()?;
        let part_dir = self
            .root
            .subdir(&part_name)
            .map_err(ArchiveError::from_io)?;
        self.root.sync().map_err(ArchiveError::from_io)?;

        if part_dir
            .exists(MANIFEST_FILE)
            .map_err(ArchiveError::from_io)?
        {
            let file = part_dir
                .open(MANIFEST_FILE)
                .map_err(ArchiveError::from_io)?;
            let existing_bytes =
                read_whole_bounded(file.as_ref(), MAX_MANIFEST_BYTES, MANIFEST_FILE)?;
            drop(file);
            let existing = validate_uploaded_manifest(partition, &existing_bytes)?;
            let existing_key = manifest_progress_key(&existing);
            if incoming_key < existing_key
                || (incoming_key == existing_key && existing_bytes.as_slice() == bytes)
            {
                return Ok(());
            }
        }

        let tmp_name = Self::next_stage_name("manifest");
        let mut tmp_guard = StageCleanup::new(part_dir.as_ref(), tmp_name.clone());
        write_and_sync_file(part_dir.as_ref(), &tmp_name, bytes)?;
        part_dir
            .rename(&tmp_name, MANIFEST_FILE)
            .map_err(ArchiveError::from_io)?;
        tmp_guard.defuse();
        part_dir.sync().map_err(ArchiveError::from_io)?;
        Ok(())
    }

    fn get_manifest(&self, partition: PartitionId) -> Result<Option<Vec<u8>>, ArchiveError> {
        let part_name = SecondCopyKey::partition_dir_name(partition);
        let Some(part_dir) = self
            .root
            .open_subdir(&part_name)
            .map_err(ArchiveError::from_io)?
        else {
            return Ok(None);
        };
        if !part_dir
            .exists(MANIFEST_FILE)
            .map_err(ArchiveError::from_io)?
        {
            return Ok(None);
        }
        let file = part_dir
            .open(MANIFEST_FILE)
            .map_err(ArchiveError::from_io)?;
        let bytes = read_whole_bounded(file.as_ref(), MAX_MANIFEST_BYTES, MANIFEST_FILE)?;
        drop(file);
        let _ = validate_uploaded_manifest(partition, &bytes)?;
        Ok(Some(bytes))
    }
}
