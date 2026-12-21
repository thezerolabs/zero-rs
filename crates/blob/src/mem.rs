//! An in-memory blob store, for tests and for running without a disk.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use sha2::{Digest, Sha256};
use zr_core::{
    BlobPin, BlobRef, BlobStat, BlobStore, BlobWriteId, Lsn, PartitionId, StoreError, TenantUse,
    Timestamp,
};

use crate::file::{BlobConfig, MAX_BLOB_BYTES, no_room, past_added};
use crate::pins::PinKeyTable;
use crate::scope::{BlobScope, Namer};

/// A blob being written.
struct Writing {
    content: Vec<u8>,
    /// Names the blob, in the space of the tenant it is written for.
    namer: Namer,
}

struct Blobs {
    config: BlobConfig,
    /// The blobs kept for good, by name.
    stored: HashMap<BlobRef, Vec<u8>>,
    /// The staged blobs, by name, each with its expiry.
    staged: HashMap<BlobRef, (Vec<u8>, Timestamp)>,
    /// The length of every staged blob, added up.
    staged_bytes: u64,
    /// Under tenant keying, the key of the tenant each staged blob counts
    /// for.
    staged_for: HashMap<BlobRef, [u8; 32]>,
    /// For each tenant with a staged blob, by its key: how many, and their
    /// length added up.
    tenants: HashMap<[u8; 32], (usize, u64)>,
    /// Under a limit on the bytes a tenant adds, for each tenant that has
    /// added any, by its key, the bytes of new blobs it has kept for good
    /// by `finish`: for at most [`BlobConfig::max_counted_tenants`]
    /// tenants.
    added: HashMap<[u8; 32], u64>,
    writes: BTreeMap<u64, Writing>,
    next_id: u64,
    /// How far each partition's blobs have been pinned.
    pinned: HashMap<PartitionId, Lsn>,
    /// Placement-keyed blob pins across partitions.
    pin_keys: PinKeyTable,
    /// Whether every fact that named a blob of the store has had its pin
    /// recorded, as the file-backed store keeps in `recorded.mark`.
    complete: bool,
    /// The blobs whose last recorded pin an erasure released, each with the
    /// time it is held until.
    released: HashMap<BlobRef, Timestamp>,
    /// A time no earlier than the expiry of any upload staged or found kept.
    expiry: Timestamp,
    /// The latest time blobs were swept before.
    swept: Timestamp,
    /// Whether this store has joined a replication group as a whole replica.
    joined: bool,
    /// Pending wholeness sync target positions per partition.
    sync_marks: HashMap<PartitionId, Lsn>,
}

/// A write taken to be finished.
struct Taken {
    /// The name of its content.
    name: BlobRef,
    content: Vec<u8>,
    /// The key of its tenant under tenant keying.
    tenant: Option<[u8; 32]>,
}

impl Blobs {
    /// The content of the blob named `name`, kept for good or staged.
    fn find(&self, name: &BlobRef) -> Option<&Vec<u8>> {
        self.stored
            .get(name)
            .or_else(|| self.staged.get(name).map(|(content, _)| content))
    }

    /// Takes write `id`.
    fn take(&mut self, id: BlobWriteId) -> Result<Taken, StoreError> {
        let Some(writing) = self.writes.remove(&id.0) else {
            return Err(unknown(id));
        };
        let content = BlobRef {
            hash: Sha256::digest(&writing.content).into(),
            len: writing.content.len() as u64,
        };
        Ok(Taken {
            name: writing.namer.name(&content),
            tenant: writing.namer.key(),
            content: writing.content,
        })
    }

    /// From now on no release holds a blob to be removed, and the blobs
    /// released already are kept for good: a fact whose pin was not
    /// recorded may name any of them.
    fn unrecord(&mut self) {
        self.complete = false;
        self.released.clear();
    }

    /// Holds `blob` until `expires` at least, if an erasure released it.
    fn hold_released(&mut self, blob: &BlobRef, expires: Timestamp) {
        if let Some(until) = self.released.get_mut(blob) {
            *until = (*until).max(expires);
        }
    }

    /// Keeps the blobs for good, as [`BlobStore::pin`] does, without
    /// recording that a blob may be named with no recorded pin.
    fn pin(&mut self, blobs: &[BlobRef], out: &mut Vec<BlobPin>) {
        for blob in blobs {
            let found = if let Some(content) = self.unstage(blob) {
                self.stored.entry(*blob).or_insert(content);
                BlobPin::Pinned
            } else if self.stored.contains_key(blob) {
                BlobPin::Kept
            } else {
                BlobPin::Missing
            };
            out.push(found);
        }
    }

    /// Takes the staged blob `blob` out of the staged blobs, and its count
    /// out of its tenant's.
    fn unstage(&mut self, blob: &BlobRef) -> Option<Vec<u8>> {
        let (content, _) = self.staged.remove(blob)?;
        self.staged_bytes -= blob.len;
        if let Some(key) = self.staged_for.remove(blob)
            && let Some((count, bytes)) = self.tenants.get_mut(&key)
        {
            *count -= 1;
            *bytes -= blob.len;
            if *count == 0 {
                self.tenants.remove(&key);
            }
        }
        Some(content)
    }
}

/// A [`BlobStore`] that keeps its blobs in memory.
///
/// It is a handle onto shared state: a clone refers to the same store. A
/// test can hand one clone to the code under test and keep another to look
/// at what was stored, and handing out a new clone stands for opening the
/// same store again. Writes in progress belong to the shared state too, so
/// they are not abandoned when a clone is dropped.
///
/// It follows the rules of the file-backed store: the same limits apply, a
/// write that would pass the size limit is refused and abandoned, blobs are
/// named and kept apart by tenant as the configured scope says, and staged
/// blobs are staged, pinned and swept in the same way.
#[derive(Clone)]
pub struct MemBlobStore {
    state: Arc<Mutex<Blobs>>,
}

impl Default for MemBlobStore {
    fn default() -> MemBlobStore {
        MemBlobStore::new()
    }
}

impl MemBlobStore {
    /// An empty store with the default [`BlobConfig`].
    pub fn new() -> MemBlobStore {
        MemBlobStore::build(BlobConfig::default())
    }

    /// An empty store with the given limits and scope. They must be ones
    /// [`FileBlobStore::open`](crate::FileBlobStore::open) accepts, or this
    /// returns [`StoreError::Invalid`].
    pub fn with_config(config: BlobConfig) -> Result<MemBlobStore, StoreError> {
        config.check()?;
        Ok(MemBlobStore::build(config))
    }

    fn build(config: BlobConfig) -> MemBlobStore {
        MemBlobStore {
            state: Arc::new(Mutex::new(Blobs {
                config,
                stored: HashMap::new(),
                staged: HashMap::new(),
                staged_bytes: 0,
                staged_for: HashMap::new(),
                tenants: HashMap::new(),
                added: HashMap::new(),
                writes: BTreeMap::new(),
                next_id: 1,
                pinned: HashMap::new(),
                pin_keys: PinKeyTable::default(),
                complete: true,
                released: HashMap::new(),
                expiry: Timestamp(0),
                swept: Timestamp(0),
                joined: false,
                sync_marks: HashMap::new(),
            })),
        }
    }

    /// The number of blobs kept for good.
    pub fn len(&self) -> usize {
        self.lock().stored.len()
    }

    /// Whether no blob is kept for good.
    pub fn is_empty(&self) -> bool {
        self.lock().stored.is_empty()
    }

    /// The names of the blobs kept for good, in no particular order.
    pub fn refs(&self) -> Vec<BlobRef> {
        self.lock().stored.keys().copied().collect()
    }

    /// The whole content of a blob, kept for good or staged.
    pub fn get(&self, blob: &BlobRef) -> Option<Vec<u8>> {
        self.lock().find(blob).cloned()
    }

    /// The number of blobs staged, and the length of their content added
    /// up.
    pub fn staged(&self) -> (usize, u64) {
        let state = self.lock();
        (state.staged.len(), state.staged_bytes)
    }

    /// The staged blobs, each with its expiry, in no particular order.
    pub fn staged_blobs(&self) -> Vec<(BlobRef, Timestamp)> {
        let state = self.lock();
        state
            .staged
            .iter()
            .map(|(blob, (_, expires))| (*blob, *expires))
            .collect()
    }

    /// What the store counts for `tenant` under tenant keying, as
    /// [`FileBlobStore::tenant_use`](crate::FileBlobStore::tenant_use)
    /// does.
    pub fn tenant_use(&self, tenant: &[u8]) -> TenantUse {
        let state = self.lock();
        let Some(key) = state.config.scope.namer(tenant).key() else {
            return TenantUse::default();
        };
        let (staged, staged_bytes) = state.tenants.get(&key).copied().unwrap_or_default();
        let mut used = TenantUse::default();
        used.staged = staged;
        used.staged_bytes = staged_bytes;
        used.added_bytes = state.added.get(&key).copied().unwrap_or(0);
        used
    }

    /// The number of writes begun and neither finished nor aborted.
    pub fn open_writes(&self) -> usize {
        self.lock().writes.len()
    }

    fn lock(&self) -> MutexGuard<'_, Blobs> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn unknown(id: BlobWriteId) -> StoreError {
    StoreError::Invalid(format!("no blob write {} is in progress", id.0))
}

impl BlobStore for MemBlobStore {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.begin_for(b"")
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        let mut state = self.lock();
        let max = state.config.max_blob.min(MAX_BLOB_BYTES);
        let Some(writing) = state.writes.get_mut(&id.0) else {
            return Err(unknown(id));
        };
        if writing.content.len() as u64 + data.len() as u64 > max {
            state.writes.remove(&id.0);
            return Err(StoreError::Invalid(format!(
                "the blob would pass the limit of {max} bytes; the write is abandoned"
            )));
        }
        writing.content.extend_from_slice(data);
        Ok(())
    }

    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        let mut state = self.lock();
        let Taken {
            name,
            content,
            tenant,
        } = state.take(id)?;
        // A blob kept for good by `finish` may be named by a fact with no
        // recorded pin.
        state.unrecord();
        if state.stored.contains_key(&name) {
            return Ok(name);
        }
        if let Some(key) = tenant
            && let Some(limit) = state.config.max_added_bytes_per_tenant
        {
            let counted = state.added.get(&key).copied();
            let tenants = (state.added.len(), state.config.max_counted_tenants);
            let added = counted.unwrap_or(0);
            if let Some(why) = past_added(limit, added, name.len, counted.is_some(), tenants) {
                return Err(StoreError::Invalid(why));
            }
            if name.len > 0 {
                state.added.insert(key, added + name.len);
            }
        }
        state.stored.insert(name, content);
        Ok(name)
    }

    fn abort(&mut self, id: BlobWriteId) {
        self.lock().writes.remove(&id.0);
    }

    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        self.contains_for(b"", blob)
    }

    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.read_for(b"", blob, offset, buf)
    }

    /// A clone, unless the store has as many clones as it allows writes in
    /// progress: then `None`, as the file-backed store does, so that each
    /// handle can have a write in progress at the same time.
    fn share(&self) -> Option<Box<dyn BlobStore>> {
        let state = self.lock();
        if Arc::strong_count(&self.state) >= state.config.max_open_writes {
            return None;
        }
        Some(Box::new(self.clone()))
    }

    fn begin_for(&mut self, tenant: &[u8]) -> Result<BlobWriteId, StoreError> {
        let mut state = self.lock();
        if state.writes.len() >= state.config.max_open_writes {
            return Err(StoreError::Invalid(format!(
                "{} blob writes are already in progress, the limit",
                state.writes.len()
            )));
        }
        let id = state.next_id;
        state.next_id += 1;
        let namer = state.config.scope.namer(tenant);
        state.writes.insert(
            id,
            Writing {
                content: Vec::new(),
                namer,
            },
        );
        Ok(BlobWriteId(id))
    }

    fn contains_for(&self, tenant: &[u8], blob: &BlobRef) -> Result<bool, StoreError> {
        let state = self.lock();
        if !state.config.scope.namer(tenant).admits(blob) {
            return Ok(false);
        }
        Ok(state.find(blob).is_some())
    }

    fn read_for(
        &self,
        tenant: &[u8],
        blob: &BlobRef,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StoreError> {
        let state = self.lock();
        if !state.config.scope.namer(tenant).admits(blob) {
            return Err(StoreError::NotFound);
        }
        let Some(content) = state.find(blob) else {
            return Err(StoreError::NotFound);
        };
        let start = offset.min(content.len() as u64) as usize;
        let n = buf.len().min(content.len() - start);
        buf[..n].copy_from_slice(&content[start..start + n]);
        Ok(n)
    }

    fn stages(&self) -> bool {
        true
    }

    fn finish_staged(
        &mut self,
        id: BlobWriteId,
        expires: Timestamp,
    ) -> Result<BlobRef, StoreError> {
        let mut state = self.lock();
        let Taken {
            name,
            content,
            tenant,
        } = state.take(id)?;
        // A release holds the blob at least until the upload's expiry.
        state.expiry = state.expiry.max(expires);
        state.hold_released(&name, expires);
        if state.stored.contains_key(&name) {
            return Ok(name);
        }
        if let Some((_, until)) = state.staged.get_mut(&name) {
            *until = (*until).max(expires);
            return Ok(name);
        }
        let counted = tenant.map(|key| state.tenants.get(&key).copied().unwrap_or_default());
        let staged = (state.staged.len(), state.staged_bytes);
        if let Some(full) = no_room(&state.config, staged, counted, name.len) {
            return Err(StoreError::Full(full));
        }
        state.staged_bytes += name.len;
        state.staged.insert(name, (content, expires));
        if let Some(key) = tenant {
            state.staged_for.insert(name, key);
            let (count, bytes) = state.tenants.entry(key).or_default();
            *count += 1;
            *bytes += name.len;
        }
        Ok(name)
    }

    /// A blob kept for good with no recorded pin may be named by a fact
    /// whose pin is not recorded, so from then on no release removes a blob.
    fn pin(&mut self, blobs: &[BlobRef], out: &mut Vec<BlobPin>) -> Result<(), StoreError> {
        let mut state = self.lock();
        state.unrecord();
        state.pin(blobs, out);
        Ok(())
    }

    /// Pins and records under one lock, so that no release or sweep takes
    /// a blob in between.
    fn pin_for_key(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
        blobs: &[BlobRef],
        out: &mut Vec<BlobPin>,
    ) -> Result<(), StoreError> {
        self.pin_batch_for_keys(partition, &[(placement_key, blobs)], out)
    }

    fn pin_batch_for_keys(
        &mut self,
        partition: PartitionId,
        groups: &[(&[u8], &[BlobRef])],
        out: &mut Vec<BlobPin>,
    ) -> Result<(), StoreError> {
        for &(placement_key, blobs) in groups {
            if !blobs.is_empty() && u16::try_from(placement_key.len()).is_err() {
                return Err(StoreError::Invalid(format!(
                    "placement key length {} exceeds u16::MAX for blob pin record",
                    placement_key.len()
                )));
            }
        }
        let mut state = self.lock();
        for &(placement_key, blobs) in groups {
            let start = out.len();
            state.pin(blobs, out);
            for (blob, found) in blobs.iter().zip(&out[start..]) {
                if matches!(found, BlobPin::Pinned | BlobPin::Kept) {
                    state.pin_keys.insert(partition, placement_key, *blob)?;
                    state.released.remove(blob);
                }
            }
        }
        Ok(())
    }

    fn release_placement_key(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
    ) -> Result<usize, StoreError> {
        self.release_placement_key_at(partition, placement_key, Timestamp(0))
    }

    /// A blob whose last pin is released is held until the later of `at`
    /// and the latest expiry of any upload, and removed by a sweep past
    /// that time, as the file-backed store does.
    fn release_placement_key_at(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
        at: Timestamp,
    ) -> Result<usize, StoreError> {
        let mut state = self.lock();
        let (removed, orphans) = state
            .pin_keys
            .release_placement_key(partition, placement_key);
        if state.complete {
            let until = at.max(state.expiry);
            for blob in orphans {
                if state.pin_keys.pin_count(&blob) == 0 && state.stored.contains_key(&blob) {
                    let held = state.released.entry(blob).or_insert(until);
                    *held = (*held).max(until);
                }
            }
        }
        Ok(removed)
    }

    fn pin_entries_snapshot(&self, partition: PartitionId) -> Result<Vec<u8>, StoreError> {
        Ok(self.lock().pin_keys.encode_partition(partition))
    }

    fn keep_staged(&mut self) -> Result<usize, StoreError> {
        let mut state = self.lock();
        // Records released unpinned may name any blob the store holds.
        state.unrecord();
        let staged = std::mem::take(&mut state.staged);
        state.staged_bytes = 0;
        state.staged_for.clear();
        state.tenants.clear();
        let kept = staged.len();
        for (blob, (content, _)) in staged {
            state.stored.entry(blob).or_insert(content);
        }
        Ok(kept)
    }

    fn sweep(&mut self, before: Timestamp, max: usize) -> Result<usize, StoreError> {
        let mut state = self.lock();
        let mut expired: Vec<(BlobRef, Timestamp)> = state
            .staged
            .iter()
            .filter(|(_, (_, expires))| *expires < before)
            .map(|(blob, (_, expires))| (*blob, *expires))
            .collect();
        // The earliest expiry first, then in the order of their names, as
        // the file store does: never in the map's order.
        expired.sort_unstable_by_key(|(blob, expires)| (*expires, blob.hash, blob.len));
        expired.truncate(max);
        if !expired.is_empty() {
            state.swept = state.swept.max(before);
        }
        for (blob, _) in &expired {
            state.unstage(blob);
        }
        // Then the released blobs held until before `before`, in the same
        // order; one pinned again meanwhile is kept for good instead.
        let mut due: Vec<(BlobRef, Timestamp)> = state
            .released
            .iter()
            .filter(|(_, until)| **until < before)
            .map(|(blob, until)| (*blob, *until))
            .collect();
        due.sort_unstable_by_key(|(blob, until)| (*until, blob.hash, blob.len));
        due.truncate(max - expired.len());
        let mut gone = 0;
        for (blob, _) in &due {
            state.released.remove(blob);
            if state.pin_keys.pin_count(blob) == 0 {
                state.swept = state.swept.max(before);
                state.stored.remove(blob);
                gone += 1;
            }
        }
        Ok(expired.len() + gone)
    }

    fn swept(&self) -> Result<Timestamp, StoreError> {
        Ok(self.lock().swept)
    }

    fn pinned(&self, partition: PartitionId) -> Result<Lsn, StoreError> {
        Ok(self
            .lock()
            .pinned
            .get(&partition)
            .copied()
            .unwrap_or(Lsn::ZERO))
    }

    fn save_pinned(&mut self, partition: PartitionId, upto: Lsn) -> Result<(), StoreError> {
        self.lock().pinned.insert(partition, upto);
        Ok(())
    }

    fn tenant_use(&self, tenant: &[u8]) -> Option<TenantUse> {
        Some(MemBlobStore::tenant_use(self, tenant))
    }

    fn stat(&self, blob: &BlobRef) -> Result<Option<BlobStat>, StoreError> {
        let state = self.lock();
        if let Some(content) = state.stored.get(blob) {
            return Ok(Some(BlobStat {
                sha256: Sha256::digest(content).into(),
                staged: None,
            }));
        }
        if let Some((content, expires)) = state.staged.get(blob) {
            return Ok(Some(BlobStat {
                sha256: Sha256::digest(content).into(),
                staged: Some(*expires),
            }));
        }
        Ok(None)
    }

    fn restage(
        &mut self,
        name: &BlobRef,
        expected_sha256: Option<[u8; 32]>,
        expires: Option<Timestamp>,
    ) -> Result<Option<BlobStat>, StoreError> {
        let mut state = self.lock();
        if let Some(content) = state.stored.get(name) {
            let sha256: [u8; 32] = Sha256::digest(content).into();
            if expected_sha256.is_some_and(|exp| exp != sha256) {
                return Err(StoreError::Invalid(format!(
                    "blob {name} did not match expected SHA-256"
                )));
            }
            match expires {
                None => {
                    state.released.remove(name);
                }
                Some(until) => {
                    state.expiry = state.expiry.max(until);
                    state.hold_released(name, until);
                }
            }
            return Ok(Some(BlobStat {
                sha256,
                staged: None,
            }));
        }
        let Some(existing_sha) = state
            .staged
            .get(name)
            .map(|(content, _)| <[u8; 32]>::from(Sha256::digest(content)))
        else {
            return Ok(None);
        };
        if expected_sha256.is_some_and(|exp| exp != existing_sha) {
            return Err(StoreError::Invalid(format!(
                "blob {name} did not match expected SHA-256"
            )));
        }
        match expires {
            None => {
                state.released.remove(name);
                if let Some(content) = state.unstage(name) {
                    state.stored.entry(*name).or_insert(content);
                }
                Ok(Some(BlobStat {
                    sha256: existing_sha,
                    staged: None,
                }))
            }
            Some(until) => {
                state.expiry = state.expiry.max(until);
                state.hold_released(name, until);
                let (_, slot) = state.staged.get_mut(name).unwrap();
                *slot = (*slot).max(until);
                let later = *slot;
                Ok(Some(BlobStat {
                    sha256: existing_sha,
                    staged: Some(later),
                }))
            }
        }
    }

    fn read_raw(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        let state = self.lock();
        let Some(content) = state.find(blob) else {
            return Err(StoreError::NotFound);
        };
        let start = offset.min(content.len() as u64) as usize;
        let n = buf.len().min(content.len() - start);
        buf[..n].copy_from_slice(&content[start..start + n]);
        Ok(n)
    }

    fn finish_copy(
        &mut self,
        id: BlobWriteId,
        name: BlobRef,
        sha256: [u8; 32],
        expires: Option<Timestamp>,
    ) -> Result<Option<Timestamp>, StoreError> {
        let mut state = self.lock();
        let Some(writing) = state.writes.remove(&id.0) else {
            return Err(unknown(id));
        };
        let actual_hash: [u8; 32] = Sha256::digest(&writing.content).into();
        let is_shared = matches!(state.config.scope, BlobScope::Shared);
        if writing.content.len() as u64 != name.len
            || actual_hash != sha256
            || (is_shared && name.hash != sha256)
        {
            return Err(StoreError::Invalid(format!(
                "copied blob {name} did not match its length or SHA-256"
            )));
        }
        match expires {
            None => {
                state.released.remove(&name);
                state.unstage(&name);
                state.stored.entry(name).or_insert(writing.content);
                Ok(None)
            }
            Some(expires) => {
                state.expiry = state.expiry.max(expires);
                state.hold_released(&name, expires);
                if state.stored.contains_key(&name) {
                    return Ok(None);
                }
                if let Some((_, until)) = state.staged.get_mut(&name) {
                    *until = (*until).max(expires);
                    return Ok(Some(*until));
                }
                let staged = (state.staged.len(), state.staged_bytes);
                if let Some(full) = no_room(&state.config, staged, None, name.len) {
                    return Err(StoreError::Full(full));
                }
                state.staged_bytes += name.len;
                state.staged.insert(name, (writing.content, expires));
                Ok(Some(expires))
            }
        }
    }

    fn names(
        &self,
        after: Option<&BlobRef>,
        max: usize,
        out: &mut Vec<(BlobRef, Option<Timestamp>)>,
    ) -> Result<bool, StoreError> {
        let state = self.lock();
        let mut all: BTreeMap<([u8; 32], u64), Option<Timestamp>> = BTreeMap::new();
        for blob in state.stored.keys() {
            if after.is_none_or(|a| (blob.hash, blob.len) > (a.hash, a.len)) {
                all.insert((blob.hash, blob.len), None);
            }
        }
        for (blob, (_, expires)) in &state.staged {
            if after.is_none_or(|a| (blob.hash, blob.len) > (a.hash, a.len)) {
                all.entry((blob.hash, blob.len)).or_insert(Some(*expires));
            }
        }
        let mut added = 0;
        for ((hash, len), staged) in all {
            if added < max {
                out.push((BlobRef { hash, len }, staged));
                added += 1;
            } else {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn scope_check(&self) -> u64 {
        self.lock().config.scope.check_value()
    }

    fn admits_for(&self, tenant: &[u8], blob: &BlobRef) -> bool {
        self.lock().config.scope.namer(tenant).admits(blob)
    }

    fn joined(&self) -> Result<bool, StoreError> {
        Ok(self.lock().joined)
    }

    fn mark_joined(&mut self) -> Result<(), StoreError> {
        self.lock().joined = true;
        Ok(())
    }

    fn sync_mark(&self, partition: PartitionId) -> Result<Option<Lsn>, StoreError> {
        Ok(self.lock().sync_marks.get(&partition).copied())
    }

    fn save_sync_mark(&mut self, partition: PartitionId, upto: Lsn) -> Result<(), StoreError> {
        self.lock().sync_marks.insert(partition, upto);
        Ok(())
    }

    fn clear_sync_mark(&mut self, partition: PartitionId) -> Result<(), StoreError> {
        self.lock().sync_marks.remove(&partition);
        Ok(())
    }

    fn quarantine(&mut self, blob: &BlobRef) -> Result<Option<Option<Timestamp>>, StoreError> {
        let mut state = self.lock();
        let perm = state.stored.remove(blob).is_some();
        let staged = state.staged.get(blob).map(|(_, expires)| *expires);
        if staged.is_some() {
            state.unstage(blob);
        }
        if perm || staged.is_some() {
            state.joined = false;
        }
        if perm {
            Ok(Some(None))
        } else if let Some(expires) = staged {
            Ok(Some(Some(expires)))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_share_the_store() {
        let mut store = MemBlobStore::new();
        let watcher = store.clone();
        assert!(watcher.is_empty());
        let id = store.begin().unwrap();
        store.write(id, b"hello ").unwrap();
        assert_eq!(watcher.open_writes(), 1);
        // A second handle can carry on with the same write.
        let mut other = watcher.clone();
        other.write(id, b"world").unwrap();
        let blob = other.finish(id).unwrap();
        assert_eq!(blob.len, 11);
        assert_eq!(watcher.len(), 1);
        assert_eq!(watcher.refs(), vec![blob]);
        assert_eq!(watcher.get(&blob), Some(b"hello world".to_vec()));
        assert_eq!(watcher.open_writes(), 0);
        let mut buf = [0u8; 5];
        assert_eq!(store.read(&blob, 6, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"world");
        assert_eq!(store.read(&blob, 11, &mut buf).unwrap(), 0);
    }

    #[test]
    fn limits_are_enforced() {
        let config = BlobConfig {
            max_blob: 8,
            max_open_writes: 2,
            ..BlobConfig::default()
        };
        let mut store = MemBlobStore::with_config(config).unwrap();
        let first = store.begin().unwrap();
        let second = store.begin().unwrap();
        assert!(matches!(store.begin(), Err(StoreError::Invalid(_))));
        store.write(first, b"12345678").unwrap();
        assert!(matches!(
            store.write(second, b"123456789"),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(store.finish(second), Err(StoreError::Invalid(_))));
        assert_eq!(store.open_writes(), 1);
        assert_eq!(store.finish(first).unwrap().len, 8);
        assert!(
            MemBlobStore::with_config(BlobConfig {
                max_blob: 8,
                max_open_writes: 0,
                ..BlobConfig::default()
            })
            .is_err()
        );
    }

    #[test]
    fn a_store_gives_as_many_handles_as_writes_it_allows_at_once() {
        let config = BlobConfig {
            max_blob: 8,
            max_open_writes: 2,
            ..BlobConfig::default()
        };
        let store = MemBlobStore::with_config(config).unwrap();
        let mut other = store.share().expect("a second handle");
        assert!(
            store.share().is_none(),
            "two handles for two writes at once"
        );
        let id = other.begin().unwrap();
        other.write(id, b"abc").unwrap();
        let blob = other.finish(id).unwrap();
        assert_eq!(store.get(&blob), Some(b"abc".to_vec()));
        drop(other);
        assert!(
            store.share().is_some(),
            "a dropped handle makes room for another"
        );
    }

    #[test]
    fn an_unknown_blob_is_not_found() {
        let store = MemBlobStore::new();
        let blob = BlobRef {
            hash: [1; 32],
            len: 4,
        };
        assert!(!store.contains(&blob).unwrap());
        assert!(matches!(
            store.read(&blob, 0, &mut [0u8; 4]),
            Err(StoreError::NotFound)
        ));
    }

    fn stage(
        store: &mut MemBlobStore,
        tenant: &[u8],
        content: &[u8],
        expires: u64,
    ) -> Result<BlobRef, StoreError> {
        let id = store.begin_for(tenant)?;
        store.write(id, content)?;
        store.finish_staged(id, Timestamp(expires))
    }

    #[test]
    fn staged_blobs_are_read_pinned_and_swept_as_in_the_file_store() {
        let config = BlobConfig {
            max_staged: 2,
            max_staged_bytes: 10,
            ..BlobConfig::default()
        };
        let mut store = MemBlobStore::with_config(config).unwrap();
        assert!(store.stages());
        let six = stage(&mut store, b"", b"123456", 1_000).unwrap();
        assert_eq!(store.get(&six), Some(b"123456".to_vec()));
        assert!(store.contains(&six).unwrap());
        assert!(
            store.refs().is_empty(),
            "a staged blob is not kept for good"
        );
        assert!(matches!(
            stage(&mut store, b"", b"12345", 1_000),
            Err(StoreError::Full(_))
        ));
        let four = stage(&mut store, b"", b"1234", 1_000).unwrap();
        assert!(matches!(
            stage(&mut store, b"", b"", 1_000),
            Err(StoreError::Full(_))
        ));
        assert_eq!(store.open_writes(), 0);
        assert_eq!(stage(&mut store, b"", b"1234", 2_000).unwrap(), four);
        assert_eq!(store.staged(), (2, 10));
        let mut out = Vec::new();
        let unknown = BlobRef {
            hash: [1; 32],
            len: 4,
        };
        store.pin(&[six, six, unknown], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Pinned, BlobPin::Kept, BlobPin::Missing]);
        assert_eq!(store.refs(), vec![six]);
        assert_eq!(stage(&mut store, b"", b"123456", 1).unwrap(), six);
        assert_eq!(
            store.staged(),
            (1, 4),
            "a blob kept for good is not staged again"
        );
        assert_eq!(store.sweep(Timestamp(2_000), 10).unwrap(), 0);
        assert_eq!(store.sweep(Timestamp(2_001), 10).unwrap(), 1);
        assert_eq!(store.get(&four), None);
        assert_eq!(store.get(&six), Some(b"123456".to_vec()));
        assert_eq!(store.pinned(3).unwrap(), Lsn::ZERO);
        store.save_pinned(3, Lsn(8)).unwrap();
        assert_eq!(store.clone().pinned(3).unwrap(), Lsn(8));
    }

    #[test]
    fn a_sweep_removes_the_earliest_expiry_first_as_the_file_store_does() {
        let mut store = MemBlobStore::new();
        for at in [3u64, 0, 4, 1, 2] {
            stage(&mut store, b"", &at.to_le_bytes(), 100 + at).unwrap();
        }
        assert_eq!(store.sweep(Timestamp(500), 2).unwrap(), 2);
        let mut left: Vec<u64> = store
            .staged_blobs()
            .into_iter()
            .map(|(_, expires)| expires.0)
            .collect();
        left.sort_unstable();
        assert_eq!(left, [102, 103, 104]);
    }

    #[test]
    fn tenant_keyed_names_keep_the_tenants_apart_as_in_the_file_store() {
        let config = BlobConfig {
            scope: crate::BlobScope::TenantKeyed {
                secret: crate::BlobSecret::new([5u8; 32]),
            },
            ..BlobConfig::default()
        };
        let mut store = MemBlobStore::with_config(config).unwrap();
        let shared = BlobRef {
            hash: Sha256::digest(b"secret-contract").into(),
            len: 15,
        };
        let id = store.begin_for(b"a").unwrap();
        store.write(id, b"secret-contract").unwrap();
        let a = store.finish(id).unwrap();
        let b = stage(&mut store, b"b", b"secret-contract", 1_000).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, shared);
        let mut buf = [0u8; 15];
        assert_eq!(store.read_for(b"a", &a, 0, &mut buf).unwrap(), 15);
        assert_eq!(&buf, b"secret-contract");
        assert_eq!(store.read_for(b"b", &b, 0, &mut buf).unwrap(), 15);
        for (tenant, name) in [(&b"b"[..], a), (b"a", b), (b"", a), (b"a", shared)] {
            assert!(!store.contains_for(tenant, &name).unwrap());
            assert!(matches!(
                store.read_for(tenant, &name, 0, &mut buf),
                Err(StoreError::NotFound)
            ));
        }
    }

    #[test]
    fn what_tenants_add_is_counted_only_under_a_limit_and_for_at_most_so_many_tenants() {
        let keyed = |limit| BlobConfig {
            scope: crate::BlobScope::TenantKeyed {
                secret: crate::BlobSecret::new([3u8; 32]),
            },
            max_added_bytes_per_tenant: limit,
            ..BlobConfig::default()
        };
        let keep = |store: &mut MemBlobStore, tenant: &[u8], content: &[u8]| {
            let id = store.begin_for(tenant).unwrap();
            store.write(id, content).unwrap();
            store.finish(id)
        };
        let mut store = MemBlobStore::with_config(keyed(None)).unwrap();
        keep(&mut store, b"a", b"not counted").unwrap();
        assert!(
            store.lock().added.is_empty(),
            "nothing is counted with no limit"
        );

        let mut store = MemBlobStore::with_config(keyed(Some(10))).unwrap();
        // A tenant refused for its own limit is not counted.
        let refused = keep(&mut store, b"c", b"past the limit");
        assert!(
            matches!(&refused, Err(StoreError::Invalid(why)) if why.contains("may add 10")),
            "{refused:?}"
        );
        assert!(store.lock().added.is_empty());
        keep(&mut store, b"a", b"counted").unwrap();
        // Other tenants add bytes until the store counts as many tenants as
        // it may.
        {
            let mut state = store.lock();
            for n in 0..65_535u64 {
                let mut key = [0xffu8; 32];
                key[..8].copy_from_slice(&n.to_le_bytes());
                state.added.insert(key, 1);
            }
        }
        // A tenant counted already goes on; a new one is refused, and told
        // why, and is not counted.
        keep(&mut store, b"a", b"up").unwrap();
        let refused = keep(&mut store, b"b", b"new");
        assert!(
            matches!(&refused, Err(StoreError::Invalid(why)) if why.contains("65536 tenants")),
            "{refused:?}"
        );
        assert_eq!(store.lock().added.len(), 65_536);
    }

    #[test]
    fn a_tenant_that_has_added_nothing_is_not_kept_among_the_counted() {
        let mut store = MemBlobStore::with_config(BlobConfig {
            scope: crate::BlobScope::TenantKeyed {
                secret: crate::BlobSecret::new([3u8; 32]),
            },
            max_added_bytes_per_tenant: Some(10),
            ..BlobConfig::default()
        })
        .unwrap();
        // An empty blob adds nothing, and nor does one that is there
        // already.
        let id = store.begin_for(b"a").unwrap();
        store.finish(id).unwrap();
        assert!(store.lock().added.is_empty());
        for _ in 0..2 {
            let id = store.begin_for(b"b").unwrap();
            store.write(id, b"kept").unwrap();
            store.finish(id).unwrap();
        }
        let counted: Vec<u64> = store.lock().added.values().copied().collect();
        assert_eq!(counted, [4]);
    }

    #[test]
    fn the_most_tenants_counted_is_a_setting_within_bounds() {
        let keyed = |most| BlobConfig {
            scope: crate::BlobScope::TenantKeyed {
                secret: crate::BlobSecret::new([3u8; 32]),
            },
            max_added_bytes_per_tenant: Some(100),
            max_counted_tenants: most,
            ..BlobConfig::default()
        };
        for most in [0, (1 << 24) + 1] {
            let refused = MemBlobStore::with_config(keyed(most)).err();
            assert!(
                matches!(&refused, Some(StoreError::Invalid(why)) if why.contains("max_counted_tenants")),
                "{most}: {refused:?}"
            );
        }
        let mut store = MemBlobStore::with_config(keyed(1)).unwrap();
        let mut keep = |tenant: &[u8], content: &[u8]| {
            let id = store.begin_for(tenant).unwrap();
            store.write(id, content).unwrap();
            store.finish(id)
        };
        keep(b"a", b"first").unwrap();
        let refused = keep(b"b", b"second");
        assert!(
            matches!(&refused, Err(StoreError::Invalid(why)) if why.contains("counts what 1 tenants add")),
            "{refused:?}"
        );
        keep(b"a", b"again").unwrap();
    }

    #[test]
    fn replication_methods_and_marks_work_on_mem_store() {
        let mut src = MemBlobStore::new();
        assert!(!src.shared_by_group());
        assert_eq!(src.scope_check(), 0);
        assert!(!src.joined().unwrap());
        src.mark_joined().unwrap();
        assert!(src.joined().unwrap());
        assert_eq!(src.sync_mark(0).unwrap(), None);
        src.save_sync_mark(0, Lsn(42)).unwrap();
        assert_eq!(src.sync_mark(0).unwrap(), Some(Lsn(42)));
        src.clear_sync_mark(0).unwrap();
        assert_eq!(src.sync_mark(0).unwrap(), None);

        let w1 = src.begin().unwrap();
        src.write(w1, b"permanent-body").unwrap();
        let b1 = src.finish(w1).unwrap();
        let w2 = src.begin().unwrap();
        src.write(w2, b"staged-body").unwrap();
        let b2 = src.finish_staged(w2, Timestamp(500)).unwrap();

        let st1 = src.stat(&b1).unwrap().unwrap();
        assert_eq!(st1.staged, None);
        let st2 = src.stat(&b2).unwrap().unwrap();
        assert_eq!(st2.staged, Some(Timestamp(500)));

        let mut dst = MemBlobStore::new();
        let mut buf = vec![0u8; b1.len as usize];
        assert_eq!(src.read_raw(&b1, 0, &mut buf).unwrap(), buf.len());
        let bad = dst.begin().unwrap();
        dst.write(bad, b"wrong-bytes!!!").unwrap();
        assert!(matches!(
            dst.finish_copy(bad, b1, st1.sha256, None),
            Err(StoreError::Invalid(_))
        ));
        assert!(dst.stat(&b1).unwrap().is_none());

        let c1 = dst.begin().unwrap();
        dst.write(c1, &buf).unwrap();
        assert_eq!(dst.finish_copy(c1, b1, st1.sha256, None).unwrap(), None);

        let c2 = dst.begin().unwrap();
        dst.write(c2, b"staged-body").unwrap();
        assert_eq!(
            dst.finish_copy(c2, b2, st2.sha256, Some(Timestamp(500)))
                .unwrap(),
            Some(Timestamp(500))
        );
        let c2_ext = dst.begin().unwrap();
        dst.write(c2_ext, b"staged-body").unwrap();
        assert_eq!(
            dst.finish_copy(c2_ext, b2, st2.sha256, Some(Timestamp(900)))
                .unwrap(),
            Some(Timestamp(900))
        );

        let mut page1 = Vec::new();
        let end1 = dst.names(None, 1, &mut page1).unwrap();
        assert_eq!(page1.len(), 1);
        assert!(!end1);
        let mut page2 = Vec::new();
        let end2 = dst.names(Some(&page1[0].0), 10, &mut page2).unwrap();
        assert_eq!(page2.len(), 1);
        assert!(end2);
        assert!((page1[0].0.hash, page1[0].0.len) < (page2[0].0.hash, page2[0].0.len));

        let mut keyed_store = MemBlobStore::with_config(BlobConfig {
            scope: crate::BlobScope::TenantKeyed {
                secret: crate::BlobSecret::new([3u8; 32]),
            },
            ..BlobConfig::default()
        })
        .unwrap();
        assert_ne!(keyed_store.scope_check(), 0);
        let wa = keyed_store.begin_for(b"a").unwrap();
        keyed_store.write(wa, b"tenant-body").unwrap();
        let ba = keyed_store.finish(wa).unwrap();
        assert!(keyed_store.admits_for(b"a", &ba));
        assert!(!keyed_store.admits_for(b"b", &ba));
        assert!(!keyed_store.admits_for(b"", &b1));
    }

    fn staged_upload(store: &mut MemBlobStore, content: &[u8], expires: u64) -> BlobRef {
        let id = store.begin().unwrap();
        store.write(id, content).unwrap();
        store.finish_staged(id, Timestamp(expires)).unwrap()
    }

    #[test]
    fn a_release_holds_a_blob_until_the_sweep_and_a_later_pin_keeps_it() {
        let mut store = MemBlobStore::new();
        let blob = staged_upload(&mut store, b"named twice", 1_000);
        let mut out = Vec::new();
        store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Pinned]);
        // Another upload is answered before the release.
        assert_eq!(staged_upload(&mut store, b"named twice", 2_000), blob);
        assert_eq!(
            store
                .release_placement_key_at(0, b"k1", Timestamp(10))
                .unwrap(),
            1
        );
        assert_eq!(store.sweep(Timestamp(2_000), 16).unwrap(), 0);
        out.clear();
        store.pin_for_key(1, b"k2", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Kept]);
        assert_eq!(store.sweep(Timestamp(u64::MAX), 16).unwrap(), 0);
        assert_eq!(store.get(&blob).unwrap(), b"named twice");
        // Once no fact names it, a sweep past the time it is held until
        // removes it.
        store
            .release_placement_key_at(1, b"k2", Timestamp(3_000))
            .unwrap();
        assert_eq!(store.sweep(Timestamp(3_000), 16).unwrap(), 0);
        assert_eq!(store.sweep(Timestamp(3_001), 16).unwrap(), 1);
        assert!(store.get(&blob).is_none());
    }

    #[test]
    fn a_release_removes_nothing_once_a_blob_was_kept_with_no_recorded_pin() {
        for how in ["finish", "pin", "keep_staged"] {
            let mut store = MemBlobStore::new();
            let blob = staged_upload(&mut store, b"kept for good", 1_000);
            let mut out = Vec::new();
            match how {
                "finish" => {
                    store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
                    let id = store.begin().unwrap();
                    store.write(id, b"kept for good").unwrap();
                    assert_eq!(store.finish(id).unwrap(), blob);
                }
                "pin" => {
                    store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
                    store.pin(&[blob], &mut out).unwrap();
                }
                _ => {
                    assert_eq!(store.keep_staged().unwrap(), 1);
                    store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
                }
            }
            assert_eq!(store.release_placement_key(0, b"k1").unwrap(), 1);
            store.sweep(Timestamp(u64::MAX), 16).unwrap();
            assert_eq!(store.get(&blob).unwrap(), b"kept for good", "{how}");
        }
    }
}
