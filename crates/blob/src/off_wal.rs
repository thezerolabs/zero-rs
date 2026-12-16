//! Off-WAL content-addressed [`BlobRef`] and verified local blob store.
//!
//! Large binary payloads must never enter WAL records or consensus frames.
//! Instead, callers stream payloads into an [`OffWalBlobSink`] (such as
//! [`ContentAddressedBlobStore`]), receive a fixed-size [`BlobRef`]
//! (`76` bytes encoded), and store only that compact reference in the WAL.
//!
//! > **Scope note:** [`ContentAddressedBlobStore`] (`ZROB` envelope,
//! > `76`-byte [`BlobRef`]) is a standalone library building block for
//! > embedders that manage `(NamespaceId, KeyScopeId)`-isolated local blob
//! > directories directly. `zero-rs-runtime` and `zero-rs-server` store
//! > product blobs in [`crate::FileBlobStore`] (`zr_core::BlobRef`) with
//! > staging, WAL pin tracking, sweeps, and `RuntimeWatermarkConfig` upload
//! > shedding (`RefusalCode::Overloaded` at `90%`).
//!
//! # On-disk Layout
//!
//! [`ContentAddressedBlobStore`] stores each `(NamespaceId, KeyScopeId)` pair
//! inside its own isolated subdirectory named
//! `ns_<namespace_hex32>_ks_<key_scope_hex32>`. Each committed blob lives under
//! `<sha256_hex64>-g<key_gen_hex8>.blob` and starts with an 88-byte
//! self-describing header followed immediately by the raw payload bytes:
//!
//! | Bytes  | Field                                                       |
//! |--------|-------------------------------------------------------------|
//! | 0..4   | Magic `ZROB`                                                |
//! | 4..8   | Format version `1` (big-endian `u32`)                       |
//! | 8..84  | Canonical 76-byte [`BlobRef`] encoding                      |
//! | 84..88 | CRC-32C over bytes `0..84` (big-endian `u32`)               |
//! | 88..   | Raw payload bytes (`size` bytes)                            |
//!
//! Writes stream into a temporary `tmp-<id>.part` file in the scope
//! subdirectory while computing SHA-256 on the fly, write the verified header,
//! `sync` the file, and atomically `rename` + `sync` the subdirectory. Reads
//! always verify the envelope header, namespace/scope/key-generation metadata,
//! exact payload length, and full streaming SHA-256 digest before returning
//! any bytes.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use zr_base::{KeyScopeId, NamespaceId, crc32c};
use zr_io::{Dir, File};

use crate::MAX_BLOB_BYTES;

/// Magic bytes of an on-disk off-WAL blob envelope.
const BLOB_ENVELOPE_MAGIC: [u8; 4] = *b"ZROB";

/// Format version of the on-disk off-WAL blob envelope.
const BLOB_ENVELOPE_VERSION: u32 = 1;

/// Exact byte length of the on-disk off-WAL blob envelope header preceding the
/// raw payload bytes (`4` magic + `4` version + `76` [`BlobRef`] + `4` CRC-32C).
pub const OFF_WAL_BLOB_HEADER_LEN: usize = 4 + 4 + BlobRef::ENCODED_LEN + 4;

/// Streaming I/O buffer size (64 KiB) used for hashing reads and writes.
const STREAM_CHUNK_LEN: usize = 64 * 1024;

/// Maximum attempts to pick an unused temporary file name in a scope directory.
const MAX_TEMP_ATTEMPTS: usize = 1024;

/// Compact, fixed-size off-WAL reference to a content-addressed blob.
///
/// Serializes to exactly [`BlobRef::ENCODED_LEN`] (`76`) bytes so large binary
/// payloads never enter WAL records or consensus frames while preserving full
/// content integrity and namespace/key-scope isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlobRef {
    /// SHA-256 content digest of the off-WAL payload.
    pub hash: [u8; 32],
    /// Exact payload length in bytes.
    pub size: u64,
    /// Namespace that owns this blob.
    pub namespace_id: NamespaceId,
    /// Cryptographic key scope governing this blob.
    pub key_scope: KeyScopeId,
    /// Key generation number within [`Self::key_scope`].
    pub key_gen: u32,
}

impl BlobRef {
    /// Exact byte length of the canonical big-endian binary encoding:
    /// `32` (`hash`) + `8` (`size`) + `16` (`namespace_id`) + `16` (`key_scope`)
    /// + `4` (`key_gen`) = `76` bytes.
    pub const ENCODED_LEN: usize = 76;

    /// Constructs a [`BlobRef`] from its component fields.
    pub const fn new(
        hash: [u8; 32],
        size: u64,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
    ) -> Self {
        Self {
            hash,
            size,
            namespace_id,
            key_scope,
            key_gen,
        }
    }

    /// Encodes this reference into its canonical fixed-size 76-byte wire form.
    ///
    /// Layout:
    /// - `0..32`: `hash`
    /// - `32..40`: `size` (big-endian `u64`)
    /// - `40..56`: `namespace_id` (big-endian 128-bit)
    /// - `56..72`: `key_scope` (big-endian 128-bit)
    /// - `72..76`: `key_gen` (big-endian `u32`)
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..32].copy_from_slice(&self.hash);
        out[32..40].copy_from_slice(&self.size.to_be_bytes());
        out[40..56].copy_from_slice(&self.namespace_id.to_be_bytes());
        out[56..72].copy_from_slice(&self.key_scope.to_be_bytes());
        out[72..76].copy_from_slice(&self.key_gen.to_be_bytes());
        out
    }

    /// Appends the canonical 76-byte encoding of this reference to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.encode());
    }

    /// Decodes a [`BlobRef`] from a slice of length exactly [`Self::ENCODED_LEN`].
    pub fn decode(bytes: &[u8]) -> Result<Self, OffWalBlobError> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(OffWalBlobError::InvalidEncoding {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[0..32]);
        let size = u64::from_be_bytes(bytes[32..40].try_into().expect("8 bytes"));
        let ns_bytes: [u8; 16] = bytes[40..56].try_into().expect("16 bytes");
        let ks_bytes: [u8; 16] = bytes[56..72].try_into().expect("16 bytes");
        let key_gen = u32::from_be_bytes(bytes[72..76].try_into().expect("4 bytes"));
        Ok(Self {
            hash,
            size,
            namespace_id: NamespaceId::from_be_bytes(ns_bytes),
            key_scope: KeyScopeId::from_be_bytes(ks_bytes),
            key_gen,
        })
    }

    /// Decodes a [`BlobRef`] from the front of `bytes`, returning the decoded
    /// reference along with the remaining trailing slice.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), OffWalBlobError> {
        if bytes.len() < Self::ENCODED_LEN {
            return Err(OffWalBlobError::InvalidEncoding {
                expected: Self::ENCODED_LEN,
                actual: bytes.len(),
            });
        }
        let (head, tail) = bytes.split_at(Self::ENCODED_LEN);
        Ok((Self::decode(head)?, tail))
    }

    /// Formats [`Self::hash`] as 64 lowercase hexadecimal digits.
    pub fn hash_hex(&self) -> String {
        hex_32(&self.hash)
    }

    /// Converts a [`zr_core::BlobRef`] into an off-WAL [`BlobRef`] bound to the
    /// supplied namespace, key scope, and key generation.
    pub const fn from_core(
        core_ref: zr_core::BlobRef,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
    ) -> Self {
        Self {
            hash: core_ref.hash,
            size: core_ref.len,
            namespace_id,
            key_scope,
            key_gen,
        }
    }

    /// Drops the namespace, key scope, and key generation metadata to obtain a
    /// bare [`zr_core::BlobRef`].
    pub const fn to_core(self) -> zr_core::BlobRef {
        zr_core::BlobRef {
            hash: self.hash,
            len: self.size,
        }
    }
}

const _: () = assert!(BlobRef::ENCODED_LEN == 76);
const _: () = assert!(OFF_WAL_BLOB_HEADER_LEN == 88);

impl fmt::Display for BlobRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ns:{}/ks:{}/g{}:{}:{}",
            self.namespace_id,
            self.key_scope,
            self.key_gen,
            self.hash_hex(),
            self.size
        )
    }
}

/// Typed errors returned by off-WAL blob encoding, storage, and verified reads.
#[derive(Debug)]
pub enum OffWalBlobError {
    /// Underlying filesystem or simulated disk I/O error.
    Io(io::Error),
    /// No blob exists for the requested [`BlobRef`].
    NotFound(BlobRef),
    /// Stored payload size differs from [`BlobRef::size`].
    SizeMismatch {
        /// Expected byte length from the caller's [`BlobRef`].
        expected: u64,
        /// Actual byte length observed on disk or in the header.
        actual: u64,
    },
    /// Computed SHA-256 digest of the payload differs from [`BlobRef::hash`].
    HashMismatch {
        /// Expected SHA-256 digest from the caller's [`BlobRef`].
        expected: [u8; 32],
        /// Actual SHA-256 digest computed from the stored bytes.
        actual: [u8; 32],
    },
    /// Stored or supplied blob belongs to a different [`NamespaceId`].
    NamespaceMismatch {
        /// Expected namespace identifier.
        expected: NamespaceId,
        /// Actual namespace identifier observed.
        actual: NamespaceId,
    },
    /// Stored or supplied blob belongs to a different [`KeyScopeId`].
    KeyScopeMismatch {
        /// Expected key-scope identifier.
        expected: KeyScopeId,
        /// Actual key-scope identifier observed.
        actual: KeyScopeId,
    },
    /// Stored blob carries a different key generation than requested.
    KeyGenMismatch {
        /// Expected key generation.
        expected: u32,
        /// Actual key generation recorded in the envelope.
        actual: u32,
    },
    /// On-disk blob envelope magic, version, or header checksum is invalid.
    CorruptEnvelope {
        /// Human-readable description of the envelope corruption.
        detail: String,
    },
    /// Binary [`BlobRef`] representation had an unexpected length.
    InvalidEncoding {
        /// Expected byte length (`76`).
        expected: usize,
        /// Actual byte length supplied.
        actual: usize,
    },
    /// Blob payload exceeds the store's configured size limit.
    TooLarge {
        /// Observed payload size in bytes.
        size: u64,
        /// Configured maximum payload size in bytes.
        max: u64,
    },
}

impl fmt::Display for OffWalBlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "off-WAL blob I/O error: {err}"),
            Self::NotFound(blob_ref) => write!(f, "off-WAL blob not found: {blob_ref}"),
            Self::SizeMismatch { expected, actual } => {
                write!(
                    f,
                    "off-WAL blob size mismatch: expected {expected} bytes, found {actual}"
                )
            }
            Self::HashMismatch { expected, actual } => {
                write!(
                    f,
                    "off-WAL blob SHA-256 mismatch: expected {}, found {}",
                    hex_32(expected),
                    hex_32(actual)
                )
            }
            Self::NamespaceMismatch { expected, actual } => {
                write!(
                    f,
                    "off-WAL blob namespace mismatch: expected {expected}, found {actual}"
                )
            }
            Self::KeyScopeMismatch { expected, actual } => {
                write!(
                    f,
                    "off-WAL blob key-scope mismatch: expected {expected}, found {actual}"
                )
            }
            Self::KeyGenMismatch { expected, actual } => {
                write!(
                    f,
                    "off-WAL blob key generation mismatch: expected {expected}, found {actual}"
                )
            }
            Self::CorruptEnvelope { detail } => {
                write!(f, "corrupt off-WAL blob envelope: {detail}")
            }
            Self::InvalidEncoding { expected, actual } => {
                write!(
                    f,
                    "invalid BlobRef encoding length: expected {expected} bytes, got {actual}"
                )
            }
            Self::TooLarge { size, max } => {
                write!(
                    f,
                    "off-WAL blob payload of {size} bytes exceeds limit of {max} bytes"
                )
            }
        }
    }
}

impl std::error::Error for OffWalBlobError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for OffWalBlobError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Write interface for an off-WAL content-addressed blob store.
pub trait OffWalBlobSink: Send + Sync {
    /// Streams payload bytes from `reader`, computing SHA-256 on the fly and
    /// durably persisting the blob under `(namespace_id, key_scope, key_gen)`.
    fn put_stream(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        reader: &mut dyn io::Read,
    ) -> Result<BlobRef, OffWalBlobError>;

    /// Persists an in-memory byte slice under `(namespace_id, key_scope, key_gen)`
    /// and returns its verified [`BlobRef`].
    fn put_bytes(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        bytes: &[u8],
    ) -> Result<BlobRef, OffWalBlobError> {
        let mut cursor = io::Cursor::new(bytes);
        self.put_stream(namespace_id, key_scope, key_gen, &mut cursor)
    }
}

impl<T: OffWalBlobSink + ?Sized> OffWalBlobSink for Arc<T> {
    fn put_stream(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        reader: &mut dyn io::Read,
    ) -> Result<BlobRef, OffWalBlobError> {
        (**self).put_stream(namespace_id, key_scope, key_gen, reader)
    }

    fn put_bytes(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        bytes: &[u8],
    ) -> Result<BlobRef, OffWalBlobError> {
        (**self).put_bytes(namespace_id, key_scope, key_gen, bytes)
    }
}

/// Verified read interface for an off-WAL content-addressed blob store.
pub trait OffWalBlobSource: Send + Sync {
    /// Reads and verifies the blob identified by `blob_ref`, rejecting missing
    /// objects, envelope corruption, size mismatches, SHA-256 mismatches, and
    /// namespace/key-scope/key-gen mismatches with a typed [`OffWalBlobError`].
    fn get_verified(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, OffWalBlobError>;

    /// Verifies that `blob_ref` belongs to `(expected_namespace, expected_scope)`
    /// before reading and verifying its payload.
    fn get_verified_in(
        &self,
        expected_namespace: NamespaceId,
        expected_scope: KeyScopeId,
        blob_ref: &BlobRef,
    ) -> Result<Vec<u8>, OffWalBlobError> {
        if blob_ref.namespace_id != expected_namespace {
            return Err(OffWalBlobError::NamespaceMismatch {
                expected: expected_namespace,
                actual: blob_ref.namespace_id,
            });
        }
        if blob_ref.key_scope != expected_scope {
            return Err(OffWalBlobError::KeyScopeMismatch {
                expected: expected_scope,
                actual: blob_ref.key_scope,
            });
        }
        self.get_verified(blob_ref)
    }

    /// Reads, fully verifies, and writes the payload of `blob_ref` into `writer`.
    ///
    /// Verification completes before any byte is written to `writer`, so the
    /// caller never observes corrupted data on error.
    fn read_verified_into(
        &self,
        blob_ref: &BlobRef,
        writer: &mut dyn io::Write,
    ) -> Result<u64, OffWalBlobError> {
        let payload = self.get_verified(blob_ref)?;
        writer.write_all(&payload)?;
        Ok(payload.len() as u64)
    }

    /// Returns `true` if a committed blob file is present for `blob_ref` in its
    /// namespace and key scope.
    fn contains(&self, blob_ref: &BlobRef) -> Result<bool, OffWalBlobError>;
}

impl<T: OffWalBlobSource + ?Sized> OffWalBlobSource for Arc<T> {
    fn get_verified(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, OffWalBlobError> {
        (**self).get_verified(blob_ref)
    }

    fn get_verified_in(
        &self,
        expected_namespace: NamespaceId,
        expected_scope: KeyScopeId,
        blob_ref: &BlobRef,
    ) -> Result<Vec<u8>, OffWalBlobError> {
        (**self).get_verified_in(expected_namespace, expected_scope, blob_ref)
    }

    fn read_verified_into(
        &self,
        blob_ref: &BlobRef,
        writer: &mut dyn io::Write,
    ) -> Result<u64, OffWalBlobError> {
        (**self).read_verified_into(blob_ref, writer)
    }

    fn contains(&self, blob_ref: &BlobRef) -> Result<bool, OffWalBlobError> {
        (**self).contains(blob_ref)
    }
}

/// Local [`Dir`]-backed content-addressed off-WAL blob store.
///
/// Runs identically on real disks ([`zr_io::StdDir`]) and deterministic
/// simulated disks ([`zr_io::SimDisk`]).
pub struct ContentAddressedBlobStore {
    root: Arc<dyn Dir>,
    max_blob_bytes: u64,
    next_tmp_id: AtomicU64,
    subdirs: Mutex<HashMap<(NamespaceId, KeyScopeId), Arc<dyn Dir>>>,
}

impl ContentAddressedBlobStore {
    /// Opens an off-WAL blob store rooted at `root` with the default maximum
    /// payload size ([`MAX_BLOB_BYTES`]).
    ///
    /// Performs no writes on open, so read-only lookups work against
    /// [`zr_io::ReadOnlyDir`] as well.
    pub fn open(root: Arc<dyn Dir>) -> Self {
        Self::open_with_limit(root, MAX_BLOB_BYTES)
    }

    /// Opens an off-WAL blob store rooted at `root` enforcing `max_blob_bytes`
    /// as the maximum payload size accepted by [`OffWalBlobSink::put_stream`].
    pub fn open_with_limit(root: Arc<dyn Dir>, max_blob_bytes: u64) -> Self {
        Self {
            root,
            max_blob_bytes: max_blob_bytes.min(MAX_BLOB_BYTES),
            next_tmp_id: AtomicU64::new(0),
            subdirs: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the maximum payload length in bytes accepted by this store.
    pub const fn max_blob_bytes(&self) -> u64 {
        self.max_blob_bytes
    }

    /// Returns the deterministic subdirectory name isolating `(namespace_id, key_scope)`.
    pub fn scope_dir_name(namespace_id: NamespaceId, key_scope: KeyScopeId) -> String {
        format!("ns_{namespace_id}_ks_{key_scope}")
    }

    /// Returns the deterministic file name for `(hash, key_gen)` inside its
    /// scope subdirectory.
    pub fn blob_file_name(hash: &[u8; 32], key_gen: u32) -> String {
        format!("{}-g{key_gen:08x}.blob", hex_32(hash))
    }

    fn ensure_subdir(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
    ) -> Result<Arc<dyn Dir>, OffWalBlobError> {
        let mut guard = self.subdirs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dir) = guard.get(&(namespace_id, key_scope)) {
            return Ok(dir.clone());
        }
        let name = Self::scope_dir_name(namespace_id, key_scope);
        let dir = self.root.subdir(&name)?;
        self.root.sync()?;
        guard.insert((namespace_id, key_scope), dir.clone());
        Ok(dir)
    }

    fn lookup_subdir(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
    ) -> Result<Option<Arc<dyn Dir>>, OffWalBlobError> {
        if let Some(dir) = self
            .subdirs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(namespace_id, key_scope))
            .cloned()
        {
            return Ok(Some(dir));
        }
        let name = Self::scope_dir_name(namespace_id, key_scope);
        match self.root.open_subdir(&name) {
            Ok(Some(dir)) => {
                self.subdirs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert((namespace_id, key_scope), dir.clone());
                Ok(Some(dir))
            }
            Ok(None) => Ok(None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(OffWalBlobError::Io(err)),
        }
    }

    fn create_temp_file(
        &self,
        subdir: &dyn Dir,
    ) -> Result<(String, Box<dyn File>), OffWalBlobError> {
        for _ in 0..MAX_TEMP_ATTEMPTS {
            let id = self.next_tmp_id.fetch_add(1, Ordering::Relaxed);
            let name = format!("tmp-{id:020}.part");
            match subdir.create(&name) {
                Ok(file) => return Ok((name, file)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(OffWalBlobError::Io(err)),
            }
        }
        Err(OffWalBlobError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted temporary file names in off-WAL blob directory",
        )))
    }
}

impl OffWalBlobSink for ContentAddressedBlobStore {
    fn put_stream(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        reader: &mut dyn io::Read,
    ) -> Result<BlobRef, OffWalBlobError> {
        let subdir = self.ensure_subdir(namespace_id, key_scope)?;
        let (tmp_name, mut file) = self.create_temp_file(subdir.as_ref())?;

        let write_result = (|| -> Result<BlobRef, OffWalBlobError> {
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; STREAM_CHUNK_LEN];
            let mut written: u64 = 0;
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(OffWalBlobError::Io(err)),
                };
                let next_size = written
                    .checked_add(n as u64)
                    .ok_or(OffWalBlobError::TooLarge {
                        size: u64::MAX,
                        max: self.max_blob_bytes,
                    })?;
                if next_size > self.max_blob_bytes {
                    return Err(OffWalBlobError::TooLarge {
                        size: next_size,
                        max: self.max_blob_bytes,
                    });
                }
                let chunk = &buf[..n];
                hasher.update(chunk);
                file.write_at(OFF_WAL_BLOB_HEADER_LEN as u64 + written, chunk)?;
                written = next_size;
            }

            let hash: [u8; 32] = hasher.finalize().into();
            let blob_ref = BlobRef::new(hash, written, namespace_id, key_scope, key_gen);
            let header = encode_blob_header(&blob_ref);
            file.write_at(0, &header)?;
            file.sync()?;
            Ok(blob_ref)
        })();

        drop(file);

        let blob_ref = match write_result {
            Ok(blob_ref) => blob_ref,
            Err(err) => {
                let _ = subdir.remove(&tmp_name);
                return Err(err);
            }
        };

        let final_name = Self::blob_file_name(&blob_ref.hash, blob_ref.key_gen);
        if subdir.exists(&final_name)?
            && let Ok(existing) = subdir.open(&final_name)
            && verify_blob_file(existing.as_ref(), &blob_ref).is_ok()
        {
            // Identical verified blob is already durably committed; deduplicate.
            let _ = subdir.remove(&tmp_name);
            return Ok(blob_ref);
        }

        if let Err(err) = subdir.rename(&tmp_name, &final_name) {
            let _ = subdir.remove(&tmp_name);
            return Err(OffWalBlobError::Io(err));
        }
        subdir.sync()?;
        Ok(blob_ref)
    }
}

impl OffWalBlobSource for ContentAddressedBlobStore {
    fn get_verified(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, OffWalBlobError> {
        let Some(subdir) = self.lookup_subdir(blob_ref.namespace_id, blob_ref.key_scope)? else {
            return Err(OffWalBlobError::NotFound(*blob_ref));
        };
        let final_name = Self::blob_file_name(&blob_ref.hash, blob_ref.key_gen);
        let file = match subdir.open(&final_name) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(OffWalBlobError::NotFound(*blob_ref));
            }
            Err(err) => return Err(OffWalBlobError::Io(err)),
        };
        read_and_verify_blob_file(file.as_ref(), blob_ref)
    }

    fn contains(&self, blob_ref: &BlobRef) -> Result<bool, OffWalBlobError> {
        let Some(subdir) = self.lookup_subdir(blob_ref.namespace_id, blob_ref.key_scope)? else {
            return Ok(false);
        };
        let final_name = Self::blob_file_name(&blob_ref.hash, blob_ref.key_gen);
        Ok(subdir.exists(&final_name)?)
    }
}

type MemBlobKey = (NamespaceId, KeyScopeId, [u8; 32], u32);
type MemBlobEntry = (BlobRef, Vec<u8>);

/// In-memory content-addressed off-WAL blob store for unit tests and ephemeral
/// staging pipelines.
#[derive(Debug)]
pub struct MemOffWalBlobStore {
    max_blob_bytes: u64,
    blobs: Mutex<HashMap<MemBlobKey, MemBlobEntry>>,
}

impl Default for MemOffWalBlobStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemOffWalBlobStore {
    /// Creates an empty in-memory off-WAL blob store with the default size limit.
    pub fn new() -> Self {
        Self::with_limit(MAX_BLOB_BYTES)
    }

    /// Creates an empty in-memory off-WAL blob store enforcing `max_blob_bytes`.
    pub fn with_limit(max_blob_bytes: u64) -> Self {
        Self {
            max_blob_bytes: max_blob_bytes.min(MAX_BLOB_BYTES),
            blobs: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the number of distinct `(namespace_id, key_scope, hash, key_gen)`
    /// blobs currently held.
    pub fn len(&self) -> usize {
        self.blobs.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Returns `true` when no blobs are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl OffWalBlobSink for MemOffWalBlobStore {
    fn put_stream(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        reader: &mut dyn io::Read,
    ) -> Result<BlobRef, OffWalBlobError> {
        let mut hasher = Sha256::new();
        let mut payload = Vec::new();
        let mut chunk = vec![0u8; STREAM_CHUNK_LEN];
        loop {
            let n = match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(OffWalBlobError::Io(err)),
            };
            let next_size =
                (payload.len() as u64)
                    .checked_add(n as u64)
                    .ok_or(OffWalBlobError::TooLarge {
                        size: u64::MAX,
                        max: self.max_blob_bytes,
                    })?;
            if next_size > self.max_blob_bytes {
                return Err(OffWalBlobError::TooLarge {
                    size: next_size,
                    max: self.max_blob_bytes,
                });
            }
            hasher.update(&chunk[..n]);
            payload.extend_from_slice(&chunk[..n]);
        }
        let hash: [u8; 32] = hasher.finalize().into();
        let blob_ref = BlobRef::new(hash, payload.len() as u64, namespace_id, key_scope, key_gen);
        let key = (namespace_id, key_scope, hash, key_gen);
        self.blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_insert((blob_ref, payload));
        Ok(blob_ref)
    }
}

impl OffWalBlobSource for MemOffWalBlobStore {
    fn get_verified(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, OffWalBlobError> {
        let key = (
            blob_ref.namespace_id,
            blob_ref.key_scope,
            blob_ref.hash,
            blob_ref.key_gen,
        );
        let (stored_ref, payload) = {
            let guard = self.blobs.lock().unwrap_or_else(|e| e.into_inner());
            let Some((stored_ref, payload)) = guard.get(&key) else {
                return Err(OffWalBlobError::NotFound(*blob_ref));
            };
            (*stored_ref, payload.clone())
        };
        check_ref_metadata(&stored_ref, blob_ref)?;
        if payload.len() as u64 != blob_ref.size {
            return Err(OffWalBlobError::SizeMismatch {
                expected: blob_ref.size,
                actual: payload.len() as u64,
            });
        }
        let actual_hash: [u8; 32] = Sha256::digest(&payload).into();
        if actual_hash != blob_ref.hash {
            return Err(OffWalBlobError::HashMismatch {
                expected: blob_ref.hash,
                actual: actual_hash,
            });
        }
        Ok(payload)
    }

    fn contains(&self, blob_ref: &BlobRef) -> Result<bool, OffWalBlobError> {
        let key = (
            blob_ref.namespace_id,
            blob_ref.key_scope,
            blob_ref.hash,
            blob_ref.key_gen,
        );
        Ok(self
            .blobs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&key))
    }
}

fn encode_blob_header(blob_ref: &BlobRef) -> [u8; OFF_WAL_BLOB_HEADER_LEN] {
    let mut header = [0u8; OFF_WAL_BLOB_HEADER_LEN];
    header[0..4].copy_from_slice(&BLOB_ENVELOPE_MAGIC);
    header[4..8].copy_from_slice(&BLOB_ENVELOPE_VERSION.to_be_bytes());
    header[8..8 + BlobRef::ENCODED_LEN].copy_from_slice(&blob_ref.encode());
    let crc = crc32c(&header[0..OFF_WAL_BLOB_HEADER_LEN - 4]);
    header[OFF_WAL_BLOB_HEADER_LEN - 4..OFF_WAL_BLOB_HEADER_LEN]
        .copy_from_slice(&crc.to_be_bytes());
    header
}

fn decode_blob_header(header: &[u8; OFF_WAL_BLOB_HEADER_LEN]) -> Result<BlobRef, OffWalBlobError> {
    if header[0..4] != BLOB_ENVELOPE_MAGIC {
        return Err(OffWalBlobError::CorruptEnvelope {
            detail: "invalid off-WAL blob envelope magic".to_string(),
        });
    }
    let version = u32::from_be_bytes(header[4..8].try_into().expect("4 bytes"));
    if version != BLOB_ENVELOPE_VERSION {
        return Err(OffWalBlobError::CorruptEnvelope {
            detail: format!("unsupported off-WAL blob envelope version {version}"),
        });
    }
    let expected_crc = u32::from_be_bytes(
        header[OFF_WAL_BLOB_HEADER_LEN - 4..OFF_WAL_BLOB_HEADER_LEN]
            .try_into()
            .expect("4 bytes"),
    );
    let actual_crc = crc32c(&header[0..OFF_WAL_BLOB_HEADER_LEN - 4]);
    if actual_crc != expected_crc {
        return Err(OffWalBlobError::CorruptEnvelope {
            detail: format!(
                "envelope header CRC-32C mismatch: expected {expected_crc:#010x}, computed {actual_crc:#010x}"
            ),
        });
    }
    BlobRef::decode(&header[8..8 + BlobRef::ENCODED_LEN])
}

fn check_ref_metadata(stored: &BlobRef, requested: &BlobRef) -> Result<(), OffWalBlobError> {
    if stored.namespace_id != requested.namespace_id {
        return Err(OffWalBlobError::NamespaceMismatch {
            expected: requested.namespace_id,
            actual: stored.namespace_id,
        });
    }
    if stored.key_scope != requested.key_scope {
        return Err(OffWalBlobError::KeyScopeMismatch {
            expected: requested.key_scope,
            actual: stored.key_scope,
        });
    }
    if stored.key_gen != requested.key_gen {
        return Err(OffWalBlobError::KeyGenMismatch {
            expected: requested.key_gen,
            actual: stored.key_gen,
        });
    }
    if stored.size != requested.size {
        return Err(OffWalBlobError::SizeMismatch {
            expected: requested.size,
            actual: stored.size,
        });
    }
    if stored.hash != requested.hash {
        return Err(OffWalBlobError::HashMismatch {
            expected: requested.hash,
            actual: stored.hash,
        });
    }
    Ok(())
}

fn read_exact_at(file: &dyn File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.read_at(offset + done as u64, &mut buf[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

fn verify_blob_header_and_len(file: &dyn File, blob_ref: &BlobRef) -> Result<(), OffWalBlobError> {
    let file_len = file.len()?;
    if file_len < OFF_WAL_BLOB_HEADER_LEN as u64 {
        return Err(OffWalBlobError::CorruptEnvelope {
            detail: format!(
                "blob file truncated to {file_len} bytes (smaller than {OFF_WAL_BLOB_HEADER_LEN}-byte header)"
            ),
        });
    }
    let mut header = [0u8; OFF_WAL_BLOB_HEADER_LEN];
    let got = read_exact_at(file, 0, &mut header)?;
    if got < OFF_WAL_BLOB_HEADER_LEN {
        return Err(OffWalBlobError::CorruptEnvelope {
            detail: format!(
                "short read on blob envelope header: read {got} of {OFF_WAL_BLOB_HEADER_LEN} bytes"
            ),
        });
    }
    let stored_ref = decode_blob_header(&header)?;
    check_ref_metadata(&stored_ref, blob_ref)?;

    let actual_payload_len = file_len - OFF_WAL_BLOB_HEADER_LEN as u64;
    if actual_payload_len != blob_ref.size {
        return Err(OffWalBlobError::SizeMismatch {
            expected: blob_ref.size,
            actual: actual_payload_len,
        });
    }
    Ok(())
}

fn verify_blob_file(file: &dyn File, blob_ref: &BlobRef) -> Result<(), OffWalBlobError> {
    verify_blob_header_and_len(file, blob_ref)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_LEN];
    let mut read_so_far: u64 = 0;
    while read_so_far < blob_ref.size {
        let want = (blob_ref.size - read_so_far).min(buf.len() as u64) as usize;
        let got = read_exact_at(
            file,
            OFF_WAL_BLOB_HEADER_LEN as u64 + read_so_far,
            &mut buf[..want],
        )?;
        if got == 0 {
            return Err(OffWalBlobError::SizeMismatch {
                expected: blob_ref.size,
                actual: read_so_far,
            });
        }
        hasher.update(&buf[..got]);
        read_so_far += got as u64;
    }
    let actual_hash: [u8; 32] = hasher.finalize().into();
    if actual_hash != blob_ref.hash {
        return Err(OffWalBlobError::HashMismatch {
            expected: blob_ref.hash,
            actual: actual_hash,
        });
    }
    Ok(())
}

fn read_and_verify_blob_file(
    file: &dyn File,
    blob_ref: &BlobRef,
) -> Result<Vec<u8>, OffWalBlobError> {
    verify_blob_header_and_len(file, blob_ref)?;
    let total_len = usize::try_from(blob_ref.size).map_err(|_| OffWalBlobError::TooLarge {
        size: blob_ref.size,
        max: usize::MAX as u64,
    })?;
    let mut out = vec![0u8; total_len];
    let mut hasher = Sha256::new();
    let mut read_so_far = 0usize;
    while read_so_far < total_len {
        let want = (total_len - read_so_far).min(STREAM_CHUNK_LEN);
        let slice = &mut out[read_so_far..read_so_far + want];
        let got = read_exact_at(
            file,
            OFF_WAL_BLOB_HEADER_LEN as u64 + read_so_far as u64,
            slice,
        )?;
        if got == 0 {
            return Err(OffWalBlobError::SizeMismatch {
                expected: blob_ref.size,
                actual: read_so_far as u64,
            });
        }
        hasher.update(&slice[..got]);
        read_so_far += got;
    }
    let actual_hash: [u8; 32] = hasher.finalize().into();
    if actual_hash != blob_ref.hash {
        return Err(OffWalBlobError::HashMismatch {
            expected: blob_ref.hash,
            actual: actual_hash,
        });
    }
    Ok(out)
}

fn hex_32(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_io::{SimClock, SimDisk};

    #[test]
    fn blob_ref_canonical_encoding_is_76_bytes_and_round_trips() {
        let mut hash = [0u8; 32];
        for (idx, byte) in hash.iter_mut().enumerate() {
            *byte = (idx as u8).wrapping_mul(13).wrapping_add(5);
        }
        let blob_ref = BlobRef::new(
            hash,
            1_048_576,
            NamespaceId::new(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210),
            KeyScopeId::new(0x1111_2222_3333_4444_5555_6666_7777_8888),
            42,
        );
        let encoded = blob_ref.encode();
        assert_eq!(encoded.len(), BlobRef::ENCODED_LEN);
        assert_eq!(encoded.len(), 76);

        let decoded = BlobRef::decode(&encoded).unwrap();
        assert_eq!(decoded, blob_ref);

        let mut framed = Vec::new();
        blob_ref.encode_into(&mut framed);
        framed.extend_from_slice(b"tail-meta");
        let (prefix_ref, tail) = BlobRef::decode_prefix(&framed).unwrap();
        assert_eq!(prefix_ref, blob_ref);
        assert_eq!(tail, b"tail-meta");

        assert!(matches!(
            BlobRef::decode(&encoded[..75]),
            Err(OffWalBlobError::InvalidEncoding {
                expected: 76,
                actual: 75
            })
        ));
    }

    #[test]
    fn dir_store_streaming_write_dedup_and_corruption_rejection() {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(11, clock);
        let store = ContentAddressedBlobStore::open(disk.dir("off_wal"));
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(7);

        let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let mut stream = io::Cursor::new(payload.as_slice());
        let first_ref = store.put_stream(ns, ks, 3, &mut stream).unwrap();
        let second_ref = store.put_bytes(ns, ks, 3, &payload).unwrap();
        assert_eq!(first_ref, second_ref);
        assert!(store.contains(&first_ref).unwrap());
        assert_eq!(store.get_verified(&first_ref).unwrap(), payload);

        // Tampered size in BlobRef must be rejected with SizeMismatch.
        let mut wrong_size = first_ref;
        wrong_size.size += 1;
        assert!(matches!(
            store.get_verified(&wrong_size),
            Err(OffWalBlobError::SizeMismatch { .. })
        ));

        // Flip a payload bit on disk -> HashMismatch.
        let scope_dir = format!(
            "off_wal/{}",
            ContentAddressedBlobStore::scope_dir_name(ns, ks)
        );
        let fname = ContentAddressedBlobStore::blob_file_name(&first_ref.hash, first_ref.key_gen);
        assert!(disk.corrupt(
            &scope_dir,
            &fname,
            OFF_WAL_BLOB_HEADER_LEN as u64 + 99,
            0x04
        ));
        assert!(matches!(
            store.get_verified(&first_ref),
            Err(OffWalBlobError::HashMismatch { .. })
        ));

        // Re-putting identical content self-heals the damaged file atomically.
        let healed = store.put_bytes(ns, ks, 3, &payload).unwrap();
        assert_eq!(healed, first_ref);
        assert_eq!(store.get_verified(&healed).unwrap(), payload);
    }

    #[test]
    fn mem_store_respects_size_limit_and_scope_checks() {
        let store = MemOffWalBlobStore::with_limit(16);
        let ns_a = NamespaceId::new(10);
        let ns_b = NamespaceId::new(20);
        let ks = KeyScopeId::new(1);

        assert!(matches!(
            store.put_bytes(ns_a, ks, 0, &[1u8; 17]),
            Err(OffWalBlobError::TooLarge { size: 17, max: 16 })
        ));
        let blob_ref = store.put_bytes(ns_a, ks, 0, b"hello").unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.get_verified_in(ns_a, ks, &blob_ref).unwrap(),
            b"hello"
        );
        assert!(matches!(
            store.get_verified_in(ns_b, ks, &blob_ref),
            Err(OffWalBlobError::NamespaceMismatch { .. })
        ));
    }
}
