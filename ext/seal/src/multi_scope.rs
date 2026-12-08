//! Two-level multi-scope key ring, Layer-1 `zr-state` block sealing, Layer-2
//! per-record `SaltResolver` encryption with typed erasure, lazy compaction
//! re-encryption (`raise_floor`), and non-blocking scope withholding
//! (`SetAside::Withheld` / `KeyWithheld`).
//!
//! # Architecture
//!
//! Keys are indexed by `(NamespaceId, KeyScopeId, key_gen: u32)`:
//!
//! * **Layer 1 (whole-block storage encryption):** [`MultiScopeKeyRing`]
//!   implements [`zr_state::sealed_block::BlockSealer`], encrypting complete
//!   `zr-state` data, index, filter, range, and footer blocks with an
//!   HKDF-derived block AEAD key (`AES-256-GCM` or `ChaCha20-Poly1305`) bound
//!   to the canonical [`SealedFrameHeader`] and `(run_id, slot, kind)` AAD.
//!   All keys stay opaque on disk while binary search and prefix scans run at
//!   full speed in RAM after decryption.
//! * **Layer 2 (per-record subkey derivation & cryptographic erasure):**
//!   [`MultiScopeKeyRing::seal_record`] and [`MultiScopeKeyRing::open_record`]
//!   consult a generic [`SaltResolver`] for `(namespace_id, key_scope, record_id)`
//!   and derive a per-record symmetric AEAD subkey via HKDF-SHA256
//!   (`scope_key`, info = `key_gen || record_id || salt_mode || sub_salt || nonce`)
//!   using fast symmetric primitives only (never asymmetric crypto per record)
//!   and injected [`Entropy`] for nonces (100% deterministic under `SimRng`).
//! * **Typed erasure:** when [`SaltResolver::resolve_salt`] reports
//!   [`SaltLookup::Erased`], [`MultiScopeKeyRing::open_record`], WAL replay,
//!   and compaction helpers return typed [`SealOpenError::RecordErased`] —
//!   never [`SealOpenError::CorruptFrame`].
//! * **Lazy compaction re-encryption:** [`MultiScopeKeyRing::raise_floor`]
//!   monotonically raises the minimum `key_gen` for a scope while retaining
//!   older keys until compaction lazily re-encrypts old runs onto the active
//!   generation and [`MultiScopeKeyRing::retire_below_floor`] wipes and drops
//!   retired keys.
//! * **Scope withholding isolation:** [`MultiScopeKeyRing::revoke_or_withhold`]
//!   places a single scope into a withheld state so operations on that scope
//!   return [`SealOpenError::KeyWithheld`] / [`BlockSealError::KeyWithheld`]
//!   and map cleanly to [`SetAside::Withheld`], while every other scope on the
//!   same ring continues unimpeded.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use aws_lc_rs::{aead, hkdf};
use zr_base::wipe::Wiped;
use zr_base::{Entropy, EntropyError, KeyScopeId, NamespaceId, OsEntropy};
use zr_state::format::Settings;
use zr_state::run::RunSpec;
pub use zr_state::sealed_block::SetAside;
use zr_state::sealed_block::{
    BlockContext, BlockScope, BlockSealError, BlockSealHeader, BlockSealer, SEALED_BLOCK_OVERHEAD,
    SealedCompactionOptions, SealedCompactionOutcome, SealedRunError, SealedRunImage,
    ValueCompaction, compact_sealed_runs_with,
};
pub use zr_wire::sealed_frame::{
    ALG_AES_256_GCM, ALG_CHACHA20_POLY1305, ALG_RESERVED_START, SEALED_FRAME_MAGIC,
    SEALED_FRAME_PREFIX_LEN, SEALED_FRAME_VERSION, SealedFrameError, SealedFrameHeader,
};

/// Exact byte length of every symmetric scope key (256 bits).
pub const MULTI_SCOPE_KEY_LEN: usize = 32;

/// Exact byte length of a per-record erasure salt (256 bits).
pub const SUB_SALT_LEN: usize = 32;

/// AEAD nonce length in bytes (96 bits).
pub const RECORD_NONCE_LEN: usize = 12;

/// AEAD authentication tag length in bytes (128 bits).
pub const RECORD_TAG_LEN: usize = 16;

/// Fixed byte length of the Layer-2 sealed record header before ciphertext:
/// `framed header (43 B) + record_id (8 B) + flags (1 B) + nonce (12 B)`.
pub const RECORD_HEADER_LEN: usize = SealedFrameHeader::FRAMED_LEN + 8 + 1 + RECORD_NONCE_LEN;

/// Total byte overhead of a Layer-2 sealed record (`RECORD_HEADER_LEN + RECORD_TAG_LEN`).
pub const RECORD_OVERHEAD: usize = RECORD_HEADER_LEN + RECORD_TAG_LEN;

/// Magic prefix of a compact canonical erased-record marker emitted during compaction.
pub const ERASED_MARKER_MAGIC: [u8; 4] = *b"ZRE1";

/// Version byte of the compact canonical erased-record marker.
pub const ERASED_MARKER_VERSION: u8 = 1;

/// Exact byte length of a canonical erased-record marker:
/// `magic (4 B) + version (1 B) + namespace_id (16 B) + key_scope (16 B) + record_id (8 B)`.
pub const ERASED_MARKER_LEN: usize = 4 + 1 + 16 + 16 + 8;

/// Domain tag bound into Layer-1 block AEAD associated data.
const DOMAIN_BLOCK_V1: &[u8] = b"zr-seal-block-v1";

/// Domain tag bound into Layer-2 record AEAD associated data.
const DOMAIN_RECORD_V1: &[u8] = b"zr-seal-record-v1";

/// HKDF salt domain prefix for deriving Layer-1 cached block AEAD keys.
const HKDF_SALT_BLOCK_V1: &[u8] = b"zr-seal-block-key-v1";

/// HKDF salt domain prefix for deriving Layer-2 per-record AEAD subkeys.
const HKDF_SALT_RECORD_V1: &[u8] = b"zr-seal-rec-v1";

/// Layer-2 record header flag bit indicating a per-record `sub_salt` was used.
const FLAG_HAS_SUB_SALT: u8 = 1 << 0;

/// Fixed-length `hkdf::KeyType` wrapper for 256-bit derived keys.
struct KeyLen(usize);

impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn aead_algorithm(alg_id: u16) -> Result<&'static aead::Algorithm, MultiScopeKeyError> {
    match alg_id {
        ALG_AES_256_GCM => Ok(&aead::AES_256_GCM),
        ALG_CHACHA20_POLY1305 => Ok(&aead::CHACHA20_POLY1305),
        other => Err(MultiScopeKeyError::UnsupportedAlgorithm(other)),
    }
}

fn frame_to_block_header(header: SealedFrameHeader) -> BlockSealHeader {
    BlockSealHeader {
        namespace_id: header.namespace_id,
        key_scope: header.key_scope,
        key_gen: header.key_gen,
        alg_id: header.alg_id,
    }
}

fn block_to_frame_header(header: BlockSealHeader) -> SealedFrameHeader {
    SealedFrameHeader {
        namespace_id: header.namespace_id,
        key_scope: header.key_scope,
        key_gen: header.key_gen,
        alg_id: header.alg_id,
    }
}

/// Derives the Layer-1 whole-block AEAD key for `(namespace_id, key_scope, key_gen, alg_id)`
/// once on key insertion so per-block encryption stays single-pass symmetric AEAD.
fn derive_block_aead_key(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    key_gen: u32,
    alg_id: u16,
    scope_key: &[u8; MULTI_SCOPE_KEY_LEN],
) -> Result<aead::LessSafeKey, MultiScopeKeyError> {
    let alg = aead_algorithm(alg_id)?;
    let mut salt_buf = [0u8; 20 + 16 + 16];
    salt_buf[0..20].copy_from_slice(HKDF_SALT_BLOCK_V1);
    salt_buf[20..36].copy_from_slice(&namespace_id.to_be_bytes());
    salt_buf[36..52].copy_from_slice(&key_scope.to_be_bytes());
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_buf);
    let prk = salt.extract(scope_key);
    let kg = key_gen.to_be_bytes();
    let alg_bytes = alg_id.to_be_bytes();
    let info: [&[u8]; 2] = [&kg, &alg_bytes];
    let okm = prk
        .expand(&info, KeyLen(MULTI_SCOPE_KEY_LEN))
        .map_err(|_| MultiScopeKeyError::CryptoInit)?;
    let mut derived = Wiped::new([0u8; MULTI_SCOPE_KEY_LEN]);
    okm.fill(derived.as_mut_slice())
        .map_err(|_| MultiScopeKeyError::CryptoInit)?;
    let unbound = aead::UnboundKey::new(alg, derived.as_slice())
        .map_err(|_| MultiScopeKeyError::CryptoInit)?;
    Ok(aead::LessSafeKey::new(unbound))
}

/// Derives a per-record symmetric AEAD subkey via HKDF-SHA256 over `scope_key` with
/// `info = key_gen || record_id || salt_mode || sub_salt || nonce` (57 bytes total,
/// fitting entirely on the stack with zero heap allocation).
fn derive_record_aead_key(
    header: &SealedFrameHeader,
    scope_key: &[u8; MULTI_SCOPE_KEY_LEN],
    record_id: u64,
    sub_salt: Option<&[u8; SUB_SALT_LEN]>,
    nonce: &[u8; RECORD_NONCE_LEN],
) -> Result<aead::LessSafeKey, SealOpenError> {
    let alg = aead_algorithm(header.alg_id).map_err(|_| SealOpenError::Authentication)?;
    let mut salt_buf = [0u8; 14 + 16 + 16];
    salt_buf[0..14].copy_from_slice(HKDF_SALT_RECORD_V1);
    salt_buf[14..30].copy_from_slice(&header.namespace_id.to_be_bytes());
    salt_buf[30..46].copy_from_slice(&header.key_scope.to_be_bytes());
    let hkdf_salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_buf);
    let prk = hkdf_salt.extract(scope_key);

    let kg = header.key_gen.to_be_bytes();
    let rid = record_id.to_be_bytes();
    let (mode, salt_bytes): ([u8; 1], &[u8; SUB_SALT_LEN]) = match sub_salt {
        Some(s) => ([1u8], s),
        None => ([0u8], &[0u8; SUB_SALT_LEN]),
    };
    let info: [&[u8]; 5] = [&kg, &rid, &mode, salt_bytes, nonce];
    let okm = prk
        .expand(&info, KeyLen(MULTI_SCOPE_KEY_LEN))
        .map_err(|_| SealOpenError::Authentication)?;
    let mut derived = Wiped::new([0u8; MULTI_SCOPE_KEY_LEN]);
    okm.fill(derived.as_mut_slice())
        .map_err(|_| SealOpenError::Authentication)?;
    let unbound = aead::UnboundKey::new(alg, derived.as_slice())
        .map_err(|_| SealOpenError::Authentication)?;
    Ok(aead::LessSafeKey::new(unbound))
}

/// Result of resolving a per-record erasure salt in a [`SaltResolver`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SaltLookup {
    /// Active 32-byte per-record salt bound into the record's HKDF subkey.
    Present([u8; SUB_SALT_LEN]),
    /// The record's per-record salt was intentionally wiped for cryptographic erasure.
    ///
    /// Opening a record whose salt is `Erased` MUST return
    /// [`SealOpenError::RecordErased`] and NEVER [`SealOpenError::CorruptFrame`].
    Erased,
    /// This record does not use a per-record sub-salt.
    NoSalt,
}

impl fmt::Debug for SaltLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SaltLookup::Present(_) => f.write_str("SaltLookup::Present(..)"),
            SaltLookup::Erased => f.write_str("SaltLookup::Erased"),
            SaltLookup::NoSalt => f.write_str("SaltLookup::NoSalt"),
        }
    }
}

/// Generic per-record salt resolver for Layer-2 encryption and cryptographic erasure.
pub trait SaltResolver: Send + Sync {
    /// Resolves the salt state for `(namespace_id, key_scope, record_id)`.
    fn resolve_salt(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> SaltLookup;
}

impl<T: SaltResolver + ?Sized> SaltResolver for &T {
    fn resolve_salt(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> SaltLookup {
        (**self).resolve_salt(namespace_id, key_scope, record_id)
    }
}

impl<T: SaltResolver + ?Sized> SaltResolver for Box<T> {
    fn resolve_salt(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> SaltLookup {
        (**self).resolve_salt(namespace_id, key_scope, record_id)
    }
}

impl<T: SaltResolver + ?Sized> SaltResolver for Arc<T> {
    fn resolve_salt(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> SaltLookup {
        (**self).resolve_salt(namespace_id, key_scope, record_id)
    }
}

impl<T: SaltResolver + ?Sized> SaltResolver for RwLock<T> {
    fn resolve_salt(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> SaltLookup {
        let guard = self.read().unwrap_or_else(|e| e.into_inner());
        guard.resolve_salt(namespace_id, key_scope, record_id)
    }
}

/// Stateless [`SaltResolver`] that reports [`SaltLookup::NoSalt`] for every record.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSaltResolver;

impl SaltResolver for NoSaltResolver {
    #[inline]
    fn resolve_salt(
        &self,
        _namespace_id: NamespaceId,
        _key_scope: KeyScopeId,
        _record_id: u64,
    ) -> SaltLookup {
        SaltLookup::NoSalt
    }
}

enum SaltSlot {
    Present(Box<Wiped<[u8; SUB_SALT_LEN]>>),
    Erased,
}

/// Deterministic in-memory [`SaltResolver`] that wipes erased 32-byte salts via [`Wiped`].
#[derive(Default)]
pub struct InMemorySaltStore {
    slots: BTreeMap<(NamespaceId, KeyScopeId, u64), SaltSlot>,
}

impl InMemorySaltStore {
    /// Creates an empty salt store.
    pub fn new() -> InMemorySaltStore {
        InMemorySaltStore::default()
    }

    /// Generates and stores a fresh 32-byte salt for `(namespace_id, key_scope, record_id)`
    /// drawn from `entropy` (100% deterministic under `SimRng`).
    pub fn provision<E: Entropy + ?Sized>(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
        entropy: &E,
    ) -> Result<(), EntropyError> {
        let mut salt = [0u8; SUB_SALT_LEN];
        entropy.fill_bytes(&mut salt)?;
        self.insert(namespace_id, key_scope, record_id, salt);
        Ok(())
    }

    /// Inserts an explicit 32-byte salt for `(namespace_id, key_scope, record_id)`.
    pub fn insert(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
        salt: [u8; SUB_SALT_LEN],
    ) {
        self.slots.insert(
            (namespace_id, key_scope, record_id),
            SaltSlot::Present(Box::new(Wiped::new(salt))),
        );
    }

    /// Cryptographically erases `(namespace_id, key_scope, record_id)` by wiping and
    /// dropping its 32-byte salt and recording a permanent [`SaltLookup::Erased`] marker.
    ///
    /// Returns `true` if an active salt was wiped.
    pub fn erase(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> bool {
        let prev = self
            .slots
            .insert((namespace_id, key_scope, record_id), SaltSlot::Erased);
        matches!(prev, Some(SaltSlot::Present(_)))
    }

    /// Cryptographically erases every provisioned record salt belonging to
    /// `(namespace_id, key_scope)`. Returns the number of active salts wiped.
    pub fn erase_scope(&mut self, namespace_id: NamespaceId, key_scope: KeyScopeId) -> usize {
        let mut wiped = 0usize;
        for (&(ns, sc, _), slot) in &mut self.slots {
            if ns == namespace_id && sc == key_scope && matches!(slot, SaltSlot::Present(_)) {
                *slot = SaltSlot::Erased;
                wiped += 1;
            }
        }
        wiped
    }

    /// Returns `true` if `(namespace_id, key_scope, record_id)` is marked erased.
    pub fn is_erased(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> bool {
        matches!(
            self.slots.get(&(namespace_id, key_scope, record_id)),
            Some(SaltSlot::Erased)
        )
    }

    /// Number of active (non-erased) per-record salts currently held.
    pub fn active_count(&self) -> usize {
        self.slots
            .values()
            .filter(|s| matches!(s, SaltSlot::Present(_)))
            .count()
    }

    /// Number of erased per-record salt markers recorded.
    pub fn erased_count(&self) -> usize {
        self.slots
            .values()
            .filter(|s| matches!(s, SaltSlot::Erased))
            .count()
    }
}

impl SaltResolver for InMemorySaltStore {
    fn resolve_salt(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> SaltLookup {
        match self.slots.get(&(namespace_id, key_scope, record_id)) {
            Some(SaltSlot::Present(salt)) => {
                let bytes: &[u8; SUB_SALT_LEN] = salt;
                SaltLookup::Present(*bytes)
            }
            Some(SaltSlot::Erased) => SaltLookup::Erased,
            None => SaltLookup::NoSalt,
        }
    }
}

impl fmt::Debug for InMemorySaltStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySaltStore")
            .field("active", &self.active_count())
            .field("erased", &self.erased_count())
            .finish()
    }
}

/// Errors returned when mutating a [`MultiScopeKeyRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MultiScopeKeyError {
    /// Key material length did not equal [`MULTI_SCOPE_KEY_LEN`] (32 bytes).
    KeyLength {
        /// Expected byte length.
        expected: usize,
        /// Provided byte length.
        actual: usize,
    },
    /// Algorithm identifier is not supported by this implementation.
    UnsupportedAlgorithm(u16),
    /// A key for `(namespace_id, key_scope, key_gen)` already exists.
    DuplicateKey {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Colliding key generation.
        key_gen: u32,
    },
    /// Refused to insert a key whose generation is strictly below the scope's raised floor.
    BelowFloor {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Rejected key generation.
        key_gen: u32,
        /// Current minimum floor for this scope.
        min_gen: u32,
    },
    /// No key exists for `(namespace_id, key_scope, key_gen)`.
    UnknownKey {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Missing key generation.
        key_gen: u32,
    },
    /// Refused to lower a scope's minimum generation floor below its current floor.
    FloorRegression {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Current floor.
        current_floor: u32,
        /// Requested lower floor.
        requested: u32,
    },
    /// Refused to raise a scope's floor above its active sealing generation.
    FloorAboveActive {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Currently active generation, if any.
        active_gen: Option<u32>,
        /// Requested floor.
        requested: u32,
    },
    /// Rotating the scope key would overflow `u32::MAX`.
    GenerationExhausted {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
    },
    /// Underlying AEAD or HKDF key schedule initialization failed.
    CryptoInit,
}

impl fmt::Display for MultiScopeKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MultiScopeKeyError::KeyLength { expected, actual } => {
                write!(f, "scope key must be {expected} bytes, got {actual}")
            }
            MultiScopeKeyError::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported sealing algorithm id {alg}")
            }
            MultiScopeKeyError::DuplicateKey {
                namespace_id,
                key_scope,
                key_gen,
            } => write!(
                f,
                "duplicate key gen {key_gen} for namespace {namespace_id} scope {key_scope}"
            ),
            MultiScopeKeyError::BelowFloor {
                namespace_id,
                key_scope,
                key_gen,
                min_gen,
            } => write!(
                f,
                "key gen {key_gen} is below floor {min_gen} for namespace {namespace_id} scope {key_scope}"
            ),
            MultiScopeKeyError::UnknownKey {
                namespace_id,
                key_scope,
                key_gen,
            } => write!(
                f,
                "unknown key gen {key_gen} for namespace {namespace_id} scope {key_scope}"
            ),
            MultiScopeKeyError::FloorRegression {
                namespace_id,
                key_scope,
                current_floor,
                requested,
            } => write!(
                f,
                "cannot lower key floor from {current_floor} to {requested} for namespace {namespace_id} scope {key_scope}"
            ),
            MultiScopeKeyError::FloorAboveActive {
                namespace_id,
                key_scope,
                active_gen,
                requested,
            } => write!(
                f,
                "cannot raise key floor to {requested} above active gen {active_gen:?} for namespace {namespace_id} scope {key_scope}"
            ),
            MultiScopeKeyError::GenerationExhausted {
                namespace_id,
                key_scope,
            } => write!(
                f,
                "key generation exhausted for namespace {namespace_id} scope {key_scope}"
            ),
            MultiScopeKeyError::CryptoInit => f.write_str("failed to initialize AEAD key schedule"),
        }
    }
}

impl std::error::Error for MultiScopeKeyError {}

/// Typed error returned by Layer-2 sealing, opening, and WAL replay operations.
///
/// Cryptographic erasure ([`Self::RecordErased`]) and scope key withholding
/// ([`Self::KeyWithheld`]) are strictly separated from framing corruption
/// ([`Self::CorruptFrame`]) and tag forgery ([`Self::Authentication`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealOpenError {
    /// The record's per-record `sub_salt` was intentionally wiped (cryptographic erasure).
    ///
    /// Callers MUST treat this as an expected erasure tombstone, never as corruption.
    RecordErased {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Identifier of the erased record.
        record_id: u64,
    },
    /// The scope's key is currently unavailable or withheld.
    ///
    /// Callers should place work for this scope into [`SetAside::Withheld`] while
    /// all other scopes proceed without blocking.
    KeyWithheld {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Key generation requested (or `0` when no active generation was installed).
        key_gen: u32,
    },
    /// No key is loaded for `(namespace_id, key_scope, key_gen)`.
    UnknownKey {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Missing key generation.
        key_gen: u32,
    },
    /// The requested key generation was retired after the floor was raised past it.
    KeyRetired {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Retired key generation.
        key_gen: u32,
        /// Active minimum floor.
        min_gen: u32,
    },
    /// The record header indicates a per-record salt was required, but the
    /// [`SaltResolver`] returned [`SaltLookup::NoSalt`] instead of `Present` or `Erased`.
    MissingSalt {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Record identifier missing its salt.
        record_id: u64,
    },
    /// Header algorithm identifier did not match the algorithm registered for the key.
    AlgorithmMismatch {
        /// Algorithm registered on the scope key.
        expected: u16,
        /// Algorithm observed in the sealed frame header.
        actual: u16,
    },
    /// Sealed bytes are truncated or carry an invalid magic, version, or flag layout.
    CorruptFrame(&'static str),
    /// AEAD tag verification failed (tampered ciphertext, header, or associated data).
    Authentication,
    /// Injected [`Entropy`] failed to supply nonce bytes.
    Entropy(EntropyError),
    /// Plaintext or associated data exceeded cipher limits.
    TooLong,
}

impl SealOpenError {
    /// Returns `true` when this error is [`SealOpenError::RecordErased`].
    #[inline]
    pub const fn is_erased(&self) -> bool {
        matches!(self, SealOpenError::RecordErased { .. })
    }

    /// Returns `true` when this error is [`SealOpenError::KeyWithheld`].
    #[inline]
    pub const fn is_withheld(&self) -> bool {
        matches!(self, SealOpenError::KeyWithheld { .. })
    }

    /// Converts [`SealOpenError::KeyWithheld`] into [`SetAside::Withheld`].
    #[inline]
    pub const fn as_set_aside(&self) -> Option<SetAside> {
        match *self {
            SealOpenError::KeyWithheld {
                namespace_id,
                key_scope,
                key_gen,
            } => Some(SetAside::Withheld {
                namespace_id,
                key_scope,
                key_gen,
            }),
            _ => None,
        }
    }
}

impl fmt::Display for SealOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealOpenError::RecordErased {
                namespace_id,
                key_scope,
                record_id,
            } => write!(
                f,
                "record {record_id} erased in namespace {namespace_id} scope {key_scope}"
            ),
            SealOpenError::KeyWithheld {
                namespace_id,
                key_scope,
                key_gen,
            } => write!(
                f,
                "key withheld for namespace {namespace_id} scope {key_scope} gen {key_gen}"
            ),
            SealOpenError::UnknownKey {
                namespace_id,
                key_scope,
                key_gen,
            } => write!(
                f,
                "unknown key for namespace {namespace_id} scope {key_scope} gen {key_gen}"
            ),
            SealOpenError::KeyRetired {
                namespace_id,
                key_scope,
                key_gen,
                min_gen,
            } => write!(
                f,
                "key gen {key_gen} retired below floor {min_gen} for namespace {namespace_id} scope {key_scope}"
            ),
            SealOpenError::MissingSalt {
                namespace_id,
                key_scope,
                record_id,
            } => write!(
                f,
                "per-record salt missing for record {record_id} in namespace {namespace_id} scope {key_scope}"
            ),
            SealOpenError::AlgorithmMismatch { expected, actual } => write!(
                f,
                "algorithm mismatch: key uses {expected}, frame declared {actual}"
            ),
            SealOpenError::CorruptFrame(why) => write!(f, "corrupt sealed frame: {why}"),
            SealOpenError::Authentication => f.write_str("sealed record failed authentication"),
            SealOpenError::Entropy(err) => write!(f, "entropy failure: {err}"),
            SealOpenError::TooLong => f.write_str("plaintext or AAD exceeds cipher limits"),
        }
    }
}

impl std::error::Error for SealOpenError {}

/// Unauthenticated header classification returned by [`MultiScopeKeyRing::inspect_record`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordInspection {
    /// A Layer-2 encrypted record envelope.
    Sealed {
        /// Unauthenticated two-level header.
        header: SealedFrameHeader,
        /// Record identifier stored in the envelope.
        record_id: u64,
        /// Whether the record was sealed with a per-record `sub_salt`.
        has_sub_salt: bool,
    },
    /// A compact canonical erased-record marker emitted during compaction.
    ErasedMarker {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Erased record identifier.
        record_id: u64,
    },
}

/// Authenticated Layer-2 record returned by [`MultiScopeKeyRing::open_record_with_header`]
/// and [`MultiScopeKeyRing::replay_wal_record`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedRecord {
    /// Authenticated two-level header.
    pub header: SealedFrameHeader,
    /// Authenticated record identifier.
    pub record_id: u64,
    /// Decrypted plaintext payload.
    pub plaintext: Vec<u8>,
}

/// One sealed WAL entry supplied to [`MultiScopeKeyRing::replay_wal_record`] or
/// [`MultiScopeKeyRing::replay_wal_batch`].
#[derive(Clone, Copy, Debug)]
pub struct WalSealedEntry<'a> {
    /// Logical record identifier (for example WAL LSN or monotonic record sequence).
    pub record_id: u64,
    /// Caller-supplied storage context bound into the record's AAD (for example partition/key).
    pub extra_aad: &'a [u8],
    /// Sealed record payload bytes (or canonical erased marker).
    pub sealed: &'a [u8],
}

/// Aggregate result of replaying a batch of multi-scope sealed WAL entries.
///
/// Genuine frame corruption or AEAD forgery aborts replay with `Err`; erased
/// records and withheld scopes are cleanly segregated into typed collections
/// without halting unaffected scopes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalReplayReport {
    /// Records successfully authenticated and decrypted.
    pub decrypted: Vec<OpenedRecord>,
    /// Records skipped with typed [`SealOpenError::RecordErased`].
    pub erased: Vec<SealOpenError>,
    /// Records placed in [`SetAside::Withheld`] because their scope key was withheld.
    pub set_aside: Vec<SetAside>,
}

/// Encodes a compact canonical 45-byte erased-record marker for `(namespace_id, key_scope, record_id)`.
pub const fn encode_erased_marker(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    record_id: u64,
) -> [u8; ERASED_MARKER_LEN] {
    let ns = namespace_id.to_be_bytes();
    let sc = key_scope.to_be_bytes();
    let rid = record_id.to_be_bytes();
    [
        ERASED_MARKER_MAGIC[0],
        ERASED_MARKER_MAGIC[1],
        ERASED_MARKER_MAGIC[2],
        ERASED_MARKER_MAGIC[3],
        ERASED_MARKER_VERSION,
        ns[0],
        ns[1],
        ns[2],
        ns[3],
        ns[4],
        ns[5],
        ns[6],
        ns[7],
        ns[8],
        ns[9],
        ns[10],
        ns[11],
        ns[12],
        ns[13],
        ns[14],
        ns[15],
        sc[0],
        sc[1],
        sc[2],
        sc[3],
        sc[4],
        sc[5],
        sc[6],
        sc[7],
        sc[8],
        sc[9],
        sc[10],
        sc[11],
        sc[12],
        sc[13],
        sc[14],
        sc[15],
        rid[0],
        rid[1],
        rid[2],
        rid[3],
        rid[4],
        rid[5],
        rid[6],
        rid[7],
    ]
}

/// Strictly decodes a compact canonical 45-byte erased-record marker.
pub fn decode_erased_marker(bytes: &[u8]) -> Result<(NamespaceId, KeyScopeId, u64), SealOpenError> {
    if bytes.len() != ERASED_MARKER_LEN {
        return Err(SealOpenError::CorruptFrame(
            "erased record marker has unexpected length",
        ));
    }
    if bytes[0..4] != ERASED_MARKER_MAGIC {
        return Err(SealOpenError::CorruptFrame(
            "invalid erased record marker magic",
        ));
    }
    if bytes[4] != ERASED_MARKER_VERSION {
        return Err(SealOpenError::CorruptFrame(
            "unsupported erased record marker version",
        ));
    }
    let mut ns = [0u8; 16];
    ns.copy_from_slice(&bytes[5..21]);
    let mut sc = [0u8; 16];
    sc.copy_from_slice(&bytes[21..37]);
    let rid = u64::from_be_bytes([
        bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43], bytes[44],
    ]);
    Ok((
        NamespaceId::from_be_bytes(ns),
        KeyScopeId::from_be_bytes(sc),
        rid,
    ))
}

/// Returns `true` when `bytes` begins with [`ERASED_MARKER_MAGIC`].
#[inline]
pub fn is_erased_marker(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == ERASED_MARKER_MAGIC
}

struct ScopeKeyEntry {
    alg_id: u16,
    raw_key: Box<Wiped<[u8; MULTI_SCOPE_KEY_LEN]>>,
    block_aead: Arc<aead::LessSafeKey>,
}

#[derive(Default)]
struct ScopeBucket {
    keys: BTreeMap<u32, ScopeKeyEntry>,
    active_gen: Option<u32>,
    min_gen: u32,
    withheld: bool,
}

/// Multi-scope key ring keyed by `(NamespaceId, KeyScopeId, key_gen: u32)`.
///
/// Supports per-scope key rotation, monotonic floor raising (`raise_floor`)
/// for lazy compaction re-encryption, clean retirement of obsolete generations
/// (`retire_below_floor`), isolated per-scope withholding (`revoke_or_withhold`
/// / `restore_scope`), Layer-1 whole-block encryption via [`BlockSealer`], and
/// Layer-2 per-record encryption via [`SaltResolver`].
///
/// Parameterized by an injectable [`Entropy`] source (defaulting to
/// [`OsEntropy`] for production; pass `zr_base::SimRng` for bit-for-bit
/// deterministic simulations).
pub struct MultiScopeKeyRing<E: Entropy = OsEntropy> {
    scopes: BTreeMap<(NamespaceId, KeyScopeId), ScopeBucket>,
    entropy: E,
}

impl Default for MultiScopeKeyRing<OsEntropy> {
    fn default() -> MultiScopeKeyRing<OsEntropy> {
        MultiScopeKeyRing::new()
    }
}

impl MultiScopeKeyRing<OsEntropy> {
    /// Creates an empty multi-scope key ring backed by operating-system entropy.
    pub fn new() -> MultiScopeKeyRing<OsEntropy> {
        MultiScopeKeyRing::with_entropy(OsEntropy::new())
    }
}

impl<E: Entropy> MultiScopeKeyRing<E> {
    /// Creates an empty multi-scope key ring drawing nonces from `entropy`.
    pub fn with_entropy(entropy: E) -> MultiScopeKeyRing<E> {
        MultiScopeKeyRing {
            scopes: BTreeMap::new(),
            entropy,
        }
    }

    /// Borrows the ring's injectable [`Entropy`] source.
    #[inline]
    pub fn entropy(&self) -> &E {
        &self.entropy
    }

    /// Inserts a 256-bit key for `(namespace_id, key_scope, key_gen)` with algorithm
    /// `alg_id` (such as [`ALG_AES_256_GCM`]).
    ///
    /// If this is the first key for `(namespace_id, key_scope)` or `key_gen` exceeds
    /// the current active generation, `key_gen` becomes the active sealing generation.
    pub fn insert_key(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        alg_id: u16,
        key_bytes: &[u8],
    ) -> Result<(), MultiScopeKeyError> {
        if key_bytes.len() != MULTI_SCOPE_KEY_LEN {
            return Err(MultiScopeKeyError::KeyLength {
                expected: MULTI_SCOPE_KEY_LEN,
                actual: key_bytes.len(),
            });
        }
        let _ = aead_algorithm(alg_id)?;
        let bucket = self.scopes.entry((namespace_id, key_scope)).or_default();
        if bucket.keys.contains_key(&key_gen) {
            return Err(MultiScopeKeyError::DuplicateKey {
                namespace_id,
                key_scope,
                key_gen,
            });
        }
        if key_gen < bucket.min_gen {
            return Err(MultiScopeKeyError::BelowFloor {
                namespace_id,
                key_scope,
                key_gen,
                min_gen: bucket.min_gen,
            });
        }
        let mut arr = [0u8; MULTI_SCOPE_KEY_LEN];
        arr.copy_from_slice(key_bytes);
        let raw_key = Box::new(Wiped::new(arr));
        let block_aead = Arc::new(derive_block_aead_key(
            namespace_id,
            key_scope,
            key_gen,
            alg_id,
            &raw_key,
        )?);
        bucket.keys.insert(
            key_gen,
            ScopeKeyEntry {
                alg_id,
                raw_key,
                block_aead,
            },
        );
        if bucket.active_gen.is_none_or(|cur| key_gen > cur) {
            bucket.active_gen = Some(key_gen);
        }
        Ok(())
    }

    /// Convenience wrapper inserting an [`ALG_AES_256_GCM`] key for
    /// `(namespace_id, key_scope, key_gen)`.
    pub fn insert_aes256_key(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        key_bytes: &[u8; MULTI_SCOPE_KEY_LEN],
    ) -> Result<(), MultiScopeKeyError> {
        self.insert_key(namespace_id, key_scope, key_gen, ALG_AES_256_GCM, key_bytes)
    }

    /// Rotates `(namespace_id, key_scope)` to the next monotonic key generation,
    /// inserts `key_bytes` under `alg_id`, makes it active, and retains all previous
    /// generations for opening and lazy compaction re-encryption.
    pub fn rotate_key(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        alg_id: u16,
        key_bytes: &[u8],
    ) -> Result<u32, MultiScopeKeyError> {
        let next_gen = match self.scopes.get(&(namespace_id, key_scope)) {
            Some(bucket) => {
                let highest = bucket
                    .keys
                    .keys()
                    .next_back()
                    .copied()
                    .unwrap_or(0)
                    .max(bucket.min_gen);
                highest
                    .checked_add(1)
                    .ok_or(MultiScopeKeyError::GenerationExhausted {
                        namespace_id,
                        key_scope,
                    })?
            }
            None => 1,
        };
        self.insert_key(namespace_id, key_scope, next_gen, alg_id, key_bytes)?;
        Ok(next_gen)
    }

    /// Explicitly selects an already-installed `key_gen` as the active sealing generation.
    pub fn set_active_gen(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
    ) -> Result<(), MultiScopeKeyError> {
        let Some(bucket) = self.scopes.get_mut(&(namespace_id, key_scope)) else {
            return Err(MultiScopeKeyError::UnknownKey {
                namespace_id,
                key_scope,
                key_gen,
            });
        };
        if !bucket.keys.contains_key(&key_gen) {
            return Err(MultiScopeKeyError::UnknownKey {
                namespace_id,
                key_scope,
                key_gen,
            });
        }
        if key_gen < bucket.min_gen {
            return Err(MultiScopeKeyError::BelowFloor {
                namespace_id,
                key_scope,
                key_gen,
                min_gen: bucket.min_gen,
            });
        }
        bucket.active_gen = Some(key_gen);
        Ok(())
    }

    /// Returns the currently active key generation for `(namespace_id, key_scope)`, if any.
    pub fn active_gen(&self, namespace_id: NamespaceId, key_scope: KeyScopeId) -> Option<u32> {
        self.scopes
            .get(&(namespace_id, key_scope))
            .and_then(|b| b.active_gen)
    }

    /// Returns the minimum required key generation floor for `(namespace_id, key_scope)`
    /// (`0` if `raise_floor` has not been called).
    pub fn floor(&self, namespace_id: NamespaceId, key_scope: KeyScopeId) -> u32 {
        self.scopes
            .get(&(namespace_id, key_scope))
            .map_or(0, |b| b.min_gen)
    }

    /// Monotonically raises the minimum permitted key generation floor for
    /// `(namespace_id, key_scope)` to `min_gen`.
    ///
    /// Older keys (`key_gen < min_gen`) remain loaded so compaction can lazily open
    /// and re-encrypt older blocks and records onto the active generation before
    /// [`Self::retire_below_floor`] wipes and removes them.
    pub fn raise_floor(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        min_gen: u32,
    ) -> Result<(), MultiScopeKeyError> {
        let bucket = self.scopes.entry((namespace_id, key_scope)).or_default();
        if min_gen < bucket.min_gen {
            return Err(MultiScopeKeyError::FloorRegression {
                namespace_id,
                key_scope,
                current_floor: bucket.min_gen,
                requested: min_gen,
            });
        }
        if bucket.active_gen.is_none_or(|act| act < min_gen) {
            return Err(MultiScopeKeyError::FloorAboveActive {
                namespace_id,
                key_scope,
                active_gen: bucket.active_gen,
                requested: min_gen,
            });
        }
        bucket.min_gen = min_gen;
        Ok(())
    }

    /// Wipes and removes every key of `(namespace_id, key_scope)` whose generation is
    /// strictly below the scope's raised floor (`key_gen < min_gen`).
    ///
    /// Call after compaction has rewritten all older runs onto `>= min_gen`. Returns
    /// the number of retired generations wiped.
    pub fn retire_below_floor(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
    ) -> usize {
        let Some(bucket) = self.scopes.get_mut(&(namespace_id, key_scope)) else {
            return 0;
        };
        let min_gen = bucket.min_gen;
        let to_retire: Vec<u32> = bucket
            .keys
            .keys()
            .copied()
            .filter(|&k| k < min_gen && Some(k) != bucket.active_gen)
            .collect();
        let count = to_retire.len();
        for key_gen in to_retire {
            bucket.keys.remove(&key_gen);
        }
        count
    }

    /// Returns `true` if a key for `(namespace_id, key_scope, key_gen)` is currently held.
    pub fn has_key(&self, namespace_id: NamespaceId, key_scope: KeyScopeId, key_gen: u32) -> bool {
        self.scopes
            .get(&(namespace_id, key_scope))
            .is_some_and(|b| b.keys.contains_key(&key_gen))
    }

    /// Returns all currently loaded key generations for `(namespace_id, key_scope)` in
    /// ascending order.
    pub fn generations(&self, namespace_id: NamespaceId, key_scope: KeyScopeId) -> Vec<u32> {
        self.scopes
            .get(&(namespace_id, key_scope))
            .map(|b| b.keys.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Marks `(namespace_id, key_scope)` as revoked or withheld.
    ///
    /// Subsequent block or record operations on this scope return `KeyWithheld` /
    /// place work in [`SetAside::Withheld`] without panicking or affecting any other
    /// scope on this ring.
    pub fn revoke_or_withhold(&mut self, namespace_id: NamespaceId, key_scope: KeyScopeId) {
        let bucket = self.scopes.entry((namespace_id, key_scope)).or_default();
        bucket.withheld = true;
    }

    /// Clears the withheld state for `(namespace_id, key_scope)` so operations on this
    /// scope can resume. Returns `true` if the scope was previously withheld.
    pub fn restore_scope(&mut self, namespace_id: NamespaceId, key_scope: KeyScopeId) -> bool {
        let Some(bucket) = self.scopes.get_mut(&(namespace_id, key_scope)) else {
            return false;
        };
        let was_withheld = bucket.withheld;
        bucket.withheld = false;
        was_withheld
    }

    /// Returns `true` when `(namespace_id, key_scope)` is currently withheld.
    pub fn is_withheld(&self, namespace_id: NamespaceId, key_scope: KeyScopeId) -> bool {
        self.scopes
            .get(&(namespace_id, key_scope))
            .is_some_and(|b| b.withheld)
    }

    /// Returns `true` when `header.key_gen` falls below the raised floor for
    /// `(header.namespace_id, header.key_scope)` and should be lazily re-encrypted.
    pub fn needs_reencrypt(&self, header: &SealedFrameHeader) -> bool {
        let min_gen = self.floor(header.namespace_id, header.key_scope);
        header.key_gen < min_gen
    }

    /// Seals a complete Layer-1 `zr-state` block under `scope`, bound to `context`.
    pub fn seal_block(
        &self,
        scope: BlockScope,
        context: BlockContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BlockSealError> {
        <Self as BlockSealer>::seal_block(self, scope, context, plaintext)
    }

    /// Authenticates and decrypts a Layer-1 `zr-state` block into `out`.
    pub fn open_block(
        &self,
        context: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError> {
        <Self as BlockSealer>::open_block(self, context, sealed, out)
    }

    /// Lazily re-encrypts a Layer-1 sealed block from `old_context` to `new_context`
    /// onto the scope's current active key generation.
    pub fn reencrypt_block(
        &self,
        old_context: BlockContext,
        new_context: BlockContext,
        sealed: &[u8],
    ) -> Result<(Vec<u8>, BlockSealHeader), BlockSealError> {
        <Self as BlockSealer>::reencrypt_block(self, old_context, new_context, sealed)
    }

    fn resolve_active_for_record(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
    ) -> Result<(u32, &ScopeKeyEntry), SealOpenError> {
        let Some(bucket) = self.scopes.get(&(namespace_id, key_scope)) else {
            return Err(SealOpenError::UnknownKey {
                namespace_id,
                key_scope,
                key_gen: 0,
            });
        };
        if bucket.withheld {
            return Err(SealOpenError::KeyWithheld {
                namespace_id,
                key_scope,
                key_gen: bucket.active_gen.unwrap_or(0),
            });
        }
        let key_gen = bucket.active_gen.ok_or(SealOpenError::UnknownKey {
            namespace_id,
            key_scope,
            key_gen: 0,
        })?;
        let entry = bucket.keys.get(&key_gen).ok_or(SealOpenError::UnknownKey {
            namespace_id,
            key_scope,
            key_gen,
        })?;
        Ok((key_gen, entry))
    }

    fn resolve_gen_for_record(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
    ) -> Result<&ScopeKeyEntry, SealOpenError> {
        let Some(bucket) = self.scopes.get(&(namespace_id, key_scope)) else {
            return Err(SealOpenError::UnknownKey {
                namespace_id,
                key_scope,
                key_gen,
            });
        };
        if bucket.withheld {
            return Err(SealOpenError::KeyWithheld {
                namespace_id,
                key_scope,
                key_gen,
            });
        }
        if let Some(entry) = bucket.keys.get(&key_gen) {
            return Ok(entry);
        }
        if key_gen < bucket.min_gen {
            return Err(SealOpenError::KeyRetired {
                namespace_id,
                key_scope,
                key_gen,
                min_gen: bucket.min_gen,
            });
        }
        Err(SealOpenError::UnknownKey {
            namespace_id,
            key_scope,
            key_gen,
        })
    }

    fn encode_record_aad(
        header: &SealedFrameHeader,
        record_id: u64,
        flags: u8,
        extra_aad: &[u8],
    ) -> Result<Vec<u8>, SealOpenError> {
        let mut ctx = Vec::with_capacity(9 + extra_aad.len());
        ctx.extend_from_slice(&record_id.to_be_bytes());
        ctx.push(flags);
        ctx.extend_from_slice(extra_aad);
        header
            .aad(DOMAIN_RECORD_V1, &ctx)
            .map_err(|_| SealOpenError::TooLong)
    }

    /// Inspects the unauthenticated header of a Layer-2 sealed record or compact
    /// erased-record marker without decrypting it.
    pub fn inspect_record(&self, sealed: &[u8]) -> Result<RecordInspection, SealOpenError> {
        if is_erased_marker(sealed) {
            let (namespace_id, key_scope, record_id) = decode_erased_marker(sealed)?;
            return Ok(RecordInspection::ErasedMarker {
                namespace_id,
                key_scope,
                record_id,
            });
        }
        if sealed.len() < RECORD_OVERHEAD {
            return Err(SealOpenError::CorruptFrame(
                "sealed record shorter than envelope overhead",
            ));
        }
        let (header, rest) = SealedFrameHeader::decode_framed(sealed)
            .map_err(|_| SealOpenError::CorruptFrame("invalid sealed record header"))?;
        let record_id = u64::from_be_bytes([
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
        ]);
        let flags = rest[8];
        if flags & !FLAG_HAS_SUB_SALT != 0 {
            return Err(SealOpenError::CorruptFrame(
                "unknown flag bits in sealed record header",
            ));
        }
        Ok(RecordInspection::Sealed {
            header,
            record_id,
            has_sub_salt: (flags & FLAG_HAS_SUB_SALT) != 0,
        })
    }

    /// Seals `plaintext` as a Layer-2 per-record encrypted frame under the active key
    /// generation for `(namespace_id, key_scope)`, deriving a per-record symmetric AEAD
    /// subkey via HKDF-SHA256 using `salts` and a nonce drawn from [`Self::entropy`].
    ///
    /// Returns [`SealOpenError::KeyWithheld`] if `(namespace_id, key_scope)` is withheld
    /// and [`SealOpenError::RecordErased`] if `salts` reports [`SaltLookup::Erased`].
    pub fn seal_record(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
        extra_aad: &[u8],
        plaintext: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<Vec<u8>, SealOpenError> {
        let (key_gen, entry) = self.resolve_active_for_record(namespace_id, key_scope)?;
        let (flags, sub_salt) = match salts.resolve_salt(namespace_id, key_scope, record_id) {
            SaltLookup::Present(s) => (FLAG_HAS_SUB_SALT, Some(s)),
            SaltLookup::NoSalt => (0u8, None),
            SaltLookup::Erased => {
                return Err(SealOpenError::RecordErased {
                    namespace_id,
                    key_scope,
                    record_id,
                });
            }
        };
        let header = SealedFrameHeader::new(namespace_id, key_scope, key_gen, entry.alg_id);
        let mut nonce = [0u8; RECORD_NONCE_LEN];
        self.entropy
            .fill_bytes(&mut nonce)
            .map_err(SealOpenError::Entropy)?;
        let subkey = derive_record_aead_key(
            &header,
            &entry.raw_key,
            record_id,
            sub_salt.as_ref(),
            &nonce,
        )?;
        let aad = Self::encode_record_aad(&header, record_id, flags, extra_aad)?;

        let mut out = Vec::with_capacity(RECORD_OVERHEAD + plaintext.len());
        header.write_framed(&mut out);
        out.extend_from_slice(&record_id.to_be_bytes());
        out.push(flags);
        out.extend_from_slice(&nonce);
        let ct_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = subkey
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad.as_slice()),
                &mut out[ct_start..],
            )
            .map_err(|_| SealOpenError::TooLong)?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Opens a Layer-2 sealed record (or recognizes a canonical erased-record marker)
    /// and returns its decrypted plaintext bytes.
    ///
    /// When `salts` reports [`SaltLookup::Erased`], returns typed
    /// [`SealOpenError::RecordErased`] — NEVER [`SealOpenError::CorruptFrame`].
    /// When the scope's key is withheld, returns [`SealOpenError::KeyWithheld`].
    pub fn open_record(
        &self,
        expected_record_id: Option<u64>,
        extra_aad: &[u8],
        sealed: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<Vec<u8>, SealOpenError> {
        self.open_record_with_header(expected_record_id, extra_aad, sealed, salts)
            .map(|r| r.plaintext)
    }

    /// Opens a Layer-2 sealed record and returns its authenticated header, record id,
    /// and plaintext bytes.
    pub fn open_record_with_header(
        &self,
        expected_record_id: Option<u64>,
        extra_aad: &[u8],
        sealed: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<OpenedRecord, SealOpenError> {
        if is_erased_marker(sealed) {
            let (namespace_id, key_scope, record_id) = decode_erased_marker(sealed)?;
            if expected_record_id.is_some_and(|exp| exp != record_id) {
                return Err(SealOpenError::CorruptFrame(
                    "erased marker record_id mismatch",
                ));
            }
            return Err(SealOpenError::RecordErased {
                namespace_id,
                key_scope,
                record_id,
            });
        }
        if sealed.len() < RECORD_OVERHEAD {
            return Err(SealOpenError::CorruptFrame(
                "sealed record shorter than envelope overhead",
            ));
        }
        let (header, rest) = SealedFrameHeader::decode_framed(sealed)
            .map_err(|_| SealOpenError::CorruptFrame("invalid sealed record header"))?;
        let record_id = u64::from_be_bytes([
            rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
        ]);
        let flags = rest[8];
        if flags & !FLAG_HAS_SUB_SALT != 0 {
            return Err(SealOpenError::CorruptFrame(
                "unknown flag bits in sealed record header",
            ));
        }
        if expected_record_id.is_some_and(|exp| exp != record_id) {
            return Err(SealOpenError::CorruptFrame(
                "sealed record_id does not match expected record_id",
            ));
        }
        let has_sub_salt = (flags & FLAG_HAS_SUB_SALT) != 0;

        // Withholding takes precedence so callers place the scope into SetAside::Withheld.
        if self.is_withheld(header.namespace_id, header.key_scope) {
            return Err(SealOpenError::KeyWithheld {
                namespace_id: header.namespace_id,
                key_scope: header.key_scope,
                key_gen: header.key_gen,
            });
        }

        // Consult SaltResolver BEFORE key lookup and AEAD authentication so wiped salts
        // ALWAYS return typed RecordErased (never CorruptFrame or Authentication).
        let sub_salt = match salts.resolve_salt(header.namespace_id, header.key_scope, record_id) {
            SaltLookup::Erased => {
                return Err(SealOpenError::RecordErased {
                    namespace_id: header.namespace_id,
                    key_scope: header.key_scope,
                    record_id,
                });
            }
            SaltLookup::Present(s) => {
                if !has_sub_salt {
                    return Err(SealOpenError::Authentication);
                }
                Some(s)
            }
            SaltLookup::NoSalt => {
                if has_sub_salt {
                    return Err(SealOpenError::MissingSalt {
                        namespace_id: header.namespace_id,
                        key_scope: header.key_scope,
                        record_id,
                    });
                }
                None
            }
        };

        let entry =
            self.resolve_gen_for_record(header.namespace_id, header.key_scope, header.key_gen)?;
        if entry.alg_id != header.alg_id {
            return Err(SealOpenError::AlgorithmMismatch {
                expected: entry.alg_id,
                actual: header.alg_id,
            });
        }

        let mut nonce = [0u8; RECORD_NONCE_LEN];
        nonce.copy_from_slice(&rest[9..9 + RECORD_NONCE_LEN]);
        let body = &rest[9 + RECORD_NONCE_LEN..];
        let (ciphertext, tag) = body.split_at(body.len() - RECORD_TAG_LEN);

        let subkey = derive_record_aead_key(
            &header,
            &entry.raw_key,
            record_id,
            sub_salt.as_ref(),
            &nonce,
        )?;
        let aad = Self::encode_record_aad(&header, record_id, flags, extra_aad)?;

        let mut plaintext = ciphertext.to_vec();
        if subkey
            .open_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad.as_slice()),
                tag,
                &mut plaintext,
            )
            .is_err()
        {
            plaintext.fill(0);
            return Err(SealOpenError::Authentication);
        }

        Ok(OpenedRecord {
            header,
            record_id,
            plaintext,
        })
    }

    /// Re-encrypts a Layer-2 sealed record onto the scope's current active key generation.
    ///
    /// Preserves typed [`SealOpenError::RecordErased`] and [`SealOpenError::KeyWithheld`].
    pub fn reencrypt_record(
        &self,
        expected_record_id: Option<u64>,
        extra_aad: &[u8],
        sealed: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<Vec<u8>, SealOpenError> {
        let mut opened =
            self.open_record_with_header(expected_record_id, extra_aad, sealed, salts)?;
        let resealed = self.seal_record(
            opened.header.namespace_id,
            opened.header.key_scope,
            opened.record_id,
            extra_aad,
            &opened.plaintext,
            salts,
        );
        opened.plaintext.fill(0);
        resealed
    }

    /// Replays a single sealed WAL entry, verifying its `record_id` and `extra_aad`.
    ///
    /// Returns [`SealOpenError::RecordErased`] when the record's salt was wiped (never
    /// `CorruptFrame`) and [`SealOpenError::KeyWithheld`] when its scope is withheld.
    pub fn replay_wal_record(
        &self,
        entry: WalSealedEntry<'_>,
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<OpenedRecord, SealOpenError> {
        self.open_record_with_header(Some(entry.record_id), entry.extra_aad, entry.sealed, salts)
    }

    /// Replays a batch of multi-scope sealed WAL entries.
    ///
    /// Erased records are collected in [`WalReplayReport::erased`] as typed
    /// [`SealOpenError::RecordErased`] and withheld scopes are collected in
    /// [`WalReplayReport::set_aside`] as [`SetAside::Withheld`] without halting or
    /// blocking any other scope. Genuine corruption or authentication failures abort
    /// replay with `Err`.
    pub fn replay_wal_batch(
        &self,
        entries: &[WalSealedEntry<'_>],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<WalReplayReport, SealOpenError> {
        let mut report = WalReplayReport::default();
        for &entry in entries {
            match self.replay_wal_record(entry, salts) {
                Ok(opened) => report.decrypted.push(opened),
                Err(err @ SealOpenError::RecordErased { .. }) => report.erased.push(err),
                Err(SealOpenError::KeyWithheld {
                    namespace_id,
                    key_scope,
                    key_gen,
                }) => report.set_aside.push(SetAside::Withheld {
                    namespace_id,
                    key_scope,
                    key_gen,
                }),
                Err(other) => return Err(other),
            }
        }
        Ok(report)
    }

    /// Compacts one or more Layer-1 sealed `zr-state` runs whose `Op::Put` values are
    /// Layer-2 sealed records, lazily re-encrypting both Layer-1 blocks and Layer-2
    /// values onto the scope's active key generation while preserving tombstones and
    /// replacing erased records with compact canonical erased-record markers.
    pub fn compact_two_layer_runs(
        &self,
        inputs: &[&SealedRunImage],
        spec: RunSpec,
        settings: &Settings,
        opts: SealedCompactionOptions,
        salts: &(impl SaltResolver + ?Sized),
        value_aad_for_key: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Result<SealedCompactionOutcome, SealedRunError> {
        compact_sealed_runs_with(inputs, spec, settings, self, opts, |key, val| {
            let aad = value_aad_for_key(key);
            match self.inspect_record(val) {
                Ok(RecordInspection::ErasedMarker {
                    namespace_id,
                    key_scope,
                    record_id,
                }) => Ok(ValueCompaction::PreserveErased(
                    encode_erased_marker(namespace_id, key_scope, record_id).to_vec(),
                )),
                Ok(RecordInspection::Sealed {
                    header, record_id, ..
                }) => {
                    let active = self.active_gen(header.namespace_id, header.key_scope);
                    match self.open_record_with_header(Some(record_id), &aad, val, salts) {
                        Ok(mut opened) => {
                            if self.needs_reencrypt(&opened.header)
                                || active.is_some_and(|a| a != opened.header.key_gen)
                            {
                                let resealed = self
                                    .seal_record(
                                        opened.header.namespace_id,
                                        opened.header.key_scope,
                                        opened.record_id,
                                        &aad,
                                        &opened.plaintext,
                                        salts,
                                    )
                                    .map_err(seal_open_to_run_err)?;
                                opened.plaintext.fill(0);
                                Ok(ValueCompaction::Keep(resealed))
                            } else {
                                opened.plaintext.fill(0);
                                Ok(ValueCompaction::Keep(val.to_vec()))
                            }
                        }
                        Err(SealOpenError::RecordErased {
                            namespace_id,
                            key_scope,
                            record_id,
                        }) => Ok(ValueCompaction::PreserveErased(
                            encode_erased_marker(namespace_id, key_scope, record_id).to_vec(),
                        )),
                        Err(other) => Err(seal_open_to_run_err(other)),
                    }
                }
                Err(other) => Err(seal_open_to_run_err(other)),
            }
        })
    }
}

fn seal_open_to_run_err(err: SealOpenError) -> SealedRunError {
    match err {
        SealOpenError::KeyWithheld {
            namespace_id,
            key_scope,
            key_gen,
        } => BlockSealError::KeyWithheld {
            namespace_id,
            key_scope,
            key_gen,
        }
        .into(),
        SealOpenError::UnknownKey {
            namespace_id,
            key_scope,
            key_gen,
        } => BlockSealError::UnknownKey {
            namespace_id,
            key_scope,
            key_gen,
        }
        .into(),
        SealOpenError::KeyRetired {
            namespace_id,
            key_scope,
            key_gen,
            min_gen,
        } => BlockSealError::KeyRetired {
            namespace_id,
            key_scope,
            key_gen,
            min_gen,
        }
        .into(),
        SealOpenError::CorruptFrame(why) => BlockSealError::CorruptFrame(why).into(),
        SealOpenError::Entropy(_) => BlockSealError::EntropyFailed.into(),
        _ => BlockSealError::Authentication.into(),
    }
}

impl<E: Entropy> BlockSealer for MultiScopeKeyRing<E> {
    fn seal_block(
        &self,
        scope: BlockScope,
        context: BlockContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BlockSealError> {
        let Some(bucket) = self.scopes.get(&(scope.namespace_id, scope.key_scope)) else {
            return Err(BlockSealError::UnknownKey {
                namespace_id: scope.namespace_id,
                key_scope: scope.key_scope,
                key_gen: 0,
            });
        };
        if bucket.withheld {
            return Err(BlockSealError::KeyWithheld {
                namespace_id: scope.namespace_id,
                key_scope: scope.key_scope,
                key_gen: bucket.active_gen.unwrap_or(0),
            });
        }
        let key_gen = bucket.active_gen.ok_or(BlockSealError::UnknownKey {
            namespace_id: scope.namespace_id,
            key_scope: scope.key_scope,
            key_gen: 0,
        })?;
        let entry = bucket
            .keys
            .get(&key_gen)
            .ok_or(BlockSealError::UnknownKey {
                namespace_id: scope.namespace_id,
                key_scope: scope.key_scope,
                key_gen,
            })?;
        let header =
            SealedFrameHeader::new(scope.namespace_id, scope.key_scope, key_gen, entry.alg_id);
        let mut nonce = [0u8; RECORD_NONCE_LEN];
        self.entropy
            .fill_bytes(&mut nonce)
            .map_err(|_| BlockSealError::EntropyFailed)?;
        let ctx_bytes = context.encode();
        let aad = header
            .aad(DOMAIN_BLOCK_V1, &ctx_bytes)
            .map_err(|_| BlockSealError::CorruptFrame("block AAD encoding failed"))?;

        let mut out = Vec::with_capacity(SEALED_BLOCK_OVERHEAD + plaintext.len());
        header.write_framed(&mut out);
        out.extend_from_slice(&nonce);
        let ct_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = entry
            .block_aead
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad.as_slice()),
                &mut out[ct_start..],
            )
            .map_err(|_| BlockSealError::Authentication)?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    fn open_block(
        &self,
        context: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError> {
        if sealed.len() < SEALED_BLOCK_OVERHEAD {
            return Err(BlockSealError::CorruptFrame(
                "sealed block shorter than overhead",
            ));
        }
        let expected_plain = sealed.len() - SEALED_BLOCK_OVERHEAD;
        if out.len() != expected_plain {
            return Err(BlockSealError::BufferLength {
                expected: expected_plain,
                actual: out.len(),
            });
        }
        let (header, rest) = SealedFrameHeader::decode_framed(sealed)
            .map_err(|_| BlockSealError::CorruptFrame("invalid sealed block header"))?;
        let (nonce_slice, ct_and_tag) = rest.split_at(RECORD_NONCE_LEN);
        let (ciphertext, tag) = ct_and_tag.split_at(ct_and_tag.len() - RECORD_TAG_LEN);

        let Some(bucket) = self.scopes.get(&(header.namespace_id, header.key_scope)) else {
            return Err(BlockSealError::UnknownKey {
                namespace_id: header.namespace_id,
                key_scope: header.key_scope,
                key_gen: header.key_gen,
            });
        };
        if bucket.withheld {
            return Err(BlockSealError::KeyWithheld {
                namespace_id: header.namespace_id,
                key_scope: header.key_scope,
                key_gen: header.key_gen,
            });
        }
        let entry = match bucket.keys.get(&header.key_gen) {
            Some(e) => e,
            None if header.key_gen < bucket.min_gen => {
                return Err(BlockSealError::KeyRetired {
                    namespace_id: header.namespace_id,
                    key_scope: header.key_scope,
                    key_gen: header.key_gen,
                    min_gen: bucket.min_gen,
                });
            }
            None => {
                return Err(BlockSealError::UnknownKey {
                    namespace_id: header.namespace_id,
                    key_scope: header.key_scope,
                    key_gen: header.key_gen,
                });
            }
        };
        if entry.alg_id != header.alg_id {
            return Err(BlockSealError::Authentication);
        }

        let ctx_bytes = context.encode();
        let aad = header
            .aad(DOMAIN_BLOCK_V1, &ctx_bytes)
            .map_err(|_| BlockSealError::CorruptFrame("block AAD encoding failed"))?;
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce_slice)
            .map_err(|_| BlockSealError::Authentication)?;

        out.copy_from_slice(ciphertext);
        if entry
            .block_aead
            .open_in_place_separate_tag(nonce, aead::Aad::from(aad.as_slice()), tag, out)
            .is_err()
        {
            out.fill(0);
            return Err(BlockSealError::Authentication);
        }
        Ok(frame_to_block_header(header))
    }

    fn needs_reencrypt(&self, header: &BlockSealHeader) -> bool {
        let frame_hdr = block_to_frame_header(*header);
        MultiScopeKeyRing::needs_reencrypt(self, &frame_hdr)
    }

    fn active_gen(&self, scope: BlockScope) -> Result<u32, BlockSealError> {
        let Some(bucket) = self.scopes.get(&(scope.namespace_id, scope.key_scope)) else {
            return Err(BlockSealError::UnknownKey {
                namespace_id: scope.namespace_id,
                key_scope: scope.key_scope,
                key_gen: 0,
            });
        };
        if bucket.withheld {
            return Err(BlockSealError::KeyWithheld {
                namespace_id: scope.namespace_id,
                key_scope: scope.key_scope,
                key_gen: bucket.active_gen.unwrap_or(0),
            });
        }
        bucket.active_gen.ok_or(BlockSealError::UnknownKey {
            namespace_id: scope.namespace_id,
            key_scope: scope.key_scope,
            key_gen: 0,
        })
    }
}

impl<E: Entropy> BlockSealer for RwLock<MultiScopeKeyRing<E>> {
    fn seal_block(
        &self,
        scope: BlockScope,
        context: BlockContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BlockSealError> {
        let guard = self.read().unwrap_or_else(|e| e.into_inner());
        guard.seal_block(scope, context, plaintext)
    }

    fn open_block(
        &self,
        context: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError> {
        let guard = self.read().unwrap_or_else(|e| e.into_inner());
        guard.open_block(context, sealed, out)
    }

    fn needs_reencrypt(&self, header: &BlockSealHeader) -> bool {
        let guard = self.read().unwrap_or_else(|e| e.into_inner());
        BlockSealer::needs_reencrypt(&*guard, header)
    }

    fn active_gen(&self, scope: BlockScope) -> Result<u32, BlockSealError> {
        let guard = self.read().unwrap_or_else(|e| e.into_inner());
        BlockSealer::active_gen(&*guard, scope)
    }

    fn reencrypt_block(
        &self,
        old_context: BlockContext,
        new_context: BlockContext,
        sealed: &[u8],
    ) -> Result<(Vec<u8>, BlockSealHeader), BlockSealError> {
        let guard = self.read().unwrap_or_else(|e| e.into_inner());
        guard.reencrypt_block(old_context, new_context, sealed)
    }
}

impl<E: Entropy> fmt::Debug for MultiScopeKeyRing<E> {
    /// Prints scope metadata (active generation, floor, withheld status, loaded
    /// generation numbers) without ever exposing key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary: Vec<(NamespaceId, KeyScopeId, Option<u32>, u32, bool, Vec<u32>)> = self
            .scopes
            .iter()
            .map(|(&(ns, sc), b)| {
                (
                    ns,
                    sc,
                    b.active_gen,
                    b.min_gen,
                    b.withheld,
                    b.keys.keys().copied().collect(),
                )
            })
            .collect();
        f.debug_struct("MultiScopeKeyRing")
            .field("scopes", &summary)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_base::SimRng;
    use zr_state::block::{BlockKind, DataBlock, DataBlockBuilder, Op};
    use zr_state::format::FileId;

    #[test]
    fn header_layout_matches_zr_state_block_seal_header_byte_for_byte() {
        let ns = NamespaceId::new(0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10);
        let sc = KeyScopeId::new(0xa1a2_a3a4_a5a6_a7a8_a9aa_abac_adae_afb0);
        let wire_hdr = SealedFrameHeader::aes_256_gcm(ns, sc, 7);
        let state_hdr = BlockSealHeader::new(ns, sc, 7, ALG_AES_256_GCM);
        assert_eq!(wire_hdr.encode_framed(), state_hdr.encode_framed());
    }

    #[test]
    fn layer2_record_seal_open_and_typed_erasure_under_sim_rng() {
        let ns = NamespaceId::new(100);
        let sc = KeyScopeId::new(200);
        let mut ring = MultiScopeKeyRing::with_entropy(SimRng::new(0x5eed_0001));
        ring.insert_aes256_key(ns, sc, 1, &[0x42; MULTI_SCOPE_KEY_LEN])
            .unwrap();

        let mut salts = InMemorySaltStore::new();
        let salt_rng = SimRng::new(0x5eed_0002);
        salts.provision(ns, sc, 10, &salt_rng).unwrap();
        salts.provision(ns, sc, 11, &salt_rng).unwrap();

        let sealed_10 = ring
            .seal_record(ns, sc, 10, b"partition:0", b"secret-record-10", &salts)
            .unwrap();
        let sealed_11 = ring
            .seal_record(ns, sc, 11, b"partition:0", b"secret-record-11", &salts)
            .unwrap();

        assert_eq!(
            ring.open_record(Some(10), b"partition:0", &sealed_10, &salts)
                .unwrap(),
            b"secret-record-10"
        );
        // Wrong AAD fails authentication.
        assert_eq!(
            ring.open_record(Some(10), b"partition:1", &sealed_10, &salts),
            Err(SealOpenError::Authentication)
        );

        // Wiping record 10's salt yields typed RecordErased (never CorruptFrame),
        // while record 11 remains readable.
        assert!(salts.erase(ns, sc, 10));
        assert_eq!(
            ring.open_record(Some(10), b"partition:0", &sealed_10, &salts),
            Err(SealOpenError::RecordErased {
                namespace_id: ns,
                key_scope: sc,
                record_id: 10,
            })
        );
        assert_eq!(
            ring.open_record(Some(11), b"partition:0", &sealed_11, &salts)
                .unwrap(),
            b"secret-record-11"
        );
    }

    #[test]
    fn layer1_block_encryption_hides_keys_and_lazy_reencrypts_on_raise_floor() {
        let ns = NamespaceId::new(7);
        let sc = KeyScopeId::new(9);
        let mut ring = MultiScopeKeyRing::with_entropy(SimRng::new(0x1234));
        ring.insert_aes256_key(ns, sc, 1, &[0x11; MULTI_SCOPE_KEY_LEN])
            .unwrap();

        let bs = 4096usize;
        let run_id = FileId::new(1, 0, 0).unwrap();
        let mut plain = vec![0u8; bs];
        let mut b = DataBlockBuilder::new(bs);
        let k1 = [0, 1, b'a', b'l', b'p', b'h', b'a'];
        let k2 = [0, 1, b'b', b'e', b't', b'a'];
        assert!(b.add(&mut plain, Op::Put, &k1, b"v-alpha"));
        assert!(b.add(&mut plain, Op::Put, &k2, b"v-beta"));
        b.finish(&mut plain, run_id, 0);

        let ctx = BlockContext::new(run_id, 0, BlockKind::Data);
        let sealed_v1 = ring
            .seal_block(BlockScope::new(ns, sc), ctx, &plain)
            .unwrap();
        assert!(!sealed_v1.windows(5).any(|w| w == b"alpha"));

        // Rotate to gen 2 and raise floor to 2.
        let gen2 = ring
            .rotate_key(ns, sc, ALG_AES_256_GCM, &[0x22; MULTI_SCOPE_KEY_LEN])
            .unwrap();
        assert_eq!(gen2, 2);
        ring.raise_floor(ns, sc, 2).unwrap();

        let (hdr_v1, _) = BlockSealHeader::decode_framed(&sealed_v1).unwrap();
        assert!(BlockSealer::needs_reencrypt(&ring, &hdr_v1));

        // Lazily re-encrypt block onto gen 2 and retire gen 1.
        let (sealed_v2, hdr_v2) = ring.reencrypt_block(ctx, ctx, &sealed_v1).unwrap();
        assert_eq!(hdr_v2.key_gen, 2);
        assert!(!BlockSealer::needs_reencrypt(&ring, &hdr_v2));
        assert_eq!(ring.retire_below_floor(ns, sc), 1);

        // Old v1 block now reports KeyRetired; v2 block opens and supports binary search.
        let mut out = vec![0u8; bs];
        assert_eq!(
            ring.open_block(ctx, &sealed_v1, &mut out),
            Err(BlockSealError::KeyRetired {
                namespace_id: ns,
                key_scope: sc,
                key_gen: 1,
                min_gen: 2,
            })
        );
        let opened_hdr = ring.open_block(ctx, &sealed_v2, &mut out).unwrap();
        assert_eq!(opened_hdr.key_gen, 2);
        let db = DataBlock::parse(&out, run_id, 0).unwrap();
        assert_eq!(db.get(&k2).unwrap().value, b"v-beta");
    }

    #[test]
    fn withholding_single_scope_isolates_fault_and_restores_cleanly() {
        let ns = NamespaceId::new(1);
        let s_bad = KeyScopeId::new(1);
        let s_ok = KeyScopeId::new(2);
        let mut ring = MultiScopeKeyRing::with_entropy(SimRng::new(99));
        ring.insert_aes256_key(ns, s_bad, 1, &[0x31; MULTI_SCOPE_KEY_LEN])
            .unwrap();
        ring.insert_aes256_key(ns, s_ok, 1, &[0x32; MULTI_SCOPE_KEY_LEN])
            .unwrap();

        let c_bad = ring
            .seal_record(ns, s_bad, 1, b"", b"payload-bad", &NoSaltResolver)
            .unwrap();
        let c_ok = ring
            .seal_record(ns, s_ok, 2, b"", b"payload-ok", &NoSaltResolver)
            .unwrap();

        ring.revoke_or_withhold(ns, s_bad);
        assert!(ring.is_withheld(ns, s_bad));
        assert!(!ring.is_withheld(ns, s_ok));

        let err = ring
            .open_record(Some(1), b"", &c_bad, &NoSaltResolver)
            .unwrap_err();
        assert_eq!(
            err,
            SealOpenError::KeyWithheld {
                namespace_id: ns,
                key_scope: s_bad,
                key_gen: 1,
            }
        );
        assert_eq!(
            err.as_set_aside(),
            Some(SetAside::Withheld {
                namespace_id: ns,
                key_scope: s_bad,
                key_gen: 1,
            })
        );
        // Unrelated scope keeps working with zero errors.
        assert_eq!(
            ring.open_record(Some(2), b"", &c_ok, &NoSaltResolver)
                .unwrap(),
            b"payload-ok"
        );

        // Restoring the scope resumes normal reads.
        assert!(ring.restore_scope(ns, s_bad));
        assert_eq!(
            ring.open_record(Some(1), b"", &c_bad, &NoSaltResolver)
                .unwrap(),
            b"payload-bad"
        );
    }
}
