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
//!   and injected entropy for nonces (100% deterministic under `SimRng` with
//!   the `testing` feature).
//! * **Layer-1 block-seal bound:** each `(namespace_id, key_scope, key_gen)`
//!   tracks an atomic count of Layer-1 blocks sealed under that key generation,
//!   defaulting to [`DEFAULT_MAX_BLOCK_SEALS_PER_GEN`] (`2^32` blocks, 64 TiB at
//!   16 KiB blocks) to stay well within the SP 800-38D random-nonce collision
//!   bound. Once reached, `seal_block` fails closed with
//!   [`BlockSealError::SealLimitReached`] until the scope key is rotated.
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
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use aws_lc_rs::{aead, constant_time, hkdf, hmac};
use zr_base::wipe::Wiped;
use zr_base::{Entropy, EntropyError, KeyScopeId, NamespaceId, OsEntropy, crc32c};
use zr_core::{
    Admit, App, ApplyCtx, BlobRef, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Lsn,
    PartitionId, Position, Publish, QueryCtx, ReadSet, SnapshotCtx, StateRead, StateWrite, TableId,
    TableSpec, Timer, TimerPlan, hash64,
};
use zr_state::format::Settings;
use zr_state::run::RunSpec;
pub use zr_state::sealed_block::SetAside;
use zr_state::sealed_block::{
    BlockContext, BlockScope, BlockSealError, BlockSealHeader, BlockSealer, DiskStoreSealing,
    SEALED_BLOCK_OVERHEAD, SealedCompactionOptions, SealedCompactionOutcome, SealedRunError,
    SealedRunImage, ValueCompaction, ValueCompactionHook, compact_sealed_runs_with,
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

/// Version byte of the legacy unauthenticated erased-record marker (45 bytes).
pub const ERASED_MARKER_VERSION: u8 = 1;

/// Version byte of the authenticated erased-record marker (81 bytes, HMAC-SHA256).
pub const ERASED_MARKER_VERSION_V2: u8 = 2;

/// Exact byte length of a legacy v1 erased-record marker:
/// `magic (4 B) + version (1 B) + namespace_id (16 B) + key_scope (16 B) + record_id (8 B)`.
pub const ERASED_MARKER_LEN: usize = 4 + 1 + 16 + 16 + 8;

/// Exact byte length of an authenticated v2 erased-record marker:
/// `magic (4 B) + version (1 B) + namespace_id (16 B) + key_scope (16 B) + key_gen (4 B) + record_id (8 B) + mac (32 B)`.
pub const ERASED_MARKER_V2_LEN: usize = 4 + 1 + 16 + 16 + 4 + 8 + 32;

/// Default maximum Layer-1 blocks sealed under a single `(namespace_id, key_scope, key_gen)`
/// before [`BlockSealError::SealLimitReached`] requires rotation (`2^32` blocks,
/// 64 TiB at 16 KiB blocks, matching the SP 800-38D random-nonce bound).
pub const DEFAULT_MAX_BLOCK_SEALS_PER_GEN: u64 = 1u64 << 32;

/// Domain tag bound into Layer-1 block AEAD associated data.
const DOMAIN_BLOCK_V1: &[u8] = b"zr-seal-block-v1";

/// Domain tag bound into Layer-2 record AEAD associated data.
const DOMAIN_RECORD_V1: &[u8] = b"zr-seal-record-v1";

/// Domain tag signed by authenticated v2 `ZRE1` erased-record markers.
const DOMAIN_ERASED_MARKER_V2: &[u8] = b"zr-seal-erased-v2";

/// Domain tag signed by Layer-2 per-record scope MACs.
const DOMAIN_RECORD_MAC_BODY_V1: &[u8] = b"zr-seal-rec-mac-body-v1";

/// HKDF salt domain prefix for deriving Layer-1 cached block AEAD keys.
const HKDF_SALT_BLOCK_V1: &[u8] = b"zr-seal-block-key-v1";

/// HKDF salt domain prefix for deriving Layer-2 per-record AEAD subkeys.
const HKDF_SALT_RECORD_V1: &[u8] = b"zr-seal-rec-v1";

/// HKDF salt and info domain prefix for deriving cached Layer-2 record/marker MAC keys.
const HKDF_SALT_RECORD_MAC_V1: &[u8] = b"zr-seal-rec-mac-v1";

/// Layer-2 record header flag bit indicating a per-record `sub_salt` was used.
const FLAG_HAS_SUB_SALT: u8 = 1 << 0;

/// Layer-2 record header flag bit indicating a trailing 32-byte HMAC-SHA256 scope MAC.
const FLAG_HAS_SCOPE_MAC: u8 = 1 << 1;

/// Byte length of the trailing Layer-2 HMAC-SHA256 scope MAC.
const RECORD_SCOPE_MAC_LEN: usize = 32;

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

/// Derives the Layer-2 scope HMAC-SHA256 key bound to
/// `(namespace_id, key_scope, key_gen, alg_id)` once on key insertion so
/// verifying v2 `ZRE1` markers and `FLAG_HAS_SCOPE_MAC` records needs neither
/// the per-record `sub_salt` nor per-record HKDF expansion.
fn derive_record_mac_key(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    key_gen: u32,
    alg_id: u16,
    scope_key: &[u8; MULTI_SCOPE_KEY_LEN],
) -> Result<hmac::Key, MultiScopeKeyError> {
    let mut salt_buf = [0u8; 18 + 16 + 16];
    salt_buf[0..18].copy_from_slice(HKDF_SALT_RECORD_MAC_V1);
    salt_buf[18..34].copy_from_slice(&namespace_id.to_be_bytes());
    salt_buf[34..50].copy_from_slice(&key_scope.to_be_bytes());
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_buf);
    let prk = salt.extract(scope_key);
    let kg = key_gen.to_be_bytes();
    let alg_bytes = alg_id.to_be_bytes();
    let info: [&[u8]; 3] = [HKDF_SALT_RECORD_MAC_V1, &kg, &alg_bytes];
    let okm = prk
        .expand(&info, KeyLen(MULTI_SCOPE_KEY_LEN))
        .map_err(|_| MultiScopeKeyError::CryptoInit)?;
    let mut derived = Wiped::new([0u8; MULTI_SCOPE_KEY_LEN]);
    okm.fill(derived.as_mut_slice())
        .map_err(|_| MultiScopeKeyError::CryptoInit)?;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, derived.as_slice()))
}

fn erased_marker_v2_mac_input(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    key_gen: u32,
    record_id: u64,
    extra_aad: &[u8],
) -> Vec<u8> {
    let mut msg =
        Vec::with_capacity(DOMAIN_ERASED_MARKER_V2.len() + 16 + 16 + 4 + 8 + 8 + extra_aad.len());
    msg.extend_from_slice(DOMAIN_ERASED_MARKER_V2);
    msg.extend_from_slice(&namespace_id.to_be_bytes());
    msg.extend_from_slice(&key_scope.to_be_bytes());
    msg.extend_from_slice(&key_gen.to_be_bytes());
    msg.extend_from_slice(&record_id.to_be_bytes());
    msg.extend_from_slice(&(extra_aad.len() as u64).to_be_bytes());
    msg.extend_from_slice(extra_aad);
    msg
}

fn sign_record_scope_mac(
    key: &hmac::Key,
    aad: &[u8],
    nonce: &[u8; RECORD_NONCE_LEN],
    ciphertext: &[u8],
    aead_tag: &[u8],
) -> hmac::Tag {
    let mut ctx = hmac::Context::with_key(key);
    ctx.update(DOMAIN_RECORD_MAC_BODY_V1);
    ctx.update(&(aad.len() as u64).to_be_bytes());
    ctx.update(aad);
    ctx.update(nonce);
    ctx.update(ciphertext);
    ctx.update(aead_tag);
    ctx.sign()
}

/// Derives the per-record HKDF-SHA256 pseudorandom key bound to
/// `(namespace_id, key_scope)` once on key insertion.
fn derive_record_prk(
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
    scope_key: &[u8; MULTI_SCOPE_KEY_LEN],
) -> hkdf::Prk {
    let mut salt_buf = [0u8; 14 + 16 + 16];
    salt_buf[0..14].copy_from_slice(HKDF_SALT_RECORD_V1);
    salt_buf[14..30].copy_from_slice(&namespace_id.to_be_bytes());
    salt_buf[30..46].copy_from_slice(&key_scope.to_be_bytes());
    let hkdf_salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_buf);
    hkdf_salt.extract(scope_key)
}

/// Derives a per-record symmetric AEAD subkey from the cached `record_prk` with
/// `info = key_gen || record_id || salt_mode || sub_salt || nonce` (57 bytes total,
/// fitting entirely on the stack with zero heap allocation).
fn derive_record_aead_key(
    alg_id: u16,
    key_gen: u32,
    record_prk: &hkdf::Prk,
    record_id: u64,
    sub_salt: Option<&[u8; SUB_SALT_LEN]>,
    nonce: &[u8; RECORD_NONCE_LEN],
) -> Result<aead::LessSafeKey, SealOpenError> {
    let alg = aead_algorithm(alg_id).map_err(|_| SealOpenError::Authentication)?;
    let kg = key_gen.to_be_bytes();
    let rid = record_id.to_be_bytes();
    let (mode, salt_bytes): ([u8; 1], &[u8; SUB_SALT_LEN]) = match sub_salt {
        Some(s) => ([1u8], s),
        None => ([0u8], &[0u8; SUB_SALT_LEN]),
    };
    let info: [&[u8]; 5] = [&kg, &rid, &mode, salt_bytes, nonce];
    let okm = record_prk
        .expand(&info, KeyLen(MULTI_SCOPE_KEY_LEN))
        .map_err(|_| SealOpenError::Authentication)?;
    let mut derived = Wiped::new([0u8; MULTI_SCOPE_KEY_LEN]);
    okm.fill(derived.as_mut_slice())
        .map_err(|_| SealOpenError::Authentication)?;
    let unbound = aead::UnboundKey::new(alg, derived.as_slice())
        .map_err(|_| SealOpenError::Authentication)?;
    Ok(aead::LessSafeKey::new(unbound))
}

const STACK_RECORD_AAD_CAP: usize = 512;

#[allow(clippy::large_enum_variant)]
enum RecordAad {
    Stack {
        buf: [u8; STACK_RECORD_AAD_CAP],
        len: usize,
    },
    Heap(Vec<u8>),
}

impl RecordAad {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            RecordAad::Stack { buf, len } => &buf[..*len],
            RecordAad::Heap(v) => v.as_slice(),
        }
    }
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

/// Eight-byte magic header of a durable per-record salt store file (`salts.zrs`).
pub const DURABLE_SALT_MAGIC: [u8; 8] = *b"ZRSSALT1";

/// Canonical file name used by [`DirSaltStore`] inside its backing directory.
pub const DURABLE_SALT_FILE: &str = "salts.zrs";

const DURABLE_SALT_TMP: &str = "salts.zrs.tmp";
const DURABLE_SALT_VERSION: u32 = 1;
const SALT_STATE_PRESENT: u8 = 1;
const SALT_STATE_ERASED: u8 = 2;

/// Crash-atomic directory-backed [`SaltResolver`] persisting active 32-byte per-record salts
/// and [`SaltLookup::Erased`] tombstones in `salts.zrs` (`ZRSSALT1`).
///
/// Erasing a salt wipes its in-memory [`Wiped`] buffer and atomically rewrites and syncs
/// `salts.zrs` without the erased 32-byte salt bytes so wiped salt material never survives on
/// disk or across restarts.
pub struct DirSaltStore {
    dir: Arc<dyn zr_state::IoDir>,
    slots: RwLock<BTreeMap<(NamespaceId, KeyScopeId, u64), SaltSlot>>,
}

impl DirSaltStore {
    /// Opens or recovers a durable salt store in `dir`.
    pub fn open(dir: Arc<dyn zr_state::IoDir>) -> io::Result<DirSaltStore> {
        if dir.exists(DURABLE_SALT_TMP)? {
            let _ = dir.remove(DURABLE_SALT_TMP);
            let _ = dir.sync();
        }
        let mut slots = BTreeMap::new();
        if dir.exists(DURABLE_SALT_FILE)? {
            let file = dir.open(DURABLE_SALT_FILE)?;
            let len = usize::try_from(file.len()?).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "salt store file too large")
            })?;
            let mut raw = vec![0u8; len];
            let mut done = 0usize;
            while done < len {
                let n = file.read_at(done as u64, &mut raw[done..])?;
                if n == 0 {
                    raw.fill(0);
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                done += n;
            }
            let decode_res = Self::decode_into(&raw, &mut slots);
            raw.fill(0);
            decode_res?;
        }
        Ok(DirSaltStore {
            dir,
            slots: RwLock::new(slots),
        })
    }

    fn decode_into(
        raw: &[u8],
        out: &mut BTreeMap<(NamespaceId, KeyScopeId, u64), SaltSlot>,
    ) -> io::Result<()> {
        if raw.len() < 16 + 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "durable salt store truncated",
            ));
        }
        if raw[0..8] != DURABLE_SALT_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid durable salt store magic",
            ));
        }
        let body = &raw[..raw.len() - 4];
        let stored_crc = u32::from_le_bytes([
            raw[raw.len() - 4],
            raw[raw.len() - 3],
            raw[raw.len() - 2],
            raw[raw.len() - 1],
        ]);
        if crc32c(body) != stored_crc {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "durable salt store checksum mismatch",
            ));
        }
        let version = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
        if version != DURABLE_SALT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported durable salt store version {version}"),
            ));
        }
        let count = u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as usize;
        let mut off = 16usize;
        for _ in 0..count {
            if off + 41 > body.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "durable salt store entry truncated",
                ));
            }
            let mut ns = [0u8; 16];
            ns.copy_from_slice(&body[off..off + 16]);
            let mut sc = [0u8; 16];
            sc.copy_from_slice(&body[off + 16..off + 32]);
            let rid = u64::from_be_bytes([
                body[off + 32],
                body[off + 33],
                body[off + 34],
                body[off + 35],
                body[off + 36],
                body[off + 37],
                body[off + 38],
                body[off + 39],
            ]);
            let state = body[off + 40];
            off += 41;
            let key = (
                NamespaceId::from_be_bytes(ns),
                KeyScopeId::from_be_bytes(sc),
                rid,
            );
            match state {
                SALT_STATE_PRESENT => {
                    if off + SUB_SALT_LEN > body.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "durable salt store active salt truncated",
                        ));
                    }
                    let mut salt = [0u8; SUB_SALT_LEN];
                    salt.copy_from_slice(&body[off..off + SUB_SALT_LEN]);
                    off += SUB_SALT_LEN;
                    out.insert(key, SaltSlot::Present(Box::new(Wiped::new(salt))));
                }
                SALT_STATE_ERASED => {
                    out.insert(key, SaltSlot::Erased);
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid durable salt slot state {other}"),
                    ));
                }
            }
        }
        if off != body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in durable salt store",
            ));
        }
        Ok(())
    }

    fn persist_locked(
        &self,
        slots: &BTreeMap<(NamespaceId, KeyScopeId, u64), SaltSlot>,
    ) -> io::Result<()> {
        let count = u32::try_from(slots.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "durable salt count overflow")
        })?;
        let mut buf = Vec::with_capacity(20 + slots.len() * (41 + SUB_SALT_LEN));
        buf.extend_from_slice(&DURABLE_SALT_MAGIC);
        buf.extend_from_slice(&DURABLE_SALT_VERSION.to_le_bytes());
        buf.extend_from_slice(&count.to_le_bytes());
        for (&(ns, sc, rid), slot) in slots {
            buf.extend_from_slice(&ns.to_be_bytes());
            buf.extend_from_slice(&sc.to_be_bytes());
            buf.extend_from_slice(&rid.to_be_bytes());
            match slot {
                SaltSlot::Present(salt) => {
                    buf.push(SALT_STATE_PRESENT);
                    let bytes: &[u8; SUB_SALT_LEN] = salt;
                    buf.extend_from_slice(bytes);
                }
                SaltSlot::Erased => {
                    buf.push(SALT_STATE_ERASED);
                }
            }
        }
        let crc = crc32c(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());

        if self.dir.exists(DURABLE_SALT_TMP)? {
            self.dir.remove(DURABLE_SALT_TMP)?;
        }
        let mut file = match self.dir.create(DURABLE_SALT_TMP) {
            Ok(f) => f,
            Err(err) => {
                buf.fill(0);
                return Err(err);
            }
        };
        let write_res = file.write_at(0, &buf).and_then(|()| file.sync());
        buf.fill(0);
        drop(file);
        if let Err(err) = write_res {
            let _ = self.dir.remove(DURABLE_SALT_TMP);
            return Err(err);
        }
        if let Err(err) = self.dir.rename(DURABLE_SALT_TMP, DURABLE_SALT_FILE) {
            let _ = self.dir.remove(DURABLE_SALT_TMP);
            return Err(err);
        }
        self.dir.sync()
    }

    /// Generates and durably persists a fresh 32-byte salt for
    /// `(namespace_id, key_scope, record_id)` drawn from `entropy`.
    pub fn provision<E: Entropy + ?Sized>(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
        entropy: &E,
    ) -> io::Result<()> {
        let mut salt = Wiped::new([0u8; SUB_SALT_LEN]);
        entropy
            .fill_bytes(salt.as_mut_slice())
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut raw = [0u8; SUB_SALT_LEN];
        raw.copy_from_slice(salt.as_slice());
        self.insert(namespace_id, key_scope, record_id, raw)
    }

    /// Inserts and durably persists an explicit 32-byte salt for
    /// `(namespace_id, key_scope, record_id)`.
    pub fn insert(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
        mut salt: [u8; SUB_SALT_LEN],
    ) -> io::Result<()> {
        let mut guard = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let prev = guard.insert(
            (namespace_id, key_scope, record_id),
            SaltSlot::Present(Box::new(Wiped::new(salt))),
        );
        salt.fill(0);
        if let Err(err) = self.persist_locked(&guard) {
            match prev {
                Some(old) => {
                    guard.insert((namespace_id, key_scope, record_id), old);
                }
                None => {
                    guard.remove(&(namespace_id, key_scope, record_id));
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// Cryptographically erases `(namespace_id, key_scope, record_id)` by wiping its 32-byte
    /// salt in RAM and atomically rewriting `salts.zrs` on disk with an [`SaltLookup::Erased`]
    /// tombstone. Returns `Ok(true)` if an active salt was wiped.
    pub fn erase(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> io::Result<bool> {
        let mut guard = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let was_present = matches!(
            guard.get(&(namespace_id, key_scope, record_id)),
            Some(SaltSlot::Present(_))
        );
        let prev = guard.insert((namespace_id, key_scope, record_id), SaltSlot::Erased);
        if let Err(err) = self.persist_locked(&guard) {
            match prev {
                Some(old) => {
                    guard.insert((namespace_id, key_scope, record_id), old);
                }
                None => {
                    guard.remove(&(namespace_id, key_scope, record_id));
                }
            }
            return Err(err);
        }
        Ok(was_present)
    }

    /// Cryptographically erases every provisioned record salt belonging to
    /// `(namespace_id, key_scope)` and syncs the wiped state to disk.
    pub fn erase_scope(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
    ) -> io::Result<usize> {
        let mut guard = self.slots.write().unwrap_or_else(|e| e.into_inner());
        let mut wiped = 0usize;
        for (&(ns, sc, _), slot) in guard.iter_mut() {
            if ns == namespace_id && sc == key_scope && matches!(slot, SaltSlot::Present(_)) {
                *slot = SaltSlot::Erased;
                wiped += 1;
            }
        }
        self.persist_locked(&guard)?;
        Ok(wiped)
    }

    /// Returns `true` if `(namespace_id, key_scope, record_id)` is marked erased.
    pub fn is_erased(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> bool {
        let guard = self.slots.read().unwrap_or_else(|e| e.into_inner());
        matches!(
            guard.get(&(namespace_id, key_scope, record_id)),
            Some(SaltSlot::Erased)
        )
    }

    /// Number of active (non-erased) per-record salts currently held.
    pub fn active_count(&self) -> usize {
        let guard = self.slots.read().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|s| matches!(s, SaltSlot::Present(_)))
            .count()
    }

    /// Number of erased per-record salt tombstones recorded.
    pub fn erased_count(&self) -> usize {
        let guard = self.slots.read().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|s| matches!(s, SaltSlot::Erased))
            .count()
    }
}

impl SaltResolver for DirSaltStore {
    fn resolve_salt(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
    ) -> SaltLookup {
        let guard = self.slots.read().unwrap_or_else(|e| e.into_inner());
        match guard.get(&(namespace_id, key_scope, record_id)) {
            Some(SaltSlot::Present(salt)) => {
                let bytes: &[u8; SUB_SALT_LEN] = salt;
                SaltLookup::Present(*bytes)
            }
            Some(SaltSlot::Erased) => SaltLookup::Erased,
            None => SaltLookup::NoSalt,
        }
    }
}

impl fmt::Debug for DirSaltStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirSaltStore")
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

/// Strictly decodes an authenticated 81-byte v2 erased-record marker.
fn decode_erased_marker_v2(
    bytes: &[u8],
) -> Result<
    (
        NamespaceId,
        KeyScopeId,
        u32,
        u64,
        [u8; RECORD_SCOPE_MAC_LEN],
    ),
    SealOpenError,
> {
    if bytes.len() != ERASED_MARKER_V2_LEN {
        return Err(SealOpenError::CorruptFrame(
            "erased record marker has unexpected length",
        ));
    }
    if bytes[0..4] != ERASED_MARKER_MAGIC {
        return Err(SealOpenError::CorruptFrame(
            "invalid erased record marker magic",
        ));
    }
    if bytes[4] != ERASED_MARKER_VERSION_V2 {
        return Err(SealOpenError::CorruptFrame(
            "unsupported erased record marker version",
        ));
    }
    let mut ns = [0u8; 16];
    ns.copy_from_slice(&bytes[5..21]);
    let mut sc = [0u8; 16];
    sc.copy_from_slice(&bytes[21..37]);
    let key_gen = u32::from_be_bytes([bytes[37], bytes[38], bytes[39], bytes[40]]);
    let rid = u64::from_be_bytes([
        bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47], bytes[48],
    ]);
    let mut mac = [0u8; RECORD_SCOPE_MAC_LEN];
    mac.copy_from_slice(&bytes[49..81]);
    Ok((
        NamespaceId::from_be_bytes(ns),
        KeyScopeId::from_be_bytes(sc),
        key_gen,
        rid,
        mac,
    ))
}

/// Returns `true` when `bytes` begins with [`ERASED_MARKER_MAGIC`].
#[inline]
pub fn is_erased_marker(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == ERASED_MARKER_MAGIC
}

struct ScopeKeyEntry {
    alg_id: u16,
    block_aead: Arc<aead::LessSafeKey>,
    record_prk: hkdf::Prk,
    record_mac_key: hmac::Key,
    block_seals: AtomicU64,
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
/// [`OsEntropy`] for production; `MultiScopeKeyRing::with_entropy` is gated
/// behind `cfg(test)` or the `testing` feature for deterministic tests).
pub struct MultiScopeKeyRing<E: Entropy = OsEntropy> {
    scopes: BTreeMap<(NamespaceId, KeyScopeId), ScopeBucket>,
    entropy: E,
    max_block_seals_per_gen: u64,
}

impl Default for MultiScopeKeyRing<OsEntropy> {
    fn default() -> MultiScopeKeyRing<OsEntropy> {
        MultiScopeKeyRing::new()
    }
}

impl MultiScopeKeyRing<OsEntropy> {
    /// Creates an empty multi-scope key ring backed by operating-system entropy.
    pub fn new() -> MultiScopeKeyRing<OsEntropy> {
        MultiScopeKeyRing {
            scopes: BTreeMap::new(),
            entropy: OsEntropy::new(),
            max_block_seals_per_gen: DEFAULT_MAX_BLOCK_SEALS_PER_GEN,
        }
    }
}

impl<E: Entropy> MultiScopeKeyRing<E> {
    /// Creates an empty multi-scope key ring drawing nonces from `entropy`.
    ///
    /// Built only under `cfg(test)` or the `testing` feature so production
    /// callers cannot supply a weak or fixed entropy source by mistake. Use
    /// [`MultiScopeKeyRing::new`] in production.
    #[cfg(any(test, feature = "testing"))]
    pub fn with_entropy(entropy: E) -> MultiScopeKeyRing<E> {
        MultiScopeKeyRing {
            scopes: BTreeMap::new(),
            entropy,
            max_block_seals_per_gen: DEFAULT_MAX_BLOCK_SEALS_PER_GEN,
        }
    }

    /// Sets the maximum number of Layer-1 blocks that may be sealed under a
    /// single `(namespace_id, key_scope, key_gen)` before
    /// [`BlockSealError::SealLimitReached`] is returned.
    pub fn with_max_block_seals_per_gen(mut self, limit: u64) -> Self {
        self.max_block_seals_per_gen = limit;
        self
    }

    /// Updates the maximum number of Layer-1 blocks that may be sealed under a
    /// single `(namespace_id, key_scope, key_gen)`.
    pub fn set_max_block_seals_per_gen(&mut self, limit: u64) {
        self.max_block_seals_per_gen = limit;
    }

    /// Returns the configured per-generation Layer-1 block-seal limit.
    #[inline]
    pub fn max_block_seals_per_gen(&self) -> u64 {
        self.max_block_seals_per_gen
    }

    /// Returns the number of Layer-1 blocks sealed under
    /// `(namespace_id, key_scope, key_gen)`, or `None` if that key is absent.
    pub fn block_seal_count(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
    ) -> Option<u64> {
        self.scopes
            .get(&(namespace_id, key_scope))?
            .keys
            .get(&key_gen)
            .map(|e| e.block_seals.load(Ordering::Acquire))
    }

    /// Returns `true` if `(namespace_id, key_scope)` has been registered in
    /// this ring (whether active, withheld, or retired).
    pub fn has_scope(&self, namespace_id: NamespaceId, key_scope: KeyScopeId) -> bool {
        self.scopes.contains_key(&(namespace_id, key_scope))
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
        let record_prk = derive_record_prk(namespace_id, key_scope, &raw_key);
        let record_mac_key =
            derive_record_mac_key(namespace_id, key_scope, key_gen, alg_id, &raw_key)?;
        bucket.keys.insert(
            key_gen,
            ScopeKeyEntry {
                alg_id,
                block_aead,
                record_prk,
                record_mac_key,
                block_seals: AtomicU64::new(0),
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
    ) -> Result<RecordAad, SealOpenError> {
        let ctx_len = 9usize
            .checked_add(extra_aad.len())
            .ok_or(SealOpenError::TooLong)?;
        let ctx_len_u32 = u32::try_from(ctx_len).map_err(|_| SealOpenError::TooLong)?;
        let domain_len_u32 =
            u32::try_from(DOMAIN_RECORD_V1.len()).map_err(|_| SealOpenError::TooLong)?;
        let total = SealedFrameHeader::FRAMED_LEN
            .checked_add(4)
            .and_then(|n| n.checked_add(DOMAIN_RECORD_V1.len()))
            .and_then(|n| n.checked_add(4))
            .and_then(|n| n.checked_add(ctx_len))
            .ok_or(SealOpenError::TooLong)?;
        let framed = header.encode_framed();
        let domain_len_bytes = domain_len_u32.to_be_bytes();
        let ctx_len_bytes = ctx_len_u32.to_be_bytes();
        let rid_bytes = record_id.to_be_bytes();

        if total <= STACK_RECORD_AAD_CAP {
            let mut buf = [0u8; STACK_RECORD_AAD_CAP];
            let mut pos = 0usize;
            buf[pos..pos + SealedFrameHeader::FRAMED_LEN].copy_from_slice(&framed);
            pos += SealedFrameHeader::FRAMED_LEN;
            buf[pos..pos + 4].copy_from_slice(&domain_len_bytes);
            pos += 4;
            buf[pos..pos + DOMAIN_RECORD_V1.len()].copy_from_slice(DOMAIN_RECORD_V1);
            pos += DOMAIN_RECORD_V1.len();
            buf[pos..pos + 4].copy_from_slice(&ctx_len_bytes);
            pos += 4;
            buf[pos..pos + 8].copy_from_slice(&rid_bytes);
            pos += 8;
            buf[pos] = flags;
            pos += 1;
            buf[pos..pos + extra_aad.len()].copy_from_slice(extra_aad);
            pos += extra_aad.len();
            Ok(RecordAad::Stack { buf, len: pos })
        } else {
            let mut v = Vec::with_capacity(total);
            v.extend_from_slice(&framed);
            v.extend_from_slice(&domain_len_bytes);
            v.extend_from_slice(DOMAIN_RECORD_V1);
            v.extend_from_slice(&ctx_len_bytes);
            v.extend_from_slice(&rid_bytes);
            v.push(flags);
            v.extend_from_slice(extra_aad);
            Ok(RecordAad::Heap(v))
        }
    }

    /// Inspects the unauthenticated header of a Layer-2 sealed record or compact
    /// erased-record marker (v1 or v2) without decrypting it.
    pub fn inspect_record(&self, sealed: &[u8]) -> Result<RecordInspection, SealOpenError> {
        if is_erased_marker(sealed) {
            if sealed.len() >= 5 && sealed[4] == ERASED_MARKER_VERSION_V2 {
                let (namespace_id, key_scope, _key_gen, record_id, _mac) =
                    decode_erased_marker_v2(sealed)?;
                return Ok(RecordInspection::ErasedMarker {
                    namespace_id,
                    key_scope,
                    record_id,
                });
            }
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
        if flags & !(FLAG_HAS_SUB_SALT | FLAG_HAS_SCOPE_MAC) != 0 {
            return Err(SealOpenError::CorruptFrame(
                "unknown flag bits in sealed record header",
            ));
        }
        if (flags & FLAG_HAS_SCOPE_MAC) != 0
            && sealed.len() < RECORD_OVERHEAD + RECORD_SCOPE_MAC_LEN
        {
            return Err(SealOpenError::CorruptFrame(
                "sealed record shorter than scope MAC overhead",
            ));
        }
        Ok(RecordInspection::Sealed {
            header,
            record_id,
            has_sub_salt: (flags & FLAG_HAS_SUB_SALT) != 0,
        })
    }

    /// Emits an authenticated 81-byte `ZRE1` v2 erased-record marker signed with
    /// the active generation's cached HMAC-SHA256 `record_mac_key`.
    ///
    /// Fails closed with [`SealOpenError::Authentication`] unless
    /// `salts.resolve_salt(namespace_id, key_scope, record_id)` reports
    /// [`SaltLookup::Erased`].
    pub fn seal_erased_marker(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
        extra_aad: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<Vec<u8>, SealOpenError> {
        let (key_gen, entry) = self.resolve_active_for_record(namespace_id, key_scope)?;
        if salts.resolve_salt(namespace_id, key_scope, record_id) != SaltLookup::Erased {
            return Err(SealOpenError::Authentication);
        }
        let msg =
            erased_marker_v2_mac_input(namespace_id, key_scope, key_gen, record_id, extra_aad);
        let mac = hmac::sign(&entry.record_mac_key, &msg);
        let mut out = Vec::with_capacity(ERASED_MARKER_V2_LEN);
        out.extend_from_slice(&ERASED_MARKER_MAGIC);
        out.push(ERASED_MARKER_VERSION_V2);
        out.extend_from_slice(&namespace_id.to_be_bytes());
        out.extend_from_slice(&key_scope.to_be_bytes());
        out.extend_from_slice(&key_gen.to_be_bytes());
        out.extend_from_slice(&record_id.to_be_bytes());
        out.extend_from_slice(mac.as_ref());
        Ok(out)
    }

    /// Seals `plaintext` as a Layer-2 per-record encrypted frame under the active key
    /// generation for `(namespace_id, key_scope)`, deriving a per-record symmetric AEAD
    /// subkey via HKDF-SHA256 using `salts` and a nonce drawn from [`Self::entropy`],
    /// and appending a 32-byte HMAC-SHA256 scope MAC (`FLAG_HAS_SCOPE_MAC`).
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
        let mut out = Vec::with_capacity(RECORD_OVERHEAD + RECORD_SCOPE_MAC_LEN + plaintext.len());
        self.seal_record_into(
            namespace_id,
            key_scope,
            record_id,
            extra_aad,
            plaintext,
            salts,
            &mut out,
        )?;
        Ok(out)
    }

    /// Seals `plaintext` as a Layer-2 per-record encrypted frame directly into
    /// `out` without allocating when `out` has spare capacity and `extra_aad`
    /// fits in the stack AAD buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_record_into(
        &self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        record_id: u64,
        extra_aad: &[u8],
        plaintext: &[u8],
        salts: &(impl SaltResolver + ?Sized),
        out: &mut Vec<u8>,
    ) -> Result<(), SealOpenError> {
        let (key_gen, entry) = self.resolve_active_for_record(namespace_id, key_scope)?;
        let (salt_flag, sub_salt) = match salts.resolve_salt(namespace_id, key_scope, record_id) {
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
        let flags = salt_flag | FLAG_HAS_SCOPE_MAC;
        let header = SealedFrameHeader::new(namespace_id, key_scope, key_gen, entry.alg_id);
        let mut nonce = [0u8; RECORD_NONCE_LEN];
        self.entropy
            .fill_bytes(&mut nonce)
            .map_err(SealOpenError::Entropy)?;
        let subkey = derive_record_aead_key(
            entry.alg_id,
            key_gen,
            &entry.record_prk,
            record_id,
            sub_salt.as_ref(),
            &nonce,
        )?;
        let aad = Self::encode_record_aad(&header, record_id, flags, extra_aad)?;

        let start = out.len();
        out.reserve(RECORD_OVERHEAD + RECORD_SCOPE_MAC_LEN + plaintext.len());
        header.write_framed(out);
        out.extend_from_slice(&record_id.to_be_bytes());
        out.push(flags);
        out.extend_from_slice(&nonce);
        let ct_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = match subkey.seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad.as_slice()),
            &mut out[ct_start..],
        ) {
            Ok(tag) => tag,
            Err(_) => {
                out.truncate(start);
                return Err(SealOpenError::TooLong);
            }
        };
        let ct_end = out.len();
        out.extend_from_slice(tag.as_ref());
        let scope_mac = sign_record_scope_mac(
            &entry.record_mac_key,
            aad.as_slice(),
            &nonce,
            &out[ct_start..ct_end],
            tag.as_ref(),
        );
        out.extend_from_slice(scope_mac.as_ref());
        Ok(())
    }

    /// Opens a Layer-2 sealed record (or recognizes an authenticated v2
    /// erased-record marker) and returns its decrypted plaintext bytes.
    ///
    /// Scope MAC verification runs before consulting `salts.resolve_salt`, so
    /// forged markers and header-scope rewrites return
    /// [`SealOpenError::Authentication`] rather than `RecordErased` or
    /// `KeyWithheld`. When the scope's MAC is valid and `salts` reports
    /// [`SaltLookup::Erased`], returns typed [`SealOpenError::RecordErased`].
    pub fn open_record(
        &self,
        expected_record_id: Option<u64>,
        extra_aad: &[u8],
        sealed: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<Vec<u8>, SealOpenError> {
        self.open_record_with_header_inner(None, expected_record_id, extra_aad, sealed, salts)
            .map(|r| r.plaintext)
    }

    /// Opens a Layer-2 sealed record verifying its header scope matches
    /// `expected_scope` before withholding checks, key lookup, or salt lookup.
    pub fn open_record_in_scope(
        &self,
        expected_scope: BlockScope,
        expected_record_id: Option<u64>,
        extra_aad: &[u8],
        sealed: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<Vec<u8>, SealOpenError> {
        self.open_record_with_header_inner(
            Some(expected_scope),
            expected_record_id,
            extra_aad,
            sealed,
            salts,
        )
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
        self.open_record_with_header_inner(None, expected_record_id, extra_aad, sealed, salts)
    }

    /// Opens a Layer-2 sealed record verifying its header scope matches
    /// `expected_scope` before withholding checks, key lookup, or salt lookup,
    /// and returns its authenticated header, record id, and plaintext bytes.
    pub fn open_record_with_header_in_scope(
        &self,
        expected_scope: BlockScope,
        expected_record_id: Option<u64>,
        extra_aad: &[u8],
        sealed: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<OpenedRecord, SealOpenError> {
        self.open_record_with_header_inner(
            Some(expected_scope),
            expected_record_id,
            extra_aad,
            sealed,
            salts,
        )
    }

    fn open_record_with_header_inner(
        &self,
        expected_scope: Option<BlockScope>,
        expected_record_id: Option<u64>,
        extra_aad: &[u8],
        sealed: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<OpenedRecord, SealOpenError> {
        if is_erased_marker(sealed) {
            if sealed.len() < 5 {
                return Err(SealOpenError::CorruptFrame(
                    "erased record marker has unexpected length",
                ));
            }
            if sealed[4] == ERASED_MARKER_VERSION {
                // Reject unauthenticated 45-byte v1 `ZRE1` markers unconditionally.
                return Err(SealOpenError::Authentication);
            }
            let (namespace_id, key_scope, key_gen, record_id, mac) =
                decode_erased_marker_v2(sealed)?;
            if expected_scope.is_some_and(|exp| exp != BlockScope::new(namespace_id, key_scope)) {
                return Err(SealOpenError::Authentication);
            }
            if expected_record_id.is_some_and(|exp| exp != record_id) {
                return Err(SealOpenError::CorruptFrame(
                    "erased marker record_id mismatch",
                ));
            }
            let Some(bucket) = self.scopes.get(&(namespace_id, key_scope)) else {
                return Err(SealOpenError::UnknownKey {
                    namespace_id,
                    key_scope,
                    key_gen,
                });
            };
            if let Some(entry) = bucket.keys.get(&key_gen) {
                let msg = erased_marker_v2_mac_input(
                    namespace_id,
                    key_scope,
                    key_gen,
                    record_id,
                    extra_aad,
                );
                if hmac::verify(&entry.record_mac_key, &msg, &mac).is_err() {
                    return Err(SealOpenError::Authentication);
                }
                if bucket.withheld {
                    return Err(SealOpenError::KeyWithheld {
                        namespace_id,
                        key_scope,
                        key_gen,
                    });
                }
            } else if bucket.withheld {
                return Err(SealOpenError::KeyWithheld {
                    namespace_id,
                    key_scope,
                    key_gen,
                });
            } else {
                let _ = self.resolve_gen_for_record(namespace_id, key_scope, key_gen)?;
                unreachable!("bucket.keys.get returned None above");
            }
            if salts.resolve_salt(namespace_id, key_scope, record_id) != SaltLookup::Erased {
                return Err(SealOpenError::Authentication);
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
        if flags & !(FLAG_HAS_SUB_SALT | FLAG_HAS_SCOPE_MAC) != 0 {
            return Err(SealOpenError::CorruptFrame(
                "unknown flag bits in sealed record header",
            ));
        }
        if expected_scope
            .is_some_and(|exp| exp != BlockScope::new(header.namespace_id, header.key_scope))
        {
            return Err(SealOpenError::Authentication);
        }
        if expected_record_id.is_some_and(|exp| exp != record_id) {
            return Err(SealOpenError::CorruptFrame(
                "sealed record_id does not match expected record_id",
            ));
        }
        if (flags & FLAG_HAS_SCOPE_MAC) == 0 {
            return Err(SealOpenError::Authentication);
        }
        if sealed.len() < RECORD_OVERHEAD + RECORD_SCOPE_MAC_LEN {
            return Err(SealOpenError::CorruptFrame(
                "sealed record shorter than scope MAC overhead",
            ));
        }
        let has_sub_salt = (flags & FLAG_HAS_SUB_SALT) != 0;

        let mut nonce = [0u8; RECORD_NONCE_LEN];
        nonce.copy_from_slice(&rest[9..9 + RECORD_NONCE_LEN]);
        let body = &rest[9 + RECORD_NONCE_LEN..];
        let (ct_and_tag, scope_mac) = body.split_at(body.len() - RECORD_SCOPE_MAC_LEN);
        let (ciphertext, tag) = ct_and_tag.split_at(ct_and_tag.len() - RECORD_TAG_LEN);
        let aad = Self::encode_record_aad(&header, record_id, flags, extra_aad)?;

        let Some(bucket) = self.scopes.get(&(header.namespace_id, header.key_scope)) else {
            return Err(SealOpenError::UnknownKey {
                namespace_id: header.namespace_id,
                key_scope: header.key_scope,
                key_gen: header.key_gen,
            });
        };
        let entry = match bucket.keys.get(&header.key_gen) {
            Some(entry) => {
                if entry.alg_id != header.alg_id {
                    if bucket.withheld {
                        return Err(SealOpenError::Authentication);
                    }
                    return Err(SealOpenError::AlgorithmMismatch {
                        expected: entry.alg_id,
                        actual: header.alg_id,
                    });
                }
                let expected_mac = sign_record_scope_mac(
                    &entry.record_mac_key,
                    aad.as_slice(),
                    &nonce,
                    ciphertext,
                    tag,
                );
                if constant_time::verify_slices_are_equal(expected_mac.as_ref(), scope_mac).is_err()
                {
                    return Err(SealOpenError::Authentication);
                }
                if bucket.withheld {
                    return Err(SealOpenError::KeyWithheld {
                        namespace_id: header.namespace_id,
                        key_scope: header.key_scope,
                        key_gen: header.key_gen,
                    });
                }
                entry
            }
            None if bucket.withheld => {
                return Err(SealOpenError::KeyWithheld {
                    namespace_id: header.namespace_id,
                    key_scope: header.key_scope,
                    key_gen: header.key_gen,
                });
            }
            None if header.key_gen < bucket.min_gen => {
                return Err(SealOpenError::KeyRetired {
                    namespace_id: header.namespace_id,
                    key_scope: header.key_scope,
                    key_gen: header.key_gen,
                    min_gen: bucket.min_gen,
                });
            }
            None => {
                return Err(SealOpenError::UnknownKey {
                    namespace_id: header.namespace_id,
                    key_scope: header.key_scope,
                    key_gen: header.key_gen,
                });
            }
        };

        // Consult SaltResolver only AFTER verifying the scope MAC so rewritten
        // frame headers targeting an erased scope fail with Authentication.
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

        let subkey = derive_record_aead_key(
            header.alg_id,
            header.key_gen,
            &entry.record_prk,
            record_id,
            sub_salt.as_ref(),
            &nonce,
        )?;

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

    fn compact_layer2_value(
        &self,
        aad: &[u8],
        val: &[u8],
        salts: &(impl SaltResolver + ?Sized),
    ) -> Result<ValueCompaction, SealedRunError> {
        match self.inspect_record(val) {
            Ok(RecordInspection::ErasedMarker { record_id, .. }) => {
                match self.open_record_with_header(Some(record_id), aad, val, salts) {
                    Err(SealOpenError::RecordErased {
                        namespace_id,
                        key_scope,
                        record_id,
                    }) => self
                        .seal_erased_marker(namespace_id, key_scope, record_id, aad, salts)
                        .map(ValueCompaction::PreserveErased)
                        .map_err(seal_open_to_run_err),
                    Err(other) => Err(seal_open_to_run_err(other)),
                    Ok(_) => Err(BlockSealError::Authentication.into()),
                }
            }
            Ok(RecordInspection::Sealed {
                header, record_id, ..
            }) => {
                let active = self.active_gen(header.namespace_id, header.key_scope);
                match self.open_record_with_header(Some(record_id), aad, val, salts) {
                    Ok(mut opened) => {
                        if self.needs_reencrypt(&opened.header)
                            || active.is_some_and(|a| a != opened.header.key_gen)
                        {
                            let resealed = self
                                .seal_record(
                                    opened.header.namespace_id,
                                    opened.header.key_scope,
                                    opened.record_id,
                                    aad,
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
                    }) => self
                        .seal_erased_marker(namespace_id, key_scope, record_id, aad, salts)
                        .map(ValueCompaction::PreserveErased)
                        .map_err(seal_open_to_run_err),
                    Err(other) => Err(seal_open_to_run_err(other)),
                }
            }
            Err(other) => Err(seal_open_to_run_err(other)),
        }
    }

    /// Compacts one or more Layer-1 sealed `zr-state` runs whose `Op::Put` values are
    /// Layer-2 sealed records, lazily re-encrypting both Layer-1 blocks and Layer-2
    /// values onto the scope's active key generation while preserving tombstones and
    /// replacing erased records with authenticated `ZRE1` v2 erased-record markers.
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
            self.compact_layer2_value(&aad, val, salts)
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
        let limit = self.max_block_seals_per_gen;
        if entry
            .block_seals
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < limit).then_some(count + 1)
            })
            .is_err()
        {
            return Err(BlockSealError::SealLimitReached {
                namespace_id: scope.namespace_id,
                key_scope: scope.key_scope,
                key_gen,
                limit,
            });
        }
        let header =
            SealedFrameHeader::new(scope.namespace_id, scope.key_scope, key_gen, entry.alg_id);
        let mut nonce = [0u8; RECORD_NONCE_LEN];
        self.entropy
            .fill_bytes(&mut nonce)
            .map_err(|_| BlockSealError::EntropyFailed)?;
        let ctx_bytes = context.encode();
        let mut aad_buf = [0u8; SealedFrameHeader::FRAMED_LEN
            + 8
            + DOMAIN_BLOCK_V1.len()
            + BlockContext::ENCODED_LEN];
        let aad_len = header
            .encode_aad_into(DOMAIN_BLOCK_V1, &ctx_bytes, &mut aad_buf)
            .map_err(|_| BlockSealError::CorruptFrame("block AAD encoding failed"))?;
        let aad = &aad_buf[..aad_len];

        let mut out = Vec::with_capacity(SEALED_BLOCK_OVERHEAD + plaintext.len());
        header.write_framed(&mut out);
        out.extend_from_slice(&nonce);
        let ct_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = entry
            .block_aead
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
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
        let mut aad_buf = [0u8; SealedFrameHeader::FRAMED_LEN
            + 8
            + DOMAIN_BLOCK_V1.len()
            + BlockContext::ENCODED_LEN];
        let aad_len = header
            .encode_aad_into(DOMAIN_BLOCK_V1, &ctx_bytes, &mut aad_buf)
            .map_err(|_| BlockSealError::CorruptFrame("block AAD encoding failed"))?;
        let aad = &aad_buf[..aad_len];
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce_slice)
            .map_err(|_| BlockSealError::Authentication)?;

        out.copy_from_slice(ciphertext);
        if entry
            .block_aead
            .open_in_place_separate_tag(nonce, aead::Aad::from(aad), tag, out)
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

impl<E: Entropy> fmt::Debug for MultiScopeKeyRing<E> {
    /// Prints scope metadata (active generation, floor, withheld status, loaded
    /// generation numbers) without ever exposing key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary: Vec<_> = self
            .scopes
            .iter()
            .map(|(&(ns, sc), b)| {
                (
                    ns,
                    sc,
                    b.active_gen,
                    b.min_gen,
                    b.withheld,
                    b.keys.keys().copied().collect::<Vec<u32>>(),
                )
            })
            .collect();
        f.debug_struct("MultiScopeKeyRing")
            .field("scopes", &summary)
            .finish_non_exhaustive()
    }
}

type CompactorAadFn = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// Streaming Layer-2 [`ValueCompactionHook`] backed by [`MultiScopeKeyRing`] and a
/// [`SaltResolver`], lazily re-encrypting Layer-2 record values onto active key generations,
/// converting wiped `sub_salt`s into authenticated 81-byte `ZRE1` v2 markers, and reporting withheld
/// scopes via [`BlockSealError::KeyWithheld`] (`SetAside::Withheld`).
pub struct MultiScopeValueCompactor<S = DirSaltStore, E: Entropy = OsEntropy> {
    keys: Arc<RwLock<MultiScopeKeyRing<E>>>,
    salts: Arc<S>,
    aad_fn: CompactorAadFn,
}

impl<S, E: Entropy> fmt::Debug for MultiScopeValueCompactor<S, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiScopeValueCompactor")
            .finish_non_exhaustive()
    }
}

impl<S, E> MultiScopeValueCompactor<S, E>
where
    S: SaltResolver + Send + Sync + 'static,
    E: Entropy + Send + Sync + 'static,
{
    /// Creates a Layer-2 compaction hook authenticating each table value against its canonical
    /// `zr-state` internal key (`2-byte big-endian TableId || user_key`).
    pub fn new(keys: Arc<RwLock<MultiScopeKeyRing<E>>>, salts: Arc<S>) -> Self {
        MultiScopeValueCompactor {
            keys,
            salts,
            aad_fn: Arc::new(<[u8]>::to_vec),
        }
    }

    /// Overrides how Layer-2 extra AAD is derived from a `zr-state` internal key.
    pub fn with_value_aad_fn(
        mut self,
        f: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        self.aad_fn = Arc::new(f);
        self
    }
}

impl<S, E> ValueCompactionHook for MultiScopeValueCompactor<S, E>
where
    S: SaltResolver + Send + Sync + 'static,
    E: Entropy + Send + Sync + 'static,
{
    fn compact_value(
        &self,
        internal_key: &[u8],
        value: &[u8],
    ) -> Result<ValueCompaction, SealedRunError> {
        let aad = (self.aad_fn)(internal_key);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        ring.compact_layer2_value(&aad, value, &*self.salts)
    }

    fn forces_rewrite(&self) -> bool {
        true
    }
}

/// Internal fact wrapper emitted by [`MultiScopeSealed`] so WAL replay preserves typed
/// [`SealOpenError::RecordErased`] and [`SetAside::Withheld`] isolation without halting healthy
/// scopes on the same partition.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealedFact<F> {
    /// Decrypted inner application fact.
    Live(F),
    /// WAL fact whose per-record `sub_salt` was wiped (`SealOpenError::RecordErased`).
    Erased {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// 64-bit record identifier.
        record_id: u64,
    },
    /// WAL fact whose scope key was withheld during replay (`SetAside::Withheld`).
    Withheld {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Key generation on the sealed frame.
        key_gen: u32,
    },
}

/// Error returned when reading a Layer-2 sealed table entry through a `zr-state` [`zr_state::View`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MultiScopeReadError {
    /// Underlying `zr-state` reader error (`Expired`, `Behind`, `Table`, `Failed`, etc.).
    Read(zr_state::ReadError),
    /// Layer-2 decryption, withholding, or cryptographic erasure (`SealOpenError::RecordErased`).
    Seal(SealOpenError),
}

impl From<zr_state::ReadError> for MultiScopeReadError {
    fn from(err: zr_state::ReadError) -> MultiScopeReadError {
        MultiScopeReadError::Read(err)
    }
}

impl From<SealOpenError> for MultiScopeReadError {
    fn from(err: SealOpenError) -> MultiScopeReadError {
        MultiScopeReadError::Seal(err)
    }
}

impl fmt::Display for MultiScopeReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MultiScopeReadError::Read(e) => write!(f, "{e}"),
            MultiScopeReadError::Seal(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for MultiScopeReadError {}

type ScopeOfKeyFn = Arc<dyn Fn(&[u8]) -> BlockScope + Send + Sync>;
type TableRecordFn = Arc<dyn Fn(TableId, &[u8], BlockScope) -> (BlockScope, u64) + Send + Sync>;
type FactRecordIdFn<F> = Arc<dyn Fn(&F) -> u64 + Send + Sync>;
type WithheldRejectionFn<R> = Arc<dyn Fn(SetAside) -> R + Send + Sync>;

/// Two-layer multi-scope application wrapper connecting [`MultiScopeKeyRing`] and a
/// [`SaltResolver`] (such as [`DirSaltStore`]) to `Engine`, `Runtime`, WAL fact/reply/snapshot
/// persistence, and `DiskStore` table rows.
///
/// * **WAL layer:** `encode_fact`, `decode_fact`, `encode_reply`, `decode_reply`, `snapshot`,
///   and `restore` encrypt and authenticate stored bytes via [`MultiScopeKeyRing::seal_record`]
///   / [`MultiScopeKeyRing::open_record`].
/// * **Table layer:** `apply` wraps [`ApplyCtx::store`] so every `StateWrite::put` stores a
///   Layer-2 per-record sealed payload (authenticated against `encode_key(table, user_key)`),
///   while [`Self::disk_sealing`] wires Layer-1 whole-block encryption and
///   [`MultiScopeValueCompactor`] into [`zr_state::DiskStore`].
/// * **Scope withholding & typed erasure:** withheld scopes record [`SetAside::Withheld`]
///   without blocking sibling scopes on the same partition, and wiped `sub_salt`s surface as
///   [`SealOpenError::RecordErased`] across WAL replay, compaction, [`Self::read_table`], and
///   [`Self::read_view`].
pub struct MultiScopeSealed<A: App, S = DirSaltStore, E: Entropy = OsEntropy> {
    inner: A,
    keys: Arc<RwLock<MultiScopeKeyRing<E>>>,
    salts: Arc<S>,
    default_scope: BlockScope,
    scope_of: ScopeOfKeyFn,
    table_record_of: TableRecordFn,
    fact_record_id: Option<FactRecordIdFn<A::Fact>>,
    on_withheld: Option<WithheldRejectionFn<A::Rejection>>,
    set_aside: Arc<Mutex<Vec<SetAside>>>,
    erased_replayed: Arc<Mutex<Vec<SealOpenError>>>,
}

impl<A: App, S, E: Entropy> Clone for MultiScopeSealed<A, S, E>
where
    A: Clone,
{
    fn clone(&self) -> Self {
        MultiScopeSealed {
            inner: self.inner.clone(),
            keys: Arc::clone(&self.keys),
            salts: Arc::clone(&self.salts),
            default_scope: self.default_scope,
            scope_of: Arc::clone(&self.scope_of),
            table_record_of: Arc::clone(&self.table_record_of),
            fact_record_id: self.fact_record_id.clone(),
            on_withheld: self.on_withheld.clone(),
            set_aside: Arc::clone(&self.set_aside),
            erased_replayed: Arc::clone(&self.erased_replayed),
        }
    }
}

impl<A: App + fmt::Debug, S, E: Entropy> fmt::Debug for MultiScopeSealed<A, S, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiScopeSealed")
            .field("inner", &self.inner)
            .field("default_scope", &self.default_scope)
            .finish_non_exhaustive()
    }
}

impl<A, S, E> MultiScopeSealed<A, S, E>
where
    A: App,
    S: SaltResolver + Send + Sync + 'static,
    E: Entropy + Send + Sync + 'static,
{
    /// Wraps `inner` with shared `keys` and `salts`.
    ///
    /// By default, routing keys beginning with a 32-byte `(NamespaceId, KeyScopeId)` header that
    /// is registered in `keys` select that scope (otherwise falling back to `default_scope`), and
    /// table rows derive `(routing_scope, hash64(user_key))`.
    pub fn new(
        inner: A,
        keys: Arc<RwLock<MultiScopeKeyRing<E>>>,
        salts: Arc<S>,
        default_scope: BlockScope,
    ) -> Self {
        let keys_for_scope = Arc::clone(&keys);
        let scope_of: ScopeOfKeyFn = Arc::new(move |routing_key: &[u8]| {
            if routing_key.len() >= 32 {
                let mut ns_b = [0u8; 16];
                let mut sc_b = [0u8; 16];
                ns_b.copy_from_slice(&routing_key[0..16]);
                sc_b.copy_from_slice(&routing_key[16..32]);
                let ns = NamespaceId::from_be_bytes(ns_b);
                let sc = KeyScopeId::from_be_bytes(sc_b);
                let ring = keys_for_scope.read().unwrap_or_else(|e| e.into_inner());
                if ring.has_scope(ns, sc) {
                    return BlockScope::new(ns, sc);
                }
            }
            default_scope
        });
        let table_record_of: TableRecordFn =
            Arc::new(|_table, user_key, routing_scope| (routing_scope, hash64(user_key)));
        MultiScopeSealed {
            inner,
            keys,
            salts,
            default_scope,
            scope_of,
            table_record_of,
            fact_record_id: None,
            on_withheld: None,
            set_aside: Arc::new(Mutex::new(Vec::new())),
            erased_replayed: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Overrides how `(NamespaceId, KeyScopeId)` is resolved from a command or query routing key.
    pub fn with_scope_fn(
        mut self,
        f: impl Fn(&[u8]) -> BlockScope + Send + Sync + 'static,
    ) -> Self {
        self.scope_of = Arc::new(f);
        self
    }

    /// Overrides how `(BlockScope, record_id)` is resolved for `(table, user_key, routing_scope)`.
    pub fn with_table_record_fn(
        mut self,
        f: impl Fn(TableId, &[u8], BlockScope) -> (BlockScope, u64) + Send + Sync + 'static,
    ) -> Self {
        self.table_record_of = Arc::new(f);
        self
    }

    /// Binds WAL fact sealing to a per-fact `record_id` in `SaltResolver` so wiping a record's
    /// `sub_salt` also marks uncheckpointed WAL facts for that `record_id` as
    /// [`SealOpenError::RecordErased`] during replay.
    pub fn with_fact_record_id_fn(
        mut self,
        f: impl Fn(&A::Fact) -> u64 + Send + Sync + 'static,
    ) -> Self {
        self.fact_record_id = Some(Arc::new(f));
        self
    }

    /// Supplies a rejection builder invoked in [`App::decide`] when the command's resolved scope
    /// is currently withheld in [`MultiScopeKeyRing`], recording [`SetAside::Withheld`] and
    /// rejecting only that scope's command without affecting other scopes on the partition.
    pub fn with_withheld_rejection_fn(
        mut self,
        f: impl Fn(SetAside) -> A::Rejection + Send + Sync + 'static,
    ) -> Self {
        self.on_withheld = Some(Arc::new(f));
        self
    }

    /// Reference to the wrapped application.
    pub fn inner(&self) -> &A {
        &self.inner
    }

    /// Shared key ring handle.
    pub fn keys(&self) -> &Arc<RwLock<MultiScopeKeyRing<E>>> {
        &self.keys
    }

    /// Shared salt resolver handle.
    pub fn salts(&self) -> &Arc<S> {
        &self.salts
    }

    /// Builds a [`DiskStoreSealing`] pre-wired with this application's key ring, salt resolver,
    /// [`MultiScopeValueCompactor`], and shared [`SetAside`] accumulator, encrypting Layer-1
    /// `DiskStore` blocks under `block_scope`.
    pub fn disk_sealing(&self, block_scope: BlockScope) -> DiskStoreSealing {
        let compactor = Arc::new(MultiScopeValueCompactor::new(
            Arc::clone(&self.keys),
            Arc::clone(&self.salts),
        ));
        DiskStoreSealing::new(block_scope, Arc::clone(&self.keys) as Arc<dyn BlockSealer>)
            .with_value_hook(compactor)
            .with_shared_set_aside(Arc::clone(&self.set_aside))
    }

    fn record_set_aside(&self, aside: SetAside) {
        let mut guard = self.set_aside.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains(&aside) {
            guard.push(aside);
        }
    }

    /// Snapshot of currently recorded [`SetAside`] entries across live decisions, WAL replay,
    /// flushes, and background compactions.
    pub fn set_aside(&self) -> Vec<SetAside> {
        self.set_aside
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Drains and returns all recorded [`SetAside`] entries.
    pub fn take_set_aside(&self) -> Vec<SetAside> {
        std::mem::take(&mut *self.set_aside.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Snapshot of [`SealOpenError::RecordErased`] records encountered during WAL replay.
    pub fn erased_replayed(&self) -> Vec<SealOpenError> {
        self.erased_replayed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Opens a raw Layer-2 sealed table value (or compacted `ZRE1` erased marker) stored under
    /// `(table, user_key)`, returning typed [`SealOpenError::RecordErased`] when its `sub_salt`
    /// was wiped and recording [`SetAside::Withheld`] when its scope is withheld.
    pub fn open_table_value(
        &self,
        table: TableId,
        user_key: &[u8],
        raw_value: &[u8],
    ) -> Result<Vec<u8>, SealOpenError> {
        let aad = zr_state::disk::encode_key(table, user_key);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        match ring.open_record(None, &aad, raw_value, &*self.salts) {
            Ok(plain) => Ok(plain),
            Err(err) => {
                if let Some(aside) = err.as_set_aside() {
                    self.record_set_aside(aside);
                }
                Err(err)
            }
        }
    }

    /// Reads and decrypts `(table, user_key)` from a [`StateRead`] handle (such as
    /// [`QueryCtx::store`] or [`DecideCtx::store`]), propagating [`zr_core::NotLoaded`] when a
    /// cold key is not yet resident in the engine cache and surfacing wiped `sub_salt`s as
    /// [`SealOpenError::RecordErased`] and withheld scopes as [`SealOpenError::KeyWithheld`].
    pub fn read_table(
        &self,
        store: &dyn StateRead,
        table: TableId,
        user_key: &[u8],
    ) -> Result<Option<Result<Vec<u8>, SealOpenError>>, zr_core::NotLoaded> {
        let Some(raw) = store.get(table, user_key)? else {
            return Ok(None);
        };
        Ok(Some(self.open_table_value(table, user_key, raw)))
    }

    /// Reads and decrypts `(table, user_key)` through an off-core `zr-state` [`zr_state::View`]
    /// (from `zr_runtime::Handle::reader`), surfacing wiped `sub_salt`s as
    /// `MultiScopeReadError::Seal(SealOpenError::RecordErased { .. })`.
    pub fn read_view(
        &self,
        view: &zr_state::View,
        table: TableId,
        user_key: &[u8],
    ) -> Result<Option<Vec<u8>>, MultiScopeReadError> {
        let mut raw = Vec::new();
        if !view.get(table, user_key, &mut raw)? {
            return Ok(None);
        }
        self.open_table_value(table, user_key, &raw)
            .map(Some)
            .map_err(MultiScopeReadError::Seal)
    }

    fn wal_aad(tag: &[u8], ctx: &CodecCtx<'_>) -> Vec<u8> {
        let pos: Position = ctx.position();
        let key = ctx.key();
        let fact_pos_len = if tag == b"fact" { 8 } else { 0 };
        let mut aad = Vec::with_capacity(tag.len() + 4 + 8 + fact_pos_len + 4 + key.len());
        aad.extend_from_slice(tag);
        aad.extend_from_slice(&pos.partition.to_be_bytes());
        aad.extend_from_slice(&pos.lsn.0.to_be_bytes());
        if tag == b"fact" {
            aad.extend_from_slice(&ctx.fact_index().to_be_bytes());
            aad.extend_from_slice(&ctx.fact_count().to_be_bytes());
        }
        aad.extend_from_slice(&(key.len() as u32).to_be_bytes());
        aad.extend_from_slice(key);
        aad
    }

    fn snapshot_aad(ctx: SnapshotCtx) -> [u8; 20] {
        let mut aad = [0u8; 20];
        aad[0..8].copy_from_slice(b"snapshot");
        aad[8..12].copy_from_slice(&ctx.partition().to_be_bytes());
        aad[12..20].copy_from_slice(&ctx.lsn().0.to_be_bytes());
        aad
    }
}

struct SealingStateWrite<'a, S, E: Entropy> {
    inner: &'a mut dyn StateWrite,
    keys: &'a RwLock<MultiScopeKeyRing<E>>,
    salts: &'a S,
    routing_scope: BlockScope,
    table_record_of: &'a TableRecordFn,
    set_aside: &'a Mutex<Vec<SetAside>>,
}

impl<S, E> StateWrite for SealingStateWrite<'_, S, E>
where
    S: SaltResolver,
    E: Entropy,
{
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        let (scope, record_id) = (self.table_record_of)(table, key, self.routing_scope);
        let aad = zr_state::disk::encode_key(table, key);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        match ring.seal_record(
            scope.namespace_id,
            scope.key_scope,
            record_id,
            &aad,
            value,
            self.salts,
        ) {
            Ok(sealed) => self.inner.put(table, key, &sealed),
            Err(SealOpenError::RecordErased {
                namespace_id,
                key_scope,
                record_id,
            }) => {
                match ring.seal_erased_marker(namespace_id, key_scope, record_id, &aad, self.salts)
                {
                    Ok(marker) => self.inner.put(table, key, &marker),
                    Err(err) => {
                        if let Some(aside) = err.as_set_aside() {
                            let mut guard =
                                self.set_aside.lock().unwrap_or_else(|e| e.into_inner());
                            if !guard.contains(&aside) {
                                guard.push(aside);
                            }
                            return;
                        }
                        panic!("MultiScopeSealed erased marker could not be sealed: {err}");
                    }
                }
            }
            Err(err) => {
                if let Some(aside) = err.as_set_aside() {
                    let mut guard = self.set_aside.lock().unwrap_or_else(|e| e.into_inner());
                    if !guard.contains(&aside) {
                        guard.push(aside);
                    }
                    return;
                }
                panic!("MultiScopeSealed table value could not be sealed: {err}");
            }
        }
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        self.inner.delete(table, key);
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        self.inner.delete_range(table, from, to);
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        self.inner.add(table, key, lanes);
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        self.inner.named(table, key)
    }

    fn boundary(&mut self) {
        self.inner.boundary();
    }
}

impl<A, S, E> App for MultiScopeSealed<A, S, E>
where
    A: App,
    S: SaltResolver + Send + Sync + 'static,
    E: Entropy + Send + Sync + 'static,
{
    type Command = A::Command;
    type Query = A::Query;
    type Fact = SealedFact<A::Fact>;
    type Reply = A::Reply;
    type Answer = A::Answer;
    type Rejection = A::Rejection;
    type State = A::State;

    fn init(&self, partition: PartitionId) -> Self::State {
        self.inner.init(partition)
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        let scope = (self.scope_of)(ctx.key);
        {
            let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
            if let Err(err) = BlockSealer::active_gen(&*ring, scope)
                && let Some(aside) = err.as_set_aside()
            {
                self.record_set_aside(aside.clone());
                if let Some(ref make_rej) = self.on_withheld {
                    return Err(make_rej(aside));
                }
            }
        }
        let mut inner_facts = Vec::new();
        let reply = self.inner.decide(state, command, ctx, &mut inner_facts)?;
        facts.extend(inner_facts.into_iter().map(SealedFact::Live));
        Ok(reply)
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        let SealedFact::Live(inner_fact) = fact else {
            return;
        };
        let routing_scope = (self.scope_of)(ctx.key);
        let mut sub_ends = Vec::new();
        {
            let mut writer = SealingStateWrite {
                inner: ctx.store,
                keys: &self.keys,
                salts: &*self.salts,
                routing_scope,
                table_record_of: &self.table_record_of,
                set_aside: &self.set_aside,
            };
            let mut wrapped = ApplyCtx::new(ctx.lsn, ctx.at, ctx.key, ctx.replay, ctx.timers)
                .with_store(&mut writer)
                .with_subscription_ends(&mut sub_ends);
            self.inner.apply(state, inner_fact, &mut wrapped);
        }
        for end in sub_ends {
            match end.caller {
                Some(ref caller) => {
                    ctx.end_subscriptions_for(&end.placement_key, caller, end.refusal);
                }
                None => {
                    ctx.end_subscriptions(&end.placement_key, end.refusal);
                }
            }
        }
    }

    fn query(&self, state: &Self::State, query: &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer {
        self.inner.query(state, query, ctx)
    }

    fn publish(&self, key: &[u8], fact: &Self::Fact, out: &mut Publish<'_>) {
        if let SealedFact::Live(inner) = fact {
            self.inner.publish(key, inner, out);
        }
    }

    fn on_timer(&self, state: &Self::State, timer: &Timer) -> Option<Self::Command> {
        self.inner.on_timer(state, timer)
    }

    const TRACKS_BLOBS: bool = A::TRACKS_BLOBS;

    fn blob_refs(&self, fact: &Self::Fact, out: &mut Vec<BlobRef>) {
        if let SealedFact::Live(inner) = fact {
            self.inner.blob_refs(inner, out);
        }
    }

    fn tables(&self) -> &[TableSpec] {
        self.inner.tables()
    }

    fn prefetch(&self, command: &Self::Command, key: &[u8], reads: &mut ReadSet) {
        self.inner.prefetch(command, key, reads);
    }

    fn route_key(&self, placement_key: &[u8]) -> Option<PartitionId> {
        self.inner.route_key(placement_key)
    }

    fn admit(
        &self,
        state: &Self::State,
        key: &[u8],
        caller: &[u8],
        after: Option<Lsn>,
        store: &dyn StateRead,
    ) -> Admit {
        self.inner.admit(state, key, caller, after, store)
    }

    fn prefetch_query(&self, query: &Self::Query, key: &[u8], reads: &mut ReadSet) {
        self.inner.prefetch_query(query, key, reads);
    }

    fn prefetch_admit(&self, key: &[u8], caller: &[u8], reads: &mut ReadSet) {
        self.inner.prefetch_admit(key, caller, reads);
    }

    fn apply_reads(&self, fact: &Self::Fact, reads: &mut ReadSet) {
        if let SealedFact::Live(inner) = fact {
            self.inner.apply_reads(inner, reads);
        }
    }

    fn apply_timers(&self, fact: &Self::Fact, key: &[u8], timers: &mut TimerPlan) {
        if let SealedFact::Live(inner) = fact {
            self.inner.apply_timers(inner, key, timers);
        }
    }

    fn encode_fact(&self, fact: &Self::Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let SealedFact::Live(inner) = fact else {
            panic!("synthetic non-live SealedFact must never be encoded into the log");
        };
        let scope = (self.scope_of)(ctx.key());
        let mut plain = Vec::new();
        self.inner.encode_fact(inner, ctx, &mut plain);
        let aad = Self::wal_aad(b"fact", ctx);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let sealed = match &self.fact_record_id {
            Some(rid_fn) => ring.seal_record(
                scope.namespace_id,
                scope.key_scope,
                rid_fn(inner),
                &aad,
                &plain,
                &*self.salts,
            ),
            None => ring.seal_record(
                scope.namespace_id,
                scope.key_scope,
                0,
                &aad,
                &plain,
                &NoSaltResolver,
            ),
        };
        plain.fill(0);
        match sealed {
            Ok(bytes) => out.extend_from_slice(&bytes),
            Err(err) => panic!("MultiScopeSealed fact could not be sealed: {err}"),
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        let scope = (self.scope_of)(ctx.key());
        let aad = Self::wal_aad(b"fact", ctx);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let opened = if self.fact_record_id.is_some() {
            ring.open_record_with_header_in_scope(scope, None, &aad, bytes, &*self.salts)
        } else {
            ring.open_record_with_header_in_scope(scope, Some(0), &aad, bytes, &NoSaltResolver)
        };
        match opened {
            Ok(mut rec) => {
                let res = self.inner.decode_fact(&rec.plaintext, ctx);
                rec.plaintext.fill(0);
                match res? {
                    DecodeOutcome::Value(f) => Ok(DecodeOutcome::Value(SealedFact::Live(f))),
                    DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
                    _ => Err(CodecError::new("unsupported decode outcome")),
                }
            }
            Err(
                err @ SealOpenError::RecordErased {
                    namespace_id,
                    key_scope,
                    record_id,
                },
            ) => {
                self.erased_replayed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(err);
                Ok(DecodeOutcome::Value(SealedFact::Erased {
                    namespace_id,
                    key_scope,
                    record_id,
                }))
            }
            Err(SealOpenError::KeyWithheld {
                namespace_id,
                key_scope,
                key_gen,
            }) => {
                self.record_set_aside(SetAside::Withheld {
                    namespace_id,
                    key_scope,
                    key_gen,
                });
                Ok(DecodeOutcome::Value(SealedFact::Withheld {
                    namespace_id,
                    key_scope,
                    key_gen,
                }))
            }
            Err(other) => Err(CodecError::new(other.to_string())),
        }
    }

    fn has_sealed_facts(&self) -> bool {
        true
    }

    fn open_fact_bytes(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        let scope = (self.scope_of)(ctx.key());
        let aad = Self::wal_aad(b"fact", ctx);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let opened = if self.fact_record_id.is_some() {
            ring.open_record_with_header_in_scope(scope, None, &aad, bytes, &*self.salts)
        } else {
            ring.open_record_with_header_in_scope(scope, Some(0), &aad, bytes, &NoSaltResolver)
        };
        match opened {
            Ok(rec) => {
                if self.inner.has_sealed_facts() {
                    self.inner.open_fact_bytes(&rec.plaintext, ctx)
                } else {
                    Ok(DecodeOutcome::Value(rec.plaintext))
                }
            }
            Err(SealOpenError::RecordErased { .. }) => Ok(DecodeOutcome::Value(Vec::new())),
            Err(other) => Err(CodecError::new(other.to_string())),
        }
    }

    fn encode_reply(&self, reply: &Self::Reply, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        let scope = (self.scope_of)(ctx.key());
        let mut plain = Vec::new();
        self.inner.encode_reply(reply, ctx, &mut plain);
        let aad = Self::wal_aad(b"reply", ctx);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let res = ring.seal_record(
            scope.namespace_id,
            scope.key_scope,
            0,
            &aad,
            &plain,
            &NoSaltResolver,
        );
        plain.fill(0);
        match res {
            Ok(bytes) => out.extend_from_slice(&bytes),
            Err(err) => panic!("MultiScopeSealed reply could not be sealed: {err}"),
        }
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        let scope = (self.scope_of)(ctx.key());
        let aad = Self::wal_aad(b"reply", ctx);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        match ring.open_record_with_header_in_scope(scope, Some(0), &aad, bytes, &NoSaltResolver) {
            Ok(mut rec) => {
                let res = self.inner.decode_reply(&rec.plaintext, ctx);
                rec.plaintext.fill(0);
                res
            }
            Err(other) => Err(CodecError::new(other.to_string())),
        }
    }

    fn snapshot(&self, state: &Self::State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        let mut plain = Vec::new();
        if !self.inner.snapshot(state, ctx, &mut plain) {
            return false;
        }
        let aad = Self::snapshot_aad(ctx);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let res = ring.seal_record(
            self.default_scope.namespace_id,
            self.default_scope.key_scope,
            0,
            &aad,
            &plain,
            &NoSaltResolver,
        );
        plain.fill(0);
        match res {
            Ok(bytes) => {
                out.extend_from_slice(&bytes);
                true
            }
            Err(_) => false,
        }
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        let aad = Self::snapshot_aad(ctx);
        let ring = self.keys.read().unwrap_or_else(|e| e.into_inner());
        let mut rec = ring
            .open_record_with_header_in_scope(
                self.default_scope,
                Some(0),
                &aad,
                bytes,
                &NoSaltResolver,
            )
            .map_err(|e| CodecError::new(e.to_string()))?;
        let res = self.inner.restore(&rec.plaintext, ctx);
        rec.plaintext.fill(0);
        res
    }

    fn erases<'a>(&self, fact: &'a Self::Fact) -> Option<&'a [u8]> {
        match fact {
            SealedFact::Live(inner) => self.inner.erases(inner),
            _ => None,
        }
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Self::Command, CodecError> {
        self.inner.decode_command(name, payload)
    }

    fn decode_query(&self, name: &str, payload: &[u8]) -> Result<Self::Query, CodecError> {
        self.inner.decode_query(name, payload)
    }

    fn encode_client_reply(&self, reply: &Self::Reply, out: &mut Vec<u8>) {
        self.inner.encode_client_reply(reply, out);
    }

    fn encode_answer(&self, answer: &Self::Answer, out: &mut Vec<u8>) {
        self.inner.encode_answer(answer, out);
    }

    fn encode_rejection(&self, rejection: &Self::Rejection, out: &mut Vec<u8>) {
        self.inner.encode_rejection(rejection, out);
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

    #[test]
    fn forged_erased_markers_and_header_scope_rewrites_fail_authentication() {
        let ns = NamespaceId::new(10);
        let s_live = KeyScopeId::new(1);
        let s_erased = KeyScopeId::new(2);
        let s_withheld = KeyScopeId::new(3);
        let mut ring = MultiScopeKeyRing::with_entropy(SimRng::new(0xD831));
        ring.insert_aes256_key(ns, s_live, 1, &[0x11; MULTI_SCOPE_KEY_LEN])
            .unwrap();
        ring.insert_aes256_key(ns, s_erased, 1, &[0x22; MULTI_SCOPE_KEY_LEN])
            .unwrap();
        ring.insert_aes256_key(ns, s_withheld, 1, &[0x33; MULTI_SCOPE_KEY_LEN])
            .unwrap();
        ring.revoke_or_withhold(ns, s_withheld);

        let mut salts = InMemorySaltStore::new();
        let salt_rng = SimRng::new(0x5A17);
        salts.provision(ns, s_live, 42, &salt_rng).unwrap();
        salts.provision(ns, s_erased, 42, &salt_rng).unwrap();
        assert!(salts.erase(ns, s_erased, 42));

        let live_sealed = ring
            .seal_record(ns, s_live, 42, b"p0", b"live-secret", &salts)
            .unwrap();

        // (a1) Replacing a sealed WAL entry with a hand-made v1 ZRE1 marker fails Authentication.
        let v1_marker = encode_erased_marker(ns, s_erased, 42);
        assert_eq!(
            ring.replay_wal_batch(
                &[WalSealedEntry {
                    record_id: 42,
                    extra_aad: b"p0",
                    sealed: &v1_marker,
                }],
                &salts,
            ),
            Err(SealOpenError::Authentication)
        );

        // (a2) Forging a v2 ZRE1 marker fails Authentication; an authentic one returns RecordErased.
        let mut auth_marker = ring
            .seal_erased_marker(ns, s_erased, 42, b"p0", &salts)
            .unwrap();
        assert_eq!(auth_marker.len(), ERASED_MARKER_V2_LEN);
        let report = ring
            .replay_wal_batch(
                &[WalSealedEntry {
                    record_id: 42,
                    extra_aad: b"p0",
                    sealed: &auth_marker,
                }],
                &salts,
            )
            .unwrap();
        assert_eq!(
            report.erased,
            vec![SealOpenError::RecordErased {
                namespace_id: ns,
                key_scope: s_erased,
                record_id: 42,
            }]
        );
        // Flipping a MAC byte in the v2 marker fails Authentication.
        let last = auth_marker.len() - 1;
        auth_marker[last] ^= 0x01;
        assert_eq!(
            ring.replay_wal_batch(
                &[WalSealedEntry {
                    record_id: 42,
                    extra_aad: b"p0",
                    sealed: &auth_marker,
                }],
                &salts,
            ),
            Err(SealOpenError::Authentication)
        );

        // (b1) Rewriting a live record's 43-byte header scope to an erased scope fails Authentication.
        let mut rewritten_erased = live_sealed.clone();
        let hdr_erased = SealedFrameHeader::aes_256_gcm(ns, s_erased, 1).encode_framed();
        rewritten_erased[..SealedFrameHeader::FRAMED_LEN].copy_from_slice(&hdr_erased);
        assert_eq!(
            ring.replay_wal_batch(
                &[WalSealedEntry {
                    record_id: 42,
                    extra_aad: b"p0",
                    sealed: &rewritten_erased,
                }],
                &salts,
            ),
            Err(SealOpenError::Authentication)
        );

        // (b2) Rewriting a live record's 43-byte header scope to a withheld scope fails Authentication.
        let mut rewritten_withheld = live_sealed;
        let hdr_withheld = SealedFrameHeader::aes_256_gcm(ns, s_withheld, 1).encode_framed();
        rewritten_withheld[..SealedFrameHeader::FRAMED_LEN].copy_from_slice(&hdr_withheld);
        assert_eq!(
            ring.replay_wal_batch(
                &[WalSealedEntry {
                    record_id: 42,
                    extra_aad: b"p0",
                    sealed: &rewritten_withheld,
                }],
                &salts,
            ),
            Err(SealOpenError::Authentication)
        );
    }

    #[test]
    fn layer1_block_seal_limit_stops_at_bound_and_resets_after_rotate() {
        let ns = NamespaceId::new(11);
        let sc = KeyScopeId::new(22);
        let mut ring =
            MultiScopeKeyRing::with_entropy(SimRng::new(0xD832)).with_max_block_seals_per_gen(3);
        assert_eq!(ring.max_block_seals_per_gen(), 3);
        ring.insert_aes256_key(ns, sc, 1, &[0x44; MULTI_SCOPE_KEY_LEN])
            .unwrap();
        let scope = BlockScope::new(ns, sc);
        let run_id = FileId::new(1, 0, 0).unwrap();

        for slot in 0..3u32 {
            let ctx = BlockContext::new(run_id, slot, BlockKind::Data);
            ring.seal_block(scope, ctx, b"block-data").unwrap();
        }
        assert_eq!(ring.block_seal_count(ns, sc, 1), Some(3));
        assert_eq!(
            ring.seal_block(
                scope,
                BlockContext::new(run_id, 3, BlockKind::Data),
                b"block-data",
            ),
            Err(BlockSealError::SealLimitReached {
                namespace_id: ns,
                key_scope: sc,
                key_gen: 1,
                limit: 3,
            })
        );
        // Rotating to gen 2 gives a fresh counter and succeeds.
        let gen2 = ring
            .rotate_key(ns, sc, ALG_AES_256_GCM, &[0x55; MULTI_SCOPE_KEY_LEN])
            .unwrap();
        assert_eq!(gen2, 2);
        assert_eq!(ring.block_seal_count(ns, sc, 2), Some(0));
        ring.seal_block(
            scope,
            BlockContext::new(run_id, 3, BlockKind::Data),
            b"block-data",
        )
        .unwrap();
        assert_eq!(ring.block_seal_count(ns, sc, 2), Some(1));
    }

    #[test]
    fn stack_record_aad_matches_canonical_sealed_aad_for_small_and_large_extra_aad() {
        let ns = NamespaceId::new(10);
        let sc = KeyScopeId::new(20);
        let header = SealedFrameHeader::aes_256_gcm(ns, sc, 3);
        let record_id: u64 = 0x0102_0304_0506_0708;
        let flags = FLAG_HAS_SUB_SALT | FLAG_HAS_SCOPE_MAC;

        let empty: [u8; 0] = [];
        let medium = [0x5a; 64];
        let large = vec![0xa5; 600];

        for extra in [&empty[..], &medium[..], &large[..]] {
            let mut ctx = Vec::with_capacity(9 + extra.len());
            ctx.extend_from_slice(&record_id.to_be_bytes());
            ctx.push(flags);
            ctx.extend_from_slice(extra);
            let canonical = header.aad(DOMAIN_RECORD_V1, &ctx).unwrap();

            let encoded =
                MultiScopeKeyRing::<OsEntropy>::encode_record_aad(&header, record_id, flags, extra)
                    .unwrap();
            if extra.len() <= 64 {
                assert!(matches!(encoded, RecordAad::Stack { .. }));
            } else {
                assert!(matches!(encoded, RecordAad::Heap(_)));
            }
            assert_eq!(encoded.as_slice(), canonical.as_slice());
        }
    }
}
