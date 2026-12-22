//! Whole-block encryption and lazy compaction re-encryption for `zr-state`.
//!
//! This module defines the crypto-agnostic [`BlockSealer`] trait (implemented by
//! `MultiScopeKeyRing` in `zero-rs-seal`), keeping `zr-state` decoupled from any
//! concrete cryptography backend.
//!
//! # Layer 1: Whole-Block Encryption Preserving Sorted Key Order
//!
//! Data blocks, index blocks, filter blocks, range blocks, and footer blocks of
//! a run file are encrypted as complete blocks keyed by `(NamespaceId, KeyScopeId, key_gen)`.
//! On disk, every key byte and value byte is completely opaque. Once a block is
//! authenticated and decrypted into RAM, `zr-state`'s sorted block format
//! ([`DataBlock`], [`IndexBlock`], [`Run::get`], and [`Run::cursor`]) executes
//! binary search and ordered prefix/range scans at full speed.
//!
//! # Lazy Compaction Re-Encryption and Key Withholding
//!
//! Every sealed block carries a fixed 43-byte framed [`BlockSealHeader`]
//! (wire-compatible byte-for-byte with `zr_wire::SealedFrameHeader`). Compaction
//! inspects [`BlockSealer::needs_reencrypt`] to lazily rewrite runs whose
//! `key_gen` falls below a raised floor onto the active generation while
//! preserving tombstones and erased-record markers. When a single scope's key
//! is withheld, operations on that scope return [`BlockSealError::KeyWithheld`]
//! and place work into [`SetAside::Withheld`] without panicking or blocking any
//! other scope on the same partition.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use zr_base::{KeyScopeId, NamespaceId};
use zr_io::{Dir, DirLock, File, IoBuf, Pending, Ready};

use crate::block::{BlockKind, DataBlock, Op};
use crate::cache::BlockCache;
use crate::erase;
use crate::footer::Footer;
use crate::format::{FileId, FormatError, Parity, Settings, check_block_size};
use crate::index::IndexBlock;
use crate::run::{Blocks, BuiltRun, Found, OwnedEntry, Run, RunBuilder, RunError, RunSpec};

/// Four-byte magic prefix matching `zr_wire::SEALED_FRAME_MAGIC`.
pub const SEALED_BLOCK_MAGIC: [u8; 4] = *b"ZRS2";

/// Current wire version matching `zr_wire::SEALED_FRAME_VERSION`.
pub const SEALED_BLOCK_VERSION: u8 = 1;

/// Exact byte length of the unframed 2-level header (`16 + 16 + 4 + 2`).
pub const SEALED_HEADER_UNFRAMED_LEN: usize = 38;

/// Exact byte length of the framed header (`magic (4) + version (1) + unframed (38)`).
pub const SEALED_HEADER_LEN: usize = 43;

/// AEAD nonce length in bytes (96-bit nonce).
pub const SEALED_NONCE_LEN: usize = 12;

/// AEAD authentication tag length in bytes (128-bit tag).
pub const SEALED_TAG_LEN: usize = 16;

/// Total byte overhead added to each encrypted block (`header + nonce + tag`).
pub const SEALED_BLOCK_OVERHEAD: usize = SEALED_HEADER_LEN + SEALED_NONCE_LEN + SEALED_TAG_LEN;

/// Container magic for sealed run images stored in a [`Dir`].
pub const SEALED_RUN_FILE_MAGIC: [u8; 4] = *b"ZSR1";

/// Fixed byte length of the container header written before sealed blocks in a file.
const SEALED_RUN_FILE_HEADER_LEN: usize = 24;

/// Two-level grouping scope identifying the encryption key domain for a block or run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockScope {
    /// 128-bit sortable namespace identifier (outer grouping level).
    pub namespace_id: NamespaceId,
    /// 128-bit sortable key-scope identifier (inner encryption and withholding level).
    pub key_scope: KeyScopeId,
}

impl BlockScope {
    /// Constructs a [`BlockScope`] for `(namespace_id, key_scope)`.
    #[inline]
    pub const fn new(namespace_id: NamespaceId, key_scope: KeyScopeId) -> BlockScope {
        BlockScope {
            namespace_id,
            key_scope,
        }
    }
}

/// Unauthenticated two-level header carried at the front of every sealed block.
///
/// Its 43-byte framed representation is byte-for-byte identical to
/// `zr_wire::sealed_frame::SealedFrameHeader::encode_framed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlockSealHeader {
    /// 128-bit namespace identifier.
    pub namespace_id: NamespaceId,
    /// 128-bit key-scope identifier.
    pub key_scope: KeyScopeId,
    /// Monotonic key generation counter within `(namespace_id, key_scope)`.
    pub key_gen: u32,
    /// Symmetric AEAD algorithm identifier.
    pub alg_id: u16,
}

impl BlockSealHeader {
    /// Creates a [`BlockSealHeader`] from its constituent fields.
    #[inline]
    pub const fn new(
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key_gen: u32,
        alg_id: u16,
    ) -> BlockSealHeader {
        BlockSealHeader {
            namespace_id,
            key_scope,
            key_gen,
            alg_id,
        }
    }

    /// Returns the `(namespace_id, key_scope)` pair of this header.
    #[inline]
    pub const fn scope(&self) -> BlockScope {
        BlockScope {
            namespace_id: self.namespace_id,
            key_scope: self.key_scope,
        }
    }

    /// Encodes the 43-byte framed header (`ZRS2 || version || ns || scope || key_gen || alg_id`).
    #[inline]
    pub const fn encode_framed(&self) -> [u8; SEALED_HEADER_LEN] {
        let ns = self.namespace_id.to_be_bytes();
        let sc = self.key_scope.to_be_bytes();
        let kg = self.key_gen.to_be_bytes();
        let alg = self.alg_id.to_be_bytes();
        [
            SEALED_BLOCK_MAGIC[0],
            SEALED_BLOCK_MAGIC[1],
            SEALED_BLOCK_MAGIC[2],
            SEALED_BLOCK_MAGIC[3],
            SEALED_BLOCK_VERSION,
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
            kg[0],
            kg[1],
            kg[2],
            kg[3],
            alg[0],
            alg[1],
        ]
    }

    /// Strictly decodes a 43-byte framed header from the front of `bytes`, returning
    /// `(header, remaining_bytes)`.
    pub fn decode_framed(bytes: &[u8]) -> Result<(BlockSealHeader, &[u8]), BlockSealError> {
        if bytes.len() < SEALED_HEADER_LEN {
            return Err(BlockSealError::CorruptFrame(
                "sealed block shorter than framed header",
            ));
        }
        if bytes[0..4] != SEALED_BLOCK_MAGIC {
            return Err(BlockSealError::CorruptFrame("invalid sealed block magic"));
        }
        if bytes[4] != SEALED_BLOCK_VERSION {
            return Err(BlockSealError::CorruptFrame(
                "unsupported sealed block version",
            ));
        }
        let mut ns = [0u8; 16];
        ns.copy_from_slice(&bytes[5..21]);
        let mut sc = [0u8; 16];
        sc.copy_from_slice(&bytes[21..37]);
        let key_gen = u32::from_be_bytes([bytes[37], bytes[38], bytes[39], bytes[40]]);
        let alg_id = u16::from_be_bytes([bytes[41], bytes[42]]);
        if alg_id == 0 {
            return Err(BlockSealError::CorruptFrame(
                "sealed block header has zero algorithm id",
            ));
        }
        Ok((
            BlockSealHeader {
                namespace_id: NamespaceId::from_be_bytes(ns),
                key_scope: KeyScopeId::from_be_bytes(sc),
                key_gen,
                alg_id,
            },
            &bytes[SEALED_HEADER_LEN..],
        ))
    }
}

/// Storage placement context authenticated into each sealed block's AAD.
///
/// Binding `(run_id, slot, kind)` prevents swapping or transplanting an
/// encrypted block to a different slot, run file, or block kind. It does not
/// bind the scope: run ids repeat across scopes, so a reader compares the
/// scope a block was sealed under with its run's ([`SealedBlocks`] does).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BlockContext {
    /// Run file identifier holding this block.
    pub run_id: FileId,
    /// Block slot index within the run file.
    pub slot: u32,
    /// Optional explicit block kind (`None` when authenticating uniformly by `(run_id, slot)`).
    pub kind: Option<BlockKind>,
}

impl BlockContext {
    /// Exact byte length of the canonical encoded context (`8 + 4 + 1`).
    pub const ENCODED_LEN: usize = 13;

    /// Creates a placement context bound to a specific `(run_id, slot, kind)`.
    #[inline]
    pub const fn new(run_id: FileId, slot: u32, kind: BlockKind) -> BlockContext {
        BlockContext {
            run_id,
            slot,
            kind: Some(kind),
        }
    }

    /// Creates a placement context bound to `(run_id, slot)` without restricting `kind`
    /// prior to decryption (for generic [`Blocks::read`] paths).
    #[inline]
    pub const fn for_run_slot(run_id: FileId, slot: u32) -> BlockContext {
        BlockContext {
            run_id,
            slot,
            kind: None,
        }
    }

    /// Canonical 13-byte big-endian encoding suitable for AEAD associated data.
    #[inline]
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..8].copy_from_slice(&self.run_id.get().to_be_bytes());
        out[8..12].copy_from_slice(&self.slot.to_be_bytes());
        out[12] = self.kind.map_or(0, |k| k as u8);
        out
    }
}

/// Classification for work that cannot proceed immediately for a single scope and
/// is placed aside without panicking, crashing, or blocking unrelated scopes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SetAside {
    /// The scope's key is unavailable or explicitly withheld; work on this scope
    /// is deferred here while all other scopes on the partition continue unimpeded.
    Withheld {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Key generation requested (or `0` when no active generation was available).
        key_gen: u32,
    },
    /// A run or block uses a generation below the raised floor and is queued for
    /// lazy re-encryption during compaction.
    PendingReencrypt {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Observed older key generation.
        key_gen: u32,
        /// Minimum required key generation floor.
        min_gen: u32,
    },
}

impl SetAside {
    /// Returns the `(namespace_id, key_scope)` affected by this set-aside entry.
    #[inline]
    pub const fn scope(&self) -> BlockScope {
        match *self {
            SetAside::Withheld {
                namespace_id,
                key_scope,
                ..
            }
            | SetAside::PendingReencrypt {
                namespace_id,
                key_scope,
                ..
            } => BlockScope {
                namespace_id,
                key_scope,
            },
        }
    }
}

/// Why sealing, opening, or re-encrypting a block failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BlockSealError {
    /// The scope's encryption key is withheld or unavailable.
    KeyWithheld {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Key generation requested (or `0` if none is installed).
        key_gen: u32,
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
    /// The requested key generation has already been retired below the scope's floor.
    KeyRetired {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Retired key generation.
        key_gen: u32,
        /// Active minimum generation floor.
        min_gen: u32,
    },
    /// The sealed block header or framing bytes are malformed.
    CorruptFrame(&'static str),
    /// AEAD authentication failed (tampered bytes, wrong key, or wrong placement context).
    Authentication,
    /// Nonce or entropy generation failed.
    EntropyFailed,
    /// Caller supplied an output slice whose length did not match the plaintext size.
    BufferLength {
        /// Expected plaintext byte count.
        expected: usize,
        /// Actual buffer byte count provided.
        actual: usize,
    },
    /// A block opened at a slot of a run was sealed under another scope than
    /// the run's ([`SealedRunImage::scope`]).
    ScopeMismatch {
        /// The scope of the run.
        expected: BlockScope,
        /// The scope the block was sealed under.
        found: BlockScope,
    },
    /// The key generation reached its maximum allowed Layer-1 block-seal count
    /// and must be rotated before sealing additional blocks.
    SealLimitReached {
        /// 128-bit namespace identifier.
        namespace_id: NamespaceId,
        /// 128-bit key-scope identifier.
        key_scope: KeyScopeId,
        /// Exhausted key generation.
        key_gen: u32,
        /// Configured per-generation block-seal limit.
        limit: u64,
    },
}

impl BlockSealError {
    /// Converts a [`BlockSealError::KeyWithheld`] into [`SetAside::Withheld`], returning
    /// `None` for other error kinds.
    #[inline]
    pub const fn as_set_aside(&self) -> Option<SetAside> {
        match *self {
            BlockSealError::KeyWithheld {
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

impl fmt::Display for BlockSealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockSealError::KeyWithheld {
                namespace_id,
                key_scope,
                key_gen,
            } => write!(
                f,
                "key withheld for namespace {namespace_id} scope {key_scope} gen {key_gen}"
            ),
            BlockSealError::UnknownKey {
                namespace_id,
                key_scope,
                key_gen,
            } => write!(
                f,
                "unknown key for namespace {namespace_id} scope {key_scope} gen {key_gen}"
            ),
            BlockSealError::KeyRetired {
                namespace_id,
                key_scope,
                key_gen,
                min_gen,
            } => write!(
                f,
                "key gen {key_gen} retired below floor {min_gen} for namespace {namespace_id} scope {key_scope}"
            ),
            BlockSealError::CorruptFrame(why) => write!(f, "corrupt sealed block frame: {why}"),
            BlockSealError::Authentication => f.write_str("sealed block failed authentication"),
            BlockSealError::EntropyFailed => {
                f.write_str("entropy source failed while sealing block")
            }
            BlockSealError::BufferLength { expected, actual } => write!(
                f,
                "plaintext buffer length mismatch: expected {expected} bytes, got {actual}"
            ),
            BlockSealError::ScopeMismatch { expected, found } => write!(
                f,
                "sealed block of namespace {} scope {} in a run of namespace {} scope {}",
                found.namespace_id, found.key_scope, expected.namespace_id, expected.key_scope
            ),
            BlockSealError::SealLimitReached {
                namespace_id,
                key_scope,
                key_gen,
                limit,
            } => write!(
                f,
                "layer-1 block seal limit ({limit}) reached for namespace {namespace_id} scope {key_scope} gen {key_gen}"
            ),
        }
    }
}

impl std::error::Error for BlockSealError {}

/// Crypto-agnostic block sealing and lazy re-encryption trait for `zr-state`.
///
/// Implemented by `MultiScopeKeyRing` in `zero-rs-seal`. `zr-state` never depends
/// directly on a cryptographic backend.
pub trait BlockSealer: Send + Sync {
    /// Encrypts and authenticates `plaintext` under the active key generation of `scope`,
    /// binding `context` into canonical AAD, and returns the sealed block
    /// (`plaintext.len() + SEALED_BLOCK_OVERHEAD` bytes).
    fn seal_block(
        &self,
        scope: BlockScope,
        context: BlockContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BlockSealError>;

    /// Authenticates and decrypts `sealed` under `context` directly into `out`,
    /// returning the authenticated [`BlockSealHeader`].
    fn open_block(
        &self,
        context: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError>;

    /// Returns `true` when `header.key_gen` falls below the configured minimum key
    /// generation floor for `(header.namespace_id, header.key_scope)` and requires
    /// lazy re-encryption during compaction.
    fn needs_reencrypt(&self, header: &BlockSealHeader) -> bool;

    /// Returns the active key generation for `scope`, or [`BlockSealError::KeyWithheld`]
    /// when `scope` is currently withheld.
    fn active_gen(&self, scope: BlockScope) -> Result<u32, BlockSealError>;

    /// Lazily re-encrypts a sealed block from `old_context` to `new_context` under the
    /// scope's current active key generation.
    fn reencrypt_block(
        &self,
        old_context: BlockContext,
        new_context: BlockContext,
        sealed: &[u8],
    ) -> Result<(Vec<u8>, BlockSealHeader), BlockSealError> {
        if sealed.len() < SEALED_BLOCK_OVERHEAD {
            return Err(BlockSealError::CorruptFrame(
                "sealed block shorter than overhead",
            ));
        }
        let plain_len = sealed.len() - SEALED_BLOCK_OVERHEAD;
        let mut plain = vec![0u8; plain_len];
        let old_hdr = self.open_block(old_context, sealed, &mut plain)?;
        let resealed = self.seal_block(old_hdr.scope(), new_context, &plain)?;
        plain.fill(0);
        let (new_hdr, _) = BlockSealHeader::decode_framed(&resealed)?;
        Ok((resealed, new_hdr))
    }
}

impl<T: BlockSealer + ?Sized> BlockSealer for &T {
    fn seal_block(
        &self,
        scope: BlockScope,
        context: BlockContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BlockSealError> {
        (**self).seal_block(scope, context, plaintext)
    }

    fn open_block(
        &self,
        context: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError> {
        (**self).open_block(context, sealed, out)
    }

    fn needs_reencrypt(&self, header: &BlockSealHeader) -> bool {
        (**self).needs_reencrypt(header)
    }

    fn active_gen(&self, scope: BlockScope) -> Result<u32, BlockSealError> {
        (**self).active_gen(scope)
    }

    fn reencrypt_block(
        &self,
        old_context: BlockContext,
        new_context: BlockContext,
        sealed: &[u8],
    ) -> Result<(Vec<u8>, BlockSealHeader), BlockSealError> {
        (**self).reencrypt_block(old_context, new_context, sealed)
    }
}

impl<T: BlockSealer + ?Sized> BlockSealer for Box<T> {
    fn seal_block(
        &self,
        scope: BlockScope,
        context: BlockContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BlockSealError> {
        (**self).seal_block(scope, context, plaintext)
    }

    fn open_block(
        &self,
        context: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError> {
        (**self).open_block(context, sealed, out)
    }

    fn needs_reencrypt(&self, header: &BlockSealHeader) -> bool {
        (**self).needs_reencrypt(header)
    }

    fn active_gen(&self, scope: BlockScope) -> Result<u32, BlockSealError> {
        (**self).active_gen(scope)
    }

    fn reencrypt_block(
        &self,
        old_context: BlockContext,
        new_context: BlockContext,
        sealed: &[u8],
    ) -> Result<(Vec<u8>, BlockSealHeader), BlockSealError> {
        (**self).reencrypt_block(old_context, new_context, sealed)
    }
}

impl<T: BlockSealer + ?Sized> BlockSealer for Arc<T> {
    fn seal_block(
        &self,
        scope: BlockScope,
        context: BlockContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BlockSealError> {
        (**self).seal_block(scope, context, plaintext)
    }

    fn open_block(
        &self,
        context: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError> {
        (**self).open_block(context, sealed, out)
    }

    fn needs_reencrypt(&self, header: &BlockSealHeader) -> bool {
        (**self).needs_reencrypt(header)
    }

    fn active_gen(&self, scope: BlockScope) -> Result<u32, BlockSealError> {
        (**self).active_gen(scope)
    }

    fn reencrypt_block(
        &self,
        old_context: BlockContext,
        new_context: BlockContext,
        sealed: &[u8],
    ) -> Result<(Vec<u8>, BlockSealHeader), BlockSealError> {
        (**self).reencrypt_block(old_context, new_context, sealed)
    }
}

impl<T: BlockSealer + ?Sized> BlockSealer for std::sync::RwLock<T> {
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
        guard.needs_reencrypt(header)
    }

    fn active_gen(&self, scope: BlockScope) -> Result<u32, BlockSealError> {
        let guard = self.read().unwrap_or_else(|e| e.into_inner());
        guard.active_gen(scope)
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

/// Inspects the unauthenticated [`BlockSealHeader`] of a sealed block without decrypting it.
pub fn inspect_block_header(sealed: &[u8]) -> Result<BlockSealHeader, BlockSealError> {
    if sealed.len() < SEALED_BLOCK_OVERHEAD {
        return Err(BlockSealError::CorruptFrame(
            "sealed block shorter than overhead",
        ));
    }
    let (hdr, _) = BlockSealHeader::decode_framed(sealed)?;
    Ok(hdr)
}

/// Seals a single plaintext [`DataBlock`] buffer under `scope`, bound to `(run_id, slot, Data)`.
pub fn seal_data_block(
    sealer: &(impl BlockSealer + ?Sized),
    scope: BlockScope,
    run_id: FileId,
    slot: u32,
    plain_block: &[u8],
) -> Result<Vec<u8>, BlockSealError> {
    sealer.seal_block(
        scope,
        BlockContext::new(run_id, slot, BlockKind::Data),
        plain_block,
    )
}

/// Opens a sealed [`DataBlock`] buffer into RAM and validates its sorted block structure.
pub fn open_data_block(
    sealer: &(impl BlockSealer + ?Sized),
    run_id: FileId,
    slot: u32,
    sealed: &[u8],
) -> Result<(Vec<u8>, BlockSealHeader), SealedRunError> {
    if sealed.len() < SEALED_BLOCK_OVERHEAD {
        return Err(BlockSealError::CorruptFrame("sealed data block too short").into());
    }
    let mut plain = vec![0u8; sealed.len() - SEALED_BLOCK_OVERHEAD];
    let header = sealer.open_block(
        BlockContext::new(run_id, slot, BlockKind::Data),
        sealed,
        &mut plain,
    )?;
    let _ = DataBlock::parse(&plain, run_id, slot)?;
    Ok((plain, header))
}

/// Seals a single plaintext [`IndexBlock`] buffer under `scope`, bound to `(run_id, slot, Index)`.
pub fn seal_index_block(
    sealer: &(impl BlockSealer + ?Sized),
    scope: BlockScope,
    run_id: FileId,
    slot: u32,
    plain_block: &[u8],
) -> Result<Vec<u8>, BlockSealError> {
    sealer.seal_block(
        scope,
        BlockContext::new(run_id, slot, BlockKind::Index),
        plain_block,
    )
}

/// Opens a sealed [`IndexBlock`] buffer into RAM and validates its sorted index entries.
pub fn open_index_block(
    sealer: &(impl BlockSealer + ?Sized),
    run_id: FileId,
    slot: u32,
    sealed: &[u8],
) -> Result<(Vec<u8>, BlockSealHeader), SealedRunError> {
    if sealed.len() < SEALED_BLOCK_OVERHEAD {
        return Err(BlockSealError::CorruptFrame("sealed index block too short").into());
    }
    let mut plain = vec![0u8; sealed.len() - SEALED_BLOCK_OVERHEAD];
    let header = sealer.open_block(
        BlockContext::new(run_id, slot, BlockKind::Index),
        sealed,
        &mut plain,
    )?;
    let _ = IndexBlock::parse(&plain, run_id, slot)?;
    Ok((plain, header))
}

/// Errors produced while opening, querying, persisting, or compacting a sealed run.
#[derive(Debug)]
#[non_exhaustive]
pub enum SealedRunError {
    /// Block sealing, decryption, withholding, or key-lifecycle failure.
    Seal(BlockSealError),
    /// Underlying `zr-state` run error.
    Run(RunError),
    /// Underlying `zr-state` format validation error.
    Format(FormatError),
    /// Directory or file I/O failure.
    Io(io::Error),
}

impl SealedRunError {
    /// Returns [`SetAside::Withheld`] when this error represents a withheld key.
    #[inline]
    pub fn as_set_aside(&self) -> Option<SetAside> {
        match self {
            SealedRunError::Seal(err) => err.as_set_aside(),
            _ => None,
        }
    }
}

impl From<BlockSealError> for SealedRunError {
    fn from(err: BlockSealError) -> SealedRunError {
        SealedRunError::Seal(err)
    }
}

impl From<RunError> for SealedRunError {
    fn from(err: RunError) -> SealedRunError {
        SealedRunError::Run(err)
    }
}

impl From<FormatError> for SealedRunError {
    fn from(err: FormatError) -> SealedRunError {
        SealedRunError::Format(err)
    }
}

impl From<io::Error> for SealedRunError {
    fn from(err: io::Error) -> SealedRunError {
        SealedRunError::Io(err)
    }
}

impl fmt::Display for SealedRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealedRunError::Seal(e) => write!(f, "{e}"),
            SealedRunError::Run(e) => write!(f, "{e}"),
            SealedRunError::Format(e) => write!(f, "{e}"),
            SealedRunError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SealedRunError {}

/// A complete `zr-state` run file whose every block is encrypted at rest under a
/// `(NamespaceId, KeyScopeId, key_gen)` scope.
///
/// Every block slot occupies exactly `plain_block_size + SEALED_BLOCK_OVERHEAD`
/// bytes in [`Self::bytes`]. No plaintext key bytes, value bytes, or index keys
/// appear anywhere in [`Self::bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedRunImage {
    /// Run file identifier (`FileId`).
    pub id: FileId,
    /// Two-level `(namespace_id, key_scope)` owning this run. Read from the
    /// header of its first block, which is not opened for it: a
    /// [`SealedRun`] refuses every block sealed under another scope, so a
    /// reader that expects a scope compares it with this one.
    pub scope: BlockScope,
    /// Underlying plaintext `zr-state` block size in bytes.
    pub plain_block_size: usize,
    /// Parity scheme of the underlying `zr-state` run layout.
    pub parity: Parity,
    /// Total number of encrypted block slots stored in [`Self::bytes`].
    pub total_blocks: u32,
    /// Header under which this run's blocks were sealed.
    pub header: BlockSealHeader,
    /// Concatenated encrypted blocks (`total_blocks * (plain_block_size + SEALED_BLOCK_OVERHEAD)`).
    pub bytes: Vec<u8>,
}

impl SealedRunImage {
    /// Seals every block of `built` under `scope` using `sealer`.
    pub fn seal_built_run(
        built: &BuiltRun,
        scope: BlockScope,
        sealer: &(impl BlockSealer + ?Sized),
    ) -> Result<SealedRunImage, SealedRunError> {
        let bs = built.layout.block_size();
        if bs == 0 || !built.image.len().is_multiple_of(bs) {
            return Err(FormatError::Damaged {
                what: "a built run image",
                why: "its length is not a whole number of blocks",
            }
            .into());
        }
        let total = built.image.len() / bs;
        let total_blocks = u32::try_from(total).map_err(|_| FormatError::OutOfRange {
            what: "sealed run block count",
            value: total as u64,
            least: 1,
            most: u64::from(u32::MAX),
        })?;
        if total_blocks == 0 {
            return Err(FormatError::Damaged {
                what: "a built run image",
                why: "it holds no blocks",
            }
            .into());
        }

        let sbs = bs + SEALED_BLOCK_OVERHEAD;
        let mut bytes = Vec::with_capacity(total * sbs);
        let mut run_header = None;
        for slot in 0..total_blocks {
            let at = slot as usize * bs;
            let ctx = BlockContext::for_run_slot(built.footer.id, slot);
            let sealed = sealer.seal_block(scope, ctx, &built.image[at..at + bs])?;
            debug_assert_eq!(sealed.len(), sbs);
            if run_header.is_none() {
                run_header = Some(inspect_block_header(&sealed)?);
            }
            bytes.extend_from_slice(&sealed);
        }

        Ok(SealedRunImage {
            id: built.footer.id,
            scope,
            plain_block_size: bs,
            parity: built.footer.parity,
            total_blocks,
            header: run_header.expect("total_blocks > 0"),
            bytes,
        })
    }

    /// Plaintext byte length of the underlying `zr-state` run image.
    #[inline]
    pub fn plain_len(&self) -> u64 {
        u64::from(self.total_blocks) * (self.plain_block_size as u64)
    }

    /// On-disk byte length of each encrypted block slot.
    #[inline]
    pub fn sealed_block_size(&self) -> usize {
        self.plain_block_size + SEALED_BLOCK_OVERHEAD
    }

    /// Inspects the unauthenticated [`BlockSealHeader`] stored in block slot `slot`.
    pub fn inspect_slot_header(&self, slot: u32) -> Result<BlockSealHeader, BlockSealError> {
        let sbs = self.sealed_block_size();
        let at = (slot as usize)
            .checked_mul(sbs)
            .ok_or(BlockSealError::CorruptFrame("slot offset overflow"))?;
        let slice = self
            .bytes
            .get(at..at + sbs)
            .ok_or(BlockSealError::CorruptFrame("slot out of range"))?;
        inspect_block_header(slice)
    }

    /// Returns `true` if any block in this run has a `key_gen` below the floor
    /// configured on `sealer` and should be lazily re-encrypted.
    pub fn needs_reencrypt(
        &self,
        sealer: &(impl BlockSealer + ?Sized),
    ) -> Result<bool, BlockSealError> {
        for slot in 0..self.total_blocks {
            let hdr = self.inspect_slot_header(slot)?;
            if sealer.needs_reencrypt(&hdr) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Re-encrypts every block of this run onto the scope's current active key generation,
    /// preserving the exact [`FileId`], block layout, tombstones, and erased markers.
    pub fn reencrypt_blocks(
        &self,
        sealer: &(impl BlockSealer + ?Sized),
    ) -> Result<SealedRunImage, SealedRunError> {
        let sbs = self.sealed_block_size();
        let mut new_bytes = Vec::with_capacity(self.bytes.len());
        let mut new_header = self.header;
        for slot in 0..self.total_blocks {
            let at = slot as usize * sbs;
            let old_slice = self
                .bytes
                .get(at..at + sbs)
                .ok_or(BlockSealError::CorruptFrame("sealed run truncated"))?;
            let ctx = BlockContext::for_run_slot(self.id, slot);
            let (resealed, hdr) = sealer.reencrypt_block(ctx, ctx, old_slice)?;
            if slot == 0 {
                new_header = hdr;
            }
            new_bytes.extend_from_slice(&resealed);
        }
        Ok(SealedRunImage {
            id: self.id,
            scope: self.scope,
            plain_block_size: self.plain_block_size,
            parity: self.parity,
            total_blocks: self.total_blocks,
            header: new_header,
            bytes: new_bytes,
        })
    }

    /// Persists this sealed run image atomically into `dir` under file name `name`.
    pub fn write_to_dir(&self, dir: &dyn Dir, name: &str) -> Result<(), SealedRunError> {
        let tmp = format!("{name}.tmp");
        if dir.exists(&tmp)? {
            dir.remove(&tmp)?;
        }
        let mut payload = Vec::with_capacity(SEALED_RUN_FILE_HEADER_LEN + self.bytes.len());
        payload.extend_from_slice(&SEALED_RUN_FILE_MAGIC);
        payload.extend_from_slice(&self.id.get().to_le_bytes());
        payload.extend_from_slice(&(self.plain_block_size as u32).to_le_bytes());
        payload.push(self.parity.byte());
        payload.extend_from_slice(&[0u8; 3]);
        payload.extend_from_slice(&self.total_blocks.to_le_bytes());
        payload.extend_from_slice(&self.bytes);

        let mut file = dir.create(&tmp)?;
        let write_res: Result<(), SealedRunError> = (|| {
            file.write_at(0, &payload)?;
            file.sync()?;
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_res {
            let _ = dir.remove(&tmp);
            return Err(err);
        }
        if let Err(err) = dir.rename(&tmp, name) {
            let _ = dir.remove(&tmp);
            return Err(err.into());
        }
        dir.sync()?;
        Ok(())
    }

    /// Loads a sealed run image previously persisted with [`Self::write_to_dir`].
    pub fn read_from_dir(dir: &dyn Dir, name: &str) -> Result<SealedRunImage, SealedRunError> {
        let file = dir.open(name)?;
        let len = file.len()?;
        let len_usize = usize::try_from(len).map_err(|_| {
            BlockSealError::CorruptFrame("sealed run file length overflows addressable memory")
        })?;
        if len_usize < SEALED_RUN_FILE_HEADER_LEN {
            return Err(BlockSealError::CorruptFrame("sealed run file truncated").into());
        }
        let mut raw = vec![0u8; len_usize];
        let mut done = 0;
        while done < raw.len() {
            let n = file.read_at(done as u64, &mut raw[done..])?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            done += n;
        }
        if raw[0..4] != SEALED_RUN_FILE_MAGIC {
            return Err(BlockSealError::CorruptFrame("invalid sealed run file magic").into());
        }
        let id = FileId::from_u64(u64::from_le_bytes([
            raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
        ]))?;
        let plain_bs = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        check_block_size(plain_bs)?;
        let parity = Parity::from_byte(raw[16]).ok_or(BlockSealError::CorruptFrame(
            "invalid parity byte in sealed run file",
        ))?;
        if raw[17..20] != [0, 0, 0] {
            return Err(
                BlockSealError::CorruptFrame("non-zero reserved bytes in sealed run file").into(),
            );
        }
        let total_blocks = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        if total_blocks == 0 {
            return Err(BlockSealError::CorruptFrame("sealed run file has zero blocks").into());
        }
        let sbs = plain_bs as usize + SEALED_BLOCK_OVERHEAD;
        let expected_bytes = (total_blocks as usize)
            .checked_mul(sbs)
            .ok_or(BlockSealError::CorruptFrame("sealed run size overflow"))?;
        let body = &raw[SEALED_RUN_FILE_HEADER_LEN..];
        if body.len() != expected_bytes {
            return Err(BlockSealError::CorruptFrame(
                "sealed run body length does not match block count",
            )
            .into());
        }
        let header = inspect_block_header(&body[..sbs])?;
        Ok(SealedRunImage {
            id,
            scope: header.scope(),
            plain_block_size: plain_bs as usize,
            parity,
            total_blocks,
            header,
            bytes: body.to_vec(),
        })
    }
}

/// [`Blocks`] adapter that transparently decrypts blocks from a [`SealedRunImage`]
/// into RAM on demand while preserving typed [`BlockSealError`] causes.
///
/// A block that opens but was sealed under another scope than the image's
/// [`SealedRunImage::scope`] is refused with [`BlockSealError::ScopeMismatch`]
/// (D604), so every block it hands on is of that scope. The image's scope
/// is read from the file and not authenticated on its own: a reader that
/// expects a run of a given scope compares it with the image's.
pub struct SealedBlocks<'a, S: BlockSealer + ?Sized> {
    image: &'a SealedRunImage,
    sealer: &'a S,
    last_error: Mutex<Option<BlockSealError>>,
}

impl<'a, S: BlockSealer + ?Sized> SealedBlocks<'a, S> {
    /// Wraps `image` for transparent block decryption with `sealer`.
    pub fn new(image: &'a SealedRunImage, sealer: &'a S) -> SealedBlocks<'a, S> {
        SealedBlocks {
            image,
            sealer,
            last_error: Mutex::new(None),
        }
    }

    /// Takes the most recent typed [`BlockSealError`] recorded during a [`Blocks::read`] call.
    pub fn take_error(&self) -> Option<BlockSealError> {
        self.last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    fn map_err(&self, err: RunError) -> SealedRunError {
        if let Some(seal_err) = self.take_error() {
            SealedRunError::Seal(seal_err)
        } else {
            SealedRunError::Run(err)
        }
    }
}

impl<S: BlockSealer + ?Sized> Blocks for SealedBlocks<'_, S> {
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError> {
        let bs = self.image.plain_block_size;
        if bs == 0 || !out.len().is_multiple_of(bs) {
            return Err(RunError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sealed block read buffer is not a whole number of blocks",
            )));
        }
        let count = out.len() / bs;
        let sbs = self.image.sealed_block_size();
        for i in 0..count {
            let cur_slot = slot
                .checked_add(i as u32)
                .ok_or_else(|| RunError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)))?;
            let Some(s_at) = (cur_slot as usize).checked_mul(sbs) else {
                return Err(RunError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
            };
            let Some(sealed_slice) = self.image.bytes.get(s_at..s_at + sbs) else {
                return Err(RunError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
            };
            let p_at = i * bs;
            let ctx = BlockContext::for_run_slot(self.image.id, cur_slot);
            // A block of another scope with the same run id and slot opens
            // too, under its own key: it is refused unless it is of the
            // run's scope.
            let opened = self
                .sealer
                .open_block(ctx, sealed_slice, &mut out[p_at..p_at + bs])
                .and_then(|header| {
                    let found = header.scope();
                    if found == self.image.scope {
                        Ok(())
                    } else {
                        out[p_at..p_at + bs].fill(0);
                        Err(BlockSealError::ScopeMismatch {
                            expected: self.image.scope,
                            found,
                        })
                    }
                });
            if let Err(err) = opened {
                let msg = err.to_string();
                *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
                return Err(RunError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    msg,
                )));
            }
        }
        Ok(())
    }
}

/// An opened [`SealedRunImage`] exposing full-speed binary search, point lookup,
/// prefix scan, and ordered range scan in RAM over encrypted blocks on disk.
pub struct SealedRun<'a, S: BlockSealer + ?Sized> {
    blocks: SealedBlocks<'a, S>,
    run: Run,
}

impl<'a, S: BlockSealer + ?Sized> SealedRun<'a, S> {
    /// Opens `image` using `sealer`, authenticating and decrypting its footer and
    /// range-deletion blocks into RAM.
    pub fn open(
        image: &'a SealedRunImage,
        sealer: &'a S,
    ) -> Result<SealedRun<'a, S>, SealedRunError> {
        let blocks = SealedBlocks::new(image, sealer);
        let run = Run::open(
            &blocks,
            image.id,
            image.plain_len(),
            image.plain_block_size,
            image.parity,
        )
        .map_err(|e| blocks.map_err(e))?;
        Ok(SealedRun { blocks, run })
    }

    /// Underlying opened [`Run`] handle.
    #[inline]
    pub fn run(&self) -> &Run {
        &self.run
    }

    /// Decrypted [`Footer`] of this run.
    #[inline]
    pub fn footer(&self) -> &Footer {
        self.run.footer()
    }

    /// Framed [`BlockSealHeader`] recorded on the backing image.
    #[inline]
    pub fn header(&self) -> BlockSealHeader {
        self.blocks.image.header
    }

    /// Performs an authenticated binary-search lookup for `key` (filter part -> index
    /// block -> data block in RAM).
    pub fn get(&self, cache: Option<&BlockCache>, key: &[u8]) -> Result<Found, SealedRunError> {
        self.run
            .get(&self.blocks, cache, key)
            .map_err(|e| self.blocks.map_err(e))
    }

    /// Scans all entries in sorted key order whose key begins with `prefix`.
    pub fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<OwnedEntry>, SealedRunError> {
        let cursor = self
            .run
            .cursor(&self.blocks, prefix)
            .map_err(|e| self.blocks.map_err(e))?;
        let mut out = Vec::new();
        for item in cursor {
            let entry = item.map_err(|e| self.blocks.map_err(e))?;
            if !entry.key.starts_with(prefix) {
                break;
            }
            out.push(entry);
        }
        Ok(out)
    }

    /// Scans all entries in sorted key order in `[from, to_exclusive)`.
    pub fn scan_range(
        &self,
        from: &[u8],
        to_exclusive: Option<&[u8]>,
    ) -> Result<Vec<OwnedEntry>, SealedRunError> {
        let cursor = self
            .run
            .cursor(&self.blocks, from)
            .map_err(|e| self.blocks.map_err(e))?;
        let mut out = Vec::new();
        for item in cursor {
            let entry = item.map_err(|e| self.blocks.map_err(e))?;
            if to_exclusive.is_some_and(|hi| entry.key.as_slice() >= hi) {
                break;
            }
            out.push(entry);
        }
        Ok(out)
    }

    /// Returns a streaming cursor over this run's entries in sorted key order
    /// starting at or after `from`, decrypting and holding only one data block
    /// (or one large entry) in memory at a time.
    pub fn cursor<'r>(&'r self, from: &[u8]) -> Result<SealedCursor<'r, 'a, S>, SealedRunError> {
        let inner = self
            .run
            .cursor(&self.blocks, from)
            .map_err(|e| self.blocks.map_err(e))?;
        Ok(SealedCursor {
            blocks: &self.blocks,
            inner,
        })
    }
}

/// Streaming iterator over a [`SealedRun`]'s entries in sorted key order.
///
/// Decrypts and buffers only one data block (or one large entry) at a time.
pub struct SealedCursor<'r, 'a, S: BlockSealer + ?Sized> {
    blocks: &'r SealedBlocks<'a, S>,
    inner: crate::run::Cursor<'r, SealedBlocks<'a, S>>,
}

impl<S: BlockSealer + ?Sized> Iterator for SealedCursor<'_, '_, S> {
    type Item = Result<OwnedEntry, SealedRunError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner
            .next()
            .map(|res| res.map_err(|e| self.blocks.map_err(e)))
    }
}

/// Options governing sealed run compaction and lazy re-encryption.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SealedCompactionOptions {
    /// When `true`, `Op::Delete` tombstones and range deletions are dropped from the
    /// output run (bottommost compaction). When `false`, tombstones and ranges are
    /// preserved verbatim.
    pub drop_tombstones: bool,
}

/// Per-value disposition returned by a Layer-2 compaction hook passed to
/// [`compact_sealed_runs_with`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValueCompaction {
    /// Keep the entry with the supplied (possibly re-encrypted) value bytes.
    Keep(Vec<u8>),
    /// Preserve the entry as a typed erased-record marker (never treated as corruption).
    PreserveErased(Vec<u8>),
    /// Drop the entry completely during compaction.
    Drop,
}

/// Result of compacting one or more sealed runs for a single scope.
#[derive(Debug)]
pub struct SealedCompactionOutcome {
    /// Newly compacted run sealed under the scope's active key generation, or `None`
    /// when every entry was eliminated by tombstones at the bottommost level.
    pub output: Option<SealedRunImage>,
    /// `true` when at least one input run needed re-encryption or had an older `key_gen`.
    pub reencrypted: bool,
    /// Active key generation used to seal `output`.
    pub output_key_gen: u32,
    /// Key generations observed across the compacted input runs.
    pub input_key_gens: Vec<u32>,
    /// Number of point entries written to `output`.
    pub entries_written: u64,
    /// Number of `Op::Delete` tombstones preserved in `output`.
    pub tombstones_preserved: u64,
    /// Number of erased-record markers preserved in `output`.
    pub erased_markers_preserved: u64,
}

/// Compacts `inputs` (ordered newest to oldest) for a single scope into a fresh
/// [`SealedRunImage`] sealed under the scope's current active key generation, preserving
/// sorted key order, tombstones (unless `opts.drop_tombstones` is set), and value payloads.
pub fn compact_sealed_runs(
    inputs: &[&SealedRunImage],
    spec: RunSpec,
    settings: &Settings,
    sealer: &(impl BlockSealer + ?Sized),
    opts: SealedCompactionOptions,
) -> Result<SealedCompactionOutcome, SealedRunError> {
    compact_sealed_runs_with(inputs, spec, settings, sealer, opts, |_key, val| {
        Ok(ValueCompaction::Keep(val.to_vec()))
    })
}

/// Compacts `inputs` (ordered newest to oldest) with a caller-supplied value hook
/// (for example to lazily re-encrypt Layer-2 per-record values or emit compact erased
/// markers when a record's `sub_salt` was wiped).
pub fn compact_sealed_runs_with(
    inputs: &[&SealedRunImage],
    spec: RunSpec,
    settings: &Settings,
    sealer: &(impl BlockSealer + ?Sized),
    opts: SealedCompactionOptions,
    mut on_value: impl FnMut(&[u8], &[u8]) -> Result<ValueCompaction, SealedRunError>,
) -> Result<SealedCompactionOutcome, SealedRunError> {
    let Some(first) = inputs.first() else {
        return Err(FormatError::Refused {
            what: "sealed compaction",
            why: "at least one input run is required",
        }
        .into());
    };
    let scope = first.scope;
    let active_gen = sealer.active_gen(scope)?;

    let mut input_key_gens = Vec::with_capacity(inputs.len());
    let mut needs_reencrypt = false;
    for input in inputs {
        if input.scope != scope {
            return Err(FormatError::Refused {
                what: "sealed compaction",
                why: "all input runs must belong to the same (namespace_id, key_scope)",
            }
            .into());
        }
        if input.needs_reencrypt(sealer)? || input.header.key_gen != active_gen {
            needs_reencrypt = true;
        }
        input_key_gens.push(input.header.key_gen);
    }

    // Merge entries from newest run to oldest run so newer writes and tombstones shadow older ones.
    let mut merged: BTreeMap<Vec<u8>, (Op, Vec<u8>)> = BTreeMap::new();
    let mut covering_above: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut all_ranges: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    for input in inputs {
        let opened = SealedRun::open(input, sealer)?;
        let entries = opened.scan_range(&[], None)?;
        for entry in entries {
            if erase::covers(&covering_above, &entry.key) {
                continue;
            }
            match merged.get_mut(&entry.key) {
                Some((existing_op, existing_val)) => {
                    // Combine counter operands when both are Op::Add or Op::Add sits over Op::Put.
                    if *existing_op == Op::Add {
                        match entry.op {
                            Op::Add => {
                                add_counter_bytes(existing_val, &entry.value);
                            }
                            Op::Put => {
                                let mut base = entry.value;
                                add_counter_bytes(&mut base, existing_val);
                                *existing_op = Op::Put;
                                *existing_val = base;
                            }
                            Op::Delete => {
                                *existing_op = Op::Put;
                            }
                        }
                    }
                }
                None => {
                    merged.insert(entry.key, (entry.op, entry.value));
                }
            }
        }
        let run_ranges = opened.run().ranges();
        if !run_ranges.is_empty() {
            covering_above.extend_from_slice(run_ranges);
            covering_above = erase::coalesce(covering_above);
            all_ranges.extend_from_slice(run_ranges);
        }
    }

    all_ranges = erase::coalesce(all_ranges);

    let mut builder = RunBuilder::with_capacity(spec, settings, settings.block_size as usize * 8);
    let mut entries_written = 0u64;
    let mut tombstones_preserved = 0u64;
    let mut erased_markers_preserved = 0u64;

    for (key, (op, value)) in merged {
        match op {
            Op::Delete => {
                if !opts.drop_tombstones {
                    builder.add(Op::Delete, &key, &[])?;
                    entries_written += 1;
                    tombstones_preserved += 1;
                }
            }
            Op::Put => match on_value(&key, &value)? {
                ValueCompaction::Keep(new_val) => {
                    builder.add(Op::Put, &key, &new_val)?;
                    entries_written += 1;
                }
                ValueCompaction::PreserveErased(marker) => {
                    builder.add(Op::Put, &key, &marker)?;
                    entries_written += 1;
                    erased_markers_preserved += 1;
                }
                ValueCompaction::Drop => {}
            },
            Op::Add => {
                builder.add(Op::Add, &key, &value)?;
                entries_written += 1;
            }
        }
    }

    if !opts.drop_tombstones {
        for (start, end) in &all_ranges {
            builder.add_range(start, end)?;
        }
    }

    let output = if builder.is_empty() {
        None
    } else {
        Some(builder.finish_sealed(scope, sealer)?)
    };

    Ok(SealedCompactionOutcome {
        output,
        reencrypted: needs_reencrypt,
        output_key_gen: active_gen,
        input_key_gens,
        entries_written,
        tombstones_preserved,
        erased_markers_preserved,
    })
}

fn add_counter_bytes(acc: &mut Vec<u8>, delta: &[u8]) {
    let len = acc.len().max(delta.len());
    acc.resize(len, 0);
    let (a_chunks, _) = acc.as_chunks_mut::<16>();
    let (d_chunks, _) = delta.as_chunks::<16>();
    for (a_chunk, d_chunk) in a_chunks.iter_mut().zip(d_chunks.iter()) {
        let a = i128::from_le_bytes(*a_chunk);
        let d = i128::from_le_bytes(*d_chunk);
        *a_chunk = a.wrapping_add(d).to_le_bytes();
    }
}

/// One scope's compaction job submitted to [`compact_scopes_with_set_aside`].
pub struct ScopeCompactionJob<'a> {
    /// Input runs for a single scope, ordered newest to oldest.
    pub inputs: Vec<&'a SealedRunImage>,
    /// Output [`RunSpec`] to assign if compaction emits a new run.
    pub spec: RunSpec,
    /// Compaction options.
    pub opts: SealedCompactionOptions,
}

/// Aggregate result of compacting multiple scopes when one or more scopes may have
/// withheld keys.
#[derive(Debug)]
pub struct BatchCompactionReport {
    /// Successfully compacted scopes and their outputs.
    pub compacted: Vec<(BlockScope, SealedCompactionOutcome)>,
    /// Scopes whose keys were withheld and were set aside without blocking other scopes.
    pub set_aside: Vec<SetAside>,
}

/// Compacts every scope in `jobs`, placing any scope whose key is withheld into
/// [`BatchCompactionReport::set_aside`] as [`SetAside::Withheld`] while all remaining
/// scopes complete without error.
pub fn compact_scopes_with_set_aside(
    jobs: Vec<ScopeCompactionJob<'_>>,
    settings: &Settings,
    sealer: &(impl BlockSealer + ?Sized),
) -> Result<BatchCompactionReport, SealedRunError> {
    let mut compacted = Vec::with_capacity(jobs.len());
    let mut set_aside = Vec::new();
    for job in jobs {
        let Some(first) = job.inputs.first() else {
            continue;
        };
        let scope = first.scope;
        match compact_sealed_runs(&job.inputs, job.spec, settings, sealer, job.opts) {
            Ok(outcome) => compacted.push((scope, outcome)),
            Err(err) => {
                if let Some(aside) = err.as_set_aside() {
                    set_aside.push(aside);
                } else {
                    return Err(err);
                }
            }
        }
    }
    Ok(BatchCompactionReport {
        compacted,
        set_aside,
    })
}

/// Layer-2 per-value hook invoked during streaming [`crate::DiskStore`] merge compaction.
///
/// Allows `zero-rs-seal` (or any caller) to lazily re-encrypt Layer-2 per-record values onto
/// an active key generation, emit compact canonical erased-record markers when a record's
/// `sub_salt` was wiped, or defer withheld scopes into [`SetAside::Withheld`] without loading
/// entire run files into memory.
pub trait ValueCompactionHook: Send + Sync {
    /// Inspects or transforms a live `Op::Put` `(internal_key, value)` entry during streaming
    /// merge compaction.
    fn compact_value(
        &self,
        internal_key: &[u8],
        value: &[u8],
    ) -> Result<ValueCompaction, SealedRunError>;

    /// Returns `true` when single-file non-overlapping compactions should rewrite rather than
    /// trivially move input files so Layer-2 values can be re-encrypted or compacted into
    /// erased markers.
    fn forces_rewrite(&self) -> bool {
        false
    }
}

/// Two-layer whole-block and value-compaction sealing configuration for [`crate::DiskStore`].
#[derive(Clone)]
pub struct DiskStoreSealing {
    pub(crate) scope: BlockScope,
    pub(crate) sealer: Arc<dyn BlockSealer>,
    pub(crate) value_hook: Option<Arc<dyn ValueCompactionHook>>,
    pub(crate) set_aside: Arc<Mutex<Vec<SetAside>>>,
    raw_dir: Arc<Mutex<Option<Weak<dyn Dir>>>>,
}

impl fmt::Debug for DiskStoreSealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskStoreSealing")
            .field("scope", &self.scope)
            .field("has_value_hook", &self.value_hook.is_some())
            .finish_non_exhaustive()
    }
}

impl DiskStoreSealing {
    /// Creates a whole-block sealing configuration for [`crate::DiskStore`] encrypting every
    /// run file, checkpoint intent, and standalone journal frame under `scope` with `sealer`.
    pub fn new(scope: BlockScope, sealer: Arc<dyn BlockSealer>) -> DiskStoreSealing {
        DiskStoreSealing {
            scope,
            sealer,
            value_hook: None,
            set_aside: Arc::new(Mutex::new(Vec::new())),
            raw_dir: Arc::new(Mutex::new(None)),
        }
    }

    /// Attaches a Layer-2 [`ValueCompactionHook`] invoked on every live `Op::Put` entry during
    /// streaming merge compaction.
    pub fn with_value_hook(mut self, hook: Arc<dyn ValueCompactionHook>) -> DiskStoreSealing {
        self.value_hook = Some(hook);
        self
    }

    /// Shares an existing set-aside accumulator (for example with an outer application wrapper)
    /// so withheld-scope events from WAL replay, live writes, flushes, and background compactions
    /// are collected together.
    pub fn with_shared_set_aside(
        mut self,
        set_aside: Arc<Mutex<Vec<SetAside>>>,
    ) -> DiskStoreSealing {
        self.set_aside = set_aside;
        self
    }

    /// Two-level `(namespace_id, key_scope)` used for Layer-1 block encryption.
    #[inline]
    pub fn scope(&self) -> BlockScope {
        self.scope
    }

    /// Configured [`BlockSealer`].
    #[inline]
    pub fn sealer(&self) -> &Arc<dyn BlockSealer> {
        &self.sealer
    }

    /// Optional Layer-2 [`ValueCompactionHook`].
    #[inline]
    pub fn value_hook(&self) -> Option<&dyn ValueCompactionHook> {
        self.value_hook.as_deref()
    }

    /// Shared set-aside mutex handle.
    pub fn shared_set_aside(&self) -> Arc<Mutex<Vec<SetAside>>> {
        Arc::clone(&self.set_aside)
    }

    /// Records a [`SetAside`] item if an identical entry is not already queued.
    pub fn record_set_aside(&self, aside: SetAside) {
        let mut guard = self.set_aside.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains(&aside) {
            guard.push(aside);
        }
    }

    /// Returns a snapshot of currently recorded [`SetAside`] entries without draining them.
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

    /// Clears all recorded [`SetAside`] entries.
    pub fn clear_set_aside(&self) {
        self.set_aside
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub(crate) fn with_fresh_raw_dir(&self) -> DiskStoreSealing {
        DiskStoreSealing {
            scope: self.scope,
            sealer: Arc::clone(&self.sealer),
            value_hook: self.value_hook.clone(),
            set_aside: Arc::clone(&self.set_aside),
            raw_dir: Arc::new(Mutex::new(None)),
        }
    }

    pub(crate) fn wrap_dir(&self, raw: Arc<dyn Dir>, plain_block_size: usize) -> Arc<dyn Dir> {
        *self.raw_dir.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(&raw));
        Arc::new(SealedStateDir {
            inner: raw,
            plain_bs: plain_block_size,
            sealing: self.clone(),
        })
    }

    pub(crate) fn file_needs_reencrypt(&self, id: FileId) -> bool {
        if self
            .value_hook
            .as_ref()
            .is_some_and(|hook| hook.forces_rewrite())
        {
            return true;
        }
        let raw_opt = self
            .raw_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(Weak::upgrade);
        let Some(raw) = raw_opt else {
            return false;
        };
        let Ok(file) = raw.open(&id.file_name()) else {
            return false;
        };
        let mut hdr_buf = [0u8; SEALED_HEADER_LEN];
        let Ok(n) = file.read_at(0, &mut hdr_buf) else {
            return false;
        };
        if n < SEALED_HEADER_LEN {
            return false;
        }
        let Ok((hdr, _)) = BlockSealHeader::decode_framed(&hdr_buf) else {
            return false;
        };
        if self.sealer.needs_reencrypt(&hdr) {
            return true;
        }
        self.sealer
            .active_gen(hdr.scope())
            .is_ok_and(|ag| ag != hdr.key_gen)
    }

    pub(crate) fn seal_blob(
        &self,
        context: BlockContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BlockSealError> {
        match self.sealer.seal_block(self.scope, context, plaintext) {
            Ok(sealed) => Ok(sealed),
            Err(err) => {
                if let Some(aside) = err.as_set_aside() {
                    self.record_set_aside(aside);
                }
                Err(err)
            }
        }
    }

    pub(crate) fn open_blob(
        &self,
        context: BlockContext,
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<BlockSealHeader, BlockSealError> {
        match self.sealer.open_block(context, sealed, out) {
            Ok(header) => {
                let found = header.scope();
                if found == self.scope {
                    Ok(header)
                } else {
                    out.fill(0);
                    Err(BlockSealError::ScopeMismatch {
                        expected: self.scope,
                        found,
                    })
                }
            }
            Err(err) => {
                if let Some(aside) = err.as_set_aside() {
                    self.record_set_aside(aside);
                }
                Err(err)
            }
        }
    }
}

#[derive(Clone, Copy)]
enum SealedStateFileKind {
    Run(FileId),
    Intent(FileId),
}

fn parse_16_lower_hex(s: &str) -> Option<u64> {
    if s.len() != 16
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

fn classify_state_file(name: &str) -> Option<SealedStateFileKind> {
    if let Some(hex) = name
        .strip_suffix(".run.xfer.tmp")
        .or_else(|| name.strip_suffix(".run.part"))
        .or_else(|| name.strip_suffix(".run"))
        .or_else(|| name.strip_suffix(".tmp"))
        && let Some(raw) = parse_16_lower_hex(hex)
        && let Ok(id) = FileId::from_u64(raw)
    {
        return Some(SealedStateFileKind::Run(id));
    }
    if let Some(rest) = name.strip_prefix("cp-")
        && let Some(hex) = rest
            .strip_suffix(".intent.xfer.tmp")
            .or_else(|| rest.strip_suffix(".intent.tmp"))
            .or_else(|| rest.strip_suffix(".intent"))
        && let Some(boundary) = parse_16_lower_hex(hex)
        && let Ok(id) = FileId::new(boundary, 0, 0)
    {
        return Some(SealedStateFileKind::Intent(id));
    }
    None
}

fn seal_err_to_io(err: BlockSealError) -> io::Error {
    let kind = match err {
        BlockSealError::KeyWithheld { .. } => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, err.to_string())
}

struct SealedStateDir {
    inner: Arc<dyn Dir>,
    plain_bs: usize,
    sealing: DiskStoreSealing,
}

impl SealedStateDir {
    fn wrap_file(&self, name: &str, file: Box<dyn File>) -> Box<dyn File> {
        match classify_state_file(name) {
            Some(SealedStateFileKind::Run(run_id)) => Box::new(SealedRunFile {
                inner: file,
                run_id,
                plain_bs: self.plain_bs,
                sealing: self.sealing.clone(),
                read_scratch: Mutex::new(vec![0u8; self.plain_bs + SEALED_BLOCK_OVERHEAD]),
                pending_sync: None,
            }),
            Some(SealedStateFileKind::Intent(intent_id)) => Box::new(SealedAtomicFile {
                inner: file,
                ctx: BlockContext::for_run_slot(intent_id, u32::MAX),
                sealing: self.sealing.clone(),
                pending_sync: None,
            }),
            None => file,
        }
    }
}

impl Dir for SealedStateDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let f = self.inner.open(name)?;
        Ok(self.wrap_file(name, f))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        let f = self.inner.create(name)?;
        Ok(self.wrap_file(name, f))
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

    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename_from_subdir(subdir, from, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }

    fn begin_sync(&self) -> Box<dyn Pending> {
        self.inner.begin_sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        let sub = self.inner.subdir(name)?;
        Ok(Arc::new(SealedStateDir {
            inner: sub,
            plain_bs: self.plain_bs,
            sealing: self.sealing.clone(),
        }))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        let sub = self.inner.open_subdir(name)?;
        Ok(sub.map(|inner| {
            Arc::new(SealedStateDir {
                inner,
                plain_bs: self.plain_bs,
                sealing: self.sealing.clone(),
            }) as Arc<dyn Dir>
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        if classify_state_file(name).is_some() && len > 0 {
            let res = self.create(name).and_then(|mut f| {
                if len > 0 {
                    let zeros = vec![0u8; usize::try_from(len).unwrap_or(0)];
                    f.write_at(0, &zeros)?;
                }
                f.sync()?;
                self.inner.sync()
            });
            return Box::new(Ready(Some(res)));
        }
        self.inner.begin_prepare(name, len)
    }

    fn shares_full_flushes(&self) -> bool {
        self.inner.shares_full_flushes()
    }

    fn free_bytes(&self) -> Option<u64> {
        self.inner.free_bytes()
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

struct SealedRunFile {
    inner: Box<dyn File>,
    run_id: FileId,
    plain_bs: usize,
    sealing: DiskStoreSealing,
    read_scratch: Mutex<Vec<u8>>,
    pending_sync: Option<(IoBuf, io::Result<()>)>,
}

impl SealedRunFile {
    #[inline]
    fn sealed_bs(&self) -> usize {
        self.plain_bs + SEALED_BLOCK_OVERHEAD
    }

    fn read_slots(&self, offset: u64, buf: &mut [u8], direct: bool) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let bs = self.plain_bs;
        let bs_u64 = bs as u64;
        let sbs = self.sealed_bs();
        let sbs_u64 = sbs as u64;
        let phys_len = self.inner.len()?;
        if phys_len == 0 {
            return Ok(0);
        }
        if !phys_len.is_multiple_of(sbs_u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed run file length is not an integral number of sealed blocks",
            ));
        }
        let total_slots = phys_len / sbs_u64;
        let logical_len = total_slots.saturating_mul(bs_u64);
        if offset >= logical_len {
            return Ok(0);
        }

        // Fast block-aligned path used by FileBlocks, grouped part reads, footer reads, and
        // streaming merge cursors: reads only the requested physical slots into a local buffer.
        if offset.is_multiple_of(bs_u64) && buf.len().is_multiple_of(bs) {
            let first_slot_u64 = offset / bs_u64;
            let avail_slots = usize::try_from(total_slots - first_slot_u64).unwrap_or(usize::MAX);
            let want_slots = (buf.len() / bs).min(avail_slots);
            if want_slots == 0 {
                return Ok(0);
            }
            let first_slot = u32::try_from(first_slot_u64).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "sealed run slot overflow")
            })?;
            let phys_off = first_slot_u64 * sbs_u64;
            if want_slots == 1 {
                let mut scratch = self.read_scratch.lock().unwrap_or_else(|e| e.into_inner());
                if scratch.len() != sbs {
                    scratch.resize(sbs, 0);
                }
                let mut done = 0usize;
                while done < sbs {
                    let n = if direct {
                        self.inner
                            .read_direct(phys_off + done as u64, &mut scratch[done..sbs])?
                    } else {
                        self.inner
                            .read_at(phys_off + done as u64, &mut scratch[done..sbs])?
                    };
                    if n == 0 {
                        break;
                    }
                    done += n;
                }
                if done < sbs {
                    return Ok(0);
                }
                let ctx = BlockContext::for_run_slot(self.run_id, first_slot);
                self.sealing
                    .open_blob(ctx, &scratch[..sbs], &mut buf[..bs])
                    .map_err(seal_err_to_io)?;
                return Ok(bs);
            }
            let mut sbuf = vec![0u8; want_slots * sbs];
            let mut done = 0usize;
            while done < sbuf.len() {
                let n = if direct {
                    self.inner
                        .read_direct(phys_off + done as u64, &mut sbuf[done..])?
                } else {
                    self.inner
                        .read_at(phys_off + done as u64, &mut sbuf[done..])?
                };
                if n == 0 {
                    break;
                }
                done += n;
            }
            let got_slots = done / sbs;
            for i in 0..got_slots {
                let cur_slot = first_slot.checked_add(i as u32).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "sealed run slot overflow")
                })?;
                let ctx = BlockContext::for_run_slot(self.run_id, cur_slot);
                self.sealing
                    .open_blob(
                        ctx,
                        &sbuf[i * sbs..(i + 1) * sbs],
                        &mut buf[i * bs..(i + 1) * bs],
                    )
                    .map_err(seal_err_to_io)?;
            }
            return Ok(got_slots * bs);
        }

        // General unaligned slice path (e.g. arbitrary transfer chunk sizes).
        let max_take = usize::try_from(logical_len - offset)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let end_off = offset + max_take as u64;
        let first_slot_u64 = offset / bs_u64;
        let last_slot_u64 = (end_off - 1) / bs_u64;
        let mut sbuf = vec![0u8; sbs];
        let mut pbuf = vec![0u8; bs];
        let mut written = 0usize;
        for slot_u64 in first_slot_u64..=last_slot_u64 {
            let slot = u32::try_from(slot_u64).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "sealed run slot overflow")
            })?;
            let phys_off = slot_u64 * sbs_u64;
            let mut done = 0usize;
            while done < sbs {
                let n = if direct {
                    self.inner
                        .read_direct(phys_off + done as u64, &mut sbuf[done..])?
                } else {
                    self.inner
                        .read_at(phys_off + done as u64, &mut sbuf[done..])?
                };
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                done += n;
            }
            let ctx = BlockContext::for_run_slot(self.run_id, slot);
            self.sealing
                .open_blob(ctx, &sbuf, &mut pbuf)
                .map_err(seal_err_to_io)?;
            let slot_start = slot_u64 * bs_u64;
            let from = usize::try_from(offset.saturating_sub(slot_start)).unwrap_or(0);
            let to = usize::try_from((end_off - slot_start).min(bs_u64)).unwrap_or(bs);
            let take = to - from;
            buf[written..written + take].copy_from_slice(&pbuf[from..to]);
            written += take;
        }
        pbuf.fill(0);
        Ok(written)
    }
}

impl File for SealedRunFile {
    fn len(&self) -> io::Result<u64> {
        let phys_len = self.inner.len()?;
        if phys_len == 0 {
            return Ok(0);
        }
        let sbs_u64 = self.sealed_bs() as u64;
        if !phys_len.is_multiple_of(sbs_u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed run file length is not an integral number of sealed blocks",
            ));
        }
        Ok((phys_len / sbs_u64) * (self.plain_bs as u64))
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.read_slots(offset, buf, false)
    }

    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let _ = self.inner.direct_read_align()?;
        self.read_slots(offset, buf, true)
    }

    fn direct_read_align(&self) -> io::Result<usize> {
        self.inner.direct_read_align().map(|_| self.plain_bs)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let bs = self.plain_bs;
        let bs_u64 = bs as u64;
        if !offset.is_multiple_of(bs_u64) || !data.len().is_multiple_of(bs) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sealed run writes must align to logical block boundaries",
            ));
        }
        let first_slot = u32::try_from(offset / bs_u64)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "sealed run slot overflow"))?;
        let count = data.len() / bs;
        let sbs = self.sealed_bs();
        let mut out = Vec::with_capacity(count * sbs);
        for i in 0..count {
            let slot = first_slot.checked_add(i as u32).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "sealed run slot overflow")
            })?;
            let ctx = BlockContext::for_run_slot(self.run_id, slot);
            let sealed = self
                .sealing
                .seal_blob(ctx, &data[i * bs..(i + 1) * bs])
                .map_err(seal_err_to_io)?;
            debug_assert_eq!(sealed.len(), sbs);
            out.extend_from_slice(&sealed);
        }
        let phys_off = u64::from(first_slot) * (sbs as u64);
        self.inner.write_at(phys_off, &out)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        let bs_u64 = self.plain_bs as u64;
        if !len.is_multiple_of(bs_u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sealed run truncation length must align to logical block size",
            ));
        }
        let slots = len / bs_u64;
        self.inner.set_len(slots * (self.sealed_bs() as u64))
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        if self.pending_sync.is_some() {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let res = self.write_at(offset, &buf).and_then(|()| self.sync());
        self.pending_sync = Some((buf, res));
        Ok(())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.pending_sync.take()
    }

    fn wait_write_sync(&mut self, _timeout: Duration) {}

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct SealedAtomicFile {
    inner: Box<dyn File>,
    ctx: BlockContext,
    sealing: DiskStoreSealing,
    pending_sync: Option<(IoBuf, io::Result<()>)>,
}

impl SealedAtomicFile {
    fn read_plain(&self, direct: bool) -> io::Result<Vec<u8>> {
        let phys_len = self.inner.len()?;
        if phys_len == 0 {
            return Ok(Vec::new());
        }
        let phys_usize = usize::try_from(phys_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "sealed metadata file too large")
        })?;
        if phys_usize < SEALED_BLOCK_OVERHEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed metadata file shorter than header overhead",
            ));
        }
        let mut raw = vec![0u8; phys_usize];
        let mut done = 0usize;
        while done < raw.len() {
            let n = if direct {
                self.inner.read_direct(done as u64, &mut raw[done..])?
            } else {
                self.inner.read_at(done as u64, &mut raw[done..])?
            };
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            done += n;
        }
        let mut plain = vec![0u8; phys_usize - SEALED_BLOCK_OVERHEAD];
        self.sealing
            .open_blob(self.ctx, &raw, &mut plain)
            .map_err(seal_err_to_io)?;
        Ok(plain)
    }
}

impl File for SealedAtomicFile {
    fn len(&self) -> io::Result<u64> {
        let phys_len = self.inner.len()?;
        if phys_len == 0 {
            return Ok(0);
        }
        phys_len
            .checked_sub(SEALED_BLOCK_OVERHEAD as u64)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sealed metadata file shorter than header overhead",
                )
            })
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut plain = self.read_plain(false)?;
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= plain.len() {
            plain.fill(0);
            return Ok(0);
        }
        let take = (plain.len() - off).min(buf.len());
        buf[..take].copy_from_slice(&plain[off..off + take]);
        plain.fill(0);
        Ok(take)
    }

    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let _ = self.inner.direct_read_align()?;
        if buf.is_empty() {
            return Ok(0);
        }
        let mut plain = self.read_plain(true)?;
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= plain.len() {
            plain.fill(0);
            return Ok(0);
        }
        let take = (plain.len() - off).min(buf.len());
        buf[..take].copy_from_slice(&plain[off..off + take]);
        plain.fill(0);
        Ok(take)
    }

    fn direct_read_align(&self) -> io::Result<usize> {
        self.inner.direct_read_align()
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut plain = if offset == 0 && self.inner.len()? == 0 {
            data.to_vec()
        } else {
            let mut cur = self.read_plain(false)?;
            let off = usize::try_from(offset)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
            let end = off
                .checked_add(data.len())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
            if end > cur.len() {
                cur.resize(end, 0);
            }
            cur[off..end].copy_from_slice(data);
            cur
        };
        let sealed = self
            .sealing
            .seal_blob(self.ctx, &plain)
            .map_err(seal_err_to_io)?;
        plain.fill(0);
        self.inner.set_len(0)?;
        self.inner.write_at(0, &sealed)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        if len == 0 {
            return self.inner.set_len(0);
        }
        let mut cur = self.read_plain(false)?;
        let n = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
        cur.resize(n, 0);
        let sealed = self
            .sealing
            .seal_blob(self.ctx, &cur)
            .map_err(seal_err_to_io)?;
        cur.fill(0);
        self.inner.set_len(0)?;
        self.inner.write_at(0, &sealed)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        if self.pending_sync.is_some() {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let res = self.write_at(offset, &buf).and_then(|()| self.sync());
        self.pending_sync = Some((buf, res));
        Ok(())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.pending_sync.take()
    }

    fn wait_write_sync(&mut self, _timeout: Duration) {}

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::DataBlockBuilder;
    use crate::format::TableSettings;

    /// Minimal deterministic XOR-plus-tag test sealer to verify `zr-state` stays
    /// crypto-agnostic while preserving sorted lookups and withholding semantics.
    struct MockSealer {
        active_gens: Mutex<BTreeMap<BlockScope, u32>>,
        floors: Mutex<BTreeMap<BlockScope, u32>>,
        withheld: Mutex<BTreeMap<BlockScope, bool>>,
    }

    impl MockSealer {
        fn new() -> MockSealer {
            MockSealer {
                active_gens: Mutex::new(BTreeMap::new()),
                floors: Mutex::new(BTreeMap::new()),
                withheld: Mutex::new(BTreeMap::new()),
            }
        }

        fn set_gen(&self, scope: BlockScope, key_gen: u32) {
            self.active_gens.lock().unwrap().insert(scope, key_gen);
        }

        fn raise_floor(&self, scope: BlockScope, min_gen: u32) {
            self.floors.lock().unwrap().insert(scope, min_gen);
        }

        fn set_withheld(&self, scope: BlockScope, w: bool) {
            self.withheld.lock().unwrap().insert(scope, w);
        }

        fn mask_byte(hdr: &BlockSealHeader, ctx: &BlockContext, idx: usize) -> u8 {
            let h = hdr.encode_framed();
            let c = ctx.encode();
            h[idx % h.len()] ^ c[idx % c.len()] ^ (hdr.key_gen as u8) ^ 0x5A
        }

        fn tag(hdr: &BlockSealHeader, ctx: &BlockContext, ct: &[u8]) -> [u8; SEALED_TAG_LEN] {
            let mut acc = [0xA5u8; SEALED_TAG_LEN];
            for (i, &b) in hdr.encode_framed().iter().enumerate() {
                acc[i % SEALED_TAG_LEN] ^= b.rotate_left((i % 7) as u32);
            }
            for (i, &b) in ctx.encode().iter().enumerate() {
                acc[i % SEALED_TAG_LEN] = acc[i % SEALED_TAG_LEN].wrapping_add(b);
            }
            for (i, &b) in ct.iter().enumerate() {
                acc[i % SEALED_TAG_LEN] ^= b;
            }
            acc
        }
    }

    impl BlockSealer for MockSealer {
        fn seal_block(
            &self,
            scope: BlockScope,
            context: BlockContext,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, BlockSealError> {
            let key_gen = self.active_gen(scope)?;
            let hdr = BlockSealHeader::new(scope.namespace_id, scope.key_scope, key_gen, 1);
            let mut out = Vec::with_capacity(SEALED_BLOCK_OVERHEAD + plaintext.len());
            out.extend_from_slice(&hdr.encode_framed());
            out.extend_from_slice(&[0x11u8; SEALED_NONCE_LEN]);
            let ct_start = out.len();
            for (i, &b) in plaintext.iter().enumerate() {
                out.push(b ^ Self::mask_byte(&hdr, &context, i));
            }
            let tag = Self::tag(&hdr, &context, &out[ct_start..]);
            out.extend_from_slice(&tag);
            Ok(out)
        }

        fn open_block(
            &self,
            context: BlockContext,
            sealed: &[u8],
            out: &mut [u8],
        ) -> Result<BlockSealHeader, BlockSealError> {
            if sealed.len() < SEALED_BLOCK_OVERHEAD {
                return Err(BlockSealError::CorruptFrame("too short"));
            }
            let (hdr, rest) = BlockSealHeader::decode_framed(sealed)?;
            if *self
                .withheld
                .lock()
                .unwrap()
                .get(&hdr.scope())
                .unwrap_or(&false)
            {
                return Err(BlockSealError::KeyWithheld {
                    namespace_id: hdr.namespace_id,
                    key_scope: hdr.key_scope,
                    key_gen: hdr.key_gen,
                });
            }
            let ct_len = rest.len() - SEALED_NONCE_LEN - SEALED_TAG_LEN;
            if out.len() != ct_len {
                return Err(BlockSealError::BufferLength {
                    expected: ct_len,
                    actual: out.len(),
                });
            }
            let ct = &rest[SEALED_NONCE_LEN..SEALED_NONCE_LEN + ct_len];
            let tag = &rest[SEALED_NONCE_LEN + ct_len..];
            if tag != Self::tag(&hdr, &context, ct) {
                return Err(BlockSealError::Authentication);
            }
            for (i, &b) in ct.iter().enumerate() {
                out[i] = b ^ Self::mask_byte(&hdr, &context, i);
            }
            Ok(hdr)
        }

        fn needs_reencrypt(&self, header: &BlockSealHeader) -> bool {
            let floor = self
                .floors
                .lock()
                .unwrap()
                .get(&header.scope())
                .copied()
                .unwrap_or(0);
            header.key_gen < floor
        }

        fn active_gen(&self, scope: BlockScope) -> Result<u32, BlockSealError> {
            let key_gen = self.active_gens.lock().unwrap().get(&scope).copied();
            if *self.withheld.lock().unwrap().get(&scope).unwrap_or(&false) {
                return Err(BlockSealError::KeyWithheld {
                    namespace_id: scope.namespace_id,
                    key_scope: scope.key_scope,
                    key_gen: key_gen.unwrap_or(0),
                });
            }
            key_gen.ok_or(BlockSealError::UnknownKey {
                namespace_id: scope.namespace_id,
                key_scope: scope.key_scope,
                key_gen: 0,
            })
        }
    }

    fn key(table: u16, suffix: &[u8]) -> Vec<u8> {
        let mut out = table.to_be_bytes().to_vec();
        out.extend_from_slice(suffix);
        out
    }

    #[test]
    fn sealed_data_block_hides_keys_on_disk_and_preserves_binary_search() {
        let sealer = MockSealer::new();
        let scope = BlockScope::new(NamespaceId::new(1), KeyScopeId::new(2));
        sealer.set_gen(scope, 1);

        let bs = 4096;
        let run_id = FileId::new(1, 0, 0).unwrap();
        let mut plain = vec![0u8; bs];
        let mut b = DataBlockBuilder::new(bs);
        assert!(b.add(&mut plain, Op::Put, &key(1, b"alpha-secret"), b"val-a"));
        assert!(b.add(&mut plain, Op::Put, &key(1, b"beta-secret"), b"val-b"));
        assert!(b.add(&mut plain, Op::Put, &key(1, b"gamma-secret"), b"val-c"));
        b.finish(&mut plain, run_id, 0);

        let sealed = seal_data_block(&sealer, scope, run_id, 0, &plain).unwrap();
        assert!(!sealed.windows(12).any(|w| w == b"alpha-secret"));

        let (opened, hdr) = open_data_block(&sealer, run_id, 0, &sealed).unwrap();
        assert_eq!(hdr.key_gen, 1);
        let db = DataBlock::parse(&opened, run_id, 0).unwrap();
        assert_eq!(db.get(&key(1, b"beta-secret")).unwrap().value, b"val-b");
    }

    #[test]
    fn sealed_run_compaction_reencrypts_and_withholding_isolates_scopes() {
        let sealer = MockSealer::new();
        let s1 = BlockScope::new(NamespaceId::new(1), KeyScopeId::new(10));
        let s2 = BlockScope::new(NamespaceId::new(1), KeyScopeId::new(20));
        sealer.set_gen(s1, 1);
        sealer.set_gen(s2, 1);

        let settings = Settings {
            block_size: 4096,
            tables: vec![TableSettings::records(1)],
            ..Settings::default()
        };

        let build_run = |id, scope, k: &[u8], v: &[u8]| {
            let spec = RunSpec {
                id,
                level: 0,
                last_level: false,
                last: true,
                first_position: 1,
                last_position: 1,
                inputs: Vec::new(),
            };
            let mut rb = RunBuilder::with_capacity(spec, &settings, 16384);
            rb.add(Op::Put, k, v).unwrap();
            rb.finish_sealed(scope, &sealer).unwrap()
        };

        let r1 = build_run(FileId::new(1, 0, 0).unwrap(), s1, &key(1, b"k1"), b"v1");
        let r2 = build_run(FileId::new(1, 0, 1).unwrap(), s2, &key(1, b"k2"), b"v2");

        // Rotate both scopes to gen 2, raise floor to 2, and withhold s1 only.
        sealer.set_gen(s1, 2);
        sealer.set_gen(s2, 2);
        sealer.raise_floor(s1, 2);
        sealer.raise_floor(s2, 2);
        sealer.set_withheld(s1, true);
        assert!(r2.needs_reencrypt(&sealer).unwrap());

        let report = compact_scopes_with_set_aside(
            vec![
                ScopeCompactionJob {
                    inputs: vec![&r1],
                    spec: RunSpec {
                        id: FileId::new(2, 1, 0).unwrap(),
                        level: 1,
                        last_level: false,
                        last: true,
                        first_position: 1,
                        last_position: 1,
                        inputs: vec![r1.id],
                    },
                    opts: SealedCompactionOptions::default(),
                },
                ScopeCompactionJob {
                    inputs: vec![&r2],
                    spec: RunSpec {
                        id: FileId::new(2, 2, 0).unwrap(),
                        level: 1,
                        last_level: false,
                        last: true,
                        first_position: 1,
                        last_position: 1,
                        inputs: vec![r2.id],
                    },
                    opts: SealedCompactionOptions::default(),
                },
            ],
            &settings,
            &sealer,
        )
        .unwrap();

        assert_eq!(report.set_aside.len(), 1);
        assert_eq!(
            report.set_aside[0],
            SetAside::Withheld {
                namespace_id: s1.namespace_id,
                key_scope: s1.key_scope,
                key_gen: 2,
            }
        );
        assert_eq!(report.compacted.len(), 1);
        let (comp_scope, outcome) = &report.compacted[0];
        assert_eq!(*comp_scope, s2);
        assert!(outcome.reencrypted);
        assert_eq!(outcome.output_key_gen, 2);
        let new_r2 = outcome.output.as_ref().unwrap();
        assert!(!new_r2.needs_reencrypt(&sealer).unwrap());
        let opened = SealedRun::open(new_r2, &sealer).unwrap();
        assert_eq!(
            opened.get(None, &key(1, b"k2")).unwrap(),
            Found::Entry {
                op: Op::Put,
                value: b"v2".to_vec(),
            }
        );
    }

    /// Two runs of one id and one layout, of scopes `a` and `b`, holding the
    /// same keys with values of `a` and `b` bytes.
    fn twin_runs(
        sealer: &MockSealer,
        a: BlockScope,
        b: BlockScope,
    ) -> (SealedRunImage, SealedRunImage, Vec<Vec<u8>>) {
        let settings = Settings {
            block_size: 4096,
            tables: vec![TableSettings::records(1)],
            ..Settings::default()
        };
        let keys: Vec<Vec<u8>> = (0..200u32)
            .map(|i| key(1, format!("k{i:05}").as_bytes()))
            .collect();
        let build = |scope, fill: u8| {
            let spec = RunSpec {
                id: FileId::new(1, 0, 0).unwrap(),
                level: 0,
                last_level: false,
                last: true,
                first_position: 1,
                last_position: 1,
                inputs: Vec::new(),
            };
            let mut rb = RunBuilder::with_capacity(spec, &settings, 1 << 16);
            for k in &keys {
                rb.add(Op::Put, k, &[fill; 100]).unwrap();
            }
            rb.finish_sealed(scope, sealer).unwrap()
        };
        let (ra, rb) = (build(a, b'a'), build(b, b'b'));
        assert_eq!(ra.id, rb.id);
        assert_eq!(ra.total_blocks, rb.total_blocks);
        assert!(ra.total_blocks > 3);
        (ra, rb, keys)
    }

    /// `run` with its slots `slots` taken from `other`.
    fn spliced(
        run: &SealedRunImage,
        other: &SealedRunImage,
        slots: std::ops::Range<u32>,
    ) -> SealedRunImage {
        let sbs = run.sealed_block_size();
        let mut out = run.clone();
        for slot in slots {
            let at = slot as usize * sbs;
            out.bytes[at..at + sbs].copy_from_slice(&other.bytes[at..at + sbs]);
        }
        out
    }

    fn is_scope_mismatch(err: &SealedRunError, a: BlockScope, b: BlockScope) -> bool {
        matches!(
            err,
            SealedRunError::Seal(BlockSealError::ScopeMismatch { expected, found })
                if *expected == a && *found == b
        )
    }

    #[test]
    fn a_block_of_another_scope_at_the_same_slot_of_a_run_of_the_same_id_is_refused() {
        let sealer = MockSealer::new();
        let a = BlockScope::new(NamespaceId::new(1), KeyScopeId::new(10));
        let b = BlockScope::new(NamespaceId::new(2), KeyScopeId::new(10));
        sealer.set_gen(a, 1);
        sealer.set_gen(b, 1);
        let (ra, rb, keys) = twin_runs(&sealer, a, b);

        // One data block of b's run in a's: the run opens, and no read hands
        // on what b's block holds. A scan reads the block with no checksum
        // the run's index names for it.
        let one = spliced(&ra, &rb, 1..2);
        let run = SealedRun::open(&one, &sealer).unwrap();
        let scans = [
            run.scan_range(&key(1, b""), None),
            run.scan_prefix(&key(1, b"k")),
        ];
        for scan in scans {
            match scan {
                Ok(entries) => panic!(
                    "a scan handed on {} entries of the other scope",
                    entries.iter().filter(|e| e.value == [b'b'; 100]).count()
                ),
                Err(err) => assert!(is_scope_mismatch(&err, a, b), "{err}"),
            }
        }
        let mut refused = 0;
        for k in &keys {
            match run.get(None, k) {
                Ok(Found::Entry { value, .. }) => assert_eq!(value, [b'a'; 100], "{k:?}"),
                Ok(other) => panic!("{k:?}: {other:?}"),
                Err(err) => {
                    assert!(is_scope_mismatch(&err, a, b), "{err}");
                    refused += 1;
                }
            }
        }
        assert!(refused > 0, "no read met the block of the other scope");

        // Every block of b's run but the first, which names the run's
        // scope: it does not open.
        let all = spliced(&ra, &rb, 1..ra.total_blocks);
        assert_eq!(all.scope, a);
        match SealedRun::open(&all, &sealer) {
            Err(err) => assert!(is_scope_mismatch(&err, a, b), "{err}"),
            Ok(run) => {
                let err = run.scan_range(&key(1, b""), None).unwrap_err();
                assert!(is_scope_mismatch(&err, a, b), "{err}");
            }
        }

        // The runs as they were still read whole.
        for (image, fill) in [(&ra, b'a'), (&rb, b'b')] {
            let run = SealedRun::open(image, &sealer).unwrap();
            let entries = run.scan_range(&key(1, b""), None).unwrap();
            assert_eq!(entries.len(), keys.len());
            assert!(entries.iter().all(|e| e.value == [fill; 100]));
        }
    }
}
