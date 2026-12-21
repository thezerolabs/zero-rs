//! The sealed form: what sealed bytes look like and how they are made and
//! opened.
//!
//! # The sealed form
//!
//! Version 1 (`0x01`, legacy context-free), version 2 (`0x02`,
//! context-bound), and version 3 (`0x03`, context-bound with per-fact record
//! position) share the same 33-byte envelope overhead:
//!
//! ```text
//! bytes  field
//! 1      version: 0x01 (v1), 0x02 (v2), or 0x03 (v3)
//! 4      key id, big-endian
//! 12     nonce
//! n      ciphertext, exactly as long as the plaintext
//! 16     authentication tag
//! ```
//!
//! A sealed item is therefore 33 bytes longer than its plaintext, and the
//! shortest one, for an empty plaintext, is 33 bytes.
//!
//! The key id names a key in the [`KeyRing`] or [`KeyStore`], and with it the
//! cipher: AES-256-GCM or ChaCha20-Poly1305, each with a 256-bit key, the
//! 96-bit nonce from the header, and a 128-bit tag.
//!
//! # Additional authenticated data
//!
//! Associated data is derived at seal and open time and never stored on disk:
//!
//! * **Version 1 (legacy, 6 bytes):** `0x01 || kind (1 B: 1 fact, 2 reply, 3 snapshot) || key_id (4 B big-endian)`.
//!   Authenticates the envelope header and item kind, but not its storage
//!   context.
//! * **Version 2 (context-bound, little-endian integers):**
//!   - Fact: `b"zr-seal-fact-v2" || key_id: u32 || partition: u32 || lsn: u64 || key_len: u32 || key`
//!   - Reply: `b"zr-seal-reply-v2" || key_id: u32 || partition: u32 || lsn: u64 || key_len: u32 || key`
//!   - Snapshot: `b"zr-seal-snap-v2" || key_id: u32 || partition: u32 || lsn: u64`
//! * **Version 3 (context-bound with fact position, little-endian integers):**
//!   - Fact: `b"zr-seal-fact-v3" || key_id: u32 || partition: u32 || lsn: u64 || fact_index: u32 || fact_count: u32 || key_len: u32 || key`
//!   - Reply: `b"zr-seal-reply-v3" || key_id: u32 || partition: u32 || lsn: u64 || key_len: u32 || key`
//!   - Snapshot: `b"zr-seal-snap-v3" || key_id: u32 || partition: u32 || lsn: u64`
//!
//! Under version 3, duplicating, swapping, or dropping sealed facts within a
//! multi-fact record also fails authentication because `(fact_index, fact_count)`
//! is bound into each fact's AAD. Legacy version-1 and version-2 items remain
//! readable through [`open_with_context`] and [`open_snapshot_with_context`]
//! (subject to [`KeyStore::allows_v1`] for version 1), while the context-free
//! [`open`] refuses version 2 and version 3 with [`OpenError::Version`].
//!
//! # What stays in the clear
//!
//! The length of the plaintext is visible, as are the version, key id, nonce,
//! and everything the store keeps beside the sealed bytes, such as routing
//! keys and timestamps. Under version 1 alone, nothing ties an item to its
//! place in the log or snapshot store.

use std::fmt;

use aws_lc_rs::aead;
use zr_core::{CodecCtx, CodecError, DecodeOutcome, PartitionId, Position, SnapshotCtx};

use crate::keys::{KeyLookup, KeyRing, KeyStore};
use crate::nonce::{NONCE_LEN, NonceSource};

/// The legacy version-1 byte (context-free envelope).
pub const VERSION: u8 = 1;

/// The version-2 byte (context-bound envelope authenticating partition,
/// position, domain, and — for facts and replies — routing key).
pub const VERSION_V2: u8 = 2;

/// The version-3 byte (context-bound envelope additionally authenticating
/// `(fact_index, fact_count)` inside a multi-fact record for facts).
pub const VERSION_V3: u8 = 3;

/// Domain tag prefixed to version-2 associated data for facts.
pub const DOMAIN_FACT_V2: &[u8] = b"zr-seal-fact-v2";

/// Domain tag prefixed to version-2 associated data for replies.
pub const DOMAIN_REPLY_V2: &[u8] = b"zr-seal-reply-v2";

/// Domain tag prefixed to version-2 associated data for snapshots.
pub const DOMAIN_SNAP_V2: &[u8] = b"zr-seal-snap-v2";

/// Domain tag prefixed to version-3 associated data for facts.
pub const DOMAIN_FACT_V3: &[u8] = b"zr-seal-fact-v3";

/// Domain tag prefixed to version-3 associated data for replies.
pub const DOMAIN_REPLY_V3: &[u8] = b"zr-seal-reply-v3";

/// Domain tag prefixed to version-3 associated data for snapshots.
pub const DOMAIN_SNAP_V3: &[u8] = b"zr-seal-snap-v3";

/// Maximum version-2 or version-3 AAD bytes encoded on the stack without heap
/// allocation: `16` (longest domain) + `4` (key id) + `4` (partition) + `8`
/// (LSN) + `4` (fact index) + `4` (fact count) + `4` (key len) + `256`
/// (routing key).
const AAD_STACK_CAP: usize = 16 + 4 + 4 + 8 + 4 + 4 + 4 + 256;

/// The bytes in front of the ciphertext: version, key id and nonce.
pub const HEADER_LEN: usize = 1 + 4 + NONCE_LEN;

/// The length of the authentication tag after the ciphertext.
pub const TAG_LEN: usize = 16;

/// How much longer a sealed item is than its plaintext.
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// What a sealed item is. Bytes sealed as one kind do not open as another.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// An encoded fact, as the log stores it.
    Fact = 1,
    /// An encoded reply, as the log stores it for repeated commands.
    Reply = 2,
    /// A snapshot of a partition's state.
    Snapshot = 3,
}

/// Why bytes could not be sealed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SealError {
    /// The nonce source has no nonces left.
    NoNonce,
    /// The plaintext is longer than the cipher can seal under one nonce.
    TooLong,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealError::NoNonce => "the nonce source has no nonces left",
            SealError::TooLong => "the plaintext is too long to seal",
        })
    }
}

impl std::error::Error for SealError {}

/// Why bytes could not be opened.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// There are fewer bytes than the shortest sealed item has.
    TooShort,
    /// The version byte is not one this crate reads.
    Version(u8),
    /// The key ring holds no key with the id the bytes name.
    UnknownKey(u32),
    /// The bytes are not what the key sealed as this kind: they were
    /// changed, cut, sealed as another kind or sealed with another key.
    Authentication,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::TooShort => f.write_str("sealed bytes are too short"),
            OpenError::Version(version) => {
                write!(f, "sealed bytes have unknown version {version}")
            }
            OpenError::UnknownKey(id) => write!(f, "sealed with key {id}, which is not held"),
            OpenError::Authentication => f.write_str("sealed bytes failed authentication"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<OpenError> for CodecError {
    fn from(error: OpenError) -> CodecError {
        CodecError::new(error.to_string())
    }
}

/// The additional authenticated data for an item of `kind` under key `id`.
fn aad(kind: Kind, id: u32) -> aead::Aad<[u8; 6]> {
    let id = id.to_be_bytes();
    aead::Aad::from([VERSION, kind as u8, id[0], id[1], id[2], id[3]])
}

/// A sealed item in the making: its header is in the buffer, and the
/// plaintext is to be appended and then sealed where it lies.
pub(crate) struct Draft<'k> {
    key: &'k aead::LessSafeKey,
    id: u32,
    kind: Kind,
    nonce: [u8; NONCE_LEN],
    /// Where the header starts in the buffer.
    start: usize,
    header: [u8; HEADER_LEN],
}

/// A new sealed item whose header is to start at `start` in the buffer.
fn draft<'k, N: NonceSource + ?Sized>(
    keys: &'k KeyRing,
    nonces: &N,
    kind: Kind,
    start: usize,
) -> Result<Draft<'k>, SealError> {
    let nonce = nonces.next_nonce().ok_or(SealError::NoNonce)?;
    let (id, key) = keys.current_key();
    let mut header = [0u8; HEADER_LEN];
    header[0] = VERSION;
    header[1..5].copy_from_slice(&id.to_be_bytes());
    header[5..].copy_from_slice(&nonce);
    Ok(Draft {
        key,
        id,
        kind,
        nonce,
        start,
        header,
    })
}

/// Appends the header of a new sealed item to `out`. The caller appends the
/// plaintext and calls [`finish`].
pub(crate) fn begin<'k, N: NonceSource + ?Sized>(
    keys: &'k KeyRing,
    nonces: &N,
    kind: Kind,
    out: &mut Vec<u8>,
) -> Result<Draft<'k>, SealError> {
    let draft = draft(keys, nonces, kind, out.len())?;
    out.extend_from_slice(&draft.header);
    Ok(draft)
}

/// Seals everything in `out` after the draft's header, where it lies, and
/// appends the tag. On an error from the cipher `out` is cut back to where
/// the draft began, so no plaintext is left in it.
///
/// The header must be in `out` where the draft began, as every caller puts
/// it just before: no application's encoder runs between the two, for each
/// writes into a buffer that holds nothing of the header.
pub(crate) fn finish(draft: Draft<'_>, out: &mut Vec<u8>) -> Result<(), SealError> {
    let body = draft.start + HEADER_LEN;
    debug_assert!(
        out.get(draft.start..body) == Some(&draft.header[..]),
        "the header of a sealed item is not where it was put"
    );
    let nonce = aead::Nonce::assume_unique_for_key(draft.nonce);
    match draft
        .key
        .seal_in_place_separate_tag(nonce, aad(draft.kind, draft.id), &mut out[body..])
    {
        Ok(tag) => {
            out.extend_from_slice(tag.as_ref());
            Ok(())
        }
        Err(_) => {
            out.truncate(draft.start);
            Err(SealError::TooLong)
        }
    }
}

/// Drops a draft: cuts `out` back to where the draft began.
#[cfg(test)]
pub(crate) fn abandon(draft: Draft<'_>, out: &mut Vec<u8>) {
    out.truncate(draft.start);
}

/// Seals `plain` as an item of `kind` under the ring's current key and
/// appends the sealed form to `out`. On an error nothing is appended.
pub fn seal<N: NonceSource + ?Sized>(
    keys: &KeyRing,
    nonces: &N,
    kind: Kind,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SealError> {
    let draft = begin(keys, nonces, kind, out)?;
    out.extend_from_slice(plain);
    finish(draft, out)
}

/// Opens bytes that were sealed as an item of `kind` and returns the
/// plaintext.
///
/// Fails, and never panics, if the bytes are too short, name a version or a
/// key this ring does not know, or are not exactly what that key sealed as
/// this kind. The tag is compared in constant time. The only memory taken is
/// for the plaintext, which is 33 bytes shorter than the input.
pub fn open(keys: &KeyRing, kind: Kind, sealed: &[u8]) -> Result<Vec<u8>, OpenError> {
    let (version, id, nonce, rest) = match sealed {
        [version, i0, i1, i2, i3, rest @ ..] if rest.len() >= NONCE_LEN + TAG_LEN => {
            let (nonce, rest) = rest.split_at(NONCE_LEN);
            let id = u32::from_be_bytes([*i0, *i1, *i2, *i3]);
            (*version, id, nonce, rest)
        }
        _ => return Err(OpenError::TooShort),
    };
    if version != VERSION {
        return Err(OpenError::Version(version));
    }
    let key = keys.get(id).ok_or(OpenError::UnknownKey(id))?;
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
    let nonce =
        aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| OpenError::Authentication)?;
    let mut plain = ciphertext.to_vec();
    key.open_in_place_separate_tag(nonce, aad(kind, id), tag, &mut plain)
        .map_err(|_| OpenError::Authentication)?;
    Ok(plain)
}

/// The id of the key that sealed these bytes, read from the header without
/// opening anything. `None` if the bytes are too short to be a sealed item
/// or have another version.
///
/// It tells which key an item needs, for example when checking whether an
/// old key is still in use before removing it. The id is not authenticated
/// until the item is opened.
pub fn key_id(sealed: &[u8]) -> Option<u32> {
    match sealed {
        [VERSION, i0, i1, i2, i3, ..] if sealed.len() >= OVERHEAD => {
            Some(u32::from_be_bytes([*i0, *i1, *i2, *i3]))
        }
        _ => None,
    }
}

/// Unauthenticated header fields parsed from a version-1, version-2, or
/// version-3 envelope.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Envelope version (`VERSION` = 1, `VERSION_V2` = 2, or `VERSION_V3` = 3).
    pub version: u8,
    /// Big-endian key identifier stored in bytes `1..5`.
    pub key_id: u32,
    /// 96-bit nonce stored in bytes `5..17`.
    pub nonce: [u8; NONCE_LEN],
}

/// Parses the unauthenticated header of a version-1, version-2, or version-3
/// sealed item. Returns `None` if `sealed` is shorter than [`OVERHEAD`] or
/// carries any other version byte.
pub fn header(sealed: &[u8]) -> Option<Header> {
    let [version, i0, i1, i2, i3, rest @ ..] = sealed else {
        return None;
    };
    if (*version != VERSION && *version != VERSION_V2 && *version != VERSION_V3)
        || rest.len() < NONCE_LEN + TAG_LEN
    {
        return None;
    }
    let nonce: [u8; NONCE_LEN] = rest[..NONCE_LEN].try_into().ok()?;
    Some(Header {
        version: *version,
        key_id: u32::from_be_bytes([*i0, *i1, *i2, *i3]),
        nonce,
    })
}

/// The id of the key that sealed a version-1, version-2, or version-3 item,
/// read from its header without opening anything. Returns `None` if the bytes
/// are too short or carry an unsupported version.
///
/// Use [`key_id`] when only version-1 envelopes should be recognized.
pub fn key_id_any(sealed: &[u8]) -> Option<u32> {
    header(sealed).map(|h| h.key_id)
}

/// Storage context bound into a version-2 envelope's associated data.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AadContext<'a> {
    /// An encoded fact stored in a record.
    Fact(CodecCtx<'a>),
    /// An encoded reply stored in a record.
    Reply(CodecCtx<'a>),
    /// A snapshot of a partition's state through a log position.
    Snapshot(SnapshotCtx),
}

impl AadContext<'_> {
    /// Envelope item kind matching this context.
    #[inline]
    pub const fn kind(&self) -> Kind {
        match self {
            AadContext::Fact(_) => Kind::Fact,
            AadContext::Reply(_) => Kind::Reply,
            AadContext::Snapshot(_) => Kind::Snapshot,
        }
    }

    /// Partition identifier carried by this context.
    #[inline]
    pub const fn partition(&self) -> PartitionId {
        match self {
            AadContext::Fact(c) | AadContext::Reply(c) => c.partition,
            AadContext::Snapshot(s) => s.partition,
        }
    }

    /// Log position carried by this context.
    #[inline]
    pub const fn position(&self) -> Position {
        match self {
            AadContext::Fact(c) | AadContext::Reply(c) => c.position,
            AadContext::Snapshot(s) => s.position,
        }
    }

    /// Canonical version-2 domain separator bytes for this context.
    #[inline]
    pub const fn domain(&self) -> &'static [u8] {
        match self {
            AadContext::Fact(_) => DOMAIN_FACT_V2,
            AadContext::Reply(_) => DOMAIN_REPLY_V2,
            AadContext::Snapshot(_) => DOMAIN_SNAP_V2,
        }
    }

    /// Canonical version-3 domain separator bytes for this context.
    #[inline]
    pub const fn domain_v3(&self) -> &'static [u8] {
        match self {
            AadContext::Fact(_) => DOMAIN_FACT_V3,
            AadContext::Reply(_) => DOMAIN_REPLY_V3,
            AadContext::Snapshot(_) => DOMAIN_SNAP_V3,
        }
    }
}

/// Why an [`AadContext`] could not be encoded into canonical version-2 or
/// version-3 associated data.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContextError {
    /// `ctx.partition` disagreed with `ctx.position.partition`.
    PartitionMismatch {
        /// Partition recorded on the context itself.
        context: PartitionId,
        /// Partition embedded inside `position`.
        position: PartitionId,
    },
    /// Routing key length exceeded `u32::MAX` bytes.
    KeyTooLong,
    /// `ctx.fact_index` was not strictly less than `ctx.fact_count`.
    InvalidFactPosition {
        /// Zero-based fact index carried in the context.
        index: u32,
        /// Total fact count carried in the context.
        count: u32,
    },
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContextError::PartitionMismatch { context, position } => write!(
                f,
                "seal context partition {context} does not match position partition {position}"
            ),
            ContextError::KeyTooLong => {
                f.write_str("seal context routing key exceeds u32::MAX bytes")
            }
            ContextError::InvalidFactPosition { index, count } => write!(
                f,
                "seal context fact index {index} is out of bounds for fact count {count}"
            ),
        }
    }
}

impl std::error::Error for ContextError {}

/// Why context-bound version-2 sealing failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealV2Error {
    /// The nonce source has no nonces left.
    NoNonce,
    /// The plaintext is longer than the cipher can seal under one nonce.
    TooLong,
    /// The requested key identifier is not present in the key store.
    UnknownKey(u32),
    /// The requested key identifier was permanently erased and cannot seal new
    /// items.
    KeyErased {
        /// Identifier of the tombstoned key.
        id: u32,
        /// Position of the durable erasure record.
        by: Position,
    },
    /// The supplied [`AadContext`] was inconsistent or invalid.
    Context(ContextError),
}

impl fmt::Display for SealV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealV2Error::NoNonce => f.write_str("the nonce source has no nonces left"),
            SealV2Error::TooLong => f.write_str("the plaintext is too long to seal"),
            SealV2Error::UnknownKey(id) => write!(f, "seal key {id} is not held"),
            SealV2Error::KeyErased { id, by } => write!(
                f,
                "seal key {id} was erased at partition {} lsn {}",
                by.partition, by.lsn.0
            ),
            SealV2Error::Context(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SealV2Error {}

impl From<ContextError> for SealV2Error {
    fn from(err: ContextError) -> SealV2Error {
        SealV2Error::Context(err)
    }
}

/// Why context-bound envelope opening failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenV2Error {
    /// There are fewer bytes than [`OVERHEAD`].
    TooShort,
    /// The version byte is not accepted by this opener.
    Version(u8),
    /// The key store holds neither an active key nor a tombstone for this id.
    UnknownKey(u32),
    /// Tag verification failed: tampered bytes, truncated/trailing bytes, wrong
    /// key, wrong domain, wrong partition, wrong position, or wrong routing key.
    Authentication,
    /// The supplied [`AadContext`] was inconsistent or invalid.
    Context(ContextError),
    /// The item's key carries a tombstone whose position is not strictly after
    /// the item on the same partition, or the item is a snapshot referencing a
    /// tombstoned key.
    InvalidErasure {
        /// Identifier of the tombstoned key.
        id: u32,
        /// Position of the item being opened.
        item: Position,
        /// Erasure position recorded on the tombstone.
        erased_by: Position,
    },
}

impl fmt::Display for OpenV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenV2Error::TooShort => f.write_str("sealed bytes are too short"),
            OpenV2Error::Version(version) => {
                write!(f, "sealed bytes have unsupported version {version}")
            }
            OpenV2Error::UnknownKey(id) => write!(f, "sealed with key {id}, which is not held"),
            OpenV2Error::Authentication => f.write_str("sealed bytes failed authentication"),
            OpenV2Error::Context(err) => err.fmt(f),
            OpenV2Error::InvalidErasure {
                id,
                item,
                erased_by,
            } => write!(
                f,
                "key {id} tombstone at partition {} lsn {} is invalid for item at partition {} lsn {}",
                erased_by.partition, erased_by.lsn.0, item.partition, item.lsn.0
            ),
        }
    }
}

impl std::error::Error for OpenV2Error {}

impl From<ContextError> for OpenV2Error {
    fn from(err: ContextError) -> OpenV2Error {
        OpenV2Error::Context(err)
    }
}

impl From<OpenV2Error> for CodecError {
    fn from(error: OpenV2Error) -> CodecError {
        CodecError::new(error.to_string())
    }
}

fn validate_context(ctx: AadContext<'_>) -> Result<Option<u32>, ContextError> {
    let context = ctx.partition();
    let position = ctx.position().partition;
    if context != position {
        return Err(ContextError::PartitionMismatch { context, position });
    }
    match ctx {
        AadContext::Fact(c) | AadContext::Reply(c) => {
            let len = u32::try_from(c.key.len()).map_err(|_| ContextError::KeyTooLong)?;
            Ok(Some(len))
        }
        AadContext::Snapshot(_) => Ok(None),
    }
}

fn validate_context_v3(ctx: AadContext<'_>) -> Result<Option<u32>, ContextError> {
    let key_len = validate_context(ctx)?;
    if let AadContext::Fact(c) = ctx
        && c.fact_index >= c.fact_count
    {
        return Err(ContextError::InvalidFactPosition {
            index: c.fact_index,
            count: c.fact_count,
        });
    }
    Ok(key_len)
}

/// Appends the canonical length-delimited, domain-separated version-2
/// associated data for `ctx` and `key_id` to `out`.
///
/// Layout (all integers little-endian):
/// * Fact: `b"zr-seal-fact-v2" || key_id: u32 || partition: u32 || lsn: u64 || key_len: u32 || key`
/// * Reply: `b"zr-seal-reply-v2" || key_id: u32 || partition: u32 || lsn: u64 || key_len: u32 || key`
/// * Snapshot: `b"zr-seal-snap-v2" || key_id: u32 || partition: u32 || lsn: u64`
pub fn encode_aad_v2(
    ctx: AadContext<'_>,
    key_id: u32,
    out: &mut Vec<u8>,
) -> Result<(), ContextError> {
    let key_len = validate_context(ctx)?;
    write_aad_validated(ctx, VERSION_V2, key_id, key_len, out);
    Ok(())
}

/// Appends the canonical length-delimited, domain-separated version-3
/// associated data for `ctx` and `key_id` to `out`.
///
/// Layout (all integers little-endian):
/// * Fact: `b"zr-seal-fact-v3" || key_id: u32 || partition: u32 || lsn: u64 || fact_index: u32 || fact_count: u32 || key_len: u32 || key`
/// * Reply: `b"zr-seal-reply-v3" || key_id: u32 || partition: u32 || lsn: u64 || key_len: u32 || key`
/// * Snapshot: `b"zr-seal-snap-v3" || key_id: u32 || partition: u32 || lsn: u64`
pub fn encode_aad_v3(
    ctx: AadContext<'_>,
    key_id: u32,
    out: &mut Vec<u8>,
) -> Result<(), ContextError> {
    let key_len = validate_context_v3(ctx)?;
    write_aad_validated(ctx, VERSION_V3, key_id, key_len, out);
    Ok(())
}

fn write_aad_validated(
    ctx: AadContext<'_>,
    version: u8,
    key_id: u32,
    key_len: Option<u32>,
    out: &mut Vec<u8>,
) {
    let domain = if version == VERSION_V3 {
        ctx.domain_v3()
    } else {
        ctx.domain()
    };
    let id = key_id.to_le_bytes();
    let partition = ctx.partition().to_le_bytes();
    let lsn = ctx.position().lsn.0.to_le_bytes();
    match (ctx, key_len) {
        (AadContext::Fact(c), Some(klen)) if version == VERSION_V3 => {
            out.reserve(domain.len() + 4 + 4 + 8 + 4 + 4 + 4 + c.key.len());
            out.extend_from_slice(domain);
            out.extend_from_slice(&id);
            out.extend_from_slice(&partition);
            out.extend_from_slice(&lsn);
            out.extend_from_slice(&c.fact_index.to_le_bytes());
            out.extend_from_slice(&c.fact_count.to_le_bytes());
            out.extend_from_slice(&klen.to_le_bytes());
            out.extend_from_slice(c.key);
        }
        (AadContext::Fact(c) | AadContext::Reply(c), Some(klen)) => {
            out.reserve(domain.len() + 4 + 4 + 8 + 4 + c.key.len());
            out.extend_from_slice(domain);
            out.extend_from_slice(&id);
            out.extend_from_slice(&partition);
            out.extend_from_slice(&lsn);
            out.extend_from_slice(&klen.to_le_bytes());
            out.extend_from_slice(c.key);
        }
        _ => {
            out.reserve(domain.len() + 4 + 4 + 8);
            out.extend_from_slice(domain);
            out.extend_from_slice(&id);
            out.extend_from_slice(&partition);
            out.extend_from_slice(&lsn);
        }
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "inline stack buffer avoids heap allocation for typical keys and all snapshots"
)]
enum AadBuf {
    Stack {
        buf: [u8; AAD_STACK_CAP],
        len: usize,
    },
    Heap(Vec<u8>),
}

impl AadBuf {
    fn build(ctx: AadContext<'_>, version: u8, key_id: u32) -> Result<AadBuf, ContextError> {
        let key_len = if version == VERSION_V3 {
            validate_context_v3(ctx)?
        } else {
            validate_context(ctx)?
        };
        Self::build_validated(ctx, version, key_id, key_len)
    }

    fn build_validated(
        ctx: AadContext<'_>,
        version: u8,
        key_id: u32,
        key_len: Option<u32>,
    ) -> Result<AadBuf, ContextError> {
        let domain = if version == VERSION_V3 {
            ctx.domain_v3()
        } else {
            ctx.domain()
        };
        let fact_pos = match ctx {
            AadContext::Fact(c) if version == VERSION_V3 => Some((c.fact_index, c.fact_count)),
            _ => None,
        };
        let key = match ctx {
            AadContext::Fact(c) | AadContext::Reply(c) => Some(c.key),
            AadContext::Snapshot(_) => None,
        };
        let total = domain
            .len()
            .checked_add(16)
            .and_then(|n| {
                if fact_pos.is_some() {
                    n.checked_add(8)
                } else {
                    Some(n)
                }
            })
            .and_then(|n| match key {
                Some(k) => n.checked_add(4)?.checked_add(k.len()),
                None => Some(n),
            })
            .ok_or(ContextError::KeyTooLong)?;
        if total <= AAD_STACK_CAP {
            let mut buf = [0u8; AAD_STACK_CAP];
            let mut at = 0;
            buf[at..at + domain.len()].copy_from_slice(domain);
            at += domain.len();
            buf[at..at + 4].copy_from_slice(&key_id.to_le_bytes());
            at += 4;
            buf[at..at + 4].copy_from_slice(&ctx.partition().to_le_bytes());
            at += 4;
            buf[at..at + 8].copy_from_slice(&ctx.position().lsn.0.to_le_bytes());
            at += 8;
            if let Some((index, count)) = fact_pos {
                buf[at..at + 4].copy_from_slice(&index.to_le_bytes());
                at += 4;
                buf[at..at + 4].copy_from_slice(&count.to_le_bytes());
                at += 4;
            }
            if let (Some(k), Some(klen)) = (key, key_len) {
                buf[at..at + 4].copy_from_slice(&klen.to_le_bytes());
                at += 4;
                buf[at..at + k.len()].copy_from_slice(k);
                at += k.len();
            }
            Ok(AadBuf::Stack { buf, len: at })
        } else {
            let mut vec = Vec::with_capacity(total);
            write_aad_validated(ctx, version, key_id, key_len, &mut vec);
            Ok(AadBuf::Heap(vec))
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            AadBuf::Stack { buf, len } => &buf[..*len],
            AadBuf::Heap(vec) => vec.as_slice(),
        }
    }
}

/// A version-2 context-bound sealed item in the making: header and AAD are
/// validated before drawing a nonce, and the plaintext is sealed in place.
pub(crate) struct DraftV2<'k> {
    key: &'k aead::LessSafeKey,
    aad: AadBuf,
    nonce: [u8; NONCE_LEN],
    start: usize,
    header: [u8; HEADER_LEN],
}

fn draft_ctx<'k, K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &'k K,
    key_id: u32,
    version: u8,
    nonces: &N,
    ctx: AadContext<'_>,
    start: usize,
) -> Result<DraftV2<'k>, SealV2Error> {
    let aad = AadBuf::build(ctx, version, key_id)?;
    if let Some(by) = keys.tombstone_of(key_id) {
        return Err(SealV2Error::KeyErased { id: key_id, by });
    }
    let key = match keys.lookup(key_id) {
        KeyLookup::Key(k) => k,
        KeyLookup::Erased { by } => return Err(SealV2Error::KeyErased { id: key_id, by }),
        KeyLookup::Missing => return Err(SealV2Error::UnknownKey(key_id)),
    };
    let nonce = nonces.next_nonce().ok_or(SealV2Error::NoNonce)?;
    let mut header = [0u8; HEADER_LEN];
    header[0] = version;
    header[1..5].copy_from_slice(&key_id.to_be_bytes());
    header[5..].copy_from_slice(&nonce);
    Ok(DraftV2 {
        key: key.0,
        aad,
        nonce,
        start,
        header,
    })
}

/// Appends the version-2 header of a context-bound item to `out`.
#[cfg(test)]
pub(crate) fn begin_v2<'k, K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &'k K,
    nonces: &N,
    ctx: AadContext<'_>,
    out: &mut Vec<u8>,
) -> Result<DraftV2<'k>, SealV2Error> {
    let draft = draft_ctx(keys, keys.current_id(), VERSION_V2, nonces, ctx, out.len())?;
    out.extend_from_slice(&draft.header);
    Ok(draft)
}

/// Starts a version-2 context-bound item for an empty buffer without writing
/// the header yet; [`finish_v2_in_front`] puts the header in front and seals
/// in place.
#[cfg(test)]
pub(crate) fn begin_v2_in_front<'k, K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &'k K,
    nonces: &N,
    ctx: AadContext<'_>,
) -> Result<DraftV2<'k>, SealV2Error> {
    draft_ctx(keys, keys.current_id(), VERSION_V2, nonces, ctx, 0)
}

/// Appends the version-3 header of a context-bound item to `out`.
pub(crate) fn begin_v3<'k, K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &'k K,
    nonces: &N,
    ctx: AadContext<'_>,
    out: &mut Vec<u8>,
) -> Result<DraftV2<'k>, SealV2Error> {
    let draft = draft_ctx(keys, keys.current_id(), VERSION_V3, nonces, ctx, out.len())?;
    out.extend_from_slice(&draft.header);
    Ok(draft)
}

/// Starts a version-3 context-bound item for an empty buffer without writing
/// the header yet; [`finish_v2_in_front`] puts the header in front and seals
/// in place.
pub(crate) fn begin_v3_in_front<'k, K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &'k K,
    nonces: &N,
    ctx: AadContext<'_>,
) -> Result<DraftV2<'k>, SealV2Error> {
    draft_ctx(keys, keys.current_id(), VERSION_V3, nonces, ctx, 0)
}

/// Puts the version-2 header in front of the plaintext in `out`, seals in
/// place, and appends the tag. On cipher error, `out` is cleared.
pub(crate) fn finish_v2_in_front(draft: DraftV2<'_>, out: &mut Vec<u8>) -> Result<(), SealV2Error> {
    debug_assert_eq!(draft.start, 0);
    let len = out.len();
    out.reserve(HEADER_LEN + TAG_LEN);
    out.extend_from_slice(&draft.header);
    out.copy_within(..len, HEADER_LEN);
    out[..HEADER_LEN].copy_from_slice(&draft.header);
    finish_v2(draft, out)
}

/// Seals the plaintext in `out` after the version-2 header in place and
/// appends the tag. On cipher error, `out` is truncated back to `draft.start`.
pub(crate) fn finish_v2(draft: DraftV2<'_>, out: &mut Vec<u8>) -> Result<(), SealV2Error> {
    let body = draft.start + HEADER_LEN;
    debug_assert!(
        out.get(draft.start..body) == Some(&draft.header[..]),
        "the header of a sealed item is not where it was put"
    );
    let nonce = aead::Nonce::assume_unique_for_key(draft.nonce);
    match draft.key.seal_in_place_separate_tag(
        nonce,
        aead::Aad::from(draft.aad.as_slice()),
        &mut out[body..],
    ) {
        Ok(tag) => {
            out.extend_from_slice(tag.as_ref());
            Ok(())
        }
        Err(_) => {
            out.truncate(draft.start);
            Err(SealV2Error::TooLong)
        }
    }
}

/// Drops a version-2 draft, truncating `out` back to where it began.
pub(crate) fn abandon_v2(draft: DraftV2<'_>, out: &mut Vec<u8>) {
    out.truncate(draft.start);
}

/// Seals `plain` into a version-2 envelope bound to `ctx` using the store's
/// default current key ([`KeyStore::current_id`]), appending to `out`.
///
/// Validates `ctx` and key state before drawing a nonce. On error, `out` is
/// left unchanged.
pub fn seal_v2<K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &K,
    nonces: &N,
    ctx: AadContext<'_>,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SealV2Error> {
    seal_v2_with_key(keys, keys.current_id(), nonces, ctx, plain, out)
}

/// Seals `plain` into a version-2 envelope bound to `ctx` under explicit key
/// `key_id`, appending to `out`.
///
/// Validates `ctx` and verifies `key_id` is active (not missing or tombstoned)
/// before drawing a nonce. On error, `out` is left unchanged.
pub fn seal_v2_with_key<K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &K,
    key_id: u32,
    nonces: &N,
    ctx: AadContext<'_>,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SealV2Error> {
    seal_ctx_with_key(keys, key_id, VERSION_V2, nonces, ctx, plain, out)
}

/// Seals `plain` into a version-3 envelope bound to `ctx` (including
/// `(fact_index, fact_count)` for facts) using the store's default current key
/// ([`KeyStore::current_id`]), appending to `out`.
///
/// Validates `ctx` and key state before drawing a nonce. On error, `out` is
/// left unchanged.
pub fn seal_v3<K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &K,
    nonces: &N,
    ctx: AadContext<'_>,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SealV2Error> {
    seal_v3_with_key(keys, keys.current_id(), nonces, ctx, plain, out)
}

/// Seals `plain` into a version-3 envelope bound to `ctx` (including
/// `(fact_index, fact_count)` for facts) under explicit key `key_id`, appending
/// to `out`.
///
/// Validates `ctx` and verifies `key_id` is active (not missing or tombstoned)
/// before drawing a nonce. On error, `out` is left unchanged.
pub fn seal_v3_with_key<K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &K,
    key_id: u32,
    nonces: &N,
    ctx: AadContext<'_>,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SealV2Error> {
    seal_ctx_with_key(keys, key_id, VERSION_V3, nonces, ctx, plain, out)
}

fn seal_ctx_with_key<K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &K,
    key_id: u32,
    version: u8,
    nonces: &N,
    ctx: AadContext<'_>,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SealV2Error> {
    let aad_buf = AadBuf::build(ctx, version, key_id)?;
    if let Some(by) = keys.tombstone_of(key_id) {
        return Err(SealV2Error::KeyErased { id: key_id, by });
    }
    let key = match keys.lookup(key_id) {
        KeyLookup::Key(k) => k,
        KeyLookup::Erased { by } => return Err(SealV2Error::KeyErased { id: key_id, by }),
        KeyLookup::Missing => return Err(SealV2Error::UnknownKey(key_id)),
    };
    let needed = plain
        .len()
        .checked_add(OVERHEAD)
        .ok_or(SealV2Error::TooLong)?;
    let nonce_bytes = nonces.next_nonce().ok_or(SealV2Error::NoNonce)?;
    let start = out.len();
    out.reserve(needed);
    out.push(version);
    out.extend_from_slice(&key_id.to_be_bytes());
    out.extend_from_slice(&nonce_bytes);
    let body = start + HEADER_LEN;
    out.extend_from_slice(plain);
    let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);
    match key.0.seal_in_place_separate_tag(
        nonce,
        aead::Aad::from(aad_buf.as_slice()),
        &mut out[body..],
    ) {
        Ok(tag) => {
            out.extend_from_slice(tag.as_ref());
            Ok(())
        }
        Err(_) => {
            out.truncate(start);
            Err(SealV2Error::TooLong)
        }
    }
}

#[derive(Copy, Clone)]
enum OpenMode {
    OnlyV2,
    OnlyV3,
    AnyWithV1,
}

/// Opens a strict version-2 envelope verifying `ctx` and enforcing key
/// tombstone ordering (`item.partition == by.partition && item.lsn < by.lsn`).
///
/// Rejects version-1 and version-3 envelopes with [`OpenV2Error::Version`]. Use
/// [`open_with_context`] when version-1, version-2, and version-3 items must
/// be accepted.
pub fn open_v2<K: KeyStore + ?Sized>(
    keys: &K,
    ctx: AadContext<'_>,
    sealed: &[u8],
) -> Result<DecodeOutcome<Vec<u8>>, OpenV2Error> {
    open_ctx(keys, ctx, sealed, OpenMode::OnlyV2)
}

/// Opens a strict version-3 envelope verifying `ctx` (including
/// `(fact_index, fact_count)` for facts) and enforcing key tombstone ordering
/// (`item.partition == by.partition && item.lsn < by.lsn`).
///
/// Rejects version-1 and version-2 envelopes with [`OpenV2Error::Version`]. Use
/// [`open_with_context`] when version-1, version-2, and version-3 items must
/// be accepted.
pub fn open_v3<K: KeyStore + ?Sized>(
    keys: &K,
    ctx: AadContext<'_>,
    sealed: &[u8],
) -> Result<DecodeOutcome<Vec<u8>>, OpenV2Error> {
    open_ctx(keys, ctx, sealed, OpenMode::OnlyV3)
}

/// Opens a version-1, version-2, or version-3 envelope in context `ctx`.
///
/// * Version-3 items authenticate the full canonical version-3 associated data
///   derived from `ctx` and `key_id` (including `(fact_index, fact_count)` for
///   facts).
/// * Version-2 items authenticate the full canonical version-2 associated data
///   derived from `ctx` and `key_id`.
/// * Version-1 items require [`KeyStore::allows_v1`] for `(key_id, ctx.position())`
///   and authenticate the legacy 6-byte associated data for `ctx.kind()` and
///   `key_id`.
/// * For facts and replies whose key carries a tombstone at `by`, returns
///   [`DecodeOutcome::Erased`] when `by` lies strictly after `ctx.position()`
///   on the same partition, and [`OpenV2Error::InvalidErasure`] otherwise.
/// * Snapshots referencing a tombstoned key always return
///   [`OpenV2Error::InvalidErasure`].
pub fn open_with_context<K: KeyStore + ?Sized>(
    keys: &K,
    ctx: AadContext<'_>,
    sealed: &[u8],
) -> Result<DecodeOutcome<Vec<u8>>, OpenV2Error> {
    open_ctx(keys, ctx, sealed, OpenMode::AnyWithV1)
}

fn open_ctx<K: KeyStore + ?Sized>(
    keys: &K,
    ctx: AadContext<'_>,
    sealed: &[u8],
    mode: OpenMode,
) -> Result<DecodeOutcome<Vec<u8>>, OpenV2Error> {
    let key_len = match mode {
        OpenMode::OnlyV3 => validate_context_v3(ctx)?,
        OpenMode::OnlyV2 | OpenMode::AnyWithV1 => validate_context(ctx)?,
    };
    let (version, id, nonce, rest) = match sealed {
        [version, i0, i1, i2, i3, rest @ ..] if rest.len() >= NONCE_LEN + TAG_LEN => {
            let (nonce, rest) = rest.split_at(NONCE_LEN);
            let id = u32::from_be_bytes([*i0, *i1, *i2, *i3]);
            (*version, id, nonce, rest)
        }
        _ => return Err(OpenV2Error::TooShort),
    };
    let accepted = match mode {
        OpenMode::OnlyV2 => version == VERSION_V2,
        OpenMode::OnlyV3 => version == VERSION_V3,
        OpenMode::AnyWithV1 => version == VERSION_V3 || version == VERSION_V2 || version == VERSION,
    };
    if !accepted {
        return Err(OpenV2Error::Version(version));
    }
    if version == VERSION_V3 {
        validate_context_v3(ctx)?;
    }
    let lookup = keys.lookup(id);
    if matches!(lookup, KeyLookup::Missing) {
        return Err(OpenV2Error::UnknownKey(id));
    }
    if version == VERSION && !keys.allows_v1(id, ctx.position()) {
        return Err(OpenV2Error::Version(VERSION));
    }
    let key = match lookup {
        KeyLookup::Key(k) => k,
        KeyLookup::Missing => unreachable!(),
        KeyLookup::Erased { by } => {
            let item = ctx.position();
            if !matches!(ctx, AadContext::Snapshot(_))
                && by.partition == item.partition
                && item.lsn < by.lsn
            {
                return Ok(DecodeOutcome::Erased { by });
            }
            return Err(OpenV2Error::InvalidErasure {
                id,
                item,
                erased_by: by,
            });
        }
    };
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);
    let nonce =
        aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| OpenV2Error::Authentication)?;
    let mut plain = ciphertext.to_vec();
    if version == VERSION {
        key.0
            .open_in_place_separate_tag(nonce, aad(ctx.kind(), id), tag, &mut plain)
            .map_err(|_| OpenV2Error::Authentication)?;
    } else {
        let aad_buf = AadBuf::build_validated(ctx, version, id, key_len)?;
        key.0
            .open_in_place_separate_tag(nonce, aead::Aad::from(aad_buf.as_slice()), tag, &mut plain)
            .map_err(|_| OpenV2Error::Authentication)?;
    }
    Ok(DecodeOutcome::Value(plain))
}

/// Convenience helper sealing a partition snapshot into a version-2 envelope
/// bound to `ctx` (`partition` and `position`).
pub fn seal_snapshot_v2<K: KeyStore + ?Sized, N: NonceSource + ?Sized>(
    keys: &K,
    nonces: &N,
    ctx: SnapshotCtx,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), SealV2Error> {
    seal_v2(keys, nonces, AadContext::Snapshot(ctx), plain, out)
}

/// Convenience helper opening a version-1 or version-2 partition snapshot bound
/// to `ctx`. Version-2 snapshots offered for another partition or position fail
/// with [`OpenV2Error::Authentication`].
pub fn open_snapshot_with_context<K: KeyStore + ?Sized>(
    keys: &K,
    ctx: SnapshotCtx,
    sealed: &[u8],
) -> Result<Vec<u8>, OpenV2Error> {
    match open_with_context(keys, AadContext::Snapshot(ctx), sealed)? {
        DecodeOutcome::Value(plain) => Ok(plain),
        DecodeOutcome::Erased { by } => Err(OpenV2Error::InvalidErasure {
            id: key_id_any(sealed).unwrap_or(0),
            item: ctx.position,
            erased_by: by,
        }),
        _ => Err(OpenV2Error::Authentication),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Algorithm;
    use crate::nonce::CounterNonces;

    const KEY: [u8; 32] = [0x42; 32];

    fn ring(algorithm: Algorithm) -> KeyRing {
        KeyRing::new(0x0A0B_0C0D, algorithm, &KEY).unwrap()
    }

    fn nonces() -> CounterNonces {
        CounterNonces::new([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])
    }

    /// A source with nothing to give.
    struct Spent;

    impl NonceSource for Spent {
        fn next_nonce(&self) -> Option<[u8; NONCE_LEN]> {
            None
        }
    }

    #[test]
    fn the_sizes_are_what_the_documentation_says() {
        assert_eq!(HEADER_LEN, 17);
        assert_eq!(TAG_LEN, 16);
        assert_eq!(OVERHEAD, 33);
        assert_eq!(TAG_LEN, aead::MAX_TAG_LEN);
        assert_eq!(NONCE_LEN, aead::NONCE_LEN);
        assert_eq!(Kind::Fact as u8, 1);
        assert_eq!(Kind::Reply as u8, 2);
        assert_eq!(Kind::Snapshot as u8, 3);
    }

    #[test]
    fn the_layout_is_exactly_as_documented() {
        for (algorithm, aead_algorithm) in [
            (Algorithm::Aes256Gcm, &aead::AES_256_GCM),
            (Algorithm::ChaCha20Poly1305, &aead::CHACHA20_POLY1305),
        ] {
            let plain = b"the plaintext";
            let mut sealed = Vec::new();
            seal(&ring(algorithm), &nonces(), Kind::Reply, plain, &mut sealed).unwrap();

            assert_eq!(sealed.len(), plain.len() + 33);
            assert_eq!(sealed[0], 0x01);
            assert_eq!(&sealed[1..5], &[0x0A, 0x0B, 0x0C, 0x0D]);
            assert_eq!(&sealed[5..17], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

            // The same cipher, key, nonce and additional data, used
            // directly, give the same ciphertext and tag.
            let key = aead::LessSafeKey::new(aead::UnboundKey::new(aead_algorithm, &KEY).unwrap());
            let mut expected = plain.to_vec();
            let tag = key
                .seal_in_place_separate_tag(
                    aead::Nonce::assume_unique_for_key([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
                    aead::Aad::from([0x01, 0x02, 0x0A, 0x0B, 0x0C, 0x0D]),
                    &mut expected,
                )
                .unwrap();
            assert_eq!(&sealed[17..17 + plain.len()], &expected[..]);
            assert_eq!(&sealed[17 + plain.len()..], tag.as_ref());
            assert_ne!(&expected[..], &plain[..]);
        }
    }

    #[test]
    fn sealing_appends_and_leaves_what_was_there() {
        let ring = ring(Algorithm::Aes256Gcm);
        let mut out = b"already here".to_vec();
        seal(&ring, &nonces(), Kind::Fact, b"one", &mut out).unwrap();
        assert_eq!(&out[..12], b"already here");
        assert_eq!(out.len(), 12 + 3 + OVERHEAD);
        assert_eq!(open(&ring, Kind::Fact, &out[12..]).unwrap(), b"one");
    }

    #[test]
    fn a_failed_seal_appends_nothing() {
        let ring = ring(Algorithm::Aes256Gcm);
        let mut out = b"already here".to_vec();
        assert_eq!(
            seal(&ring, &Spent, Kind::Fact, b"one", &mut out),
            Err(SealError::NoNonce)
        );
        assert_eq!(out, b"already here");
    }

    /// No caller disturbs the header between putting it in the buffer and
    /// sealing, so `finish` has no error for it; a build with debug
    /// assertions stops at once if one ever did.
    #[cfg(debug_assertions)]
    #[test]
    fn a_draft_whose_header_was_disturbed_is_not_sealed() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let ring = ring(Algorithm::Aes256Gcm);
        let source = nonces();
        fn sealed(out: &mut Vec<u8>, draft: Draft<'_>) -> bool {
            catch_unwind(AssertUnwindSafe(|| finish(draft, out))).is_ok()
        }

        // The buffer was cleared and written from the start.
        let mut out = Vec::new();
        let draft = begin(&ring, &source, Kind::Fact, &mut out).unwrap();
        out.clear();
        out.extend_from_slice(b"plaintext that is longer than a header");
        assert!(!sealed(&mut out, draft), "a cleared buffer was sealed");

        // The buffer was cut short.
        let mut out = b"prefix".to_vec();
        let draft = begin(&ring, &source, Kind::Fact, &mut out).unwrap();
        out.truncate(8);
        assert!(!sealed(&mut out, draft), "a buffer cut short was sealed");

        // One header byte was overwritten.
        let mut out = Vec::new();
        let draft = begin(&ring, &source, Kind::Fact, &mut out).unwrap();
        out[9] ^= 1;
        out.extend_from_slice(b"plaintext");
        assert!(!sealed(&mut out, draft), "a changed header was sealed");
    }

    #[test]
    fn an_abandoned_draft_leaves_no_trace() {
        let ring = ring(Algorithm::Aes256Gcm);
        let mut out = b"prefix".to_vec();
        let draft = begin(&ring, &nonces(), Kind::Snapshot, &mut out).unwrap();
        out.extend_from_slice(b"half a snapshot");
        abandon(draft, &mut out);
        assert_eq!(out, b"prefix");
    }

    #[test]
    fn the_key_id_can_be_read_without_opening() {
        let mut sealed = Vec::new();
        seal(
            &ring(Algorithm::ChaCha20Poly1305),
            &nonces(),
            Kind::Fact,
            b"",
            &mut sealed,
        )
        .unwrap();
        assert_eq!(sealed.len(), OVERHEAD);
        assert_eq!(key_id(&sealed), Some(0x0A0B_0C0D));
        assert_eq!(key_id(&sealed[..OVERHEAD - 1]), None);
        assert_eq!(key_id(&[]), None);
        sealed[0] = 2;
        assert_eq!(key_id(&sealed), None);
    }

    #[test]
    fn errors_say_what_went_wrong() {
        let ring = ring(Algorithm::Aes256Gcm);
        let mut sealed = Vec::new();
        seal(&ring, &nonces(), Kind::Fact, b"plain", &mut sealed).unwrap();

        assert_eq!(open(&ring, Kind::Fact, &[]), Err(OpenError::TooShort));
        assert_eq!(
            open(&ring, Kind::Fact, &sealed[..OVERHEAD - 1]),
            Err(OpenError::TooShort)
        );
        let mut other_version = sealed.clone();
        other_version[0] = 9;
        assert_eq!(
            open(&ring, Kind::Fact, &other_version),
            Err(OpenError::Version(9))
        );
        let mut other_key = sealed.clone();
        other_key[4] ^= 1;
        assert_eq!(
            open(&ring, Kind::Fact, &other_key),
            Err(OpenError::UnknownKey(0x0A0B_0C0C))
        );
        assert_eq!(
            open(&ring, Kind::Reply, &sealed),
            Err(OpenError::Authentication)
        );
        let error: CodecError = OpenError::UnknownKey(7).into();
        assert_eq!(error.0, "sealed with key 7, which is not held");
    }

    #[test]
    fn draft_v2_round_trips_in_front_and_appended_and_abandon_leaves_no_trace() {
        let ctx = AadContext::Fact(CodecCtx::new(
            3,
            b"acct/1",
            Position {
                partition: 3,
                lsn: zr_core::Lsn(9),
            },
        ));
        for algorithm in [Algorithm::Aes256Gcm, Algorithm::ChaCha20Poly1305] {
            let ring = ring(algorithm);
            let source = nonces();

            // Appended after an existing prefix (`begin_v2` / `finish_v2`).
            let mut out = b"prefix".to_vec();
            let draft = begin_v2(&ring, &source, ctx, &mut out).unwrap();
            out.extend_from_slice(b"appended payload");
            finish_v2(draft, &mut out).unwrap();
            assert_eq!(&out[..6], b"prefix");
            assert_eq!(
                open_v2(&ring, ctx, &out[6..]).unwrap(),
                DecodeOutcome::Value(b"appended payload".to_vec())
            );

            // Sealed in place from an empty buffer (`begin_v2_in_front` / `finish_v2_in_front`).
            let mut empty = Vec::new();
            let draft = begin_v2_in_front(&ring, &source, ctx).unwrap();
            empty.extend_from_slice(b"in-front payload");
            finish_v2_in_front(draft, &mut empty).unwrap();
            assert_eq!(
                open_v2(&ring, ctx, &empty).unwrap(),
                DecodeOutcome::Value(b"in-front payload".to_vec())
            );

            // Abandoned draft restores the buffer to its prior length.
            let mut abandoned = b"prefix".to_vec();
            let draft = begin_v2(&ring, &source, ctx, &mut abandoned).unwrap();
            abandoned.extend_from_slice(b"half a fact");
            abandon_v2(draft, &mut abandoned);
            assert_eq!(abandoned, b"prefix");
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_v2_draft_whose_header_was_disturbed_is_not_sealed() {
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let ring = ring(Algorithm::Aes256Gcm);
        let source = nonces();
        let ctx = AadContext::Fact(CodecCtx::new(
            1,
            b"k",
            Position {
                partition: 1,
                lsn: zr_core::Lsn(4),
            },
        ));
        let mut out = b"prefix".to_vec();
        let draft = begin_v2(&ring, &source, ctx, &mut out).unwrap();
        out[7] ^= 1;
        out.extend_from_slice(b"plaintext");
        assert!(
            catch_unwind(AssertUnwindSafe(|| finish_v2(draft, &mut out))).is_err(),
            "a v2 draft with a disturbed header was sealed"
        );
    }
}
