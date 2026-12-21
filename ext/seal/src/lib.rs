//! Encryption at rest: facts, replies and snapshots sealed with
//! authenticated encryption, with key rotation.
//!
//! [`Sealed`] wraps an application and is itself an application. It hands
//! every call to the one it wraps, except that the bytes the engine stores
//! (encoded facts, encoded replies and snapshots) are encrypted and
//! authenticated on the way out and opened on the way back in. The engine,
//! the log and the snapshot store need no changes and never see the keys.
//!
//! * [`KeyRing`] holds the keys: one current key that seals, and older keys
//!   that still open what they sealed, so keys can be rotated.
//! * [`Algorithm`] chooses AES-256-GCM or ChaCha20-Poly1305 for each key.
//! * [`NonceSource`] supplies the nonces, which must never repeat for a
//!   key. [`CounterNonces`] is the provided source; the [`nonce`] module
//!   explains why it does not repeat and what the caller must do for that to
//!   hold.
//! * The [`envelope`] module lays out the sealed form byte for byte.
//!
//! This crate reads no clock and keeps no global state. The keys come from
//! the caller. Production callers draw nonce seeds and Layer-1/Layer-2 nonces
//! from the operating system's random number generator via
//! [`Sealed::seeded_by_os`], [`Sealed::seeded_by_os_strict`],
//! [`CounterNonces::seeded_by_os`], and [`MultiScopeKeyRing::new`]; the
//! deterministic constructors (`Sealed::new`, `Sealed::seeded_by`,
//! `CounterNonces::seeded_by`, and `MultiScopeKeyRing::with_entropy`) are
//! compiled only under `cfg(test)` or the `testing` feature.
//!
//! For Layer-1 whole-block encryption, [`MultiScopeKeyRing`] tracks an atomic
//! per-generation block-seal counter defaulting to
//! [`DEFAULT_MAX_BLOCK_SEALS_PER_GEN`] (`2^32` blocks, 64 TiB at 16 KiB
//! blocks) to stay well within the SP 800-38D random-nonce collision bound;
//! reaching the limit fails closed with `BlockSealError::SealLimitReached`
//! until the scope key is rotated.
//!
//! ```
//! use zero_rs_seal::{Algorithm, KeyRing, Kind, envelope};
//! use zero_rs_seal::nonce::CounterNonces;
//!
//! // The key comes from wherever secrets are kept. The seed for the nonces
//! // is drawn from the operating system at each start.
//! let key = [7u8; 32];
//!
//! let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &key).unwrap();
//! let nonces = CounterNonces::seeded_by_os().unwrap();
//!
//! let mut sealed = Vec::new();
//! envelope::seal(&keys, &nonces, Kind::Fact, b"deposited 5", &mut sealed).unwrap();
//! assert_eq!(sealed.len(), b"deposited 5".len() + envelope::OVERHEAD);
//! assert_eq!(
//!     envelope::open(&keys, Kind::Fact, &sealed).unwrap(),
//!     b"deposited 5"
//! );
//! // A fact does not open as a reply.
//! assert!(envelope::open(&keys, Kind::Reply, &sealed).is_err());
//! ```
//!
//! With an application, `Sealed::seeded_by_os(app, keys)` is all it takes;
//! the result is used wherever the application was.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod decryptor;
pub mod envelope;
pub mod keys;
pub mod multi_scope;
pub mod nonce;
pub mod scope;
pub mod sealed;
pub mod sink;

pub use decryptor::KeyRingPayloadDecryptor;
pub use envelope::{
    AadContext, ContextError, Header, Kind, OpenError, OpenV2Error, SealError, SealV2Error,
};
pub use keys::{
    Algorithm, KeyError, KeyLookup, KeyRef, KeyRing, KeyRingEraseStore, KeyState, KeyStore,
    References, RetireError, SealKey, Tombstone, TombstoneError,
};
pub use multi_scope::{
    ALG_AES_256_GCM, ALG_CHACHA20_POLY1305, ALG_RESERVED_START, DEFAULT_MAX_BLOCK_SEALS_PER_GEN,
    DURABLE_SALT_FILE, DURABLE_SALT_MAGIC, DirSaltStore, ERASED_MARKER_LEN, ERASED_MARKER_MAGIC,
    ERASED_MARKER_V2_LEN, ERASED_MARKER_VERSION, ERASED_MARKER_VERSION_V2, InMemorySaltStore,
    MULTI_SCOPE_KEY_LEN, MultiScopeKeyError, MultiScopeKeyRing, MultiScopeReadError,
    MultiScopeSealed, MultiScopeValueCompactor, NoSaltResolver, OpenedRecord, RECORD_HEADER_LEN,
    RECORD_NONCE_LEN, RECORD_OVERHEAD, RECORD_TAG_LEN, RecordInspection, SEALED_FRAME_MAGIC,
    SEALED_FRAME_PREFIX_LEN, SEALED_FRAME_VERSION, SUB_SALT_LEN, SaltLookup, SaltResolver,
    SealOpenError, SealedFact, SealedFrameError, SealedFrameHeader, SetAside, WalReplayReport,
    WalSealedEntry, decode_erased_marker, encode_erased_marker, is_erased_marker,
};
pub use nonce::{CounterNonces, NONCE_LEN, NonceSource, SeedError};
pub use scope::{FactRole, GuardError, KeyChoice, SealMode};
pub use sealed::Sealed;
pub use sink::OpeningSink;
