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
//! This crate reads no clock, keeps no global state and draws no
//! randomness: the keys and the seed for the nonces come from the caller.
//!
//! ```
//! use zero_rs_seal::{Algorithm, KeyRing, Kind, envelope};
//! use zero_rs_seal::nonce::CounterNonces;
//!
//! // The key comes from wherever secrets are kept, and the seed from the
//! // operating system's random number generator at each start.
//! let key = [7u8; 32];
//! let seed = [9u8; 12];
//!
//! let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &key).unwrap();
//! let nonces = CounterNonces::new(seed);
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
//! With an application, `Sealed::new(app, keys, seed)` is all it takes; the
//! result is used wherever the application was.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod envelope;
pub mod keys;
pub mod nonce;
pub mod sealed;

pub use envelope::{Kind, OpenError, SealError};
pub use keys::{Algorithm, KeyError, KeyRing};
pub use nonce::{CounterNonces, NONCE_LEN, NonceSource};
pub use sealed::Sealed;
