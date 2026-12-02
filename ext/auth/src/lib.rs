//! Check slots: signed bearer tokens and a static access list.
//!
//! Two checks for the gateway, both policy that a product can use as it is
//! or replace:
//!
//! * [`TokenAuth`] goes in the authenticate slot. It reads the bearer token
//!   in a message's credential, verifies it in memory against a set of
//!   [`Keys`], and sets the message's principal and, if the token names one,
//!   its tenant. It counts the credentials that fail against the host they
//!   came from, and turns a host past its [`FailureLimit`] away before its
//!   next token is decoded.
//! * [`Acl`] goes in the authorise slot. It is a fixed table that says which
//!   principals may send which kinds of message with which names.
//!
//! Tokens are made with [`issue`] and checked with [`verify`]; the format is
//! laid out byte for byte in the [`token`] module.
//!
//! Nothing here does I/O, reads a clock or draws randomness. The times a
//! token and a count of failures are checked against are passed in, and the
//! secrets are given by the caller.
//!
//! ```
//! use zero_rs_auth::{Acl, Claims, Keys, Kinds, Names, TokenAuth, Who, issue, verify};
//! use zr_core::Timestamp;
//!
//! let keys = Keys::new(1, &[7u8; 32]).unwrap();
//! let claims = Claims::new("alice", Timestamp(2_000))
//!     .unwrap()
//!     .with_tenant("acme")
//!     .unwrap();
//! let token = issue(&keys, &claims);
//! assert_eq!(verify(&keys, token.as_bytes(), Timestamp(1_000)), Ok(claims));
//!
//! let authenticate = TokenAuth::new(keys).allow_anonymous(true);
//! let authorise = Acl::new()
//!     .allow(Who::Anyone, Kinds::QUERY, Names::prefix("public."))
//!     .unwrap()
//!     .allow(Who::Authenticated, Kinds::ALL, Names::Any)
//!     .unwrap();
//! # let _ = (authenticate, authorise);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod acl;
mod b64;
pub mod check;
pub mod failures;
pub mod keys;
pub mod token;

pub use acl::{Acl, AclError, Kinds, Names, Rule, Who};
pub use check::TokenAuth;
pub use failures::{DEFAULT_FAILURE_LIMIT, DEFAULT_MAX_SOURCES, FailureLimit, MAX_SOURCES};
pub use keys::{KeyError, Keys};
pub use token::{Claims, ClaimsError, TokenError, issue, verify};
