//! Check slots: tenant resolution and per-tenant rate limits.
//!
//! Two checks for the gateway, both policy that a product can use as it is
//! or replace:
//!
//! * [`TenantCheck`] goes in the tenant slot. It makes sure every message
//!   has a tenant, taking it from the authentication check, from the
//!   principal, from the connection's server name or from a default, and it
//!   keeps tenants apart by putting the tenant in front of every routing
//!   key. [`split_key`] takes such a key apart again.
//! * [`RateLimit`] goes in the rate-limit slot. It keeps a token bucket per
//!   tenant, or per principal, and refuses messages that arrive faster than
//!   the bucket refills, with a hint of when to try again.
//!
//! Nothing here does I/O, reads a clock or draws randomness. Time is the
//! monotonic `now` each check is given, and every table has a size limit.
//!
//! ```
//! use zero_rs_tenancy::{Limit, RateLimit, TenantCheck, split_key};
//!
//! let tenants = TenantCheck::new()
//!     .principal("alice", "acme")
//!     .unwrap()
//!     .server_name("globex.example.com", "globex")
//!     .unwrap();
//! let limits = RateLimit::new(Limit::new(100, 200))
//!     .with_override("acme", Limit::new(1_000, 2_000))
//!     .unwrap();
//! # let _ = (tenants, limits);
//!
//! assert_eq!(
//!     split_key(b"acme\x1Forder-17"),
//!     Some((&b"acme"[..], &b"order-17"[..]))
//! );
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod key;
pub mod rate;
pub mod tenant;

pub use error::ConfigError;
pub use key::{MAX_TENANT_LEN, SEPARATOR, join_key, split_key, valid_tenant};
pub use rate::{Limit, RateLimit, Scope};
pub use tenant::{ServerNameRule, TenantCheck};
