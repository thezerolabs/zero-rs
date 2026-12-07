//! Test support for zero-rs and for code built on it: an in-memory log,
//! sample applications, a store of tables in memory for an application's
//! own unit tests, and conformance suites that any implementation of the
//! storage interfaces can be run against.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod clock;
pub mod inbox;
pub mod ledger;
pub mod log;
pub mod shelf;
pub mod state;
pub mod stores;

pub use clock::HeldClock;
pub use inbox::Inbox;
pub use ledger::Ledger;
pub use log::{LogKind, MemLog, check_log, check_log_kind, check_log_on_disk};
pub use shelf::Shelf;
pub use state::MapStore;
