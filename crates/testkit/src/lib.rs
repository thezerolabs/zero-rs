//! Test support for zero-rs and for code built on it: an in-memory log, a
//! sample application, and conformance suites that any implementation of the
//! storage interfaces can be run against.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ledger;
pub mod log;
pub mod stores;

pub use ledger::Ledger;
pub use log::{MemLog, check_log};
