//! Sinks for committed facts.
//!
//! A sink is given the records an engine has committed, in order for each
//! partition, and delivers them to something outside it. This crate has
//! two, and a way to share one:
//!
//! * [`MemorySink`] keeps the records in memory. A [`MemoryHandle`] reads
//!   them back and can make the next deliveries fail, which is what a test
//!   of the code that feeds a sink needs.
//! * [`JsonlSink`] appends one line of JSON per record to numbered files in
//!   a directory. Its position is the last line in the files, so a restart
//!   or a crash at any point loses nothing and writes nothing twice. The
//!   [`jsonl`] module lays out the format of the files.
//! * [`Shared`] wraps a sink so that the followers of several partitions
//!   can deliver into it.
//!
//! Nothing here reads a clock or draws randomness, and nothing starts a
//! thread. The file sink reaches its files through the storage interface
//! of `zero-rs-io`, so it runs on the simulated disk as it does on real
//! files.
//!
//! ```
//! use zero_rs_sinks::MemorySink;
//! use zr_core::{Committed, Lsn, Sink, Timestamp};
//!
//! let mut sink = MemorySink::new();
//! let seen = sink.handle();
//!
//! let record = Committed {
//!     partition: 0,
//!     lsn: Lsn(1),
//!     at: Timestamp(1_764_460_800_000_000_000),
//!     key: b"account-1",
//!     facts: vec![b"deposited 5"],
//! };
//! sink.deliver(&[record]).unwrap();
//!
//! assert_eq!(sink.position(0).unwrap(), Lsn(1));
//! assert_eq!(seen.records()[0].facts, vec![b"deposited 5".to_vec()]);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod format;
pub mod jsonl;
pub mod memory;
pub mod shared;

pub use jsonl::{JsonlConfig, JsonlSink};
pub use memory::{MemoryHandle, MemorySink, Record};
pub use shared::Shared;
