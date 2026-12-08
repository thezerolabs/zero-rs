//! The only layer of zero-rs that touches the disk and the clock.
//!
//! Everything above this crate sees storage through [`Dir`] and [`File`] and
//! time through [`Clock`]. There are two families of implementations:
//!
//! * the real ones: [`StdDir`] over the operating system's files, which on
//!   Linux uses io_uring for the log's write-and-sync when the kernel allows
//!   it, and [`SystemClock`];
//! * the simulated ones: [`SimDisk`], an in-memory disk that loses unsynced
//!   writes, tears them at sector boundaries, fails writes and syncs and
//!   forgets directory changes on a simulated crash, and [`SimClock`].
//!
//! Because the engine and the log are written against the interfaces only,
//! the simulator runs exactly the code that runs in production.
//!
//! It also holds the few calls to the system that the crates above it need
//! and cannot make without `unsafe` code ([`system`]): the bytes free on a
//! file system, and the signals that ask the process to stop.
//!
//! This crate and `zero-rs-base` are the only ones in the workspace that
//! contain `unsafe` code. Unix only in this version.

#![warn(missing_docs)]

mod aligned;
mod bell;
mod clock;
mod direct_read;
mod flush;
mod fs;
pub mod ktls;
pub mod mem;
pub mod nvme;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub mod rdma;
mod readonly;
pub mod shm;
mod sim;
mod std_fs;
pub mod system;
pub mod thread;
mod unit;
#[cfg(target_os = "linux")]
mod uring;
pub mod uring_buf_ring;

pub use aligned::{AlignedBuf, AlignedPool};
pub use bell::Doorbell;
pub use clock::{Clock, SimClock, SystemClock};
pub use fs::{Dir, DirLock, File, IoBuf, MAX_WRITES_IN_FLIGHT, Pending, Ready, check_name};
pub use readonly::ReadOnlyDir;
pub use sim::{Faults, SimDisk, SimStats};
pub use std_fs::{
    Resubmits, RingSetup, StdDir, StdOptions, StdStats, SyncMode, keep_ring_workers_on, resubmits,
};
pub use unit::{
    MAX_WRITE_UNIT, MIN_WRITE_UNIT, UnsupportedWriteUnit, check_write_unit, checked_write_unit,
    page_size,
};
