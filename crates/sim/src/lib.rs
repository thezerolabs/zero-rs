//! Deterministic simulator: the engine and the log that run in production,
//! on a simulated disk and a simulated clock, with seeded faults.
//!
//! A [`World`] owns one partition: a [`SimDisk`](zr_io::SimDisk), a
//! [`SimClock`](zr_io::SimClock), the write-ahead log on that disk, the
//! engine on that log, and a replica that saves snapshots on the same disk
//! with the snapshot store that runs in production. Views and sinks can
//! follow the log as well, each with its store or its files on the same
//! disk ([`Followers`]). Nothing in it reads a real clock, touches a real
//! file or starts a thread. Every random choice comes from one seed, so a
//! run that fails can be repeated exactly from its seed and the calls made.
//!
//! The world also keeps a history of the run: every request made through it,
//! every outcome the engine released, and every record the engine handed to
//! its log. [`World::check`] uses it to check the rules the engine promises
//! to keep:
//!
//! * Nothing is acknowledged before it is durable. An outcome that comes out
//!   before the log says its position is durable breaks [`Rule::Early`].
//!   After a crash, anything acknowledged that is not in the log breaks
//!   [`Rule::Lost`].
//! * The log holds only what was written to it ([`Rule::Invented`]).
//! * The state after a recovery is the state that replaying the log gives,
//!   from the start and from every snapshot still held
//!   ([`Rule::Diverged`]).
//! * A command sent again with its idempotency key is not decided again
//!   ([`Rule::Duplicate`]).
//! * Every request gets exactly one answer ([`Rule::Answers`]).
//! * A stopped engine refuses everything and leaves the log alone
//!   ([`Rule::Stopped`]).
//! * The snapshot the replica saved last and the one before it, which the
//!   log is kept from, both read back intact ([`Rule::Fallback`]).
//! * A view holds what its projection makes of the log up to its
//!   checkpoint ([`Rule::View`]), and a sink holds every record of the log
//!   once, in order ([`Rule::Sink`]). Neither loses what it committed or was
//!   delivered, and the log keeps what each needs next.
//!
//! The oracle holds the engine to these rules whatever its configuration
//! says. An engine set to [`Durability::Relaxed`](zr_engine::Durability)
//! breaks the first rule by design, and the check says so.
//!
//! [`run`] drives a world through a [`Plan`]: a [`Workload`] issues requests
//! while time passes, the machine crashes, the process restarts, writes,
//! syncs and snapshot saves fail, and snapshots are lost or damaged, all at
//! moments chosen from the seed.
//!
//! # A replicated group
//!
//! A [`ClusterWorld`] runs a group of replicas of the replicated cluster's
//! core ([`zr_cluster::Replica`]), each with its log and superblock on a
//! [`SimDisk`](zr_io::SimDisk) of its own and a clock that runs fast or slow,
//! talking over a [`SimNet`] that delays, loses, repeats and reorders
//! messages and can be cut one way or both. [`run_cluster`] drives a group
//! through a [`ClusterPlan`] of crashes, partitions, stalls, damaged batches
//! and superblocks, and failed writes and syncs, then checks the rules of
//! [`ClusterRule`]: committed batches agree everywhere, an acknowledged write
//! survives while a majority does, damage to at most f replicas heals, and
//! appends and reads are linearizable ([`linear`]).
//!
//! [`run_served`] drives a group that serves an application through the same
//! plan: each replica runs the engine's [`Member`](zr_engine::Member) beside
//! its core, with a standby fed by the committed log and saving snapshots on
//! the replica's disk, and clients follow the primary across failovers. The
//! engine's rules are checked as [`ClusterRule::Engine`], each meaning for
//! the group what it means for one engine on one disk, with durability on a
//! majority of the disks.
//!
//! # Example
//!
//! ```
//! use zero_rs_sim::{SimConfig, World};
//! use zr_engine::Outcome;
//! use zr_testkit::Ledger;
//! use zr_testkit::ledger::Command;
//!
//! let mut world = World::new(Ledger, SimConfig { seed: 7, ..SimConfig::default() }).unwrap();
//! let token = world.command(b"alice", None, Command::Deposit(5));
//! let outcomes = world.settle();
//! assert!(matches!(&outcomes[..], [(t, Outcome::Accepted { .. })] if *t == token));
//!
//! world.crash().unwrap();
//! world.check().unwrap();
//! assert_eq!(world.engine().state().balance(b"alice"), 5);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod cluster;
mod follow;
mod history;
pub mod linear;
mod net;
mod readers;
mod run;
mod snapshots;
mod state;
mod tap;
mod world;

use std::fmt;

use zr_core::{LogError, Nanos, StoreError};
use zr_engine::{EngineConfig, EngineError};
use zr_io::Faults;

pub use cluster::fleet;
pub use cluster::{
    BATCH_AT, BlobChunkDamage, BlobWorldConfig, BootStats, CLUSTER_BLOB_DIR, CLUSTER_LOG_DIR,
    CLUSTER_META_DIR, CLUSTER_SNAP_DIR, ClusterConfig, ClusterFailure, ClusterPlan, ClusterReport,
    ClusterRule, ClusterViolation, ClusterWorld, LogStore, ReplicaStore, SIM_CLUSTER, ServedCounts,
    ShippedClusterConfig, ShippedClusterPlan, ShippedClusterReport, ShippedClusterWorld,
    StoreStats, batch_file, batch_of, run_cluster, run_served, run_served_with_followers,
    run_shipped_blobs, run_shipped_cluster,
};
pub use follow::{Delivered, Followers, SINK_DIR, VIEW_DIR};
pub use history::{Checked, Rule, Violation};
pub use net::{NetFaults, NetStats, SimNet};
pub use readers::ReaderSteps;
pub use run::{Failure, Plan, Report, Workload, drive, run};
pub use snapshots::SnapshotFiles;
pub use state::{DriverStats, OracleStats};
pub use world::{LOG_DIR, Recovery, SNAP_DIR, World, WorldStats};

/// How a [`World`] is set up.
#[derive(Clone, Debug)]
pub struct SimConfig {
    /// The seed of every random choice the world makes.
    pub seed: u64,
    /// How the simulated disk misbehaves.
    pub faults: Faults,
    /// The size of each segment of the log, in bytes. The log takes sizes
    /// from 4096 up. A record has to fit in one segment.
    pub segment_size: u64,
    /// The engine's limits.
    pub engine: EngineConfig,
    /// The replica saves a snapshot once this many records have been applied
    /// since the last one. Zero means it never does.
    pub snapshot_every: u64,
    /// Whether the log is let go of what the replica's snapshots cover and
    /// no view or sink still needs.
    pub release: bool,
    /// The wall-clock time at the start, in nanoseconds since the Unix
    /// epoch.
    pub wall_base: u64,
    /// How far [`World::settle`] moves the clock at a time.
    pub step: Nanos,
    /// The alignment the disk's files report for direct writes
    /// ([`SimDisk::set_direct_align`](zr_io::SimDisk::set_direct_align)),
    /// set before the log is first opened. 1, the default, is a disk that
    /// reports none. Where it is more than [`SimConfig::write_unit`], the
    /// files' write unit is this.
    pub direct_align: usize,
    /// The write unit the disk's files report
    /// ([`SimDisk::set_write_unit`](zr_io::SimDisk::set_write_unit)), set
    /// before the log is first opened: the log pads every batch to it, so
    /// that no append goes into a unit that holds an earlier batch. 4096,
    /// the default, is what a file written through the page cache on a disk
    /// of 4 KiB blocks reports. 1 is a disk that says a write rewrites
    /// nothing around it: the log does not pad, as logs did before every
    /// one padded.
    pub write_unit: usize,
    /// Maximum released format-5 log segments retained in the reuse pool
    /// ([`zr_wal::WalConfig::reuse_segments`]). Zero by default (off).
    pub reuse_segments: usize,
    /// Maximum log batch writes kept in flight at once
    /// ([`zr_wal::WalConfig::writes_in_flight`], `1..=16`). One by default.
    pub writes_in_flight: usize,
}

impl Default for SimConfig {
    fn default() -> SimConfig {
        SimConfig {
            seed: 0,
            faults: Faults::default(),
            segment_size: 64 * 1024,
            engine: EngineConfig::default(),
            snapshot_every: 0,
            release: false,
            wall_base: 1_700_000_000_000_000_000,
            step: 50_000,
            direct_align: 1,
            write_unit: zr_io::MIN_WRITE_UNIT,
            reuse_segments: 0,
            writes_in_flight: 1,
        }
    }
}

/// Why a world could not go on, or what its check found.
#[derive(Debug)]
pub enum SimError {
    /// The log could not be opened.
    Log(LogError),
    /// The log opened, and the engine could not be started on it.
    Engine(EngineError),
    /// The engine started, and a view or a sink could not be opened.
    Follower {
        /// Which one: `view 0`, `sink 1` and so on.
        name: String,
        /// Why.
        error: EngineError,
    },
    /// The world is down: its last recovery failed. Call [`World::crash`] or
    /// [`World::restart`] to try again.
    Down,
    /// Rules were broken. The list holds every violation seen so far.
    Broken(Vec<Violation>),
    /// A check found a record that the log holds and refuses to read, on a
    /// disk that has damaged what it held: damage that the log reports to
    /// whoever reads there.
    Unreadable(LogError),
}

impl SimError {
    /// Whether this is an I/O error from the simulated disk, such as an
    /// injected failure that struck while the log, the snapshots, a view or
    /// a sink were being opened. A recovery that fails this way can be
    /// tried again. A sink's error does not say what kind it is, so every
    /// sink that fails to open counts.
    pub fn is_io(&self) -> bool {
        matches!(
            self,
            SimError::Log(LogError::Io(_))
                | SimError::Engine(EngineError::Log(LogError::Io(_)))
                | SimError::Engine(EngineError::Store(StoreError::Io(_)))
                | SimError::Follower {
                    error: EngineError::Store(StoreError::Io(_)) | EngineError::Sink(_),
                    ..
                }
        )
    }

    /// Whether this is damage that was found and reported: the log, or the
    /// store of a snapshot or a view, held something that failed its
    /// checksum or its framing away from the torn end, and whatever read it
    /// refused to go on. On one node that is the right end for a disk that
    /// changed or lost what it had reported durable: the partition halts,
    /// and nothing is answered from what cannot be trusted.
    pub fn is_damage(&self) -> bool {
        let damage = |error: &EngineError| {
            matches!(
                error,
                EngineError::Log(LogError::Corrupt { .. })
                    | EngineError::Store(StoreError::Corrupt(_))
            )
        };
        match self {
            SimError::Log(LogError::Corrupt { .. })
            | SimError::Unreadable(LogError::Corrupt { .. }) => true,
            SimError::Engine(error) | SimError::Follower { error, .. } => damage(error),
            _ => false,
        }
    }

    /// The violations, if this is a failed check.
    pub fn violations(&self) -> &[Violation] {
        match self {
            SimError::Broken(list) => list,
            _ => &[],
        }
    }

    /// Whether this is a failed check that broke `rule`.
    pub fn breaks(&self, rule: Rule) -> bool {
        self.violations().iter().any(|v| v.rule == rule)
    }
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SimError::Log(e) => write!(f, "the log could not be opened: {e}"),
            SimError::Engine(e) => write!(f, "the engine could not be started: {e}"),
            SimError::Follower { name, error } => write!(f, "{name} could not be opened: {error}"),
            SimError::Down => f.write_str("the world is down"),
            SimError::Unreadable(e) => write!(f, "the log holds a record it cannot read: {e}"),
            SimError::Broken(list) => {
                write!(f, "{} rule violation(s)", list.len())?;
                for v in list {
                    write!(f, "\n  {v}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for SimError {}
