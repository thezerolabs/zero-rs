//! A replicated group in simulation: replicas of the cluster's core, each
//! with a store on a disk of its own, talking over a [`SimNet`], each with a
//! clock that runs at its own rate.
//!
//! [`ClusterWorld`] runs the group and keeps the history of what its
//! clients asked and were told. [`ClusterWorld::check`] holds a settled
//! group to the rules of [`ClusterRule`]: agreement, durability, recovery
//! from damage, and linearizable appends and reads. [`run_cluster`] drives a
//! group through a [`ClusterPlan`] of load and faults: crashes, processes
//! that die, partitions, stalls, damaged batches and superblocks, and
//! writes and syncs that fail. Damage and failures strike only the f
//! replicas the run marks as faulty (D321); crashes, partitions and
//! stalls strike anyone. Every choice comes from the seed.
//!
//! [`ClusterWorld::served`] makes a group that serves an application, and
//! [`run_served`] drives one: the engine runs on every replica, and the
//! engine's rules are held across failovers as well (D345).
//!
//! Every replica releases its log behind durable snapshots: those of its
//! standby in a group that serves an application, and those of a keeper
//! that folds the committed log into a digest in one that serves none. A
//! replica whose peers released what it lacks is sent a snapshot in chunks
//! and installs it. The plan adds faults for it: a disk lost whole, a
//! replica kept away while its peers release, and chunks damaged on their
//! way. Since logs no longer start at position 1, the audit rebuilds what
//! the replicas released from the batches their stores were given, by
//! chain hash, and holds every replica's log to the whole log from where
//! its own starts (D374).

mod blobs;
pub mod driver;
pub mod fleet;
mod history;
mod keeper;
mod operator;
mod served;
mod store;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io;

use bytes::Bytes;
use zr_base::Rng;
use zr_base::crc::{crc32c, crc32c_append};
use zr_cluster::{
    AddressUse, BlobCounters, BlobMessage, Body, Boot, ChangeAccepted, ChangeError, ChangeKind,
    Config, Counters, DEFAULT_INCARNATION_AUTO_WINDOW_MS, DecodeError, DiskDone, DiskOp,
    EncodeError, GroupArea, GroupRecord, IncarnationCause, JoinDecision, JoinError, Member,
    MemberAddress, MemberChange, MemberRole, Members, MembersInfo, MemoryAcks, MemoryStats,
    Message, NO_NODE, OnLoss, Output, PeerWireCaps, ReadOnlyFence, Replica, Role, TransferError,
    TransferStatus, Versions, WireVersionRefusal, check_join, draw_stint,
    parse_incarnation_batch_body, retired_blob_notice, retired_notice,
};
use zr_core::record::put_group_record;
use zr_core::{
    BlobRef, BlobStat, IdemKey, Lsn, Mark, Nanos, Promise, Records, Refusal, RefusalCode, Release,
    Sink, SinkMode, Timestamp,
};
use zr_engine::{Caller, EngineConfig, Outcome};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::segments::{Part, PartKind, SegmentCounters, Shape, segment_file};
use zr_testkit::Ledger;
use zr_testkit::inbox::{Command as InboxCommand, Inbox};
use zr_testkit::ledger::{Command, Query};

use crate::follow::Followers;
use zr_wal::SuperblockState;
use zr_wal::batch::{BatchMark, batch_header_hash_for, batch_records, check_replica_batch_mark};

use crate::net::{NetFaults, NetStats, SimNet};
use crate::snapshots::SnapshotFiles;
pub use blobs::{BlobChunkDamage, BlobWorldConfig, CLUSTER_BLOB_DIR};
use blobs::{OutBlobFrame, OutEpochNotice, ServedBlobs};
pub use driver::{
    ShippedClusterConfig, ShippedClusterPlan, ShippedClusterReport, ShippedClusterWorld,
    run_shipped_blobs, run_shipped_cluster,
};
use history::{Batch, History, Read, Write, expected_change_result, payload, payload_record};
pub use history::{ClusterRule, ClusterViolation};
use keeper::{Keeper, Stop};
use operator::Operator;
pub use served::ServedCounts;
use served::{Served, What};
use store::Step;
pub use store::{
    BATCH_AT, BootStats, CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR, LogStore,
    ReplicaStore, StoreStats, batch_file, batch_of,
};

/// The cluster id of every simulated group.
pub const SIM_CLUSTER: u64 = 0x5eed_c1a5;
const PARTITION: u32 = 0;
const MS: Nanos = 1_000_000;
/// The most messages kept for a stalled replica.
const INBOX: usize = 1 << 14;
/// The lines of the transcript kept.
const TRANSCRIPT: usize = 400;

/// How a simulated group is set up.
#[derive(Clone, Debug)]
pub struct ClusterConfig {
    /// The seed of every random choice.
    pub seed: u64,
    /// How many replicas: 1, 3, 5 and so on.
    pub replicas: u16,
    /// How the network misbehaves.
    pub net: NetFaults,
    /// What a crash does to writes that were not synced.
    pub disk: Faults,
    /// The shortest and longest time each phase of a disk operation takes.
    pub disk_latency: (Nanos, Nanos),
    /// Each replica's clock runs fast or slow by up to this many millionths.
    pub max_drift_ppm: u64,
    /// Each replica's clock starts up to this far from the others.
    pub max_offset: Nanos,
    /// Each replica's keeper, in a group that serves no application, or
    /// its standby, in one that serves one, saves a snapshot once it has
    /// applied this many records since its last one, and the replica
    /// releases its log behind them. `u64::MAX` saves none, and every log
    /// is kept whole.
    pub snapshot_every: u64,
    /// The bytes of padding in each snapshot of a keeper, so that it
    /// travels to a peer in several chunks.
    pub snapshot_pad: usize,
    /// Changes each replica's configuration after the simulator's timings
    /// are set.
    pub tune: fn(&mut Config),
    /// Whether each store reports a run of neighbouring batches whose
    /// headers are lost as one batch without a header, as a store does that
    /// tells where a batch starts only by its header. The store a group
    /// runs today names each batch's file by its first position and reports
    /// each by itself, so this is off unless a scenario turns it on. The
    /// last batch of the log is reported by itself either way; a run may go
    /// on past the superblock's commit point. With it set, damage to a
    /// batch's header in a run with faults takes both copies of the header,
    /// and often those of the batches after it too; on segments, every part
    /// that tells each of those headers, and the marks between the batches.
    pub runs_as_one: bool,
    /// The store each replica keeps its log in. A new group takes it from
    /// the setting `ZR_SIM_STORE` ([`LogStore::from_env`]): a file per
    /// batch unless it says otherwise. A store of segments reports a run of
    /// batches whose headers, their copies and the marks between are lost
    /// as one batch by itself, so for it `runs_as_one` changes only the
    /// damage.
    pub store: LogStore,
    /// The versions of the peer protocol each replica speaks when the group
    /// is made, by replica number; each must be within
    /// [`Versions::KNOWN`], or reach the version of the tests of upgrades
    /// past it once a test has asked for that.
    /// [`ClusterWorld::set_versions`] changes a replica's at its next
    /// start.
    ///
    /// Each replica keeps a link to each peer, as a node's links do. A link
    /// writes at the replica's highest version from its start. Its first
    /// message sets up a connection, whose hello settles the version both
    /// ends speak, the highest both hold, and the link writes at that until
    /// one of its ends starts again and a new connection settles it anew. A
    /// message written at another version than its connection speaks is
    /// dropped as stale ([`ClusterReport::stale_versions`]), and the
    /// receiver reads every message at its connection's version. A
    /// connection whose ends hold no version in common is refused at its
    /// hello, counted once ([`ClusterReport::versions_refused`]), and sends
    /// nothing until one of them starts again.
    pub versions: fn(u16) -> Versions,
    /// When `true` (or when [`Self::spares`] is non-empty or
    /// [`Self::formation_nodes`] is `Some`), formation members are configured
    /// with explicit peer, client, and administration loopback addresses so
    /// membership changes are accepted without returning `InvalidAddress`.
    pub addressed: bool,
    /// Spare node numbers added to the simulator's node pool without holding
    /// the partition at startup. Each starts with an empty unformatted disk
    /// and may later be joined as a learner via [`ClusterWorld::join_learner`].
    pub spares: Vec<u16>,
    /// Optional explicit node numbers for the initial formation members (must
    /// match [`Self::replicas`] when set; defaults to `0..replicas`).
    pub formation_nodes: Option<Vec<u16>>,
    /// Mixed-version mode for groups running more than one release at once.
    ///
    /// When `false` (the default), any peer-protocol frame that fails to
    /// decode breaks [`ClusterRule::Anomaly`]. When `true`, a frame refused
    /// with [`DecodeError::UnknownTag`] is dropped and counted in
    /// [`ClusterReport::unknown_tags`] instead of recording an anomaly; all
    /// other decode errors still break [`ClusterRule::Anomaly`].
    pub mixed_versions: bool,
    /// Opt-in replicated-memory acknowledgement settings for the group.
    /// Defaults to [`MemoryAcks::Off`], leaving existing seeds unchanged.
    pub memory_acks: MemoryAcks,
    /// Policy for starting a new incarnation when fewer than `k` view-change
    /// senders kept their volatile memory. Defaults to [`OnLoss::Automatic`].
    pub on_loss: OnLoss,
    /// Minimum wall-clock interval in milliseconds between two automatic
    /// incarnation changes on the same partition.
    pub incarnation_auto_window_ms: u64,
    /// Whether each replica's [`SimDisk`] runs `begin_prepare` asynchronously
    /// across multiple crashable steps (`SimPrepare`). Defaults to `false` so
    /// existing deterministic and directed tests keep synchronous spare
    /// readiness and unchanged RNG streams (`DX16001`).
    pub async_prepare: bool,
}

fn as_is(_: &mut Config) {}

/// What a node speaks unless told otherwise.
fn released(_: u16) -> Versions {
    Versions::RELEASED
}

/// Why a group that serves an application takes no raw write or read.
fn not_raw() -> Refusal {
    Refusal::new(
        RefusalCode::BadMessage,
        "the group serves an application: only its engines write and read",
    )
}

impl ClusterConfig {
    /// A group of `replicas` on the default network, disk and clocks, that
    /// saves snapshots every 16 to 100 records, as the seed draws, and
    /// releases its logs behind them. Every replica speaks the versions of
    /// the peer protocol a node speaks unless told otherwise
    /// ([`Versions::RELEASED`]).
    pub fn new(seed: u64, replicas: u16) -> ClusterConfig {
        let mut rng = Rng::new(seed ^ 0x5a17_c0de_0f5e_ed00);
        ClusterConfig {
            seed,
            replicas,
            net: NetFaults::default(),
            disk: Faults::default(),
            disk_latency: (10_000, 200_000),
            max_drift_ppm: 200_000,
            max_offset: 10_000 * MS,
            snapshot_every: rng.range(16, 100),
            snapshot_pad: rng.below(1500) as usize,
            tune: as_is,
            runs_as_one: false,
            store: LogStore::from_env(seed),
            versions: released,
            addressed: false,
            spares: Vec::new(),
            formation_nodes: None,
            mixed_versions: false,
            memory_acks: MemoryAcks::Off,
            on_loss: OnLoss::Automatic,
            incarnation_auto_window_ms: DEFAULT_INCARNATION_AUTO_WINDOW_MS,
            async_prepare: false,
        }
    }

    /// A group of `replicas` formation members with explicit loopback addresses
    /// and a pool of unformatted `spares` node numbers available for dynamic
    /// membership changes.
    pub fn with_spares(seed: u64, replicas: u16, spares: &[u16]) -> ClusterConfig {
        let mut cfg = Self::new(seed, replicas);
        cfg.addressed = true;
        cfg.spares = spares.to_vec();
        cfg
    }

    /// Whether this configuration uses addressed formation members or a
    /// separate node pool (spares or custom formation node numbers).
    pub fn uses_member_pool(&self) -> bool {
        self.addressed || !self.spares.is_empty() || self.formation_nodes.is_some()
    }

    /// Deterministic peer, client, and administration loopback addresses for
    /// simulated node `node`.
    pub fn default_addresses(node: u16) -> Vec<MemberAddress> {
        let offset = node % 15_000;
        let mut out = Vec::with_capacity(3);
        for (use_kind, base) in [
            (AddressUse::Peer, 10_000u16),
            (AddressUse::Client, 25_000u16),
            (AddressUse::Admin, 40_000u16),
        ] {
            let port = base.saturating_add(offset).max(1);
            if let Ok(addr) = MemberAddress::new(use_kind, format!("127.0.0.1:{port}")) {
                out.push(addr);
            }
        }
        out
    }

    /// Builds a simulated [`Member`] with deterministic loopback addresses for
    /// `(node, stint)`.
    pub fn member_for(node: u16, stint: u64) -> Member {
        Member {
            node,
            stint,
            addresses: Self::default_addresses(node),
        }
    }

    fn formation_ids(&self) -> Vec<u16> {
        match &self.formation_nodes {
            Some(ids) => ids.clone(),
            None => (0..self.replicas).collect(),
        }
    }

    fn formation_members(&self) -> Vec<Member> {
        self.formation_ids()
            .into_iter()
            .map(|id| Self::member_for(id, 0))
            .collect()
    }

    fn initial_group_record(&self) -> Option<GroupRecord> {
        let members = if self.uses_member_pool() {
            Members::from_vec(self.formation_members()).ok()?
        } else {
            Members::formation(self.replicas).ok()?
        };
        Some(GroupRecord::formation(members))
    }

    /// The configuration of replica `i`: the core's, with timings that
    /// suit simulated time. How the log is released and snapshots travel
    /// is drawn from the seed, the same for every replica: chunks of 64
    /// bytes to 1 MiB, windows of one to four chunks, release steps of one
    /// batch to 4,096, in a quarter of the seeds a log of a few hundred
    /// batches at most, which a group outgrows only by releasing, and how long
    /// a log stays short before its room is trimmed: never, or 5 or 50 ms.
    pub fn replica(&self, i: u16) -> Config {
        let pool = self.uses_member_pool();
        let formation_ids = if pool {
            self.formation_ids()
        } else {
            Vec::new()
        };
        let is_formation = !pool || formation_ids.contains(&i);
        let replicas = if pool && !is_formation {
            1
        } else if pool {
            formation_ids.len() as u16
        } else {
            self.replicas
        };
        let mut c = Config::new(
            SIM_CLUSTER,
            PARTITION,
            i,
            replicas,
            self.seed
                .wrapping_mul(0x9e37_79b9)
                .wrapping_add(u64::from(i)),
        );
        if pool && is_formation {
            c.members = Some(self.formation_members());
        }
        c.heartbeat = 10 * MS;
        c.election_timeout = 100 * MS;
        c.request_timeout = 20 * MS;
        c.scrub_interval = 2 * MS;
        c.max_batches = 1 << 14;
        let mut rng = Rng::new(self.seed ^ 0x0c4c_4e75_ba5e_1e55);
        c.snapshot_chunk = [64, 128, 256, 512, 1 << 20][rng.below(5) as usize];
        c.snapshot_window = rng.range(1, 4) as usize;
        c.release_step = [1, 2, 4, 4096][rng.below(4) as usize];
        if rng.chance(1, 4) && self.snapshot_every < 1 << 20 {
            // Room for the log between two snapshots, one record a batch,
            // and for what the primary has in flight.
            let every = self.snapshot_every as usize;
            c.max_batches = 3 * every + c.pipeline + 32;
        }
        c.trim_after = [0, 5 * MS, 50 * MS][rng.below(3) as usize];
        c.memory_acks = self.memory_acks;
        c.on_loss = self.on_loss;
        c.incarnation_auto_window_ms = self.incarnation_auto_window_ms;
        (self.tune)(&mut c);
        // A batch must fit a segment of the store.
        if let Some(most) = self.store.max_batch_bytes() {
            c.max_batch_bytes = c.max_batch_bytes.min(most);
        }
        c
    }
}

/// The load and the faults of a run. Chances are `(times, out of)`, drawn
/// once per step.
#[derive(Clone, Debug)]
pub struct ClusterPlan {
    /// Steps of load and faults, before the group is left to settle.
    pub steps: u64,
    /// How far each step moves the time.
    pub advance: (Nanos, Nanos),
    /// The chance of a write.
    pub write: (u64, u64),
    /// The chance of a read.
    pub read: (u64, u64),
    /// The chance that a replica's machine crashes: writes not synced are
    /// kept, lost or torn.
    pub crash: (u64, u64),
    /// The chance that a replica's process dies, with its machine up.
    pub kill: (u64, u64),
    /// How long a replica stays down.
    pub down_for: (Nanos, Nanos),
    /// The chance that a partition starts, when none holds.
    pub partition: (u64, u64),
    /// How long a partition holds.
    pub partition_for: (Nanos, Nanos),
    /// The chance that a replica stalls: it neither runs nor reads its
    /// messages, which wait for it.
    pub stall: (u64, u64),
    /// How long a stall lasts.
    pub stall_for: (Nanos, Nanos),
    /// How many replicas may suffer damage and failed writes: at most f.
    /// `None` draws it from the seed, f more often than not.
    pub damaged: Option<usize>,
    /// The chance that a byte of a batch file of a damaged replica flips.
    pub corrupt: (u64, u64),
    /// The chance that a byte of a damaged replica's superblock flips.
    pub damage_superblock: (u64, u64),
    /// The chance that the next write on a damaged replica's disk fails.
    pub fail_write: (u64, u64),
    /// The chance that the next sync on a damaged replica's disk fails.
    pub fail_sync: (u64, u64),
    /// The chance that a damaged replica's machine crashes and its disk is
    /// lost whole: it starts again, after `down_for`, on an empty disk.
    pub lose_disk: (u64, u64),
    /// The chance that a replica's machine crashes and stays down for
    /// `away_for`, long enough for its peers to release what it lacks.
    pub away: (u64, u64),
    /// How long a replica kept away stays down.
    pub away_for: (Nanos, Nanos),
    /// The chance that a chunk of a snapshot is damaged on its way to a
    /// peer: in half the cases its CRC-32C is made to match, so that only
    /// the check of the whole snapshot finds it.
    pub corrupt_chunk: (u64, u64),
    /// The chance that a bit flips in the newest snapshot file on a damaged
    /// replica's disk that reads back whole. It is none unless a plan asks
    /// for it, and nothing is drawn for it then.
    ///
    /// It models a snapshot that decays where it lies, after it was saved
    /// and synced. It is there to find a replica that restores from a
    /// snapshot it cannot check, one that sends such a snapshot to a peer,
    /// and one that released its log behind a snapshot it can no longer
    /// read and does not ask a peer for what it lacks (DX16021).
    pub damage_snapshot: (u64, u64),
    /// The faults of each damaged replica's disk for a run
    /// ([`run_cluster`], [`run_served`]), in place of the group's
    /// ([`ClusterConfig::disk`]), from the first step until the faults
    /// stop; a disk that filled up is given room then. `None` leaves every
    /// disk the group's faults.
    ///
    /// It is how a run gives the disks of at most f replicas what a group
    /// is not expected to survive on a majority of its disks: calls that
    /// fail, a disk that is full, bits that rot, and synced writes that are
    /// lost or misdirected.
    pub damaged_disk: Option<Faults>,
    /// How long the group may take to settle once the faults stop.
    pub settle_within: Nanos,
    /// The chance per step that the simulated operator takes a membership
    /// action (joining a spare, registering an add/remove/replace/new-address,
    /// dropping a stalled learner, or retiring/forgetting a removed node).
    /// `(0, 1)` disables the operator and makes no RNG draws.
    pub reconfigure: (u64, u64),
    /// Lower bound on active group size targeted by the simulated operator.
    pub min_members: usize,
    /// Upper bound on active group size targeted by the simulated operator.
    pub max_members: usize,
    /// Head-hold duration passed to [`Replica::change`] by the simulated
    /// operator.
    pub change_hold: Nanos,
    /// Whether the simulated operator switches durably retired replicas into
    /// stateless notice-only mode (`zr_cluster::retired_notice`).
    pub retire_stateless: bool,
}

impl ClusterPlan {
    /// Load and time only.
    pub fn calm(steps: u64) -> ClusterPlan {
        ClusterPlan {
            steps,
            advance: (10_000, MS),
            write: (1, 3),
            read: (1, 5),
            crash: (0, 1),
            kill: (0, 1),
            down_for: (5 * MS, 300 * MS),
            partition: (0, 1),
            partition_for: (10 * MS, 500 * MS),
            stall: (0, 1),
            stall_for: (10 * MS, 400 * MS),
            damaged: Some(0),
            corrupt: (0, 1),
            damage_superblock: (0, 1),
            fail_write: (0, 1),
            fail_sync: (0, 1),
            lose_disk: (0, 1),
            away: (0, 1),
            away_for: (300 * MS, 1_500 * MS),
            corrupt_chunk: (0, 1),
            damage_snapshot: (0, 1),
            damaged_disk: None,
            settle_within: 30_000 * MS,
            reconfigure: (0, 1),
            min_members: 1,
            max_members: 5,
            change_hold: 50 * MS,
            retire_stateless: true,
        }
    }
}

impl Default for ClusterPlan {
    /// Three thousand steps of everything, about one and a half seconds:
    /// often enough that faults overlap, and seldom enough that the group
    /// spends much of the time with a primary that can commit.
    fn default() -> ClusterPlan {
        ClusterPlan {
            crash: (1, 1000),
            kill: (1, 2000),
            partition: (1, 700),
            stall: (1, 1500),
            damaged: None,
            corrupt: (1, 60),
            damage_superblock: (1, 2000),
            fail_write: (1, 1500),
            fail_sync: (1, 1500),
            lose_disk: (1, 3000),
            away: (1, 3000),
            corrupt_chunk: (1, 20),
            ..ClusterPlan::calm(3000)
        }
    }
}

/// What a run did, and how much of each kind of fault it met.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterReport {
    /// The seed.
    pub seed: u64,
    /// The number of replicas.
    pub replicas: u16,
    /// Simulated time, in nanoseconds.
    pub time: Nanos,
    /// Writes asked for, taken by a primary, and acknowledged.
    pub writes: [u64; 3],
    /// Reads asked for, taken by a primary, and answered.
    pub reads: [u64; 3],
    /// Reads a primary answered under its backups' leases, without a round
    /// of heartbeats.
    pub leased_reads: u64,
    /// Batches in the settled log.
    pub batches: u64,
    /// The view the group settled in.
    pub view: u64,
    /// Machines that crashed.
    pub crashes: u64,
    /// Processes that died with their machine up.
    pub kills: u64,
    /// Starts of a replica, the first included.
    pub starts: u64,
    /// Starts that failed on a write or sync, and were tried again.
    pub failed_starts: u64,
    /// Partitions.
    pub partitions: u64,
    /// Stalls.
    pub stalls: u64,
    /// Bytes of batch files flipped.
    pub corruptions: u64,
    /// Bytes of superblocks flipped.
    pub superblock_damage: u64,
    /// Writes and syncs that failed on a disk.
    pub io_failures: u64,
    /// Replicas that stopped after a write or sync failed.
    pub stops: u64,
    /// What the replicas counted, over every start.
    pub view_changes: u64,
    /// Rounds in which a replica asked its peers before it raised its
    /// view.
    pub pre_votes: u64,
    /// Views given up by a primary that had stopped hearing from a
    /// quorum.
    pub step_downs: u64,
    /// Views started by their primary.
    pub views_started: u64,
    /// Recoveries with a nonce.
    pub recoveries: u64,
    /// Faulty batches repaired from a peer.
    pub repaired: u64,
    /// Faulty batches without a header split where a batch ends inside.
    pub splits: u64,
    /// Runs without headers whose batches' ends a replica learned from a
    /// peer's headers where no sync showed them.
    pub probed: u64,
    /// Batches reported at a start joined to the batch before them, in a
    /// run of batches without headers reported as one: k - 1 for a run of
    /// k.
    pub runs_joined: u64,
    /// Runs reported at a start that went on past the superblock's commit
    /// point.
    pub runs_across_commit: u64,
    /// Batches written over a batch a replica could not read, which was so
    /// never shown to differ from them.
    pub written_over: u64,
    /// Batches that were to be written over one a replica could not read
    /// and did not take its place: the batch there held other positions.
    pub overwrites_refused: u64,
    /// Batches truncated.
    pub truncated: u64,
    /// Starts checked against a cut: of a replica whose store had answered
    /// a cut of batches that no write has put back since, none of which
    /// the start may find ([`ClusterRule::Cut`]).
    pub starts_after_cut: u64,
    /// Batches found damaged while running.
    pub found_faulty: u64,
    /// Batches found faulty at a start.
    pub faulty_at_start: u64,
    /// Appends that never completed, dropped at a start.
    pub dropped_at_start: u64,
    /// Starts that found no room on the disk to copy the file of the last
    /// batch, and left it as it was.
    pub uncopied_at_start: u64,
    /// Files of batches found empty at a start, and removed: emptied by a
    /// cut whose removal of them a crash undid, or made by an append whose
    /// first write never reached the disk.
    pub emptied_at_start: u64,
    /// Superblocks not trusted at a start.
    pub untrusted: u64,
    /// Starts at which a replica did not trust the log beside its
    /// superblock ([`ClusterRule::TrustedLog`]).
    pub distrusted_logs: u64,
    /// Batches released from the front of a log, behind a snapshot or by
    /// installing one.
    pub released: u64,
    /// Files of released batches a crash left behind, removed at a start.
    pub leftovers: u64,
    /// Snapshots received from a peer and installed.
    pub installed: u64,
    /// Snapshots received whole and refused at their install: they failed
    /// the check of the whole file.
    pub installs_refused: u64,
    /// Chunks of snapshots sent.
    pub chunks_sent: u64,
    /// Chunks dropped by their receiver: damaged, or outside its window.
    pub chunks_dropped: u64,
    /// Chunks damaged on their way.
    pub chunks_damaged: u64,
    /// Snapshot files damaged where they lay on a disk.
    pub snapshots_damaged: u64,
    /// How often the disks themselves damaged what they held or had
    /// reported durable: [`SimStats::damage`](zr_io::SimStats::damage) of
    /// every replica's disk, added up.
    pub disk_damage: u64,
    /// Calls the disks refused other than a write or a sync of a file: a
    /// read, a directory sync, a creation, a rename, a removal or a resize
    /// that failed, and a call that found the disk full.
    pub disk_refusals: u64,
    /// Keepers that stopped because the disk refused a call of theirs, in
    /// a group that serves no application. The replica's machine starts
    /// again each time, and no rule is broken.
    pub keeper_stops: u64,
    /// Transfers started again or given up.
    pub transfers_restarted: u64,
    /// Disks lost whole.
    pub disks_lost: u64,
    /// Replicas kept away while their peers went on.
    pub away: u64,
    /// Acknowledgements of batches that replicas sent their primaries, each
    /// checked against what its sender's store had answered
    /// ([`ClusterRule::OwnWrite`]).
    pub acks: u64,
    /// Connections refused at their hello because their ends spoke no
    /// version of the peer protocol in common, each counted once: a link
    /// whose connection was refused sends nothing until one of its ends
    /// starts again.
    pub versions_refused: u64,
    /// Messages dropped because they were written at another version than
    /// their connection speaks, written by a link before a new connection
    /// settled another version; and messages on their way to a replica
    /// that has since started again with versions that do not hold their
    /// connection's.
    pub stale_versions: u64,
    /// Messages withheld because the version their link speaks has no wire
    /// form for them, such as a `DoViewChange` that is not whole at version 1.
    pub withheld: u64,
    /// Peer-protocol frames dropped because their message tag is unknown to
    /// the receiving replica's version while [`ClusterConfig::mixed_versions`]
    /// is enabled.
    pub unknown_tags: u64,
    /// Messages sent, by the version of the peer protocol they were written
    /// at.
    pub sent_at: BTreeMap<u16, u64>,
    /// What the network did.
    pub net: NetStats,
    /// What the engines of a group that serves an application did, and
    /// what the checks of the engine's rules looked at.
    pub served: ServedCounts,
    /// What the stores of segments counted, over every start of every
    /// replica: nothing on the batch store.
    pub segments: SegmentCounters,
    /// The membership epoch the group settled in.
    pub epoch: u32,
    /// Membership change requests passed to [`ClusterWorld::propose_change`].
    pub changes_requested: u64,
    /// Distinct membership epochs durably adopted above epoch 0.
    pub changes_completed: u64,
    /// Spare nodes formatted and started as learners.
    pub learners_joined: u64,
    /// Registered learner changes dropped before hand-out.
    pub changes_dropped: u64,
    /// Replicas that emitted durable retirement ([`Output::Retired`]).
    pub nodes_retired: u64,
    /// Epoch notices sent by stateless retired nodes via `retired_notice`.
    pub retired_notices_sent: u64,
    /// Partition directories dropped via [`ClusterWorld::drop_partition`].
    pub partitions_dropped: u64,
    /// Frames rejected across all replicas for a wrong sender stint.
    pub stint_mismatches: u64,
    /// Head-hold episodes counted across all replicas while learners caught up.
    pub head_holds: u64,
    /// A digest of everything that happened, which two runs of one seed
    /// share.
    pub digest: u64,
}

/// A run that broke rules: which, and the end of its transcript.
#[derive(Debug)]
pub struct ClusterFailure {
    /// The seed.
    pub seed: u64,
    /// What was broken.
    pub violations: Vec<ClusterViolation>,
    /// The last lines of the transcript.
    pub tail: String,
    /// What the run did up to then.
    pub report: ClusterReport,
}

impl ClusterFailure {
    /// Whether `rule` was broken.
    pub fn breaks(&self, rule: ClusterRule) -> bool {
        self.violations.iter().any(|v| v.rule == rule)
    }
}

impl fmt::Display for ClusterFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(after) = self.tail.strip_prefix("store: ")
            && let Some((store_info, rest_tail)) = after.split_once('\n')
        {
            writeln!(
                f,
                "seed {}, {} replicas, {store_info}: {} rule violation(s)",
                self.seed,
                self.report.replicas,
                self.violations.len()
            )?;
            for v in &self.violations {
                writeln!(f, "  {v}")?;
            }
            writeln!(f, "--- the last lines of the transcript ---")?;
            return f.write_str(rest_tail);
        }
        writeln!(
            f,
            "seed {}, {} replicas: {} rule violation(s)",
            self.seed,
            self.report.replicas,
            self.violations.len()
        )?;
        for v in &self.violations {
            writeln!(f, "  {v}")?;
        }
        writeln!(f, "--- the last lines of the transcript ---")?;
        f.write_str(&self.tail)
    }
}

impl std::error::Error for ClusterFailure {}

/// The last superblock state answered by a replica's store and its generation,
/// checked by [`ClusterRule::NoOlderVote`] and [`ClusterRule::SuperblockKept`].
#[derive(Copy, Clone, Debug)]
struct ReliedSuperblock {
    epoch: u32,
    view: u64,
    voted_view: u64,
    recovering: bool,
    generation: u64,
}

/// What partition state a node slot currently hosts in the simulator pool.
#[derive(Clone, Debug)]
enum PartitionSlot {
    /// Spare or forgotten node that does not currently hold the partition.
    Empty,
    /// Node holds the partition and runs (or may restart) a [`Replica`].
    Running,
    /// Node durably retired and dropped its replica/store; answers lower-epoch
    /// messages via [`retired_notice`] unless held `silent`.
    RetiredStateless { area: GroupArea, silent: bool },
    /// Change-placed (non-formation) member whose disk lost all superblock
    /// copies; waits for the operator to replace it.
    LostChangePlaced,
}

/// A replica's link to a peer, as the links of a node keep one: the
/// version it writes at, and the connection under it.
#[derive(Clone, Copy, Debug)]
struct Link {
    /// The version the replica writes what it sends over the link at: its
    /// highest from its start, then what the hello of the link's
    /// connection settled, until the next connection's hello.
    spoken: u16,
    /// The connection under the link.
    conn: Conn,
}

impl Link {
    /// The link of a replica that has just started and speaks `highest` at
    /// most.
    fn new(highest: u16) -> Link {
        Link {
            spoken: highest,
            conn: Conn::None,
        }
    }
}

/// The connection under a [`Link`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conn {
    /// None since one of the link's ends started: the next message sets one
    /// up, and its hello settles the version.
    None,
    /// Set up, speaking this version.
    At(u16),
    /// Refused at its hello: the two ends speak no version in common. It
    /// stays so, sending nothing, until one of them starts again.
    Refused,
}

struct Node {
    /// Operator-assigned node number (`0..=65_534`).
    node_id: u16,
    /// Last known membership stint of this node in the partition.
    stint: u64,
    /// Whether this node holds a formation hint (initial formation member,
    /// stint 0, not yet dropped/rejoined under a change-assigned stint).
    is_formation: bool,
    /// Whether the slot is empty, running, stateless-retired, or awaiting
    /// replacement after losing a change-placed disk.
    slot_state: PartitionSlot,
    disk: SimDisk,
    replica: Option<Replica>,
    store: Option<ReplicaStore>,
    /// Down, to be started at this time.
    restart_at: Option<Nanos>,
    /// The machine restarts, losing its cache, before the replica starts.
    crash_first: bool,
    stalled_until: Option<Nanos>,
    /// The messages that wait for it while it is stalled: the sender, the
    /// version of the connection they came over and the bytes.
    inbox: VecDeque<(u16, u16, Bytes)>,
    /// The versions of the peer protocol it speaks.
    versions: Versions,
    /// The versions it speaks from its next start on, if they change then.
    next_versions: Option<Versions>,
    /// Its link to each replica, by replica number.
    links: Vec<Link>,
    /// The replica's clock read `.1` at time `.0`, and runs fast or slow
    /// from there by `drift_ppm` millionths.
    clock_base: (Nanos, i128),
    drift_ppm: i64,
    damaged: bool,
    /// Whether its disk was given faults of its own for a run
    /// ([`ClusterPlan::damaged_disk`]).
    own_disk_faults: bool,
    /// What earlier starts counted.
    counted: Counters,
    /// What its stores of segments counted before their last start.
    stored: SegmentCounters,
    /// Whether a start has found files on its disk that no crash leaves.
    boot_broke: bool,
    /// The first positions of the batches its disk may hold: those its
    /// last start found, and those whose writes began since.
    on_disk: BTreeSet<u64>,
    /// The first positions of the batches that a cut its store answered
    /// removed, and that no write has put back since: no start may find
    /// one ([`ClusterRule::Cut`]).
    cut_off: BTreeSet<u64>,
    /// The first positions of the batches on its disk that a cut which
    /// failed was to remove, and that no write has put back since: those
    /// the next start does not find join `cut_off` there.
    in_doubt: BTreeSet<u64>,
    starts: u64,
    /// The snapshots on its disk.
    files: SnapshotFiles,
    /// Its keeper, while it runs, in a group that serves no application.
    keeper: Option<Keeper>,
    /// The last superblock state answered by the store since the node was made,
    /// lost its disk, or started without trusting its superblock.
    sb_relied: Option<ReliedSuperblock>,
    /// Whether damage at rest ever struck either superblock file on this disk
    /// since it was made or last wiped.
    sb_damaged: bool,
    /// Last durably observed epoch for [`ClusterRule::OneEntry`] tracking
    /// (`None` before first trusted start, after untrusted boot, or after
    /// `lose_disk`).
    last_durable_epoch: Option<u32>,
    /// Last durably persisted [`GroupArea`] on disk (preserved across crashes
    /// so `join_learner` and `drop_partition` stay fail-closed while down).
    last_durable_area: Option<GroupArea>,
    /// Whether the last durably observed superblock on disk had `recovering`
    /// set (or no trusted superblock has been observed yet).
    last_durable_recovering: bool,
    /// Highest commit point scanned on this replica instance for
    /// [`ClusterRule::QuorumHeld`].
    last_commit_seen: u64,
    /// Handed-out group record awaiting [`Replica::submit_change`] in a raw
    /// (non-served) group: `(epoch, view, encoded_record_bytes)`.
    pending_hand_out: Option<(u32, u64, Bytes)>,
    /// Commit point held by the replica when it durably retired, bounding the
    /// prefix checked by `audit`.
    retired_at_commit: Option<u64>,
    /// Target epoch of an in-flight R4 adoption `SuperblockWithArea` write,
    /// kept across crashes so `check_superblock` catches crash-before-answer
    /// R4 entries (including after `lose_disk`).
    r4_write_in_flight: Option<u32>,
    /// Optional per-node override for [`Config::memory_acks`], applied from
    /// this node's next start on for `Strict <-> Memory` mode switches.
    memory_acks_override: Option<MemoryAcks>,
    /// Optional per-node override for [`Config::on_loss`], applied from this
    /// node's next start on.
    on_loss_override: Option<OnLoss>,
    /// Highest `commit_mem` observed on the running replica instance.
    last_commit_mem: u64,
    /// Number of collector incarnation change records already audited on
    /// the running replica instance.
    incarnation_changes_seen: usize,
    /// Whether `lost_memory` was observed set on the running replica instance,
    /// paired with `(incarnation, epoch, commit_floor)` when first observed.
    had_lost_memory: Option<(u32, u32, u64)>,
    /// Additional per-node wall-clock offset in milliseconds.
    wall_offset_ms: u64,
    /// Last startup wire-version refusal on this slot (`LocalTooOld`), if any.
    wire_version_refusal: Option<WireVersionRefusal>,
}

/// DoViewChange facts observed for one sender in `(collector, epoch, view)`,
/// used to audit [`ClusterRule::LostMemoryRule`] (`M9`) and
/// [`ClusterRule::OneDecider`] (`M11`).
#[derive(Copy, Clone, Debug, Default)]
struct DvcFact {
    /// Whether this sender delivered at least one DoViewChange in this view
    /// with `DVC_FLAG_LOST` clear (a kept-memory witness for views `< view`).
    kept: bool,
    accept_loss: bool,
    auto_allowed: bool,
    q_rec: u8,
    incarnation: u32,
    incarnation_at: u64,
}

impl Node {
    /// Follows the batches its store began to write and the cuts it
    /// answered since they were last followed, into `on_disk`, `cut_off`
    /// and `in_doubt`.
    fn follow_steps(&mut self) {
        let Some(store) = self.store.as_mut() else {
            return;
        };
        for step in store.take_steps() {
            match step {
                Step::Writes { first, last } => {
                    self.on_disk.insert(first);
                    self.cut_off.retain(|&at| at < first || at > last);
                    self.in_doubt.retain(|&at| at < first || at > last);
                }
                Step::Cut { after } => {
                    let gone = self.on_disk.split_off(&after.saturating_add(1));
                    self.cut_off.extend(gone);
                }
                Step::CutFailed { after } => {
                    let doubt = self.on_disk.range(after.saturating_add(1)..);
                    self.in_doubt.extend(doubt);
                }
                Step::Remove { first, last } if first <= last => {
                    let gone: Vec<u64> = self.on_disk.range(first..=last).copied().collect();
                    for at in gone {
                        self.on_disk.remove(&at);
                        self.cut_off.insert(at);
                    }
                }
                Step::RemoveFailed { first, last } if first <= last => {
                    let doubt = self.on_disk.range(first..=last);
                    self.in_doubt.extend(doubt);
                }
                Step::Remove { .. } | Step::RemoveFailed { .. } => {}
            }
        }
    }
}

fn add(sum: &mut Counters, c: &Counters) {
    sum.leased_reads += c.leased_reads;
    sum.view_changes += c.view_changes;
    sum.pre_votes += c.pre_votes;
    sum.step_downs += c.step_downs;
    sum.views_started += c.views_started;
    sum.recoveries += c.recoveries;
    sum.truncated += c.truncated;
    sum.repaired += c.repaired;
    sum.splits += c.splits;
    sum.probed += c.probed;
    sum.found_faulty += c.found_faulty;
    sum.scrub_passes += c.scrub_passes;
    sum.anomalies += c.anomalies;
    sum.distrusted_logs += c.distrusted_logs;
    sum.released += c.released;
    sum.chunks_sent += c.chunks_sent;
    sum.chunks_dropped += c.chunks_dropped;
    sum.installed += c.installed;
    sum.transfers_restarted += c.transfers_restarted;
    sum.stint_mismatches += c.stint_mismatches;
    sum.marked_refused += c.marked_refused;
    sum.bad_notices += c.bad_notices;
    sum.head_holds += c.head_holds;
    sum.head_hold_ns += c.head_hold_ns;
}

fn add_stored(sum: &mut SegmentCounters, c: &SegmentCounters) {
    sum.frame_writes += c.frame_writes;
    sum.frames += c.frames;
    sum.marks_at_head += c.marks_at_head;
    sum.marks_alone += c.marks_alone;
    sum.waited_for_segment += c.waited_for_segment;
    sum.prepared += c.prepared;
    sum.append_syncs += c.append_syncs;
    sum.start_steps += c.start_steps;
    sum.park_entries += c.park_entries;
    sum.park_bytes += c.park_bytes;
    sum.park_oldest_age = sum.park_oldest_age.max(c.park_oldest_age);
}

/// Closed incarnation boundary `(closed_incarnation, boundary_lsn, decided_at_ms)`.
pub(crate) type IncarnationBoundary = (u32, Lsn, u64);

thread_local! {
    /// Operator loss waiver count recorded by the most recent [`run_cluster`]
    /// or [`run_served`] call on the current thread.
    static LAST_OPERATOR_LOSS_WAIVERS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Cached raw-mode snapshot metadata `(timestamp, closed_incarnations)`.
type SnapshotMeta = (Timestamp, Vec<IncarnationBoundary>);

/// A replicated group in simulation.
pub struct ClusterWorld {
    cfg: ClusterConfig,
    /// Total node slots in the pool (initial formation members plus spares).
    n: usize,
    /// Node number for each slot index `0..self.n`.
    node_ids: Vec<u16>,
    /// Slot index for each node number in the pool.
    slot_of: BTreeMap<u16, usize>,
    /// Highest-epoch durably adopted group record across the cluster, if
    /// formation succeeded (`None` only when an invalid formation count was
    /// passed to test `BootError`).
    active_record: Option<GroupRecord>,
    /// Stints already issued in this simulation so a re-joined node never
    /// draws a colliding stint.
    used_stints: BTreeSet<u64>,
    rng: Rng,
    now: Nanos,
    net: SimNet,
    nodes: Vec<Node>,
    history: History,
    out: Vec<Output>,
    encoded: Vec<u8>,
    next_op: u64,
    next_read: u64,
    report: ClusterReport,
    digest: u64,
    transcript: VecDeque<String>,
    /// The engine side, in a group that serves an application.
    served: Option<Box<Served>>,
    /// The engine, blob store, and copier side, in a group with replicated blobs.
    blobs: Option<Box<ServedBlobs>>,
    /// Every batch any store was given, by chain hash: what the audit
    /// rebuilds a released log from.
    archive: BTreeMap<u64, Bytes>,
    /// The chance that a chunk of a snapshot is damaged on its way, while
    /// a plan runs.
    damage_chunks: (u64, u64),
    /// Automated membership operator used when [`ClusterPlan::reconfigure`] is
    /// enabled.
    operator: Operator,
    /// Base Unix-epoch wall clock in milliseconds added to each replica's
    /// simulated monotonic clock (`0` by default, leaving existing seeds
    /// unchanged).
    wall_base_ms: u64,
    /// Raw-mode keeper snapshot metadata `(lsn, digest) -> (timestamp,
    /// closed_incarnations)` so `Replica::note_time` works without altering
    /// keeper snapshot bytes.
    snapshot_meta: BTreeMap<(Lsn, u64), SnapshotMeta>,
    /// Committed closed incarnation boundaries observed across active replicas:
    /// `closed_incarnation -> (boundary, decided_at_ms)`.
    known_boundaries: BTreeMap<u32, (Lsn, u64)>,
    /// DoViewChange facts received by `(collector_slot, epoch, view)` keyed by
    /// voting sender node id.
    view_dvc_received: BTreeMap<(usize, u32, u64), BTreeMap<u16, DvcFact>>,
    /// `(collector_slot, epoch, view)` tuples already checked on `StartView`
    /// emission.
    checked_start_views: BTreeSet<(usize, u32, u64)>,
    /// Number of times an automatic simulated operator `accept_loss` waiver
    /// fired during [`run_cluster`] or [`run_served`].
    operator_loss_waivers: u64,
    /// Number of learner drops allowed by the product durable-view rule that
    /// the omniscient check would have blocked.
    non_omniscient_learner_drops: u64,
    /// When `true`, weakens the product learner-drop durable-view quorum from
    /// a majority to `1` to reproduce the D573 resurrection hazard.
    weak_learner_drop_quorum: bool,
}

impl ClusterWorld {
    /// A new group, its superblocks formatted and every replica started.
    pub fn new(cfg: ClusterConfig) -> ClusterWorld {
        ClusterWorld::build(cfg, false, None)
    }

    /// A new group that serves the reference ledger: every replica runs a
    /// member of the engine beside its core, with a standby that follows
    /// the committed log and saves snapshots in [`CLUSTER_SNAP_DIR`], and
    /// clients that send commands, queries and subscriptions take the
    /// place of the group's writes and reads (D345).
    pub fn served(cfg: ClusterConfig) -> ClusterWorld {
        ClusterWorld::build(cfg, true, None)
    }

    /// A new group that serves the [`Inbox`] test application with a
    /// replicated [`FileBlobStore`](zr_blob::FileBlobStore) on each replica's
    /// disk under [`CLUSTER_BLOB_DIR`], driven by a
    /// [`BlobCopier`](zr_cluster::BlobCopier) exchanging frames over the
    /// simulated network.
    pub fn served_blobs(cfg: ClusterConfig, blobs: BlobWorldConfig) -> ClusterWorld {
        ClusterWorld::build(cfg, false, Some(blobs))
    }

    fn build(cfg: ClusterConfig, serve: bool, blob_cfg: Option<BlobWorldConfig>) -> ClusterWorld {
        if let Some(ids) = &cfg.formation_nodes {
            assert_eq!(
                ids.len(),
                usize::from(cfg.replicas),
                "formation_nodes length ({}) must match replicas ({})",
                ids.len(),
                cfg.replicas
            );
        }
        let formation_ids = cfg.formation_ids();
        let initial_active = formation_ids.len();
        let mut node_ids = formation_ids.clone();
        let mut slot_of: BTreeMap<u16, usize> = BTreeMap::new();
        for (slot, &id) in node_ids.iter().enumerate() {
            assert_ne!(id, NO_NODE, "formation node number may not be NO_NODE");
            assert!(
                slot_of.insert(id, slot).is_none(),
                "duplicate formation node number {id}"
            );
        }
        for &spare in &cfg.spares {
            if spare != NO_NODE && !slot_of.contains_key(&spare) {
                let slot = node_ids.len();
                node_ids.push(spare);
                slot_of.insert(spare, slot);
            }
        }
        let n = node_ids.len();
        let mut rng = Rng::new(cfg.seed);
        let nodes: Vec<Node> = node_ids
            .iter()
            .enumerate()
            .map(|(slot, &node_id)| {
                let is_formation = slot < initial_active;
                let versions = (cfg.versions)(node_id);
                assert!(
                    versions.within(Versions::known()),
                    "replica {node_id}: {versions} of the peer protocol, which this build does not all know"
                );
                let disk = SimDisk::new(rng.next_u64(), SimClock::new(0));
                disk.set_faults(cfg.disk.clone());
                if is_formation {
                    ReplicaStore::format(&disk, cfg.store, SIM_CLUSTER, PARTITION)
                        .expect("a disk with no faults armed formats");
                }
                disk.set_async_prepare(cfg.async_prepare);
                let drift = cfg.max_drift_ppm.min(900_000) as i64;
                Node {
                    node_id,
                    stint: 0,
                    is_formation,
                    slot_state: if is_formation {
                        PartitionSlot::Running
                    } else {
                        PartitionSlot::Empty
                    },
                    replica: None,
                    store: None,
                    restart_at: None,
                    crash_first: false,
                    stalled_until: None,
                    inbox: VecDeque::new(),
                    versions,
                    next_versions: None,
                    links: vec![Link::new(versions.highest()); n],
                    clock_base: (0, i128::from(rng.below(cfg.max_offset + 1))),
                    drift_ppm: rng.range(0, 2 * drift as u64) as i64 - drift,
                    damaged: false,
                    own_disk_faults: false,
                    counted: Counters::default(),
                    stored: SegmentCounters::default(),
                    boot_broke: false,
                    on_disk: BTreeSet::new(),
                    cut_off: BTreeSet::new(),
                    in_doubt: BTreeSet::new(),
                    starts: 0,
                    files: SnapshotFiles::new(disk.clone(), CLUSTER_SNAP_DIR.to_string()),
                    keeper: None,
                    sb_relied: None,
                    sb_damaged: false,
                    last_durable_epoch: None,
                    last_durable_area: None,
                    last_durable_recovering: true,
                    last_commit_seen: 0,
                    pending_hand_out: None,
                    retired_at_commit: None,
                    r4_write_in_flight: None,
                    memory_acks_override: None,
                    on_loss_override: None,
                    last_commit_mem: 0,
                    incarnation_changes_seen: 0,
                    had_lost_memory: None,
                    wall_offset_ms: 0,
                    wire_version_refusal: None,
                    disk,
                }
            })
            .collect();
        let net = SimNet::new(rng.next_u64(), n, cfg.net.clone());
        let served = serve.then(|| {
            let disks = nodes.iter().map(|node| node.disk.clone()).collect();
            Box::new(Served::new(
                rng.next_u64(),
                disks,
                node_ids.clone(),
                initial_active,
                cfg.snapshot_every,
                cfg.memory_acks.is_on(),
            ))
        });
        let blobs = blob_cfg.map(|bcfg| {
            let disks = nodes.iter().map(|node| node.disk.clone()).collect();
            Box::new(ServedBlobs::new(
                rng.next_u64(),
                disks,
                node_ids.clone(),
                cfg.snapshot_every,
                bcfg,
            ))
        });
        let active_record = cfg.initial_group_record();
        let mut history = History::new(n);
        if let Some(rec) = &active_record {
            history.epoch_records.insert(rec.epoch, rec.clone());
        }
        let mut world = ClusterWorld {
            n,
            node_ids,
            slot_of,
            active_record,
            used_stints: BTreeSet::new(),
            rng,
            now: 0,
            net,
            nodes,
            history,
            out: Vec::new(),
            encoded: Vec::new(),
            next_op: 1,
            next_read: 1,
            report: ClusterReport {
                seed: cfg.seed,
                replicas: cfg.replicas,
                ..ClusterReport::default()
            },
            digest: 0xcbf2_9ce4_8422_2325,
            transcript: VecDeque::new(),
            served,
            blobs,
            archive: BTreeMap::new(),
            damage_chunks: (0, 1),
            operator: Operator::default(),
            wall_base_ms: 0,
            snapshot_meta: BTreeMap::new(),
            known_boundaries: BTreeMap::new(),
            view_dvc_received: BTreeMap::new(),
            checked_start_views: BTreeSet::new(),
            operator_loss_waivers: 0,
            non_omniscient_learner_drops: 0,
            weak_learner_drop_quorum: false,
            cfg,
        };
        for i in 0..initial_active {
            world.start(i);
        }
        world
    }

    // ----- Looking at it -----

    /// The configuration.
    pub fn config(&self) -> &ClusterConfig {
        &self.cfg
    }

    /// Number of automatic simulated operator `accept_loss` waivers issued on
    /// this world.
    pub fn operator_loss_waivers(&self) -> u64 {
        self.operator_loss_waivers
    }

    /// Number of learner drops allowed by the product durable-view rule that
    /// the omniscient check would have blocked (for example while a backup was
    /// crashed).
    pub fn non_omniscient_learner_drops(&self) -> u64 {
        self.non_omniscient_learner_drops
    }

    /// Weakens the product learner-drop durable-view quorum from a majority to
    /// `1` when `weak` is `true`, so tests can reproduce the D573 resurrection
    /// hazard.
    #[doc(hidden)]
    pub fn set_weak_learner_drop_quorum(&mut self, weak: bool) {
        self.weak_learner_drop_quorum = weak;
    }

    /// Evaluates the operator's product learner-drop rule for `learner` using
    /// only live non-stalled members' reported `MembersInfo` snapshots.
    #[doc(hidden)]
    pub fn product_can_drop_learner(&self, learner: u16) -> bool {
        self.active_record
            .as_ref()
            .is_some_and(|rec| self.product_can_drop_learner_in(rec, Some(learner)))
    }

    /// Number of automatic simulated operator `accept_loss` waivers issued by
    /// the most recent [`run_cluster`] or [`run_served`] call on the current
    /// thread.
    pub fn last_run_operator_loss_waivers() -> u64 {
        LAST_OPERATOR_LOSS_WAIVERS.with(std::cell::Cell::get)
    }

    /// The time, in nanoseconds since the start.
    pub fn now(&self) -> Nanos {
        self.now
    }

    /// How many replicas may fail while a majority of the active list remains.
    pub fn faults(&self) -> usize {
        let count = self
            .active_record
            .as_ref()
            .map_or(self.n, |r| r.members.len());
        count.saturating_sub(zr_cluster::quorum(count))
    }

    /// Total number of node slots in the simulator pool (formation members plus
    /// spares).
    pub fn node_count(&self) -> usize {
        self.n
    }

    /// Slot index in `0..self.node_count()` for operator node number `node`, if
    /// present in this world's pool.
    pub fn slot(&self, node: u16) -> Option<usize> {
        self.slot_of.get(&node).copied()
    }

    /// Operator node number assigned to slot `i`.
    pub fn node_id(&self, i: usize) -> u16 {
        self.node_ids[i]
    }

    /// All node numbers present in this world's pool, indexed by slot.
    pub fn node_ids(&self) -> &[u16] {
        &self.node_ids
    }

    /// Highest-epoch durably adopted [`GroupRecord`] seen across the group.
    pub fn active_record(&self) -> Option<&GroupRecord> {
        self.active_record.as_ref()
    }

    /// Running [`Replica`] for operator node number `node`, if up.
    pub fn replica_by_id(&self, node: u16) -> Option<&Replica> {
        self.nodes[*self.slot_of.get(&node)?].replica.as_ref()
    }

    /// Current [`MembersInfo`] reported by operator node number `node`, if up.
    pub fn members_info(&self, node: u16) -> Option<MembersInfo> {
        self.replica_by_id(node).map(Replica::members)
    }

    /// Replica `i`, while it runs.
    pub fn replica(&self, i: usize) -> Option<&Replica> {
        self.nodes[i].replica.as_ref()
    }

    /// Replica `i`'s disk.
    pub fn disk(&self, i: usize) -> &SimDisk {
        &self.nodes[i].disk
    }

    /// Whether replica `i`'s store has a superblock write under way, and if so
    /// whether it writes both copies (`true`) or only the commit point
    /// (`false`).
    pub fn superblock_in_flight(&self, i: usize) -> Option<bool> {
        self.nodes[i]
            .store
            .as_ref()
            .and_then(ReplicaStore::superblock_in_flight)
    }

    /// The replica slot that runs, is not stalled, and is the primary of the
    /// highest `(epoch, view)` among those that say they are.
    pub fn primary(&self) -> Option<usize> {
        (0..self.n)
            .filter(|&i| self.reachable(i))
            .filter_map(|i| {
                let r = self.nodes[i].replica.as_ref()?;
                (r.role() == Role::Primary).then_some(((r.epoch(), r.view()), i))
            })
            .max()
            .map(|(_, i)| i)
    }

    /// Operator node number of [`Self::primary`], if one is reachable.
    pub fn primary_node(&self) -> Option<u16> {
        self.primary().map(|slot| self.node_ids[slot])
    }

    /// Active member slot indices for [`Self::active_record`], in list order
    /// (falls back to all slots `0..self.n` when no active record exists).
    fn active_slots(&self) -> Vec<usize> {
        match &self.active_record {
            Some(rec) => rec
                .members
                .iter()
                .filter_map(|m| self.slot_of.get(&m.node).copied())
                .collect(),
            None => (0..self.n).collect(),
        }
    }

    fn advance_active_record(&mut self, record: GroupRecord) {
        let should_update = self
            .active_record
            .as_ref()
            .is_none_or(|cur| record.epoch > cur.epoch);
        if should_update {
            self.report.epoch = record.epoch;
            if record.epoch > 0 {
                self.report.changes_completed =
                    self.report.changes_completed.max(u64::from(record.epoch));
            }
            self.history.check_all_committed_quorum(&record);
            self.active_record = Some(record);
        }
    }

    /// What replica `i` has counted over all its starts.
    pub fn counters(&self, i: usize) -> Counters {
        let mut c = self.nodes[i].counted.clone();
        if let Some(r) = &self.nodes[i].replica {
            add(&mut c, r.counters());
        }
        c
    }

    /// The violations seen so far.
    pub fn violations(&self) -> &[ClusterViolation] {
        &self.history.violations
    }

    /// The last `lines` lines of the transcript.
    pub fn tail(&self, lines: usize) -> String {
        let skip = self.transcript.len().saturating_sub(lines);
        let mut s = String::new();
        for line in self.transcript.iter().skip(skip) {
            s.push_str(line);
            s.push('\n');
        }
        s
    }

    /// What the run did so far.
    pub fn report(&self) -> ClusterReport {
        let mut r = self.report.clone();
        r.time = self.now;
        r.net = self.net.stats().clone();
        r.digest = self.digest;
        let mut c = Counters::default();
        for i in 0..self.n {
            add(&mut c, &self.counters(i));
        }
        r.leased_reads = c.leased_reads;
        r.view_changes = c.view_changes;
        r.pre_votes = c.pre_votes;
        r.step_downs = c.step_downs;
        r.views_started = c.views_started;
        r.recoveries = c.recoveries;
        r.repaired = c.repaired;
        r.splits = c.splits;
        r.probed = c.probed;
        r.truncated = c.truncated;
        r.distrusted_logs = c.distrusted_logs;
        r.found_faulty = c.found_faulty;
        r.released = c.released;
        r.installed = c.installed;
        r.chunks_sent = c.chunks_sent;
        r.chunks_dropped = c.chunks_dropped;
        r.transfers_restarted = c.transfers_restarted;
        r.stint_mismatches = c.stint_mismatches;
        r.head_holds = c.head_holds;
        r.epoch = self.active_record.as_ref().map_or(0, |rec| rec.epoch);
        for node in &self.nodes {
            add_stored(&mut r.segments, &node.stored);
            if let Some(s) = &node.store {
                add_stored(&mut r.segments, &s.counters());
            }
        }
        r.io_failures = self
            .nodes
            .iter()
            .map(|n| {
                let s = n.disk.stats();
                s.failed_writes + s.failed_syncs
            })
            .sum();
        for node in &self.nodes {
            let s = node.disk.stats();
            r.disk_damage += s.damage();
            r.disk_refusals += s.failed_reads
                + s.failed_dir_syncs
                + s.failed_creates
                + s.failed_renames
                + s.failed_removes
                + s.failed_set_lens
                + s.no_room;
        }
        r.writes[0] = self.next_op - 1;
        r.writes[1] = self.history.writes.len() as u64;
        r.writes[2] = self
            .history
            .writes
            .iter()
            .filter(|w| w.acked.is_some())
            .count() as u64;
        r.reads[0] = self.next_read - 1;
        r.reads[1] = self.history.reads.len() as u64;
        r.reads[2] = self
            .history
            .reads
            .values()
            .filter(|r| r.answered.is_some())
            .count() as u64;
        r.acks = self.history.acks;
        r.served = self.served.as_ref().map(|s| s.counts()).unwrap_or_default();
        r
    }

    fn reachable(&self, i: usize) -> bool {
        self.nodes[i].stalled_until.is_none()
            && self.nodes[i]
                .replica
                .as_ref()
                .is_some_and(|r| r.role() != Role::Stopped)
    }

    /// Replica `i`'s clock at time `t`, which is never before the last
    /// change of its rate.
    fn local(&self, i: usize, t: Nanos) -> Nanos {
        let node = &self.nodes[i];
        let (t0, at) = node.clock_base;
        let dt = i128::from(t.saturating_sub(t0));
        let local = at + dt + dt * i128::from(node.drift_ppm) / 1_000_000;
        local.clamp(0, i128::from(Nanos::MAX)) as Nanos
    }

    /// What replica `i`'s clock reads now.
    pub fn clock(&self, i: usize) -> Nanos {
        self.local(i, self.now)
    }

    /// Wall-clock reading in milliseconds since the Unix epoch supplied to
    /// replica `i` at global time `t`. Equals `self.local(i, t) / MS` while
    /// `wall_base_ms == 0` and per-node `wall_offset_ms == 0`.
    fn wall_ms(&self, i: usize, t: Nanos) -> u64 {
        self.wall_base_ms
            .saturating_add(self.local(i, t) / MS)
            .saturating_add(self.nodes[i].wall_offset_ms)
    }

    /// Sets the global Unix-epoch wall-clock base (in milliseconds) added to
    /// every replica's simulated clock reading.
    pub fn set_wall_base_ms(&mut self, base_ms: u64) {
        self.wall_base_ms = base_ms;
    }

    /// Advances every replica's wall-clock reading by `delta_ms` milliseconds
    /// without advancing monotonic timers, for testing automatic incarnation
    /// windows cleanly.
    pub fn advance_wall_ms(&mut self, delta_ms: u64) {
        self.wall_base_ms = self.wall_base_ms.saturating_add(delta_ms);
    }

    /// Sets an additional per-node wall-clock offset in milliseconds for
    /// replica `i`.
    pub fn set_node_wall_offset_ms(&mut self, i: usize, offset_ms: u64) {
        self.nodes[i].wall_offset_ms = offset_ms;
    }

    /// Changes replica `i`'s [`MemoryAcks`] mode from its next start on (for
    /// `Strict <-> Memory` transitions).
    pub fn set_memory_acks(&mut self, i: usize, mode: MemoryAcks) {
        self.nodes[i].memory_acks_override = Some(mode);
        self.note(|| format!("replica {i}: memory_acks={mode:?} from its next start"));
    }

    /// Changes replica `i`'s [`OnLoss`] policy from its next start on.
    pub fn set_on_loss(&mut self, i: usize, on_loss: OnLoss) {
        self.nodes[i].on_loss_override = Some(on_loss);
    }

    /// Returns the last startup wire-version refusal observed on replica `i`
    /// (such as [`WireVersionRefusal::LocalTooOld`] on a downgrade attempt), if
    /// its most recent boot was refused.
    pub fn wire_version_refusal(&self, i: usize) -> Option<WireVersionRefusal> {
        self.nodes[i].wire_version_refusal
    }

    /// Requests advancing replica `i`'s persisted `min_supported_ver` up to
    /// `new_min` (`<= active_wire_ver`), scheduling a durable two-copy
    /// superblock write when an update is planned.
    pub fn advance_min_supported_ver(
        &mut self,
        i: usize,
        new_min: u16,
    ) -> Result<bool, WireVersionRefusal> {
        let t = self.now;
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return Ok(false);
        };
        let action = r.advance_min_supported_ver_with_output(new_min, &mut self.out)?;
        let planned = action.is_some();
        if !self.out.is_empty() {
            self.handle(i, t);
        }
        Ok(planned)
    }

    /// Returns replica `i`'s live [`MemoryStats`] at its local clock, if up.
    pub fn memory_stats(&self, i: usize) -> Option<MemoryStats> {
        let now = self.local(i, self.now);
        self.nodes[i].replica.as_ref().map(|r| r.memory_stats(now))
    }

    /// Closed incarnation boundaries `(incarnation, boundary, decided_at_ms)`
    /// known committed across the group.
    pub fn settled_boundaries(&self) -> Vec<(u32, Lsn, u64)> {
        self.known_boundaries
            .iter()
            .map(|(&inc, &(lsn, at))| (inc, lsn, at))
            .collect()
    }

    /// Records the operator's volatile word to waive the memory view-change
    /// k-rule on replica `i` (`Replica::accept_loss`).
    pub fn accept_loss(&mut self, i: usize) -> Result<(), Refusal> {
        let now = self.local(i, self.now);
        let wall = self.wall_ms(i, self.now);
        let res = match self.nodes[i].replica.as_mut() {
            Some(r) => {
                r.set_wall(wall);
                r.accept_loss(now, &mut self.out)
            }
            None => Err(Refusal::new(RefusalCode::Stopped, "the replica is down")),
        };
        if res.is_ok() {
            self.record_own_dvc(i);
            self.note(|| format!("replica {i}: operator accept_loss set"));
        }
        self.handle(i, self.now);
        res
    }

    /// Runs a clean shutdown of replica `i`: stops new memory acknowledgements,
    /// drains queued disk writes, clears the superblock exposure bit (unless
    /// `lost_memory` holds), and takes the replica down cleanly without losing
    /// disk cache or recording an unclean stop. Returns `true` if shutdown
    /// finished within `within`.
    pub fn clean_shutdown(&mut self, i: usize, within: Nanos) -> bool {
        let now = self.local(i, self.now);
        let wall = self.wall_ms(i, self.now);
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return true;
        };
        r.set_wall(wall);
        r.begin_shutdown(now, &mut self.out);
        self.handle(i, self.now);
        let until = self.now.saturating_add(within);
        while self.now < until {
            let ready = self.nodes[i]
                .replica
                .as_ref()
                .is_none_or(Replica::shutdown_ready);
            if ready {
                break;
            }
            self.advance(MS);
        }
        let ready = self.nodes[i]
            .replica
            .as_ref()
            .is_none_or(Replica::shutdown_ready);
        if let Some(r) = self.nodes[i].replica.as_ref()
            && ready
            && r.lost_memory()
            && !r.exposed()
        {
            let node_id = self.nodes[i].node_id;
            self.history.broke(
                ClusterRule::LostMemoryRule,
                format!(
                    "node {node_id} cleared exposed during clean shutdown while lost_memory was set"
                ),
            );
        }
        self.take_down(i);
        self.nodes[i].restart_at = None;
        self.nodes[i].crash_first = false;
        self.note(|| format!("replica {i}: clean shutdown (ready={ready})"));
        ready
    }

    /// Crashes every listed replica simultaneously (modeling a correlated power
    /// cut) without restarting them yet.
    pub fn power_cut(&mut self, slots: &[usize]) {
        for &i in slots {
            if i < self.n && matches!(self.nodes[i].slot_state, PartitionSlot::Running) {
                self.crash(i);
            }
        }
    }

    /// Makes replica `i`'s clock run fast or slow by `ppm` millionths from
    /// now on, down to a tenth of the true rate. It goes on from what it
    /// reads now, and never runs backwards.
    pub fn set_drift(&mut self, i: usize, ppm: i64) {
        let at = i128::from(self.local(i, self.now));
        let node = &mut self.nodes[i];
        node.clock_base = (self.now, at);
        node.drift_ppm = ppm.max(-900_000);
        self.note(|| format!("replica {i}: its clock runs {ppm} millionths off"));
    }

    fn note(&mut self, line: impl FnOnce() -> String) {
        if self.transcript.len() >= TRANSCRIPT {
            self.transcript.pop_front();
        }
        let t = self.now as f64 / MS as f64;
        self.transcript
            .push_back(format!("{t:>11.3} ms  {}", line()));
    }

    fn mix(&mut self, x: u64) {
        self.digest = (self.digest ^ x).wrapping_mul(0x0000_0100_0000_01b3);
    }

    // ----- Time -----

    /// Moves time on by `dt`: everything due by then happens in the order
    /// it is due, replicas due to start start, stalls due to end end, and
    /// every replica that runs has its timers checked.
    pub fn advance(&mut self, dt: Nanos) {
        let end = self.now + dt.max(1);
        self.run_until(end);
        self.now = end;
        for i in 0..self.n {
            if self.nodes[i].restart_at.is_some_and(|t| t <= end) {
                self.start(i);
            }
        }
        for i in 0..self.n {
            if self.nodes[i].stalled_until.is_some_and(|t| t <= end) {
                self.wake(i);
            }
        }
        for i in 0..self.n {
            if self.nodes[i].stalled_until.is_some() || self.nodes[i].replica.is_none() {
                continue;
            }
            let now = self.local(i, end);
            let wall = self.wall_ms(i, end);
            if let Some(r) = self.nodes[i].replica.as_mut() {
                r.set_wall(wall);
                r.tick(now, &mut self.out);
            }
            let in_phase1 = self.nodes[i].replica.as_ref().is_some_and(|r| {
                matches!(
                    r.rolling_upgrade().phase(),
                    zr_cluster::UpgradePhase::Phase1Mixed { .. }
                ) && r.pending_superblock_wire_versions().is_none()
            });
            if in_phase1 {
                let ours = self.nodes[i].versions;
                for peer in 0..self.n {
                    if peer == i
                        || !self.reachable(peer)
                        || self.nodes[peer].wire_version_refusal.is_some()
                    {
                        continue;
                    }
                    let theirs = self.nodes[peer].versions;
                    if ours.shared(theirs).is_none() {
                        continue;
                    }
                    let peer_id = self.nodes[peer].node_id;
                    let Some(peer_caps) = self.nodes[peer].replica.as_ref().map(Replica::wire_caps)
                    else {
                        continue;
                    };
                    if let Some(r) = self.nodes[i].replica.as_mut() {
                        let _ =
                            r.observe_peer_wire_caps_with_output(peer_id, peer_caps, &mut self.out);
                    }
                }
            }
            self.handle(i, end);
            if self.nodes[i].pending_hand_out.is_some() {
                self.try_submit_raw_hand_out(i, end);
            }
            if let Some(mut s) = self.served.take() {
                s.tick(i, now, self.nodes[i].replica.as_ref(), &mut self.history);
                self.served = Some(s);
            }
            if let Some(mut b) = self.blobs.take() {
                b.tick(i, now, &mut self.history);
                for line in b.take_notes() {
                    self.note(move || line);
                }
                self.blobs = Some(b);
                self.flush_blob_events(end);
            }
        }
    }

    fn flush_blob_outgoing(&mut self, t: Nanos) {
        let Some(frames) = self.blobs.as_deref_mut().map(ServedBlobs::take_outgoing) else {
            return;
        };
        for OutBlobFrame { from, to, bytes } in frames {
            let Some(&to_slot) = self.slot_of.get(&to) else {
                continue;
            };
            let Some(version) = self.connect(from, to_slot) else {
                continue;
            };
            self.net
                .send(t, from as u16, to_slot as u16, version, bytes);
        }
    }

    /// Flushes queued outgoing blob frames, lower-epoch notices, and
    /// primary wholeness reports into the simulated network and replicas.
    fn flush_blob_events(&mut self, t: Nanos) {
        if self.blobs.is_none() {
            return;
        }
        loop {
            self.flush_blob_outgoing(t);
            let notices = self
                .blobs
                .as_deref_mut()
                .map(ServedBlobs::take_epoch_notices)
                .unwrap_or_default();
            for OutEpochNotice { from, to } in notices {
                if let Some(r) = self.nodes[from].replica.as_ref()
                    && self.nodes[from]
                        .last_durable_epoch
                        .is_some_and(|ep| ep >= r.epoch())
                {
                    let msg = Message::in_epoch(
                        SIM_CLUSTER,
                        PARTITION,
                        self.nodes[from].node_id,
                        r.epoch(),
                        r.stint(),
                        r.view(),
                        Body::Epoch {
                            record: r.group_record().to_bytes(),
                        },
                    );
                    let _ = self.send_wire(from, to, t, &msg);
                }
            }
            let reports = self
                .blobs
                .as_deref_mut()
                .map(ServedBlobs::take_whole_reports)
                .unwrap_or_default();
            if reports.is_empty() {
                break;
            }
            for rep in reports {
                let local_now = self.local(rep.slot, t);
                if let Some(r) = self.nodes[rep.slot].replica.as_mut() {
                    r.set_wall(local_now / MS);
                    r.note_blob_whole(
                        local_now,
                        rep.epoch,
                        rep.view,
                        rep.node,
                        rep.stint,
                        rep.nonce,
                        &mut self.out,
                    );
                }
                if !self.out.is_empty() {
                    self.handle_inner(rep.slot, t);
                }
            }
        }
    }

    /// Carries out every message delivery and disk step due by `end`, each
    /// at its time, or at once if its time has passed: a disk step held up
    /// by a stall comes due in the past.
    fn run_until(&mut self, end: Nanos) {
        loop {
            let net = self.net.next_due().filter(|&t| t <= end);
            let disk = (0..self.n)
                .filter(|&i| self.nodes[i].stalled_until.is_none())
                .filter_map(|i| {
                    let due = self.nodes[i].store.as_ref()?.due()?;
                    (due <= end).then_some((due, i))
                })
                .min();
            match (net, disk) {
                (Some(t), d) if d.is_none_or(|(dt, _)| t <= dt) => {
                    self.now = self.now.max(t);
                    if let Some((from, to, version, bytes)) = self.net.take_due(t) {
                        self.deliver(self.now, from, to, version, bytes);
                    }
                }
                (_, Some((t, i))) => {
                    self.now = self.now.max(t);
                    self.disk_step(i, self.now);
                }
                _ => return,
            }
        }
    }

    fn deliver(&mut self, t: Nanos, from_slot: u16, to_slot: u16, version: u16, bytes: Bytes) {
        let from_id = self
            .node_ids
            .get(from_slot as usize)
            .copied()
            .unwrap_or(from_slot);
        self.deliver_from_id(t, from_id, to_slot as usize, version, bytes);
    }

    fn deliver_from_id(&mut self, t: Nanos, from: u16, i: usize, version: u16, bytes: Bytes) {
        if let PartitionSlot::RetiredStateless { area, silent } = &self.nodes[i].slot_state {
            if !*silent
                && self.nodes[i].stalled_until.is_none()
                && self.nodes[i].versions.contains(version)
            {
                let area = area.clone();
                if BlobMessage::is_blob(&bytes) {
                    if let Ok(msg) = BlobMessage::decode(&bytes)
                        && let Some(reply) =
                            retired_blob_notice(SIM_CLUSTER, PARTITION, &area, &msg)
                        && self.send_wire(i, msg.from, t, &reply)
                    {
                        self.report.retired_notices_sent += 1;
                    }
                } else if let Ok(msg) = Message::decode_at(version, &bytes)
                    && let Some(reply) = retired_notice(SIM_CLUSTER, PARTITION, &area, &msg)
                    && self.send_wire(i, msg.from, t, &reply)
                {
                    self.report.retired_notices_sent += 1;
                }
            }
            return;
        }
        if self.nodes[i].replica.is_none() {
            return;
        }
        if self.nodes[i].stalled_until.is_some() {
            if self.nodes[i].inbox.len() < INBOX {
                self.nodes[i].inbox.push_back((from, version, bytes));
            }
            return;
        }
        self.receive(i, t, from, version, &bytes);
    }

    /// Encodes `message` on slot `i`'s link to operator node `to` and pushes
    /// it onto the simulated network, returning `true` when queued.
    fn send_wire(&mut self, i: usize, to: u16, t: Nanos, message: &Message) -> bool {
        let Some(&to_slot) = self.slot_of.get(&to) else {
            return false;
        };
        // A link refused at its hello sends nothing until one of its ends
        // starts again.
        let link = self.nodes[i].links[to_slot];
        if link.conn == Conn::Refused {
            return false;
        }
        let written = link.spoken;
        self.encoded.clear();
        match message.encode_at(written, &mut self.encoded) {
            Ok(()) => {}
            Err(EncodeError::NoForm { .. }) => {
                self.report.withheld += 1;
                return false;
            }
            Err(e) => {
                self.history.broke(
                    ClusterRule::Anomaly,
                    format!("replica {i} could not write a message to {to}: {e}"),
                );
                return false;
            }
        }
        let Some(version) = self.connect(i, to_slot) else {
            return false;
        };
        if written != version {
            self.report.stale_versions += 1;
            return false;
        }
        *self.report.sent_at.entry(version).or_default() += 1;
        let bytes = Bytes::copy_from_slice(&self.encoded);
        self.net.send(t, i as u16, to_slot as u16, version, bytes);
        true
    }

    /// The version of the connection under replica `i`'s link to `to`, set
    /// up first if there is none: each end works it out alone from the two
    /// ranges, as from their hellos, so the link then writes at it. `None`
    /// if the connection was refused at its hello, which is counted when it
    /// happens, once, and not for each message the link then does not send.
    fn enqueue_superblock_outputs(&mut self, slot: usize, t: Nanos, outs: Vec<Output>) {
        for o in outs {
            if let Output::Disk(op) = o {
                let staged_wv =
                    if matches!(op, DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _)) {
                        self.nodes[slot]
                            .replica
                            .as_mut()
                            .and_then(Replica::take_staged_wire_versions)
                    } else {
                        None
                    };
                if let Some(s) = self.nodes[slot].store.as_mut() {
                    if !s.stopped() {
                        self.history.given(slot, None);
                    }
                    s.give_with_wire_versions(op, staged_wv, t);
                }
                self.held(slot);
            }
        }
    }

    fn connect(&mut self, i: usize, to: usize) -> Option<u16> {
        match self.nodes[i].links[to].conn {
            Conn::At(version) => Some(version),
            Conn::Refused => None,
            Conn::None => {
                if self.nodes[to].wire_version_refusal.is_some() {
                    return None;
                }
                let (ours, theirs) = (self.nodes[i].versions, self.nodes[to].versions);
                let Some(shared_ver) = ours.shared(theirs) else {
                    self.nodes[i].links[to].conn = Conn::Refused;
                    self.report.versions_refused += 1;
                    self.note(|| {
                        format!(
                            "replica {i}: its link to {to} was refused at its hello: \
                             it speaks {ours}, and {to} {theirs}"
                        )
                    });
                    return None;
                };
                let (i_id, to_id) = (self.nodes[i].node_id, self.nodes[to].node_id);
                let i_caps = self.nodes[i].replica.as_ref().map_or_else(
                    || {
                        let active = Versions::RELEASED
                            .lowest()
                            .clamp(ours.lowest(), ours.highest());
                        PeerWireCaps::new(ours.lowest(), ours.highest(), active)
                            .expect("valid Versions range")
                    },
                    Replica::wire_caps,
                );
                let to_caps = self.nodes[to].replica.as_ref().map_or_else(
                    || {
                        let active = Versions::RELEASED
                            .lowest()
                            .clamp(theirs.lowest(), theirs.highest());
                        PeerWireCaps::new(theirs.lowest(), theirs.highest(), active)
                            .expect("valid Versions range")
                    },
                    Replica::wire_caps,
                );
                let mut i_out = Vec::new();
                let negotiated = if let Some(r) = self.nodes[i].replica.as_mut() {
                    match r.observe_peer_wire_caps_with_output(to_id, to_caps, &mut i_out) {
                        Ok((ver, _)) => ver,
                        Err(refusal) => {
                            self.nodes[i].links[to].conn = Conn::Refused;
                            self.report.versions_refused += 1;
                            self.note(|| {
                                format!(
                                    "replica {i}: its link to {to} was refused by wire caps: {refusal}"
                                )
                            });
                            return None;
                        }
                    }
                } else {
                    shared_ver
                };
                let mut to_out = Vec::new();
                if let Some(r_to) = self.nodes[to].replica.as_mut()
                    && let Err(refusal) =
                        r_to.observe_peer_wire_caps_with_output(i_id, i_caps, &mut to_out)
                {
                    self.nodes[i].links[to].conn = Conn::Refused;
                    self.report.versions_refused += 1;
                    self.note(|| {
                        format!("replica {i}: peer {to} refused its hello by wire caps: {refusal}")
                    });
                    return None;
                }
                let version = negotiated.clamp(ours.lowest().max(theirs.lowest()), shared_ver);
                self.nodes[i].links[to].conn = Conn::At(version);
                self.nodes[i].links[to].spoken = version;
                if let Some(r) = self.nodes[i].replica.as_mut() {
                    r.set_peer_version(to_id, shared_ver);
                }
                let t = self.now;
                if !i_out.is_empty() {
                    self.enqueue_superblock_outputs(i, t, i_out);
                }
                if !to_out.is_empty() {
                    self.enqueue_superblock_outputs(to, t, to_out);
                }
                Some(version)
            }
        }
    }

    /// Replica `i` reads a message from `from` at time `t`, at `version` of
    /// the peer protocol, the version of the connection it came over.
    fn receive(&mut self, i: usize, t: Nanos, from: u16, version: u16, bytes: &Bytes) {
        self.mix((u64::from(from) << 32) | i as u64);
        self.mix(u64::from(crc32c(bytes)));
        if !self.nodes[i].versions.contains(version) {
            // It started again with other versions since the message was
            // sent: the connection the message came over closed with the
            // process.
            self.report.stale_versions += 1;
            return;
        }
        if BlobMessage::is_blob(bytes)
            && let Some(mut b) = self.blobs.take()
        {
            let now = self.local(i, t);
            b.receive(i, now, bytes, &mut self.history);
            for line in b.take_notes() {
                self.note(move || line);
            }
            self.blobs = Some(b);
            self.flush_blob_events(t);
            return;
        }
        let message = match Message::decode_at(version, bytes) {
            Ok(m) => m,
            Err(DecodeError::UnknownTag(tag)) if self.cfg.mixed_versions => {
                self.report.unknown_tags += 1;
                self.note(|| {
                    format!(
                        "replica {i} ignored unknown tag {tag:#04x} from {from} at version {version}"
                    )
                });
                return;
            }
            Err(e) => {
                self.history.broke(
                    ClusterRule::Anomaly,
                    format!("replica {i} could not decode a message from {from}: {e}"),
                );
                return;
            }
        };
        let now = self.local(i, t);
        let wall = self.wall_ms(i, t);
        let node_id = self.nodes[i].node_id;
        if let Body::DoViewChange {
            flags,
            q_rec,
            incarnation,
            incarnation_at,
            ..
        } = message.body
            && let Some(r) = self.nodes[i].replica.as_ref()
            && r.role() != Role::Stopped
            && !r.is_idle()
            && message.cluster_id == SIM_CLUSTER
            && message.partition == PARTITION
            && message.epoch == r.epoch()
            && r.member_list()
                .position_of(message.from, message.stint)
                .is_some()
        {
            let entry = self
                .view_dvc_received
                .entry((i, message.epoch, message.view))
                .or_default()
                .entry(message.from)
                .or_default();
            entry.kept |= (flags & Body::DVC_FLAG_LOST) == 0;
            entry.accept_loss |= flags & Body::DVC_FLAG_ACCEPT_LOSS != 0;
            entry.auto_allowed |= flags & Body::DVC_FLAG_AUTO_ALLOWED != 0;
            if q_rec > 0 {
                entry.q_rec = if entry.q_rec == 0 {
                    q_rec
                } else {
                    entry.q_rec.min(q_rec)
                };
            }
            if incarnation > entry.incarnation
                || (incarnation == entry.incarnation && incarnation_at > entry.incarnation_at)
            {
                entry.incarnation = incarnation;
                entry.incarnation_at = incarnation_at;
            }
        }
        let wrong_same_epoch_stint = self.nodes[i].replica.as_ref().is_some_and(|r| {
            r.role() != Role::Stopped
                && !r.is_idle()
                && message.cluster_id == SIM_CLUSTER
                && message.partition == PARTITION
                && message.from != node_id
                && message.from != NO_NODE
                && message.epoch == r.epoch()
                && !matches!(message.body, Body::Epoch { .. })
                && r.member_list()
                    .position_of_node(message.from)
                    .is_some_and(|p| r.member_list().as_slice()[p].stint != message.stint)
        });
        let was_crossing = self.nodes[i]
            .replica
            .as_ref()
            .is_some_and(Replica::is_crossing);
        let before_mm = self.nodes[i]
            .replica
            .as_ref()
            .map_or(0, |r| r.counters().stint_mismatches);
        let out_start = self.out.len();
        if let Some(r) = self.nodes[i].replica.as_mut() {
            r.set_peer_version(from, version);
            r.set_wall(wall);
            r.receive(now, message, &mut self.out);
            if wrong_same_epoch_stint {
                let after_mm = r.counters().stint_mismatches;
                let emitted = &self.out[out_start..];
                let bad_out = emitted.iter().any(|o| {
                    !matches!(
                        o,
                        Output::Send { message, .. } if matches!(message.body, Body::Epoch { .. })
                    )
                });
                if bad_out
                    || (!was_crossing && after_mm == before_mm)
                    || (was_crossing && !emitted.is_empty() && after_mm == before_mm)
                {
                    self.history.broke(
                        ClusterRule::Counted,
                        format!(
                            "node {node_id} acted on a same-epoch message from node {from} with a wrong stint"
                        ),
                    );
                }
            }
            self.handle(i, t);
        }
    }

    fn disk_step(&mut self, i: usize, t: Nanos) {
        let done = self.nodes[i].store.as_mut().and_then(|s| s.advance(t));
        self.held(i);
        let Some(done) = done else {
            return;
        };
        self.mix(0xd15c ^ ((i as u64) << 8));
        self.history.answered(i, done == DiskDone::Failed);
        if let Some((state, generation)) = self.nodes[i]
            .store
            .as_mut()
            .and_then(ReplicaStore::take_sb_answered)
        {
            let (wrote_area, decoded_area) = match self.nodes[i].store.as_ref() {
                Some(s) => (
                    s.last_sb_wrote_area(),
                    s.superblock_area()
                        .and_then(|bytes| GroupArea::decode(bytes).ok()),
                ),
                None => (false, None),
            };
            let sb_epoch = decoded_area.as_ref().map_or(0, |a| a.record.epoch);
            let node_id = self.nodes[i].node_id;
            let stint = self.nodes[i].stint;
            self.nodes[i].sb_relied = Some(ReliedSuperblock {
                epoch: sb_epoch,
                view: state.view,
                voted_view: state.voted_view,
                recovering: state.recovering,
                generation,
            });
            self.nodes[i].last_durable_recovering = state.recovering;
            self.history.observe_superblock(
                node_id,
                sb_epoch,
                state.recovering,
                state.commit_lsn.0,
                state.base.0,
            );
            if state.base.0 > 0 && state.base_chain_hash != 0 {
                self.history.note_base(node_id, stint, state.base.0);
                if let Some(s) = self.served.as_mut() {
                    s.note_base(i, state.base.0);
                }
            }
            if let Some(area) = decoded_area {
                if wrote_area {
                    self.history.observe_record(node_id, &area.record);
                    let in_flight_r4 = self.nodes[i].r4_write_in_flight.take();
                    let is_crossing = self.nodes[i]
                        .replica
                        .as_ref()
                        .is_some_and(Replica::is_crossing);
                    let prev_epoch = self.nodes[i].last_durable_epoch;
                    if area.role == MemberRole::Member
                        && !state.recovering
                        && area.record.epoch > 0
                        && area.mark == zr_cluster::AreaMark::None
                        && (is_crossing || in_flight_r4 == Some(area.record.epoch))
                        && prev_epoch.is_none_or(|prev| prev < area.record.epoch)
                    {
                        self.history.note_r4_entry(node_id, area.record.epoch);
                    }
                    self.nodes[i].last_durable_epoch = Some(area.record.epoch);
                    self.nodes[i].last_durable_area = Some(area.clone());
                    self.advance_active_record(area.record);
                } else if self.nodes[i].last_durable_epoch.is_none() {
                    self.nodes[i].last_durable_epoch = Some(sb_epoch);
                }
            } else if self.nodes[i].last_durable_epoch.is_none() {
                self.nodes[i].last_durable_epoch = Some(0);
            }
        }
        let over = self.nodes[i].store.as_ref().is_some_and(|s| s.wrote_over());
        if over && done == DiskDone::Done {
            self.report.written_over += 1;
            self.note(|| format!("replica {i}: a batch was written over one it could not read"));
        } else if over && done == DiskDone::Refused {
            self.report.overwrites_refused += 1;
            self.note(|| {
                format!("replica {i}: a batch did not take the place of one it could not read")
            });
        } else if done == DiskDone::Refused {
            self.report.installs_refused += 1;
            self.note(|| format!("replica {i}: a snapshot received was refused at its install"));
        }
        let now = self.local(i, t);
        let wall = self.wall_ms(i, t);
        if let Some(r) = self.nodes[i].replica.as_mut() {
            let prev_active = r.active_wire_ver();
            r.set_wall(wall);
            r.disk_done(now, done, &mut self.out);
            let next_active = r.active_wire_ver();
            if next_active != prev_active {
                for link in &mut self.nodes[i].links {
                    if matches!(link.conn, Conn::At(_)) {
                        link.conn = Conn::None;
                        link.spoken = next_active;
                    }
                }
                for peer in 0..self.nodes.len() {
                    if peer != i && matches!(self.nodes[peer].links[i].conn, Conn::At(_)) {
                        self.nodes[peer].links[i].conn = Conn::None;
                        self.nodes[peer].links[i].spoken = next_active;
                    }
                }
            }
            self.handle(i, t);
        }
        if self.nodes[i].pending_hand_out.is_some() {
            self.try_submit_raw_hand_out(i, t);
        }
    }

    /// Carries out what replica `i` asked for at time `t`: the engine side
    /// looks first, then everything the replica asked for is carried out,
    /// and only then does its keeper or standby have its log released, so
    /// that every commit the replica reported is checked against its log
    /// before the log moves on (D374).
    fn handle(&mut self, i: usize, t: Nanos) {
        self.handle_inner(i, t);
        self.flush_blob_events(t);
    }

    fn handle_inner(&mut self, i: usize, t: Nanos) {
        self.record_own_dvc(i);
        self.check_memory_invariants(i, t);
        self.serve(i, t);
        self.carry_out(i, t);
        self.keep(i, t);
        while !self.out.is_empty() {
            self.carry_out(i, t);
        }
        self.sync_blobs_replica(i, t);
        self.check_memory_invariants(i, t);
    }

    fn sync_blobs_replica(&mut self, i: usize, t: Nanos) {
        let Some(mut b) = self.blobs.take() else {
            return;
        };
        if let Some(r) = self.nodes[i].replica.as_ref() {
            let now = self.local(i, t);
            let question = r.blob_whole_question();
            b.sync_replica(
                i,
                now,
                r.role(),
                r.fence_view(),
                r.is_loading_open_entry(),
                question.as_ref(),
                r.commit().0,
                &mut self.history,
            );
        }
        for line in b.take_notes() {
            self.note(move || line);
        }
        self.blobs = Some(b);
    }

    /// Records replica `i`'s own DoViewChange facts whenever it is an anchored
    /// voting member in view change, so collector `M9`/`M11` checks see the
    /// collector's own contribution alongside received peer DVCs.
    fn record_own_dvc(&mut self, i: usize) {
        let node_id = self.nodes[i].node_id;
        let sb_inc_nonzero = self.nodes[i].store.as_ref().is_some_and(|s| {
            s.superblock_states()
                .first()
                .is_some_and(|sb| sb.incarnation > 0)
        });
        let Some(r) = self.nodes[i].replica.as_ref() else {
            return;
        };
        if r.role() != Role::ViewChange || r.member_role() != MemberRole::Member || !r.is_anchored()
        {
            return;
        }
        let (inc, inc_at) = r.log_incarnation();
        let auto_allowed = r.config().on_loss == OnLoss::Automatic
            && (r.config().memory_acks.is_on()
                || r.exposed()
                || r.lost_memory()
                || inc > 0
                || sb_inc_nonzero);
        match self
            .view_dvc_received
            .entry((i, r.epoch(), r.view()))
            .or_default()
            .entry(node_id)
        {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(DvcFact {
                    kept: !r.lost_memory(),
                    accept_loss: r.accept_loss_set(),
                    auto_allowed,
                    q_rec: r.q_rec(),
                    incarnation: inc,
                    incarnation_at: inc_at,
                });
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let entry = slot.get_mut();
                entry.kept |= !r.lost_memory();
                entry.accept_loss |= r.accept_loss_set();
                entry.auto_allowed |= auto_allowed;
            }
        }
    }

    /// Audits live replicated-memory invariants (`M1`, `M4`, `M8`, `M9`,
    /// `M10`, `M11`) on replica `i` at time `t`.
    fn check_memory_invariants(&mut self, i: usize, t: Nanos) {
        let local_now = self.local(i, t);
        let ClusterWorld {
            nodes,
            history,
            archive,
            view_dvc_received,
            ..
        } = self;
        let node = &mut nodes[i];
        let node_id = node.node_id;
        let stint = node.stint;
        let Some(r) = node.replica.as_ref() else {
            return;
        };
        let cm = r.commit_mem().0;
        let c = r.commit().0;
        let inc = r.incarnation();
        let epoch = r.epoch();
        let mem_on = r.config().memory_acks.is_on();
        let base_noted =
            r.base() == Lsn::ZERO || r.noted_time().is_some_and(|(n, _)| n >= r.base());
        let commit_intact = !r.batches().any(|b| b.first.0 <= c && !b.intact);
        if c > 0 && base_noted && commit_intact {
            history.note_durable_in_incarnation(inc, c);
        }
        if !mem_on && cm > c {
            history.broke(
                ClusterRule::DiskModeUnchanged,
                format!("node {node_id} with memory_acks off had commit_mem {cm} > commit {c}"),
            );
        }
        if cm > node.last_commit_mem && base_noted {
            let prev_cm = node.last_commit_mem;
            node.last_commit_mem = cm;
            history.mem_committed(i, inc, cm, &|at| r.hash_at(Lsn(at)));
            let q = r
                .config()
                .memory_acks
                .quorum()
                .map_or(0, |mq| mq.count(r.member_list().len()) as u8);
            // Record every batch in `(prev_cm, cm]` as memory-committed and
            // check `ExposureOrder` / `BacklogBounded` whenever the primary
            // had to count its own unsynced head (`b.last > r.held()` and
            // fewer than `q` other voting members already held/memory-acked
            // the batch).
            let base = r.base().0;
            let mut primary_needed_ceiling = 0u64;
            let mut cur = cm;
            while cur > prev_cm && cur > base {
                let Some(b) = r.batch_holding(Lsn(cur)) else {
                    break;
                };
                if b.intact
                    && let Some(bh) = b.hash
                {
                    history.note_mem_committed(inc, b.first.0, b.last.0, bh);
                    let other_holders = if r.role() == Role::Primary
                        && r.member_role() == MemberRole::Member
                        && mem_on
                        && q > 0
                    {
                        let peer_mem =
                            history
                                .mem_acked_by
                                .get(&(inc, b.first.0, bh))
                                .map_or(0, |set| {
                                    set.iter()
                                        .filter(|&&(n, st)| {
                                            n != node_id
                                                && r.member_list().position_of(n, st).is_some()
                                        })
                                        .count()
                                });
                        let peer_dur = r
                            .member_list()
                            .iter()
                            .filter(|m| m.node != node_id)
                            .filter(|m| {
                                let k = (m.node, m.stint);
                                let already_mem = history
                                    .mem_acked_by
                                    .get(&(inc, b.first.0, bh))
                                    .is_some_and(|set| set.contains(&k));
                                !already_mem
                                    && (history
                                        .durable_held
                                        .get(&k)
                                        .is_some_and(|h| h.get(&b.first.0) == Some(&bh))
                                        || history
                                            .durable_lost
                                            .get(&k)
                                            .is_some_and(|l| l.contains(&(b.first.0, bh)))
                                        || history
                                            .durable_base
                                            .get(&k)
                                            .is_some_and(|&db| db >= b.last.0)
                                        || history
                                            .durable_lost_base
                                            .get(&k)
                                            .is_some_and(|&db| db >= b.last.0))
                            })
                            .count();
                        peer_mem + peer_dur
                    } else {
                        usize::MAX
                    };
                    let needed_own =
                        b.last.0 > c && b.last.0 > r.held().0 && other_holders < usize::from(q);
                    if needed_own {
                        primary_needed_ceiling = primary_needed_ceiling.max(b.last.0);
                    }
                    let primary_exposed = r.role() == Role::Primary
                        && r.member_role() == MemberRole::Member
                        && (needed_own || (r.exposed() && r.q_rec() > 0 && r.q_rec() <= q));
                    if primary_exposed {
                        history.note_mem_ack(inc, node_id, stint, b.first.0, bh);
                    }
                }
                cur = b.first.0.saturating_sub(1);
            }
            if primary_needed_ceiling > 0 {
                if let Some(store) = node.store.as_ref() {
                    let states = store.superblock_states();
                    history.check_exposure_order(
                        node_id,
                        q,
                        &states,
                        "advanced commit_mem counting its own unsynced head",
                    );
                }
                if let MemoryAcks::On {
                    max_unsynced_bytes,
                    max_unsynced_age,
                    ..
                } = r.config().memory_acks
                {
                    let floor = r.held().0.max(base);
                    let mut acked_bytes = 0u64;
                    let mut scan = primary_needed_ceiling;
                    while scan > floor {
                        let Some(b) = r.batch_holding(Lsn(scan)) else {
                            break;
                        };
                        if b.intact
                            && let Some(bh) = b.hash
                        {
                            acked_bytes = acked_bytes
                                .saturating_add(archive.get(&bh).map_or(0, |f| f.len() as u64));
                        }
                        scan = b.first.0.saturating_sub(1);
                    }
                    let oldest_age = r.memory_stats(local_now).oldest_unsynced_age;
                    history.check_backlog_bounded(
                        node_id,
                        acked_bytes,
                        max_unsynced_bytes,
                        oldest_age,
                        max_unsynced_age,
                        "advanced commit_mem counting its own unsynced head",
                    );
                }
            }
        }
        let changes_len = r.incarnation_changes().len();
        if changes_len > node.incarnation_changes_seen {
            let new_changes: Vec<_> =
                r.incarnation_changes()[node.incarnation_changes_seen..].to_vec();
            let n = r.member_list().len();
            let q = zr_cluster::quorum(n);
            let rq = r.config().restart_quorum.unwrap_or(q).clamp(q, n);
            let auto_window_ms = r.config().incarnation_auto_window_ms;
            node.incarnation_changes_seen = changes_len;
            for change in new_changes {
                history.note_incarnation_decision(&change);
                match view_dvc_received.get(&(i, epoch, change.view)) {
                    Some(dvcs) => match change.cause {
                        IncarnationCause::Automatic => {
                            let all_n = dvcs.len() >= n;
                            let all_auto = dvcs.values().all(|d| d.auto_allowed);
                            let max_prev = dvcs
                                .values()
                                .filter(|d| d.incarnation > 0)
                                .map(|d| d.incarnation_at)
                                .max();
                            let window_ok = max_prev.is_none_or(|prev| {
                                prev.checked_add(auto_window_ms)
                                    .is_some_and(|ready| change.decided_at >= ready)
                            });
                            if !all_n || !all_auto || !window_ok {
                                history.broke(
                                    ClusterRule::OneDecider,
                                    format!(
                                        "node {node_id} decided automatic incarnation {} in view {} without preconditions (dvcs={}/{}, all_auto={all_auto}, window_ok={window_ok})",
                                        change.incarnation,
                                        change.view,
                                        dvcs.len(),
                                        n
                                    ),
                                );
                            }
                        }
                        IncarnationCause::Operator => {
                            let accepted = dvcs.values().filter(|d| d.accept_loss).count();
                            if accepted < rq {
                                history.broke(
                                    ClusterRule::OneDecider,
                                    format!(
                                        "node {node_id} decided operator incarnation {} in view {} with only {accepted} of {rq} accept_loss flags",
                                        change.incarnation, change.view
                                    ),
                                );
                            }
                        }
                    },
                    None => {
                        history.broke(
                            ClusterRule::OneDecider,
                            format!(
                                "node {node_id} decided incarnation {} in epoch {epoch} view {} with no recorded DoViewChange set",
                                change.incarnation, change.view
                            ),
                        );
                    }
                }
            }
        }
        if r.lost_memory() {
            node.had_lost_memory.get_or_insert((inc, epoch, c));
        } else if let Some((lost_inc, lost_epoch, lost_commit_floor)) = node.had_lost_memory.take()
            && r.role() != Role::Recovering
            && inc == lost_inc
            && epoch == lost_epoch
            && (r.held().0 < lost_commit_floor
                || (r.role() == Role::ViewChange && r.held() < r.commit()))
        {
            history.broke(
                ClusterRule::LostMemoryRule,
                format!(
                    "node {node_id} cleared lost_memory in {:?} before durable catch-up (held {}, commit {}, floor {lost_commit_floor})",
                    r.role(),
                    r.held(),
                    r.commit()
                ),
            );
        }
    }

    /// Has replica `i`'s log released as far as its keeper, or its
    /// standby, allows, at time `t`.
    fn keep(&mut self, i: usize, t: Nanos) {
        let now = self.local(i, t);
        let ClusterWorld {
            nodes,
            out,
            served,
            blobs,
            history,
            snapshot_meta,
            ..
        } = self;
        let node = &mut nodes[i];
        let Some(r) = node.replica.as_mut() else {
            return;
        };
        if let Some(s) = served.as_mut() {
            s.keep(i, now, r, out);
            return;
        }
        if let Some(b) = blobs.as_mut() {
            b.keep(i, now, r, out);
            return;
        }
        let Some(keeper) = node.keeper.as_mut() else {
            return;
        };
        match keeper.turn(now, r, out, |lsn, digest| {
            snapshot_meta.get(&(lsn, digest)).cloned()
        }) {
            Ok(()) => {
                if let Some((lsn, digest)) = keeper.take_needs_seed() {
                    if let Some((ts, incs)) = snapshot_meta.get(&(lsn, digest)).cloned() {
                        keeper.seed_meta(ts, incs.clone());
                        r.note_time(lsn, ts, &incs);
                    } else {
                        r.note_time(lsn, Timestamp(0), &[]);
                    }
                }
                if let Some((lsn, digest, ts, incs)) = keeper.take_saved_meta() {
                    snapshot_meta.insert((lsn, digest), (ts, incs.clone()));
                    r.note_time(lsn, ts, &incs);
                }
            }
            Err(Stop::Broken(e)) => {
                node.keeper = None;
                history.broke(
                    ClusterRule::Recovery,
                    format!("the keeper of replica {i} cannot go on: {e}"),
                );
            }
            Err(Stop::Refused(e)) => self.keeper_refused(i, t, e),
        }
    }

    /// The disk refused a call of replica `i`'s keeper at time `t`. The
    /// keeper is gone, nothing more of the log is released, and the
    /// machine starts again shortly, as after a start that failed on a
    /// write: what the refused call left in doubt is settled by the crash
    /// before anything is read back. No choice of the seed is made here.
    fn keeper_refused(&mut self, i: usize, t: Nanos, e: String) {
        let node = &mut self.nodes[i];
        node.keeper = None;
        node.crash_first = true;
        node.restart_at = Some(t + 5 * MS);
        self.report.keeper_stops += 1;
        self.note(|| format!("replica {i}: its keeper stopped, the disk refused a call: {e}"));
    }

    /// Carries out what replica `i` asked for, in order.
    fn carry_out(&mut self, i: usize, t: Nanos) {
        let mut out = std::mem::take(&mut self.out);
        for o in out.drain(..) {
            match o {
                Output::Send { to, mut message } => {
                    if let Body::InstallSnap { chunk, crc, .. } = &mut message.body
                        && !chunk.is_empty()
                        && self.rng.chance(self.damage_chunks.0, self.damage_chunks.1)
                    {
                        let mut bytes = chunk.to_vec();
                        let k = self.rng.below(bytes.len() as u64) as usize;
                        bytes[k] ^= 1 << self.rng.below(8);
                        if self.rng.chance(1, 2) {
                            *crc = crc32c(&bytes);
                        }
                        *chunk = Bytes::from(bytes);
                        self.report.chunks_damaged += 1;
                    }
                    if let Body::Prepare { want, .. } = &message.body
                        && *want > 0
                        && self.nodes[i]
                            .replica
                            .as_ref()
                            .is_some_and(|r| !r.config().memory_acks.is_on())
                    {
                        let node_id = self.nodes[i].node_id;
                        self.history.broke(
                            ClusterRule::DiskModeUnchanged,
                            format!(
                                "node {node_id} with memory_acks off sent Prepare with want={want}"
                            ),
                        );
                    }
                    if let Body::PrepareOk { head, memory, .. } = &message.body {
                        self.history.acknowledged(i, *head);
                        let faulty = self.nodes[i]
                            .replica
                            .as_ref()
                            .and_then(|r| r.first_faulty());
                        self.history.held_to(i, *head, faulty.map(|l| l.0), false);
                        if *memory > *head {
                            let node_id = self.nodes[i].node_id;
                            let stint = self.nodes[i].stint;
                            let local_now = self.local(i, t);
                            let check_info = self.nodes[i].replica.as_ref().map(|r| {
                                let n = r.member_list().len();
                                let q = r
                                    .config()
                                    .memory_acks
                                    .quorum()
                                    .map_or(0, |mq| mq.count(n) as u8);
                                let bounds = match r.config().memory_acks {
                                    MemoryAcks::On {
                                        max_unsynced_bytes,
                                        max_unsynced_age,
                                        ..
                                    } => Some((max_unsynced_bytes, max_unsynced_age)),
                                    MemoryAcks::Off => None,
                                };
                                let stats = r.memory_stats(local_now);
                                let inc = r.incarnation();
                                let is_voter = r.member_role() == MemberRole::Member;
                                let mut batches = Vec::new();
                                let mut cur = *memory;
                                let floor = (*head).max(r.base().0);
                                while cur > floor {
                                    let Some(b) = r.batch_holding(Lsn(cur)) else {
                                        break;
                                    };
                                    if b.intact
                                        && let Some(bh) = b.hash
                                    {
                                        batches.push((b.first.0, b.last.0, bh));
                                    }
                                    cur = b.first.0.saturating_sub(1);
                                }
                                (q, bounds, stats.oldest_unsynced_age, inc, is_voter, batches)
                            });
                            if let Some((q, bounds, oldest_age, inc, is_voter, batches)) =
                                check_info
                            {
                                match bounds {
                                    None => {
                                        self.history.broke(
                                            ClusterRule::DiskModeUnchanged,
                                            format!(
                                                "node {node_id} with memory_acks off sent PrepareOk with memory={memory} > head={head}"
                                            ),
                                        );
                                    }
                                    Some((max_bytes, max_age)) => {
                                        if let Some(store) = self.nodes[i].store.as_ref() {
                                            let states = store.superblock_states();
                                            self.history.check_exposure_order(
                                                node_id,
                                                q,
                                                &states,
                                                "sent PrepareOk with memory > head",
                                            );
                                        }
                                        let acked_bytes: u64 = batches
                                            .iter()
                                            .map(|&(_, _, bh)| {
                                                self.archive.get(&bh).map_or(0, |f| f.len() as u64)
                                            })
                                            .sum();
                                        self.history.check_backlog_bounded(
                                            node_id,
                                            acked_bytes,
                                            max_bytes,
                                            oldest_age,
                                            max_age,
                                            "sent PrepareOk with memory > head",
                                        );
                                        if is_voter {
                                            for (first, _, bh) in batches {
                                                self.history
                                                    .note_mem_ack(inc, node_id, stint, first, bh);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Body::DoViewChange { flags, .. } = &message.body
                        && self.nodes[i]
                            .replica
                            .as_ref()
                            .is_some_and(Replica::lost_memory)
                        && (*flags & Body::DVC_FLAG_LOST) == 0
                    {
                        let node_id = self.nodes[i].node_id;
                        self.history.broke(
                            ClusterRule::LostMemoryRule,
                            format!(
                                "node {node_id} with lost_memory set sent DoViewChange without DVC_FLAG_LOST"
                            ),
                        );
                    }
                    if let Body::StartView { .. } = &message.body
                        && self
                            .checked_start_views
                            .insert((i, message.epoch, message.view))
                        && let Some(r) = self.nodes[i].replica.as_ref()
                        && !r
                            .incarnation_changes()
                            .iter()
                            .any(|c| c.view == message.view)
                        && let Some(dvcs) =
                            self.view_dvc_received
                                .get(&(i, message.epoch, message.view))
                    {
                        let n = r.member_list().len();
                        let node_id = self.nodes[i].node_id;
                        let pairs: Vec<(u8, bool)> =
                            dvcs.values().map(|d| (d.q_rec, d.kept)).collect();
                        self.history
                            .check_start_view_memory_kept(node_id, message.view, n, &pairs);
                    }
                    let _ = self.send_wire(i, to, t, &message);
                }
                Output::Disk(op) => {
                    self.mix(0xd0 ^ ((i as u64) << 8));
                    if let DiskOp::Append { frame, .. }
                    | DiskOp::Replace { frame, .. }
                    | DiskOp::Overwrite { frame, .. } = &op
                        && let Ok((header, mark)) = check_replica_batch_mark(frame)
                    {
                        self.archive
                            .insert(batch_header_hash_for(&header, mark), frame.clone());
                    }
                    let is_crossing = self.nodes[i]
                        .replica
                        .as_ref()
                        .is_some_and(Replica::is_crossing);
                    let r4_target = if let DiskOp::SuperblockWithArea(state, area) = &op {
                        Some(
                            GroupArea::decode(area)
                                .ok()
                                .filter(|a| {
                                    is_crossing
                                        && a.role == MemberRole::Member
                                        && !state.recovering
                                        && a.record.epoch > 0
                                        && a.mark == zr_cluster::AreaMark::None
                                })
                                .map(|a| a.record.epoch),
                        )
                    } else {
                        None
                    };
                    let staged_wv =
                        if matches!(op, DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _)) {
                            self.nodes[i]
                                .replica
                                .as_mut()
                                .and_then(Replica::take_staged_wire_versions)
                        } else {
                            None
                        };
                    if let Some(s) = self.nodes[i].store.as_mut() {
                        // A store that has stopped takes nothing more, and
                        // answers nothing more.
                        let stopped = s.stopped();
                        if !stopped {
                            let write = match &op {
                                DiskOp::Append { first, .. }
                                | DiskOp::Replace { first, .. }
                                | DiskOp::Overwrite { first, .. } => Some(*first),
                                _ => None,
                            };
                            self.history.given(i, write);
                        }
                        s.give_with_wire_versions(op, staged_wv, t);
                        if !stopped && let Some(target) = r4_target {
                            self.nodes[i].r4_write_in_flight = target;
                        }
                    }
                    self.held(i);
                }
                Output::Committed { lsn } => {
                    self.mix((lsn.0 << 8) | i as u64);
                    let ClusterWorld {
                        nodes,
                        history,
                        active_record,
                        archive,
                        known_boundaries,
                        ..
                    } = self;
                    let node_id = nodes[i].node_id;
                    let prev_seen = nodes[i].last_commit_seen;
                    let Some(r) = nodes[i].replica.as_ref() else {
                        continue;
                    };
                    let hash = r.hash_at(lsn);
                    history.committed(i, lsn.0, hash, &|at| r.hash_at(Lsn(at)));
                    let base_noted =
                        r.base() == Lsn::ZERO || r.noted_time().is_some_and(|(n, _)| n >= r.base());
                    let commit_intact = !r.batches().any(|b| b.first.0 <= lsn.0 && !b.intact);
                    if base_noted && commit_intact {
                        history.note_durable_in_incarnation(r.incarnation(), lsn.0);
                    }
                    let mut scanned_to = lsn.0;
                    if let Some(active) = active_record.as_ref() {
                        let base = r.base().0;
                        let mut cur = lsn.0;
                        while cur > prev_seen && cur > base {
                            let Some(b) = r.batch_holding(Lsn(cur)) else {
                                scanned_to = cur.saturating_sub(1);
                                break;
                            };
                            if b.intact
                                && let Some(bh) = b.hash
                            {
                                history
                                    .note_committed_batch(active, b.first.0, b.last.0, bh, node_id);
                                if let Some(raw) = archive.get(&bh)
                                    && let Ok((_, _, body)) = parse_incarnation_batch_body(raw)
                                    && body.incarnation > 0
                                {
                                    known_boundaries.insert(
                                        body.incarnation - 1,
                                        (body.boundary, body.decided_at),
                                    );
                                }
                            } else {
                                scanned_to = b.first.0.saturating_sub(1);
                            }
                            cur = b.first.0.saturating_sub(1);
                        }
                    }
                    if r.role() == Role::Primary && r.member_list().len() > 1 && r.held() >= lsn {
                        // It counted its own copy toward this commit point.
                        let faulty = r.first_faulty().map(|l| l.0);
                        history.held_to(i, lsn.0, faulty, true);
                    }
                    nodes[i].last_commit_seen = prev_seen.max(scanned_to);
                }
                Output::ReadReady { id, lsn } => {
                    self.mix((id << 16) ^ lsn.0);
                    let hash = self.nodes[i].replica.as_ref().and_then(|r| r.hash_at(lsn));
                    let seq = self.history.next();
                    if let Some(read) = self.history.reads.get_mut(&id) {
                        read.answered = Some((seq, lsn.0, hash));
                    }
                }
                Output::ReadFailed { id, .. } => {
                    self.mix((id << 16) ^ 0xfa);
                }
                Output::Role { epoch, view, role } => {
                    self.mix((view << 8) ^ role as u64 ^ ((i as u64) << 4));
                    self.nodes[i].pending_hand_out = None;
                    self.history.left(i);
                    let node_id = self.nodes[i].node_id;
                    if let Some(r) = self.nodes[i].replica.as_ref() {
                        let rec = self
                            .history
                            .epoch_records
                            .get(&epoch)
                            .cloned()
                            .unwrap_or_else(|| r.group_record().clone());
                        self.history.check_role(
                            epoch,
                            view,
                            node_id,
                            r.stint(),
                            r.member_role(),
                            role,
                            &rec,
                        );
                    }
                    if role == Role::Primary {
                        self.history.primary(epoch, node_id, view);
                    }
                    let local_now = self.local(i, t);
                    if let Some(s) = self.served.as_mut() {
                        s.on_role(i, role, view, local_now);
                    }
                    if let Some(mut b) = self.blobs.take() {
                        let local_now = self.local(i, t);
                        let (fence_view, loading_open_entry) =
                            self.nodes[i].replica.as_ref().map_or((view, false), |r| {
                                let fv = if r.epoch() == epoch {
                                    view.max(r.fence_view())
                                } else {
                                    view
                                };
                                (fv, r.is_loading_open_entry())
                            });
                        b.on_role(
                            i,
                            local_now,
                            view,
                            fence_view,
                            role,
                            loading_open_entry,
                            &mut self.history,
                        );
                        for line in b.take_notes() {
                            self.note(move || line);
                        }
                        self.blobs = Some(b);
                    }
                    self.note(|| format!("node {node_id}: epoch {epoch}, view {view}, {role:?}"));
                    if role == Role::Stopped {
                        self.report.stops += 1;
                        let (lo, hi) = (MS, 50 * MS);
                        let after = self.rng.range(lo, hi);
                        let node = &mut self.nodes[i];
                        node.crash_first = true;
                        node.restart_at = Some(t + after);
                    }
                }
                Output::Members {
                    epoch,
                    role,
                    record,
                } => {
                    let node_id = self.nodes[i].node_id;
                    if let Ok(rec) = GroupRecord::decode(&record) {
                        self.history.observe_record(node_id, &rec);
                        if let Some(mut b) = self.blobs.take() {
                            let local_now = self.local(i, t);
                            let (stint, fence_view) = self.nodes[i].replica.as_ref().map_or(
                                (self.nodes[i].stint, rec.first_view),
                                |r| {
                                    let fv = if r.epoch() == epoch {
                                        r.fence_view()
                                    } else {
                                        rec.first_view
                                    };
                                    (r.stint(), fv)
                                },
                            );
                            b.on_members(
                                i,
                                local_now,
                                &rec,
                                role,
                                stint,
                                fence_view,
                                &mut self.history,
                            );
                            for line in b.take_notes() {
                                self.note(move || line);
                            }
                            self.blobs = Some(b);
                        }
                    }
                    self.note(|| format!("node {node_id}: epoch {epoch}, member role {role:?}"));
                }
                Output::Proposed { epoch, members } => {
                    if let Some(mut b) = self.blobs.take() {
                        let local_now = self.local(i, t);
                        match members {
                            Some(bytes) => match Members::decode(&bytes) {
                                Ok(m) => {
                                    b.on_proposed(i, local_now, epoch, Some(&m), &mut self.history);
                                }
                                Err(e) => {
                                    self.history.broke(
                                        ClusterRule::Anomaly,
                                        format!(
                                            "node {}: could not decode proposed members: {e}",
                                            self.nodes[i].node_id
                                        ),
                                    );
                                }
                            },
                            None => {
                                if let Some(r) = self.nodes[i].replica.as_ref()
                                    && r.role() != Role::Primary
                                {
                                    if let Some(s) = self.served.as_mut() {
                                        s.on_role(i, r.role(), r.view(), local_now);
                                    }
                                    b.on_role(
                                        i,
                                        local_now,
                                        r.view(),
                                        r.fence_view(),
                                        r.role(),
                                        r.is_loading_open_entry(),
                                        &mut self.history,
                                    );
                                }
                                b.on_proposed(i, local_now, epoch, None, &mut self.history);
                                if let Some(r) = self.nodes[i].replica.as_ref()
                                    && r.role() == Role::Primary
                                {
                                    if let Some(s) = self.served.as_mut() {
                                        s.on_role(i, r.role(), r.view(), local_now);
                                    }
                                    b.on_role(
                                        i,
                                        local_now,
                                        r.view(),
                                        r.fence_view(),
                                        r.role(),
                                        r.is_loading_open_entry(),
                                        &mut self.history,
                                    );
                                }
                            }
                        }
                        for line in b.take_notes() {
                            self.note(move || line);
                        }
                        self.blobs = Some(b);
                    }
                }
                Output::HandOut { epoch, body } => {
                    // Served and blob groups drain `Output::HandOut` inside `Member::after`.
                    // Raw groups act as the single log writer directly here.
                    if self.served.is_none() && self.blobs.is_none() {
                        let local_now = self.local(i, t);
                        let view = self.nodes[i].replica.as_ref().map_or(0, Replica::view);
                        let mut rec = Vec::with_capacity(body.len() + 12);
                        if put_group_record(&mut rec, Timestamp(local_now), &body).is_ok() {
                            self.nodes[i].pending_hand_out = Some((epoch, view, Bytes::from(rec)));
                        } else if let Some(r) = self.nodes[i].replica.as_mut() {
                            r.change_refused("could not encode group record", &mut self.out);
                        }
                    }
                }
                Output::Retired { epoch, record } => {
                    let node_id = self.nodes[i].node_id;
                    if self.nodes[i].retired_at_commit.is_none() {
                        self.report.nodes_retired += 1;
                    }
                    let cur_commit = self.nodes[i].replica.as_ref().map_or(0, |r| r.commit().0);
                    self.nodes[i].retired_at_commit = Some(
                        self.nodes[i]
                            .retired_at_commit
                            .map_or(cur_commit, |prev| prev.max(cur_commit)),
                    );
                    if let Ok(rec) = GroupRecord::decode(&record) {
                        self.history.observe_record(node_id, &rec);
                    }
                    if let Some(mut b) = self.blobs.take() {
                        let local_now = self.local(i, t);
                        b.on_retired(i, local_now, epoch, &mut self.history);
                        for line in b.take_notes() {
                            self.note(move || line);
                        }
                        self.blobs = Some(b);
                    }
                    self.note(|| format!("node {node_id}: retired at epoch {epoch}"));
                }
                Output::Installed { lsn } => {
                    self.mix(0x1257 ^ (lsn.0 << 8) ^ i as u64);
                    let base = self.nodes[i].replica.as_ref().map_or(0, |r| r.base().0);
                    self.note(|| {
                        format!("replica {i}: installed a snapshot at {lsn}, its log starts after {base}")
                    });
                }
            }
        }
        if self.out.is_empty() {
            self.out = out;
        }
        if self.nodes[i].pending_hand_out.is_some() {
            self.try_submit_raw_hand_out(i, t);
        }
    }

    /// Submits a pending raw-group [`Output::HandOut`] record to replica `i`
    /// via [`Replica::submit_change`], retrying later on `Overloaded`.
    fn try_submit_raw_hand_out(&mut self, i: usize, t: Nanos) {
        let Some((epoch, view, rec)) = self.nodes[i].pending_hand_out.take() else {
            return;
        };
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return;
        };
        if r.role() != Role::Primary || r.epoch() != epoch || r.view() != view {
            return;
        }
        match r.submit_change(&rec, &mut self.out) {
            Ok(last) => {
                let hash = r.hash_at(last).unwrap_or(0);
                let op = self.next_op;
                self.next_op += 1;
                let invoked = self.history.next();
                let digest = crc32c_append(0, &rec);
                self.history.writes.push(Write {
                    op,
                    node: i,
                    first: last.0,
                    last: last.0,
                    hash,
                    count: 1,
                    digest,
                    invoked,
                    acked: None,
                    promise: Promise::Durable,
                    mem_acked: None,
                });
                self.history.engine.insert((last.0, hash), op);
                let w = self.history.writes.len() - 1;
                self.history.pending[i].push(w);
                self.handle(i, t);
            }
            Err(refusal) if refusal.code == RefusalCode::Overloaded => {
                self.nodes[i].pending_hand_out = Some((epoch, view, rec));
            }
            Err(refusal) => {
                r.change_refused(refusal.detail, &mut self.out);
                self.handle(i, t);
            }
        }
    }

    /// Hands what replica `i`'s store made durable, or stopped holding, to
    /// the history and the engine side of a group that serves an application,
    /// and follows the batches its store began to write and the cuts it
    /// answered.
    fn held(&mut self, i: usize) {
        let node = &mut self.nodes[i];
        let node_id = node.node_id;
        let stint = node.stint;
        let Some(store) = node.store.as_mut() else {
            return;
        };
        let held = store.take_held();
        node.follow_steps();
        for h in held {
            self.history.note_held(node_id, stint, h);
            if let Some(s) = self.served.as_mut() {
                s.held(i, h);
            }
        }
    }

    /// Runs the engine side of replica `i` after a call into the replica,
    /// at time `t`, before what the replica asked for is carried out. Each
    /// batch its engine hands the replica is a write of the history, known
    /// by its records (D345).
    fn serve(&mut self, i: usize, t: Nanos) {
        if let Some(mut s) = self.served.take() {
            let now = self.local(i, t);
            let chosen_boundaries = self.settled_boundaries();
            let ClusterWorld {
                nodes,
                out,
                history,
                next_op,
                ..
            } = self;
            if let Some(r) = nodes[i].replica.as_mut() {
                for (first, count, digest) in
                    s.after(i, now, t, r, out, &chosen_boundaries, history)
                {
                    let last = first.0 + u64::from(count) - 1;
                    let op = *next_op;
                    *next_op += 1;
                    let invoked = history.next();
                    let hash = r.hash_at(Lsn(last)).unwrap_or(0);
                    history.writes.push(Write {
                        op,
                        node: i,
                        first: first.0,
                        last,
                        hash,
                        count,
                        digest,
                        invoked,
                        acked: None,
                        promise: Promise::Durable,
                        mem_acked: None,
                    });
                    history.engine.insert((first.0, hash), op);
                    let w = history.writes.len() - 1;
                    history.pending[i].push(w);
                }
            }
            for line in s.take_notes() {
                self.note(move || line);
            }
            let x = s.mixed();
            if x != 0 {
                self.mix(x);
            }
            self.served = Some(s);
            return;
        }
        let Some(mut b) = self.blobs.take() else {
            return;
        };
        let now = self.local(i, t);
        let ClusterWorld {
            nodes,
            out,
            history,
            next_op,
            ..
        } = self;
        if let Some(r) = nodes[i].replica.as_mut() {
            for (first, count, digest) in b.after(i, now, r, out, history) {
                let last = first.0 + u64::from(count) - 1;
                let op = *next_op;
                *next_op += 1;
                let invoked = history.next();
                let hash = r.hash_at(Lsn(last)).unwrap_or(0);
                history.writes.push(Write {
                    op,
                    node: i,
                    first: first.0,
                    last,
                    hash,
                    count,
                    digest,
                    invoked,
                    acked: None,
                    promise: Promise::Durable,
                    mem_acked: None,
                });
                history.engine.insert((first.0, hash), op);
                let w = history.writes.len() - 1;
                history.pending[i].push(w);
            }
        }
        for line in b.take_notes() {
            self.note(move || line);
        }
        self.blobs = Some(b);
        self.flush_blob_outgoing(t);
    }

    // ----- Replicas going down and up -----

    /// Starts replica `i` from its disk, now. A start that fails on a
    /// write or a sync restarts the machine and is tried again later.
    fn start(&mut self, i: usize) {
        if !matches!(self.nodes[i].slot_state, PartitionSlot::Running) {
            return;
        }
        self.take_down(i);
        self.nodes[i].wire_version_refusal = None;
        // Every start passes here, those after a fault included: a process
        // started again is the build it was upgraded to.
        if let Some(versions) = self.nodes[i].next_versions.take() {
            self.nodes[i].versions = versions;
        }
        // Its connections closed with the process before it: its links
        // start again, each writing at its highest version until a hello
        // says otherwise, and its peers' links to it are set up again by
        // their next message, at the version they wrote at before until
        // then.
        let highest = self.nodes[i].versions.highest();
        self.nodes[i].links.fill(Link::new(highest));
        for node in &mut self.nodes {
            node.links[i].conn = Conn::None;
        }
        if self.nodes[i].crash_first {
            let (nid, st) = (self.nodes[i].node_id, self.nodes[i].stint);
            self.history.note_unclean_stop(nid, st);
            self.nodes[i].crash_first = false;
            self.nodes[i].disk.crash();
            self.report.crashes += 1;
        }
        let node = &mut self.nodes[i];
        node.restart_at = None;
        node.starts += 1;
        self.report.starts += 1;
        let seed = self.cfg.seed ^ ((i as u64) << 48) ^ (node.starts << 32);
        match ReplicaStore::boot(&node.disk, self.cfg.store, seed, self.cfg.disk_latency) {
            Err(e) => {
                self.report.failed_starts += 1;
                let node = &mut self.nodes[i];
                node.crash_first = true;
                node.restart_at = Some(self.now + 5 * MS);
                // Files that no crash leaves behind, and no damage within
                // what the store answers for, break the rule once; the
                // start is tried again all the same.
                if e.kind() == io::ErrorKind::InvalidData && !node.boot_broke {
                    node.boot_broke = true;
                    self.history.broke(
                        ClusterRule::Boot,
                        format!("replica {i}'s store refused what it found on its disk: {e}"),
                    );
                }
                self.note(|| format!("replica {i}: start failed: {e}"));
            }
            Ok((store, mut boot, stats)) => {
                self.check_cut(i, &boot);
                self.check_superblock(i, &store, &boot, &stats);
                match self.cfg.store {
                    LogStore::Batches if self.cfg.runs_as_one => {
                        let found = boot.batches.len();
                        store::runs_as_one(&mut boot);
                        self.report.runs_joined += (found - boot.batches.len()) as u64;
                        self.report.runs_across_commit += store::across_commit(&boot);
                    }
                    LogStore::Batches => {}
                    // The store reports runs as one by itself.
                    LogStore::Segments(_) | LogStore::SegmentsWith { .. } => {
                        self.report.runs_joined += store::joined(&boot, &self.archive);
                        self.report.runs_across_commit += store::across_commit(&boot);
                    }
                }
                self.report.faulty_at_start += stats.faulty;
                self.report.dropped_at_start += stats.dropped;
                self.report.uncopied_at_start += stats.uncopied;
                self.report.emptied_at_start += stats.empty;
                self.report.untrusted += stats.untrusted;
                self.report.leftovers += stats.leftovers;
                let node_id = self.nodes[i].node_id;
                if !self.nodes[i].is_formation && boot.superblock.is_none() && boot.area.is_none() {
                    add_stored(&mut self.nodes[i].stored, &store.counters());
                    self.nodes[i].slot_state = PartitionSlot::LostChangePlaced;
                    self.note(|| {
                        format!(
                            "node {node_id}: change-placed replica has no whole superblock copy; awaiting replacement"
                        )
                    });
                    return;
                }
                let mut cfg = self.cfg.replica(node_id);
                cfg.replicates_blobs = self.blobs.is_some();
                if let Some(mode) = self.nodes[i].memory_acks_override {
                    cfg.memory_acks = mode;
                }
                if let Some(on_loss) = self.nodes[i].on_loss_override {
                    cfg.on_loss = on_loss;
                }
                let now = self.local(i, self.now);
                let wall = self.wall_ms(i, self.now);
                let found = boot.batches.len();
                let boot_incs = store.boot_incarnations().to_vec();
                let stored_wv = store.stored_wire_versions();
                let local_versions = self.nodes[i].versions;
                let max_snap = if boot.superblock.is_some_and(|sb| !sb.recovering)
                    && boot.batches.iter().all(|b| b.header.is_some())
                {
                    self.nodes[i]
                        .files
                        .intact()
                        .ok()
                        .and_then(|v| v.iter().map(|(l, _)| l.0).max())
                        .unwrap_or(0)
                } else {
                    0
                };
                let mut snap_distrusted = false;
                if max_snap > 0
                    && let Some(sb) = boot.superblock
                    && !sb.recovering
                {
                    let boot_head = boot
                        .batches
                        .last()
                        .and_then(|b| b.header.map(|h| h.last().0))
                        .unwrap_or(sb.base.0);
                    if max_snap > boot_head {
                        boot.superblock = Some(SuperblockState {
                            recovering: true,
                            ..sb
                        });
                        snap_distrusted = true;
                    }
                }
                match Replica::new_with_incarnations(cfg, boot, &boot_incs, now, &mut self.out) {
                    Ok(mut r) => {
                        if let Err(refusal) = r.boot_rolling_upgrade(local_versions, stored_wv) {
                            self.out.clear();
                            add_stored(&mut self.nodes[i].stored, &store.counters());
                            self.nodes[i].wire_version_refusal = Some(refusal);
                            self.report.failed_starts += 1;
                            self.note(|| {
                                format!(
                                    "replica {i}: start refused by persisted wire versions: {refusal}"
                                )
                            });
                            return;
                        }
                        r.set_wall(wall);
                        for (first, frame_res) in
                            store::batches_on(&self.nodes[i].disk, self.cfg.store)
                        {
                            if first > r.base().0
                                && first <= r.head().0
                                && let Ok(frame) = frame_res
                            {
                                r.note_boot_batch(first, &frame, &mut self.out);
                            }
                        }
                        let s = self.nodes[i].disk.stats();
                        let lied = s.lost_writes + s.misdirected_writes;
                        if r.counters().distrusted_logs > 0 || snap_distrusted {
                            if lied == 0 && !snap_distrusted {
                                self.history.broke(
                                    ClusterRule::TrustedLog,
                                    format!(
                                        "replica {i} did not trust the log beside its superblock, and its disk lost no write and misplaced none"
                                    ),
                                );
                            }
                            self.nodes[i].sb_relied = None;
                            if snap_distrusted {
                                self.nodes[i].last_durable_recovering = true;
                            }
                        }
                        let open = store.opener();
                        let stint = r.stint();
                        let base_lsn = r.base().0;
                        let base_known =
                            base_lsn > 0 && r.hash_at(Lsn(base_lsn)).is_some_and(|h| h != 0);
                        let commit_lsn = r.commit().0;
                        let commit_mem_lsn = r.commit_mem().0;
                        let lost_mem =
                            r.lost_memory()
                                .then_some((r.incarnation(), r.epoch(), commit_lsn));
                        for fi in &boot_incs {
                            if fi.first <= commit_lsn
                                && let Some(body) = fi.body
                                && body.incarnation > 0
                            {
                                self.known_boundaries
                                    .insert(body.incarnation - 1, (body.boundary, body.decided_at));
                            }
                        }
                        self.history.observe_record(node_id, r.group_record());
                        if base_known {
                            self.history.note_base(node_id, stint, base_lsn);
                        }
                        self.nodes[i].stint = stint;
                        self.nodes[i].last_commit_seen = commit_lsn;
                        self.nodes[i].last_commit_mem = commit_mem_lsn;
                        self.nodes[i].incarnation_changes_seen = 0;
                        self.nodes[i].had_lost_memory = lost_mem;
                        self.nodes[i].replica = Some(r);
                        self.nodes[i].store = Some(store);
                        if let Some(s) = self.served.as_mut() {
                            s.set_stint(i, stint);
                            if base_known {
                                s.note_base(i, base_lsn);
                            }
                        }
                        self.held(i);
                        let chosen_boundaries: Vec<(u32, Lsn, u64)> = self
                            .known_boundaries
                            .iter()
                            .map(|(&inc, &(lsn, at))| (inc, lsn, at))
                            .collect();
                        if let Some(s) = self.served.as_mut() {
                            if let Some(r) = self.nodes[i].replica.as_mut() {
                                s.started(i, open, r, &chosen_boundaries, now, &mut self.history);
                            }
                        } else if let Some(mut b) = self.blobs.take() {
                            if let Some(r) = self.nodes[i].replica.as_ref() {
                                b.started(i, now, r, open, found > 0, &mut self.history);
                            }
                            for line in b.take_notes() {
                                self.note(move || line);
                            }
                            self.blobs = Some(b);
                            self.flush_blob_events(self.now);
                        } else {
                            let node = &mut self.nodes[i];
                            let keeper = Keeper::start(
                                open,
                                node.files.clone(),
                                self.cfg.snapshot_every,
                                self.cfg.snapshot_pad,
                            );
                            match keeper {
                                Ok(mut keeper) => {
                                    if let Some((lsn, digest)) = keeper.take_needs_seed() {
                                        if let Some((ts, incs)) =
                                            self.snapshot_meta.get(&(lsn, digest)).cloned()
                                        {
                                            keeper.seed_meta(ts, incs.clone());
                                            if let Some(r) = node.replica.as_mut() {
                                                r.note_time(lsn, ts, &incs);
                                            }
                                        } else if let Some(r) = node.replica.as_mut() {
                                            r.note_time(lsn, Timestamp(0), &[]);
                                        }
                                    }
                                    node.keeper = Some(keeper);
                                }
                                Err(Stop::Broken(e)) => self.history.broke(
                                    ClusterRule::Recovery,
                                    format!("replica {i} could not start its keeper: {e}"),
                                ),
                                Err(Stop::Refused(e)) => self.keeper_refused(i, self.now, e),
                            }
                        }
                        self.note(|| {
                            format!(
                                "replica {i}: started with {found} batches, {} faulty, {} dropped, {} emptied, \
                                 {} uncopied, superblock {}",
                                stats.faulty,
                                stats.dropped,
                                stats.empty,
                                stats.uncopied,
                                if stats.untrusted > 0 { "not trusted" } else { "trusted" }
                            )
                        });
                        self.handle(i, self.now);
                    }
                    Err(e) => {
                        self.out.clear();
                        add_stored(&mut self.nodes[i].stored, &store.counters());
                        self.history.broke(
                            ClusterRule::Boot,
                            format!("replica {i} could not start from its disk: {e}"),
                        );
                    }
                }
            }
        }
    }

    /// Checks replica `i`'s superblock at a start against the last superblock
    /// write its store answered ([`ClusterRule::NoOlderVote`] and
    /// [`ClusterRule::SuperblockKept`]).
    fn check_superblock(&mut self, i: usize, store: &ReplicaStore, boot: &Boot, stats: &BootStats) {
        let node_id = self.nodes[i].node_id;
        let boot_area = boot
            .area
            .as_deref()
            .and_then(|bytes| GroupArea::decode(bytes).ok());
        let boot_epoch = boot_area.as_ref().map_or(0, |a| a.record.epoch);
        let node = &mut self.nodes[i];
        let s = node.disk.stats();
        let meta = node.disk.stats_in(CLUSTER_META_DIR);
        let lied = s.lost_writes + s.misdirected_writes > 0;
        let damaged = node.sb_damaged || meta.rotted_bits > 0 || s.lost_dirs > 0;
        let got_gen = store.superblock_generation();
        let in_flight_r4 = node.r4_write_in_flight.take();
        match boot.superblock {
            None => {
                // A segment store withholds a whole superblock (generation > 0)
                // when the log's own end is not shown by its units; the rule
                // checks only whether the superblock itself stayed trusted.
                if got_gen == 0
                    && let Some(relied) = node.sb_relied
                    && !damaged
                    && !lied
                {
                    self.history.broke(
                        ClusterRule::SuperblockKept,
                        format!(
                            "replica {i} did not trust its superblock after generation {} was \
                             answered, with no damage at rest and no disk lie",
                            relied.generation
                        ),
                    );
                }
                node.sb_relied = None;
                node.last_durable_epoch = boot_area.as_ref().map(|a| a.record.epoch);
                node.last_durable_area = boot_area;
                node.last_durable_recovering = true;
            }
            Some(_) if stats.untrusted > 0 => {
                node.sb_relied = None;
                node.last_durable_epoch = boot_area.as_ref().map(|a| a.record.epoch);
                node.last_durable_area = boot_area;
                node.last_durable_recovering = true;
            }
            Some(sb) => {
                if let Some(relied) = node.sb_relied.as_mut() {
                    if !lied {
                        let newer_recovery =
                            !relied.recovering && sb.recovering && got_gen > relied.generation;
                        if !newer_recovery && (boot_epoch, sb.view) < (relied.epoch, relied.view) {
                            self.history.broke(
                                ClusterRule::NoOlderVote,
                                format!(
                                    "replica {i} opened epoch {boot_epoch} log view {} at generation {got_gen}, \
                                     below relied epoch {} view {} at generation {}",
                                    sb.view, relied.epoch, relied.view, relied.generation
                                ),
                            );
                        }
                        if !newer_recovery
                            && (boot_epoch, sb.voted_view) < (relied.epoch, relied.voted_view)
                        {
                            self.history.broke(
                                ClusterRule::NoOlderVote,
                                format!(
                                    "replica {i} opened epoch {boot_epoch} voted view {} at generation {got_gen}, \
                                     below relied epoch {} voted view {} at generation {}",
                                    sb.voted_view,
                                    relied.epoch,
                                    relied.voted_view,
                                    relied.generation
                                ),
                            );
                        }
                        if relied.recovering && !sb.recovering && got_gen <= relied.generation {
                            self.history.broke(
                                ClusterRule::NoOlderVote,
                                format!(
                                    "replica {i} opened an unmarked superblock at generation \
                                     {got_gen} after relying on a recovering one at generation {}",
                                    relied.generation
                                ),
                            );
                        }
                    }
                    if relied.recovering && sb.recovering && got_gen > relied.generation {
                        relied.generation = got_gen;
                    }
                }
                let prev_epoch = node.last_durable_epoch;
                node.last_durable_recovering = sb.recovering;
                self.history.observe_superblock(
                    node_id,
                    boot_epoch,
                    sb.recovering,
                    sb.commit_lsn.0,
                    sb.base.0,
                );
                if let Some(area) = boot_area {
                    self.history.observe_record(node_id, &area.record);
                    if area.role == MemberRole::Member
                        && !sb.recovering
                        && area.record.epoch > 0
                        && area.mark == zr_cluster::AreaMark::None
                        && prev_epoch.is_none_or(|prev| prev < area.record.epoch)
                        && (in_flight_r4 == Some(area.record.epoch)
                            || prev_epoch.is_some_and(|prev| prev < area.record.epoch))
                    {
                        self.history.note_r4_entry(node_id, area.record.epoch);
                    }
                    self.nodes[i].last_durable_epoch = Some(area.record.epoch);
                    self.nodes[i].last_durable_area = Some(area.clone());
                    self.advance_active_record(area.record);
                } else {
                    self.nodes[i].last_durable_epoch = Some(0);
                    if let Some(rec) = self.history.epoch_records.get(&0).cloned()
                        && rec.members.position_of(node_id, 0).is_some()
                    {
                        self.nodes[i].last_durable_area = Some(GroupArea {
                            role: MemberRole::Member,
                            mark: zr_cluster::AreaMark::None,
                            node: node_id,
                            stint: 0,
                            record: rec,
                        });
                    }
                }
            }
        }
    }

    /// Checks what replica `i`'s store found at a start against the cuts
    /// it answered ([`ClusterRule::Cut`]), unless its disk has lied: a
    /// write lost or misdirected after its sync can bring back what a cut
    /// removed, and is out of what the rule asks of a store. The batches
    /// a cut that failed was to remove that this start does not find are
    /// held to the rule from here on, as if a cut had removed them.
    fn check_cut(&mut self, i: usize, boot: &Boot) {
        let node = &mut self.nodes[i];
        let stats = node.disk.stats();
        let lied = stats.lost_writes + stats.misdirected_writes > 0;
        if !node.cut_off.is_empty() && !lied {
            self.report.starts_after_cut += 1;
            let back = boot
                .batches
                .iter()
                .find(|b| node.cut_off.contains(&b.first));
            if let Some(b) = back {
                let detail = format!(
                    "replica {i}'s store found the batch at {} after a cut it answered had removed it, and no write there began since",
                    b.first
                );
                self.history.broke(ClusterRule::Cut, detail);
            }
        }
        node.on_disk = boot.batches.iter().map(|b| b.first).collect();
        let doubt = std::mem::take(&mut node.in_doubt);
        if !lied {
            let gone = doubt.into_iter().filter(|at| !node.on_disk.contains(at));
            node.cut_off.extend(gone);
        }
    }

    /// Takes replica `i` down: what it held in memory is gone, and what
    /// its clients waited for has an unknown outcome.
    fn take_down(&mut self, i: usize) {
        let node = &mut self.nodes[i];
        if let Some(r) = node.replica.take() {
            add(&mut node.counted, r.counters());
        }
        // The batches its store began to write and the cuts it answered
        // since they were last followed are on the disk the replica leaves.
        node.follow_steps();
        if let Some(s) = node.store.take() {
            add_stored(&mut node.stored, &s.counters());
        }
        node.keeper = None;
        node.stalled_until = None;
        node.inbox.clear();
        node.pending_hand_out = None;
        self.view_dvc_received
            .retain(|&(collector, _, _), _| collector != i);
        self.history.left(i);
        self.history.store_gone(i);
        if let Some(s) = self.served.as_mut() {
            s.down(i);
        }
        if let Some(b) = self.blobs.as_mut() {
            b.down(i);
        }
    }

    /// Crashes replica `i`'s machine: writes not synced are kept, lost or
    /// torn. It stays down until [`ClusterWorld::restart`].
    pub fn crash(&mut self, i: usize) {
        let node_id = self.nodes[i].node_id;
        let stint = self.nodes[i].stint;
        self.history.note_unclean_stop(node_id, stint);
        self.take_down(i);
        self.nodes[i].restart_at = None;
        self.nodes[i].crash_first = false;
        self.nodes[i].disk.crash();
        self.report.crashes += 1;
        self.mix(0xc4a5 ^ i as u64);
        self.note(|| format!("replica {i}: machine crashed"));
    }

    /// Crashes replica `i`'s machine and loses its disk whole: the replica
    /// starts again on an empty disk, as a machine whose disk was replaced
    /// does, and recovers from its peers (D311). It stays down until
    /// [`ClusterWorld::restart`].
    pub fn lose_disk(&mut self, i: usize) {
        self.crash(i);
        let disk = &self.nodes[i].disk;
        // Every name goes, from what the disk holds durable as from what it
        // shows. Where a failed sync of a directory forgot a removal and the
        // crash kept the cache, the name is durable alone: removing what the
        // directory lists would leave it, and the next crash of the machine
        // would bring it back, which never happens to a replaced disk.
        for dir in [CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR] {
            disk.fail_next_writes_in(dir, 0);
            disk.fail_next_syncs_in(dir, 0);
            disk.wipe(dir);
        }
        if self.blobs.is_some() {
            disk.fail_next_writes_in(CLUSTER_BLOB_DIR, 0);
            disk.fail_next_syncs_in(CLUSTER_BLOB_DIR, 0);
            disk.wipe(CLUSTER_BLOB_DIR);
        }
        let node_id = self.nodes[i].node_id;
        let stint = self.nodes[i].stint;
        self.nodes[i].on_disk.clear();
        self.nodes[i].cut_off.clear();
        self.nodes[i].in_doubt.clear();
        self.nodes[i].sb_relied = None;
        self.nodes[i].sb_damaged = false;
        self.nodes[i].last_durable_epoch = None;
        self.nodes[i].last_durable_area = None;
        self.nodes[i].last_durable_recovering = true;
        self.nodes[i].last_commit_seen = 0;
        self.nodes[i].retired_at_commit = None;
        self.nodes[i].r4_write_in_flight = None;
        self.history.note_lost_disk(node_id, stint);
        if let Some(s) = self.served.as_mut() {
            s.lost_disk(i);
        }
        if let Some(b) = self.blobs.as_mut() {
            b.lost_disk(i);
        }
        self.report.disks_lost += 1;
        self.mix(0x1057 ^ i as u64);
        self.note(|| format!("replica {i}: its disk was lost"));
    }

    /// Kills replica `i`'s process. Its machine stays up, with whatever its
    /// cache holds. It stays down until [`ClusterWorld::restart`].
    pub fn kill(&mut self, i: usize) {
        let node_id = self.nodes[i].node_id;
        let stint = self.nodes[i].stint;
        self.history.note_unclean_stop(node_id, stint);
        self.take_down(i);
        self.nodes[i].restart_at = None;
        self.report.kills += 1;
        self.mix(0x4111 ^ i as u64);
        self.note(|| format!("replica {i}: process killed"));
    }

    /// Starts replica `i` again now, from its disk.
    pub fn restart(&mut self, i: usize) {
        self.start(i);
    }

    /// Starts replica `i` again once `after` has passed.
    pub fn restart_after(&mut self, i: usize, after: Nanos) {
        self.nodes[i].restart_at = Some(self.now + after);
    }

    /// Has replica `i` speak `versions` of the peer protocol from its next
    /// start on, however it comes about: as a node is upgraded, or taken
    /// back, while it is down. Its links and its peers' links to it then
    /// settle their versions anew, as [`ClusterConfig::versions`] tells,
    /// and a message on its way to it at a version it no longer speaks is
    /// dropped when it arrives ([`ClusterReport::stale_versions`]).
    ///
    /// # Panics
    ///
    /// If `versions` is not within the versions this process knows:
    /// [`Versions::KNOWN`], and the version of the tests of upgrades once a
    /// test has asked for it.
    pub fn set_versions(&mut self, i: usize, versions: Versions) {
        assert!(
            versions.within(Versions::known()),
            "replica {i}: {versions} of the peer protocol, which this build does not all know"
        );
        self.nodes[i].next_versions = Some(versions);
        self.note(|| format!("replica {i}: speaks {versions} from its next start"));
    }

    /// The versions of the peer protocol replica `i` speaks.
    pub fn versions(&self, i: usize) -> Versions {
        self.nodes[i].versions
    }

    /// Hands replica `to` a message now, as if the sender it names had
    /// sent it, whatever the links are: for frames that no replica of the
    /// group would send. It is written at the highest version `to` speaks.
    pub fn hand(&mut self, to: usize, message: &Message) {
        let version = self.nodes[to].versions.highest();
        let mut bytes = Vec::new();
        message
            .encode_at(version, &mut bytes)
            .expect("a replica speaks only versions this build knows");
        self.note(|| {
            format!(
                "replica {to}: handed {:?} of view {} as from {}",
                message.body, message.view, message.from
            )
        });
        self.deliver_from_id(self.now, message.from, to, version, Bytes::from(bytes));
    }

    /// Hands replica `to` a raw peer-protocol frame `bytes` as if `from` had
    /// sent it at `version` (defaulting to the highest version `to` speaks
    /// when `version` is `None`), bypassing link encoding. Used to exercise
    /// unknown-tag and malformed-frame handling directly.
    pub fn hand_raw(&mut self, to: usize, from: u16, version: Option<u16>, bytes: Bytes) {
        let version = version.unwrap_or_else(|| self.nodes[to].versions.highest());
        self.note(|| {
            format!(
                "replica {to}: handed {} raw bytes as from {from} at version {version}",
                bytes.len()
            )
        });
        self.deliver_from_id(self.now, from, to, version, bytes);
    }

    /// Damages chunks of snapshots on their way to a peer with chance
    /// `chance`, `(0, 1)` for none: a bit flips, and in half the cases the
    /// chunk's CRC-32C is made to match, so that only the check of the
    /// whole snapshot finds it.
    pub fn damage_chunks(&mut self, chance: (u64, u64)) {
        self.damage_chunks = chance;
    }

    /// Whether replica `i` is down.
    pub fn is_down(&self, i: usize) -> bool {
        self.nodes[i].replica.is_none()
    }

    /// Stalls replica `i` for `time`: it runs no timer and reads no message
    /// until then, and its messages wait.
    pub fn stall(&mut self, i: usize, time: Nanos) {
        if self.nodes[i].replica.is_none() {
            return;
        }
        self.nodes[i].stalled_until = Some(self.now + time);
        self.report.stalls += 1;
        self.mix(0x57a1 ^ i as u64);
        self.note(|| format!("replica {i}: stalled for {:.1} ms", time as f64 / MS as f64));
    }

    fn wake(&mut self, i: usize) {
        self.nodes[i].stalled_until = None;
        let inbox = std::mem::take(&mut self.nodes[i].inbox);
        self.note(|| format!("replica {i}: woke up with {} messages waiting", inbox.len()));
        let t = self.now;
        for (from, version, bytes) in inbox {
            if self.nodes[i].replica.is_none() || self.nodes[i].stalled_until.is_some() {
                break;
            }
            self.receive(i, t, from, version, &bytes);
        }
    }

    // ----- Links -----

    /// Cuts or restores the link from `from` to `to`, one way.
    pub fn cut(&mut self, from: usize, to: usize, cut: bool) {
        self.net.set_cut(from as u16, to as u16, cut);
    }

    /// Cuts or restores every link to and from replica `i`.
    pub fn isolate(&mut self, i: usize, cut: bool) {
        for j in 0..self.n {
            if j != i {
                self.cut(i, j, cut);
                self.cut(j, i, cut);
            }
        }
    }

    /// Cuts or restores the link between operator node numbers `from` and `to`,
    /// one way.
    pub fn cut_nodes(&mut self, from: u16, to: u16, cut: bool) {
        if let (Some(&a), Some(&b)) = (self.slot_of.get(&from), self.slot_of.get(&to)) {
            self.cut(a, b, cut);
        }
    }

    /// Cuts or restores every link to and from operator node number `node`.
    pub fn isolate_node(&mut self, node: u16, cut: bool) {
        if let Some(&slot) = self.slot_of.get(&node) {
            self.isolate(slot, cut);
        }
    }

    /// Restores every link.
    pub fn heal_links(&mut self) {
        self.net.heal();
    }

    // ----- Damage -----

    /// Flips the bits of `mask` in byte `offset` of the batch that starts
    /// at `first` on replica `i`'s disk, as the batch store lays it out in
    /// its file: from [`BATCH_AT`] on, the batch; in the first 48 bytes,
    /// the copy of its header the store keeps. In a log of segments the
    /// copy is the one in the mark that covers the batch, and the bytes
    /// between have no place. Returns whether the byte exists.
    pub fn corrupt_batch(&mut self, i: usize, first: u64, offset: u64, mask: u8) -> bool {
        let disk = &self.nodes[i].disk;
        let hit = store::place_of(disk, self.cfg.store, first, offset)
            .is_some_and(|(name, at)| disk.corrupt(CLUSTER_LOG_DIR, &name, at, mask));
        if hit {
            self.report.corruptions += 1;
            self.mix(0xbad ^ (first << 8) ^ i as u64);
            self.note(|| format!("replica {i}: byte {offset} of batch {first} flipped"));
        }
        hit
    }

    /// Under the model of a store that tells where a batch starts only by
    /// its header: damage to the header of the batch at `first` on replica
    /// `i` takes both copies of it, the store's and the frame's, and in two
    /// cases of three those of the one or two batches after it as well, so
    /// that the store's report holds runs (DX15135).
    fn lose_headers(&mut self, i: usize, files: &[u64], first: u64) {
        let more = self.rng.below(3) as usize;
        let at = files.iter().position(|&f| f == first).unwrap_or(0);
        for &f in files.iter().skip(at).take(1 + more) {
            let mask = 1u8 << self.rng.below(8);
            self.corrupt_batch(i, f, 10, mask);
            self.corrupt_batch(i, f, BATCH_AT + 10, mask);
        }
    }

    /// Under the model of runs on segments: damage to the header of the
    /// batch at `first` on replica `i`, whose batches start at `files`,
    /// takes every part that tells it, the frame's own header and each copy
    /// a mark holds, and in two cases of three those of the one or two
    /// batches after it as well; and every mark between two batches of that
    /// run that follow each other in one segment, a byte in each of its
    /// units, since such a mark says where the later one starts. With less,
    /// a part left whole tells the store where each batch starts, and its
    /// report holds no run. So it holds the run as one batch, as the store's
    /// own rule finds runs. The marks before the log's last batch are left
    /// whole: with them lost too, a start keeps the run's first batch as the
    /// log's open end and nothing after it.
    fn lose_run_on_segments(&mut self, i: usize, shape: Shape, files: &[u64], first: u64) {
        let more = self.rng.below(3) as usize;
        let Some(at) = files.iter().position(|&f| f == first) else {
            return;
        };
        let run = &files[at..files.len().min(at + 1 + more)];
        let joined = match files.last() {
            Some(last) if run.last() == Some(last) => &run[..run.len() - 1],
            _ => run,
        };
        let unit = shape.unit() as u64;
        let mut aimed: Vec<(u64, u64)> = Vec::new();
        for (seq, parts) in store::parts_on(&self.nodes[i].disk, shape) {
            // The marks since the last frame of the run, while no other
            // frame came between.
            let mut since: Option<Vec<Part>> = None;
            for part in parts {
                match part.kind {
                    PartKind::FrameHeader { first } | PartKind::HeaderCopy { first }
                        if run.contains(&first) =>
                    {
                        aimed.push((seq, part.at + part.len / 2));
                    }
                    _ => {}
                }
                match part.kind {
                    PartKind::FrameHeader { first } if joined.contains(&first) => {
                        for mark in since.take().unwrap_or_default() {
                            let end = mark.at + mark.len;
                            let mut at = mark.at;
                            while at < end {
                                aimed.push((seq, (at + 8).min(end - 1)));
                                at = (at / unit + 1) * unit;
                            }
                        }
                        since = Some(Vec::new());
                    }
                    PartKind::FrameHeader { .. } => since = None,
                    PartKind::Mark => {
                        if let Some(between) = since.as_mut() {
                            between.push(part);
                        }
                    }
                    _ => {}
                }
            }
        }
        for (seq, offset) in aimed {
            let mask = 1u8 << self.rng.below(8);
            self.corrupt_segment(i, seq, offset, mask);
        }
    }

    /// Damages one byte of replica `i`'s log of segments, as the seed
    /// draws: in one case of four a part that is not a frame's header or
    /// body (a segment header, a mark, a frame's padding, zeroed space); of
    /// the rest, in one case of five a frame's header or the copy of it in
    /// a mark, and otherwise a frame's body. Under the model of runs
    /// (`runs_as_one`), damage to a header takes every part that tells it,
    /// and often those of the frames after it, with the marks between them
    /// ([`Self::lose_run_on_segments`]).
    fn damage_segments(&mut self, i: usize, shape: Shape) {
        let aim: fn(PartKind) -> bool = if self.rng.chance(1, 4) {
            |k| {
                matches!(
                    k,
                    PartKind::SegmentHeader
                        | PartKind::Mark
                        | PartKind::Padding { .. }
                        | PartKind::Free
                )
            }
        } else if self.rng.chance(1, 5) {
            |k| {
                matches!(
                    k,
                    PartKind::FrameHeader { .. } | PartKind::HeaderCopy { .. }
                )
            }
        } else {
            |k| matches!(k, PartKind::Body { .. })
        };
        let hits: Vec<(u64, Part)> = store::parts_on(&self.nodes[i].disk, shape)
            .into_iter()
            .flat_map(|(seq, parts)| {
                parts
                    .into_iter()
                    .filter(|p| aim(p.kind))
                    .map(move |p| (seq, p))
            })
            .collect();
        if hits.is_empty() {
            return;
        }
        let (seq, part) = hits[self.rng.below(hits.len() as u64) as usize];
        let offset = part.at + self.rng.below(part.len);
        let mask = 1u8 << self.rng.below(8);
        let lost = match part.kind {
            PartKind::FrameHeader { first } | PartKind::HeaderCopy { first }
                if self.cfg.runs_as_one =>
            {
                Some(first)
            }
            _ => None,
        };
        // The batches as the disk tells them before the damage, so that a
        // frame the damage leaves untold still has its place in the run.
        let files = match lost {
            Some(_) => self.batch_files(i),
            None => Vec::new(),
        };
        self.corrupt_segment(i, seq, offset, mask);
        if let Some(first) = lost {
            self.lose_run_on_segments(i, shape, &files, first);
        }
    }

    /// Flips the bits of `mask` in byte `at` of copy `copy` (0 or 1) of
    /// replica `i`'s superblock: each copy is a file of its own, copy 0
    /// `superblock` and copy 1 `superblock.1`. Returns whether that file
    /// holds the byte.
    pub fn corrupt_superblock(&mut self, i: usize, copy: u64, at: u64, mask: u8) -> bool {
        let disk = &self.nodes[i].disk;
        let name = match copy {
            0 => zr_wal::SUPERBLOCK_NAME,
            1 => zr_wal::SUPERBLOCK_TWIN_NAME,
            _ => return false,
        };
        let hit = disk.corrupt(CLUSTER_META_DIR, name, at, mask);
        if hit {
            self.nodes[i].sb_damaged = true;
            self.report.superblock_damage += 1;
            self.mix(0x5b ^ ((copy * 512 + at) << 8) ^ i as u64);
            self.note(|| {
                format!("replica {i}: byte {at} of copy {copy} of the superblock flipped")
            });
        }
        hit
    }

    /// Flips one bit in the middle of the newest snapshot file on replica
    /// `i`'s disk that reads back whole, so that it no longer does. Returns
    /// the position that snapshot was taken at, or `None` if the disk holds
    /// no snapshot that is whole.
    pub fn corrupt_snapshot(&mut self, i: usize) -> Option<Lsn> {
        let at = self.nodes[i].files.damage_newest()?;
        self.report.snapshots_damaged += 1;
        self.mix(0x5a9 ^ (at.0 << 12) ^ i as u64);
        self.note(|| format!("replica {i}: a bit of the snapshot at {at} flipped"));
        Some(at)
    }

    /// The first positions of the batches on replica `i`'s disk, in order:
    /// the files of the batch store, or the frames in segments, each found
    /// by its own header or a copy of it.
    pub fn batch_files(&self, i: usize) -> Vec<u64> {
        store::firsts_on(&self.nodes[i].disk, self.cfg.store)
    }

    /// Where the parts of replica `i`'s log of segments lie, as a start
    /// would read the files now: each file's sequence number and its
    /// parts. Nothing on the batch store. For this crate's tests: hidden,
    /// and not part of the crate's API, as the parts it returns are not.
    #[doc(hidden)]
    pub fn segment_parts(&self, i: usize) -> Vec<(u64, Vec<Part>)> {
        match self.cfg.store.shape() {
            None => Vec::new(),
            Some(shape) => store::parts_on(&self.nodes[i].disk, shape),
        }
    }

    /// Flips the bits of `mask` in byte `offset` of the file of segment
    /// `seq` on replica `i`'s disk. Returns whether the byte exists.
    pub fn corrupt_segment(&mut self, i: usize, seq: u64, offset: u64, mask: u8) -> bool {
        let name = segment_file(seq);
        let hit = self.nodes[i]
            .disk
            .corrupt(CLUSTER_LOG_DIR, &name, offset, mask);
        if hit {
            self.report.corruptions += 1;
            self.mix(0x5e9 ^ (seq << 24) ^ (offset << 8) ^ i as u64);
            self.note(|| format!("replica {i}: byte {offset} of segment {seq} flipped"));
        }
        hit
    }

    // ----- Clients -----

    /// Asks replica `i` to append a batch of one to three records under
    /// [`Promise::Durable`]. Returns the position of its last record, or why it
    /// was refused. A group that serves an application refuses: its log is its
    /// engines'.
    pub fn write(&mut self, i: usize) -> Result<Lsn, Refusal> {
        self.write_with_promise(i, Promise::Durable)
    }

    /// Appends an explicit `records` batch to raw replica `i` under
    /// [`Promise::Durable`] and tracks it in the world's linearizability
    /// history.
    #[doc(hidden)]
    pub fn write_records(&mut self, i: usize, records: &Records) -> Result<Lsn, Refusal> {
        if self.served.is_some() || self.blobs.is_some() {
            return Err(not_raw());
        }
        let op = self.next_op;
        self.next_op += 1;
        if !self.reachable(i) {
            return Err(Refusal::new(
                RefusalCode::Stopped,
                "the replica cannot be reached",
            ));
        }
        let count = u16::try_from(records.len())
            .map_err(|_| Refusal::new(RefusalCode::TooLarge, "too many records in batch"))?;
        let mut digest = 0u32;
        for rec in records.iter() {
            digest = crc32c_append(digest, rec);
        }
        let invoked = self.history.next();
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        let result = r.submit_with_promise(records, Promise::Durable, &mut self.out);
        let hash = r.hash_at(r.head());
        match &result {
            Ok(last) => {
                let first = last.0 + 1 - u64::from(count);
                if let Some(h) = hash {
                    self.history.engine.insert((first, h), op);
                }
                self.mix((op << 16) ^ last.0);
                self.history.writes.push(Write {
                    op,
                    node: i,
                    first,
                    last: last.0,
                    hash: hash.unwrap_or(0),
                    count: u32::from(count),
                    digest,
                    invoked,
                    acked: None,
                    promise: Promise::Durable,
                    mem_acked: None,
                });
                let w = self.history.writes.len() - 1;
                self.history.pending[i].push(w);
            }
            Err(_) => {
                self.history.refused.insert(op);
            }
        }
        self.handle(i, self.now);
        result
    }

    /// Opens a [`zr_core::LogReader`] over replica `i`'s durable log store (working
    /// across both [`LogStore::Batches`] and [`LogStore::Segments`]).
    #[doc(hidden)]
    pub fn open_log_reader(
        &self,
        i: usize,
    ) -> Result<Box<dyn zr_core::LogReader>, zr_core::LogError> {
        let store = self
            .nodes
            .get(i)
            .and_then(|n| n.store.as_ref())
            .ok_or_else(|| zr_core::LogError::Io(std::io::Error::other("replica store is down")))?;
        (store.opener())()
    }

    /// Asks replica `i` to append a batch of one to three records under
    /// `promise`. Returns the position of its last record, or why it was
    /// refused. A group that serves an application refuses: its log is its
    /// engines'.
    pub fn write_with_promise(&mut self, i: usize, promise: Promise) -> Result<Lsn, Refusal> {
        if self.served.is_some() || self.blobs.is_some() {
            return Err(not_raw());
        }
        let op = self.next_op;
        self.next_op += 1;
        if !self.reachable(i) {
            return Err(Refusal::new(
                RefusalCode::Stopped,
                "the replica cannot be reached",
            ));
        }
        let count = self.rng.range(1, 3) as u16;
        let mut records = Records::new();
        let mut digest = 0;
        let use_record = self.cfg.memory_acks.is_on()
            || self
                .nodes
                .iter()
                .any(|n| n.memory_acks_override.is_some_and(MemoryAcks::is_on));
        let record_at = Timestamp(self.now.max(1));
        for j in 0..count {
            let pad: u64 = if self.rng.chance(1, 4) {
                self.rng.range(200, 1400)
            } else {
                self.rng.below(40)
            };
            let p = if use_record {
                payload_record(op, j, pad as usize, record_at)
            } else {
                payload(op, j, pad as usize)
            };
            digest = crc32c_append(digest, &p);
            records.push(&p);
        }
        let invoked = self.history.next();
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        let result = r.submit_with_promise(&records, promise, &mut self.out);
        let hash = r.hash_at(r.head());
        match &result {
            Ok(last) => {
                self.mix((op << 16) ^ last.0);
                self.history.writes.push(Write {
                    op,
                    node: i,
                    first: last.0 + 1 - u64::from(count),
                    last: last.0,
                    hash: hash.unwrap_or(0),
                    count: u32::from(count),
                    digest,
                    invoked,
                    acked: None,
                    promise,
                    mem_acked: None,
                });
                let w = self.history.writes.len() - 1;
                self.history.pending[i].push(w);
            }
            Err(_) => {
                self.history.refused.insert(op);
            }
        }
        self.handle(i, self.now);
        result
    }

    /// Asks replica `i` for a read. Returns its id, or why it was refused.
    /// A group that serves an application refuses: its engines' queries
    /// read through the replica themselves.
    pub fn read(&mut self, i: usize) -> Result<u64, Refusal> {
        if self.served.is_some() || self.blobs.is_some() {
            return Err(not_raw());
        }
        let id = self.next_read;
        self.next_read += 1;
        if !self.reachable(i) {
            return Err(Refusal::new(
                RefusalCode::Stopped,
                "the replica cannot be reached",
            ));
        }
        let invoked = self.history.next();
        self.history.reads.insert(
            id,
            Read {
                node: i,
                invoked,
                answered: None,
            },
        );
        let now = self.local(i, self.now);
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        let result = r.read(now, id, &mut self.out);
        if result.is_err() {
            self.history.reads.remove(&id);
        }
        self.handle(i, self.now);
        result.map(|()| id)
    }

    /// Where read `id` was answered, if it was: the position it saw.
    pub fn read_answer(&self, id: u64) -> Option<Lsn> {
        self.history
            .reads
            .get(&id)
            .and_then(|r| r.answered)
            .map(|(_, at, _)| Lsn(at))
    }

    /// Records that a client read the state at position `at` from replica
    /// `i` without asking the group, as a read served from a replica's own
    /// state would. The checks hold it to the same rules as any read.
    pub fn read_locally(&mut self, i: usize, at: Lsn) {
        let id = self.next_read;
        self.next_read += 1;
        let invoked = self.history.next();
        let hash = self.nodes[i].replica.as_ref().and_then(|r| r.hash_at(at));
        let answered = self.history.next();
        self.history.reads.insert(
            id,
            Read {
                node: i,
                invoked,
                answered: Some((answered, at.0, hash)),
            },
        );
    }

    /// Records that the write whose last record is at `last`, and which is
    /// not acknowledged yet, was acknowledged now, whatever the group does
    /// with it, as a primary that answered before its batch was committed
    /// would. The checks hold it to the same rules as any write.
    pub fn acknowledge_early(&mut self, last: Lsn) {
        let seq = self.history.next();
        if let Some(w) = self
            .history
            .writes
            .iter_mut()
            .rev()
            .find(|w| w.last == last.0 && w.acked.is_none())
        {
            w.acked = Some(seq);
        }
    }

    // ----- Settling and checking -----

    /// Stops every fault: restores every link, ends every stall, disarms
    /// failures, lets the network lose nothing, and starts every replica
    /// that is down.
    pub fn calm_down(&mut self) {
        self.damage_chunks = (0, 1);
        if let Some(b) = self.blobs.as_mut() {
            b.clear_damage();
        }
        self.net.heal();
        let mut quiet = self.cfg.net.clone();
        quiet.drop = (0, 1);
        quiet.duplicate = (0, 1);
        quiet.hold = (0, 1);
        quiet.max_hold = 0;
        self.net.set_faults(quiet);
        for i in 0..self.n {
            self.nodes[i].disk.fail_next_writes_in(CLUSTER_LOG_DIR, 0);
            self.nodes[i].disk.fail_next_syncs_in(CLUSTER_LOG_DIR, 0);
            self.nodes[i].disk.fail_next_writes_in(CLUSTER_META_DIR, 0);
            self.nodes[i].disk.fail_next_syncs_in(CLUSTER_META_DIR, 0);
            if self.blobs.is_some() {
                self.nodes[i].disk.fail_next_writes_in(CLUSTER_BLOB_DIR, 0);
                self.nodes[i].disk.fail_next_syncs_in(CLUSTER_BLOB_DIR, 0);
            }
            if self.nodes[i].own_disk_faults {
                // The disk of a damaged replica goes back to the group's
                // faults, with room if it had filled up. What it did to
                // its files stays done.
                self.nodes[i].own_disk_faults = false;
                self.nodes[i].disk.set_faults(self.cfg.disk.clone());
                self.nodes[i].disk.set_room(None);
            }
            if self.nodes[i].stalled_until.is_some() {
                self.wake(i);
            }
        }
        for i in 0..self.n {
            if !matches!(self.nodes[i].slot_state, PartitionSlot::Running) {
                continue;
            }
            let stopped = self.nodes[i]
                .replica
                .as_ref()
                .is_some_and(|r| r.role() == Role::Stopped);
            if self.nodes[i].replica.is_none() || stopped {
                if stopped {
                    self.nodes[i].crash_first = true;
                }
                self.start(i);
            }
        }
        self.note(|| "every fault stops".to_string());
    }

    /// Whether every active member runs, in one `(epoch, view)`, with the same
    /// log, all of it committed, nothing faulty, and its primary's log in line.
    pub fn agreed(&self) -> bool {
        let slots = self.active_slots();
        if slots.is_empty() {
            return false;
        }
        let expected_epoch = self.active_record.as_ref().map(|rec| rec.epoch);
        let mut first: Option<(u32, u64, u32, Lsn, Option<u64>)> = None;
        for i in slots {
            let node = &self.nodes[i];
            if !matches!(node.slot_state, PartitionSlot::Running) {
                return false;
            }
            let Some(r) = node.replica.as_ref() else {
                return false;
            };
            if node.stalled_until.is_some()
                || !r.settled()
                || r.commit() != r.head()
                || r.faulty() > 0
                || r.member_role() != MemberRole::Member
                || r.is_crossing()
                || expected_epoch.is_some_and(|ep| r.epoch() != ep)
                || node.keeper.as_ref().is_some_and(|k| k.state().0 < r.base())
                || self
                    .served
                    .as_ref()
                    .is_some_and(|s| !s.standby_ready(i, r.base()))
            {
                return false;
            }
            if let Some(rec) = self.active_record.as_ref()
                && rec.members.position_of(node.node_id, r.stint()).is_none()
            {
                return false;
            }
            let me = (
                r.epoch(),
                r.view(),
                r.incarnation(),
                r.head(),
                r.hash_at(r.head()),
            );
            match first {
                None => first = Some(me),
                Some(f) if f != me => return false,
                Some(_) => {}
            }
        }
        true
    }

    /// Calms everything down, then lets time pass until the group has
    /// agreed and every active member's disk holds the same log, whole, or
    /// until `within` has passed. Returns the log it settled on: the last
    /// position and the chain hash of each batch.
    pub fn settle(&mut self, within: Nanos) -> Result<Vec<(Lsn, u64)>, ClusterViolation> {
        self.calm_down();
        let until = self.now + within;
        let mut audited = 0;
        let mut last_damage = String::new();
        while self.now < until {
            let dt = self.rng.range(200_000, 2 * MS);
            self.advance(dt);
            if !self.agreed() || self.now < audited {
                continue;
            }
            audited = self.now + 20 * MS;
            match self.audit() {
                Ok(log) => {
                    self.note(|| format!("settled with {} batches", log.len()));
                    return Ok(log.iter().map(|b| (b.header.last(), b.hash())).collect());
                }
                Err(e) => last_damage = e,
            }
        }
        let violation = if last_damage.is_empty() {
            let slots = self.active_slots();
            let states: Vec<String> = slots
                .into_iter()
                .map(|i| {
                    let id = self.nodes[i].node_id;
                    match &self.nodes[i].replica {
                        None => format!("node {id} down ({:?})", self.nodes[i].slot_state),
                        Some(r) => format!(
                            "node {id} ep {} {:?}/{:?} in view {}, commit {}, head {}, {} faulty, settled {}",
                            r.epoch(),
                            r.member_role(),
                            r.role(),
                            r.view(),
                            r.commit().0,
                            r.head().0,
                            r.faulty(),
                            r.settled()
                        ),
                    }
                })
                .collect();
            ClusterViolation {
                rule: ClusterRule::Liveness,
                detail: format!(
                    "the group did not settle within {} ms: {}",
                    within / MS,
                    states.join("; ")
                ),
            }
        } else {
            ClusterViolation {
                rule: ClusterRule::Recovery,
                detail: format!(
                    "the group agreed, and damage on disk did not heal within {} ms: {last_damage}",
                    within / MS
                ),
            }
        };
        Err(violation)
    }

    /// Reads every active member's log from its disk and returns the whole log.
    /// Every batch an active member keeps must be whole and follow the one
    /// before it, the first from the chain hash where its log starts, and its
    /// disk must end where its log does. What it released is found among the
    /// batches the stores were given, by chain hash, back to the start. Every
    /// active member's log must then match the whole log from where its own
    /// starts, byte for byte; running learners and retired nodes are checked
    /// only on their intact committed prefixes.
    fn audit(&self) -> Result<Vec<Batch>, String> {
        let active = self.active_slots();
        let active_set: BTreeSet<usize> = active.iter().copied().collect();
        let mut kept = Vec::with_capacity(active.len());
        for &i in &active {
            let id = self.nodes[i].node_id;
            let (base, base_hash, head) = match self.nodes[i].replica.as_ref() {
                Some(r) => (r.base().0, r.hash_at(r.base()).unwrap_or(0), r.head().0),
                None => (0, 0, 0),
            };
            let mut log = Vec::new();
            let mut parent = base_hash;
            let mut next = base + 1;
            for (first, frame) in store::batches_on(&self.nodes[i].disk, self.cfg.store) {
                if first <= base {
                    // Released: its file is on its way out, or it lies in
                    // a segment that holds batches still kept.
                    continue;
                }
                let damaged = |e: &dyn fmt::Display| {
                    format!("replica {id}: the batch at {first} is damaged: {e}")
                };
                let frame = frame.map_err(|e| damaged(&e))?;
                let (header, mark) = check_replica_batch_mark(&frame).map_err(|e| damaged(&e))?;
                if header.first.0 != next || header.parent != parent || first != next {
                    return Err(format!(
                        "replica {id}: the batch at {first} does not follow the one before it"
                    ));
                }
                parent = batch_header_hash_for(&header, mark);
                next = header.last().0 + 1;
                log.push(Batch {
                    header,
                    mark,
                    bytes: frame,
                });
            }
            if next - 1 != head {
                return Err(format!(
                    "replica {id}: its disk ends at {}, its log at {head}",
                    next - 1
                ));
            }
            kept.push((id, base, base_hash, log));
        }
        let Some((_, base, base_hash, log)) = kept.iter().min_by_key(|(_, base, _, _)| *base)
        else {
            return Ok(Vec::new());
        };
        let mut whole = self.released(*base, *base_hash)?;
        whole.extend(log.iter().cloned());
        for (id, base, base_hash, log) in &kept {
            let start = if *base == 0 {
                0
            } else {
                let k = whole
                    .iter()
                    .position(|b| b.header.last().0 == *base && b.hash() == *base_hash)
                    .ok_or_else(|| {
                        format!(
                            "replica {id}: its log starts after {base} from chain hash {base_hash:#x}, where no batch of the whole log ends"
                        )
                    })?;
                k + 1
            };
            if whole[start..] != log[..] {
                return Err(format!(
                    "replica {id}'s log differs from the whole log after {base}"
                ));
            }
        }
        // Check running learners and retired replicas against their committed
        // prefix of `whole` (design §8.2 Agreement).
        let by_first: BTreeMap<u64, &Batch> = whole.iter().map(|b| (b.header.first.0, b)).collect();
        for (slot, node) in self.nodes.iter().enumerate() {
            if active_set.contains(&slot) || !matches!(node.slot_state, PartitionSlot::Running) {
                continue;
            }
            let Some(r) = node.replica.as_ref() else {
                continue;
            };
            let limit = match r.member_role() {
                MemberRole::Retired => node.retired_at_commit.unwrap_or(r.commit().0),
                MemberRole::Learner | MemberRole::Member => r.commit().0,
            };
            let base = r.base().0;
            for (first, frame) in store::batches_on(&node.disk, self.cfg.store) {
                if first <= base || first > limit {
                    continue;
                }
                let Ok(frame) = frame else {
                    continue;
                };
                let Ok((header, mark)) = check_replica_batch_mark(&frame) else {
                    continue;
                };
                if header.last().0 > limit {
                    continue;
                }
                let batch = Batch {
                    header,
                    mark,
                    bytes: frame,
                };
                match by_first.get(&first) {
                    Some(&want) if want == &batch => {}
                    _ => {
                        return Err(format!(
                            "node {} ({:?}) disagrees with the settled log at committed batch {first}",
                            node.node_id,
                            r.member_role()
                        ));
                    }
                }
            }
        }
        Ok(whole)
    }

    /// The batches of the log up to `base`, whose chain hash there is
    /// `hash`: what a replica released, found among the batches the stores
    /// were given.
    fn released(&self, base: u64, hash: u64) -> Result<Vec<Batch>, String> {
        let mut batches = Vec::new();
        let (mut end, mut hash) = (base, hash);
        while end > 0 {
            let frame = self.archive.get(&hash).ok_or_else(|| {
                format!(
                    "no store was given the batch with chain hash {hash:#x}, which ends at {end}"
                )
            })?;
            let (header, mark) = check_replica_batch_mark(frame)
                .map_err(|e| format!("the batch with chain hash {hash:#x} is damaged: {e}"))?;
            if batch_header_hash_for(&header, mark) != hash || header.last().0 != end {
                return Err(format!(
                    "the batch with chain hash {hash:#x} does not end at {end}"
                ));
            }
            batches.push(Batch {
                header,
                mark,
                bytes: frame.to_vec(),
            });
            hash = header.parent;
            end = header.first.0 - 1;
        }
        if hash != 0 {
            return Err(format!(
                "the released log does not reach back to position 1: chain hash {hash:#x} before it"
            ));
        }
        batches.reverse();
        Ok(batches)
    }

    /// Holds every keeper, and every snapshot on every disk, to the digest
    /// of `log`, the whole log the group settled on, at its position.
    fn check_keepers(&mut self, log: &[Batch]) {
        let mut digests = vec![keeper::EMPTY];
        for b in log {
            for (j, record) in batch_records(&b.bytes).enumerate() {
                let lsn = Lsn(b.header.first.0 + j as u64);
                let last = digests[digests.len() - 1];
                digests.push(keeper::fold(last, lsn, record));
            }
        }
        let want = |at: Lsn| {
            usize::try_from(at.0)
                .ok()
                .and_then(|k| digests.get(k).copied())
        };
        let mut wrong = Vec::new();
        for (i, node) in self.nodes.iter().enumerate() {
            if let Some(keeper) = node.keeper.as_ref() {
                let (at, digest) = keeper.state();
                if want(at) != Some(digest) {
                    wrong.push(format!("the keeper of replica {i} at {at}"));
                }
            }
            for (at, bytes) in node.files.intact().unwrap_or_default() {
                let digest = keeper::digest_of(at, &bytes, self.cfg.snapshot_pad);
                if digest.is_none() || want(at) != digest {
                    wrong.push(format!("the snapshot at {at} on replica {i}"));
                }
            }
        }
        for what in wrong {
            self.history.broke(
                ClusterRule::Agreement,
                format!("{what} does not hold what the settled log gives there"),
            );
        }
    }

    /// Crashes every running replica's machine at once, then starts each again.
    pub fn crash_all(&mut self) {
        for i in 0..self.n {
            if matches!(self.nodes[i].slot_state, PartitionSlot::Running) {
                self.crash(i);
            }
        }
        for i in 0..self.n {
            if matches!(self.nodes[i].slot_state, PartitionSlot::Running) {
                self.start(i);
            }
        }
    }

    /// Checks the rules against the history and the log the group holds
    /// now. Call it once the group has settled.
    pub fn check(&mut self) -> Result<ClusterReport, Box<ClusterFailure>> {
        let mut anomalies = Vec::new();
        for i in 0..self.n {
            let c = self.counters(i).anomalies;
            if c > 0 {
                anomalies.push(format!(
                    "replica {} counted {c} anomalies",
                    self.nodes[i].node_id
                ));
            }
        }
        for detail in anomalies {
            self.history.broke(ClusterRule::Anomaly, detail);
        }
        match self.audit() {
            Ok(log) => {
                self.report.batches = log.len() as u64;
                self.report.epoch = self.active_record.as_ref().map_or(0, |r| r.epoch);
                self.report.view = self
                    .active_slots()
                    .first()
                    .and_then(|&slot| self.nodes[slot].replica.as_ref())
                    .map_or(0, Replica::view);
                self.history.check(&log, self.active_record.as_ref());
                // Check M7 (`IncarnationAgreement`): every active member's
                // incarnation and decision time must match the settled log.
                let (exp_inc, exp_inc_at) = self
                    .history
                    .settled_boundaries
                    .iter()
                    .next_back()
                    .map_or((0u32, 0u64), |(&closed, &(_, _, at))| {
                        (closed.saturating_add(1), at)
                    });
                let active_slots = self.active_slots();
                for &slot in &active_slots {
                    let id = self.nodes[slot].node_id;
                    if let Some(r) = self.nodes[slot].replica.as_ref()
                        && (r.incarnation() != exp_inc || r.incarnation_at_ms() != exp_inc_at)
                    {
                        self.history.broke(
                            ClusterRule::IncarnationAgreement,
                            format!(
                                "active node {id} settled at incarnation ({}, {}), expected ({exp_inc}, {exp_inc_at})",
                                r.incarnation(),
                                r.incarnation_at_ms()
                            ),
                        );
                    }
                }
                if let Some(s) = self.served.as_mut() {
                    s.last_copies();
                    s.check(&log, &mut self.history);
                    for &slot in &active_slots {
                        let id = self.nodes[slot].node_id;
                        if let Some((sb_inc, _)) = s.standby_incarnations(slot)
                            && sb_inc != exp_inc
                        {
                            self.history.broke(
                                ClusterRule::IncarnationAgreement,
                                format!(
                                    "standby of active node {id} settled at incarnation {sb_inc}, expected {exp_inc}"
                                ),
                            );
                        }
                        if let Some((eng_inc, _)) = s.engine_incarnations(slot)
                            && eng_inc != exp_inc
                        {
                            self.history.broke(
                                ClusterRule::IncarnationAgreement,
                                format!(
                                    "engine of active node {id} settled at incarnation {eng_inc}, expected {exp_inc}"
                                ),
                            );
                        }
                    }
                } else if self.blobs.is_some() {
                    let active = self.active_slots();
                    if let Some(b) = self.blobs.as_ref() {
                        b.check(&active, &log, &mut self.history);
                    }
                } else {
                    self.check_keepers(&log);
                }
            }
            Err(e) => self.history.broke(ClusterRule::Agreement, e),
        }
        self.finish()
    }

    fn finish(&mut self) -> Result<ClusterReport, Box<ClusterFailure>> {
        LAST_OPERATOR_LOSS_WAIVERS.with(|c| c.set(self.operator_loss_waivers));
        let report = self.report();
        if self.history.violations.is_empty() {
            Ok(report)
        } else {
            Err(Box::new(ClusterFailure {
                seed: self.cfg.seed,
                violations: self.history.violations.clone(),
                tail: format!(
                    "store: {}\noperator_loss_waivers: {}\n{}",
                    self.cfg.store.summary(),
                    self.operator_loss_waivers,
                    self.tail(120)
                ),
                report,
            }))
        }
    }

    // ----- Faults of a plan -----

    /// Marks `count` active replicas, drawn from the seed, as the ones that may
    /// suffer damage and failed writes. At most `self.faults()`.
    pub fn mark_damaged(&mut self, count: usize) -> Vec<usize> {
        let count = count.min(self.faults());
        let mut all: Vec<usize> = if self.cfg.uses_member_pool() {
            self.active_slots()
        } else {
            (0..self.n).collect()
        };
        let mut chosen = Vec::new();
        for _ in 0..count.min(all.len()) {
            let k = self.rng.below(all.len() as u64) as usize;
            chosen.push(all.swap_remove(k));
        }
        chosen.sort_unstable();
        for &i in &chosen {
            self.nodes[i].damaged = true;
        }
        self.note(|| format!("replicas that may be damaged: {chosen:?}"));
        chosen
    }

    /// The replica a client asks: most often the primary of the highest
    /// `(epoch, view)`, often any replica that takes itself for a primary,
    /// which may be one the group has left behind without its knowing, and now
    /// and then any reachable member.
    fn client_target(&mut self) -> Option<usize> {
        let up: Vec<usize> = if self.cfg.uses_member_pool() {
            let active: Vec<usize> = self
                .active_slots()
                .into_iter()
                .filter(|&i| self.reachable(i))
                .collect();
            if active.is_empty() {
                (0..self.n).filter(|&i| self.reachable(i)).collect()
            } else {
                active
            }
        } else {
            (0..self.n).filter(|&i| self.reachable(i)).collect()
        };
        let leaders: Vec<usize> = up
            .iter()
            .copied()
            .filter(|&i| {
                self.nodes[i]
                    .replica
                    .as_ref()
                    .is_some_and(|r| r.role() == Role::Primary)
            })
            .collect();
        match self.rng.below(10) {
            0..=4 => self.primary().or_else(|| self.pick(&up)),
            5..=7 if !leaders.is_empty() => self.pick(&leaders),
            _ => self.pick(&up),
        }
    }

    fn pick(&mut self, among: &[usize]) -> Option<usize> {
        if among.is_empty() {
            return None;
        }
        Some(among[self.rng.below(among.len() as u64) as usize])
    }

    /// One step of a plan: time passes, then load and faults come as the
    /// plan's chances say.
    fn chaos_step(&mut self, plan: &ClusterPlan, partition_until: &mut Option<Nanos>) {
        let dt = self
            .rng
            .range(plan.advance.0, plan.advance.1.max(plan.advance.0));
        self.advance(dt);

        if self.served.is_some() {
            self.serve_clients(plan);
        } else {
            if self.rng.chance(plan.write.0, plan.write.1)
                && let Some(i) = self.client_target()
            {
                let promise = if self.cfg.memory_acks.is_on() && self.rng.chance(1, 2) {
                    Promise::Replicated
                } else {
                    Promise::Durable
                };
                let _ = self.write_with_promise(i, promise);
            }
            if self.rng.chance(plan.read.0, plan.read.1)
                && let Some(i) = self.client_target()
            {
                let _ = self.read(i);
            }
        }

        let running: Vec<usize> = (0..self.n)
            .filter(|&i| self.nodes[i].replica.is_some())
            .collect();
        if self.rng.chance(plan.crash.0, plan.crash.1)
            && let Some(i) = self.pick(&running)
        {
            self.crash(i);
            let after = self.rng.range(plan.down_for.0, plan.down_for.1);
            self.restart_after(i, after);
        } else if self.rng.chance(plan.kill.0, plan.kill.1)
            && let Some(i) = self.pick(&running)
        {
            self.kill(i);
            let after = self.rng.range(plan.down_for.0, plan.down_for.1);
            self.restart_after(i, after);
        } else if self.rng.chance(plan.away.0, plan.away.1)
            && let Some(i) = self.pick(&running)
        {
            self.crash(i);
            let after = self.rng.range(plan.away_for.0, plan.away_for.1);
            self.restart_after(i, after);
            self.report.away += 1;
            self.note(|| {
                format!(
                    "replica {i}: kept away for {:.1} ms",
                    after as f64 / MS as f64
                )
            });
        }

        if partition_until.is_some_and(|t| self.now >= t) {
            *partition_until = None;
            self.heal_links();
            self.note(|| "links restored".to_string());
        } else if partition_until.is_none() && self.rng.chance(plan.partition.0, plan.partition.1) {
            self.partition();
            let lasts = self.rng.range(plan.partition_for.0, plan.partition_for.1);
            *partition_until = Some(self.now + lasts);
        }

        if self.rng.chance(plan.stall.0, plan.stall.1) {
            let up: Vec<usize> = (0..self.n).filter(|&i| self.reachable(i)).collect();
            let target = match self.primary() {
                Some(p) if self.rng.chance(1, 2) => Some(p),
                _ => self.pick(&up),
            };
            if let Some(i) = target {
                let time = self.rng.range(plan.stall_for.0, plan.stall_for.1);
                self.stall(i, time);
            }
        }

        if plan.reconfigure.0 > 0 {
            self.operator_step(plan);
        }

        let damaged: Vec<usize> = if plan.reconfigure.0 > 0 && self.faults() == 0 {
            Vec::new()
        } else {
            (0..self.n)
                .filter(|&i| {
                    self.nodes[i].damaged
                        && matches!(self.nodes[i].slot_state, PartitionSlot::Running)
                })
                .collect()
        };
        if damaged.is_empty() {
            return;
        }
        if self.rng.chance(plan.corrupt.0, plan.corrupt.1)
            && let Some(i) = self.pick(&damaged)
        {
            if let Some(shape) = self.cfg.store.shape() {
                self.damage_segments(i, shape);
            } else {
                let files = self.batch_files(i);
                if let Some(first) = self.pick_u64(&files) {
                    let len = store::file_len(&self.nodes[i].disk, self.cfg.store, first);
                    if len > BATCH_AT {
                        let header = self.rng.chance(1, 5);
                        let offset = if header {
                            self.rng.below(48)
                        } else {
                            self.rng.range(BATCH_AT, len - 1)
                        };
                        let mask = 1u8 << self.rng.below(8);
                        self.corrupt_batch(i, first, offset, mask);
                        if header && self.cfg.runs_as_one {
                            self.lose_headers(i, &files, first);
                        }
                    }
                }
            }
        }
        if self
            .rng
            .chance(plan.damage_superblock.0, plan.damage_superblock.1)
            && let Some(i) = self.pick(&damaged)
        {
            let copy = self.rng.below(2);
            let at = self.rng.below(4096 + zr_wal::GROUP_AREA_MAX as u64);
            let mask = 1u8 << self.rng.below(8);
            if self.can_lose_anchor(i) {
                self.corrupt_superblock(i, copy, at, mask);
            }
        }
        if self.rng.chance(plan.fail_write.0, plan.fail_write.1)
            && let Some(i) = self.pick(&damaged)
        {
            let dir = if self.rng.chance(1, 4) {
                CLUSTER_META_DIR
            } else {
                CLUSTER_LOG_DIR
            };
            self.nodes[i].disk.fail_next_writes_in(dir, 1);
            self.note(|| format!("replica {i}: the next write in {dir} will fail"));
        }
        if self.rng.chance(plan.fail_sync.0, plan.fail_sync.1)
            && let Some(i) = self.pick(&damaged)
        {
            let dir = if self.rng.chance(1, 4) {
                CLUSTER_META_DIR
            } else {
                CLUSTER_LOG_DIR
            };
            self.nodes[i].disk.fail_next_syncs_in(dir, 1);
            self.note(|| format!("replica {i}: the next sync in {dir} will fail"));
        }
        if self.rng.chance(plan.lose_disk.0, plan.lose_disk.1)
            && let Some(i) = self.pick(&damaged)
            && self.can_lose_anchor(i)
        {
            self.lose_disk(i);
            let after = self.rng.range(plan.down_for.0, plan.down_for.1);
            self.restart_after(i, after);
        }
        // Drawn only when the plan asks for it, so that the seeds of a plan
        // without it run as they did.
        if plan.damage_snapshot.0 > 0
            && self
                .rng
                .chance(plan.damage_snapshot.0, plan.damage_snapshot.1)
            && let Some(i) = self.pick(&damaged)
        {
            self.corrupt_snapshot(i);
        }
    }

    /// Each client of a group that serves an application asks what it
    /// asks, if anything, the plan's chances of a write and a read standing
    /// for those of a command and a query.
    fn serve_clients(&mut self, plan: &ClusterPlan) {
        let reached: Vec<bool> = if self.cfg.uses_member_pool() {
            (0..self.n)
                .map(|i| {
                    self.reachable(i)
                        && self.nodes[i]
                            .replica
                            .as_ref()
                            .is_some_and(|r| r.member_role() == MemberRole::Member)
                })
                .collect()
        } else {
            (0..self.n).map(|i| self.reachable(i)).collect()
        };
        let clients = self.served.as_ref().map_or(0, |s| s.clients());
        for c in 0..clients {
            let Some(mut s) = self.served.take() else {
                return;
            };
            let mut asked = None;
            if let Some((i, what)) = s.next_ask(c, plan, &reached, self.now) {
                let now = self.local(i, self.now);
                let ClusterWorld {
                    nodes,
                    out,
                    history,
                    ..
                } = self;
                if let Some(r) = nodes[i].replica.as_mut() {
                    s.ask(c, i, what, r, now, out, history);
                    asked = Some(i);
                }
            }
            self.served = Some(s);
            if let Some(i) = asked {
                self.handle(i, self.now);
            }
        }
    }

    /// Makes every replica started from now on, in a group that serves an
    /// application, run engines that release outcomes as soon as they are
    /// decided ([`Durability::Relaxed`](zr_engine::Durability)), which
    /// breaks `Engine(Early)` by design: the checks say so. A replica that
    /// runs keeps the configuration it started with.
    pub fn relax(&mut self) {
        if let Some(s) = self.served.as_mut() {
            s.relax();
        }
    }

    /// Updates the [`EngineConfig`] used by replicas started from now on in a
    /// served group and by its replay oracle. Replicas already running keep
    /// the configuration they started with until restarted.
    pub fn tune_engine(&mut self, f: impl FnOnce(&mut EngineConfig)) {
        if let Some(s) = self.served.as_mut() {
            s.tune_engine(f);
        }
    }

    /// Plants a defect in a served group where the next failover promotion
    /// with committed state hands the engine a stale empty state so it decides
    /// before catch-up finishes.
    #[doc(hidden)]
    pub fn set_plant_early_promote_decision(&mut self, on: bool) {
        if let Some(s) = self.served.as_mut() {
            s.set_plant_early_promote_decision(on);
        }
    }

    /// Attaches views and sinks ([`Followers`]) to every running and future
    /// replica of a group started with [`ClusterWorld::served`].
    pub fn attach_followers(&mut self, followers: Followers<Ledger>) {
        let roles: Vec<(Option<u64>, Role)> = (0..self.n)
            .map(|i| match self.nodes[i].replica.as_ref() {
                Some(r) => (Some(r.view()), r.role()),
                None => (None, Role::Stopped),
            })
            .collect();
        let clocks: Vec<Nanos> = (0..self.n).map(|i| self.local(i, self.now)).collect();
        if let Some(s) = self.served.as_mut() {
            s.attach_followers(followers, &roles, &clocks, &mut self.history);
        }
    }

    /// Plants a defect in a served group where backup `EveryNode` sinks read
    /// up to `replica.head()` instead of `replica.readable()`.
    #[doc(hidden)]
    pub fn set_plant_backup_sink_reads_head(&mut self, on: bool) {
        if let Some(s) = self.served.as_mut() {
            s.set_plant_backup_sink_reads_head(on);
        }
    }

    /// Submits a ledger command directly to replica `node` in a served group
    /// with the caller's routing key, tenant, and principal. Returns the
    /// request token whose final outcome can later be retrieved with
    /// [`ClusterWorld::take_outcome`], or `None` if the group is not served or
    /// `node` is down.
    pub fn submit_command(
        &mut self,
        node: usize,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: Command,
    ) -> Option<u64> {
        self.submit_command_with(node, caller, idem, command, Promise::Durable)
    }

    /// Submits a ledger command directly to replica `node` in a served group
    /// under `promise`.
    pub fn submit_command_with(
        &mut self,
        node: usize,
        caller: &Caller<'_>,
        idem: Option<IdemKey>,
        command: Command,
        promise: Promise,
    ) -> Option<u64> {
        self.submit_direct(
            node,
            What::Command {
                key: caller.key.to_vec(),
                principal: caller.principal.to_vec(),
                tenant: caller.tenant.to_vec(),
                idem,
                command,
                promise,
            },
        )
    }

    /// Submits a ledger query directly to replica `node` in a served group.
    /// Returns the request token whose final outcome can later be retrieved
    /// with [`ClusterWorld::take_outcome`], or `None` if the group is not
    /// served or `node` is down.
    pub fn submit_query(&mut self, node: usize, caller: &Caller<'_>, query: Query) -> Option<u64> {
        self.submit_query_with(node, caller, None, None, query, Promise::Durable)
    }

    /// Submits a ledger query directly to replica `node` in a served group
    /// with explicit optional `(after, after_incarnation)` and `promise`.
    pub fn submit_query_with(
        &mut self,
        node: usize,
        caller: &Caller<'_>,
        after: Option<Lsn>,
        after_incarnation: Option<u32>,
        query: Query,
        promise: Promise,
    ) -> Option<u64> {
        self.submit_direct(
            node,
            What::Query {
                key: caller.key.to_vec(),
                principal: caller.principal.to_vec(),
                tenant: caller.tenant.to_vec(),
                after,
                after_incarnation,
                query,
                promise,
            },
        )
    }

    /// Submits a subscription directly to replica `node` in a served group
    /// with optional `(after, after_incarnation)` and `promise`.
    pub fn submit_subscribe_with(
        &mut self,
        node: usize,
        key: &[u8],
        after: Option<Mark>,
        after_incarnation: Option<u32>,
        promise: Promise,
    ) -> Option<u64> {
        self.submit_direct(
            node,
            What::Subscribe {
                key: key.to_vec(),
                after,
                after_incarnation,
                promise,
            },
        )
    }

    /// Submits a `wait_durable(incarnation, lsn)` request directly to replica
    /// `node` in a served group.
    pub fn submit_wait_durable(&mut self, node: usize, incarnation: u32, lsn: Lsn) -> Option<u64> {
        self.submit_direct(node, What::WaitDurable { incarnation, lsn })
    }

    /// Submits a `boundaries(since)` request directly to replica `node` in a
    /// served group.
    pub fn submit_boundaries(&mut self, node: usize, since: Option<u32>) -> Option<u64> {
        self.submit_direct(node, What::Boundaries { since })
    }

    fn submit_direct(&mut self, node: usize, what: What) -> Option<u64> {
        if node >= self.n {
            return None;
        }
        let mut s = self.served.take()?;
        let now = self.local(node, self.now);
        let token = match self.nodes[node].replica.as_mut() {
            Some(r) => s.ask_direct(node, what, r, now, &mut self.out, &mut self.history),
            None => None,
        };
        self.served = Some(s);
        if token.is_some() {
            self.handle(node, self.now);
        }
        token
    }

    /// Removes and returns the released outcome for a request submitted with
    /// [`ClusterWorld::submit_command`] or [`ClusterWorld::submit_query`], if
    /// it has been released.
    pub fn take_outcome(&mut self, token: u64) -> Option<Outcome<Ledger>> {
        self.served.as_mut()?.take_direct(token)
    }

    /// Removes and returns the released `(outcome, incarnation, release)` for
    /// a direct served request, if released.
    pub fn take_outcome_with_release(
        &mut self,
        token: u64,
    ) -> Option<(Outcome<Ledger>, u32, Release)> {
        self.served.as_mut()?.take_direct_with_release(token)
    }

    /// Saves a valid served-ledger snapshot built from `records` directly into
    /// replica `node`'s snapshot store, for directed snapshot-ahead discard
    /// tests.
    pub fn plant_served_snapshot(
        &mut self,
        node: usize,
        records: &[(Lsn, &[u8])],
    ) -> Result<Lsn, String> {
        let Some(s) = self.served.as_ref() else {
            return Err("group is not served".into());
        };
        s.plant_snapshot_from_records(node, records)
    }

    /// Returns replica `node`'s standby snapshot bytes at its applied position,
    /// if the group is served and `node` is running.
    pub fn standby_snapshot_bytes(&self, node: usize) -> Option<(Lsn, Vec<u8>)> {
        self.served.as_ref()?.standby_snapshot_bytes(node)
    }

    /// Requests a peer snapshot at or past `min_lsn` for replica `i` (even when
    /// its log base is still `0`), driving `Replica::need_snapshot_at` and
    /// handling emitted outputs immediately.
    pub fn request_snapshot_at(&mut self, i: usize, min_lsn: Lsn) -> bool {
        if i >= self.nodes.len() {
            return false;
        }
        let now = self.local(i, self.now);
        let Some(r) = self.nodes[i].replica.as_mut() else {
            return false;
        };
        let started = r.need_snapshot_at(min_lsn, now, &mut self.out);
        self.handle(i, self.now);
        started
    }

    /// Returns the position folded by replica `i`'s keeper, if running.
    pub fn keeper_lsn(&self, i: usize) -> Option<Lsn> {
        self.nodes
            .get(i)
            .and_then(|n| n.keeper.as_ref().map(|k| k.state().0))
    }

    /// Returns replica `i`'s locally reported replay low-water floor, if
    /// running.
    pub fn node_replay_floor(&self, i: usize) -> Option<Lsn> {
        self.nodes
            .get(i)
            .and_then(|n| n.replica.as_ref().map(Replica::local_replay_floor))
    }

    /// Returns replica `node`'s committed [`ReadOnlyFence`] state, if running.
    pub fn replica_fence(&self, node: usize) -> Option<&ReadOnlyFence> {
        self.nodes
            .get(node)
            .and_then(|n| n.replica.as_ref().map(Replica::read_only_fence))
    }

    /// Submits a cluster-wide read-only write fence at `fence_epoch` on replica
    /// `node`.
    pub fn fence_read_only(&mut self, node: usize, fence_epoch: u64) -> Result<Lsn, Refusal> {
        self.apply_fence_op(node, true, fence_epoch)
    }

    /// Submits a cluster-wide unfence at strictly higher `new_epoch` on replica
    /// `node`.
    pub fn unfence_read_only(&mut self, node: usize, new_epoch: u64) -> Result<Lsn, Refusal> {
        self.apply_fence_op(node, false, new_epoch)
    }

    fn apply_fence_op(&mut self, node: usize, fenced: bool, epoch: u64) -> Result<Lsn, Refusal> {
        if node >= self.n || !self.reachable(node) {
            return Err(Refusal::new(
                RefusalCode::Stopped,
                "the replica cannot be reached",
            ));
        }
        let wall = self.wall_ms(node, self.now);
        let head_before = match self.nodes[node].replica.as_mut() {
            Some(r) => {
                r.set_wall(wall);
                r.head()
            }
            None => return Err(Refusal::new(RefusalCode::Stopped, "the replica is down")),
        };
        let out_before = self.out.len();
        let res = if let Some(mut s) = self.served.take() {
            let r = self.nodes[node].replica.as_mut().expect("checked above");
            let r_res = if fenced {
                s.fence_read_only(node, epoch, r, &mut self.out)
            } else {
                s.unfence_read_only(node, epoch, r, &mut self.out)
            };
            self.served = Some(s);
            r_res
        } else {
            let r = self.nodes[node].replica.as_mut().expect("checked above");
            if fenced {
                r.submit_read_only_fence(epoch, &mut self.out)
            } else {
                r.submit_unfence(epoch, &mut self.out)
            }
        };
        if let Ok(last) = res
            && self.nodes[node]
                .replica
                .as_ref()
                .is_some_and(|r| r.head() > head_before)
        {
            let hash = self.nodes[node]
                .replica
                .as_ref()
                .and_then(|r| r.hash_at(last))
                .unwrap_or(0);
            let mut digest = 0u32;
            let mut count = 1u32;
            for o in &self.out[out_before..] {
                if let Output::Disk(DiskOp::Append { first, frame }) = o
                    && *first == head_before.0 + 1
                {
                    count = 0;
                    for rec in batch_records(frame) {
                        count += 1;
                        digest = crc32c_append(digest, rec);
                    }
                    break;
                }
            }
            let op = self.next_op;
            self.next_op += 1;
            let invoked = self.history.next();
            self.history.writes.push(Write {
                op,
                node,
                first: head_before.0 + 1,
                last: last.0,
                hash,
                count,
                digest,
                invoked,
                acked: None,
                promise: Promise::Durable,
                mem_acked: None,
            });
            if self.served.is_some() {
                self.history.engine.insert((head_before.0 + 1, hash), op);
            }
            let w = self.history.writes.len() - 1;
            self.history.pending[node].push(w);
        }
        self.handle(node, self.now);
        res
    }

    // ----- Replicated blobs -----

    /// Attaches a sink factory in `mode` to every running and future replica
    /// of a group started with [`ClusterWorld::served_blobs`].
    pub fn attach_blob_sink(
        &mut self,
        mode: SinkMode,
        make: impl FnMut(usize) -> Box<dyn Sink> + 'static,
    ) {
        let roles: Vec<(Option<u64>, Role)> = (0..self.n)
            .map(|i| match self.nodes[i].replica.as_ref() {
                Some(r) => (Some(r.view()), r.role()),
                None => (None, Role::Stopped),
            })
            .collect();
        let clocks: Vec<Nanos> = (0..self.n).map(|i| self.local(i, self.now)).collect();
        if let Some(b) = self.blobs.as_mut() {
            b.attach_sink(mode, Box::new(make), &roles, &clocks);
        }
    }

    /// Writes `data` to replica `node`'s blob store and begins replicating it
    /// to peers. Returns an offer id whose result is retrieved via
    /// [`ClusterWorld::take_blob_stored`].
    pub fn store_blob(&mut self, node: usize, data: Bytes) -> Result<u64, Refusal> {
        self.store_blob_inner(node, data, None)
    }

    /// Like [`ClusterWorld::store_blob`], using an explicit expiry (`None` for
    /// a permanently kept body, `Some(until)` for a staged body expiring at
    /// `until`).
    pub fn store_blob_with_expiry(
        &mut self,
        node: usize,
        data: Bytes,
        expires: Option<Timestamp>,
    ) -> Result<u64, Refusal> {
        self.store_blob_inner(node, data, Some(expires))
    }

    fn store_blob_inner(
        &mut self,
        node: usize,
        data: Bytes,
        explicit_expiry: Option<Option<Timestamp>>,
    ) -> Result<u64, Refusal> {
        if node >= self.n {
            return Err(Refusal::new(RefusalCode::BadMessage, "unknown replica"));
        }
        let Some(mut b) = self.blobs.take() else {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "the group has no replicated blob store",
            ));
        };
        let now = self.local(node, self.now);
        let res = b.store_blob(node, now, data, explicit_expiry, &mut self.history);
        for line in b.take_notes() {
            self.note(move || line);
        }
        self.blobs = Some(b);
        self.flush_blob_events(self.now);
        res
    }

    /// Removes and returns the result of an upload started with
    /// [`ClusterWorld::store_blob`] or [`ClusterWorld::store_blob_with_expiry`].
    pub fn take_blob_stored(&mut self, id: u64) -> Option<Result<BlobRef, Refusal>> {
        self.blobs.as_mut()?.take_blob_stored(id)
    }

    /// Reads `blob` from replica `node`, fetching it from a peer if absent
    /// locally. Returns a load id whose result is retrieved via
    /// [`ClusterWorld::take_blob_loaded`].
    pub fn load_blob(&mut self, node: usize, blob: BlobRef) -> Result<u64, Refusal> {
        if node >= self.n {
            return Err(Refusal::new(RefusalCode::BadMessage, "unknown replica"));
        }
        let Some(mut b) = self.blobs.take() else {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "the group has no replicated blob store",
            ));
        };
        let now = self.local(node, self.now);
        let res = b.load_blob(node, now, blob, &mut self.history);
        for line in b.take_notes() {
            self.note(move || line);
        }
        self.blobs = Some(b);
        self.flush_blob_events(self.now);
        res
    }

    /// Removes and returns the result of a load started with
    /// [`ClusterWorld::load_blob`].
    pub fn take_blob_loaded(&mut self, id: u64) -> Option<Result<Bytes, Refusal>> {
        self.blobs.as_mut()?.take_blob_loaded(id)
    }

    /// Submits an [`Inbox`] command to replica `node` in a replicated blob
    /// group. Returns the request token for [`ClusterWorld::take_inbox_outcome`].
    pub fn deliver_inbox(
        &mut self,
        node: usize,
        mailbox: &[u8],
        idem: Option<IdemKey>,
        command: InboxCommand,
    ) -> Option<u64> {
        if node >= self.n {
            return None;
        }
        let token = self
            .blobs
            .as_mut()?
            .submit_command(node, mailbox, idem, command)?;
        self.handle(node, self.now);
        Some(token)
    }

    /// Removes and returns the released outcome for a request submitted with
    /// [`ClusterWorld::deliver_inbox`].
    pub fn take_inbox_outcome(&mut self, token: u64) -> Option<Outcome<Inbox>> {
        self.blobs.as_mut()?.take_command_outcome(token)
    }

    /// Whether replica `node`'s replicated blob store is currently whole.
    pub fn blob_whole(&self, node: usize) -> bool {
        node < self.n && self.blobs.as_ref().is_some_and(|b| b.is_whole(node))
    }

    /// Number of unresolved wanted blobs queued by replica `node`'s pin
    /// follower.
    pub fn blob_wanted(&self, node: usize) -> usize {
        if node >= self.n {
            return 0;
        }
        self.blobs.as_ref().map_or(0, |b| b.wanted(node))
    }

    /// Cumulative count of committed blob references confirmed missing on
    /// replica `node` across all its starts.
    pub fn blob_missing(&self, node: usize) -> u64 {
        if node >= self.n {
            return 0;
        }
        self.blobs.as_ref().map_or(0, |b| b.missing(node))
    }

    /// Highest committed position pinned by replica `node`'s pin follower.
    pub fn blob_pinned_to(&self, node: usize) -> Lsn {
        if node >= self.n {
            return Lsn::ZERO;
        }
        self.blobs.as_ref().map_or(Lsn::ZERO, |b| b.pinned_to(node))
    }

    /// Current commit-stamp sweep horizon on replica `node`.
    pub fn blob_horizon(&self, node: usize) -> Timestamp {
        if node >= self.n {
            return Timestamp(0);
        }
        self.blobs
            .as_ref()
            .map_or(Timestamp(0), |b| b.horizon(node))
    }

    /// Number of incoming blob transfers currently active on replica `node`.
    pub fn blob_active_transfers(&self, node: usize) -> usize {
        if node >= self.n {
            return 0;
        }
        self.blobs.as_ref().map_or(0, |b| b.active_transfers(node))
    }

    /// Diagnostic counters from replica `node`'s blob copier while it runs.
    pub fn blob_copier_counters(&self, node: usize) -> Option<BlobCounters> {
        (node < self.n)
            .then(|| self.blobs.as_ref()?.copier_counters(node))
            .flatten()
    }

    /// Local metadata for `blob` on replica `node`, without asking peers.
    pub fn blob_stat_local(&self, node: usize, blob: &BlobRef) -> Option<BlobStat> {
        (node < self.n)
            .then(|| self.blobs.as_ref()?.stat_local(node, blob))
            .flatten()
    }

    /// Number of currently staged blobs in replica `node`'s local store.
    pub fn blob_staged_count(&self, node: usize) -> usize {
        if node >= self.n {
            return 0;
        }
        self.blobs.as_ref().map_or(0, |b| b.staged_count(node))
    }

    /// Corrupts outgoing blob chunks with probability `chance` using `mode`.
    pub fn damage_blob_chunks(&mut self, chance: (u64, u64), mode: BlobChunkDamage) {
        if let Some(b) = self.blobs.as_mut() {
            b.set_damage(chance, mode);
        }
    }

    /// Total outgoing blob chunks corrupted by [`ClusterWorld::damage_blob_chunks`].
    pub fn blob_chunks_damaged(&self) -> u64 {
        self.blobs.as_deref().map_or(0, ServedBlobs::chunks_damaged)
    }

    /// Enables or disables automatic idle-partition stamping on the primary
    /// when staging is enabled.
    pub fn set_blob_auto_stamp(&mut self, enabled: bool) {
        if let Some(b) = self.blobs.as_mut() {
            b.set_auto_stamp(enabled);
        }
    }

    /// Calms all faults and advances time until the log is agreed, every
    /// replica's blob store is whole with no unresolved wants, every pin
    /// follower has caught up to the log head, and every disk matches the
    /// settled log.
    pub fn settle_blobs(&mut self, within: Nanos) -> Result<Vec<(Lsn, u64)>, ClusterViolation> {
        self.calm_down();
        let until = self.now + within;
        let mut audited = 0;
        let mut last_damage = String::new();
        while self.now < until {
            let dt = self.rng.range(200_000, 2 * MS);
            self.advance(dt);
            if !self.agreed() || self.now < audited {
                continue;
            }
            let active = self.active_slots();
            let head = active
                .first()
                .and_then(|&slot| self.nodes[slot].replica.as_ref())
                .map_or(Lsn::ZERO, Replica::head);
            if !self
                .blobs
                .as_ref()
                .is_none_or(|b| b.all_settled(&active, head))
            {
                continue;
            }
            audited = self.now + 20 * MS;
            match self.audit() {
                Ok(log) => {
                    self.note(|| format!("settled with blobs ({} batches)", log.len()));
                    return Ok(log.iter().map(|b| (b.header.last(), b.hash())).collect());
                }
                Err(e) => last_damage = e,
            }
        }
        let states: Vec<String> = (0..self.n)
            .map(|i| match &self.nodes[i].replica {
                None => format!("replica {i} down"),
                Some(r) => format!(
                    "replica {i} {:?} v{} commit {} head {} whole={} wanted={} active={} pinned={}",
                    r.role(),
                    r.view(),
                    r.commit().0,
                    r.head().0,
                    self.blob_whole(i),
                    self.blob_wanted(i),
                    self.blob_active_transfers(i),
                    self.blob_pinned_to(i).0,
                ),
            })
            .collect();
        let detail = if last_damage.is_empty() {
            format!(
                "the blob group did not settle within {} ms: {}",
                within / MS,
                states.join("; ")
            )
        } else {
            format!(
                "the blob group did not heal disk damage within {} ms: {last_damage}",
                within / MS
            )
        };
        Err(ClusterViolation {
            rule: if last_damage.is_empty() {
                ClusterRule::Liveness
            } else {
                ClusterRule::Recovery
            },
            detail,
        })
    }

    /// Checks that no resumed subscription ever continued past a record the
    /// subscriber did not have, against the settled log of this group. Returns
    /// `(verified_resumes, read_state_lags)`.
    pub fn check_relaxed_resumes(&mut self) -> Result<(u64, u64), String> {
        let log = self.audit()?;
        match self.served.as_ref() {
            Some(s) => s.check_resumes(&log),
            None => Ok((0, 0)),
        }
    }

    /// Runs the steps of `plan` on the group as it stands: its load and its
    /// faults. A partition the plan starts and that holds at the end is
    /// healed.
    pub fn drive(&mut self, plan: &ClusterPlan) {
        let mut partition_until = None;
        self.damage_chunks = plan.corrupt_chunk;
        for _ in 0..plan.steps {
            self.chaos_step(plan, &mut partition_until);
        }
        self.damage_chunks = (0, 1);
        if partition_until.is_some() {
            self.heal_links();
        }
        if plan.reconfigure.0 > 0 {
            self.drive_operator_to_settle(plan, plan.settle_within);
        }
    }

    /// Lets a tenth of a second pass, a millisecond at a time, then holds
    /// every replica that runs to having answered every request made of it,
    /// in a group that serves an application. Call it once the group has
    /// settled.
    pub fn answer_all(&mut self) {
        for _ in 0..100 {
            self.advance(MS);
        }
        let up: Vec<bool> = (0..self.n)
            .map(|i| self.nodes[i].replica.is_some())
            .collect();
        if let Some(s) = self.served.as_ref() {
            s.unanswered(&up, &mut self.history);
        }
    }

    fn pick_u64(&mut self, among: &[u64]) -> Option<u64> {
        if among.is_empty() {
            return None;
        }
        Some(among[self.rng.below(among.len() as u64) as usize])
    }

    /// Cuts links at random: one replica off, the group in two, one link
    /// one way, or one replica deaf or mute.
    fn partition(&mut self) {
        let pool: Vec<usize> = if self.cfg.uses_member_pool() {
            (0..self.n)
                .filter(|&i| matches!(self.nodes[i].slot_state, PartitionSlot::Running))
                .collect()
        } else {
            (0..self.n).collect()
        };
        let n = pool.len();
        if n < 2 {
            return;
        }
        self.report.partitions += 1;
        let a_idx = self.rng.below(n as u64) as usize;
        let a = pool[a_idx];
        match self.rng.below(5) {
            0 => {
                self.isolate(a, true);
                self.note(|| format!("partition: replica {a} cut off"));
            }
            1 => {
                let mut side = vec![false; self.n];
                let size = self.rng.range(1, n as u64 - 1) as usize;
                let mut all = pool.clone();
                for _ in 0..size {
                    let k = self.rng.below(all.len() as u64) as usize;
                    side[all.swap_remove(k)] = true;
                }
                for &x in &pool {
                    for &y in &pool {
                        if side[x] != side[y] {
                            self.cut(x, y, true);
                        }
                    }
                }
                self.note(|| format!("partition: {side:?} against the rest"));
            }
            2 => {
                let b = pool[(a_idx + 1 + self.rng.below(n as u64 - 1) as usize) % n];
                self.cut(a, b, true);
                self.note(|| format!("partition: replica {a} cannot reach {b}"));
            }
            3 => {
                for &x in pool.iter().filter(|&&x| x != a) {
                    self.cut(x, a, true);
                }
                self.note(|| format!("partition: replica {a} hears no one"));
            }
            _ => {
                for &x in pool.iter().filter(|&&x| x != a) {
                    self.cut(a, x, true);
                }
                self.note(|| format!("partition: no one hears replica {a}"));
            }
        }
    }

    // ----- Membership operator operations -----

    /// Authorizes `(target_epoch, kind, members)` as an operator-requested
    /// membership change for [`ClusterRule::Invented`] in directed scenarios
    /// that inject a pre-built marked entry.
    pub fn allow_change(&mut self, target_epoch: u32, kind: ChangeKind, members: Members) {
        self.history.allow_change(target_epoch, kind, members);
    }

    /// Draws a fresh non-zero membership stint that has not been issued in this
    /// simulated world.
    pub fn next_stint(&mut self) -> u64 {
        loop {
            let s = draw_stint(&mut self.rng);
            if s != 0 && self.used_stints.insert(s) {
                return s;
            }
        }
    }

    /// Joins node `node` (from this world's pool) as a learner carrying `stint`
    /// and `record`, enforcing [`Replica::check_join`] / [`check_join`].
    ///
    /// On [`JoinDecision::Fresh`] or [`JoinDecision::ReplaceRetired`], wipes
    /// `node`'s partition directories, persists a format-4 superblock pair with
    /// `GroupArea::new_learner(node, stint, record)`, and starts the learner.
    /// On [`JoinDecision::ExistingLearner`], leaves the running learner intact.
    pub fn join_learner(
        &mut self,
        node: u16,
        stint: u64,
        record: GroupRecord,
    ) -> Result<JoinDecision, JoinError> {
        if node == NO_NODE {
            return Err(JoinError::ReservedNode);
        }
        let Some(&slot) = self.slot_of.get(&node) else {
            return Err(JoinError::InvalidRecord(
                "node number is not present in the simulator pool",
            ));
        };
        let decision = if let Some(r) = self.nodes[slot].replica.as_ref() {
            r.check_join(&record)?
        } else {
            match &self.nodes[slot].slot_state {
                PartitionSlot::RetiredStateless { area, .. } => {
                    check_join(node, Some(area), &record)?
                }
                PartitionSlot::Running => {
                    check_join(node, self.nodes[slot].last_durable_area.as_ref(), &record)?
                }
                PartitionSlot::Empty | PartitionSlot::LostChangePlaced => {
                    check_join(node, None, &record)?
                }
            }
        };
        if matches!(decision, JoinDecision::ExistingLearner { .. }) {
            return Ok(decision);
        }
        let area = GroupArea::new_learner(node, stint, record).map_err(JoinError::InvalidRecord)?;
        if self.history.has_stint(node, stint)
            || self
                .served
                .as_ref()
                .is_some_and(|s| s.has_stint(node, stint))
        {
            return Err(JoinError::InvalidRecord(
                "stint collides with an earlier stint recorded for this node",
            ));
        }
        self.used_stints.insert(stint);
        self.take_down(slot);
        let disk = &self.nodes[slot].disk;
        for dir in [CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR] {
            disk.fail_next_writes_in(dir, 0);
            disk.fail_next_syncs_in(dir, 0);
            disk.wipe(dir);
        }
        if self.blobs.is_some() {
            disk.fail_next_writes_in(CLUSTER_BLOB_DIR, 0);
            disk.fail_next_syncs_in(CLUSTER_BLOB_DIR, 0);
            disk.wipe(CLUSTER_BLOB_DIR);
        }
        let sb_state = SuperblockState {
            cluster_id: SIM_CLUSTER,
            partition: PARTITION,
            recovering: true,
            ..SuperblockState::default()
        };
        let area_bytes = area.to_arc();
        ReplicaStore::format_with_area(disk, self.cfg.store, &sb_state, &area_bytes).map_err(
            |_| JoinError::InvalidRecord("simulated disk failed to format learner superblock"),
        )?;
        if let Some(b) = self.blobs.as_mut() {
            b.reset_slot(slot);
        }
        let n = &mut self.nodes[slot];
        n.stint = stint;
        n.is_formation = false;
        n.slot_state = PartitionSlot::Running;
        n.restart_at = None;
        n.crash_first = false;
        n.on_disk.clear();
        n.cut_off.clear();
        n.in_doubt.clear();
        n.sb_relied = None;
        n.sb_damaged = false;
        n.last_durable_epoch = None;
        n.last_durable_area = None;
        n.last_durable_recovering = true;
        n.last_commit_seen = 0;
        n.retired_at_commit = None;
        n.r4_write_in_flight = None;
        n.damaged = false;
        if n.own_disk_faults {
            n.own_disk_faults = false;
            n.disk.set_faults(self.cfg.disk.clone());
            n.disk.set_room(None);
        }
        self.report.learners_joined += 1;
        self.note(|| format!("operator: joined node {node} as learner (stint {stint})"));
        self.start(slot);
        Ok(decision)
    }

    /// Registers a single-step `change` with head-hold `hold` at operator node
    /// `target_node` via [`Replica::change`]. Authorizes the resulting
    /// `(kind, members)` for [`ClusterRule::Invented`] when accepted.
    pub fn propose_change(
        &mut self,
        target_node: u16,
        change: MemberChange,
        hold: Nanos,
    ) -> Result<ChangeAccepted, ChangeError> {
        self.report.changes_requested += 1;
        let Some(&slot) = self.slot_of.get(&target_node) else {
            return Err(ChangeError::NotPrimary {
                leader: self.primary_node(),
            });
        };
        if !self.reachable(slot) {
            return Err(ChangeError::NotPrimary {
                leader: self.primary_node(),
            });
        }
        let local_now = self.local(slot, self.now);
        let wall = self.wall_ms(slot, self.now);
        let expected = self.nodes[slot].replica.as_ref().and_then(|r| {
            let (kind, next_members) = expected_change_result(r.member_list(), &change)?;
            Some((r.epoch().saturating_add(1), kind, next_members))
        });
        let res = match self.nodes[slot].replica.as_mut() {
            Some(r) => {
                r.set_wall(wall);
                r.change(local_now, change, hold, &mut self.out)
            }
            None => Err(ChangeError::NotPrimary {
                leader: self.primary_node(),
            }),
        };
        if matches!(res, Ok(ChangeAccepted::UnderWay))
            && let Some((target_epoch, kind, next_members)) = expected
        {
            self.history.allow_change(target_epoch, kind, next_members);
        }
        self.handle(slot, self.now);
        res
    }

    /// Drops an un-handed-out membership change registration on `target_node`.
    pub fn drop_change(&mut self, target_node: u16) -> Result<bool, ChangeError> {
        let Some(&slot) = self.slot_of.get(&target_node) else {
            return Err(ChangeError::NotPrimary {
                leader: self.primary_node(),
            });
        };
        let res = match self.nodes[slot].replica.as_mut() {
            Some(r) => r.drop_change(&mut self.out),
            None => Err(ChangeError::NotPrimary {
                leader: self.primary_node(),
            }),
        };
        if matches!(res, Ok(true)) {
            self.report.changes_dropped += 1;
        }
        self.handle(slot, self.now);
        res
    }

    /// Initiates a graceful leadership transfer from the current active
    /// primary to `target_node` via [`Replica::transfer_leadership`].
    pub fn transfer_leadership(
        &mut self,
        target_node: u16,
    ) -> Result<TransferStatus, TransferError> {
        let Some(slot) = self.primary() else {
            return Err(TransferError::NotPrimary);
        };
        let from_node = self.nodes[slot].node_id;
        self.transfer_leadership_from(from_node, target_node)
    }

    /// Initiates a graceful leadership transfer by calling
    /// [`Replica::transfer_leadership`] on `from_node` targeting `target_node`.
    pub fn transfer_leadership_from(
        &mut self,
        from_node: u16,
        target_node: u16,
    ) -> Result<TransferStatus, TransferError> {
        let Some(&slot) = self.slot_of.get(&from_node) else {
            return Err(TransferError::NotPrimary);
        };
        if !self.reachable(slot) {
            return Err(TransferError::NotPrimary);
        }
        let local_now = self.local(slot, self.now);
        let res = match self.nodes[slot].replica.as_mut() {
            Some(r) => {
                r.set_wall(local_now / MS);
                r.transfer_leadership(target_node, local_now, &mut self.out)
            }
            None => Err(TransferError::NotPrimary),
        };
        if let Ok(TransferStatus::Started { target, view }) = res {
            self.note(|| {
                format!(
                    "node {from_node}: leadership transfer started toward node {target} (view {view})"
                )
            });
        }
        self.handle(slot, self.now);
        res
    }

    /// Cancels any active leadership transfer drain on the current primary.
    pub fn cancel_transfer(&mut self) -> bool {
        let Some(slot) = self.primary() else {
            return false;
        };
        self.nodes[slot]
            .replica
            .as_mut()
            .is_some_and(Replica::cancel_transfer)
    }

    /// Drops `node`'s partition directory and returns the slot to `Empty`,
    /// refusing whenever [`Replica::can_drop_partition`] refuses (`Member`,
    /// `EntryOpen`, or `DropRefusedCounted`).
    pub fn drop_partition(&mut self, node: u16) -> Result<(), ChangeError> {
        let Some(&slot) = self.slot_of.get(&node) else {
            return Ok(());
        };
        if let Some(r) = self.nodes[slot].replica.as_ref() {
            r.can_drop_partition()?;
        } else if matches!(self.nodes[slot].slot_state, PartitionSlot::Running) {
            match self.nodes[slot].last_durable_area.as_ref() {
                Some(area) => match area.role {
                    MemberRole::Member => return Err(ChangeError::DropRefusedMember),
                    MemberRole::Learner => return Err(ChangeError::EntryOpen),
                    MemberRole::Retired => {}
                },
                None => return Err(ChangeError::EntryOpen),
            }
        }
        self.take_down(slot);
        let disk = &self.nodes[slot].disk;
        for dir in [CLUSTER_LOG_DIR, CLUSTER_META_DIR, CLUSTER_SNAP_DIR] {
            disk.fail_next_writes_in(dir, 0);
            disk.fail_next_syncs_in(dir, 0);
            disk.wipe(dir);
        }
        if self.blobs.is_some() {
            disk.fail_next_writes_in(CLUSTER_BLOB_DIR, 0);
            disk.fail_next_syncs_in(CLUSTER_BLOB_DIR, 0);
            disk.wipe(CLUSTER_BLOB_DIR);
        }
        if let Some(b) = self.blobs.as_mut() {
            b.reset_slot(slot);
        }
        let n = &mut self.nodes[slot];
        n.is_formation = false;
        n.slot_state = PartitionSlot::Empty;
        n.restart_at = None;
        n.crash_first = false;
        n.on_disk.clear();
        n.cut_off.clear();
        n.in_doubt.clear();
        n.sb_relied = None;
        n.sb_damaged = false;
        n.last_durable_epoch = None;
        n.last_durable_area = None;
        n.last_durable_recovering = true;
        n.last_commit_seen = 0;
        n.retired_at_commit = None;
        n.r4_write_in_flight = None;
        n.damaged = false;
        if n.own_disk_faults {
            n.own_disk_faults = false;
            n.disk.set_faults(self.cfg.disk.clone());
            n.disk.set_room(None);
        }
        self.report.partitions_dropped += 1;
        self.note(|| format!("operator: dropped partition on node {node}"));
        Ok(())
    }

    /// Transitions a durably retired `node` into stateless retired mode,
    /// stopping its replica and store while answering lower-epoch peer frames
    /// via [`retired_notice`] (unless `silent` is `true`).
    pub fn retire_stateless(&mut self, node: u16, silent: bool) -> bool {
        let Some(&slot) = self.slot_of.get(&node) else {
            return false;
        };
        let area = match self.nodes[slot].replica.as_ref() {
            Some(r)
                if r.member_role() == MemberRole::Retired
                    && self.nodes[slot]
                        .last_durable_epoch
                        .is_some_and(|ep| ep >= r.epoch()) =>
            {
                GroupArea::decode(&r.area_bytes()).ok()
            }
            _ => None,
        };
        let Some(area) = area else {
            return false;
        };
        if area.role != MemberRole::Retired {
            return false;
        }
        self.take_down(slot);
        self.nodes[slot].restart_at = None;
        self.nodes[slot].slot_state = PartitionSlot::RetiredStateless { area, silent };
        self.note(|| {
            format!("operator: node {node} switched to stateless retired (silent={silent})")
        });
        true
    }

    /// Updates whether a stateless-retired `node` drops incoming frames instead
    /// of replying with [`retired_notice`].
    pub fn set_retired_silent(&mut self, node: u16, silent: bool) {
        if let Some(&slot) = self.slot_of.get(&node)
            && let PartitionSlot::RetiredStateless { silent: flag, .. } =
                &mut self.nodes[slot].slot_state
        {
            *flag = silent;
        }
    }

    /// Whether slot `i` may lose its superblock anchor during a chaotic
    /// reconfiguration run while leaving at least `quorum(n)` other active
    /// members durably anchored in the active epoch.
    ///
    /// Returns `false` for out-of-range slots, single-member groups, and
    /// two-member groups (where `quorum(2) == 2`, so at most one other member
    /// can remain anchored). Under the cross-epoch snapshot rule, a lagging
    /// healthy member that must install a snapshot taken before the active
    /// epoch's entry enters the epoch without an anchor and runs a recovery
    /// round; wiping another member's superblock at the same time would leave
    /// fewer than `quorum(n)` anchored members in the active epoch.
    pub fn can_lose_anchor(&self, i: usize) -> bool {
        if i >= self.n {
            return false;
        }
        let Some(rec) = self.active_record.as_ref() else {
            return true;
        };
        let target = self.nodes[i].node_id;
        if !rec.members.contains_node(target) {
            return true;
        }
        let n = rec.members.len();
        if n <= 1 {
            return false;
        }
        let need = zr_cluster::quorum(n);
        let anchored_others = rec
            .members
            .iter()
            .filter(|m| m.node != target)
            .filter(|m| {
                self.slot_of.get(&m.node).is_some_and(|&slot| {
                    let node = &self.nodes[slot];
                    matches!(node.slot_state, PartitionSlot::Running)
                        && node.stint == m.stint
                        && node.last_durable_epoch == Some(rec.epoch)
                        && !node.last_durable_recovering
                        && !node.sb_damaged
                        && node.last_durable_area.as_ref().is_none_or(|a| {
                            a.role == MemberRole::Member && a.record.epoch == rec.epoch
                        })
                        && node
                            .replica
                            .as_ref()
                            .is_none_or(|r| r.role() != Role::Recovering)
                })
            })
            .count();
        if anchored_others < need {
            return false;
        }
        for list in self.in_flight_proposed_lists() {
            if !list.contains_node(target) {
                continue;
            }
            if list.len() <= 1 {
                return false;
            }
            let have = list
                .iter()
                .filter(|m| m.node != target)
                .filter(|m| {
                    self.slot_of.get(&m.node).is_some_and(|&slot| {
                        let node = &self.nodes[slot];
                        if rec.members.contains_node(m.node) {
                            matches!(node.slot_state, PartitionSlot::Running)
                                && node.stint == m.stint
                                && node.last_durable_epoch == Some(rec.epoch)
                                && !node.last_durable_recovering
                                && !node.sb_damaged
                                && node.last_durable_area.as_ref().is_none_or(|a| {
                                    a.role == MemberRole::Member && a.record.epoch == rec.epoch
                                })
                                && node
                                    .replica
                                    .as_ref()
                                    .is_none_or(|r| r.role() != Role::Recovering)
                        } else {
                            matches!(node.slot_state, PartitionSlot::Running)
                                && node.stint == m.stint
                                && !node.damaged
                                && !node.sb_damaged
                        }
                    })
                })
                .count();
            if have < zr_cluster::quorum(list.len()) {
                return false;
            }
        }
        true
    }

    /// Whether a quorum of [`Self::active_record`] currently reports durable
    /// adoption of `epoch` or higher.
    pub fn quorum_at_epoch(&self, epoch: u32) -> bool {
        let Some(rec) = self.active_record.as_ref() else {
            return false;
        };
        if rec.epoch < epoch {
            return false;
        }
        let need = zr_cluster::quorum(rec.members.len());
        let have = rec
            .members
            .iter()
            .filter(|m| {
                self.slot_of.get(&m.node).is_some_and(|&slot| {
                    self.nodes[slot]
                        .last_durable_epoch
                        .is_some_and(|ep| ep >= epoch)
                        && self.nodes[slot]
                            .replica
                            .as_ref()
                            .is_some_and(|r| r.epoch() >= epoch && r.stint() == m.stint)
                })
            })
            .count();
        have >= need
    }

    /// Advances simulated time until a quorum of the active list holds at least
    /// `target_epoch`, returning `true` if reached within `within`.
    pub fn wait_epoch(&mut self, target_epoch: u32, within: Nanos) -> bool {
        let until = self.now + within;
        while self.now < until {
            if self.quorum_at_epoch(target_epoch) {
                return true;
            }
            self.advance(MS);
        }
        self.quorum_at_epoch(target_epoch)
    }

    /// Drives a single-step `change` through retries across failovers until a
    /// quorum of the new epoch has adopted it (or the change is already
    /// reflected as [`ChangeAccepted::Done`]), returning the resulting epoch.
    pub fn apply_change(
        &mut self,
        change: MemberChange,
        hold: Nanos,
        within: Nanos,
    ) -> Result<u32, String> {
        let start_epoch = self.active_record.as_ref().map_or(0, |r| r.epoch);
        let until = self.now + within;
        let mut last_err = String::new();
        let mut next_ask = self.now;
        while self.now < until {
            if let Some(rec) = self.active_record.as_ref()
                && rec.epoch > start_epoch
                && self.quorum_at_epoch(rec.epoch)
            {
                return Ok(rec.epoch);
            }
            if self.now >= next_ask {
                next_ask = self.now + 10 * MS;
                if let Some(leader) = self.primary_node() {
                    match self.propose_change(leader, change.clone(), hold) {
                        Ok(ChangeAccepted::Done) => {
                            return Ok(self.active_record.as_ref().map_or(0, |r| r.epoch));
                        }
                        Ok(ChangeAccepted::UnderWay) => {}
                        Err(e) => last_err = e.to_string(),
                    }
                }
            }
            self.advance(MS);
        }
        Err(format!(
            "change did not finish within {} ms (epoch {start_epoch}, last error: {last_err})",
            within / MS
        ))
    }
}

/// Runs a group through `plan`: its steps of load and faults, then it
/// settles; then every machine crashes at once and it settles again, with
/// the same log. Checks every rule.
pub fn run_cluster(
    cfg: ClusterConfig,
    plan: &ClusterPlan,
) -> Result<ClusterReport, Box<ClusterFailure>> {
    run_group(ClusterWorld::new(cfg), plan)
}

/// Runs a group that serves the reference ledger through `plan`, as
/// [`run_cluster`] runs one, and checks the engine's rules across every
/// failover as well as the group's: once the group has settled, every
/// request still open is answered ([`ClusterWorld::answer_all`]), and the
/// standbys, engines and snapshots that come back after every machine
/// crashed at once hold what the settled log gives.
pub fn run_served(
    cfg: ClusterConfig,
    plan: &ClusterPlan,
) -> Result<ClusterReport, Box<ClusterFailure>> {
    run_group(ClusterWorld::served(cfg), plan)
}

/// Runs a served group with attached views and sinks through `plan`, using the
/// same damage injection, operator loss waiver, and final crash durability
/// checks as [`run_served`].
pub fn run_served_with_followers(
    cfg: ClusterConfig,
    plan: &ClusterPlan,
    followers: crate::follow::Followers<zr_testkit::Ledger>,
) -> Result<ClusterReport, Box<ClusterFailure>> {
    let mut world = ClusterWorld::served(cfg);
    world.attach_followers(followers);
    run_group(world, plan)
}

/// Returns the anchored voting member slots when a `MemoryAcks::On` group is
/// legally halted waiting for operator `accept_loss`: every active voting
/// member is either unanchored (`Role::Recovering`) or anchored in
/// `Role::ViewChange`, every anchored `ViewChange` member has recorded at least
/// one kept-memory view-change wait (`memory_view_change_waits > 0`), at least
/// `q` anchored members are whole (`Replica::clean()`) and at least
/// `restart_quorum` are anchored, and automatic waiver is forbidden because
/// either an unanchored member exists while `kept_all < k` or a `!whole`
/// member strictly leads every whole log in `(log_view, head)` while
/// `kept_whole < k`. Returns `None` in every other state so real liveness bugs
/// are never masked.
fn operator_loss_waiver_slots(world: &ClusterWorld) -> Option<Vec<usize>> {
    if !world.cfg.memory_acks.is_on() {
        return None;
    }
    let slots = world.active_slots();
    let n = slots.len();
    if n < 2 {
        return None;
    }
    let q = zr_cluster::quorum(n);
    let mut unanchored = 0usize;
    let mut anchored_vc = Vec::new();
    let mut whole_count = 0usize;
    let mut kept_all = 0usize;
    let mut kept_whole = 0usize;
    let mut waited_for_kept = 0usize;
    let mut max_whole: Option<(u64, u64)> = None;
    let mut faulty_heads: Vec<(u64, u64)> = Vec::new();
    let mut q_min: Option<usize> = None;
    let mut restart_quorum = q;
    for s in slots {
        let r = world.replica(s)?;
        if r.member_role() != MemberRole::Member {
            return None;
        }
        restart_quorum = r.config().restart_quorum.unwrap_or(q).clamp(q, n);
        if !r.is_anchored() && r.role() == Role::Recovering {
            unanchored += 1;
        } else if r.is_anchored() && r.role() == Role::ViewChange {
            anchored_vc.push(s);
            if r.counters().memory_view_change_waits > 0 {
                waited_for_kept += 1;
            }
            if !r.lost_memory() {
                kept_all += 1;
            }
            if r.q_rec() > 0 {
                let qr = usize::from(r.q_rec());
                q_min = Some(q_min.map_or(qr, |cur| cur.min(qr)));
            }
            let pos = (r.log_view(), r.head().0);
            let is_whole = !r
                .batches()
                .any(|b| b.hash.is_none() || (b.first.0 > r.commit().0 && !b.intact));
            if is_whole {
                whole_count += 1;
                if !r.lost_memory() {
                    kept_whole += 1;
                }
                max_whole = Some(max_whole.map_or(pos, |cur| cur.max(pos)));
            } else {
                faulty_heads.push(pos);
            }
        } else {
            return None;
        }
    }
    let q_min = q_min?;
    let k = n.saturating_sub(q_min).saturating_add(1).max(1);
    let blocked_by_unanchored = unanchored > 0 && kept_all < k;
    let blocked_by_faulty =
        kept_whole < k && max_whole.is_some_and(|mw| faulty_heads.iter().any(|&fh| fh > mw));
    ((blocked_by_unanchored || blocked_by_faulty)
        && waited_for_kept == anchored_vc.len()
        && whole_count >= q
        && anchored_vc.len() >= restart_quorum)
        .then_some(anchored_vc)
}

fn plan_has_disk_loss_or_corruption(plan: &ClusterPlan) -> bool {
    let active = |(num, den): (u64, u64)| num > 0 && den > 0;
    let damaged_disk_loss = plan.damaged_disk.as_ref().is_some_and(|f| {
        active(f.rot)
            || active(f.lost_write)
            || active(f.misdirected_write)
            || active(f.crash_lose_dir)
    });
    plan.damaged != Some(0)
        && (active(plan.corrupt)
            || active(plan.damage_superblock)
            || active(plan.lose_disk)
            || active(plan.damage_snapshot)
            || damaged_disk_loss)
}

fn run_group(
    mut world: ClusterWorld,
    plan: &ClusterPlan,
) -> Result<ClusterReport, Box<ClusterFailure>> {
    let f = world.faults();
    let damaged = match plan.damaged {
        Some(k) => k,
        None if world.rng.chance(3, 4) => f,
        None => world.rng.below(f as u64 + 1) as usize,
    };
    let marked = world.mark_damaged(damaged);
    if let Some(faults) = &plan.damaged_disk {
        for i in marked {
            world.nodes[i].own_disk_faults = true;
            world.nodes[i].disk.set_faults(faults.clone());
        }
    }
    let mut partition_until = None;
    world.damage_chunks = plan.corrupt_chunk;
    for _ in 0..plan.steps {
        world.chaos_step(plan, &mut partition_until);
    }
    if plan.reconfigure.0 > 0 {
        world.drive_operator_to_settle(plan, plan.settle_within);
    }
    let mut settled = world.settle(plan.settle_within);
    if matches!(&settled, Err(v) if v.rule == ClusterRule::Liveness)
        && plan_has_disk_loss_or_corruption(plan)
        && let Some(anchored) = operator_loss_waiver_slots(&world)
    {
        // Under `MemoryAcks::On`, when disk corruption leaves a voting member
        // unanchored (`Role::Recovering`) or leaves a faulty (`!whole`) member
        // ahead of every whole log while fewer than `k` whole members kept
        // memory, automatic waiver is forbidden (`OneDecider` / `MemoryKept`);
        // an operator must authorize `accept_loss` on the surviving anchored
        // quorum.
        world.operator_loss_waivers += 1;
        let waivers = world.operator_loss_waivers;
        world.note(|| {
            format!("operator loss waiver authorized on slots {anchored:?} (total={waivers})")
        });
        for s in anchored {
            let _ = world.accept_loss(s);
        }
        settled = world.settle(plan.settle_within);
    }
    if settled.is_ok() && world.served.is_some() {
        world.answer_all();
        settled = world.settle(plan.settle_within);
    }
    let settled = match settled {
        Ok(log) => log,
        Err(v) => {
            world.history.violations.push(v);
            return world.finish();
        }
    };
    let mem_on = world.cfg.memory_acks.is_on();
    if mem_on && world.cfg.on_loss == OnLoss::Automatic {
        let step = world.cfg.incarnation_auto_window_ms.saturating_add(1_000);
        world.advance_wall_ms(step);
    }
    world.crash_all();
    if plan.reconfigure.0 > 0 && world.has_lost_change_placed_member() {
        world.drive_operator_to_settle(plan, plan.settle_within);
        if world.served.is_some() {
            world.answer_all();
        }
    }
    if mem_on && world.cfg.on_loss == OnLoss::Operator {
        // Under operator-only waiver, wait four election timeouts out of normal
        // status and authorize restart on all active members if any exposed
        // member lost memory in the simultaneous crash.
        let any_lost = world
            .active_slots()
            .into_iter()
            .any(|s| world.replica(s).is_some_and(Replica::lost_memory));
        if any_lost {
            let max_et = world
                .active_slots()
                .into_iter()
                .filter_map(|s| world.replica(s).map(|r| r.config().election_timeout))
                .max()
                .unwrap_or(100 * MS);
            let wait_ms = (max_et.saturating_mul(4) / MS).saturating_add(100);
            for _ in 0..wait_ms {
                world.advance(MS);
            }
            for s in world.active_slots() {
                let _ = world.accept_loss(s);
            }
        }
    }
    match world.settle(plan.settle_within) {
        Ok(after) if after == settled => {}
        Ok(after) if (mem_on || plan.reconfigure.0 > 0) && after.starts_with(&settled) => {
            // An all-node crash while exposed may append a single incarnation
            // entry, and replacing a change-placed node that lost both
            // superblock copies on crash may append a Group entry; verify every
            // appended batch matches an allowed mark.
            if let Ok(full) = world.audit() {
                let all_allowed = full.get(settled.len()..).is_some_and(|tail| {
                    tail.iter().all(|b| {
                        (mem_on && b.mark == BatchMark::Incarnation)
                            || (plan.reconfigure.0 > 0 && b.mark == BatchMark::Group)
                    })
                });
                if !all_allowed {
                    world.history.broke(
                        ClusterRule::Durability,
                        format!(
                            "after every machine crashed, unexpected batch(es) appeared after settled prefix (before {}, after {})",
                            settled.len(),
                            after.len()
                        ),
                    );
                }
            }
        }
        Ok(after) => world.history.broke(
            ClusterRule::Durability,
            format!(
                "after every machine crashed, the log ends at {:?} in {} batches, and it ended at {:?} in {} before",
                after.last(),
                after.len(),
                settled.last(),
                settled.len()
            ),
        ),
        Err(v) => {
            world.history.violations.push(v);
            return world.finish();
        }
    }
    world.check()
}
