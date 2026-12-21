//! How a replica is set up.

use zr_core::Nanos;
use zr_core::record::GROUP_RECORD_MAX;
use zr_wal::batch::BATCH_HEADER;

use crate::members::{Member, Members, NO_NODE};

/// The least `max_batch_bytes` may be: a batch that holds the longest group
/// record with its frame of four bytes, after the batch's header. Below it a
/// change of the group's members could not be written, and the engine of a
/// member that becomes the primary refuses the log.
const GROUP_BATCH: usize = BATCH_HEADER + GROUP_RECORD_MAX + 4;

/// The most replicas a group may have. Replica numbers are `u16` on the
/// wire (the leader hint of a refusal is one), and a group much larger than
/// this gains nothing: every write waits for a majority.
pub const MAX_REPLICAS: u16 = 15;

/// Default maximum unsynced bytes a replica may acknowledge from replicated
/// memory past its durable held point (8 MiB).
pub const DEFAULT_MAX_UNSYNCED_BYTES: u64 = 8 << 20;

/// Default maximum age in nanoseconds of the oldest unsynced batch before a
/// replica caps memory acknowledgements at its durable held point (10 ms).
pub const DEFAULT_MAX_UNSYNCED_AGE: Nanos = 10_000_000;

/// Default quiet period in nanoseconds without sending a memory acknowledgement
/// (with every acknowledged memory head durable and memory not lost) before a
/// replica clears the superblock exposure bit (60 s).
pub const DEFAULT_MEMORY_CLEAN_AFTER: Nanos = 60_000_000_000;

/// Default minimum wall-clock interval in milliseconds between two automatic
/// incarnation changes on the same partition (1 hour).
pub const DEFAULT_INCARNATION_AUTO_WINDOW_MS: u64 = 3_600_000;

/// Default maximum time in nanoseconds between a cryptographic erasure record
/// becoming durably committed and the scope key being destroyed even if an
/// offline member has not yet advanced its replay low-water mark (24 hours).
pub const DEFAULT_ERASE_DEADLINE: Nanos = 24 * 60 * 60 * 1_000_000_000;

/// Minimum ratio of [`Config::election_timeout`] to [`Config::heartbeat`].
///
/// Setting `election_timeout` below `2 * heartbeat` would allow a single
/// delayed heartbeat to trigger an election; production deployments should
/// ordinarily leave further headroom (for example `5 * heartbeat` to
/// `10 * heartbeat`).
pub const MIN_ELECTION_HEARTBEAT_RATIO: u64 = 2;

/// How a view-change collector acts when `f + 1` clean `DoViewChange` messages
/// arrive for its view but fewer than `k` come from replicas that kept memory.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum OnLoss {
    /// Start a new incarnation automatically once all `n` voting members are
    /// present, anchored, allow it, and the automatic window has elapsed since
    /// the latest recorded incarnation decision time among those `n` senders.
    #[default]
    Automatic,
    /// Wait until at least `restart_quorum` voting members carry the volatile
    /// operator `accept_loss` flag in one view.
    Operator,
}

/// Which voting members must hold a batch in memory before the volatile memory
/// commit point covers it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum MemoryQuorum {
    /// Every voting member of the active epoch (`Q = n`). The default.
    #[default]
    All,
    /// A strict majority of voting members (`Q = n / 2 + 1`).
    Majority,
}

impl MemoryQuorum {
    /// Returns the required voting-member count `Q` for a group of `n` voting
    /// members.
    pub const fn count(self, n: usize) -> usize {
        match self {
            MemoryQuorum::All => n,
            MemoryQuorum::Majority => n / 2 + 1,
        }
    }
}

/// Settings for opt-in replicated-memory acknowledgements on a replica.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum MemoryAcks {
    /// Disabled (the default). The memory commit point always equals the
    /// durable commit point, no early memory acknowledgements are requested or
    /// sent, and outgoing peer messages carry version-1-compatible values.
    #[default]
    Off,
    /// Enabled with the chosen voting-member quorum and unsynced backlog
    /// bounds.
    On {
        /// Voting-member quorum `Q` required in memory.
        quorum: MemoryQuorum,
        /// Maximum encoded bytes past the durable held point a replica reports
        /// in memory, and maximum memory-vs-durable backlog bytes on a primary.
        max_unsynced_bytes: u64,
        /// Maximum age in nanoseconds of the oldest unsynced batch before a
        /// replica caps its reported memory head at its durable held point and
        /// a primary refuses further appends ahead of durable commit.
        max_unsynced_age: Nanos,
    },
}

impl MemoryAcks {
    /// Returns [`MemoryAcks::On`] with `quorum` and the default byte and age
    /// bounds ([`DEFAULT_MAX_UNSYNCED_BYTES`] and [`DEFAULT_MAX_UNSYNCED_AGE`]).
    pub const fn with_defaults(quorum: MemoryQuorum) -> MemoryAcks {
        MemoryAcks::On {
            quorum,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: DEFAULT_MAX_UNSYNCED_AGE,
        }
    }

    /// Returns whether replicated-memory acknowledgements are configured on.
    pub const fn is_on(self) -> bool {
        matches!(self, MemoryAcks::On { .. })
    }

    /// Returns the configured [`MemoryQuorum`] when enabled, or `None` when
    /// [`MemoryAcks::Off`].
    pub const fn quorum(self) -> Option<MemoryQuorum> {
        match self {
            MemoryAcks::Off => None,
            MemoryAcks::On { quorum, .. } => Some(quorum),
        }
    }
}

/// How the primary makes sure it still leads before it answers a read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QueryMode {
    /// The primary sends a round of heartbeats after the read arrives and
    /// answers once `quorum - 1` backups have answered it (D318). Safe however the
    /// clocks drift, at the cost of a round trip per read.
    #[default]
    Quorum,
    /// The primary answers from what it holds while `quorum - 1` backups' leases last:
    /// each backup promises, in every `PrepareOk`, to take no part in a
    /// view change for `lease_duration`, and the primary counts on that
    /// only until the time it sent the heartbeat round the backup answered,
    /// plus `lease_duration`, minus `max_clock_drift`. Without a lease, a
    /// read waits for a round as under `Quorum`.
    ///
    /// Safe only while, over any `lease_duration` of a backup's clock, the
    /// primary's clock runs at least `lease_duration - max_clock_drift`:
    /// at the defaults, while no clock runs more than about 5% fast or slow.
    /// The time a replica is given must not be earlier than the moment the
    /// messages it is given arrived, and the margin also covers the time
    /// from reading the clock to answering a read.
    ///
    /// A replica that starts takes no part in a view change for
    /// `lease_duration`, as it cannot know what it promised before it
    /// stopped; a backup whose primary leaves the view is freed of what it
    /// promised since. A group leaves this mode by stopping every replica,
    /// or by keeping each one down for `lease_duration` before it starts
    /// under `Quorum`, where a start promises nothing.
    Lease,
}

/// How one replica of a group is set up. Every replica of a group must be
/// given the same values, apart from `replica` and `seed`.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Config {
    /// The cluster the group belongs to. Never 0: a superblock that says 0
    /// was never written.
    pub cluster_id: u64,
    /// The partition whose log the group keeps.
    pub partition: u32,
    /// This replica's node number (`0..=65_534`). When [`Self::members`] is
    /// `None`, it must be below [`Self::replicas`].
    pub replica: u16,
    /// Shorthand formation group size: odd, `1..=MAX_REPLICAS`, representing
    /// nodes `0..replicas` with stint `0`. Ignored when [`Self::members`] is
    /// set or when the superblock carries a group area.
    pub replicas: u16,
    /// Optional explicit formation member list (used when the superblock holds
    /// no group area, or as a recovery hint when no copy is whole). `None`
    /// uses the shorthand `0..replicas` with stint `0`.
    pub members: Option<Vec<Member>>,
    /// Seeds the generator that spreads this replica's timeouts and makes
    /// its recovery nonces. Give each replica its own.
    pub seed: u64,
    /// How often the primary sends its commit point to the backups, when it
    /// has nothing else to send them.
    pub heartbeat: Nanos,
    /// How long a backup waits to hear from its primary before it starts a
    /// view change, and how long a view change may take before the next is
    /// started. Each wait is drawn between this and twice this. Must be at
    /// least [`MIN_ELECTION_HEARTBEAT_RATIO`] times [`Self::heartbeat`].
    pub election_timeout: Nanos,
    /// Optional upper bound on how long a primary drains commands while waiting
    /// for a leadership transfer target to catch up before aborting the
    /// transfer and resuming normal writes. `None` uses twice
    /// [`Self::election_timeout`]; `Some(0)` is refused by [`Config::check`].
    pub transfer_timeout: Option<Nanos>,
    /// How long a request to a peer (for headers, a batch or a recovery) is
    /// waited on before it is sent again, to another peer when there is one.
    pub request_timeout: Nanos,
    /// How often one batch of the log is read back to look for damage.
    /// Zero turns reading back off.
    pub scrub_interval: Nanos,
    /// The most batches the primary has sent and not yet seen committed.
    pub pipeline: usize,
    /// The most batches the log may hold. The log is released behind the
    /// snapshots of the replica's standby, so a group that keeps snapshots
    /// stays below it; while the log is full, the primary refuses appends
    /// (D320). A runtime refuses a group whose log cannot hold twice its
    /// `snapshot_every` (D487).
    pub max_batches: usize,
    /// The most batches a replica keeps in its log for a peer that is
    /// catching up from it, after the lowest position that peer still
    /// needs: see [`Config::catch_up_room_in_force`]. `None` derives it from
    /// `max_batches` and `pipeline`. At most `max_batches` less `pipeline`,
    /// so that the log has room for a pipeline of batches beside what it
    /// keeps.
    pub catch_up_room: Option<usize>,
    /// The most bytes of batches a replica keeps in its log for a peer that
    /// is catching up from it, after the lowest position that peer still
    /// needs. A batch found without its header counts as `max_batch_bytes`.
    pub catch_up_bytes: u64,
    /// The largest batch, header included, that a replica accepts. At least
    /// 6,100 bytes, so that a batch holds the longest group record.
    pub max_batch_bytes: usize,
    /// The most headers in one message.
    pub headers_per_message: usize,
    /// The most batches a replica asks its peers for at once.
    pub fetch_window: usize,
    /// The most reads waiting for their barrier at the primary.
    pub reads_waiting: usize,
    /// How many batches are committed between two writes of the commit
    /// point to the superblock.
    pub commit_every: u64,
    /// The most batches released in one step: one superblock write, then
    /// the removal of their files.
    pub release_step: usize,
    /// How long the log must hold at most a quarter of the batches its room
    /// has space for, at every tick, before it hands the room it no longer
    /// needs back to the allocator, at the first tick after that when every
    /// batch is committed, no read waits and no write or release is under
    /// way. It keeps room for twice its length, up to a power of two, and
    /// never less than a release step or a pipeline of batches. The
    /// allocator returns the room to the system only when it is a mapping
    /// of its own; room in a larger heap stays resident, for the process's
    /// later allocations. Zero turns trimming off.
    pub trim_after: Nanos,
    /// The most bytes of a snapshot in one message. It must leave room for
    /// the rest of the message within the largest message the links carry.
    pub snapshot_chunk: usize,
    /// The most chunks of a snapshot asked for at once: what the sender
    /// reads and sends for one request, and what the receiver holds ahead
    /// of what it has written.
    pub snapshot_window: usize,
    /// How the primary makes sure it still leads before it answers a read.
    pub query_mode: QueryMode,
    /// How long a backup promises, under [`QueryMode::Lease`], to take no
    /// part in a view change after it answers its primary.
    pub lease_duration: Nanos,
    /// How much of `lease_duration` the primary gives up to the drift of
    /// the clocks and to the time a turn takes, under [`QueryMode::Lease`].
    pub max_clock_drift: Nanos,
    /// Whether this partition replicates external blobs. While blob
    /// membership coordination is absent, the primary refuses every membership
    /// change on a group with this flag set.
    pub replicates_blobs: bool,
    /// Opt-in replicated-memory acknowledgement mode. Defaults to
    /// [`MemoryAcks::Off`].
    pub memory_acks: MemoryAcks,
    /// Quiet period in nanoseconds after the last memory acknowledgement (once
    /// every acknowledged memory head is durably held and memory is not lost)
    /// before clearing the superblock `exposed` bit and `q_rec`. Defaults to
    /// [`DEFAULT_MEMORY_CLEAN_AFTER`] (60 s).
    pub memory_clean_after: Nanos,
    /// Whether this replica allows the collector to waive `k` automatically
    /// when every voting member of the epoch is present and anchored. Defaults
    /// to [`OnLoss::Automatic`].
    pub on_loss: OnLoss,
    /// Minimum wall-clock time in milliseconds after the latest prior
    /// incarnation's decision time before a collector may waive `k`
    /// automatically. Defaults to [`DEFAULT_INCARNATION_AUTO_WINDOW_MS`] (1 h).
    pub incarnation_auto_window_ms: u64,
    /// Optional explicit quorum of voting members carrying the operator's
    /// `accept_loss` flag required to waive `k` in one view. `None` uses a
    /// strict majority (`f + 1`). When `Some(rq)`, [`Config::check`] refuses
    /// values below `f + 1` or above `n`.
    pub restart_quorum: Option<usize>,
    /// Optional standby log-pin budget in bytes checked against
    /// `max_unsynced_bytes` when [`Self::memory_acks`] is [`MemoryAcks::On`].
    /// When `Some(pin)`, [`Config::check`] refuses `pin <= max_unsynced_bytes`.
    pub pin_bytes: Option<u64>,
    /// Whether the partition's engine runs with relaxed durability (releasing
    /// answers at execution before the log commits). Combining this with
    /// [`MemoryAcks::On`] is refused by [`Config::check`].
    pub relaxed_durability: bool,
    /// Maximum time in nanoseconds after a cryptographic erasure record becomes
    /// durably committed before its scope key is destroyed regardless of absent
    /// members' replay low-water marks. Defaults to [`DEFAULT_ERASE_DEADLINE`]
    /// (24 hours). Must be non-zero.
    pub erase_deadline: Nanos,
}

impl Config {
    /// A configuration with the usual timings and bounds.
    pub fn new(cluster_id: u64, partition: u32, replica: u16, replicas: u16, seed: u64) -> Config {
        Config {
            cluster_id,
            partition,
            replica,
            replicas,
            members: None,
            seed,
            heartbeat: 50_000_000,
            election_timeout: 500_000_000,
            transfer_timeout: None,
            request_timeout: 100_000_000,
            scrub_interval: 10_000_000,
            pipeline: 64,
            max_batches: 1 << 20,
            catch_up_room: None,
            catch_up_bytes: 16 << 30,
            max_batch_bytes: 1 << 20,
            headers_per_message: 64,
            fetch_window: 8,
            reads_waiting: 1024,
            commit_every: 16,
            release_step: 4096,
            trim_after: 60_000_000_000,
            snapshot_chunk: 1 << 20,
            snapshot_window: 4,
            query_mode: QueryMode::Quorum,
            lease_duration: 100_000_000,
            max_clock_drift: 10_000_000,
            replicates_blobs: false,
            memory_acks: MemoryAcks::Off,
            memory_clean_after: DEFAULT_MEMORY_CLEAN_AFTER,
            on_loss: OnLoss::Automatic,
            incarnation_auto_window_ms: DEFAULT_INCARNATION_AUTO_WINDOW_MS,
            restart_quorum: None,
            pin_bytes: None,
            relaxed_durability: false,
            erase_deadline: DEFAULT_ERASE_DEADLINE,
        }
    }

    /// The most batches a replica keeps in its log for a peer that is
    /// catching up from it: `catch_up_room` if it is set, otherwise three
    /// quarters of `max_batches` less `pipeline`. A room that cannot hold
    /// four fetch windows is 0, and keeps nothing for a peer that asks for
    /// headers and batches: one that fetches a window at a time would find
    /// what it asks for released before it could use it, and the log is
    /// better released at once. A peer that asks for a snapshot still has
    /// the log kept for it, what it asks for next included, for an election
    /// timeout after it last asked, while the log has room for a pipeline
    /// beside what it holds.
    pub fn catch_up_room_in_force(&self) -> usize {
        let room = match self.catch_up_room {
            Some(n) => n,
            None => (self.max_batches - self.max_batches / 4).saturating_sub(self.pipeline),
        };
        if room < self.fetch_window.saturating_mul(4) {
            0
        } else {
            room
        }
    }

    /// Effective timeout for an in-flight leadership transfer drain:
    /// [`Self::transfer_timeout`] if explicitly set, otherwise twice
    /// [`Self::election_timeout`].
    pub fn transfer_timeout_in_force(&self) -> Nanos {
        self.transfer_timeout
            .unwrap_or_else(|| self.election_timeout.saturating_mul(2))
    }

    /// Checked upper bound on outstanding disk operations before appends, reads,
    /// and repairs wait (`2 * pipeline + 4 * fetch_window + 64`, D320).
    #[doc(hidden)]
    pub const fn checked_max_disk_ops(&self) -> Option<usize> {
        let Some(pipe) = self.pipeline.checked_mul(2) else {
            return None;
        };
        let Some(fetch) = self.fetch_window.checked_mul(4) else {
            return None;
        };
        let Some(sum) = pipe.checked_add(fetch) else {
            return None;
        };
        sum.checked_add(64)
    }

    /// Upper bound on outstanding disk operations before appends, reads, and
    /// repairs wait (`2 * pipeline + 4 * fetch_window + 64`, D320).
    #[doc(hidden)]
    pub const fn max_disk_ops(&self) -> usize {
        self.pipeline
            .saturating_mul(2)
            .saturating_add(self.fetch_window.saturating_mul(4))
            .saturating_add(64)
    }

    /// Checks configuration fields that do not depend on a formation member
    /// list (used when membership comes from a durable superblock record).
    pub fn check_common(&self) -> Result<(), &'static str> {
        if self.cluster_id == 0 {
            return Err("the cluster id is 0");
        }
        if self.replica == NO_NODE {
            return Err("the replica uses the reserved node number 65535");
        }
        if self.heartbeat == 0
            || self.election_timeout == 0
            || self.transfer_timeout == Some(0)
            || self.request_timeout == 0
            || self.memory_clean_after == 0
            || self.incarnation_auto_window_ms == 0
            || self.erase_deadline == 0
        {
            return Err("a timeout is zero");
        }
        if self.election_timeout < self.heartbeat.saturating_mul(MIN_ELECTION_HEARTBEAT_RATIO) {
            return Err("the election timeout must be at least twice the heartbeat");
        }
        if self.pipeline == 0
            || self.max_batches == 0
            || self.headers_per_message == 0
            || self.fetch_window == 0
            || self.reads_waiting == 0
            || self.commit_every == 0
            || self.release_step == 0
            || self.snapshot_chunk == 0
            || self.snapshot_window == 0
            || self.catch_up_bytes == 0
            || self.restart_quorum == Some(0)
        {
            return Err("a bound is zero");
        }
        if self.checked_max_disk_ops().is_none() {
            return Err("the disk operation bound overflows");
        }
        if self
            .catch_up_room
            .is_some_and(|n| n > self.max_batches.saturating_sub(self.pipeline))
        {
            return Err("the room kept for a peer leaves no room for a pipeline of batches");
        }
        if self.max_batch_bytes < GROUP_BATCH {
            return Err(
                "the largest batch cannot hold the longest group record: it must be 6,100 bytes \
                 or more",
            );
        }
        if self.max_clock_drift >= self.lease_duration {
            return Err("the drift allowed for takes the whole lease");
        }
        if self.query_mode == QueryMode::Lease
            && self.heartbeat.saturating_add(self.max_clock_drift) >= self.lease_duration
        {
            // The lease is renewed by the backups' answers to heartbeats.
            return Err("the lease runs out between two heartbeats");
        }
        if let MemoryAcks::On {
            max_unsynced_bytes,
            max_unsynced_age,
            ..
        } = self.memory_acks
        {
            if self.relaxed_durability {
                return Err("memory acknowledgements cannot be enabled with relaxed durability");
            }
            if max_unsynced_bytes == 0 || max_unsynced_age == 0 {
                return Err("a memory acknowledgement bound is zero");
            }
            if self.pin_bytes.is_some_and(|pin| pin <= max_unsynced_bytes) {
                return Err("pin_bytes must be above max_unsynced_bytes");
            }
        }
        Ok(())
    }

    /// Resolves and validates the formation member list from [`Self::members`]
    /// or the [`Self::replicas`] shorthand.
    pub(crate) fn formation_members(&self) -> Result<Members, &'static str> {
        match &self.members {
            Some(list) => {
                let members = Members::from_vec(list.clone())?;
                if members.len().is_multiple_of(2) {
                    return Err("the number of replicas is not odd");
                }
                if !members.contains_node(self.replica) {
                    return Err("this node is not in the formation member list");
                }
                Ok(members)
            }
            None => {
                if self.replicas == 0 || self.replicas.is_multiple_of(2) {
                    return Err("the number of replicas is not odd");
                }
                if self.replicas > MAX_REPLICAS {
                    return Err("too many replicas");
                }
                if self.replica >= self.replicas {
                    return Err("the replica number is not below the number of replicas");
                }
                Members::formation(self.replicas)
            }
        }
    }

    /// Says what is wrong with the configuration, if anything.
    pub fn check(&self) -> Result<(), &'static str> {
        self.check_common()?;
        let members = self.formation_members()?;
        if self.memory_acks.is_on() && members.len() < 2 {
            return Err("memory acknowledgements require at least two voting members");
        }
        if let Some(rq) = self.restart_quorum
            && (rq < members.quorum() || rq > members.len())
        {
            return Err("restart_quorum must be between a majority and the group size");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_has_an_odd_number_of_replicas_and_this_one_is_among_them() {
        assert!(Config::new(1, 0, 0, 3, 0).check().is_ok());
        assert!(Config::new(1, 0, 4, 5, 0).check().is_ok());
        assert!(Config::new(1, 0, 0, 1, 0).check().is_ok());
        assert!(Config::new(1, 0, 0, 4, 0).check().is_err());
        assert!(Config::new(1, 0, 3, 3, 0).check().is_err());
        assert!(Config::new(1, 0, 0, 17, 0).check().is_err());
        assert!(Config::new(0, 0, 0, 3, 0).check().is_err());
        assert_eq!(crate::quorum(5), 3);
        assert_eq!(crate::quorum(4), 3);
        assert_eq!(crate::quorum(2), 2);
        let mut custom = Config::new(1, 0, 20, 1, 0);
        custom.members = Some(vec![
            Member::formation(10),
            Member::formation(20),
            Member::formation(30),
        ]);
        assert!(custom.check().is_ok());
        custom.replica = 40;
        assert!(custom.check().is_err());
        custom.replica = 20;
        custom.members = Some(vec![Member::formation(10), Member::formation(20)]);
        assert!(custom.check().is_err());
    }

    #[test]
    fn a_lease_outlasts_the_drift_allowed_for_and_the_time_between_heartbeats() {
        let mut c = Config::new(1, 0, 0, 3, 0);
        assert_eq!(c.query_mode, QueryMode::Quorum);
        c.query_mode = QueryMode::Lease;
        assert!(c.check().is_ok());
        c.max_clock_drift = c.lease_duration;
        assert!(c.check().is_err());
        c.max_clock_drift = 10_000_000;
        c.heartbeat = c.lease_duration - c.max_clock_drift;
        assert!(c.check().is_err());
        // Under the round of heartbeats, the lease is never used.
        c.query_mode = QueryMode::Quorum;
        assert!(c.check().is_ok());
    }

    #[test]
    fn the_largest_batch_holds_the_longest_group_record() {
        assert_eq!(GROUP_BATCH, 6_100);
        let mut c = Config::new(1, 0, 0, 3, 0);
        c.max_batch_bytes = GROUP_BATCH - 1;
        let why = c.check().expect_err("a batch of 6,099 bytes is refused");
        assert!(
            why.contains("longest group record") && why.contains("6,100"),
            "{why}"
        );
        c.max_batch_bytes = GROUP_BATCH;
        assert_eq!(c.check(), Ok(()));
    }

    #[test]
    fn election_timeout_enforces_lower_bound_against_heartbeat_and_transfer_timeout() {
        let mut c = Config::new(1, 0, 0, 3, 0);
        c.heartbeat = 50_000_000;
        c.election_timeout = c.heartbeat * MIN_ELECTION_HEARTBEAT_RATIO - 1;
        assert!(c.check().is_err());

        c.election_timeout = c.heartbeat * MIN_ELECTION_HEARTBEAT_RATIO;
        assert_eq!(c.check(), Ok(()));
        assert_eq!(c.transfer_timeout_in_force(), 2 * c.election_timeout);

        c.transfer_timeout = Some(0);
        assert!(c.check().is_err());

        c.transfer_timeout = Some(250_000_000);
        assert_eq!(c.check(), Ok(()));
        assert_eq!(c.transfer_timeout_in_force(), 250_000_000);
    }
}
