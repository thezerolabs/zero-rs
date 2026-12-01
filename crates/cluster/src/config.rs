//! How a replica is set up.

use zr_core::Nanos;

/// The most replicas a group may have. Replica numbers are `u16` on the
/// wire (the leader hint of a refusal is one), and a group much larger than
/// this gains nothing: every write waits for a majority.
pub const MAX_REPLICAS: u16 = 15;

/// How one replica of a group is set up. Every replica of a group must be
/// given the same values, apart from `replica` and `seed`.
#[derive(Clone, Debug)]
pub struct Config {
    /// The cluster the group belongs to. Never 0: a superblock that says 0
    /// was never written.
    pub cluster_id: u64,
    /// The partition whose log the group keeps.
    pub partition: u32,
    /// This replica's number, below `replicas`.
    pub replica: u16,
    /// How many replicas the group has: 2f + 1 for some f, at most
    /// [`MAX_REPLICAS`].
    pub replicas: u16,
    /// Seeds the generator that spreads this replica's timeouts and makes
    /// its recovery nonces. Give each replica its own.
    pub seed: u64,
    /// How often the primary sends its commit point to the backups, when it
    /// has nothing else to send them.
    pub heartbeat: Nanos,
    /// How long a backup waits to hear from its primary before it starts a
    /// view change, and how long a view change may take before the next is
    /// started. Each wait is drawn between this and twice this.
    pub election_timeout: Nanos,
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
    /// (DX0519).
    pub max_batches: usize,
    /// The largest batch, header included, that a replica accepts.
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
    /// The most bytes of a snapshot in one message. It must leave room for
    /// the rest of the message within the largest message the links carry.
    pub snapshot_chunk: usize,
    /// The most chunks of a snapshot asked for at once: what the sender
    /// reads and sends for one request, and what the receiver holds ahead
    /// of what it has written.
    pub snapshot_window: usize,
}

impl Config {
    /// A configuration with the usual timings and bounds.
    pub fn new(cluster_id: u64, partition: u32, replica: u16, replicas: u16, seed: u64) -> Config {
        Config {
            cluster_id,
            partition,
            replica,
            replicas,
            seed,
            heartbeat: 50_000_000,
            election_timeout: 500_000_000,
            request_timeout: 100_000_000,
            scrub_interval: 10_000_000,
            pipeline: 64,
            max_batches: 1 << 20,
            max_batch_bytes: 1 << 20,
            headers_per_message: 64,
            fetch_window: 8,
            reads_waiting: 1024,
            commit_every: 16,
            release_step: 4096,
            snapshot_chunk: 1 << 20,
            snapshot_window: 4,
        }
    }

    /// How many replicas may fail: f, for 2f + 1 replicas.
    pub fn faults(&self) -> usize {
        (self.replicas as usize - 1) / 2
    }

    /// Says what is wrong with the configuration, if anything.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.cluster_id == 0 {
            return Err("the cluster id is 0");
        }
        if self.replicas == 0 || self.replicas.is_multiple_of(2) {
            return Err("the number of replicas is not odd");
        }
        if self.replicas > MAX_REPLICAS {
            return Err("too many replicas");
        }
        if self.replica >= self.replicas {
            return Err("the replica number is not below the number of replicas");
        }
        if self.heartbeat == 0 || self.election_timeout == 0 || self.request_timeout == 0 {
            return Err("a timeout is zero");
        }
        if self.election_timeout <= self.heartbeat {
            return Err("the election timeout is not longer than the heartbeat");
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
        {
            return Err("a bound is zero");
        }
        if self.max_batch_bytes <= zr_wal::batch::BATCH_HEADER {
            return Err("the largest batch cannot hold a record");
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
        assert_eq!(Config::new(1, 0, 0, 5, 0).faults(), 2);
    }
}
