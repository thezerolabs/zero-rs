//! Settings.

use std::time::Duration;

use zr_engine::EngineConfig;

/// The settings of a [`Runtime`](crate::Runtime).
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// The number of partitions. Each has its own log, its own state and its
    /// own thread. A key always belongs to the same partition, so this must
    /// never change for data that already exists; storage refuses to open
    /// with a different number.
    pub partitions: u32,
    /// The limits each partition's engine works within. `partition` is set
    /// by the runtime.
    pub engine: EngineConfig,
    /// How many requests may wait in front of each partition. When the queue
    /// is full, a request is refused as overloaded.
    pub request_queue: usize,
    /// The size of each edge port's queue. Half of it is kept for answers,
    /// which is also the most requests a port may have outstanding.
    pub edge_queue: usize,
    /// How many edge ports there can be over the life of the runtime.
    pub max_edges: usize,
    /// How many items an embedded subscription may hold unread before it is
    /// ended as lagging.
    pub subscription_buffer: usize,
    /// The most requests a partition takes from its queue in one turn before
    /// it looks at the disk again.
    pub intake_burst: usize,
    /// How many times a partition with nothing to do looks again before it
    /// goes to sleep. More means lower latency after a pause and more
    /// processor time spent waiting.
    pub spin: u32,
    /// The longest a sleeping partition stays asleep without being woken.
    pub max_sleep: Duration,
    /// Give each partition thread a bell (an eventfd, on Linux), so that a
    /// partition whose log is writing sleeps in the log until the write
    /// ends or a sender rings it. Off, the partition naps while the write
    /// is on its way and sees a sender, or the write's end, after the nap,
    /// as it did before there were bells. On by default; there are bells on
    /// Linux only, and a log writes so only with io_uring (D406).
    pub bell: bool,
    /// Pin partition threads to processor cores, partition `i` to core
    /// `first + i`. Works on Linux only.
    pub pin_from: Option<usize>,
    /// Take a snapshot of a partition every this many records. Zero turns
    /// snapshots off; then the log is never shortened. A replica of a group
    /// must be able to hold twice this many batches in its log
    /// (`max_batches`), or the group refuses to start (D487).
    pub snapshot_every: u64,
    /// Take a snapshot of every partition when the runtime shuts down, so
    /// that the next start has little to replay.
    pub snapshot_on_shutdown: bool,
    /// How many threads run the followers: snapshots, views and sinks. The
    /// followers of one partition share a thread, so a follower that is
    /// slow holds up only the partitions on its thread. Zero, the default,
    /// means one thread for each partition, up to four.
    pub follower_threads: usize,
    /// How long a follower thread sleeps when it has caught up.
    pub follower_idle: Duration,
    /// How many blob jobs may wait for the blob workers.
    pub blob_queue: usize,
    /// How many threads do blob work. Each takes the next job when it is
    /// free, so a large blob being stored holds up only the thread storing
    /// it. Each thread has a handle of its own onto the blob store, from
    /// [`BlobStore::share`](zr_core::BlobStore::share): a store that gives
    /// fewer handles gets fewer threads, and one that gives none gets one.
    /// At least one.
    pub blob_workers: usize,
    /// The largest blob that may be stored or loaded through the runtime.
    pub max_blob: u64,
    /// How long a staged upload is kept unless a committed fact names it.
    ///
    /// Uploads are staged only when the application says which blobs its
    /// facts name ([`App::TRACKS_BLOBS`](zr_core::App::TRACKS_BLOBS)) and
    /// the blob store stages. A staged upload expires this long after the
    /// later of the clock's time and the latest time a partition has
    /// stamped records with when it is stored. A fact may name it only if
    /// its record is stamped no later than that: in practice, if its
    /// command is decided within this long of the upload's answer. Default
    /// five minutes.
    pub blob_ttl: Duration,
    /// How often a blob worker removes the staged uploads that expired with
    /// no committed fact naming them. Default one minute.
    pub sweep_every: Duration,
    /// How long shutdown waits for a write that is in flight before it gives
    /// up on it.
    pub shutdown_grace: Duration,
}

impl Default for RuntimeConfig {
    fn default() -> RuntimeConfig {
        RuntimeConfig {
            partitions: 1,
            engine: EngineConfig::default(),
            request_queue: 16_384,
            edge_queue: 65_536,
            max_edges: 64,
            subscription_buffer: 1024,
            intake_burst: 1024,
            spin: 2_000,
            max_sleep: Duration::from_millis(50),
            bell: true,
            pin_from: None,
            snapshot_every: 100_000,
            snapshot_on_shutdown: true,
            follower_threads: 0,
            follower_idle: Duration::from_millis(1),
            blob_queue: 1024,
            blob_workers: 4,
            max_blob: 64 << 20,
            blob_ttl: Duration::from_secs(300),
            sweep_every: Duration::from_secs(60),
            shutdown_grace: Duration::from_secs(5),
        }
    }
}
