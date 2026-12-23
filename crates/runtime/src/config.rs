//! Settings.

use std::collections::BTreeMap;
use std::time::Duration;

use zr_base::DrrConfig;
use zr_blob::DEFAULT_BLOB_EVICT_TARGET_PCT;
use zr_core::{PartitionRule, SinkMode};
use zr_engine::EngineConfig;
use zr_io::MAX_WRITES_IN_FLIGHT;
use zr_io::thread::{CoreSet, MAX_CORES};
use zr_state::{DiskStoreConfig, ReaderSettings, Settings};
use zr_wal::{DEFAULT_HYSTERESIS_PCT, DEFAULT_SHED_WATERMARK_PCT, DEFAULT_WARN_WATERMARK_PCT};

use crate::error::RuntimeError;
use crate::events::{EventSink, EventSinkHandle};
use crate::priority_admission::PriorityAdmissionConfig;

/// How long a caller that waits for an answer looks for it before it
/// sleeps, in the latency profile.
pub const LATENCY_CALL_SPIN: Duration = Duration::from_micros(50);

/// How long a replication group's disk thread polls for another operation
/// before sleeping, in the latency profile.
pub const LATENCY_DISK_SPIN: Duration = Duration::from_micros(50);

/// How long a peer link's sender and reader threads poll for more work after
/// activity before sleeping, in the latency profile.
pub const LATENCY_LINK_SPIN: Duration = Duration::from_micros(50);

/// Default per-partition byte bound for disk-backed view backup log pins
/// (16 GiB). Zero disables backup pinning.
pub const DEFAULT_VIEW_PIN_BYTES: u64 = 16 << 30;

/// Default target storage utilization percentage (`70%`) to reclaim down to
/// when `80%` watermark eviction fires.
pub const DEFAULT_WATERMARK_EVICT_TARGET_PCT: u8 = DEFAULT_BLOB_EVICT_TARGET_PCT;

/// Default interval (`250 ms`) between background storage watermark samples on
/// `zr-watch`.
pub const DEFAULT_WATERMARK_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Runtime storage capacity watermark configuration (`80%` cached-blob eviction
/// / `90%` non-critical client write shedding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeWatermarkConfig {
    /// Utilization percentage (`1..=99`, default `80`) at which warning events
    /// fire and registered [`zr_blob::BlobCacheEvictor`]s reclaim cached blobs.
    pub warn_pct: u8,
    /// Utilization percentage (`warn_pct + 1..=100`, default `90`) at which
    /// non-critical external client commands and blob uploads are shed with
    /// [`zr_core::RefusalCode::Overloaded`] while critical consensus, snapshot,
    /// log-release, sweep, and recovery operations remain unblocked.
    pub shed_pct: u8,
    /// Downward hysteresis margin in percentage points (default `2`) required
    /// before transitioning back down from `Shed` or `Warn`.
    pub hysteresis_pct: u8,
    /// Target utilization percentage (`0..warn_pct`, default `70`) toward which
    /// registered [`zr_blob::BlobCacheEvictor`]s reclaim space upon entering
    /// `Warn` or `Shed`.
    pub evict_target_pct: u8,
    /// Explicit monitored storage capacity quota in bytes, or `None` to use the
    /// capacity reported by the attached [`zr_wal::DiskUsageSource`] or the
    /// storage directory's underlying filesystem (`statfs` / `statvfs`).
    pub total_bytes: Option<u64>,
    /// Background polling cadence on `zr-watch` (default `250 ms`).
    pub poll_interval: Duration,
}

impl Default for RuntimeWatermarkConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeWatermarkConfig {
    /// Creates a runtime storage watermark configuration with the standard
    /// `80%` warn, `90%` shed, `2%` hysteresis, `70%` eviction target, and
    /// `250 ms` polling defaults.
    pub const fn new() -> Self {
        Self {
            warn_pct: DEFAULT_WARN_WATERMARK_PCT,
            shed_pct: DEFAULT_SHED_WATERMARK_PCT,
            hysteresis_pct: DEFAULT_HYSTERESIS_PCT,
            evict_target_pct: DEFAULT_WATERMARK_EVICT_TARGET_PCT,
            total_bytes: None,
            poll_interval: DEFAULT_WATERMARK_POLL_INTERVAL,
        }
    }

    /// Overrides the warning and shedding utilization thresholds.
    pub const fn with_thresholds(mut self, warn_pct: u8, shed_pct: u8) -> Self {
        self.warn_pct = warn_pct;
        self.shed_pct = shed_pct;
        self
    }

    /// Overrides the downward hysteresis margin in percentage points.
    pub const fn with_hysteresis_pct(mut self, hysteresis_pct: u8) -> Self {
        self.hysteresis_pct = hysteresis_pct;
        self
    }

    /// Overrides the cached-blob eviction target utilization percentage.
    pub const fn with_evict_target_pct(mut self, evict_target_pct: u8) -> Self {
        self.evict_target_pct = evict_target_pct;
        self
    }

    /// Sets an explicit monitored storage capacity quota in bytes.
    pub const fn with_total_bytes(mut self, total_bytes: u64) -> Self {
        self.total_bytes = Some(total_bytes);
        self
    }

    /// Overrides the background disk-usage polling interval.
    pub const fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    /// Validates threshold ordering, quota, and polling interval bounds.
    pub const fn validate(&self) -> Result<(), &'static str> {
        if matches!(self.total_bytes, Some(0)) {
            return Err("storage_watermark total_bytes must be greater than zero");
        }
        if self.warn_pct == 0 || self.shed_pct > 100 || self.warn_pct >= self.shed_pct {
            return Err("storage_watermark thresholds must satisfy 0 < warn_pct < shed_pct <= 100");
        }
        if self.evict_target_pct >= self.warn_pct {
            return Err("storage_watermark evict_target_pct must be strictly below warn_pct");
        }
        if self.hysteresis_pct >= self.warn_pct {
            return Err("storage_watermark hysteresis_pct must be strictly below warn_pct");
        }
        if self.poll_interval.is_zero() {
            return Err("storage_watermark poll_interval must be greater than zero");
        }
        Ok(())
    }
}

/// The least [`RuntimeConfig::stall_after`] taken: a healthy write-and-sync
/// can take a few milliseconds, and a stall must be told from it.
const MIN_STALL_AFTER: Duration = Duration::from_millis(10);

/// How a runtime's partitions wait for work, and what that costs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Profile {
    /// A partition with nothing to do looks again
    /// [`spin`](RuntimeConfig::spin) times and then sleeps until a sender
    /// wakes it, a timer is due or its log's write ends. An idle runtime
    /// costs next to no processor time. The default.
    #[default]
    Frugal,
    /// A partition never sleeps: it looks at its queue, its log and its
    /// timers on every turn, and spins in between. It answers sooner after
    /// a pause and is never woken by a system call, and it takes a whole
    /// processor while it runs, loaded or not. So each partition must be
    /// pinned ([`pin_from`](RuntimeConfig::pin_from)), on a system that can
    /// pin, with at least one processor the runtime may run on left over,
    /// besides the partitions' and those
    /// [`keep_off`](RuntimeConfig::keep_off) names, for its threads that
    /// are not pinned: otherwise the runtime refuses to start. A server's
    /// edges follow the profile of the runtime they serve unless their own
    /// configuration says otherwise; in this one they never sleep either.
    /// Applies to both single-node runtimes and replicas of a group.
    Latency,
}

/// The settings of a [`Runtime`](crate::Runtime).
#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    /// The number of partitions. Each has its own log, its own state and its
    /// own thread. A key always belongs to the same partition, so this must
    /// never change for data that already exists; storage refuses to open
    /// with a different number.
    pub partitions: u32,
    /// How a routing key is turned into the placement key hashed to pick its
    /// partition. Recorded beside `partitions` when a data directory is first
    /// created and fixed for the life of the data; defaults to
    /// [`PartitionRule::WholeKey`]. Directories created before this rule
    /// existed default to [`PartitionRule::WholeKey`], and opening a directory
    /// under another rule is refused.
    pub partition_rule: PartitionRule,
    /// The limits each partition's engine works within. `partition` is set
    /// by the runtime.
    pub engine: EngineConfig,
    /// How many requests may wait in front of each partition. When the queue
    /// is full, a request is refused as overloaded. At most 2^30: a start
    /// with more is refused.
    pub request_queue: usize,
    /// The size of each edge port's queue. Half of it is kept for answers,
    /// which is also the most requests a port may have outstanding.
    pub edge_queue: usize,
    /// How many edge ports there can be over the life of the runtime.
    /// Dropped ports are not reused, so a program that starts servers in
    /// turn on one runtime sets this to cover all of their edges.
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
    /// `first + i`.
    ///
    /// The pins are checked: the runtime refuses to start, with
    /// [`RuntimeError::Pin`], if a partition's processor is not one the
    /// thread that starts the runtime may run on (a process started under
    /// `taskset` may pin only within its set), or if the system refuses a
    /// pin. A system that cannot pin at all (any but Linux) runs the
    /// partitions unpinned and says so in
    /// [`Health::refused`](crate::Health::refused).
    pub pin_from: Option<usize>,
    /// Processors the runtime's threads that have none of their own keep
    /// off, as they keep off the partitions' processors: those of a
    /// server's pinned edges (`ServerConfig::edge_cores` in
    /// `zero-rs-server`), or of any thread of the program that is to have a
    /// processor to itself. Empty by default, and neither profile changes
    /// it. Read at the start.
    ///
    /// The threads kept off them are those that write and sync a log where
    /// io_uring is not used, those that prepare a log's next file, the
    /// followers and the blob workers, and the partitions' own threads where
    /// [`pin_from`](RuntimeConfig::pin_from) is not set. A partition pinned
    /// to one of them refuses the start with [`RuntimeError::Pin`]. Where
    /// every processor the runtime may run on is a partition's or one of
    /// these, the latency profile refuses the start with
    /// [`RuntimeError::Config`], which says how many processors it needs;
    /// in the frugal profile the threads share these, and
    /// [`Health::refused`](crate::Health::refused) names `keep_off`; where
    /// the system does not say which processors a thread may run on (any
    /// but Linux), nothing is kept off them, and it is named too. A
    /// processor the runtime may not run on anyway is passed over: with
    /// only such processors named and no partition pinned, the threads are
    /// started as without `keep_off`.
    pub keep_off: CoreSet,
    /// How the partitions wait for work. [`Profile::Frugal`] by default.
    /// [`RuntimeConfig::set_profile`] sets it together with the settings
    /// the profile chooses.
    pub profile: Profile,
    /// How long a caller that waits for an answer looks for it before it
    /// sleeps. Every call a [`Handle`](crate::Handle) gives out carries it
    /// ([`Call::spin`](crate::Call::spin)), so [`Call::wait`](crate::Call::wait)
    /// spends that long looking, on top of its few looks, and a result that
    /// comes meanwhile wakes nobody. Zero by default and in the frugal
    /// profile: the caller sleeps after its few looks.
    /// [`LATENCY_CALL_SPIN`] in the latency profile, where the caller's own
    /// processor is spent while it looks.
    ///
    /// Only [`Call::wait`](crate::Call::wait) spends it.
    /// [`Call::wait_timeout`](crate::Call::wait_timeout), a call that is
    /// awaited, and a subscription's
    /// [`recv`](crate::Subscription::recv) and
    /// [`recv_timeout`](crate::Subscription::recv_timeout) do not look for
    /// this long, whatever it says.
    pub call_spin: Duration,
    /// Lock all of the process's memory in, now and as it grows, at the end
    /// of the start ([`zr_io::mem::lock_all`]), so that none of it is paged
    /// out or found a page only when first used. Done only where the
    /// process may lock without limit; elsewhere refused, and named in
    /// [`Health::refused`](crate::Health::refused). Off by default; on in
    /// the latency profile. It holds for the whole process, other runtimes
    /// in it included, until the process ends.
    pub lock_memory: bool,
    /// Touch all of the process's private writable memory at the end of
    /// the start, and that of each edge port when it is made
    /// ([`zr_io::mem::populate`]): the queues, the engines' tables, the
    /// logs' buffers and the threads' stacks are then backed by pages
    /// before the first request. Costs that memory at once, whether it is
    /// ever used or not. Off by default; on in the latency profile.
    pub prefault: bool,
    /// Offer huge pages for the regions of the process's memory that span
    /// at least one ([`zr_io::mem::offer_huge_pages`]), at the end of the
    /// start, before they are touched: fewer misses of the processor's
    /// address cache on large tables and queues, at the cost of memory
    /// rounded up to 2 MiB. Off by default; on in the latency profile.
    pub huge_pages: bool,
    /// Open each partition inside its own spawned thread after pinning
    /// succeeds: each partition thread pins itself to its processor first,
    /// then allocates its engine/replica state, queue (and, on a single node,
    /// its log and snapshots), and touches the memory it took together with
    /// its stack. On a machine of several memory nodes, the partition's
    /// memory and per-thread allocator arena land on its processor's node.
    /// Needs [`pin_from`](RuntimeConfig::pin_from). Off by default; on in
    /// the latency profile.
    ///
    /// The partition's hooks, views, sinks, follower standby, and (for a
    /// replica of a group) batch disk store are created on the starting
    /// thread, so that threads the application starts from them keep the
    /// starting thread's affinity rather than the partition's single-core
    /// pin, and unpinned workers do not place their memory on the partition's
    /// processor. (With `local_memory` off, or without `pin_from`, single-node
    /// hooks are made once the partition's log and snapshots are open, so
    /// that a partition that does not open makes none.) On a single node,
    /// storage is opened on the pinned partition thread: a
    /// [`Storage`](crate::Storage) of the application's own that starts a
    /// thread with std's spawn while opening a partition leaves that thread
    /// on the partition's processor alone.
    pub local_memory: bool,
    /// Write the partitions' logs past the page cache (`O_DIRECT`, each
    /// write its own sync), where the storage can, found by trying as the
    /// runtime starts ([`Storage::write_direct`](crate::Storage::write_direct)).
    /// Where it cannot, the logs write through the page cache, and
    /// [`Health::refused`](crate::Health::refused) names `direct_io` with
    /// why. Off in both profiles: measured on one virtual machine's disk
    /// only, it showed no lower tail than the page cache in the latency
    /// profile (`docs/TUNING.md`), so it is for an application to try on its
    /// own storage. It does not reach a replica of a group, which keeps its log
    /// apart, as files of batches, and is named as refused there.
    pub direct_io: bool,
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
    /// For an application with tables: how many threads run the loads the
    /// partitions' engines ask for, and the hints the edges send ahead of
    /// a command for keys an engine does not hold. Each partition is served
    /// by one; there are never more than there are partitions. At least
    /// one.
    pub loaders: usize,
    /// For an application with tables: the longest a partition's standby
    /// goes, while it has changes, before it publishes a version of its
    /// tables for the engine and the loaders.
    pub publish_gap: Duration,
    /// For an application with tables: the least time between two versions
    /// published because a reader waits for a position or the engine has
    /// requests set aside. At most `publish_gap`.
    pub publish_floor: Duration,
    /// For an application with tables: the settings of the readers of each
    /// partition's tables (see [`Handle::reader`](crate::Handle::reader)):
    /// how long a view may be kept, the memory the views may keep beyond
    /// the newest version, and how many versions may be held at once. The
    /// times must be more than zero.
    pub readers: ReaderSettings,
    /// For an application with tables: the rate, in bytes a second, at
    /// which the device that holds the snapshots writes, for the check that
    /// the store's checkpoints keep up with the records. Unset, 1 GB/s is
    /// taken, and the warning says so. The check warns in
    /// [`Health::followers`](crate::Health::followers); it refuses nothing.
    pub device_rate: Option<u64>,
    /// For an application with tables: the records a second a partition is
    /// expected to take, for the same check at start. The rate each
    /// partition is measured at is checked again at each of its snapshots.
    pub records_rate: Option<u64>,
    /// How many blob jobs may wait for the blob workers. One edge port's
    /// jobs may take at most its share of these places, worked out from
    /// this number as a port's share of a partition's queue is by default
    /// (see [`RuntimeConfig::edge_share`], which is not applied here), and
    /// one tenant's jobs on a port at most half of what the port's other
    /// jobs leave. A port that is the only one alive, while no tenant is
    /// seen, is held by this number alone until the embedding program sends
    /// a blob job, as in 0.2.0. Once it has, the lone port is held to its
    /// share only while a blob job of the embedding program's is waiting in
    /// the queue; when none is waiting, the lone port may hold the queue
    /// less a reserve of an eighth (at least one place, when the queue holds
    /// at least two), so the embedding program's next job still enters.
    ///
    /// The bytes of the blobs that wait are bounded too: at most
    /// [`RuntimeConfig::max_blob`] for each blob worker. Until an edge port
    /// sends a blob job that names a tenant, or one from a port that has
    /// carried a tenant's request, that bound alone holds the ports' blobs,
    /// as it always holds the embedding program's. From then on at least
    /// three blobs of the largest size may wait, whatever the number of
    /// workers, so that one tenant's blob of the largest size that waits
    /// leaves another tenant room for one of its own, and one tenant's
    /// blobs, over every port, at most half of
    /// what the others leave of those bytes, the blobs that name no tenant
    /// counting as one more tenant. Within a port, a tenant's blobs (and,
    /// once the port has carried a tenant, those that name none) are also
    /// held to the port's share of the bytes, worked out as its share of
    /// the places is, and to half of what the port's other blobs leave of
    /// it, a blob larger than half the port's share counting as half.
    ///
    /// A job past any of these is refused as overloaded; a blob larger than
    /// `max_blob` is refused as too large before any of them is looked at.
    /// The embedding program's own blob jobs are bounded by this number and
    /// by the bytes alone. At most 2^30: a start with more is refused.
    pub blob_queue: usize,
    /// How many threads do blob work. Each takes the next job when it is
    /// free, so a large blob being stored holds up only the thread storing
    /// it. Each thread has a handle of its own onto the blob store, from
    /// [`BlobStore::share`](zr_core::BlobStore::share): a store that gives
    /// fewer handles gets fewer threads, and one that gives none gets one.
    /// At least one.
    pub blob_workers: usize,
    /// The largest blob that may be stored or loaded through the runtime.
    /// A larger one is refused as too large, before any bound on the blobs
    /// that wait is looked at. The blobs that wait for the blob workers may
    /// hold this many bytes for each worker, and for at least three once an
    /// edge port carries tenants (see [`RuntimeConfig::blob_queue`]); a
    /// server that carries no tenant keeps one for each worker.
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
    /// The most of one edge port's requests that may be in one partition's
    /// queue at once: the port's share of that queue. While a port is alive,
    /// the embedding program's own calls are held to the same share. A
    /// request past it is refused as overloaded, while the other sources
    /// still enter. A request
    /// gives its place back when the partition takes it from the queue; one
    /// that waits to be made durable holds none.
    ///
    /// `None`, the default, gives each port an even part of the queue after
    /// an eighth of it is kept back, with the embedding program's own calls
    /// counted as one more port: `(request_queue - request_queue / 8) /
    /// (ports + 1)`, at least one, where `ports` is how many edge ports have
    /// been made so far. With the default queue that is 7,168 for one port,
    /// 4,778 for two and 220 for 64. A share set above `request_queue`
    /// counts as `request_queue`.
    pub edge_share: Option<std::num::NonZeroUsize>,
    /// The most requests of one tenant that one edge port may have waiting
    /// for their answers, blob jobs included, so that one tenant cannot hold
    /// the port's whole bound on those
    /// ([`EdgePort::limit`](crate::EdgePort::limit)). A request past it is
    /// refused as overloaded. Its part of the port's share of each
    /// partition's queue is [`tenant_share`](Self::tenant_share)'s.
    /// Requests that name no tenant are not counted. `None`, the default,
    /// sets no limit.
    pub tenant_in_flight: Option<std::num::NonZeroUsize>,
    /// How often the scrub reads back what each partition's log, the blob
    /// store, and (when `disk_state` is configured) the per-device table state
    /// store hold at rest, to find damage while a snapshot or parity block can
    /// still cover it. A pass reads every sealed segment of a log, every blob
    /// kept for good, and every live or kept run file and checkpoint on the
    /// state-store device, and the next pass begins this long after it began,
    /// or as soon as it ends if it took longer. One hour by default.
    ///
    /// A log that has no scrubber, as the log of a replica of a group, and
    /// a blob store that has none, are not read back.
    pub scrub_interval: Duration,
    /// The most bytes a second the scrub reads: shared evenly across the
    /// partitions' logs and the blob store (for example, with the default of
    /// 16 MiB a second, four partitions and a blob store read 3.2 MiB a second
    /// each), and when `disk_state` is configured also applied as the
    /// per-device rate limit of the state-store [`zr_state::scrub::Scrubber`]
    /// across all partitions on the store device. 0 turns the scrub off.
    pub scrub_rate: u64,
    /// The bytes one step of the scrub reads before it gives its thread
    /// back: at most this, and one batch of the log or one 64 KiB chunk of
    /// a blob more. A partition's log is read on its follower thread, which
    /// serves its views, sinks and snapshots too, so this bounds how long
    /// they wait for a step. 1 MiB by default.
    pub scrub_step: u64,
    /// The most of one tenant's requests that one edge port may have in one
    /// partition's queue at once, as a bound below the rule that holds every
    /// tenant on a port: a tenant's request enters a partition's queue only
    /// while the tenant's requests in it, and two more, fit in the places of
    /// the port's share ([`edge_share`](Self::edge_share)) that the port has
    /// free there, so that a tenant holds at most half of what the port's
    /// other tenants leave and no tenant can keep another out. A request
    /// past either is refused as overloaded, while the port's other requests
    /// still enter. The tenant is the one the gateway's checks gave the
    /// request. Once a port has let a request in under a tenant, the
    /// requests that name none are held as one more tenant is; until then
    /// they have the port's whole share.
    ///
    /// While the partition drains, k busy tenants settle at about
    /// share/(k+1) each; while it takes nothing (a stall), each tenant that
    /// arrives finds at most half of what is left (share/2, share/4, ...),
    /// so with a share of 7,168 about the thirteenth busy tenant finds fewer
    /// than 2 places and is refused until places come back; a tenant that
    /// holds nothing is refused only when fewer than 2 places are free.
    ///
    /// `None`, the default, sets no bound but that rule, under which one
    /// tenant alone may hold half the port's share: 3,584 of the 7,168
    /// places one port has with the default queue. Behind checks that give
    /// every request the same tenant, a port then has only that half of its
    /// share in a partition's queue. A bound at or above the share sets none,
    /// and the share alone bounds a tenant: a bound of `request_queue` gives
    /// such a port its whole share back. With a share below two, the share
    /// alone bounds a tenant too.
    pub tenant_share: Option<std::num::NonZeroUsize>,
    /// How long a write-and-sync of a partition's log may be outstanding
    /// before the partition is reported stalled: listed in
    /// [`Health::stalled`](crate::Health::stalled), which makes the runtime
    /// unhealthy, and counted once in
    /// [`PartitionStats::stalls`](crate::PartitionStats::stalls). A thread
    /// of the runtime's own looks a quarter of this apart, and at least four
    /// times a second, so a stall shows at most that much after it, if the
    /// write is still outstanding then: one that ends between two looks is
    /// not told. Only a write-and-sync of the log is watched, and, on a
    /// replica, a release of the log's batches, which holds every write
    /// queued behind it on its disk thread: a snapshot written or installed
    /// and a read are not, and neither is a single node's release, which
    /// runs off the path of its writes. Nothing is retried or
    /// answered for it: a stall is only told. Default two seconds; less
    /// than 10 milliseconds is refused at start, as a time a healthy write
    /// can take.
    pub stall_after: Duration,
    /// How long a follower may go without making progress while durable
    /// records lie past its position before it is reported slow in
    /// [`Health::follower_lag`](crate::Health::follower_lag) and in the
    /// metrics, making [`Health::is_ok`](crate::Health::is_ok) return
    /// `false`. An idle follower on a quiet partition is never reported
    /// slow. Default 30 seconds; zero turns slow reporting off.
    pub follower_slow_after: Duration,
    /// Maximum bytes of log storage a named sink may hold back before it is
    /// cut, stops holding the log back, and is reported failing until
    /// reseeded, rebuilt or dropped. Empty (no cap for any sink) by default;
    /// see also [`Builder::sink_cap`](crate::Builder::sink_cap).
    ///
    /// A cap of zero, a cap naming an unknown sink, or a cap over a log
    /// whose reader cannot measure held bytes is refused at start with
    /// [`RuntimeError::Config`].
    pub max_follower_lag_bytes: BTreeMap<String, u64>,
    /// Maximum bytes of log storage a named view may hold back before it is
    /// marked out of service, stops holding the log back, and refuses reads
    /// until rebuilt. Empty (no cap for any view unless
    /// [`default_view_lag_bytes`](Self::default_view_lag_bytes) is set) by
    /// default; see also [`Builder::view_cap`](crate::Builder::view_cap).
    ///
    /// A cap of zero, a cap naming an unknown view, or a cap over a log
    /// whose reader cannot measure held bytes is refused at start with
    /// [`RuntimeError::Config`].
    pub max_view_lag_bytes: BTreeMap<String, u64>,
    /// Default lag cap in bytes applied to any view absent from
    /// [`max_view_lag_bytes`](Self::max_view_lag_bytes). `None` by default;
    /// `Some(0)` or use over a log whose reader cannot measure held bytes is
    /// refused at start with [`RuntimeError::Config`].
    pub default_view_lag_bytes: Option<u64>,
    /// Default lag cap in bytes applied to any sink absent from
    /// [`max_follower_lag_bytes`](Self::max_follower_lag_bytes). `None` by
    /// default; `Some(0)` or use over a log whose reader cannot measure held
    /// bytes is refused at start with [`RuntimeError::Config`].
    pub default_sink_lag_bytes: Option<u64>,
    /// Delivery mode for named sinks in a replication group. Sinks absent from
    /// this map default to [`SinkMode::Every`]; see also
    /// [`Builder::sink_mode`](crate::Builder::sink_mode).
    ///
    /// Naming an unknown sink, or setting [`SinkMode::LeaderOnly`] in a
    /// replication group without a matching entry in
    /// [`max_follower_lag_bytes`](Self::max_follower_lag_bytes), is refused at
    /// start with [`RuntimeError::Config`]. A single-node runtime always leads.
    pub sink_modes: BTreeMap<String, SinkMode>,
    /// How often a paused [`SinkMode::LeaderOnly`] follower on a backup polls
    /// [`Sink::position`](zr_core::Sink::position) so its log can be released
    /// as the shared sink moves forward. Default one second; zero is refused
    /// at start with [`RuntimeError::Config`].
    pub sink_poll: Duration,
    /// How long a replication group's disk threads poll for another operation
    /// after completing work before sleeping. Zero by default and in
    /// [`Profile::Frugal`], so idle disk threads park immediately with no
    /// extra processor time. Set to [`LATENCY_DISK_SPIN`] by
    /// [`RuntimeConfig::set_profile`] for [`Profile::Latency`]; once the
    /// duration passes with no operation arriving, the disk thread sleeps
    /// until woken.
    pub disk_spin: Duration,
    /// Maximum bytes of a partition's log that a disk-backed view's newest
    /// complete backup may keep from being released past `P + 1`, measured
    /// via [`LogReader::held_bytes`](zr_core::LogReader::held_bytes). Default
    /// [`DEFAULT_VIEW_PIN_BYTES`] (16 GiB); `0` pins nothing.
    ///
    /// When the log past `P` grows beyond this bound (or beyond
    /// `max_batches - 2 * snapshot_every` batches in a replication group, or
    /// once the log no longer reaches `P + 1`), the pin is permanently dropped
    /// for that backup, counted in
    /// [`Health::view_pins_dropped`](crate::Health::view_pins_dropped), and
    /// noted in [`Health::view_pin_notes`](crate::Health::view_pin_notes).
    /// No append is ever refused for a pin; the device is the bound.
    pub view_pin_bytes: u64,
    /// Maximum WAL bytes per partition held for registered
    /// [`ObserverCursorPin`](crate::ObserverCursorPin) cursors before log
    /// release drops the observer clamp and alerts in
    /// [`Health::view_pin_notes`](crate::Health::view_pin_notes). Default
    /// [`DEFAULT_VIEW_PIN_BYTES`] (16 GiB); `0` pins nothing.
    pub observer_pin_bytes: u64,
    /// Optional disk-backed table store configuration.
    ///
    /// When `None` (the default), applications with tables keep their state in
    /// memory inside kernel snapshots. When `Some`, each partition's tables live
    /// in a [`zr_state::DiskStore`] backed by [`Storage::state_dir`](crate::Storage::state_dir)
    /// and a shared [`Storage::state_device_dir`](crate::Storage::state_device_dir),
    /// sharing one node-wide [`zr_state::cache::BlockCache`] and one device-wide
    /// [`zr_state::ViewPool`]. Each partition's store holds its blocks in the cache under an
    /// identity of its own ([`zr_state::cache::BlockCache::for_store`]): the partitions' run
    /// files have ids that repeat, and each finds only its own blocks.
    ///
    /// In replication groups, `disk_state` streams sealed checkpoints between
    /// peers over [`zr_cluster::Body::SnapRequest`] and
    /// [`zr_cluster::Body::InstallSnap`] using [`crate::DiskTransferHub`] and
    /// [`crate::PartitionTransferDriver`], validating log room against
    /// `GroupConfig::max_batches`.
    pub disk_state: Option<DiskStoreConfig>,
    /// Optional explicit device-wide `view_pool_bytes` ceiling when
    /// [`disk_state`](Self::disk_state) is enabled.
    ///
    /// When `None` (the default), the shared pool uses
    /// [`zr_state::merge::default_view_pool_bytes`] (`14.0 GiB` per `GB/s` of
    /// `min(B, L)`) and lowers automatically when sustained rate `L` drops.
    pub view_pool_bytes: Option<u64>,
    /// Optional explicit per-partition `export_bytes` ceiling for hard-linked
    /// reader exports when [`disk_state`](Self::disk_state) is enabled.
    ///
    /// When `None` (the default), each partition tracks one tenth of its live
    /// run file bytes via [`zr_state::reader::default_export_bytes`].
    pub export_bytes: Option<u64>,
    /// Optional log batch capacity enforced against `(3 + l0_max) * snapshot_every`
    /// via [`zr_state::checkpoint::check_disk_log_room`] when
    /// [`disk_state`](Self::disk_state) is enabled.
    pub disk_log_max_batches: Option<u64>,
    /// Maximum durable log batch writes a single-node partition may keep in
    /// flight at once (`1..=16`). Default `1` in both [`Profile::Frugal`] and
    /// [`Profile::Latency`].
    ///
    /// Values outside `1..=16` are refused with [`RuntimeError::Config`]. When
    /// set above `1` on a storage backend that cannot overlap writes (such as
    /// files without `io_uring` or a disk that shares full flushes), or on a
    /// replica of a group, the runtime starts with `1` write in flight and
    /// records `log_writes_in_flight` in
    /// [`Health::refused`](crate::Health::refused).
    ///
    /// Trade-off above `1`, after a crash or any stop without a close in
    /// order: damage at rest to one of the last batches of the log, when each
    /// batch after it began while it was still in flight, cannot be told from
    /// a write the crash tore. The open cuts that batch off with the batches
    /// after it, which had been acknowledged; under a steady load that is any
    /// of the last `log_writes_in_flight` batches (docs/GUARANTEES.md, the
    /// fifth case that cannot be told apart from a torn write). The runtime
    /// lists each such cut, with the positions cut off, in
    /// [`Health::log_cut`](crate::Health::log_cut). At `1` nothing past the
    /// last batch is cut.
    pub log_writes_in_flight: usize,
    /// Number of released single-node WAL segments each partition keeps in its
    /// `.pool` spare pool for format-5 segment reuse (`WalConfig::reuse_segments`).
    ///
    /// Defaults to `0` (disabled). When set above `0` on a [`Storage`](crate::Storage)
    /// backend that does not support single-node segment reuse, the runtime opens
    /// without reuse and records `log_reuse_segments` in
    /// [`Health::refused`](crate::Health::refused).
    pub log_reuse_segments: usize,
    /// Enables always-on per-partition request latency histograms
    /// (`AtomicHistogram`). Defaults to `true`.
    ///
    /// When `false`, partition threads skip intake/release clock reads and
    /// histogram updates on the command path (per-stage timestamps behind the
    /// `latency-breakdown` feature remain unaffected).
    pub latency_histograms: bool,
    /// Optional per-[`NamespaceId`](zr_base::NamespaceId) Deficit Round-Robin
    /// (DRR) fair queuing settings for each partition's MPSC intake ring.
    ///
    /// When `None` (the default), partitions drain their MPSC ring in strict
    /// arrival order. When `Some`, each partition stages bursts into a
    /// pre-allocated [`zr_base::DrrScheduler`] with zero hot-path allocations so
    /// a flooding namespace cannot starve quiet namespaces sharing the same
    /// partition.
    ///
    /// An unsubscribe or a drop is never staged, here or under
    /// [`priority_admission`](Self::priority_admission): it goes to the engine
    /// at once, or right after the subscribe it ends if that is staged still.
    /// So it is never refused or let go for want of room, and never overtakes
    /// its subscribe.
    pub drr: Option<DrrConfig>,
    /// Optional priority admission controller configuration capping background
    /// catch-up traffic at `<= background_ceiling_pct` (default `30%`) of each
    /// partition tick whenever live online requests are active.
    ///
    /// When `None` (the default), partitions serve requests without priority
    /// admission separation. When `Some` together with [`drr`](Self::drr), both
    /// online and background classes use per-namespace DRR fair queuing. An
    /// unsubscribe or a drop is not staged in either class: see
    /// [`drr`](Self::drr).
    pub priority_admission: Option<PriorityAdmissionConfig>,
    /// Optional storage capacity watermark monitor configuration enforcing
    /// `80%` cached-blob eviction and `90%` non-critical client write shedding.
    pub storage_watermark: Option<RuntimeWatermarkConfig>,
    /// Maximum duration between a cryptographic erasure record becoming durably
    /// committed and its scope encryption key being destroyed even if an
    /// offline group member has not yet advanced its replay low-water mark.
    /// Defaults to 24 hours; zero is refused at start with
    /// [`RuntimeError::Config`].
    pub erase_deadline: Duration,
    /// Optional node-wide memory ceiling in bytes for an application with
    /// tables.
    ///
    /// When `Some(limit)`, [`Builder::start`](crate::Builder::start) sums every
    /// partition's fixed and configured table reservations
    /// (`engine.state_table_bytes`, derived counter operand ring,
    /// `engine.range_slots`, `engine.parked_commands_bytes`, post-breach
    /// overlay and residency tags, `readers.view_bytes`, and under
    /// [`disk_state`](Self::disk_state) the active plus `frozen_max` standby
    /// memtables) together with node-wide loader buffers and the shared
    /// `BlockCache` (`block_cache_bytes` capped by `cache_account_bytes`), and
    /// refuses startup with [`RuntimeError::Config`] before opening storage or
    /// any partition when the sum exceeds `limit`
    /// ([`estimated_state_memory_bytes`](Self::estimated_state_memory_bytes)).
    /// `None` (the default) enforces no node-wide sum ceiling.
    pub max_state_memory_bytes: Option<u64>,
    /// Optional node-wide block-cache byte ceiling shared by all `StateBack`
    /// views registered through [`Builder::state_view`](crate::Builder::state_view).
    ///
    /// When `None` (the default) and [`disk_state`](Self::disk_state) is active,
    /// `StateBack` views share `disk_state`'s [`zr_state::cache::BlockCache`].
    /// Otherwise a dedicated shared cache of
    /// `zr_store::dview::DEFAULT_CACHE_BYTES` (`256 MiB`) is allocated once per
    /// node.
    pub view_cache_bytes: Option<u64>,
    /// Shared merge write-rate limit (bytes per second) for `StateBack` views
    /// sharing the node-wide [`StateViewResources`](zr_store::StateViewResources).
    /// `0` (the default) leaves view merges unpaced.
    pub view_merge_write_rate_bps: u64,
    /// Optional structured operational event sink (default disabled/no-op).
    ///
    /// When disabled ([`EventSinkHandle::none`]), cold-path event sites skip
    /// formatting, allocation, and I/O after a single `Option` check.
    pub event_sink: EventSinkHandle,
}

impl Default for RuntimeConfig {
    fn default() -> RuntimeConfig {
        RuntimeConfig {
            partitions: 1,
            partition_rule: PartitionRule::WholeKey,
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
            keep_off: CoreSet::new(),
            profile: Profile::Frugal,
            call_spin: Duration::ZERO,
            lock_memory: false,
            prefault: false,
            huge_pages: false,
            local_memory: false,
            direct_io: false,
            snapshot_every: 100_000,
            snapshot_on_shutdown: true,
            follower_threads: 0,
            follower_idle: Duration::from_millis(1),
            loaders: 8,
            publish_gap: Duration::from_millis(2),
            publish_floor: Duration::from_micros(100),
            readers: ReaderSettings::default(),
            device_rate: None,
            records_rate: None,
            blob_queue: 1024,
            blob_workers: 4,
            max_blob: 64 << 20,
            blob_ttl: Duration::from_secs(300),
            sweep_every: Duration::from_secs(60),
            shutdown_grace: Duration::from_secs(5),
            edge_share: None,
            tenant_in_flight: None,
            scrub_interval: Duration::from_secs(3600),
            scrub_rate: 16 << 20,
            scrub_step: 1 << 20,
            tenant_share: None,
            stall_after: Duration::from_secs(2),
            follower_slow_after: Duration::from_secs(30),
            max_follower_lag_bytes: BTreeMap::new(),
            max_view_lag_bytes: BTreeMap::new(),
            default_view_lag_bytes: None,
            default_sink_lag_bytes: None,
            sink_modes: BTreeMap::new(),
            sink_poll: Duration::from_secs(1),
            disk_spin: Duration::ZERO,
            view_pin_bytes: DEFAULT_VIEW_PIN_BYTES,
            observer_pin_bytes: DEFAULT_VIEW_PIN_BYTES,
            disk_state: None,
            view_pool_bytes: None,
            export_bytes: None,
            disk_log_max_batches: None,
            log_writes_in_flight: 1,
            log_reuse_segments: 0,
            latency_histograms: true,
            drr: None,
            priority_admission: None,
            storage_watermark: None,
            erase_deadline: Duration::from_nanos(zr_cluster::DEFAULT_ERASE_DEADLINE),
            max_state_memory_bytes: None,
            view_cache_bytes: None,
            view_merge_write_rate_bps: 0,
            event_sink: EventSinkHandle::none(),
        }
    }
}

impl RuntimeConfig {
    /// The default settings, with those that `profile` chooses.
    pub fn for_profile(profile: Profile) -> RuntimeConfig {
        let mut cfg = RuntimeConfig::default();
        cfg.set_profile(profile);
        cfg
    }

    /// Attaches a structured operational event sink to this configuration.
    pub fn with_event_sink(mut self, sink: impl EventSink) -> Self {
        self.event_sink = EventSinkHandle::new(sink);
        self
    }

    /// Sets the profile, and the settings it chooses: for the frugal
    /// profile those of [`RuntimeConfig::default`], for the latency profile
    /// [`call_spin`](RuntimeConfig::call_spin) at [`LATENCY_CALL_SPIN`],
    /// [`disk_spin`](RuntimeConfig::disk_spin) at [`LATENCY_DISK_SPIN`], and
    /// every memory setting on ([`lock_memory`](RuntimeConfig::lock_memory),
    /// [`prefault`](RuntimeConfig::prefault),
    /// [`huge_pages`](RuntimeConfig::huge_pages),
    /// [`local_memory`](RuntimeConfig::local_memory)). Every other setting,
    /// [`direct_io`](RuntimeConfig::direct_io) among them, is left as it
    /// is; the latency profile needs
    /// [`pin_from`](RuntimeConfig::pin_from) set as well. Each of the
    /// settings it chooses can be changed afterwards.
    pub fn set_profile(&mut self, profile: Profile) {
        self.profile = profile;
        let latency = profile == Profile::Latency;
        self.call_spin = if latency {
            LATENCY_CALL_SPIN
        } else {
            Duration::ZERO
        };
        self.disk_spin = if latency {
            LATENCY_DISK_SPIN
        } else {
            Duration::ZERO
        };
        self.lock_memory = latency;
        self.prefault = latency;
        self.huge_pages = latency;
        self.local_memory = latency;
    }

    /// Checks that [`log_writes_in_flight`](Self::log_writes_in_flight) is in
    /// `1..=16`.
    pub(crate) fn check_log_writes_in_flight(&self) -> Result<(), RuntimeError> {
        if !(1..=MAX_WRITES_IN_FLIGHT).contains(&self.log_writes_in_flight) {
            return Err(RuntimeError::Config(format!(
                "log_writes_in_flight must be between 1 and {MAX_WRITES_IN_FLIGHT}; it is {}",
                self.log_writes_in_flight
            )));
        }
        Ok(())
    }

    /// Checks optional [`drr`](Self::drr) configuration when enabled.
    pub(crate) fn check_drr(&self) -> Result<(), RuntimeError> {
        if let Some(drr) = self.drr
            && let Err(why) = drr.validate()
        {
            return Err(RuntimeError::Config(why.to_string()));
        }
        Ok(())
    }

    /// Checks optional [`priority_admission`](Self::priority_admission)
    /// configuration when enabled.
    pub(crate) fn check_priority_admission(&self) -> Result<(), RuntimeError> {
        if let Some(pa) = self.priority_admission
            && let Err(why) = pa.validate()
        {
            return Err(RuntimeError::Config(why.to_string()));
        }
        Ok(())
    }

    /// Checks optional [`storage_watermark`](Self::storage_watermark)
    /// configuration when enabled.
    pub(crate) fn check_storage_watermark(&self) -> Result<(), RuntimeError> {
        if let Some(wm) = self.storage_watermark
            && let Err(why) = wm.validate()
        {
            return Err(RuntimeError::Config(why.to_string()));
        }
        Ok(())
    }

    /// Checks that [`erase_deadline`](Self::erase_deadline) is non-zero.
    pub(crate) fn check_erase_deadline(&self) -> Result<(), RuntimeError> {
        if self.erase_deadline.is_zero() {
            return Err(RuntimeError::Config(
                "erase_deadline must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns [`erase_deadline`](Self::erase_deadline) clamped to non-zero
    /// `u64` nanoseconds.
    pub(crate) fn erase_deadline_ns(&self) -> u64 {
        u64::try_from(self.erase_deadline.as_nanos())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    /// Checks that a stall can be told from a write in flight.
    pub(crate) fn check_stall(&self) -> Result<(), RuntimeError> {
        if self.stall_after < MIN_STALL_AFTER {
            return Err(RuntimeError::Config(format!(
                "stall_after must be at least {MIN_STALL_AFTER:?}, a time a healthy write can \
                 take; it is {:?}",
                self.stall_after
            )));
        }
        Ok(())
    }

    /// Checks that every configured sink and view lag cap is more than zero.
    pub(crate) fn check_follower_caps(&self) -> Result<(), RuntimeError> {
        for (name, &bytes) in &self.max_follower_lag_bytes {
            if bytes == 0 {
                return Err(RuntimeError::Config(format!(
                    "max_follower_lag_bytes for sink {name:?} must be more than zero"
                )));
            }
        }
        for (name, &bytes) in &self.max_view_lag_bytes {
            if bytes == 0 {
                return Err(RuntimeError::Config(format!(
                    "max_view_lag_bytes for view {name:?} must be more than zero"
                )));
            }
        }
        if self.default_view_lag_bytes == Some(0) {
            return Err(RuntimeError::Config(
                "default_view_lag_bytes must be more than zero".to_string(),
            ));
        }
        if self.default_sink_lag_bytes == Some(0) {
            return Err(RuntimeError::Config(
                "default_sink_lag_bytes must be more than zero".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns the effective lag cap in bytes for sink `name`.
    pub(crate) fn effective_sink_cap(&self, name: &str) -> Option<u64> {
        self.max_follower_lag_bytes
            .get(name)
            .copied()
            .or(self.default_sink_lag_bytes)
    }

    /// Returns the effective lag cap in bytes for view `name`.
    pub(crate) fn effective_view_cap(&self, name: &str) -> Option<u64> {
        self.max_view_lag_bytes
            .get(name)
            .copied()
            .or(self.default_view_lag_bytes)
    }

    /// Whether any explicit or default sink or view lag cap is configured.
    pub(crate) fn has_any_lag_cap(&self) -> bool {
        !self.max_follower_lag_bytes.is_empty()
            || self.default_sink_lag_bytes.is_some()
            || !self.max_view_lag_bytes.is_empty()
            || self.default_view_lag_bytes.is_some()
    }

    /// Checks that [`sink_poll`](Self::sink_poll) is more than zero.
    pub(crate) fn check_sink_poll(&self) -> Result<(), RuntimeError> {
        if self.sink_poll.is_zero() {
            return Err(RuntimeError::Config(
                "sink_poll must be more than zero".to_string(),
            ));
        }
        Ok(())
    }

    /// Checks the settings an application with tables needs, before
    /// anything is opened: snapshots, since its standby saves the store
    /// with them and a new engine starts from a copy of the standby at the
    /// head; at least one loader; a floor no longer than the gap; and reader
    /// hold and check durations above zero.
    /// Summed memory reservation in bytes across all partitions and node-wide
    /// pools for an application with tables, evaluated against
    /// [`max_state_memory_bytes`](Self::max_state_memory_bytes) at startup.
    pub fn estimated_state_memory_bytes(&self) -> u64 {
        const OVERLAY_AND_RESIDENCY_BYTES: u64 = (8 << 20) + (4 << 20);
        const OPERAND_SLOT_BYTES: u64 = 64;
        const RANGE_SLOT_BYTES: u64 = 2048;
        const LOADER_THREAD_BUFFER_BYTES: u64 = 320 * 1024;
        const DEFAULT_DISK_BLOCK_CACHE_BYTES: u64 = 1 << 30;

        let parts = u64::from(self.partitions.max(1));
        let table_arena = self.engine.state_table_bytes as u64;
        let operand_ring =
            ((self.engine.pin_bytes as u64) / 512).saturating_mul(OPERAND_SLOT_BYTES);
        let range_ring = (self.engine.range_slots as u64).saturating_mul(RANGE_SLOT_BYTES);
        let parked = self.engine.parked_commands_bytes as u64;
        let reader_views = if self.readers.view_bytes == u64::MAX {
            0
        } else {
            self.readers.view_bytes
        };
        let standby_memtables = match &self.disk_state {
            Some(dc) => {
                (1u64.saturating_add(dc.frozen_max as u64)).saturating_mul(dc.settings.table_bytes)
            }
            None => 0,
        };
        let per_part = table_arena
            .saturating_add(operand_ring)
            .saturating_add(range_ring)
            .saturating_add(parked)
            .saturating_add(OVERLAY_AND_RESIDENCY_BYTES)
            .saturating_add(reader_views)
            .saturating_add(standby_memtables);

        let loaders_pool = (self.loaders as u64).saturating_mul(LOADER_THREAD_BUFFER_BYTES);
        let block_cache = match &self.disk_state {
            Some(dc) => dc
                .block_cache_bytes
                .unwrap_or(DEFAULT_DISK_BLOCK_CACHE_BYTES)
                .min(dc.cache_account_bytes),
            None => 0,
        };

        let view_block_cache = self.view_cache_bytes.unwrap_or(0);

        parts
            .saturating_mul(per_part)
            .saturating_add(loaders_pool)
            .saturating_add(block_cache)
            .saturating_add(view_block_cache)
    }

    /// Estimates node-wide state and `StateBack` view block-cache memory in
    /// bytes, including the default `256 MiB` shared view cache when
    /// `has_state_views` is true and neither `view_cache_bytes` nor
    /// `disk_state` is configured.
    pub(crate) fn estimated_state_memory_bytes_with_views(&self, has_state_views: bool) -> u64 {
        let base = self.estimated_state_memory_bytes();
        if has_state_views && self.view_cache_bytes.is_none() && self.disk_state.is_none() {
            base.saturating_add(zr_store::dview::DEFAULT_CACHE_BYTES)
        } else {
            base
        }
    }

    pub(crate) fn check_state_memory(
        &self,
        tables: bool,
        has_state_views: bool,
    ) -> Result<(), RuntimeError> {
        if !tables && !has_state_views && self.view_cache_bytes.is_none() {
            return Ok(());
        }
        if let Some(limit) = self.max_state_memory_bytes {
            let sum = if tables {
                self.estimated_state_memory_bytes_with_views(has_state_views)
            } else {
                self.view_cache_bytes.unwrap_or_else(|| {
                    if has_state_views && self.disk_state.is_none() {
                        zr_store::dview::DEFAULT_CACHE_BYTES
                    } else {
                        0
                    }
                })
            };
            if sum > limit {
                return Err(RuntimeError::Config(format!(
                    "summed state and view memory ({sum} bytes across {} partition(s) and node \
                     pools) exceeds max_state_memory_bytes ({limit} bytes)",
                    self.partitions
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn check_tables(&self, tables: bool) -> Result<(), RuntimeError> {
        if !tables {
            return Ok(());
        }
        let bad = |why: &str| Err(RuntimeError::Config(why.to_string()));
        if let Some(limit) = self.max_state_memory_bytes {
            let sum = self.estimated_state_memory_bytes();
            if sum > limit {
                return Err(RuntimeError::Config(format!(
                    "summed tables state memory ({sum} bytes across {} partition(s) and node \
                     pools) exceeds max_state_memory_bytes ({limit} bytes)",
                    self.partitions
                )));
            }
        }
        if self.snapshot_every == 0 {
            return bad(
                "an application with tables needs snapshots, which save its store: \
                 snapshot_every is 0",
            );
        }
        if self.loaders == 0 {
            return bad("an application with tables needs at least one loader: loaders is 0");
        }
        if self.publish_gap.is_zero() || self.publish_floor > self.publish_gap {
            return bad(
                "publish_gap must be more than zero, and publish_floor at most publish_gap",
            );
        }
        let readers = &self.readers;
        if [
            readers.view_hold,
            readers.scan_hold,
            readers.export_hold,
            readers.view_check,
        ]
        .iter()
        .any(Duration::is_zero)
        {
            return bad(
                "the readers' view_hold, scan_hold, export_hold and view_check must be more \
                 than zero",
            );
        }
        if let Some(dc) = &self.disk_state {
            if dc.frozen_max == 0 {
                return bad("disk_state.frozen_max must be at least one");
            }
            if dc.l0_max == 0 {
                return bad("disk_state.l0_max must be at least one");
            }
            if dc.l0_hard < dc.l0_max {
                return bad("disk_state.l0_hard must be at least disk_state.l0_max");
            }
            if let Err(err) = dc.settings.validate() {
                return Err(RuntimeError::Config(format!(
                    "invalid disk_state settings: {err}"
                )));
            }
            let snap_every = self.effective_disk_snapshot_every(dc);
            let max_batches = self.disk_log_max_batches.unwrap_or(u64::MAX);
            if let Err(why) =
                zr_state::checkpoint::check_disk_log_room(max_batches, snap_every, dc.l0_max, 1)
            {
                return Err(RuntimeError::Config(why));
            }
        }
        Ok(())
    }

    /// Resolves the checkpoint interval in log positions for a disk-backed
    /// table store: honors an explicit `dc.settings.snapshot_every` when it
    /// differs from `Settings::default().snapshot_every`, otherwise follows
    /// [`RuntimeConfig::snapshot_every`].
    pub(crate) fn effective_disk_snapshot_every(&self, dc: &DiskStoreConfig) -> u64 {
        if dc.settings.snapshot_every != Settings::default().snapshot_every {
            dc.settings.snapshot_every
        } else {
            self.snapshot_every
        }
    }

    /// Checks that the profile can work here, before anything is opened.
    /// The latency profile takes a processor for each partition, so it
    /// needs them pinned on a system that can pin.
    pub(crate) fn check_profile(&self, can_pin: bool) -> Result<(), RuntimeError> {
        if self.profile != Profile::Latency {
            return Ok(());
        }
        let Some(first) = self.pin_from else {
            return Err(RuntimeError::Config(
                "the latency profile takes a processor for each partition: set pin_from"
                    .to_string(),
            ));
        };
        if !can_pin {
            return Err(RuntimeError::Pin {
                partition: 0,
                core: first,
                reason: "this system cannot pin a thread to a processor, and the latency \
                         profile needs each partition pinned"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Checks the processors the partitions are to be pinned to, before
    /// anything is opened. Each must be one that `allowed`, the processors
    /// the thread that starts the runtime may run on (where the system
    /// says), holds: a partition's thread inherits that set, and cannot be
    /// pinned outside it.
    ///
    /// Where the system cannot pin at all, the partitions run unpinned:
    /// what is returned then is why, for health.
    pub(crate) fn check_pins(
        &self,
        can_pin: bool,
        allowed: Option<&CoreSet>,
    ) -> Result<Option<String>, RuntimeError> {
        let Some(first) = self.pin_from else {
            return Ok(None);
        };
        if !can_pin {
            return Ok(Some(format!(
                "the partitions were not pinned to processors from {first} on: this system \
                 cannot pin a thread to a processor"
            )));
        }
        for partition in 0..self.partitions {
            let Some(core) = first
                .checked_add(partition as usize)
                .filter(|core| *core < MAX_CORES)
            else {
                return Err(RuntimeError::Pin {
                    partition,
                    core: first.saturating_add(partition as usize),
                    reason: format!("processors are numbered below {MAX_CORES}"),
                });
            };
            if let Some(allowed) = allowed
                && !allowed.contains(core)
            {
                return Err(RuntimeError::Pin {
                    partition,
                    core,
                    reason: format!(
                        "the thread that starts the runtime may run on processors {allowed} \
                         only, and a partition's thread may run only where it may"
                    ),
                });
            }
            if self.keep_off.contains(core) {
                return Err(RuntimeError::Pin {
                    partition,
                    core,
                    reason: format!(
                        "keep_off names it ({}), and the runtime's threads keep off those \
                         processors",
                        self.keep_off
                    ),
                });
            }
        }
        Ok(None)
    }

    /// In the latency profile, refuses a start whose partitions' processors
    /// and those [`keep_off`](RuntimeConfig::keep_off) names take every one
    /// of `allowed`: the threads that are not pinned would then share a
    /// processor with a thread that never sleeps, a partition's or an
    /// edge's. The frugal profile shares them instead, and says so
    /// ([`kept_cores`](RuntimeConfig::kept_cores)). Call it after
    /// [`check_pins`](RuntimeConfig::check_pins).
    pub(crate) fn check_room(&self, allowed: Option<&CoreSet>) -> Result<(), RuntimeError> {
        let (Profile::Latency, Some(first), Some(allowed)) = (self.profile, self.pin_from, allowed)
        else {
            return Ok(());
        };
        let mut taken: CoreSet = (0..self.partitions as usize)
            .map(|partition| first.saturating_add(partition))
            .collect();
        let partitions = taken.len();
        for core in self.keep_off.iter().filter(|core| allowed.contains(*core)) {
            taken.insert(core);
        }
        if allowed.iter().any(|core| !taken.contains(core)) {
            return Ok(());
        }
        let named = taken.len() - partitions;
        Err(RuntimeError::Config(format!(
            "the latency profile needs a processor for each of its {partitions} partitions, for \
             each of the {named} others that keep_off names, and one more for the runtime's \
             threads that are not pinned, which would otherwise take turns with a thread that \
             never sleeps: {} processors are needed, and the runtime may run on {} ({allowed})",
            taken.len() + 1,
            allowed.len()
        )))
    }

    /// The processors of `allowed` that no partition is pinned to and
    /// [`keep_off`](RuntimeConfig::keep_off) does not name: where the
    /// threads that are not pinned are kept. `None` when nothing is taken
    /// out of `allowed` (the partitions are not pinned, and `keep_off` names
    /// no processor the runtime may run on), so that no thread asks the
    /// system for the set it has already; and where the system does not
    /// say which processors the starting thread may run on. Call it after
    /// [`check_pins`](RuntimeConfig::check_pins).
    pub(crate) fn unpinned_cores(&self, allowed: Option<&CoreSet>) -> Option<CoreSet> {
        if self.pin_from.is_none() && self.keep_off.is_empty() {
            return None;
        }
        let allowed = *allowed?;
        let mut rest = allowed;
        if let Some(first) = self.pin_from {
            for partition in 0..self.partitions as usize {
                rest.remove(first.saturating_add(partition));
            }
        }
        for core in self.keep_off.iter() {
            rest.remove(core);
        }
        (rest != allowed).then_some(rest)
    }

    /// Where the threads that are not pinned are kept
    /// ([`unpinned_cores`](RuntimeConfig::unpinned_cores)), and the setting
    /// that could not be kept to, with why, for health. Where nothing is
    /// left, they share the processors of `keep_off` that no partition has;
    /// where none of those is left either, all of `allowed` (DX12123). The
    /// latency profile never comes to either: it refused the start
    /// ([`check_room`](RuntimeConfig::check_room)).
    pub(crate) fn kept_cores(
        &self,
        allowed: Option<&CoreSet>,
    ) -> (Option<CoreSet>, Option<(&'static str, String)>) {
        let kept = self.unpinned_cores(allowed);
        let Some(allowed) = allowed else {
            let why = (!self.keep_off.is_empty()).then(|| {
                (
                    "keep_off",
                    format!(
                        "this system does not say which processors a thread may run on, so \
                         the runtime's threads are not kept off processors {}",
                        self.keep_off
                    ),
                )
            });
            return (kept, why);
        };
        if !kept.is_some_and(|cores| cores.is_empty()) {
            return (kept, None);
        }
        let mut free = *allowed;
        if let Some(first) = self.pin_from {
            for partition in 0..self.partitions as usize {
                free.remove(first.saturating_add(partition));
            }
        }
        if !free.is_empty() {
            return (
                Some(free),
                Some((
                    "keep_off",
                    format!(
                        "every processor the runtime may run on is a partition's or named in \
                         keep_off ({}), so its other threads share those it names",
                        self.keep_off
                    ),
                )),
            );
        }
        // Then they share all of them, rather than each the one of the
        // partition that starts it.
        (
            Some(*allowed),
            Some((
                "pin_from",
                "every processor the runtime may run on has a partition pinned to it, so its \
                 other threads share them"
                    .to_string(),
            )),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned(partitions: u32, first: Option<usize>) -> RuntimeConfig {
        RuntimeConfig {
            partitions,
            pin_from: first,
            ..RuntimeConfig::default()
        }
    }

    #[test]
    fn the_latency_profile_needs_a_processor_left_for_the_threads_that_are_not_pinned() {
        let allowed: CoreSet = (0..8).collect();
        let edges: CoreSet = [6, 7].into_iter().collect();
        let mut latency = RuntimeConfig::for_profile(Profile::Latency);
        latency.partitions = 6;
        latency.pin_from = Some(0);
        latency.keep_off = edges;
        match latency.check_room(Some(&allowed)) {
            Err(RuntimeError::Config(why)) => {
                for said in [
                    "its 6 partitions",
                    "the 2 others",
                    "9 processors are needed",
                    "may run on 8 (0-7)",
                ] {
                    assert!(why.contains(said), "{said}: {why}");
                }
            }
            other => panic!("{other:?}"),
        }
        // One partition fewer leaves one processor.
        latency.partitions = 5;
        latency.check_room(Some(&allowed)).unwrap();
        // A partition on every processor, with nothing in keep_off.
        latency.partitions = 8;
        latency.keep_off = CoreSet::new();
        assert!(latency.check_room(Some(&allowed)).is_err());
        // Processors keep_off names that the runtime may not run on take
        // none of its own.
        latency.partitions = 6;
        latency.keep_off = [6, 8, 9].into_iter().collect();
        latency.check_room(Some(&allowed)).unwrap();
        // The frugal profile shares what is there instead.
        let mut frugal = pinned(6, Some(0));
        frugal.keep_off = edges;
        frugal.check_room(Some(&allowed)).unwrap();
        // Where the system does not say, there is nothing to count.
        latency.keep_off = edges;
        latency.check_room(None).unwrap();
    }

    #[test]
    fn partitions_that_are_not_pinned_need_nothing_of_the_system() {
        let none = CoreSet::new();
        assert_eq!(pinned(4, None).check_pins(false, None).unwrap(), None);
        assert_eq!(pinned(4, None).check_pins(true, Some(&none)).unwrap(), None);
    }

    #[test]
    fn partitions_are_pinned_only_to_processors_the_starting_thread_may_run_on() {
        let allowed: CoreSet = [2, 3, 4, 5].into_iter().collect();
        let cfg = pinned(4, Some(2));
        assert_eq!(cfg.check_pins(true, Some(&allowed)).unwrap(), None);
        // Where the system does not say, the pin itself is checked later.
        assert_eq!(cfg.check_pins(true, None).unwrap(), None);
        match pinned(4, Some(3)).check_pins(true, Some(&allowed)) {
            Err(RuntimeError::Pin {
                partition: 3,
                core: 6,
                reason,
            }) => assert!(reason.contains("2-5"), "{reason}"),
            other => panic!("{other:?}"),
        }
        let error = pinned(1, Some(0)).check_pins(true, Some(&allowed));
        assert!(matches!(
            error,
            Err(RuntimeError::Pin {
                partition: 0,
                core: 0,
                ..
            })
        ));
        assert!(
            error
                .unwrap_err()
                .to_string()
                .contains("partition 0 cannot be pinned to processor 0")
        );
    }

    #[test]
    fn a_processor_beyond_any_the_system_numbers_is_refused() {
        let all: CoreSet = (0..MAX_CORES).collect();
        // The last partition is the one past the end, and with the first
        // past it, the first.
        for (first, partition, core) in [
            (MAX_CORES - 1, 1, MAX_CORES),
            (usize::MAX - 1, 0, usize::MAX - 1),
            (usize::MAX, 0, usize::MAX),
        ] {
            match pinned(2, Some(first)).check_pins(true, Some(&all)) {
                Err(RuntimeError::Pin {
                    partition: refused,
                    core: at,
                    reason,
                }) => {
                    assert_eq!((refused, at), (partition, core));
                    assert!(reason.contains("1024"), "{reason}");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn the_threads_that_are_not_pinned_keep_to_the_processors_no_partition_has() {
        let allowed: CoreSet = (0..8).collect();
        assert_eq!(pinned(2, None).unpinned_cores(Some(&allowed)), None);
        assert_eq!(pinned(2, Some(0)).unpinned_cores(None), None);
        assert_eq!(
            pinned(3, Some(2)).unpinned_cores(Some(&allowed)),
            Some([0, 1, 5, 6, 7].into_iter().collect())
        );
        assert_eq!(
            pinned(8, Some(0)).unpinned_cores(Some(&allowed)),
            Some(CoreSet::new())
        );
    }

    #[test]
    fn nothing_is_kept_where_keep_off_names_no_processor_the_runtime_may_run_on() {
        let allowed: CoreSet = (0..8).collect();
        let mut cfg = pinned(2, None);
        cfg.keep_off = [8, 9].into_iter().collect();
        assert_eq!(cfg.unpinned_cores(Some(&allowed)), None);
        assert_eq!(cfg.kept_cores(Some(&allowed)), (None, None));
        cfg.keep_off = [7, 8].into_iter().collect();
        assert_eq!(cfg.unpinned_cores(Some(&allowed)), Some((0..7).collect()));
    }

    #[test]
    fn the_threads_that_are_not_pinned_keep_off_the_processors_they_are_told_to() {
        let allowed: CoreSet = (0..8).collect();
        let edges: CoreSet = [6, 7].into_iter().collect();
        let mut cfg = pinned(2, Some(0));
        cfg.keep_off = edges;
        let rest: CoreSet = [2, 3, 4, 5].into_iter().collect();
        assert_eq!(cfg.unpinned_cores(Some(&allowed)), Some(rest));
        assert_eq!(cfg.kept_cores(Some(&allowed)), (Some(rest), None));
        assert_eq!(cfg.check_pins(true, Some(&allowed)).unwrap(), None);
        // With the partitions not pinned, their threads keep off them too.
        let mut unpinned = pinned(2, None);
        unpinned.keep_off = edges;
        assert_eq!(
            unpinned.kept_cores(Some(&allowed)),
            (Some((0..6).collect()), None)
        );
        // A partition is not pinned to one of them.
        cfg.pin_from = Some(5);
        match cfg.check_pins(true, Some(&allowed)) {
            Err(RuntimeError::Pin {
                partition: 1,
                core: 6,
                reason,
            }) => assert!(
                reason.contains("keep_off") && reason.contains("6-7"),
                "{reason}"
            ),
            other => panic!("{other:?}"),
        }
        // Where nothing else is left, the threads share them.
        let mut full = pinned(6, Some(0));
        full.keep_off = edges;
        match full.kept_cores(Some(&allowed)) {
            (Some(kept), Some(("keep_off", why))) => {
                assert_eq!(kept, edges);
                assert!(why.contains("6-7"), "{why}");
            }
            other => panic!("{other:?}"),
        }
        // Where the partitions have every processor, all of them, as
        // without keep_off.
        assert_eq!(
            pinned(8, Some(0)).kept_cores(Some(&allowed)).0,
            Some(allowed)
        );
        assert_eq!(
            pinned(8, Some(0)).kept_cores(Some(&allowed)).1.unwrap().0,
            "pin_from"
        );
        // Where the system does not say, nothing is kept, and that is named
        // only where something was to be kept off.
        assert_eq!(pinned(2, Some(0)).kept_cores(None), (None, None));
        match unpinned.kept_cores(None) {
            (None, Some(("keep_off", why))) => assert!(why.contains("6-7"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_frugal_profile_is_the_default_and_chooses_the_default_settings() {
        let default = RuntimeConfig::default();
        assert_eq!(default.profile, Profile::Frugal);
        assert_eq!(default.call_spin, Duration::ZERO);
        assert_eq!(default.disk_spin, Duration::ZERO);
        assert!(
            !default.lock_memory
                && !default.prefault
                && !default.huge_pages
                && !default.local_memory
        );
        assert_eq!(
            format!("{default:?}"),
            format!("{:?}", RuntimeConfig::for_profile(Profile::Frugal))
        );
        let mut back = RuntimeConfig::for_profile(Profile::Latency);
        back.set_profile(Profile::Frugal);
        assert_eq!(format!("{default:?}"), format!("{back:?}"));
        assert!(default.check_profile(false).is_ok());
    }

    #[test]
    fn the_latency_profile_needs_pinned_partitions_and_a_system_that_pins() {
        let mut cfg = RuntimeConfig::for_profile(Profile::Latency);
        assert_eq!(cfg.profile, Profile::Latency);
        assert_eq!(cfg.call_spin, LATENCY_CALL_SPIN);
        assert_eq!(cfg.disk_spin, LATENCY_DISK_SPIN);
        assert!(cfg.lock_memory && cfg.prefault && cfg.huge_pages && cfg.local_memory);
        match cfg.check_profile(true) {
            Err(RuntimeError::Config(why)) => assert!(why.contains("pin_from"), "{why}"),
            other => panic!("{other:?}"),
        }
        cfg.pin_from = Some(3);
        assert!(cfg.check_profile(true).is_ok());
        match cfg.check_profile(false) {
            Err(RuntimeError::Pin {
                partition: 0,
                core: 3,
                reason,
            }) => assert!(reason.contains("cannot pin"), "{reason}"),
            other => panic!("{other:?}"),
        }
    }

    /// An application with tables is allowed with valid defaults and refused
    /// where it lacks snapshots, a loader, publish settings that agree or
    /// readers' times above zero, each refusal saying why; one with no tables
    /// is not checked.
    #[test]
    fn an_application_with_tables_is_refused_without_what_it_needs() {
        let cfg = RuntimeConfig::default();
        cfg.check_tables(true).unwrap();
        cfg.check_tables(false).unwrap();
        let why = |cfg: &RuntimeConfig| match cfg.check_tables(true) {
            Err(RuntimeError::Config(why)) => why,
            other => panic!("{other:?}"),
        };
        let mut other = cfg.clone();
        other.snapshot_every = 0;
        assert!(why(&other).contains("snapshot_every is 0"));
        let mut other = cfg.clone();
        other.loaders = 0;
        assert!(why(&other).contains("loaders is 0"));
        let mut other = cfg.clone();
        other.publish_floor = other.publish_gap + Duration::from_millis(1);
        assert!(why(&other).contains("publish_floor at most publish_gap"));
        for zero in 0..4 {
            let mut other = cfg.clone();
            *[
                &mut other.readers.view_hold,
                &mut other.readers.scan_hold,
                &mut other.readers.export_hold,
                &mut other.readers.view_check,
            ][zero] = Duration::ZERO;
            assert!(why(&other).contains("view_check must be more than zero"));
        }
    }

    #[test]
    fn a_system_that_cannot_pin_runs_the_partitions_unpinned_and_says_why() {
        let why = pinned(2, Some(5)).check_pins(false, None).unwrap().unwrap();
        assert!(why.contains("cannot pin"), "{why}");
        assert!(why.contains('5'), "{why}");
    }
}
