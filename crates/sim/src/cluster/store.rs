//! The store that keeps one replica's log and superblock on its simulated
//! disk (D317), with the phases of each operation spread over simulated
//! time, so that a crash can fall between any two of them. It is either of
//! two stores, as the group's configuration says ([`LogStore`]): the
//! cluster's batch store, a file for each batch, the one a runtime runs; or
//! the store that keeps the log in segments made ahead and written in place.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use zr_base::Rng;
use zr_cluster::{Boot, DiskDone, DiskOp, Found, FoundIncarnation, OpenReader};
use zr_core::{LogError, Nanos};
use zr_io::SimDisk;
pub(crate) use zr_store::batches::Held;
use zr_store::batches::{self, BatchStore};
pub use zr_store::batches::{BATCH_AT, BootStats, StoreStats, batch_file, batch_of};
use zr_store::segments::{
    self, Part, PartKind, SegmentConfig, SegmentCounters, SegmentStore, Shape, parts, segment_file,
    segment_of,
};
use zr_wal::batch::decode_replica_batch_header_mark;
use zr_wal::segments::{Anchor, Scanned, class_log_with, replica_frame_batch, scan_segment_lossy};
use zr_wal::{
    LogSecret, StoreKind, Superblock, SuperblockState, SuperblockWireVersions, verify_superblock,
};

use super::SIM_CLUSTER;

/// The directory of a replica's log on its disk.
pub const CLUSTER_LOG_DIR: &str = "log";

/// The directory of a replica's superblock on its disk.
pub const CLUSTER_META_DIR: &str = "meta";

/// The directory of a replica's snapshots on its disk: those its standby
/// saves, which the store reads for a peer that needs one, and the one it
/// receives from a peer.
pub const CLUSTER_SNAP_DIR: &str = "snap";

/// The setting that names the store of a new group.
const SETTING: &str = "ZR_SIM_STORE";
/// Optional setting enabling pooled segment reuse (`usize`, default `0`).
const SEG_REUSE_SETTING: &str = "ZR_SIM_SEG_REUSE";
/// Optional setting enabling stepped grouped appends (`0`/`1`, default off).
const SEG_GROUP_SETTING: &str = "ZR_SIM_SEG_GROUP";

fn segment_env_overrides() -> io::Result<(Option<usize>, Option<bool>)> {
    let reuse = match std::env::var_os(SEG_REUSE_SETTING) {
        None => None,
        Some(value) => Some(
            value
                .to_str()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "{SEG_REUSE_SETTING} is {value:?}, expected a non-negative integer"
                        ),
                    )
                })?,
        ),
    };
    let group = match std::env::var_os(SEG_GROUP_SETTING) {
        None => None,
        Some(value) => Some(match value.to_str() {
            Some("1" | "true" | "on") => true,
            Some("0" | "false" | "off") => false,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{SEG_GROUP_SETTING} is {value:?}, expected 1/true/on or 0/false/off"),
                ));
            }
        }),
    };
    Ok((reuse, group))
}

fn enqueue_contiguous_appends(
    store: &mut SegmentStore,
    queue: &mut VecDeque<(DiskOp, Option<SuperblockWireVersions>)>,
    steps: &mut Vec<Step>,
) {
    while matches!(queue.front(), Some((DiskOp::Append { .. }, _))) {
        let Some((DiskOp::Append { first, frame }, wv)) = queue.pop_front() else {
            break;
        };
        if store.enqueue_append(first, frame.clone()).is_ok() {
            let last =
                decode_replica_batch_header_mark(&frame).map_or(u64::MAX, |(h, _)| h.last().0);
            steps.push(Step::Writes { first, last });
        } else {
            queue.push_front((DiskOp::Append { first, frame }, wv));
            break;
        }
    }
}

/// Which store each replica of a group keeps its log in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogStore {
    /// A file for each batch: the store a runtime runs.
    Batches,
    /// Segments of this shape, made ahead and written in place. The shape
    /// is the same at every start of every replica of the group.
    Segments(Shape),
    /// Segments of `shape` with explicit pooled segment reuse and stepped
    /// grouped appends.
    SegmentsWith {
        /// Segment unit size, segment length, secret and cluster id.
        shape: Shape,
        /// Number of pooled `.rpool` spares kept across releases.
        reuse_segments: usize,
        /// Whether contiguous appends are grouped into one step.
        group_appends: bool,
    },
}

impl LogStore {
    /// The store the setting `ZR_SIM_STORE` names: a file for each batch
    /// if it is unset or `batches`, and segments of a shape drawn from
    /// `seed` if it is `segments`. Anything else is refused with a panic
    /// that names the setting.
    pub fn from_env(seed: u64) -> LogStore {
        let Some(value) = std::env::var_os(SETTING) else {
            return LogStore::Batches;
        };
        match value.to_str() {
            Some("batches") => LogStore::Batches,
            Some("segments") => LogStore::segments(seed),
            _ => panic!(
                "{SETTING} is {value:?}, which names no store: it is batches, for a file per batch, or segments"
            ),
        }
    }

    /// Segments of a shape drawn from `seed`: units of 4096 or 8192 bytes,
    /// 8 to 128 units to a segment, a secret of the seed's, pooled segment
    /// reuse (`0`, `2`, or `4`), and stepped grouped appends (`false` or
    /// `true`). Environment settings `ZR_SIM_SEG_REUSE` and `ZR_SIM_SEG_GROUP`
    /// override those two choices when set. Every choice is drawn apart from
    /// the group's others, so a seed runs as it does on the other store until
    /// the stores differ.
    pub fn segments(seed: u64) -> LogStore {
        let mut rng = Rng::new(seed ^ 0x5e67_e275_70be_d0c5);
        let unit = [4096, 4096, 8192][rng.below(3) as usize];
        let units = [8, 12, 32, 128][rng.below(4) as usize];
        let secret = LogSecret::new(rng.next_u64());
        let shape = Shape::new(unit, units, secret, SIM_CLUSTER)
            .expect("every shape drawn here is one the store of segments takes");
        let drawn_reuse = [0, 2, 4][rng.below(3) as usize];
        let drawn_group = rng.below(2) == 1;
        let (reuse_override, group_override) = segment_env_overrides().unwrap_or((None, None));
        LogStore::SegmentsWith {
            shape,
            reuse_segments: reuse_override.unwrap_or(drawn_reuse),
            group_appends: group_override.unwrap_or(drawn_group),
        }
    }

    /// The segment shape, if this store keeps its log in segments.
    pub fn shape(self) -> Option<Shape> {
        match self {
            LogStore::Batches => None,
            LogStore::Segments(shape) | LogStore::SegmentsWith { shape, .. } => Some(shape),
        }
    }

    /// Effective `(reuse_segments, group_appends)` options for a segment store.
    pub(crate) fn segment_options(self) -> io::Result<(usize, bool)> {
        let (reuse_override, group_override) = segment_env_overrides()?;
        match self {
            LogStore::Batches => Ok((0, false)),
            LogStore::Segments(_) => {
                Ok((reuse_override.unwrap_or(0), group_override.unwrap_or(false)))
            }
            LogStore::SegmentsWith {
                reuse_segments,
                group_appends,
                ..
            } => Ok((
                reuse_override.unwrap_or(reuse_segments),
                group_override.unwrap_or(group_appends),
            )),
        }
    }

    /// Short description of the store and its effective options for failure
    /// reports.
    pub(crate) fn summary(self) -> String {
        match self.shape() {
            None => "store batches".to_string(),
            Some(shape) => {
                let (reuse, group) = self.segment_options().unwrap_or((0, false));
                format!(
                    "store segments(unit={}, units={}, reuse={reuse}, group_appends={group})",
                    shape.unit(),
                    shape.segment_units()
                )
            }
        }
    }

    /// The largest batch the store takes, in bytes, if it takes fewer than
    /// a replica might send: a frame and what goes with it must fit a
    /// segment.
    pub fn max_batch_bytes(self) -> Option<usize> {
        self.shape().map(|shape| {
            // The segment's header, the mark at the head of the write,
            // and the three units kept free after every frame.
            let units = shape.segment_units().saturating_sub(5) as usize;
            units * shape.unit()
        })
    }
}

/// One store, with the operation under way on it, if one is. Each store is
/// boxed: both run to hundreds of bytes and differ by more than the
/// operation beside them.
enum Inner {
    Batches {
        store: Box<BatchStore>,
        pending: Option<batches::Pending>,
    },
    Segments {
        store: Box<SegmentStore>,
        pending: Option<segments::Pending>,
        group_appends: bool,
        grouping: bool,
        ready_dones: VecDeque<DiskDone>,
    },
}

/// In-flight superblock write: state, optional replacement group area, and
/// whether both copies are written.
type PendingSuperblock = (SuperblockState, Option<Arc<[u8]>>, bool);

/// One replica's store, while the replica runs.
pub struct ReplicaStore {
    inner: Inner,
    /// The disk, whose clock the store's steps move to the group's time,
    /// and whose stalls hold them up.
    disk: SimDisk,
    rng: Rng,
    latency: (Nanos, Nanos),
    queue: VecDeque<(DiskOp, Option<SuperblockWireVersions>)>,
    /// When the operation under way takes its next step, or gives its
    /// answer.
    due: Option<Nanos>,
    /// The answer of the operation under way, held while the calls of its
    /// last step take the time they stalled for.
    answer: Option<DiskDone>,
    /// The cut under way: the last position it keeps.
    cutting: Option<u64>,
    /// The range removal under way: the first and last positions it removes.
    removing: Option<(u64, u64)>,
    /// What it began or answered that the check of cuts follows, since
    /// this was last taken.
    steps: Vec<Step>,
    /// Whether the operation under way writes a batch over one that
    /// cannot be read.
    writing_over: bool,
    /// Whether the operation last reported was to write a batch over one
    /// that cannot be read.
    over: bool,
    /// The superblock write currently under way, if any: the state being
    /// written, the replacement group area if given, and whether it writes
    /// both copies.
    sb_writing: Option<PendingSuperblock>,
    /// The canonical group area bytes held durable by the superblock, if any.
    sb_area: Option<Arc<[u8]>>,
    /// The superblock state and generation last reported done by
    /// [`ReplicaStore::advance`].
    sb_answered: Option<(SuperblockState, u64)>,
    /// Whether the last answered superblock write carried a group area.
    sb_answered_with_area: bool,
    /// Whether the pending step is an un-park piece rather than a replica
    /// disk operation.
    tidying: bool,
    /// Whether the operation under way is an append.
    appending: bool,
    /// Whether one un-park piece is granted next after a reported append.
    grant_tidy: bool,
    /// Whether `DiskDone::Failed` has already been reported to the replica.
    failed_told: bool,
}

/// What a store began, or answered, that the check of cuts follows
/// ([`ClusterRule::Cut`](super::ClusterRule::Cut)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// A write of the batch from `first` to `last` began: an append, a
    /// repair, or a batch written over one that cannot be read. A batch
    /// whose header does not decode is taken to end at the end of every
    /// log.
    Writes {
        /// Its first position.
        first: u64,
        /// Its last position.
        last: u64,
    },
    /// The removal of every batch after `after` was answered.
    Cut {
        /// The last position kept.
        after: u64,
    },
    /// The removal of every batch after `after` failed, on the store of
    /// a file for each batch: it removed some of them, or all, and which of
    /// the removals a crash keeps is in doubt until the next start settles
    /// them.
    CutFailed {
        /// The last position it was to keep.
        after: u64,
    },
    /// The removal of every batch starting in `first..=last` was answered.
    Remove {
        /// The first position of the range removed.
        first: u64,
        /// The last position of the range removed.
        last: u64,
    },
    /// The removal of every batch starting in `first..=last` failed on the
    /// batch store: some or all of those batches may be gone after a crash.
    RemoveFailed {
        /// The first position of the range it was to remove.
        first: u64,
        /// The last position of the range it was to remove.
        last: u64,
    },
}

impl ReplicaStore {
    /// Formats the superblock of a new replica on `disk`, whose log is to
    /// be kept in `store`: view 0 of the cluster and partition given,
    /// written once so that both copies are whole (D310).
    pub fn format(
        disk: &SimDisk,
        store: LogStore,
        cluster_id: u64,
        partition: u32,
    ) -> io::Result<()> {
        let (log, meta) = (disk.dir(CLUSTER_LOG_DIR), disk.dir(CLUSTER_META_DIR));
        match store {
            LogStore::Batches => BatchStore::format(&*log, meta, cluster_id, partition),
            LogStore::Segments(_) | LogStore::SegmentsWith { .. } => {
                SegmentStore::format(&*log, meta, cluster_id, partition)
            }
        }
    }

    /// Formats the superblock of a new replica on `disk` with explicit initial
    /// `state` and format-4 group `area` persisted across both copies.
    pub fn format_with_area(
        disk: &SimDisk,
        store: LogStore,
        state: &SuperblockState,
        area: &[u8],
    ) -> io::Result<()> {
        let (log, meta) = (disk.dir(CLUSTER_LOG_DIR), disk.dir(CLUSTER_META_DIR));
        let kind = match store {
            LogStore::Batches => {
                if log.list()?.iter().any(|name| batch_of(name).is_some()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "a new replica's log directory holds batches",
                    ));
                }
                StoreKind::BatchFiles
            }
            LogStore::Segments(_) | LogStore::SegmentsWith { .. } => {
                if log.list()?.iter().any(|name| segment_of(name).is_some()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "a new replica's log directory holds segments",
                    ));
                }
                StoreKind::Segments
            }
        };
        let to_io = |err: LogError| match err {
            LogError::Io(e) => e,
            LogError::Corrupt { detail, .. } => io::Error::new(io::ErrorKind::InvalidData, detail),
            other => io::Error::other(other.to_string()),
        };
        let mut sb = Superblock::format(meta, state, kind).map_err(to_io)?;
        if !area.is_empty() {
            sb.begin_write(state, Some(area)).map_err(to_io)?;
            while sb.write_step().map_err(to_io)?.is_none() {}
        }
        log.sync()
    }

    /// Opens `store` on `disk` as a replica starts, and says what it found.
    /// Everything it reports is durable when this returns: a replica that
    /// started after its process died, with the machine still up, may find
    /// writes that were never synced, and acts on them.
    pub fn boot(
        disk: &SimDisk,
        store: LogStore,
        seed: u64,
        latency: (Nanos, Nanos),
    ) -> io::Result<(ReplicaStore, Boot, BootStats)> {
        let (log, meta) = (disk.dir(CLUSTER_LOG_DIR), disk.dir(CLUSTER_META_DIR));
        let snap = disk.dir(CLUSTER_SNAP_DIR);
        let (inner, boot, stats) = match store {
            LogStore::Batches => {
                let (mut store, boot, stats) = BatchStore::boot(log, meta)?;
                store.keep_snapshots(snap)?;
                store.track_held();
                let inner = Inner::Batches {
                    store: Box::new(store),
                    pending: None,
                };
                (inner, boot, stats)
            }
            LogStore::Segments(shape) | LogStore::SegmentsWith { shape, .. } => {
                let (reuse_segments, group_appends) = store.segment_options()?;
                let mut config = SegmentConfig {
                    reuse_segments,
                    data_sync_writes: true,
                    ..SegmentConfig::default()
                };
                if config.max_in_flight_bytes < shape.unit() {
                    config.max_in_flight_bytes = shape.unit();
                }
                let (mut store, boot, stats) =
                    SegmentStore::boot_with_config(log, meta, shape, config)?;
                store.keep_snapshots(snap)?;
                store.track_held();
                let inner = Inner::Segments {
                    store: Box::new(store),
                    pending: None,
                    group_appends,
                    grouping: false,
                    ready_dones: VecDeque::new(),
                };
                (inner, boot, stats)
            }
        };
        let sb_area = boot.area.clone();
        Ok((Self::wrap(inner, disk, seed, latency, sb_area), boot, stats))
    }

    /// Opens a segment-backed replica store with explicit [`SegmentConfig`]
    /// options (pooled segment reuse, data-sync writes, and grouped append
    /// bounds) and optional stepped append grouping.
    pub fn boot_segments_with_config(
        disk: &SimDisk,
        shape: Shape,
        config: SegmentConfig,
        group_appends: bool,
        seed: u64,
        latency: (Nanos, Nanos),
    ) -> io::Result<(ReplicaStore, Boot, BootStats)> {
        let (log, meta) = (disk.dir(CLUSTER_LOG_DIR), disk.dir(CLUSTER_META_DIR));
        let snap = disk.dir(CLUSTER_SNAP_DIR);
        let (mut store, boot, stats) = SegmentStore::boot_with_config(log, meta, shape, config)?;
        store.keep_snapshots(snap)?;
        store.track_held();
        let sb_area = boot.area.clone();
        let inner = Inner::Segments {
            store: Box::new(store),
            pending: None,
            group_appends,
            grouping: false,
            ready_dones: VecDeque::new(),
        };
        Ok((Self::wrap(inner, disk, seed, latency, sb_area), boot, stats))
    }

    fn wrap(
        inner: Inner,
        disk: &SimDisk,
        seed: u64,
        latency: (Nanos, Nanos),
        sb_area: Option<Arc<[u8]>>,
    ) -> ReplicaStore {
        ReplicaStore {
            inner,
            disk: disk.clone(),
            rng: Rng::new(seed),
            latency,
            queue: VecDeque::new(),
            due: None,
            answer: None,
            cutting: None,
            removing: None,
            steps: Vec::new(),
            writing_over: false,
            over: false,
            sb_writing: None,
            sb_area,
            sb_answered: None,
            sb_answered_with_area: false,
            tidying: false,
            appending: false,
            grant_tidy: false,
            failed_told: false,
        }
    }

    /// Takes an operation at time `now`. It starts at once if nothing else
    /// is under way.
    pub fn give(&mut self, op: DiskOp, now: Nanos) {
        self.give_with_wire_versions(op, None, now);
    }

    /// Takes an operation (and optional staged `ZRWV` wire versions for a
    /// superblock write) at time `now`.
    pub fn give_with_wire_versions(
        &mut self,
        op: DiskOp,
        wv: Option<SuperblockWireVersions>,
        now: Nanos,
    ) {
        if self.failed_told {
            return;
        }
        self.queue.push_back((op, wv));
        if self.due.is_none() {
            self.start_next(now);
        }
    }

    /// When the operation under way takes its next step, if one is.
    pub fn due(&self) -> Option<Nanos> {
        self.due
    }

    /// Whether the store has stopped after a failure.
    pub fn stopped(&self) -> bool {
        match &self.inner {
            Inner::Batches { store, .. } => store.stopped(),
            Inner::Segments { store, .. } => store.stopped(),
        }
    }

    /// What the store has done.
    pub fn stats(&self) -> &StoreStats {
        match &self.inner {
            Inner::Batches { store, .. } => store.stats(),
            Inner::Segments { store, .. } => store.stats(),
        }
    }

    /// What only the store of segments counts; nothing for a file per
    /// batch.
    pub fn counters(&self) -> SegmentCounters {
        match &self.inner {
            Inner::Batches { .. } => SegmentCounters::default(),
            Inner::Segments { store, .. } => store.counters().clone(),
        }
    }

    /// Opens readers of the log this store keeps. A reader of segments
    /// finds its batches through the store's own index, so it is to be
    /// opened from the store that runs, and not used once it is gone.
    pub fn opener(&self) -> OpenReader {
        match &self.inner {
            Inner::Batches { store, .. } => store.opener(),
            Inner::Segments { store, .. } => store.opener(),
        }
    }

    /// The changes in which batches it holds durable since this was last
    /// called.
    pub(crate) fn take_held(&mut self) -> Vec<Held> {
        match &mut self.inner {
            Inner::Batches { store, .. } => store.take_held(),
            Inner::Segments { store, .. } => store.take_held(),
        }
    }

    /// What it began or answered that the check of cuts follows, since
    /// this was last called.
    pub(crate) fn take_steps(&mut self) -> Vec<Step> {
        std::mem::take(&mut self.steps)
    }

    /// Whether the operation last reported by [`ReplicaStore::advance`]
    /// was to write a batch over one that cannot be read.
    pub(crate) fn wrote_over(&self) -> bool {
        self.over
    }

    /// The generation of the superblock state held durable.
    pub fn superblock_generation(&self) -> u64 {
        match &self.inner {
            Inner::Batches { store, .. } => store.superblock_generation(),
            Inner::Segments { store, .. } => store.superblock_generation(),
        }
    }

    /// The superblock state held durable.
    pub fn superblock_state(&self) -> &SuperblockState {
        match &self.inner {
            Inner::Batches { store, .. } => store.superblock_state(),
            Inner::Segments { store, .. } => store.superblock_state(),
        }
    }

    /// The canonical group area bytes currently held durable by the
    /// superblock, if any.
    pub fn superblock_area(&self) -> Option<&[u8]> {
        self.sb_area.as_deref()
    }

    /// Whether a superblock write is currently under way, and if so whether
    /// it writes both copies (`true`) or only the commit point (`false`).
    pub fn superblock_in_flight(&self) -> Option<bool> {
        self.sb_writing.as_ref().map(|(_, _, two_copy)| *two_copy)
    }

    /// Incarnation-marked entries decoded intact at boot, in ascending
    /// position order.
    pub fn boot_incarnations(&self) -> &[FoundIncarnation] {
        match &self.inner {
            Inner::Batches { store, .. } => store.boot_incarnations(),
            Inner::Segments { store, .. } => store.boot_incarnations(),
        }
    }

    /// Persisted `ZRWV` wire version bounds found in the superblock at boot
    /// (or updated by subsequent superblock writes), if any.
    pub fn stored_wire_versions(&self) -> Option<SuperblockWireVersions> {
        match &self.inner {
            Inner::Batches { store, .. } => store.stored_wire_versions(),
            Inner::Segments { store, .. } => store.stored_wire_versions(),
        }
    }

    /// Stages `wv` so the next superblock write persists it in both copies of
    /// the superblock.
    pub fn set_wire_versions(&mut self, wv: SuperblockWireVersions) {
        let _ = match &mut self.inner {
            Inner::Batches { store, .. } => store.set_wire_versions(wv),
            Inner::Segments { store, .. } => store.set_wire_versions(wv),
        };
    }

    /// Every superblock state currently durable, in flight, or queued on this
    /// store, used to verify the exposure ordering rule before any memory
    /// acknowledgement.
    pub fn superblock_states(&self) -> Vec<SuperblockState> {
        let mut states = Vec::with_capacity(2 + self.queue.len());
        states.push(*self.superblock_state());
        if let Some((in_flight, _, _)) = &self.sb_writing {
            states.push(*in_flight);
        }
        for (op, _) in &self.queue {
            match op {
                DiskOp::Superblock(state) | DiskOp::SuperblockWithArea(state, _) => {
                    states.push(*state);
                }
                _ => {}
            }
        }
        states
    }

    /// Whether any disk operation is currently running or queued on this store.
    pub fn has_pending_ops(&self) -> bool {
        self.due.is_some() || !self.queue.is_empty()
    }

    /// Takes the superblock state and generation of the write last reported
    /// done by [`ReplicaStore::advance`], if any.
    pub(crate) fn take_sb_answered(&mut self) -> Option<(SuperblockState, u64)> {
        self.sb_answered.take()
    }

    /// Whether the last answered superblock write carried an explicit group
    /// area payload.
    pub fn last_sb_wrote_area(&self) -> bool {
        self.sb_answered_with_area
    }

    fn is_group_active(&self) -> bool {
        matches!(
            &self.inner,
            Inner::Segments {
                grouping,
                ready_dones,
                ..
            } if *grouping || !ready_dones.is_empty()
        )
    }

    fn finish_group_done(&mut self, done: DiskDone, now: Nanos) -> Option<DiskDone> {
        self.over = false;
        self.sb_answered_with_area = false;
        self.sb_answered = None;
        if done == DiskDone::Failed {
            self.failed_told = true;
            self.queue.clear();
            if let Inner::Segments {
                grouping,
                ready_dones,
                ..
            } = &mut self.inner
            {
                *grouping = false;
                ready_dones.clear();
            }
            self.due = None;
            return Some(DiskDone::Failed);
        }
        let (more_ready, still_grouping) = match &self.inner {
            Inner::Segments {
                grouping,
                ready_dones,
                ..
            } => (!ready_dones.is_empty(), *grouping),
            Inner::Batches { .. } => (false, false),
        };
        if more_ready {
            self.due = Some(now);
        } else if still_grouping {
            self.due = Some(now + self.delay());
        } else {
            self.due = None;
            self.grant_tidy = true;
            self.start_next(now);
        }
        Some(done)
    }

    fn advance_group(&mut self, now: Nanos) -> Option<DiskDone> {
        let cached = match &mut self.inner {
            Inner::Segments { ready_dones, .. } => ready_dones.pop_front(),
            Inner::Batches { .. } => None,
        };
        if let Some(done) = cached {
            return self.finish_group_done(done, now);
        }
        self.disk.clock().advance_to(now);
        let before = self.disk.stats().stalled_nanos;
        let (empty, still_grouping) = match &mut self.inner {
            Inner::Segments {
                store,
                grouping,
                ready_dones,
                ..
            } => {
                if !store.stopped() {
                    enqueue_contiguous_appends(store, &mut self.queue, &mut self.steps);
                }
                let step = store.step_appends();
                ready_dones.extend(step.done.into_iter().map(|(_, d)| d));
                *grouping = step.active;
                (ready_dones.is_empty(), *grouping)
            }
            Inner::Batches { .. } => (true, false),
        };
        let stalled = self.disk.stats().stalled_nanos - before;
        if empty {
            if still_grouping {
                self.due = Some(now + stalled + self.delay());
            } else {
                self.due = None;
                self.start_next(now);
            }
            return None;
        }
        if stalled > 0 {
            self.due = Some(now + stalled);
            return None;
        }
        let done = match &mut self.inner {
            Inner::Segments { ready_dones, .. } => ready_dones.pop_front(),
            Inner::Batches { .. } => None,
        }?;
        self.finish_group_done(done, now)
    }

    /// Takes the next step of the operation under way, which is due at or
    /// before `now`. Returns its report if it is done, once the calls of
    /// its last step have taken the time they stalled for; the next
    /// operation then starts at once. A step whose calls stalled comes that
    /// much later, as does a write the disk takes its time over, and a
    /// write that hangs holds the operation for as long as the store runs.
    pub fn advance(&mut self, now: Nanos) -> Option<DiskDone> {
        self.due?;
        if self.is_group_active() {
            return self.advance_group(now);
        }
        let done = match self.answer.take() {
            Some(done) => done,
            None => {
                let (stepped, stalled) = self.on_disk(now, |inner| match inner {
                    Inner::Batches { store, pending, .. } => {
                        pending.as_mut().map(|p| store.step(p))
                    }
                    Inner::Segments { store, pending, .. } => {
                        pending.as_mut().map(|p| store.step(p))
                    }
                });
                match stepped.flatten() {
                    None => {
                        self.due = Some(now + stalled + self.delay());
                        return None;
                    }
                    Some(done) if stalled > 0 => {
                        self.answer = Some(done);
                        self.due = Some(now + stalled);
                        return None;
                    }
                    Some(done) => done,
                }
            }
        };
        match &mut self.inner {
            Inner::Batches { pending, .. } => *pending = None,
            Inner::Segments { pending, .. } => *pending = None,
        }
        self.due = None;
        if std::mem::take(&mut self.tidying) {
            if done == DiskDone::Failed {
                self.grant_tidy = false;
            }
            self.start_next(now);
            return None;
        }
        self.grant_tidy = std::mem::take(&mut self.appending) && done == DiskDone::Done;
        self.over = std::mem::take(&mut self.writing_over);
        self.sb_answered_with_area = false;
        self.sb_answered = match (self.sb_writing.take(), &done) {
            (Some((state, area, _)), DiskDone::Done) => {
                if let Some(area) = area {
                    self.sb_area = Some(area);
                    self.sb_answered_with_area = true;
                }
                Some((state, self.superblock_generation()))
            }
            _ => None,
        };
        if let Some(after) = self.cutting.take() {
            match (&done, &self.inner) {
                (DiskDone::Done, _) => self.steps.push(Step::Cut { after }),
                // A cut on segments that fails is left to that store's own
                // checks.
                (DiskDone::Failed, Inner::Batches { .. }) => {
                    self.steps.push(Step::CutFailed { after });
                }
                _ => {}
            }
        }
        if let Some((first, last)) = self.removing.take() {
            match (&done, &self.inner) {
                (DiskDone::Done, _) => self.steps.push(Step::Remove { first, last }),
                (DiskDone::Failed, Inner::Batches { .. }) => {
                    self.steps.push(Step::RemoveFailed { first, last });
                }
                _ => {}
            }
        }
        if done == DiskDone::Failed {
            self.failed_told = true;
            self.queue.clear();
        } else {
            self.start_next(now);
        }
        Some(done)
    }

    /// Runs `call` on the store at time `now`, with the disk's clock moved
    /// up to it first, and says how long the disk's calls stalled.
    fn on_disk<T>(&mut self, now: Nanos, call: impl FnOnce(&mut Inner) -> T) -> (T, Nanos) {
        self.disk.clock().advance_to(now);
        let before = self.disk.stats().stalled_nanos;
        let out = call(&mut self.inner);
        (out, self.disk.stats().stalled_nanos - before)
    }

    fn delay(&mut self) -> Nanos {
        let (lo, hi) = self.latency;
        let lo = lo.max(1);
        self.rng.range(lo, hi.max(lo))
    }

    /// Starts the next operation: its first writes reach the cache now.
    /// Grants one un-park piece after each reported append, and runs pieces
    /// back to back while nothing is queued.
    fn start_next(&mut self, now: Nanos) {
        if (std::mem::take(&mut self.grant_tidy) || self.queue.is_empty()) && self.start_tidy(now) {
            return;
        }
        let Some((op, staged_wv)) = self.queue.pop_front() else {
            return;
        };
        let op = if !self.stopped()
            && matches!(
                &self.inner,
                Inner::Segments {
                    group_appends: true,
                    ..
                }
            )
            && let DiskOp::Append { first, frame } = op
        {
            self.disk.clock().advance_to(now);
            let before = self.disk.stats().stalled_nanos;
            let enqueued = match &mut self.inner {
                Inner::Segments {
                    store,
                    grouping,
                    ready_dones,
                    ..
                } => {
                    if store.enqueue_append(first, frame.clone()).is_ok() {
                        let last = decode_replica_batch_header_mark(&frame)
                            .map_or(u64::MAX, |(h, _)| h.last().0);
                        self.steps.push(Step::Writes { first, last });
                        enqueue_contiguous_appends(store, &mut self.queue, &mut self.steps);
                        let step = store.step_appends();
                        ready_dones.extend(step.done.into_iter().map(|(_, d)| d));
                        *grouping = step.active;
                        true
                    } else {
                        false
                    }
                }
                Inner::Batches { .. } => false,
            };
            if enqueued {
                let stalled = self.disk.stats().stalled_nanos - before;
                self.due = Some(now + stalled + self.delay());
                return;
            }
            DiskOp::Append { first, frame }
        } else {
            op
        };
        if let Some(wv) = staged_wv {
            self.set_wire_versions(wv);
        }
        self.appending = matches!(op, DiskOp::Append { .. });
        self.writing_over = matches!(op, DiskOp::Overwrite { .. });
        self.sb_writing = match &op {
            DiskOp::Superblock(next) => {
                let cur = self.superblock_state();
                let relied_eq = next.cluster_id == cur.cluster_id
                    && next.partition == cur.partition
                    && next.view == cur.view
                    && next.voted_view == cur.voted_view
                    && next.base == cur.base
                    && next.base_chain_hash == cur.base_chain_hash
                    && next.recovering == cur.recovering
                    && next.exposed == cur.exposed
                    && next.q_rec == cur.q_rec
                    && next.incarnation == cur.incarnation
                    && next.incarnation_at == cur.incarnation_at
                    && next.read_only_fence == cur.read_only_fence;
                let two_copy = self.superblock_generation() == 0
                    || next.recovering
                    || !relied_eq
                    || staged_wv.is_some();
                Some((*next, None, two_copy))
            }
            DiskOp::SuperblockWithArea(next, area) => Some((*next, Some(Arc::clone(area)), true)),
            _ => None,
        };
        if !self.stopped() {
            match &op {
                DiskOp::Append { first, frame }
                | DiskOp::Replace { first, frame }
                | DiskOp::Overwrite { first, frame } => {
                    let last = decode_replica_batch_header_mark(frame)
                        .map_or(u64::MAX, |(h, _)| h.last().0);
                    self.steps.push(Step::Writes {
                        first: *first,
                        last,
                    });
                }
                DiskOp::Truncate { after } => self.cutting = Some(*after),
                DiskOp::Remove { first, last } => self.removing = Some((*first, *last)),
                _ => {}
            }
        }
        let ((), stalled) = self.on_disk(now, |inner| match inner {
            Inner::Batches { store, pending, .. } => *pending = Some(store.begin(op)),
            Inner::Segments { store, pending, .. } => *pending = Some(store.begin(op)),
        });
        self.due = Some(now + stalled + self.delay());
    }

    /// Starts one background un-park piece if the segment store has one.
    fn start_tidy(&mut self, now: Nanos) -> bool {
        let (started, stalled) = self.on_disk(now, |inner| match inner {
            Inner::Batches { .. } => false,
            Inner::Segments { store, pending, .. } => match store.begin_tidy() {
                Some(p) => {
                    *pending = Some(p);
                    true
                }
                None => false,
            },
        });
        if started {
            self.tidying = true;
            self.due = Some(now + stalled + self.delay());
        }
        started
    }
}

/// Makes `boot` the report of a store that tells where a batch starts only
/// by the batch's header. Such a store cannot tell two neighbouring batches
/// apart once both headers are lost, so a run of them becomes one batch
/// without a header, which may go on past the superblock's commit point.
/// The last batch of the log stays by itself, since a report has no way to
/// say where a run at the end of the log ends.
pub(crate) fn runs_as_one(boot: &mut Boot) {
    let last = boot.batches.last().map(|b| b.first);
    let mut after_lost = false;
    boot.batches.retain(|b| {
        let joins = after_lost && b.header.is_none() && Some(b.first) != last;
        after_lost = b.header.is_none();
        !joins
    });
}

/// How many batches without a header in `boot` go on past the superblock's
/// commit point. A batch ends there in every log, so each is a run.
pub(crate) fn across_commit(boot: &Boot) -> u64 {
    let Some(c) = boot.superblock.map(|sb| sb.commit_lsn.0) else {
        return 0;
    };
    let across = boot
        .batches
        .windows(2)
        .filter(|w| w[0].header.is_none() && w[0].first <= c && w[1].first > c + 1)
        .count();
    across as u64
}

/// How many batches `boot` reports joined to the batch before them, in runs
/// of batches without a header: k - 1 for a run of k. The batches of a run
/// are those `archive`, every batch a store was given by chain hash, holds
/// on the chain that ends at the last batch reported with a header. A run
/// after that batch is not counted, nor is the last batch of the log, whose
/// end a report does not say.
pub(crate) fn joined(boot: &Boot, archive: &BTreeMap<u64, Bytes>) -> u64 {
    let lost = |b: &Found| b.header.is_none();
    let Some(low) = boot.batches.iter().find(|b| lost(b)).map(|b| b.first) else {
        return 0;
    };
    let Some(last) = boot.batches.iter().rev().find_map(|b| b.header) else {
        return 0;
    };
    // The first positions of the batches on the chain, from the last one
    // with a header down to the first run.
    let mut firsts = BTreeSet::new();
    let mut hash = last.parent;
    while let Some((h, _)) = archive
        .get(&hash)
        .and_then(|b| decode_replica_batch_header_mark(b).ok())
    {
        if h.first.0 < low || !firsts.insert(h.first.0) {
            break;
        }
        hash = h.parent;
    }
    boot.batches
        .windows(2)
        .filter(|w| lost(&w[0]))
        .map(|w| {
            let k = firsts.range(w[0].first..w[1].first).count() as u64;
            k.saturating_sub(1)
        })
        .sum()
}

/// Where one frame lies in the files of a log of segments.
#[derive(Clone, Debug)]
pub(crate) struct FrameAt {
    /// The first position of its batch.
    pub(crate) first: u64,
    /// The sequence number of its segment.
    pub(crate) seq: u64,
    /// The offset of its first byte in the segment's file.
    pub(crate) at: u64,
    /// The offset after its header and body.
    pub(crate) body_end: u64,
    /// The offset after its padding.
    pub(crate) end: u64,
    /// The offset of the first copy of its header in a mark of the same
    /// file, if one is there.
    pub(crate) copy: Option<u64>,
}

/// The sequence numbers of the files of segments on `disk`, in order.
fn segment_files(disk: &SimDisk) -> Vec<u64> {
    let mut seqs: Vec<u64> = disk
        .dir(CLUSTER_LOG_DIR)
        .list()
        .unwrap_or_default()
        .iter()
        .filter_map(|name| segment_of(name))
        .collect();
    seqs.sort_unstable();
    seqs
}

/// The files of segments of `shape` on `disk`, in order, each with its
/// sequence number and its parts as [`parts`] reads them now.
pub(crate) fn parts_on(disk: &SimDisk, shape: Shape) -> Vec<(u64, Vec<Part>)> {
    segment_files(disk)
        .into_iter()
        .map(|seq| {
            let bytes = disk
                .read_file(CLUSTER_LOG_DIR, &segment_file(seq))
                .unwrap_or_default();
            (seq, parts(shape, seq, &bytes))
        })
        .collect()
}

/// The frames on `disk` in the files of segments of `shape`, in order of
/// file and of place in it, each found by its own header or by a copy of
/// it, as a read would see the files now.
pub(crate) fn frames_on(disk: &SimDisk, shape: Shape) -> Vec<FrameAt> {
    let mut frames: Vec<FrameAt> = Vec::new();
    for (seq, parts) in parts_on(disk, shape) {
        let from = frames.len();
        let mut copies: Vec<(u64, u64)> = Vec::new();
        for part in parts {
            let end = part.at + part.len;
            match part.kind {
                PartKind::FrameHeader { first } => frames.push(FrameAt {
                    first,
                    seq,
                    at: part.at,
                    body_end: end,
                    end,
                    copy: None,
                }),
                PartKind::Body { first } | PartKind::Padding { first } => {
                    if let Some(f) = frames[from..].last_mut().filter(|f| f.first == first) {
                        f.end = end;
                        if matches!(part.kind, PartKind::Body { .. }) {
                            f.body_end = end;
                        }
                    }
                }
                PartKind::HeaderCopy { first } => copies.push((first, part.at)),
                _ => {}
            }
        }
        for (first, at) in copies {
            if let Some(f) = frames[from..]
                .iter_mut()
                .find(|f| f.first == first && f.copy.is_none())
            {
                f.copy = Some(at);
            }
        }
    }
    let seqs = segment_files(disk);
    let mut scans = Vec::with_capacity(seqs.len());
    for &seq in &seqs {
        let bytes = disk
            .read_file(CLUSTER_LOG_DIR, &segment_file(seq))
            .unwrap_or_default();
        let scan = scan_segment_lossy(
            shape.layout(),
            shape.segment_units(),
            seq,
            bytes.len() as u64,
            u64::MAX,
            |at, buf| -> Result<(), std::convert::Infallible> {
                let from = usize::try_from(at).unwrap_or(usize::MAX).min(bytes.len());
                let to = from.saturating_add(buf.len()).min(bytes.len());
                buf[..to - from].copy_from_slice(&bytes[from..to]);
                buf[to - from..].fill(0);
                Ok(())
            },
        );
        scans.push(scan);
    }
    let empty = scans.iter().take_while(|s| s.units == 0).count();
    scans.drain(..empty);
    let is_blank = |s: &Scanned| s.units == 0 || s.is_zero();
    if let Some(first_live) = scans.iter().position(|s| !is_blank(s)) {
        if let Some(gap) = (0..first_live)
            .rev()
            .find(|&i| scans[i].seq.checked_add(1) != Some(scans[i + 1].seq))
        {
            scans.drain(..=gap);
        }
        if let Some(last_live) = scans.iter().rposition(|s| !is_blank(s))
            && let Some(gap) = (last_live..scans.len().saturating_sub(1))
                .find(|&i| scans[i].seq.checked_add(1) != Some(scans[i + 1].seq))
        {
            scans.drain((gap + 1)..);
        }
    } else if scans
        .windows(2)
        .any(|w| w[0].seq.checked_add(1) != Some(w[1].seq))
    {
        scans.clear();
    }
    let anchor = disk
        .undisturbed(|| verify_superblock(&*disk.dir(CLUSTER_META_DIR)))
        .ok()
        .and_then(|sbr| sbr.active)
        .filter(|&(_, generation, state, _)| generation > 0 && state.cluster_id == SIM_CLUSTER)
        .map_or_else(Anchor::default, |(_, _, state, _)| Anchor {
            base: state.base.0,
            base_hash: Some(state.base_chain_hash),
            commit: (!state.recovering).then_some((state.commit_lsn.0, state.commit_chain_hash)),
        });
    if let Ok(classed) = class_log_with(shape.layout(), shape.segment_units(), &scans, &anchor) {
        let unit = shape.unit() as u64;
        let live: BTreeSet<(u64, u64, u64)> = classed
            .batches
            .iter()
            .map(|b| (scans[b.seg].seq, u64::from(b.at) * unit, b.first))
            .collect();
        frames.retain(|f| f.first <= anchor.base || live.contains(&(f.seq, f.at, f.first)));
    }
    frames
}

/// The first positions of the batches on `disk`, a replica's whose log is
/// kept in `store`, in order: the names of the files of a file per batch,
/// and the frames found in segments.
pub(crate) fn firsts_on(disk: &SimDisk, store: LogStore) -> Vec<u64> {
    let mut firsts: Vec<u64> = match store {
        LogStore::Batches => disk
            .dir(CLUSTER_LOG_DIR)
            .list()
            .unwrap_or_default()
            .iter()
            .filter_map(|name| batch_of(name))
            .collect(),
        LogStore::Segments(shape) | LogStore::SegmentsWith { shape, .. } => {
            frames_on(disk, shape).iter().map(|f| f.first).collect()
        }
    };
    firsts.sort_unstable();
    firsts.dedup();
    firsts
}

/// The length of the file of the batch at `first` on `disk`, a replica's
/// whose log is kept in `store`, or the length it would have in the batch
/// store: [`BATCH_AT`] and the batch. 0 if the disk holds no such batch.
pub(crate) fn file_len(disk: &SimDisk, store: LogStore, first: u64) -> u64 {
    match store {
        LogStore::Batches => disk
            .read_file(CLUSTER_LOG_DIR, &batch_file(first))
            .map_or(0, |b| b.len() as u64),
        LogStore::Segments(shape) | LogStore::SegmentsWith { shape, .. } => frames_on(disk, shape)
            .iter()
            .find(|f| f.first == first)
            .map_or(0, |f| BATCH_AT + (f.body_end - f.at)),
    }
}

/// The batches on `disk`, a replica's whose log is kept in `store`, in
/// order: for each, its first position as the disk tells it, and the batch
/// as replicas send it, or why its frame cannot be one.
pub(crate) fn batches_on(disk: &SimDisk, store: LogStore) -> Vec<(u64, Result<Vec<u8>, String>)> {
    match store {
        LogStore::Batches => firsts_on(disk, store)
            .into_iter()
            .map(|first| {
                let bytes = disk
                    .read_file(CLUSTER_LOG_DIR, &batch_file(first))
                    .unwrap_or_default();
                let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]).to_vec();
                (first, Ok(frame))
            })
            .collect(),
        LogStore::Segments(shape) | LogStore::SegmentsWith { shape, .. } => {
            let mut out = Vec::new();
            let mut file: Option<(u64, Vec<u8>)> = None;
            for f in frames_on(disk, shape) {
                if file.as_ref().is_none_or(|(seq, _)| *seq != f.seq) {
                    let bytes = disk
                        .read_file(CLUSTER_LOG_DIR, &segment_file(f.seq))
                        .unwrap_or_default();
                    file = Some((f.seq, bytes));
                }
                let bytes = file.as_ref().map_or(&[][..], |(_, b)| &b[..]);
                let frame = bytes.get(f.at as usize..f.end as usize).unwrap_or(&[]);
                let batch = replica_frame_batch(frame, shape.layout()).ok_or_else(|| {
                    format!(
                        "its frame at byte {} of segment {} does not check",
                        f.at, f.seq
                    )
                });
                out.push((f.first, batch));
            }
            out
        }
    }
}

/// Where byte `offset` of the batch at `first` lies on `disk`, a replica's
/// whose log is kept in `store`: the file, and the offset in it. The offset
/// is that of the file of the batch store: bytes from [`BATCH_AT`] on are
/// those of the batch, and the first 48 bytes those of the copy of its
/// header the store keeps. In segments the copy is the one in the mark
/// that covers the frame, and the bytes between have no place. `None` if
/// the byte has none.
pub(crate) fn place_of(
    disk: &SimDisk,
    store: LogStore,
    first: u64,
    offset: u64,
) -> Option<(String, u64)> {
    let Some(shape) = store.shape() else {
        return Some((batch_file(first), offset));
    };
    let f = frames_on(disk, shape)
        .into_iter()
        .find(|f| f.first == first)?;
    let at = if offset >= BATCH_AT {
        let k = offset - BATCH_AT;
        (k < f.body_end - f.at).then_some(f.at + k)?
    } else if offset < 48 {
        f.copy? + offset
    } else {
        return None;
    };
    Some((segment_file(f.seq), at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{Lsn, Records};
    use zr_io::SimClock;
    use zr_wal::{SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, encode_batch};

    /// The tests below are of the batch store's files.
    const STORE: LogStore = LogStore::Batches;

    fn frame(first: u64, parent: u64, payloads: &[&[u8]]) -> (Bytes, u64) {
        let mut records = Records::new();
        for p in payloads {
            records.push(p);
        }
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(first), 1, parent, &records);
        (Bytes::from(out), hash)
    }

    fn disk() -> SimDisk {
        let disk = SimDisk::new(3, SimClock::new(0));
        ReplicaStore::format(&disk, STORE, 9, 0).unwrap();
        disk
    }

    fn boot(disk: &SimDisk) -> io::Result<(ReplicaStore, Boot, BootStats)> {
        ReplicaStore::boot(disk, STORE, 1, (10, 100))
    }

    /// Runs every operation given to completion and returns the reports.
    fn finish(store: &mut ReplicaStore) -> Vec<DiskDone> {
        let mut now = 0;
        let mut done = Vec::new();
        while let Some(due) = store.due() {
            now = now.max(due);
            if let Some(d) = store.advance(now) {
                done.push(d);
            }
        }
        done
    }

    #[test]
    fn a_completed_append_survives_a_crash_and_reads_back() {
        let disk = disk();
        let (mut store, boot_found, _) = boot(&disk).unwrap();
        assert!(boot_found.batches.is_empty());
        assert!(
            boot_found.superblock.is_some(),
            "a formatted superblock is trusted"
        );
        let (a, ha) = frame(1, 0, &[b"one", b"two"]);
        let (b, _) = frame(3, ha, &[b"three"]);
        store.give(
            DiskOp::Append {
                first: 1,
                frame: a.clone(),
            },
            0,
        );
        store.give(DiskOp::Append { first: 3, frame: b }, 0);
        store.give(DiskOp::Read { first: 1 }, 0);
        let done = finish(&mut store);
        assert_eq!(
            done,
            vec![DiskDone::Done, DiskDone::Done, DiskDone::Read(Some(a))]
        );
        drop(store);
        disk.crash();
        let (_, found, stats) = boot(&disk).unwrap();
        assert_eq!(found.batches.len(), 2);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats, BootStats::default());
    }

    #[test]
    fn an_append_that_never_completed_is_dropped_and_a_damaged_batch_is_faulty() {
        let disk = disk();
        let (mut store, _, _) = boot(&disk).unwrap();
        let (a, ha) = frame(1, 0, &[&[7u8; 900]]);
        store.give(DiskOp::Append { first: 1, frame: a }, 0);
        finish(&mut store);
        drop(store);
        // The next append, as a crash left it: its temporary `.part` file is
        // there with part of the batch, never renamed to `.frame`.
        let (b, _) = frame(2, ha, &[&[8u8; 900]]);
        let part = format!("{:020}.part", 2);
        let log = disk.dir(CLUSTER_LOG_DIR);
        let mut file = log.create(&part).unwrap();
        file.write_at(BATCH_AT, &b[..700]).unwrap();
        file.sync().unwrap();
        log.sync().unwrap();
        drop(file);
        // Damage to the body of the batch that completed.
        assert!(disk.corrupt(CLUSTER_LOG_DIR, &batch_file(1), 600, 0x04));
        disk.crash();
        let (_, found, stats) = boot(&disk).unwrap();
        assert_eq!(found.batches.len(), 1);
        let one = &found.batches[0];
        assert_eq!((one.first, one.intact), (1, false));
        assert_eq!(one.header.map(|h| h.first), Some(Lsn(1)));
        assert_eq!((stats.faulty, stats.dropped), (1, 1));
        assert!(!disk.durable_names(CLUSTER_LOG_DIR).contains(&part));
        assert!(!disk.durable_names(CLUSTER_LOG_DIR).contains(&batch_file(2)));
    }

    #[test]
    fn a_batch_file_never_renamed_is_removed_at_start_and_nothing_is_written_to_a_named_one() {
        let disk = disk();
        let (mut store, _, _) = boot(&disk).unwrap();
        let (a, _) = frame(1, 0, &[b"one"]);
        store.give(
            DiskOp::Append {
                first: 1,
                frame: a.clone(),
            },
            0,
        );
        // The process dies right after begin, before the part is renamed: the
        // start removes the temporary part and drops the incomplete append.
        drop(store);
        let (mut store, found, stats) = boot(&disk).unwrap();
        assert!(found.batches.is_empty());
        assert_eq!((stats.dropped, stats.recorded), (1, 0));
        // Once the first phase syncs and renames the part to `.frame`, a cache
        // start settles the name without rewriting any batch file.
        store.give(DiskOp::Append { first: 1, frame: a }, 0);
        let due = store.due().expect("phase 1 scheduled");
        assert!(store.advance(due).is_none());
        drop(store);
        let (_, found, stats) = boot(&disk).unwrap();
        assert_eq!(found.batches.len(), 1);
        assert!(found.batches[0].intact);
        assert_eq!(stats.recorded, 0);
        // What the start reported is durable.
        disk.crash();
        let (_, found, stats) = boot(&disk).unwrap();
        assert!(found.batches[0].intact);
        assert_eq!(stats.recorded, 0);
    }

    #[test]
    fn truncation_removes_from_the_top_and_a_failed_write_stops_the_store() {
        let disk = disk();
        let (mut store, _, _) = boot(&disk).unwrap();
        let mut parent = 0;
        for first in 1..=4 {
            let (f, h) = frame(first, parent, &[b"x"]);
            parent = h;
            store.give(DiskOp::Append { first, frame: f }, 0);
        }
        store.give(DiskOp::Truncate { after: 2 }, 0);
        let done = finish(&mut store);
        assert_eq!(done.len(), 5);
        let mut names = disk.durable_names(CLUSTER_LOG_DIR);
        names.sort();
        assert_eq!(names, vec![batch_file(1), batch_file(2)]);

        disk.fail_next_writes_in(CLUSTER_META_DIR, 1);
        store.give(DiskOp::Superblock(SuperblockState::default()), 0);
        store.give(DiskOp::Read { first: 1 }, 0);
        assert_eq!(finish(&mut store), vec![DiskDone::Failed]);
        assert!(store.stopped());
    }

    #[test]
    fn a_run_of_batches_whose_headers_are_lost_can_be_reported_as_one_batch() {
        let disk = disk();
        let (mut store, _, _) = boot(&disk).unwrap();
        let mut parent = 0;
        for first in 1..=7 {
            let (f, h) = frame(first, parent, &[b"x"]);
            parent = h;
            store.give(DiskOp::Append { first, frame: f }, 0);
        }
        assert_eq!(finish(&mut store).len(), 7);
        drop(store);
        // The copy of its header that the store keeps beside each batch,
        // and the header itself.
        for first in [2, 3, 4, 6, 7] {
            assert!(disk.corrupt(CLUSTER_LOG_DIR, &batch_file(first), 10, 0x01));
            assert!(disk.corrupt(CLUSTER_LOG_DIR, &batch_file(first), BATCH_AT + 10, 0x01));
        }
        let firsts = |boot: &Boot| boot.batches.iter().map(|b| b.first).collect::<Vec<u64>>();
        let (_, found, _) = boot(&disk).unwrap();
        assert_eq!(firsts(&found), [1, 2, 3, 4, 5, 6, 7]);
        let lost: Vec<u64> = found
            .batches
            .iter()
            .filter(|b| b.header.is_none())
            .map(|b| b.first)
            .collect();
        assert_eq!(lost, [2, 3, 4, 6, 7], "its files tell each batch apart");
        assert!(found.batches.iter().all(|b| b.intact == b.header.is_some()));

        // Batches 2 to 4 are one run; batch 7 is the last of the log.
        let mut joined = found.clone();
        runs_as_one(&mut joined);
        assert_eq!(firsts(&joined), [1, 2, 5, 6, 7]);
        assert!(joined.batches[1].header.is_none() && !joined.batches[1].intact);

        assert_eq!(across_commit(&joined), 0);

        // A run goes on past the commit point.
        let mut joined = found.clone();
        joined.superblock.as_mut().unwrap().commit_lsn = Lsn(3);
        assert_eq!(across_commit(&joined), 0);
        runs_as_one(&mut joined);
        assert_eq!(firsts(&joined), [1, 2, 5, 6, 7]);
        assert_eq!(across_commit(&joined), 1);
    }

    #[test]
    fn a_run_reported_as_one_batch_counts_the_batches_joined_to_its_first() {
        let mut archive = BTreeMap::new();
        let mut headers = Vec::new();
        let mut parent = 0;
        for first in 1..=7 {
            let (f, h) = if first == 3 {
                let mut out = Vec::new();
                let hash =
                    zr_wal::batch::encode_marked_batch(&mut out, Lsn(first), 1, parent, b"entry");
                (Bytes::from(out), hash)
            } else {
                frame(first, parent, &[b"x"])
            };
            headers.push(decode_replica_batch_header_mark(&f).unwrap());
            archive.insert(h, f);
            parent = h;
        }
        let found = |first: u64, with: bool| {
            let (hdr, mark) = headers[first as usize - 1];
            Found {
                first,
                header: with.then_some(hdr),
                intact: with,
                marked: with && mark.is_group(),
            }
        };
        let boot = |batches: Vec<Found>| Boot {
            superblock: None,
            area: None,
            batches,
            repairs: true,
        };
        // Batches 2 to 4 as one, and 6 and 7 as one at the end of the log.
        let b = boot(vec![
            found(1, true),
            found(2, false),
            found(5, true),
            found(6, false),
        ]);
        assert_eq!(joined(&b, &archive), 2);
        // Batches without headers, each by itself.
        let b = boot(vec![found(1, true), found(2, false), found(3, true)]);
        assert_eq!(joined(&b, &archive), 0);
        // A run after the last batch with a header is not counted.
        let b = boot(vec![
            found(1, true),
            found(2, false),
            found(5, false),
            found(7, false),
        ]);
        assert_eq!(joined(&b, &archive), 0);
        assert_eq!(joined(&boot(Vec::new()), &archive), 0);
    }

    #[test]
    fn a_superblock_with_both_copies_damaged_is_made_again_and_not_trusted() {
        let disk = disk();
        // A byte of each copy: each is a file of its own.
        assert!(disk.corrupt(CLUSTER_META_DIR, SUPERBLOCK_NAME, 20, 0x01));
        assert!(disk.corrupt(CLUSTER_META_DIR, SUPERBLOCK_TWIN_NAME, 20, 0x01));
        let (_, found, stats) = boot(&disk).unwrap();
        assert!(found.superblock.is_none());
        assert_eq!(stats.remade, 1);
    }

    /// Appends `count` batches of one record each through a store of
    /// segments of eight units on a new disk, and returns the disk.
    fn on_segments(count: u64) -> (SimDisk, LogStore) {
        let shape = Shape::new(4096, 8, LogSecret::new(77), SIM_CLUSTER).unwrap();
        let store = LogStore::Segments(shape);
        let disk = SimDisk::new(4, SimClock::new(0));
        ReplicaStore::format(&disk, store, SIM_CLUSTER, 0).unwrap();
        let (mut s, _, _) = ReplicaStore::boot(&disk, store, 1, (10, 100)).unwrap();
        let mut parent = 0;
        for first in 1..=count {
            let (f, h) = frame(first, parent, &[&[first as u8; 500]]);
            parent = h;
            s.give(DiskOp::Append { first, frame: f }, 0);
        }
        assert_eq!(finish(&mut s), vec![DiskDone::Done; count as usize]);
        assert!(s.counters().frames >= count);
        (disk, store)
    }

    #[test]
    fn the_batches_in_segments_are_found_in_order_and_each_byte_named_has_its_place() {
        let (disk, store) = on_segments(5);
        assert_eq!(firsts_on(&disk, store), [1, 2, 3, 4, 5]);
        let found = batches_on(&disk, store);
        let mut parent = 0;
        for (k, (first, batch)) in found.iter().enumerate() {
            let (want, hash) = frame(k as u64 + 1, parent, &[&[*first as u8; 500]]);
            parent = hash;
            assert_eq!(batch.as_deref(), Ok(&want[..]), "batch {first}");
        }
        // A byte of the body is a byte of the frame; one of the copy of
        // the header is a byte of the mark that covers it.
        let (name, at) = place_of(&disk, store, 3, BATCH_AT + 100).unwrap();
        assert!(disk.corrupt(CLUSTER_LOG_DIR, &name, at, 0x08));
        let found = batches_on(&disk, store);
        assert!(found[2].1.is_err(), "{:?}", found[2].1);
        assert!(found.iter().filter(|(_, b)| b.is_err()).count() == 1);
        let (name, at) = place_of(&disk, store, 4, 10).unwrap();
        assert!(disk.corrupt(CLUSTER_LOG_DIR, &name, at, 0x08));
        // The frame is whole and is still found by its own header.
        assert_eq!(firsts_on(&disk, store), [1, 2, 3, 4, 5]);
        assert!(batches_on(&disk, store)[3].1.is_ok());
        // Bytes past the batch, and between the copy and the batch, have
        // no place.
        assert_eq!(place_of(&disk, store, 4, 200), None);
        assert_eq!(place_of(&disk, store, 4, BATCH_AT + 4096), None);
        assert_eq!(place_of(&disk, store, 9, BATCH_AT), None);
    }

    #[test]
    fn a_failed_background_tidy_piece_surfaces_failure_to_the_replica() {
        let setup = |seed: u64| {
            let shape = Shape::new(4096, 16, LogSecret::new(77), SIM_CLUSTER).unwrap();
            let kind = LogStore::Segments(shape);
            let disk = SimDisk::new(seed, SimClock::new(0));
            ReplicaStore::format(&disk, kind, SIM_CLUSTER, 0).unwrap();
            let (mut s, _, _) = ReplicaStore::boot(&disk, kind, 1, (10, 10)).unwrap();
            let (f1, h1) = frame(1, 0, &[b"one"]);
            let (f2, h2) = frame(2, h1, &[b"two"]);
            let (f3, h3) = frame(3, h2, &[b"three"]);
            let (f4, _) = frame(4, h3, &[b"four"]);
            s.give(
                DiskOp::Append {
                    first: 1,
                    frame: f1,
                },
                0,
            );
            s.give(
                DiskOp::Append {
                    first: 2,
                    frame: f2.clone(),
                },
                0,
            );
            s.give(
                DiskOp::Append {
                    first: 3,
                    frame: f3,
                },
                0,
            );
            assert_eq!(finish(&mut s), vec![DiskDone::Done; 3]);
            // Remove 2 (parks 3), then re-append 2 so background tidy has work.
            s.give(DiskOp::Remove { first: 2, last: 2 }, 100);
            assert_eq!(finish(&mut s), vec![DiskDone::Done]);
            s.give(
                DiskOp::Append {
                    first: 2,
                    frame: f2,
                },
                200,
            );
            // Step until the append of 2 completes and the tidy piece begins.
            let now = loop {
                let due = s.due().unwrap();
                if let Some(done) = s.advance(due) {
                    assert_eq!(done, DiskDone::Done);
                    break due;
                }
            };
            assert!(s.tidying, "expected background tidy piece to be scheduled");
            (disk, s, now, f4)
        };

        // Case 1: queue empty during tidy failure; the next submitted op gets Failed.
        {
            let (disk, mut s, now, f4) = setup(81);
            disk.fail_next_writes_in(CLUSTER_LOG_DIR, 1);
            disk.fail_next_syncs_in(CLUSTER_LOG_DIR, 1);
            let due = s.due().unwrap();
            assert_eq!(s.advance(due), None);
            assert!(s.stopped());
            s.give(
                DiskOp::Append {
                    first: 4,
                    frame: f4.clone(),
                },
                due.max(now),
            );
            s.give(DiskOp::Read { first: 1 }, due.max(now));
            assert_eq!(finish(&mut s), vec![DiskDone::Failed]);
            // Once Failed was reported, further ops are ignored.
            s.give(DiskOp::Read { first: 1 }, due + 100);
            assert!(s.due().is_none());
        }

        // Case 2: ops already queued when tidy fails receive one Failed and drain the queue.
        {
            let (disk, mut s, now, f4) = setup(82);
            s.give(
                DiskOp::Append {
                    first: 4,
                    frame: f4,
                },
                now,
            );
            s.give(DiskOp::Read { first: 1 }, now);
            disk.fail_next_writes_in(CLUSTER_LOG_DIR, 1);
            disk.fail_next_syncs_in(CLUSTER_LOG_DIR, 1);
            assert_eq!(finish(&mut s), vec![DiskDone::Failed]);
            assert!(s.stopped());
        }
    }

    #[test]
    fn marked_group_entry_round_trips_and_format_with_area_persists() {
        use zr_wal::batch::{batch_header_hash, check_replica_batch, encode_marked_batch};
        let shape = Shape::new(4096, 8, LogSecret::new(91), SIM_CLUSTER).unwrap();
        for kind in [LogStore::Batches, LogStore::Segments(shape)] {
            let disk = SimDisk::new(19, SimClock::new(0));
            let area = vec![0x5a; 64];
            let init_state = SuperblockState {
                cluster_id: SIM_CLUSTER,
                partition: 0,
                recovering: true,
                ..SuperblockState::default()
            };
            ReplicaStore::format_with_area(&disk, kind, &init_state, &area).unwrap();
            let (mut s, boot0, _) = ReplicaStore::boot(&disk, kind, 7, (10, 20)).unwrap();
            assert_eq!(boot0.superblock, Some(init_state));
            assert_eq!(boot0.area.as_deref(), Some(area.as_slice()));
            assert_eq!(s.superblock_area(), Some(area.as_slice()));

            let (f1, h1) = frame(1, 0, &[b"plain"]);
            let mut m2 = Vec::new();
            let h2 = encode_marked_batch(&mut m2, Lsn(2), 1, h1, b"group-entry");
            let f2 = Bytes::from(m2);
            let (f3, h3) = frame(3, h2, &[b"after"]);
            s.give(
                DiskOp::Append {
                    first: 1,
                    frame: f1,
                },
                0,
            );
            s.give(
                DiskOp::Append {
                    first: 2,
                    frame: f2.clone(),
                },
                0,
            );
            s.give(
                DiskOp::Append {
                    first: 3,
                    frame: f3,
                },
                0,
            );
            assert_eq!(finish(&mut s), vec![DiskDone::Done; 3]);
            let steps = s.take_steps();
            assert!(
                steps.contains(&Step::Writes { first: 2, last: 2 }),
                "marked batch step must decode last = 2, got {steps:?}"
            );
            let next_area: Arc<[u8]> = Arc::from(vec![0xa5; 48]);
            s.give(DiskOp::SuperblockWithArea(init_state, next_area.clone()), 0);
            assert_eq!(finish(&mut s), vec![DiskDone::Done]);
            assert!(s.last_sb_wrote_area());
            assert_eq!(s.superblock_area(), Some(&next_area[..]));
            drop(s);

            disk.crash();
            let (_, boot1, _) = ReplicaStore::boot(&disk, kind, 8, (10, 20)).unwrap();
            assert_eq!(boot1.area.as_deref(), Some(&next_area[..]));
            assert_eq!(boot1.batches.len(), 3);
            assert!(!boot1.batches[0].marked);
            assert!(boot1.batches[1].marked);
            assert!(!boot1.batches[2].marked);
            let b2_hdr = boot1.batches[1].header.unwrap();
            assert_eq!(batch_header_hash(&b2_hdr, true), h2);
            let on_disk = batches_on(&disk, kind);
            assert_eq!(on_disk.len(), 3);
            let (chk2, is_marked) = check_replica_batch(on_disk[1].1.as_ref().unwrap()).unwrap();
            assert!(is_marked);
            assert_eq!(batch_header_hash(&chk2, true), h2);
            assert_eq!(on_disk[1].1.as_deref(), Ok(&f2[..]));
            let (chk3, m3) = check_replica_batch(on_disk[2].1.as_ref().unwrap()).unwrap();
            assert!(!m3);
            assert_eq!(batch_header_hash(&chk3, false), h3);
        }
    }

    #[test]
    fn segment_store_stepped_grouping_reuse_and_crashes_keep_every_acked_batch() {
        let shape = Shape::new(4096, 12, LogSecret::new(0x51a7_c0de_1234_5678), SIM_CLUSTER)
            .expect("valid test segment shape");
        let cfg = SegmentConfig {
            reuse_segments: 2,
            data_sync_writes: true,
            ..SegmentConfig::default()
        };

        // Steady-state grouping coalesces queued appends, shares marks, and
        // reuses released segments from `.rpool`.
        let disk = SimDisk::new(41, SimClock::new(0));
        ReplicaStore::format(&disk, LogStore::Segments(shape), SIM_CLUSTER, 0).unwrap();
        let (mut store, _, _) =
            ReplicaStore::boot_segments_with_config(&disk, shape, cfg, true, 11, (5, 15)).unwrap();
        let mut parent = 0u64;
        let payload = vec![b'x'; 2500];
        // Enqueue 3 batches first so wave 1 leaves free units inside segment 0,
        // then enqueue batches 4..=18 once segment 0 preparation finishes and
        // wave 1 is in flight so wave 2 piggybacks wave 1's completion mark.
        for first in 1..=3u64 {
            let (bytes, hash) = frame(first, parent, &[&payload]);
            parent = hash;
            store.give(
                DiskOp::Append {
                    first,
                    frame: bytes,
                },
                0,
            );
        }
        let mut now = 0u64;
        let mut dones = Vec::new();
        while store.counters().prepared == 0 {
            let due = store.due().expect("preparation in flight");
            now = now.max(due);
            if let Some(d) = store.advance(now) {
                dones.push(d);
            }
        }
        for first in 4..=18u64 {
            let (bytes, hash) = frame(first, parent, &[&payload]);
            parent = hash;
            store.give(
                DiskOp::Append {
                    first,
                    frame: bytes,
                },
                now,
            );
        }
        while let Some(due) = store.due() {
            now = now.max(due);
            if let Some(d) = store.advance(now) {
                dones.push(d);
            }
        }
        assert_eq!(dones, vec![DiskDone::Done; 18]);
        let mid = store.counters();
        assert_eq!(mid.grouped_batches, 18);
        assert!(mid.groups_submitted < 18, "expected coalescing: {mid:?}");
        assert!(
            mid.max_group_size >= 2,
            "expected multi-batch wave: {mid:?}"
        );
        assert!(mid.shared_marks >= 1, "expected shared mark: {mid:?}");

        store.give(DiskOp::Release { upto: 12 }, now);
        let mut rel_dones = Vec::new();
        while let Some(due) = store.due() {
            now = now.max(due);
            if let Some(d) = store.advance(now) {
                rel_dones.push(d);
            }
        }
        assert_eq!(rel_dones, vec![DiskDone::Done]);
        // Append enough batches to roll past the already-prepared spare segment
        // and settle preparation of the following segment from `.rpool`.
        for first in 19..=40u64 {
            let (bytes, hash) = frame(first, parent, &[&payload]);
            parent = hash;
            store.give(
                DiskOp::Append {
                    first,
                    frame: bytes,
                },
                now,
            );
        }
        let mut tail_dones = Vec::new();
        while let Some(due) = store.due() {
            now = now.max(due);
            if let Some(d) = store.advance(now) {
                tail_dones.push(d);
            }
        }
        assert_eq!(tail_dones, vec![DiskDone::Done; 22]);
        let after = store.counters();
        assert!(
            after.segments_reused >= 1,
            "expected pooled segment reuse after release: {after:?}"
        );
        drop(store);

        // Crash matrix under torn sectors and write/sync faults: no
        // acknowledged batch is ever lost, and a failed write halts cleanly.
        for seed in 1..=20u64 {
            let disk = SimDisk::new(1000 + seed, SimClock::new(0));
            ReplicaStore::format(&disk, LogStore::Segments(shape), SIM_CLUSTER, 0).unwrap();
            let (mut store, _, _) =
                ReplicaStore::boot_segments_with_config(&disk, shape, cfg, true, seed, (2, 9))
                    .unwrap();
            disk.set_faults(zr_io::Faults {
                latency: (1, 10),
                crash_keep: (1, 3),
                crash_tear: (1, 2),
                write_fail: if seed.is_multiple_of(5) {
                    (1, 12)
                } else {
                    (0, 1)
                },
                sync_fail: if seed.is_multiple_of(7) {
                    (1, 12)
                } else {
                    (0, 1)
                },
                ..zr_io::Faults::default()
            });
            let mut h = 0u64;
            for first in 1..=8u64 {
                let (bytes, next_h) = frame(first, h, &[b"sim-group-record"]);
                h = next_h;
                store.give(
                    DiskOp::Append {
                        first,
                        frame: bytes,
                    },
                    first * 3,
                );
            }
            let mut acked = 0u64;
            let mut failed = false;
            let mut now = 24u64;
            let stop_step = (seed as usize * 3) % 19 + 1;
            for _ in 0..stop_step {
                let Some(due) = store.due() else {
                    break;
                };
                now = now.max(due);
                if let Some(done) = store.advance(now) {
                    match done {
                        DiskDone::Done => {
                            assert!(!failed, "seed {seed}: ack after failure");
                            acked += 1;
                        }
                        DiskDone::Failed => {
                            failed = true;
                            assert!(store.stopped(), "seed {seed}: not stopped on failure");
                            assert!(
                                store.due().is_none(),
                                "seed {seed}: scheduled after failure"
                            );
                        }
                        other => panic!("seed {seed}: unexpected done {other:?}"),
                    }
                }
            }
            drop(store);
            disk.set_faults(zr_io::Faults::default());
            disk.crash();
            let (_, reboot, _) =
                ReplicaStore::boot_segments_with_config(&disk, shape, cfg, true, seed + 99, (2, 9))
                    .unwrap();
            let present: Vec<u64> = reboot.batches.iter().map(|b| b.first).collect();
            for expected in 1..=acked {
                assert!(
                    present.contains(&expected),
                    "seed {seed}: acknowledged batch {expected} missing after crash (acked={acked}, present={present:?})"
                );
            }
        }
    }

    #[test]
    fn cluster_failure_first_line_names_store_and_effective_options() {
        let mut saw_reuse = false;
        let mut saw_group = false;
        for seed in 0..64u64 {
            if let LogStore::SegmentsWith {
                reuse_segments,
                group_appends,
                ..
            } = LogStore::segments(seed)
            {
                saw_reuse |= reuse_segments > 0;
                saw_group |= group_appends;
            }
        }
        assert!(saw_reuse, "LogStore::segments should draw non-zero reuse");
        assert!(saw_group, "LogStore::segments should draw grouped appends");

        let shape = Shape::new(4096, 32, LogSecret::new(9), SIM_CLUSTER).unwrap();
        for (store, want) in [
            (LogStore::Batches, "store batches"),
            (
                LogStore::SegmentsWith {
                    shape,
                    reuse_segments: 4,
                    group_appends: true,
                },
                "store segments(unit=4096, units=32, reuse=4, group_appends=true)",
            ),
        ] {
            let report = crate::ClusterReport {
                replicas: 3,
                ..Default::default()
            };
            let failure = crate::ClusterFailure {
                seed: 42,
                violations: Vec::new(),
                tail: format!("store: {}\nline 1\n", store.summary()),
                report,
            };
            let rendered = failure.to_string();
            let first = rendered.lines().next().unwrap();
            assert!(
                first.contains(want),
                "expected {want:?} on first line of ClusterFailure, got: {first:?}"
            );
            assert!(
                !rendered.contains("\nstore: "),
                "store prefix should not repeat in transcript tail: {rendered}"
            );
        }
    }
}
