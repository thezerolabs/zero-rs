//! Replicated blob storage and optional leader-only sinks wired into
//! [`ClusterWorld`](super::ClusterWorld).
//!
//! Each running replica holds an [`Inbox`] engine [`Member`], a snapshot
//! [`Standby`], a [`FileBlobStore`] on its own [`SimDisk`] under
//! [`CLUSTER_BLOB_DIR`], a [`BlobCopier`] exchanging [`BlobMessage`] frames
//! over the world's [`SimNet`](crate::SimNet), a group-mode
//! [`BlobPinFollower`] paired with [`BlobPins`] and [`Wanted`] when staging is
//! enabled, and an optional [`SinkFollower`] (with [`SinkLead`] when configured
//! in [`SinkMode::LeaderOnly`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use zr_base::Rng;
use zr_base::crc::{crc32c, crc32c_append};
use zr_blob::{BlobConfig as StoreBlobConfig, BlobScope, FileBlobStore};
use zr_cluster::{
    BlobBody, BlobConfig as CopierBlobConfig, BlobCopier, BlobCounters, BlobDone, BlobMembers,
    BlobMessage, BlobName, BlobOp, BlobOpId, BlobOutput, BlobRead, BlobStat as ClusterBlobStat,
    BlobWholeQuestion, Bounded, GroupRecord, MemberRole, Members, OpenReader, Output, ReadPoint,
    Replica, Role,
};
use zr_core::record::RecordView;
use zr_core::{
    App, BlobRef, BlobStat, BlobStore, CodecCtx, DecodeOutcome, IdemKey, Lsn, Nanos, PartitionId,
    Position, Refusal, RefusalCode, Sink, SinkMode, StoreError, Timestamp,
};
use zr_engine::{
    BlobPinFollower, BlobPins, Caller, Core, EngineConfig, Follower, Member, Outcome,
    Replica as Standby, SharedBlobStore, SinkFollower, SinkLead, Wanted,
};
use zr_io::SimDisk;
use zr_runtime::{PartitionBlobStartInput, apply_partition_blob_start};
use zr_testkit::inbox::{Command, Inbox};
use zr_wal::batch::batch_records;

use super::history::{Batch, ClusterRule, History};
use super::store::CLUSTER_SNAP_DIR;
use super::{MS, PARTITION, SIM_CLUSTER};
use crate::history::Rule;
use crate::snapshots::SnapshotFiles;

/// Directory name on each simulated replica's [`SimDisk`] holding its
/// [`FileBlobStore`].
pub const CLUSTER_BLOB_DIR: &str = "blobs";

/// How simulated wire corruption modifies an outgoing [`BlobBody::Chunk`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum BlobChunkDamage {
    /// Flip a payload bit without updating the chunk CRC-32C (caught on receive).
    BadCrc,
    /// Flip a payload bit and recompute the chunk CRC-32C (caught by `finish_copy`
    /// SHA-256 verification).
    BadSha256,
    /// Choose evenly between [`BadCrc`](Self::BadCrc) and
    /// [`BadSha256`](Self::BadSha256).
    #[default]
    Mixed,
}

/// Settings for a simulated cluster running with replicated blob stores.
#[derive(Clone, Debug)]
pub struct BlobWorldConfig {
    /// Chunk payload bytes per wire `BlobChunk` message.
    pub chunk: usize,
    /// Chunks asked ahead per active transfer.
    pub window: usize,
    /// Concurrent incoming body transfers per replica.
    pub incoming: usize,
    /// Retry delay for unanswered blob requests.
    pub retry: Nanos,
    /// Backoff ceiling / peer pause duration.
    pub pause: Nanos,
    /// Timeout for an upload offer without peer progress.
    pub offer_timeout: Nanos,
    /// Timeout for a remote load without chunk progress.
    pub load_timeout: Nanos,
    /// Lifetime of a staged upload beyond the local clock / pin floor.
    pub blob_ttl: Nanos,
    /// Interval for sweeping expired staged blobs and idle-partition stamping.
    pub sweep_every: Nanos,
    /// Largest blob accepted by the local store and load path.
    pub max_blob: u64,
    /// Maximum staged blobs per replica store.
    pub max_staged: usize,
    /// Maximum staged bytes per replica store.
    pub max_staged_bytes: u64,
    /// Whether uploads are staged, pinned from committed facts, and swept.
    pub staging: bool,
    /// Backup poll interval for [`SinkMode::LeaderOnly`] sinks.
    pub sink_poll: Duration,
    /// Checkpoint save slack (records) on [`BlobPinFollower`].
    pub pin_slack: u64,
    /// Maximum wanted blobs queued in [`Wanted`] and [`BlobCopier`].
    pub wanted: usize,
    /// Maximum concurrent open offers per replica.
    pub offers: usize,
    /// Maximum concurrent remote loads per replica.
    pub loads: usize,
    /// Naming scope used by every replica's store.
    pub scope: BlobScope,
}

impl Default for BlobWorldConfig {
    fn default() -> BlobWorldConfig {
        BlobWorldConfig {
            chunk: 4096,
            window: 4,
            incoming: 4,
            retry: 20 * MS,
            pause: 100 * MS,
            offer_timeout: 400 * MS,
            load_timeout: 400 * MS,
            blob_ttl: 1_000 * MS,
            sweep_every: 100 * MS,
            max_blob: 1 << 20,
            max_staged: 4096,
            max_staged_bytes: 64 << 20,
            staging: true,
            sink_poll: Duration::from_millis(50),
            pin_slack: 1,
            wanted: 1024,
            offers: 256,
            loads: 64,
            scope: BlobScope::Shared,
        }
    }
}

type BlobKey = ([u8; 32], u64);

fn blob_key(blob: &BlobRef) -> BlobKey {
    (blob.hash, blob.len)
}

fn expiry_covers(held: u64, required: u64) -> bool {
    held == 0 || (required != 0 && held >= required)
}

fn merge_expiry(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 { 0 } else { a.max(b) }
}

struct AnsweredUpload {
    blob: BlobRef,
    data: Bytes,
    /// `0` means kept permanently; otherwise the highest staged expiry
    /// acknowledged across answered uploads of this blob.
    max_expires: u64,
}

struct OpenOffer {
    epoch: u32,
    blob: BlobRef,
    required: u64,
    data: Bytes,
    /// Exact `(node_id, stint)` replicas confirmed to have durably held `blob`
    /// with expiry covering `required` while this offer was open (kept even if
    /// a replica later loses its disk or sweeps after acknowledging).
    holders: BTreeSet<(u16, u64)>,
    /// Independent oracle copy of the active member list(s) (`current`, plus
    /// `next` while a membership change is proposed) derived directly from
    /// `Replica` outputs rather than `BlobCopier::members()`.
    required_members: BlobMembers,
}

struct SinkSetup {
    mode: SinkMode,
    make: Box<dyn FnMut(usize) -> Box<dyn Sink>>,
}

struct BlobHost {
    node_id: u16,
    stint: u64,
    member_role: MemberRole,
    role: Role,
    loading_open_entry: bool,
    oracle_epoch: u32,
    oracle_members: BlobMembers,
    member: Member<Inbox, u64>,
    standby: Standby<Inbox>,
    open: OpenReader,
    store: FileBlobStore,
    copier: BlobCopier,
    pins: Arc<BlobPins>,
    wanted: Arc<Wanted>,
    pin_follower: Option<BlobPinFollower<Inbox>>,
    synced_targets: BTreeMap<PartitionId, Lsn>,
    sinks: Vec<(SinkFollower, Option<SinkLead>)>,
    swept: Timestamp,
    last_commit: Lsn,
    last_commit_at: Nanos,
    next_sweep: Nanos,
    open_offers: BTreeMap<u64, OpenOffer>,
    open_loads: BTreeMap<u64, BlobRef>,
    joined_dirty: bool,
    stopped_err: Option<String>,
}

/// Outgoing wire frames queued by [`ServedBlobs`] for
/// [`ClusterWorld`](super::ClusterWorld) to send over [`SimNet`](crate::SimNet).
pub(crate) struct OutBlobFrame {
    pub(crate) from: usize,
    pub(crate) to: u16,
    pub(crate) bytes: Bytes,
}

/// Lower-epoch notice trigger emitted by a [`BlobCopier`] for
/// [`ClusterWorld`](super::ClusterWorld) to answer with [`Body::Epoch`](zr_cluster::Body::Epoch).
pub(crate) struct OutEpochNotice {
    pub(crate) from: usize,
    pub(crate) to: u16,
}

/// Wholeness confirmation emitted by a primary's [`BlobCopier`] for
/// [`ClusterWorld`](super::ClusterWorld) to pass into [`Replica::note_blob_whole`].
pub(crate) struct OutWholeReport {
    pub(crate) slot: usize,
    pub(crate) epoch: u32,
    pub(crate) view: u64,
    pub(crate) node: u16,
    pub(crate) stint: u64,
    pub(crate) nonce: u64,
}

/// Manages per-replica [`Inbox`] engines, [`FileBlobStore`]s, [`BlobCopier`]s,
/// [`BlobPinFollower`]s, optional [`SinkFollower`]s, and blob safety checks
/// inside [`ClusterWorld`](super::ClusterWorld).
pub(crate) struct ServedBlobs {
    app: Arc<Inbox>,
    cfg: BlobWorldConfig,
    engine_cfg: EngineConfig,
    snapshot_every: u64,
    n: usize,
    node_ids: Vec<u16>,
    rng: Rng,
    disks: Vec<SimDisk>,
    files: Vec<SnapshotFiles>,
    hosts: Vec<Option<BlobHost>>,
    first_start_done: Vec<bool>,
    starts: Vec<u64>,
    next_token: u64,
    next_offer: u64,
    next_load: u64,
    command_outcomes: BTreeMap<u64, Outcome<Inbox>>,
    upload_outcomes: BTreeMap<u64, Result<BlobRef, Refusal>>,
    load_outcomes: BTreeMap<u64, Result<Bytes, Refusal>>,
    answered_uploads: BTreeMap<BlobKey, AnsweredUpload>,
    /// Exact `(node_id, stint)` replicas currently holding each blob durably on
    /// disk and their highest observed expiry (`0` = kept permanently). Cleared
    /// on disk loss and on sweep of expired staged entries; each [`OpenOffer`]
    /// snapshots and tracks holders while open so a later disk loss cannot
    /// invalidate an earlier acknowledgement or falsely credit a later upload.
    currently_durable: BTreeMap<BlobKey, BTreeMap<(u16, u64), u64>>,
    /// Per-replica accumulated missing-blob counts across restarts.
    missing_accum: Vec<u64>,
    damage_chance: (u64, u64),
    damage_mode: BlobChunkDamage,
    chunks_damaged: u64,
    sink_setups: Vec<SinkSetup>,
    outgoing: VecDeque<OutBlobFrame>,
    epoch_notices: VecDeque<OutEpochNotice>,
    whole_reports: VecDeque<OutWholeReport>,
    notes: Vec<String>,
    /// Whether idle-partition `Engine::stamp` runs automatically every
    /// `sweep_every` when staging is enabled.
    auto_stamp: bool,
}

impl ServedBlobs {
    pub(crate) fn new(
        seed: u64,
        disks: Vec<SimDisk>,
        node_ids: Vec<u16>,
        snapshot_every: u64,
        cfg: BlobWorldConfig,
    ) -> ServedBlobs {
        let n = disks.len();
        debug_assert_eq!(n, node_ids.len());
        let files = disks
            .iter()
            .map(|d| SnapshotFiles::new(d.clone(), CLUSTER_SNAP_DIR.to_string()))
            .collect();
        let engine_cfg = EngineConfig {
            partition: PARTITION,
            ..EngineConfig::default()
        };
        ServedBlobs {
            app: Arc::new(Inbox),
            cfg,
            engine_cfg,
            snapshot_every,
            n,
            node_ids,
            rng: Rng::new(seed),
            disks,
            files,
            hosts: (0..n).map(|_| None).collect(),
            first_start_done: vec![false; n],
            starts: vec![0; n],
            next_token: 1,
            next_offer: 1,
            next_load: 1,
            command_outcomes: BTreeMap::new(),
            upload_outcomes: BTreeMap::new(),
            load_outcomes: BTreeMap::new(),
            answered_uploads: BTreeMap::new(),
            currently_durable: BTreeMap::new(),
            missing_accum: vec![0; n],
            damage_chance: (0, 1),
            damage_mode: BlobChunkDamage::Mixed,
            chunks_damaged: 0,
            sink_setups: Vec::new(),
            outgoing: VecDeque::new(),
            epoch_notices: VecDeque::new(),
            whole_reports: VecDeque::new(),
            notes: Vec::new(),
            auto_stamp: true,
        }
    }

    pub(crate) fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    pub(crate) fn take_outgoing(&mut self) -> Vec<OutBlobFrame> {
        self.outgoing.drain(..).collect()
    }

    pub(crate) fn take_epoch_notices(&mut self) -> Vec<OutEpochNotice> {
        self.epoch_notices.drain(..).collect()
    }

    pub(crate) fn take_whole_reports(&mut self) -> Vec<OutWholeReport> {
        self.whole_reports.drain(..).collect()
    }

    pub(crate) fn set_damage(&mut self, chance: (u64, u64), mode: BlobChunkDamage) {
        self.damage_chance = chance;
        self.damage_mode = mode;
    }

    pub(crate) fn clear_damage(&mut self) {
        self.damage_chance = (0, 1);
    }

    pub(crate) fn chunks_damaged(&self) -> u64 {
        self.chunks_damaged
    }

    pub(crate) fn attach_sink(
        &mut self,
        mode: SinkMode,
        make: Box<dyn FnMut(usize) -> Box<dyn Sink>>,
        roles: &[(Option<u64>, Role)],
        clocks: &[Nanos],
    ) {
        self.sink_setups.push(SinkSetup { mode, make });
        let setup_idx = self.sink_setups.len() - 1;
        for i in 0..self.n {
            if let Some(host) = self.hosts[i].as_mut()
                && let Ok(raw) = (host.open)()
            {
                let setup = &mut self.sink_setups[setup_idx];
                let reader = Box::new(Bounded::new(raw, host.member.point().clone()));
                let sink = (setup.make)(i);
                let mut follower = SinkFollower::new(PARTITION, sink, reader);
                let lead = (setup.mode == SinkMode::LeaderOnly).then(|| {
                    let lead = SinkLead::new();
                    lead.set_now(clocks[i]);
                    if let (Some(view), Role::Primary) = roles[i] {
                        lead.set_view(view);
                    }
                    lead
                });
                if let Some(lead) = &lead {
                    follower = follower.leader_only(lead.clone(), self.cfg.sink_poll);
                }
                host.sinks.push((follower, lead));
            }
        }
    }

    fn store_config(&self) -> StoreBlobConfig {
        StoreBlobConfig {
            max_blob: self.cfg.max_blob,
            max_staged: self.cfg.max_staged,
            max_staged_bytes: self.cfg.max_staged_bytes,
            scope: self.cfg.scope.clone(),
            ..StoreBlobConfig::default()
        }
    }

    fn core(&self) -> Core<Inbox> {
        Core::new(
            self.app.clone(),
            PARTITION,
            self.engine_cfg.idem_entries,
            self.engine_cfg.idem_bytes,
        )
    }

    fn open_standby(
        &self,
        i: usize,
        open: &OpenReader,
        point: &ReadPoint,
    ) -> Result<Standby<Inbox>, String> {
        let mut store = self.files[i].open().map_err(|e| e.to_string())?;
        let core = match store.latest().map_err(|e| e.to_string())? {
            Some((lsn, bytes)) => Core::restore(
                self.app.clone(),
                PARTITION,
                self.engine_cfg.idem_entries,
                self.engine_cfg.idem_bytes,
                lsn,
                &bytes,
            )
            .map_err(|e| e.to_string())?,
            None => self.core(),
        };
        let reader = Box::new(Bounded::new(
            open().map_err(|e| e.to_string())?,
            point.clone(),
        ));
        Ok(Standby::new(core, reader, store, self.snapshot_every))
    }

    /// Initializes replica `i`'s engine member, standby, blob store, copier,
    /// pin follower, and optional sink on start or restart.
    pub(crate) fn started(
        &mut self,
        i: usize,
        now: Nanos,
        replica: &Replica,
        open: OpenReader,
        has_batches: bool,
        protocol: &mut History,
    ) {
        self.starts[i] += 1;
        let is_new_group = !self.first_start_done[i];
        self.first_start_done[i] = true;

        let base = replica.base();
        let first = base.next();
        let point = ReadPoint::new();
        point.set_first(first);
        point.set(replica.readable());
        let standby = match self.open_standby(i, &open, &point) {
            Ok(s) => s,
            Err(e) => {
                protocol.broke(
                    ClusterRule::Engine(Rule::Fallback),
                    format!("replica {i}: could not start inbox standby: {e}"),
                );
                return;
            }
        };
        let newest = standby.newest();
        let mut store =
            match FileBlobStore::open(self.disks[i].dir(CLUSTER_BLOB_DIR), self.store_config()) {
                Ok(s) => s,
                Err(e) => {
                    protocol.broke(
                        ClusterRule::Blobs,
                        format!("replica {i}: could not open blob store: {e}"),
                    );
                    return;
                }
            };
        let swept = match store.swept() {
            Ok(t) => t,
            Err(e) => {
                protocol.broke(
                    ClusterRule::Blobs,
                    format!("replica {i}: could not read swept.time: {e}"),
                );
                return;
            }
        };
        let existing_sync = match store.sync_mark(PARTITION) {
            Ok(m) => m,
            Err(e) => {
                protocol.broke(
                    ClusterRule::Blobs,
                    format!("replica {i}: could not read sync mark: {e}"),
                );
                return;
            }
        };
        let pins = Arc::new(BlobPins::new(1));
        if replica.member_role() == MemberRole::Retired {
            pins.set_active(PARTITION, false);
        }
        let wanted = Arc::new(Wanted::new(1, self.cfg.wanted, true));
        let (pin_follower, start_pin, skipped) = if self.cfg.staging {
            let Some(handle) = store.share() else {
                protocol.broke(
                    ClusterRule::Blobs,
                    format!("replica {i}: blob store gave no share handle"),
                );
                return;
            };
            let shared_store: SharedBlobStore = Arc::new(Mutex::new(handle));
            let raw = match open() {
                Ok(r) => r,
                Err(e) => {
                    protocol.broke(
                        ClusterRule::Blobs,
                        format!("replica {i}: could not open pin reader: {e}"),
                    );
                    return;
                }
            };
            let reader = Box::new(Bounded::new(raw, point.clone()));
            match BlobPinFollower::new_group(
                self.app.clone(),
                PARTITION,
                shared_store,
                reader,
                pins.clone(),
                wanted.clone(),
                first,
            ) {
                Ok((mut f, skipped)) => {
                    f.set_limits(256, 4096, self.cfg.pin_slack);
                    let at = f.pinned_to();
                    (Some(f), at, skipped)
                }
                Err(e) => {
                    protocol.broke(
                        ClusterRule::Blobs,
                        format!("replica {i}: could not start blob pin follower: {e}"),
                    );
                    return;
                }
            }
        } else {
            (None, Lsn(first.0.saturating_sub(1)), false)
        };

        let joined = match store.joined() {
            Ok(j) => j,
            Err(e) => {
                protocol.broke(
                    ClusterRule::Blobs,
                    format!("replica {i}: could not read joined.mark: {e}"),
                );
                return;
            }
        };
        let member_role = replica.member_role();
        let has_data = has_batches
            || base > Lsn::ZERO
            || replica.readable() > Lsn::ZERO
            || replica.head() > Lsn::ZERO
            || newest > Lsn::ZERO;
        let start_input = PartitionBlobStartInput {
            partition: PARTITION,
            member_role,
            member_count: replica.member_list().len(),
            joined,
            is_new_group,
            has_data,
            staging: self.cfg.staging,
            start_pin,
            skipped,
            existing_sync,
        };
        let decision = match apply_partition_blob_start(
            start_input,
            Some(&mut store),
            Some(wanted.as_ref()),
        ) {
            Ok(d) => d,
            Err(e) => {
                protocol.broke(
                    ClusterRule::Blobs,
                    format!("replica {i}: could not apply blob start decision: {e}"),
                );
                return;
            }
        };
        let mut synced_targets = BTreeMap::new();
        if let Some(target) = decision.sync_target {
            synced_targets.insert(PARTITION, target);
        }
        if member_role != MemberRole::Retired
            && decision.sync_target.is_none()
            && !joined
            && let Err(e) = store.mark_joined()
        {
            protocol.broke(
                ClusterRule::Blobs,
                format!("replica {i}: could not save joined.mark: {e}"),
            );
            return;
        }
        let start = decision.start;

        let node_id = self.node_ids[i];
        let stint = replica.stint();
        let role = replica.role();
        let fence_view = replica.fence_view();
        let loading_open_entry = replica.is_loading_open_entry();
        let copier_seed = self.rng.next_u64() ^ ((i as u64) << 40) ^ self.starts[i];
        let mut bc = CopierBlobConfig::new(SIM_CLUSTER, node_id, copier_seed);
        bc.scope = store.scope_check();
        bc.chunk = self.cfg.chunk;
        bc.window = self.cfg.window;
        bc.incoming = self.cfg.incoming;
        bc.offers = self.cfg.offers;
        bc.wanted = self.cfg.wanted;
        bc.loads = self.cfg.loads;
        bc.partitions = 1;
        bc.retry = self.cfg.retry;
        bc.pause = self.cfg.pause;
        bc.offer_timeout = self.cfg.offer_timeout;
        bc.load_timeout = self.cfg.load_timeout;
        let members = match BlobMembers::from_members(replica.member_list()) {
            Ok(m) => m,
            Err(why) => {
                protocol.broke(ClusterRule::Blobs, format!("replica {i}: {why}"));
                return;
            }
        };
        let oracle_epoch = replica.epoch();
        let oracle_members = members.clone();
        let mut copier = match BlobCopier::new(bc, PARTITION, members, start) {
            Ok(c) => c,
            Err(why) => {
                protocol.broke(
                    ClusterRule::Blobs,
                    format!("replica {i}: bad blob config: {why}"),
                );
                return;
            }
        };
        let mut init_out = Vec::new();
        if let Err(why) = copier.set_group_record(
            now,
            replica.group_record(),
            member_role,
            stint,
            fence_view,
            &mut init_out,
        ) {
            protocol.broke(
                ClusterRule::Blobs,
                format!("replica {i}: bad initial group record: {why}"),
            );
            return;
        }
        copier.set_role(now, role, fence_view, loading_open_entry, &mut init_out);
        let init_pin = if self.cfg.staging {
            wanted.pin(PARTITION).0
        } else {
            replica.commit().0
        };
        let _ = copier.set_pin(PARTITION, init_pin);

        let mut sinks = Vec::with_capacity(self.sink_setups.len());
        for setup in &mut self.sink_setups {
            let Ok(raw) = open() else {
                continue;
            };
            let reader = Box::new(Bounded::new(raw, point.clone()));
            let s = (setup.make)(i);
            let mut follower = SinkFollower::new(PARTITION, s, reader);
            let lead = (setup.mode == SinkMode::LeaderOnly).then(|| {
                let lead = SinkLead::new();
                lead.set_now(now);
                if replica.role() == Role::Primary {
                    lead.set_view(replica.view());
                }
                lead
            });
            if let Some(lead) = &lead {
                follower = follower.leader_only(lead.clone(), self.cfg.sink_poll);
            }
            sinks.push((follower, lead));
        }

        let mut member = Member::new(self.engine_cfg.clone(), point, open.clone());
        member.set_time(Timestamp(now).max(swept));
        let last_commit = replica.commit();
        self.hosts[i] = Some(BlobHost {
            node_id,
            stint,
            member_role,
            role,
            loading_open_entry,
            oracle_epoch,
            oracle_members,
            member,
            standby,
            open,
            store,
            copier,
            pins,
            wanted,
            pin_follower,
            synced_targets,
            sinks,
            swept,
            last_commit,
            last_commit_at: now,
            next_sweep: now.saturating_add(self.cfg.sweep_every),
            open_offers: BTreeMap::new(),
            open_loads: BTreeMap::new(),
            joined_dirty: false,
            stopped_err: None,
        });
        // Kick off R3 sync List requests immediately if starting NotWhole.
        if self.hosts[i].as_ref().is_some_and(|h| !h.copier.is_whole())
            && let Some(host) = self.hosts[i].as_mut()
        {
            host.copier.tick(now, &mut init_out);
        }
        if !init_out.is_empty() {
            self.process_copier_outputs(i, now, init_out, protocol);
        }
    }

    /// Takes replica `i`'s blob host down on crash or kill.
    pub(crate) fn down(&mut self, i: usize) {
        if let Some(host) = self.hosts[i].take() {
            self.missing_accum[i] += host.pins.missing();
            let stopped = Refusal::new(RefusalCode::Stopped, "the replica went down");
            for (id, _) in host.open_offers {
                self.upload_outcomes.insert(id, Err(stopped.clone()));
            }
            for (id, _) in host.open_loads {
                self.load_outcomes.insert(id, Err(stopped.clone()));
            }
        }
    }

    /// Forgets replica `i`'s currently durable blobs after its disk is wiped.
    /// Open offers keep any durability `i` already proved before the wipe.
    pub(crate) fn lost_disk(&mut self, i: usize) {
        let node_id = self.node_ids[i];
        for map in self.currently_durable.values_mut() {
            map.retain(|&(nid, _), _| nid != node_id);
        }
        self.currently_durable.retain(|_, map| !map.is_empty());
    }

    /// Resets per-slot state when a partition is freshly joined as a learner
    /// or dropped by the operator.
    pub(crate) fn reset_slot(&mut self, i: usize) {
        self.down(i);
        self.lost_disk(i);
        self.first_start_done[i] = false;
        self.missing_accum[i] = 0;
    }

    /// Applies an authoritative [`Output::Members`] update to replica `i`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_members(
        &mut self,
        i: usize,
        now: Nanos,
        record: &GroupRecord,
        role: MemberRole,
        stint: u64,
        fence_view: u64,
        protocol: &mut History,
    ) {
        let mut out = Vec::new();
        if let Some(host) = self.hosts[i].as_mut() {
            host.stint = stint;
            host.member_role = role;
            if role == MemberRole::Retired {
                host.pins.set_active(PARTITION, false);
                host.oracle_epoch = host.oracle_epoch.max(record.epoch);
                host.oracle_members = host.oracle_members.without_next();
            } else if record.epoch >= host.oracle_epoch {
                match BlobMembers::from_members(&record.members) {
                    Ok(single) => {
                        if record.epoch > host.oracle_epoch {
                            host.oracle_epoch = record.epoch;
                            host.oracle_members = single;
                        } else if host.role == Role::Primary
                            && role == MemberRole::Member
                            && let Some(next) = host.oracle_members.next()
                        {
                            if let Ok(joint) = BlobMembers::joint_stints(
                                single.current().iter().copied(),
                                next.iter().copied(),
                            ) {
                                host.oracle_members = joint;
                            }
                        } else {
                            host.oracle_members = single;
                        }
                    }
                    Err(why) => {
                        protocol.broke(
                            ClusterRule::Blobs,
                            format!("replica {i}: invalid group record for oracle: {why}"),
                        );
                    }
                }
            }
            if host.stopped_err.is_none()
                && !host.copier.is_stopped()
                && let Err(why) = host
                    .copier
                    .set_group_record(now, record, role, stint, fence_view, &mut out)
            {
                protocol.broke(
                    ClusterRule::Blobs,
                    format!("replica {i}: failed to update blob members: {why}"),
                );
            }
            let oracle_epoch = host.oracle_epoch;
            let oracle_members = host.oracle_members.clone();
            for offer in host.open_offers.values_mut() {
                if offer.epoch == oracle_epoch {
                    offer.required_members = oracle_members.clone();
                }
            }
        }
        if !out.is_empty() {
            self.process_copier_outputs(i, now, out, protocol);
        }
    }

    /// Applies an [`Output::Proposed`] update to primary `i`.
    pub(crate) fn on_proposed(
        &mut self,
        i: usize,
        now: Nanos,
        epoch: u32,
        proposed: Option<&Members>,
        protocol: &mut History,
    ) {
        let mut out = Vec::new();
        if let Some(host) = self.hosts[i].as_mut() {
            if epoch == host.oracle_epoch {
                match proposed {
                    Some(next)
                        if host.role == Role::Primary && host.member_role == MemberRole::Member =>
                    {
                        match BlobMembers::joint_stints(
                            host.oracle_members.current().iter().copied(),
                            next.as_slice().iter().map(|m| (m.node, m.stint)),
                        ) {
                            Ok(joint) => {
                                host.oracle_members = joint;
                            }
                            Err(why) => {
                                protocol.broke(
                                    ClusterRule::Blobs,
                                    format!(
                                        "replica {i}: invalid proposed members for oracle: {why}"
                                    ),
                                );
                            }
                        }
                    }
                    Some(_) => {}
                    None => {
                        host.oracle_members = host.oracle_members.without_next();
                    }
                }
                let oracle_members = host.oracle_members.clone();
                for offer in host.open_offers.values_mut() {
                    if offer.epoch == epoch {
                        offer.required_members = oracle_members.clone();
                    }
                }
            }
            if host.stopped_err.is_none()
                && !host.copier.is_stopped()
                && let Err(why) = host.copier.set_proposed(now, epoch, proposed, &mut out)
            {
                protocol.broke(
                    ClusterRule::Blobs,
                    format!("replica {i}: failed to update proposed blob members: {why}"),
                );
            }
        }
        if !out.is_empty() {
            self.process_copier_outputs(i, now, out, protocol);
        }
    }

    /// Updates [`SinkLead`] and [`BlobCopier`] when replica `i` transitions
    /// view or role.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_role(
        &mut self,
        i: usize,
        now: Nanos,
        view: u64,
        fence_view: u64,
        role: Role,
        loading_open_entry: bool,
        protocol: &mut History,
    ) {
        let mut out = Vec::new();
        if let Some(host) = self.hosts[i].as_mut() {
            host.role = role;
            host.loading_open_entry = loading_open_entry;
            if role != Role::Primary {
                host.oracle_members = host.oracle_members.without_next();
            }
            for (_, lead) in &mut host.sinks {
                if let Some(lead) = lead {
                    lead.set_view(if role == Role::Primary { view } else { 0 });
                }
            }
            if host.stopped_err.is_none() && !host.copier.is_stopped() {
                host.copier
                    .set_role(now, role, fence_view, loading_open_entry, &mut out);
            }
        }
        if !out.is_empty() {
            self.process_copier_outputs(i, now, out, protocol);
        }
    }

    /// Marks replica `i`'s blob copier and pin floor as permanently retired at
    /// `epoch`.
    pub(crate) fn on_retired(&mut self, i: usize, now: Nanos, epoch: u32, protocol: &mut History) {
        let mut out = Vec::new();
        if let Some(host) = self.hosts[i].as_mut() {
            host.member_role = MemberRole::Retired;
            host.role = Role::Backup;
            host.loading_open_entry = false;
            host.oracle_epoch = host.oracle_epoch.max(epoch);
            host.oracle_members = host.oracle_members.without_next();
            host.pins.set_active(PARTITION, false);
            if host.stopped_err.is_none() && !host.copier.is_stopped() {
                host.copier.set_retired(epoch, &mut out);
            }
        }
        if !out.is_empty() {
            self.process_copier_outputs(i, now, out, protocol);
        }
    }

    /// Synchronizes current replica fence view, open-entry loading state,
    /// non-staging pin checkpoint, and active wholeness question to replica
    /// `i`'s [`BlobCopier`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sync_replica(
        &mut self,
        i: usize,
        now: Nanos,
        role: Role,
        fence_view: u64,
        loading_open_entry: bool,
        question: Option<&BlobWholeQuestion>,
        commit_lsn: u64,
        protocol: &mut History,
    ) {
        let mut out = Vec::new();
        if let Some(host) = self.hosts[i].as_mut() {
            host.role = role;
            host.loading_open_entry = loading_open_entry;
            if role != Role::Primary {
                host.oracle_members = host.oracle_members.without_next();
            }
            if host.stopped_err.is_none() && !host.copier.is_stopped() {
                if !self.cfg.staging {
                    let _ = host.copier.set_pin(PARTITION, commit_lsn);
                }
                host.copier
                    .set_role(now, role, fence_view, loading_open_entry, &mut out);
                host.copier.sync_whole_question(now, question, &mut out);
            }
        }
        if !out.is_empty() {
            self.process_copier_outputs(i, now, out, protocol);
        }
    }

    /// Runs replica `i`'s engine, standby, pin follower, sink, and copier after
    /// a consensus step.
    pub(crate) fn after(
        &mut self,
        i: usize,
        now: Nanos,
        replica: &mut Replica,
        out: &mut Vec<Output>,
        protocol: &mut History,
    ) -> Vec<(Lsn, u32, u32)> {
        let mut written = Vec::new();
        let Some(host) = self.hosts[i].as_mut() else {
            return written;
        };
        let wall = Timestamp(now).max(host.swept);
        host.member.set_time(wall);
        host.member.after(replica, out, &mut |first, records| {
            let mut count = 0u32;
            let mut digest = 0u32;
            for record in records.iter() {
                count += 1;
                digest = crc32c_append(digest, record);
            }
            written.push((first, count, digest));
        });

        let commit = replica.commit();
        if commit > host.last_commit {
            host.last_commit = commit;
            host.last_commit_at = now;
        } else if self.cfg.staging
            && self.auto_stamp
            && host.member.engine().is_some()
            && replica.head() == commit
            && now.saturating_sub(host.last_commit_at) >= self.cfg.sweep_every.max(1)
        {
            host.last_commit_at = now;
            if host.member.stamp().is_ok() {
                host.member.after(replica, out, &mut |first, records| {
                    let mut count = 0u32;
                    let mut digest = 0u32;
                    for record in records.iter() {
                        count += 1;
                        digest = crc32c_append(digest, record);
                    }
                    written.push((first, count, digest));
                });
            }
        }

        if host.standby.core().applied() < replica.base() {
            let (open, point) = (host.open.clone(), host.member.point().clone());
            match self.open_standby(i, &open, &point) {
                Ok(standby) if standby.core().applied() >= replica.base() => {
                    if let Some(host) = self.hosts[i].as_mut() {
                        host.standby = standby;
                    }
                }
                Ok(standby) => protocol.broke(
                    ClusterRule::Engine(Rule::Fallback),
                    format!(
                        "replica {i}: log starts after {}, newest snapshot is {}",
                        replica.base(),
                        standby.core().applied()
                    ),
                ),
                Err(e) => protocol.broke(
                    ClusterRule::Engine(Rule::Fallback),
                    format!("replica {i}: could not restart standby: {e}"),
                ),
            }
        }

        let Some(host) = self.hosts[i].as_mut() else {
            return written;
        };
        for _ in 0..8 {
            match host.standby.step() {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    protocol.broke(
                        ClusterRule::Engine(Rule::Diverged),
                        format!("replica {i}: standby error: {e}"),
                    );
                    break;
                }
            }
        }

        if let Some(pin_follower) = host.pin_follower.as_mut()
            && host.stopped_err.is_none()
        {
            for _ in 0..8 {
                match pin_follower.step() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        host.stopped_err = Some(e.to_string());
                        break;
                    }
                }
            }
        }

        for (sink, lead) in &mut host.sinks {
            if let Some(lead) = lead {
                lead.set_now(now);
            }
            sink.set_snapshot(host.standby.newest());
            for _ in 0..8 {
                match sink.step() {
                    Ok(true) => {}
                    Ok(false) | Err(_) => break,
                }
            }
        }

        if let Some(head) = host.member.wants_core(replica) {
            for _ in 0..64 {
                if host.standby.core().applied() >= head || !matches!(host.standby.step(), Ok(true))
                {
                    break;
                }
            }
            if host.standby.core().applied() == head {
                let duplicated = host.standby.core().duplicate();
                if let Ok(opt) = duplicated {
                    let core = opt.unwrap_or_else(|| self.core());
                    if let Some(host) = self.hosts[i].as_mut() {
                        let _ = host.member.promote(replica, core, ());
                    }
                }
            }
        }

        if let Some(host) = self.hosts[i].as_mut() {
            while let Some((token, outcome)) = host.member.next_outcome() {
                self.command_outcomes.insert(token, outcome);
            }
        }

        self.sync_wanted_to_copier(i, now, protocol);
        written
    }

    /// Releases replica `i`'s log behind its standby snapshot, pin checkpoint,
    /// and active sink checkpoint.
    pub(crate) fn keep(
        &mut self,
        i: usize,
        now: Nanos,
        replica: &mut Replica,
        out: &mut Vec<Output>,
    ) {
        let Some(host) = self.hosts[i].as_mut() else {
            return;
        };
        let first = replica.base().next();
        let mut others = Lsn(u64::MAX);
        if let Some(pin) = host.pin_follower.as_ref() {
            let s = pin.settled();
            if s.next() >= first {
                others = others.min(s);
            }
        }
        for (sink, lead) in &host.sinks {
            if lead.as_ref().is_some_and(|l| l.view() == 0) {
                continue;
            }
            if !sink.is_cut() {
                let s = sink.settled();
                if s.next() >= first {
                    others = others.min(s);
                }
            }
        }
        let _ = host.standby.release(others);
        replica.snapshot_saved(host.standby.newest());
        let wanted = host.member.point().release_wanted();
        replica.release(now, Lsn(wanted.0.saturating_sub(1)), out);
    }

    /// Ticks replica `i`'s blob copier, periodic sweep, pin follower, and sink.
    pub(crate) fn tick(&mut self, i: usize, now: Nanos, protocol: &mut History) {
        self.sync_wanted_to_copier(i, now, protocol);
        let mut out = Vec::new();
        let mut swept_horizon = None;
        if let Some(host) = self.hosts[i].as_mut() {
            if host.stopped_err.is_none() && !host.copier.is_stopped() {
                host.copier.tick(now, &mut out);
                if self.cfg.staging && now >= host.next_sweep {
                    let horizon = host.pins.horizon();
                    match host.store.sweep(horizon, 1024) {
                        Ok(removed) => {
                            if removed > 0 {
                                swept_horizon = Some(horizon.0);
                            }
                            if removed >= 1024 {
                                host.next_sweep = now;
                            } else {
                                host.next_sweep = now.saturating_add(self.cfg.sweep_every);
                            }
                        }
                        Err(e) => {
                            host.stopped_err = Some(e.to_string());
                        }
                    }
                }
            }
            for (sink, lead) in &mut host.sinks {
                if let Some(lead) = lead {
                    lead.set_now(now);
                }
                sink.set_snapshot(host.standby.newest());
                for _ in 0..4 {
                    match sink.step() {
                        Ok(true) => {}
                        Ok(false) | Err(_) => break,
                    }
                }
            }
        }
        if let Some(h) = swept_horizon
            && let Some(peer) = self.hosts[i]
                .as_ref()
                .map(|host| (host.node_id, host.stint))
        {
            for map in self.currently_durable.values_mut() {
                if let Some(&held) = map.get(&peer)
                    && held != 0
                    && held <= h
                {
                    map.remove(&peer);
                }
            }
            self.currently_durable.retain(|_, map| !map.is_empty());
        }
        if !out.is_empty() {
            self.process_copier_outputs(i, now, out, protocol);
        }
    }

    /// Feeds one decoded peer [`BlobMessage`] into replica `i`'s [`BlobCopier`].
    pub(crate) fn receive(&mut self, i: usize, now: Nanos, bytes: &Bytes, protocol: &mut History) {
        let message = match BlobMessage::decode(bytes) {
            Ok(m) => m,
            Err(e) => {
                protocol.broke(
                    ClusterRule::Anomaly,
                    format!("replica {i}: could not decode blob message: {e}"),
                );
                return;
            }
        };
        let mut out = Vec::new();
        if let Some(host) = self.hosts[i].as_mut()
            && host.stopped_err.is_none()
            && !host.copier.is_stopped()
        {
            host.copier.receive(now, message, &mut out);
        }
        if !out.is_empty() {
            self.process_copier_outputs(i, now, out, protocol);
        }
    }

    fn sync_wanted_to_copier(&mut self, i: usize, now: Nanos, protocol: &mut History) {
        let mut out = Vec::new();
        if self.cfg.staging
            && let Some(host) = self.hosts[i].as_mut()
            && host.stopped_err.is_none()
            && !host.copier.is_stopped()
        {
            let _ = host.copier.set_pin(PARTITION, host.wanted.pin(PARTITION).0);
            let mut wants = Vec::new();
            host.wanted.drain_unsubmitted(&mut wants);
            let sync_pins = host.wanted.take_pending_sync();
            if !sync_pins.is_empty() {
                for &(p, lsn) in &sync_pins {
                    let slot = host.synced_targets.entry(p).or_insert(Lsn::ZERO);
                    if Lsn(lsn) > *slot {
                        *slot = Lsn(lsn);
                    }
                }
                if let Err(why) = host.copier.enter_not_whole(now, sync_pins, &mut out) {
                    host.stopped_err = Some(why.to_string());
                }
            }
            for blob in wants {
                if let Err(r) = host.copier.want(now, blob, &mut out)
                    && r.code == RefusalCode::Overloaded
                {
                    host.wanted.requeue(&blob);
                }
            }
        }
        if !out.is_empty() {
            self.process_copier_outputs(i, now, out, protocol);
        }
    }

    fn forget_durable(&mut self, i: usize, blob: &BlobRef) {
        let Some(peer) = self.hosts[i].as_ref().map(|h| (h.node_id, h.stint)) else {
            return;
        };
        let key = blob_key(blob);
        let empty = if let Some(map) = self.currently_durable.get_mut(&key) {
            map.remove(&peer);
            map.is_empty()
        } else {
            false
        };
        if empty {
            self.currently_durable.remove(&key);
        }
    }

    fn maybe_restore_host_joined(&mut self, i: usize) {
        let Some(host) = self.hosts[i].as_mut() else {
            return;
        };
        if host.joined_dirty
            && host.stopped_err.is_none()
            && host.copier.is_whole()
            && host.copier.repairing() == 0
            && host.synced_targets.is_empty()
            && !host.wanted.has_pending_sync()
        {
            if let Err(e) = host.store.mark_joined() {
                host.stopped_err = Some(e.to_string());
            } else {
                host.joined_dirty = false;
            }
        }
    }

    fn record_durable(&mut self, i: usize, blob: BlobRef, expires: u64) {
        let Some(peer) = self.hosts[i].as_ref().map(|h| (h.node_id, h.stint)) else {
            return;
        };
        let map = self.currently_durable.entry(blob_key(&blob)).or_default();
        match map.get_mut(&peer) {
            Some(existing) => *existing = merge_expiry(*existing, expires),
            None => {
                map.insert(peer, expires);
            }
        }
        for host in self.hosts.iter_mut().flatten() {
            for offer in host.open_offers.values_mut() {
                if offer.blob == blob && expiry_covers(expires, offer.required) {
                    offer.holders.insert(peer);
                }
            }
        }
    }

    fn process_copier_outputs(
        &mut self,
        i: usize,
        now: Nanos,
        initial: Vec<BlobOutput>,
        protocol: &mut History,
    ) {
        let mut queue: VecDeque<BlobOutput> = initial.into();
        let mut step_pin = false;
        let mut ops: VecDeque<(BlobOpId, BlobOp)> = VecDeque::new();
        loop {
            while let Some(item) = queue.pop_front() {
                match item {
                    BlobOutput::Send { to, mut message } => {
                        if let BlobBody::Chunk { chunk, crc, .. } = &mut message.body
                            && !chunk.is_empty()
                            && self.rng.chance(self.damage_chance.0, self.damage_chance.1)
                        {
                            let mut corrupted = chunk.to_vec();
                            let k = self.rng.below(corrupted.len() as u64) as usize;
                            corrupted[k] ^= 1 << self.rng.below(8);
                            let recompute = match self.damage_mode {
                                BlobChunkDamage::BadCrc => false,
                                BlobChunkDamage::BadSha256 => true,
                                BlobChunkDamage::Mixed => self.rng.chance(1, 2),
                            };
                            if recompute {
                                *crc = crc32c(&corrupted);
                            }
                            *chunk = Bytes::from(corrupted);
                            self.chunks_damaged += 1;
                        }
                        let mut buf = Vec::new();
                        message.encode(&mut buf);
                        self.outgoing.push_back(OutBlobFrame {
                            from: i,
                            to,
                            bytes: Bytes::from(buf),
                        });
                    }
                    BlobOutput::Store { id, op } => {
                        ops.push_back((id, op));
                    }
                    BlobOutput::Held { id, blob, expires } => {
                        let (entry, is_valid_primary, oracle_epoch, node_id) =
                            match self.hosts[i].as_mut() {
                                Some(h) => (
                                    h.open_offers.remove(&id),
                                    h.role == Role::Primary
                                        && h.member_role == MemberRole::Member
                                        && !h.loading_open_entry,
                                    h.oracle_epoch,
                                    h.node_id,
                                ),
                                None => (None, false, 0, self.node_ids[i]),
                            };
                        if let Some(offer) = entry {
                            if !is_valid_primary {
                                protocol.broke(
                                    ClusterRule::Blobs,
                                    format!(
                                        "non-primary or open-entry-loading node {node_id} \
                                         acknowledged upload {}",
                                        offer.blob
                                    ),
                                );
                            }
                            if offer.epoch != oracle_epoch {
                                protocol.broke(
                                    ClusterRule::Blobs,
                                    format!(
                                        "node {node_id} acknowledged upload {} from stale epoch {} \
                                         at epoch {oracle_epoch}",
                                        offer.blob, offer.epoch
                                    ),
                                );
                            }
                            if !offer
                                .required_members
                                .has_quorum(|peer| offer.holders.contains(&peer))
                            {
                                protocol.broke(
                                    ClusterRule::Blobs,
                                    format!(
                                        "node {node_id} acknowledged upload {} (expires {}) \
                                         without R1 quorum: holders={:?}, current={:?}, next={:?}",
                                        offer.blob,
                                        offer.required,
                                        offer.holders,
                                        offer.required_members.current(),
                                        offer.required_members.next(),
                                    ),
                                );
                            }
                            let eff = merge_expiry(offer.required, expires);
                            let key = blob_key(&offer.blob);
                            match self.answered_uploads.get_mut(&key) {
                                Some(u) => u.max_expires = merge_expiry(u.max_expires, eff),
                                None => {
                                    self.answered_uploads.insert(
                                        key,
                                        AnsweredUpload {
                                            blob: offer.blob,
                                            data: offer.data,
                                            max_expires: eff,
                                        },
                                    );
                                }
                            }
                            self.upload_outcomes.insert(id, Ok(blob));
                        }
                    }
                    BlobOutput::TimedOut { id, refusal, .. } => {
                        if let Some(host) = self.hosts[i].as_mut() {
                            host.open_offers.remove(&id);
                        }
                        self.upload_outcomes.insert(id, Err(refusal));
                    }
                    BlobOutput::Fetched { blob, .. } => {
                        if let Some(host) = self.hosts[i].as_mut() {
                            host.wanted.mark_fetched(&blob);
                            step_pin = true;
                        }
                    }
                    BlobOutput::Absent { blob } => {
                        if let Some(host) = self.hosts[i].as_mut() {
                            host.wanted.mark_absent(&blob);
                            step_pin = true;
                        }
                    }
                    BlobOutput::LoadReady { id, blob, .. } => {
                        let result = if let Some(host) = self.hosts[i].as_mut() {
                            host.open_loads.remove(&id);
                            read_all_raw(&host.store, &blob)
                        } else {
                            Err(Refusal::new(RefusalCode::Stopped, "the replica went down"))
                        };
                        self.load_outcomes.insert(id, result);
                    }
                    BlobOutput::LoadFailed { id, refusal, .. } => {
                        if let Some(host) = self.hosts[i].as_mut() {
                            host.open_loads.remove(&id);
                        }
                        self.load_outcomes.insert(id, Err(refusal));
                    }
                    BlobOutput::Whole => {
                        if let Some(host) = self.hosts[i].as_mut() {
                            let clearable: Vec<PartitionId> =
                                host.wanted.take_clearable_sync(&host.synced_targets);
                            for p in clearable {
                                if let Err(e) = host.store.clear_sync_mark(p) {
                                    host.stopped_err = Some(e.to_string());
                                    break;
                                }
                                host.synced_targets.remove(&p);
                            }
                            if host.stopped_err.is_none()
                                && host.copier.repairing() == 0
                                && host.synced_targets.is_empty()
                                && !host.wanted.has_pending_sync()
                            {
                                if let Err(e) = host.store.mark_joined() {
                                    host.stopped_err = Some(e.to_string());
                                } else {
                                    host.joined_dirty = false;
                                }
                            }
                            self.notes.push(format!("replica {i}: blob store is whole"));
                        }
                    }
                    BlobOutput::ScopeMismatch { peer, scope } => {
                        self.notes.push(format!(
                            "replica {i}: blob scope mismatch from peer {peer} ({scope:#x})"
                        ));
                    }
                    BlobOutput::EpochNotice { to } => {
                        self.epoch_notices.push_back(OutEpochNotice { from: i, to });
                    }
                    BlobOutput::WholeReported {
                        epoch,
                        view,
                        node,
                        stint,
                        nonce,
                    } => {
                        self.whole_reports.push_back(OutWholeReport {
                            slot: i,
                            epoch,
                            view,
                            node,
                            stint,
                            nonce,
                        });
                    }
                    BlobOutput::Stopped => {
                        if let Some(host) = self.hosts[i].as_mut() {
                            if host.stopped_err.is_none() {
                                host.stopped_err = Some("blob copier stopped".to_string());
                            }
                            let r = Refusal::new(
                                RefusalCode::Unavailable,
                                host.stopped_err.clone().unwrap_or_default(),
                            );
                            for (id, _) in std::mem::take(&mut host.open_offers) {
                                self.upload_outcomes.insert(id, Err(r.clone()));
                            }
                            for (id, _) in std::mem::take(&mut host.open_loads) {
                                self.load_outcomes.insert(id, Err(r.clone()));
                            }
                        }
                        ops.clear();
                    }
                }
            }
            let Some((op_id, op)) = ops.pop_front() else {
                break;
            };
            let op_blob = match &op {
                BlobOp::FinishCopy { blob, .. }
                | BlobOp::Restage { blob, .. }
                | BlobOp::Stat { blob }
                | BlobOp::ReadRaw { blob, .. } => Some(*blob),
                _ => None,
            };
            let (done, next_out) = {
                let Some(host) = self.hosts[i].as_mut() else {
                    break;
                };
                if host.stopped_err.is_some() || host.copier.is_stopped() {
                    break;
                };
                let done = exec_sim_op(&mut host.store, op);
                if matches!(done, BlobDone::Corrupt { .. }) {
                    host.joined_dirty = true;
                }
                let mut next_out = Vec::new();
                host.copier
                    .store_done(now, op_id, done.clone(), &mut next_out);
                (done, next_out)
            };
            match (op_blob, &done) {
                (Some(blob), BlobDone::Finished { expires }) => {
                    self.record_durable(i, blob, *expires);
                }
                (Some(blob), BlobDone::Stat(Some(st))) => {
                    self.record_durable(i, blob, st.expires);
                }
                (Some(blob), BlobDone::Corrupt { .. }) => {
                    self.forget_durable(i, &blob);
                }
                _ => {}
            }
            queue.extend(next_out);
        }
        self.maybe_restore_host_joined(i);
        if step_pin {
            if let Some(host) = self.hosts[i].as_mut()
                && let Some(pin) = host.pin_follower.as_mut()
                && host.stopped_err.is_none()
            {
                for _ in 0..8 {
                    match pin.step() {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(e) => {
                            host.stopped_err = Some(e.to_string());
                            break;
                        }
                    }
                }
            }
            self.sync_wanted_to_copier(i, now, protocol);
        }
    }

    /// Writes `data` to replica `i`'s local store and submits an offer to its
    /// [`BlobCopier`].
    pub(crate) fn store_blob(
        &mut self,
        i: usize,
        now: Nanos,
        data: Bytes,
        explicit_expiry: Option<Option<Timestamp>>,
        protocol: &mut History,
    ) -> Result<u64, Refusal> {
        let Some(host) = self.hosts[i].as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        if let Some(err) = &host.stopped_err {
            return Err(Refusal::new(RefusalCode::Unavailable, err.clone()));
        }
        // Refuse non-primaries and open-entry loaders via `BlobCopier::offer`
        // before writing any bytes to the local blob store.
        if host.role != Role::Primary
            || host.member_role != MemberRole::Member
            || host.loading_open_entry
            || !host.copier.is_primary()
        {
            let id = self.next_offer;
            self.next_offer += 1;
            let mut out = Vec::new();
            let probe = BlobRef {
                hash: [0u8; 32],
                len: data.len() as u64,
            };
            match host.copier.offer(now, id, probe, [0u8; 32], 0, &mut out) {
                Err(r) => return Err(r),
                Ok(()) => {
                    protocol.broke(
                        ClusterRule::Blobs,
                        format!(
                            "node {} accepted upload offer while not an eligible primary \
                             (role={:?}, member_role={:?}, loading_open_entry={})",
                            host.node_id, host.role, host.member_role, host.loading_open_entry
                        ),
                    );
                    return Err(Refusal::not_leader(
                        None,
                        "uploads are only accepted by the primary",
                    ));
                }
            }
        }
        let expires_opt = match explicit_expiry {
            Some(exp) => exp.map(|t| Timestamp(t.0.max(1))),
            None if self.cfg.staging => {
                let base = Timestamp(now).max(host.swept).max(host.pins.latest());
                Some(Timestamp(base.0.saturating_add(self.cfg.blob_ttl).max(1)))
            }
            None => None,
        };
        let wid = host.store.begin().map_err(store_refusal)?;
        if let Err(e) = host.store.write(wid, &data) {
            host.store.abort(wid);
            return Err(store_refusal(e));
        }
        let blob = match expires_opt {
            Some(exp) => host.store.finish_staged(wid, exp),
            None => host.store.finish(wid),
        }
        .map_err(store_refusal)?;
        let Some(stat) = host.store.stat(&blob).map_err(store_refusal)? else {
            return Err(Refusal::overloaded(10));
        };
        let eff_local = stat.staged.map_or(0, |t| t.0.max(1));
        let required = expires_opt.map_or(0, |t| t.0.max(1));
        let id = self.next_offer;
        self.next_offer += 1;
        let mut out = Vec::new();
        host.copier
            .offer(now, id, blob, stat.sha256, required, &mut out)?;
        let offer_epoch = host.oracle_epoch;
        let required_members = host.oracle_members.clone();
        let mut holders = BTreeSet::new();
        if let Some(map) = self.currently_durable.get(&blob_key(&blob)) {
            for (&peer, &held) in map {
                if expiry_covers(held, required) {
                    holders.insert(peer);
                }
            }
        }
        host.open_offers.insert(
            id,
            OpenOffer {
                epoch: offer_epoch,
                blob,
                required,
                data,
                holders,
                required_members,
            },
        );
        self.record_durable(i, blob, eff_local);
        let live_covering: Vec<(usize, u64)> = self
            .hosts
            .iter()
            .enumerate()
            .filter_map(|(j, slot)| {
                let st = slot.as_ref()?.store.stat(&blob).ok()??;
                let exp = s_expires(st);
                expiry_covers(exp, required).then_some((j, exp))
            })
            .collect();
        for (j, exp) in live_covering {
            self.record_durable(j, blob, exp);
        }
        self.process_copier_outputs(i, now, out, protocol);
        Ok(id)
    }

    pub(crate) fn take_blob_stored(&mut self, id: u64) -> Option<Result<BlobRef, Refusal>> {
        self.upload_outcomes.remove(&id)
    }

    /// Reads `blob` from replica `i`'s local store or registers a remote peer
    /// fetch on its [`BlobCopier`].
    pub(crate) fn load_blob(
        &mut self,
        i: usize,
        now: Nanos,
        blob: BlobRef,
        protocol: &mut History,
    ) -> Result<u64, Refusal> {
        if blob.len > self.cfg.max_blob {
            return Err(Refusal::new(
                RefusalCode::TooLarge,
                "the blob is larger than the limit",
            ));
        }
        let Some(host) = self.hosts[i].as_mut() else {
            return Err(Refusal::new(RefusalCode::Stopped, "the replica is down"));
        };
        if let Some(err) = &host.stopped_err {
            return Err(Refusal::new(RefusalCode::Unavailable, err.clone()));
        }
        let id = self.next_load;
        self.next_load += 1;
        let mut out = Vec::new();
        let mut corrupt_expires = None;
        match host.store.contains(&blob) {
            Ok(true) => match read_all_raw(&host.store, &blob) {
                Ok(bytes) => {
                    self.load_outcomes.insert(id, Ok(bytes));
                    return Ok(id);
                }
                Err(r) if r.code == RefusalCode::Damaged => {
                    match host.store.quarantine(&blob) {
                        Ok(Some(Some(exp))) => corrupt_expires = Some(exp.0.max(1)),
                        Ok(Some(None)) | Ok(None) => corrupt_expires = Some(0),
                        Err(e) => return Err(store_refusal(e)),
                    }
                    host.joined_dirty = true;
                }
                Err(r) => {
                    self.load_outcomes.insert(id, Err(r));
                    return Ok(id);
                }
            },
            Ok(false) => {}
            Err(StoreError::Corrupt(_)) => {
                match host.store.quarantine(&blob) {
                    Ok(Some(Some(exp))) => corrupt_expires = Some(exp.0.max(1)),
                    Ok(Some(None)) | Ok(None) => corrupt_expires = Some(0),
                    Err(e) => return Err(store_refusal(e)),
                }
                host.joined_dirty = true;
            }
            Err(e) => return Err(store_refusal(e)),
        }
        if let Some(expires) = corrupt_expires {
            host.copier.note_corrupt(now, blob, expires, &mut out);
        }
        host.copier.load(now, id, blob, &mut out)?;
        host.open_loads.insert(id, blob);
        if corrupt_expires.is_some() {
            self.forget_durable(i, &blob);
        }
        self.process_copier_outputs(i, now, out, protocol);
        Ok(id)
    }

    pub(crate) fn take_blob_loaded(&mut self, id: u64) -> Option<Result<Bytes, Refusal>> {
        self.load_outcomes.remove(&id)
    }

    pub(crate) fn submit_command(
        &mut self,
        i: usize,
        mailbox: &[u8],
        idem: Option<IdemKey>,
        command: Command,
    ) -> Option<u64> {
        let host = self.hosts[i].as_mut()?;
        let token = self.next_token;
        self.next_token += 1;
        let caller = Caller::key(mailbox);
        host.member.command(token, &caller, idem, command);
        Some(token)
    }

    pub(crate) fn take_command_outcome(&mut self, token: u64) -> Option<Outcome<Inbox>> {
        self.command_outcomes.remove(&token)
    }

    pub(crate) fn is_whole(&self, i: usize) -> bool {
        self.hosts[i]
            .as_ref()
            .is_some_and(|h| h.copier.is_whole() && h.stopped_err.is_none())
    }

    pub(crate) fn wanted(&self, i: usize) -> usize {
        self.hosts[i].as_ref().map_or(0, |h| h.wanted.len())
    }

    pub(crate) fn missing(&self, i: usize) -> u64 {
        self.missing_accum[i] + self.hosts[i].as_ref().map_or(0, |h| h.pins.missing())
    }

    pub(crate) fn pinned_to(&self, i: usize) -> Lsn {
        self.hosts[i]
            .as_ref()
            .and_then(|h| h.pin_follower.as_ref())
            .map_or(Lsn::ZERO, BlobPinFollower::pinned_to)
    }

    pub(crate) fn horizon(&self, i: usize) -> Timestamp {
        self.hosts[i]
            .as_ref()
            .map_or(Timestamp(0), |h| h.pins.horizon())
    }

    pub(crate) fn active_transfers(&self, i: usize) -> usize {
        self.hosts[i]
            .as_ref()
            .map_or(0, |h| h.copier.active_transfers())
    }

    pub(crate) fn copier_counters(&self, i: usize) -> Option<BlobCounters> {
        self.hosts[i].as_ref().map(|h| h.copier.counters().clone())
    }

    pub(crate) fn stat_local(&self, i: usize, blob: &BlobRef) -> Option<BlobStat> {
        self.hosts[i]
            .as_ref()
            .and_then(|h| h.store.stat(blob).ok().flatten())
    }

    pub(crate) fn staged_count(&self, i: usize) -> usize {
        let Some(host) = self.hosts[i].as_ref() else {
            return 0;
        };
        let mut after = None;
        let mut count = 0usize;
        let mut page = Vec::new();
        loop {
            page.clear();
            let Ok(end) = host.store.names(after.as_ref(), 256, &mut page) else {
                break;
            };
            count += page.iter().filter(|(_, s)| s.is_some()).count();
            if end || page.is_empty() {
                break;
            }
            after = page.last().map(|(b, _)| *b);
        }
        count
    }

    /// Whether every active member replica is whole, has pinned up to `head`,
    /// and has no pending wanted blobs.
    pub(crate) fn all_settled(&self, active_slots: &[usize], head: Lsn) -> bool {
        if active_slots.is_empty() {
            return false;
        }
        for &i in active_slots {
            let Some(host) = self.hosts.get(i).and_then(|s| s.as_ref()) else {
                return false;
            };
            if host.stopped_err.is_some()
                || host.copier.is_stopped()
                || !host.copier.is_whole()
                || !host.wanted.is_empty()
                || host.copier.open_wants() > 0
                || host.copier.repairing() > 0
                || host.copier.active_transfers() > 0
                || host.copier.open_offers() > 0
                || host.copier.open_loads() > 0
                || host.copier.taking() > 0
            {
                return false;
            }
            if let Some(pin) = host.pin_follower.as_ref()
                && pin.pinned_to() < head
            {
                return false;
            }
        }
        true
    }

    /// Disables or enables automatic idle-partition `Engine::stamp` emissions.
    pub(crate) fn set_auto_stamp(&mut self, enabled: bool) {
        self.auto_stamp = enabled;
    }

    /// Checks that every answered upload named by a committed fact stamped at
    /// or before its expiry reads back byte-for-byte intact from every whole
    /// active member replica.
    pub(crate) fn check(&self, active_slots: &[usize], log: &[Batch], protocol: &mut History) {
        let mut named = Vec::new();
        for b in log {
            for (j, payload) in batch_records(&b.bytes).enumerate() {
                let lsn = Lsn(b.header.first.0 + j as u64);
                let Ok(view) = RecordView::parse(payload) else {
                    protocol.broke(
                        ClusterRule::Engine(Rule::Diverged),
                        format!("settled record at {lsn} failed to parse"),
                    );
                    continue;
                };
                let codec_ctx = CodecCtx::new(
                    PARTITION,
                    view.key,
                    Position {
                        partition: PARTITION,
                        lsn,
                    },
                );
                let fact_count = view.fact_count();
                for (idx, raw) in view.facts().enumerate() {
                    let fact_ctx = codec_ctx.with_fact_position(idx as u32, fact_count);
                    let Ok(DecodeOutcome::Value(fact)) = self.app.decode_fact(raw, &fact_ctx)
                    else {
                        protocol.broke(
                            ClusterRule::Engine(Rule::Diverged),
                            format!("settled fact at {lsn} failed to decode"),
                        );
                        continue;
                    };
                    named.clear();
                    self.app.blob_refs(&fact, &mut named);
                    for &blob in &named {
                        let Some(upload) = self.answered_uploads.get(&blob_key(&blob)) else {
                            continue;
                        };
                        let in_time = upload.max_expires == 0 || view.at.0 <= upload.max_expires;
                        if !in_time {
                            continue;
                        }
                        for &i in active_slots {
                            let Some(host) = self.hosts.get(i).and_then(|s| s.as_ref()) else {
                                continue;
                            };
                            if !host.copier.is_whole() || host.stopped_err.is_some() {
                                continue;
                            }
                            let pinned_past = host
                                .pin_follower
                                .as_ref()
                                .is_none_or(|p| p.pinned_to() >= lsn);
                            match host.store.stat(&upload.blob) {
                                Ok(Some(st)) => {
                                    if self.cfg.staging && pinned_past && st.staged.is_some() {
                                        protocol.broke(
                                            ClusterRule::Blobs,
                                            format!(
                                                "replica {i} pinned past {lsn} yet blob {} is \
                                                 still staged",
                                                upload.blob
                                            ),
                                        );
                                        continue;
                                    }
                                    match read_all_raw(&host.store, &upload.blob) {
                                        Ok(bytes) if bytes == upload.data => {}
                                        Ok(bytes) => protocol.broke(
                                            ClusterRule::Blobs,
                                            format!(
                                                "replica {i}: blob {} at {lsn} bytes differ \
                                                 (len {} vs {})",
                                                upload.blob,
                                                bytes.len(),
                                                upload.data.len()
                                            ),
                                        ),
                                        Err(r) => protocol.broke(
                                            ClusterRule::Blobs,
                                            format!(
                                                "replica {i}: could not read blob {} at {lsn}: \
                                                 {r:?}",
                                                upload.blob
                                            ),
                                        ),
                                    }
                                }
                                Ok(None) => {
                                    if pinned_past {
                                        protocol.broke(
                                            ClusterRule::Blobs,
                                            format!(
                                                "whole replica {i} is missing answered in-time \
                                                 blob {} named at {lsn} (stamp {}, expires {})",
                                                upload.blob, view.at.0, upload.max_expires
                                            ),
                                        );
                                    }
                                }
                                Err(e) => protocol.broke(
                                    ClusterRule::Blobs,
                                    format!(
                                        "replica {i}: stat failed for blob {} at {lsn}: {e}",
                                        upload.blob
                                    ),
                                ),
                            }
                        }
                    }
                }
            }
        }
    }
}

fn store_refusal(error: StoreError) -> Refusal {
    match error {
        StoreError::NotFound => Refusal::new(RefusalCode::NotFound, "no such blob"),
        StoreError::Invalid(why) => Refusal::new(RefusalCode::TooLarge, why),
        StoreError::Full(why) => {
            let mut refusal = Refusal::overloaded(10);
            refusal.detail = why;
            refusal
        }
        StoreError::Corrupt(why) => Refusal::new(RefusalCode::Damaged, why),
        StoreError::Io(e) => Refusal::new(RefusalCode::Unavailable, e.to_string()),
        StoreError::NotHeld(p) => Refusal::new(
            RefusalCode::Unavailable,
            format!("partition {p} is not held on this node"),
        ),
        other => Refusal::new(RefusalCode::Internal, other.to_string()),
    }
}

fn read_all_raw(store: &dyn BlobStore, blob: &BlobRef) -> Result<Bytes, Refusal> {
    let mut data = vec![0u8; blob.len as usize];
    let mut at = 0usize;
    while at < data.len() {
        match store.read_raw(blob, at as u64, &mut data[at..]) {
            Ok(0) => {
                return Err(Refusal::new(
                    RefusalCode::Damaged,
                    "the blob is shorter than its name",
                ));
            }
            Ok(n) => at += n,
            Err(StoreError::NotFound) => return Err(Refusal::overloaded(10)),
            Err(e) => return Err(store_refusal(e)),
        }
    }
    Ok(Bytes::from(data))
}

fn quarantine_sim_op(store: &mut dyn BlobStore, blob: &BlobRef) -> BlobDone {
    match store.quarantine(blob) {
        Ok(Some(Some(exp))) => BlobDone::Corrupt {
            expires: exp.0.max(1),
        },
        Ok(Some(None)) | Ok(None) => BlobDone::Corrupt { expires: 0 },
        Err(_) => BlobDone::Failed,
    }
}

fn exec_sim_op(store: &mut dyn BlobStore, op: BlobOp) -> BlobDone {
    match op {
        BlobOp::Stat { blob } => match store.stat(&blob) {
            Ok(st) => BlobDone::Stat(st.map(|s| ClusterBlobStat {
                sha256: s.sha256,
                expires: s.staged.map_or(0, |t| t.0.max(1)),
            })),
            Err(StoreError::Corrupt(_)) => quarantine_sim_op(store, &blob),
            Err(_) => BlobDone::Failed,
        },
        BlobOp::ReadRaw { blob, offset, len } => match store.stat(&blob) {
            Ok(None) => BlobDone::ReadRaw(None),
            Ok(Some(st)) => {
                let want = blob.len.saturating_sub(offset).min(len as u64) as usize;
                let mut buf = vec![0u8; want];
                let mut at = 0usize;
                while at < want {
                    match store.read_raw(&blob, offset + at as u64, &mut buf[at..]) {
                        Ok(0) => return quarantine_sim_op(store, &blob),
                        Ok(n) => at += n,
                        Err(StoreError::NotFound) => return BlobDone::ReadRaw(None),
                        Err(StoreError::Corrupt(_)) => return quarantine_sim_op(store, &blob),
                        Err(_) => return BlobDone::Failed,
                    }
                }
                BlobDone::ReadRaw(Some(BlobRead {
                    stat: ClusterBlobStat {
                        sha256: st.sha256,
                        expires: s_expires(st),
                    },
                    data: Bytes::from(buf),
                }))
            }
            Err(StoreError::Corrupt(_)) => quarantine_sim_op(store, &blob),
            Err(_) => BlobDone::Failed,
        },
        BlobOp::Begin => match store.begin() {
            Ok(id) => BlobDone::Begun(id),
            Err(StoreError::Full(_) | StoreError::Invalid(_)) => BlobDone::Full,
            Err(_) => BlobDone::Failed,
        },
        BlobOp::Write { id, data } => match store.write(id, &data) {
            Ok(()) => BlobDone::Done,
            Err(_) => BlobDone::Failed,
        },
        BlobOp::FinishCopy {
            id,
            blob,
            sha256,
            expires,
        } => {
            let exp = (expires != 0).then_some(Timestamp(expires));
            match store.finish_copy(id, blob, sha256, exp) {
                Ok(eff) => BlobDone::Finished {
                    expires: eff.map_or(0, |t| t.0.max(1)),
                },
                Err(StoreError::Invalid(_)) => BlobDone::Mismatch,
                Err(StoreError::Full(_)) => BlobDone::Full,
                Err(_) => BlobDone::Failed,
            }
        }
        BlobOp::Restage {
            blob,
            expected_sha256,
            expires,
        } => {
            let exp = (expires != 0).then_some(Timestamp(expires));
            match store.restage(&blob, expected_sha256, exp) {
                Ok(st) => BlobDone::Stat(st.map(|s| ClusterBlobStat {
                    sha256: s.sha256,
                    expires: s.staged.map_or(0, |t| t.0.max(1)),
                })),
                Err(StoreError::Invalid(_)) => BlobDone::Mismatch,
                Err(StoreError::Full(_)) => BlobDone::Full,
                Err(StoreError::Corrupt(_)) => quarantine_sim_op(store, &blob),
                Err(_) => BlobDone::Failed,
            }
        }
        BlobOp::Abort { id } => {
            store.abort(id);
            BlobDone::Done
        }
        BlobOp::Names { after, max } => {
            let mut listed = Vec::with_capacity(max.min(256));
            match store.names(after.as_ref(), max, &mut listed) {
                Ok(end) => BlobDone::Names {
                    entries: listed
                        .into_iter()
                        .map(|(blob, staged)| BlobName {
                            blob,
                            expires: staged.map_or(0, |t| t.0.max(1)),
                        })
                        .collect(),
                    end,
                },
                Err(_) => BlobDone::Failed,
            }
        }
        _ => BlobDone::Failed,
    }
}

fn s_expires(st: BlobStat) -> u64 {
    st.staged.map_or(0, |t| t.0.max(1))
}
