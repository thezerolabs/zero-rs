//! Runtime driver for resumable disk state-store checkpoint transfers.
//!
//! Coordinates per-device budgets and per-partition transfer state machines
//! above [`zr_state::transfer`]:
//!
//! * [`DiskTransferHub`] shares one [`RoomReservation`] ledger (such as
//!   [`DiskRoomLedger`]) across every partition on a physical store device,
//!   enforces per-device transfer chunk concurrency ([`device_chunk_limit`])
//!   and read-queue byte budgets ([`device_queue_budget_bytes`]), derives the
//!   local transfer rate ceiling `r` ([`derive_transfer_rate`]), and forwards
//!   per-partition [`SweepHold`] updates to an attached [`SweepHoldSink`]
//!   ([`DeviceScheduler`] or [`MergePool`]).
//! * [`PartitionTransferDriver`] owns a single partition's outbound
//!   [`TransferSender`] streams, inbound [`TransferReceiver`], 64-seal
//!   [`Cl5Comparator`] peer history checker, [`TransferPacer`] for
//!   [`TransferMode::Now`] moves, [`WhenAbleTracker`] wait reporter, and
//!   [`RoundTracker`] retry spacing tracker.
//! * Wire bridge helpers ([`store_position_to_report`],
//!   [`report_to_store_position`], [`encode_store_position`],
//!   [`decode_store_position`], [`cluster_store_position`]) convert between
//!   [`zr_cluster::StorePosition`] and [`StorePositionReport`] using the
//!   identical 49-byte little-endian layout.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use zr_cluster::{SnapWriteOutcome, StorePosition};
use zr_core::{Nanos, Refusal, RefusalCode};
use zr_io::{Clock, Dir};
use zr_state::DiskStore;
use zr_state::checkpoint::DEFAULT_L0_HARD;
use zr_state::format::{FormatError, Settings};
use zr_state::listing::SEAL_HASH_LEN;
use zr_state::merge::{DeviceScheduler, MergePool, PartitionId as MergePartitionId, SweepHold};
use zr_state::run::Reads;
use zr_state::transfer::{
    ChunkOutcome, Cl5Comparator, Cl5Divergence, Cl5Outcome, ConditionReport,
    DEFAULT_TRANSFER_QUEUE_TIME_NS, DiskRoomLedger, InstallCleanup, InstallOutcome, MeterGrant,
    NowPlan, PROGRESS_FILE_NAME, PacingOutcome, PacingPlan, ReceiverConfig, ReceiverError,
    RoomReservation, RoundDecision, RoundTracker, SenderConfig, SenderError, SenderHoldCheck,
    StorePositionReport, SweepHoldDecision, TRANSFER_CHUNK_BYTES, TransferChunk, TransferFigures,
    TransferMode, TransferPacer, TransferPinRegistry, TransferProgress, TransferReceiver,
    TransferSender, TransferWaitReport, WhenAbleStatus, WhenAbleTracker, derive_transfer_rate,
    device_chunk_limit, device_queue_budget_bytes, evaluate_conditions, load_progress,
};

/// Canonical refusal detail reported with [`RefusalCode::Overloaded`] while a
/// [`TransferMode::Now`] move is pacing partition admission.
pub const TRANSFER_PACED_DETAIL: &str = "transfer_paced";

/// Default assumed physical device bandwidth (`B`, 6 GB/s) when constructing a
/// [`DeviceTransferConfig`] without a measured device rate yet.
pub const DEFAULT_DEVICE_RATE_BPS: u64 = 6_000_000_000;

/// Default assumed peer link bandwidth (10 GB/s) when constructing a
/// [`DeviceTransferConfig`].
pub const DEFAULT_LINK_RATE_BPS: u64 = 10_000_000_000;

/// Default merge piece size (256 MiB) used as the lower bound of
/// [`device_queue_budget_bytes`].
pub const DEFAULT_TRANSFER_PIECE_BYTES: u64 = 256 << 20;

const _: () = assert!(
    StorePosition::WIRE_BYTES == StorePositionReport::WIRE_BYTES,
    "cluster and state StorePosition wire lengths must match",
);
const _: () = assert!(
    StorePosition::FLAG_RECEIVING == StorePositionReport::FLAG_RECEIVING
        && StorePosition::FLAG_HAS_TABLES == StorePositionReport::FLAG_HAS_TABLES
        && StorePosition::FLAGS_MASK == StorePositionReport::FLAGS_MASK,
    "cluster and state StorePosition flag bits must match",
);

// ---------------------------------------------------------------------------
// StorePosition <-> StorePositionReport 49-byte LE wire bridge
// ---------------------------------------------------------------------------

/// Encodes a [`StorePosition`] into the canonical 49-byte little-endian layout,
/// rejecting reserved flag bits.
pub fn encode_store_position(
    pos: &StorePosition,
) -> Result<[u8; StorePositionReport::WIRE_BYTES], FormatError> {
    store_position_to_report(pos)?.encode()
}

/// Decodes a [`StorePosition`] from the canonical 49-byte little-endian layout,
/// rejecting reserved flag bits.
pub fn decode_store_position(
    bytes: &[u8; StorePositionReport::WIRE_BYTES],
) -> Result<StorePosition, FormatError> {
    let report = StorePositionReport::decode(bytes)?;
    Ok(StorePosition {
        applied: report.applied,
        runs_owed: report.runs_owed,
        sealed_boundary: report.sealed_boundary,
        sealed_position: report.sealed_position,
        seal_hash: report.seal_hash,
        flags: report.flags,
    })
}

/// Converts a cluster [`StorePosition`] into a validated state
/// [`StorePositionReport`], rejecting reserved flag bits.
pub fn store_position_to_report(pos: &StorePosition) -> Result<StorePositionReport, FormatError> {
    if pos.flags & !StorePositionReport::FLAGS_MASK != 0 {
        return Err(FormatError::Damaged {
            what: "a store position",
            why: "reserved flag bits are set",
        });
    }
    Ok(StorePositionReport {
        applied: pos.applied,
        runs_owed: pos.runs_owed,
        sealed_boundary: pos.sealed_boundary,
        sealed_position: pos.sealed_position,
        seal_hash: pos.seal_hash,
        flags: pos.flags,
    })
}

/// Converts a state [`StorePositionReport`] into a validated cluster
/// [`StorePosition`], rejecting reserved flag bits.
pub fn report_to_store_position(
    report: &StorePositionReport,
) -> Result<StorePosition, FormatError> {
    if report.flags & !StorePosition::FLAGS_MASK != 0 {
        return Err(FormatError::Refused {
            what: "a store position report",
            why: "reserved flag bits are set",
        });
    }
    Ok(StorePosition {
        applied: report.applied,
        runs_owed: report.runs_owed,
        sealed_boundary: report.sealed_boundary,
        sealed_position: report.sealed_position,
        seal_hash: report.seal_hash,
        flags: report.flags,
    })
}

/// Builds a peer acknowledgement [`StorePosition`] snapshot directly from
/// `store` with `receiving` reflected in [`StorePosition::FLAG_RECEIVING`].
pub fn cluster_store_position(store: &DiskStore, receiving: bool) -> StorePosition {
    let report = store.store_position_report(receiving);
    StorePosition {
        applied: report.applied,
        runs_owed: report.runs_owed,
        sealed_boundary: report.sealed_boundary,
        sealed_position: report.sealed_position,
        seal_hash: report.seal_hash,
        flags: report.flags & StorePosition::FLAGS_MASK,
    }
}

/// Effective [`Reads`] mode matching `store`'s configured cache policy.
pub fn store_reads(store: &DiskStore) -> Reads {
    if store.health().read_back_through_cache {
        Reads::ThroughCache
    } else {
        Reads::Direct
    }
}

// ---------------------------------------------------------------------------
// Sweep-hold target sink (DeviceScheduler / MergePool)
// ---------------------------------------------------------------------------

/// Target merge scheduler receiving per-partition [`SweepHold`] updates from a
/// [`DiskTransferHub`].
pub trait SweepHoldSink: Send + Sync + 'static {
    /// Installs or clears `hold` for `partition`.
    fn set_sweep_hold(&self, partition: MergePartitionId, hold: SweepHold);
}

impl SweepHoldSink for MergePool {
    fn set_sweep_hold(&self, partition: MergePartitionId, hold: SweepHold) {
        MergePool::set_sweep_hold(self, partition, hold);
    }
}

impl SweepHoldSink for Mutex<DeviceScheduler> {
    fn set_sweep_hold(&self, partition: MergePartitionId, hold: SweepHold) {
        let mut sched = self.lock().unwrap_or_else(|e| e.into_inner());
        sched.set_sweep_hold(partition, hold);
    }
}

// ---------------------------------------------------------------------------
// Device-level coordinator (`DiskTransferHub`)
// ---------------------------------------------------------------------------

/// Configuration governing transfer budgets on one physical store device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceTransferConfig {
    /// Measured or stated device rate `B` in bytes per second.
    pub device_rate_bps: u64,
    /// Lowered device rate `L` in bytes per second (`0` when not lowered).
    pub lowered_rate_bps: u64,
    /// Peer link bandwidth in bytes per second.
    pub link_bps: u64,
    /// Whether the replication log shares this store device (restricts
    /// concurrent transfer chunks to `1` when effective rate `< 2 GB/s`).
    pub log_shares_device: bool,
    /// Merge piece size in bytes used as the lower bound on read-queue budget.
    pub piece_bytes: u64,
    /// Device transfer read-queue time budget (default 250 µs).
    pub queue_time_ns: Nanos,
    /// Fixed store space reserves in bytes (active merges + one checkpoint + `log_reserve`).
    pub reserves_bytes: u64,
}

impl DeviceTransferConfig {
    /// Effective device bandwidth `min(B, L)` (or `B` when `lowered_rate_bps == 0`).
    pub const fn effective_device_rate_bps(&self) -> u64 {
        if self.lowered_rate_bps > 0 && self.lowered_rate_bps < self.device_rate_bps {
            self.lowered_rate_bps
        } else {
            self.device_rate_bps
        }
    }

    /// Derived local transfer rate ceiling `r` in bytes per second.
    pub fn derived_transfer_rate_bps(&self) -> u64 {
        derive_transfer_rate(self.device_rate_bps, self.lowered_rate_bps, self.link_bps)
    }

    /// Maximum concurrent transfer chunks permitted at this device (`1` or `4`).
    pub const fn chunk_limit(&self) -> usize {
        device_chunk_limit(self.effective_device_rate_bps(), self.log_shares_device)
    }

    /// Device-wide transfer read in-flight byte budget.
    pub fn read_queue_budget_bytes(&self) -> u64 {
        device_queue_budget_bytes(
            self.effective_device_rate_bps(),
            self.piece_bytes,
            self.queue_time_ns,
        )
    }
}

impl Default for DeviceTransferConfig {
    fn default() -> DeviceTransferConfig {
        DeviceTransferConfig {
            device_rate_bps: DEFAULT_DEVICE_RATE_BPS,
            lowered_rate_bps: 0,
            link_bps: DEFAULT_LINK_RATE_BPS,
            log_shares_device: true,
            piece_bytes: DEFAULT_TRANSFER_PIECE_BYTES,
            queue_time_ns: DEFAULT_TRANSFER_QUEUE_TIME_NS,
            reserves_bytes: 0,
        }
    }
}

/// Reason a device-level transfer read permit could not be acquired right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceBudgetBusy {
    /// Device already has `limit` transfer chunks in flight.
    ChunkLimitReached {
        /// Currently active transfer chunks on the device.
        in_flight: usize,
        /// Configured concurrency cap (`1` on a slow shared device, `4` otherwise).
        limit: usize,
    },
    /// Adding `requested_bytes` would exceed the device read-queue byte budget.
    QueueBytesFull {
        /// Bytes currently queued by in-flight transfer reads on the device.
        queued_bytes: u64,
        /// Bytes requested for this chunk read.
        requested_bytes: u64,
        /// Configured read-queue byte ceiling.
        budget_bytes: u64,
    },
}

impl fmt::Display for DeviceBudgetBusy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceBudgetBusy::ChunkLimitReached { in_flight, limit } => {
                write!(
                    f,
                    "device transfer chunk limit reached ({in_flight}/{limit})"
                )
            }
            DeviceBudgetBusy::QueueBytesFull {
                queued_bytes,
                requested_bytes,
                budget_bytes,
            } => write!(
                f,
                "device transfer read queue full ({queued_bytes} + {requested_bytes} > {budget_bytes} bytes)"
            ),
        }
    }
}

/// Point-in-time snapshot of a [`DiskTransferHub`]'s budgets and usage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceTransferStats {
    /// Current effective device rate `min(B, L)` in bytes per second.
    pub effective_device_rate_bps: u64,
    /// Whether the log shares this store device.
    pub log_shares_device: bool,
    /// Derived local transfer rate ceiling `r` in bytes per second.
    pub derived_rate_bps: u64,
    /// Active per-device transfer chunk concurrency limit (`1` or `4`).
    pub chunk_limit: usize,
    /// Active device-wide read-queue byte budget.
    pub read_queue_budget_bytes: u64,
    /// Transfer chunks currently holding a device read permit.
    pub in_flight_chunks: usize,
    /// Transfer read bytes currently holding a device read permit.
    pub in_flight_read_bytes: u64,
    /// High-water mark of concurrent transfer chunks observed on this device.
    pub peak_in_flight_chunks: usize,
    /// High-water mark of in-flight transfer read bytes observed on this device.
    pub peak_in_flight_read_bytes: u64,
    /// Free unreserved disk bytes currently reported by the room ledger.
    pub room_available_bytes: u64,
    /// Number of partitions on this device currently holding an active [`SweepHold`].
    pub active_sweep_holds: usize,
}

struct HubState {
    cfg: DeviceTransferConfig,
    in_flight_chunks: usize,
    in_flight_read_bytes: u64,
    peak_in_flight_chunks: usize,
    peak_in_flight_read_bytes: u64,
    sweep_holds: BTreeMap<MergePartitionId, SweepHold>,
    sweep_sink: Option<Arc<dyn SweepHoldSink>>,
}

/// Shared per-physical-device coordinator for checkpoint transfers across all
/// partitions residing on the same store disk.
///
/// Holds one shared [`RoomReservation`] ledger, enforces per-device transfer
/// chunk concurrency and read-queue byte budgets, and forwards partition
/// [`SweepHold`] updates to an optional [`SweepHoldSink`].
pub struct DiskTransferHub {
    room: Arc<dyn RoomReservation>,
    state: Mutex<HubState>,
}

impl DiskTransferHub {
    /// Creates a new per-device hub backed by `room`.
    pub fn new(cfg: DeviceTransferConfig, room: Arc<dyn RoomReservation>) -> Arc<DiskTransferHub> {
        Arc::new(DiskTransferHub {
            room,
            state: Mutex::new(HubState {
                cfg,
                in_flight_chunks: 0,
                in_flight_read_bytes: 0,
                peak_in_flight_chunks: 0,
                peak_in_flight_read_bytes: 0,
                sweep_holds: BTreeMap::new(),
                sweep_sink: None,
            }),
        })
    }

    /// Creates a new per-device hub backed by a shared [`DiskRoomLedger`].
    pub fn with_ledger(
        cfg: DeviceTransferConfig,
        ledger: Arc<DiskRoomLedger>,
    ) -> Arc<DiskTransferHub> {
        let room: Arc<dyn RoomReservation> = ledger;
        Self::new(cfg, room)
    }

    /// Creates a new per-device hub with `room` and an attached [`SweepHoldSink`].
    pub fn with_sweep_sink(
        cfg: DeviceTransferConfig,
        room: Arc<dyn RoomReservation>,
        sink: Arc<dyn SweepHoldSink>,
    ) -> Arc<DiskTransferHub> {
        let hub = Self::new(cfg, room);
        hub.set_sweep_sink(Some(sink));
        hub
    }

    /// Attaches, replaces, or clears the [`SweepHoldSink`] receiving partition
    /// sweep-hold updates.
    ///
    /// Intended to be configured once during startup before concurrent transfer
    /// drivers mutate holds. When attaching a sink, any currently active
    /// partition sweep holds are replayed onto the new sink immediately after
    /// releasing the hub lock; holds previously forwarded to an earlier sink
    /// are not retroactively cleared.
    pub fn set_sweep_sink(&self, sink: Option<Arc<dyn SweepHoldSink>>) {
        let snapshot: Vec<(MergePartitionId, SweepHold)> = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.sweep_sink = sink.clone();
            if sink.is_some() {
                st.sweep_holds
                    .iter()
                    .map(|(&p, h)| (p, h.clone()))
                    .collect()
            } else {
                Vec::new()
            }
        };
        if let Some(target) = sink {
            for (partition, hold) in snapshot {
                target.set_sweep_hold(partition, hold);
            }
        }
    }

    /// Shared disk-room reservation hook used by every incoming stream on this device.
    pub fn room_reservation(&self) -> &Arc<dyn RoomReservation> {
        &self.room
    }

    /// Current device transfer configuration snapshot.
    pub fn config(&self) -> DeviceTransferConfig {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cfg
    }

    /// Updates the device's measured rate `B` and lowered rate `L` (`0` when not
    /// lowered), immediately updating the derived transfer rate, chunk limit,
    /// and read-queue byte budget.
    pub fn update_device_rate(&self, device_rate_bps: u64, lowered_rate_bps: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cfg.device_rate_bps = device_rate_bps;
        st.cfg.lowered_rate_bps = lowered_rate_bps;
    }

    /// Updates the configured store space reserves (`reserves_bytes`).
    pub fn set_reserves_bytes(&self, reserves_bytes: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cfg.reserves_bytes = reserves_bytes;
    }

    /// Configured store reserves in bytes (active merges + one checkpoint + `log_reserve`).
    pub fn reserves_bytes(&self) -> u64 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cfg.reserves_bytes
    }

    /// Derived local transfer rate ceiling `r` in bytes per second.
    pub fn derived_transfer_rate_bps(&self) -> u64 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cfg.derived_transfer_rate_bps()
    }

    /// Maximum concurrent transfer chunks permitted at this device (`1` or `4`).
    pub fn chunk_limit(&self) -> usize {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cfg.chunk_limit()
    }

    /// Device-wide transfer read in-flight byte budget.
    pub fn read_queue_budget_bytes(&self) -> u64 {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.cfg.read_queue_budget_bytes()
    }

    /// Builds a [`SenderConfig`] populated with this device's derived transfer
    /// rate `r`, device chunk limit, and `transfer_pin_bytes` (`D`).
    pub fn default_sender_config(&self, transfer_pin_bytes: u64) -> SenderConfig {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        SenderConfig {
            transfer_pin_bytes,
            rate_bps: st.cfg.derived_transfer_rate_bps(),
            max_window: st.cfg.chunk_limit(),
            ..SenderConfig::default()
        }
    }

    /// Builds a [`ReceiverConfig`] populated with this device's derived transfer
    /// rate `r`, device chunk limit, `reads`, and optional `pin_registry`.
    pub fn default_receiver_config(
        &self,
        reads: Reads,
        pin_registry: Option<Arc<TransferPinRegistry>>,
    ) -> ReceiverConfig {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        ReceiverConfig {
            reads,
            pin_registry,
            rate_bps: st.cfg.derived_transfer_rate_bps(),
            max_window: st.cfg.chunk_limit(),
            ..ReceiverConfig::default()
        }
    }

    /// Builds a [`ReceiverConfig`] wired directly to `store`'s read mode and
    /// [`TransferPinRegistry`].
    pub fn default_receiver_config_for(&self, store: &DiskStore) -> ReceiverConfig {
        self.default_receiver_config(store_reads(store), Some(store.transfer_pins().clone()))
    }

    /// Builds a [`ReceiverConfig`] for receiving the stream announced by
    /// `offer` into `store`: as [`Self::default_receiver_config_for`], with
    /// [`ReceiverConfig::expected_seal_hash`] set to the offer's seal hash so
    /// the receiver refuses a seal or chunk of any other checkpoint and never
    /// resumes a progress note of another stream of equal size (#339).
    pub fn receiver_config_for_offer(
        &self,
        store: &DiskStore,
        offer: &TransferStreamOffer,
    ) -> ReceiverConfig {
        ReceiverConfig {
            expected_seal_hash: Some(offer.seal_hash),
            ..self.default_receiver_config_for(store)
        }
    }

    /// Attempts to acquire one device transfer read permit for `bytes`.
    ///
    /// Enforces both [`Self::chunk_limit`] and [`Self::read_queue_budget_bytes`].
    /// Dropping the returned [`DeviceReadPermit`] immediately returns both the
    /// chunk slot and the reserved bytes to the hub.
    pub fn try_acquire_read_permit(
        self: &Arc<DiskTransferHub>,
        bytes: u64,
    ) -> Result<DeviceReadPermit, DeviceBudgetBusy> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let limit = st.cfg.chunk_limit();
        if st.in_flight_chunks >= limit {
            return Err(DeviceBudgetBusy::ChunkLimitReached {
                in_flight: st.in_flight_chunks,
                limit,
            });
        }
        let budget = st.cfg.read_queue_budget_bytes();
        let next_bytes = st.in_flight_read_bytes.saturating_add(bytes);
        if next_bytes > budget {
            return Err(DeviceBudgetBusy::QueueBytesFull {
                queued_bytes: st.in_flight_read_bytes,
                requested_bytes: bytes,
                budget_bytes: budget,
            });
        }
        st.in_flight_chunks = st.in_flight_chunks.saturating_add(1);
        st.in_flight_read_bytes = next_bytes;
        if st.in_flight_chunks > st.peak_in_flight_chunks {
            st.peak_in_flight_chunks = st.in_flight_chunks;
        }
        if st.in_flight_read_bytes > st.peak_in_flight_read_bytes {
            st.peak_in_flight_read_bytes = st.in_flight_read_bytes;
        }
        Ok(DeviceReadPermit {
            hub: self.clone(),
            bytes,
            released: false,
        })
    }

    /// Installs or clears `hold` for `partition` and forwards it to any attached
    /// [`SweepHoldSink`] outside the hub lock.
    pub fn apply_sweep_hold(&self, partition: MergePartitionId, hold: SweepHold) {
        let sink = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if hold.is_active() {
                st.sweep_holds.insert(partition, hold.clone());
            } else {
                st.sweep_holds.remove(&partition);
            }
            st.sweep_sink.clone()
        };
        if let Some(target) = sink {
            target.set_sweep_hold(partition, hold);
        }
    }

    /// Returns the currently installed [`SweepHold`] for `partition`
    /// ([`SweepHold::none`] when inactive).
    pub fn sweep_hold_for(&self, partition: MergePartitionId) -> SweepHold {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.sweep_holds
            .get(&partition)
            .cloned()
            .unwrap_or_else(SweepHold::none)
    }

    /// Returns a point-in-time snapshot of device transfer budgets and usage.
    pub fn stats(&self) -> DeviceTransferStats {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        DeviceTransferStats {
            effective_device_rate_bps: st.cfg.effective_device_rate_bps(),
            log_shares_device: st.cfg.log_shares_device,
            derived_rate_bps: st.cfg.derived_transfer_rate_bps(),
            chunk_limit: st.cfg.chunk_limit(),
            read_queue_budget_bytes: st.cfg.read_queue_budget_bytes(),
            in_flight_chunks: st.in_flight_chunks,
            in_flight_read_bytes: st.in_flight_read_bytes,
            peak_in_flight_chunks: st.peak_in_flight_chunks,
            peak_in_flight_read_bytes: st.peak_in_flight_read_bytes,
            room_available_bytes: self.room.available(),
            active_sweep_holds: st.sweep_holds.len(),
        }
    }

    fn shrink_permit_bytes(&self, old_bytes: u64, new_bytes: u64) {
        if new_bytes >= old_bytes {
            return;
        }
        let delta = old_bytes - new_bytes;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight_read_bytes = st.in_flight_read_bytes.saturating_sub(delta);
    }

    fn release_permit(&self, bytes: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight_chunks = st.in_flight_chunks.saturating_sub(1);
        st.in_flight_read_bytes = st.in_flight_read_bytes.saturating_sub(bytes);
    }
}

/// RAII lease for one in-flight transfer chunk slot and its queued byte count
/// against a [`DiskTransferHub`].
pub struct DeviceReadPermit {
    hub: Arc<DiskTransferHub>,
    bytes: u64,
    released: bool,
}

impl DeviceReadPermit {
    /// Bytes currently accounted against the device's read-queue budget by this permit.
    pub fn bytes(&self) -> u64 {
        if self.released { 0 } else { self.bytes }
    }

    /// Shrinks the accounted byte count (for example after a short final chunk read).
    pub fn shrink_bytes(&mut self, actual_bytes: u64) {
        if !self.released && actual_bytes < self.bytes {
            self.hub.shrink_permit_bytes(self.bytes, actual_bytes);
            self.bytes = actual_bytes;
        }
    }

    /// Explicitly releases the permit back to the [`DiskTransferHub`].
    pub fn release(mut self) {
        if !self.released {
            self.released = true;
            self.hub.release_permit(self.bytes);
        }
    }
}

impl Drop for DeviceReadPermit {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.hub.release_permit(self.bytes);
        }
    }
}

impl fmt::Debug for DeviceReadPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceReadPermit")
            .field("bytes", &self.bytes)
            .field("released", &self.released)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Framed chunk envelope, CL5 status, Now admission, and driver errors
// ---------------------------------------------------------------------------

/// Metadata announced when an outbound checkpoint transfer sender opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferStreamOffer {
    /// Partition identifier owning this checkpoint stream.
    pub partition: MergePartitionId,
    /// Local stream identifier assigned by [`PartitionTransferDriver`].
    pub stream_id: u64,
    /// Sealed checkpoint boundary number.
    pub boundary: u64,
    /// Sealed checkpoint log position.
    pub position: u64,
    /// Total deterministic byte length of the checkpoint stream.
    pub total: u64,
    /// First 16 bytes of SHA-256 over the seal payload.
    pub seal_hash: [u8; SEAL_HASH_LEN],
}

/// Transport-agnostic framed chunk emitted by [`PartitionTransferDriver::serve_chunk`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferChunkFrame {
    /// Partition identifier owning this checkpoint stream.
    pub partition: MergePartitionId,
    /// Local stream identifier assigned by [`PartitionTransferDriver`].
    pub stream_id: u64,
    /// Verified checkpoint chunk payload and metadata.
    pub chunk: TransferChunk,
}

/// Outcome of requesting one outbound chunk via [`PartitionTransferDriver::serve_chunk`].
#[derive(Debug)]
pub enum ServeOutcome {
    /// One verified chunk read under an active [`DeviceReadPermit`].
    ///
    /// Drop the permit once the read leaves the device queue (or link send completes).
    Chunk(TransferChunkFrame, DeviceReadPermit),
    /// Reached `offset == total`; the sender released its pin and closed cleanly.
    EndOfStream,
    /// Device chunk concurrency or read-queue byte budget is currently full.
    DeviceBusy(DeviceBudgetBusy),
    /// Sender self-meter requires waiting for window capacity or rate pacing.
    MeterBusy(MeterGrant),
}

/// Inputs supplied to [`PartitionTransferDriver::evaluate_sweep_hold`] at pin renewal.
#[derive(Clone, Copy, Debug)]
pub struct SweepHoldEvalParams<'a> {
    /// Current monotonic timestamp.
    pub now_ns: Nanos,
    /// Observed free bytes on the store device (`None` skips the reserve check).
    pub disk_free_bytes: Option<u64>,
    /// Override for minimum store reserves (`None` uses the hub's `reserves_bytes`).
    pub store_reserves_bytes: Option<u64>,
    /// Convergence report computed at start or pin renewal.
    pub conditions: &'a ConditionReport,
    /// `true` on primary or a counted backup whose runs owed admission bounds;
    /// `false` on an uncounted backup (yields at `l0_hard - 2`).
    pub admission_bounded: bool,
    /// Hard standby threshold `l0_hard` (`None` defaults to [`DEFAULT_L0_HARD`]).
    pub l0_hard: Option<u64>,
}

/// Parameters for starting [`TransferMode::Now`] pacing on a primary from a
/// remote backup source's granted pacing window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemotePacingGrant {
    /// Active pacing schedule (`w_p`, durations, optional measured `u`).
    pub plan: PacingPlan,
    /// Current replication group view (any change stops pacing immediately).
    pub view: u64,
    /// Monotonic timestamp when pacing begins locally.
    pub start_ns: Nanos,
    /// Stated end timestamp passed by the remote source.
    pub stated_end_ns: Nanos,
    /// Hard upper bound (`transfer_pin_max`) from `start_ns`.
    pub pin_max_ns: Nanos,
    /// Token-bucket burst allowance in bytes.
    pub burst_bytes: u64,
}

/// Admission verdict returned by [`PartitionTransferDriver::admit_command`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NowAdmission {
    /// Command is admitted (either no `Now` pacing is active or budget allowed it).
    Admitted,
    /// Command was refused because the active `Now` move's pacing bucket is full.
    TransferPaced {
        /// Cumulative `transfer_paced` refusals recorded by this partition driver.
        refused_total: u64,
        /// Active paced admission rate `w_p` in bytes per second.
        paced_rate_bps: u64,
        /// Monotonic timestamp when pacing ends (`stated_end_ns`).
        stated_end_ns: Nanos,
    },
}

impl NowAdmission {
    /// Whether the command was admitted.
    pub const fn is_admitted(self) -> bool {
        matches!(self, NowAdmission::Admitted)
    }

    /// Converts a refused verdict into a [`Refusal`] carrying
    /// [`RefusalCode::Overloaded`] and detail [`TRANSFER_PACED_DETAIL`], or
    /// `None` when admitted.
    pub fn into_refusal(self) -> Option<Refusal> {
        match self {
            NowAdmission::Admitted => None,
            NowAdmission::TransferPaced { .. } => {
                Some(Refusal::new(RefusalCode::Overloaded, TRANSFER_PACED_DETAIL))
            }
        }
    }
}

/// Outcome of evaluating [`TransferMode`] against current [`TransferFigures`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModeDecision {
    /// Conditions allow starting immediately without pacing admission.
    ProceedUnpaced(ConditionReport),
    /// A [`TransferMode::WhenAble`] move or automatic catch-up is waiting for
    /// conditions; `Some(report)` carries the once-per-minute diagnostic snapshot.
    Wait(Option<TransferWaitReport>),
    /// A [`TransferMode::WhenAble`] move reached `move_wait` (never returned for catch-ups).
    TimedOut(TransferWaitReport),
    /// A [`TransferMode::Now`] move requires admission pacing under `plan`.
    PaceNow {
        /// Full convergence evaluation.
        report: ConditionReport,
        /// Pacing schedule to install on the primary.
        plan: PacingPlan,
    },
    /// A [`TransferMode::Now`] move was refused (zero capacity or exceeds `transfer_pin_max`).
    RefusedNow(ConditionReport),
}

/// Point-in-time snapshot of CL5 64-seal peer history comparison metrics and alerts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cl5Status {
    /// Total seal-hash mismatch reports observed across all peers.
    pub mismatch_reports: u64,
    /// Total peer reports falling outside the 64-seal ring across all peers.
    pub uncompared_reports: u64,
    /// Distinct recorded divergences (deduplicated and bounded by `CL5_MAX_DIVERGENCES`).
    pub divergences: Vec<Cl5Divergence>,
    /// Uncompared report counts keyed by peer replica id.
    pub uncompared_by_peer: BTreeMap<u16, u64>,
}

impl Cl5Status {
    /// True when at least one seal-hash divergence has been detected.
    pub fn has_divergence(&self) -> bool {
        self.mismatch_reports > 0 || !self.divergences.is_empty()
    }
}

/// Errors produced by [`PartitionTransferDriver`].
#[derive(Debug)]
pub enum TransferDriverError {
    /// Outbound [`TransferSender`] error.
    Sender(SenderError),
    /// Inbound [`TransferReceiver`] error.
    Receiver(ReceiverError),
    /// Wire or format validation error.
    Format(FormatError),
    /// Referenced outbound `stream_id` does not exist or already closed.
    UnknownStream(u64),
    /// Inbound frame targeted a different partition than this driver owns.
    PartitionMismatch {
        /// Partition owned by this driver.
        expected: MergePartitionId,
        /// Partition tagged on the frame.
        got: MergePartitionId,
    },
    /// An inbound checkpoint receiver is already active on this partition.
    ReceiverAlreadyActive,
    /// No inbound checkpoint receiver is currently active on this partition.
    NoActiveReceiver,
}

impl TransferDriverError {
    /// Whether this error represents transient storage pressure (`StorageFull` or
    /// `InsufficientDiskRoom`) that callers can retry without halting the partition.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            TransferDriverError::Receiver(
                ReceiverError::StorageFull(_) | ReceiverError::InsufficientDiskRoom(_)
            )
        )
    }
}

impl fmt::Display for TransferDriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransferDriverError::Sender(e) => write!(f, "transfer sender error: {e}"),
            TransferDriverError::Receiver(e) => write!(f, "transfer receiver error: {e}"),
            TransferDriverError::Format(e) => write!(f, "transfer format error: {e}"),
            TransferDriverError::UnknownStream(id) => {
                write!(f, "unknown checkpoint transfer stream {id}")
            }
            TransferDriverError::PartitionMismatch { expected, got } => write!(
                f,
                "transfer frame partition mismatch: expected {expected}, got {got}"
            ),
            TransferDriverError::ReceiverAlreadyActive => {
                f.write_str("an incoming checkpoint transfer is already active for this partition")
            }
            TransferDriverError::NoActiveReceiver => {
                f.write_str("no incoming checkpoint transfer is active for this partition")
            }
        }
    }
}

impl std::error::Error for TransferDriverError {}

impl From<SenderError> for TransferDriverError {
    fn from(e: SenderError) -> TransferDriverError {
        TransferDriverError::Sender(e)
    }
}

impl From<ReceiverError> for TransferDriverError {
    fn from(e: ReceiverError) -> TransferDriverError {
        TransferDriverError::Receiver(e)
    }
}

impl From<FormatError> for TransferDriverError {
    fn from(e: FormatError) -> TransferDriverError {
        TransferDriverError::Format(e)
    }
}

// ---------------------------------------------------------------------------
// Per-partition transfer driver (`PartitionTransferDriver`)
// ---------------------------------------------------------------------------

struct ActiveSender {
    sender: TransferSender,
    hold: SweepHold,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingSenderClose {
    Finish,
    Cancel,
}

enum SenderSlot {
    Idle(Box<ActiveSender>),
    InUse {
        total: u64,
        hold: SweepHold,
        lease_id: Option<u64>,
        pending_close: Option<PendingSenderClose>,
    },
}

impl SenderSlot {
    fn is_closing(&self) -> bool {
        matches!(
            self,
            SenderSlot::InUse {
                pending_close: Some(_),
                ..
            }
        )
    }

    fn hold(&self) -> &SweepHold {
        match self {
            SenderSlot::Idle(active) => &active.hold,
            SenderSlot::InUse { hold, .. } => hold,
        }
    }

    fn lease_id(&self) -> Option<u64> {
        match self {
            SenderSlot::Idle(active) => active.sender.lease_id(),
            SenderSlot::InUse { lease_id, .. } => *lease_id,
        }
    }
}

enum SenderCheckout {
    Immediate(ServeOutcome),
    CheckedOut {
        active: Box<ActiveSender>,
        permit: DeviceReadPermit,
        requested: usize,
    },
}

enum ReceiverSlot {
    None,
    Idle(Box<TransferReceiver>),
    InUse,
}

impl ReceiverSlot {
    fn as_ref(&self) -> Option<&TransferReceiver> {
        match self {
            ReceiverSlot::Idle(recv) => Some(recv),
            ReceiverSlot::None | ReceiverSlot::InUse => None,
        }
    }

    fn as_mut(&mut self) -> Option<&mut TransferReceiver> {
        match self {
            ReceiverSlot::Idle(recv) => Some(recv),
            ReceiverSlot::None | ReceiverSlot::InUse => None,
        }
    }
}

#[derive(Default)]
struct PacerInner {
    pacer: Option<TransferPacer>,
    last_pacing_outcome: Option<PacingOutcome>,
    total_refused_transfer_paced: u64,
}

#[derive(Default)]
struct SharedPacerState {
    active: AtomicBool,
    inner: Mutex<PacerInner>,
}

impl SharedPacerState {
    fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    fn start(
        &self,
        plan: PacingPlan,
        view: u64,
        start_ns: Nanos,
        pin_max_ns: Nanos,
        burst_bytes: u64,
    ) {
        let pacer = TransferPacer::start(plan, view, start_ns, pin_max_ns, burst_bytes);
        let active = pacer.is_active();
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.pacer = Some(pacer);
        self.active.store(active, Ordering::Release);
    }

    fn start_from_remote(&self, grant: RemotePacingGrant) {
        let pacer = TransferPacer::from_remote_grant(
            grant.plan,
            grant.view,
            grant.start_ns,
            grant.stated_end_ns,
            grant.pin_max_ns,
            grant.burst_bytes,
        );
        let active = pacer.is_active();
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        st.pacer = Some(pacer);
        self.active.store(active, Ordering::Release);
    }

    fn admit_command(&self, now_ns: Nanos, cmd_bytes: u64) -> NowAdmission {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ref mut pacer) = st.pacer else {
            self.active.store(false, Ordering::Release);
            return NowAdmission::Admitted;
        };
        if pacer.admit(now_ns, cmd_bytes) {
            if let Some(outcome) = pacer.outcome() {
                st.last_pacing_outcome = Some(outcome);
                st.pacer = None;
                self.active.store(false, Ordering::Release);
            }
            NowAdmission::Admitted
        } else {
            let paced_rate_bps = pacer.plan().paced_rate_bps;
            let stated_end_ns = pacer.stated_end_ns();
            st.total_refused_transfer_paced = st.total_refused_transfer_paced.saturating_add(1);
            let refused_total = st.total_refused_transfer_paced;
            NowAdmission::TransferPaced {
                refused_total,
                paced_rate_bps,
                stated_end_ns,
            }
        }
    }

    fn on_view_change(&self, now_ns: Nanos, new_view: u64) -> Option<PacingOutcome> {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = st
            .pacer
            .as_mut()
            .and_then(|p| p.on_view_change(now_ns, new_view));
        if let Some(out) = outcome {
            st.last_pacing_outcome = Some(out);
            st.pacer = None;
            self.active.store(false, Ordering::Release);
        }
        outcome
    }

    fn on_store_restart(&self, now_ns: Nanos) -> Option<PacingOutcome> {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut pacer = st.pacer.take()?;
        let out = pacer.on_store_restart(now_ns);
        st.last_pacing_outcome = Some(out);
        self.active.store(false, Ordering::Release);
        Some(out)
    }

    fn check_pacing_time(&self, now_ns: Nanos) -> Option<PacingOutcome> {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let outcome = st.pacer.as_mut().and_then(|p| p.check_time(now_ns));
        if let Some(out) = outcome {
            st.last_pacing_outcome = Some(out);
            st.pacer = None;
            self.active.store(false, Ordering::Release);
        }
        outcome
    }

    fn finish_pacing(&self, now_ns: Nanos) -> Option<PacingOutcome> {
        let mut st = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut pacer = st.pacer.take()?;
        let out = pacer.finish(now_ns);
        st.last_pacing_outcome = Some(out);
        self.active.store(false, Ordering::Release);
        Some(out)
    }

    fn refused_transfer_paced(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_refused_transfer_paced
    }

    fn last_pacing_outcome(&self) -> Option<PacingOutcome> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_pacing_outcome
    }
}

struct SharedCl5 {
    inner: Mutex<(u64, Cl5Comparator)>,
}

impl SharedCl5 {
    fn new(comp: Cl5Comparator) -> Arc<SharedCl5> {
        Arc::new(SharedCl5 {
            inner: Mutex::new((1, comp)),
        })
    }

    fn record_local_seal(
        &self,
        boundary: u64,
        seal_hash: [u8; SEAL_HASH_LEN],
    ) -> (u64, Cl5Comparator, Vec<(u16, Cl5Outcome)>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = guard.0.wrapping_add(1);
        let out = guard.1.record_local_seal(boundary, seal_hash);
        (guard.0, guard.1.clone(), out)
    }

    fn record_local_seal_fast(
        &self,
        boundary: u64,
        seal_hash: [u8; SEAL_HASH_LEN],
    ) -> Vec<(u16, Cl5Outcome)> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = guard.0.wrapping_add(1);
        guard.1.record_local_seal(boundary, seal_hash)
    }

    fn observe_peer_fast(&self, peer: u16, pos: &StorePosition) -> Result<Cl5Outcome, FormatError> {
        let report = store_position_to_report(pos)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = guard.0.wrapping_add(1);
        Ok(guard.1.observe_peer(peer, report))
    }

    fn observe_peer_with_snapshot(
        &self,
        peer: u16,
        pos: &StorePosition,
    ) -> Result<(u64, Cl5Comparator, Cl5Outcome), FormatError> {
        let report = store_position_to_report(pos)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = guard.0.wrapping_add(1);
        let out = guard.1.observe_peer(peer, report);
        Ok((guard.0, guard.1.clone(), out))
    }

    fn replace_all(&self, comp: Cl5Comparator) -> u64 {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = guard.0.wrapping_add(1);
        guard.1 = comp;
        guard.0
    }

    fn status(&self) -> Cl5Status {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Cl5Status {
            mismatch_reports: guard.1.mismatch_reports(),
            uncompared_reports: guard.1.uncompared_reports(),
            divergences: guard.1.divergences().to_vec(),
            uncompared_by_peer: guard.1.uncompared_by_peer().clone(),
        }
    }

    fn snapshot_if_newer(&self, known_gen: u64) -> Option<(u64, Cl5Comparator)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (guard.0 != known_gen).then(|| (guard.0, guard.1.clone()))
    }
}

/// Combines active sweep holds from concurrent outbound senders on the same
/// partition conservatively so no unsent last-level key range is ever unblocked.
fn combine_sweep_holds<'a>(holds: impl IntoIterator<Item = &'a SweepHold>) -> SweepHold {
    let mut combined: Option<SweepHold> = None;
    for hold in holds {
        if !hold.is_active() {
            continue;
        }
        match combined {
            None => combined = Some(hold.clone()),
            Some(ref cur) if cur == hold => {}
            Some(_) => return SweepHold::all(),
        }
    }
    combined.unwrap_or_else(SweepHold::none)
}

/// Result of serving one chunk for a streaming snapshot read off the partition thread.
pub(crate) enum SnapReadResult {
    /// Read completed (empty `bytes` with `total > 0` signals EOF; `total == 0` signals missing).
    Chunk { total: u64, bytes: bytes::Bytes },
    /// Backoff until monotonic timestamp `wake_ns` without blocking worker threads.
    WaitUntil(Nanos),
}

#[derive(Clone)]
struct StoreTransferCtx {
    dir: Arc<dyn Dir>,
    settings: Settings,
    reads: Reads,
    transfer_pins: Arc<TransferPinRegistry>,
    transfer_pin_bytes: u64,
}

impl StoreTransferCtx {
    fn from_store(store: &DiskStore) -> StoreTransferCtx {
        StoreTransferCtx {
            dir: store.dir().clone(),
            settings: store.settings().clone(),
            reads: store.reads(),
            transfer_pins: store.transfer_pins().clone(),
            transfer_pin_bytes: u64::MAX,
        }
    }
}

/// Per-partition runtime driver coordinating disk checkpoint sending, receiving,
/// sweep-hold propagation, CL5 seal-history comparison, `Now` admission pacing,
/// `WhenAble` wait tracking, and retry round spacing.
pub struct PartitionTransferDriver {
    partition: MergePartitionId,
    hub: Arc<DiskTransferHub>,
    next_stream_id: u64,
    senders: BTreeMap<u64, SenderSlot>,
    active_peer_senders: BTreeMap<(u16, u64), u64>,
    position_to_boundary: BTreeMap<u64, u64>,
    store_ctx: Option<StoreTransferCtx>,
    store_sweep_hold_dirty: bool,
    receiver: ReceiverSlot,
    cl5_shared: Arc<SharedCl5>,
    cl5_cache: (u64, Cl5Comparator),
    pacer: Arc<SharedPacerState>,
    wait_tracker: Option<(bool, WhenAbleTracker)>,
    rounds: RoundTracker,
}

impl PartitionTransferDriver {
    /// Creates an empty driver for `partition` attached to `hub`.
    pub fn new(partition: MergePartitionId, hub: Arc<DiskTransferHub>) -> PartitionTransferDriver {
        let cl5 = Cl5Comparator::new();
        let cl5_shared = SharedCl5::new(cl5.clone());
        PartitionTransferDriver {
            partition,
            hub,
            next_stream_id: 1,
            senders: BTreeMap::new(),
            active_peer_senders: BTreeMap::new(),
            position_to_boundary: BTreeMap::new(),
            store_ctx: None,
            store_sweep_hold_dirty: false,
            receiver: ReceiverSlot::None,
            cl5_shared,
            cl5_cache: (1, cl5),
            pacer: Arc::new(SharedPacerState::default()),
            wait_tracker: None,
            rounds: RoundTracker::new(),
        }
    }

    /// Creates a driver for `partition` attached to `hub`, seeding its
    /// [`Cl5Comparator`] from `store`'s existing 64-seal ring and newest sealed boundary.
    pub fn from_store(
        partition: MergePartitionId,
        hub: Arc<DiskTransferHub>,
        store: &DiskStore,
    ) -> PartitionTransferDriver {
        let mut drv = PartitionTransferDriver::new(partition, hub);
        drv.bind_store(store);
        drv
    }

    fn bind_store(&mut self, store: &DiskStore) {
        let latest_boundary = store
            .levels()
            .kept_seals()
            .last()
            .map_or(0, |seal| seal.boundary);
        let ring = store.checkpoint_manager().ring().clone();
        let cl5 = Cl5Comparator::from_ring(ring, latest_boundary);
        let version = self.cl5_shared.replace_all(cl5.clone());
        self.cl5_cache = (version, cl5);
        self.store_ctx = Some(StoreTransferCtx::from_store(store));
        self.record_kept_seals_from_store(store);
    }

    fn record_kept_seals_from_store(&mut self, store: &DiskStore) {
        for seal in store.levels().kept_seals() {
            self.position_to_boundary
                .insert(seal.position, seal.boundary);
        }
        while self.position_to_boundary.len() > 64 {
            if let Some(oldest) = self.position_to_boundary.keys().next().copied() {
                self.position_to_boundary.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn refresh_cl5_cache(&mut self) {
        if let Some(updated) = self.cl5_shared.snapshot_if_newer(self.cl5_cache.0) {
            self.cl5_cache = updated;
        }
    }

    /// Partition identifier owned by this driver.
    pub fn partition(&self) -> MergePartitionId {
        self.partition
    }

    /// Shared per-device transfer hub.
    pub fn hub(&self) -> &Arc<DiskTransferHub> {
        &self.hub
    }

    /// Number of currently open outbound transfer senders on this partition.
    pub fn active_sender_count(&self) -> usize {
        self.senders
            .values()
            .filter(|slot| !slot.is_closing())
            .count()
    }

    /// Whether an inbound checkpoint transfer is currently active on this partition.
    pub fn is_receiving(&self) -> bool {
        !matches!(self.receiver, ReceiverSlot::None)
    }

    /// Log truncation floor derived from `store`'s oldest kept sealed checkpoint
    /// (`0` when nothing is sealed yet; never an unsealed intent's position).
    pub fn log_truncation_floor(store: &DiskStore) -> u64 {
        store.oldest_kept_seal_position()
    }

    /// Builds a peer acknowledgement [`StorePosition`] for `store`, setting
    /// [`StorePosition::FLAG_RECEIVING`] whenever an incoming transfer is active.
    pub fn store_position_for_ack(&self, store: &DiskStore) -> StorePosition {
        cluster_store_position(store, self.is_receiving())
    }

    /// Computes this partition's current aggregate [`SweepHold`] across all
    /// active outbound senders.
    pub fn current_sweep_hold(&self) -> SweepHold {
        combine_sweep_holds(
            self.senders
                .values()
                .filter(|slot| !slot.is_closing())
                .map(SenderSlot::hold),
        )
    }

    /// Whether an auto-removed sender left [`DiskStore::sweep_hold`] out of
    /// date until [`Self::sync_sweep_hold`] (or a `&mut DiskStore` sender
    /// lifecycle call) reconciles it.
    pub fn needs_store_sweep_hold_sync(&self) -> bool {
        self.store_sweep_hold_dirty
    }

    /// Re-synchronizes `store` and the device hub's [`SweepHoldSink`] with this
    /// partition's aggregate [`SweepHold`].
    pub fn sync_sweep_hold(&mut self, store: &mut DiskStore) {
        let hold = self.current_sweep_hold();
        // The hold lives only as long as the pins of the senders that set
        // it: once they lapse, the store clears it on its own (#340).
        let leases: BTreeSet<u64> = self
            .senders
            .values()
            .filter(|slot| !slot.is_closing() && slot.hold().is_active())
            .filter_map(SenderSlot::lease_id)
            .collect();
        store.set_sweep_hold_for_leases(hold.clone(), leases);
        self.hub.apply_sweep_hold(self.partition, hold);
        self.store_sweep_hold_dirty = false;
    }

    fn sync_hub_sweep_hold(&self) {
        self.hub
            .apply_sweep_hold(self.partition, self.current_sweep_hold());
    }

    fn remove_sender_without_store(&mut self, stream_id: u64) {
        if let Some(removed) = self.senders.remove(&stream_id)
            && removed.hold().is_active()
        {
            self.store_sweep_hold_dirty = true;
        }
        self.sync_hub_sweep_hold();
    }

    // -----------------------------------------------------------------------
    // Outbound checkpoint sender path
    // -----------------------------------------------------------------------

    /// Opens a pinned outbound [`TransferSender`] over `store`'s sealed checkpoint
    /// at `boundary`, optionally anchoring the round's initial `T_x` ceiling.
    pub fn open_sender(
        &mut self,
        store: &DiskStore,
        boundary: u64,
        cfg: SenderConfig,
        round_tx_ns: Option<Nanos>,
    ) -> Result<TransferStreamOffer, TransferDriverError> {
        let sender = prepare_transfer_sender(store, boundary, cfg, round_tx_ns)?;
        Ok(self.register_prepared_sender(sender))
    }

    fn register_prepared_sender(&mut self, sender: TransferSender) -> TransferStreamOffer {
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(1);
        let offer = TransferStreamOffer {
            partition: self.partition,
            stream_id,
            boundary: sender.seal().boundary,
            position: sender.seal().position,
            total: sender.total(),
            seal_hash: sender.seal_hash(),
        };
        self.senders.insert(
            stream_id,
            SenderSlot::Idle(Box::new(ActiveSender {
                sender,
                hold: SweepHold::none(),
            })),
        );
        offer
    }

    /// Read-only access to an active outbound [`TransferSender`].
    pub fn sender(&self, stream_id: u64) -> Option<&TransferSender> {
        match self.senders.get(&stream_id) {
            Some(SenderSlot::Idle(s)) => Some(&s.sender),
            _ => None,
        }
    }

    /// Applies a receiver's [`TransferProgress`] note to an open sender so
    /// already-held or passed run pins are released immediately.
    pub fn resume_sender_from(
        &mut self,
        stream_id: u64,
        progress: &TransferProgress,
        now_ns: Nanos,
    ) -> Result<u64, TransferDriverError> {
        let res = match self.senders.get_mut(&stream_id) {
            Some(SenderSlot::Idle(active)) => active.sender.resume_from(progress, now_ns),
            Some(SenderSlot::InUse {
                pending_close: None,
                ..
            }) => {
                return Err(TransferDriverError::Sender(SenderError::InvalidRequest(
                    "sender chunk read in flight",
                )));
            }
            Some(SenderSlot::InUse {
                pending_close: Some(_),
                ..
            })
            | None => return Err(TransferDriverError::UnknownStream(stream_id)),
        };
        match res {
            Ok(off) => Ok(off),
            Err(err) => {
                if matches!(
                    err,
                    SenderError::PinExpired | SenderError::PinYielded(_) | SenderError::Closed
                ) {
                    self.remove_sender_without_store(stream_id);
                }
                Err(TransferDriverError::Sender(err))
            }
        }
    }

    fn checkout_sender_for_chunk(
        &mut self,
        stream_id: u64,
        offset: u64,
        max_len: usize,
        now_ns: Nanos,
    ) -> Result<SenderCheckout, TransferDriverError> {
        let total = match self.senders.get(&stream_id) {
            Some(SenderSlot::Idle(active)) => active.sender.total(),
            Some(SenderSlot::InUse {
                total,
                pending_close: None,
                ..
            }) => {
                if offset > *total {
                    return Err(TransferDriverError::Sender(
                        SenderError::OffsetOutOfBounds {
                            offset,
                            total: *total,
                        },
                    ));
                }
                if offset < *total && max_len == 0 {
                    return Err(TransferDriverError::Sender(SenderError::InvalidRequest(
                        "max_len must be at least 1",
                    )));
                }
                return Ok(SenderCheckout::Immediate(ServeOutcome::MeterBusy(
                    MeterGrant::WindowFull,
                )));
            }
            Some(SenderSlot::InUse {
                pending_close: Some(_),
                ..
            })
            | None => return Err(TransferDriverError::UnknownStream(stream_id)),
        };

        if offset > total {
            return Err(TransferDriverError::Sender(
                SenderError::OffsetOutOfBounds { offset, total },
            ));
        }

        // Fast-path EOF: `read_chunk(total, ...)` performs no disk read and releases pins.
        if offset == total {
            let res = match self.senders.get_mut(&stream_id) {
                Some(SenderSlot::Idle(active)) => {
                    active.sender.read_chunk(offset, max_len.max(1), now_ns)
                }
                _ => return Err(TransferDriverError::UnknownStream(stream_id)),
            };
            self.remove_sender_without_store(stream_id);
            return match res {
                Ok(None | Some(_)) => Ok(SenderCheckout::Immediate(ServeOutcome::EndOfStream)),
                Err(e) => Err(TransferDriverError::Sender(e)),
            };
        }

        if max_len == 0 {
            return Err(TransferDriverError::Sender(SenderError::InvalidRequest(
                "max_len must be at least 1",
            )));
        }

        let budget_cap = self
            .hub
            .read_queue_budget_bytes()
            .clamp(1, TRANSFER_CHUNK_BYTES as u64) as usize;
        let rem = total.saturating_sub(offset);
        let requested = max_len
            .min(TRANSFER_CHUNK_BYTES)
            .min(budget_cap)
            .min(rem.min(TRANSFER_CHUNK_BYTES as u64) as usize)
            .max(1);

        let permit = match self.hub.try_acquire_read_permit(requested as u64) {
            Ok(p) => p,
            Err(busy) => return Ok(SenderCheckout::Immediate(ServeOutcome::DeviceBusy(busy))),
        };

        let meter_grant = match self.senders.get_mut(&stream_id) {
            Some(SenderSlot::Idle(active)) => active
                .sender
                .meter_mut()
                .try_acquire(now_ns, requested as u64),
            _ => {
                permit.release();
                return Err(TransferDriverError::UnknownStream(stream_id));
            }
        };
        if meter_grant != MeterGrant::Granted {
            permit.release();
            return Ok(SenderCheckout::Immediate(ServeOutcome::MeterBusy(
                meter_grant,
            )));
        }

        let Some(SenderSlot::Idle(active)) = self.senders.remove(&stream_id) else {
            permit.release();
            return Err(TransferDriverError::UnknownStream(stream_id));
        };
        let hold = active.hold.clone();
        let lease_id = active.sender.lease_id();
        self.senders.insert(
            stream_id,
            SenderSlot::InUse {
                total,
                hold,
                lease_id,
                pending_close: None,
            },
        );
        Ok(SenderCheckout::CheckedOut {
            active,
            permit,
            requested,
        })
    }

    fn checkin_sender_after_chunk(
        &mut self,
        stream_id: u64,
        active: Box<ActiveSender>,
        mut permit: DeviceReadPermit,
        read_res: Result<Option<TransferChunk>, SenderError>,
    ) -> Result<ServeOutcome, TransferDriverError> {
        let pending_close = match self.senders.remove(&stream_id) {
            Some(SenderSlot::InUse { pending_close, .. }) => pending_close,
            Some(other) => {
                self.senders.insert(stream_id, other);
                Some(PendingSenderClose::Cancel)
            }
            None => Some(PendingSenderClose::Cancel),
        };

        if let Some(close) = pending_close {
            permit.release();
            match close {
                PendingSenderClose::Finish => active.sender.finish(),
                PendingSenderClose::Cancel => active.sender.cancel(),
            }
            self.sync_hub_sweep_hold();
            return Err(TransferDriverError::Sender(SenderError::Closed));
        }

        match read_res {
            Ok(Some(chunk)) => {
                self.senders.insert(stream_id, SenderSlot::Idle(active));
                permit.shrink_bytes(chunk.data.len() as u64);
                Ok(ServeOutcome::Chunk(
                    TransferChunkFrame {
                        partition: self.partition,
                        stream_id,
                        chunk,
                    },
                    permit,
                ))
            }
            Ok(None) => {
                permit.release();
                if active.hold.is_active() {
                    self.store_sweep_hold_dirty = true;
                }
                self.sync_hub_sweep_hold();
                Ok(ServeOutcome::EndOfStream)
            }
            Err(err) => {
                permit.release();
                if matches!(
                    err,
                    SenderError::PinExpired | SenderError::PinYielded(_) | SenderError::Closed
                ) {
                    if active.hold.is_active() {
                        self.store_sweep_hold_dirty = true;
                    }
                    self.sync_hub_sweep_hold();
                } else {
                    self.senders.insert(stream_id, SenderSlot::Idle(active));
                }
                Err(TransferDriverError::Sender(err))
            }
        }
    }

    /// Serves one bounded verified chunk from `stream_id` at `offset`, enforcing
    /// both the device's chunk concurrency / read-queue byte budget and the
    /// sender's self-meter.
    pub fn serve_chunk(
        &mut self,
        stream_id: u64,
        offset: u64,
        max_len: usize,
        now_ns: Nanos,
    ) -> Result<ServeOutcome, TransferDriverError> {
        match self.checkout_sender_for_chunk(stream_id, offset, max_len, now_ns)? {
            SenderCheckout::Immediate(out) => Ok(out),
            SenderCheckout::CheckedOut {
                mut active,
                permit,
                requested,
            } => {
                let res = read_checked_out_sender_chunk(&mut active, offset, requested, now_ns);
                self.checkin_sender_after_chunk(stream_id, active, permit, res)
            }
        }
    }

    /// Evaluates the sweep hold for outbound `stream_id` against `store`'s
    /// current live+kept files and `runs_owed`, applying the updated hold to
    /// BOTH `store` (`DiskStore::set_sweep_hold`) and the device hub's
    /// [`SweepHoldSink`] (`DeviceScheduler` / `MergePool`).
    ///
    /// If the controller yields its pin, the sender is removed immediately and
    /// its hold is cleared.
    pub fn evaluate_sweep_hold(
        &mut self,
        stream_id: u64,
        store: &mut DiskStore,
        params: SweepHoldEvalParams<'_>,
    ) -> Result<SweepHoldDecision, TransferDriverError> {
        match self.senders.get(&stream_id) {
            None
            | Some(SenderSlot::InUse {
                pending_close: Some(_),
                ..
            }) => {
                if self.store_sweep_hold_dirty {
                    self.sync_sweep_hold(store);
                }
                return Err(TransferDriverError::UnknownStream(stream_id));
            }
            Some(SenderSlot::InUse { hold, .. }) => {
                let dec = if hold.is_active() {
                    SweepHoldDecision::Hold(hold.clone())
                } else {
                    SweepHoldDecision::Inactive
                };
                if self.store_sweep_hold_dirty {
                    self.sync_sweep_hold(store);
                }
                return Ok(dec);
            }
            Some(SenderSlot::Idle(_)) => {}
        }
        let live_and_kept = store.levels().retained_files(&BTreeSet::new());
        let reserves = params
            .store_reserves_bytes
            .unwrap_or_else(|| self.hub.reserves_bytes());
        let l0_hard = params.l0_hard.unwrap_or(DEFAULT_L0_HARD);
        let decision = {
            let Some(SenderSlot::Idle(active)) = self.senders.get_mut(&stream_id) else {
                return Err(TransferDriverError::UnknownStream(stream_id));
            };
            let dec = active.sender.evaluate_sweep_hold(SenderHoldCheck {
                now_ns: params.now_ns,
                live_and_kept: &live_and_kept,
                disk_free_bytes: params
                    .disk_free_bytes
                    .or_else(|| store.refresh_disk_free_bytes()),
                store_reserves_bytes: reserves,
                conditions: params.conditions,
                admission_bounded: params.admission_bounded,
                runs_owed: store.runs_owed(),
                l0_hard,
            });
            match &dec {
                SweepHoldDecision::Inactive | SweepHoldDecision::YieldPin(_) => {
                    active.hold = SweepHold::none();
                }
                SweepHoldDecision::Hold(h) => active.hold = h.clone(),
            }
            dec
        };
        if matches!(decision, SweepHoldDecision::YieldPin(_)) {
            self.senders.remove(&stream_id);
        }
        self.sync_sweep_hold(store);
        Ok(decision)
    }

    /// Marks outbound `stream_id` finished, releasing its pin and refreshing
    /// sweep holds on `store` and the device hub (also reconciling any pending
    /// store sweep-hold cleanup from an earlier auto-removed sender).
    pub fn finish_sender(&mut self, stream_id: u64, store: &mut DiskStore) -> bool {
        match self.senders.remove(&stream_id) {
            Some(SenderSlot::Idle(active)) => {
                active.sender.finish();
                self.sync_sweep_hold(store);
                true
            }
            Some(SenderSlot::InUse {
                total,
                lease_id,
                pending_close: None,
                ..
            }) => {
                self.senders.insert(
                    stream_id,
                    SenderSlot::InUse {
                        total,
                        hold: SweepHold::none(),
                        lease_id,
                        pending_close: Some(PendingSenderClose::Finish),
                    },
                );
                self.sync_sweep_hold(store);
                true
            }
            Some(slot @ SenderSlot::InUse { .. }) => {
                self.senders.insert(stream_id, slot);
                if self.store_sweep_hold_dirty {
                    self.sync_sweep_hold(store);
                }
                false
            }
            None => {
                if self.store_sweep_hold_dirty {
                    self.sync_sweep_hold(store);
                }
                false
            }
        }
    }

    /// Cancels outbound `stream_id`, releasing its pin and refreshing sweep holds
    /// on `store` and the device hub (also reconciling any pending store
    /// sweep-hold cleanup from an earlier auto-removed sender).
    pub fn cancel_sender(&mut self, stream_id: u64, store: &mut DiskStore) -> bool {
        match self.senders.remove(&stream_id) {
            Some(SenderSlot::Idle(active)) => {
                active.sender.cancel();
                self.sync_sweep_hold(store);
                true
            }
            Some(SenderSlot::InUse {
                total,
                lease_id,
                pending_close: None,
                ..
            }) => {
                self.senders.insert(
                    stream_id,
                    SenderSlot::InUse {
                        total,
                        hold: SweepHold::none(),
                        lease_id,
                        pending_close: Some(PendingSenderClose::Cancel),
                    },
                );
                self.sync_sweep_hold(store);
                true
            }
            Some(slot @ SenderSlot::InUse { .. }) => {
                self.senders.insert(stream_id, slot);
                if self.store_sweep_hold_dirty {
                    self.sync_sweep_hold(store);
                }
                false
            }
            None => {
                if self.store_sweep_hold_dirty {
                    self.sync_sweep_hold(store);
                }
                false
            }
        }
    }

    /// Expires stale leases in `store`'s [`TransferPinRegistry`] at `now_ns`,
    /// pruning any locally tracked senders whose leases expired and refreshing
    /// sweep holds on `store` and the device hub (also reconciling any pending
    /// store sweep-hold cleanup from an earlier auto-removed sender).
    pub fn expire_stale_pins(&mut self, store: &mut DiskStore, now_ns: Nanos) -> Vec<u64> {
        let expired = store.transfer_pins().expire_stale(now_ns);
        if !expired.is_empty() {
            let expired_set: BTreeSet<u64> = expired.iter().copied().collect();
            self.senders.retain(|_, slot| match slot {
                SenderSlot::Idle(active) => active
                    .sender
                    .lease_id()
                    .is_none_or(|id| !expired_set.contains(&id)),
                SenderSlot::InUse {
                    lease_id,
                    hold,
                    pending_close,
                    ..
                } => {
                    if lease_id.is_some_and(|id| expired_set.contains(&id)) {
                        *hold = SweepHold::none();
                        if pending_close.is_none() {
                            *pending_close = Some(PendingSenderClose::Cancel);
                        }
                    }
                    true
                }
            });
            self.sync_sweep_hold(store);
        } else if self.store_sweep_hold_dirty {
            self.sync_sweep_hold(store);
        }
        expired
    }

    // -----------------------------------------------------------------------
    // Inbound checkpoint receiver path
    // -----------------------------------------------------------------------

    /// Begins (or seamlessly resumes) an incoming checkpoint transfer into
    /// `store`'s directory using the hub's shared [`RoomReservation`] ledger.
    pub fn begin_receive(
        &mut self,
        store: &DiskStore,
        announced_total: u64,
        mut cfg: ReceiverConfig,
    ) -> Result<&TransferProgress, TransferDriverError> {
        if self.is_receiving() {
            return Err(TransferDriverError::ReceiverAlreadyActive);
        }
        if cfg.pin_registry.is_none() {
            cfg.pin_registry = Some(store.transfer_pins().clone());
        }
        let recv = TransferReceiver::begin(
            store.dir().clone(),
            store.settings().clone(),
            announced_total,
            cfg,
            Some(self.hub.room_reservation().clone()),
        )?;
        self.receiver = ReceiverSlot::Idle(Box::new(recv));
        Ok(self.receiver.as_ref().expect("just inserted").progress())
    }

    /// Resumes an interrupted incoming checkpoint transfer from
    /// `incoming/progress.note`, wiring the hub's shared [`RoomReservation`]
    /// ledger and `store`'s [`TransferPinRegistry`].
    pub fn resume_receive(
        &mut self,
        store: &DiskStore,
        mut cfg: ReceiverConfig,
    ) -> Result<Option<&TransferProgress>, TransferDriverError> {
        if self.is_receiving() {
            return Err(TransferDriverError::ReceiverAlreadyActive);
        }
        if cfg.pin_registry.is_none() {
            cfg.pin_registry = Some(store.transfer_pins().clone());
        }
        let Some(recv) = TransferReceiver::resume(
            store.dir().clone(),
            store.settings().clone(),
            cfg,
            Some(self.hub.room_reservation().clone()),
        )?
        else {
            return Ok(None);
        };
        self.receiver = ReceiverSlot::Idle(Box::new(recv));
        Ok(Some(
            self.receiver.as_ref().expect("just inserted").progress(),
        ))
    }

    /// Requests one in-flight chunk window slot from the active receiver's
    /// self-meter before issuing a pull request for `bytes`.
    pub fn try_acquire_receive_window(
        &mut self,
        now_ns: Nanos,
        bytes: u64,
    ) -> Result<MeterGrant, TransferDriverError> {
        let recv = self
            .receiver
            .as_mut()
            .ok_or(TransferDriverError::NoActiveReceiver)?;
        Ok(recv.meter_mut().try_acquire(now_ns, bytes))
    }

    /// Releases one in-flight chunk window slot from the active receiver's
    /// self-meter without crediting bytes (for example when a pull request
    /// timed out or was dropped before any chunk arrived).
    pub fn release_receive_window(&mut self, now_ns: Nanos) {
        if let Some(recv) = self.receiver.as_mut() {
            recv.meter_mut().complete(now_ns, 0);
        }
    }

    /// Feeds one incoming byte chunk at `offset` into the active receiver.
    ///
    /// Releases the receiver's in-flight meter window slot on both success and
    /// error so retryable failures never leak window capacity. Any held live
    /// file failing verification automatically disables the immediate-resume
    /// exemption in [`RoundTracker`]. Transient `StorageFull` and
    /// `InsufficientDiskRoom` errors leave the receiver active and unhalted.
    pub fn accept_chunk(
        &mut self,
        offset: u64,
        data: &[u8],
        now_ns: Nanos,
    ) -> Result<ChunkOutcome, TransferDriverError> {
        let recv = self
            .receiver
            .as_mut()
            .ok_or(TransferDriverError::NoActiveReceiver)?;
        match write_receiver_chunk(recv, offset, data, now_ns) {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                if matches!(
                    err,
                    ReceiverError::FileVerificationFailed { was_held: true, .. }
                ) {
                    self.rounds.mark_held_check_failed();
                }
                Err(TransferDriverError::Receiver(err))
            }
        }
    }

    /// Feeds a framed chunk from [`Self::serve_chunk`] into the active receiver
    /// after verifying that `frame.partition` matches this driver's partition.
    pub fn accept_frame(
        &mut self,
        frame: &TransferChunkFrame,
        now_ns: Nanos,
    ) -> Result<ChunkOutcome, TransferDriverError> {
        if frame.partition != self.partition {
            return Err(TransferDriverError::PartitionMismatch {
                expected: self.partition,
                got: frame.partition,
            });
        }
        let recv = self
            .receiver
            .as_mut()
            .ok_or(TransferDriverError::NoActiveReceiver)?;
        match write_receiver_frame_chunk(recv, &frame.chunk, now_ns) {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                if matches!(
                    err,
                    ReceiverError::FileVerificationFailed { was_held: true, .. }
                ) {
                    self.rounds.mark_held_check_failed();
                }
                Err(TransferDriverError::Receiver(err))
            }
        }
    }

    /// Read-only access to the active [`TransferReceiver`], if any.
    pub fn receiver(&self) -> Option<&TransferReceiver> {
        self.receiver.as_ref()
    }

    /// Current durable progress note of the active receiver, if any.
    pub fn receiver_progress(&self) -> Option<&TransferProgress> {
        self.receiver.as_ref().map(TransferReceiver::progress)
    }

    /// Next stream byte offset requested by the active receiver, if any.
    pub fn receiver_next_offset(&self) -> Option<u64> {
        self.receiver.as_ref().map(TransferReceiver::next_offset)
    }

    /// Whether the active receiver has verified every file and is ready to install.
    pub fn is_ready_to_install(&self) -> bool {
        self.receiver
            .as_ref()
            .is_some_and(TransferReceiver::is_ready_to_install)
    }

    /// Installs the verified staged checkpoint into `store`'s directory, clears
    /// the active receiver on commit, refreshes `store`'s incoming pin set
    /// (`DiskStore::refresh_incoming_pins`), and records the newly installed seal
    /// into [`Cl5Comparator`].
    ///
    /// On retryable errors (`StorageFull`, `InsufficientDiskRoom`, or a
    /// verification rewind), the receiver stays attached so callers can retry or
    /// re-fetch the failing file.
    pub fn install_received(
        &mut self,
        store: &mut DiskStore,
        clock: &dyn Clock,
        cleanup: InstallCleanup,
    ) -> Result<InstallOutcome, TransferDriverError> {
        let res = {
            let recv = self
                .receiver
                .as_mut()
                .ok_or(TransferDriverError::NoActiveReceiver)?;
            store.install_received(recv, clock, cleanup)
        };
        match res {
            Ok(outcome) => {
                self.receiver = ReceiverSlot::None;
                let _ = self.on_local_seal(outcome.boundary, outcome.seal_hash);
                Ok(outcome)
            }
            Err(err) => {
                if matches!(
                    err,
                    ReceiverError::FileVerificationFailed { was_held: true, .. }
                ) {
                    self.rounds.mark_held_check_failed();
                }
                Err(TransferDriverError::Receiver(err))
            }
        }
    }

    /// Cancels any active incoming transfer, removes staged `incoming/` files
    /// and transfer-owned `<run>.xfer.tmp` promotion temporaries (leaving any
    /// concurrent scrub `.tmp` files untouched), releases room and pin leases,
    /// and calls `store.refresh_incoming_pins()`.
    ///
    /// Returns `Ok(true)` if an active receiver was cancelled, `Ok(false)` when
    /// none was active.
    pub fn cancel_receive(&mut self, store: &mut DiskStore) -> Result<bool, TransferDriverError> {
        let recv = match std::mem::replace(&mut self.receiver, ReceiverSlot::None) {
            ReceiverSlot::Idle(recv) => recv,
            ReceiverSlot::None => return Ok(false),
            ReceiverSlot::InUse => {
                self.receiver = ReceiverSlot::InUse;
                return Err(TransferDriverError::NoActiveReceiver);
            }
        };
        let res = recv.cancel();
        store.refresh_incoming_pins();
        res?;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // CL5 64-seal peer history comparison
    // -----------------------------------------------------------------------

    /// Records a locally sealed `(boundary, seal_hash)` into the 64-seal ring
    /// and resolves any buffered ahead-of-local peer reports.
    pub fn on_local_seal(
        &mut self,
        boundary: u64,
        seal_hash: [u8; SEAL_HASH_LEN],
    ) -> Vec<(u16, Cl5Outcome)> {
        let (seq, snap, out) = self.cl5_shared.record_local_seal(boundary, seal_hash);
        self.cl5_cache = (seq, snap);
        out
    }

    /// Compares a peer acknowledgement [`StorePosition`] against the local
    /// 64-seal history via the canonical 49-byte wire conversion.
    pub fn on_peer_store_position(
        &mut self,
        peer: u16,
        pos: &StorePosition,
    ) -> Result<Cl5Outcome, FormatError> {
        let (seq, snap, out) = self.cl5_shared.observe_peer_with_snapshot(peer, pos)?;
        self.cl5_cache = (seq, snap);
        Ok(out)
    }

    /// Point-in-time CL5 comparison summary (divergences and uncompared counts).
    pub fn cl5_status(&self) -> Cl5Status {
        self.cl5_shared.status()
    }

    /// Read-only access to the underlying [`Cl5Comparator`].
    pub fn cl5(&self) -> &Cl5Comparator {
        &self.cl5_cache.1
    }

    // -----------------------------------------------------------------------
    // TransferMode, Now admission pacing, WhenAble wait, and RoundTracker
    // -----------------------------------------------------------------------

    /// Evaluates convergence conditions under `mode` (`WhenAble` or `Now`).
    ///
    /// Automatic catch-ups (`is_move == false`) always follow the unpaced
    /// `WhenAble` policy without a `move_wait` timeout regardless of `mode`.
    pub fn evaluate_transfer_mode(
        &mut self,
        mode: TransferMode,
        is_move: bool,
        now_ns: Nanos,
        figures: &TransferFigures,
    ) -> ModeDecision {
        if is_move && mode == TransferMode::Now {
            let report = evaluate_conditions(figures);
            return match report.now_plan {
                NowPlan::Unneeded => {
                    self.wait_tracker = None;
                    ModeDecision::ProceedUnpaced(report)
                }
                NowPlan::Pace(plan) => {
                    self.wait_tracker = None;
                    ModeDecision::PaceNow { report, plan }
                }
                NowPlan::RefusedExceedsPinMax { .. } | NowPlan::RefusedZeroCapacity { .. } => {
                    ModeDecision::RefusedNow(report)
                }
            };
        }

        if self
            .wait_tracker
            .as_ref()
            .is_some_and(|(tracked_is_move, _)| *tracked_is_move != is_move)
        {
            self.wait_tracker = None;
        }
        let (_, tracker) = self.wait_tracker.get_or_insert_with(|| {
            let wt = if is_move {
                WhenAbleTracker::new_move(now_ns, figures.move_wait_ns)
            } else {
                WhenAbleTracker::new_catch_up(now_ns)
            };
            (is_move, wt)
        });
        match tracker.poll(now_ns, figures) {
            WhenAbleStatus::Proceed(report) => {
                self.wait_tracker = None;
                ModeDecision::ProceedUnpaced(report)
            }
            WhenAbleStatus::Waiting(report) => ModeDecision::Wait(report),
            WhenAbleStatus::TimedOut(report) => {
                self.wait_tracker = None;
                ModeDecision::TimedOut(report)
            }
        }
    }

    /// Starts [`TransferMode::Now`] admission pacing locally on this partition's
    /// primary for `plan` bound to `view`.
    pub fn start_now_pacing(
        &mut self,
        plan: PacingPlan,
        view: u64,
        start_ns: Nanos,
        pin_max_ns: Nanos,
        burst_bytes: u64,
    ) {
        self.pacer
            .start(plan, view, start_ns, pin_max_ns, burst_bytes);
    }

    /// Starts [`TransferMode::Now`] admission pacing on the primary using a
    /// remote backup source's granted pacing schedule and stated end timestamp.
    pub fn start_now_pacing_from_remote(&mut self, grant: RemotePacingGrant) {
        self.pacer.start_from_remote(grant);
    }

    /// Evaluates whether an incoming command writing `cmd_bytes` of log is
    /// admitted at `now_ns` under any active [`TransferMode::Now`] pacer.
    pub fn admit_command(&mut self, now_ns: Nanos, cmd_bytes: u64) -> NowAdmission {
        self.pacer.admit_command(now_ns, cmd_bytes)
    }

    /// Notifies any active `Now` pacer of `new_view`; any view change stops
    /// pacing immediately and returns its terminal [`PacingOutcome`].
    pub fn on_view_change(&mut self, now_ns: Nanos, new_view: u64) -> Option<PacingOutcome> {
        self.pacer.on_view_change(now_ns, new_view)
    }

    /// Stops any active `Now` pacer because the primary or source store restarted.
    pub fn on_store_restart(&mut self, now_ns: Nanos) -> Option<PacingOutcome> {
        self.pacer.on_store_restart(now_ns)
    }

    /// Polls stated-time and `transfer_pin_max` expiry on any active `Now` pacer.
    pub fn check_pacing_time(&mut self, now_ns: Nanos) -> Option<PacingOutcome> {
        self.pacer.check_pacing_time(now_ns)
    }

    /// Completes any active `Now` pacer normally after the move installs (and
    /// tail closes when paced).
    pub fn finish_pacing(&mut self, now_ns: Nanos) -> Option<PacingOutcome> {
        self.pacer.finish_pacing(now_ns)
    }

    /// Whether [`TransferMode::Now`] admission pacing is currently active.
    pub fn is_pacing_now(&self) -> bool {
        self.pacer.is_active()
    }

    /// Cumulative commands refused with [`TRANSFER_PACED_DETAIL`] by this driver.
    pub fn refused_transfer_paced(&self) -> u64 {
        self.pacer.refused_transfer_paced()
    }

    /// Most recent terminal [`PacingOutcome`], if a `Now` window has ended.
    pub fn last_pacing_outcome(&self) -> Option<PacingOutcome> {
        self.pacer.last_pacing_outcome()
    }

    /// Records one lost checkpoint transfer round for retry spacing and
    /// non-convergence reporting.
    pub fn record_lost_round(
        &mut self,
        sent_bytes: u64,
        preexisting_held_skipped: u64,
    ) -> RoundDecision {
        self.rounds
            .record_lost_round(sent_bytes, preexisting_held_skipped)
    }

    /// Read-only access to the partition's [`RoundTracker`].
    pub fn round_tracker(&self) -> &RoundTracker {
        &self.rounds
    }

    /// Mutable access to the partition's [`RoundTracker`].
    pub fn round_tracker_mut(&mut self) -> &mut RoundTracker {
        &mut self.rounds
    }

    /// Read-only access to any active [`WhenAbleTracker`].
    pub fn wait_tracker(&self) -> Option<&WhenAbleTracker> {
        self.wait_tracker.as_ref().map(|(_, tracker)| tracker)
    }

    /// Clears any active [`WhenAbleTracker`] (for example when cancelling a queued move).
    pub fn clear_wait_tracker(&mut self) {
        self.wait_tracker = None;
    }
}

impl Drop for PartitionTransferDriver {
    fn drop(&mut self) {
        if self
            .senders
            .values()
            .any(|s| !s.is_closing() && s.hold().is_active())
        {
            self.hub.apply_sweep_hold(self.partition, SweepHold::none());
        }
    }
}

fn prepare_transfer_sender(
    store: &DiskStore,
    boundary: u64,
    cfg: SenderConfig,
    round_tx_ns: Option<Nanos>,
) -> Result<TransferSender, TransferDriverError> {
    let mut sender = store.open_transfer_sender(boundary, cfg)?;
    if let Some(tx) = round_tx_ns {
        sender.anchor_round_tx(tx);
    }
    Ok(sender)
}

fn read_checked_out_sender_chunk(
    active: &mut ActiveSender,
    offset: u64,
    requested: usize,
    now_ns: Nanos,
) -> Result<Option<TransferChunk>, SenderError> {
    let res = active.sender.read_chunk(offset, requested, now_ns);
    let done_bytes = match &res {
        Ok(Some(chunk)) => chunk.data.len() as u64,
        _ => 0,
    };
    active.sender.meter_mut().complete(now_ns, done_bytes);
    res
}

fn write_receiver_chunk(
    recv: &mut TransferReceiver,
    offset: u64,
    data: &[u8],
    now_ns: Nanos,
) -> Result<ChunkOutcome, ReceiverError> {
    let res = recv.write_chunk(offset, data);
    complete_receiver_meter(recv, &res, data.len(), now_ns);
    res
}

/// Feeds a whole served [`TransferChunk`] through
/// [`TransferReceiver::write_transfer_chunk`], which refuses a chunk whose
/// seal hash, total, boundary or position is not this stream's (#339).
fn write_receiver_frame_chunk(
    recv: &mut TransferReceiver,
    chunk: &TransferChunk,
    now_ns: Nanos,
) -> Result<ChunkOutcome, ReceiverError> {
    let res = recv.write_transfer_chunk(chunk);
    complete_receiver_meter(recv, &res, chunk.data.len(), now_ns);
    res
}

fn complete_receiver_meter(
    recv: &mut TransferReceiver,
    res: &Result<ChunkOutcome, ReceiverError>,
    len: usize,
    now_ns: Nanos,
) {
    let done = if res.is_ok() { len as u64 } else { 0 };
    recv.meter_mut().complete(now_ns, done);
}

// ---------------------------------------------------------------------------
// Thread-safe runtime hook handle (`PartitionTransferHandle`)
// ---------------------------------------------------------------------------

struct TimedDriverGuard<'a> {
    guard: MutexGuard<'a, PartitionTransferDriver>,
    acquired_at: Instant,
    max_hold_ns: &'a AtomicU64,
}

impl std::ops::Deref for TimedDriverGuard<'_> {
    type Target = PartitionTransferDriver;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl std::ops::DerefMut for TimedDriverGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for TimedDriverGuard<'_> {
    fn drop(&mut self) {
        let held_ns = u64::try_from(self.acquired_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let _ = self.max_hold_ns.fetch_max(held_ns, Ordering::Relaxed);
    }
}

/// Thread-safe handle attaching a [`PartitionTransferDriver`] to a live
/// replication-group partition without blocking the command hot path.
///
/// The partition thread checks lock-free atomics (`pacing_active`,
/// `has_store_pos`, `log_truncation_floor`) on every turn, updates CL5 peer
/// seal comparisons and `Now` pacing token-bucket admission through dedicated
/// lightweight locks separate from `driver`, and performs chunk reads,
/// verifications, staging writes, and installs outside the `driver` mutex.
pub struct PartitionTransferHandle {
    partition: MergePartitionId,
    hub: Arc<DiskTransferHub>,
    driver: Mutex<PartitionTransferDriver>,
    receiver_io: Mutex<()>,
    cl5: Arc<SharedCl5>,
    pacer: Arc<SharedPacerState>,
    cancel_gen: AtomicU64,
    receiving: AtomicBool,
    has_store_pos: AtomicBool,
    local_store_pos: Mutex<StorePosition>,
    log_truncation_floor: AtomicU64,
    max_driver_lock_hold_ns: AtomicU64,
}

impl fmt::Debug for PartitionTransferHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartitionTransferHandle")
            .field("partition", &self.partition)
            .field("pacing_active", &self.is_pacing_active())
            .field("receiving", &self.is_receiving())
            .field("log_truncation_floor", &self.log_truncation_floor())
            .finish()
    }
}

impl PartitionTransferHandle {
    /// Creates a new handle for `partition` attached to `hub`.
    pub fn new(
        partition: MergePartitionId,
        hub: Arc<DiskTransferHub>,
    ) -> Arc<PartitionTransferHandle> {
        let driver = PartitionTransferDriver::new(partition, hub.clone());
        let cl5 = driver.cl5_shared.clone();
        let pacer = driver.pacer.clone();
        Arc::new(PartitionTransferHandle {
            partition,
            hub,
            driver: Mutex::new(driver),
            receiver_io: Mutex::new(()),
            cl5,
            pacer,
            cancel_gen: AtomicU64::new(0),
            receiving: AtomicBool::new(false),
            has_store_pos: AtomicBool::new(false),
            local_store_pos: Mutex::new(StorePosition::NONE),
            log_truncation_floor: AtomicU64::new(0),
            max_driver_lock_hold_ns: AtomicU64::new(0),
        })
    }

    /// Creates a handle for `partition` attached to `hub`, bound to `store`'s
    /// immutable handles, kept-seal index, 64-seal CL5 ring, and initial position.
    pub fn from_store(
        partition: MergePartitionId,
        hub: Arc<DiskTransferHub>,
        store: &DiskStore,
    ) -> Arc<PartitionTransferHandle> {
        let handle = Self::new(partition, hub);
        handle.bind_store(store);
        handle
    }

    /// Binds (or re-binds on restart) `store`'s immutable handles, kept-seal
    /// index, 64-seal CL5 ring, and published position onto this handle.
    pub fn bind_store(&self, store: &DiskStore) {
        {
            let mut drv = self.lock_driver();
            drv.bind_store(store);
            self.sync_atomics(&drv);
        }
        self.sync_store_position(store);
    }

    /// Current cancellation generation stamped on queued background receive writes.
    #[inline]
    pub(crate) fn cancel_gen(&self) -> u64 {
        self.cancel_gen.load(Ordering::Acquire)
    }

    /// Advances the cancellation generation so queued background writes from a
    /// cancelled transfer round become no-ops before executing.
    #[inline]
    pub(crate) fn bump_cancel_gen(&self) -> u64 {
        self.cancel_gen
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1)
    }

    fn lock_driver(&self) -> TimedDriverGuard<'_> {
        let guard = self.driver.lock().unwrap_or_else(|e| e.into_inner());
        TimedDriverGuard {
            guard,
            acquired_at: Instant::now(),
            max_hold_ns: &self.max_driver_lock_hold_ns,
        }
    }

    /// Maximum observed hold time in nanoseconds of the internal `driver` mutex.
    pub fn max_driver_lock_hold_ns(&self) -> u64 {
        self.max_driver_lock_hold_ns.load(Ordering::Relaxed)
    }

    /// Resets the observed maximum `driver` mutex hold-time watermark to zero.
    pub fn reset_max_driver_lock_hold_ns(&self) {
        self.max_driver_lock_hold_ns.store(0, Ordering::Relaxed);
    }

    /// Partition identifier owned by this handle.
    pub fn partition(&self) -> MergePartitionId {
        self.partition
    }

    /// Shared per-device transfer hub.
    pub fn hub(&self) -> &Arc<DiskTransferHub> {
        &self.hub
    }

    /// Lock-free check whether [`TransferMode::Now`] admission pacing is
    /// currently active on this partition.
    #[inline]
    pub fn is_pacing_active(&self) -> bool {
        self.pacer.is_active()
    }

    /// Lock-free check whether an incoming checkpoint transfer is currently
    /// active on this partition.
    #[inline]
    pub fn is_receiving(&self) -> bool {
        self.receiving.load(Ordering::Acquire)
    }

    /// Lock-free check whether a non-empty local [`StorePosition`] is
    /// published for outbound version-2 `PrepareOk` messages.
    #[inline]
    pub fn has_local_store_position(&self) -> bool {
        self.has_store_pos.load(Ordering::Acquire)
    }

    /// Lock-free log truncation floor (`0` when no disk seal constrains log
    /// release).
    #[inline]
    pub fn log_truncation_floor(&self) -> u64 {
        self.log_truncation_floor.load(Ordering::Acquire)
    }

    /// Updates the log truncation floor (`oldest_kept_seal_position`) directly.
    pub fn set_log_truncation_floor(&self, floor_lsn: u64) {
        self.log_truncation_floor
            .store(floor_lsn, Ordering::Release);
    }

    /// Publishes `pos` to be carried on outbound version-2 `PrepareOk` frames.
    ///
    /// Automatically preserves the live `FLAG_RECEIVING` bit from this handle's
    /// active receiver state under `local_store_pos` so concurrent receiver
    /// transitions cannot drop the bit.
    pub fn set_local_store_position(&self, mut pos: StorePosition) {
        pos.flags &= StorePosition::FLAGS_MASK;
        let mut guard = self
            .local_store_pos
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.is_receiving() {
            pos.flags |= StorePosition::FLAG_RECEIVING;
        } else {
            pos.flags &= !StorePosition::FLAG_RECEIVING;
        }
        *guard = pos;
        self.has_store_pos.store(!pos.is_none(), Ordering::Release);
    }

    /// Synchronizes both the published outbound [`StorePosition`] and the
    /// `log_truncation_floor` from `store`, and updates the kept-seal position map.
    pub fn sync_store_position(&self, store: &DiskStore) {
        let pos = cluster_store_position(store, false);
        self.set_local_store_position(pos);
        self.set_log_truncation_floor(PartitionTransferDriver::log_truncation_floor(store));
        let mut drv = self.lock_driver();
        drv.record_kept_seals_from_store(store);
    }

    /// Reads the currently published outbound [`StorePosition`], reflecting
    /// live receiver state in `FLAG_RECEIVING`.
    pub fn local_store_position(&self) -> StorePosition {
        let mut pos = *self
            .local_store_pos
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.is_receiving() {
            pos.flags |= StorePosition::FLAG_RECEIVING;
        } else {
            pos.flags &= !StorePosition::FLAG_RECEIVING;
        }
        pos
    }

    /// Runs `f` with mutable access to the underlying
    /// [`PartitionTransferDriver`] and refreshes all lock-free fast-path
    /// atomics before returning.
    pub fn with_driver<R>(&self, f: impl FnOnce(&mut PartitionTransferDriver) -> R) -> R {
        let mut drv = self.lock_driver();
        drv.refresh_cl5_cache();
        let out = f(&mut drv);
        self.sync_atomics(&drv);
        out
    }

    fn sync_atomics(&self, drv: &PartitionTransferDriver) {
        let recv = drv.is_receiving();
        let mut pos = self
            .local_store_pos
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.receiving.store(recv, Ordering::Release);
        if recv {
            pos.flags |= StorePosition::FLAG_RECEIVING;
        } else {
            pos.flags &= !StorePosition::FLAG_RECEIVING;
        }
        self.has_store_pos.store(!pos.is_none(), Ordering::Release);
    }

    /// Resets transient pacing, outbound `StorePosition`, and log truncation
    /// floor state when this partition's replica stops or restarts.
    pub fn on_store_restart(&self, now_ns: Nanos) -> Option<PacingOutcome> {
        let outcome = self.pacer.on_store_restart(now_ns);
        {
            let mut pos = self
                .local_store_pos
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *pos = StorePosition::NONE;
            self.has_store_pos.store(false, Ordering::Release);
        }
        self.set_log_truncation_floor(0);
        outcome
    }

    /// Fast-path command admission check called by the partition thread when
    /// [`Self::is_pacing_active`] is `true`.
    pub(crate) fn admit_command(&self, now_ns: Nanos, cmd_bytes: u64) -> NowAdmission {
        if !self.is_pacing_active() {
            return NowAdmission::Admitted;
        }
        self.pacer.admit_command(now_ns, cmd_bytes)
    }

    /// Notifies any active `Now` pacer of `new_view` (stops pacing immediately
    /// on view change).
    pub(crate) fn on_view_change(&self, now_ns: Nanos, new_view: u64) -> Option<PacingOutcome> {
        if !self.is_pacing_active() {
            return None;
        }
        self.pacer.on_view_change(now_ns, new_view)
    }

    /// Polls stated-time and `transfer_pin_max` expiry on any active `Now` pacer.
    pub(crate) fn check_pacing_time(&self, now_ns: Nanos) -> Option<PacingOutcome> {
        if !self.is_pacing_active() {
            return None;
        }
        self.pacer.check_pacing_time(now_ns)
    }

    /// Feeds an inbound peer `PrepareOk` [`StorePosition`] into the partition's
    /// 64-seal [`Cl5Comparator`].
    pub(crate) fn on_peer_store_position(
        &self,
        peer: u16,
        pos: &StorePosition,
    ) -> Result<Cl5Outcome, FormatError> {
        self.cl5.observe_peer_fast(peer, pos)
    }

    /// Opens an outbound checkpoint transfer sender on `store` at `boundary`
    /// and refreshes `log_truncation_floor` from `store`.
    pub fn open_sender(
        &self,
        store: &DiskStore,
        boundary: u64,
        cfg: SenderConfig,
        round_tx_ns: Option<Nanos>,
    ) -> Result<TransferStreamOffer, TransferDriverError> {
        let sender = prepare_transfer_sender(store, boundary, cfg, round_tx_ns)?;
        let offer = {
            let mut drv = self.lock_driver();
            drv.register_prepared_sender(sender)
        };
        self.set_log_truncation_floor(PartitionTransferDriver::log_truncation_floor(store));
        Ok(offer)
    }

    /// Serves one bounded verified chunk from outbound `stream_id` without
    /// holding the `driver` mutex across disk reads or block verification.
    pub fn serve_chunk(
        &self,
        stream_id: u64,
        offset: u64,
        max_len: usize,
        now_ns: Nanos,
    ) -> Result<ServeOutcome, TransferDriverError> {
        let checkout = {
            let mut drv = self.lock_driver();
            drv.checkout_sender_for_chunk(stream_id, offset, max_len, now_ns)?
        };
        match checkout {
            SenderCheckout::Immediate(out) => Ok(out),
            SenderCheckout::CheckedOut {
                mut active,
                permit,
                requested,
            } => {
                let res = read_checked_out_sender_chunk(&mut active, offset, requested, now_ns);
                let mut drv = self.lock_driver();
                drv.checkin_sender_after_chunk(stream_id, active, permit, res)
            }
        }
    }

    /// Evaluates and propagates [`SweepHold`] updates for outbound `stream_id`
    /// to both `store` and the hub's [`SweepHoldSink`].
    pub fn evaluate_sweep_hold(
        &self,
        stream_id: u64,
        store: &mut DiskStore,
        params: SweepHoldEvalParams<'_>,
    ) -> Result<SweepHoldDecision, TransferDriverError> {
        self.with_driver(|drv| drv.evaluate_sweep_hold(stream_id, store, params))
    }

    /// Finishes outbound `stream_id`, clears its sweep hold, and refreshes
    /// `log_truncation_floor` from `store`.
    pub fn finish_sender(&self, stream_id: u64, store: &mut DiskStore) -> bool {
        let removed = self.with_driver(|drv| drv.finish_sender(stream_id, store));
        self.set_log_truncation_floor(PartitionTransferDriver::log_truncation_floor(store));
        removed
    }

    /// Cancels outbound `stream_id`, clears its sweep hold, and refreshes
    /// `log_truncation_floor` from `store`.
    pub fn cancel_sender(&self, stream_id: u64, store: &mut DiskStore) -> bool {
        let removed = self.with_driver(|drv| drv.cancel_sender(stream_id, store));
        self.set_log_truncation_floor(PartitionTransferDriver::log_truncation_floor(store));
        removed
    }

    /// Begins an incoming checkpoint transfer into `store`'s directory without
    /// holding the `driver` mutex across directory creation, sync, or progress
    /// persistence.
    pub fn begin_receive(
        &self,
        store: &DiskStore,
        announced_total: u64,
        mut cfg: ReceiverConfig,
    ) -> Result<TransferProgress, TransferDriverError> {
        let _rx_guard = self.receiver_io.lock().unwrap_or_else(|e| e.into_inner());
        let room = {
            let mut drv = self.lock_driver();
            if drv.is_receiving() {
                return Err(TransferDriverError::ReceiverAlreadyActive);
            }
            drv.receiver = ReceiverSlot::InUse;
            self.sync_atomics(&drv);
            drv.hub.room_reservation().clone()
        };
        if cfg.pin_registry.is_none() {
            cfg.pin_registry = Some(store.transfer_pins().clone());
        }
        let begin_res = TransferReceiver::begin(
            store.dir().clone(),
            store.settings().clone(),
            announced_total,
            cfg,
            Some(room),
        );
        let mut drv = self.lock_driver();
        match begin_res {
            Ok(recv) => {
                let progress = recv.progress().clone();
                drv.receiver = ReceiverSlot::Idle(Box::new(recv));
                self.sync_atomics(&drv);
                Ok(progress)
            }
            Err(err) => {
                drv.receiver = ReceiverSlot::None;
                self.sync_atomics(&drv);
                Err(TransferDriverError::Receiver(err))
            }
        }
    }

    /// Feeds one framed chunk into the active checkpoint receiver without
    /// holding the `driver` mutex across staging writes, held-file scrubs, or
    /// whole-run verification.
    pub fn accept_frame(
        &self,
        frame: &TransferChunkFrame,
        now_ns: Nanos,
    ) -> Result<ChunkOutcome, TransferDriverError> {
        if frame.partition != self.partition {
            return Err(TransferDriverError::PartitionMismatch {
                expected: self.partition,
                got: frame.partition,
            });
        }
        let _rx_guard = self.receiver_io.lock().unwrap_or_else(|e| e.into_inner());
        let mut recv = {
            let mut drv = self.lock_driver();
            match std::mem::replace(&mut drv.receiver, ReceiverSlot::InUse) {
                ReceiverSlot::Idle(recv) => recv,
                other => {
                    drv.receiver = other;
                    return Err(TransferDriverError::NoActiveReceiver);
                }
            }
        };
        let res = write_receiver_frame_chunk(&mut recv, &frame.chunk, now_ns);
        let mut drv = self.lock_driver();
        drv.receiver = ReceiverSlot::Idle(recv);
        if let Err(ref err) = res
            && matches!(
                err,
                ReceiverError::FileVerificationFailed { was_held: true, .. }
            )
        {
            drv.rounds.mark_held_check_failed();
        }
        self.sync_atomics(&drv);
        res.map_err(TransferDriverError::Receiver)
    }

    /// Installs the verified staged checkpoint into `store` and refreshes
    /// `local_store_position` and `log_truncation_floor` without holding the
    /// `driver` mutex across verification, file promotion, or recovery.
    pub fn install_received(
        &self,
        store: &mut DiskStore,
        clock: &dyn Clock,
        cleanup: InstallCleanup,
    ) -> Result<InstallOutcome, TransferDriverError> {
        let _rx_guard = self.receiver_io.lock().unwrap_or_else(|e| e.into_inner());
        let mut recv = {
            let mut drv = self.lock_driver();
            match std::mem::replace(&mut drv.receiver, ReceiverSlot::InUse) {
                ReceiverSlot::Idle(recv) => recv,
                other => {
                    drv.receiver = other;
                    return Err(TransferDriverError::NoActiveReceiver);
                }
            }
        };
        let res = store.install_received(&mut recv, clock, cleanup);
        match res {
            Ok(outcome) => {
                {
                    let mut drv = self.lock_driver();
                    drv.receiver = ReceiverSlot::None;
                    self.sync_atomics(&drv);
                }
                let _ = self
                    .cl5
                    .record_local_seal_fast(outcome.boundary, outcome.seal_hash);
                self.sync_store_position(store);
                Ok(outcome)
            }
            Err(err) => {
                let mut drv = self.lock_driver();
                drv.receiver = ReceiverSlot::Idle(recv);
                if matches!(
                    err,
                    ReceiverError::FileVerificationFailed { was_held: true, .. }
                ) {
                    drv.rounds.mark_held_check_failed();
                }
                self.sync_atomics(&drv);
                Err(TransferDriverError::Receiver(err))
            }
        }
    }

    /// Cancels any active incoming checkpoint transfer without holding the
    /// `driver` mutex across directory unlinking and syncs.
    pub fn cancel_receive(&self, store: &mut DiskStore) -> Result<bool, TransferDriverError> {
        let _rx_guard = self.receiver_io.lock().unwrap_or_else(|e| e.into_inner());
        let recv = {
            let mut drv = self.lock_driver();
            match std::mem::replace(&mut drv.receiver, ReceiverSlot::None) {
                ReceiverSlot::Idle(recv) => {
                    self.sync_atomics(&drv);
                    recv
                }
                ReceiverSlot::None => return Ok(false),
                ReceiverSlot::InUse => {
                    drv.receiver = ReceiverSlot::InUse;
                    return Err(TransferDriverError::NoActiveReceiver);
                }
            }
        };
        let res = recv.cancel();
        store.refresh_incoming_pins();
        self.sync_store_position(store);
        res?;
        Ok(true)
    }

    /// Records a locally sealed `(boundary, seal_hash)` into the 64-seal ring.
    pub fn on_local_seal(
        &self,
        boundary: u64,
        seal_hash: [u8; SEAL_HASH_LEN],
    ) -> Vec<(u16, Cl5Outcome)> {
        self.cl5.record_local_seal_fast(boundary, seal_hash)
    }

    /// Point-in-time CL5 64-seal peer history comparison summary.
    pub fn cl5_status(&self) -> Cl5Status {
        self.cl5.status()
    }

    /// Starts [`TransferMode::Now`] pacing on this partition's primary for
    /// `plan` bound to `view`.
    pub fn start_now_pacing(
        &self,
        plan: PacingPlan,
        view: u64,
        start_ns: Nanos,
        pin_max_ns: Nanos,
        burst_bytes: u64,
    ) {
        self.pacer
            .start(plan, view, start_ns, pin_max_ns, burst_bytes);
    }

    /// Completes any active [`TransferMode::Now`] pacer cleanly.
    pub fn finish_pacing(&self, now_ns: Nanos) -> Option<PacingOutcome> {
        self.pacer.finish_pacing(now_ns)
    }

    /// Cumulative commands refused with [`TRANSFER_PACED_DETAIL`].
    pub fn refused_transfer_paced(&self) -> u64 {
        self.pacer.refused_transfer_paced()
    }

    /// Serves one chunk for peer `to` at sealed checkpoint `lsn` and stream `offset`
    /// completely off the partition and follower threads using the bound immutable
    /// store context.
    pub(crate) fn serve_snap_chunk(
        &self,
        to: u16,
        lsn: u64,
        offset: u64,
        max_len: usize,
        now_ns: Nanos,
    ) -> SnapReadResult {
        for attempt in 0..2 {
            let (existing_id, existing_total, boundary, ctx, sender_cfg) = {
                let drv = self.lock_driver();
                let Some(boundary) = drv.position_to_boundary.get(&lsn).copied() else {
                    return SnapReadResult::Chunk {
                        total: 0,
                        bytes: bytes::Bytes::new(),
                    };
                };
                let Some(ctx) = drv.store_ctx.clone() else {
                    return SnapReadResult::Chunk {
                        total: 0,
                        bytes: bytes::Bytes::new(),
                    };
                };
                let existing = drv.active_peer_senders.get(&(to, lsn)).copied();
                let total = existing
                    .and_then(|sid| drv.senders.get(&sid))
                    .map_or(0, |slot| match slot {
                        SenderSlot::Idle(a) => a.sender.total(),
                        SenderSlot::InUse { total, .. } => *total,
                    });
                let sender_cfg = drv.hub.default_sender_config(ctx.transfer_pin_bytes);
                (existing, total, boundary, ctx, sender_cfg)
            };
            let (stream_id, known_total) = match existing_id {
                Some(sid) => (sid, existing_total),
                None => {
                    let sender = match TransferSender::open(
                        ctx.dir,
                        boundary,
                        ctx.reads,
                        sender_cfg,
                        ctx.transfer_pins,
                        now_ns,
                    ) {
                        Ok(s) => s,
                        Err(_) => {
                            return SnapReadResult::Chunk {
                                total: 0,
                                bytes: bytes::Bytes::new(),
                            };
                        }
                    };
                    let mut drv = self.lock_driver();
                    let stale: Vec<(u16, u64)> = drv
                        .active_peer_senders
                        .keys()
                        .copied()
                        .filter(|&(peer, prev_lsn)| peer == to && prev_lsn != lsn)
                        .collect();
                    for key in stale {
                        if let Some(old_sid) = drv.active_peer_senders.remove(&key) {
                            drv.remove_sender_without_store(old_sid);
                        }
                    }
                    let total = sender.total();
                    let offer = drv.register_prepared_sender(sender);
                    drv.active_peer_senders.insert((to, lsn), offer.stream_id);
                    (offer.stream_id, total)
                }
            };
            match self.serve_chunk(stream_id, offset, max_len, now_ns) {
                Ok(ServeOutcome::Chunk(frame, permit)) => {
                    let total = frame.chunk.total;
                    let bytes = bytes::Bytes::from(frame.chunk.data);
                    drop(permit);
                    return SnapReadResult::Chunk { total, bytes };
                }
                Ok(ServeOutcome::EndOfStream) => {
                    let mut drv = self.lock_driver();
                    if drv.active_peer_senders.get(&(to, lsn)) == Some(&stream_id) {
                        drv.active_peer_senders.remove(&(to, lsn));
                    }
                    return SnapReadResult::Chunk {
                        total: known_total,
                        bytes: bytes::Bytes::new(),
                    };
                }
                Ok(ServeOutcome::DeviceBusy(_)) => {
                    return SnapReadResult::WaitUntil(now_ns.saturating_add(1_000_000));
                }
                Ok(ServeOutcome::MeterBusy(MeterGrant::WindowFull | MeterGrant::Granted)) => {
                    return SnapReadResult::WaitUntil(now_ns.saturating_add(500_000));
                }
                Ok(ServeOutcome::MeterBusy(MeterGrant::WaitRate(wait_ns))) => {
                    return SnapReadResult::WaitUntil(now_ns.saturating_add(wait_ns.max(100_000)));
                }
                Err(TransferDriverError::UnknownStream(_)) if attempt == 0 => {
                    let mut drv = self.lock_driver();
                    if drv.active_peer_senders.get(&(to, lsn)) == Some(&stream_id) {
                        drv.active_peer_senders.remove(&(to, lsn));
                    }
                }
                Err(_) => {
                    let mut drv = self.lock_driver();
                    if drv.active_peer_senders.get(&(to, lsn)) == Some(&stream_id) {
                        drv.active_peer_senders.remove(&(to, lsn));
                    }
                    drv.remove_sender_without_store(stream_id);
                    return SnapReadResult::Chunk {
                        total: 0,
                        bytes: bytes::Bytes::new(),
                    };
                }
            }
        }
        SnapReadResult::Chunk {
            total: 0,
            bytes: bytes::Bytes::new(),
        }
    }

    /// Stages one incoming checkpoint chunk off the partition and follower threads.
    ///
    /// Lazily opens or resumes `TransferReceiver` against the bound store
    /// directory and resets prior metadata (while keeping completed `.run` files
    /// in `incoming/`) if an existing progress note targets a different checkpoint
    /// of equal byte length.
    pub(crate) fn write_snap_chunk(
        &self,
        job_gen: u64,
        lsn: u64,
        announced_total: u64,
        offset: u64,
        data: &[u8],
        now_ns: Nanos,
    ) -> SnapWriteOutcome {
        if job_gen != self.cancel_gen() {
            return SnapWriteOutcome::Refused;
        }
        let _rx_guard = self.receiver_io.lock().unwrap_or_else(|e| e.into_inner());
        if job_gen != self.cancel_gen() {
            return SnapWriteOutcome::Refused;
        }
        let (checked_out, ctx, room, mut rx_cfg) = {
            let mut drv = self.lock_driver();
            let Some(ctx) = drv.store_ctx.clone() else {
                return SnapWriteOutcome::Failed;
            };
            let room = drv.hub.room_reservation().clone();
            let rx_cfg = drv
                .hub
                .default_receiver_config(ctx.reads, Some(ctx.transfer_pins.clone()));
            let existing = match std::mem::replace(&mut drv.receiver, ReceiverSlot::InUse) {
                ReceiverSlot::Idle(recv) => {
                    let p = recv.progress();
                    let matches = p.announced_total == announced_total
                        && (!p.seal_verified || p.position == lsn);
                    if matches {
                        Some(recv)
                    } else {
                        drop(recv);
                        None
                    }
                }
                ReceiverSlot::None => None,
                ReceiverSlot::InUse => {
                    drv.receiver = ReceiverSlot::InUse;
                    return SnapWriteOutcome::Refused;
                }
            };
            self.sync_atomics(&drv);
            (existing, ctx, room, rx_cfg)
        };
        let mut recv = match checked_out {
            Some(r) => r,
            None => {
                // Guard against equal-size different-checkpoint resume while preserving
                // verified `.run` files inside `incoming/`.
                if let Ok(Some(existing)) = load_progress(&*ctx.dir, ctx.reads)
                    && (existing.announced_total != announced_total
                        || (existing.seal_verified && existing.position != lsn))
                    && let Ok(incoming) = ctx.dir.subdir("incoming")
                {
                    for name in [
                        PROGRESS_FILE_NAME,
                        "seal.bin",
                        "seal.part",
                        "intent.bin",
                        "intent.part",
                    ] {
                        let _ = incoming.remove(name);
                    }
                    let _ = incoming.sync();
                }
                rx_cfg.allow_seal_probe_before_reserve = true;
                match TransferReceiver::begin(
                    ctx.dir,
                    ctx.settings,
                    announced_total,
                    rx_cfg,
                    Some(room),
                ) {
                    Ok(r) => Box::new(r),
                    Err(ReceiverError::InsufficientDiskRoom(_) | ReceiverError::StorageFull(_)) => {
                        let mut drv = self.lock_driver();
                        drv.receiver = ReceiverSlot::None;
                        self.sync_atomics(&drv);
                        return SnapWriteOutcome::Refused;
                    }
                    Err(_) => {
                        let mut drv = self.lock_driver();
                        drv.receiver = ReceiverSlot::None;
                        self.sync_atomics(&drv);
                        return SnapWriteOutcome::Failed;
                    }
                }
            }
        };
        let res = write_receiver_chunk(&mut recv, offset, data, now_ns);
        let mut drv = self.lock_driver();
        drv.receiver = ReceiverSlot::Idle(recv);
        let outcome = match res {
            Ok(ChunkOutcome::NeedOffset {
                next_offset,
                skipped_bytes,
            }) => SnapWriteOutcome::NeedOffset {
                next_offset,
                skipped_bytes,
            },
            Ok(ChunkOutcome::ReadyToInstall) => SnapWriteOutcome::ReadyToInstall,
            Err(ReceiverError::FileVerificationFailed {
                was_held,
                retry_offset,
                ..
            }) => {
                if was_held {
                    drv.rounds.mark_held_check_failed();
                }
                SnapWriteOutcome::NeedOffset {
                    next_offset: retry_offset,
                    skipped_bytes: 0,
                }
            }
            Err(ReceiverError::UntrustedCheckpoint { retry_offset, .. }) => {
                SnapWriteOutcome::NeedOffset {
                    next_offset: retry_offset,
                    skipped_bytes: 0,
                }
            }
            Err(ReceiverError::UnexpectedOffset { expected, .. }) => SnapWriteOutcome::NeedOffset {
                next_offset: expected,
                skipped_bytes: 0,
            },
            Err(ReceiverError::StorageFull(_) | ReceiverError::InsufficientDiskRoom(_)) => {
                SnapWriteOutcome::Refused
            }
            Err(_) => SnapWriteOutcome::Failed,
        };
        self.sync_atomics(&drv);
        outcome
    }

    /// Expires stale sender pin leases and evaluates active sweep holds against
    /// `store`, pushing unioned holds to the hub's [`SweepHoldSink`].
    pub(crate) fn step_housekeeping(
        &self,
        store: &mut DiskStore,
        now_ns: Nanos,
        admission_bounded: bool,
        l0_hard: u64,
    ) {
        let (expired, active_ids, pin_budget_bytes, transfer_rate_bps) = {
            let mut drv = self.lock_driver();
            let expired = drv.expire_stale_pins(store, now_ns);
            if !expired.is_empty() {
                drv.active_peer_senders
                    .retain(|_, sid| !expired.contains(sid));
            }
            let active_ids: Vec<u64> = drv
                .senders
                .iter()
                .filter_map(|(&id, slot)| (!slot.is_closing()).then_some(id))
                .collect();
            let pin_budget = drv
                .store_ctx
                .as_ref()
                .map_or(u64::MAX, |c| c.transfer_pin_bytes);
            let rate = drv.hub.derived_transfer_rate_bps();
            self.sync_atomics(&drv);
            (expired, active_ids, pin_budget, rate)
        };
        let _ = expired;
        if active_ids.is_empty() {
            return;
        }
        let conditions = evaluate_conditions(&TransferFigures {
            transfer_rate_bps,
            pin_budget_bytes,
            cl1_offsets_enabled: true,
            ..TransferFigures::default()
        });
        for stream_id in active_ids {
            let dec = self.evaluate_sweep_hold(
                stream_id,
                store,
                SweepHoldEvalParams {
                    now_ns,
                    disk_free_bytes: None,
                    store_reserves_bytes: None,
                    conditions: &conditions,
                    admission_bounded,
                    l0_hard: Some(l0_hard),
                },
            );
            if matches!(
                dec,
                Ok(SweepHoldDecision::YieldPin(_)) | Err(TransferDriverError::UnknownStream(_))
            ) {
                let mut drv = self.lock_driver();
                drv.active_peer_senders.retain(|_, sid| *sid != stream_id);
            }
        }
    }

    /// Most recent terminal [`PacingOutcome`], if a `Now` window has ended.
    pub fn last_pacing_outcome(&self) -> Option<PacingOutcome> {
        self.pacer.last_pacing_outcome()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn store_position_49_byte_round_trip_and_reserved_flags() {
        let pos = StorePosition {
            applied: 42,
            runs_owed: 3,
            sealed_boundary: 7,
            sealed_position: 39,
            seal_hash: [0xAB; SEAL_HASH_LEN],
            flags: StorePosition::FLAG_HAS_TABLES | StorePosition::FLAG_RECEIVING,
        };
        let wire = encode_store_position(&pos).unwrap();
        assert_eq!(wire.len(), 49);
        assert_eq!(decode_store_position(&wire).unwrap(), pos);

        let report = store_position_to_report(&pos).unwrap();
        assert!(report.has_tables());
        assert!(report.is_receiving());
        assert_eq!(report_to_store_position(&report).unwrap(), pos);

        let none_wire = encode_store_position(&StorePosition::NONE).unwrap();
        assert_eq!(none_wire, [0u8; 49]);
        assert!(decode_store_position(&none_wire).unwrap().is_none());

        let bad = StorePosition { flags: 0x04, ..pos };
        assert!(encode_store_position(&bad).is_err());
        assert!(store_position_to_report(&bad).is_err());
        let mut bad_wire = wire;
        bad_wire[48] = 0x80;
        assert!(decode_store_position(&bad_wire).is_err());
    }

    #[test]
    fn device_hub_enforces_slow_shared_limit_and_queue_budget() {
        let ledger = Arc::new(DiskRoomLedger::new(1 << 30, 0));
        let hub = DiskTransferHub::with_ledger(
            DeviceTransferConfig {
                device_rate_bps: 1_000_000_000, // 1 GB/s (< 2 GB/s)
                lowered_rate_bps: 0,
                link_bps: 10_000_000_000,
                log_shares_device: true,
                piece_bytes: 256 << 10,
                queue_time_ns: DEFAULT_TRANSFER_QUEUE_TIME_NS,
                reserves_bytes: 0,
            },
            ledger,
        );
        assert_eq!(hub.chunk_limit(), 1);
        assert_eq!(hub.read_queue_budget_bytes(), 256 << 10);

        let p1 = hub.try_acquire_read_permit(128 << 10).unwrap();
        assert!(matches!(
            hub.try_acquire_read_permit(64 << 10),
            Err(DeviceBudgetBusy::ChunkLimitReached {
                in_flight: 1,
                limit: 1
            })
        ));
        p1.release();

        // Upgrading device rate past 2 GB/s raises chunk limit to 4 while still bounding bytes.
        hub.update_device_rate(4_000_000_000, 0);
        assert_eq!(hub.chunk_limit(), 4);
        assert_eq!(hub.read_queue_budget_bytes(), 1_000_000);
        let a = hub.try_acquire_read_permit(600_000).unwrap();
        assert!(matches!(
            hub.try_acquire_read_permit(500_000),
            Err(DeviceBudgetBusy::QueueBytesFull {
                queued_bytes: 600_000,
                requested_bytes: 500_000,
                budget_bytes: 1_000_000,
            })
        ));
        a.release();
        assert_eq!(hub.stats().in_flight_chunks, 0);
        assert_eq!(hub.stats().in_flight_read_bytes, 0);
    }

    #[test]
    fn combine_sweep_holds_preserves_single_and_unions_distinct_conservatively() {
        let none = SweepHold::none();
        let a = SweepHold::from_key(b"k10".to_vec());
        let b = SweepHold::interval(b"k01".to_vec(), b"k05".to_vec());
        assert_eq!(combine_sweep_holds([&none]), SweepHold::none());
        assert_eq!(combine_sweep_holds([&none, &a]), a);
        assert_eq!(combine_sweep_holds([&a, &a]), a);
        assert_eq!(combine_sweep_holds([&a, &b]), SweepHold::all());
    }

    struct SlowReadFile {
        inner: Box<dyn zr_io::File>,
        delay: std::time::Duration,
        active_delay: Arc<AtomicBool>,
    }

    impl zr_io::File for SlowReadFile {
        fn len(&self) -> std::io::Result<u64> {
            self.inner.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.active_delay.load(Ordering::Relaxed) {
                std::thread::sleep(self.delay);
            }
            self.inner.read_at(offset, buf)
        }
        fn read_direct(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.active_delay.load(Ordering::Relaxed) {
                std::thread::sleep(self.delay);
            }
            self.inner.read_direct(offset, buf)
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
            self.inner.write_at(offset, data)
        }
        fn sync(&mut self) -> std::io::Result<()> {
            self.inner.sync()
        }
        fn set_len(&mut self, len: u64) -> std::io::Result<()> {
            self.inner.set_len(len)
        }
        fn begin_write_sync(&mut self, offset: u64, buf: zr_io::IoBuf) -> std::io::Result<()> {
            self.inner.begin_write_sync(offset, buf)
        }
        fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, std::io::Result<()>)> {
            self.inner.poll_write_sync()
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    struct SlowReadDir {
        inner: Arc<dyn zr_io::Dir>,
        delay: std::time::Duration,
        active_delay: Arc<AtomicBool>,
    }

    impl SlowReadDir {
        fn wrap(
            inner: Arc<dyn zr_io::Dir>,
            delay: std::time::Duration,
            active_delay: Arc<AtomicBool>,
        ) -> Arc<dyn zr_io::Dir> {
            Arc::new(SlowReadDir {
                inner,
                delay,
                active_delay,
            })
        }
    }

    impl zr_io::Dir for SlowReadDir {
        fn list(&self) -> std::io::Result<Vec<String>> {
            self.inner.list()
        }
        fn exists(&self, name: &str) -> std::io::Result<bool> {
            self.inner.exists(name)
        }
        fn open(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
            Ok(Box::new(SlowReadFile {
                inner: self.inner.open(name)?,
                delay: self.delay,
                active_delay: self.active_delay.clone(),
            }))
        }
        fn create(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
            Ok(Box::new(SlowReadFile {
                inner: self.inner.create(name)?,
                delay: self.delay,
                active_delay: self.active_delay.clone(),
            }))
        }
        fn remove(&self, name: &str) -> std::io::Result<()> {
            self.inner.remove(name)
        }
        fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
            self.inner.rename(from, to)
        }
        fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> std::io::Result<()> {
            self.inner.rename_from_subdir(subdir, from, to)
        }
        fn free_bytes(&self) -> Option<u64> {
            self.inner.free_bytes()
        }
        fn sync(&self) -> std::io::Result<()> {
            self.inner.sync()
        }
        fn subdir(&self, name: &str) -> std::io::Result<Arc<dyn zr_io::Dir>> {
            Ok(SlowReadDir::wrap(
                self.inner.subdir(name)?,
                self.delay,
                self.active_delay.clone(),
            ))
        }
        fn open_subdir(&self, name: &str) -> std::io::Result<Option<Arc<dyn zr_io::Dir>>> {
            Ok(self
                .inner
                .open_subdir(name)?
                .map(|d| SlowReadDir::wrap(d, self.delay, self.active_delay.clone())))
        }
        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.inner.begin_prepare(name, len)
        }
        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.inner.lock(name)
        }
        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    #[test]
    fn concurrent_chunk_serving_and_receiving_keep_prepare_ok_and_pacing_p99_within_microseconds() {
        use std::time::Duration;
        use zr_core::{Lsn, StateStore, TableId, TableSpec};
        use zr_io::{SimClock, SimDisk};
        use zr_state::DiskStoreConfig;
        use zr_state::disk::settings_for_tables;
        use zr_state::format::{Parity, Settings};

        let tables = vec![TableSpec::records(TableId(1), "records").filter_bits(12)];
        let settings = settings_for_tables(
            &tables,
            Settings {
                block_size: 4096,
                table_bytes: 32 * 1024,
                snapshot_every: 500,
                tier_ratio: 6,
                piece_bytes: 16 * 4096,
                parity: Parity::OneInSixteen,
                rule_version: 1,
                tables: Vec::new(),
            },
        );
        let cfg = DiskStoreConfig {
            settings,
            stated_device_rate: Some(6_000_000_000),
            cache_account_bytes: 128 << 20,
            log_reserve_bytes: 0,
            ..DiskStoreConfig::default()
        };

        for attempt in 0..3 {
            let clock = Arc::new(SimClock::new(1_000_000_000));
            let src_disk = SimDisk::new(3040, (*clock).clone());
            let dst_disk = SimDisk::new(3041, (*clock).clone());
            let active_delay = Arc::new(AtomicBool::new(false));
            let read_delay = Duration::from_millis(5);
            let src_dir = SlowReadDir::wrap(src_disk.dir("part"), read_delay, active_delay.clone());
            let dst_dir = SlowReadDir::wrap(dst_disk.dir("part"), read_delay, active_delay.clone());

            let mut src_store = DiskStore::open(
                src_dir,
                src_disk.dir("dev"),
                &tables,
                cfg.clone(),
                clock.clone(),
                1,
            )
            .unwrap();
            let dst_store = DiskStore::open(
                dst_dir,
                dst_disk.dir("dev"),
                &tables,
                cfg.clone(),
                clock.clone(),
                2,
            )
            .unwrap();

            for i in 1..=220u64 {
                if let Some(w) = src_store.record(Lsn(i)) {
                    let key = format!("key-{i:05}");
                    let val = vec![b'v'; 512];
                    w.put(TableId(1), key.as_bytes(), &val);
                }
            }
            let boundary = src_store.freeze_boundary(true, b"snap-304".to_vec());
            while src_store.step().unwrap() {}
            let _ = src_store.publish();

            let src_hub = DiskTransferHub::with_ledger(
                DeviceTransferConfig::default(),
                Arc::new(DiskRoomLedger::new(1 << 30, 0)),
            );
            let dst_hub = DiskTransferHub::with_ledger(
                DeviceTransferConfig::default(),
                Arc::new(DiskRoomLedger::new(1 << 30, 0)),
            );
            let src_handle = PartitionTransferHandle::new(0, src_hub);
            let dst_handle = PartitionTransferHandle::new(0, dst_hub.clone());

            let offer = src_handle
                .open_sender(
                    &src_store,
                    boundary,
                    SenderConfig {
                        rate_bps: 0,
                        ..SenderConfig::default()
                    },
                    None,
                )
                .unwrap();
            src_handle.on_local_seal(boundary, offer.seal_hash);
            src_handle.start_now_pacing(
                PacingPlan {
                    paced_rate_bps: 100_000_000,
                    body_and_install_ns: 60_000_000_000,
                    tail_ns: 0,
                    total_duration_ns: 60_000_000_000,
                    pace_tail: false,
                    known_u_bps: None,
                },
                1,
                clock.now(),
                120_000_000_000,
                64 << 20,
            );
            dst_handle
                .begin_receive(
                    &dst_store,
                    offer.total,
                    dst_hub.default_receiver_config_for(&dst_store),
                )
                .unwrap();

            // Arm the 5 ms per-read disk latency and reset driver lock hold watermarks.
            active_delay.store(true, Ordering::Release);
            src_handle.reset_max_driver_lock_hold_ns();
            dst_handle.reset_max_driver_lock_hold_ns();

            let running = Arc::new(AtomicBool::new(true));
            let started_chunks = Arc::new(AtomicBool::new(false));
            let bg_running = running.clone();
            let bg_started = started_chunks.clone();
            let bg_src = src_handle.clone();
            let bg_dst = dst_handle.clone();
            let bg_clock = clock.clone();

            let worker = std::thread::spawn(move || {
                let mut off = 0u64;
                let mut served = 0usize;
                while served < 20 {
                    let target_off = if off >= offer.total { 0 } else { off };
                    bg_started.store(true, Ordering::Release);
                    if let ServeOutcome::Chunk(frame, permit) = bg_src
                        .serve_chunk(offer.stream_id, target_off, 8192, bg_clock.now())
                        .unwrap()
                    {
                        if off < offer.total {
                            let _ = bg_dst.accept_frame(&frame, bg_clock.now()).unwrap();
                            off = off.saturating_add(frame.chunk.data.len() as u64);
                        }
                        permit.release();
                        served += 1;
                    }
                }
                bg_running.store(false, Ordering::Release);
                served
            });

            while !started_chunks.load(Ordering::Acquire) {
                std::thread::yield_now();
            }

            let peer_pos = StorePosition {
                applied: 220,
                runs_owed: 0,
                sealed_boundary: boundary,
                sealed_position: 220,
                seal_hash: offer.seal_hash,
                flags: StorePosition::FLAG_HAS_TABLES,
            };
            let mut peer_latencies_ns = Vec::with_capacity(4096);
            let mut admit_latencies_ns = Vec::with_capacity(4096);

            while running.load(Ordering::Acquire) {
                let t0 = Instant::now();
                let out = src_handle.on_peer_store_position(1, &peer_pos).unwrap();
                let dt_peer = u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
                assert_eq!(out, Cl5Outcome::Match { boundary });
                peer_latencies_ns.push(dt_peer);

                let t1 = Instant::now();
                let adm = src_handle.admit_command(clock.now(), 64);
                let dt_admit = u64::try_from(t1.elapsed().as_nanos()).unwrap_or(u64::MAX);
                assert_eq!(adm, NowAdmission::Admitted);
                admit_latencies_ns.push(dt_admit);

                // Also hit `dst_handle.on_peer_store_position` while `accept_frame` writes & verifies.
                let t2 = Instant::now();
                let _ = dst_handle.on_peer_store_position(1, &peer_pos).unwrap();
                let dt_dst_peer = u64::try_from(t2.elapsed().as_nanos()).unwrap_or(u64::MAX);
                peer_latencies_ns.push(dt_dst_peer);

                std::thread::sleep(Duration::from_micros(25));
            }

            let served = worker.join().unwrap();
            assert_eq!(served, 20);
            assert!(
                peer_latencies_ns.len() >= 100 && admit_latencies_ns.len() >= 50,
                "insufficient samples collected: peer={}, admit={}",
                peer_latencies_ns.len(),
                admit_latencies_ns.len()
            );

            peer_latencies_ns.sort_unstable();
            admit_latencies_ns.sort_unstable();
            let p99_peer_ns = peer_latencies_ns[(peer_latencies_ns.len() * 99) / 100];
            let p99_admit_ns = admit_latencies_ns[(admit_latencies_ns.len() * 99) / 100];
            let src_hold_ns = src_handle.max_driver_lock_hold_ns();
            let dst_hold_ns = dst_handle.max_driver_lock_hold_ns();

            if attempt < 2
                && (p99_peer_ns >= 50_000
                    || p99_admit_ns >= 50_000
                    || src_hold_ns >= 2_500_000
                    || dst_hold_ns >= 2_500_000)
            {
                continue;
            }

            // Each chunk disk read slept >= 5,000,000 ns (5 ms). Neither p99 nor the maximum
            // `driver` lock hold time may overlap the multi-millisecond disk read duration.
            assert!(
                p99_peer_ns < 50_000,
                "on_peer_store_position p99 {p99_peer_ns} ns exceeded 50 us ceiling"
            );
            assert!(
                p99_admit_ns < 50_000,
                "admit_command p99 {p99_admit_ns} ns exceeded 50 us ceiling"
            );
            assert!(
                src_hold_ns < 2_500_000,
                "sender max driver lock hold {src_hold_ns} ns overlapped 5 ms disk reads"
            );
            assert!(
                dst_hold_ns < 2_500_000,
                "receiver max driver lock hold {dst_hold_ns} ns overlapped 5 ms disk reads"
            );
            return;
        }
    }
}
