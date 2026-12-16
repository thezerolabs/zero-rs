//! Deterministic integration tests for the runtime disk checkpoint transfer
//! driver (`DiskTransferHub` and `PartitionTransferDriver`).
//!
//! Covers multi-partition shared-device transfers, `DiskRoomLedger` accounting,
//! per-device chunk concurrency and read-queue budgets, resumable transfers
//! across partial chunks and source switches, retryable `StorageFull` vs
//! zero-retry fail-stop handling, `SweepHold` propagation to both
//! `DeviceScheduler` and `DiskStore` (including anchored round `T_x` expiry),
//! `TransferMode::Now` admission pacing with view-change and restart resets,
//! `WhenAbleTracker` + `RoundTracker` retry progression, CL5 64-seal peer
//! history comparison via 49-byte `StorePosition` round-trips, `cancel_receive`
//! leaving concurrent scrub `.tmp` files untouched, `log_truncation_floor`,
//! and `DiskStore::open` parity against `MemStore` oracles.
#![forbid(unsafe_code)]

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zero_rs_runtime::transfer::{
    cluster_store_position, decode_store_position, encode_store_position, report_to_store_position,
    store_position_to_report,
};
use zero_rs_runtime::{
    DeviceBudgetBusy, DeviceTransferConfig, DiskTransferHub, ModeDecision, NowAdmission,
    PartitionTransferDriver, RemotePacingGrant, ServeOutcome, SweepHoldEvalParams,
    TRANSFER_PACED_DETAIL, TransferDriverError,
};
use zr_cluster::StorePosition;
use zr_core::{KeyRange, Lsn, RefusalCode, StateStore, StateVersion, TableId, TableSpec};
use zr_io::{Clock, Dir, DirLock, File, IoBuf, Pending, SimClock, SimDisk};
use zr_state::checkpoint::DEFAULT_L0_HARD;
use zr_state::disk::settings_for_tables;
use zr_state::erase::KeyRange as EraseKeyRange;
use zr_state::format::{Parity, Settings};
use zr_state::levels::{PieceKind, PlannedPiece};
use zr_state::listing::{Piece, SEAL_HASH_LEN};
use zr_state::merge::{DeviceScheduler, SweepHold};
use zr_state::transfer::{
    CL5_SEAL_RING_CAP, ChunkOutcome, Cl5Outcome, DEFAULT_MOVE_WAIT_NS, DEFAULT_TRANSFER_PIN_MAX_NS,
    DEFAULT_TRANSFER_QUEUE_TIME_NS, DiskRoomLedger, INCOMING_SUBDIR, InstallCleanup, MeterGrant,
    PROMOTE_TEMP_SUFFIX, PacingEndReason, PacingPlan, PinYieldReason, ReceiverConfig,
    ReceiverError, RoomReservation, RoundDecision, SenderConfig, SenderError, StorePositionReport,
    SweepHoldDecision, TransferFigures, TransferMode, WAIT_REPORT_INTERVAL_NS, evaluate_conditions,
};
use zr_state::{DiskStore, DiskStoreConfig, MemStore};

const GB: u64 = 1_000_000_000;
const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;
const SEC_NS: u64 = 1_000_000_000;

fn sample_tables() -> Vec<TableSpec> {
    vec![
        TableSpec::records(TableId(1), "records").filter_bits(12),
        TableSpec::counters(TableId(2), "counters", 2).filter_bits(12),
    ]
}

fn test_settings(tables: &[TableSpec], table_bytes: u64, snapshot_every: u64) -> Settings {
    settings_for_tables(
        tables,
        Settings {
            block_size: 4096,
            table_bytes,
            snapshot_every,
            tier_ratio: 2,
            piece_bytes: 16 * 4096,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    )
}

fn test_config(tables: &[TableSpec], table_bytes: u64, snapshot_every: u64) -> DiskStoreConfig {
    DiskStoreConfig {
        settings: test_settings(tables, table_bytes, snapshot_every),
        stated_device_rate: Some(6 * GB),
        cache_account_bytes: 2 << 30,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn drain_store(store: &mut DiskStore) {
    while store.step().unwrap() {}
}

fn populate_phase(
    store: &mut DiskStore,
    oracle: &mut MemStore,
    lsn: &mut u64,
    phase: u64,
    small: &[u8],
) -> u64 {
    for batch in 0..4u64 {
        for i in 0..24u64 {
            let key_idx = (phase * 37 + batch * 13 + i) % 120;
            let key = format!("k-{key_idx:04}");
            let val = format!("v-{phase}-{batch}-{i}-{}", "p".repeat(120));
            if let Some(w) = store.record(Lsn(*lsn)) {
                w.put(TableId(1), key.as_bytes(), val.as_bytes());
                w.add(TableId(2), key.as_bytes(), &[(i as i128) + 1, -3]);
            }
            if let Some(w) = oracle.record(Lsn(*lsn)) {
                w.put(TableId(1), key.as_bytes(), val.as_bytes());
                w.add(TableId(2), key.as_bytes(), &[(i as i128) + 1, -3]);
            }
            *lsn += 1;
        }
        let del_key = format!("k-{:04}", (phase * 7 + batch) % 120);
        let range_lo = format!("k-{:04}", 90 + batch * 4);
        let range_hi = format!("k-{:04}", 92 + batch * 4);
        if let Some(w) = store.record(Lsn(*lsn)) {
            w.delete(TableId(1), del_key.as_bytes());
            w.delete_range(TableId(1), range_lo.as_bytes(), range_hi.as_bytes());
        }
        if let Some(w) = oracle.record(Lsn(*lsn)) {
            w.delete(TableId(1), del_key.as_bytes());
            w.delete_range(TableId(1), range_lo.as_bytes(), range_hi.as_bytes());
        }
        *lsn += 1;
    }
    let boundary = store.freeze_boundary(true, small.to_vec());
    drain_store(store);
    let _ = store.publish();
    let _ = oracle.publish();
    boundary
}

fn dump_table(version: &dyn StateVersion, table: TableId) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut rows = Vec::new();
    let complete = version
        .range(table, KeyRange::all(), usize::MAX, &mut |k, v| {
            rows.push((k.to_vec(), v.to_vec()));
        })
        .unwrap();
    assert!(complete);
    rows
}

fn dump_table_rev(version: &dyn StateVersion, table: TableId) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut rows = Vec::new();
    let complete = version
        .range(table, KeyRange::all().rev(), usize::MAX, &mut |k, v| {
            rows.push((k.to_vec(), v.to_vec()));
        })
        .unwrap();
    assert!(complete);
    rows
}

fn assert_store_matches_oracle(store: &DiskStore, oracle: &MemStore) {
    let v_act = store.version();
    let v_orc = oracle.version();
    assert_eq!(v_act.position(), v_orc.position());
    for tid in [TableId(1), TableId(2)] {
        let act_fwd = dump_table(&*v_act, tid);
        let orc_fwd = dump_table(&*v_orc, tid);
        assert_eq!(act_fwd, orc_fwd, "forward scan mismatch on {tid:?}");
        let mut act_rev = dump_table_rev(&*v_act, tid);
        act_rev.reverse();
        assert_eq!(act_rev, act_fwd, "reverse scan mismatch on {tid:?}");
    }
    for i in 0..125u64 {
        let key = format!("k-{i:04}");
        for tid in [TableId(1), TableId(2)] {
            let mut a = Vec::new();
            let mut o = Vec::new();
            let ha = v_act.get(tid, key.as_bytes(), &mut a).unwrap();
            let ho = v_orc.get(tid, key.as_bytes(), &mut o).unwrap();
            assert_eq!((ha, a), (ho, o), "get mismatch for {tid:?} {key}");
        }
    }
}

fn drive_transfer_to_ready(
    src_drv: &mut PartitionTransferDriver,
    stream_id: u64,
    dst_drv: &mut PartitionTransferDriver,
    chunk_size: usize,
    clock: &SimClock,
) -> usize {
    let mut chunks = 0usize;
    while !dst_drv.is_ready_to_install() {
        let want = dst_drv.receiver_next_offset().unwrap();
        match src_drv
            .serve_chunk(stream_id, want, chunk_size, clock.now())
            .unwrap()
        {
            ServeOutcome::Chunk(frame, permit) => {
                let got = dst_drv.accept_frame(&frame, clock.now()).unwrap();
                permit.release();
                chunks += 1;
                if matches!(got, ChunkOutcome::ReadyToInstall) {
                    break;
                }
            }
            ServeOutcome::MeterBusy(MeterGrant::WaitRate(wait_ns)) => {
                clock.advance(wait_ns.max(1));
            }
            ServeOutcome::EndOfStream => break,
            other => panic!("unexpected serve outcome while driving transfer: {other:?}"),
        }
    }
    chunks
}

fn mk_sweep_piece(
    boundary: u64,
    job: u8,
    seq: u32,
    is_sweep: bool,
    start: Option<&[u8]>,
    end: Option<&[u8]>,
) -> PlannedPiece {
    PlannedPiece {
        id: Piece { boundary, job },
        estimated_bytes: 4096,
        kind: PieceKind::Merge {
            merge_id: if is_sweep { 1 } else { 2 },
            seq,
            started_boundary: boundary,
            src_level: if is_sweep { 1 } else { 0 },
            dst_level: if is_sweep { 2 } else { 1 },
            last_level: is_sweep,
            bottommost: is_sweep,
            is_sweep,
            input_runs: Vec::new(),
            inputs: Vec::new(),
            erased: Vec::new(),
            range: EraseKeyRange::new(start.map(<[u8]>::to_vec), end.map(<[u8]>::to_vec)),
            is_final: false,
            appended_table: None,
        },
    }
}

// ---------------------------------------------------------------------------
// Fault-injecting Dir/File wrapper for StorageFull vs FatalIo tests
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum FaultMode {
    None,
    FailWrite(io::ErrorKind),
}

struct FaultState {
    mode: FaultMode,
    only_file: Option<String>,
    write_calls: AtomicUsize,
    armed_after_writes: usize,
}

impl FaultState {
    fn new() -> Arc<Mutex<FaultState>> {
        Arc::new(Mutex::new(FaultState {
            mode: FaultMode::None,
            only_file: None,
            write_calls: AtomicUsize::new(0),
            armed_after_writes: 0,
        }))
    }
}

struct CountingFaultDir {
    inner: Arc<dyn Dir>,
    state: Arc<Mutex<FaultState>>,
}

impl CountingFaultDir {
    fn wrap(inner: Arc<dyn Dir>, state: Arc<Mutex<FaultState>>) -> Arc<dyn Dir> {
        Arc::new(CountingFaultDir { inner, state })
    }
}

struct CountingFaultFile {
    name: String,
    inner: Box<dyn File>,
    state: Arc<Mutex<FaultState>>,
}

impl File for CountingFaultFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }
    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_direct(offset, buf)
    }
    fn direct_read_align(&self) -> io::Result<usize> {
        self.inner.direct_read_align()
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut st = self.state.lock().unwrap();
        let n = st.write_calls.fetch_add(1, Ordering::SeqCst);
        let name_matches = st.only_file.as_deref().is_none_or(|want| want == self.name);
        if let FaultMode::FailWrite(kind) = st.mode
            && name_matches
            && n >= st.armed_after_writes
        {
            st.mode = FaultMode::None;
            st.only_file = None;
            return Err(io::Error::new(kind, "injected write_at failure"));
        }
        drop(st);
        self.inner.write_at(offset, data)
    }
    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }
    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

impl Dir for CountingFaultDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(CountingFaultFile {
            name: name.to_string(),
            inner: self.inner.open(name)?,
            state: self.state.clone(),
        }))
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(CountingFaultFile {
            name: name.to_string(),
            inner: self.inner.create(name)?,
            state: self.state.clone(),
        }))
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename_from_subdir(subdir, from, to)
    }
    fn free_bytes(&self) -> Option<u64> {
        self.inner.free_bytes()
    }
    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(CountingFaultDir::wrap(
            self.inner.subdir(name)?,
            self.state.clone(),
        ))
    }
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self
            .inner
            .open_subdir(name)?
            .map(|d| CountingFaultDir::wrap(d, self.state.clone())))
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }
    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }
    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

// ---------------------------------------------------------------------------
// 1. Multi-partition shared-device transfer, device budgets, reopen parity, floor
// ---------------------------------------------------------------------------

#[test]
fn multi_partition_shared_device_transfer_install_reopen_parity_and_log_floor() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(100 * SEC_NS));
    let src_disk = SimDisk::new(201, (*clock).clone());
    let dst_disk = SimDisk::new(202, (*clock).clone());
    let cfg = test_config(&tables, 32 * 1024, 500);

    let mut src_p0 = DiskStore::open(
        src_disk.dir("p0"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        10_000,
    )
    .unwrap();
    let mut src_p1 = DiskStore::open(
        src_disk.dir("p1"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        10_001,
    )
    .unwrap();

    // Before sealing, log truncation floor is 0 (never an unsealed intent).
    assert_eq!(PartitionTransferDriver::log_truncation_floor(&src_p0), 0);

    let mut oracle_p0 = MemStore::new(&tables);
    let mut oracle_p1 = MemStore::new(&tables);
    let mut lsn0 = 1u64;
    let mut lsn1 = 1u64;
    let _ = populate_phase(&mut src_p0, &mut oracle_p0, &mut lsn0, 0, b"p0-b1");
    let b0 = populate_phase(&mut src_p0, &mut oracle_p0, &mut lsn0, 1, b"p0-b2");
    let b1 = populate_phase(&mut src_p1, &mut oracle_p1, &mut lsn1, 3, b"p1-b1");

    assert_eq!(
        PartitionTransferDriver::log_truncation_floor(&src_p0),
        src_p0.oldest_kept_seal_position()
    );
    assert!(PartitionTransferDriver::log_truncation_floor(&src_p0) > 0);

    // Start the source hub with a slow shared device (< 2 GB/s) to confirm chunk_limit == 1.
    let src_ledger = Arc::new(DiskRoomLedger::new(2 * GIB, 0));
    let src_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig {
            device_rate_bps: GB,
            lowered_rate_bps: 0,
            link_bps: 10 * GB,
            log_shares_device: true,
            piece_bytes: 32 * 1024,
            queue_time_ns: DEFAULT_TRANSFER_QUEUE_TIME_NS,
            reserves_bytes: 0,
        },
        src_ledger,
    );
    assert_eq!(src_hub.chunk_limit(), 1);
    assert_eq!(src_hub.read_queue_budget_bytes(), 250_000);

    // Destination hub shares ONE DiskRoomLedger across both partitions on the destination disk.
    let dst_ledger = Arc::new(DiskRoomLedger::new(64 * MIB, 4 * MIB));
    let dst_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig {
            device_rate_bps: src_p0.effective_device_rate_bps(),
            lowered_rate_bps: 0,
            link_bps: 10 * GB,
            log_shares_device: true,
            piece_bytes: 256 * 1024,
            queue_time_ns: DEFAULT_TRANSFER_QUEUE_TIME_NS,
            reserves_bytes: 4 * MIB,
        },
        dst_ledger.clone(),
    );
    assert_eq!(dst_hub.chunk_limit(), 4);

    let mut dst_p0 = DiskStore::open(
        dst_disk.dir("p0"),
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        20_000,
    )
    .unwrap();
    let mut dst_p1 = DiskStore::open(
        dst_disk.dir("p1"),
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        20_001,
    )
    .unwrap();

    let mut s_drv0 = PartitionTransferDriver::from_store(0, src_hub.clone(), &src_p0);
    let mut s_drv1 = PartitionTransferDriver::from_store(1, src_hub.clone(), &src_p1);
    let mut d_drv0 = PartitionTransferDriver::new(0, dst_hub.clone());
    let mut d_drv1 = PartitionTransferDriver::new(1, dst_hub.clone());

    let offer0 = s_drv0
        .open_sender(&src_p0, b0, src_hub.default_sender_config(GIB), None)
        .unwrap();
    let offer1 = s_drv1
        .open_sender(&src_p1, b1, src_hub.default_sender_config(GIB), None)
        .unwrap();

    // Begin receiving both partitions concurrently against the shared destination DiskRoomLedger.
    let initial_avail = dst_ledger.available();
    d_drv0
        .begin_receive(
            &dst_p0,
            offer0.total,
            dst_hub.default_receiver_config_for(&dst_p0),
        )
        .unwrap();
    let after_p0_avail = dst_ledger.available();
    assert_eq!(after_p0_avail, initial_avail - offer0.total);
    d_drv1
        .begin_receive(
            &dst_p1,
            offer1.total,
            dst_hub.default_receiver_config_for(&dst_p1),
        )
        .unwrap();
    assert_eq!(
        dst_ledger.available(),
        initial_avail - offer0.total - offer1.total
    );

    // Ack StorePosition carries FLAG_RECEIVING while inbound transfer is active.
    let ack_during = d_drv0.store_position_for_ack(&dst_p0);
    assert_ne!(ack_during.flags & StorePosition::FLAG_RECEIVING, 0);
    assert_ne!(ack_during.flags & StorePosition::FLAG_HAS_TABLES, 0);

    // While partition 0 holds the sole slow-shared device chunk permit, partition 1 gets DeviceBusy.
    let (first_frame0, permit0) = match s_drv0
        .serve_chunk(offer0.stream_id, 0, 16 * 1024, clock.now())
        .unwrap()
    {
        ServeOutcome::Chunk(f, p) => (f, p),
        other => panic!("expected first chunk on p0, got {other:?}"),
    };
    assert_eq!(src_hub.stats().in_flight_chunks, 1);
    assert!(matches!(
        s_drv1
            .serve_chunk(offer1.stream_id, 0, 16 * 1024, clock.now())
            .unwrap(),
        ServeOutcome::DeviceBusy(DeviceBudgetBusy::ChunkLimitReached {
            in_flight: 1,
            limit: 1,
        })
    ));

    // Partition-mismatch guard rejects routing p0's frame to p1.
    assert!(matches!(
        d_drv1.accept_frame(&first_frame0, clock.now()),
        Err(TransferDriverError::PartitionMismatch {
            expected: 1,
            got: 0
        })
    ));
    d_drv0.accept_frame(&first_frame0, clock.now()).unwrap();
    permit0.release();
    assert_eq!(src_hub.stats().in_flight_chunks, 0);

    // Upgrade source device rate past 2 GB/s -> chunk_limit becomes 4; both streams complete.
    src_hub.update_device_rate(6 * GB, 0);
    assert_eq!(src_hub.chunk_limit(), 4);

    let c0 = drive_transfer_to_ready(
        &mut s_drv0,
        offer0.stream_id,
        &mut d_drv0,
        16 * 1024,
        &clock,
    );
    let c1 = drive_transfer_to_ready(
        &mut s_drv1,
        offer1.stream_id,
        &mut d_drv1,
        16 * 1024,
        &clock,
    );
    assert!(c0 > 0 && c1 > 0);

    let out0 = d_drv0
        .install_received(&mut dst_p0, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    let out1 = d_drv1
        .install_received(&mut dst_p1, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    assert_eq!(out0.boundary, offer0.boundary);
    assert_eq!(out0.small, b"p0-b2");
    assert_eq!(out1.boundary, offer1.boundary);
    assert_eq!(out1.small, b"p1-b1");

    // Both room reservations released while installed bytes remain accounted as consumed,
    // FLAG_RECEIVING cleared, sender pins released.
    assert_eq!(dst_ledger.total_reserved(), 0);
    assert_eq!(
        dst_ledger.available(),
        initial_avail - offer0.total - offer1.total
    );
    assert!(!d_drv0.is_receiving());
    assert_eq!(
        d_drv0.store_position_for_ack(&dst_p0).flags & StorePosition::FLAG_RECEIVING,
        0
    );
    assert!(s_drv0.finish_sender(offer0.stream_id, &mut src_p0));
    assert!(s_drv1.finish_sender(offer1.stream_id, &mut src_p1));
    assert_eq!(src_p0.transfer_pins().active_leases(), 0);
    assert_eq!(src_p1.transfer_pins().active_leases(), 0);

    // Reopen both destination DiskStores from disk and verify exact parity with MemStore oracles.
    drop(dst_p0);
    drop(dst_p1);
    let reopened0 = DiskStore::open(
        dst_disk.dir("p0"),
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        20_100,
    )
    .unwrap();
    let reopened1 = DiskStore::open(
        dst_disk.dir("p1"),
        dst_disk.dir("dev"),
        &tables,
        cfg,
        clock,
        20_101,
    )
    .unwrap();
    assert_store_matches_oracle(&reopened0, &oracle_p0);
    assert_store_matches_oracle(&reopened1, &oracle_p1);
}

// ---------------------------------------------------------------------------
// 2. Resumable transfer across partial chunks, driver restart, & source switch
// ---------------------------------------------------------------------------

#[test]
fn resumable_transfer_across_partial_chunks_and_source_switch() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(200 * SEC_NS));
    let disk_a = SimDisk::new(210, (*clock).clone());
    let disk_b = SimDisk::new(211, (*clock).clone());
    let disk_dst = SimDisk::new(212, (*clock).clone());
    let cfg = test_config(&tables, 24 * 1024, 500);

    let mut store_a = DiskStore::open(
        disk_a.dir("part"),
        disk_a.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let _ = populate_phase(&mut store_a, &mut oracle, &mut lsn, 0, b"b1");
    let b2 = populate_phase(&mut store_a, &mut oracle, &mut lsn, 1, b"b2");

    let hub_a = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let hub_b = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let dst_ledger = Arc::new(DiskRoomLedger::new(GIB, 0));
    let hub_dst = DiskTransferHub::with_ledger(DeviceTransferConfig::default(), dst_ledger.clone());

    // Populate Replica B by transferring b2 from Replica A first so both hold the exact seal.
    let mut store_b = DiskStore::open(
        disk_b.dir("part"),
        disk_b.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        2,
    )
    .unwrap();
    {
        let mut drv_a = PartitionTransferDriver::new(5, hub_a.clone());
        let mut drv_b = PartitionTransferDriver::new(5, hub_b.clone());
        let offer = drv_a
            .open_sender(
                &store_a,
                b2,
                SenderConfig {
                    rate_bps: 0,
                    ..SenderConfig::default()
                },
                None,
            )
            .unwrap();
        drv_b
            .begin_receive(
                &store_b,
                offer.total,
                hub_b.default_receiver_config_for(&store_b),
            )
            .unwrap();
        drive_transfer_to_ready(&mut drv_a, offer.stream_id, &mut drv_b, 32 * 1024, &clock);
        drv_b
            .install_received(&mut store_b, &*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
        drv_a.finish_sender(offer.stream_id, &mut store_a);
    }
    drop(store_b);
    let mut store_b = DiskStore::open(
        disk_b.dir("part"),
        disk_b.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        3,
    )
    .unwrap();

    // Destination begins pulling from Replica A using small 5 KiB chunks to cut mid-run.
    let mut store_dst = DiskStore::open(
        disk_dst.dir("part"),
        disk_dst.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        4,
    )
    .unwrap();
    let mut drv_a = PartitionTransferDriver::new(5, hub_a);
    let offer_a = drv_a
        .open_sender(
            &store_a,
            b2,
            SenderConfig {
                rate_bps: 0,
                ..SenderConfig::default()
            },
            None,
        )
        .unwrap();

    let stopped_offset: u64;
    {
        let mut drv_dst = PartitionTransferDriver::new(5, hub_dst.clone());
        drv_dst
            .begin_receive(
                &store_dst,
                offer_a.total,
                hub_dst.default_receiver_config_for(&store_dst),
            )
            .unwrap();
        let half = offer_a.total / 2;
        while drv_dst.receiver_next_offset().unwrap() < half {
            let off = drv_dst.receiver_next_offset().unwrap();
            let ServeOutcome::Chunk(frame, permit) = drv_a
                .serve_chunk(offer_a.stream_id, off, 5 * 1024, clock.now())
                .unwrap()
            else {
                panic!("expected chunk from replica A");
            };
            drv_dst.accept_frame(&frame, clock.now()).unwrap();
            permit.release();
        }
        stopped_offset = drv_dst.receiver_next_offset().unwrap();
        assert!(stopped_offset >= half && stopped_offset < offer_a.total);
        // Simulate process restart: drop `drv_dst` without cancelling or installing.
    }
    assert_eq!(dst_ledger.total_reserved(), 0);
    assert_eq!(dst_ledger.available(), GIB - stopped_offset);
    drv_a.cancel_sender(offer_a.stream_id, &mut store_a);

    // Fresh driver resumes from `incoming/progress.note` and switches to Replica B!
    let mut drv_dst = PartitionTransferDriver::new(5, hub_dst.clone());
    let resumed_progress = drv_dst
        .resume_receive(&store_dst, hub_dst.default_receiver_config_for(&store_dst))
        .unwrap()
        .expect("progress note must be resumable")
        .clone();
    assert_eq!(resumed_progress.next_offset, stopped_offset);
    assert_eq!(dst_ledger.available(), GIB - offer_a.total);

    let mut drv_b = PartitionTransferDriver::new(5, hub_b);
    let offer_b = drv_b
        .open_sender(
            &store_b,
            b2,
            SenderConfig {
                rate_bps: 0,
                ..SenderConfig::default()
            },
            None,
        )
        .unwrap();
    let resume_from_b = drv_b
        .resume_sender_from(offer_b.stream_id, &resumed_progress, clock.now())
        .unwrap();
    assert_eq!(resume_from_b, stopped_offset);

    drive_transfer_to_ready(
        &mut drv_b,
        offer_b.stream_id,
        &mut drv_dst,
        7 * 1024,
        &clock,
    );
    // Replica B only served the remaining bytes — zero re-send of bytes already received from A.
    let sent_by_b = drv_b.sender(offer_b.stream_id).unwrap().bytes_sent();
    assert!(sent_by_b <= offer_b.total - stopped_offset);

    let out = drv_dst
        .install_received(&mut store_dst, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    assert_eq!(out.boundary, b2);
    assert_eq!(out.small, b"b2");
    assert_eq!(dst_ledger.total_reserved(), 0);
    assert_eq!(dst_ledger.available(), GIB - offer_b.total);
    drv_b.finish_sender(offer_b.stream_id, &mut store_b);

    drop(store_dst);
    let reopened = DiskStore::open(
        disk_dst.dir("part"),
        disk_dst.dir("dev"),
        &tables,
        cfg,
        clock,
        5,
    )
    .unwrap();
    assert_store_matches_oracle(&reopened, &oracle);
}

// ---------------------------------------------------------------------------
// 3. Retryable StorageFull / InsufficientDiskRoom vs zero-retry FatalIo halt
// ---------------------------------------------------------------------------

#[test]
fn storage_full_is_retryable_while_fatal_io_halts_receiver() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(300 * SEC_NS));
    let src_disk = SimDisk::new(220, (*clock).clone());
    let dst_disk = SimDisk::new(221, (*clock).clone());
    let fatal_disk = SimDisk::new(222, (*clock).clone());
    let cfg = test_config(&tables, 24 * 1024, 500);

    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"sf-b1");

    let src_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let mut src_drv = PartitionTransferDriver::new(1, src_hub);
    let offer = src_drv
        .open_sender(
            &src,
            b1,
            SenderConfig {
                rate_bps: 0,
                ..SenderConfig::default()
            },
            None,
        )
        .unwrap();

    // (a) InsufficientDiskRoom on shared ledger is retryable and clears once sibling releases.
    let tight_ledger = Arc::new(DiskRoomLedger::new(offer.total, 0));
    let blocker = tight_ledger.alloc_stream_id();
    tight_ledger.set_reservation(blocker, 1024).unwrap();
    let dst_hub =
        DiskTransferHub::with_ledger(DeviceTransferConfig::default(), tight_ledger.clone());

    let fault_state = FaultState::new();
    let fault_dir = CountingFaultDir::wrap(dst_disk.dir("part"), fault_state.clone());
    let mut dst = DiskStore::open(
        fault_dir,
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        2,
    )
    .unwrap();
    let mut dst_drv = PartitionTransferDriver::new(1, dst_hub.clone());
    let room_err = dst_drv
        .begin_receive(&dst, offer.total, dst_hub.default_receiver_config_for(&dst))
        .unwrap_err();
    assert!(room_err.is_retryable());
    assert!(!dst_drv.is_receiving());

    tight_ledger.release(blocker);
    dst_drv
        .begin_receive(&dst, offer.total, dst_hub.default_receiver_config_for(&dst))
        .unwrap();

    // (b) Injected StorageFull during accept_chunk is retryable without halting.
    let ServeOutcome::Chunk(frame0, permit0) = src_drv
        .serve_chunk(offer.stream_id, 0, 8 * 1024, clock.now())
        .unwrap()
    else {
        panic!("expected chunk 0");
    };
    {
        let mut st = fault_state.lock().unwrap();
        st.mode = FaultMode::FailWrite(io::ErrorKind::StorageFull);
        st.only_file = None;
        st.armed_after_writes = st.write_calls.load(Ordering::SeqCst);
    }
    let sf_err = dst_drv.accept_frame(&frame0, clock.now()).unwrap_err();
    assert!(sf_err.is_retryable());
    assert!(dst_drv.is_receiving());
    assert!(!dst_drv.receiver().unwrap().is_halted());

    // Retrying the exact same chunk succeeds and finishes the full transfer cleanly.
    dst_drv.accept_frame(&frame0, clock.now()).unwrap();
    permit0.release();
    drive_transfer_to_ready(
        &mut src_drv,
        offer.stream_id,
        &mut dst_drv,
        16 * 1024,
        &clock,
    );
    dst_drv
        .install_received(&mut dst, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    drop(dst);
    let reopened = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        3,
    )
    .unwrap();
    assert_store_matches_oracle(&reopened, &oracle);

    // (c) Non-StorageFull write error immediately latches Halted with zero retryability.
    let fatal_state = FaultState::new();
    let fatal_dir = CountingFaultDir::wrap(fatal_disk.dir("part"), fatal_state.clone());
    let fatal_store = DiskStore::open(
        fatal_dir,
        fatal_disk.dir("dev"),
        &tables,
        cfg,
        clock.clone(),
        4,
    )
    .unwrap();
    let fatal_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let mut fatal_drv = PartitionTransferDriver::new(1, fatal_hub.clone());
    fatal_drv
        .begin_receive(
            &fatal_store,
            offer.total,
            fatal_hub.default_receiver_config_for(&fatal_store),
        )
        .unwrap();
    let ServeOutcome::Chunk(f_fatal, p_fatal) = src_drv
        .serve_chunk(offer.stream_id, 0, 8 * 1024, clock.now())
        .unwrap()
    else {
        panic!("expected chunk for fatal test");
    };
    {
        let mut st = fatal_state.lock().unwrap();
        st.mode = FaultMode::FailWrite(io::ErrorKind::Other);
        st.only_file = None;
        st.armed_after_writes = st.write_calls.load(Ordering::SeqCst);
    }
    let fatal_err = fatal_drv.accept_frame(&f_fatal, clock.now()).unwrap_err();
    assert!(!fatal_err.is_retryable());
    assert!(fatal_drv.receiver().unwrap().is_halted());
    assert!(matches!(
        fatal_drv.accept_frame(&f_fatal, clock.now()),
        Err(TransferDriverError::Receiver(ReceiverError::Halted(_)))
    ));
    p_fatal.release();
    src_drv.finish_sender(offer.stream_id, &mut src);
}

// ---------------------------------------------------------------------------
// 4. SweepHold propagation to DeviceScheduler & DiskStore, anchored T_x yield
// ---------------------------------------------------------------------------

#[test]
fn sweep_hold_propagates_to_device_scheduler_and_disk_store_and_releases_on_yield_and_finish() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(400 * SEC_NS));
    let src_disk = SimDisk::new(230, (*clock).clone());
    let cfg = test_config(&tables, 4096, 500);

    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg,
        clock.clone(),
        1,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;

    // Populate until the newest sealed checkpoint contains at least one file at `last_level`.
    let mut b_hold = 0u64;
    for phase in 0..12u64 {
        let b = populate_phase(&mut src, &mut oracle, &mut lsn, phase, b"seed");
        let current_last = src.levels().last_level();
        let has_last = src
            .levels()
            .kept_seals()
            .last()
            .is_some_and(|s| s.files.iter().any(|f| f.level == current_last));
        if has_last {
            b_hold = b;
            break;
        }
    }
    assert!(
        b_hold > 0,
        "expected sealed checkpoint with last-level files"
    );

    let sched = Arc::new(Mutex::new(DeviceScheduler::new(4, 64 * 1024)));
    let hub = DiskTransferHub::with_sweep_sink(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
        sched.clone(),
    );
    let partition = 7u64;
    let mut drv = PartitionTransferDriver::from_store(partition, hub.clone(), &src);

    // Open two senders on `b_hold` with low pin budget `D = 1`:
    // `offer` anchors round `T_x = 10 s` (to test yield at anchored `T_x`), and
    // `offer2` verifies explicit `finish_sender` clears an active hold on both targets.
    let offer = drv
        .open_sender(
            &src,
            b_hold,
            SenderConfig {
                transfer_pin_bytes: 1,
                rate_bps: 0,
                ..SenderConfig::default()
            },
            Some(10 * SEC_NS),
        )
        .unwrap();
    let offer2 = drv
        .open_sender(
            &src,
            b_hold,
            SenderConfig {
                transfer_pin_bytes: 1,
                rate_bps: 0,
                ..SenderConfig::default()
            },
            Some(20 * SEC_NS),
        )
        .unwrap();

    // Advance the store several phases so `b_hold` is evicted from `kept_seals` and its
    // replaced runs remain on disk solely via the senders' pins (`pin_only_bytes > 0`).
    for phase in 20..26u64 {
        let _ = populate_phase(&mut src, &mut oracle, &mut lsn, phase, b"later");
    }

    let cond_initial = evaluate_conditions(&TransferFigures {
        remaining_bytes: 10 * GIB,
        transfer_rate_bps: GIB,
        receiver_apply_rate_bps: 100 * MIB,
        ..TransferFigures::default()
    });
    assert!(cond_initial.sweep_hold_eligible);
    assert_eq!(cond_initial.body_time_ns, 10 * SEC_NS);

    // Engage sweep hold at t0; verify BOTH `DiskStore::sweep_hold` and `DeviceScheduler` update.
    let t0 = clock.now();
    let dec = drv
        .evaluate_sweep_hold(
            offer.stream_id,
            &mut src,
            SweepHoldEvalParams {
                now_ns: t0,
                disk_free_bytes: Some(10 * GIB),
                store_reserves_bytes: Some(GIB),
                conditions: &cond_initial,
                admission_bounded: true,
                l0_hard: Some(DEFAULT_L0_HARD),
            },
        )
        .unwrap();
    let expected_hold = match dec {
        SweepHoldDecision::Hold(h) => {
            assert!(h.is_active());
            h
        }
        other => panic!("expected active SweepHold, got {other:?}"),
    };
    assert_eq!(src.sweep_hold(), &expected_hold);
    assert_eq!(hub.sweep_hold_for(partition), expected_hold);
    assert_eq!(hub.stats().active_sweep_holds, 1);

    // Enqueue a last-level sweep piece and a non-sweep tiered merge piece in DeviceScheduler:
    // the non-sweep piece dispatches while the sweep piece stays blocked by the hold!
    let p_sweep = mk_sweep_piece(99, 1, 0, true, Some(b"k00"), Some(b"k99"));
    let p_tiered = mk_sweep_piece(99, 2, 0, false, Some(b"k00"), Some(b"k99"));
    {
        let mut s = sched.lock().unwrap();
        s.enqueue(partition, p_sweep.clone());
        s.enqueue(partition, p_tiered.clone());
        let first = s.pop_next(t0).unwrap();
        assert_eq!(first.1.id, p_tiered.id);
        s.mark_finished(partition, p_tiered.id);
        assert!(s.pop_next(t0).is_none(), "sweep piece must remain held");
    }

    // Even if mid-round `conditions.body_time_ns` inflates to 60 s, the anchored 10 s round
    // `T_x` yields at `t0 + 10 s`, clearing the hold on BOTH `DiskStore` and `DeviceScheduler`!
    let cond_inflated = evaluate_conditions(&TransferFigures {
        remaining_bytes: 60 * GIB,
        transfer_rate_bps: GIB,
        receiver_apply_rate_bps: 100 * MIB,
        ..TransferFigures::default()
    });
    assert_eq!(cond_inflated.body_time_ns, 60 * SEC_NS);

    let y = drv
        .evaluate_sweep_hold(
            offer.stream_id,
            &mut src,
            SweepHoldEvalParams {
                now_ns: t0 + 10 * SEC_NS,
                disk_free_bytes: Some(10 * GIB),
                store_reserves_bytes: Some(GIB),
                conditions: &cond_inflated,
                admission_bounded: true,
                l0_hard: Some(DEFAULT_L0_HARD),
            },
        )
        .unwrap();
    assert_eq!(
        y,
        SweepHoldDecision::YieldPin(PinYieldReason::BodyTimeElapsed)
    );
    assert_eq!(drv.active_sender_count(), 1);
    assert_eq!(src.sweep_hold(), &SweepHold::none());
    assert_eq!(hub.sweep_hold_for(partition), SweepHold::none());
    assert_eq!(hub.stats().active_sweep_holds, 0);

    // Previously blocked sweep piece now dispatches immediately from DeviceScheduler!
    {
        let mut s = sched.lock().unwrap();
        let next = s.pop_next(t0 + 10 * SEC_NS).unwrap();
        assert_eq!(next.1.id, p_sweep.id);
        s.mark_finished(partition, p_sweep.id);
    }

    // Engage hold on `offer2` and verify `finish_sender` releases the hold on both targets.
    let dec2 = drv
        .evaluate_sweep_hold(
            offer2.stream_id,
            &mut src,
            SweepHoldEvalParams {
                now_ns: t0 + 11 * SEC_NS,
                disk_free_bytes: Some(10 * GIB),
                store_reserves_bytes: Some(GIB),
                conditions: &cond_initial,
                admission_bounded: true,
                l0_hard: Some(DEFAULT_L0_HARD),
            },
        )
        .unwrap();
    assert!(matches!(dec2, SweepHoldDecision::Hold(ref h) if h.is_active()));
    let p_sweep2 = mk_sweep_piece(100, 1, 0, true, Some(b"k00"), Some(b"k99"));
    {
        let mut s = sched.lock().unwrap();
        s.enqueue(partition, p_sweep2.clone());
        assert!(s.pop_next(t0 + 11 * SEC_NS).is_none());
    }
    assert!(drv.finish_sender(offer2.stream_id, &mut src));
    assert_eq!(drv.active_sender_count(), 0);
    assert_eq!(src.transfer_pins().active_leases(), 0);
    assert_eq!(src.sweep_hold(), &SweepHold::none());
    assert_eq!(hub.sweep_hold_for(partition), SweepHold::none());
    {
        let mut s = sched.lock().unwrap();
        let next = s.pop_next(t0 + 11 * SEC_NS).unwrap();
        assert_eq!(next.1.id, p_sweep2.id);
        s.mark_finished(partition, p_sweep2.id);
    }
}

// ---------------------------------------------------------------------------
// 5. TransferMode::Now pacing, refusal mapping, resets, WhenAble & RoundTracker
// ---------------------------------------------------------------------------

#[test]
fn transfer_mode_now_pacing_refusal_resets_and_when_able_round_tracking() {
    let hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let mut drv = PartitionTransferDriver::new(3, hub);

    // Figures that fail condition 1 (log room) and condition 4 (c >= r) so WhenAble waits
    // while `Now` produces a PacingPlan.
    let tight_figs = TransferFigures {
        remaining_bytes: 20 * GIB,
        tiered_bytes: 2 * GIB,
        last_level_bytes: 18 * GIB,
        transfer_rate_bps: GIB,
        log_rate_bps: 400 * MIB,
        file_write_rate_bps: GIB,
        log_room_bytes: 4 * GIB,
        log_room_batches: 500_000,
        receiver_apply_rate_bps: 600 * MIB,
        pin_budget_bytes: 10 * GIB,
        pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
        move_wait_ns: 3 * WAIT_REPORT_INTERVAL_NS,
        ..TransferFigures::default()
    };

    // (a) WhenAble move: silent before 1 min, report at 1 min, TimedOut at move_wait.
    assert!(matches!(
        drv.evaluate_transfer_mode(TransferMode::WhenAble, true, 0, &tight_figs),
        ModeDecision::Wait(None)
    ));
    let w1 = drv.evaluate_transfer_mode(
        TransferMode::WhenAble,
        true,
        WAIT_REPORT_INTERVAL_NS,
        &tight_figs,
    );
    assert!(matches!(w1, ModeDecision::Wait(Some(ref r)) if r.is_move));
    let w_to = drv.evaluate_transfer_mode(
        TransferMode::WhenAble,
        true,
        3 * WAIT_REPORT_INTERVAL_NS,
        &tight_figs,
    );
    assert!(matches!(w_to, ModeDecision::TimedOut(ref r) if r.is_move));
    assert!(drv.wait_tracker().is_none());

    // (b) Catch-up (is_move = false) directly after a timed-out move (WITHOUT manual
    // `clear_wait_tracker()`) gets a fresh catch-up tracker that never paces or times out.
    let cu = drv.evaluate_transfer_mode(
        TransferMode::Now,
        false,
        4 * WAIT_REPORT_INTERVAL_NS,
        &tight_figs,
    );
    assert!(matches!(cu, ModeDecision::Wait(None)));
    let cu_late = drv.evaluate_transfer_mode(
        TransferMode::Now,
        false,
        4 * WAIT_REPORT_INTERVAL_NS + 10 * DEFAULT_MOVE_WAIT_NS,
        &tight_figs,
    );
    assert!(matches!(cu_late, ModeDecision::Wait(Some(ref r)) if !r.is_move));

    // Switching from a waiting catch-up back to a `WhenAble` move (WITHOUT manual
    // `clear_wait_tracker()`) replaces the tracker with a move tracker honoring `move_wait`.
    let move_t0 = 20 * DEFAULT_MOVE_WAIT_NS;
    assert!(matches!(
        drv.evaluate_transfer_mode(TransferMode::WhenAble, true, move_t0, &tight_figs),
        ModeDecision::Wait(None)
    ));
    assert!(matches!(
        drv.evaluate_transfer_mode(
            TransferMode::WhenAble,
            true,
            move_t0 + 3 * WAIT_REPORT_INTERVAL_NS,
            &tight_figs,
        ),
        ModeDecision::TimedOut(ref r) if r.is_move
    ));

    // (c) TransferMode::Now move clears any waiting tracker and produces a PacingPlan.
    assert!(matches!(
        drv.evaluate_transfer_mode(TransferMode::WhenAble, true, move_t0 + SEC_NS, &tight_figs),
        ModeDecision::Wait(None)
    ));
    assert!(drv.wait_tracker().is_some());
    let plan = match drv.evaluate_transfer_mode(TransferMode::Now, true, 0, &tight_figs) {
        ModeDecision::PaceNow { plan, .. } => plan,
        other => panic!("expected PaceNow, got {other:?}"),
    };
    assert!(drv.wait_tracker().is_none());
    drv.start_now_pacing(plan, 7, 100 * SEC_NS, DEFAULT_TRANSFER_PIN_MAX_NS, 4096);
    assert!(drv.is_pacing_now());
    assert_eq!(
        drv.admit_command(100 * SEC_NS, 4096),
        NowAdmission::Admitted
    );
    let refused = drv.admit_command(100 * SEC_NS, 4096);
    assert!(matches!(
        refused,
        NowAdmission::TransferPaced {
            refused_total: 1,
            paced_rate_bps,
            stated_end_ns,
        } if paced_rate_bps == plan.paced_rate_bps
            && stated_end_ns == 100 * SEC_NS + plan.total_duration_ns
    ));
    let wire_refusal = refused.into_refusal().expect("refusal expected");
    assert_eq!(wire_refusal.code, RefusalCode::Overloaded);
    assert_eq!(wire_refusal.detail, TRANSFER_PACED_DETAIL);
    assert_eq!(drv.refused_transfer_paced(), 1);

    // View change immediately terminates pacing with `ViewChanged` (`given_up == true`).
    assert!(drv.on_view_change(101 * SEC_NS, 7).is_none());
    let vc = drv
        .on_view_change(102 * SEC_NS, 8)
        .expect("view change must stop pacing");
    assert_eq!(vc.reason, PacingEndReason::ViewChanged);
    assert!(vc.given_up);
    assert!(!drv.is_pacing_now());
    assert!(drv.admit_command(102 * SEC_NS, 1_000_000).is_admitted());

    // (d) Remote grant respects stated_end_ns, store restart, and normal completion.
    let small_plan = PacingPlan {
        paced_rate_bps: 1024,
        body_and_install_ns: 20 * SEC_NS,
        tail_ns: 0,
        total_duration_ns: 20 * SEC_NS,
        pace_tail: false,
        known_u_bps: None,
    };
    drv.start_now_pacing_from_remote(RemotePacingGrant {
        plan: small_plan,
        view: 8,
        start_ns: 200 * SEC_NS,
        stated_end_ns: 205 * SEC_NS,
        pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
        burst_bytes: 1024,
    });
    assert!(drv.check_pacing_time(204 * SEC_NS).is_none());
    let expired = drv
        .check_pacing_time(205 * SEC_NS)
        .expect("remote stated_end_ns must expire pacer");
    assert_eq!(expired.reason, PacingEndReason::StatedTimeElapsed);
    assert!(expired.given_up);

    drv.start_now_pacing(
        small_plan,
        8,
        300 * SEC_NS,
        DEFAULT_TRANSFER_PIN_MAX_NS,
        1024,
    );
    let restarted = drv.on_store_restart(301 * SEC_NS).unwrap();
    assert_eq!(restarted.reason, PacingEndReason::StoreRestarted);
    assert!(restarted.given_up);

    drv.start_now_pacing(
        small_plan,
        8,
        400 * SEC_NS,
        DEFAULT_TRANSFER_PIN_MAX_NS,
        1024,
    );
    let completed = drv.finish_pacing(402 * SEC_NS).unwrap();
    assert_eq!(completed.reason, PacingEndReason::Completed);
    assert!(!completed.given_up);
    assert_eq!(drv.last_pacing_outcome(), Some(completed));

    // (e) RoundTracker shrinks -> exempt, stalls 2x -> cannot_converge, 3x -> Spaced.
    assert_eq!(
        drv.record_lost_round(1000, 500),
        RoundDecision::ImmediateExempt
    );
    assert!(!drv.round_tracker().cannot_converge());
    assert_eq!(
        drv.record_lost_round(1000, 500),
        RoundDecision::ImmediateExempt
    );
    assert_eq!(
        drv.record_lost_round(1000, 500),
        RoundDecision::ImmediateExempt
    );
    assert!(drv.round_tracker().cannot_converge());
    assert!(matches!(
        drv.record_lost_round(1000, 500),
        RoundDecision::Spaced {
            non_shrinking_streak: 3,
            held_check_failed: false,
        }
    ));
}

// ---------------------------------------------------------------------------
// 6. CL5 comparator parity, divergence & uncompared via 49-byte StorePosition
// ---------------------------------------------------------------------------

#[test]
fn cl5_comparator_parity_divergence_and_uncompared_via_cluster_store_position() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(500 * SEC_NS));
    let disk = SimDisk::new(240, (*clock).clone());
    let cfg = test_config(&tables, 24 * 1024, 500);

    let mut store =
        DiskStore::open(disk.dir("part"), disk.dir("dev"), &tables, cfg, clock, 1).unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut store, &mut oracle, &mut lsn, 0, b"cl5-1");
    let b2 = populate_phase(&mut store, &mut oracle, &mut lsn, 1, b"cl5-2");

    let hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let mut drv = PartitionTransferDriver::from_store(0, hub, &store);

    // 49-byte wire round-trip of live StorePosition from DiskStore matches locally.
    let pos = cluster_store_position(&store, false);
    assert_eq!(pos.sealed_boundary, b2);
    let wire = encode_store_position(&pos).unwrap();
    assert_eq!(wire.len(), StorePosition::WIRE_BYTES);
    let decoded = decode_store_position(&wire).unwrap();
    assert_eq!(decoded, pos);
    let rep = store_position_to_report(&decoded).unwrap();
    assert_eq!(report_to_store_position(&rep).unwrap(), pos);

    assert_eq!(
        drv.on_peer_store_position(1, &decoded).unwrap(),
        Cl5Outcome::Match { boundary: b2 }
    );
    assert_eq!(
        drv.on_peer_store_position(2, &StorePosition::NONE).unwrap(),
        Cl5Outcome::NoTables
    );
    assert_eq!(
        drv.on_peer_store_position(
            2,
            &StorePosition {
                flags: StorePosition::FLAG_HAS_TABLES,
                ..StorePosition::NONE
            }
        )
        .unwrap(),
        Cl5Outcome::NothingSealedYet
    );

    // Ahead-of-local peer report buffers cleanly and resolves once `on_local_seal` runs.
    let ahead_hash = [0x5A; SEAL_HASH_LEN];
    let ahead_pos = StorePosition {
        applied: pos.applied + 10,
        runs_owed: 0,
        sealed_boundary: b2 + 1,
        sealed_position: pos.sealed_position + 10,
        seal_hash: ahead_hash,
        flags: StorePosition::FLAG_HAS_TABLES,
    };
    assert_eq!(
        drv.on_peer_store_position(1, &ahead_pos).unwrap(),
        Cl5Outcome::PendingLocalSeal { boundary: b2 + 1 }
    );
    let resolved = drv.on_local_seal(b2 + 1, ahead_hash);
    assert_eq!(resolved, vec![(1, Cl5Outcome::Match { boundary: b2 + 1 })]);
    assert!(!drv.cl5_status().has_divergence());

    // Divergent peer hash triggers Mismatch and deduplicates repeated reports.
    let mut bad_hash = pos.seal_hash;
    bad_hash[0] ^= 0xFF;
    let bad_pos = StorePosition {
        seal_hash: bad_hash,
        ..pos
    };
    for _ in 0..3 {
        assert!(matches!(
            drv.on_peer_store_position(2, &bad_pos).unwrap(),
            Cl5Outcome::Mismatch(d) if d.peer == 2 && d.boundary == b2
        ));
    }
    let st = drv.cl5_status();
    assert!(st.has_divergence());
    assert_eq!(st.mismatch_reports, 3);
    assert_eq!(st.divergences.len(), 1);

    // Evict b1 past the 64-seal ring -> b1 becomes Uncompared (never Mismatch!).
    for extra in 2..=(CL5_SEAL_RING_CAP as u64 + 4) {
        let _ = drv.on_local_seal(b2 + extra, [extra as u8; SEAL_HASH_LEN]);
    }
    let old_pos = StorePosition {
        sealed_boundary: b1,
        sealed_position: 10,
        seal_hash: [0x99; SEAL_HASH_LEN],
        flags: StorePosition::FLAG_HAS_TABLES,
        ..pos
    };
    assert_eq!(
        drv.on_peer_store_position(3, &old_pos).unwrap(),
        Cl5Outcome::Uncompared {
            peer: 3,
            boundary: b1,
        }
    );
    let st2 = drv.cl5_status();
    assert_eq!(st2.mismatch_reports, 3);
    assert_eq!(st2.uncompared_reports, 1);
    assert_eq!(st2.uncompared_by_peer.get(&3), Some(&1));

    // Reserved flag bits rejected cleanly.
    let reserved = StorePosition {
        flags: StorePosition::FLAG_HAS_TABLES | 0x04,
        ..pos
    };
    assert!(drv.on_peer_store_position(4, &reserved).is_err());
    assert_eq!(StorePositionReport::WIRE_BYTES, StorePosition::WIRE_BYTES);
}

// ---------------------------------------------------------------------------
// 7. cancel_receive preserves concurrent scrub `.tmp` & refreshes incoming pins
// ---------------------------------------------------------------------------

#[test]
fn cancel_receive_preserves_concurrent_scrub_tmp_and_refreshes_incoming_pins() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(600 * SEC_NS));
    let src_disk = SimDisk::new(250, (*clock).clone());
    let dst_disk = SimDisk::new(251, (*clock).clone());
    let cfg = test_config(&tables, 24 * 1024, 500);

    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"cancel-b1");

    let src_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let dst_ledger = Arc::new(DiskRoomLedger::new(GIB, 0));
    let dst_hub = DiskTransferHub::with_ledger(DeviceTransferConfig::default(), dst_ledger.clone());

    let mut dst = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg,
        clock.clone(),
        2,
    )
    .unwrap();

    let mut src_drv = PartitionTransferDriver::new(2, src_hub);
    let mut dst_drv = PartitionTransferDriver::new(2, dst_hub.clone());
    let offer = src_drv
        .open_sender(
            &src,
            b1,
            SenderConfig {
                rate_bps: 0,
                ..SenderConfig::default()
            },
            None,
        )
        .unwrap();

    dst_drv
        .begin_receive(&dst, offer.total, dst_hub.default_receiver_config_for(&dst))
        .unwrap();
    let ServeOutcome::Chunk(frame, permit) = src_drv
        .serve_chunk(offer.stream_id, 0, 4 * 1024, clock.now())
        .unwrap()
    else {
        panic!("expected initial chunk");
    };
    dst_drv.accept_frame(&frame, clock.now()).unwrap();
    permit.release();
    assert!(dst_ledger.available() < GIB);

    // Plant both a transfer-owned promote temporary (`<run>.xfer.tmp`) and a simulated
    // concurrent scrub temporary (`<run>.tmp`) in the destination live directory.
    let run_name = src_drv.sender(offer.stream_id).unwrap().seal().files[0]
        .id
        .file_name();
    let xfer_tmp = format!("{run_name}{PROMOTE_TEMP_SUFFIX}");
    let scrub_tmp = format!("{run_name}.tmp");
    {
        let mut f = dst.dir().create(&xfer_tmp).unwrap();
        f.write_at(0, b"partial-transfer-promote").unwrap();
        f.sync().unwrap();
    }
    {
        let mut f = dst.dir().create(&scrub_tmp).unwrap();
        f.write_at(0, b"active-scrub-repair").unwrap();
        f.sync().unwrap();
    }

    assert!(dst_drv.cancel_receive(&mut dst).unwrap());
    assert!(!dst_drv.is_receiving());
    assert!(!dst_drv.cancel_receive(&mut dst).unwrap());
    assert_eq!(dst_ledger.available(), GIB);
    assert_eq!(dst.transfer_pins().active_leases(), 0);

    // Staged `incoming/` and `<run>.xfer.tmp` are gone; concurrent scrub `<run>.tmp` is intact!
    let inc = dst.dir().open_subdir(INCOMING_SUBDIR).unwrap().unwrap();
    assert!(inc.list().unwrap().is_empty());
    assert!(!dst.dir().exists(&xfer_tmp).unwrap());
    assert!(dst.dir().exists(&scrub_tmp).unwrap());
    let f = dst.dir().open(&scrub_tmp).unwrap();
    assert_eq!(f.len().unwrap(), b"active-scrub-repair".len() as u64);

    src_drv.finish_sender(offer.stream_id, &mut src);
}

// ---------------------------------------------------------------------------
// 8. max_window == 1 receive meter recovery on StorageFull & dropped pulls
// ---------------------------------------------------------------------------

#[test]
fn receive_window_no_leak_on_storage_full_and_dropped_pull() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(700 * SEC_NS));
    let src_disk = SimDisk::new(260, (*clock).clone());
    let dst_disk = SimDisk::new(261, (*clock).clone());
    let cfg = test_config(&tables, 24 * 1024, 500);

    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"win-b1");

    let src_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let dst_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );

    let fault_state = FaultState::new();
    let fault_dir = CountingFaultDir::wrap(dst_disk.dir("part"), fault_state.clone());
    let mut dst = DiskStore::open(
        fault_dir,
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        2,
    )
    .unwrap();

    let mut src_drv = PartitionTransferDriver::new(4, src_hub);
    let mut dst_drv = PartitionTransferDriver::new(4, dst_hub.clone());
    let offer = src_drv
        .open_sender(
            &src,
            b1,
            SenderConfig {
                rate_bps: 0,
                ..SenderConfig::default()
            },
            None,
        )
        .unwrap();

    // Configure receiver with `max_window: 1` and unpaced rate so any leaked slot blocks permanently.
    let recv_cfg = ReceiverConfig {
        max_window: 1,
        rate_bps: 0,
        ..dst_hub.default_receiver_config_for(&dst)
    };
    dst_drv.begin_receive(&dst, offer.total, recv_cfg).unwrap();

    // Dropped pull: acquire fills the sole slot, `release_receive_window` restores it cleanly.
    assert_eq!(
        dst_drv
            .try_acquire_receive_window(clock.now(), 8 * 1024)
            .unwrap(),
        MeterGrant::Granted
    );
    assert_eq!(
        dst_drv
            .try_acquire_receive_window(clock.now(), 8 * 1024)
            .unwrap(),
        MeterGrant::WindowFull
    );
    dst_drv.release_receive_window(clock.now());
    assert_eq!(dst_drv.receiver().unwrap().meter().in_flight(), 0);

    // Acquire sole window slot, then hit retryable `StorageFull` in `accept_frame`:
    // window slot must be released so the retry can immediately re-acquire and finish!
    assert_eq!(
        dst_drv
            .try_acquire_receive_window(clock.now(), 8 * 1024)
            .unwrap(),
        MeterGrant::Granted
    );
    let ServeOutcome::Chunk(frame0, permit0) = src_drv
        .serve_chunk(offer.stream_id, 0, 8 * 1024, clock.now())
        .unwrap()
    else {
        panic!("expected chunk 0");
    };
    {
        let mut st = fault_state.lock().unwrap();
        st.mode = FaultMode::FailWrite(io::ErrorKind::StorageFull);
        st.only_file = None;
        st.armed_after_writes = st.write_calls.load(Ordering::SeqCst);
    }
    let err = dst_drv.accept_frame(&frame0, clock.now()).unwrap_err();
    assert!(err.is_retryable());
    assert_eq!(dst_drv.receiver().unwrap().meter().in_flight(), 0);

    // Re-acquiring the single window slot succeeds immediately and the transfer installs cleanly.
    assert_eq!(
        dst_drv
            .try_acquire_receive_window(clock.now(), frame0.chunk.data.len() as u64)
            .unwrap(),
        MeterGrant::Granted
    );
    dst_drv.accept_frame(&frame0, clock.now()).unwrap();
    permit0.release();
    assert_eq!(dst_drv.receiver().unwrap().meter().in_flight(), 0);

    drive_transfer_to_ready(
        &mut src_drv,
        offer.stream_id,
        &mut dst_drv,
        16 * 1024,
        &clock,
    );
    dst_drv
        .install_received(&mut dst, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    src_drv.finish_sender(offer.stream_id, &mut src);

    drop(dst);
    let reopened = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg,
        clock,
        3,
    )
    .unwrap();
    assert_store_matches_oracle(&reopened, &oracle);
}

// ---------------------------------------------------------------------------
// 9. Auto-removed sender reconciles DiskStore::sweep_hold on EOF & PinExpired
// ---------------------------------------------------------------------------

#[test]
fn auto_removed_sender_reconciles_store_sweep_hold_on_eof_and_pin_expiry() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(800 * SEC_NS));
    let src_disk = SimDisk::new(270, (*clock).clone());
    let cfg = test_config(&tables, 4096, 500);

    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg,
        clock.clone(),
        1,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;

    let mut b_hold = 0u64;
    for phase in 0..12u64 {
        let b = populate_phase(&mut src, &mut oracle, &mut lsn, phase, b"seed");
        let current_last = src.levels().last_level();
        let has_last = src
            .levels()
            .kept_seals()
            .last()
            .is_some_and(|s| s.files.iter().any(|f| f.level == current_last));
        if has_last {
            b_hold = b;
            break;
        }
    }
    assert!(b_hold > 0);

    let sched = Arc::new(Mutex::new(DeviceScheduler::new(4, 64 * 1024)));
    let hub = DiskTransferHub::with_sweep_sink(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
        sched,
    );
    let partition = 9u64;
    let mut drv = PartitionTransferDriver::from_store(partition, hub.clone(), &src);

    let offer_eof = drv
        .open_sender(
            &src,
            b_hold,
            SenderConfig {
                transfer_pin_bytes: 1,
                rate_bps: 0,
                ..SenderConfig::default()
            },
            Some(30 * SEC_NS),
        )
        .unwrap();
    let offer_exp = drv
        .open_sender(
            &src,
            b_hold,
            SenderConfig {
                transfer_pin_bytes: 1,
                transfer_hold_ns: 5 * SEC_NS,
                rate_bps: 0,
                ..SenderConfig::default()
            },
            Some(30 * SEC_NS),
        )
        .unwrap();

    for phase in 20..26u64 {
        let _ = populate_phase(&mut src, &mut oracle, &mut lsn, phase, b"later");
    }

    let cond = evaluate_conditions(&TransferFigures {
        remaining_bytes: 30 * GIB,
        transfer_rate_bps: GIB,
        receiver_apply_rate_bps: 100 * MIB,
        ..TransferFigures::default()
    });
    assert!(cond.sweep_hold_eligible);
    let t0 = clock.now();

    // (a) Engage hold on `offer_eof`, then auto-remove via `EndOfStream` in `serve_chunk`:
    // `hub` clears immediately, `needs_store_sweep_hold_sync` flips true, and `finish_sender`
    // reconciles `src.sweep_hold()` back to `SweepHold::none()`.
    assert!(matches!(
        drv.evaluate_sweep_hold(
            offer_eof.stream_id,
            &mut src,
            SweepHoldEvalParams {
                now_ns: t0,
                disk_free_bytes: Some(10 * GIB),
                store_reserves_bytes: Some(GIB),
                conditions: &cond,
                admission_bounded: true,
                l0_hard: Some(DEFAULT_L0_HARD),
            },
        )
        .unwrap(),
        SweepHoldDecision::Hold(ref h) if h.is_active()
    ));
    assert!(src.sweep_hold().is_active());
    assert!(!drv.needs_store_sweep_hold_sync());

    assert!(matches!(
        drv.serve_chunk(offer_eof.stream_id, offer_eof.total, 4096, t0)
            .unwrap(),
        ServeOutcome::EndOfStream
    ));
    assert_eq!(hub.sweep_hold_for(partition), SweepHold::none());
    assert!(drv.needs_store_sweep_hold_sync());
    assert!(!drv.finish_sender(offer_eof.stream_id, &mut src));
    assert_eq!(src.sweep_hold(), &SweepHold::none());
    assert!(!drv.needs_store_sweep_hold_sync());

    // (b) Engage hold on `offer_exp`, then auto-remove via `PinExpired` in `serve_chunk`:
    // `expire_stale_pins` reconciles `src.sweep_hold()` even when `expired` is empty.
    assert!(matches!(
        drv.evaluate_sweep_hold(
            offer_exp.stream_id,
            &mut src,
            SweepHoldEvalParams {
                now_ns: t0,
                disk_free_bytes: Some(10 * GIB),
                store_reserves_bytes: Some(GIB),
                conditions: &cond,
                admission_bounded: true,
                l0_hard: Some(DEFAULT_L0_HARD),
            },
        )
        .unwrap(),
        SweepHoldDecision::Hold(ref h) if h.is_active()
    ));
    assert!(src.sweep_hold().is_active());

    let expired_err = drv
        .serve_chunk(offer_exp.stream_id, 0, 4096, t0 + 6 * SEC_NS)
        .unwrap_err();
    assert!(matches!(
        expired_err,
        TransferDriverError::Sender(SenderError::PinExpired)
    ));
    assert_eq!(hub.sweep_hold_for(partition), SweepHold::none());
    assert!(drv.needs_store_sweep_hold_sync());

    let evicted = drv.expire_stale_pins(&mut src, t0 + 6 * SEC_NS);
    assert!(evicted.is_empty());
    assert_eq!(src.sweep_hold(), &SweepHold::none());
    assert!(!drv.needs_store_sweep_hold_sync());
    assert_eq!(src.transfer_pins().active_leases(), 0);
}

// ---------------------------------------------------------------------------
// 10. Corrupt held live file disables RoundTracker exemption & recovers
// ---------------------------------------------------------------------------

#[test]
fn corrupt_held_live_file_disables_round_exemption_and_recovers_on_refetch() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(900 * SEC_NS));
    let src_disk = SimDisk::new(280, (*clock).clone());
    let dst_disk = SimDisk::new(281, (*clock).clone());
    let cfg = test_config(&tables, 24 * 1024, 500);

    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"held-b1");

    let src_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );
    let dst_hub = DiskTransferHub::with_ledger(
        DeviceTransferConfig::default(),
        Arc::new(DiskRoomLedger::new(GIB, 0)),
    );

    let mut dst = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        2,
    )
    .unwrap();

    // First transfer installs `b1` onto `dst` so every listed run sits live in `dst.dir()`.
    let mut src_drv = PartitionTransferDriver::new(6, src_hub);
    let mut dst_drv = PartitionTransferDriver::new(6, dst_hub.clone());
    let offer1 = src_drv
        .open_sender(
            &src,
            b1,
            SenderConfig {
                rate_bps: 0,
                ..SenderConfig::default()
            },
            None,
        )
        .unwrap();
    dst_drv
        .begin_receive(
            &dst,
            offer1.total,
            dst_hub.default_receiver_config_for(&dst),
        )
        .unwrap();
    drive_transfer_to_ready(
        &mut src_drv,
        offer1.stream_id,
        &mut dst_drv,
        16 * 1024,
        &clock,
    );
    dst_drv
        .install_received(&mut dst, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    src_drv.finish_sender(offer1.stream_id, &mut src);

    // Second transfer of `b1` reuses those live files as `held_files` and reaches ready state.
    let offer2 = src_drv
        .open_sender(
            &src,
            b1,
            SenderConfig {
                rate_bps: 0,
                ..SenderConfig::default()
            },
            None,
        )
        .unwrap();
    dst_drv
        .begin_receive(
            &dst,
            offer2.total,
            dst_hub.default_receiver_config_for(&dst),
        )
        .unwrap();
    drive_transfer_to_ready(
        &mut src_drv,
        offer2.stream_id,
        &mut dst_drv,
        16 * 1024,
        &clock,
    );
    assert!(dst_drv.is_ready_to_install());
    assert!(!dst_drv.round_tracker().held_check_failed());
    let held_id = *dst_drv
        .receiver_progress()
        .unwrap()
        .held_files
        .iter()
        .next()
        .expect("destination must hold at least one live run");

    // Corrupt 1 byte in that held live run right before `install_received`.
    let held_name = held_id.file_name();
    {
        let mut f = dst.dir().open(&held_name).unwrap();
        let mut b = [0u8; 1];
        assert_eq!(f.read_at(0, &mut b).unwrap(), 1);
        b[0] ^= 0xFF;
        f.write_at(0, &b).unwrap();
        f.sync().unwrap();
    }

    let err = dst_drv
        .install_received(&mut dst, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap_err();
    assert!(matches!(
        err,
        TransferDriverError::Receiver(ReceiverError::FileVerificationFailed {
            file,
            was_held: true,
            ..
        }) if file == held_id
    ));
    assert!(dst_drv.round_tracker().held_check_failed());
    assert_eq!(
        dst_drv.record_lost_round(500, 1000),
        RoundDecision::Spaced {
            non_shrinking_streak: 0,
            held_check_failed: true,
        }
    );

    // Receiver rewound to re-fetch only the damaged file; pulling it heals and installs cleanly.
    assert!(dst_drv.is_receiving());
    drive_transfer_to_ready(
        &mut src_drv,
        offer2.stream_id,
        &mut dst_drv,
        16 * 1024,
        &clock,
    );
    dst_drv
        .install_received(&mut dst, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    src_drv.finish_sender(offer2.stream_id, &mut src);

    drop(dst);
    let reopened = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg,
        clock,
        3,
    )
    .unwrap();
    assert_store_matches_oracle(&reopened, &oracle);
}

#[test]
fn install_received_on_open_non_empty_store_with_reader_view_reloads_store_and_preserves_view() {
    use zero_rs_runtime::PartitionTransferHandle;
    use zr_state::format::FileId;

    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(800 * SEC_NS));
    let src_disk = SimDisk::new(3381, (*clock).clone());
    let dst_disk = SimDisk::new(3382, (*clock).clone());
    let cfg = test_config(&tables, 24 * 1024, 500);

    // 1. Populate source store across 3 checkpoints so its live runs differ completely
    //    from the destination's pre-existing runs.
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut src_lsn = 1u64;
    let _ = populate_phase(&mut src, &mut oracle, &mut src_lsn, 10, b"src-b1");
    let _ = populate_phase(&mut src, &mut oracle, &mut src_lsn, 20, b"src-b2");
    let src_b3 = populate_phase(&mut src, &mut oracle, &mut src_lsn, 30, b"src-b3");

    // 2. Populate an already-open non-empty destination store with distinct keys,
    //    plus an unsealed active memtable write, and hold an open reader view pinned
    //    on its pre-install runs!
    let mut dst = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1,
    )
    .unwrap();
    let mut dst_oracle_old = MemStore::new(&tables);
    let mut dst_lsn = 1u64;
    let _ = populate_phase(
        &mut dst,
        &mut dst_oracle_old,
        &mut dst_lsn,
        91,
        b"dst-old-1",
    );
    if let Some(w) = dst.record(Lsn(dst_lsn)) {
        w.put(TableId(1), b"dst-old-only", b"before-install");
    }
    if let Some(w) = dst_oracle_old.record(Lsn(dst_lsn)) {
        w.put(TableId(1), b"dst-old-only", b"before-install");
    }
    dst_lsn += 1;
    let _ = dst.freeze_boundary(true, b"dst-old-2".to_vec());
    drain_store(&mut dst);
    let _ = dst.publish();
    let _ = dst_oracle_old.publish();

    let old_view = dst.disk_version();
    let old_pinned: std::collections::BTreeSet<FileId> = old_view
        .file_sizes()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert!(!old_pinned.is_empty());
    dst.set_reader_pins(old_pinned.clone());

    // Also add an unsealed active-memtable mutation that must be wiped by installing
    // the received checkpoint.
    if let Some(w) = dst.record(Lsn(dst_lsn)) {
        w.put(TableId(1), b"dst-unsealed-active", b"stale-active");
    }
    let _ = dst.publish();

    // 3. Stream `src_b3` into `dst` via `PartitionTransferHandle` and install with
    //    `InstallCleanup::PruneSuperseded` WITHOUT dropping or reopening `dst`!
    let src_ledger = Arc::new(DiskRoomLedger::new(64 * MIB, 0));
    let dst_ledger = Arc::new(DiskRoomLedger::new(64 * MIB, 0));
    let src_hub = DiskTransferHub::new(DeviceTransferConfig::default(), src_ledger);
    let dst_hub = DiskTransferHub::new(DeviceTransferConfig::default(), dst_ledger);
    let src_handle = PartitionTransferHandle::new(0, src_hub);
    let dst_handle = PartitionTransferHandle::new(0, dst_hub);

    let offer = src_handle
        .open_sender(&src, src_b3, SenderConfig::default(), None)
        .unwrap();
    let progress = dst_handle
        .begin_receive(
            &dst,
            offer.total,
            ReceiverConfig {
                expected_seal_hash: Some(offer.seal_hash),
                ..ReceiverConfig::default()
            },
        )
        .unwrap();
    let mut next_offset = progress.next_offset;
    loop {
        match src_handle
            .serve_chunk(offer.stream_id, next_offset, 16 * 1024, clock.now())
            .unwrap()
        {
            ServeOutcome::Chunk(frame, permit) => {
                let got = dst_handle.accept_frame(&frame, clock.now()).unwrap();
                permit.release();
                match got {
                    ChunkOutcome::NeedOffset {
                        next_offset: next, ..
                    } => next_offset = next,
                    ChunkOutcome::ReadyToInstall => break,
                }
            }
            ServeOutcome::MeterBusy(MeterGrant::WaitRate(wait_ns)) => {
                clock.advance(wait_ns.max(1));
            }
            other => panic!("unexpected serve outcome {other:?}"),
        }
    }

    let installed = dst_handle
        .install_received(&mut dst, &*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    src_handle.finish_sender(offer.stream_id, &mut src);

    assert_eq!(installed.boundary, src_b3);
    assert_eq!(installed.position, src.position().0);
    assert_eq!(installed.seal_hash, offer.seal_hash);

    // 4. Verify immediately on the SAME open `dst` store (no reopen!):
    //    - `PartitionTransferHandle::local_store_position` and `log_truncation_floor`
    //      reflect the newly installed checkpoint, NOT the pre-install state!
    let reported = store_position_to_report(&dst_handle.local_store_position()).unwrap();
    assert_eq!(reported.sealed_boundary, installed.boundary);
    assert_eq!(reported.sealed_position, installed.position);
    assert_eq!(reported.seal_hash, installed.seal_hash);
    assert_eq!(reported.applied, installed.position);
    assert_eq!(dst_handle.log_truncation_floor(), installed.position);

    //    - Live reads on `dst` match `oracle` (and pre-install keys are gone).
    assert_store_matches_oracle(&dst, &oracle);
    let mut val_buf = Vec::new();
    assert!(
        !dst.disk_version()
            .get(TableId(1), b"dst-old-only", &mut val_buf)
            .unwrap()
    );
    assert!(
        !dst.disk_version()
            .get(TableId(1), b"dst-unsealed-active", &mut val_buf)
            .unwrap()
    );

    //    - The pre-install `old_view` keeps working cleanly because `PruneSuperseded`
    //      respected `dst`'s reader pins!
    val_buf.clear();
    assert!(
        old_view
            .get(TableId(1), b"dst-old-only", &mut val_buf)
            .unwrap()
    );
    assert_eq!(val_buf.as_slice(), b"before-install");
    assert_eq!(
        dump_table(&*old_view, TableId(1)),
        dump_table(&*dst_oracle_old.version(), TableId(1))
    );

    // 5. Write new records and seal new checkpoints through the SAME open `dst` store
    //    (first while `old_view` is still open, then after closing `old_view`), and
    //    verify no installed run is ever mistakenly unlinked and old pinned runs are
    //    reclaimed once `old_view` closes!
    let mut post_lsn = src_lsn;
    let _post_b1 = populate_phase(&mut dst, &mut oracle, &mut post_lsn, 40, b"post-install-1");
    val_buf.clear();
    assert!(
        old_view
            .get(TableId(1), b"dst-old-only", &mut val_buf)
            .unwrap()
    );
    assert_eq!(val_buf.as_slice(), b"before-install");

    // Close the reader view and seal two more checkpoints so older checkpoints evict cleanly.
    drop(old_view);
    dst.set_reader_pins(std::collections::BTreeSet::new());
    let _post_b2 = populate_phase(&mut dst, &mut oracle, &mut post_lsn, 50, b"post-install-2");
    let _post_b3 = populate_phase(&mut dst, &mut oracle, &mut post_lsn, 60, b"post-install-3");
    assert_store_matches_oracle(&dst, &oracle);

    for old_id in &old_pinned {
        assert!(
            !dst.dir().exists(&old_id.file_name()).unwrap(),
            "unpinned pre-install run {old_id} must be reclaimed after reader view closes"
        );
    }

    // 6. Drop and reopen `dst`: recovery succeeds at the post-install position with
    //    every run present and exact parity against `oracle`.
    let final_pos = dst.position();
    drop(dst);
    let reopened = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg,
        clock,
        99,
    )
    .unwrap();
    assert_eq!(reopened.recovered_position(), final_pos);
    assert_eq!(reopened.recovered_small(), b"post-install-3");
    assert_store_matches_oracle(&reopened, &oracle);
}
