//! Deterministic integration tests for resumable disk state-store checkpoint
//! transfers, sweep-order layout, sweep holds at `D`, `incoming/` staging and
//! atomic install on seal save, fault-injected fail-stop vs `StorageFull`,
//! disk-room reservations without a 16 GiB cap, rate derivation and `WhenAble`/
//! `Now` pacing with all five termination causes, and 64-seal peer history
//! comparison.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zero_rs_state::MemStore;
use zero_rs_state::checkpoint::{self, DEFAULT_L0_HARD, seal_file_name};
use zero_rs_state::disk::{DiskStore, DiskStoreConfig, settings_for_tables};
use zero_rs_state::erase::KeyRange as EraseKeyRange;
use zero_rs_state::footer::Counts;
use zero_rs_state::format::{FileId, Parity, Settings};
use zero_rs_state::levels::{PieceKind, PlannedPiece};
use zero_rs_state::listing::{
    DeviceRecord, Intent, KnownFile, Piece, RateSource, SEAL_HASH_LEN, Seal, SealedFile,
};
use zero_rs_state::merge::{DeviceScheduler, SweepHold};
use zero_rs_state::parity::Layout;
use zero_rs_state::run::Reads;
use zero_rs_state::transfer::{
    CL5_MAX_DIVERGENCES, CL5_REPORT_HISTORY_PER_PEER, ChunkOutcome, Cl5Comparator, Cl5Outcome,
    DEFAULT_INSTALL_RATE_BPS, DEFAULT_MOVE_WAIT_NS, DEFAULT_TRANSFER_HOLD_NS,
    DEFAULT_TRANSFER_PIN_MAX_NS, DEFAULT_TRANSFER_QUEUE_TIME_NS, DiskRoomLedger, FailingCondition,
    INCOMING_SUBDIR, InstallCleanup, MIN_TRANSFER_RATE_BPS, MeterGrant, NowPlan,
    PROGRESS_FILE_NAME, PROMOTE_TEMP_SUFFIX, PacingEndReason, PacingPlan, PinYieldReason,
    ReceiverConfig, ReceiverError, RoomReservation, RoundDecision, RoundTracker, SenderConfig,
    SenderError, SenderHoldCheck, StorePositionReport, StreamLayout, SweepHoldController,
    SweepHoldDecision, SweepHoldInput, TRANSFER_CHUNK_BYTES, TransferFigures, TransferMeter,
    TransferMode, TransferPacer, TransferPinRegistry, TransferReceiver, TransferSender,
    WAIT_REPORT_INTERVAL_NS, WhenAbleStatus, WhenAbleTracker, cleanup_incoming_orphans,
    default_repair_max_ns, default_transfer_pin_bytes, derive_transfer_rate,
    derive_transfer_rate_from_record, device_chunk_limit, device_queue_budget_bytes,
    evaluate_conditions, floor_round_bytes, load_incoming_pins, load_progress,
    theoretical_pin_bound,
};
use zr_core::{KeyRange, Lsn, StateStore, StateVersion, TableId, TableSpec};
use zr_io::{Clock, Dir, DirLock, File, IoBuf, Pending, SimClock, SimDisk};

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
        // Exercise explicit point delete and range deletion across boundaries.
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

fn assert_store_parity(
    actual: &DiskStore,
    expected_oracle: &MemStore,
    expected_source: &DiskStore,
) {
    let v_act = actual.version();
    let v_orc = expected_oracle.version();
    let v_src = expected_source.version();
    for tid in [TableId(1), TableId(2)] {
        let act_fwd = dump_table(&*v_act, tid);
        let orc_fwd = dump_table(&*v_orc, tid);
        let src_fwd = dump_table(&*v_src, tid);
        assert_eq!(act_fwd, orc_fwd, "forward mismatch vs oracle on {tid:?}");
        assert_eq!(act_fwd, src_fwd, "forward mismatch vs source on {tid:?}");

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

fn collect_full_stream(sender: &mut TransferSender, chunk_size: usize, now_ns: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(sender.total() as usize);
    let mut off = 0u64;
    while let Some(chunk) = sender.read_chunk(off, chunk_size, now_ns).unwrap() {
        assert_eq!(chunk.offset, off);
        assert!(chunk.data.len() <= TRANSFER_CHUNK_BYTES);
        assert!(!chunk.data.is_empty());
        out.extend_from_slice(&chunk.data);
        off += chunk.data.len() as u64;
        if chunk.is_last {
            break;
        }
    }
    assert_eq!(off, sender.total());
    out
}

fn transfer_all(
    sender: &mut TransferSender,
    recv: &mut TransferReceiver,
    chunk_size: usize,
    clock: &SimClock,
) -> u64 {
    let mut skipped_total = 0u64;
    loop {
        if recv.is_ready_to_install() {
            return skipped_total;
        }
        let want = recv.next_offset();
        let Some(chunk) = sender.read_chunk(want, chunk_size, clock.now()).unwrap() else {
            assert!(recv.is_ready_to_install());
            return skipped_total;
        };
        match recv.write_chunk(chunk.offset, &chunk.data).unwrap() {
            ChunkOutcome::NeedOffset { skipped_bytes, .. } => {
                skipped_total += skipped_bytes;
            }
            ChunkOutcome::ReadyToInstall => return skipped_total,
        }
    }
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
// Counting fault-injection Dir/File wrapper for zero-retry fail-stop tests
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum FaultMode {
    None,
    FailWrite(io::ErrorKind),
    FailSync(io::ErrorKind),
}

struct FaultState {
    mode: FaultMode,
    only_file: Option<String>,
    write_calls: AtomicUsize,
    sync_calls: AtomicUsize,
    armed_after_writes: usize,
    armed_after_syncs: usize,
}

impl FaultState {
    fn new() -> Arc<Mutex<FaultState>> {
        Arc::new(Mutex::new(FaultState {
            mode: FaultMode::None,
            only_file: None,
            write_calls: AtomicUsize::new(0),
            sync_calls: AtomicUsize::new(0),
            armed_after_writes: 0,
            armed_after_syncs: 0,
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
        let mut st = self.state.lock().unwrap();
        let n = st.sync_calls.fetch_add(1, Ordering::SeqCst);
        let name_matches = st.only_file.as_deref().is_none_or(|want| want == self.name);
        if let FaultMode::FailSync(kind) = st.mode
            && name_matches
            && n >= st.armed_after_syncs
        {
            st.mode = FaultMode::None;
            st.only_file = None;
            return Err(io::Error::new(kind, "injected file sync failure"));
        }
        drop(st);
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
// 1. Full seal -> intent -> runs transfer + install + reopen parity
// ---------------------------------------------------------------------------

#[test]
fn full_checkpoint_transfer_install_and_reopen_parity() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(10 * SEC_NS));

    // Empty sealed checkpoint (0 runs) transfers and installs cleanly.
    {
        let src_disk = SimDisk::new(100, (*clock).clone());
        let dst_disk = SimDisk::new(101, (*clock).clone());
        let mut src = DiskStore::open(
            src_disk.dir("part"),
            src_disk.dir("dev"),
            &tables,
            test_config(&tables, 2048, 500),
            clock.clone(),
            1_000,
        )
        .unwrap();
        let b = src.freeze_boundary(true, b"empty-small".to_vec());
        drain_store(&mut src);

        let mut sender = src
            .open_transfer_sender(b, SenderConfig::default())
            .unwrap();
        assert!(sender.seal().files.is_empty());
        let mut recv = TransferReceiver::begin(
            dst_disk.dir("part"),
            src.settings().clone(),
            sender.total(),
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        transfer_all(&mut sender, &mut recv, 64, &clock);
        let outcome = recv
            .install(&*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
        assert_eq!(outcome.boundary, b);
        assert_eq!(outcome.small, b"empty-small");
        assert_eq!(outcome.files_promoted, 0);
        let reopened = DiskStore::open(
            dst_disk.dir("part"),
            dst_disk.dir("dev"),
            &tables,
            test_config(&tables, 2048, 500),
            clock.clone(),
            2_000,
        )
        .unwrap();
        assert_eq!(reopened.recovered_small(), b"empty-small");
    }

    // Multi-run checkpoint across two independent replicas -> byte-identical streams!
    let src_a_disk = SimDisk::new(1, (*clock).clone());
    let src_b_disk = SimDisk::new(2, (*clock).clone());
    let dst_disk = SimDisk::new(3, (*clock).clone());

    let mut src_a = DiskStore::open(
        src_a_disk.dir("part"),
        src_a_disk.dir("dev"),
        &tables,
        test_config(&tables, 2048, 500),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut src_b = DiskStore::open(
        src_b_disk.dir("part"),
        src_b_disk.dir("dev"),
        &tables,
        test_config(&tables, 2048, 500),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle_a = MemStore::new(&tables);
    let mut oracle_b = MemStore::new(&tables);
    let mut lsn_a = 1u64;
    let mut lsn_b = 1u64;

    let mut target_b = 0;
    for p in 0..3 {
        let small = format!("kernel-snap-{p}");
        target_b = populate_phase(&mut src_a, &mut oracle_a, &mut lsn_a, p, small.as_bytes());
        let b2 = populate_phase(&mut src_b, &mut oracle_b, &mut lsn_b, p, small.as_bytes());
        assert_eq!(target_b, b2);
    }

    // Unsealed future boundary is strictly refused.
    assert!(matches!(
        src_a.open_transfer_sender(target_b + 1, SenderConfig::default()),
        Err(SenderError::NotSealed(x)) if x == target_b + 1
    ));

    // Open sender on `src_b`, then advance `src_b` with extra merges/boundaries while pinned!
    let mut sender_b = src_b
        .open_transfer_sender(target_b, SenderConfig::default())
        .unwrap();
    assert!(!sender_b.seal().files.is_empty());
    let pinned_count = sender_b.pinned_files().len();
    assert_eq!(pinned_count, sender_b.seal().files.len());
    let _later_b = populate_phase(&mut src_b, &mut oracle_b, &mut lsn_b, 99, b"later");

    // Both sources serve byte-for-byte identical streams for `target_b`.
    let mut sender_a = src_a
        .open_transfer_sender(target_b, SenderConfig::default())
        .unwrap();
    let bytes_a = collect_full_stream(&mut sender_a, 8192, clock.now());
    let bytes_b = collect_full_stream(&mut sender_b, 12_345, clock.now());
    assert_eq!(
        bytes_a, bytes_b,
        "identical checkpoints must yield identical streams"
    );
    sender_a.finish();
    sender_b.finish();
    assert_eq!(src_b.transfer_pins().active_leases(), 0);

    // Transfer in bounded chunks into `dst_disk`, install, and reopen.
    let mut sender = src_a
        .open_transfer_sender(target_b, SenderConfig::default())
        .unwrap();
    let ledger = Arc::new(DiskRoomLedger::new(64 * MIB, MIB));
    let mut recv = TransferReceiver::begin(
        dst_disk.dir("part"),
        src_a.settings().clone(),
        sender.total(),
        ReceiverConfig {
            expected_seal_hash: Some(sender.seal_hash()),
            ..ReceiverConfig::default()
        },
        Some(ledger.clone()),
    )
    .unwrap();
    assert_eq!(ledger.total_reserved(), sender.total());
    transfer_all(&mut sender, &mut recv, 6144, &clock);
    assert!(recv.is_ready_to_install());
    assert_eq!(recv.reserved_bytes(), 0);

    clock.advance(50_000_000);
    let installed = recv
        .install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    assert_eq!(installed.boundary, target_b);
    assert_eq!(installed.position, src_a.position().0);
    assert_eq!(installed.seal_hash, sender.seal_hash());
    assert_eq!(installed.small, b"kernel-snap-2");
    assert_eq!(installed.files_promoted, sender.seal().files.len());
    assert_eq!(installed.files_reused, 0);
    assert_eq!(ledger.total_reserved(), 0);
    assert!(
        dst_disk
            .dir("part")
            .open_subdir(INCOMING_SUBDIR)
            .unwrap()
            .unwrap()
            .list()
            .unwrap()
            .is_empty()
    );
    sender.finish();
    assert_eq!(src_a.transfer_pins().active_leases(), 0);

    let reopened = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        test_config(&tables, 2048, 500),
        clock.clone(),
        5_000,
    )
    .unwrap();
    assert_eq!(reopened.recovered_position(), src_a.position());
    assert_eq!(reopened.recovered_small(), b"kernel-snap-2");
    assert_store_parity(&reopened, &oracle_a, &src_a);
    assert_eq!(
        reopened.store_position_report(false).seal_hash,
        src_a.store_position_report(false).seal_hash
    );
    assert_eq!(reopened.oldest_kept_seal_position(), src_a.position().0);
}

// ---------------------------------------------------------------------------
// 2. Resumable transfer across cuts (mid-seal, mid-intent, mid-run, between runs)
// ---------------------------------------------------------------------------

#[test]
fn transfer_resumes_at_every_cut_point_without_resending_verified_files() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let src_disk = SimDisk::new(10, (*clock).clone());
    let dst_disk = SimDisk::new(11, (*clock).clone());

    let mut cfg = test_config(&tables, 64 * 1024, 500);
    cfg.settings.tier_ratio = 6; // Two phases produce two distinct unmerged L0 runs.
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let _ = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"resume-small");
    let b = populate_phase(&mut src, &mut oracle, &mut lsn, 1, b"resume-small-2");

    let mut sender = src
        .open_transfer_sender(b, SenderConfig::default())
        .unwrap();
    let layout = sender.layout().clone();
    assert!(
        layout.run_segments().len() >= 2,
        "expected >= 2 runs for between-runs cut, got {}",
        layout.run_segments().len()
    );
    let run0 = &layout.run_segments()[0];
    let run1 = &layout.run_segments()[1];

    // Ordered sequence of restart cut points across every segment type.
    let cuts = vec![
        13u64,                                   // mid-seal header
        layout.seal_len / 2,                     // mid-seal body
        layout.seal_len,                         // between seal and intent
        layout.seal_len + 11,                    // mid-intent header
        layout.seal_len + layout.intent_len / 2, // mid-intent body
        layout.runs_start(),                     // right after intent
        run0.offset + run0.len / 2,              // mid-run 0
        run0.end(),                              // between run 0 and run 1
        run1.offset + 512,                       // mid-run 1
    ];

    let dst_dir = dst_disk.dir("part");
    let settings = src.settings().clone();
    let mut recv = TransferReceiver::begin(
        dst_dir.clone(),
        settings.clone(),
        sender.total(),
        ReceiverConfig::default(),
        None,
    )
    .unwrap();

    let mut total_bytes_sent = 0u64;
    let mut verified_runs_seen: BTreeSet<FileId> = BTreeSet::new();

    for cut in cuts {
        assert!(cut <= sender.total());
        while recv.next_offset() < cut {
            let want = recv.next_offset();
            let step = ((cut - want).min(1024)) as usize;
            let chunk = sender.read_chunk(want, step, clock.now()).unwrap().unwrap();
            total_bytes_sent += chunk.data.len() as u64;
            let _ = recv.write_chunk(chunk.offset, &chunk.data).unwrap();
        }
        // Track runs verified so far; restart receiver and verify none are re-sent.
        for &id in &recv.progress().staged_files {
            verified_runs_seen.insert(id);
        }
        let saved_offset = recv.next_offset();
        drop(recv);

        // Simulate crash leaving extra trailing unpersisted bytes in `.part` on mid-run 1.
        if saved_offset == run1.offset + 512 {
            let inc = dst_dir.open_subdir(INCOMING_SUBDIR).unwrap().unwrap();
            let pname = format!("{}.part", run1.as_run().unwrap().id.file_name());
            let mut pf = inc.open(&pname).unwrap();
            pf.write_at(512, &[0xFF; 77]).unwrap();
            pf.sync().unwrap();
        }

        // Open a brand new sender (simulating source change with same checkpoint).
        drop(sender);
        sender = src
            .open_transfer_sender(b, SenderConfig::default())
            .unwrap();
        recv = TransferReceiver::resume(
            dst_dir.clone(),
            settings.clone(),
            ReceiverConfig::default(),
            None,
        )
        .unwrap()
        .expect("progress note must persist across drop");
        assert_eq!(recv.next_offset(), saved_offset);
        assert!(verified_runs_seen.is_subset(&recv.progress().staged_files));

        let resumed_off = sender.resume_from(recv.progress(), clock.now()).unwrap();
        assert_eq!(resumed_off, saved_offset);
        for id in &verified_runs_seen {
            assert!(
                !sender.pinned_files().contains(id),
                "sender should drop pin for already-staged run {id}"
            );
        }
    }

    // Also simulate crash right after renaming `.part -> .run` before `progress.note` updated.
    let run1_id = run1.as_run().unwrap().id;
    let rem_run1 = (run1.end() - recv.next_offset()) as usize;
    let tail_chunk = sender
        .read_chunk(recv.next_offset(), rem_run1, clock.now())
        .unwrap()
        .unwrap();
    total_bytes_sent += tail_chunk.data.len() as u64;
    {
        let inc = dst_dir.open_subdir(INCOMING_SUBDIR).unwrap().unwrap();
        let pname = format!("{}.part", run1_id.file_name());
        let mut pf = inc.open(&pname).unwrap();
        pf.write_at(512, &tail_chunk.data).unwrap();
        pf.sync().unwrap();
        drop(pf);
        inc.rename(&pname, &run1_id.file_name()).unwrap();
        inc.sync().unwrap();
    }
    drop(recv);
    recv = TransferReceiver::resume(
        dst_dir.clone(),
        settings.clone(),
        ReceiverConfig::default(),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(recv.progress().staged_files.contains(&run1_id));
    assert!(recv.next_offset() >= run1.end());

    // Finish remaining bytes.
    while !recv.is_ready_to_install() {
        let want = recv.next_offset();
        let chunk = sender.read_chunk(want, 4096, clock.now()).unwrap().unwrap();
        total_bytes_sent += chunk.data.len() as u64;
        let _ = recv.write_chunk(chunk.offset, &chunk.data).unwrap();
    }
    assert_eq!(
        total_bytes_sent,
        sender.total(),
        "no verified byte should have been re-sent across all cut points"
    );

    recv.install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    let reopened = DiskStore::open(
        dst_dir,
        dst_disk.dir("dev"),
        &tables,
        cfg,
        clock.clone(),
        5_000,
    )
    .unwrap();
    assert_store_parity(&reopened, &oracle, &src);
}

// ---------------------------------------------------------------------------
// 3. Skipping held live files, checkpoint switch reuse, and settings mismatch
// ---------------------------------------------------------------------------

#[test]
fn transfer_skips_held_files_reuses_shared_across_switch_and_rejects_bad_settings() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let src_disk = SimDisk::new(20, (*clock).clone());
    let dst_disk = SimDisk::new(21, (*clock).clone());

    let mut cfg = test_config(&tables, 64 * 1024, 500);
    cfg.settings.tier_ratio = 6; // Keep b1 runs untouched when b2 flushes one small L0 run.
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"s1");

    // Settings mismatch is refused immediately at the seal BEFORE any run is fetched.
    {
        let wrong_disk = SimDisk::new(22, (*clock).clone());
        let mut wrong_settings = src.settings().clone();
        wrong_settings.tier_ratio = 4;
        let mut s1 = src
            .open_transfer_sender(b1, SenderConfig::default())
            .unwrap();
        let mut r_wrong = TransferReceiver::begin(
            wrong_disk.dir("part"),
            wrong_settings,
            s1.total(),
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        let seal_chunk = s1
            .read_chunk(0, s1.layout().seal_len as usize, clock.now())
            .unwrap()
            .unwrap();
        let err = r_wrong.write_chunk(0, &seal_chunk.data).unwrap_err();
        assert!(matches!(err, ReceiverError::SettingsMismatch(_)), "{err:?}");
    }

    // Install b1 on `dst_disk`.
    let mut s1 = src
        .open_transfer_sender(b1, SenderConfig::default())
        .unwrap();
    let mut r1 = TransferReceiver::begin(
        dst_disk.dir("part"),
        src.settings().clone(),
        s1.total(),
        ReceiverConfig::default(),
        None,
    )
    .unwrap();
    transfer_all(&mut s1, &mut r1, 16_384, &clock);
    r1.install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    let b1_files: BTreeSet<FileId> = s1.seal().files.iter().map(|f| f.id).collect();
    s1.finish();

    // Write one small extra record & seal b2 so b1's runs remain shared.
    if let Some(w) = src.record(Lsn(lsn)) {
        w.put(TableId(1), b"k-extra", b"val-extra");
    }
    if let Some(w) = oracle.record(Lsn(lsn)) {
        w.put(TableId(1), b"k-extra", b"val-extra");
    }
    let b2 = src.freeze_boundary(true, b"s2".to_vec());
    drain_store(&mut src);
    let _ = src.publish();
    let _ = oracle.publish();

    let mut s2 = src
        .open_transfer_sender(b2, SenderConfig::default())
        .unwrap();
    let shared: BTreeSet<FileId> = s2
        .seal()
        .files
        .iter()
        .map(|f| f.id)
        .filter(|id| b1_files.contains(id))
        .collect();
    assert!(
        !shared.is_empty(),
        "expected shared files between b1 and b2"
    );

    let ledger = Arc::new(DiskRoomLedger::new(64 * MIB, 0));
    let pin_reg = Arc::new(TransferPinRegistry::new());
    let mut r2 = TransferReceiver::begin(
        dst_disk.dir("part"),
        src.settings().clone(),
        s2.total(),
        ReceiverConfig {
            pin_registry: Some(pin_reg.clone()),
            ..ReceiverConfig::default()
        },
        Some(ledger.clone()),
    )
    .unwrap();
    assert_eq!(r2.reserved_bytes(), s2.total());

    // Deliver seal alone and confirm reservation drops to unheld bytes and pins live files.
    let seal_len = s2.layout().seal_len as usize;
    let sc = s2.read_chunk(0, seal_len, clock.now()).unwrap().unwrap();
    r2.write_chunk(0, &sc.data).unwrap();
    assert_eq!(r2.progress().held_files, shared);
    assert_eq!(pin_reg.pinned_files(), shared);
    assert!(r2.reserved_bytes() < s2.total());
    assert!(r2.progress().initial_held_bytes > 0);

    let skipped = transfer_all(&mut s2, &mut r2, 16_384, &clock);
    assert!(skipped > 0);
    assert!(s2.bytes_sent() < s2.total());
    let out = r2
        .install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    assert_eq!(out.files_reused, shared.len());
    assert_eq!(pin_reg.active_leases(), 0);
    let reopened = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        2_000,
    )
    .unwrap();
    assert_store_parity(&reopened, &oracle, &src);

    // Checkpoint switch mid-transfer keeps shared staged `.run` files in `incoming/`.
    let sw_disk = SimDisk::new(23, (*clock).clone());
    let mut s1b = src
        .open_transfer_sender(b1, SenderConfig::default())
        .unwrap();
    let mut r_sw = TransferReceiver::begin(
        sw_disk.dir("part"),
        src.settings().clone(),
        s1b.total(),
        ReceiverConfig::default(),
        None,
    )
    .unwrap();
    // Download all of b1 into `incoming/` without installing!
    transfer_all(&mut s1b, &mut r_sw, 16_384, &clock);
    drop(r_sw);

    // Add a fake orphan `.run` file inside `incoming/` to verify cleanup on seal.
    let orphan_id = FileId::new(999, 0, 0).unwrap();
    {
        let inc = sw_disk
            .dir("part")
            .open_subdir(INCOMING_SUBDIR)
            .unwrap()
            .unwrap();
        let mut f = inc.create(&orphan_id.file_name()).unwrap();
        f.write_at(0, b"orphan").unwrap();
        f.sync().unwrap();
    }

    let mut s2b = src
        .open_transfer_sender(b2, SenderConfig::default())
        .unwrap();
    let mut r_sw2 = TransferReceiver::begin(
        sw_disk.dir("part"),
        src.settings().clone(),
        s2b.total(),
        ReceiverConfig {
            expected_seal_hash: Some(s2b.seal_hash()),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap();
    let skipped_sw = transfer_all(&mut s2b, &mut r_sw2, 16_384, &clock);
    assert!(skipped_sw > 0);
    assert!(shared.is_subset(&r_sw2.progress().staged_files));
    assert!(
        !sw_disk
            .dir("part")
            .open_subdir(INCOMING_SUBDIR)
            .unwrap()
            .unwrap()
            .exists(&orphan_id.file_name())
            .unwrap()
    );
    r_sw2
        .install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
}

// ---------------------------------------------------------------------------
// 4. Corrupted / truncated / tampered chunks rejected; live store untouched
// ---------------------------------------------------------------------------

#[test]
fn corrupted_truncated_and_tampered_chunks_rejected_leaving_live_store_untouched() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let src_disk = SimDisk::new(30, (*clock).clone());
    let dst_disk = SimDisk::new(31, (*clock).clone());

    let mut cfg = test_config(&tables, 64 * 1024, 500);
    cfg.settings.tier_ratio = 6;
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle_b1 = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle_b1, &mut lsn, 0, b"base-b1");

    // Install baseline `b1` on receiver so live store has intact data.
    {
        let mut s1 = src
            .open_transfer_sender(b1, SenderConfig::default())
            .unwrap();
        let mut r1 = TransferReceiver::begin(
            dst_disk.dir("part"),
            src.settings().clone(),
            s1.total(),
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        transfer_all(&mut s1, &mut r1, 16_384, &clock);
        r1.install(&*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
    }

    // Build `b2` on source with one extra unmerged L0 run (`tier_ratio = 6`).
    if let Some(w) = src.record(Lsn(lsn)) {
        w.put(TableId(1), b"k-b2-only", b"v-b2-only");
    }
    let b2 = src.freeze_boundary(true, b"next-b2".to_vec());
    drain_store(&mut src);

    let mut s2 = src
        .open_transfer_sender(b2, SenderConfig::default())
        .unwrap();
    let layout = s2.layout().clone();
    let full = collect_full_stream(&mut s2, 16_384, clock.now());

    let mut recv = TransferReceiver::begin(
        dst_disk.dir("part"),
        src.settings().clone(),
        layout.total,
        ReceiverConfig::default(),
        None,
    )
    .unwrap();

    // Oversized (> 1 MiB), out-of-bounds, and gap chunks rejected immediately.
    let huge = vec![0u8; TRANSFER_CHUNK_BYTES + 1];
    assert!(matches!(
        recv.write_chunk(0, &huge),
        Err(ReceiverError::ChunkTooLarge { .. })
    ));
    assert!(matches!(
        recv.write_chunk(layout.total, &[1]),
        Err(ReceiverError::ChunkOutOfBounds { .. })
    ));
    assert!(matches!(
        recv.write_chunk(10, &[1, 2, 3]),
        Err(ReceiverError::UnexpectedOffset {
            expected: 0,
            got: 10
        })
    ));

    // Tampered seal header CRC -> rejected and rewound to 0.
    let mut bad_seal_hdr = full[..layout.seal_len as usize].to_vec();
    bad_seal_hdr[5] ^= 0xFF;
    assert!(matches!(
        recv.write_chunk(0, &bad_seal_hdr),
        Err(ReceiverError::UntrustedCheckpoint {
            what: "seal",
            retry_offset: 0,
            ..
        })
    ));
    assert_eq!(recv.next_offset(), 0);

    // Tampered seal payload byte -> rejected and rewound to 0.
    let mut bad_seal_body = full[..layout.seal_len as usize].to_vec();
    let last_idx = bad_seal_body.len() - 1;
    bad_seal_body[last_idx] ^= 0x01;
    assert!(matches!(
        recv.write_chunk(0, &bad_seal_body),
        Err(ReceiverError::UntrustedCheckpoint {
            what: "seal",
            retry_offset: 0,
            ..
        })
    ));
    assert_eq!(recv.next_offset(), 0);

    // Valid seal passes.
    recv.write_chunk(0, &full[..layout.seal_len as usize])
        .unwrap();

    // Tampered intent payload -> rejected and rewound to `seal_len` (seal preserved!).
    let int_start = layout.seal_len as usize;
    let int_end = layout.runs_start() as usize;
    let mut bad_intent = full[int_start..int_end].to_vec();
    let ilast = bad_intent.len() - 1;
    bad_intent[ilast] ^= 0x40;
    assert!(matches!(
        recv.write_chunk(layout.seal_len, &bad_intent),
        Err(ReceiverError::UntrustedCheckpoint {
            what: "intent",
            retry_offset,
            ..
        }) if retry_offset == layout.seal_len
    ));
    assert!(recv.progress().seal_verified);
    assert_eq!(recv.next_offset(), layout.seal_len);

    // Valid intent passes; `install()` while truncated returns `Incomplete`.
    recv.write_chunk(layout.seal_len, &full[int_start..int_end])
        .unwrap();
    assert!(matches!(
        recv.install(&*clock, InstallCleanup::PruneSuperseded),
        Err(ReceiverError::Incomplete { .. })
    ));

    // Locate the first unheld run (`b2`'s new L0 file).
    let target_seg = layout
        .run_segments()
        .iter()
        .find(|s| !recv.progress().has_verified(s.as_run().unwrap().id))
        .unwrap();
    let target_sf = *target_seg.as_run().unwrap();
    let run_slice = &full[target_seg.offset as usize..target_seg.end() as usize];
    let run_layout = Layout::for_file(target_sf.len, 4096, Parity::OneInSixteen).unwrap();

    // Flip a bit in (a) data block, (b) parity block, and (c) trailer block: each rejected!
    for flip_at in [
        100usize,
        run_layout.content() as usize * 4096 + 17,
        run_layout.trailer_first() as usize * 4096 + 24,
    ] {
        let mut tampered = run_slice.to_vec();
        tampered[flip_at] ^= 0x80;
        let err = recv.write_chunk(target_seg.offset, &tampered).unwrap_err();
        assert!(
            matches!(
                err,
                ReceiverError::FileVerificationFailed {
                    file,
                    was_held: false,
                    retry_offset,
                    ..
                } if file == target_sf.id && retry_offset == target_seg.offset
            ),
            "expected FileVerificationFailed at byte {flip_at}, got {err:?}"
        );
        assert_eq!(recv.next_offset(), target_seg.offset);
    }

    // Live store is STILL completely untouched at baseline `b1`!
    {
        let check_live = DiskStore::open(
            dst_disk.dir("part"),
            dst_disk.dir("dev"),
            &tables,
            cfg.clone(),
            clock.clone(),
            2_000,
        )
        .unwrap();
        assert_eq!(check_live.recovered_small(), b"base-b1");
        assert_eq!(
            dump_table(&*check_live.version(), TableId(1)),
            dump_table(&*oracle_b1.version(), TableId(1))
        );
    }

    // Send good bytes for the run, then corrupt the staged file on disk BEFORE `install()`!
    let res = recv.write_chunk(target_seg.offset, run_slice).unwrap();
    assert_eq!(res, ChunkOutcome::ReadyToInstall);
    assert!(dst_disk.corrupt("part/incoming", &target_sf.id.file_name(), 64, 0x04));
    let err = recv
        .install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap_err();
    assert!(matches!(
        err,
        ReceiverError::FileVerificationFailed {
            file,
            was_held: false,
            retry_offset,
            ..
        } if file == target_sf.id && retry_offset == target_seg.offset
    ));

    // Re-send ONLY that one file, then corrupt a *held* live file to verify `was_held = true`.
    recv.write_chunk(target_seg.offset, run_slice).unwrap();
    let held_id = *recv.progress().held_files.iter().next().unwrap();
    let held_seg = layout.find_run(held_id).unwrap();
    let held_backup = dst_disk.read_file("part", &held_id.file_name()).unwrap();
    assert!(dst_disk.corrupt("part", &held_id.file_name(), 48, 0x02));
    let err = recv
        .install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap_err();
    assert!(matches!(
        err,
        ReceiverError::FileVerificationFailed {
            file,
            was_held: true,
            retry_offset,
            ..
        } if file == held_id && retry_offset == held_seg.offset
    ));
    assert!(recv.progress().held_check_failed);

    // Restore live held file bytes, verify cancelling leaves `b1` healthy.
    {
        let mut f = dst_disk.dir("part").open(&held_id.file_name()).unwrap();
        f.write_at(0, &held_backup).unwrap();
        f.sync().unwrap();
    }
    recv.cancel().unwrap();

    // Source pre-send verification catches on-disk corruption before transmitting bytes.
    assert!(src_disk.corrupt("part", &target_sf.id.file_name(), 32, 0x10));
    let mut bad_sender = src
        .open_transfer_sender(b2, SenderConfig::default())
        .unwrap();
    let send_err = bad_sender
        .read_chunk(target_seg.offset, 4096, clock.now())
        .unwrap_err();
    assert!(
        matches!(send_err, SenderError::CorruptSourceBlock { file, .. } if file == target_sf.id),
        "{send_err:?}"
    );
}

// ---------------------------------------------------------------------------
// 5. Atomic install commit point (seal save) and crash-pinned moved files
// ---------------------------------------------------------------------------

#[test]
fn install_commit_point_is_atomic_on_seal_save_and_protects_moved_files() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let src_disk = SimDisk::new(40, (*clock).clone());
    let dst_disk = SimDisk::new(41, (*clock).clone());
    let cfg = test_config(&tables, 2048, 500);

    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"old-b1");

    // Install b1 on destination.
    {
        let mut s1 = src
            .open_transfer_sender(b1, SenderConfig::default())
            .unwrap();
        let mut r1 = TransferReceiver::begin(
            dst_disk.dir("part"),
            src.settings().clone(),
            s1.total(),
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        transfer_all(&mut s1, &mut r1, 16_384, &clock);
        r1.install(&*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
    }
    let oracle_b1_rows = dump_table(&*oracle.version(), TableId(1));

    // Build b2 on source and stage whole into destination's `incoming/`.
    let b2 = populate_phase(&mut src, &mut oracle, &mut lsn, 1, b"new-b2");
    let mut s2 = src
        .open_transfer_sender(b2, SenderConfig::default())
        .unwrap();
    let b2_ids: BTreeSet<FileId> = s2.seal().files.iter().map(|f| f.id).collect();
    let mut r2 = TransferReceiver::begin(
        dst_disk.dir("part"),
        src.settings().clone(),
        s2.total(),
        ReceiverConfig::default(),
        None,
    )
    .unwrap();
    transfer_all(&mut s2, &mut r2, 16_384, &clock);

    // Abort right BEFORE saving the seal (runs already promoted & intent written!).
    let err = r2
        .install_with_commit_gate(&*clock, InstallCleanup::PruneSuperseded, || {
            Err(io::Error::other("simulated power loss before seal save"))
        })
        .unwrap_err();
    assert!(matches!(err, ReceiverError::FatalIo(_)));
    assert!(r2.is_halted());
    drop(r2);

    // Every moved file of b2 is pinned by `incoming/progress.note` on restart!
    let pinned = load_incoming_pins(&*dst_disk.dir("part"), Reads::Direct);
    assert_eq!(pinned, b2_ids);

    // Reopening `DiskStore` BEFORE the seal commit point opens OLD checkpoint `b1` intact!
    let pre_commit = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        2_000,
    )
    .unwrap();
    assert_eq!(pre_commit.recovered_small(), b"old-b1");
    assert_eq!(
        dump_table(&*pre_commit.version(), TableId(1)),
        oracle_b1_rows
    );
    drop(pre_commit);

    // Resuming and completing install saves the seal -> atomic flip to `b2`!
    let mut r2_resume = TransferReceiver::resume(
        dst_disk.dir("part"),
        src.settings().clone(),
        ReceiverConfig::default(),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(r2_resume.is_ready_to_install());
    r2_resume
        .install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();

    assert!(
        load_progress(&*dst_disk.dir("part"), Reads::Direct)
            .unwrap()
            .is_none()
    );
    assert!(!dst_disk.dir("part").exists(&seal_file_name(b1)).unwrap());
    assert!(dst_disk.dir("part").exists(&seal_file_name(b2)).unwrap());

    let post_commit = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg,
        clock.clone(),
        3_000,
    )
    .unwrap();
    assert_eq!(post_commit.recovered_small(), b"new-b2");
    assert_store_parity(&post_commit, &oracle, &src);
}

// ---------------------------------------------------------------------------
// 6. Failed write/sync halts without retry; StorageFull stays retryable
// ---------------------------------------------------------------------------

#[test]
fn failed_write_or_sync_halts_receiver_without_retry_and_storage_full_is_retryable() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let src_disk = SimDisk::new(50, (*clock).clone());
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        test_config(&tables, 2048, 500),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"fault-test");
    let mut sender = src
        .open_transfer_sender(b, SenderConfig::default())
        .unwrap();
    let stream = collect_full_stream(&mut sender, 16_384, clock.now());

    // (a) Non-StorageFull `write_at` error halts immediately with ZERO retries.
    {
        let disk = SimDisk::new(51, (*clock).clone());
        let state = FaultState::new();
        let dir = CountingFaultDir::wrap(disk.dir("part"), state.clone());
        let mut recv = TransferReceiver::begin(
            dir,
            src.settings().clone(),
            stream.len() as u64,
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        let writes_before = state.lock().unwrap().write_calls.load(Ordering::SeqCst);
        let syncs_before = state.lock().unwrap().sync_calls.load(Ordering::SeqCst);
        {
            let mut st = state.lock().unwrap();
            st.armed_after_writes = writes_before;
            st.mode = FaultMode::FailWrite(io::ErrorKind::WriteZero);
        }
        let err = recv.write_chunk(0, &stream[..32]).unwrap_err();
        assert!(matches!(err, ReceiverError::FatalIo(_)));
        assert!(recv.is_halted());
        assert!(recv.halted_reason().is_some());
        assert_eq!(
            state.lock().unwrap().write_calls.load(Ordering::SeqCst),
            writes_before + 1,
            "failed write_at must never be retried"
        );
        assert_eq!(
            state.lock().unwrap().sync_calls.load(Ordering::SeqCst),
            syncs_before,
            "sync must not be called after a failed write"
        );
        // Subsequent operations immediately return Halted without issuing any I/O.
        assert!(matches!(
            recv.write_chunk(0, &stream[..32]),
            Err(ReceiverError::Halted(_))
        ));
        assert!(matches!(
            recv.install(&*clock, InstallCleanup::PruneSuperseded),
            Err(ReceiverError::Halted(_))
        ));
        assert!(matches!(recv.cancel(), Err(ReceiverError::Halted(_))));
        assert_eq!(
            state.lock().unwrap().write_calls.load(Ordering::SeqCst),
            writes_before + 1
        );
        assert_eq!(
            state.lock().unwrap().sync_calls.load(Ordering::SeqCst),
            syncs_before
        );
    }

    // (b) Non-StorageFull `sync` error halts immediately with ZERO retries.
    {
        let disk = SimDisk::new(52, (*clock).clone());
        let state = FaultState::new();
        let dir = CountingFaultDir::wrap(disk.dir("part"), state.clone());
        let mut recv = TransferReceiver::begin(
            dir,
            src.settings().clone(),
            stream.len() as u64,
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        let syncs_before = state.lock().unwrap().sync_calls.load(Ordering::SeqCst);
        {
            let mut st = state.lock().unwrap();
            st.armed_after_syncs = syncs_before;
            st.mode = FaultMode::FailSync(io::ErrorKind::BrokenPipe);
        }
        let err = recv.write_chunk(0, &stream[..32]).unwrap_err();
        assert!(matches!(err, ReceiverError::FatalIo(_)));
        assert!(recv.is_halted());
        assert_eq!(
            state.lock().unwrap().sync_calls.load(Ordering::SeqCst),
            syncs_before + 1,
            "failed sync must never be retried"
        );
    }

    // (c) `StorageFull` on write_at and on sync does NOT halt; retry succeeds cleanly!
    {
        let disk = SimDisk::new(53, (*clock).clone());
        let state = FaultState::new();
        let dir = CountingFaultDir::wrap(disk.dir("part"), state.clone());
        let mut recv = TransferReceiver::begin(
            dir.clone(),
            src.settings().clone(),
            stream.len() as u64,
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        let wb = state.lock().unwrap().write_calls.load(Ordering::SeqCst);
        {
            let mut st = state.lock().unwrap();
            st.armed_after_writes = wb;
            st.mode = FaultMode::FailWrite(io::ErrorKind::StorageFull);
        }
        assert!(matches!(
            recv.write_chunk(0, &stream[..32]),
            Err(ReceiverError::StorageFull(_))
        ));
        assert!(!recv.is_halted(), "StorageFull must not halt receiver");
        assert_eq!(recv.next_offset(), 0);

        let sb = state.lock().unwrap().sync_calls.load(Ordering::SeqCst);
        {
            let mut st = state.lock().unwrap();
            st.armed_after_syncs = sb;
            st.mode = FaultMode::FailSync(io::ErrorKind::StorageFull);
        }
        assert!(matches!(
            recv.write_chunk(0, &stream[..32]),
            Err(ReceiverError::StorageFull(_))
        ));
        assert!(!recv.is_halted());

        // Now complete and install cleanly.
        let mut off = 0u64;
        while off < stream.len() as u64 {
            let end = (off as usize + 8192).min(stream.len());
            let _ = recv.write_chunk(off, &stream[off as usize..end]).unwrap();
            off = end as u64;
        }
        recv.install(&*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
        let reopened = DiskStore::open(
            disk.dir("part"),
            disk.dir("dev"),
            &tables,
            test_config(&tables, 2048, 500),
            clock.clone(),
            2_000,
        )
        .unwrap();
        assert_store_parity(&reopened, &oracle, &src);
    }

    // (d) Orphan cleanup preserves referenced staging files and deletes stale files.
    {
        let disk = SimDisk::new(54, (*clock).clone());
        let part = disk.dir("part");
        let inc = part.subdir(INCOMING_SUBDIR).unwrap();
        let mut f = inc.create("stray.tmp").unwrap();
        f.write_at(0, b"junk").unwrap();
        f.sync().unwrap();
        drop(f);
        assert_eq!(cleanup_incoming_orphans(&*part, Reads::Direct).unwrap(), 1);
        assert!(inc.list().unwrap().is_empty());

        let mut recv = TransferReceiver::begin(
            part.clone(),
            src.settings().clone(),
            stream.len() as u64,
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        recv.write_chunk(0, &stream[..20]).unwrap();
        let mut stray = inc.create("leftover.part").unwrap();
        stray.write_at(0, b"x").unwrap();
        stray.sync().unwrap();
        drop(stray);
        assert_eq!(cleanup_incoming_orphans(&*part, Reads::Direct).unwrap(), 1);
        assert!(inc.exists(PROGRESS_FILE_NAME).unwrap());
        assert!(inc.exists("seal.part").unwrap());
        recv.cancel().unwrap();
        assert!(inc.list().unwrap().is_empty());
    }
}

// ---------------------------------------------------------------------------
// 7. Disk-room reservation ledger (no 16 GiB cap, concurrent streams, probe)
// ---------------------------------------------------------------------------

#[test]
fn disk_room_ledger_has_no_16gib_cap_and_isolates_concurrent_streams() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let ledger = Arc::new(DiskRoomLedger::new(30 * GIB, 2 * GIB));
    assert_eq!(ledger.available(), 28 * GIB);

    // 20 GiB (> 16 GiB) fits in 28 GiB available; second concurrent 20 GiB is refused!
    let s1 = ledger.alloc_stream_id();
    let s2 = ledger.alloc_stream_id();
    ledger.set_reservation(s1, 20 * GIB).unwrap();
    assert_eq!(ledger.available(), 8 * GIB);
    let err = ledger.set_reservation(s2, 20 * GIB).unwrap_err();
    assert_eq!(err.requested, 20 * GIB);
    assert_eq!(err.available, 8 * GIB);

    // Once stream 1 lowers its reservation to unheld bytes (e.g. 6 GiB), stream 2 fits!
    ledger.set_reservation(s1, 6 * GIB).unwrap();
    ledger.set_reservation(s2, 20 * GIB).unwrap();
    assert_eq!(ledger.total_reserved(), 26 * GIB);
    assert_eq!(ledger.available(), 2 * GIB);

    // Resumed 20 GiB stream past 12 GiB fits with 10 GiB free (8 GiB left).
    let small_ledger = Arc::new(DiskRoomLedger::new(10 * GIB, 0));
    let s3 = small_ledger.alloc_stream_id();
    assert!(small_ledger.set_reservation(s3, 20 * GIB).is_err());
    small_ledger.set_reservation(s3, 8 * GIB).unwrap();

    // `allow_seal_probe_before_reserve`: full total exceeds free space, unheld files fit!
    let src_disk = SimDisk::new(60, (*clock).clone());
    let dst_disk = SimDisk::new(61, (*clock).clone());
    let mut cfg = test_config(&tables, 64 * 1024, 500);
    cfg.settings.tier_ratio = 6;
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"p1");
    {
        let mut snd = src
            .open_transfer_sender(b1, SenderConfig::default())
            .unwrap();
        let mut rcv = TransferReceiver::begin(
            dst_disk.dir("part"),
            src.settings().clone(),
            snd.total(),
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        transfer_all(&mut snd, &mut rcv, 16_384, &clock);
        rcv.install(&*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
    }
    let mut snd = src
        .open_transfer_sender(b1, SenderConfig::default())
        .unwrap();
    let total = snd.total();
    // Only give room for seal + intent (strictly less than `total`), since all runs are held!
    let tight_room = snd.layout().runs_start() + 512;
    assert!(tight_room < total);
    let tight = Arc::new(DiskRoomLedger::new(tight_room, 0));
    assert!(matches!(
        TransferReceiver::begin(
            dst_disk.dir("part"),
            src.settings().clone(),
            total,
            ReceiverConfig::default(),
            Some(tight.clone()),
        ),
        Err(ReceiverError::InsufficientDiskRoom(_))
    ));
    // With `allow_seal_probe_before_reserve` + small `seal_probe_bytes` (32 B header),
    // the receiver expands to `seal_len` once the header arrives, verifies the seal, and
    // shrinks the reservation to unheld `intent_len` <= `tight_room`!
    let mut rcv = TransferReceiver::begin(
        dst_disk.dir("part"),
        src.settings().clone(),
        total,
        ReceiverConfig {
            allow_seal_probe_before_reserve: true,
            seal_probe_bytes: 32,
            ..ReceiverConfig::default()
        },
        Some(tight.clone()),
    )
    .unwrap();
    assert_eq!(tight.total_reserved(), 32);
    transfer_all(&mut snd, &mut rcv, 16_384, &clock);
    assert!(rcv.is_ready_to_install());
    rcv.install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    assert_eq!(tight.total_reserved(), 0);
}

// ---------------------------------------------------------------------------
// 8. Pin stays inside bound while sweep runs + yield at l0_hard - 2
// ---------------------------------------------------------------------------

#[test]
fn pin_stays_inside_its_bound_while_a_sweep_runs() {
    // (a) Lazy-levelling formula: min(c * T_x, U + L * max(0, 1 - r / c_s)).
    let u_bytes = 17 * GIB;
    let l_bytes = 83 * GIB;
    let s_bytes = u_bytes + l_bytes;
    let r = 512 * MIB;
    let tx_ns = (u128::from(s_bytes) * 1_000_000_000).div_ceil(u128::from(r)) as u64;

    // When c_s <= r, last level contributes 0: bound is U alone (17 GiB).
    let bound_slow_sweep = theoretical_pin_bound(u_bytes, l_bytes, r, 208 * MIB, 234 * MIB, tx_ns);
    assert_eq!(bound_slow_sweep, u_bytes);

    // When c_s = 2 * r, last level contributes at most L / 2: U + L / 2.
    let bound_fast_sweep = theoretical_pin_bound(u_bytes, l_bytes, r, 900 * MIB, 2 * r, tx_ns);
    assert_eq!(bound_fast_sweep, u_bytes + l_bytes / 2);

    // When c * T_x is smaller than U, c * T_x binds first.
    let bound_low_c =
        theoretical_pin_bound(u_bytes, l_bytes, 64 * MIB, 3 * MIB, 10 * MIB, 1600 * SEC_NS);
    assert_eq!(bound_low_c, 4_800 * MIB);

    // (b) Live sender pin + eviction protection + gradual release + lease expiry.
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(100 * SEC_NS));
    let src_disk = SimDisk::new(70, (*clock).clone());
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        test_config(&tables, 1536, 500),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"pin-1");

    let mut sender = src
        .open_transfer_sender(
            b1,
            SenderConfig {
                transfer_hold_ns: DEFAULT_TRANSFER_HOLD_NS,
                transfer_pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
                transfer_pin_bytes: 16_384,
                ..SenderConfig::default()
            },
        )
        .unwrap();
    let b1_files: BTreeSet<FileId> = sender.seal().files.iter().map(|f| f.id).collect();
    assert!(!b1_files.is_empty());

    // Seal 4 newer checkpoints (evicting b1's seal from the 2-seal window); pinned runs survive!
    for p in 1..=4 {
        let _ = populate_phase(&mut src, &mut oracle, &mut lsn, p, b"newer");
    }
    for id in &b1_files {
        assert!(
            src_disk.dir("part").exists(&id.file_name()).unwrap(),
            "pinned run {id} was reclaimed while sender was alive"
        );
    }

    // Advancing past run 0 immediately releases run 0 from the pin.
    let first_run = sender.layout().run_segments()[0].clone();
    let first_id = first_run.as_run().unwrap().id;
    let _ = sender.read_chunk(first_run.end(), 64, clock.now()).unwrap();
    assert!(!sender.pinned_files().contains(&first_id));

    // Idle past `transfer_hold` (60 s) expires the lease and drops all pins.
    let mut exp_sender = src
        .open_transfer_sender(
            src.levels().kept_seals().last().unwrap().boundary,
            SenderConfig {
                transfer_hold_ns: 60 * SEC_NS,
                transfer_pin_max_ns: 300 * SEC_NS,
                ..SenderConfig::default()
            },
        )
        .unwrap();
    assert!(matches!(
        exp_sender.read_chunk(0, 64, clock.now() + 60 * SEC_NS),
        Err(SenderError::PinExpired)
    ));
    assert!(exp_sender.pinned_files().is_empty());

    // Renewable lease still hits `transfer_pin_max`.
    let mut max_sender = src
        .open_transfer_sender(
            src.levels().kept_seals().last().unwrap().boundary,
            SenderConfig {
                transfer_hold_ns: 60 * SEC_NS,
                transfer_pin_max_ns: 100 * SEC_NS,
                ..SenderConfig::default()
            },
        )
        .unwrap();
    let t0 = clock.now();
    assert!(max_sender.read_chunk(0, 32, t0 + 50 * SEC_NS).is_ok());
    assert!(matches!(
        max_sender.read_chunk(32, 32, t0 + 100 * SEC_NS),
        Err(SenderError::PinExpired)
    ));

    // (c) SweepHoldController + DeviceScheduler + wrapped SweepHold + yield at l0_hard - 2.
    let f_lo = FileId::new(1, 0, 0).unwrap();
    let f_mid = FileId::new(1, 0, 1).unwrap();
    let f_hi = FileId::new(1, 0, 2).unwrap();
    let f_tier = FileId::new(2, 0, 0).unwrap();
    let synth_settings = src.settings().clone();
    let synth_seal = Seal {
        settings: synth_settings.clone(),
        boundary: 2,
        position: 200,
        files: vec![
            SealedFile {
                id: f_lo,
                level: 2,
                len: 4096,
                footer_hash: [1u8; 32],
            },
            SealedFile {
                id: f_mid,
                level: 2,
                len: 4096,
                footer_hash: [2u8; 32],
            },
            SealedFile {
                id: f_hi,
                level: 2,
                len: 4096,
                footer_hash: [3u8; 32],
            },
            SealedFile {
                id: f_tier,
                level: 1,
                len: 4096,
                footer_hash: [4u8; 32],
            },
        ],
    };
    let synth_intent = Intent {
        settings: synth_settings,
        boundary: 2,
        position: 200,
        places: vec![Vec::new(), b"k20".to_vec(), Vec::new()],
        merges: Vec::new(),
        files: vec![
            KnownFile {
                id: f_lo,
                level: 2,
                len: 4096,
                first_key: b"k00".to_vec(),
                last_key: b"k19".to_vec(),
                counts: Counts::default(),
            },
            KnownFile {
                id: f_mid,
                level: 2,
                len: 4096,
                first_key: b"k20".to_vec(),
                last_key: b"k39".to_vec(),
                counts: Counts::default(),
            },
            KnownFile {
                id: f_hi,
                level: 2,
                len: 4096,
                first_key: b"k40".to_vec(),
                last_key: b"k59".to_vec(),
                counts: Counts::default(),
            },
            KnownFile {
                id: f_tier,
                level: 1,
                len: 4096,
                first_key: b"k00".to_vec(),
                last_key: b"k59".to_vec(),
                counts: Counts::default(),
            },
        ],
        pieces: Vec::new(),
        small: Vec::new(),
    };
    let layout = StreamLayout::from_seal_and_intent(128, 128, &synth_seal, &synth_intent).unwrap();
    // Sweep order rotated at cursor `k20`: f_mid, f_hi, f_lo, then tiered f_tier.
    let order: Vec<FileId> = layout
        .run_segments()
        .iter()
        .map(|s| s.as_run().unwrap().id)
        .collect();
    assert_eq!(order, vec![f_mid, f_hi, f_lo, f_tier]);
    assert_eq!(layout.unsent_sweep_hold(0, None), SweepHold::all());
    assert_eq!(
        layout.unsent_sweep_hold(layout.run_segments()[0].end(), None),
        SweepHold::wrapped(b"k20".to_vec(), b"k40".to_vec())
    );
    assert_eq!(
        layout.unsent_sweep_hold(layout.run_segments()[1].end(), None),
        SweepHold::interval(b"k00".to_vec(), b"k20".to_vec())
    );
    assert_eq!(
        layout.unsent_sweep_hold(layout.run_segments()[2].end(), None),
        SweepHold::none()
    );
    let good_figs = TransferFigures {
        remaining_bytes: 32 * GIB,
        tiered_bytes: 5 * GIB,
        last_level_bytes: 27 * GIB,
        transfer_rate_bps: 781_250_000,
        log_rate_bps: 10 * MIB,
        file_write_rate_bps: 100 * MIB,
        sweep_write_rate_bps: 1_500 * MIB,
        receiver_apply_rate_bps: 150 * MIB,
        pin_budget_bytes: default_transfer_pin_bytes(32 * GIB),
        ..TransferFigures::default()
    };
    let good_cond = evaluate_conditions(&good_figs);
    assert!(good_cond.sweep_hold_eligible);

    let bad_figs = TransferFigures {
        remaining_bytes: 100 * GIB,
        transfer_rate_bps: MIN_TRANSFER_RATE_BPS,
        log_rate_bps: 200 * MIB,
        file_write_rate_bps: 800 * MIB,
        receiver_apply_rate_bps: 100 * MIB,
        pin_budget_bytes: 50 * GIB,
        ..TransferFigures::default()
    };
    let bad_cond = evaluate_conditions(&bad_figs);
    assert!(!bad_cond.sweep_hold_eligible);

    // Below D -> Inactive.
    let mut ctrl = SweepHoldController::new(0);
    let dec = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 99,
            pin_budget_bytes: 100,
            disk_free_bytes: Some(10 * GIB),
            store_reserves_bytes: GIB,
            conditions: &good_cond,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: false,
            runs_owed: 5,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert_eq!(dec, SweepHoldDecision::Inactive);

    // At D with runs_owed = 13 (< l0_hard - 2 = 14) -> Hold!
    let dec = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 2 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 100,
            pin_budget_bytes: 100,
            disk_free_bytes: Some(10 * GIB),
            store_reserves_bytes: GIB,
            conditions: &good_cond,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: false,
            runs_owed: DEFAULT_L0_HARD - 3,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert!(matches!(dec, SweepHoldDecision::Hold(ref h) if h.is_active()));

    // At runs_owed = 14 (l0_hard - 2): admission_bounded = true keeps holding!
    let dec_bounded = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 3 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 100,
            pin_budget_bytes: 100,
            disk_free_bytes: Some(10 * GIB),
            store_reserves_bytes: GIB,
            conditions: &good_cond,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: true,
            runs_owed: DEFAULT_L0_HARD - 2,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert!(matches!(dec_bounded, SweepHoldDecision::Hold(_)));

    // Uncounted backup (`admission_bounded = false`) at runs_owed = 14 -> Yields!
    let dec_yield = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 4 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 100,
            pin_budget_bytes: 100,
            disk_free_bytes: Some(10 * GIB),
            store_reserves_bytes: GIB,
            conditions: &good_cond,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: false,
            runs_owed: DEFAULT_L0_HARD - 2,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert_eq!(
        dec_yield,
        SweepHoldDecision::YieldPin(PinYieldReason::RunsOwedYield)
    );

    // Other yield reasons: DiskReserves, OutsideConditions, BodyTimeElapsed, PinMaxReached.
    let mut c_disk = SweepHoldController::new(0);
    assert_eq!(
        c_disk.evaluate(
            &layout,
            None,
            SweepHoldInput {
                now_ns: SEC_NS,
                acked_offset: 0,
                pin_only_bytes: 10,
                pin_budget_bytes: 100,
                disk_free_bytes: Some(GIB),
                store_reserves_bytes: GIB,
                conditions: &good_cond,
                pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
                admission_bounded: true,
                runs_owed: 0,
                l0_hard: DEFAULT_L0_HARD,
            }
        ),
        SweepHoldDecision::YieldPin(PinYieldReason::DiskReserves)
    );
    let mut c_out = SweepHoldController::new(0);
    assert_eq!(
        c_out.evaluate(
            &layout,
            None,
            SweepHoldInput {
                now_ns: SEC_NS,
                acked_offset: 0,
                pin_only_bytes: 100,
                pin_budget_bytes: 100,
                disk_free_bytes: None,
                store_reserves_bytes: 0,
                conditions: &bad_cond,
                pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
                admission_bounded: true,
                runs_owed: 0,
                l0_hard: DEFAULT_L0_HARD,
            }
        ),
        SweepHoldDecision::YieldPin(PinYieldReason::OutsideConditions)
    );
    let mut c_tx = SweepHoldController::new(0);
    let _ = c_tx.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 10 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 100,
            pin_budget_bytes: 100,
            disk_free_bytes: None,
            store_reserves_bytes: 0,
            conditions: &good_cond,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: true,
            runs_owed: 0,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert_eq!(
        c_tx.evaluate(
            &layout,
            None,
            SweepHoldInput {
                now_ns: 10 * SEC_NS + good_cond.body_time_ns,
                acked_offset: 0,
                pin_only_bytes: 100,
                pin_budget_bytes: 100,
                disk_free_bytes: None,
                store_reserves_bytes: 0,
                conditions: &good_cond,
                pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
                admission_bounded: true,
                runs_owed: 0,
                l0_hard: DEFAULT_L0_HARD,
            }
        ),
        SweepHoldDecision::YieldPin(PinYieldReason::BodyTimeElapsed)
    );
    let mut c_max = SweepHoldController::new(0);
    assert_eq!(
        c_max.evaluate(
            &layout,
            None,
            SweepHoldInput {
                now_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
                acked_offset: 0,
                pin_only_bytes: 100,
                pin_budget_bytes: 100,
                disk_free_bytes: None,
                store_reserves_bytes: 0,
                conditions: &good_cond,
                pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
                admission_bounded: true,
                runs_owed: 0,
                l0_hard: DEFAULT_L0_HARD,
            }
        ),
        SweepHoldDecision::YieldPin(PinYieldReason::PinMaxReached)
    );

    // Sender's `evaluate_sweep_hold` automatically drops its pin on yield.
    let live_empty = BTreeSet::new();
    let y = sender.evaluate_sweep_hold(SenderHoldCheck {
        now_ns: clock.now(),
        live_and_kept: &live_empty,
        disk_free_bytes: Some(0),
        store_reserves_bytes: 1,
        conditions: &good_cond,
        admission_bounded: true,
        runs_owed: 0,
        l0_hard: DEFAULT_L0_HARD,
    });
    assert_eq!(y, SweepHoldDecision::YieldPin(PinYieldReason::DiskReserves));
    assert!(sender.pinned_files().is_empty());
    assert!(matches!(
        sender.read_chunk(0, 16, clock.now()),
        Err(SenderError::PinYielded(PinYieldReason::DiskReserves))
    ));

    // DeviceScheduler honors wrapped & interval SweepHold while allowing sent ranges & non-sweeps.
    let mut sched = DeviceScheduler::new(4, 64 * 1024);
    let p_sent = mk_sweep_piece(1, 1, 0, true, Some(b"k20"), Some(b"k40"));
    let p_upper_unsent = mk_sweep_piece(1, 2, 1, true, Some(b"k40"), Some(b"k60"));
    let p_lower_unsent = mk_sweep_piece(1, 3, 2, true, Some(b"k00"), Some(b"k15"));
    let p_tiered = mk_sweep_piece(2, 1, 0, false, Some(b"k40"), Some(b"k90"));
    let wrapped = SweepHold::wrapped(b"k20".to_vec(), b"k40".to_vec());
    assert!(!wrapped.blocks(&p_sent));
    assert!(wrapped.blocks(&p_upper_unsent));
    assert!(wrapped.blocks(&p_lower_unsent));
    assert!(!wrapped.blocks(&p_tiered));

    let interval = SweepHold::interval(b"k10".to_vec(), b"k20".to_vec());
    assert!(!interval.blocks(&p_sent));
    assert!(interval.blocks(&p_lower_unsent));
    assert!(!interval.blocks(&p_upper_unsent));

    sched.set_sweep_hold(7, wrapped);
    sched.enqueue(7, p_upper_unsent);
    sched.enqueue(7, p_tiered);
    // Only the non-sweep tiered piece may start while the upper sweep piece is held!
    let (part, picked) = sched.pop_next(0).unwrap();
    assert_eq!((part, picked.id.boundary), (7, 2));
    assert!(sched.pop_next(0).is_none());
    sched.set_sweep_hold(7, SweepHold::none());
    let (_, picked2) = sched.pop_next(0).unwrap();
    assert_eq!(picked2.id.boundary, 1);

    // Inline DiskStore sweep hold setter/getter round-trip.
    src.set_sweep_hold(SweepHold::all());
    assert!(src.sweep_hold().is_active());
    src.set_sweep_hold(SweepHold::none());
    assert!(!src.sweep_hold().is_active());
}

// ---------------------------------------------------------------------------
// 9. Rate derivation, meter, WhenAble vs Now pacing, and all 5 end reasons
// ---------------------------------------------------------------------------

#[test]
fn rate_derivation_meter_when_able_and_now_pacing_with_all_five_ends() {
    let rec = DeviceRecord {
        rate: 6 * GB,
        source: RateSource::Stated,
        found_ms: 1,
        provisional: false,
        background_bytes: 0,
        lowered: 3 * GB,
        lowered_ms: 2,
    };
    assert_eq!(
        derive_transfer_rate_from_record(&rec, 12_500_000_000),
        750_000_000
    );
    assert_eq!(
        derive_transfer_rate(1_500_000_000, 0, 3_125_000_000),
        MIN_TRANSFER_RATE_BPS
    );
    assert_eq!(device_chunk_limit(1_999_999_999, true), 1);
    assert_eq!(device_chunk_limit(2_000_000_000, true), 4);
    assert_eq!(device_chunk_limit(1_000_000_000, false), 4);
    assert_eq!(
        device_queue_budget_bytes(3 * GB, 128 * 1024, DEFAULT_TRANSFER_QUEUE_TIME_NS),
        750_000
    );
    assert_eq!(
        default_repair_max_ns(64 * MIB, MIN_TRANSFER_RATE_BPS),
        10 * SEC_NS
    );
    assert_eq!(
        default_repair_max_ns(5 * GIB, MIN_TRANSFER_RATE_BPS),
        20 * SEC_NS
    );

    // TransferMeter enforces both window concurrency and byte rate.
    let mut meter = TransferMeter::new(10 * MIB, 2);
    assert_eq!(meter.try_acquire(0, MIB), MeterGrant::Granted);
    // Rate demands 100 ms before next chunk.
    assert_eq!(meter.try_acquire(0, MIB), MeterGrant::WaitRate(100_000_000));
    assert_eq!(meter.try_acquire(100_000_000, MIB), MeterGrant::Granted);
    // Window of 2 is now full even after rate recovers.
    assert_eq!(meter.try_acquire(500_000_000, MIB), MeterGrant::WindowFull);
    meter.complete(200_000_000, MIB);
    meter.complete(400_000_000, MIB);
    assert_eq!(meter.in_flight(), 0);
    assert_eq!(meter.completed_bytes(), 2 * MIB);
    assert_eq!(meter.measured_rate_bps(), Some(5 * MIB));

    // Default TransferMode is WhenAble.
    assert_eq!(TransferMode::default(), TransferMode::WhenAble);

    // Reference 100 GiB store on 3 GB/s device at full rate (a = w = 387,000 * 240 B/s):
    // r = 750 MB/s (~715 MiB/s), T_i = 1 GiB/s -> T_x + T_i ~= 243 s, total paced ~= 484 s.
    let full_3g_bps = 387_000 * 240;
    let figs_100g = TransferFigures {
        remaining_bytes: 100 * GIB,
        tiered_bytes: 17 * GIB,
        last_level_bytes: 83 * GIB,
        transfer_rate_bps: 750_000_000,
        install_rate_bps: DEFAULT_INSTALL_RATE_BPS,
        log_rate_bps: full_3g_bps,
        batch_bytes: 16 * 1024,
        file_write_rate_bps: 990_000_000,
        sweep_write_rate_bps: 1_100_000_000,
        log_room_batches: 685_857,
        log_room_bytes: 16 * GIB,
        tail_fetch_rate_bps: Some(full_3g_bps),
        receiver_apply_rate_bps: full_3g_bps,
        pin_budget_bytes: 50 * GIB,
        pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
        move_wait_ns: DEFAULT_MOVE_WAIT_NS,
        room_asked_bytes: 21 * GIB,
        room_given_bytes: 11 * GIB,
        cl1_offsets_enabled: true,
        exemption_active: true,
        floor_round_wait_secs: 60,
    };
    let rep = evaluate_conditions(&figs_100g);
    assert!(!rep.condition1_room);
    assert!(!rep.condition3_tail);
    assert!(!rep.condition4_rounds);
    assert!(rep.failing.contains(&FailingCondition::Room));
    assert!(rep.failing.contains(&FailingCondition::Tail));
    let plan = match rep.now_plan {
        NowPlan::Pace(p) => p,
        other => panic!("expected NowPlan::Pace, got {other:?}"),
    };
    assert!(plan.pace_tail);
    assert_eq!(plan.known_u_bps, Some(full_3g_bps));
    let paced_entries_s = plan.paced_rate_bps / 240;
    assert!(
        (190_000..=195_000).contains(&paced_entries_s),
        "paced entries/s = {paced_entries_s}"
    );
    let total_secs = plan.total_duration_ns / SEC_NS;
    assert!(
        (480..=490).contains(&total_secs),
        "total paced seconds = {total_secs}"
    );

    // 750 GiB store at full 3 GB/s rate with ample log room (`w_p = u/2`, total ~= 3,647 s)
    // exceeds `transfer_pin_max` (1 hour = 3,600 s) -> REFUSED!
    let mut figs_750g = figs_100g;
    figs_750g.remaining_bytes = 750 * GIB;
    figs_750g.log_room_bytes = 256 * GIB;
    figs_750g.log_room_batches = 20_000_000;
    figs_750g.room_given_bytes = 256 * GIB;
    let rep_750 = evaluate_conditions(&figs_750g);
    assert!(matches!(
        rep_750.now_plan,
        NowPlan::RefusedExceedsPinMax {
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            pace_tail: true,
            ..
        }
    ));

    // When only conditions 1 and 4 fail (condition 3 holds), tail is NOT paced.
    let mut figs_no_tail = figs_100g;
    figs_no_tail.log_rate_bps = 309_000 * 240;
    let rep_nt = evaluate_conditions(&figs_no_tail);
    assert!(rep_nt.condition3_tail);
    match rep_nt.now_plan {
        NowPlan::Pace(p) => {
            assert!(!p.pace_tail);
            assert_eq!(p.tail_ns, 0);
        }
        other => panic!("expected tail-unpaced plan, got {other:?}"),
    }

    // Without CL1, condition 4 is never offered even when c < r.
    let mut figs_no_cl1 = figs_100g;
    figs_no_cl1.file_write_rate_bps = 100 * MIB;
    figs_no_cl1.cl1_offsets_enabled = false;
    assert!(!evaluate_conditions(&figs_no_cl1).condition4_rounds);

    // WhenAbleTracker: move reports once per minute and times out at `move_wait`.
    let mut mv = WhenAbleTracker::new_move(0, DEFAULT_MOVE_WAIT_NS);
    assert!(matches!(
        mv.poll(30 * SEC_NS, &figs_100g),
        WhenAbleStatus::Waiting(None)
    ));
    match mv.poll(WAIT_REPORT_INTERVAL_NS, &figs_100g) {
        WhenAbleStatus::Waiting(Some(wr)) => {
            assert!(wr.is_move);
            assert!(matches!(wr.report.now_plan, NowPlan::Pace(_)));
        }
        other => panic!("expected minute wait report, got {other:?}"),
    }
    assert!(matches!(
        mv.poll(DEFAULT_MOVE_WAIT_NS, &figs_100g),
        WhenAbleStatus::TimedOut(_)
    ));

    // Member catch-up tracker NEVER times out even past `move_wait`, and proceeds once load drops.
    let mut cu = WhenAbleTracker::new_catch_up(0);
    assert!(matches!(
        cu.poll(10 * DEFAULT_MOVE_WAIT_NS, &figs_100g),
        WhenAbleStatus::Waiting(Some(_))
    ));
    let mut easy = figs_100g;
    easy.log_rate_bps = MIB;
    easy.file_write_rate_bps = 3 * MIB;
    assert!(matches!(
        cu.poll(11 * DEFAULT_MOVE_WAIT_NS, &easy),
        WhenAbleStatus::Proceed(_)
    ));

    // All FIVE TransferPacer end reasons, stopping `transfer_paced` refusals immediately.
    let burst = 1024;
    let small_plan = PacingPlan {
        paced_rate_bps: 1024,
        body_and_install_ns: 10 * SEC_NS,
        tail_ns: 10 * SEC_NS,
        total_duration_ns: 20 * SEC_NS,
        pace_tail: true,
        known_u_bps: Some(2048),
    };
    let exhaust_and_check_refusal = |p: &mut TransferPacer, t: u64| {
        assert!(p.admit(t, 1024)); // consumes initial burst
        assert!(!p.admit(t, 512)); // refused -> increments transfer_paced
        assert_eq!(p.refused_transfer_paced(), 1);
    };

    // 1. Completed
    let mut p1 = TransferPacer::start(small_plan, 5, 0, DEFAULT_TRANSFER_PIN_MAX_NS, burst);
    exhaust_and_check_refusal(&mut p1, 0);
    let o1 = p1.finish(5 * SEC_NS);
    assert_eq!(o1.reason, PacingEndReason::Completed);
    assert!(!o1.given_up);
    assert!(!p1.is_active());
    assert!(p1.admit(5 * SEC_NS, 10_000));
    assert_eq!(p1.refused_transfer_paced(), 1);

    // 2. StatedTimeElapsed (including lost remote backup source using passed end time)
    let mut p2 = TransferPacer::from_remote_grant(
        small_plan,
        5,
        0,
        15 * SEC_NS,
        DEFAULT_TRANSFER_PIN_MAX_NS,
        burst,
    );
    exhaust_and_check_refusal(&mut p2, 0);
    assert!(p2.admit(15 * SEC_NS, 10_000));
    let o2 = p2.outcome().unwrap();
    assert_eq!(o2.reason, PacingEndReason::StatedTimeElapsed);
    assert!(o2.given_up);
    assert_eq!(o2.plan.known_u_bps, Some(2048));
    assert_eq!(p2.refused_transfer_paced(), 1);

    // 3. PinMaxReached
    let mut p3 = TransferPacer::start(small_plan, 5, 0, 12 * SEC_NS, burst);
    exhaust_and_check_refusal(&mut p3, 0);
    let o3 = p3.check_time(12 * SEC_NS).unwrap();
    assert_eq!(o3.reason, PacingEndReason::PinMaxReached);
    assert!(o3.given_up);
    assert!(p3.admit(12 * SEC_NS, 10_000));
    assert_eq!(p3.refused_transfer_paced(), 1);

    // 4. ViewChanged
    let mut p4 = TransferPacer::start(small_plan, 5, 0, DEFAULT_TRANSFER_PIN_MAX_NS, burst);
    exhaust_and_check_refusal(&mut p4, 0);
    assert!(p4.on_view_change(SEC_NS, 5).is_none());
    let o4 = p4.on_view_change(2 * SEC_NS, 6).unwrap();
    assert_eq!(o4.reason, PacingEndReason::ViewChanged);
    assert!(o4.given_up);
    assert!(p4.admit(2 * SEC_NS, 10_000));
    assert_eq!(p4.refused_transfer_paced(), 1);

    // 5. StoreRestarted
    let mut p5 = TransferPacer::start(small_plan, 5, 0, DEFAULT_TRANSFER_PIN_MAX_NS, burst);
    exhaust_and_check_refusal(&mut p5, 0);
    let o5 = p5.on_store_restart(3 * SEC_NS);
    assert_eq!(o5.reason, PacingEndReason::StoreRestarted);
    assert!(o5.given_up);
    assert!(p5.admit(3 * SEC_NS, 10_000));
    assert_eq!(p5.refused_transfer_paced(), 1);

    // RoundTracker exemption narrowing & floor round formula.
    let mut rt = RoundTracker::new();
    assert_eq!(
        rt.record_lost_round(1000, 500),
        RoundDecision::ImmediateExempt
    );
    assert_eq!(
        rt.record_lost_round(800, 500),
        RoundDecision::ImmediateExempt
    ); // shrank
    assert!(!rt.cannot_converge());
    assert_eq!(
        rt.record_lost_round(800, 500),
        RoundDecision::ImmediateExempt
    ); // non-shrinking #1
    assert_eq!(
        rt.record_lost_round(900, 500),
        RoundDecision::ImmediateExempt
    ); // non-shrinking #2
    assert!(rt.cannot_converge());
    assert_eq!(
        rt.record_lost_round(950, 500),
        RoundDecision::Spaced {
            non_shrinking_streak: 3,
            held_check_failed: false,
        }
    );
    let mut rt2 = RoundTracker::new();
    rt2.mark_held_check_failed();
    assert_eq!(
        rt2.record_lost_round(500, 500),
        RoundDecision::Spaced {
            non_shrinking_streak: 0,
            held_check_failed: true,
        }
    );
    // Floor round at c/r = 0.5, wait 60 s: 60 * c / (1 - 0.5) = 120 * c.
    assert_eq!(floor_round_bytes(10 * MIB, 20 * MIB, 60), Some(1200 * MIB));
    assert_eq!(floor_round_bytes(20 * MIB, 20 * MIB, 60), None);
}

// ---------------------------------------------------------------------------
// 10. CL5 compares reports up to 64 seals back
// ---------------------------------------------------------------------------

#[test]
fn cl5_compares_reports_up_to_sixty_four_seals_back() {
    let hash_for = |b: u64| -> [u8; SEAL_HASH_LEN] {
        let mut h = [0u8; SEAL_HASH_LEN];
        h[0..8].copy_from_slice(&b.to_le_bytes());
        h[8..16].copy_from_slice(&(b.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
        h
    };
    let report_for = |b: u64, h: [u8; SEAL_HASH_LEN]| StorePositionReport {
        applied: b * 100,
        runs_owed: 0,
        sealed_boundary: b,
        sealed_position: b * 100,
        seal_hash: h,
        flags: StorePositionReport::FLAG_HAS_TABLES,
    };

    let mut cmp = Cl5Comparator::new();
    for b in 1..=80u64 {
        assert!(cmp.record_local_seal(b, hash_for(b)).is_empty());
    }
    // Ring keeps the 64 newest seals: boundaries 17..=80.
    assert_eq!(cmp.ring().len(), 64);

    // No-tables report and unsealed boundary 0 report.
    assert_eq!(
        cmp.observe_peer(1, StorePositionReport::NONE),
        Cl5Outcome::NoTables
    );
    assert_eq!(
        cmp.observe_peer(1, report_for(0, [0; 16])),
        Cl5Outcome::NothingSealedYet
    );

    // Held back by 40 seals (boundary 40): match passes, 1-byte flip is flagged naming peer.
    assert_eq!(
        cmp.observe_peer(2, report_for(40, hash_for(40))),
        Cl5Outcome::Match { boundary: 40 }
    );
    let mut flipped_40 = hash_for(40);
    flipped_40[7] ^= 0x01;
    let mismatch = cmp.observe_peer(2, report_for(40, flipped_40));
    assert!(matches!(
        mismatch,
        Cl5Outcome::Mismatch(d) if d.peer == 2 && d.boundary == 40 && d.local == hash_for(40) && d.remote == flipped_40
    ));
    assert_eq!(cmp.mismatch_reports(), 1);
    assert_eq!(cmp.divergences().len(), 1);

    // Exact 64th-oldest boundary in ring (boundary 17 = 63 back from 80) is still compared.
    assert_eq!(
        cmp.observe_peer(3, report_for(17, hash_for(17))),
        Cl5Outcome::Match { boundary: 17 }
    );

    // Boundary 16 (64 back, just evicted) and boundary 10 (70 back): UNCOMPARED, NEVER mismatch!
    let mut bad_16 = hash_for(16);
    bad_16[0] ^= 0xFF;
    assert_eq!(
        cmp.observe_peer(4, report_for(16, bad_16)),
        Cl5Outcome::Uncompared {
            peer: 4,
            boundary: 16,
        }
    );
    let mut bad_10 = hash_for(10);
    bad_10[15] ^= 0xFF;
    assert_eq!(
        cmp.observe_peer(4, report_for(10, bad_10)),
        Cl5Outcome::Uncompared {
            peer: 4,
            boundary: 10,
        }
    );
    assert_eq!(cmp.uncompared_reports(), 2);
    assert_eq!(cmp.uncompared_by_peer().get(&4), Some(&2));
    assert_eq!(
        cmp.mismatch_reports(),
        1,
        "evicted reports must never be counted as mismatches"
    );

    // Peer ahead of primary buffers at most 4 reports and resolves them once local seals arrive.
    for future_b in 81..=85u64 {
        let mut h = hash_for(future_b);
        if future_b == 84 {
            h[3] ^= 0x08; // inject divergence at 84
        }
        assert_eq!(
            cmp.observe_peer(5, report_for(future_b, h)),
            Cl5Outcome::PendingLocalSeal { boundary: future_b }
        );
    }
    assert_eq!(cmp.pending_count(5), CL5_REPORT_HISTORY_PER_PEER);
    // 81 was evicted from peer 5's 4-slot queue; 82..=85 remain.
    assert!(cmp.record_local_seal(81, hash_for(81)).is_empty());
    let r82 = cmp.record_local_seal(82, hash_for(82));
    assert_eq!(r82, vec![(5, Cl5Outcome::Match { boundary: 82 })]);
    let r83 = cmp.record_local_seal(83, hash_for(83));
    assert_eq!(r83, vec![(5, Cl5Outcome::Match { boundary: 83 })]);
    let r84 = cmp.record_local_seal(84, hash_for(84));
    assert!(matches!(
        r84.as_slice(),
        [(5, Cl5Outcome::Mismatch(d))] if d.peer == 5 && d.boundary == 84
    ));
    let r85 = cmp.record_local_seal(85, hash_for(85));
    assert_eq!(r85, vec![(5, Cl5Outcome::Match { boundary: 85 })]);
    assert_eq!(cmp.pending_count(5), 0);
    assert_eq!(cmp.mismatch_reports(), 2);

    // End-to-end check against real DiskStore seal hash & oldest kept seal position.
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let disk = SimDisk::new(80, (*clock).clone());
    let mut store = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        test_config(&tables, 4096, 500),
        clock,
        1_000,
    )
    .unwrap();
    let initial = store.store_position_report(false);
    assert!(initial.has_tables());
    assert!(!initial.is_receiving());
    assert_eq!(initial.sealed_boundary, 0);
    assert_eq!(store.oldest_kept_seal_position(), 0);
    assert!(store.store_position_report(true).is_receiving());

    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut store, &mut oracle, &mut lsn, 0, b"c1");
    let p1 = store.position().0;
    let (_, file_hash) = checkpoint::read_seal(&*disk.dir("part"), b1, Reads::Direct).unwrap();
    let rep1 = store.store_position_report(false);
    assert_eq!(rep1.sealed_boundary, b1);
    assert_eq!(rep1.sealed_position, p1);
    assert_eq!(rep1.seal_hash, file_hash);
    assert_eq!(store.oldest_kept_seal_position(), p1);

    let b2 = populate_phase(&mut store, &mut oracle, &mut lsn, 1, b"c2");
    assert!(b2 > b1);
    assert_eq!(store.oldest_kept_seal_position(), p1);
    let _b3 = populate_phase(&mut store, &mut oracle, &mut lsn, 2, b"c3");
    assert!(store.oldest_kept_seal_position() > p1);
}

// ---------------------------------------------------------------------------
// 11. Post-rename StorageFull retry & split-header probe expansion retry
// ---------------------------------------------------------------------------

#[test]
fn post_rename_storage_full_and_split_header_probe_are_retryable() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let src_disk = SimDisk::new(90, (*clock).clone());
    let mut cfg = test_config(&tables, 64 * 1024, 500);
    cfg.settings.tier_ratio = 6;
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"retry-post-rename");
    let mut sender = src
        .open_transfer_sender(b, SenderConfig::default())
        .unwrap();
    let layout = sender.layout().clone();
    let stream = collect_full_stream(&mut sender, 16_384, clock.now());

    // (a) Fail `progress.note.tmp` write with `StorageFull` RIGHT AFTER renaming
    //     `seal.part -> seal.bin`, `intent.part -> intent.bin`, and `<run>.part -> <run>`
    //     when `already > 0`; every retry must succeed without halting with `NotFound`.
    {
        let dst_disk = SimDisk::new(91, (*clock).clone());
        let state = FaultState::new();
        let dir = CountingFaultDir::wrap(dst_disk.dir("part"), state.clone());
        let mut recv = TransferReceiver::begin(
            dir,
            src.settings().clone(),
            layout.total,
            ReceiverConfig::default(),
            None,
        )
        .unwrap();

        let arm_note_full = || {
            let mut st = state.lock().unwrap();
            st.armed_after_writes = 0;
            st.only_file = Some("progress.note.tmp".into());
            st.mode = FaultMode::FailWrite(io::ErrorKind::StorageFull);
        };

        // Seal: deliver header first (`already = 32 > 0`), then fail note save after rename.
        let seal_end = layout.seal_len as usize;
        assert!(seal_end > 32);
        recv.write_chunk(0, &stream[..32]).unwrap();
        arm_note_full();
        assert!(matches!(
            recv.write_chunk(32, &stream[32..seal_end]),
            Err(ReceiverError::StorageFull(_))
        ));
        assert!(!recv.is_halted());
        assert!(!recv.progress().seal_verified);
        let inc = dst_disk
            .dir("part")
            .open_subdir(INCOMING_SUBDIR)
            .unwrap()
            .unwrap();
        assert!(!inc.exists("seal.part").unwrap());
        assert!(inc.exists("seal.bin").unwrap());
        recv.write_chunk(32, &stream[32..seal_end]).unwrap();
        assert!(recv.progress().seal_verified);

        // Intent: deliver header first (`already = 32 > 0`), then fail note save after rename.
        let int_end = layout.runs_start() as usize;
        assert!(int_end - seal_end > 32);
        recv.write_chunk(layout.seal_len, &stream[seal_end..seal_end + 32])
            .unwrap();
        arm_note_full();
        assert!(matches!(
            recv.write_chunk(layout.seal_len + 32, &stream[seal_end + 32..int_end]),
            Err(ReceiverError::StorageFull(_))
        ));
        assert!(!recv.is_halted());
        assert!(!recv.progress().intent_verified);
        assert!(!inc.exists("intent.part").unwrap());
        assert!(inc.exists("intent.bin").unwrap());
        recv.write_chunk(layout.seal_len + 32, &stream[seal_end + 32..int_end])
            .unwrap();
        assert!(recv.progress().intent_verified);

        // First run: deliver prefix (`file_off = 512 > 0`), then fail note save after rename.
        let run0 = &layout.run_segments()[0];
        let run0_id = run0.as_run().unwrap().id;
        let r0_start = run0.offset as usize;
        let r0_end = run0.end() as usize;
        recv.write_chunk(run0.offset, &stream[r0_start..r0_start + 512])
            .unwrap();
        arm_note_full();
        assert!(matches!(
            recv.write_chunk(run0.offset + 512, &stream[r0_start + 512..r0_end]),
            Err(ReceiverError::StorageFull(_))
        ));
        assert!(!recv.is_halted());
        assert!(!recv.progress().staged_files.contains(&run0_id));
        assert!(
            !inc.exists(&format!("{}.part", run0_id.file_name()))
                .unwrap()
        );
        assert!(inc.exists(&run0_id.file_name()).unwrap());
        recv.write_chunk(run0.offset + 512, &stream[r0_start + 512..r0_end])
            .unwrap();
        assert!(recv.progress().staged_files.contains(&run0_id));

        // Finish any remaining bytes, install, and verify parity.
        while !recv.is_ready_to_install() {
            let off = recv.next_offset() as usize;
            let end = (off + 8192).min(stream.len());
            recv.write_chunk(off as u64, &stream[off..end]).unwrap();
        }
        recv.install(&*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
        let reopened = DiskStore::open(
            dst_disk.dir("part"),
            dst_disk.dir("dev"),
            &tables,
            cfg.clone(),
            clock.clone(),
            2_000,
        )
        .unwrap();
        assert_store_parity(&reopened, &oracle, &src);
    }

    // (b) Split 16+16 B seal header probe expansion failing with `InsufficientDiskRoom`
    //     truncates `seal.part` back to 16 B so retrying once space is freed succeeds.
    {
        let dst_disk = SimDisk::new(92, (*clock).clone());
        let ledger = Arc::new(DiskRoomLedger::new(layout.total + 1024, 0));
        let blocker = ledger.alloc_stream_id();
        // Leave exactly 32 B free so initial `seal_probe_bytes: 32` fits, while
        // expanding to `seal_len - 32` fails until `blocker` releases room.
        assert!(layout.seal_len > 64);
        ledger
            .set_reservation(blocker, layout.total + 1024 - 32)
            .unwrap();

        let mut recv = TransferReceiver::begin(
            dst_disk.dir("part"),
            src.settings().clone(),
            layout.total,
            ReceiverConfig {
                allow_seal_probe_before_reserve: true,
                seal_probe_bytes: 32,
                ..ReceiverConfig::default()
            },
            Some(ledger.clone()),
        )
        .unwrap();
        recv.write_chunk(0, &stream[..16]).unwrap();
        assert!(matches!(
            recv.write_chunk(16, &stream[16..32]),
            Err(ReceiverError::InsufficientDiskRoom(_))
        ));
        assert!(!recv.is_halted());
        assert_eq!(recv.next_offset(), 16);
        let inc = dst_disk
            .dir("part")
            .open_subdir(INCOMING_SUBDIR)
            .unwrap()
            .unwrap();
        assert_eq!(inc.open("seal.part").unwrap().len().unwrap(), 16);

        // Release blocker and retry from offset 16 cleanly.
        ledger.release(blocker);
        recv.write_chunk(16, &stream[16..32]).unwrap();
        assert_eq!(recv.next_offset(), 32);

        // Also confirm `cancel()` cleans up transfer-owned `<run>.xfer.tmp` files in
        // `live_dir` while leaving a concurrent scrub `<run>.tmp` untouched.
        let run_name = layout.run_segments()[0].as_run().unwrap().id.file_name();
        let stray_xfer_tmp = format!("{run_name}{PROMOTE_TEMP_SUFFIX}");
        let scrub_tmp = format!("{run_name}.tmp");
        {
            let mut f = dst_disk.dir("part").create(&stray_xfer_tmp).unwrap();
            f.write_at(0, b"partial-promote").unwrap();
            f.sync().unwrap();
        }
        {
            let mut f = dst_disk.dir("part").create(&scrub_tmp).unwrap();
            f.write_at(0, b"concurrent-scrub").unwrap();
            f.sync().unwrap();
        }
        recv.cancel().unwrap();
        assert!(!dst_disk.dir("part").exists(&stray_xfer_tmp).unwrap());
        assert!(dst_disk.dir("part").exists(&scrub_tmp).unwrap());
        let scrub_file = dst_disk.dir("part").open(&scrub_tmp).unwrap();
        assert_eq!(scrub_file.len().unwrap(), b"concurrent-scrub".len() as u64);
    }
}

// ---------------------------------------------------------------------------
// 12. Wrapped extra_spans straddling tail boundary & zero-pin guard
// ---------------------------------------------------------------------------

#[test]
fn wrapped_extra_span_straddling_tail_boundary_holds_conservatively() {
    let tables = sample_tables();
    let settings = test_settings(&tables, 64 * 1024, 500);
    let f_lo = FileId::new(1, 0, 0).unwrap();
    let f_mid = FileId::new(1, 0, 1).unwrap();
    let f_hi = FileId::new(1, 0, 2).unwrap();
    let f_new = FileId::new(2, 1, 0).unwrap();

    let seal = Seal {
        settings: settings.clone(),
        boundary: 2,
        position: 200,
        files: [f_lo, f_mid, f_hi, f_new]
            .into_iter()
            .map(|id| SealedFile {
                id,
                level: 2,
                len: 4096,
                footer_hash: [id.index() as u8; 32],
            })
            .collect(),
    };
    let mk = |id, fk: &[u8], lk: &[u8]| KnownFile {
        id,
        level: 2,
        len: 4096,
        first_key: fk.to_vec(),
        last_key: lk.to_vec(),
        counts: Counts::default(),
    };
    let intent = Intent {
        settings,
        boundary: 2,
        position: 200,
        places: vec![Vec::new(), b"k20".to_vec(), Vec::new()],
        merges: Vec::new(),
        files: vec![
            mk(f_lo, b"k00", b"k19"),
            mk(f_mid, b"k20", b"k39"),
            mk(f_hi, b"k40", b"k59"),
        ],
        pieces: Vec::new(),
        small: Vec::new(),
    };
    let layout = StreamLayout::from_seal_and_intent(128, 128, &seal, &intent).unwrap();
    let after_mid = layout.find_run(f_mid).unwrap().end();
    let after_hi = layout.find_run(f_hi).unwrap().end();

    // Post-intent run starts below `tail_lo` (`k20`) and ends inside the sent `[k20, k40)` window.
    let mut straddle = BTreeMap::new();
    straddle.insert(f_new, (b"k10".to_vec(), b"k25".to_vec()));
    assert_eq!(
        layout.unsent_sweep_hold(after_mid, Some(&straddle)),
        SweepHold::all()
    );
    // In prefix phase (`[k00, k20)` unsent), `lk = k25 >= tail_lo` must extend hold to `[k00, inf)`.
    assert_eq!(
        layout.unsent_sweep_hold(after_hi, Some(&straddle)),
        SweepHold::from_key(b"k00".to_vec())
    );

    // Zero pin-only bytes never activates a sweep hold even when `pin_budget_bytes == 0`.
    let cond = evaluate_conditions(&TransferFigures {
        remaining_bytes: GIB,
        transfer_rate_bps: MIN_TRANSFER_RATE_BPS,
        receiver_apply_rate_bps: 100 * MIB,
        ..TransferFigures::default()
    });
    let mut ctrl = SweepHoldController::new(0);
    assert_eq!(
        ctrl.evaluate(
            &layout,
            Some(&straddle),
            SweepHoldInput {
                now_ns: SEC_NS,
                acked_offset: 0,
                pin_only_bytes: 0,
                pin_budget_bytes: 0,
                disk_free_bytes: None,
                store_reserves_bytes: 0,
                conditions: &cond,
                pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
                admission_bounded: true,
                runs_owed: 0,
                l0_hard: DEFAULT_L0_HARD,
            }
        ),
        SweepHoldDecision::Inactive
    );
}

// ---------------------------------------------------------------------------
// 13. External pin expiry, sender open pin cleanup, & PruneSuperseded protection
// ---------------------------------------------------------------------------

#[test]
fn external_pin_expiry_and_prune_superseded_respect_peer_leases() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(100 * SEC_NS));
    let src_disk = SimDisk::new(93, (*clock).clone());
    let dst_disk = SimDisk::new(94, (*clock).clone());
    let mut cfg = test_config(&tables, 64 * 1024, 500);
    cfg.settings.tier_ratio = 2;
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"p-b1");

    // External `expire_stale` eviction makes active sender fail with `PinExpired`.
    let mut snd = src
        .open_transfer_sender(
            b1,
            SenderConfig {
                transfer_hold_ns: 60 * SEC_NS,
                transfer_pin_max_ns: 300 * SEC_NS,
                ..SenderConfig::default()
            },
        )
        .unwrap();
    let evicted = src.transfer_pins().expire_stale(clock.now() + 60 * SEC_NS);
    assert_eq!(evicted.len(), 1);
    assert!(matches!(
        snd.read_chunk(0, 32, clock.now() + 10 * SEC_NS),
        Err(SenderError::PinExpired)
    ));
    assert_eq!(src.transfer_pins().active_leases(), 0);

    // Install b1 on `dst_disk`, open a concurrent sender pinning b1, then install a
    // newer checkpoint b2 with `PruneSuperseded` sharing the same `TransferPinRegistry`:
    // b1's seal, intent, and pinned run files must survive pruning!
    {
        let mut s1 = src
            .open_transfer_sender(b1, SenderConfig::default())
            .unwrap();
        let mut r1 = TransferReceiver::begin(
            dst_disk.dir("part"),
            src.settings().clone(),
            s1.total(),
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        transfer_all(&mut s1, &mut r1, 16_384, &clock);
        r1.install(&*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
    }
    let dst_reg = Arc::new(TransferPinRegistry::new());
    let dst_sender_b1 = TransferSender::open(
        dst_disk.dir("part"),
        b1,
        Reads::Direct,
        SenderConfig::default(),
        dst_reg.clone(),
        clock.now(),
    )
    .unwrap();
    let b1_files: Vec<FileId> = dst_sender_b1.seal().files.iter().map(|f| f.id).collect();
    assert!(!b1_files.is_empty());

    let _ = populate_phase(&mut src, &mut oracle, &mut lsn, 1, b"p-mid");
    let b2 = populate_phase(&mut src, &mut oracle, &mut lsn, 2, b"p-b2");
    let mut s2 = src
        .open_transfer_sender(b2, SenderConfig::default())
        .unwrap();
    let mut r2 = TransferReceiver::begin(
        dst_disk.dir("part"),
        src.settings().clone(),
        s2.total(),
        ReceiverConfig {
            pin_registry: Some(dst_reg.clone()),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap();
    transfer_all(&mut s2, &mut r2, 16_384, &clock);
    let out = r2
        .install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    assert!(dst_disk.dir("part").exists(&seal_file_name(b1)).unwrap());
    for id in &b1_files {
        assert!(!out.removed_runs.contains(id));
        assert!(dst_disk.dir("part").exists(&id.file_name()).unwrap());
    }
    drop(dst_sender_b1);
    assert_eq!(dst_reg.active_leases(), 0);

    // If a run file vanished before `TransferSender::open` finishes, open refuses with
    // `NotSealed` and drops its temporary pin lease cleanly.
    let gone_id = b1_files[0];
    if !s2.seal().files.iter().any(|f| f.id == gone_id) {
        dst_disk.dir("part").remove(&gone_id.file_name()).unwrap();
        assert!(matches!(
            TransferSender::open(
                dst_disk.dir("part"),
                b1,
                Reads::Direct,
                SenderConfig::default(),
                dst_reg.clone(),
                clock.now(),
            ),
            Err(SenderError::NotSealed(x)) if x == b1
        ));
        assert_eq!(dst_reg.active_leases(), 0);
    }
}

// ---------------------------------------------------------------------------
// 14. Oversized TransferPacer commands & bounded deduplicated CL5 divergences
// ---------------------------------------------------------------------------

#[test]
fn transfer_pacer_admits_oversized_when_full_and_cl5_dedups_and_bounds_divergences() {
    let plan = PacingPlan {
        paced_rate_bps: 1024,
        body_and_install_ns: 10 * SEC_NS,
        tail_ns: 0,
        total_duration_ns: 10 * SEC_NS,
        pace_tail: false,
        known_u_bps: None,
    };
    let mut pacer = TransferPacer::start(plan, 1, 0, DEFAULT_TRANSFER_PIN_MAX_NS, 1024);
    // Bucket starts full at 1024 B: a 2048 B command is admitted once with 1 s excess debt.
    assert!(pacer.admit(0, 2048));
    assert!(!pacer.admit(SEC_NS, 1));
    assert_eq!(pacer.refused_transfer_paced(), 1);
    // After the 1 s debt plus 1 s refill (t = 2 s), bucket holds 1024 B again.
    assert!(pacer.admit(2 * SEC_NS, 1024));

    // Repeated identical mismatches are counted in `mismatch_reports()` without growing `divergences()`.
    let mut cmp = Cl5Comparator::new();
    cmp.record_local_seal(1, [0x11; SEAL_HASH_LEN]);
    let bad = StorePositionReport {
        applied: 10,
        runs_owed: 0,
        sealed_boundary: 1,
        sealed_position: 10,
        seal_hash: [0x22; SEAL_HASH_LEN],
        flags: StorePositionReport::FLAG_HAS_TABLES,
    };
    for _ in 0..10 {
        assert!(matches!(cmp.observe_peer(7, bad), Cl5Outcome::Mismatch(_)));
    }
    assert_eq!(cmp.mismatch_reports(), 10);
    assert_eq!(cmp.divergences().len(), 1);

    // Distinct divergences exceeding `CL5_MAX_DIVERGENCES` stay capped at `CL5_MAX_DIVERGENCES`.
    for i in 0..(CL5_MAX_DIVERGENCES + 25) {
        let mut h = [0u8; SEAL_HASH_LEN];
        h[0..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
        let rep = StorePositionReport {
            seal_hash: h,
            ..bad
        };
        assert!(matches!(cmp.observe_peer(8, rep), Cl5Outcome::Mismatch(_)));
    }
    assert_eq!(cmp.divergences().len(), CL5_MAX_DIVERGENCES);
}

// ---------------------------------------------------------------------------
// 15. SweepHoldController round T_x anchoring across mid-round shifts & dips
// ---------------------------------------------------------------------------

#[test]
fn sweep_hold_controller_anchors_round_tx_across_mid_round_changes_and_dips() {
    let tables = sample_tables();
    let settings = test_settings(&tables, 64 * 1024, 500);
    let f0 = FileId::new(1, 0, 0).unwrap();
    let f1 = FileId::new(1, 0, 1).unwrap();
    let seal = Seal {
        settings: settings.clone(),
        boundary: 1,
        position: 100,
        files: [f0, f1]
            .into_iter()
            .map(|id| SealedFile {
                id,
                level: 2,
                len: 4096,
                footer_hash: [id.index() as u8; 32],
            })
            .collect(),
    };
    let intent = Intent {
        settings,
        boundary: 1,
        position: 100,
        places: vec![Vec::new(), Vec::new(), Vec::new()],
        merges: Vec::new(),
        files: vec![
            KnownFile {
                id: f0,
                level: 2,
                len: 4096,
                first_key: b"k00".to_vec(),
                last_key: b"k20".to_vec(),
                counts: Counts::default(),
            },
            KnownFile {
                id: f1,
                level: 2,
                len: 4096,
                first_key: b"k30".to_vec(),
                last_key: b"k50".to_vec(),
                counts: Counts::default(),
            },
        ],
        pieces: Vec::new(),
        small: Vec::new(),
    };
    let layout = StreamLayout::from_seal_and_intent(64, 64, &seal, &intent).unwrap();

    // Round starts with S = 10 GiB at r = 1 GiB/s -> initial T_x = 10 s.
    let cond_initial = evaluate_conditions(&TransferFigures {
        remaining_bytes: 10 * GIB,
        transfer_rate_bps: GIB,
        receiver_apply_rate_bps: 100 * MIB,
        ..TransferFigures::default()
    });
    assert_eq!(cond_initial.body_time_ns, 10 * SEC_NS);
    assert!(cond_initial.sweep_hold_eligible);

    // Mid-round recomputation with shrunk remaining bytes (T_x = 4 s) and inflated rate drop (T_x = 30 s).
    let cond_shrunk = evaluate_conditions(&TransferFigures {
        remaining_bytes: 4 * GIB,
        transfer_rate_bps: GIB,
        receiver_apply_rate_bps: 100 * MIB,
        ..TransferFigures::default()
    });
    assert_eq!(cond_shrunk.body_time_ns, 4 * SEC_NS);
    let cond_inflated = evaluate_conditions(&TransferFigures {
        remaining_bytes: 30 * GIB,
        transfer_rate_bps: GIB,
        receiver_apply_rate_bps: 100 * MIB,
        ..TransferFigures::default()
    });
    assert_eq!(cond_inflated.body_time_ns, 30 * SEC_NS);

    let mut ctrl = SweepHoldController::with_round_tx(0, cond_initial.body_time_ns);
    assert_eq!(ctrl.round_tx_ns(), Some(10 * SEC_NS));
    // Re-anchoring mid-round is ignored.
    ctrl.anchor_round_tx(30 * SEC_NS);
    assert_eq!(ctrl.round_tx_ns(), Some(10 * SEC_NS));

    // Engage hold at t = 2 s.
    let d1 = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 2 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 100,
            pin_budget_bytes: 100,
            disk_free_bytes: None,
            store_reserves_bytes: 0,
            conditions: &cond_initial,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: true,
            runs_owed: 0,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert!(matches!(d1, SweepHoldDecision::Hold(ref h) if h.is_active()));

    // At t = 7 s (5 s held): even when mid-round `conditions.body_time_ns` shrank to 4 s,
    // the hold stays anchored to the round's initial 10 s ceiling.
    let d2 = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 7 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 100,
            pin_budget_bytes: 100,
            disk_free_bytes: None,
            store_reserves_bytes: 0,
            conditions: &cond_shrunk,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: true,
            runs_owed: 0,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert!(matches!(d2, SweepHoldDecision::Hold(_)));
    assert_eq!(ctrl.total_hold_ns(7 * SEC_NS), 5 * SEC_NS);

    // Transient dip below D at t = 8 s pauses the hold at 6 s cumulative.
    let d3 = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 8 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 50,
            pin_budget_bytes: 100,
            disk_free_bytes: None,
            store_reserves_bytes: 0,
            conditions: &cond_inflated,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: true,
            runs_owed: 0,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert_eq!(d3, SweepHoldDecision::Inactive);
    assert_eq!(ctrl.total_hold_ns(12 * SEC_NS), 6 * SEC_NS);

    // Re-engaging at t = 12 s with an inflated 30 s mid-round `conditions.body_time_ns`
    // only has 4 s left of the anchored 10 s round budget, yielding at t = 16 s.
    let d4 = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 12 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 100,
            pin_budget_bytes: 100,
            disk_free_bytes: None,
            store_reserves_bytes: 0,
            conditions: &cond_inflated,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: true,
            runs_owed: 0,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert!(matches!(d4, SweepHoldDecision::Hold(_)));
    let d5 = ctrl.evaluate(
        &layout,
        None,
        SweepHoldInput {
            now_ns: 16 * SEC_NS,
            acked_offset: 0,
            pin_only_bytes: 100,
            pin_budget_bytes: 100,
            disk_free_bytes: None,
            store_reserves_bytes: 0,
            conditions: &cond_inflated,
            pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
            admission_bounded: true,
            runs_owed: 0,
            l0_hard: DEFAULT_L0_HARD,
        },
    );
    assert_eq!(
        d5,
        SweepHoldDecision::YieldPin(PinYieldReason::BodyTimeElapsed)
    );
    assert_eq!(ctrl.total_hold_ns(20 * SEC_NS), 10 * SEC_NS);

    // Also verify first-call anchoring when created via `SweepHoldController::new(0)`
    // even if the very first evaluation had `pin_only_bytes == 0`.
    let mut auto_ctrl = SweepHoldController::new(0);
    assert_eq!(
        auto_ctrl.evaluate(
            &layout,
            None,
            SweepHoldInput {
                now_ns: SEC_NS,
                acked_offset: 0,
                pin_only_bytes: 0,
                pin_budget_bytes: 0,
                disk_free_bytes: None,
                store_reserves_bytes: 0,
                conditions: &cond_initial,
                pin_max_ns: DEFAULT_TRANSFER_PIN_MAX_NS,
                admission_bounded: true,
                runs_owed: 0,
                l0_hard: DEFAULT_L0_HARD,
            },
        ),
        SweepHoldDecision::Inactive
    );
    assert_eq!(auto_ctrl.round_tx_ns(), Some(10 * SEC_NS));
}

struct NoCrossRenameDir {
    inner: Arc<dyn Dir>,
}

impl NoCrossRenameDir {
    fn wrap(inner: Arc<dyn Dir>) -> Arc<dyn Dir> {
        Arc::new(NoCrossRenameDir { inner })
    }
}

impl Dir for NoCrossRenameDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.open(name)
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.create(name)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(NoCrossRenameDir::wrap(self.inner.subdir(name)?))
    }
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self.inner.open_subdir(name)?.map(NoCrossRenameDir::wrap))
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

#[test]
fn capped_dir_and_ledger_install_past_half_disk_consume_written_bytes_and_reserve_install_room() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(SEC_NS));
    let src_disk = SimDisk::new(3410, (*clock).clone());
    let mut cfg = test_config(&tables, 64 * 1024, 500);
    cfg.settings.tier_ratio = 6; // Keep three distinct L0 runs unmerged.
    let mut src = DiskStore::open(
        src_disk.dir("part"),
        src_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let _ = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"c0");
    let _ = populate_phase(&mut src, &mut oracle, &mut lsn, 1, b"c1");
    let b3 = populate_phase(&mut src, &mut oracle, &mut lsn, 2, b"c2");

    let mut sender = src
        .open_transfer_sender(b3, SenderConfig::default())
        .unwrap();
    assert!(sender.seal().files.len() >= 3);
    let run_bytes: u64 = sender.seal().files.iter().map(|f| f.len).sum();
    let max_run_len: u64 = sender.seal().files.iter().map(|f| f.len).max().unwrap_or(0);
    let meta_bytes = sender.layout().runs_start();
    let stream_total = sender.total();

    // Pick `n_bytes` so `run_bytes` is a little over `N / 2` (`2 * run_bytes > N`),
    // while `stream_total` plus progress-note overhead fits comfortably inside `N`.
    let n_bytes = (run_bytes * 9 / 5).max(stream_total + 4096);
    assert!(
        run_bytes > n_bytes / 2 && run_bytes * 2 > n_bytes,
        "run_bytes={run_bytes}, n_bytes={n_bytes}, stream_total={stream_total}"
    );

    // (a) Rename-capable Dir (`SimDir`) capped at `N` bytes + ledger capped at `N` bytes:
    //     promotes by cross-directory rename without `StorageFull`, and consumes written bytes.
    let dst_disk = SimDisk::new(3411, (*clock).clone());
    let p0_dir = dst_disk.dir("p0");
    let p1_dir = dst_disk.dir("p1");
    dst_disk.set_room(Some(n_bytes));
    let ledger = Arc::new(DiskRoomLedger::new(n_bytes, 0));

    let mut recv1 = TransferReceiver::begin(
        p0_dir.clone(),
        src.settings().clone(),
        stream_total,
        ReceiverConfig {
            expected_seal_hash: Some(sender.seal_hash()),
            ..ReceiverConfig::default()
        },
        Some(ledger.clone()),
    )
    .unwrap();
    assert_eq!(recv1.reserved_bytes(), stream_total);
    transfer_all(&mut sender, &mut recv1, 8192, &clock);
    assert!(recv1.is_ready_to_install());
    // Rename-capable `Dir` needs 0 extra stream bytes during install.
    assert_eq!(recv1.reserved_bytes(), 0);
    assert_eq!(ledger.available(), n_bytes - stream_total);

    // A second stream cannot reserve bytes the first stream has already written!
    let remaining_after_s1 = n_bytes - stream_total;
    assert!(matches!(
        TransferReceiver::begin(
            p1_dir.clone(),
            src.settings().clone(),
            remaining_after_s1 + 1,
            ReceiverConfig::default(),
            Some(ledger.clone()),
        ),
        Err(ReceiverError::InsufficientDiskRoom(_))
    ));

    let used_before_install = dst_disk.used();
    let installed = recv1
        .install_with_commit_gate(&*clock, InstallCleanup::PruneSuperseded, || {
            // Runs and intent are already moved into `live_dir` with zero extra stream bytes.
            assert!(dst_disk.used() <= used_before_install + 512);
            Ok(())
        })
        .unwrap();
    assert_eq!(installed.boundary, b3);
    assert_eq!(recv1.reserved_bytes(), 0);
    assert_eq!(ledger.total_reserved(), 0);
    assert_eq!(ledger.available(), remaining_after_s1);

    // Even after `install()` returns, the installed bytes remain consumed on disk.
    assert!(matches!(
        TransferReceiver::begin(
            p1_dir,
            src.settings().clone(),
            remaining_after_s1 + 1,
            ReceiverConfig::default(),
            Some(ledger.clone()),
        ),
        Err(ReceiverError::InsufficientDiskRoom(_))
    ));

    let reopened = DiskStore::open(
        p0_dir,
        dst_disk.dir("dev"),
        &tables,
        cfg.clone(),
        clock.clone(),
        2_000,
    )
    .unwrap();
    assert_store_parity(&reopened, &oracle, &src);
    sender.finish();

    // (b) Dir without `rename_from_subdir` (`NoCrossRenameDir`): `reserved_bytes()` covers
    //     the copy budget `install()` still needs until `incoming/` is cleared and `install` returns.
    let mut sender_fb = src
        .open_transfer_sender(b3, SenderConfig::default())
        .unwrap();
    let expected_copy_budget = max_run_len.max(meta_bytes);
    let n_fallback = stream_total + expected_copy_budget + 4096;
    assert!(
        stream_total + run_bytes > n_fallback,
        "unlinking each staged run after copy must keep peak below full double-copy"
    );

    let fb_disk = SimDisk::new(3412, (*clock).clone());
    let fb_p0 = NoCrossRenameDir::wrap(fb_disk.dir("p0"));
    let fb_p1 = NoCrossRenameDir::wrap(fb_disk.dir("p1"));
    fb_disk.set_room(Some(n_fallback));
    let fb_ledger = Arc::new(DiskRoomLedger::new(n_fallback, 0));

    let mut recv_fb = TransferReceiver::begin(
        fb_p0.clone(),
        src.settings().clone(),
        stream_total,
        ReceiverConfig::default(),
        Some(fb_ledger.clone()),
    )
    .unwrap();
    transfer_all(&mut sender_fb, &mut recv_fb, 8192, &clock);
    assert!(recv_fb.is_ready_to_install());
    assert_eq!(recv_fb.reserved_bytes(), expected_copy_budget);
    assert_eq!(
        fb_ledger.available(),
        n_fallback - stream_total - expected_copy_budget
    );

    // Second stream cannot touch either written bytes or the bytes reserved for `install()`.
    let avail_fb = fb_ledger.available();
    assert!(matches!(
        TransferReceiver::begin(
            fb_p1,
            src.settings().clone(),
            avail_fb + 1,
            ReceiverConfig::default(),
            Some(fb_ledger.clone()),
        ),
        Err(ReceiverError::InsufficientDiskRoom(_))
    ));

    let fb_used_before = fb_disk.used();
    let held_during_install = recv_fb.reserved_bytes();
    recv_fb
        .install_with_commit_gate(&*clock, InstallCleanup::PruneSuperseded, || {
            // Reservation is still held right up to the seal commit and covers extra disk bytes.
            assert_eq!(fb_ledger.total_reserved(), held_during_install);
            assert!(fb_disk.used().saturating_sub(fb_used_before) <= held_during_install + 512);
            Ok(())
        })
        .unwrap();
    assert_eq!(recv_fb.reserved_bytes(), 0);
    assert_eq!(fb_ledger.total_reserved(), 0);
    assert_eq!(fb_ledger.available(), n_fallback - stream_total);

    let reopened_fb = DiskStore::open(
        fb_disk.dir("p0"),
        fb_disk.dir("dev"),
        &tables,
        cfg,
        clock,
        3_000,
    )
    .unwrap();
    assert_store_parity(&reopened_fb, &oracle, &src);
    sender_fb.finish();
}

// ---------------------------------------------------------------------------
// #339: the receiver's trust anchor
// ---------------------------------------------------------------------------

/// A source store holding one sealed checkpoint built from `phase`, on a
/// disk of its own.
fn source_at_phase(
    seed: u64,
    phase: u64,
    clock: &Arc<SimClock>,
) -> (SimDisk, DiskStore, MemStore, u64) {
    let tables = sample_tables();
    let disk = SimDisk::new(seed, (**clock).clone());
    let mut store = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        test_config(&tables, 64 * 1024, 500),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let boundary = populate_phase(&mut store, &mut oracle, &mut lsn, phase, b"anchor");
    (disk, store, oracle, boundary)
}

#[test]
fn a_well_formed_seal_of_another_checkpoint_is_refused_before_any_run_is_staged() {
    let clock = Arc::new(SimClock::new(SEC_NS));
    let (_a_disk, src_a, _, b_a) = source_at_phase(70, 0, &clock);
    let (_b_disk, src_b, _, b_b) = source_at_phase(71, 3, &clock);
    let mut s_a = src_a
        .open_transfer_sender(b_a, SenderConfig::default())
        .unwrap();
    let s_b = src_b
        .open_transfer_sender(b_b, SenderConfig::default())
        .unwrap();
    assert_ne!(s_a.seal_hash(), s_b.seal_hash());

    // The group agreed on `b`'s checkpoint; `a` serves a seal that is well
    // formed and self-consistent, but of other content.
    let dst_disk = SimDisk::new(72, (*clock).clone());
    let mut recv = TransferReceiver::begin(
        dst_disk.dir("part"),
        src_a.settings().clone(),
        s_a.total(),
        ReceiverConfig {
            expected_seal_hash: Some(s_b.seal_hash()),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap();
    let seal_len = s_a.layout().seal_len as usize;
    let chunk = s_a.read_chunk(0, seal_len, clock.now()).unwrap().unwrap();
    let err = recv.write_chunk(0, &chunk.data).unwrap_err();
    assert!(
        matches!(
            err,
            ReceiverError::UntrustedCheckpoint {
                what: "seal",
                retry_offset: 0,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(!recv.progress().seal_verified);
    assert!(recv.progress().staged_files.is_empty());
    assert!(recv.progress().held_files.is_empty());
    let incoming = dst_disk.dir("part").subdir(INCOMING_SUBDIR).unwrap();
    assert!(
        incoming
            .list()
            .unwrap()
            .iter()
            .all(|name| FileId::parse_file_name(name).is_none()),
        "no run may be staged for a refused seal"
    );
}

#[test]
fn a_progress_note_is_not_resumed_for_an_offer_with_another_seal_hash_and_an_equal_total() {
    let clock = Arc::new(SimClock::new(SEC_NS));
    let (_a_disk, src_a, _, b_a) = source_at_phase(73, 0, &clock);
    let mut s_a = src_a
        .open_transfer_sender(b_a, SenderConfig::default())
        .unwrap();
    let total = s_a.total();
    let seal_len = s_a.layout().seal_len;
    let other = [0xA5u8; SEAL_HASH_LEN];
    assert_ne!(other, s_a.seal_hash());
    let dst_disk = SimDisk::new(74, (*clock).clone());

    // (1) An interrupted stream left a note whose seal is not verified yet.
    {
        let mut recv = TransferReceiver::begin(
            dst_disk.dir("part"),
            src_a.settings().clone(),
            total,
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        let half = (seal_len / 2) as usize;
        let chunk = s_a.read_chunk(0, half, clock.now()).unwrap().unwrap();
        recv.write_chunk(0, &chunk.data).unwrap();
        assert!(recv.progress().seal_received > 0);
        assert!(!recv.progress().seal_verified);
    }
    // An offer of another checkpoint with the same total starts afresh.
    let fresh = TransferReceiver::begin(
        dst_disk.dir("part"),
        src_a.settings().clone(),
        total,
        ReceiverConfig {
            expected_seal_hash: Some(other),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(fresh.progress().seal_received, 0);
    assert_eq!(fresh.next_offset(), 0);
    drop(fresh);

    // (2) A note whose seal verified is not resumed by `resume` either when
    // the expected hash names another checkpoint.
    {
        let mut recv = TransferReceiver::begin(
            dst_disk.dir("part"),
            src_a.settings().clone(),
            total,
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        let chunk = s_a
            .read_chunk(0, seal_len as usize, clock.now())
            .unwrap()
            .unwrap();
        recv.write_chunk(0, &chunk.data).unwrap();
        assert!(recv.progress().seal_verified);
    }
    let resumed = TransferReceiver::resume(
        dst_disk.dir("part"),
        src_a.settings().clone(),
        ReceiverConfig {
            expected_seal_hash: Some(other),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap()
    .expect("the note is there");
    assert!(!resumed.progress().seal_verified);
    assert_eq!(resumed.next_offset(), 0);
    drop(resumed);

    // With the right anchor the verified note resumes past the seal.
    {
        let mut recv = TransferReceiver::begin(
            dst_disk.dir("part"),
            src_a.settings().clone(),
            total,
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        let chunk = s_a
            .read_chunk(0, seal_len as usize, clock.now())
            .unwrap()
            .unwrap();
        recv.write_chunk(0, &chunk.data).unwrap();
    }
    let resumed = TransferReceiver::begin(
        dst_disk.dir("part"),
        src_a.settings().clone(),
        total,
        ReceiverConfig {
            expected_seal_hash: Some(s_a.seal_hash()),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap();
    assert!(resumed.progress().seal_verified);
    assert_eq!(resumed.next_offset(), seal_len);
}

#[test]
fn a_chunk_naming_another_checkpoint_is_refused_and_changes_nothing() {
    let clock = Arc::new(SimClock::new(SEC_NS));
    let (_a_disk, src_a, oracle, b_a) = source_at_phase(75, 1, &clock);
    let mut s_a = src_a
        .open_transfer_sender(b_a, SenderConfig::default())
        .unwrap();
    let dst_disk = SimDisk::new(76, (*clock).clone());
    let mut recv = TransferReceiver::begin(
        dst_disk.dir("part"),
        src_a.settings().clone(),
        s_a.total(),
        ReceiverConfig {
            expected_seal_hash: Some(s_a.seal_hash()),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv.trust_anchor(), Some(s_a.seal_hash()));

    let first = s_a.read_chunk(0, 16_384, clock.now()).unwrap().unwrap();
    let refused = |recv: &mut TransferReceiver, chunk: &zero_rs_state::transfer::TransferChunk| {
        let before = recv.next_offset();
        let err = recv.write_transfer_chunk(chunk).unwrap_err();
        assert!(
            matches!(
                err,
                ReceiverError::UntrustedCheckpoint { what: "chunk", .. }
            ),
            "{err:?}"
        );
        assert_eq!(recv.next_offset(), before);
    };
    let mut other_hash = first.clone();
    other_hash.seal_hash[0] ^= 0x01;
    refused(&mut recv, &other_hash);
    let mut other_total = first.clone();
    other_total.total += 4096;
    refused(&mut recv, &other_total);
    assert_eq!(recv.progress().seal_received, 0);

    // The true chunks go through, and once the seal verified, a chunk that
    // names another boundary or position is refused too.
    let mut chunk = first;
    loop {
        if recv.progress().seal_verified {
            let mut moved = chunk.clone();
            moved.boundary += 1;
            refused(&mut recv, &moved);
            let mut shifted = chunk.clone();
            shifted.position += 1;
            refused(&mut recv, &shifted);
        }
        match recv.write_transfer_chunk(&chunk).unwrap() {
            ChunkOutcome::ReadyToInstall => break,
            ChunkOutcome::NeedOffset { next_offset, .. } => {
                chunk = s_a
                    .read_chunk(next_offset, 16_384, clock.now())
                    .unwrap()
                    .unwrap();
            }
        }
    }
    recv.install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap();
    let tables = sample_tables();
    let reopened = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        test_config(&tables, 64 * 1024, 500),
        clock.clone(),
        2_000,
    )
    .unwrap();
    assert_store_parity(&reopened, &oracle, &src_a);
}

#[test]
fn a_file_that_keeps_failing_verification_halts_the_receiver() {
    let clock = Arc::new(SimClock::new(SEC_NS));
    let (_a_disk, src_a, _, b_a) = source_at_phase(77, 2, &clock);
    let mut s_a = src_a
        .open_transfer_sender(b_a, SenderConfig::default())
        .unwrap();
    let layout = s_a.layout().clone();
    let full = collect_full_stream(&mut s_a, 16_384, clock.now());
    let dst_disk = SimDisk::new(78, (*clock).clone());
    let mut recv = TransferReceiver::begin(
        dst_disk.dir("part"),
        src_a.settings().clone(),
        layout.total,
        ReceiverConfig {
            expected_seal_hash: Some(s_a.seal_hash()),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap();
    let runs_start = layout.runs_start();
    recv.write_chunk(0, &full[..runs_start as usize]).unwrap();
    let seg = layout.run_segments()[0].clone();
    let file = seg.as_run().unwrap().id;
    let mut tampered = full[seg.offset as usize..seg.end() as usize].to_vec();
    tampered[100] ^= 0x80;

    // A source that keeps serving the same bad file is re-asked for it a
    // bounded number of times, then the receiver halts.
    let mut failures = 0u32;
    loop {
        assert!(failures < 64, "the receiver never halted");
        let err = recv.write_chunk(seg.offset, &tampered).unwrap_err();
        match err {
            ReceiverError::FileVerificationFailed { file: f, .. } => {
                assert_eq!(f, file);
                failures += 1;
                if recv.is_halted() {
                    break;
                }
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(failures > 1, "one failure alone must not halt");
    assert!(matches!(
        recv.write_chunk(seg.offset, &full[seg.offset as usize..seg.end() as usize]),
        Err(ReceiverError::Halted(_))
    ));
    assert!(
        recv.halted_reason()
            .unwrap()
            .contains("failed verification")
    );
}

// ---------------------------------------------------------------------------
// #340: pin time bounds enforced without a caller expiring them
// ---------------------------------------------------------------------------

/// Builds a source with checkpoint `b1`, opens a sender on it with
/// `pin_max_ns`, reads one chunk, holds sweeps for its lease, then lets
/// `idle_ns` pass with no further call and seals three newer checkpoints.
/// Returns how many of `b1`'s run files are still on disk, the store's sweep
/// hold afterwards, and the active transfer leases.
fn idle_sender_then_newer_checkpoints(
    seed: u64,
    pin_max_ns: u64,
    idle_ns: u64,
) -> (usize, SweepHold, usize) {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(100 * SEC_NS));
    let disk = SimDisk::new(seed, (*clock).clone());
    let mut src = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        test_config(&tables, 64 * 1024, 500),
        clock.clone(),
        1_000,
    )
    .unwrap();
    let mut oracle = MemStore::new(&tables);
    let mut lsn = 1u64;
    let b1 = populate_phase(&mut src, &mut oracle, &mut lsn, 0, b"pin-b1");
    let mut snd = src
        .open_transfer_sender(
            b1,
            SenderConfig {
                transfer_hold_ns: pin_max_ns,
                transfer_pin_max_ns: pin_max_ns,
                ..SenderConfig::default()
            },
        )
        .unwrap();
    snd.read_chunk(0, 4096, clock.now()).unwrap().unwrap();
    let lease = snd.lease_id().expect("an open sender holds a lease");
    let b1_files: Vec<FileId> = snd.seal().files.iter().map(|f| f.id).collect();
    src.set_sweep_hold_for_leases(SweepHold::all(), BTreeSet::from([lease]));

    clock.advance(idle_ns);
    for phase in 1..=3 {
        let _ = populate_phase(&mut src, &mut oracle, &mut lsn, phase, b"pin-next");
    }
    src.reclaim_unpinned().unwrap();
    let present = b1_files
        .iter()
        .filter(|id| disk.dir("part").exists(&id.file_name()).unwrap())
        .count();
    let hold = src.sweep_hold().clone();
    let leases = src.transfer_pins().active_leases();
    drop(snd);
    (present, hold, leases)
}

#[test]
fn a_sender_idle_past_transfer_pin_max_loses_its_pins_and_sweep_hold_on_the_next_checkpoint() {
    // Control: the lease is still inside its bound, so `b1`'s files and the
    // sweep hold stay.
    let (kept, kept_hold, kept_leases) =
        idle_sender_then_newer_checkpoints(80, 10_000 * SEC_NS, 400 * SEC_NS);
    assert_eq!(kept_leases, 1);
    assert_eq!(kept_hold, SweepHold::all());

    // The same history with a 300 s `transfer_pin_max` and 400 s of
    // silence: no call expires anything, yet the next checkpoint drops the
    // lapsed pin, clears the hold, and reclaims what only the pin kept.
    let (left, hold, leases) = idle_sender_then_newer_checkpoints(80, 300 * SEC_NS, 400 * SEC_NS);
    assert_eq!(leases, 0, "the lapsed lease must be dropped");
    assert_eq!(hold, SweepHold::none(), "the sweep hold must be cleared");
    assert!(
        left < kept,
        "superseded files held only by the lapsed pin must be reclaimed ({left} left, {kept} kept)"
    );
}

#[test]
fn a_receiver_idle_past_transfer_hold_loses_its_pin_and_halts() {
    let tables = sample_tables();
    let clock = Arc::new(SimClock::new(100 * SEC_NS));
    let (_src_disk, src, _, b1) = source_at_phase(81, 0, &clock);
    let dst_disk = SimDisk::new(82, (*clock).clone());
    let cfg = test_config(&tables, 64 * 1024, 500);

    // `dst` already holds `b1`.
    {
        let mut s1 = src
            .open_transfer_sender(b1, SenderConfig::default())
            .unwrap();
        let mut r1 = TransferReceiver::begin(
            dst_disk.dir("part"),
            src.settings().clone(),
            s1.total(),
            ReceiverConfig::default(),
            None,
        )
        .unwrap();
        transfer_all(&mut s1, &mut r1, 16_384, &clock);
        r1.install(&*clock, InstallCleanup::PruneSuperseded)
            .unwrap();
    }
    let mut dst = DiskStore::open(
        dst_disk.dir("part"),
        dst_disk.dir("dev"),
        &tables,
        cfg,
        clock.clone(),
        2_000,
    )
    .unwrap();

    // A receiver of the same checkpoint holds every live file under one
    // idle lease of `dst`'s registry.
    let mut s1 = src
        .open_transfer_sender(b1, SenderConfig::default())
        .unwrap();
    let layout = s1.layout().clone();
    let head = collect_full_stream(&mut s1, 16_384, clock.now());
    let mut recv = TransferReceiver::begin(
        dst_disk.dir("part"),
        src.settings().clone(),
        layout.total,
        ReceiverConfig {
            expected_seal_hash: Some(s1.seal_hash()),
            pin_registry: Some(dst.transfer_pins().clone()),
            ..ReceiverConfig::default()
        },
        None,
    )
    .unwrap();
    let _ = recv
        .write_chunk(0, &head[..layout.runs_start() as usize])
        .unwrap();
    assert!(!recv.progress().held_files.is_empty());
    assert_eq!(dst.transfer_pins().active_leases(), 1);

    // Inside `transfer_hold` a reclamation leaves the lease alone.
    clock.advance(DEFAULT_TRANSFER_HOLD_NS / 2);
    dst.reclaim_unpinned().unwrap();
    assert_eq!(dst.transfer_pins().active_leases(), 1);

    // Idle past it, with no call on the receiver, the next reclamation
    // drops the lease, and the receiver halts rather than trust files it no
    // longer pins.
    clock.advance(DEFAULT_TRANSFER_HOLD_NS);
    dst.reclaim_unpinned().unwrap();
    assert_eq!(dst.transfer_pins().active_leases(), 0);
    let err = recv
        .install(&*clock, InstallCleanup::PruneSuperseded)
        .unwrap_err();
    assert!(
        matches!(err, ReceiverError::Halted(ref why) if why.contains("lapsed")),
        "{err:?}"
    );
}
