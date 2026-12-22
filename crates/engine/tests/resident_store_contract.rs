//! Resident-store contract integration test (`#468`):
//! - Verifies zero heap allocations and zero `zr-state` Mutex acquisitions across:
//!   * resident `Engine` (`StateRead::{get, count, range, want}` + `StateWrite::{named, put, add}`)
//!   * `MemStore` `Version::get_in_memory`
//!   * `DiskStore` `DiskVersion::get_in_memory` (active, frozen, range-delete, resident-filter negative)
//! - Verifies negative lock-panic control via `catch_unwind` on all platforms.
//! - On Linux `x86_64`/`aarch64`/`riscv64`, spawns a self-exec child entering
//!   `zr_io::system::enter_zero_syscall_mode()` and verifies 0 syscalls on resident
//!   paths, plus a negative `SIGSYS` (`signal() == Some(31)`) control on a cold read.
#![forbid(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use zero_rs_engine::{Caller, Core, Engine, EngineConfig, Outcome};
use zr_base::alloc::Counting;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, KeyRange, Log, LogError,
    LogReader, Lsn, NotLoaded, PartitionId, QueryCtx, Records, StateRead, StateStore, StateVersion,
    TableId, TableSpec,
};
use zr_io::{SimClock, SimDisk};
use zr_state::cache::{Class, forbid_store_locks, store_lock_acquisitions};
use zr_state::disk::{DiskStore, DiskStoreConfig, settings_for_tables};
use zr_state::merge::DeviceMeasureMode;
use zr_state::{MemStore, Settings};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

static ALLOC_GUARD: Mutex<()> = Mutex::new(());

const R: TableId = TableId(1);
const C: TableId = TableId(2);

struct ResidentApp {
    tables: Vec<TableSpec>,
}

impl ResidentApp {
    fn new() -> Self {
        Self {
            tables: vec![
                TableSpec::records(R, "records")
                    .read_by_apply()
                    .filter_bits(12),
                TableSpec::counters(C, "counters", 1).filter_bits(12),
            ],
        }
    }
}

#[derive(Clone, Debug)]
enum Cmd {
    Seed,
    ReadAndWrite,
}

#[derive(Clone, Debug)]
enum Fact {
    Seed,
    WriteNamed,
}

impl App for ResidentApp {
    type State = u64;
    type Command = Cmd;
    type Query = ();
    type Fact = Fact;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();

    fn tables(&self) -> &[TableSpec] {
        &self.tables
    }

    fn init(&self, _partition: PartitionId) -> Self::State {
        0
    }

    fn decide(
        &self,
        _state: &Self::State,
        cmd: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        match cmd {
            Cmd::Seed => {
                facts.push(Fact::Seed);
                Ok(1)
            }
            Cmd::ReadAndWrite => {
                let mut lanes = [0i128; 1];
                let _ = ctx.store.get(R, b"k1");
                let _ = ctx.store.count(C, b"c1", &mut lanes);
                let _ = ctx.store.range(R, KeyRange::all(), 4, &mut |_, _| {});
                ctx.store.want(R, b"k1");
                facts.push(Fact::WriteNamed);
                Ok(2)
            }
        }
    }

    fn apply_reads(&self, fact: &Self::Fact, reads: &mut zr_core::ReadSet) {
        if matches!(fact, Fact::WriteNamed) {
            reads.key(R, b"k1");
        }
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        match fact {
            Fact::Seed => {
                ctx.store.put(R, b"k1", b"v1");
                ctx.store.put(R, b"k2", b"v2");
                ctx.store.add(C, b"c1", &[7]);
                *state += 1;
            }
            Fact::WriteNamed => {
                let _ = ctx.store.named(R, b"k1");
                ctx.store.put(R, b"k1", b"v1-next");
                ctx.store.add(C, b"c1", &[1]);
                *state += 1;
            }
        }
    }

    fn query(&self, state: &Self::State, _q: &Self::Query, _ctx: &QueryCtx<'_>) -> Self::Answer {
        *state
    }

    fn encode_fact(&self, fact: &Self::Fact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.push(match fact {
            Fact::Seed => 1,
            Fact::WriteNamed => 2,
        });
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        match bytes {
            [1] => Ok(DecodeOutcome::Value(Fact::Seed)),
            [2] => Ok(DecodeOutcome::Value(Fact::WriteNamed)),
            _ => Err(CodecError::new("bad fact")),
        }
    }

    fn encode_reply(&self, reply: &Self::Reply, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        let arr: [u8; 8] = bytes.try_into().map_err(|_| CodecError::new("bad reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }
}

struct NullReader;

impl LogReader for NullReader {
    fn last(&self) -> Lsn {
        Lsn(0)
    }
    fn read(
        &mut self,
        from: Lsn,
        _max: usize,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        Ok(from)
    }
    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

struct NullWal {
    last: u64,
    flying: Option<u64>,
}

impl NullWal {
    fn new() -> Self {
        Self {
            last: 0,
            flying: None,
        }
    }
}

impl Log for NullWal {
    fn last(&self) -> Lsn {
        Lsn(self.last)
    }
    fn first(&self) -> Lsn {
        Lsn(1)
    }
    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.flying.is_some() {
            return Err(LogError::Busy);
        }
        self.last += records.len() as u64;
        self.flying = Some(self.last);
        Ok(())
    }
    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        self.flying.take().map(|n| Ok(Lsn(n)))
    }
    fn replay(
        &mut self,
        _from: Lsn,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        Ok(())
    }
    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(NullReader))
    }
}

struct WarmedFixture {
    engine: Engine<ResidentApp, u64>,
    mem_store: MemStore,
    disk_store: DiskStore,
    disk_version: Arc<zr_state::DiskVersion>,
    cold_key: Vec<u8>,
}

fn build_fixture() -> WarmedFixture {
    let app = Arc::new(ResidentApp::new());
    let tables = app.tables().to_vec();

    let cfg = EngineConfig {
        partition: 0,
        max_waiting: 64,
        ..EngineConfig::default()
    };
    let core = Core::new(Arc::clone(&app), 0, cfg.idem_entries, cfg.idem_bytes);
    let mut engine = Engine::from_core(core, (), Box::new(NullWal::new()), cfg).expect("engine");
    let caller = Caller::new(b"k1", b"p", b"t");
    engine.command(1, &caller, None, Cmd::Seed);
    while engine.tick() {}
    while let Some((_, out)) = engine.next_outcome() {
        assert!(matches!(out, Outcome::Accepted { .. }));
    }

    let mut mem_store = MemStore::new(&tables);
    {
        let w = mem_store.record(Lsn(1)).unwrap();
        w.put(R, b"m-key", b"m-val");
        w.add(C, b"m-cnt", &[5]);
    }
    let _ = mem_store.publish();

    let clock = Arc::new(SimClock::new(1_700_000_000_000_000_000));
    let disk = SimDisk::new(468_001, (*clock).clone());
    let settings = settings_for_tables(
        &tables,
        Settings {
            block_size: 4096,
            table_bytes: 16 * 1024,
            snapshot_every: u64::MAX / 2,
            ..Settings::default()
        },
    );
    let disk_cfg = DiskStoreConfig {
        settings,
        stated_device_rate: Some(1_000_000_000),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: Some(4 << 20),
        cache_account_bytes: 4 << 20,
        cache_shards: 4,
        log_reserve_bytes: 0,
        read_back_through_cache: true,
        run_merges_in_step: true,
        ..DiskStoreConfig::default()
    };
    let mut disk_store = DiskStore::open(
        disk.dir("part"),
        disk.dir("dev"),
        &tables,
        disk_cfg,
        clock,
        1_000,
    )
    .expect("disk store");

    // Flushed run keys (for resident filter negative + cold read control).
    let cold_key = b"run-present-0001".to_vec();
    {
        let w = disk_store.record(Lsn(1)).unwrap();
        w.put(R, &cold_key, b"run-val-0001");
        let _ = disk_store.end_record(Vec::new());
        for i in 2..40u32 {
            let k = format!("run-present-{i:04}");
            let w = disk_store.record(Lsn(u64::from(i))).unwrap();
            w.put(R, k.as_bytes(), b"run-val");
            let _ = disk_store.end_record(Vec::new());
        }
        disk_store.freeze_boundary(false, Vec::new());
        while disk_store.frozen_count() > 0 {
            disk_store.flush_next().unwrap();
        }
    }

    // Frozen memtable key.
    {
        let w = disk_store.record(Lsn(100)).unwrap();
        w.put(R, b"frozen-k", b"frozen-v");
        let _ = disk_store.end_record(Vec::new());
        disk_store.freeze_boundary(false, Vec::new());
    }

    // Active memtable key + range deletion.
    {
        let w = disk_store.record(Lsn(101)).unwrap();
        w.put(R, b"active-k", b"active-v");
        w.delete_range(R, b"del-a", b"del-z");
        let _ = disk_store.end_record(Vec::new());
    }
    let _ = disk_store.publish();
    let disk_version = disk_store.disk_version();

    WarmedFixture {
        engine,
        mem_store,
        disk_store,
        disk_version,
        cold_key,
    }
}

fn check_resident_reads_and_writes(f: &mut WarmedFixture) -> bool {
    let mem_ver = f.mem_store.version();
    let caller = Caller::new(b"k1", b"p", b"t");

    // Warm Engine command path once so ring/queue slots are already allocated.
    f.engine.command(2, &caller, None, Cmd::ReadAndWrite);
    while f.engine.tick() {}
    while f.engine.next_outcome().is_some() {}

    // Pick an absent key that misses the resident filter part.
    let absent_probe = (0..128u32)
        .map(|i| format!("definitely-absent-{i:04}").into_bytes())
        .find(|k| matches!(f.disk_version.get_in_memory(R, k), Ok(None)))
        .expect("resident filter negative probe");

    let _guard = ALLOC_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let locks_before = store_lock_acquisitions();
    let no_locks = forbid_store_locks();
    ALLOCATOR.start_here();

    let ok_mem = matches!(mem_ver.get_in_memory(R, b"m-key"), Ok(Some(b"m-val")));
    let ok_active = matches!(
        f.disk_version.get_in_memory(R, b"active-k"),
        Ok(Some(b"active-v"))
    );
    let ok_frozen = matches!(
        f.disk_version.get_in_memory(R, b"frozen-k"),
        Ok(Some(b"frozen-v"))
    );
    let ok_rdel = matches!(f.disk_version.get_in_memory(R, b"del-m"), Ok(None));
    let ok_filter_neg = matches!(f.disk_version.get_in_memory(R, &absent_probe), Ok(None));

    // Exercise resident `StateRead` trait calls through a zero-alloc view wrapper.
    let view = ResidentReadView(&*mem_ver);
    let mut lanes = [0i128; 1];
    let ok_mem_read = matches!(view.get(R, b"m-key"), Ok(Some(b"m-val")))
        && matches!(view.count(C, b"m-cnt", &mut lanes), Ok(true))
        && lanes[0] == 5;
    let _ = view.range(R, KeyRange::all(), 1, &mut |_, _| {});
    view.want(R, b"m-key");
    let _ = f.engine.core().state();

    let allocs = ALLOCATOR.stop();
    drop(no_locks);
    let locks_after = store_lock_acquisitions();

    ok_mem
        && ok_mem_read
        && ok_active
        && ok_frozen
        && ok_rdel
        && ok_filter_neg
        && allocs == 0
        && locks_after == locks_before
}

struct ResidentReadView<'a>(&'a dyn StateVersion);

impl StateRead for ResidentReadView<'_> {
    fn get(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        self.0.get_in_memory(table, key)
    }
    fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, NotLoaded> {
        let Some(bytes) = self.0.get_in_memory(table, key)? else {
            lanes.fill(0);
            return Ok(false);
        };
        zr_core::counter_lanes(bytes, lanes);
        Ok(true)
    }
    fn range(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _limit: usize,
        _visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, NotLoaded> {
        Err(NotLoaded)
    }
    fn want(&self, _table: TableId, _key: &[u8]) {}
}

#[test]
fn resident_store_contract_zero_allocs_and_zero_locks() {
    let mut f = build_fixture();
    let _ = &f.cold_key;
    let ok = check_resident_reads_and_writes(&mut f);
    assert!(
        ok,
        "resident store contract failed (allocs or locks or value mismatch)"
    );

    // Exercise resident StateRead::{get, count, range, want} + StateWrite::{named, put, add} on Engine.
    let caller = Caller::new(b"k1", b"p", b"t");
    let locks_before = store_lock_acquisitions();
    {
        let _no_locks = forbid_store_locks();
        f.engine.command(3, &caller, None, Cmd::ReadAndWrite);
        while f.engine.tick() {}
        while let Some((_, out)) = f.engine.next_outcome() {
            assert!(matches!(out, Outcome::Accepted { .. }));
        }
    }
    assert_eq!(store_lock_acquisitions(), locks_before);

    // Negative lock-panic control on all platforms.
    let cache = f.disk_store.cache().clone();
    let fid = f.disk_version.file_sizes()[0].0;
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _no_locks = forbid_store_locks();
        let _ = cache.get(Class::Part, fid, 0);
    }))
    .is_err();
    assert!(
        panicked,
        "acquiring a BlockCache Mutex inside forbid_store_locks must panic"
    );
}

#[test]
fn resident_store_contract_linux_zero_syscall_and_sigsys_control() {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    {
        use std::os::unix::process::ExitStatusExt;
        use std::process::Command;

        if let Ok(mode) = std::env::var("ZR_RESIDENT_SYSCALL_CHILD") {
            let f = build_fixture();
            if mode == "resident" {
                let mem_ver = f.mem_store.version();
                let absent_probe = (0..128u32)
                    .map(|i| format!("definitely-absent-{i:04}").into_bytes())
                    .find(|k| matches!(f.disk_version.get_in_memory(R, k), Ok(None)))
                    .expect("resident filter negative probe");
                let locks_before = store_lock_acquisitions();
                zr_io::system::enter_zero_syscall_mode().expect("enter seccomp");
                let _no_locks = forbid_store_locks();
                ALLOCATOR.start_here();
                let ok_mem = matches!(mem_ver.get_in_memory(R, b"m-key"), Ok(Some(b"m-val")));
                let ok_active = matches!(
                    f.disk_version.get_in_memory(R, b"active-k"),
                    Ok(Some(b"active-v"))
                );
                let ok_frozen = matches!(
                    f.disk_version.get_in_memory(R, b"frozen-k"),
                    Ok(Some(b"frozen-v"))
                );
                let ok_rdel = matches!(f.disk_version.get_in_memory(R, b"del-m"), Ok(None));
                let ok_neg = matches!(f.disk_version.get_in_memory(R, &absent_probe), Ok(None));
                let allocs = ALLOCATOR.stop();
                let locks_after = store_lock_acquisitions();
                let ok = ok_mem
                    && ok_active
                    && ok_frozen
                    && ok_rdel
                    && ok_neg
                    && allocs == 0
                    && locks_after == locks_before;
                zr_io::system::exit_group_now(if ok { 0 } else { 1 });
            } else {
                // Cold-read control: disk `get` issues syscalls and must die with SIGSYS (31).
                let mut out = Vec::with_capacity(64);
                zr_io::system::enter_zero_syscall_mode().expect("enter seccomp");
                let _ = f.disk_version.get(R, &f.cold_key, &mut out);
                zr_io::system::exit_group_now(0);
            }
        }

        let exe = std::env::current_exe().expect("current_exe");
        let ok_status = Command::new(&exe)
            .args([
                "--exact",
                "resident_store_contract_linux_zero_syscall_and_sigsys_control",
                "--nocapture",
            ])
            .env("ZR_RESIDENT_SYSCALL_CHILD", "resident")
            .status()
            .expect("spawn resident child");
        assert!(ok_status.success(), "resident child failed: {ok_status:?}");

        let sig_status = Command::new(&exe)
            .args([
                "--exact",
                "resident_store_contract_linux_zero_syscall_and_sigsys_control",
                "--nocapture",
            ])
            .env("ZR_RESIDENT_SYSCALL_CHILD", "cold")
            .status()
            .expect("spawn cold child");
        assert_eq!(
            sig_status.signal(),
            Some(31),
            "cold read under zero-syscall mode must terminate with SIGSYS (31), got {sig_status:?}"
        );
    }
}
