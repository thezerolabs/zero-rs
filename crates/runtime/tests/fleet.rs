//! Deterministic `SimDisk` and `StdDir` integration tests for the two-copy
//! fleet block, placement table hint persistence, startup table seeding,
//! bounds/DoS rejection, mid-write crash recovery, and zero-retry fault
//! handling.
#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zero_rs_runtime::fleet::{
    FLEET_BLOCK_MAGIC, FLEET_BLOCK_NAME, FLEET_BLOCK_TWIN_NAME, FLEET_HINTS_MAGIC,
    FLEET_HINTS_NAME, FleetBlock, FleetError, FleetHintStats, FleetMember, FleetOpen, FleetRepair,
    MAX_FLEET_BLOCK_BYTES, MAX_FLEET_HINTS_BYTES, MAX_FLEET_PARTITIONS, decode_fleet_hints,
    encode_fleet_hints, format_fleet_block, load_fleet_hints, open_fleet_block, save_fleet_hints,
    seed_placement_table, write_fleet_block,
};
use zr_base::crc::{crc32c, crc32c_append};
use zr_core::placement::{
    Address, Entry, Member, NodeEntry, Source, Table, USE_ADMIN, USE_CLIENT, USE_PEER,
};
use zr_core::{PartitionRule, RoutingSeed};
use zr_io::{Dir, DirLock, File, IoBuf, Pending, SimClock, SimDisk, StdDir, StdOptions};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> TempDirGuard {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-fleet-test-{tag}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TempDirGuard { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sample_nodes() -> Vec<FleetMember> {
    vec![
        FleetMember::new(
            0,
            "127.0.0.1:7100",
            Some("127.0.0.1:8100".to_owned()),
            Some("127.0.0.1:9100".to_owned()),
        )
        .unwrap(),
        FleetMember::new(
            1,
            "127.0.0.1:7101",
            Some("127.0.0.1:8101".to_owned()),
            Some("127.0.0.1:9101".to_owned()),
        )
        .unwrap(),
        FleetMember::new(2, "127.0.0.1:7102", Some("127.0.0.1:8102".to_owned()), None).unwrap(),
        FleetMember::new(3, "127.0.0.1:7103", None, None).unwrap(),
    ]
}

fn sample_fleet_block(
    generation: u64,
    cluster_id: u64,
    node_id: u16,
    partitions: u32,
    rule: PartitionRule,
) -> FleetBlock {
    let nodes = sample_nodes();
    let formation = FleetBlock::formation_from_ring(&nodes, partitions, 3).unwrap();
    FleetBlock {
        generation,
        cluster_id,
        node_id,
        partitions,
        routing_seed: RoutingSeed::from_bytes([0x5A; 16]),
        partition_rule: rule,
        formatted_at_ms: 1_700_000_123_456,
        formation,
    }
}

fn make_entry(
    partition: u32,
    count: u64,
    epoch: u64,
    view: Option<u64>,
    leader: Option<u16>,
    nodes: &[u16],
) -> Entry {
    let members = nodes
        .iter()
        .map(|&n| {
            let addrs = vec![
                Address::new(USE_PEER, &format!("127.0.0.1:{}", 7200 + n)).unwrap(),
                Address::new(USE_CLIENT, &format!("127.0.0.1:{}", 8200 + n)).unwrap(),
                Address::new(USE_ADMIN, &format!("127.0.0.1:{}", 9200 + n)).unwrap(),
            ];
            Member::new(n, 1, addrs).unwrap()
        })
        .collect();
    Entry::new(partition, count, epoch, view, leader, members).unwrap()
}

fn write_raw(dir: &dyn Dir, name: &str, bytes: &[u8]) {
    if dir.exists(name).unwrap() {
        dir.remove(name).unwrap();
    }
    let mut f = dir.create(name).unwrap();
    f.write_at(0, bytes).unwrap();
    f.sync().unwrap();
    drop(f);
    dir.sync().unwrap();
}

fn read_all(dir: &dyn Dir, name: &str) -> Vec<u8> {
    let f = dir.open(name).unwrap();
    let len = f.len().unwrap() as usize;
    let mut buf = vec![0u8; len];
    let mut at = 0;
    while at < len {
        let n = f.read_at(at as u64, &mut buf[at..]).unwrap();
        assert!(n > 0);
        at += n;
    }
    buf
}

fn seal_crc(buf: &mut [u8]) {
    let crc = crc32c_append(crc32c(&buf[..12]), &buf[16..]);
    buf[12..16].copy_from_slice(&crc.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Counting / Fault-Injecting / Mid-Write-Crash Dir wrappers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InjectOp {
    Create,
    Write,
    FileSync,
    Rename,
    DirSync,
    /// Fail on the `n`-th mutating operation (1-based: create/write/sync/rename/dir_sync).
    FailOnStep(usize),
}

struct IoTracker {
    inject: InjectOp,
    creates: AtomicUsize,
    writes: AtomicUsize,
    file_syncs: AtomicUsize,
    renames: AtomicUsize,
    dir_syncs: AtomicUsize,
    mutating_steps: AtomicUsize,
}

impl IoTracker {
    fn new(inject: InjectOp) -> Arc<Mutex<IoTracker>> {
        Arc::new(Mutex::new(IoTracker {
            inject,
            creates: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            file_syncs: AtomicUsize::new(0),
            renames: AtomicUsize::new(0),
            dir_syncs: AtomicUsize::new(0),
            mutating_steps: AtomicUsize::new(0),
        }))
    }

    fn hit(&self, op: InjectOp) -> io::Result<()> {
        let step = self.mutating_steps.fetch_add(1, Ordering::SeqCst) + 1;
        match self.inject {
            InjectOp::FailOnStep(target) if step == target => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected step fault",
            )),
            want if want == op => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected op fault",
            )),
            _ => Ok(()),
        }
    }
}

struct CountingDir {
    inner: Arc<dyn Dir>,
    tracker: Arc<Mutex<IoTracker>>,
}

impl CountingDir {
    fn wrap(inner: Arc<dyn Dir>, tracker: Arc<Mutex<IoTracker>>) -> Arc<dyn Dir> {
        Arc::new(CountingDir { inner, tracker })
    }
}

struct CountingFile {
    inner: Box<dyn File>,
    tracker: Arc<Mutex<IoTracker>>,
}

impl File for CountingFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }
    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_direct(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        {
            let st = self.tracker.lock().unwrap();
            st.writes.fetch_add(1, Ordering::SeqCst);
            st.hit(InjectOp::Write)?;
        }
        self.inner.write_at(offset, data)
    }
    fn sync(&mut self) -> io::Result<()> {
        {
            let st = self.tracker.lock().unwrap();
            st.file_syncs.fetch_add(1, Ordering::SeqCst);
            st.hit(InjectOp::FileSync)?;
        }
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

impl Dir for CountingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(CountingFile {
            inner: self.inner.open(name)?,
            tracker: self.tracker.clone(),
        }))
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        {
            let st = self.tracker.lock().unwrap();
            st.creates.fetch_add(1, Ordering::SeqCst);
            st.hit(InjectOp::Create)?;
        }
        Ok(Box::new(CountingFile {
            inner: self.inner.create(name)?,
            tracker: self.tracker.clone(),
        }))
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        {
            let st = self.tracker.lock().unwrap();
            st.renames.fetch_add(1, Ordering::SeqCst);
            st.hit(InjectOp::Rename)?;
        }
        self.inner.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        {
            let st = self.tracker.lock().unwrap();
            st.dir_syncs.fetch_add(1, Ordering::SeqCst);
            st.hit(InjectOp::DirSync)?;
        }
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
    }
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        self.inner.open_subdir(name)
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

/// Mock `Dir`/`File` reporting an oversized file length without allocating it,
/// verifying zero `read_at` calls occur before rejection.
struct OversizedDir {
    file_name: String,
    reported_len: u64,
    reads: Arc<AtomicUsize>,
}

struct OversizedFile {
    reported_len: u64,
    reads: Arc<AtomicUsize>,
}

struct DummyPending;
impl Pending for DummyPending {
    fn poll(&mut self) -> Option<io::Result<()>> {
        Some(Ok(()))
    }
}

impl File for OversizedFile {
    fn len(&self) -> io::Result<u64> {
        Ok(self.reported_len)
    }
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized file must never be read",
        ))
    }
    fn write_at(&mut self, _offset: u64, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn set_len(&mut self, _len: u64) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    fn begin_write_sync(&mut self, _offset: u64, _buf: IoBuf) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        None
    }
    fn write_unit(&self) -> usize {
        4096
    }
}

impl Dir for OversizedDir {
    fn list(&self) -> io::Result<Vec<String>> {
        Ok(vec![self.file_name.clone()])
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        Ok(name == self.file_name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        if name == self.file_name {
            Ok(Box::new(OversizedFile {
                reported_len: self.reported_len,
                reads: self.reads.clone(),
            }))
        } else {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }
    }
    fn create(&self, _name: &str) -> io::Result<Box<dyn File>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    fn remove(&self, _name: &str) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    fn rename(&self, _from: &str, _to: &str) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    fn sync(&self) -> io::Result<()> {
        Ok(())
    }
    fn subdir(&self, _name: &str) -> io::Result<Arc<dyn Dir>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    fn begin_prepare(&self, _name: &str, _len: u64) -> Box<dyn Pending> {
        Box::new(DummyPending)
    }
    fn lock(&self, _name: &str) -> io::Result<Option<DirLock>> {
        Ok(None)
    }
    fn lock_anywhere(&self, _name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        Ok((None, None))
    }
    fn write_unit(&self) -> usize {
        4096
    }
}

// ---------------------------------------------------------------------------
// 1. Clean format/enroll round-trip on both SimDisk and StdDir
// ---------------------------------------------------------------------------

#[test]
fn format_and_reopen_round_trip_on_sim_and_std_dir() {
    let clock = SimClock::new(1_000_000_000);
    let sim = SimDisk::new(1, clock);
    let sim_dir = sim.dir("node0");

    let block_whole = sample_fleet_block(1, 9001, 0, 8, PartitionRule::WholeKey);
    format_fleet_block(&*sim_dir, &block_whole).unwrap();

    // Both copies exist and hold byte-identical verified copies.
    assert!(sim_dir.exists(FLEET_BLOCK_NAME).unwrap());
    assert!(sim_dir.exists(FLEET_BLOCK_TWIN_NAME).unwrap());
    assert_eq!(
        read_all(&*sim_dir, FLEET_BLOCK_NAME),
        read_all(&*sim_dir, FLEET_BLOCK_TWIN_NAME)
    );

    // Reopening returns exact block with no repair needed.
    assert_eq!(
        open_fleet_block(&*sim_dir).unwrap(),
        FleetOpen::Formatted {
            block: block_whole.clone(),
            repair: None,
        }
    );

    // Reformatting an already formatted directory is strictly refused.
    assert!(matches!(
        format_fleet_block(&*sim_dir, &block_whole),
        Err(FleetError::AlreadyFormatted {
            file: FLEET_BLOCK_NAME
        })
    ));

    // Formation helpers identify formation members for healing lost superblocks.
    assert_eq!(block_whole.formation_members(0).unwrap().len(), 3);
    assert!(block_whole.is_formation_member(0, 0));
    assert!(block_whole.is_formation_member(0, 1));
    assert!(block_whole.is_formation_member(0, 2));
    assert!(!block_whole.is_formation_member(0, 3));
    assert!(block_whole.formation_members(8).is_none());

    // Prefix rule round-trip on real filesystem via StdDir.
    let tmp = TempDirGuard::new("roundtrip");
    let std_dir = StdDir::open(&tmp.path, StdOptions::default()).unwrap();
    let block_prefix = sample_fleet_block(1, 777, 2, 6, PartitionRule::prefix(0x1F, 2).unwrap());
    format_fleet_block(&*std_dir, &block_prefix).unwrap();
    assert_eq!(
        read_all(&*std_dir, FLEET_BLOCK_NAME),
        read_all(&*std_dir, FLEET_BLOCK_TWIN_NAME)
    );
    assert_eq!(
        open_fleet_block(&*std_dir).unwrap(),
        FleetOpen::Formatted {
            block: block_prefix,
            repair: None,
        }
    );
}

// ---------------------------------------------------------------------------
// 2. Unformatted empty directory creates no files
// ---------------------------------------------------------------------------

#[test]
fn unformatted_empty_dir_returns_unformatted_without_creating_files() {
    let clock = SimClock::new(1_000_000_000);
    let sim = SimDisk::new(2, clock);
    let sim_dir = sim.dir("empty");
    assert_eq!(open_fleet_block(&*sim_dir).unwrap(), FleetOpen::Unformatted);
    assert!(sim_dir.list().unwrap().is_empty());

    // Real StdDir also stays completely untouched.
    let tmp = TempDirGuard::new("unformatted");
    let std_dir = StdDir::open(&tmp.path, StdOptions::default()).unwrap();
    assert_eq!(open_fleet_block(&*std_dir).unwrap(), FleetOpen::Unformatted);
    assert!(std_dir.list().unwrap().is_empty());

    // A stale `.tmp` file alone (e.g. crash before first rename) is still Unformatted
    // and does not prevent a subsequent `format_fleet_block`.
    write_raw(&*sim_dir, "fleet.block.tmp", b"abandoned-temp");
    assert_eq!(open_fleet_block(&*sim_dir).unwrap(), FleetOpen::Unformatted);
    let block = sample_fleet_block(1, 10, 0, 4, PartitionRule::WholeKey);
    format_fleet_block(&*sim_dir, &block).unwrap();
    assert_eq!(
        open_fleet_block(&*sim_dir).unwrap(),
        FleetOpen::Formatted {
            block,
            repair: None,
        }
    );
}

// ---------------------------------------------------------------------------
// 3. Single copy torn/corrupt/truncated/missing/stale auto-repairs on open
// ---------------------------------------------------------------------------

#[test]
fn single_copy_damage_missing_or_stale_generation_auto_repairs_on_open() {
    let clock = SimClock::new(1_000_000_000);
    let sim = SimDisk::new(3, clock);
    let dir = sim.dir("repair");
    let gen1 = sample_fleet_block(1, 55, 1, 5, PartitionRule::WholeKey);
    format_fleet_block(&*dir, &gen1).unwrap();
    let gen1_bytes = read_all(&*dir, FLEET_BLOCK_NAME);

    // (a) Copy 0 bit-flipped -> repaired from copy 1.
    assert!(sim.corrupt("repair", FLEET_BLOCK_NAME, 20, 0x80));
    assert_eq!(
        open_fleet_block(&*dir).unwrap(),
        FleetOpen::Formatted {
            block: gen1.clone(),
            repair: Some(FleetRepair::RepairedCopy0),
        }
    );
    assert_eq!(read_all(&*dir, FLEET_BLOCK_NAME), gen1_bytes);
    assert_eq!(
        open_fleet_block(&*dir).unwrap(),
        FleetOpen::Formatted {
            block: gen1.clone(),
            repair: None,
        }
    );

    // (b) Copy 1 truncated -> repaired from copy 0.
    write_raw(&*dir, FLEET_BLOCK_TWIN_NAME, &gen1_bytes[..32]);
    assert_eq!(
        open_fleet_block(&*dir).unwrap(),
        FleetOpen::Formatted {
            block: gen1.clone(),
            repair: Some(FleetRepair::RepairedCopy1),
        }
    );
    assert_eq!(read_all(&*dir, FLEET_BLOCK_TWIN_NAME), gen1_bytes);

    // (c) Copy 0 missing -> repaired from copy 1.
    dir.remove(FLEET_BLOCK_NAME).unwrap();
    dir.sync().unwrap();
    assert_eq!(
        open_fleet_block(&*dir).unwrap(),
        FleetOpen::Formatted {
            block: gen1.clone(),
            repair: Some(FleetRepair::RepairedCopy0),
        }
    );
    assert_eq!(read_all(&*dir, FLEET_BLOCK_NAME), gen1_bytes);

    // (d) Copy 1 missing -> repaired from copy 0.
    dir.remove(FLEET_BLOCK_TWIN_NAME).unwrap();
    dir.sync().unwrap();
    assert_eq!(
        open_fleet_block(&*dir).unwrap(),
        FleetOpen::Formatted {
            block: gen1.clone(),
            repair: Some(FleetRepair::RepairedCopy1),
        }
    );
    assert_eq!(read_all(&*dir, FLEET_BLOCK_TWIN_NAME), gen1_bytes);

    // (e) Non-monotonic generation refused by `write_fleet_block`.
    assert!(matches!(
        write_fleet_block(&*dir, &gen1),
        Err(FleetError::NonMonotonicGeneration {
            current: 1,
            attempted: 1
        })
    ));

    // (f) Stale copy 1 (gen 1) behind intact copy 0 (gen 2) -> SyncedLaggingCopy1.
    let gen2 = sample_fleet_block(2, 55, 1, 5, PartitionRule::WholeKey);
    let gen2_bytes = gen2.encode().unwrap();
    write_raw(&*dir, FLEET_BLOCK_NAME, &gen2_bytes);
    assert_eq!(
        open_fleet_block(&*dir).unwrap(),
        FleetOpen::Formatted {
            block: gen2.clone(),
            repair: Some(FleetRepair::SyncedLaggingCopy1 {
                from_generation: 1,
                to_generation: 2,
            }),
        }
    );
    assert_eq!(read_all(&*dir, FLEET_BLOCK_TWIN_NAME), gen2_bytes);

    // (g) Stale copy 0 (gen 2) behind intact copy 1 (gen 3) -> SyncedLaggingCopy0.
    let gen3 = sample_fleet_block(3, 55, 1, 5, PartitionRule::WholeKey);
    let gen3_bytes = gen3.encode().unwrap();
    write_raw(&*dir, FLEET_BLOCK_TWIN_NAME, &gen3_bytes);
    assert_eq!(
        open_fleet_block(&*dir).unwrap(),
        FleetOpen::Formatted {
            block: gen3.clone(),
            repair: Some(FleetRepair::SyncedLaggingCopy0 {
                from_generation: 2,
                to_generation: 3,
            }),
        }
    );
    assert_eq!(read_all(&*dir, FLEET_BLOCK_NAME), gen3_bytes);

    // (h) Monotonic write advances both copies cleanly.
    let gen4 = sample_fleet_block(4, 55, 1, 5, PartitionRule::WholeKey);
    write_fleet_block(&*dir, &gen4).unwrap();
    assert_eq!(
        open_fleet_block(&*dir).unwrap(),
        FleetOpen::Formatted {
            block: gen4,
            repair: None,
        }
    );
}

// ---------------------------------------------------------------------------
// 4. SimDisk crash mid-write matrix across every atomic step
// ---------------------------------------------------------------------------

#[test]
fn sim_disk_mid_write_crash_matrix_recovers_cleanly_at_every_step() {
    let gen1 = sample_fleet_block(1, 303, 0, 4, PartitionRule::WholeKey);
    let gen2 = sample_fleet_block(2, 303, 0, 4, PartitionRule::prefix(b'/', 1).unwrap());

    // (a) Crash at every mutating step of initial `format_fleet_block` (10 steps = 2 * 5).
    for cut in 1..=10usize {
        let clock = SimClock::new(1_000_000_000);
        let sim = SimDisk::new(100 + cut as u64, clock);
        let raw_dir = sim.dir("node");
        let tracker = IoTracker::new(InjectOp::FailOnStep(cut));
        let fault_dir = CountingDir::wrap(raw_dir.clone(), tracker);

        assert!(format_fleet_block(&*fault_dir, &gen1).is_err());
        sim.crash();

        match open_fleet_block(&*raw_dir).unwrap() {
            FleetOpen::Unformatted => {
                // Only valid before copy 0 was durably renamed.
                assert!(
                    cut <= 5,
                    "unexpected Unformatted after copy 0 synced at cut {cut}"
                );
            }
            FleetOpen::Formatted { block, .. } => {
                assert_eq!(block, gen1);
                assert_eq!(
                    read_all(&*raw_dir, FLEET_BLOCK_NAME),
                    read_all(&*raw_dir, FLEET_BLOCK_TWIN_NAME)
                );
            }
        }
    }

    // (b) Crash at every mutating step of `write_fleet_block` updating gen 1 -> gen 2.
    for cut in 1..=10usize {
        let clock = SimClock::new(1_000_000_000);
        let sim = SimDisk::new(200 + cut as u64, clock);
        let raw_dir = sim.dir("node");
        format_fleet_block(&*raw_dir, &gen1).unwrap();

        let tracker = IoTracker::new(InjectOp::FailOnStep(cut));
        let fault_dir = CountingDir::wrap(raw_dir.clone(), tracker);
        assert!(write_fleet_block(&*fault_dir, &gen2).is_err());
        sim.crash();

        match open_fleet_block(&*raw_dir).unwrap() {
            FleetOpen::Formatted { block, .. } => {
                assert!(
                    block == gen1 || block == gen2,
                    "cut {cut} recovered unexpected block: {block:?}"
                );
                // Reopening left both copies synced and identical.
                assert_eq!(
                    read_all(&*raw_dir, FLEET_BLOCK_NAME),
                    read_all(&*raw_dir, FLEET_BLOCK_TWIN_NAME)
                );
                assert_eq!(
                    open_fleet_block(&*raw_dir).unwrap(),
                    FleetOpen::Formatted {
                        block,
                        repair: None,
                    }
                );
            }
            FleetOpen::Unformatted => panic!("existing fleet block lost at cut {cut}"),
        }
    }

    // (c) Crash at every mutating step of `save_fleet_hints` replacing an existing hint snapshot.
    let mut old_hints = Table::new(4).unwrap();
    old_hints
        .merge(
            make_entry(0, 0, 1, Some(0), Some(0), &[0, 1, 2]),
            Source::Hint,
        )
        .unwrap();
    let mut new_hints = Table::new(4).unwrap();
    new_hints
        .merge(
            make_entry(0, 0, 2, Some(1), Some(1), &[1, 2, 3]),
            Source::Hint,
        )
        .unwrap();

    for cut in 1..=5usize {
        let clock = SimClock::new(1_000_000_000);
        let sim = SimDisk::new(300 + cut as u64, clock);
        let raw_dir = sim.dir("node");
        save_fleet_hints(&*raw_dir, 303, &old_hints).unwrap();

        let tracker = IoTracker::new(InjectOp::FailOnStep(cut));
        let fault_dir = CountingDir::wrap(raw_dir.clone(), tracker);
        assert!(save_fleet_hints(&*fault_dir, 303, &new_hints).is_err());
        sim.crash();

        let stats = FleetHintStats::new();
        let loaded = load_fleet_hints(&*raw_dir, 303, 4, Some(&stats))
            .expect("atomic hint replacement must survive crash");
        assert_eq!(stats.ignored_total(), 0);
        let epoch = loaded.get(0).unwrap().entry().epoch();
        assert!(
            epoch == 1 || epoch == 2,
            "unexpected hint epoch {epoch} at cut {cut}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Both copies damaged, single corrupt with missing twin, conflict, future version
// ---------------------------------------------------------------------------

#[test]
fn both_copies_damaged_conflicting_or_future_version_refused_naming_files() {
    let clock = SimClock::new(1_000_000_000);
    let sim = SimDisk::new(5, clock);
    let dir = sim.dir("damaged");
    let block = sample_fleet_block(1, 88, 0, 4, PartitionRule::WholeKey);
    format_fleet_block(&*dir, &block).unwrap();

    // (a) Both copies bit-flipped -> Corrupt naming both files.
    assert!(sim.corrupt("damaged", FLEET_BLOCK_NAME, 10, 0x01));
    assert!(sim.corrupt("damaged", FLEET_BLOCK_TWIN_NAME, 30, 0x02));
    let err = open_fleet_block(&*dir).unwrap_err();
    match &err {
        FleetError::Corrupt { file, .. } => {
            assert!(file.contains(FLEET_BLOCK_NAME), "{file}");
            assert!(file.contains(FLEET_BLOCK_TWIN_NAME), "{file}");
        }
        other => panic!("expected Corrupt, got {other:?}"),
    }
    assert!(err.to_string().contains(FLEET_BLOCK_NAME));
    assert!(err.to_string().contains(FLEET_BLOCK_TWIN_NAME));
    // `write_fleet_block` also refuses to silently overwrite two corrupt copies.
    let next = sample_fleet_block(2, 88, 0, 4, PartitionRule::WholeKey);
    assert!(matches!(
        write_fleet_block(&*dir, &next),
        Err(FleetError::Corrupt { .. })
    ));

    // (b) Copy 0 missing + copy 1 corrupt -> Corrupt naming `fleet.block.1` (NEVER Unformatted!).
    dir.remove(FLEET_BLOCK_NAME).unwrap();
    dir.sync().unwrap();
    let err = open_fleet_block(&*dir).unwrap_err();
    assert!(
        matches!(&err, FleetError::Corrupt { file, .. } if file == FLEET_BLOCK_TWIN_NAME),
        "{err:?}"
    );

    // (c) Copy 0 corrupt + copy 1 missing -> Corrupt naming `fleet.block`.
    write_raw(&*dir, FLEET_BLOCK_NAME, b"not-a-fleet-block");
    dir.remove(FLEET_BLOCK_TWIN_NAME).unwrap();
    dir.sync().unwrap();
    let err = open_fleet_block(&*dir).unwrap_err();
    assert!(
        matches!(&err, FleetError::Corrupt { file, .. } if file == FLEET_BLOCK_NAME),
        "{err:?}"
    );

    // (d) Same generation on both copies with conflicting payloads -> fail-closed Corrupt.
    let alt_a = sample_fleet_block(2, 88, 0, 4, PartitionRule::WholeKey);
    let alt_b = sample_fleet_block(2, 99, 0, 4, PartitionRule::WholeKey);
    write_raw(&*dir, FLEET_BLOCK_NAME, &alt_a.encode().unwrap());
    write_raw(&*dir, FLEET_BLOCK_TWIN_NAME, &alt_b.encode().unwrap());
    assert!(matches!(
        open_fleet_block(&*dir),
        Err(FleetError::Corrupt { .. })
    ));

    // (e) Checksum-valid newer format version on copy 1 refuses open without clobbering copy 1.
    let mut future_bytes = alt_a.encode().unwrap();
    future_bytes[8..12].copy_from_slice(&99u32.to_le_bytes());
    seal_crc(&mut future_bytes);
    write_raw(&*dir, FLEET_BLOCK_TWIN_NAME, &future_bytes);
    assert!(matches!(
        open_fleet_block(&*dir),
        Err(FleetError::UnsupportedVersion {
            ref file,
            version: 99,
        }) if file == FLEET_BLOCK_TWIN_NAME
    ));
    assert_eq!(read_all(&*dir, FLEET_BLOCK_TWIN_NAME), future_bytes);
}

// ---------------------------------------------------------------------------
// 6. Config & routing validation naming both expected and stored values
// ---------------------------------------------------------------------------

#[test]
fn config_and_routing_mismatch_refused_naming_both_expected_and_stored() {
    let block = sample_fleet_block(1, 4242, 3, 12, PartitionRule::prefix(b':', 2).unwrap());

    // Exact match and omitted optional fields pass.
    block.validate_config(3, Some(4242), Some(12)).unwrap();
    block.validate_config(3, None, None).unwrap();
    block
        .validate_routing(Some(block.routing_seed), Some(block.partition_rule))
        .unwrap();

    // Node ID mismatch names both 7 (expected) and 3 (stored).
    let err = block.validate_config(7, Some(4242), Some(12)).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(
            err,
            FleetError::ConfigMismatch {
                field: "node_id",
                ..
            }
        ),
        "{msg}"
    );
    assert!(msg.contains('7') && msg.contains('3'), "{msg}");

    // Cluster ID mismatch names both 9999 and 4242.
    let err = block.validate_config(3, Some(9999), Some(12)).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(
            err,
            FleetError::ConfigMismatch {
                field: "cluster_id",
                ..
            }
        ),
        "{msg}"
    );
    assert!(msg.contains("9999") && msg.contains("4242"), "{msg}");

    // Partition count mismatch names both 16 and 12.
    let err = block.validate_config(3, Some(4242), Some(16)).unwrap_err();
    let msg = err.to_string();
    assert!(
        matches!(
            err,
            FleetError::ConfigMismatch {
                field: "partitions",
                ..
            }
        ),
        "{msg}"
    );
    assert!(msg.contains("16") && msg.contains("12"), "{msg}");

    // Routing seed mismatch reports fingerprints only, never raw secret bytes.
    let other_seed = RoutingSeed::from_bytes([0xE1; 16]);
    let err = block.validate_routing(Some(other_seed), None).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains(&format!("{:016x}", other_seed.fingerprint())));
    assert!(msg.contains(&format!("{:016x}", block.routing_seed.fingerprint())));
    assert!(!msg.contains("5a5a5a5a") && !msg.contains("e1e1e1e1"));

    // Partition rule mismatch names both rules.
    let err = block
        .validate_routing(None, Some(PartitionRule::WholeKey))
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("whole-key") && msg.contains("prefix 0x3a 2"),
        "{msg}"
    );
}

// ---------------------------------------------------------------------------
// 7. Hint file atomic save/load, corrupt-ignored stats, and seed rank order
// ---------------------------------------------------------------------------

#[test]
fn hints_save_load_corrupt_ignored_and_seed_placement_table_rank_order() {
    let clock = SimClock::new(1_000_000_000);
    let sim = SimDisk::new(7, clock);
    let dir = sim.dir("hints");
    let fleet = sample_fleet_block(1, 500, 0, 6, PartitionRule::WholeKey);
    format_fleet_block(&*dir, &fleet).unwrap();

    // Missing hint file -> None with zero warnings.
    let stats = FleetHintStats::new();
    assert!(load_fleet_hints(&*dir, 500, 6, Some(&stats)).is_none());
    assert_eq!(stats.ignored_total(), 0);

    // Build a hint table exercising every rank transition against own records & formation.
    let mut saved_hints = Table::new(6).unwrap();
    // Partition 1: hint at epoch 0, view None (different addresses than formation) must beat formation!
    let p1_hint = make_entry(1, 0, 0, None, None, &[3, 0, 1]);
    saved_hints.merge(p1_hint.clone(), Source::Sent).unwrap();
    // Partition 2: stale hint (epoch 1, view 9) will be overridden by own (epoch 3, view 2).
    let p2_hint = make_entry(2, 0, 1, Some(9), Some(2), &[2, 3, 0]);
    saved_hints.merge(p2_hint, Source::Sent).unwrap();
    // Partition 3: hint carrying raised correction count 5 at (epoch 2, view 1) -> own adopts count 5!
    let p3_hint = make_entry(3, 5, 2, Some(1), Some(3), &[3, 0, 1]);
    saved_hints.merge(p3_hint, Source::Sent).unwrap();
    // Partition 4: hint at strictly higher epoch 4 -> own at epoch 1 must NOT downgrade it!
    let p4_hint = make_entry(4, 0, 4, Some(0), Some(0), &[0, 2, 3]);
    saved_hints.merge(p4_hint.clone(), Source::Sent).unwrap();
    // Partition 5: identical entry to own -> source rises from Hint to Own!
    let p5_same = make_entry(5, 0, 2, Some(0), Some(1), &[1, 2, 3]);
    saved_hints.merge(p5_same.clone(), Source::Sent).unwrap();
    // Node entry preserved through hint round-trip.
    let node_hint = NodeEntry::new(2, 7, 42, true, true, vec![3]).unwrap();
    saved_hints.merge_node(node_hint.clone(), Source::Sent);

    // Save/load round-trip on SimDisk and StdDir.
    save_fleet_hints(&*dir, 500, &saved_hints).unwrap();
    let loaded = load_fleet_hints(&*dir, 500, 6, Some(&stats)).expect("hints must load");
    assert_eq!(stats.ignored_total(), 0);
    assert_eq!(loaded.get(1).unwrap().source(), Source::Hint);
    assert_eq!(loaded.get(1).unwrap().entry(), &p1_hint);
    assert_eq!(loaded.node(2).unwrap().entry(), &node_hint);
    assert_eq!(loaded.node(2).unwrap().source(), Source::Hint);

    let tmp = TempDirGuard::new("hints");
    let std_dir = StdDir::open(&tmp.path, StdOptions::default()).unwrap();
    save_fleet_hints(&*std_dir, 500, &saved_hints).unwrap();
    assert!(load_fleet_hints(&*std_dir, 500, 6, Some(&stats)).is_some());

    // Seed table with own records > hints > formation placement.
    let p2_own = make_entry(2, 0, 3, Some(2), Some(0), &[0, 1, 2]);
    let p3_own = make_entry(3, 0, 2, Some(1), Some(3), &[3, 0, 1]);
    let p4_own_stale = make_entry(4, 0, 1, Some(0), Some(0), &[0, 1, 2]);
    let seeded = seed_placement_table(
        &fleet,
        [
            p2_own.clone(),
            p3_own.clone(),
            p4_own_stale,
            p5_same.clone(),
        ],
        Some(&loaded),
    )
    .unwrap();

    // Partition 0: neither own nor hint -> Formation (lowest rank).
    let s0 = seeded.get(0).unwrap();
    assert_eq!(s0.source(), Source::Formation);
    assert_eq!(s0.entry().epoch(), 0);
    assert_eq!(s0.entry().view(), None);
    assert_eq!(s0.entry(), &fleet.formation_entry(0).unwrap());

    // Partition 1: hint beats formation even at (count=0, epoch=0, view=None).
    let s1 = seeded.get(1).unwrap();
    assert_eq!(s1.source(), Source::Hint);
    assert_eq!(s1.entry(), &p1_hint);

    // Partition 2: own (epoch 3) beats stale hint (epoch 1).
    let s2 = seeded.get(2).unwrap();
    assert_eq!(s2.source(), Source::Own);
    assert_eq!(s2.entry(), &p2_own);

    // Partition 3: own inherits correction count 5 from hint and raises to Source::Own.
    let s3 = seeded.get(3).unwrap();
    assert_eq!(s3.source(), Source::Own);
    assert_eq!(s3.entry().count(), 5);
    assert_eq!(s3.entry(), &p3_own.with_count(5));

    // Partition 4: stale own (epoch 1) never overrides higher hint (epoch 4).
    let s4 = seeded.get(4).unwrap();
    assert_eq!(s4.source(), Source::Hint);
    assert_eq!(s4.entry(), &p4_hint);

    // Partition 5: identical own raises source from Hint to Own.
    let s5 = seeded.get(5).unwrap();
    assert_eq!(s5.source(), Source::Own);
    assert_eq!(s5.entry(), &p5_same);

    // Node entry carried into seeded table.
    assert_eq!(seeded.node(2).unwrap().entry(), &node_hint);

    // Cluster or partition mismatch ignored gracefully and counted.
    assert!(load_fleet_hints(&*dir, 999, 6, Some(&stats)).is_none());
    assert_eq!(stats.ignored_mismatch(), 1);
    assert!(load_fleet_hints(&*dir, 500, 8, Some(&stats)).is_none());
    assert_eq!(stats.ignored_mismatch(), 2);

    // Corrupt hint file ignored gracefully without failing boot.
    assert!(sim.corrupt("hints", FLEET_HINTS_NAME, 20, 0xFF));
    assert!(load_fleet_hints(&*dir, 500, 6, Some(&stats)).is_none());
    assert_eq!(stats.ignored_corrupt(), 1);

    // Unknown future hint version ignored gracefully.
    let mut future_hints = encode_fleet_hints(500, &saved_hints).unwrap();
    future_hints[8..12].copy_from_slice(&7u32.to_le_bytes());
    seal_crc(&mut future_hints);
    write_raw(&*dir, FLEET_HINTS_NAME, &future_hints);
    assert!(load_fleet_hints(&*dir, 500, 6, Some(&stats)).is_none());
    assert_eq!(stats.ignored_corrupt(), 2);

    // Read I/O error on hint file ignored gracefully and counted under `ignored_io`.
    write_raw(
        &*dir,
        FLEET_HINTS_NAME,
        &encode_fleet_hints(500, &saved_hints).unwrap(),
    );
    sim.fail_next_reads_in("hints", 1);
    assert!(load_fleet_hints(&*dir, 500, 6, Some(&stats)).is_none());
    assert_eq!(stats.ignored_io(), 1);
}

// ---------------------------------------------------------------------------
// 8. Bounds / DoS rejection on truncated, oversized, and crafted untrusted bytes
// ---------------------------------------------------------------------------

#[test]
fn bounds_and_dos_rejection_on_malformed_fleet_and_hint_files() {
    let valid_block = sample_fleet_block(1, 12, 0, 2, PartitionRule::WholeKey);
    let valid_bytes = valid_block.encode().unwrap();

    // Every truncated prefix of a valid fleet block is cleanly refused (zero panics).
    for len in 0..valid_bytes.len() {
        assert!(FleetBlock::decode(&valid_bytes[..len]).is_err());
    }

    // Trailing garbage with recomputed CRC is refused.
    let mut trailing = valid_bytes.clone();
    trailing.push(0);
    seal_crc(&mut trailing);
    assert!(FleetBlock::decode(&trailing).is_err());

    // Crafted valid-CRC fleet block claiming `MAX_FLEET_PARTITIONS` with tiny payload -> no OOM.
    let mut bomb = valid_bytes.clone();
    bomb[36..40].copy_from_slice(&MAX_FLEET_PARTITIONS.to_le_bytes());
    seal_crc(&mut bomb);
    assert!(matches!(
        FleetBlock::decode(&bomb),
        Err(FleetError::Corrupt { .. })
    ));

    // Crafted valid-CRC fleet block with `partitions = u32::MAX` -> rejected immediately.
    let mut bomb_max = valid_bytes.clone();
    bomb_max[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
    seal_crc(&mut bomb_max);
    assert!(matches!(
        FleetBlock::decode(&bomb_max),
        Err(FleetError::Corrupt { .. })
    ));

    // Crafted valid-CRC fleet block with generation = 0, reserved != 0, node_id = u16::MAX, version = 0.
    for (offset, patch) in [
        (8usize, 0u32.to_le_bytes().as_slice()), // version 0
        (16, 0u64.to_le_bytes().as_slice()),     // generation 0
        (32, u16::MAX.to_le_bytes().as_slice()), // reserved node_id 65535
        (34, 1u16.to_le_bytes().as_slice()),     // non-zero reserved header
    ] {
        let mut bad = valid_bytes.clone();
        bad[offset..offset + patch.len()].copy_from_slice(patch);
        seal_crc(&mut bad);
        assert!(
            matches!(FleetBlock::decode(&bad), Err(FleetError::Corrupt { .. })),
            "expected Corrupt for patch at offset {offset}"
        );
    }

    // Crafted valid-CRC fleet block with invalid partition_rule tag / fields.
    let mut bad_rule = valid_bytes.clone();
    bad_rule[65] = 9; // unknown rule tag
    seal_crc(&mut bad_rule);
    assert!(matches!(
        FleetBlock::decode(&bad_rule),
        Err(FleetError::Corrupt { .. })
    ));

    // Crafted valid-CRC hint file claiming huge entry_count / node_count on tiny buffer -> no OOM.
    let mut hint_bomb = [0u8; 36];
    hint_bomb[..8].copy_from_slice(&FLEET_HINTS_MAGIC);
    hint_bomb[8..12].copy_from_slice(&1u32.to_le_bytes());
    hint_bomb[16..24].copy_from_slice(&12u64.to_le_bytes()); // cluster_id
    hint_bomb[24..28].copy_from_slice(&MAX_FLEET_PARTITIONS.to_le_bytes()); // partitions
    hint_bomb[28..32].copy_from_slice(&500_000u32.to_le_bytes()); // entry_count
    hint_bomb[32..36].copy_from_slice(&60_000u32.to_le_bytes()); // node_count
    seal_crc(&mut hint_bomb);
    assert!(matches!(
        decode_fleet_hints(&hint_bomb),
        Err(FleetError::Corrupt { .. })
    ));

    // A 36-byte valid-CRC hint file claiming `MAX_FLEET_PARTITIONS` with 0 entries is
    // rejected as `ignored_mismatch` before `Table::new(MAX_FLEET_PARTITIONS)` allocates.
    let mut mismatch_bomb = [0u8; 36];
    mismatch_bomb[..8].copy_from_slice(&FLEET_HINTS_MAGIC);
    mismatch_bomb[8..12].copy_from_slice(&1u32.to_le_bytes());
    mismatch_bomb[16..24].copy_from_slice(&12u64.to_le_bytes());
    mismatch_bomb[24..28].copy_from_slice(&MAX_FLEET_PARTITIONS.to_le_bytes());
    seal_crc(&mut mismatch_bomb);
    let bomb_sim = SimDisk::new(88, SimClock::new(1_000_000_000));
    let bomb_dir = bomb_sim.dir("bomb");
    write_raw(&*bomb_dir, FLEET_HINTS_NAME, &mismatch_bomb);
    let bomb_stats = FleetHintStats::new();
    assert!(load_fleet_hints(&*bomb_dir, 12, 2, Some(&bomb_stats)).is_none());
    assert_eq!(bomb_stats.ignored_mismatch(), 1);
    assert_eq!(bomb_stats.ignored_corrupt(), 0);

    // A short 24-byte checksum-valid future v2 fleet block (shorter than v1's minimum)
    // is still recognized as `UnsupportedVersion` rather than truncated v1 corruption.
    let mut short_v2 = [0u8; 24];
    short_v2[..8].copy_from_slice(&FLEET_BLOCK_MAGIC);
    short_v2[8..12].copy_from_slice(&2u32.to_le_bytes());
    seal_crc(&mut short_v2);
    assert!(matches!(
        FleetBlock::decode(&short_v2),
        Err(FleetError::UnsupportedVersion { version: 2, .. })
    ));

    // Crafted valid-CRC hint file with duplicate partition entry is rejected.
    let e0 = make_entry(0, 0, 1, Some(0), Some(0), &[0, 1, 2]);
    let mut dup_hints = vec![0u8; 36];
    dup_hints[..8].copy_from_slice(&FLEET_HINTS_MAGIC);
    dup_hints[8..12].copy_from_slice(&1u32.to_le_bytes());
    dup_hints[16..24].copy_from_slice(&12u64.to_le_bytes());
    dup_hints[24..28].copy_from_slice(&4u32.to_le_bytes());
    dup_hints[28..32].copy_from_slice(&2u32.to_le_bytes()); // 2 entries
    dup_hints[32..36].copy_from_slice(&0u32.to_le_bytes());
    for _ in 0..2 {
        dup_hints.extend_from_slice(&(e0.bytes().len() as u16).to_le_bytes());
        dup_hints.extend_from_slice(e0.bytes());
    }
    seal_crc(&mut dup_hints);
    assert!(matches!(
        decode_fleet_hints(&dup_hints),
        Err(FleetError::Corrupt { .. })
    ));

    // Oversized fleet.block (> 64 MiB) is rejected BEFORE reading or allocating.
    let reads = Arc::new(AtomicUsize::new(0));
    let oversized_fleet = OversizedDir {
        file_name: FLEET_BLOCK_NAME.to_owned(),
        reported_len: (MAX_FLEET_BLOCK_BYTES as u64) + 1,
        reads: reads.clone(),
    };
    assert!(matches!(
        open_fleet_block(&oversized_fleet),
        Err(FleetError::Corrupt { ref file, .. }) if file == FLEET_BLOCK_NAME
    ));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Oversized fleet.hints (> 64 MiB) is ignored gracefully BEFORE reading or allocating.
    let hint_reads = Arc::new(AtomicUsize::new(0));
    let oversized_hints = OversizedDir {
        file_name: FLEET_HINTS_NAME.to_owned(),
        reported_len: (MAX_FLEET_HINTS_BYTES as u64) + 1,
        reads: hint_reads.clone(),
    };
    let stats = FleetHintStats::new();
    assert!(load_fleet_hints(&oversized_hints, 12, 2, Some(&stats)).is_none());
    assert_eq!(stats.ignored_corrupt(), 1);
    assert_eq!(hint_reads.load(Ordering::SeqCst), 0);

    // Bad magic on fleet block and hint file rejected.
    let mut bad_magic = valid_bytes;
    bad_magic[..8].copy_from_slice(b"BADMAGIC");
    seal_crc(&mut bad_magic);
    assert!(matches!(
        FleetBlock::decode(&bad_magic),
        Err(FleetError::Corrupt { .. })
    ));
    assert_ne!(FLEET_BLOCK_MAGIC, FLEET_HINTS_MAGIC);
}

// ---------------------------------------------------------------------------
// 9. Fault injection confirming ZERO retries on write/sync/rename/dir-sync
// ---------------------------------------------------------------------------

#[test]
fn fault_injection_enforces_zero_retries_on_write_sync_rename_and_dir_sync() {
    let block = sample_fleet_block(1, 77, 0, 4, PartitionRule::WholeKey);
    let mut hints = Table::new(4).unwrap();
    hints
        .merge(
            make_entry(0, 0, 1, Some(0), Some(0), &[0, 1, 2]),
            Source::Hint,
        )
        .unwrap();

    for (inject, expected_op) in [
        (InjectOp::Create, "create"),
        (InjectOp::Write, "write"),
        (InjectOp::FileSync, "sync"),
        (InjectOp::Rename, "rename"),
        (InjectOp::DirSync, "dir_sync"),
    ] {
        // (a) `format_fleet_block`: fails immediately on first error with zero retries.
        let clock = SimClock::new(1_000_000_000);
        let sim = SimDisk::new(400, clock);
        let tracker = IoTracker::new(inject);
        let dir = CountingDir::wrap(sim.dir("fmt"), tracker.clone());

        let err = format_fleet_block(&*dir, &block).unwrap_err();
        assert!(
            matches!(err, FleetError::Io { op, .. } if op == expected_op),
            "expected Io({expected_op}), got {err:?}"
        );
        let st = tracker.lock().unwrap();
        match inject {
            InjectOp::Create => {
                assert_eq!(st.creates.load(Ordering::SeqCst), 1);
                assert_eq!(st.writes.load(Ordering::SeqCst), 0);
            }
            InjectOp::Write => {
                assert_eq!(st.writes.load(Ordering::SeqCst), 1);
                assert_eq!(st.file_syncs.load(Ordering::SeqCst), 0);
            }
            InjectOp::FileSync => {
                assert_eq!(st.file_syncs.load(Ordering::SeqCst), 1);
                assert_eq!(st.renames.load(Ordering::SeqCst), 0);
            }
            InjectOp::Rename => {
                assert_eq!(st.renames.load(Ordering::SeqCst), 1);
                assert_eq!(st.dir_syncs.load(Ordering::SeqCst), 0);
            }
            InjectOp::DirSync => {
                assert_eq!(st.dir_syncs.load(Ordering::SeqCst), 1);
                assert_eq!(st.creates.load(Ordering::SeqCst), 1);
            }
            InjectOp::FailOnStep(_) => unreachable!(),
        }
        drop(st);

        // (b) `save_fleet_hints`: fails immediately on first error with zero retries.
        let clock2 = SimClock::new(1_000_000_000);
        let sim2 = SimDisk::new(401, clock2);
        let tracker2 = IoTracker::new(inject);
        let dir2 = CountingDir::wrap(sim2.dir("h"), tracker2.clone());
        let err = save_fleet_hints(&*dir2, 77, &hints).unwrap_err();
        assert!(matches!(err, FleetError::Io { op, .. } if op == expected_op));
        let st2 = tracker2.lock().unwrap();
        match inject {
            InjectOp::Create => assert_eq!(st2.creates.load(Ordering::SeqCst), 1),
            InjectOp::Write => assert_eq!(st2.writes.load(Ordering::SeqCst), 1),
            InjectOp::FileSync => assert_eq!(st2.file_syncs.load(Ordering::SeqCst), 1),
            InjectOp::Rename => assert_eq!(st2.renames.load(Ordering::SeqCst), 1),
            InjectOp::DirSync => assert_eq!(st2.dir_syncs.load(Ordering::SeqCst), 1),
            InjectOp::FailOnStep(_) => unreachable!(),
        }
    }

    // (c) `open_fleet_block` repair path also performs zero retries on SimDisk-injected faults.
    for inject in [
        InjectOp::Write,
        InjectOp::FileSync,
        InjectOp::Rename,
        InjectOp::DirSync,
    ] {
        let clock = SimClock::new(1_000_000_000);
        let sim = SimDisk::new(402, clock);
        let raw_dir = sim.dir("rep");
        format_fleet_block(&*raw_dir, &block).unwrap();
        assert!(sim.corrupt("rep", FLEET_BLOCK_TWIN_NAME, 18, 0x40));

        let tracker = IoTracker::new(inject);
        let dir = CountingDir::wrap(raw_dir, tracker.clone());
        assert!(matches!(
            open_fleet_block(&*dir),
            Err(FleetError::Io { .. })
        ));
        let st = tracker.lock().unwrap();
        match inject {
            InjectOp::Write => assert_eq!(st.writes.load(Ordering::SeqCst), 1),
            InjectOp::FileSync => assert_eq!(st.file_syncs.load(Ordering::SeqCst), 1),
            InjectOp::Rename => assert_eq!(st.renames.load(Ordering::SeqCst), 1),
            InjectOp::DirSync => assert_eq!(st.dir_syncs.load(Ordering::SeqCst), 1),
            _ => unreachable!(),
        }
    }
}
