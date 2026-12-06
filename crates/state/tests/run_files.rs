//! A run's file on a device: written under a temporary name, read back from the device and
//! checked before it is named, read by blocks, and repaired whole from its parity; each fault
//! of the simulated disk on one file.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use zero_rs_state::block::Op;
use zero_rs_state::cache::BlockCache;
use zero_rs_state::footer;
use zero_rs_state::format::{FileId, Parity, Settings, TableSettings};
use zero_rs_state::parity::Trailer;
use zero_rs_state::run::{
    Blocks, BuiltRun, Checked, FileBlocks, Found, Reads, Run, RunBuilder, RunError, RunSpec,
    RunWriter, repair,
};
use zr_io::{Clock, Dir, File, Pending, SimClock, SimDisk, StdDir, StdOptions};

const BS: usize = 16 * 1024;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next()) * u128::from(n)) >> 64) as u64
    }
}

fn settings(parity: Parity) -> Settings {
    let mut s = Settings {
        parity,
        ..Settings::default()
    };
    s.block_size = BS as u32;
    s.tables = vec![
        TableSettings::records(1),
        TableSettings {
            bits: 0,
            ..TableSettings::records(2)
        },
        TableSettings {
            bits: 20,
            ..TableSettings::records(3)
        },
    ];
    s
}

fn key(table: u16, n: u64) -> Vec<u8> {
    let mut k = table.to_be_bytes().to_vec();
    k.extend_from_slice(&n.to_be_bytes());
    k
}

type Map = BTreeMap<Vec<u8>, (Op, Vec<u8>)>;

/// A map of entries over three tables, values of every size, large ones among them.
fn map(rng: &mut Rng, n: u64) -> Map {
    let mut m = Map::new();
    for i in 0..n {
        let table = [1u16, 2, 3][(i % 3) as usize];
        let k = key(table, 2 * rng.below(1 << 40));
        let op = match rng.below(10) {
            0 => Op::Delete,
            1 => Op::Add,
            _ => Op::Put,
        };
        let len = match (op, rng.below(200)) {
            (Op::Delete, _) => 0,
            (_, 0) => 16 * 1024 + rng.below(40_000) as usize,
            (_, 1..=20) => rng.below(2_000) as usize,
            _ => rng.below(120) as usize,
        };
        let value: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        m.insert(k, (op, value));
    }
    m
}

/// Range deletions between the map's keys of table 1, apart from each other, none covering a
/// key of the map.
fn ranges(m: &Map) -> Vec<(Vec<u8>, Vec<u8>)> {
    let keys: Vec<&Vec<u8>> = m.keys().filter(|k| k[..2] == [0, 1]).collect();
    keys.windows(2)
        .step_by(97)
        .map(|w| {
            let mut start = w[0].clone();
            *start.last_mut().unwrap() += 1;
            (start, w[1].clone())
        })
        .collect()
}

fn build(n: u32, s: &Settings, m: &Map, r: &[(Vec<u8>, Vec<u8>)]) -> BuiltRun {
    let spec = RunSpec {
        id: FileId::new(u64::from(n) + 10, 1, n % 4096).unwrap(),
        level: 2,
        last_level: true,
        last: true,
        first_position: 100,
        last_position: 200,
        inputs: Vec::new(),
    };
    let mut b = RunBuilder::new(spec, s);
    for (k, (op, v)) in m {
        b.add(*op, k, v).unwrap();
    }
    for (start, end) in r {
        b.add_range(start, end).unwrap();
    }
    b.finish().unwrap()
}

/// A run of `n` entries of seed `seed` and its map, under `parity`.
fn run_of(seed: u64, n: u64, parity: Parity) -> (BuiltRun, Map, Settings) {
    let s = settings(parity);
    let m = map(&mut Rng(seed), n);
    let built = build(seed as u32, &s, &m, &[]);
    (built, m, s)
}

fn disk(seed: u64) -> SimDisk {
    SimDisk::new(seed, SimClock::new(0))
}

/// Moves a simulated clock on while it lives, so that the disk's asynchronous writes end.
struct Ticking {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Ticking {
    fn new(clock: SimClock) -> Ticking {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                clock.advance(1_000_000);
                std::thread::sleep(Duration::from_micros(200));
            }
        });
        Ticking {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Ticking {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

/// Writes `built` into `dir` with a writer of its own, and gives what became of it.
fn write_one(dir: &Arc<dyn Dir>, built: &BuiltRun) -> Checked {
    let mut w = RunWriter::new(dir.clone(), Reads::Direct);
    w.write(built).unwrap();
    let mut done = w.finish();
    assert_eq!(done.len(), 1);
    done.pop().unwrap()
}

/// The blocks of the write of the `i`th piece of `built`'s file: one stripe of its groups.
fn piece(built: &BuiltRun, i: u32) -> Vec<u32> {
    let g = built.layout.groups();
    (i * g..((i + 1) * g).min(built.layout.blocks())).collect()
}

/// The hash a list names for `built`'s file: of its index and footer blocks.
fn hash_of(built: &BuiltRun) -> [u8; 32] {
    let first = built.footer.index[0].slot as usize * BS;
    footer::footer_hash(&built.image[first..built.layout.content() as usize * BS])
}

/// Opens the named file of `built` in `dir`.
fn open(dir: &dyn Dir, built: &BuiltRun) -> Box<dyn File> {
    dir.open(&built.footer.id.file_name()).unwrap()
}

/// Checks that the file reads as `m`: every key, keys not there, and a cursor from the start.
fn reads_as(file: &dyn File, built: &BuiltRun, m: &Map, r: &[(Vec<u8>, Vec<u8>)], seed: u64) {
    let blocks = FileBlocks::new(file, BS, Reads::Direct);
    let id = built.footer.id;
    let parity = built.layout.parity();
    let run = Run::open(&blocks, id, file.len().unwrap(), BS, parity).unwrap();
    assert_eq!(run.footer(), &built.footer);
    assert_eq!(run.ranges(), r, "every range reads the same");
    for (k, (op, v)) in m {
        let want = Found::Entry {
            op: *op,
            value: v.clone(),
        };
        assert_eq!(run.get(&blocks, None, k).unwrap(), want);
    }
    let mut rng = Rng(seed);
    for _ in 0..2_000 {
        let k = key(
            [1u16, 2, 3, 4][rng.below(4) as usize],
            2 * rng.below(1 << 40) + 1,
        );
        let deleted = r.iter().any(|(s, e)| *s <= k && k < *e);
        let want = if deleted {
            Found::Deleted
        } else {
            Found::Absent
        };
        assert_eq!(run.get(&blocks, None, &k).unwrap(), want);
    }
    let all: Vec<_> = run
        .cursor(&blocks, &[])
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| (e.key, (e.op, e.value)))
        .collect();
    assert!(all.iter().map(|(k, v)| (k, v)).eq(m.iter()));
}

#[test]
fn a_run_written_to_a_file_reads_as_the_sorted_map_it_was_built_from() {
    // 15+1 written through the page cache and synced; 14+2 written past it in pieces, each
    // with its sync.
    for (seed, parity, align) in [
        (1, Parity::OneInSixteen, 1),
        (2, Parity::FourteenPlusTwo, 4096),
    ] {
        let s = settings(parity);
        let m = map(&mut Rng(seed), 20_000);
        let r = ranges(&m);
        assert!(r.len() > 10);
        let built = build(seed as u32, &s, &m, &r);
        let disk = disk(seed);
        disk.set_direct_align(align);
        let _ticking = Ticking::new(disk.clock());
        let dir = disk.dir("runs");
        let name = built.footer.id.file_name();
        write_one(&dir, &built).outcome.unwrap();
        assert_eq!(dir.list().unwrap(), vec![name.clone()]);
        let stats = disk.stats_in("runs");
        let len = built.image.len() as u64;
        assert!(
            stats.direct_reads >= len.div_ceil(4 << 20),
            "read back past the cache"
        );
        assert!(len.div_ceil(4 << 20) < built.layout.blocks().into());
        // The name and the bytes are durable.
        disk.crash();
        assert_eq!(disk.read_file("runs", &name).unwrap(), built.image);
        let dir = disk.dir("runs");
        let file = open(&*dir, &built);
        reads_as(&*file, &built, &m, &r, seed);
    }
}

/// A directory that holds the rename of one file until another has been created, and keeps
/// the order of what it was asked.
struct Watching {
    inner: Arc<dyn Dir>,
    hold: (String, String),
    asked: Mutex<Vec<String>>,
    changed: Condvar,
}

impl Dir for Watching {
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
        self.asked.lock().unwrap().push(format!("create {name}"));
        self.changed.notify_all();
        self.inner.create(name)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if from == self.hold.0 {
            let want = format!("create {}", self.hold.1);
            let asked = self.asked.lock().unwrap();
            let (asked, _) = self
                .changed
                .wait_timeout_while(asked, Duration::from_secs(20), |a| !a.contains(&want))
                .unwrap();
            drop(asked);
        }
        self.asked.lock().unwrap().push(format!("rename {from}"));
        self.inner.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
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
}

#[test]
fn a_files_read_back_overlaps_the_next_files_write() {
    let s = settings(Parity::OneInSixteen);
    let runs: Vec<(BuiltRun, Map)> = (0..3)
        .map(|n| {
            let m = map(&mut Rng(40 + n), 6_000);
            (build(40 + n as u32, &s, &m, &[]), m)
        })
        .collect();
    let ids: Vec<FileId> = runs.iter().map(|(b, _)| b.footer.id).collect();
    let disk = disk(4);
    let watching = Arc::new(Watching {
        inner: disk.dir("runs"),
        // The first file is not renamed until the second is being written.
        hold: (ids[0].temp_name(), ids[1].temp_name()),
        asked: Mutex::new(Vec::new()),
        changed: Condvar::new(),
    });
    let dir: Arc<dyn Dir> = watching.clone();
    let mut w = RunWriter::new(dir.clone(), Reads::Direct);
    for (built, _) in &runs {
        w.write(built).unwrap();
    }
    let done = w.finish();
    let order: Vec<FileId> = done.iter().map(|c| c.id).collect();
    assert_eq!(order, ids, "outcomes in the order the files were written");
    assert!(done.iter().all(|c| c.outcome.is_ok()));
    let asked = watching.asked.lock().unwrap().clone();
    let at = |what: String| asked.iter().position(|a| *a == what).unwrap();
    assert!(
        at(format!("create {}", ids[1].temp_name())) < at(format!("rename {}", ids[0].temp_name())),
        "the second file was begun before the first was named: {asked:?}"
    );
    let mut names = dir.list().unwrap();
    names.sort();
    let want: Vec<String> = ids.iter().map(|id| id.file_name()).collect();
    assert_eq!(names, want);
    for (built, m) in &runs {
        reads_as(&*open(&*dir, built), built, m, &[], 4);
    }
}

#[test]
fn read_back_finds_a_lost_write_before_the_list_names_the_run() {
    let (built, m, _) = run_of(5, 20_000, Parity::OneInSixteen);
    let disk = disk(5);
    assert_eq!(
        disk.faults().drive_cache,
        (0, 1),
        "the drive's cache is off"
    );
    let dir = disk.dir("runs");
    // The third write of the file never reaches the medium, and its sync says it did.
    disk.lose_writes_in("runs", 2, 1);
    let checked = write_one(&dir, &built);
    match checked.outcome {
        Err(RunError::ReadBack { file, damaged }) => {
            assert_eq!(file, built.footer.id);
            assert_eq!(damaged, piece(&built, 2), "the blocks of the write lost");
        }
        other => panic!("not found by the read-back: {other:?}"),
    }
    assert_eq!(disk.stats_in("runs").lost_writes, 1);
    assert!(dir.list().unwrap().is_empty(), "not named, and removed");
    // Written again from what it was built from, it is named and reads as its map.
    write_one(&dir, &built).outcome.unwrap();
    disk.crash();
    let dir = disk.dir("runs");
    assert_eq!(dir.list().unwrap(), vec![built.footer.id.file_name()]);
    reads_as(&*open(&*dir, &built), &built, &m, &[], 5);
}

#[test]
fn read_back_finds_a_write_put_astray() {
    let (built, _, _) = run_of(6, 20_000, Parity::FourteenPlusTwo);
    let disk = disk(6);
    let dir = disk.dir("runs");
    disk.misdirect_writes_in("runs", 1, 1);
    match write_one(&dir, &built).outcome {
        Err(RunError::ReadBack { damaged, .. }) => {
            assert!(
                piece(&built, 1).iter().all(|s| damaged.contains(s)),
                "where it belongs, the medium holds what was there before"
            );
        }
        other => panic!("not found by the read-back: {other:?}"),
    }
    assert_eq!(disk.stats_in("runs").misdirected_writes, 1);
    assert!(dir.list().unwrap().is_empty());
}

#[test]
fn a_write_the_drive_loses_after_its_read_back_is_repaired() {
    let (built, m, s) = run_of(7, 20_000, Parity::OneInSixteen);
    let disk = disk(7);
    let mut faults = disk.faults();
    // The drive answers every read past the system's cache from its own cache.
    faults.drive_cache = (1, 1);
    disk.set_faults(faults);
    let dir = disk.dir("runs");
    disk.lose_writes_in("runs", 1, 1);
    write_one(&dir, &built).outcome.unwrap();
    let name = built.footer.id.file_name();
    assert_eq!(dir.list().unwrap(), vec![name.clone()], "named");
    assert!(disk.stats_in("runs").drive_cache_reads > 0);
    // The machine stops, and the drive's cache with it: the write it lost is gone.
    disk.crash();
    assert_ne!(disk.read_file("runs", &name).unwrap(), built.image);
    // A check finds it, and the file is rebuilt from its parity: a write of one stripe takes
    // one block of each group.
    let dir = disk.dir("runs");
    let id = built.footer.id;
    let hash = hash_of(&built);
    let rebuilt = repair(&*dir, id, BS, s.parity, Some(&hash), Reads::Direct).unwrap();
    assert_eq!(rebuilt, piece(&built, 1));
    assert_eq!(disk.read_file("runs", &name).unwrap(), built.image);
    disk.crash();
    assert_eq!(disk.read_file("runs", &name).unwrap(), built.image);
    let dir = disk.dir("runs");
    assert_eq!(dir.list().unwrap(), vec![name]);
    reads_as(&*open(&*dir, &built), &built, &m, &[], 7);
}

#[test]
fn rot_in_a_named_file_is_found_by_its_read_and_rebuilt_from_parity_never_in_place() {
    let (built, m, s) = run_of(8, 20_000, Parity::OneInSixteen);
    let disk = disk(8);
    let dir = disk.dir("runs");
    write_one(&dir, &built).outcome.unwrap();
    let name = built.footer.id.file_name();
    assert!(disk.corrupt("runs", &name, 5 * BS as u64 + 100, 0x10));
    let file = open(&*dir, &built);
    let blocks = FileBlocks::new(&*file, BS, Reads::Direct);
    let run = Run::open(&blocks, built.footer.id, file.len().unwrap(), BS, s.parity).unwrap();
    let refused = m
        .keys()
        .filter(|k| matches!(run.get(&blocks, None, k), Err(RunError::Format(_))))
        .count();
    assert!(refused > 0, "the block's checksum refuses it");
    drop(file);
    disk.record_rewrites();
    let id = built.footer.id;
    let rebuilt = repair(
        &*dir,
        id,
        BS,
        s.parity,
        Some(&hash_of(&built)),
        Reads::Direct,
    );
    assert_eq!(rebuilt.unwrap(), vec![5]);
    assert!(disk.take_rewrites().is_empty(), "nothing written in place");
    assert_eq!(disk.read_file("runs", &name).unwrap(), built.image);
    assert_eq!(dir.list().unwrap(), vec![name]);
    reads_as(&*open(&*dir, &built), &built, &m, &[], 8);
    // A whole file is not written again.
    let whole = repair(&*dir, id, BS, s.parity, None, Reads::Direct).unwrap();
    assert!(whole.is_empty());
}

#[test]
fn a_repair_its_parity_cannot_make_or_its_hash_does_not_name_is_refused_and_changes_nothing() {
    let (built, _, s) = run_of(9, 20_000, Parity::OneInSixteen);
    let disk = disk(9);
    let dir = disk.dir("runs");
    write_one(&dir, &built).outcome.unwrap();
    let name = built.footer.id.file_name();
    let id = built.footer.id;
    // A block rebuilt whole, under a hash that is not its list's.
    assert!(disk.corrupt("runs", &name, 3 * BS as u64 + 7, 1));
    let before = disk.read_file("runs", &name).unwrap();
    let wrong = [7u8; 32];
    assert!(matches!(
        repair(&*dir, id, BS, s.parity, Some(&wrong), Reads::Direct),
        Err(RunError::Format(_))
    ));
    assert_eq!(disk.read_file("runs", &name).unwrap(), before);
    // Two blocks of one group: one parity block rebuilds one.
    let g = built.layout.groups() as u64;
    assert!(disk.corrupt("runs", &name, (3 + g) * BS as u64 + 7, 1));
    let before = disk.read_file("runs", &name).unwrap();
    assert!(matches!(
        repair(
            &*dir,
            id,
            BS,
            s.parity,
            Some(&hash_of(&built)),
            Reads::Direct
        ),
        Err(RunError::Format(_))
    ));
    assert_eq!(disk.read_file("runs", &name).unwrap(), before);
    assert_eq!(dir.list().unwrap(), vec![name]);
}

#[test]
fn a_read_that_fails_is_made_three_times_and_then_taken_for_rot() {
    let s = settings(Parity::OneInSixteen);
    let disk = disk(10);
    let dir = disk.dir("runs");
    // Two reads fail: the third is made, and the file is named.
    let (one, _, _) = run_of(10, 8_000, s.parity);
    disk.fail_next_reads_in("runs", 2);
    write_one(&dir, &one).outcome.unwrap();
    assert_eq!(disk.stats_in("runs").failed_reads, 2);
    // Six fail: the first piece three times, then its first block three times; that block is
    // taken for rot, and the file is not named.
    let (two, _, _) = run_of(11, 8_000, s.parity);
    disk.fail_next_reads_in("runs", 6);
    match write_one(&dir, &two).outcome {
        Err(RunError::ReadBack { damaged, .. }) => assert_eq!(damaged, vec![0]),
        other => panic!("not taken for rot: {other:?}"),
    }
    assert_eq!(dir.list().unwrap(), vec![one.footer.id.file_name()]);
    // In a named file, a block that cannot be read is rebuilt from its parity.
    disk.fail_next_reads_in("runs", 6);
    let rebuilt = repair(
        &*dir,
        one.footer.id,
        BS,
        s.parity,
        Some(&hash_of(&one)),
        Reads::Direct,
    );
    assert_eq!(rebuilt.unwrap(), vec![0]);
    assert_eq!(
        disk.read_file("runs", &one.footer.id.file_name()).unwrap(),
        one.image
    );
}

#[test]
fn a_failed_write_or_sync_is_returned_and_never_made_again() {
    // Through the page cache, and past it in pieces each with its sync.
    for align in [1, 4096] {
        let (built, _, _) = run_of(12, 20_000, Parity::OneInSixteen);
        let disk = disk(12);
        disk.set_direct_align(align);
        let _ticking = Ticking::new(disk.clock());
        let dir = disk.dir("runs");
        let mut w = RunWriter::new(dir.clone(), Reads::Direct);
        disk.fail_next_writes_in("runs", 1);
        assert!(matches!(w.write(&built), Err(RunError::Io(_))));
        let one = disk.stats_in("runs");
        assert_eq!((one.writes, one.failed_writes), (1, 1), "at {align}");
        if align == 1 {
            assert_eq!(one.syncs, 0, "nothing synced after a failed write");
        }
        assert!(dir.list().unwrap().is_empty(), "the temporary file removed");
        disk.fail_next_syncs_in("runs", 1);
        assert!(matches!(w.write(&built), Err(RunError::Io(_))));
        let two = disk.stats_in("runs");
        assert_eq!(two.syncs - one.syncs, 1, "one sync, at {align}");
        assert_eq!(two.failed_syncs - one.failed_syncs, 1);
        let pieces = built.layout.blocks().div_ceil(built.layout.groups());
        let writes = if align > 1 { 1 } else { u64::from(pieces) };
        assert_eq!(
            two.writes - one.writes,
            writes,
            "nothing after the sync that failed"
        );
        assert!(dir.list().unwrap().is_empty());
        assert!(w.finish().is_empty(), "no read-back of a file not written");
    }
}

#[test]
fn a_full_disk_refuses_the_write_and_leaves_no_temporary_file() {
    let (built, m, _) = run_of(13, 20_000, Parity::OneInSixteen);
    let disk = disk(13);
    let dir = disk.dir("runs");
    let used = disk.used();
    disk.set_room(Some(built.image.len() as u64 / 2));
    let mut w = RunWriter::new(dir.clone(), Reads::Direct);
    assert!(matches!(w.write(&built), Err(RunError::Full(_))));
    assert!(dir.list().unwrap().is_empty());
    assert_eq!(disk.used(), used, "its room given back");
    assert!(w.finish().is_empty());
    // Once there is room, it is written.
    disk.set_room(None);
    write_one(&dir, &built).outcome.unwrap();
    reads_as(&*open(&*dir, &built), &built, &m, &[], 13);
}

#[test]
fn a_crash_before_its_name_is_durable_leaves_no_file_under_an_id() {
    let s = settings(Parity::OneInSixteen);
    let runs: Vec<BuiltRun> = (0..4).map(|n| run_of(20 + n, 6_000, s.parity).0).collect();
    let disk = disk(14);
    let named = |disk: &SimDisk| -> Vec<FileId> {
        disk.durable_names("runs")
            .iter()
            .filter_map(|n| FileId::parse_file_name(n))
            .collect()
    };
    // A write cut off by a crash: half of the first file under its temporary name, durable,
    // and the machine stops.
    let temp = runs[0].footer.id.temp_name();
    let dir = disk.dir("runs");
    {
        let mut f = dir.create(&temp).unwrap();
        let half = runs[0].image.len() / 2;
        f.write_at(0, &runs[0].image[..half]).unwrap();
        f.sync().unwrap();
    }
    dir.sync().unwrap();
    disk.crash();
    let dir = disk.dir("runs");
    assert_eq!(dir.list().unwrap(), vec![temp.clone()]);
    assert!(named(&disk).is_empty(), "no file under the id");
    // The run written again: what was left of it is removed first, and the file is named.
    write_one(&dir, &runs[0]).outcome.unwrap();
    assert_eq!(dir.list().unwrap(), vec![runs[0].footer.id.file_name()]);
    // A write that fails.
    disk.fail_next_writes_in("runs", 1);
    let mut w = RunWriter::new(dir.clone(), Reads::Direct);
    assert!(w.write(&runs[1]).is_err());
    // A rename that fails.
    disk.fail_next_renames_in("runs", 1);
    w.write(&runs[2]).unwrap();
    let done = w.finish();
    assert!(matches!(done[0].outcome, Err(RunError::Io(_))));
    // A sync of the directory that fails: returned, and not made again.
    let syncs = disk.stats_in("runs").dir_syncs;
    disk.fail_next_dir_syncs_in("runs", 1);
    assert!(matches!(
        write_one(&dir, &runs[3]).outcome,
        Err(RunError::Io(_))
    ));
    assert_eq!(disk.stats_in("runs").dir_syncs, syncs + 1);
    disk.crash();
    let ids = named(&disk);
    assert!(ids.contains(&runs[0].footer.id));
    assert!(
        !ids.contains(&runs[1].footer.id) && !ids.contains(&runs[2].footer.id),
        "no file under the id of a run whose write or rename failed"
    );
    // The file whose directory sync failed is whole if its name is there at all.
    for built in [&runs[0], &runs[3]] {
        if ids.contains(&built.footer.id) {
            let name = built.footer.id.file_name();
            assert_eq!(disk.read_file("runs", &name).unwrap(), built.image);
        }
    }
}

#[test]
fn a_device_that_stalls_makes_the_file_later_and_no_different() {
    let (built, m, _) = run_of(15, 8_000, Parity::OneInSixteen);
    let disk = disk(15);
    let mut faults = disk.faults();
    faults.stall = (1, 1);
    faults.stall_for = (1_000_000, 2_000_000);
    disk.set_faults(faults);
    let dir = disk.dir("runs");
    let before = disk.clock().now();
    write_one(&dir, &built).outcome.unwrap();
    assert!(disk.clock().now() > before);
    reads_as(&*open(&*dir, &built), &built, &m, &[], 15);
}

#[test]
fn a_trailer_whose_list_names_a_wrong_checksum_is_refused_by_the_read_back() {
    let (mut built, _, _) = run_of(16, 20_000, Parity::OneInSixteen);
    let layout = built.layout;
    let id = built.footer.id;
    let at = layout.trailer_first() as usize * BS;
    let mut trailer = Trailer::read(&built.image[at..], &layout, id).unwrap();
    trailer.parity_crcs[0] ^= 1;
    // Its frames are sound: it is its list that is wrong.
    trailer.write(&mut built.image[at..], &layout, id).unwrap();
    Trailer::read(&built.image[at..], &layout, id).unwrap();
    let disk = disk(16);
    let dir = disk.dir("runs");
    match write_one(&dir, &built).outcome {
        Err(RunError::ReadBack { damaged, .. }) => {
            assert_eq!(
                damaged,
                (layout.trailer_first()..layout.blocks()).collect::<Vec<_>>()
            );
        }
        other => panic!("named: {other:?}"),
    }
    assert!(dir.list().unwrap().is_empty());
}

#[test]
fn a_trailer_zeroed_on_disk_is_rebuilt_byte_equal_from_the_file() {
    let (built, _, s) = run_of(17, 20_000, Parity::FourteenPlusTwo);
    let disk = disk(17);
    let dir = disk.dir("runs");
    write_one(&dir, &built).outcome.unwrap();
    let name = built.footer.id.file_name();
    let layout = built.layout;
    let at = layout.trailer_first() as usize * BS;
    for (i, &b) in built.image[at..].iter().enumerate() {
        if b != 0 {
            assert!(disk.corrupt("runs", &name, (at + i) as u64, b));
        }
    }
    assert!(
        disk.read_file("runs", &name).unwrap()[at..]
            .iter()
            .all(|&b| b == 0)
    );
    let id = built.footer.id;
    let rebuilt = repair(
        &*dir,
        id,
        BS,
        s.parity,
        Some(&hash_of(&built)),
        Reads::Direct,
    );
    let trailer: Vec<u32> = (layout.trailer_first()..layout.blocks()).collect();
    assert_eq!(rebuilt.unwrap(), trailer);
    assert_eq!(disk.read_file("runs", &name).unwrap(), built.image);
}

/// A file's blocks, counting the reads.
struct Counting<'a> {
    inner: FileBlocks<'a>,
    reads: RefCell<Vec<(u32, usize)>>,
}

impl Blocks for Counting<'_> {
    fn read(&self, slot: u32, out: &mut [u8]) -> Result<(), RunError> {
        self.reads.borrow_mut().push((slot, out.len()));
        self.inner.read(slot, out)
    }
}

#[test]
fn a_filter_part_not_in_memory_costs_one_read() {
    let s = settings(Parity::OneInSixteen);
    let mut rng = Rng(18);
    let runs: Vec<BuiltRun> = (0..4)
        .map(|n| {
            let mut m = Map::new();
            for _ in 0..30_000 {
                m.insert(key(1, 2 * rng.below(1 << 30)), (Op::Put, vec![7u8; 40]));
            }
            build(50 + n, &s, &m, &[])
        })
        .collect();
    let disk = disk(18);
    let dir = disk.dir("runs");
    let mut w = RunWriter::new(dir.clone(), Reads::Direct);
    for built in &runs {
        w.write(built).unwrap();
    }
    assert!(w.finish().iter().all(|c| c.outcome.is_ok()));
    // A cache too small to hold a part of each file: every part asked is read.
    let cache = BlockCache::new(2 * BS as u64, 16);
    let (mut refused, mut asked) = (0, 0);
    for _ in 0..500 {
        let k = key(1, 2 * rng.below(1 << 30) + 1);
        for built in &runs {
            let file = open(&*dir, built);
            let inner = FileBlocks::new(&*file, BS, Reads::Direct);
            let id = built.footer.id;
            let run = Run::open(&inner, id, file.len().unwrap(), BS, s.parity).unwrap();
            let counting = Counting {
                inner,
                reads: RefCell::new(Vec::new()),
            };
            let Some(p) = built.footer.parts.iter().find(|p| {
                p.first_key.as_slice() <= k.as_slice() && k.as_slice() <= p.last_key.as_slice()
            }) else {
                continue;
            };
            if cache.holds(id, p.slot) {
                continue;
            }
            let direct = disk.stats_in("runs").direct_reads;
            assert_eq!(run.get(&counting, Some(&cache), &k).unwrap(), Found::Absent);
            let reads = counting.reads.borrow().clone();
            assert_eq!(reads[0], (p.slot, BS), "the part is read first, one block");
            asked += 1;
            if reads.len() == 1 {
                refused += 1;
                assert_eq!(disk.stats_in("runs").direct_reads, direct + 1, "one read");
            }
        }
    }
    assert!(asked > 1_000, "{asked} parts asked");
    assert!(
        refused * 100 > asked * 95,
        "{refused} of {asked} refused at the part"
    );
}

/// On the machine's own file system: the file is written, read back past the page cache, and
/// named; the reads past the cache are counted by the back end. Skipped, saying so, where the
/// temporary directory cannot be read past the cache, which on the build server it must be.
#[test]
fn a_run_file_is_read_back_past_the_page_cache_on_a_real_file_system() {
    let (built, m, _) = run_of(19, 6_000, Parity::OneInSixteen);
    let path = std::env::temp_dir().join(format!("zr-run-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    let std_dir = StdDir::open(&path, StdOptions::default()).unwrap();
    let dir: Arc<dyn Dir> = match std_dir.direct() {
        Ok(direct) => direct,
        Err(why) => {
            println!("writes through the page cache: {why}");
            std_dir.clone()
        }
    };
    let probe = {
        let mut f = dir.create("probe").unwrap();
        f.write_at(0, &[1u8; 4096]).unwrap();
        f.sync().unwrap();
        let mut b = [0u8; 4096];
        f.read_direct(0, &mut b)
    };
    dir.remove("probe").unwrap();
    if let Err(why) = probe {
        assert!(
            std::env::var_os("ZR_EXPECT_URING").is_none() || !cfg!(target_os = "linux"),
            "the temporary directory takes no read past the page cache: {why}"
        );
        println!("skipped: {why}");
        let _ = std::fs::remove_dir_all(&path);
        return;
    }
    let before = std_dir.stats().direct_reads;
    write_one(&dir, &built).outcome.unwrap();
    assert_eq!(dir.list().unwrap(), vec![built.footer.id.file_name()]);
    let on_disk = std::fs::read(path.join(built.footer.id.file_name())).unwrap();
    assert!(on_disk == built.image);
    let after = std_dir.stats().direct_reads;
    assert!(after > before, "read back past the cache");
    reads_as(&*open(&*dir, &built), &built, &m, &[], 19);
    drop(dir);
    let _ = std::fs::remove_dir_all(&path);
}
