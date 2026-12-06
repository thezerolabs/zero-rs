//! Power cuts while a replica's store writes its superblock.
//!
//! The power of a simulated disk is cut right after one call the store
//! makes on the directory of its superblock: a write that has reached the
//! cache and is not synced yet is then lost, kept, torn by sectors of 512
//! bytes or torn by blocks of 4 KiB, as the disk's faults say. The cut is
//! tried after every call of the operation in turn, so a test holds for any
//! number of writes and syncs an operation is made of.
//!
//! What a replica relied on must still be there at the next start: a state
//! is relied on from the moment the store reports its write done, since the
//! replica then votes, acknowledges or removes by it. A power cut damages
//! nothing that was at rest, so the start after one has no reason to
//! distrust the superblock either.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zero_rs_store::batches::{BatchStore, BootStats};
use zr_cluster::{Boot, DiskDone, DiskOp};
use zr_core::Lsn;
use zr_io::{Dir, DirLock, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_wal::SuperblockState;

const LOG: &str = "log";
const META: &str = "meta";
const CLUSTER: u64 = 9;
/// The disks of each way a crash can treat a write that was not synced.
const SEEDS: u64 = 24;

/// The power switch of a disk. Once set, it counts the calls made through
/// its directories that change a file, a directory or what is durable, and
/// cuts the power right after one of them has returned.
struct Cut {
    disk: SimDisk,
    /// Calls left before the power is cut; 0 while no cut is set.
    left: AtomicU64,
    happened: AtomicBool,
    /// Every write made through the switch and not taken yet: the file and
    /// the bytes of it that were written.
    writes: Mutex<Vec<(String, u64, u64)>>,
}

impl Cut {
    fn new(disk: &SimDisk) -> Arc<Cut> {
        Arc::new(Cut {
            disk: disk.clone(),
            left: AtomicU64::new(0),
            happened: AtomicBool::new(false),
            writes: Mutex::new(Vec::new()),
        })
    }

    /// The directory at `path`, through this switch.
    fn dir(self: &Arc<Cut>, path: &str) -> Arc<dyn Dir> {
        Arc::new(CutDir {
            inner: self.disk.dir(path),
            cut: self.clone(),
        })
    }

    /// Cuts the power right after the next `calls` calls.
    fn after(&self, calls: u64) {
        self.left.store(calls, Ordering::SeqCst);
    }

    fn happened(&self) -> bool {
        self.happened.load(Ordering::SeqCst)
    }

    /// Nothing answers once the power is cut.
    fn alive(&self) -> io::Result<()> {
        if self.happened() {
            return Err(io::Error::other("the power is cut"));
        }
        Ok(())
    }

    fn wrote(&self, name: &str, offset: u64, len: usize) {
        let mut writes = self.writes.lock().unwrap_or_else(|e| e.into_inner());
        writes.push((name.to_string(), offset, offset + len as u64));
    }

    /// The writes made through the switch since this was last called,
    /// oldest first.
    fn take_writes(&self) -> Vec<(String, u64, u64)> {
        std::mem::take(&mut *self.writes.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// A call that changes something has returned.
    fn called(&self) {
        let left = self.left.load(Ordering::SeqCst);
        if left == 0 {
            return;
        }
        self.left.store(left - 1, Ordering::SeqCst);
        if left == 1 {
            self.disk.crash();
            self.happened.store(true, Ordering::SeqCst);
        }
    }
}

struct CutDir {
    inner: Arc<dyn Dir>,
    cut: Arc<Cut>,
}

impl CutDir {
    fn file(&self, name: &str, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(CutFile {
            inner,
            name: name.to_string(),
            cut: self.cut.clone(),
        })
    }
}

impl Dir for CutDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.cut.alive()?;
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.cut.alive()?;
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.cut.alive()?;
        Ok(self.file(name, self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.cut.alive()?;
        let file = self.inner.create(name)?;
        self.cut.called();
        Ok(self.file(name, file))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.remove(name)?;
        self.cut.called();
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.rename(from, to)?;
        self.cut.called();
        Ok(())
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.link_into(name, subdir, to)?;
        self.cut.called();
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.sync()?;
        self.cut.called();
        Ok(())
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.cut.alive()?;
        Ok(Arc::new(CutDir {
            inner: self.inner.subdir(name)?,
            cut: self.cut.clone(),
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        let pending = self.inner.begin_prepare(name, len);
        self.cut.called();
        pending
    }

    fn shares_full_flushes(&self) -> bool {
        self.inner.shares_full_flushes()
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.cut.alive()?;
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.cut.alive()?;
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct CutFile {
    inner: Box<dyn File>,
    name: String,
    cut: Arc<Cut>,
}

impl File for CutFile {
    fn len(&self) -> io::Result<u64> {
        self.cut.alive()?;
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.cut.alive()?;
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.write_at(offset, data)?;
        self.cut.wrote(&self.name, offset, data.len());
        self.cut.called();
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.sync()?;
        self.cut.called();
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.cut.alive()?;
        self.inner.set_len(len)?;
        self.cut.called();
        Ok(())
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.cut.alive()?;
        let len = buf.len();
        self.inner.begin_write_sync(offset, buf)?;
        self.cut.wrote(&self.name, offset, len);
        self.cut.called();
        Ok(())
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn wait_write_sync(&mut self, timeout: Duration) {
        self.inner.wait_write_sync(timeout);
    }

    fn wait_ends_on_bell(&self) -> bool {
        self.inner.wait_ends_on_bell()
    }

    fn direct_align(&self) -> usize {
        self.inner.direct_align()
    }

    fn direct_mem_align(&self) -> usize {
        self.inner.direct_mem_align()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

/// Each way a crash can treat every write that was not synced.
fn ways() -> [(&'static str, Faults); 4] {
    let torn = Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_scramble: (1, 1),
        ..Faults::default()
    };
    [
        (
            "lost",
            Faults {
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..Faults::default()
            },
        ),
        (
            "kept",
            Faults {
                crash_keep: (1, 1),
                ..Faults::default()
            },
        ),
        ("torn by sectors of 512 bytes", torn.clone()),
        (
            "torn by blocks of 4 KiB",
            Faults {
                crash_tear_block: (1, 1),
                ..torn
            },
        ),
    ]
}

/// A state of a replica of this cluster that voted in `view` and knows
/// `commit` to be committed.
fn state(view: u64, commit: u64) -> SuperblockState {
    SuperblockState {
        cluster_id: CLUSTER,
        partition: 0,
        view,
        voted_view: view,
        commit_lsn: Lsn(commit),
        commit_chain_hash: 0x00c0_ffee ^ commit,
        ..SuperblockState::default()
    }
}

/// The state every scene starts from, relied on before anything is cut.
fn relied() -> SuperblockState {
    state(1, 16)
}

/// Where writes went, for a report.
fn places(writes: &[(String, u64, u64)]) -> String {
    if writes.is_empty() {
        return "nothing".to_string();
    }
    writes
        .iter()
        .map(|(name, from, to)| format!("bytes {from} to {to} of {name}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A formatted disk whose crashes follow `faults`, and the store on it,
/// reached through a power switch, after it reported the write of
/// [`relied`] done. Last comes where that write went.
fn relying(seed: u64, faults: &Faults) -> (SimDisk, Arc<Cut>, BatchStore, String) {
    let disk = SimDisk::new(seed, SimClock::new(0));
    disk.set_faults(faults.clone());
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), CLUSTER, 0).expect("a new disk formats");
    let cut = Cut::new(&disk);
    let (mut store, _, _) =
        BatchStore::boot(disk.dir(LOG), cut.dir(META)).expect("a formatted disk starts");
    cut.take_writes();
    assert_eq!(store.run(DiskOp::Superblock(relied())), DiskDone::Done);
    let held = places(&cut.take_writes());
    (disk, cut, store, held)
}

/// A start with the power on throughout.
fn start(disk: &SimDisk) -> (Boot, BootStats) {
    let (_, boot, stats) =
        BatchStore::boot(disk.dir(LOG), disk.dir(META)).expect("the disk refused no call");
    (boot, stats)
}

/// What a start found, for a report.
fn found(boot: &Boot, stats: &BootStats) -> String {
    match boot.superblock {
        Some(s) => format!(
            "trusted a superblock of view {} and commit point {}",
            s.voted_view, s.commit_lsn.0
        ),
        None if stats.remade > 0 => {
            "found no whole copy of its superblock and made it again".to_string()
        }
        None => "did not trust its superblock".to_string(),
    }
}

/// What a start that lost the state found, as [`found`] words it: 0 for a
/// superblock trusted, 1 for no whole copy, 2 for a superblock not trusted.
fn cause(boot: &Boot, stats: &BootStats) -> usize {
    match boot.superblock {
        Some(_) => 0,
        None if stats.remade > 0 => 1,
        None => 2,
    }
}

/// A power cut that lost the state: the way the disk treated what was not
/// synced, the [`cause`], and a report.
type Loss = (&'static str, usize, String);

/// Fails with what was lost, if anything was: the losses counted by way and
/// by cause, then the first of them. A start that found no whole copy fails
/// first and alone, as the two copies must always leave one.
fn none_lost(lost: &[Loss], cuts: u64, what: &str) {
    let counts = ways()
        .map(|(way, _)| {
            let n = |c| lost.iter().filter(|(w, k, _)| *w == way && *k == c).count();
            format!(
                "{way}: {} trusted another state, {} no whole copy, {} not trusted",
                n(0),
                n(1),
                n(2)
            )
        })
        .join("; ");
    let remade = lost.iter().filter(|(_, k, _)| *k == 1).count();
    assert!(
        remade == 0,
        "{remade} of {cuts} power cuts {what}, with no whole copy of the superblock left ({counts})"
    );
    assert!(
        lost.is_empty(),
        "{} of {cuts} power cuts {what} ({counts}); the first of them:\n  {}",
        lost.len(),
        lost.iter()
            .take(12)
            .map(|(_, _, report)| report.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn a_power_cut_at_any_point_of_a_superblock_write_leaves_the_state_relied_on_or_the_one_written() {
    let mut lost = Vec::new();
    let mut cuts = 0;
    for (way, faults) in ways() {
        for seed in 0..SEEDS {
            for (what, next) in [
                ("a vote", state(2, 16)),
                ("a commit point alone", state(1, 32)),
            ] {
                for call in 1.. {
                    let (disk, cut, mut store, held) = relying(seed, &faults);
                    cut.after(call);
                    let done = store.run(DiskOp::Superblock(next));
                    let written = places(&cut.take_writes());
                    drop(store);
                    let (boot, stats) = start(&disk);
                    if !cut.happened() {
                        // The write ended before that many calls.
                        assert_eq!(done, DiskDone::Done);
                        assert_eq!(boot.superblock, Some(next), "a write that was not cut");
                        break;
                    }
                    cuts += 1;
                    // A write reported done is relied on from then on. One
                    // that was cut short may be there or not.
                    let kept = match boot.superblock {
                        Some(s) if s == next => true,
                        Some(s) => s == relied() && done != DiskDone::Done,
                        None => false,
                    };
                    if !kept {
                        let reported = if done == DiskDone::Done {
                            "reported done"
                        } else {
                            "not reported done"
                        };
                        lost.push((
                            way,
                            cause(&boot, &stats),
                            format!(
                                "writes {way}, disk {seed}: the state relied on lay at {held}; \
                                 the write of {what}, cut after its call {call} and {reported}, \
                                 had written {written}; the next start {}",
                                found(&boot, &stats)
                            ),
                        ));
                    }
                }
            }
        }
    }
    none_lost(
        &lost,
        cuts,
        "during a superblock write left neither the state relied on nor the one being written",
    );
}

#[test]
fn a_power_cut_at_any_point_of_a_start_leaves_the_state_relied_on_before_it() {
    let mut lost = Vec::new();
    let mut cuts = 0;
    for (way, faults) in ways() {
        for seed in 0..SEEDS {
            for call in 1.. {
                let (disk, cut, store, held) = relying(seed, &faults);
                // The process ends with the power on: all it wrote is
                // durable, and nothing is on its way.
                drop(store);
                cut.after(call);
                let started = BatchStore::boot(disk.dir(LOG), cut.dir(META)).is_ok();
                let written = places(&cut.take_writes());
                let (boot, stats) = start(&disk);
                if !cut.happened() {
                    // The start ended before that many calls.
                    assert!(started, "a start that was not cut");
                    assert_eq!(boot.superblock, Some(relied()), "a start that was not cut");
                    break;
                }
                cuts += 1;
                // A start changes nothing the replica relied on, so the
                // state is there whether the start ended or not.
                if boot.superblock != Some(relied()) {
                    lost.push((
                        way,
                        cause(&boot, &stats),
                        format!(
                            "writes {way}, disk {seed}: the state relied on lay at {held}; the \
                             start, cut after its call {call}, had written {written}; the next \
                             start {}",
                            found(&boot, &stats)
                        ),
                    ));
                }
            }
        }
    }
    none_lost(
        &lost,
        cuts,
        "during a start lost the state the replica relied on before it",
    );
}
