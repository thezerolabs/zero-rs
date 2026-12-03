//! One power cut that finds every replica of a group writing its
//! superblock.
//!
//! A replica writes its superblock as its commit point moves on, and the
//! replicas of a group commit the same batches at about the same time.
//! Under load they therefore write their superblocks at about the same time
//! too, and a power cut that takes every machine at once can find each of
//! them with that write on its way: in the cache, and not synced yet.
//!
//! A simulated store carries a superblock write out in one step, the write
//! and its sync together, so no crash of a simulated group falls between
//! the two by itself. The scenario puts the write there in two ways:
//!
//! - by hand: for each replica it makes the write the replica would make
//!   next, through the superblock's own code, on a file whose sync never
//!   reaches the disk, and then the power of every machine is cut;
//! - in the disk's own time: the next sync of every replica's superblock
//!   is set to fail, and the group goes on taking writes. Each replica
//!   writes its superblock when its own commit point or its vote calls for
//!   it; the sync fails, and the disk settles the fate of the write as a
//!   power cut settles it. That machine loses its power at once, before it
//!   can start again, and once more than f have lost theirs so, so do the
//!   rest.
//!
//! Every write that was not synced is torn in blocks of 4 KiB: each block
//! gets its new bytes, keeps its old ones, or is left as noise.
//!
//! By hand, the power goes when the load has just been committed and no
//! batch is on its way, so the superblock write is the only write the cut
//! finds. What a cut does to a batch on its way is another matter and is
//! kept out of this scenario: each seed first runs the same cut with no
//! superblock write on its way, and that group must settle. In the disk's
//! own time a replica whose superblock sync failed starts nothing more, and
//! the others lose their power only once what they have on its way is
//! done.
//!
//! A power cut damages nothing that was at rest. So no replica has a reason
//! to distrust its superblock afterwards, and a group that has every
//! replica back must settle.
//!
//! `ZR_SIM_SEEDS` sets how many seeds run and `ZR_SIM_SEED` runs one alone.

mod common;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::soak_seeds;
use zero_rs_sim::{CLUSTER_META_DIR, ClusterConfig, ClusterWorld, NetFaults};
use zr_core::{Lsn, Nanos};
use zr_io::{Dir, Faults, File, IoBuf, Pending};
use zr_wal::Superblock;

const MS: Nanos = 1_000_000;
/// How long a group may take to settle.
const SETTLE: Nanos = 30_000 * MS;
/// The seeds unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 24;
const FIRST_SEED: u64 = 7_300;
const REPLICAS: u16 = 3;
/// The batches of the load, all committed before the power goes.
const LOAD: usize = 40;
/// How long the group is left alone after the load, so that every write
/// of the load has been synced.
const QUIET: Nanos = 20 * MS;
/// How often the world is looked at while superblock syncs are set to
/// fail: well within the least time a stopped replica waits before it
/// starts again.
const LOOK: Nanos = MS / 10;
/// How long the group goes on taking writes, at most, for more than f
/// replicas to write their superblocks.
const WRITING: Nanos = 2_000 * MS;

/// A directory whose files stop syncing once `cut` is set: a sync then
/// fails without reaching the disk, as one does that a power cut finds
/// under way.
struct Unsynced {
    inner: Arc<dyn Dir>,
    cut: Arc<AtomicBool>,
}

impl Unsynced {
    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(UnsyncedFile {
            inner,
            cut: self.cut.clone(),
        })
    }
}

impl Dir for Unsynced {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.create(name)?))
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
        Ok(Arc::new(Unsynced {
            inner: self.inner.subdir(name)?,
            cut: self.cut.clone(),
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct UnsyncedFile {
    inner: Box<dyn File>,
    cut: Arc<AtomicBool>,
}

impl File for UnsyncedFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        if self.cut.load(Ordering::SeqCst) {
            return Err(io::Error::other("the power went before the sync"));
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

/// Puts the superblock write replica `i` would make next on its way: the
/// state its superblock holds, with the commit point the replica has
/// reached, written and not synced.
fn write_superblock_without_sync(world: &ClusterWorld, i: usize) {
    let seed = world.config().seed;
    let cut = Arc::new(AtomicBool::new(false));
    let meta = Arc::new(Unsynced {
        inner: world.disk(i).dir(CLUSTER_META_DIR),
        cut: cut.clone(),
    });
    let mut superblock = match Superblock::open(meta) {
        Ok(superblock) => superblock,
        Err(e) => {
            panic!("seed {seed}: the superblock of replica {i}, which runs, did not open: {e}")
        }
    };
    let mut next = *superblock.state();
    let replica = world.replica(i).expect("every replica runs before the cut");
    if let Some(hash) = replica.hash_at(replica.commit()) {
        next.commit_lsn = replica.commit();
        next.commit_chain_hash = hash;
    }
    cut.store(true, Ordering::SeqCst);
    assert!(
        superblock.write(&next).is_err(),
        "seed {seed}: the superblock write of replica {i} was synced"
    );
}

/// What one power cut left behind.
struct After {
    /// The replicas that did not trust their superblock when they started
    /// again.
    distrusting: Vec<usize>,
    /// How the group stood when it had not settled in time, or which rule
    /// the settled group broke.
    broken: Option<String>,
}

/// A calm group of three that has committed a load on every replica and
/// been left alone since. Every write that was not synced when a machine
/// loses its power is torn in blocks of 4 KiB.
fn loaded(seed: u64) -> ClusterWorld {
    let mut cfg = ClusterConfig::new(seed, REPLICAS);
    cfg.net = NetFaults::none();
    cfg.snapshot_every = u64::MAX;
    cfg.disk = Faults {
        crash_keep: (0, 1),
        crash_tear: (1, 1),
        crash_tear_block: (1, 1),
        ..Faults::default()
    };
    let mut world = ClusterWorld::new(cfg);
    if let Err(v) = world.settle(SETTLE) {
        panic!(
            "seed {seed}: a new group did not settle: {v}\n{}",
            world.tail(60)
        );
    }
    let p = world.primary().expect("a settled group has a primary");
    let write = |world: &mut ClusterWorld| match world.write(p) {
        Ok(lsn) => lsn,
        Err(refusal) => panic!("seed {seed}: replica {p} refused a write: {refusal:?}"),
    };
    let mut last = Lsn(0);
    for _ in 0..LOAD {
        last = write(&mut world);
        world.advance(MS);
    }
    let end = world.now() + 2_000 * MS;
    while !world.agreed() || world.replica(p).is_none_or(|r| r.commit() < last) {
        assert!(
            world.now() < end,
            "seed {seed}: the load was not committed on every replica\n{}",
            world.tail(60)
        );
        world.advance(MS);
    }
    world.advance(QUIET);
    world
}

/// Starts every replica of a group whose machines all lost their power,
/// and lets it settle.
fn start_again(mut world: ClusterWorld) -> After {
    let mut distrusting = Vec::new();
    for i in 0..usize::from(REPLICAS) {
        let before = world.report().untrusted;
        world.restart(i);
        if world.report().untrusted > before {
            distrusting.push(i);
        }
    }
    let broken = match world.settle(SETTLE) {
        Err(v) => Some(v.to_string()),
        Ok(_) => world.check().err().map(|failure| failure.to_string()),
    };
    After {
        distrusting,
        broken,
    }
}

/// A loaded group loses the power of every machine at once, with each
/// replica's superblock write on its way if `superblocks_on_their_way`.
/// Every replica starts again.
fn power_cut(seed: u64, superblocks_on_their_way: bool) -> After {
    let mut world = loaded(seed);
    let n = usize::from(REPLICAS);
    if superblocks_on_their_way {
        for i in 0..n {
            write_superblock_without_sync(&world, i);
        }
    }
    for i in 0..n {
        world.crash(i);
    }
    start_again(world)
}

/// Lets `dt` pass a little at a time, and cuts the power of each machine
/// whose superblock sync has just failed, before its replica can start
/// again. Their replicas join `cut`.
fn cut_as_superblocks_fail(world: &mut ClusterWorld, dt: Nanos, cut: &mut Vec<usize>) {
    let end = world.now() + dt;
    while world.now() < end {
        world.advance(LOOK);
        for i in 0..usize::from(REPLICAS) {
            if !cut.contains(&i) && world.disk(i).stats_in(CLUSTER_META_DIR).failed_syncs > 0 {
                world.crash(i);
                cut.push(i);
            }
        }
    }
}

/// A loaded group goes on taking writes, with the next superblock sync of
/// every replica set to fail. Each machine loses its power as soon as its
/// replica's superblock write has failed so, and once more than f have,
/// the writes stop, the rest finish what is on its way, and every machine
/// loses its power. Every replica starts again. `None` if no more than f
/// replicas wrote their superblock in time.
fn power_cut_in_the_disks_own_time(seed: u64) -> Option<After> {
    let mut world = loaded(seed);
    let n = usize::from(REPLICAS);
    let f = (n - 1) / 2;
    for i in 0..n {
        world.disk(i).fail_next_syncs_in(CLUSTER_META_DIR, 1);
    }
    let mut cut = Vec::new();
    let end = world.now() + WRITING;
    while cut.len() <= f && world.now() < end {
        if let Some(p) = world.primary() {
            let _ = world.write(p);
        }
        cut_as_superblocks_fail(&mut world, MS, &mut cut);
    }
    if cut.len() <= f {
        return None;
    }
    cut_as_superblocks_fail(&mut world, QUIET, &mut cut);
    for i in 0..n {
        if !cut.contains(&i) {
            world.crash(i);
        }
    }
    Some(start_again(world))
}

/// Fails if any power cut cost a replica its superblock or left a group
/// that did not settle.
fn none_lost(lost: &[String], cuts: usize, unsettled: usize, more_than_f: usize, how: &str) {
    let f = (usize::from(REPLICAS) - 1) / 2;
    assert!(
        lost.is_empty(),
        "of {cuts} power cuts, each with the superblock write of {how}, {} cost a replica its \
         superblock, {more_than_f} cost more than {f} replicas theirs, and after {unsettled} the \
         group did not settle or broke a rule:\n  {}",
        lost.len(),
        lost.join("\n  ")
    );
}

fn lost_line(seed: u64, after: &After) -> String {
    format!(
        "seed {seed}: replicas {:?} did not trust their superblock; the group: {}",
        after.distrusting,
        after.broken.as_deref().unwrap_or("settled")
    )
}

#[test]
fn a_power_cut_with_every_superblock_write_on_its_way_costs_no_superblock_and_the_group_settles() {
    let seeds = soak_seeds(FIRST_SEED, SEEDS);
    let f = (usize::from(REPLICAS) - 1) / 2;
    let mut lost = Vec::new();
    let mut unsettled = 0;
    let mut more_than_f = 0;
    for &seed in &seeds {
        // The same load and the same power cut with no superblock write on
        // its way: the cut then finds nothing to tear.
        let plain = power_cut(seed, false);
        assert!(
            plain.distrusting.is_empty() && plain.broken.is_none(),
            "seed {seed}: with no superblock write on its way, replicas {:?} did not trust \
             their superblock, and the group: {}",
            plain.distrusting,
            plain.broken.as_deref().unwrap_or("settled")
        );
        let after = power_cut(seed, true);
        if after.distrusting.is_empty() && after.broken.is_none() {
            continue;
        }
        unsettled += usize::from(after.broken.is_some());
        more_than_f += usize::from(after.distrusting.len() > f);
        lost.push(lost_line(seed, &after));
    }
    none_lost(
        &lost,
        seeds.len(),
        unsettled,
        more_than_f,
        "every replica on its way",
    );
}

#[test]
fn a_power_cut_that_finds_the_superblock_writes_a_loaded_group_makes_in_the_cache_costs_no_superblock_and_the_group_settles()
 {
    let seeds = soak_seeds(FIRST_SEED, SEEDS);
    let f = (usize::from(REPLICAS) - 1) / 2;
    let mut lost = Vec::new();
    let mut reached = 0;
    let mut unsettled = 0;
    let mut more_than_f = 0;
    for &seed in &seeds {
        let Some(after) = power_cut_in_the_disks_own_time(seed) else {
            continue;
        };
        reached += 1;
        if after.distrusting.is_empty() && after.broken.is_none() {
            continue;
        }
        unsettled += usize::from(after.broken.is_some());
        more_than_f += usize::from(after.distrusting.len() > f);
        lost.push(lost_line(seed, &after));
    }
    assert!(
        2 * reached >= seeds.len(),
        "in only {reached} of {} seeds did more than {f} replicas write their superblock while \
         the group took writes",
        seeds.len()
    );
    none_lost(
        &lost,
        reached,
        unsettled,
        more_than_f,
        "more than f replicas caught in the cache",
    );
}
