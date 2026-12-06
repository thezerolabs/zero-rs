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
//! the two by itself. The scenario puts the write there by hand: for each
//! replica it makes the write the replica would make next, through the
//! superblock's own code, on a file whose sync never reaches the disk, and
//! then the power of every machine is cut.
//!
//! Every write that was not synced is torn in blocks of 4 KiB: each block
//! gets its new bytes, keeps its old ones, or is left as noise.
//!
//! The power goes when the load has just been committed and no batch is on
//! its way, so the superblock write is the only write the cut finds. What a
//! cut does to a batch on its way is another matter and is kept out of this
//! scenario: each seed first runs the same cut with no superblock write on
//! its way, and that group must settle.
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
use zero_rs_sim::{CLUSTER_META_DIR, ClusterConfig, ClusterRule, ClusterWorld, NetFaults};
use zr_core::{Lsn, Nanos};
use zr_io::{Dir, DirLock, Faults, File, IoBuf, Pending};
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
fn a_power_cut_with_a_vote_between_its_two_copies_on_every_replica_costs_no_superblock_and_the_group_settles()
 {
    let seeds = soak_seeds(FIRST_SEED, SEEDS);
    let n = usize::from(REPLICAS);
    let f = (n - 1) / 2;
    let mut lost = Vec::new();
    let mut unsettled = 0;
    let mut more_than_f = 0;
    let mut cuts = 0;
    // The three boundaries of a six-step two-copy write (mark, write first,
    // sync first, write second, sync second, unmark): after the first write,
    // after the first sync (between the two copies), and after the second write.
    for steps in [2usize, 3, 4] {
        for &seed in &seeds {
            cuts += 1;
            let mut world = loaded(seed);
            for i in 0..n {
                let meta = world.disk(i).dir(CLUSTER_META_DIR);
                let mut sb = Superblock::open(meta).unwrap_or_else(|e| {
                    panic!("seed {seed}, steps {steps}, replica {i}: open failed: {e}")
                });
                let mut vote = *sb.state();
                vote.voted_view += 1;
                sb.begin_write(&vote, None).unwrap();
                for step in 0..steps {
                    assert_eq!(
                        sb.write_step().unwrap(),
                        None,
                        "seed {seed}, steps {steps}, replica {i}: vote finished at step {step}"
                    );
                }
            }
            for i in 0..n {
                world.crash(i);
            }
            let after = start_again(world);
            if after.distrusting.is_empty() && after.broken.is_none() {
                continue;
            }
            unsettled += usize::from(after.broken.is_some());
            more_than_f += usize::from(after.distrusting.len() > f);
            lost.push(format!("steps {steps}, {}", lost_line(seed, &after)));
        }
    }
    none_lost(
        &lost,
        cuts,
        unsettled,
        more_than_f,
        "every replica's vote between its copies",
    );
}

fn check_no_superblock_rule_broken(world: &mut ClusterWorld, seed: u64, what: &str) {
    assert_eq!(
        world.report().untrusted,
        0,
        "seed {seed} ({what}): a replica distrusted its superblock after a power cut"
    );
    if let Err(failure) = world.check() {
        assert!(
            !failure.breaks(ClusterRule::NoOlderVote)
                && !failure.breaks(ClusterRule::SuperblockKept),
            "seed {seed} ({what}): {failure}"
        );
    }
}

fn block_tear_world(seed: u64) -> ClusterWorld {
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
        panic!("seed {seed}: a new group did not settle: {v}");
    }
    world
}

#[test]
fn a_power_cut_under_load_that_finds_superblock_writes_on_their_way_on_more_than_f_replicas_costs_no_replica_its_superblock()
 {
    const WANT: usize = 8;
    const FINE: Nanos = 20_000;
    let n = usize::from(REPLICAS);
    let f = (n - 1) / 2;
    let mut commit_cuts = 0usize;
    let mut pair_cuts = 0usize;

    // Commit-only superblock writes caught naturally between write and sync.
    for seed in 7_400..7_600 {
        if commit_cuts >= WANT {
            break;
        }
        let mut world = block_tear_world(seed);
        world.advance(QUIET);
        let base: Vec<(u64, u64)> = (0..n)
            .map(|i| {
                let s = world.disk(i).stats_in(CLUSTER_META_DIR);
                (s.writes, s.syncs)
            })
            .collect();
        let p = world.primary().expect("settled group has a primary");
        let mut hit = false;
        'load: for batch in 0..48 {
            let _ = world.write(p);
            if batch < 14 {
                world.advance(MS);
                continue;
            }
            for _ in 0..50 {
                world.advance(FINE);
                let pending = (0..n)
                    .filter(|&i| {
                        let s = world.disk(i).stats_in(CLUSTER_META_DIR);
                        world.superblock_in_flight(i) == Some(false)
                            && s.writes - base[i].0 > s.syncs - base[i].1
                    })
                    .count();
                if pending > f {
                    hit = true;
                    break 'load;
                }
            }
        }
        if !hit {
            continue;
        }
        for i in 0..n {
            world.crash(i);
        }
        for i in 0..n {
            world.restart(i);
        }
        check_no_superblock_rule_broken(&mut world, seed, "commit-only in flight");
        commit_cuts += 1;
    }

    // Two-copy vote/view superblock writes caught naturally in flight on > f replicas.
    for seed in 7_600..7_800 {
        if pair_cuts >= WANT {
            break;
        }
        let mut world = block_tear_world(seed);
        let p = world.primary().expect("settled group has a primary");
        for _ in 0..4 {
            let _ = world.write(p);
            world.advance(MS);
        }
        world.advance(QUIET);
        // Restarting the primary raises the view and broadcasts StartViewChange
        // to both backups at once, putting their two-copy writes in flight together.
        world.crash(p);
        world.restart(p);
        let before: Vec<u64> = (0..n)
            .map(|i| world.disk(i).stats_in(CLUSTER_META_DIR).writes)
            .collect();
        let mut hit = false;
        for _ in 0..2_500 {
            world.advance(FINE);
            let pending = (0..n)
                .filter(|&i| {
                    world.superblock_in_flight(i) == Some(true)
                        && world.disk(i).stats_in(CLUSTER_META_DIR).writes > before[i]
                })
                .count();
            if pending > f {
                hit = true;
                break;
            }
        }
        if !hit {
            continue;
        }
        for i in 0..n {
            world.crash(i);
        }
        for i in 0..n {
            world.restart(i);
        }
        check_no_superblock_rule_broken(&mut world, seed, "two-copy in flight");
        pair_cuts += 1;
    }

    assert!(
        commit_cuts >= WANT,
        "only {commit_cuts} cuts caught commit-only superblock writes on more than {f} replicas"
    );
    assert!(
        pair_cuts >= WANT,
        "only {pair_cuts} cuts caught two-copy superblock writes on more than {f} replicas"
    );
}
