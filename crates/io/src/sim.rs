//! A simulated disk that misbehaves the way real ones do.
//!
//! Everything lives in memory and nothing happens by chance: faults come from
//! a seeded generator, so a failing run can be repeated exactly from its seed.
//!
//! What it models:
//!
//! * A write reaches only the cache. It becomes durable when a later sync of
//!   the file succeeds.
//! * At a crash, each write since the last sync is kept, lost, or torn: a
//!   torn write leaves some of its sectors new and some old.
//! * A sync can fail. The writes it covered are then in an unknown state
//!   (each kept, lost or torn), and a later sync that succeeds says nothing
//!   about them. That is how real kernels behave, and why a failed sync must
//!   never be retried.
//! * A write can fail part of the way through, leaving some first part of
//!   its bytes, which need not end at a sector.
//! * Creating, removing and renaming files is durable only after the
//!   directory is synced. At a crash, each directory change since then
//!   survives or is forgotten on its own, except that a change to a name
//!   survives only if every earlier change to that name did: a file is
//!   never renamed before it was created.
//! * After a crash every handle from before it is dead.
//! * Optionally ([`SimDisk::set_direct_align`]), files that write past the
//!   cache: they report an alignment for direct writes. The disk counts,
//!   always, the sectors whose durable data an asynchronous write puts at
//!   risk ([`SimStats::rewritten_sectors`]). With
//!   [`Faults::crash_scramble`], a crash can leave a sector a torn write
//!   covered in part neither old nor new, as a drive that writes whole
//!   sectors can.
//! * Optionally ([`SimDisk::set_shared_full_flush`]), full flushes shared by
//!   the asynchronous write-and-syncs of every file, as on macOS. The sync
//!   of such a write hands it to the drive, which holds it in its cache;
//!   it is on the medium once a full flush that began after that has
//!   ended. The write-and-sync about to begin a flush first waits a little
//!   for the others, as the real one does. A full flush that fails, or a
//!   full sync of a file that does, leaves everything the drive held in
//!   doubt, and fails every write-and-sync that was waiting for a flush or
//!   on its way to one.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use zr_base::Rng;
use zr_core::Nanos;

use crate::clock::{Clock, SimClock};
use crate::flush::{gather_bound, smoothed};
use crate::fs::{Dir, File, IoBuf, Pending, Ready, check_name};

/// The unit in which a write can be torn.
const SECTOR: usize = 512;

/// How many buffers of synced writes the disk keeps for later writes.
const SPARE_BUFFERS: usize = 16;

/// The largest buffer the disk keeps for a later write.
const SPARE_BUFFER_BYTES: usize = 1 << 20;

/// How often the simulated disk misbehaves. Chances are `(times, out of)`.
#[derive(Clone, Debug)]
pub struct Faults {
    /// The chance that a sync fails.
    pub sync_fail: (u64, u64),
    /// The chance that a write fails part of the way through.
    pub write_fail: (u64, u64),
    /// The shortest and longest time an asynchronous write-and-sync takes.
    pub latency: (Nanos, Nanos),
    /// At a crash, the chance that an unsynced write survives whole.
    pub crash_keep: (u64, u64),
    /// At a crash, the chance that an unsynced write that does not survive
    /// whole is torn rather than lost whole.
    pub crash_tear: (u64, u64),
    /// At a crash, the chance that a sector which a torn write covered only
    /// in part, and did not get its new bytes, is left scrambled when the
    /// rest of it holds data: what was there before the write is lost with
    /// the rest. A drive writes whole sectors, so a write into part of one
    /// puts what the rest of it holds at risk. None by default; with none,
    /// no random choice is made for it, so seeds give what they gave before
    /// it existed.
    pub crash_scramble: (u64, u64),
    /// The chance that a shared full flush fails
    /// ([`SimDisk::set_shared_full_flush`]). None by default.
    pub flush_fail: (u64, u64),
    /// The shortest and longest time a shared full flush takes.
    pub flush_latency: (Nanos, Nanos),
}

impl Default for Faults {
    fn default() -> Faults {
        Faults {
            sync_fail: (0, 1),
            write_fail: (0, 1),
            latency: (20_000, 200_000),
            crash_keep: (1, 3),
            crash_tear: (1, 2),
            crash_scramble: (0, 1),
            flush_fail: (0, 1),
            flush_latency: (50_000, 500_000),
        }
    }
}

/// Counters of what the simulated disk was asked to do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimStats {
    /// File syncs asked for, including the sync half of asynchronous writes.
    pub syncs: u64,
    /// File syncs that failed.
    pub failed_syncs: u64,
    /// Writes asked for.
    pub writes: u64,
    /// Writes that failed.
    pub failed_writes: u64,
    /// Directory syncs asked for.
    pub dir_syncs: u64,
    /// Crashes simulated.
    pub crashes: u64,
    /// Sectors holding durable data that an asynchronous write put at risk:
    /// a byte that is not zero lay in a sector the write touched, and the
    /// write either did not cover it or changed it. A drive writes whole
    /// sectors, so a crash in such a write could take that byte with it. A
    /// log that pads its batches to the alignment of direct writes puts
    /// none at risk (DX0601).
    pub rewritten_sectors: u64,
    /// Shared full flushes begun ([`SimDisk::set_shared_full_flush`]).
    /// Counted only for the whole disk, as crashes are.
    pub full_flushes: u64,
    /// Shared full flushes that failed.
    pub failed_full_flushes: u64,
    /// Asynchronous write-and-syncs that waited for a shared full flush.
    /// Over `full_flushes`, how many each flush served.
    pub flush_waits: u64,
    /// Shared full flushes that began after the write-and-sync about to
    /// begin them waited for others (DX0613).
    pub flush_gathers: u64,
    /// Of `flush_gathers`, those that began when the wait ran out.
    pub flush_gather_timeouts: u64,
}

enum Pend {
    Write { offset: u64, data: Vec<u8> },
    SetLen(u64),
}

struct AsyncOp {
    /// The handle that began it, and the only one that may collect it.
    owner: u64,
    /// When it ends, or, on a disk that shares full flushes, when its plain
    /// sync does.
    ready_at: Nanos,
    buf: IoBuf,
    /// The error the operation will report, if it failed.
    error: Option<String>,
    /// Whether the sync half fails (the write half having succeeded).
    sync_fails: bool,
    /// Where it stands, on a disk that shares full flushes.
    shared: Option<SharedOp>,
}

/// What an asynchronous write-and-sync carries on a disk that shares full
/// flushes.
struct SharedOp {
    /// How many full flushes had failed when it began. One that fails after
    /// that fails it.
    ticket: u64,
    stage: Stage,
}

/// Where an asynchronous write-and-sync stands on a disk that shares full
/// flushes.
enum Stage {
    /// Its write and the plain sync of its file are on their way.
    Syncing,
    /// The drive holds its write in its cache. It waits for a full flush
    /// that began after it got there.
    Waiting,
    /// It has its outcome. What it wrote is on the medium if it succeeded,
    /// and was settled at random if not.
    Done(Result<(), String>),
}

/// What a write-and-sync that a failed full flush failed reports.
const FLUSH_FAILED: &str = "simulated full flush failure";

/// The full flushes shared by the asynchronous write-and-syncs of every
/// file of the disk (DX0608, DX0613).
#[derive(Default)]
struct SharedFlush {
    on: bool,
    /// The flush on its way: when it ends, and the files whose
    /// write-and-syncs it was made for.
    running: Option<(Nanos, Vec<u64>)>,
    /// When the flush on its way began.
    began: Nanos,
    /// The files whose write-and-syncs wait for the next flush.
    next: Vec<u64>,
    /// While no flush is on its way and the first write-and-sync of `next`
    /// gathers the others for the next one: when it begins that flush at
    /// the latest.
    gathering: Option<Nanos>,
    /// How many write-and-syncs the last flush to begin was made for, if
    /// none has failed since.
    last: usize,
    /// How long a flush takes, smoothed over the last few; zero until one
    /// has ended.
    took: Nanos,
    /// Flushes begun so far.
    begun: u64,
    /// Flushes failed so far, with the full syncs of files that failed.
    failed: u64,
    /// Flushes still to be made to fail.
    fail_next: u32,
}

#[derive(Default)]
struct FileState {
    /// The path of the directory the file was created in.
    dir: Arc<str>,
    /// Content that survives a crash.
    durable: Vec<u8>,
    /// Content as reads see it.
    current: Vec<u8>,
    /// Changes since the last sync, oldest first.
    pending: Vec<Pend>,
    /// On a disk that shares full flushes: writes the drive holds in its
    /// cache, synced to it and not yet flushed to the medium, oldest first,
    /// each with the number of flushes begun when it got there. They are
    /// older than everything pending.
    handed: Vec<(u64, Pend)>,
    op: Option<AsyncOp>,
}

enum DirOp {
    Create(String, u64),
    Remove(String),
    Rename(String, String),
}

impl DirOp {
    /// The names the change is to.
    fn names(&self) -> impl Iterator<Item = &str> {
        let (first, second) = match self {
            DirOp::Create(name, _) | DirOp::Remove(name) => (name, None),
            DirOp::Rename(from, to) => (from, Some(to)),
        };
        std::iter::once(first.as_str()).chain(second.map(String::as_str))
    }

    /// Makes the change to `names`, as it was made to the names reads see.
    fn apply(self, names: &mut BTreeMap<String, u64>) {
        match self {
            DirOp::Create(name, id) => {
                names.insert(name, id);
            }
            DirOp::Remove(name) => {
                names.remove(&name);
            }
            DirOp::Rename(from, to) => {
                if let Some(id) = names.remove(&from) {
                    names.insert(to, id);
                }
            }
        }
    }
}

#[derive(Default)]
struct DirState {
    durable: BTreeMap<String, u64>,
    current: BTreeMap<String, u64>,
    ops: Vec<DirOp>,
    /// Syncs of the directory's files still to be made to fail.
    fail_syncs: u32,
    /// Writes to the directory's files still to be made to fail.
    fail_writes: u32,
    /// What was asked of the directory and its files.
    stats: SimStats,
}

struct Disk {
    rng: Rng,
    clock: SimClock,
    faults: Faults,
    epoch: u64,
    files: HashMap<u64, FileState>,
    next_file: u64,
    next_handle: u64,
    dirs: BTreeMap<String, DirState>,
    fail_syncs: u32,
    fail_writes: u32,
    stats: SimStats,
    /// Buffers of synced writes, for later writes to copy into, so that a
    /// steady stream of writes and syncs allocates nothing, as on a real
    /// disk (DX0105). At most [`SPARE_BUFFERS`], none larger than
    /// [`SPARE_BUFFER_BYTES`].
    spare: Vec<Vec<u8>>,
    /// What files report from [`File::direct_align`].
    direct_align: usize,
    flush: SharedFlush,
}

fn apply(content: &mut Vec<u8>, pend: &Pend) {
    match pend {
        Pend::Write { offset, data } => write_into(content, *offset as usize, data),
        Pend::SetLen(len) => content.resize(*len as usize, 0),
    }
}

/// Keeps the buffer of a synced write for a later write, if there is room.
fn keep_spare(spare: &mut Vec<Vec<u8>>, mut buffer: Vec<u8>) {
    if spare.len() < SPARE_BUFFERS && buffer.capacity() <= SPARE_BUFFER_BYTES {
        buffer.clear();
        spare.push(buffer);
    }
}

fn write_into(content: &mut Vec<u8>, offset: usize, data: &[u8]) {
    let end = offset + data.len();
    if content.len() < end {
        content.resize(end, 0);
    }
    content[offset..end].copy_from_slice(data);
}

fn dead() -> io::Error {
    io::Error::other("handle is from before a simulated crash")
}

fn injected(what: &str) -> io::Error {
    io::Error::other(format!("simulated {what} failure"))
}

impl Disk {
    /// Settles a change whose fate is unknown: kept, lost or torn.
    fn gamble(&mut self, durable: &mut Vec<u8>, pend: &Pend) {
        let (kn, kd) = self.faults.crash_keep;
        if self.rng.chance(kn, kd) {
            apply(durable, pend);
            return;
        }
        let (tn, td) = self.faults.crash_tear;
        if !self.rng.chance(tn, td) {
            return;
        }
        match pend {
            Pend::SetLen(_) => {}
            Pend::Write { offset, data } => {
                // Each sector the write touches gets the new bytes or keeps
                // the old ones, independently. One it covers only in part
                // may be scrambled instead, if the faults say so.
                let start = *offset as usize;
                let end = start + data.len();
                let (sn, sd) = self.faults.crash_scramble;
                let mut at = start;
                while at < end {
                    let sector_start = (at / SECTOR) * SECTOR;
                    let sector_end = sector_start + SECTOR;
                    let upto = sector_end.min(end);
                    let held = |from: usize, to: usize| {
                        durable
                            .get(from..to.min(durable.len()))
                            .is_some_and(|b| b.iter().any(|x| *x != 0))
                    };
                    let shared = held(sector_start, at) || held(upto, sector_end);
                    if self.rng.chance(1, 2) {
                        write_into(durable, at, &data[at - start..upto - start]);
                    } else if shared && sn > 0 && self.rng.chance(sn, sd) {
                        let to = sector_end.min(durable.len().max(end));
                        let mut noise = vec![0u8; to - sector_start];
                        self.rng.fill(&mut noise);
                        write_into(durable, sector_start, &noise);
                    }
                    at = upto;
                }
            }
        }
    }

    /// A successful sync: everything pending becomes durable, and so does
    /// what the drive held for the file, which came before it.
    fn sync_ok(&mut self, id: u64) {
        if let Some(f) = self.files.get_mut(&id) {
            let handed = f.handed.drain(..).map(|(_, p)| p);
            for p in handed.chain(f.pending.drain(..)) {
                apply(&mut f.durable, &p);
                if let Pend::Write { data, .. } = p {
                    keep_spare(&mut self.spare, data);
                }
            }
        }
    }

    /// A failed sync: the fate of everything pending, and of what the drive
    /// held for the file, is settled now, at random, and stays hidden until
    /// a crash.
    fn sync_failed(&mut self, id: u64) {
        let Some(f) = self.files.get_mut(&id) else {
            return;
        };
        let handed = std::mem::take(&mut f.handed);
        let pending = std::mem::take(&mut f.pending);
        let mut durable = std::mem::take(&mut f.durable);
        for p in handed.iter().map(|(_, p)| p).chain(&pending) {
            self.gamble(&mut durable, p);
        }
        if let Some(f) = self.files.get_mut(&id) {
            f.durable = durable;
        }
    }

    /// Runs what has happened by now on a disk that shares full flushes, in
    /// the order of time: the ends of the plain syncs of write-and-syncs on
    /// their way, the end of the flush on its way, and the end of the wait
    /// for the others before the next one, which never comes while a flush
    /// is on its way. A flush that ends, or a wait that runs out, at the
    /// time a sync ends comes first, so that the sync waits for the next
    /// flush.
    fn catch_up(&mut self) {
        if !self.flush.on {
            return;
        }
        let now = self.clock.now();
        loop {
            let flush_end = self.flush.running.as_ref().map(|(at, _)| *at);
            let timed = flush_end.or(self.flush.gathering).filter(|at| *at <= now);
            let synced = self
                .files
                .iter()
                .filter_map(|(id, f)| {
                    let op = f.op.as_ref()?;
                    let syncing = matches!(op.shared.as_ref()?.stage, Stage::Syncing);
                    (syncing && op.ready_at <= now).then_some((op.ready_at, *id))
                })
                .min();
            match (timed, synced) {
                (Some(t), Some((at, _))) if t <= at => self.timed(t),
                (Some(t), None) => self.timed(t),
                (_, Some((at, id))) => self.file_synced(id, at),
                (None, None) => return,
            }
        }
    }

    /// The flush on its way ends at `at`, or, if none is, the wait for the
    /// others before the next one runs out.
    fn timed(&mut self, at: Nanos) {
        if self.flush.running.is_some() {
            self.flush_ended(at);
        } else {
            self.gathering_ran_out(at);
        }
    }

    /// The plain sync of the write-and-sync of file `id` ended at `at`. If
    /// it went well the drive holds the write, and the write-and-sync waits
    /// for a full flush: the next one, if one is on its way, which began
    /// before the drive had it.
    fn file_synced(&mut self, id: u64, at: Nanos) {
        let failed = self.flush.failed;
        let Some(op) = self.files.get(&id).and_then(|f| f.op.as_ref()) else {
            return;
        };
        let error = match (&op.error, &op.shared) {
            (Some(e), _) => Some(e.clone()),
            (None, _) if op.sync_fails => Some(injected("sync").to_string()),
            // A full flush failed while it was on its way, and may have
            // taken with it what it handed to the drive.
            (None, Some(shared)) if shared.ticket != failed => Some(FLUSH_FAILED.to_string()),
            _ => None,
        };
        if let Some(e) = error {
            self.sync_failed(id);
            self.finish(id, Err(e));
            // It is no longer on its way.
            self.check_gathered(at);
            return;
        }
        let begun = self.flush.begun;
        let f = self.files.get_mut(&id).expect("looked up above");
        let pending = std::mem::take(&mut f.pending);
        f.handed.extend(pending.into_iter().map(|p| (begun, p)));
        if let Some(shared) = f.op.as_mut().and_then(|op| op.shared.as_mut()) {
            shared.stage = Stage::Waiting;
        }
        self.stats.flush_waits += 1;
        self.flush.next.push(id);
        if self.flush.running.is_none() {
            if self.flush.gathering.is_some() {
                self.check_gathered(at);
            } else {
                self.gather(at);
            }
        }
    }

    /// With no flush on its way, the first write-and-sync of `next` is about
    /// to begin the next one at `at`. It begins it at once if it has no one
    /// to wait for; if not, it waits until it has, or until a quarter of the
    /// time a flush takes has passed, as the real one does (DX0613).
    fn gather(&mut self, at: Nanos) {
        let bound = gather_bound(self.flush.took);
        if bound == 0 || self.gathered() {
            let next = std::mem::take(&mut self.flush.next);
            self.begin_flush(at, next);
        } else {
            self.flush.gathering = Some(at + bound);
        }
    }

    /// Whether the write-and-sync about to begin the next flush has everyone
    /// it waits for: none with a ticket of now is still on its way, and as
    /// many wait for the flush as the last one served.
    fn gathered(&self) -> bool {
        let failed = self.flush.failed;
        let on_way = self
            .files
            .values()
            .filter_map(|f| f.op.as_ref()?.shared.as_ref())
            .filter(|shared| matches!(shared.stage, Stage::Syncing) && shared.ticket == failed)
            .count();
        on_way == 0 && self.flush.next.len() >= self.flush.last
    }

    /// While a write-and-sync gathers the others for the next flush, at
    /// `at`, after one came or left: it begins the flush if it has everyone
    /// it waits for, and gives up if no one waits for it any more.
    fn check_gathered(&mut self, at: Nanos) {
        if self.flush.gathering.is_none() {
            return;
        }
        if self.flush.next.is_empty() {
            self.flush.gathering = None;
        } else if self.gathered() {
            self.stats.flush_gathers += 1;
            let next = std::mem::take(&mut self.flush.next);
            self.begin_flush(at, next);
        }
    }

    /// The wait for the others before the next flush ran out at `at`: the
    /// flush begins for those that came.
    fn gathering_ran_out(&mut self, at: Nanos) {
        self.flush.gathering = None;
        if self.flush.next.is_empty() {
            return;
        }
        self.stats.flush_gathers += 1;
        self.stats.flush_gather_timeouts += 1;
        let next = std::mem::take(&mut self.flush.next);
        self.begin_flush(at, next);
    }

    /// Begins a full flush at `at` for the write-and-syncs of `members`.
    fn begin_flush(&mut self, at: Nanos, members: Vec<u64>) {
        self.flush.begun += 1;
        self.stats.full_flushes += 1;
        self.flush.gathering = None;
        self.flush.last = members.len();
        self.flush.began = at;
        let (lo, hi) = self.faults.flush_latency;
        let end = at + self.rng.range(lo.min(hi), hi.max(lo));
        self.flush.running = Some((end, members));
    }

    /// The flush on its way ended at `at`. If it went well, what the drive
    /// held before it began is on the medium, and its write-and-syncs have
    /// succeeded. Then the first of those waiting for the next one is about
    /// to begin it.
    fn flush_ended(&mut self, at: Nanos) {
        let Some((_, members)) = self.flush.running.take() else {
            return;
        };
        self.flush.took = smoothed(self.flush.took, at - self.flush.began);
        let fails = if self.flush.fail_next > 0 {
            self.flush.fail_next -= 1;
            true
        } else {
            let (n, d) = self.faults.flush_fail;
            n > 0 && self.rng.chance(n, d)
        };
        if fails {
            self.stats.failed_full_flushes += 1;
            let next = std::mem::take(&mut self.flush.next);
            self.flush_failed(members.into_iter().chain(next));
            return;
        }
        let upto = self.flush.begun;
        for id in self.holding() {
            let f = self.files.get_mut(&id).expect("listed");
            for (got_there, p) in std::mem::take(&mut f.handed) {
                if got_there < upto {
                    apply(&mut f.durable, &p);
                    if let Pend::Write { data, .. } = p {
                        keep_spare(&mut self.spare, data);
                    }
                } else {
                    f.handed.push((got_there, p));
                }
            }
        }
        for id in members {
            self.finish(id, Ok(()));
        }
        if !self.flush.next.is_empty() {
            self.gather(at);
        }
    }

    /// A full flush failed, or a full sync of a file did: the fate of what
    /// the drive held for every file is settled now, at random, and every
    /// write-and-sync of `waiting` fails. Those still on their way fail when
    /// their plain sync ends.
    fn flush_failed(&mut self, waiting: impl IntoIterator<Item = u64>) {
        self.flush.failed += 1;
        // Every write-and-sync waiting or on its way fails: none is waited
        // for, and none comes back from the last flush.
        self.flush.gathering = None;
        self.flush.last = 0;
        for id in self.holding() {
            let f = self.files.get_mut(&id).expect("listed");
            let handed = std::mem::take(&mut f.handed);
            let mut durable = std::mem::take(&mut f.durable);
            for (_, p) in &handed {
                self.gamble(&mut durable, p);
            }
            self.files.get_mut(&id).expect("listed").durable = durable;
        }
        for id in waiting {
            self.finish(id, Err(FLUSH_FAILED.to_string()));
        }
    }

    /// The files the drive holds writes for, in order.
    fn holding(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self
            .files
            .iter()
            .filter(|(_, f)| !f.handed.is_empty())
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Gives the write-and-sync of file `id` its outcome, if it waits for
    /// one.
    fn finish(&mut self, id: u64, result: Result<(), String>) {
        let shared = self
            .files
            .get_mut(&id)
            .and_then(|f| f.op.as_mut())
            .and_then(|op| op.shared.as_mut());
        if let Some(shared) = shared
            && !matches!(shared.stage, Stage::Done(_))
        {
            shared.stage = Stage::Done(result);
        }
    }

    /// The write-and-sync of file `id` waits for no flush any more.
    fn leave_flushes(&mut self, id: u64) {
        if let Some((_, members)) = self.flush.running.as_mut() {
            members.retain(|m| *m != id);
        }
        self.flush.next.retain(|m| *m != id);
    }

    /// The directory the file `id` was created in.
    fn dir_of(&mut self, id: u64) -> Option<&mut DirState> {
        let path = self.files.get(&id)?.dir.clone();
        self.dirs.get_mut(&*path)
    }

    /// Whether the next sync of the file `id` fails. A failure aimed at its
    /// directory is used first, then one aimed at the whole disk, and only
    /// then do the fault settings decide.
    fn roll_sync_failure(&mut self, id: u64) -> bool {
        self.stats.syncs += 1;
        let aimed = self.dir_of(id).is_some_and(|d| {
            d.stats.syncs += 1;
            let armed = d.fail_syncs > 0;
            d.fail_syncs -= u32::from(armed);
            armed
        });
        let fail = if aimed {
            true
        } else if self.fail_syncs > 0 {
            self.fail_syncs -= 1;
            true
        } else {
            let (n, d) = self.faults.sync_fail;
            self.rng.chance(n, d)
        };
        if fail {
            self.stats.failed_syncs += 1;
            if let Some(d) = self.dir_of(id) {
                d.stats.failed_syncs += 1;
            }
        }
        fail
    }

    /// Whether the next write to the file `id` fails, decided as for a sync.
    fn roll_write_failure(&mut self, id: u64) -> bool {
        self.stats.writes += 1;
        let aimed = self.dir_of(id).is_some_and(|d| {
            d.stats.writes += 1;
            let armed = d.fail_writes > 0;
            d.fail_writes -= u32::from(armed);
            armed
        });
        let fail = if aimed {
            true
        } else if self.fail_writes > 0 {
            self.fail_writes -= 1;
            true
        } else {
            let (n, d) = self.faults.write_fail;
            self.rng.chance(n, d)
        };
        if fail {
            self.stats.failed_writes += 1;
            if let Some(d) = self.dir_of(id) {
                d.stats.failed_writes += 1;
            }
        }
        fail
    }

    /// Counts the sectors of file `id` whose durable data a write of `data`
    /// at `offset` puts at risk: those with a byte that is not zero which
    /// the write leaves out or changes.
    fn count_rewrites(&mut self, id: u64, offset: u64, data: &[u8]) {
        let Some(f) = self.files.get(&id) else {
            return;
        };
        let from = offset as usize;
        let to = from + data.len();
        let at_risk = |i: usize| {
            let old = f.durable[i];
            old != 0 && (i < from || i >= to || data[i - from] != old)
        };
        let mut held = 0;
        let mut sector = from / SECTOR * SECTOR;
        while sector < to.min(f.durable.len()) {
            let end = (sector + SECTOR).min(f.durable.len());
            if (sector..end).any(at_risk) {
                held += 1;
            }
            sector += SECTOR;
        }
        if held > 0 {
            self.stats.rewritten_sectors += held;
            if let Some(d) = self.dir_of(id) {
                d.stats.rewritten_sectors += held;
            }
        }
    }

    /// Records a write. Returns false if it failed part of the way through.
    fn write(&mut self, id: u64, offset: u64, data: &[u8]) -> bool {
        let fail = self.roll_write_failure(id);
        let take = if fail {
            // Some first part made it before the failure. Like a short
            // write, it can stop at any byte, not only at a sector.
            self.rng.below(data.len() as u64 + 1) as usize
        } else {
            data.len()
        };
        if let Some(f) = self.files.get_mut(&id)
            && (take > 0 || !fail)
        {
            write_into(&mut f.current, offset as usize, &data[..take]);
            let mut copy = self.spare.pop().unwrap_or_default();
            copy.extend_from_slice(&data[..take]);
            f.pending.push(Pend::Write { offset, data: copy });
        }
        !fail
    }

    /// Finishes the asynchronous operation of `id` if its time has come.
    fn settle(&mut self, id: u64, force: bool) -> Option<(IoBuf, io::Result<()>)> {
        let now = self.clock.now();
        let ready = match self.files.get(&id)?.op.as_ref() {
            // What happened to it was done as it happened.
            Some(AsyncOp {
                shared: Some(shared),
                ..
            }) => matches!(shared.stage, Stage::Done(_)),
            Some(op) => force || now >= op.ready_at,
            None => false,
        };
        if !ready {
            return None;
        }
        let op = self.files.get_mut(&id)?.op.take()?;
        if let Some(SharedOp {
            stage: Stage::Done(result),
            ..
        }) = op.shared
        {
            return Some((op.buf, result.map_err(io::Error::other)));
        }
        let result = match op.error {
            Some(e) => {
                self.sync_failed(id);
                Err(io::Error::other(e))
            }
            None if op.sync_fails => {
                self.sync_failed(id);
                Err(injected("sync"))
            }
            None => {
                self.sync_ok(id);
                Ok(())
            }
        };
        Some((op.buf, result))
    }

    fn crash(&mut self) {
        // What had happened by now did happen, whether or not anyone had
        // looked.
        self.catch_up();
        self.stats.crashes += 1;
        let now = self.clock.now();
        let mut ids: Vec<u64> = self.files.keys().copied().collect();
        ids.sort_unstable();
        for id in &ids {
            // An operation whose time had come really did finish, whether or
            // not anyone had looked.
            let due = self.files[id]
                .op
                .as_ref()
                .is_some_and(|op| op.shared.is_none() && now >= op.ready_at);
            if due {
                self.settle(*id, true);
            }
            let Some(f) = self.files.get_mut(id) else {
                continue;
            };
            f.op = None;
            let handed = std::mem::take(&mut f.handed);
            let pending = std::mem::take(&mut f.pending);
            let mut durable = std::mem::take(&mut f.durable);
            for p in handed.iter().map(|(_, p)| p).chain(&pending) {
                self.gamble(&mut durable, p);
            }
            if let Some(f) = self.files.get_mut(id) {
                f.current = durable.clone();
                f.durable = durable;
            }
        }
        let names: Vec<String> = self.dirs.keys().cloned().collect();
        for name in names {
            let ops = std::mem::take(&mut self.dirs.get_mut(&name).expect("listed").ops);
            // Each change survives on its own, with odds from none to all
            // that differ from one crash to the next. Once a change to a
            // name is forgotten, so is every later change to that name, and
            // so every change that survives finds its names as they were
            // when it was made.
            let odds = if ops.is_empty() { 0 } else { self.rng.below(5) };
            let mut forgotten: std::collections::HashSet<String> = Default::default();
            let mut kept = Vec::new();
            for op in ops {
                if op.names().all(|n| !forgotten.contains(n)) && self.rng.chance(odds, 4) {
                    kept.push(op);
                } else {
                    forgotten.extend(op.names().map(str::to_string));
                }
            }
            let dir = self.dirs.get_mut(&name).expect("listed");
            for op in kept {
                op.apply(&mut dir.durable);
            }
            dir.current = dir.durable.clone();
        }
        let live: std::collections::HashSet<u64> = self
            .dirs
            .values()
            .flat_map(|d| d.durable.values().copied())
            .collect();
        self.files.retain(|id, _| live.contains(id));
        self.flush.running = None;
        self.flush.next.clear();
        self.flush.gathering = None;
        self.flush.last = 0;
        self.epoch += 1;
    }
}

/// A simulated disk. Clones share the same disk.
#[derive(Clone)]
pub struct SimDisk {
    disk: Arc<Mutex<Disk>>,
}

impl SimDisk {
    /// A disk with no faults configured. `seed` fixes every random choice it
    /// will make; `clock` supplies the time against which asynchronous
    /// operations complete.
    pub fn new(seed: u64, clock: SimClock) -> SimDisk {
        SimDisk {
            disk: Arc::new(Mutex::new(Disk {
                rng: Rng::new(seed),
                clock,
                faults: Faults::default(),
                epoch: 0,
                files: HashMap::new(),
                next_file: 1,
                next_handle: 1,
                dirs: BTreeMap::new(),
                fail_syncs: 0,
                fail_writes: 0,
                stats: SimStats::default(),
                spare: Vec::with_capacity(SPARE_BUFFERS),
                direct_align: 1,
                flush: SharedFlush::default(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Disk> {
        self.disk.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The directory at `path`, created if it does not exist.
    pub fn dir(&self, path: &str) -> Arc<dyn Dir> {
        self.lock().dirs.entry(path.to_string()).or_default();
        Arc::new(SimDir {
            disk: self.clone(),
            path: path.to_string(),
        })
    }

    /// Replaces the fault settings.
    pub fn set_faults(&self, faults: Faults) {
        self.lock().faults = faults;
    }

    /// The fault settings.
    pub fn faults(&self) -> Faults {
        self.lock().faults.clone()
    }

    /// Makes every file report `align` as the alignment of its direct
    /// writes ([`File::direct_align`]), as files on a device that takes
    /// writes past the cache do. 1, the default, for none. Nothing else
    /// changes: the disk then counts the sectors of durable data that
    /// asynchronous writes touch again, in [`SimStats::rewritten_sectors`],
    /// as it always does.
    pub fn set_direct_align(&self, align: usize) {
        assert!(
            align.is_power_of_two(),
            "alignment {align} is not a power of two"
        );
        self.lock().direct_align = align;
    }

    /// Makes the asynchronous write-and-syncs of every file share full
    /// flushes, as the files of one device do on macOS with
    /// `StdOptions::shared_full_flush`. The plain sync of each hands its
    /// write to the drive, which holds it in its cache; it then waits for a
    /// full flush that began after that, which the first of them to find
    /// none on its way begins for all those waiting. Before it begins it,
    /// that one waits until no write-and-sync is still on its way and as
    /// many wait as the last flush served, or until a quarter of the time a
    /// flush takes has passed, as with `StdOptions::shared_full_flush`.
    /// Each flush takes
    /// [`Faults::flush_latency`], and fails as [`Faults::flush_fail`] and
    /// [`SimDisk::fail_next_full_flushes`] say. When one ends well, what
    /// the drive held when it began is on the medium. When one fails, or a
    /// full sync of a file does, what the drive held for every file is in
    /// doubt, settled at random as for a failed sync, and every
    /// write-and-sync waiting for a flush or on its way to one fails.
    ///
    /// # Panics
    ///
    /// Panics if an asynchronous write-and-sync is on its way.
    pub fn set_shared_full_flush(&self, on: bool) {
        let mut d = self.lock();
        assert!(
            d.files.values().all(|f| f.op.is_none()),
            "full flushes are shared or not before anything is written"
        );
        d.flush.on = on;
    }

    /// Makes the next `n` shared full flushes fail, whatever the fault
    /// settings say.
    pub fn fail_next_full_flushes(&self, n: u32) {
        self.lock().flush.fail_next = n;
    }

    /// The clock the disk's asynchronous operations end by.
    pub fn clock(&self) -> SimClock {
        self.lock().clock.clone()
    }

    /// Makes the next `n` syncs fail, whatever the fault settings say.
    pub fn fail_next_syncs(&self, n: u32) {
        self.lock().fail_syncs = n;
    }

    /// Makes the next `n` writes fail, whatever the fault settings say.
    pub fn fail_next_writes(&self, n: u32) {
        self.lock().fail_writes = n;
    }

    /// Makes the next `n` syncs of files in the directory at `path` fail,
    /// whatever the fault settings say. Syncs in other directories are not
    /// struck. These failures are counted apart from those of
    /// [`SimDisk::fail_next_syncs`] and are used first.
    pub fn fail_next_syncs_in(&self, path: &str, n: u32) {
        self.lock()
            .dirs
            .entry(path.to_string())
            .or_default()
            .fail_syncs = n;
    }

    /// Makes the next `n` writes to files in the directory at `path` fail,
    /// as [`SimDisk::fail_next_syncs_in`] does for syncs.
    pub fn fail_next_writes_in(&self, path: &str, n: u32) {
        self.lock()
            .dirs
            .entry(path.to_string())
            .or_default()
            .fail_writes = n;
    }

    /// Simulates a crash and restart of the machine: unsynced writes are
    /// kept, lost or torn, unsynced directory changes are partly forgotten,
    /// and every open handle dies.
    pub fn crash(&self) {
        self.lock().crash();
    }

    /// What the disk has been asked to do so far.
    pub fn stats(&self) -> SimStats {
        self.lock().stats.clone()
    }

    /// What the disk has been asked to do so far in the directory at
    /// `path`: the syncs and writes of its files, and the syncs of the
    /// directory itself. Crashes are counted only for the whole disk.
    pub fn stats_in(&self, path: &str) -> SimStats {
        self.lock()
            .dirs
            .get(path)
            .map(|d| d.stats.clone())
            .unwrap_or_default()
    }

    /// The content of a file as a read would see it now.
    pub fn read_file(&self, dir: &str, name: &str) -> Option<Vec<u8>> {
        let d = self.lock();
        let id = *d.dirs.get(dir)?.current.get(name)?;
        Some(d.files.get(&id)?.current.clone())
    }

    /// Flips the bits of `mask` in one byte of a file, in the cache and on
    /// the medium, to stand for silent corruption. Returns whether the byte
    /// exists.
    pub fn corrupt(&self, dir: &str, name: &str, offset: u64, mask: u8) -> bool {
        let mut d = self.lock();
        let Some(id) = d.dirs.get(dir).and_then(|x| x.current.get(name)).copied() else {
            return false;
        };
        let Some(f) = d.files.get_mut(&id) else {
            return false;
        };
        let i = offset as usize;
        if i >= f.current.len() {
            return false;
        }
        f.current[i] ^= mask;
        if i < f.durable.len() {
            f.durable[i] ^= mask;
        }
        true
    }

    /// The names in a directory as they would be after a crash right now,
    /// if every unsynced directory change were forgotten.
    pub fn durable_names(&self, dir: &str) -> Vec<String> {
        self.lock()
            .dirs
            .get(dir)
            .map(|d| d.durable.keys().cloned().collect())
            .unwrap_or_default()
    }
}

struct SimDir {
    disk: SimDisk,
    path: String,
}

impl SimDir {
    /// A new handle on file `id`. The caller holds the disk's lock, and
    /// passes it in.
    fn handle(&self, d: &mut Disk, id: u64) -> Box<dyn File> {
        d.next_handle += 1;
        Box::new(SimFile {
            disk: self.disk.clone(),
            id,
            epoch: d.epoch,
            handle: d.next_handle,
        })
    }
}

impl Dir for SimDir {
    fn list(&self) -> io::Result<Vec<String>> {
        let d = self.disk.lock();
        Ok(d.dirs
            .get(&self.path)
            .map(|x| x.current.keys().cloned().collect())
            .unwrap_or_default())
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        check_name(name)?;
        let d = self.disk.lock();
        Ok(d.dirs
            .get(&self.path)
            .is_some_and(|x| x.current.contains_key(name)))
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        check_name(name)?;
        let mut d = self.disk.lock();
        match d
            .dirs
            .get(&self.path)
            .and_then(|x| x.current.get(name))
            .copied()
        {
            Some(id) => Ok(self.handle(&mut d, id)),
            None => Err(io::ErrorKind::NotFound.into()),
        }
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        check_name(name)?;
        let mut d = self.disk.lock();
        let id = d.next_file;
        let dir = d.dirs.entry(self.path.clone()).or_default();
        if dir.current.contains_key(name) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        dir.current.insert(name.to_string(), id);
        dir.ops.push(DirOp::Create(name.to_string(), id));
        d.next_file += 1;
        d.files.insert(
            id,
            FileState {
                dir: Arc::from(self.path.as_str()),
                ..FileState::default()
            },
        );
        Ok(self.handle(&mut d, id))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        check_name(name)?;
        let mut d = self.disk.lock();
        let dir = d.dirs.entry(self.path.clone()).or_default();
        if dir.current.remove(name).is_none() {
            return Err(io::ErrorKind::NotFound.into());
        }
        dir.ops.push(DirOp::Remove(name.to_string()));
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        check_name(from)?;
        check_name(to)?;
        let mut d = self.disk.lock();
        let dir = d.dirs.entry(self.path.clone()).or_default();
        let Some(id) = dir.current.remove(from) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        dir.current.insert(to.to_string(), id);
        dir.ops
            .push(DirOp::Rename(from.to_string(), to.to_string()));
        Ok(())
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        check_name(name)?;
        check_name(subdir)?;
        check_name(to)?;
        let mut d = self.disk.lock();
        let Some(id) = d
            .dirs
            .get(&self.path)
            .and_then(|x| x.current.get(name))
            .copied()
        else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let Some(dir) = d.dirs.get_mut(&format!("{}/{}", self.path, subdir)) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        if dir.current.contains_key(to) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        // The new name is a change of the subdirectory, made durable by its
        // sync, and the file lives on while any durable name stands for it.
        dir.current.insert(to.to_string(), id);
        dir.ops.push(DirOp::Create(to.to_string(), id));
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        let mut d = self.disk.lock();
        d.stats.dir_syncs += 1;
        let dir = d.dirs.entry(self.path.clone()).or_default();
        dir.stats.dir_syncs += 1;
        // The changes since the last sync, made in order to what was durable
        // then, which is what they were made to: the durable names become
        // the current ones at a cost in what changed, not in how many names
        // the directory holds. A log of a file per batch syncs its directory
        // on every append.
        for op in dir.ops.drain(..) {
            op.apply(&mut dir.durable);
        }
        Ok(())
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        check_name(name)?;
        Ok(self.disk.dir(&format!("{}/{}", self.path, name)))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        let result = (|| {
            let mut file = self.create(name)?;
            let made = (|| {
                file.set_len(len)?;
                file.sync()?;
                self.sync()
            })();
            if made.is_err() {
                // As the real directory does: a file that could not be
                // prepared is not left behind under its name.
                let _ = self.remove(name);
            }
            made
        })();
        Box::new(Ready(Some(result)))
    }

    fn shares_full_flushes(&self) -> bool {
        self.disk.lock().flush.on
    }
}

struct SimFile {
    disk: SimDisk,
    id: u64,
    epoch: u64,
    /// Which handle this is, among all handles on the disk.
    handle: u64,
}

impl Drop for SimFile {
    /// A handle that goes away with a write in flight leaves it to the
    /// system, as a process that exits does. The write has reached the
    /// cache already. The sync is done if its time had come, and abandoned
    /// if not, so the data is durable only once something syncs the file.
    /// Either way the file is free for the next handle.
    fn drop(&mut self) {
        let mut d = self.disk.lock();
        if d.epoch != self.epoch {
            return;
        }
        d.catch_up();
        let now = d.clock.now();
        let Some(op) = d.files.get(&self.id).and_then(|f| f.op.as_ref()) else {
            return;
        };
        if op.owner != self.handle {
            return;
        }
        if op.shared.is_some() {
            // The drive keeps what it was given for a later flush, and what
            // is still on its way stays in the cache, its sync abandoned.
            d.leave_flushes(self.id);
            if let Some(f) = d.files.get_mut(&self.id) {
                f.op = None;
            }
            d.check_gathered(now);
        } else if now >= op.ready_at {
            d.settle(self.id, true);
        } else if let Some(f) = d.files.get_mut(&self.id) {
            f.op = None;
        }
    }
}

impl SimFile {
    fn live(&self) -> io::Result<MutexGuard<'_, Disk>> {
        let mut d = self.disk.lock();
        if d.epoch != self.epoch || !d.files.contains_key(&self.id) {
            return Err(dead());
        }
        d.catch_up();
        Ok(d)
    }
}

impl File for SimFile {
    fn len(&self) -> io::Result<u64> {
        let d = self.live()?;
        Ok(d.files[&self.id].current.len() as u64)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let d = self.live()?;
        let content = &d.files[&self.id].current;
        let start = (offset as usize).min(content.len());
        let n = buf.len().min(content.len() - start);
        buf[..n].copy_from_slice(&content[start..start + n]);
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut d = self.live()?;
        if d.write(self.id, offset, data) {
            Ok(())
        } else {
            Err(injected("write"))
        }
    }

    fn sync(&mut self) -> io::Result<()> {
        let mut d = self.live()?;
        if d.roll_sync_failure(self.id) {
            d.sync_failed(self.id);
            if d.flush.on {
                // A full sync, which flushes the drive's cache as a shared
                // flush does, failed as one can.
                let mut waiting = std::mem::take(&mut d.flush.next);
                if let Some((_, members)) = d.flush.running.as_mut() {
                    waiting.append(members);
                }
                d.flush_failed(waiting);
            }
            return Err(injected("sync"));
        }
        d.sync_ok(self.id);
        Ok(())
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        let mut d = self.live()?;
        let f = d.files.get_mut(&self.id).expect("checked by live");
        f.current.resize(len as usize, 0);
        f.pending.push(Pend::SetLen(len));
        Ok(())
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        let mut d = self.live()?;
        if d.files[&self.id].op.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let shared = d.flush.on.then(|| SharedOp {
            ticket: d.flush.failed,
            stage: Stage::Syncing,
        });
        d.count_rewrites(self.id, offset, &buf);
        let written = d.write(self.id, offset, &buf);
        let sync_fails = written && d.roll_sync_failure(self.id);
        let (lo, hi) = d.faults.latency;
        let ready_at = d.clock.now() + d.rng.range(lo.min(hi), hi.max(lo));
        let error = if written {
            None
        } else {
            Some("simulated write failure".to_string())
        };
        d.files.get_mut(&self.id).expect("checked by live").op = Some(AsyncOp {
            owner: self.handle,
            ready_at,
            buf,
            error,
            sync_fails,
            shared,
        });
        Ok(())
    }

    fn direct_align(&self) -> usize {
        self.disk.lock().direct_align
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        let mut d = self.disk.lock();
        if d.epoch != self.epoch {
            return None;
        }
        let mine = d
            .files
            .get(&self.id)
            .and_then(|f| f.op.as_ref())
            .is_some_and(|op| op.owner == self.handle);
        if !mine {
            return None;
        }
        d.catch_up();
        d.settle(self.id, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(seed: u64) -> (SimDisk, SimClock) {
        let clock = SimClock::new(0);
        (SimDisk::new(seed, clock.clone()), clock)
    }

    #[test]
    fn synced_data_survives_a_crash_and_handles_die() {
        let (disk, _) = disk(1);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, b"durable").unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();
        disk.crash();
        assert!(f.len().is_err(), "a handle from before the crash is dead");
        assert!(f.write_at(0, b"x").is_err());
        let f = disk.dir("p").open("a").unwrap();
        let mut buf = [0u8; 7];
        assert_eq!(f.read_at(0, &mut buf).unwrap(), 7);
        assert_eq!(&buf, b"durable");
        assert_eq!(disk.stats().crashes, 1);
    }

    #[test]
    fn a_synced_write_hands_its_buffer_to_the_next_write() {
        let (disk, _) = disk(1);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        dir.sync().unwrap();
        f.write_at(0, &[1u8; 300]).unwrap();
        assert!(disk.lock().spare.is_empty());
        f.sync().unwrap();
        let kept: Vec<*const u8> = disk.lock().spare.iter().map(|b| b.as_ptr()).collect();
        assert_eq!(kept.len(), 1);
        f.write_at(300, &[2u8; 200]).unwrap();
        assert!(disk.lock().spare.is_empty(), "the write took the buffer");
        f.sync().unwrap();
        assert_eq!(
            disk.lock().spare[0].as_ptr(),
            kept[0],
            "and the sync gave the same one back"
        );
        disk.crash();
        let content = disk.read_file("p", "a").unwrap();
        assert_eq!(content.len(), 500);
        assert!(content[..300].iter().all(|b| *b == 1));
        assert!(content[300..].iter().all(|b| *b == 2));
    }

    #[test]
    fn the_disk_keeps_a_bounded_number_of_small_buffers() {
        let (disk, _) = disk(1);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        for i in 0..SPARE_BUFFERS as u64 + 4 {
            f.write_at(i * 10, &[3u8; 10]).unwrap();
        }
        f.sync().unwrap();
        assert_eq!(disk.lock().spare.len(), SPARE_BUFFERS);
        f.write_at(0, &vec![4u8; SPARE_BUFFER_BYTES + 1]).unwrap();
        f.sync().unwrap();
        assert_eq!(
            disk.lock().spare.len(),
            SPARE_BUFFERS - 1,
            "a buffer larger than the limit is let go"
        );
    }

    #[test]
    fn unsynced_writes_are_kept_lost_or_torn() {
        let mut outcomes = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            f.write_at(0, &[1u8; 4 * SECTOR]).unwrap();
            f.sync().unwrap();
            dir.sync().unwrap();
            f.write_at(0, &[2u8; 4 * SECTOR]).unwrap();
            disk.crash();
            let content = disk.read_file("p", "a").unwrap();
            assert_eq!(content.len(), 4 * SECTOR);
            let mut shape = String::new();
            for s in 0..4 {
                let sector = &content[s * SECTOR..(s + 1) * SECTOR];
                assert!(
                    sector.iter().all(|b| *b == sector[0]),
                    "a sector is never half written"
                );
                shape.push(if sector[0] == 2 { 'n' } else { 'o' });
            }
            outcomes.insert(shape);
        }
        assert!(outcomes.contains("nnnn"), "sometimes the write survives");
        assert!(outcomes.contains("oooo"), "sometimes it is lost");
        assert!(outcomes.len() > 4, "and sometimes it is torn: {outcomes:?}");
    }

    #[test]
    fn a_failed_sync_leaves_the_data_in_doubt_and_a_later_sync_does_not_save_it() {
        let mut lost_despite_later_sync = 0;
        for seed in 0..100 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            dir.sync().unwrap();
            f.write_at(0, &[7u8; SECTOR]).unwrap();
            disk.fail_next_syncs(1);
            assert!(f.sync().is_err());
            // The mistake a careless program makes: sync again and believe it.
            f.sync().unwrap();
            disk.crash();
            let content = disk.read_file("p", "a").unwrap();
            if content.len() < SECTOR || content[0] != 7 {
                lost_despite_later_sync += 1;
            }
        }
        assert!(
            lost_despite_later_sync > 10,
            "a retried sync must not be trusted"
        );
        assert!(lost_despite_later_sync < 100);
    }

    #[test]
    fn directory_changes_need_a_directory_sync() {
        let mut kept = 0;
        for seed in 0..100 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            f.write_at(0, b"x").unwrap();
            f.sync().unwrap();
            assert!(disk.durable_names("p").is_empty());
            disk.crash();
            if disk.dir("p").exists("a").unwrap() {
                kept += 1;
            }
        }
        assert!(
            kept > 0 && kept < 100,
            "an unsynced create survives only sometimes: {kept}"
        );

        let (disk, _) = disk(5);
        let dir = disk.dir("p");
        drop(dir.create("a").unwrap());
        dir.sync().unwrap();
        dir.rename("a", "b").unwrap();
        dir.remove("b").unwrap();
        dir.sync().unwrap();
        disk.crash();
        assert!(disk.dir("p").list().unwrap().is_empty());
    }

    #[test]
    fn unsynced_directory_changes_survive_a_crash_each_on_its_own() {
        // "old" is durable. Then, with no sync, "a" is created, "old" is
        // removed, and "t" is created and renamed to "b".
        let mut outcomes = std::collections::BTreeSet::new();
        for seed in 0..400 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            drop(dir.create("old").unwrap());
            dir.sync().unwrap();
            drop(dir.create("a").unwrap());
            dir.remove("old").unwrap();
            drop(dir.create("t").unwrap());
            dir.rename("t", "b").unwrap();
            disk.crash();
            outcomes.insert(disk.dir("p").list().unwrap().join(" "));
        }
        // Any of the three can survive without the others, but "t" is never
        // renamed before it was created.
        let mut every = std::collections::BTreeSet::new();
        for a in [false, true] {
            for old in [false, true] {
                for t in [None, Some("t"), Some("b")] {
                    let mut names: Vec<&str> = Vec::new();
                    names.extend(a.then_some("a"));
                    names.extend(t);
                    names.extend(old.then_some("old"));
                    names.sort_unstable();
                    every.insert(names.join(" "));
                }
            }
        }
        assert_eq!(outcomes, every);
    }

    #[test]
    fn a_second_name_in_a_subdirectory_stands_for_the_same_file() {
        let (disk, _) = disk(6);
        let dir = disk.dir("p");
        let sub = dir.subdir("s").unwrap();
        let mut f = dir.create("a").unwrap();
        f.write_at(0, b"shared").unwrap();
        dir.link_into("a", "s", "b").unwrap();
        assert_eq!(disk.read_file("p/s", "b").as_deref(), Some(&b"shared"[..]));
        f.write_at(0, b"S").unwrap();
        assert_eq!(disk.read_file("p/s", "b").as_deref(), Some(&b"Shared"[..]));
        dir.remove("a").unwrap();
        assert_eq!(disk.read_file("p/s", "b").as_deref(), Some(&b"Shared"[..]));
        assert_eq!(
            dir.link_into("a", "s", "c").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        drop(dir.create("d").unwrap());
        assert_eq!(
            dir.link_into("d", "s", "b").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists,
            "a name that is taken stays as it was"
        );
        assert_eq!(
            dir.link_into("d", "missing", "b").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(dir.link_into("d", "s", "../b").is_err());
        assert_eq!(sub.list().unwrap(), vec!["b".to_string()]);
    }

    #[test]
    fn a_second_name_survives_a_crash_on_its_own_and_keeps_the_file_alive() {
        let mut outcomes = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let sub = dir.subdir("s").unwrap();
            let mut f = dir.create("a").unwrap();
            f.write_at(0, b"content").unwrap();
            f.sync().unwrap();
            dir.link_into("a", "s", "b").unwrap();
            let synced = seed % 2 == 0;
            if synced {
                sub.sync().unwrap();
                assert_eq!(disk.durable_names("p/s"), vec!["b".to_string()]);
            }
            disk.crash();
            let a = disk.read_file("p", "a");
            let b = disk.read_file("p/s", "b");
            for found in [&a, &b].into_iter().flatten() {
                assert_eq!(found, b"content", "seed {seed}");
            }
            if synced {
                assert!(b.is_some(), "seed {seed}: a synced link survives");
            }
            outcomes.insert((a.is_some(), b.is_some()));
        }
        assert_eq!(
            outcomes.len(),
            4,
            "each name survives on its own: {outcomes:?}"
        );
    }

    #[test]
    fn a_change_to_a_name_survives_a_crash_only_after_the_changes_before_it() {
        for seed in 0..200 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            f.write_at(0, b"first").unwrap();
            f.sync().unwrap();
            dir.sync().unwrap();
            // The first "a" moves aside and a new, empty one takes its name.
            dir.rename("a", "b").unwrap();
            drop(dir.create("a").unwrap());
            disk.crash();
            let names = disk.dir("p").list().unwrap();
            let a = disk.read_file("p", "a");
            match &names[..] {
                [a_name] if a_name == "a" => {
                    assert_eq!(a.as_deref(), Some(&b"first"[..]), "seed {seed}");
                }
                [b] if b == "b" => {}
                [a_name, b] if a_name == "a" && b == "b" => {
                    assert_eq!(a.as_deref(), Some(&b""[..]), "seed {seed}");
                }
                other => panic!("seed {seed}: the directory holds {other:?}"),
            }
        }
    }

    #[test]
    fn asynchronous_writes_complete_with_time() {
        let (disk, clock) = disk(3);
        disk.set_faults(Faults {
            latency: (1_000, 1_000),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        dir.sync().unwrap();
        f.begin_write_sync(0, b"abc".to_vec()).unwrap();
        assert_eq!(
            f.begin_write_sync(0, vec![]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(f.poll_write_sync().is_none());
        clock.advance(999);
        assert!(f.poll_write_sync().is_none());
        clock.advance(1);
        let (buf, result) = f.poll_write_sync().unwrap();
        result.unwrap();
        assert_eq!(buf, b"abc");
        assert!(f.poll_write_sync().is_none());
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), b"abc");
    }

    #[test]
    fn an_asynchronous_write_whose_time_had_come_is_durable_even_if_never_collected() {
        let (disk, clock) = disk(4);
        disk.set_faults(Faults {
            latency: (10, 10),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        dir.sync().unwrap();
        f.begin_write_sync(0, b"abc".to_vec()).unwrap();
        clock.advance(10);
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), b"abc");
    }

    #[test]
    fn a_handle_dropped_with_a_write_in_flight_frees_the_file_for_the_next() {
        let (disk, clock) = disk(5);
        disk.set_faults(Faults {
            latency: (1_000, 1_000),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let mut first = dir.create("a").unwrap();
        dir.sync().unwrap();
        first.begin_write_sync(0, b"abc".to_vec()).unwrap();

        // Another handle can neither collect that write nor free the file.
        let mut other = dir.open("a").unwrap();
        clock.advance(1_000);
        assert!(other.poll_write_sync().is_none());
        drop(other);
        assert_eq!(
            first.begin_write_sync(3, vec![]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Its time had come, so dropping the handle finishes it.
        drop(first);
        let mut second = dir.open("a").unwrap();
        second.begin_write_sync(3, b"def".to_vec()).unwrap();
        clock.advance(1_000);
        let (_, result) = second.poll_write_sync().unwrap();
        result.unwrap();
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), b"abcdef");
    }

    #[test]
    fn the_sync_of_a_write_left_by_a_dropped_handle_before_its_time_is_abandoned() {
        // Whether a crash keeps bytes that were never synced is left to
        // chance, so this tries many seeds: an abandoned sync must lose them
        // in some, where a sync that was done would keep them in all.
        let mut lost = 0;
        for seed in 0..32 {
            let (disk, clock) = disk(seed);
            disk.set_faults(Faults {
                latency: (1_000, 1_000),
                ..Faults::default()
            });
            let dir = disk.dir("p");
            let mut first = dir.create("a").unwrap();
            dir.sync().unwrap();
            first.begin_write_sync(0, b"abc".to_vec()).unwrap();
            drop(first);

            // The bytes are in the cache for the next handle to read, and
            // nothing is in flight any more.
            let mut second = dir.open("a").unwrap();
            let mut buf = [0u8; 3];
            assert_eq!(second.read_at(0, &mut buf).unwrap(), 3);
            assert_eq!(&buf, b"abc");
            clock.advance(1_000);
            assert!(second.poll_write_sync().is_none(), "nothing is in flight");
            drop(second);

            disk.crash();
            if disk.read_file("p", "a").unwrap() != b"abc" {
                lost += 1;
            }
        }
        assert!(lost > 0, "the sync was done, not abandoned");
    }

    #[test]
    fn a_failed_write_leaves_some_first_part_of_its_bytes() {
        let mut landed = std::collections::BTreeSet::new();
        for seed in 0..200 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            disk.fail_next_writes(1);
            // Shorter than a sector, as the header of a small file is.
            assert!(f.write_at(0, &[7u8; 32]).is_err());
            let content = disk.read_file("p", "a").unwrap();
            assert!(content.iter().all(|b| *b == 7));
            landed.insert(content.len());
        }
        assert!(landed.contains(&0), "{landed:?}");
        assert!(
            landed.iter().any(|n| (1..32).contains(n)),
            "a short write can stop at any byte: {landed:?}"
        );
    }

    #[test]
    fn injected_failures_are_reported() {
        let (disk, clock) = disk(9);
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        disk.fail_next_writes(1);
        assert!(f.write_at(0, &[1u8; 2048]).is_err());
        f.write_at(0, &[1u8; 2048]).unwrap();
        disk.fail_next_syncs(1);
        f.begin_write_sync(0, vec![2u8; 100]).unwrap();
        clock.advance(1);
        let (_, result) = f.poll_write_sync().unwrap();
        assert!(result.is_err());
        disk.fail_next_writes(1);
        f.begin_write_sync(0, vec![3u8; 100]).unwrap();
        let (_, result) = f.poll_write_sync().unwrap();
        assert!(result.is_err());
        let stats = disk.stats();
        assert_eq!(stats.failed_writes, 2);
        assert_eq!(stats.failed_syncs, 1);
    }

    #[test]
    fn failures_can_be_aimed_at_one_directory_and_each_counts_its_own() {
        let (disk, clock) = disk(9);
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let (a, b) = (disk.dir("a"), disk.dir("b"));
        let mut x = a.create("x").unwrap();
        let mut y = b.create("y").unwrap();
        disk.fail_next_writes_in("a", 1);
        disk.fail_next_syncs_in("a", 2);
        y.write_at(0, b"one").unwrap();
        y.sync().unwrap();
        assert!(x.write_at(0, b"two").is_err());
        x.write_at(0, b"two").unwrap();
        assert!(x.sync().is_err());
        // The sync of an asynchronous write and the preparation of a file
        // are struck too.
        x.begin_write_sync(0, b"three".to_vec()).unwrap();
        clock.advance(1);
        assert!(x.poll_write_sync().unwrap().1.is_err());
        y.begin_write_sync(0, b"four".to_vec()).unwrap();
        assert!(y.poll_write_sync().unwrap().1.is_ok());
        disk.fail_next_syncs_in("a", 1);
        assert!(a.begin_prepare("p", 4096).poll().unwrap().is_err());
        assert!(!a.exists("p").unwrap());
        b.sync().unwrap();

        let counts = |s: SimStats| {
            (
                s.writes,
                s.failed_writes,
                s.syncs,
                s.failed_syncs,
                s.dir_syncs,
            )
        };
        assert_eq!(counts(disk.stats_in("a")), (3, 1, 3, 3, 0));
        assert_eq!(counts(disk.stats_in("b")), (2, 0, 2, 0, 1));
        assert_eq!(counts(disk.stats()), (5, 1, 5, 3, 1));
        assert_eq!(disk.stats_in("c"), SimStats::default());

        // A failure aimed at a directory is used before one for the whole
        // disk, which then strikes wherever the next sync is.
        disk.fail_next_syncs(1);
        disk.fail_next_syncs_in("b", 1);
        assert!(y.sync().is_err());
        assert!(x.sync().is_err());
        x.sync().unwrap();
        y.sync().unwrap();
    }

    #[test]
    fn the_same_seed_gives_the_same_disk() {
        let run = |seed| {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            dir.sync().unwrap();
            for i in 0..20u8 {
                f.write_at(i as u64 * 700, &[i; 700]).unwrap();
                if i % 7 == 0 {
                    f.sync().unwrap();
                }
            }
            disk.crash();
            disk.read_file("p", "a").unwrap()
        };
        assert_eq!(run(11), run(11));
        assert_ne!(run(11), run(12));
    }

    #[test]
    fn prepare_makes_a_zeroed_file_that_survives() {
        let (disk, _) = disk(2);
        let dir = disk.dir("p");
        let mut p = dir.begin_prepare("seg", 4096);
        p.poll().unwrap().unwrap();
        assert!(p.poll().is_none());
        disk.crash();
        assert_eq!(disk.read_file("p", "seg").unwrap(), vec![0u8; 4096]);
        assert!(disk.corrupt("p", "seg", 10, 0xff));
        assert_eq!(disk.read_file("p", "seg").unwrap()[10], 0xff);
        assert!(!disk.corrupt("p", "seg", 5000, 1));
    }

    #[test]
    fn a_disk_with_a_direct_alignment_reports_it_to_every_file() {
        let (disk, _) = disk(3);
        let dir = disk.dir("p");
        let f = dir.create("a").unwrap();
        assert_eq!(f.direct_align(), 1);
        disk.set_direct_align(512);
        assert_eq!(f.direct_align(), 512);
        assert_eq!(dir.create("b").unwrap().direct_align(), 512);
    }

    /// Writes `len` bytes of `byte` at `offset` and syncs them, as a log
    /// appends, and waits for the outcome.
    fn append(f: &mut Box<dyn File>, clock: &SimClock, offset: u64, len: usize, byte: u8) {
        f.begin_write_sync(offset, vec![byte; len]).unwrap();
        loop {
            if let Some((_, result)) = f.poll_write_sync() {
                result.unwrap();
                return;
            }
            clock.advance(10_000);
        }
    }

    #[test]
    fn a_write_that_leaves_out_or_changes_durable_data_in_a_sector_is_counted() {
        let (disk, clock) = disk(4);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.set_len(4096).unwrap();
        f.sync().unwrap();
        append(&mut f, &clock, 0, 100, 7);
        assert_eq!(disk.stats().rewritten_sectors, 0, "the sector held zeros");
        // Into the rest of the sector that holds the first write.
        append(&mut f, &clock, 100, 100, 8);
        assert_eq!(disk.stats().rewritten_sectors, 1);
        // Two sectors on: nothing durable there.
        append(&mut f, &clock, 1024, 512, 9);
        assert_eq!(disk.stats().rewritten_sectors, 1);
        // Over all of it: two of its four sectors hold data it changes.
        append(&mut f, &clock, 0, 2048, 10);
        assert_eq!(disk.stats().rewritten_sectors, 3);
        // The same bytes again, over whole sectors: nothing is at risk.
        append(&mut f, &clock, 512, 1024, 10);
        assert_eq!(disk.stats().rewritten_sectors, 3);
        // The same bytes over part of a sector leave the rest of it out.
        append(&mut f, &clock, 0, 100, 10);
        assert_eq!(disk.stats().rewritten_sectors, 4);
        assert_eq!(disk.stats_in("p").rewritten_sectors, 4);
    }

    /// The first 100 bytes of a file as a crash leaves them, after they were
    /// synced and a second write, `offset` for `len` bytes, was not.
    fn after_torn_write(seed: u64, offset: u64, len: usize) -> Vec<u8> {
        let (disk, clock) = disk(seed);
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            crash_scramble: (1, 1),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        dir.sync().unwrap();
        f.set_len(4096).unwrap();
        f.sync().unwrap();
        append(&mut f, &clock, 0, 100, 7);
        f.write_at(offset, &vec![8; len]).unwrap();
        disk.crash();
        disk.read_file("p", "a").unwrap()[..100].to_vec()
    }

    #[test]
    fn a_crash_can_scramble_durable_data_in_a_sector_a_torn_write_covered_in_part() {
        let damaged = (0..64)
            .filter(|seed| after_torn_write(*seed, 100, 100) != vec![7; 100])
            .count();
        assert!(damaged > 0, "no seed scrambled the shared sector");
    }

    #[test]
    fn a_crash_never_touches_a_sector_that_no_torn_write_covered() {
        for seed in 0..64 {
            assert_eq!(
                after_torn_write(seed, 512, 1536),
                vec![7; 100],
                "seed {seed}"
            );
        }
    }

    #[test]
    fn without_scrambling_a_torn_write_leaves_the_rest_of_its_sector_alone() {
        for seed in 0..64 {
            let (disk, clock) = disk(seed);
            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                ..Faults::default()
            });
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            dir.sync().unwrap();
            f.set_len(4096).unwrap();
            f.sync().unwrap();
            append(&mut f, &clock, 0, 100, 7);
            f.write_at(100, &[8; 100]).unwrap();
            disk.crash();
            assert_eq!(
                disk.read_file("p", "a").unwrap()[..100],
                [7; 100],
                "seed {seed}"
            );
        }
    }

    /// A disk that shares full flushes, whose plain syncs take 100 and whose
    /// flushes take 1,000, and on which a crash loses whatever was not on
    /// the medium.
    fn shared(seed: u64) -> (SimDisk, SimClock) {
        let (disk, clock) = disk(seed);
        disk.set_faults(Faults {
            latency: (100, 100),
            flush_latency: (1_000, 1_000),
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        disk.set_shared_full_flush(true);
        (disk, clock)
    }

    const NAMES: [&str; 4] = ["a", "b", "c", "d"];

    /// The files of [`NAMES`], created in the directory `p`.
    fn four(disk: &SimDisk) -> Vec<Box<dyn File>> {
        let dir = disk.dir("p");
        let files = NAMES.iter().map(|n| dir.create(n).unwrap()).collect();
        dir.sync().unwrap();
        files
    }

    fn outcome(f: &mut Box<dyn File>) -> Option<io::Result<()>> {
        f.poll_write_sync().map(|(_, result)| result)
    }

    #[test]
    fn write_and_syncs_that_come_while_a_full_flush_is_on_its_way_share_the_next_one() {
        let (disk, clock) = shared(1);
        let mut files = four(&disk);
        files[0].begin_write_sync(0, vec![1; 10]).unwrap();
        clock.advance(50);
        for f in &mut files[1..] {
            f.begin_write_sync(0, vec![2; 10]).unwrap();
        }
        // The first is synced at 100 and its flush begins. The others are
        // synced at 150, while it is on its way, and wait for the next.
        clock.advance(1_000);
        assert!(files.iter_mut().all(|f| outcome(f).is_none()));
        clock.advance(50);
        outcome(&mut files[0]).unwrap().unwrap();
        assert!(files[1..].iter_mut().all(|f| outcome(f).is_none()));
        clock.advance(1_000);
        for f in &mut files[1..] {
            outcome(f).unwrap().unwrap();
        }
        let stats = disk.stats();
        assert_eq!(stats.flush_waits, 4);
        assert_eq!(stats.full_flushes, 2);
        assert_eq!(stats.failed_full_flushes, 0);
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), vec![1; 10]);
        for name in &NAMES[1..] {
            assert_eq!(disk.read_file("p", name).unwrap(), vec![2; 10]);
        }
    }

    /// Makes one shared full flush for the first of `files`, so that the
    /// disk knows how long a flush takes, and returns at its end.
    fn first_flush(files: &mut [Box<dyn File>], clock: &SimClock) {
        files[0].begin_write_sync(0, vec![1; 10]).unwrap();
        clock.advance(1_100);
        outcome(&mut files[0]).unwrap().unwrap();
    }

    #[test]
    fn the_flush_waits_for_a_write_and_sync_still_syncing_and_covers_it_too() {
        let (disk, clock) = shared(6);
        let mut files = four(&disk);
        first_flush(&mut files, &clock);
        files[0].begin_write_sync(10, vec![1; 10]).unwrap();
        clock.advance(50);
        files[1].begin_write_sync(0, vec![2; 10]).unwrap();
        // The first is synced at 1,200, while the second is still syncing:
        // the flush waits for it, and begins when it is synced at 1,250.
        clock.advance(1_050);
        assert!(files[..2].iter_mut().all(|f| outcome(f).is_none()));
        clock.advance(50);
        for f in &mut files[..2] {
            outcome(f).unwrap().unwrap();
        }
        let stats = disk.stats();
        assert_eq!(stats.full_flushes, 2);
        assert_eq!(stats.flush_waits, 3);
        assert_eq!(stats.flush_gathers, 1);
        assert_eq!(stats.flush_gather_timeouts, 0);
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), vec![1; 20]);
        assert_eq!(disk.read_file("p", "b").unwrap(), vec![2; 10]);
    }

    #[test]
    fn the_wait_for_a_write_and_sync_still_syncing_runs_out_and_the_flush_does_not_cover_it() {
        let (disk, clock) = shared(7);
        let mut files = four(&disk);
        first_flush(&mut files, &clock);
        files[0].begin_write_sync(10, vec![1; 10]).unwrap();
        clock.advance(50);
        let faults = disk.faults();
        disk.set_faults(Faults {
            latency: (1_000, 1_000),
            ..faults
        });
        files[1].begin_write_sync(0, vec![2; 10]).unwrap();
        // The first is synced at 1,200; the flush waits a quarter of the
        // 1,000 a flush takes for the second, and begins at 1,450 without
        // it. The second is synced at 2,150, and waits for the next flush.
        clock.advance(1_300);
        outcome(&mut files[0]).unwrap().unwrap();
        assert!(outcome(&mut files[1]).is_none());
        let stats = disk.stats();
        assert_eq!(stats.full_flushes, 3);
        assert_eq!(stats.flush_gathers, 1);
        assert_eq!(stats.flush_gather_timeouts, 1);
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), vec![1; 20]);
        assert_eq!(disk.read_file("p", "b").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn a_write_and_sync_whose_handle_goes_is_no_longer_waited_for() {
        let (disk, clock) = shared(8);
        let mut files = four(&disk);
        first_flush(&mut files, &clock);
        files[0].begin_write_sync(10, vec![1; 10]).unwrap();
        clock.advance(50);
        let faults = disk.faults();
        disk.set_faults(Faults {
            latency: (1_000, 1_000),
            ..faults
        });
        files[1].begin_write_sync(0, vec![2; 10]).unwrap();
        // The first is synced at 1,200 and the flush waits for the second,
        // whose handle goes at 1,300: the flush begins then.
        clock.advance(150);
        drop(files.remove(1));
        clock.advance(999);
        assert!(outcome(&mut files[0]).is_none());
        clock.advance(1);
        outcome(&mut files[0]).unwrap().unwrap();
        let stats = disk.stats();
        assert_eq!(stats.full_flushes, 2);
        assert_eq!(stats.flush_gathers, 1);
        assert_eq!(stats.flush_gather_timeouts, 0);
    }

    #[test]
    fn a_full_flush_does_not_cover_a_write_the_drive_got_after_it_began() {
        let (disk, clock) = shared(2);
        let mut files = four(&disk);
        files[0].begin_write_sync(0, vec![1; 10]).unwrap();
        clock.advance(150);
        files[1].begin_write_sync(0, vec![2; 10]).unwrap();
        // The first flush ran from 100 to 1,100. The second write got to the
        // drive at 250, and waits for the flush that began at 1,100.
        clock.advance(1_000);
        outcome(&mut files[0]).unwrap().unwrap();
        assert!(outcome(&mut files[1]).is_none());
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), vec![1; 10]);
        assert_eq!(disk.read_file("p", "b").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn a_failed_full_flush_fails_every_write_and_sync_that_waited_for_one_or_was_on_its_way() {
        let (disk, clock) = shared(3);
        let mut files = four(&disk);
        disk.fail_next_full_flushes(1);
        files[0].begin_write_sync(0, vec![1; 10]).unwrap();
        clock.advance(50);
        // Synced at 150, while the first flush is on its way: it waits for
        // the next.
        files[1].begin_write_sync(0, vec![2; 10]).unwrap();
        clock.advance(1_000);
        // Still on its way to the drive when the first flush fails at 1,100.
        files[2].begin_write_sync(0, vec![3; 10]).unwrap();
        clock.advance(200);
        for f in &mut files[..3] {
            let error = outcome(f).unwrap().unwrap_err();
            assert!(error.to_string().contains("full flush"), "{error}");
        }
        // A write-and-sync that begins after the failure is not touched by
        // it.
        files[3].begin_write_sync(0, vec![4; 10]).unwrap();
        clock.advance(1_100);
        outcome(&mut files[3]).unwrap().unwrap();
        let stats = disk.stats();
        assert_eq!(stats.failed_full_flushes, 1);
        assert_eq!(stats.full_flushes, 2);
        // What the failure left in doubt was settled at random: here, lost.
        disk.crash();
        for name in &NAMES[..3] {
            assert!(disk.read_file("p", name).unwrap().is_empty(), "{name}");
        }
        assert_eq!(disk.read_file("p", "d").unwrap(), vec![4; 10]);
    }

    #[test]
    fn a_full_sync_that_fails_fails_every_write_and_sync_waiting_for_a_shared_flush() {
        let (disk, clock) = shared(4);
        let mut files = four(&disk);
        files[0].begin_write_sync(0, vec![1; 10]).unwrap();
        files[1].begin_write_sync(0, vec![2; 10]).unwrap();
        // Both are synced at 100: the first flush is made for one, and the
        // other waits for the next.
        clock.advance(500);
        files[2].write_at(0, &[3; 10]).unwrap();
        disk.fail_next_syncs(1);
        assert!(files[2].sync().is_err());
        for f in &mut files[..2] {
            let error = outcome(f).unwrap().unwrap_err();
            assert!(error.to_string().contains("full flush"), "{error}");
        }
        // The flush on its way still ends, for no one, and no other begins.
        clock.advance(2_000);
        assert_eq!(disk.stats().full_flushes, 1);
        files[3].begin_write_sync(0, vec![4; 10]).unwrap();
        clock.advance(1_100);
        outcome(&mut files[3]).unwrap().unwrap();
        assert_eq!(disk.stats().full_flushes, 2);
    }

    #[test]
    fn a_full_sync_of_a_file_puts_on_the_medium_what_the_drive_held_for_it_first() {
        let (disk, clock) = shared(5);
        let mut files = four(&disk);
        files[0].begin_write_sync(0, vec![1; 10]).unwrap();
        clock.advance(100);
        files[1].begin_write_sync(0, vec![2; 10]).unwrap();
        clock.advance(100);
        // The drive holds the second write, and a flush made for the first
        // is on its way. The handle goes, and the file is written over and
        // synced in full by another.
        drop(files.remove(1));
        let mut b = disk.dir("p").open("b").unwrap();
        b.write_at(5, &[9; 5]).unwrap();
        b.sync().unwrap();
        disk.crash();
        assert_eq!(
            disk.read_file("p", "b").unwrap(),
            [[2; 5], [9; 5]].concat(),
            "what the drive held is older than what was pending"
        );
    }

    /// Writes at random to three files of a disk that shares full flushes
    /// and fails some syncs and flushes, crashes it, and returns the
    /// outcomes of the write-and-syncs, which of them succeeded, the files
    /// and the disk's counters.
    #[allow(clippy::type_complexity)]
    fn shared_run(
        seed: u64,
    ) -> (
        Vec<(u64, usize, bool)>,
        Vec<(usize, u64, Vec<u8>)>,
        Vec<Vec<u8>>,
        SimStats,
    ) {
        let (disk, clock) = disk(seed);
        disk.set_faults(Faults {
            sync_fail: (1, 30),
            write_fail: (1, 40),
            flush_fail: (1, 8),
            ..Faults::default()
        });
        disk.set_shared_full_flush(true);
        let dir = disk.dir("p");
        let mut files: Vec<_> = (0..3)
            .map(|i| dir.create(&format!("f{i}")).unwrap())
            .collect();
        dir.sync().unwrap();
        let mut rng = Rng::new(seed ^ 0x5eed);
        let mut on_way: Vec<Option<(u64, Vec<u8>)>> = vec![None; 3];
        let mut outcomes = Vec::new();
        let mut acked = Vec::new();
        for step in 0..400u64 {
            for (i, f) in files.iter_mut().enumerate() {
                if let Some((_, result)) = f.poll_write_sync() {
                    let (offset, data) = on_way[i].take().expect("one on its way");
                    outcomes.push((step, i, result.is_ok()));
                    if result.is_ok() {
                        acked.push((i, offset, data));
                    }
                }
                if on_way[i].is_none() && rng.chance(1, 2) {
                    let data = (step * 3 + i as u64).to_le_bytes().to_vec();
                    f.begin_write_sync(step * 8, data.clone()).unwrap();
                    on_way[i] = Some((step * 8, data));
                }
                if rng.chance(1, 50) {
                    let _ = f.sync();
                }
            }
            clock.advance(rng.range(10_000, 300_000));
        }
        disk.crash();
        let content = (0..3)
            .map(|i| disk.read_file("p", &format!("f{i}")).unwrap())
            .collect();
        (outcomes, acked, content, disk.stats())
    }

    #[test]
    fn every_write_and_sync_that_succeeded_survives_a_crash_when_flushes_are_shared() {
        let (mut flushes, mut failed, mut waits) = (0, 0, 0);
        for seed in 0..40 {
            let (outcomes, acked, content, stats) = shared_run(seed);
            assert!(outcomes.len() > 100, "seed {seed}");
            for (i, offset, data) in acked {
                let at = offset as usize;
                assert_eq!(
                    content[i].get(at..at + data.len()),
                    Some(&data[..]),
                    "seed {seed}: file {i} lost what was written at {offset}"
                );
            }
            flushes += stats.full_flushes;
            failed += stats.failed_full_flushes;
            waits += stats.flush_waits;
        }
        assert!(
            failed > 0 && failed < flushes,
            "{failed} of {flushes} failed"
        );
        assert!(waits > flushes, "{waits} waits for {flushes} flushes");
    }

    #[test]
    fn the_same_seed_gives_the_same_disk_when_flushes_are_shared() {
        let (outcomes, acked, content, stats) = shared_run(11);
        let again = shared_run(11);
        assert_eq!(outcomes, again.0);
        assert_eq!(acked, again.1);
        assert_eq!(content, again.2);
        assert_eq!(stats, again.3);
        assert_ne!(outcomes, shared_run(12).0);
    }

    #[test]
    #[should_panic(expected = "before anything is written")]
    fn full_flushes_cannot_be_shared_from_the_middle_of_a_write_and_sync() {
        let (disk, _) = disk(6);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.begin_write_sync(0, vec![1; 10]).unwrap();
        disk.set_shared_full_flush(true);
    }
}
