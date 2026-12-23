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
//!   its bytes, which need not end at a sector. A write of whole blocks at
//!   a block's start, on a disk whose files write past the cache, leaves
//!   whole blocks.
//! * Creating, removing and renaming files is durable only after the
//!   directory is synced. At a crash, each directory change since then
//!   survives or is forgotten on its own, except that a change to a name
//!   survives only if every earlier change to that name did: a file is
//!   never renamed before it was created.
//! * A directory sync can fail ([`Faults::dir_sync_fail`]). The changes it
//!   covered are then in an unknown state, each kept or forgotten as at a
//!   crash, and a later sync that succeeds says nothing about them.
//! * Creating, renaming, removing and resizing a file can fail, with
//!   nothing changed ([`Faults::create_fail`] and the three after it).
//! * The disk can be full ([`Faults::full`], [`SimDisk::set_room`]): a
//!   write that needs more room than there is takes only the bytes that
//!   fit and fails, and a file cannot be made longer. Room comes back when
//!   files go.
//! * A directory made in another ([`Dir::subdir`]) is durable only after
//!   the one it was made in is synced. With [`Faults::crash_lose_dir`], a
//!   crash can take a directory that is not, with everything in and under
//!   it.
//! * A crash can be one of the process alone ([`Faults::crash_keep_cache`],
//!   [`SimDisk::crash_process`]): the machine stays up, so every write and
//!   every change to a directory is still there, and none of them is
//!   durable until it is synced.
//! * With [`Faults::crash_tear_block`], a torn write is torn in physical
//!   blocks of 4 KiB, and a block can be left as noise from end to end,
//!   with whatever else it held.
//! * With [`Faults::earlier_life`], a file renamed onto a segment's name
//!   keeps its earlier life as it is, has blocks of 4 KiB replaced with
//!   noise, or is rotated by whole write units (or filled with noise if it
//!   was all zeros).
//! * A read can fail and change nothing ([`Faults::read_fail`]), and a
//!   read can find a bit of what it reads flipped for good
//!   ([`Faults::rot`]).
//! * The disk can lie: a write that a sync reported durable can be missing
//!   from the medium, or lie at another place of its file
//!   ([`Faults::lost_write`], [`Faults::misdirected_write`]). The cache
//!   shows it where it belongs until the machine crashes.
//! * A synchronous call can stall ([`Faults::stall`]): the clock is later
//!   when it returns, by as long as it took.
//! * A write-and-sync can hang ([`Faults::hang`]): its write is in the
//!   cache and it never completes, until a crash ends it.
//! * After a crash every handle from before it is dead.
//! * Every file reports a write unit ([`File::write_unit`]): 4 KiB by
//!   default, what a file written through the page cache on a disk of 4 KiB
//!   blocks reports, whatever the machine the simulator runs on; another
//!   with [`SimDisk::set_write_unit`].
//! * Optionally ([`SimDisk::set_direct_align`]), files that write past the
//!   cache: they report an alignment for direct writes. The disk counts,
//!   always, the sectors whose durable data an asynchronous write puts at
//!   risk ([`SimStats::rewritten_sectors`]). With
//!   [`Faults::crash_scramble`], on by default, a crash can leave a sector
//!   a torn write covered in part neither old nor new, as a drive that
//!   writes whole sectors can.
//! * Optionally ([`SimDisk::set_shared_full_flush`]), full flushes shared by
//!   the asynchronous write-and-syncs of every file, as on macOS. The sync
//!   of such a write hands it to the drive, which holds it in its cache;
//!   it is on the medium once a full flush that began after that has
//!   ended. The write-and-sync about to begin a flush first waits a little
//!   for the others, as the real one does. A full flush that fails, or a
//!   full sync of a file that does, leaves everything the drive held in
//!   doubt, and fails every write-and-sync that was waiting for a flush or
//!   on its way to one.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::ops::{Bound, Range};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_base::Rng;
use zr_core::Nanos;

use crate::clock::{Clock, SimClock};
use crate::flush::{gather_bound, smoothed};
use crate::fs::{
    Dir, File, IoBuf, MAX_WRITES_IN_FLIGHT, Pending, Ready, check_name, check_read_ranges,
    read_whole,
};

mod direct;

/// The unit in which a write can be torn.
const SECTOR: usize = 512;

/// When a write-and-sync that hangs ends.
const NEVER: Nanos = Nanos::MAX;

/// The physical block of a drive that has larger ones than its sectors.
const BLOCK: usize = 4096;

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
    /// puts what the rest of it holds at risk. One in two by default, as in
    /// the soaks that turn every fault on: a log that writes again into a
    /// sector holding what it acknowledged is found out by the plain
    /// defaults. With none, no random choice is made for it, so seeds give
    /// what they gave before it existed.
    pub crash_scramble: (u64, u64),
    /// The chance that a shared full flush fails
    /// ([`SimDisk::set_shared_full_flush`]). None by default.
    pub flush_fail: (u64, u64),
    /// The shortest and longest time a shared full flush takes.
    pub flush_latency: (Nanos, Nanos),
    /// The chance that a directory sync fails. The fate of each change to
    /// the directory since its last sync is then settled at once, kept or
    /// forgotten as at a crash, and stays hidden until one: a later sync
    /// that succeeds says nothing about those changes.
    ///
    /// It models a commit of the file system's journal that fails, or a
    /// device error under the sync of a directory. It is there to find a
    /// caller that goes on after the failure as if its names were durable:
    /// one that ignores the error, or syncs again and believes the second
    /// answer, and then counts on a file that a crash takes away, or on the
    /// removal of one that a crash brings back (DX16002).
    ///
    /// None by default. This fault and every one after it makes no random
    /// choice while it is none, so seeds give what they gave before it
    /// existed (DX16001).
    pub dir_sync_fail: (u64, u64),
    /// The chance that creating a file fails, with nothing changed
    /// (DX16004).
    ///
    /// It models a directory that cannot take another entry: no free
    /// inode, a quota, or an error reading the directory. It is there to
    /// find a caller that cannot start again after it: a log that fails to
    /// make its next segment, or a store its temporary file, and leaves
    /// something behind that its next open does not accept.
    pub create_fail: (u64, u64),
    /// The chance that renaming a file fails, with nothing changed.
    ///
    /// It models the same failures as [`Faults::create_fail`], at the step
    /// that puts a finished file in place. It is there to find a caller
    /// that takes the new file to be in place anyway, or that removed what
    /// the new file was to replace before it knew.
    pub rename_fail: (u64, u64),
    /// The chance that removing a file fails, with nothing changed.
    ///
    /// It models an error reading or writing the directory. It is there to
    /// find a caller that counts the file as gone: one that later takes
    /// the stale file for its newest, or never frees the room.
    pub remove_fail: (u64, u64),
    /// The chance that setting the size of a file fails, with nothing
    /// changed.
    ///
    /// It models a file system that cannot allocate, or a device error. It
    /// is there to find a caller that goes on with a file of the wrong
    /// size: a segment prepared shorter than the log believes.
    pub set_len_fail: (u64, u64),
    /// The chance that a write or a resize that needs more room finds the
    /// disk full. It then has room for fewer bytes than that call needs: a
    /// write takes the bytes that fit and fails, a resize fails, and the
    /// disk stays full, for every file, until files go or
    /// [`SimDisk::set_room`] makes room.
    ///
    /// It models a device or a quota that fills up. It is there to find a
    /// caller that acknowledges what a short write left out, that cannot
    /// stop cleanly, or that cannot start again once there is room
    /// (DX16005).
    pub full: (u64, u64),
    /// At a crash, the chance that a directory made since the one it was
    /// made in was last synced is lost, with everything in it and under it.
    /// Syncing the new directory itself, or the files in it, does not save
    /// it: its name is a change to the directory above. When the sync of
    /// the directory above fails, the fate of the new one is settled then,
    /// by the same chance, and a later sync does not save it.
    ///
    /// It models what a file system does: a new directory is an entry of
    /// its parent, and reaches the disk with the parent. It is there to
    /// find a caller that makes a directory, fills it, syncs what it filled
    /// and acknowledges, and never syncs the directory above: a whole log
    /// can go that way (DX16010).
    pub crash_lose_dir: (u64, u64),
    /// The chance that a crash is one of the process alone: the machine
    /// stays up and its cache with it. Every handle dies, every write made
    /// so far and every change to a directory is still there to be read,
    /// and none of it is durable until it is synced: a crash of the machine
    /// later can still take it.
    ///
    /// It models a process that is killed, or that panics. It is there to
    /// find a caller that, starting again, takes what it reads for durable:
    /// one that acknowledges, or shows to others, a record it found in the
    /// cache and never synced (DX16011).
    pub crash_keep_cache: (u64, u64),
    /// At a crash, the chance that a torn write is torn in physical blocks
    /// of 4 KiB and not in sectors: each block it touches gets its new
    /// bytes, keeps its old ones, or is left as noise from end to end,
    /// together with whatever else the block held, written and synced long
    /// before or not.
    ///
    /// It models a drive whose physical block is larger than the sector it
    /// reports, cut off in the middle of writing one. It is there to find
    /// two things kept apart by less than a block that must not be lost
    /// together, such as two records or headers packed into the same 4 KiB
    /// block, or an append that goes into a block holding records already
    /// acknowledged (DX16012).
    pub crash_tear_block: (u64, u64),
    /// The chance that a read fails with an error. Nothing changes: the
    /// next read of the same bytes can succeed.
    ///
    /// It models a sector the drive cannot read this time, or an error on
    /// the way from it. It is there to find a reader that takes a failed
    /// read for the end of what there is: a log that cuts its tail off
    /// where it could not read, or a store that takes a snapshot it could
    /// not read for one that is not there (DX16014).
    pub read_fail: (u64, u64),
    /// The chance that a read finds one bit of what it reads flipped, in
    /// the cache and on the medium, where it stays.
    ///
    /// It models data that decays where it lies and passes the drive's own
    /// checks: [`SimDisk::corrupt`] by chance, wherever something reads. It
    /// is there to find a reader that uses what it read unchecked, or that
    /// takes damage for the torn end of a file and cuts off what was
    /// acknowledged (DX16015).
    pub rot: (u64, u64),
    /// The chance that a write which a sync then reports durable never
    /// reaches the medium. The cache holds it, so reads see it until a
    /// crash of the machine, and after that what was there before.
    ///
    /// It models a drive that answers a flush and drops a write. One node
    /// cannot tell its last write, lost this way, from one never made, so
    /// this is first of all a fault for a group of replicas: it is there to
    /// find a replica that vouches for what it no longer holds, and a
    /// reader that steps over a hole in the middle of what it reads
    /// (DX16016).
    pub lost_write: (u64, u64),
    /// The chance that a write which a sync then reports durable reaches
    /// the medium at another place of its file, a whole number of sectors
    /// from where it belongs. Where it belongs, the medium keeps what was
    /// there before. The cache holds the write where it belongs, so the
    /// damage shows only after a crash of the machine. A write with no
    /// other place to go in its file is lost.
    ///
    /// It models a drive that writes to the wrong address. It is there to
    /// find a reader that checks that what it reads is whole and not that
    /// it is where it belongs: a batch that passes its checksum at a
    /// position that is not its own (DX16016).
    pub misdirected_write: (u64, u64),
    /// The chance that a read past the cache ([`File::read_direct`]) is
    /// answered from the drive's own cache and not from the medium. It then
    /// sees what a read through the cache sees: a write the drive lost, or
    /// put astray, since the last crash of the machine, where it belongs.
    /// Otherwise a read past the cache sees what the medium holds.
    ///
    /// It models a drive that answers a read of a block just written from
    /// its cache, which a later crash or a lost write may drop. It is there
    /// to find a writer that takes the check of what it read back past the
    /// cache for proof that the medium holds it, with nothing after that
    /// to find the loss.
    pub drive_cache: (u64, u64),
    /// The chance that a synchronous call takes its time: a read, a write,
    /// a sync or a resize of a file, and a sync, a creation, a rename or a
    /// removal in a directory. The call does what it does, and the clock is
    /// later by a time drawn from [`Faults::stall_for`] when it returns:
    /// whoever called it did nothing else meanwhile.
    ///
    /// It models a device or a file system that answers after seconds: a
    /// flush behind a full journal, a sector the drive reads again and
    /// again, a network disk that is throttled. It is there to find what
    /// counts on such a call to return at once: a timer that fires late or
    /// many at a time, and a replica that goes on believing it leads when
    /// its peers have long since moved on (DX16018).
    pub stall: (u64, u64),
    /// How long a call that stalls takes, in nanoseconds, least and most.
    pub stall_for: (Nanos, Nanos),
    /// The chance that an asynchronous write-and-sync never completes. Its
    /// write is in the cache, where reads see it, and nothing ever comes
    /// back from [`File::poll_write_sync`]. Dropping the handle gives the
    /// file up, a crash of the process leaves the write in the cache,
    /// unsynced, and a crash of the machine treats it as any write that
    /// was never synced.
    ///
    /// It models a request the device never answers: a controller that
    /// hangs, a completion that is lost, a network disk whose server is
    /// gone. It is there to find a writer that waits without end for what
    /// it began, with no deadline after which it stops and says so
    /// (DX16019).
    pub hang: (u64, u64),
    /// The chance that a file renamed onto a name ending `.seg` has its
    /// earlier-life contents shaped: kept as they are, with some 4 KiB
    /// blocks turned to noise, or rotated by a whole number of write units
    /// (if the file was all zeros, it is filled with noise first), so that
    /// frames of the earlier life lie where the next ones of the new life
    /// go. The bytes are durable from the start. [`Dir::begin_prepare`]
    /// always returns zeros.
    ///
    /// It models a log that renames a released segment into its next one
    /// without filling it with zeros first. It is there to find a reader
    /// that takes what lies past the end of the present life for part of
    /// it, or for damage, after whatever a crash leaves. It is not damage
    /// ([`SimStats::damage`]): a log that reuses its segments meets it
    /// every time.
    ///
    /// None by default. While it is none no random choice is made for it,
    /// so seeds give what they gave before it existed.
    pub earlier_life: (u64, u64),
    /// The chance that a read returns fewer bytes than the file holds where
    /// it reads: some of them, or none, interrupted before it moved a byte.
    /// The rest is there for the next read, which can be cut short again. A
    /// read of one byte or none is never cut short.
    ///
    /// It models what a read call may do: a signal that comes during the
    /// read, a file system or a network disk that answers in parts. The cut
    /// is made below [`File::read_at`], in the one call it makes of the
    /// disk, and `read_at` reads on through the loop every file of this
    /// crate reads through, so that this fault tests the loop the real
    /// files use: a reader never sees a read cut short. It is there to find
    /// a file whose reads stop short, and so a reader that would take the
    /// shorter answer for the end of the file: a log that cuts off what
    /// follows, a store that takes a snapshot it read in part for one that
    /// is damaged.
    pub short_read: (u64, u64),
}

impl Default for Faults {
    fn default() -> Faults {
        Faults {
            sync_fail: (0, 1),
            write_fail: (0, 1),
            latency: (20_000, 200_000),
            crash_keep: (1, 3),
            crash_tear: (1, 2),
            crash_scramble: (1, 2),
            flush_fail: (0, 1),
            flush_latency: (50_000, 500_000),
            dir_sync_fail: (0, 1),
            create_fail: (0, 1),
            rename_fail: (0, 1),
            remove_fail: (0, 1),
            set_len_fail: (0, 1),
            full: (0, 1),
            crash_lose_dir: (0, 1),
            crash_keep_cache: (0, 1),
            crash_tear_block: (0, 1),
            read_fail: (0, 1),
            rot: (0, 1),
            lost_write: (0, 1),
            misdirected_write: (0, 1),
            drive_cache: (0, 1),
            stall: (0, 1),
            stall_for: (10_000_000, 5_000_000_000),
            hang: (0, 1),
            earlier_life: (0, 1),
            short_read: (0, 1),
        }
    }
}

/// Counters of what the simulated disk was asked to do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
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
    /// none at risk (D401).
    ///
    /// A byte a file held when it was renamed onto a name ending `.seg`, or
    /// that it was handed as an earlier life ([`Faults::earlier_life`]), is
    /// not counted while it is still there: the writer never put it there.
    /// After any other rename, what the file holds is counted as before.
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
    /// begin them waited for others (D413).
    pub flush_gathers: u64,
    /// Of `flush_gathers`, those that began when the wait ran out.
    pub flush_gather_timeouts: u64,
    /// Directory syncs that failed.
    pub failed_dir_syncs: u64,
    /// Creations of a file that failed.
    pub failed_creates: u64,
    /// Renames that failed.
    pub failed_renames: u64,
    /// Removals that failed.
    pub failed_removes: u64,
    /// Resizes that failed.
    pub failed_set_lens: u64,
    /// Writes and resizes that found the disk full. Such a write is counted
    /// in `failed_writes` too.
    pub no_room: u64,
    /// Directories a crash took because the one they were made in had not
    /// been synced since, each directory under one of them counted too.
    pub lost_dirs: u64,
    /// Of `crashes`, those of the process alone.
    pub process_crashes: u64,
    /// Sectors a crash left scrambled ([`Faults::crash_scramble`]).
    pub scrambled_sectors: u64,
    /// Blocks of 4 KiB a crash left as noise
    /// ([`Faults::crash_tear_block`]).
    pub torn_blocks: u64,
    /// Reads that failed.
    pub failed_reads: u64,
    /// Reads that failed because the target range is persistently unreadable.
    pub persistent_read_errors: u64,
    /// Bits that flipped under a read ([`Faults::rot`]).
    pub rotted_bits: u64,
    /// Reads past the cache ([`File::read_direct`]).
    pub direct_reads: u64,
    /// Of `direct_reads`, those the drive answered from its own cache
    /// ([`Faults::drive_cache`]).
    pub drive_cache_reads: u64,
    /// Writes a sync reported durable that never reached the medium
    /// ([`Faults::lost_write`]).
    pub lost_writes: u64,
    /// Writes a sync reported durable that reached the medium at another
    /// place ([`Faults::misdirected_write`]).
    pub misdirected_writes: u64,
    /// Synchronous calls that stalled ([`Faults::stall`]).
    pub stalls: u64,
    /// For how long they stalled, in nanoseconds, all together.
    pub stalled_nanos: u64,
    /// Write-and-syncs that were begun and hang ([`Faults::hang`]).
    pub hung_write_syncs: u64,
    /// Files handed an earlier life ([`Faults::earlier_life`]).
    pub earlier_lives: u64,
    /// Renames onto a name ending `.seg`: files that took a segment's name
    /// with what they held.
    pub renamed_in: u64,
    /// Sectors that a write torn at a crash touched while they held a byte
    /// from before the file's name, as [`SimStats::rewritten_sectors`]
    /// tells them. Counted only for the whole disk, as crashes are.
    pub torn_over_earlier: u64,
    /// Reads that returned fewer bytes than the file held where they read,
    /// or none, interrupted ([`Faults::short_read`]).
    pub short_reads: u64,
    /// Multi-range read calls issued with at least one range.
    pub read_batches: u64,
    /// Individual byte ranges issued through multi-range read calls.
    pub read_batch_ranges: u64,
    /// Largest single multi-range read batch observed.
    pub max_read_batch: u64,
    /// Asynchronous writes begun that touched a write unit held by another
    /// asynchronous write still in flight on the same file.
    pub shared_unit_writes: u64,
    /// High-water mark of asynchronous write-and-syncs in flight at once on
    /// any single file.
    pub most_writes_in_flight: u64,
    /// Asynchronous write-and-syncs that completed on the simulated disk
    /// before an earlier write begun on the same file.
    pub out_of_order_completions: u64,
    /// Crashes that occurred while at least one [`Dir::begin_prepare`] was in
    /// flight.
    pub crashes_during_prepare: u64,
}

impl SimStats {
    /// How many times the disk has damaged what it holds: sectors and
    /// blocks a crash left as noise, bits that flipped, and writes it
    /// reported durable and lost or put elsewhere. Failed calls and
    /// crashes that only lose or tear what was never synced do not count.
    /// While this is zero, everything a sync reported durable is on the
    /// disk as it was written.
    pub fn damage(&self) -> u64 {
        self.scrambled_sectors
            + self.torn_blocks
            + self.rotted_bits
            + self.lost_writes
            + self.misdirected_writes
    }
}

/// The calls, besides the writes and syncs of files, that can fail.
#[derive(Copy, Clone)]
enum Call {
    DirSync,
    Create,
    Rename,
    Remove,
    SetLen,
}

impl Call {
    /// How often the fault settings make the call fail.
    fn chance(self, faults: &Faults) -> (u64, u64) {
        match self {
            Call::DirSync => faults.dir_sync_fail,
            Call::Create => faults.create_fail,
            Call::Rename => faults.rename_fail,
            Call::Remove => faults.remove_fail,
            Call::SetLen => faults.set_len_fail,
        }
    }

    /// Where the failures of the call are counted.
    fn failed(self, stats: &mut SimStats) -> &mut u64 {
        match self {
            Call::DirSync => &mut stats.failed_dir_syncs,
            Call::Create => &mut stats.failed_creates,
            Call::Rename => &mut stats.failed_renames,
            Call::Remove => &mut stats.failed_removes,
            Call::SetLen => &mut stats.failed_set_lens,
        }
    }

    /// What the error of its failure calls it.
    fn name(self) -> &'static str {
        match self {
            Call::DirSync => "directory sync",
            Call::Create => "create",
            Call::Rename => "rename",
            Call::Remove => "remove",
            Call::SetLen => "resize",
        }
    }
}

/// Why a write took less than all of its bytes.
#[derive(Copy, Clone)]
enum WriteError {
    /// It failed part of the way through.
    Failed,
    /// The disk had no room for the rest.
    Full,
}

impl WriteError {
    fn message(self) -> &'static str {
        match self {
            WriteError::Failed => "simulated write failure",
            WriteError::Full => FULL,
        }
    }

    fn into_io(self) -> io::Error {
        match self {
            WriteError::Failed => injected("write"),
            WriteError::Full => full(),
        }
    }
}

/// What a call that found the disk full reports.
const FULL: &str = "simulated full disk";

fn full() -> io::Error {
    io::Error::new(io::ErrorKind::StorageFull, FULL)
}

enum Pend {
    Write { offset: u64, data: Vec<u8> },
    SetLen(u64),
}

struct AsyncOp {
    /// The handle that began it, and the only one that may collect it.
    owner: u64,
    /// Monotonic sequence assigned when begun, used to break timestamp ties
    /// and identify a write's own pending bytes on write failure.
    seq: u64,
    /// Open-file-description slot index on `owner` (`0..MAX_WRITES_IN_FLIGHT`).
    slot: u8,
    /// Whether this operation uses the multi-write-in-flight model (`K > 1`).
    multi: bool,
    /// File offset where the write began.
    offset: u64,
    /// Byte length of the write.
    len: usize,
    /// When the write's bytes landed in the cache (the cutoff covered by its
    /// own sync in the `K > 1` model).
    write_at: Nanos,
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
    /// Settled outcome for `multi == true` operations awaiting ordered poll.
    done: Option<Result<(), String>>,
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
/// file of the disk (D408, D413).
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
    /// Parallel `(landed_at, op_seq)` metadata for each entry in `pending`,
    /// where `op_seq == 0` marks synchronous calls.
    pending_meta: Vec<(Nanos, u64)>,
    /// On a disk that shares full flushes: writes the drive holds in its
    /// cache, synced to it and not yet flushed to the medium, oldest first,
    /// each with the number of flushes begun when it got there. They are
    /// older than everything pending.
    handed: Vec<(u64, Pend)>,
    /// Asynchronous write-and-syncs in begin order (at most `K`).
    ops: VecDeque<AsyncOp>,
    /// Monotonic count of writeback/sync errors seen by this file.
    wb_err: u64,
    /// Per-handle open-file-description error cursors (populated only when
    /// `K > 1` operations are begun).
    cursors: Vec<(u64, [u64; MAX_WRITES_IN_FLIGHT])>,
    /// How many names stand for the file now. One with none takes up no
    /// room on the disk.
    links: u32,
    /// What the file held when it was renamed onto a name ending `.seg`,
    /// or handed an earlier life, if any of it was not zero. A byte that is
    /// still the one held then is not one the writer put there.
    inherited: Option<Vec<u8>>,
    /// Sorted, merged durable byte ranges that fail reads persistently.
    unreadable_durable: Vec<Range<u64>>,
    /// Sorted, merged cached byte ranges that fail reads persistently.
    unreadable_current: Vec<Range<u64>>,
    /// Sorted, merged durable byte ranges damaged by injected disk faults.
    damaged_ranges: Vec<Range<u64>>,
    /// Sorted, merged cached byte ranges damaged by injected disk faults.
    current_damaged_ranges: Vec<Range<u64>>,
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

/// One aimed write failure on a single named file at a given starting offset.
struct WriteHook {
    name: String,
    offset: u64,
    skip: u32,
}

/// One aimed read failure on a single named file.
struct ReadHook {
    name: String,
    skip: u32,
}

/// One aimed read failure on a single named file at a given starting offset.
struct ReadRangeHook {
    name: String,
    offset: u64,
    skip: u32,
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
    /// Aimed write failures keyed by file name and starting offset.
    fail_writes_of: Vec<WriteHook>,
    /// For each [`Call`], how many in the directory are still to be made to
    /// fail.
    fail_calls: [u32; 5],
    /// Reads of the directory's files still to be made to fail.
    fail_reads: u32,
    /// Aimed read failures keyed by file name.
    fail_reads_of: Vec<ReadHook>,
    /// Aimed per-range read failures keyed by file name and starting offset.
    fail_read_ranges_of: Vec<ReadRangeHook>,
    /// Write-and-syncs of the directory's files still to be made to hang.
    hang_ops: u32,
    /// What was asked of the directory and its files.
    stats: SimStats,
    /// Whether the directory was made in another that has not been synced
    /// since: a crash can take it.
    unsynced: bool,
    /// Whether the next crash takes the directory, whatever is synced
    /// before it: the sync that would have made it durable failed, and it
    /// was settled then that it is lost.
    doomed: bool,
    /// How many directories made in this one since its last sync are still
    /// in doubt.
    fresh: u32,
}

struct Disk {
    rng: Rng,
    clock: SimClock,
    faults: Faults,
    epoch: u64,
    files: HashMap<u64, FileState>,
    next_file: u64,
    next_handle: u64,
    next_op: u64,
    next_prepare_id: u64,
    /// Whether `Dir::begin_prepare` runs asynchronously step by step over
    /// simulated time (`SimPrepare`). Off by default per `DX16001`.
    async_prepare: bool,
    /// In-flight `begin_prepare` calls mapped to their directory path.
    preparing: BTreeMap<u64, String>,
    /// Test switch that routes every slot of a handle through one shared
    /// writeback error cursor instead of one cursor per slot.
    shared_error_cursor: bool,
    /// Test switch that makes a fault-injected failing directory sync return
    /// `Ok(())` without flushing unpersisted directory entries.
    swallow_failed_dir_sync: bool,
    /// Optional scripted `(write_delay, sync_delay)` pairs consumed by `K > 1`
    /// async writes before drawing from `rng`.
    scripted_times: VecDeque<(Nanos, Nanos)>,
    dirs: BTreeMap<String, DirState>,
    fail_syncs: u32,
    fail_writes: u32,
    stats: SimStats,
    /// Buffers of synced writes, for later writes to copy into, so that a
    /// steady stream of writes and syncs allocates nothing, as on a real
    /// disk (D250). At most [`SPARE_BUFFERS`], none larger than
    /// [`SPARE_BUFFER_BYTES`].
    spare: Vec<Vec<u8>>,
    /// Reusable scratch buffer for draining pending entries during sync, so a
    /// steady stream of writes and syncs allocates nothing (D250).
    sync_scratch: Vec<Pend>,
    /// What files report from [`File::direct_align`].
    direct_align: usize,
    /// What files report from [`File::write_unit`], unless their
    /// `direct_align` is more.
    write_unit: usize,
    flush: SharedFlush,
    /// The bytes held by the files that have a name.
    used: u64,
    /// The most bytes the disk holds, once it has been found full or given
    /// only so much room.
    capacity: Option<u64>,
    /// How many callers of [`SimDisk::undisturbed`] are at work.
    undisturbed: u32,
    /// Where writes went over durable data, once a test has asked for it
    /// ([`SimDisk::record_rewrites`]): the directory, the file's name and
    /// the bytes of the sectors at risk.
    rewrites: Option<Vec<(String, String, Range<u64>)>>,
    /// The writes a test aimed to be lost or put astray
    /// ([`SimDisk::lose_writes_in`]).
    aims: direct::Aims,
    /// Probability `(times, out_of)` of injecting a persistent unreadable
    /// sector on durable reads and machine crashes. Zero draws no RNG.
    latent_read_fail: (u64, u64),
}

fn add_range(ranges: &mut Vec<Range<u64>>, range: Range<u64>) {
    if range.start >= range.end {
        return;
    }
    let first = ranges.partition_point(|r| r.end < range.start);
    let last = ranges.partition_point(|r| r.start <= range.end);
    if first == last {
        ranges.insert(first, range);
        return;
    }
    let merged = Range {
        start: ranges[first].start.min(range.start),
        end: ranges[last - 1].end.max(range.end),
    };
    ranges.splice(first..last, std::iter::once(merged));
}

fn sub_range(ranges: &mut Vec<Range<u64>>, range: Range<u64>) {
    if range.start >= range.end || ranges.is_empty() {
        return;
    }
    let mut i = ranges.partition_point(|r| r.end <= range.start);
    while i < ranges.len() && ranges[i].start < range.end {
        let cur = ranges[i].clone();
        if cur.start < range.start && cur.end > range.end {
            ranges[i].end = range.start;
            ranges.insert(i + 1, range.end..cur.end);
            break;
        } else if cur.start < range.start {
            ranges[i].end = range.start;
            i += 1;
        } else if cur.end > range.end {
            ranges[i].start = range.end;
            break;
        } else {
            ranges.remove(i);
        }
    }
}

fn clip_ranges(ranges: &mut Vec<Range<u64>>, len: u64) {
    ranges.retain_mut(|r| {
        if r.start >= len {
            return false;
        }
        r.end = r.end.min(len);
        true
    });
}

fn overlaps_range(ranges: &[Range<u64>], start: u64, end: u64) -> bool {
    if start >= end {
        return false;
    }
    let i = ranges.partition_point(|r| r.end <= start);
    i < ranges.len() && ranges[i].start < end
}

fn persistent_read_error() -> io::Error {
    io::Error::other("simulated persistent read error")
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

/// Whether byte `i` of `durable` is one from before the file's name: not
/// zero, and still the one `held` had there.
fn inherited_at(durable: &[u8], held: Option<&[u8]>, i: usize) -> bool {
    durable[i] != 0 && held.is_some_and(|h| h.get(i) == Some(&durable[i]))
}

/// How many of the sectors `range` touches hold a byte of `durable` from
/// before the file's name.
fn sectors_inherited(durable: &[u8], held: &[u8], range: Range<usize>) -> u64 {
    let mut count = 0;
    let mut sector = range.start / SECTOR * SECTOR;
    while sector < range.end.min(durable.len()) {
        let to = (sector + SECTOR).min(durable.len());
        if (sector..to).any(|i| inherited_at(durable, Some(held), i)) {
            count += 1;
        }
        sector += SECTOR;
    }
    count
}

/// What became of a write that a sync reported durable.
enum Fate {
    /// It is on the medium where it belongs.
    Written,
    /// It never reached the medium.
    Lost,
    /// It is on the medium at this offset, which is not its own.
    Astray(usize),
}

/// Decides, on a disk that lies, the fate of a synced write of `len` bytes
/// at `offset` of a file whose durable content is `durable` bytes long. A
/// write that goes astray stays within the file as it would have been with
/// the write in place, a whole number of sectors from where it belongs; one
/// with no such place is lost.
fn lie(rng: &mut Rng, faults: &Faults, offset: usize, len: usize, durable: usize) -> Fate {
    let (n, d) = faults.lost_write;
    if n > 0 && rng.chance(n, d) {
        return Fate::Lost;
    }
    let (n, d) = faults.misdirected_write;
    if n > 0 && rng.chance(n, d) {
        let within = offset % SECTOR;
        let own = offset / SECTOR;
        let last = (durable.max(offset + len) - len - within) / SECTOR;
        if last == 0 {
            return Fate::Lost;
        }
        let pick = rng.below(last as u64) as usize;
        let sector = if pick >= own { pick + 1 } else { pick };
        return Fate::Astray(sector * SECTOR + within);
    }
    Fate::Written
}

fn dead() -> io::Error {
    io::Error::other("handle is from before a simulated crash")
}

fn injected(what: &str) -> io::Error {
    io::Error::other(format!("simulated {what} failure"))
}

impl Disk {
    /// What files and directories report from [`File::write_unit`] and
    /// [`Dir::write_unit`]: the unit set, or the alignment of direct writes
    /// where that is more.
    fn write_unit(&self) -> usize {
        self.write_unit.max(self.direct_align)
    }

    /// Settles a change whose fate is unknown: kept, lost or torn. `held`
    /// is what the file held from before its name, if anything.
    fn gamble(
        &mut self,
        dir: &str,
        durable: &mut Vec<u8>,
        held: Option<&[u8]>,
        unreadable: &mut Vec<Range<u64>>,
        damaged: &mut Vec<Range<u64>>,
        pend: &Pend,
    ) {
        let (kn, kd) = self.faults.crash_keep;
        if self.rng.chance(kn, kd) {
            apply(durable, pend);
            match pend {
                Pend::Write { offset, data } if !data.is_empty() => {
                    sub_range(
                        unreadable,
                        *offset..offset.saturating_add(data.len() as u64),
                    );
                }
                Pend::SetLen(len) => {
                    clip_ranges(unreadable, *len);
                    clip_ranges(damaged, *len);
                }
                _ => {}
            }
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
                if let Some(held) = held {
                    self.stats.torn_over_earlier += sectors_inherited(durable, held, start..end);
                }
                let (bn, bd) = self.faults.crash_tear_block;
                if bn > 0 && self.rng.chance(bn, bd) {
                    self.tear_blocks(dir, durable, unreadable, damaged, start, data);
                    return;
                }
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
                        sub_range(unreadable, (at as u64)..(upto as u64));
                    } else if shared && sn > 0 && self.rng.chance(sn, sd) {
                        let to = sector_end.min(durable.len().max(end));
                        let mut noise = vec![0u8; to - sector_start];
                        self.rng.fill(&mut noise);
                        write_into(durable, sector_start, &noise);
                        self.stats.scrambled_sectors += 1;
                        if let Some(d) = self.dirs.get_mut(dir) {
                            d.stats.scrambled_sectors += 1;
                        }
                        add_range(damaged, (sector_start as u64)..(to as u64));
                    }
                    at = upto;
                }
            }
        }
    }

    /// Tears a write of `data` at `start` in physical blocks of 4 KiB: each
    /// block it touches gets its new bytes, keeps its old ones, or is left
    /// as noise from end to end, with whatever else it held.
    fn tear_blocks(
        &mut self,
        dir: &str,
        durable: &mut Vec<u8>,
        unreadable: &mut Vec<Range<u64>>,
        damaged: &mut Vec<Range<u64>>,
        start: usize,
        data: &[u8],
    ) {
        let prev_durable_len = durable.len();
        let end = start + data.len();
        let mut at = start;
        while at < end {
            let block = at / BLOCK * BLOCK;
            let upto = (block + BLOCK).min(end);
            match self.rng.below(3) {
                0 => {
                    write_into(durable, at, &data[at - start..upto - start]);
                    sub_range(unreadable, (at as u64)..(upto as u64));
                }
                1 => {}
                _ => {
                    // No further than the file reaches, or would have
                    // reached with this write.
                    let to = (block + BLOCK).min(durable.len().max(end));
                    let mut noise = vec![0u8; to - block];
                    self.rng.fill(&mut noise);
                    write_into(durable, block, &noise);
                    self.stats.torn_blocks += 1;
                    if let Some(d) = self.dirs.get_mut(dir) {
                        d.stats.torn_blocks += 1;
                    }
                    // Record only prior durable bytes outside the unsynced write.
                    let prior_end = to.min(prev_durable_len);
                    if block < prior_end {
                        let left_end = at.min(prior_end);
                        if block < left_end {
                            add_range(damaged, (block as u64)..(left_end as u64));
                        }
                        let right_start = upto.max(block);
                        if right_start < prior_end {
                            add_range(damaged, (right_start as u64)..(prior_end as u64));
                        }
                    }
                }
            }
            at = upto;
        }
    }

    /// A successful sync: everything pending becomes durable, and so does
    /// what the drive held for the file, which came before it.
    ///
    /// Unless the disk lies: a write can then be lost on its way to the
    /// medium, or reach it at another place ([`Faults::lost_write`],
    /// [`Faults::misdirected_write`]). The sync succeeds all the same, and
    /// the cache goes on showing the write where it belongs.
    fn apply_synced_pends(&mut self, id: u64, items: &mut Vec<Pend>) {
        let lies = self.undisturbed == 0
            && (self.faults.lost_write.0 > 0 || self.faults.misdirected_write.0 > 0);
        let (mut lost, mut astray) = (0, 0);
        if let Some(f) = self.files.get_mut(&id) {
            for p in items.drain(..) {
                let fate = match &p {
                    Pend::Write { offset, data } if self.undisturbed == 0 && !data.is_empty() => {
                        let (at, len, durable) = (*offset as usize, data.len(), f.durable.len());
                        match self.aims.fate(&f.dir, &mut self.rng, at, len, durable) {
                            Some(fate) => fate,
                            None if lies => lie(&mut self.rng, &self.faults, at, len, durable),
                            None => Fate::Written,
                        }
                    }
                    _ => Fate::Written,
                };
                match (fate, &p) {
                    (Fate::Astray(to), Pend::Write { offset, data }) => {
                        write_into(&mut f.durable, to, data);
                        if !data.is_empty() {
                            let len = data.len() as u64;
                            add_range(&mut f.damaged_ranges, *offset..offset.saturating_add(len));
                            add_range(
                                &mut f.damaged_ranges,
                                (to as u64)..(to as u64).saturating_add(len),
                            );
                        }
                        astray += 1;
                    }
                    (Fate::Written, Pend::Write { offset, data }) => {
                        apply(&mut f.durable, &p);
                        if !data.is_empty() {
                            let span = *offset..offset.saturating_add(data.len() as u64);
                            sub_range(&mut f.unreadable_durable, span.clone());
                            sub_range(&mut f.damaged_ranges, span);
                        }
                    }
                    (Fate::Written, Pend::SetLen(len)) | (Fate::Astray(_), Pend::SetLen(len)) => {
                        apply(&mut f.durable, &p);
                        clip_ranges(&mut f.unreadable_durable, *len);
                        clip_ranges(&mut f.damaged_ranges, *len);
                    }
                    (Fate::Lost, Pend::Write { offset, data }) => {
                        if !data.is_empty() {
                            add_range(
                                &mut f.damaged_ranges,
                                *offset..offset.saturating_add(data.len() as u64),
                            );
                        }
                        lost += 1;
                    }
                    (Fate::Lost, Pend::SetLen(_)) => lost += 1,
                }
                if let Pend::Write { data, .. } = p {
                    keep_spare(&mut self.spare, data);
                }
            }
        }
        if lost + astray > 0 {
            self.stats.lost_writes += lost;
            self.stats.misdirected_writes += astray;
            if let Some(d) = self.dir_of(id) {
                d.stats.lost_writes += lost;
                d.stats.misdirected_writes += astray;
            }
        }
    }

    fn sync_ok(&mut self, id: u64) {
        let mut items = std::mem::take(&mut self.sync_scratch);
        items.clear();
        let found = if let Some(f) = self.files.get_mut(&id) {
            f.pending_meta.clear();
            items.extend(
                f.handed
                    .drain(..)
                    .map(|(_, p)| p)
                    .chain(f.pending.drain(..)),
            );
            true
        } else {
            false
        };
        if found {
            self.apply_synced_pends(id, &mut items);
        }
        items.clear();
        self.sync_scratch = items;
    }

    /// Drains and preserves order of pending changes matching `pred` without
    /// discarding buffer capacity.
    fn take_pending_where(
        f: &mut FileState,
        taken: &mut Vec<Pend>,
        mut pred: impl FnMut(Nanos, u64) -> bool,
    ) {
        let mut i = 0;
        while i < f.pending.len() {
            let m = f.pending_meta[i];
            if pred(m.0, m.1) {
                taken.push(f.pending.remove(i));
                f.pending_meta.remove(i);
            } else {
                i += 1;
            }
        }
    }

    /// Syncs only pending writes of `id` that landed in the cache at or before
    /// `cutoff`.
    fn sync_ok_up_to(&mut self, id: u64, cutoff: Nanos) {
        let mut items = std::mem::take(&mut self.sync_scratch);
        items.clear();
        let found = if let Some(f) = self.files.get_mut(&id) {
            Self::take_pending_where(f, &mut items, |landed, _| landed <= cutoff);
            true
        } else {
            false
        };
        if found {
            self.apply_synced_pends(id, &mut items);
        }
        items.clear();
        self.sync_scratch = items;
    }

    fn gamble_pends(&mut self, id: u64, items: &mut Vec<Pend>, record_wb_err: bool) {
        let Some(f) = self.files.get_mut(&id) else {
            return;
        };
        if record_wb_err {
            f.wb_err = f.wb_err.saturating_add(1);
        }
        let dir = f.dir.clone();
        let mut durable = std::mem::take(&mut f.durable);
        let held = f.inherited.take();
        let mut unreadable = std::mem::take(&mut f.unreadable_durable);
        let mut damaged = std::mem::take(&mut f.damaged_ranges);
        for p in items.iter() {
            self.gamble(
                &dir,
                &mut durable,
                held.as_deref(),
                &mut unreadable,
                &mut damaged,
                p,
            );
        }
        if let Some(f) = self.files.get_mut(&id) {
            f.durable = durable;
            f.inherited = held;
            f.unreadable_durable = unreadable;
            f.damaged_ranges = damaged;
        }
        for p in items.drain(..) {
            if let Pend::Write { data, .. } = p {
                keep_spare(&mut self.spare, data);
            }
        }
    }

    /// A failed sync: the fate of everything pending, and of what the drive
    /// held for the file, is settled now, at random, and stays hidden until
    /// a crash.
    fn sync_failed(&mut self, id: u64) {
        let mut items = std::mem::take(&mut self.sync_scratch);
        items.clear();
        let bump_err = match self.files.get_mut(&id) {
            Some(f) => {
                f.pending_meta.clear();
                let bump = !f.cursors.is_empty();
                items.extend(
                    f.handed
                        .drain(..)
                        .map(|(_, p)| p)
                        .chain(f.pending.drain(..)),
                );
                Some(bump)
            }
            None => None,
        };
        if let Some(bump_err) = bump_err {
            self.gamble_pends(id, &mut items, bump_err);
        }
        items.clear();
        self.sync_scratch = items;
    }

    /// Fails a sync covering writes landed at or before `cutoff`,
    /// gambling only those writes and advancing the file's writeback error counter.
    fn sync_failed_up_to(&mut self, id: u64, cutoff: Nanos) {
        let mut items = std::mem::take(&mut self.sync_scratch);
        items.clear();
        let found = if let Some(f) = self.files.get_mut(&id) {
            Self::take_pending_where(f, &mut items, |landed, _| landed <= cutoff);
            true
        } else {
            false
        };
        if found {
            self.gamble_pends(id, &mut items, true);
        }
        items.clear();
        self.sync_scratch = items;
    }

    /// Gambles only the partial write produced by `op_seq` when its write half
    /// failed before `fdatasync`, leaving other slots' pending bytes and the
    /// file's writeback error counter untouched.
    fn gamble_op_pend(&mut self, id: u64, op_seq: u64) {
        let mut items = std::mem::take(&mut self.sync_scratch);
        items.clear();
        let found = if let Some(f) = self.files.get_mut(&id) {
            Self::take_pending_where(f, &mut items, |_, seq| seq == op_seq);
            true
        } else {
            false
        };
        if found {
            self.gamble_pends(id, &mut items, false);
        }
        items.clear();
        self.sync_scratch = items;
    }

    /// Reads and optionally advances the writeback error cursor for `(owner, slot)`.
    fn check_cursor(f: &mut FileState, owner: u64, slot: u8, shared: bool, advance_to: u64) -> u64 {
        let idx = if shared { 0 } else { slot as usize };
        if let Some((_, arr)) = f.cursors.iter_mut().find(|(h, _)| *h == owner) {
            let prev = arr[idx];
            if advance_to > prev {
                arr[idx] = advance_to;
            }
            prev
        } else {
            advance_to
        }
    }

    /// Settles every due `K > 1` asynchronous operation on file `id` in
    /// chronological `(ready_at, seq)` order, storing each outcome until
    /// `poll_write_sync` pops operations in begin order.
    fn advance_file_ops(&mut self, id: u64, now: Nanos) {
        loop {
            let pick = match self.files.get(&id) {
                Some(f) => f
                    .ops
                    .iter()
                    .enumerate()
                    .filter(|(_, op)| {
                        op.multi && op.done.is_none() && op.ready_at != NEVER && op.ready_at <= now
                    })
                    .min_by_key(|(_, op)| (op.ready_at, op.seq))
                    .map(|(idx, op)| {
                        let ooo = f.ops.iter().take(idx).any(|prev| prev.done.is_none());
                        (
                            idx,
                            ooo,
                            op.owner,
                            op.seq,
                            op.slot,
                            op.write_at,
                            op.error.clone(),
                            op.sync_fails,
                        )
                    }),
                None => return,
            };
            let Some((idx, ooo, owner, seq, slot, write_at, error, sync_fails)) = pick else {
                return;
            };
            if ooo {
                self.stats.out_of_order_completions += 1;
                if let Some(d) = self.dir_of(id) {
                    d.stats.out_of_order_completions += 1;
                }
            }
            let shared = self.shared_error_cursor;
            let outcome = if let Some(err) = error {
                self.gamble_op_pend(id, seq);
                Err(err)
            } else if sync_fails {
                self.sync_failed_up_to(id, write_at);
                if let Some(f) = self.files.get_mut(&id) {
                    let wb = f.wb_err;
                    Self::check_cursor(f, owner, slot, shared, wb);
                }
                Err(injected("sync").to_string())
            } else {
                self.sync_ok_up_to(id, write_at);
                let missed = self.files.get_mut(&id).is_some_and(|f| {
                    let wb = f.wb_err;
                    let seen = Self::check_cursor(f, owner, slot, shared, wb);
                    wb > seen
                });
                if missed {
                    Err("simulated writeback error".to_string())
                } else {
                    Ok(())
                }
            };
            if let Some(op) = self.files.get_mut(&id).and_then(|f| f.ops.get_mut(idx)) {
                op.done = Some(outcome);
            }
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
                    let op = f.ops.front()?;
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
        let Some(op) = self.files.get(&id).and_then(|f| f.ops.front()) else {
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
        f.pending_meta.clear();
        f.handed.extend(pending.into_iter().map(|p| (begun, p)));
        if let Some(shared) = f.ops.front_mut().and_then(|op| op.shared.as_mut()) {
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
    /// time a flush takes has passed, as the real one does (D413).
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
            .filter_map(|f| f.ops.front()?.shared.as_ref())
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
                    match &p {
                        Pend::Write { offset, data } if !data.is_empty() => {
                            let span = *offset..offset.saturating_add(data.len() as u64);
                            sub_range(&mut f.unreadable_durable, span.clone());
                            sub_range(&mut f.damaged_ranges, span);
                        }
                        Pend::SetLen(len) => {
                            clip_ranges(&mut f.unreadable_durable, *len);
                            clip_ranges(&mut f.damaged_ranges, *len);
                        }
                        _ => {}
                    }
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
            let dir = f.dir.clone();
            let handed = std::mem::take(&mut f.handed);
            let mut durable = std::mem::take(&mut f.durable);
            let held = f.inherited.take();
            let mut unreadable = std::mem::take(&mut f.unreadable_durable);
            let mut damaged = std::mem::take(&mut f.damaged_ranges);
            for (_, p) in &handed {
                self.gamble(
                    &dir,
                    &mut durable,
                    held.as_deref(),
                    &mut unreadable,
                    &mut damaged,
                    p,
                );
            }
            let f = self.files.get_mut(&id).expect("listed");
            f.durable = durable;
            f.inherited = held;
            f.unreadable_durable = unreadable;
            f.damaged_ranges = damaged;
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
            .and_then(|f| f.ops.front_mut())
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
    fn roll_write_failure(&mut self, id: u64, offset: u64) -> bool {
        self.stats.writes += 1;
        let aimed = self.dir_of(id).is_some_and(|d| {
            d.stats.writes += 1;
            if let Some(pos) = d
                .fail_writes_of
                .iter()
                .position(|h| h.offset == offset && d.current.get(&h.name) == Some(&id))
            {
                if d.fail_writes_of[pos].skip > 0 {
                    d.fail_writes_of[pos].skip -= 1;
                } else {
                    d.fail_writes_of.remove(pos);
                    return true;
                }
            }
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

    /// The sectors of file `id` whose durable data a write of `data` at
    /// `offset` puts at risk: those with a byte that is not zero, and not
    /// one from before the file's name, which the write leaves out or
    /// changes. Gives how many they are, and the bytes from the start of
    /// the first to the end of the last; `None` if there is none.
    fn at_risk(&self, id: u64, offset: u64, data: &[u8]) -> Option<(u64, Range<u64>)> {
        let f = self.files.get(&id)?;
        let from = offset as usize;
        let to = from + data.len();
        let held = f.inherited.as_deref();
        let at_risk = |i: usize| {
            let old = f.durable[i];
            old != 0
                && !inherited_at(&f.durable, held, i)
                && (i < from || i >= to || data[i - from] != old)
        };
        let mut held = 0;
        let mut span: Option<(usize, usize)> = None;
        let mut sector = from / SECTOR * SECTOR;
        while sector < to.min(f.durable.len()) {
            let end = (sector + SECTOR).min(f.durable.len());
            if (sector..end).any(at_risk) {
                held += 1;
                span = Some((span.map_or(sector, |s| s.0), end));
            }
            sector += SECTOR;
        }
        span.map(|(first, end)| (held, first as u64..end as u64))
    }

    /// Counts the sectors of file `id` whose durable data a write of `data`
    /// at `offset` puts at risk, and gives where they are.
    fn count_rewrites(&mut self, id: u64, offset: u64, data: &[u8]) -> Option<Range<u64>> {
        let (held, span) = self.at_risk(id, offset, data)?;
        self.stats.rewritten_sectors += held;
        if let Some(d) = self.dir_of(id) {
            d.stats.rewritten_sectors += held;
        }
        Some(span)
    }

    /// Keeps where a write to file `id` that was made went over durable
    /// data, the bytes `span`, if a test asked for it.
    fn note_rewrite(&mut self, id: u64, span: Range<u64>) {
        if self.rewrites.is_none() {
            return;
        }
        let Some(f) = self.files.get(&id) else {
            return;
        };
        let dir = f.dir.to_string();
        let name = self
            .dirs
            .get(&*f.dir)
            .and_then(|d| d.current.iter().find(|(_, held)| **held == id))
            .map(|(name, _)| name.clone())
            .unwrap_or_default();
        if let Some(kept) = self.rewrites.as_mut() {
            kept.push((dir, name, span));
        }
    }

    /// Whether a call in the directory at `path` that would succeed fails
    /// instead: by a failure aimed at it there, or by the fault settings,
    /// which make no random choice for a call they never fail.
    fn call_fails(&mut self, path: &str, call: Call) -> bool {
        if self.undisturbed > 0 {
            return false;
        }
        let aimed = self.dirs.get_mut(path).is_some_and(|d| {
            let left = &mut d.fail_calls[call as usize];
            let armed = *left > 0;
            *left -= u32::from(armed);
            armed
        });
        let fail = aimed || {
            let (n, d) = call.chance(&self.faults);
            n > 0 && self.rng.chance(n, d)
        };
        if fail {
            *call.failed(&mut self.stats) += 1;
            if let Some(d) = self.dirs.get_mut(path) {
                *call.failed(&mut d.stats) += 1;
            }
        }
        fail
    }

    /// A synchronous call is about to be answered. By the chance of the
    /// fault settings it takes its time first: the clock is that much later
    /// when the call returns.
    fn stall(&mut self) {
        let (n, d) = self.faults.stall;
        if n == 0 || self.undisturbed > 0 || !self.rng.chance(n, d) {
            return;
        }
        let (lo, hi) = self.faults.stall_for;
        let nanos = self.rng.range(lo.min(hi), hi.max(lo));
        self.clock.advance(nanos);
        self.stats.stalls += 1;
        self.stats.stalled_nanos += nanos;
    }

    /// Whether the write-and-sync about to begin on the file `id` hangs: by
    /// one aimed at its directory, or by the fault settings.
    fn hangs(&mut self, id: u64) -> bool {
        if self.undisturbed > 0 {
            return false;
        }
        let aimed = self.dir_of(id).is_some_and(|d| {
            let armed = d.hang_ops > 0;
            d.hang_ops -= u32::from(armed);
            armed
        });
        let hangs = aimed || {
            let (n, d) = self.faults.hang;
            n > 0 && self.rng.chance(n, d)
        };
        if hangs {
            self.stats.hung_write_syncs += 1;
            if let Some(d) = self.dir_of(id) {
                d.stats.hung_write_syncs += 1;
            }
        }
        hangs
    }

    /// Picks one durable sector overlapping `[start, end)` and marks it
    /// persistently unreadable on both durable and current views.
    fn inject_latent_sector(rng: &mut Rng, f: &mut FileState, start: u64, end: u64) -> bool {
        let dur_len = f.durable.len() as u64;
        let clamped_end = end.min(dur_len);
        if start >= clamped_end {
            return false;
        }
        let sector = SECTOR as u64;
        let first_sec = start / sector * sector;
        let last_sec = (clamped_end - 1) / sector * sector;
        let count = (last_sec - first_sec) / sector + 1;
        let sec = first_sec + rng.below(count) * sector;
        let sec_end = (sec + sector).min(dur_len);
        add_range(&mut f.unreadable_durable, sec..sec_end);
        add_range(
            &mut f.unreadable_current,
            sec..sec_end.min(f.current.len() as u64),
        );
        true
    }

    /// Checks whether a read of `[start, end)` on `id` hits a persistently
    /// unreadable range (or triggers latent read-error injection when enabled).
    /// Draws nothing from the RNG while `latent_read_fail.0 == 0`.
    fn persistent_read_fails(&mut self, id: u64, start: u64, end: u64, direct: bool) -> bool {
        if self.undisturbed > 0 || start >= end {
            return false;
        }
        let hit = {
            let Some(f) = self.files.get(&id) else {
                return false;
            };
            let ranges = if direct {
                &f.unreadable_durable
            } else {
                &f.unreadable_current
            };
            overlaps_range(ranges, start, end)
        };
        let fail = if hit {
            true
        } else {
            let (n, d) = self.latent_read_fail;
            if n > 0 {
                let dur_end = self
                    .files
                    .get(&id)
                    .map_or(0, |f| end.min(f.durable.len() as u64));
                if start < dur_end && self.rng.chance(n, d) {
                    if let Some(f) = self.files.get_mut(&id) {
                        Self::inject_latent_sector(&mut self.rng, f, start, dur_end)
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            }
        };
        if fail {
            self.stats.failed_reads += 1;
            self.stats.persistent_read_errors += 1;
            if let Some(d) = self.dir_of(id) {
                d.stats.failed_reads += 1;
                d.stats.persistent_read_errors += 1;
            }
        }
        fail
    }

    /// Whether a per-range aimed read failure triggers for `id` starting at `offset`.
    /// Never draws from the RNG, so seeds without aimed range failures are unchanged.
    fn read_range_fails(&mut self, id: u64, offset: u64) -> bool {
        if self.undisturbed > 0 {
            return false;
        }
        let aimed = self.dir_of(id).is_some_and(|d| {
            if let Some(pos) = d
                .fail_read_ranges_of
                .iter()
                .position(|h| h.offset == offset && d.current.get(&h.name) == Some(&id))
            {
                if d.fail_read_ranges_of[pos].skip > 0 {
                    d.fail_read_ranges_of[pos].skip -= 1;
                } else {
                    d.fail_read_ranges_of.remove(pos);
                    return true;
                }
            }
            false
        });
        if aimed {
            self.stats.failed_reads += 1;
            if let Some(d) = self.dir_of(id) {
                d.stats.failed_reads += 1;
            }
        }
        aimed
    }

    /// Records a non-empty multi-range read batch of `count` ranges in `path`.
    fn record_read_batch(&mut self, path: &str, count: usize) {
        if count == 0 {
            return;
        }
        let n = count as u64;
        self.stats.read_batches += 1;
        self.stats.read_batch_ranges += n;
        self.stats.max_read_batch = self.stats.max_read_batch.max(n);
        if let Some(d) = self.dirs.get_mut(path) {
            d.stats.read_batches += 1;
            d.stats.read_batch_ranges += n;
            d.stats.max_read_batch = d.stats.max_read_batch.max(n);
        }
    }

    /// Whether the next read of the file `id` fails: by a failure aimed at
    /// its directory, or by the fault settings.
    fn read_fails(&mut self, id: u64, more: bool) -> bool {
        if self.undisturbed > 0 {
            return false;
        }
        let aimed = self.dir_of(id).is_some_and(|d| {
            if !more
                && let Some(pos) = d
                    .fail_reads_of
                    .iter()
                    .position(|h| d.current.get(&h.name) == Some(&id))
            {
                if d.fail_reads_of[pos].skip > 0 {
                    d.fail_reads_of[pos].skip -= 1;
                } else {
                    d.fail_reads_of.remove(pos);
                    return true;
                }
            }
            let armed = d.fail_reads > 0;
            d.fail_reads -= u32::from(armed);
            armed
        });
        let fail = aimed || {
            let (n, d) = self.faults.read_fail;
            n > 0 && self.rng.chance(n, d)
        };
        if fail {
            self.stats.failed_reads += 1;
            if let Some(d) = self.dir_of(id) {
                d.stats.failed_reads += 1;
            }
        }
        fail
    }

    /// A read of `len` bytes at `offset` of the file `id` is about to be
    /// answered: by the chance of the fault settings, one bit of what it
    /// reads flips first, for good. The bit flips in the cache, on the
    /// medium, and in every write still on its way that covers it, so that
    /// no sync or crash brings the old bit back.
    fn rot(&mut self, id: u64, offset: u64, len: usize) {
        let (n, d) = self.faults.rot;
        if n == 0 || self.undisturbed > 0 {
            return;
        }
        let Some(f) = self.files.get_mut(&id) else {
            return;
        };
        let start = (offset as usize).min(f.current.len());
        let read = len.min(f.current.len() - start);
        if read == 0 || !self.rng.chance(n, d) {
            return;
        }
        let at = start + self.rng.below(read as u64) as usize;
        let mask = 1u8 << self.rng.below(8);
        let bit_range = (at as u64)..(at as u64 + 1);
        f.current[at] ^= mask;
        add_range(&mut f.current_damaged_ranges, bit_range.clone());
        let mut hit_durable = false;
        if let Some(byte) = f.durable.get_mut(at) {
            *byte ^= mask;
            hit_durable = true;
        }
        let on_their_way = f.handed.iter_mut().map(|(_, p)| p).chain(&mut f.pending);
        for p in on_their_way {
            if let Pend::Write { offset, data } = p
                && let Some(byte) = at
                    .checked_sub(*offset as usize)
                    .and_then(|i| data.get_mut(i))
            {
                *byte ^= mask;
                hit_durable = true;
            }
        }
        if hit_durable {
            add_range(&mut f.damaged_ranges, bit_range);
        }
        self.stats.rotted_bits += 1;
        if let Some(d) = self.dir_of(id) {
            d.stats.rotted_bits += 1;
        }
    }

    /// How many of the `there` bytes that a read of the file `id` could
    /// return it does return: all of them, or, by the chance of the fault
    /// settings, fewer, and none for a read interrupted before it moved a
    /// byte. A read of one byte or none is never cut short, and no random
    /// choice is made for it, nor for any read while the settings cut none.
    fn cut_short(&mut self, id: u64, there: usize) -> usize {
        let (n, d) = self.faults.short_read;
        if n == 0 || there < 2 || self.undisturbed > 0 || !self.rng.chance(n, d) {
            return there;
        }
        let left = self.rng.below(there as u64) as usize;
        self.stats.short_reads += 1;
        if let Some(d) = self.dir_of(id) {
            d.stats.short_reads += 1;
        }
        left
    }

    /// One read call of the file `id` as the system answers it: up to
    /// `buf.len()` bytes at `offset`, fewer at the end of the file, and by
    /// the chance of the fault settings fewer than there are, or none,
    /// interrupted. `more` says that it asks for the rest of a read: at the
    /// end of the file such a call is answered from the size of the file,
    /// with no random choice, so that a read which ends at the end of the
    /// file makes the choices it made before it was read in a loop.
    fn read(&mut self, id: u64, offset: u64, buf: &mut [u8], more: bool) -> io::Result<usize> {
        let len = self.files[&id].current.len();
        let start = (offset as usize).min(len);
        let there = buf.len().min(len - start);
        if more && there == 0 {
            return Ok(0);
        }
        self.stall();
        if self.undisturbed == 0
            && self.persistent_read_fails(id, start as u64, (start + there) as u64, false)
        {
            return Err(persistent_read_error());
        }
        if (!more && self.read_range_fails(id, offset)) || self.read_fails(id, more) {
            return Err(injected("read"));
        }
        let n = self.cut_short(id, there);
        if n == 0 && there > 0 {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        // What a read that is not cut short covers is what it always
        // covered, so the bit that rots is the one it always was.
        self.rot(id, offset, n);
        let content = &self.files[&id].current;
        buf[..n].copy_from_slice(&content[start..start + n]);
        Ok(n)
    }

    /// How many of the `grow` bytes a file with a name is to get longer by
    /// the disk has room for. A disk with room can turn out full here, if
    /// the fault settings say so: it then has room for fewer bytes than
    /// were asked for, and stays that full.
    fn room(&mut self, grow: u64) -> u64 {
        if grow == 0 {
            return 0;
        }
        if self.capacity.is_none() && self.undisturbed == 0 {
            let (n, d) = self.faults.full;
            if n > 0 && self.rng.chance(n, d) {
                self.capacity = Some(self.used + self.rng.below(grow));
            }
        }
        match self.capacity {
            Some(capacity) => grow.min(capacity.saturating_sub(self.used)),
            None => grow,
        }
    }

    /// Counts a call of file `id` that found the disk full.
    fn found_full(&mut self, id: u64) {
        self.stats.no_room += 1;
        if let Some(d) = self.dir_of(id) {
            d.stats.no_room += 1;
        }
    }

    /// The length of file `id` as reads see it, and whether it has a name.
    fn extent(&self, id: u64) -> (usize, bool) {
        self.files
            .get(&id)
            .map_or((0, false), |f| (f.current.len(), f.links > 0))
    }

    /// File `id`, which was `was` bytes long, may have another length now:
    /// the room it takes up follows.
    fn resized(&mut self, id: u64, was: usize) {
        let (now, named) = self.extent(id);
        if named {
            self.used = (self.used + now as u64).saturating_sub(was as u64);
        }
    }

    /// File `id` lost a name. Once it has none it takes up no room.
    fn unlinked(&mut self, id: u64) {
        if let Some(f) = self.files.get_mut(&id) {
            f.links = f.links.saturating_sub(1);
            if f.links == 0 {
                self.used = self.used.saturating_sub(f.current.len() as u64);
            }
        }
    }

    /// File `id` took a name ending `.seg` with what it holds: that is not
    /// what the writer puts there under the name.
    fn renamed_in(&mut self, path: &str, id: u64) {
        self.stats.renamed_in += 1;
        if let Some(d) = self.dir_of(id) {
            d.stats.renamed_in += 1;
        }
        if let Some(f) = self.files.get_mut(&id) {
            f.inherited = f.current.iter().any(|b| *b != 0).then(|| f.current.clone());
        }
        self.earlier_life(path, id);
    }

    /// By the chance of [`Faults::earlier_life`], shapes the bytes of file
    /// `id` just renamed onto a `.seg` name in `path`: kept as they are,
    /// with some 4 KiB blocks replaced by noise, or rotated by whole write
    /// units (filled with noise first if all zeros).
    fn earlier_life(&mut self, path: &str, id: u64) {
        let (n, d) = self.faults.earlier_life;
        if n == 0 || self.undisturbed > 0 || !self.rng.chance(n, d) {
            return;
        }
        let Some(mut bytes) = self.files.get(&id).map(|f| f.current.clone()) else {
            return;
        };
        let len = bytes.len();
        if len == 0 {
            return;
        }
        if bytes.iter().all(|b| *b == 0) {
            self.rng.fill(&mut bytes);
        }
        let unit = self.write_unit();
        match self.rng.below(3) {
            0 => {}
            1 => {
                for block in bytes.chunks_mut(BLOCK) {
                    if self.rng.chance(1, 4) {
                        self.rng.fill(block);
                    }
                }
            }
            _ => {
                let units = (len / unit) as u64;
                if units >= 2 {
                    bytes.rotate_right(self.rng.range(1, units - 1) as usize * unit);
                }
            }
        }
        if let Some(f) = self.files.get_mut(&id) {
            f.durable.clone_from(&bytes);
            f.inherited = bytes.iter().any(|b| *b != 0).then(|| bytes.clone());
            f.current = bytes;
        }
        self.stats.earlier_lives += 1;
        if let Some(dir) = self.dirs.get_mut(path) {
            dir.stats.earlier_lives += 1;
        }
    }

    /// Counts the names of every file again, and the room the files with a
    /// name take up.
    fn count_links(&mut self) {
        for f in self.files.values_mut() {
            f.links = 0;
        }
        for dir in self.dirs.values() {
            for id in dir.current.values() {
                if let Some(f) = self.files.get_mut(id) {
                    f.links += 1;
                }
            }
        }
        self.used = self
            .files
            .values()
            .filter(|f| f.links > 0)
            .map(|f| f.current.len() as u64)
            .sum();
    }

    /// Records a write. It fails if it failed part of the way through, or
    /// if the disk had no room for all of it.
    fn write(&mut self, id: u64, offset: u64, data: &[u8]) -> Result<(), WriteError> {
        let fail = self.roll_write_failure(id, offset);
        // A write of whole blocks at the start of a block, to a file that
        // writes past the cache, goes to the device block by block: the
        // part of it that is taken is a whole number of blocks (DX16013).
        let align = self.direct_align;
        let whole = (offset as usize).is_multiple_of(align) && data.len().is_multiple_of(align);
        let block = if align > 1 && whole { align } else { 1 };
        let mut take = if fail {
            // Some first part made it before the failure. Like a short
            // write, it can stop at any byte, not only at a sector.
            let take = self.rng.below(data.len() as u64 + 1) as usize;
            take - take % block
        } else {
            data.len()
        };
        // A full disk takes only the bytes it has room for.
        let (was, named) = self.extent(id);
        let grow = (offset as usize + take).saturating_sub(was);
        let fits = if named {
            self.room(grow as u64) as usize
        } else {
            grow
        };
        let full = fits < grow;
        if full {
            take = (was + fits).saturating_sub(offset as usize).min(take);
            take -= take % block;
            self.found_full(id);
            if !fail {
                self.stats.failed_writes += 1;
                if let Some(d) = self.dir_of(id) {
                    d.stats.failed_writes += 1;
                }
            }
        }
        if let Some(f) = self.files.get_mut(&id)
            && (take > 0 || !(fail || full))
        {
            let now = self.clock.now();
            write_into(&mut f.current, offset as usize, &data[..take]);
            if take > 0 {
                let span = offset..offset.saturating_add(take as u64);
                sub_range(&mut f.unreadable_current, span.clone());
                sub_range(&mut f.current_damaged_ranges, span);
            }
            let mut copy = self.spare.pop().unwrap_or_default();
            copy.extend_from_slice(&data[..take]);
            f.pending.push(Pend::Write { offset, data: copy });
            f.pending_meta.push((now, 0));
        }
        self.resized(id, was);
        match (fail, full) {
            (true, _) => Err(WriteError::Failed),
            (false, true) => Err(WriteError::Full),
            (false, false) => Ok(()),
        }
    }

    /// The directory at `path`. A crash can have taken it away.
    fn dir_at(&mut self, path: &str) -> io::Result<&mut DirState> {
        self.dirs
            .get_mut(path)
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// The directory at `path` and every one under it.
    fn under(&self, path: &str) -> Vec<String> {
        let prefix = format!("{path}/");
        let below = self
            .dirs
            .range::<str, _>((Bound::Excluded(prefix.as_str()), Bound::Unbounded))
            .take_while(|(p, _)| p.starts_with(&prefix))
            .map(|(p, _)| p.clone());
        std::iter::once(path.to_string()).chain(below).collect()
    }

    /// The directory at `path` was synced, or its sync failed: the
    /// directories made in it since its last sync are in doubt no longer.
    /// After a sync they are durable. After one that failed, each is
    /// durable or will be lost at the next crash, settled now by the chance
    /// a crash would have used, and no later sync changes that.
    fn settle_fresh(&mut self, path: &str, synced: bool) {
        if self.dirs.get(path).is_none_or(|d| d.fresh == 0) {
            return;
        }
        let prefix = format!("{path}/");
        let made: Vec<String> = self
            .under(path)
            .into_iter()
            .skip(1)
            .filter(|p| !p[prefix.len()..].contains('/'))
            .collect();
        let (n, d) = self.faults.crash_lose_dir;
        for child in made {
            let in_doubt = self
                .dirs
                .get(&child)
                .is_some_and(|c| c.unsynced && !c.doomed);
            if !in_doubt {
                continue;
            }
            let lost = !synced && n > 0 && self.rng.chance(n, d);
            if let Some(c) = self.dirs.get_mut(&child) {
                c.unsynced = lost;
                c.doomed = lost;
            }
        }
        if let Some(dir) = self.dirs.get_mut(path) {
            dir.fresh = 0;
        }
    }

    /// What a crash does to the directories made since the one they were
    /// made in was last synced: each is lost, with everything in it and
    /// under it, if that was settled already or the fault settings say so
    /// now, and durable if not.
    fn lose_dirs(&mut self) {
        let (n, d) = self.faults.crash_lose_dir;
        let unsynced: Vec<String> = self
            .dirs
            .iter()
            .filter(|(_, dir)| dir.unsynced)
            .map(|(path, _)| path.clone())
            .collect();
        for path in unsynced {
            // One that went with the directory above it is not looked at
            // again.
            let Some(doomed) = self.dirs.get(&path).map(|dir| dir.doomed) else {
                continue;
            };
            if doomed || (n > 0 && self.rng.chance(n, d)) {
                for gone in self.under(&path) {
                    self.dirs.remove(&gone);
                    self.stats.lost_dirs += 1;
                }
            } else if let Some(dir) = self.dirs.get_mut(&path) {
                dir.unsynced = false;
            }
        }
        for dir in self.dirs.values_mut() {
            dir.fresh = 0;
        }
    }

    /// See [`SimDisk::wipe`]. A file left without a name goes at the next
    /// crash of the machine, as one removed and synced does.
    fn wipe(&mut self, path: &str) {
        if !self.dirs.contains_key(path) {
            return;
        }
        for gone in self.under(path).into_iter().skip(1) {
            self.dirs.remove(&gone);
        }
        let dir = self.dirs.get_mut(path).expect("looked up above");
        dir.current.clear();
        dir.durable.clear();
        dir.ops.clear();
        dir.unsynced = false;
        dir.doomed = false;
        dir.fresh = 0;
        self.count_links();
    }

    /// The process dies and the machine stays up: every handle is dead,
    /// and what was written is in the cache as it was, durable or not. A
    /// write-and-sync whose time had come did finish; the sync of one
    /// whose time had not is abandoned, as when its handle goes.
    fn process_died(&mut self) {
        self.stats.process_crashes += 1;
        let now = self.clock.now();
        let mut ids: Vec<u64> = self.files.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            if self.files[&id].ops.iter().any(|op| op.multi) {
                self.advance_file_ops(id, now);
            } else {
                let due = self.files[&id]
                    .ops
                    .front()
                    .is_some_and(|op| op.shared.is_none() && now >= op.ready_at);
                if due {
                    self.settle(id, true);
                }
            }
            if let Some(f) = self.files.get_mut(&id) {
                f.ops.clear();
                f.cursors.clear();
            }
        }
        // No write-and-sync waits for a flush any more. What the drive was
        // handed stays with it, for a later flush or sync.
        self.flush.running = None;
        self.flush.next.clear();
        self.flush.gathering = None;
        self.flush.last = 0;
        self.epoch += 1;
    }

    /// Settles the changes to the directory at `path` since its last sync:
    /// each is kept, and made durable, or forgotten. Returns how many dirty
    /// name operations were discarded.
    fn settle_names(&mut self, path: &str) -> u64 {
        let Some(dir) = self.dirs.get_mut(path) else {
            return 0;
        };
        let ops = std::mem::take(&mut dir.ops);
        // Each change survives on its own, with odds from none to all that
        // differ from one time to the next. Once a change to a name is
        // forgotten, so is every later change to that name, and so every
        // change that survives finds its names as they were when it was
        // made.
        let odds = if ops.is_empty() { 0 } else { self.rng.below(5) };
        let mut forgotten: std::collections::HashSet<String> = Default::default();
        let mut kept = Vec::new();
        let mut discarded = 0u64;
        for op in ops {
            if op.names().all(|n| !forgotten.contains(n)) && self.rng.chance(odds, 4) {
                kept.push(op);
            } else {
                forgotten.extend(op.names().map(str::to_string));
                discarded += 1;
            }
        }
        let dir = self.dirs.get_mut(path).expect("looked up above");
        for op in kept {
            op.apply(&mut dir.durable);
        }
        discarded
    }

    /// Finishes the single-slot (`K = 1`) asynchronous operation of `id` if its
    /// time has come.
    fn settle(&mut self, id: u64, force: bool) -> Option<(IoBuf, io::Result<()>)> {
        let now = self.clock.now();
        let ready = match self.files.get(&id)?.ops.front() {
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
        let op = self.files.get_mut(&id)?.ops.pop_front()?;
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
        if !self.preparing.is_empty() {
            self.stats.crashes_during_prepare += 1;
            let unique: std::collections::BTreeSet<String> =
                self.preparing.values().cloned().collect();
            for path in unique {
                if let Some(dir) = self.dirs.get_mut(&path) {
                    dir.stats.crashes_during_prepare += 1;
                }
            }
            self.preparing.clear();
        }
        let (pn, pd) = self.faults.crash_keep_cache;
        if pn > 0 && self.rng.chance(pn, pd) {
            self.process_died();
            return;
        }
        let now = self.clock.now();
        let mut ids: Vec<u64> = self.files.keys().copied().collect();
        ids.sort_unstable();
        for id in &ids {
            // Operations whose time had come really did finish, whether or
            // not anyone had looked.
            if self.files[id].ops.iter().any(|op| op.multi) {
                self.advance_file_ops(*id, now);
            } else {
                let due = self.files[id]
                    .ops
                    .front()
                    .is_some_and(|op| op.shared.is_none() && now >= op.ready_at);
                if due {
                    self.settle(*id, true);
                }
            }
            let Some(f) = self.files.get_mut(id) else {
                continue;
            };
            f.ops.clear();
            f.cursors.clear();
            f.pending_meta.clear();
            let dir = f.dir.clone();
            let handed = std::mem::take(&mut f.handed);
            let pending = std::mem::take(&mut f.pending);
            let mut durable = std::mem::take(&mut f.durable);
            let held = f.inherited.take();
            let mut unreadable = std::mem::take(&mut f.unreadable_durable);
            let mut damaged = std::mem::take(&mut f.damaged_ranges);
            for p in handed.iter().map(|(_, p)| p).chain(&pending) {
                self.gamble(
                    &dir,
                    &mut durable,
                    held.as_deref(),
                    &mut unreadable,
                    &mut damaged,
                    p,
                );
            }
            let (ln, ld) = self.latent_read_fail;
            let latent_hit =
                ln > 0 && self.undisturbed == 0 && !durable.is_empty() && self.rng.chance(ln, ld);
            if let Some(f) = self.files.get_mut(id) {
                f.current = durable.clone();
                f.durable = durable;
                f.inherited = held;
                f.unreadable_durable = unreadable;
                f.unreadable_current = f.unreadable_durable.clone();
                if latent_hit {
                    let dur_len = f.durable.len() as u64;
                    Self::inject_latent_sector(&mut self.rng, f, 0, dur_len);
                }
                f.current_damaged_ranges = damaged.clone();
                f.damaged_ranges = damaged;
            }
        }
        let names: Vec<String> = self.dirs.keys().cloned().collect();
        for name in names {
            self.settle_names(&name);
            let dir = self.dirs.get_mut(&name).expect("listed");
            dir.current = dir.durable.clone();
        }
        self.lose_dirs();
        let live: std::collections::HashSet<u64> = self
            .dirs
            .values()
            .flat_map(|d| d.durable.values().copied())
            .collect();
        self.files.retain(|id, _| live.contains(id));
        self.count_links();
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
                next_op: 1,
                next_prepare_id: 1,
                async_prepare: false,
                preparing: BTreeMap::new(),
                shared_error_cursor: false,
                swallow_failed_dir_sync: false,
                scripted_times: VecDeque::new(),
                dirs: BTreeMap::new(),
                fail_syncs: 0,
                fail_writes: 0,
                stats: SimStats::default(),
                spare: Vec::with_capacity(SPARE_BUFFERS),
                sync_scratch: Vec::new(),
                direct_align: 1,
                write_unit: crate::MIN_WRITE_UNIT,
                flush: SharedFlush::default(),
                used: 0,
                capacity: None,
                undisturbed: 0,
                rewrites: None,
                aims: direct::Aims::default(),
                latent_read_fail: (0, 1),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Disk> {
        self.disk.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The directory at `path`, created if it does not exist. One created
    /// here is durable from the start, as a directory that was there before
    /// the program ran. One made with [`Dir::subdir`] is durable once the
    /// directory it was made in is synced ([`Faults::crash_lose_dir`]).
    pub fn dir(&self, path: &str) -> Arc<dyn Dir> {
        self.lock().dirs.entry(path.to_string()).or_default();
        Arc::new(SimDir {
            disk: self.clone(),
            path: path.to_string(),
            writes_in_flight: 1,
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

    /// Makes every file report `unit` as its write unit
    /// ([`File::write_unit`]), or its direct alignment where that is more.
    /// 4 KiB by default: what a file written through the page cache on a
    /// disk of 4 KiB blocks reports. A power of two; 1 says that a write
    /// rewrites nothing around it, which a test uses to write as writers did
    /// before they kept to the unit. The unit is what files report, not what
    /// the disk does: its torn writes still tear sectors of 512 bytes, or
    /// blocks of 4 KiB with [`Faults::crash_tear_block`], whatever the unit.
    pub fn set_write_unit(&self, unit: usize) {
        assert!(unit.is_power_of_two(), "unit {unit} is not a power of two");
        self.lock().write_unit = unit;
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
            d.files.values().all(|f| f.ops.is_empty()),
            "full flushes are shared or not before anything is written"
        );
        d.flush.on = on;
    }

    /// Test switch: when `on`, every in-flight slot of a `SimFile` shares a
    /// single writeback error cursor (modeling multiple `fdatasync`s sharing
    /// one kernel open file description) instead of one cursor per slot.
    ///
    /// Off by default. Turning it on exposes how a later failing sync can
    /// consume a writeback error covering an earlier write, allowing the
    /// earlier sync to report success for lost bytes.
    pub fn set_shared_error_cursor(&self, on: bool) {
        self.lock().shared_error_cursor = on;
    }

    /// Test switch: when `swallow` is `true`, a fault-injected failing
    /// directory sync returns `Ok(())` without flushing unpersisted directory
    /// entries to the durable crash image.
    ///
    /// Off (`false`) by default.
    #[doc(hidden)]
    pub fn set_swallow_failed_dir_sync(&self, swallow: bool) {
        self.lock().swallow_failed_dir_sync = swallow;
    }

    /// Queues deterministic `(write_delay, sync_delay)` delays (relative to
    /// the clock at begin) for the next `K > 1` asynchronous write-and-sync,
    /// bypassing latency draws from the disk RNG.
    pub fn push_next_op_times(&self, write_delay: Nanos, sync_delay: Nanos) {
        self.lock()
            .scripted_times
            .push_back((write_delay, sync_delay));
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

    /// Makes the next `n` syncs of the directory at `path` fail, whatever
    /// the fault settings say ([`Faults::dir_sync_fail`]).
    pub fn fail_next_dir_syncs_in(&self, path: &str, n: u32) {
        self.aim(path, Call::DirSync, n);
    }

    /// Makes the next `n` creations of a file in the directory at `path`
    /// that would succeed fail, whatever the fault settings say
    /// ([`Faults::create_fail`]). A file being prepared
    /// ([`Dir::begin_prepare`]) is created too.
    pub fn fail_next_creates_in(&self, path: &str, n: u32) {
        self.aim(path, Call::Create, n);
    }

    /// Makes the next `n` renames in the directory at `path` that would
    /// succeed fail, whatever the fault settings say
    /// ([`Faults::rename_fail`]).
    pub fn fail_next_renames_in(&self, path: &str, n: u32) {
        self.aim(path, Call::Rename, n);
    }

    /// Makes the next `n` removals in the directory at `path` that would
    /// succeed fail, whatever the fault settings say
    /// ([`Faults::remove_fail`]).
    pub fn fail_next_removes_in(&self, path: &str, n: u32) {
        self.aim(path, Call::Remove, n);
    }

    /// Makes the next `n` resizes of files in the directory at `path` fail,
    /// whatever the fault settings say ([`Faults::set_len_fail`]). A file
    /// being prepared is resized too.
    pub fn fail_next_set_lens_in(&self, path: &str, n: u32) {
        self.aim(path, Call::SetLen, n);
    }

    /// Makes the next `n` asynchronous write-and-syncs of files in the
    /// directory at `path` hang ([`Faults::hang`]). Zero disarms it.
    pub fn hang_next_write_syncs_in(&self, path: &str, n: u32) {
        self.lock()
            .dirs
            .entry(path.to_string())
            .or_default()
            .hang_ops = n;
    }

    /// How many write-and-syncs hang at this moment: begun, never to
    /// complete, and not yet ended by a crash or given up with their
    /// handle.
    pub fn hung(&self) -> usize {
        let d = self.lock();
        if d.stats.hung_write_syncs == 0 {
            return 0;
        }
        d.files
            .values()
            .flat_map(|f| f.ops.iter())
            .filter(|op| op.ready_at == NEVER)
            .count()
    }

    /// Makes the next `n` reads of files in the directory at `path` fail.
    /// Zero disarms it.
    pub fn fail_next_reads_in(&self, path: &str, n: u32) {
        self.lock()
            .dirs
            .entry(path.to_string())
            .or_default()
            .fail_reads = n;
    }

    /// Lets `skip` writes starting at `offset` to the file named `name` in
    /// `dir` succeed, then fails the next one partway, leaving a random prefix
    /// as [`Faults::write_fail`] does. Replaces any existing hook for the same
    /// file and offset.
    pub fn fail_write_of(&self, dir: &str, name: &str, offset: u64, skip: u32) {
        let mut d = self.lock();
        let hooks = &mut d.dirs.entry(dir.to_string()).or_default().fail_writes_of;
        hooks.retain(|h| !(h.name == name && h.offset == offset));
        hooks.push(WriteHook {
            name: name.to_string(),
            offset,
            skip,
        });
    }

    /// The most byte ranges accepted by one multi-range read call.
    pub const MAX_READ_RANGES: usize = crate::fs::MAX_READ_RANGES;

    /// Lets `skip` reads of the file named `name` in `dir` succeed, then fails
    /// the next one. Replaces any existing hook for the same file.
    pub fn fail_read_of(&self, dir: &str, name: &str, skip: u32) {
        let mut d = self.lock();
        let hooks = &mut d.dirs.entry(dir.to_string()).or_default().fail_reads_of;
        hooks.retain(|h| h.name != name);
        hooks.push(ReadHook {
            name: name.to_string(),
            skip,
        });
    }

    /// Lets `skip` reads starting at `offset` of the file named `name` in `dir`
    /// succeed, then fails the next one. Replaces any existing hook for the
    /// same file and offset. Works independently per range in multi-range reads.
    pub fn fail_read_range_of(&self, dir: &str, name: &str, offset: u64, skip: u32) {
        let mut d = self.lock();
        let hooks = &mut d
            .dirs
            .entry(dir.to_string())
            .or_default()
            .fail_read_ranges_of;
        hooks.retain(|h| !(h.name == name && h.offset == offset));
        hooks.push(ReadRangeHook {
            name: name.to_string(),
            offset,
            skip,
        });
    }

    fn aim(&self, path: &str, call: Call, n: u32) {
        self.lock()
            .dirs
            .entry(path.to_string())
            .or_default()
            .fail_calls[call as usize] = n;
    }

    /// Gives the disk room for `bytes` more than its files hold now, or,
    /// with `None`, room without end, as a new disk has. A disk found full
    /// by [`Faults::full`] stays so until this makes room or files go.
    pub fn set_room(&self, bytes: Option<u64>) {
        let mut d = self.lock();
        let used = d.used;
        d.capacity = bytes.map(|bytes| used + bytes);
    }

    /// How many more bytes the disk has room for, if not without end.
    pub fn room(&self) -> Option<u64> {
        let d = self.lock();
        d.capacity.map(|capacity| capacity.saturating_sub(d.used))
    }

    /// The bytes the disk's files hold, as reads see them. A file with no
    /// name left holds none.
    pub fn used(&self) -> u64 {
        self.lock().used
    }

    /// Runs `look` with the disk's newer faults held off for the calls it
    /// makes: a directory sync, a creation, a rename, a removal, a resize
    /// and a read do not fail, by chance or by a failure aimed at them,
    /// which is kept for later, and a disk with room is not found full. No
    /// bit flips under a read, and a write that a sync reports durable is
    /// on the medium where it belongs. No call stalls, and no
    /// write-and-sync begun here hangs. No random choice is made for any
    /// of them. The failures of writes and file syncs strike as ever.
    ///
    /// A simulator looks at the disk this way, and changes it by hand this
    /// way, so that what it does is done, and the choices of the seed are
    /// left to the code under test (DX16007).
    pub fn undisturbed<T>(&self, look: impl FnOnce() -> T) -> T {
        struct Held<'a>(&'a SimDisk);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                self.0.lock().undisturbed -= 1;
            }
        }
        self.lock().undisturbed += 1;
        let _held = Held(self);
        look()
    }

    /// Simulates a crash and restart of the machine: unsynced writes are
    /// kept, lost or torn, unsynced directory changes are partly forgotten,
    /// and every open handle dies. With [`Faults::crash_keep_cache`], the
    /// crash is by that chance one of the process alone, as
    /// [`SimDisk::crash_process`] makes one.
    pub fn crash(&self) {
        self.lock().crash();
    }

    /// Simulates a crash of the process alone: the machine stays up and its
    /// cache with it. Every open handle dies. Every write and every change
    /// to a directory made so far is still there to be read, and is no
    /// more durable than it was: a crash of the machine later can still
    /// take what was never synced. A write-and-sync on its way has reached
    /// the cache; its sync is done if its time had come and abandoned if
    /// not.
    pub fn crash_process(&self) {
        let mut d = self.lock();
        d.catch_up();
        d.stats.crashes += 1;
        d.process_died();
    }

    /// Takes every name in the directory at `path`, and every directory
    /// under it, for good, as on a disk that was replaced: the names go
    /// from what is durable as from what is current, with every change not
    /// yet synced, so no crash brings one back. The directory at `path`
    /// stays, empty and durable. Nothing is asked of the disk, so no fault
    /// strikes and no random choice is made. Nothing happens if there is
    /// no directory at `path`.
    pub fn wipe(&self, path: &str) {
        self.lock().wipe(path);
    }

    /// Whether there is a directory at `path`. A crash can take one that
    /// was made in a directory not synced since
    /// ([`Faults::crash_lose_dir`]).
    pub fn is_dir(&self, path: &str) -> bool {
        self.lock().dirs.contains_key(path)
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

    /// Marks `range` of file `name` in `dir` as persistently unreadable until
    /// overwritten durably (or truncated/removed). Returns `false` if the file
    /// does not exist, `range` is empty, or `range.start` is past the end.
    pub fn fail_reads_persistently(&self, dir: &str, name: &str, range: Range<u64>) -> bool {
        if range.start >= range.end {
            return false;
        }
        let mut d = self.lock();
        let Some(id) = d.dirs.get(dir).and_then(|x| x.current.get(name)).copied() else {
            return false;
        };
        let Some(f) = d.files.get_mut(&id) else {
            return false;
        };
        let cur_len = f.current.len() as u64;
        let dur_len = f.durable.len() as u64;
        if range.start >= cur_len.max(dur_len) {
            return false;
        }
        add_range(
            &mut f.unreadable_current,
            range.start..range.end.min(cur_len),
        );
        add_range(
            &mut f.unreadable_durable,
            range.start..range.end.min(dur_len),
        );
        true
    }

    /// Returns the sorted, merged byte ranges of file `name` in `dir` that are
    /// currently persistently unreadable.
    pub fn unreadable_ranges(&self, dir: &str, name: &str) -> Vec<Range<u64>> {
        let d = self.lock();
        let Some(id) = d.dirs.get(dir).and_then(|x| x.current.get(name)).copied() else {
            return Vec::new();
        };
        d.files
            .get(&id)
            .map(|f| f.unreadable_current.clone())
            .unwrap_or_default()
    }

    /// Configures the probability `(times, out_of)` of injecting a persistent
    /// unreadable sector on durable reads and machine crashes. While `rate.0 == 0`,
    /// no random choices are drawn. Existing unreadable ranges are unaffected by
    /// changes to this rate or to [`Faults`].
    pub fn set_latent_read_fail(&self, rate: (u64, u64)) {
        self.lock().latent_read_fail = rate;
    }

    /// Returns the sorted, merged byte ranges of file `name` in `dir` where the
    /// disk injected corruption into durable bytes.
    pub fn damaged_ranges(&self, dir: &str, name: &str) -> Vec<Range<u64>> {
        let d = self.lock();
        let Some(id) = d.dirs.get(dir).and_then(|x| x.current.get(name)).copied() else {
            return Vec::new();
        };
        d.files
            .get(&id)
            .map(|f| f.damaged_ranges.clone())
            .unwrap_or_default()
    }

    /// Returns whether any live file in `dir` has disk-injected damaged bytes
    /// (durable or cached), or whether `stats_in(dir).lost_dirs > 0`.
    pub fn has_file_damage_in(&self, dir: &str) -> bool {
        let d = self.lock();
        let Some(dir_state) = d.dirs.get(dir) else {
            return false;
        };
        if dir_state.stats.lost_dirs > 0 {
            return true;
        }
        dir_state.current.values().any(|id| {
            d.files.get(id).is_some_and(|f| {
                !f.damaged_ranges.is_empty() || !f.current_damaged_ranges.is_empty()
            })
        })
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

    /// The names currently visible in a directory before any future crash or
    /// directory sync.
    #[doc(hidden)]
    pub fn current_names(&self, dir: &str) -> Vec<String> {
        self.lock()
            .dirs
            .get(dir)
            .map(|d| d.current.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Enables or disables multi-step asynchronous [`Dir::begin_prepare`]
    /// execution over simulated time (`SimPrepare`). Off by default so raw
    /// `SimDisk` unit tests draw no extra RNG choices (`DX16001`); enabled by
    /// simulator worlds and multi-step preparation tests.
    #[doc(hidden)]
    pub fn set_async_prepare(&self, on: bool) {
        self.lock().async_prepare = on;
    }

    /// Starts keeping where writes go over durable data, for a test that
    /// must tell one such write from another: from now on, every write
    /// that leaves out or changes a byte that is not zero in a sector
    /// already durable is kept with its place, once it is made; a write
    /// that fails is not kept. A plain write is kept as well as a
    /// write-and-sync. Nothing else changes: the disk makes no
    /// random choice for it, and [`SimStats::rewritten_sectors`] counts
    /// what it counted.
    pub fn record_rewrites(&self) {
        let mut d = self.lock();
        if d.rewrites.is_none() {
            d.rewrites = Some(Vec::new());
        }
    }

    /// Takes the writes over durable data kept since
    /// [`SimDisk::record_rewrites`] or since this was last called, oldest
    /// first: for each, the directory, the name of the file as it is now,
    /// and the bytes from the start of the first sector at risk to the end
    /// of the last.
    pub fn take_rewrites(&self) -> Vec<(String, String, Range<u64>)> {
        self.lock()
            .rewrites
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }
}

struct SimDir {
    disk: SimDisk,
    path: String,
    writes_in_flight: usize,
}

impl SimDir {
    /// The sync of the directory, its faults and its effect, under the
    /// disk's lock `d`.
    fn synced(&self, d: &mut Disk) -> io::Result<()> {
        d.dir_at(&self.path)?.stats.dir_syncs += 1;
        d.stats.dir_syncs += 1;
        if d.call_fails(&self.path, Call::DirSync) {
            // The changes it covered are in doubt from now on, and no later
            // sync brings back one that is forgotten here.
            let discarded = d.settle_names(&self.path);
            if discarded > 0
                && let Some(dir) = d.dirs.get_mut(&self.path)
            {
                dir.stats.lost_dirs += discarded;
            }
            d.settle_fresh(&self.path, false);
            if d.swallow_failed_dir_sync {
                return Ok(());
            }
            return Err(injected(Call::DirSync.name()));
        }
        d.settle_fresh(&self.path, true);
        let dir = d.dir_at(&self.path)?;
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

    /// A new handle on file `id`. The caller holds the disk's lock, and
    /// passes it in.
    fn handle(&self, d: &mut Disk, id: u64) -> Box<dyn File> {
        d.next_handle += 1;
        Box::new(SimFile {
            disk: self.disk.clone(),
            id,
            epoch: d.epoch,
            handle: d.next_handle,
            writes_in_flight: self.writes_in_flight,
        })
    }

    fn create_inner(&self, d: &mut Disk, name: &str) -> io::Result<u64> {
        d.stall();
        let id = d.next_file;
        let dir = d.dir_at(&self.path)?;
        if dir.current.contains_key(name) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if d.call_fails(&self.path, Call::Create) {
            return Err(injected(Call::Create.name()));
        }
        let dir = d.dir_at(&self.path)?;
        dir.current.insert(name.to_string(), id);
        dir.ops.push(DirOp::Create(name.to_string(), id));
        d.next_file += 1;
        d.files.insert(
            id,
            FileState {
                dir: Arc::from(self.path.as_str()),
                links: 1,
                ..FileState::default()
            },
        );
        Ok(id)
    }

    fn remove_inner(&self, d: &mut Disk, name: &str) -> io::Result<()> {
        d.stall();
        let dir = d.dir_at(&self.path)?;
        if !dir.current.contains_key(name) {
            return Err(io::ErrorKind::NotFound.into());
        }
        if d.call_fails(&self.path, Call::Remove) {
            return Err(injected(Call::Remove.name()));
        }
        let dir = d.dir_at(&self.path)?;
        let gone = dir.current.remove(name);
        dir.ops.push(DirOp::Remove(name.to_string()));
        if let Some(id) = gone {
            d.unlinked(id);
        }
        Ok(())
    }
}

/// Computes the zero-fill chunk size for a simulated segment preparation:
/// `(len / 4)` clamped to `[write_unit, 1 MiB]` and rounded down to a multiple
/// of `write_unit` so small segments span multiple zero-fill writes.
fn prepare_chunk(len: u64, write_unit: usize) -> u64 {
    let unit = write_unit.max(1) as u64;
    let raw = (len / 4).min(1 << 20);
    ((raw.max(unit) / unit) * unit).max(1)
}

/// Delay until the next preparation step completes. Returns `0` without
/// drawing from `rng` when configured latency is `(0, 0)`.
fn prepare_delay(d: &mut Disk) -> Nanos {
    let (lo, hi) = d.faults.latency;
    let (lo, hi) = (lo.min(hi), hi.max(lo));
    if hi == 0 {
        0
    } else {
        let step_lo = (lo / 4).max(1);
        let step_hi = (hi / 4).max(step_lo);
        d.rng.range(step_lo, step_hi)
    }
}

enum PrepareStep {
    Create,
    Zero { offset: u64 },
    SetLen,
    SyncFile,
    SyncDir,
}

/// Multi-step simulated [`Dir::begin_prepare`] handle that progresses through
/// create, chunked zero-fill writes, `set_len`, file sync, and directory sync
/// over simulated time, leaving each step open to faults and crashes.
struct SimPrepare {
    dir: SimDir,
    name: String,
    len: u64,
    chunk: u64,
    prepare_id: u64,
    epoch: u64,
    ready_at: Nanos,
    step: PrepareStep,
    file_id: Option<u64>,
    done: bool,
}

impl SimPrepare {
    fn fail(&mut self, d: &mut Disk, err: io::Error) -> Option<io::Result<()>> {
        d.preparing.remove(&self.prepare_id);
        if self.file_id.is_some() {
            let _ = self.dir.remove_inner(d, &self.name);
        }
        self.done = true;
        Some(Err(err))
    }
}

impl Pending for SimPrepare {
    fn poll(&mut self) -> Option<io::Result<()>> {
        if self.done {
            return None;
        }
        let disk = self.dir.disk.clone();
        let mut d = disk.lock();
        if d.epoch != self.epoch {
            d.preparing.remove(&self.prepare_id);
            self.done = true;
            return Some(Err(io::Error::other(
                "disk crashed during segment preparation",
            )));
        }
        while d.clock.now() >= self.ready_at {
            match self.step {
                PrepareStep::Create => match self.dir.create_inner(&mut d, &self.name) {
                    Ok(id) => {
                        self.file_id = Some(id);
                        self.step = if self.len > 0 {
                            PrepareStep::Zero { offset: 0 }
                        } else {
                            PrepareStep::SetLen
                        };
                    }
                    Err(e) => return self.fail(&mut d, e),
                },
                PrepareStep::Zero { offset } => {
                    let id = self.file_id.expect("file created before zero-fill");
                    let write_len = (self.len - offset).min(self.chunk) as usize;
                    if write_len == 0 {
                        self.step = PrepareStep::SetLen;
                    } else {
                        d.stall();
                        let zeros = vec![0u8; write_len];
                        if let Err(e) = d.write(id, offset, &zeros) {
                            return self.fail(&mut d, e.into_io());
                        }
                        let next = offset + write_len as u64;
                        self.step = if next >= self.len {
                            PrepareStep::SetLen
                        } else {
                            PrepareStep::Zero { offset: next }
                        };
                    }
                }
                PrepareStep::SetLen => {
                    let id = self.file_id.expect("file created before set_len");
                    d.stall();
                    let path = d.files[&id].dir.clone();
                    if d.call_fails(&path, Call::SetLen) {
                        return self.fail(&mut d, injected(Call::SetLen.name()));
                    }
                    let (was, named) = d.extent(id);
                    let grow = (self.len as usize).saturating_sub(was) as u64;
                    if named && d.room(grow) < grow {
                        d.found_full(id);
                        return self.fail(&mut d, full());
                    }
                    let now = d.clock.now();
                    let f = d.files.get_mut(&id).expect("file exists");
                    f.current.resize(self.len as usize, 0);
                    clip_ranges(&mut f.unreadable_current, self.len);
                    clip_ranges(&mut f.current_damaged_ranges, self.len);
                    f.pending.push(Pend::SetLen(self.len));
                    f.pending_meta.push((now, 0));
                    d.resized(id, was);
                    self.step = PrepareStep::SyncFile;
                }
                PrepareStep::SyncFile => {
                    let id = self.file_id.expect("file created before file sync");
                    d.stall();
                    if d.roll_sync_failure(id) {
                        d.sync_failed(id);
                        return self.fail(&mut d, injected("sync"));
                    }
                    d.sync_ok(id);
                    self.step = PrepareStep::SyncDir;
                }
                PrepareStep::SyncDir => {
                    d.stall();
                    if let Err(e) = self.dir.synced(&mut d) {
                        return self.fail(&mut d, e);
                    }
                    d.preparing.remove(&self.prepare_id);
                    self.done = true;
                    return Some(Ok(()));
                }
            }
            self.ready_at = d.clock.now() + prepare_delay(&mut d);
        }
        None
    }

    fn wait(&mut self, timeout: std::time::Duration) {
        let d = self.dir.disk.lock();
        if self.done || d.epoch != self.epoch {
            return;
        }
        let now = d.clock.now();
        if self.ready_at <= now {
            d.clock.advance(1);
            return;
        }
        let cap = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX).max(1);
        d.clock.advance((self.ready_at - now).min(cap));
    }
}

impl Drop for SimPrepare {
    fn drop(&mut self) {
        if !self.done {
            let disk = self.dir.disk.clone();
            let mut d = disk.lock();
            d.preparing.remove(&self.prepare_id);
        }
    }
}

/// A sync of a directory begun with [`Dir::begin_sync`], done by the first
/// poll once the clock has come to `due`.
struct SimDirSync {
    dir: SimDir,
    due: Nanos,
    /// The disk's epoch when the sync began: a crash since kills it.
    epoch: u64,
    /// Whether the outcome has been given.
    told: bool,
}

impl Pending for SimDirSync {
    fn poll(&mut self) -> Option<io::Result<()>> {
        if self.told {
            return None;
        }
        let disk = self.dir.disk.clone();
        let mut d = disk.lock();
        let outcome = if d.epoch != self.epoch {
            Err(dead())
        } else if d.clock.now() < self.due {
            return None;
        } else {
            self.dir.synced(&mut d)
        };
        self.told = true;
        Some(outcome)
    }
}

impl Dir for SimDir {
    fn list(&self) -> io::Result<Vec<String>> {
        let mut d = self.disk.lock();
        Ok(d.dir_at(&self.path)?.current.keys().cloned().collect())
    }

    fn write_unit(&self) -> usize {
        self.disk.lock().write_unit()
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
        let id = self.create_inner(&mut d, name)?;
        Ok(self.handle(&mut d, id))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        check_name(name)?;
        let mut d = self.disk.lock();
        self.remove_inner(&mut d, name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        check_name(from)?;
        check_name(to)?;
        let mut d = self.disk.lock();
        d.stall();
        let dir = d.dir_at(&self.path)?;
        if !dir.current.contains_key(from) {
            return Err(io::ErrorKind::NotFound.into());
        }
        if d.call_fails(&self.path, Call::Rename) {
            return Err(injected(Call::Rename.name()));
        }
        let dir = d.dir_at(&self.path)?;
        let Some(id) = dir.current.remove(from) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let replaced = dir.current.insert(to.to_string(), id);
        dir.ops
            .push(DirOp::Rename(from.to_string(), to.to_string()));
        // The file that had the name before has one name fewer.
        if let Some(old) = replaced.filter(|old| *old != id) {
            d.unlinked(old);
        }
        if to.ends_with(".seg") {
            d.renamed_in(&self.path, id);
        }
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
        if let Some(f) = d.files.get_mut(&id) {
            f.links += 1;
        }
        Ok(())
    }

    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> io::Result<()> {
        check_name(subdir)?;
        check_name(from)?;
        check_name(to)?;
        let sub_path = format!("{}/{}", self.path, subdir);
        let mut d = self.disk.lock();
        let _ = d.dir_at(&self.path)?;
        if !d
            .dirs
            .get(&sub_path)
            .is_some_and(|sub| sub.current.contains_key(from))
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        d.stall();
        if d.call_fails(&self.path, Call::Rename) {
            return Err(injected(Call::Rename.name()));
        }
        let Some(id) = d.dirs.get_mut(&sub_path).and_then(|sub| {
            let id = sub.current.remove(from)?;
            sub.ops.push(DirOp::Remove(from.to_string()));
            Some(id)
        }) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let dir = d.dir_at(&self.path)?;
        let replaced = dir.current.insert(to.to_string(), id);
        dir.ops.push(DirOp::Create(to.to_string(), id));
        if let Some(f) = d.files.get_mut(&id) {
            f.dir = Arc::from(self.path.as_str());
        }
        if let Some(old) = replaced.filter(|old| *old != id) {
            d.unlinked(old);
        }
        if to.ends_with(".seg") {
            d.renamed_in(&self.path, id);
        }
        Ok(())
    }

    fn free_bytes(&self) -> Option<u64> {
        self.disk.room()
    }

    fn sync(&self) -> io::Result<()> {
        let mut d = self.disk.lock();
        d.stall();
        self.synced(&mut d)
    }

    /// Syncs the directory away from the caller, as a write-and-sync of one
    /// of its files is made: the sync is done, with its faults and its
    /// effect, by the first poll once the clock has come to its time, drawn
    /// from [`Faults::latency`] as a write-and-sync's is. Until then a
    /// crash finds it not done, and the names it would have made durable
    /// are in doubt, as every name not yet synced is. Polled after a crash,
    /// it fails, as a handle does.
    fn begin_sync(&self) -> Box<dyn Pending> {
        let mut d = self.disk.lock();
        let (lo, hi) = d.faults.latency;
        let due = d.clock.now() + d.rng.range(lo.min(hi), hi.max(lo));
        let epoch = d.epoch;
        drop(d);
        Box::new(SimDirSync {
            dir: SimDir {
                disk: self.disk.clone(),
                path: self.path.clone(),
                writes_in_flight: self.writes_in_flight,
            },
            due,
            epoch,
            told: false,
        })
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        check_name(name)?;
        let path = format!("{}/{}", self.path, name);
        let mut d = self.disk.lock();
        d.dir_at(&self.path)?;
        if !d.dirs.contains_key(&path) {
            // Made now, and a change to this directory: durable once this
            // one is synced.
            d.dirs.insert(
                path.clone(),
                DirState {
                    unsynced: true,
                    ..DirState::default()
                },
            );
            d.dir_at(&self.path)?.fresh += 1;
        }
        Ok(Arc::new(SimDir {
            disk: self.disk.clone(),
            path,
            writes_in_flight: self.writes_in_flight,
        }))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        check_name(name)?;
        let path = format!("{}/{}", self.path, name);
        let d = self.disk.lock();
        if !d.dirs.contains_key(&self.path) || !d.dirs.contains_key(&path) {
            return Ok(None);
        }
        Ok(Some(Arc::new(SimDir {
            disk: self.disk.clone(),
            path,
            writes_in_flight: self.writes_in_flight,
        })))
    }

    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        check_name(name)?;
        let path = format!("{}/{}", self.path, name);
        let mut d = self.disk.lock();
        d.dir_at(&self.path)?;
        let Some(child) = d.dirs.get(&path) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        if d.under(&path).len() != 1 || !child.current.is_empty() {
            return Err(io::Error::from(io::ErrorKind::DirectoryNotEmpty));
        }
        let was_fresh = child.unsynced && !child.doomed;
        d.dirs.remove(&path);
        if was_fresh {
            let parent = d.dir_at(&self.path)?;
            parent.fresh = parent.fresh.saturating_sub(1);
        }
        Ok(())
    }

    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        let mut d = self.disk.lock();
        d.dir_at(&self.path)?;
        let prefix = format!("{}/", self.path);
        let mut names: Vec<String> = d
            .dirs
            .range::<str, _>((Bound::Excluded(prefix.as_str()), Bound::Unbounded))
            .take_while(|(p, _)| p.starts_with(&prefix))
            .filter_map(|(p, _)| {
                let rest = &p[prefix.len()..];
                (!rest.is_empty() && !rest.contains('/')).then(|| rest.to_string())
            })
            .collect();
        names.sort();
        Ok(names)
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        if let Err(err) = check_name(name) {
            return Box::new(Ready(Some(Err(err))));
        }
        let mut d = self.disk.lock();
        if !d.async_prepare {
            drop(d);
            let result = (|| {
                let mut file = self.create(name)?;
                let made = (|| {
                    file.set_len(len)?;
                    file.sync()?;
                    self.sync()
                })();
                if made.is_err() {
                    let _ = self.remove(name);
                }
                made
            })();
            return Box::new(Ready(Some(result)));
        }
        let prepare_id = d.next_prepare_id;
        d.next_prepare_id += 1;
        d.preparing.insert(prepare_id, self.path.clone());
        let epoch = d.epoch;
        let chunk = prepare_chunk(len, d.write_unit());
        let ready_at = d.clock.now() + prepare_delay(&mut d);
        drop(d);
        Box::new(SimPrepare {
            dir: SimDir {
                disk: self.disk.clone(),
                path: self.path.clone(),
                writes_in_flight: self.writes_in_flight,
            },
            name: name.to_string(),
            len,
            chunk,
            prepare_id,
            epoch,
            ready_at,
            step: PrepareStep::Create,
            file_id: None,
            done: false,
        })
    }

    fn shares_full_flushes(&self) -> bool {
        self.disk.lock().flush.on
    }

    fn writes_in_flight(&self, k: usize) -> io::Result<Arc<dyn Dir>> {
        if !(1..=MAX_WRITES_IN_FLIGHT).contains(&k) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "writes_in_flight is {k}; a file carries 1 to {MAX_WRITES_IN_FLIGHT} writes in flight"
                ),
            ));
        }
        if k > 1 && self.disk.lock().flush.on {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a disk that shares full flushes carries one write in flight per file",
            ));
        }
        Ok(Arc::new(SimDir {
            disk: self.disk.clone(),
            path: self.path.clone(),
            writes_in_flight: k,
        }))
    }

    /// Nothing to lock: the simulated disk is memory of this process,
    /// which no other process opens, and it stands for a disk, not for
    /// the locks of one.
    fn lock(&self, _name: &str) -> io::Result<Option<crate::fs::DirLock>> {
        Ok(None)
    }

    /// Nothing to lock, as for [`lock`](Dir::lock).
    fn lock_anywhere(
        &self,
        _name: &str,
    ) -> io::Result<(Option<crate::fs::DirLock>, Option<String>)> {
        Ok((None, None))
    }

    fn read_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        let mut d = self.disk.lock();
        d.catch_up();
        d.record_read_batch(&self.path, ranges.len());
        let mut out = Vec::with_capacity(ranges.len());
        for (name, offset, buf) in ranges.iter_mut() {
            let res = check_name(name).and_then(|()| {
                let id = d
                    .dirs
                    .get(&self.path)
                    .and_then(|x| x.current.get(*name))
                    .copied()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                let mut more = false;
                read_whole(*offset, buf, |at, part| {
                    let read = d.read(id, at, part, more);
                    more = true;
                    read
                })
            });
            out.push(res);
        }
        Ok(out)
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        let mut d = self.disk.lock();
        d.catch_up();
        d.record_read_batch(&self.path, ranges.len());
        let mut out = Vec::with_capacity(ranges.len());
        for (name, offset, buf) in ranges.iter_mut() {
            let res = check_name(name).and_then(|()| {
                let id = d
                    .dirs
                    .get(&self.path)
                    .and_then(|x| x.current.get(*name))
                    .copied()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                if d.read_range_fails(id, *offset) {
                    return Err(injected("read"));
                }
                d.read_direct(id, *offset, buf)
            });
            out.push(res);
        }
        Ok(out)
    }
}

struct SimFile {
    disk: SimDisk,
    id: u64,
    epoch: u64,
    /// Which handle this is, among all handles on the disk.
    handle: u64,
    /// Maximum asynchronous write-and-syncs carried at once (`1..=MAX_WRITES_IN_FLIGHT`).
    writes_in_flight: usize,
}

impl Drop for SimFile {
    /// A handle that goes away with writes in flight leaves them to the
    /// system, as a process that exits does. Each write has reached the
    /// cache already. Each sync is done if its time had come, and abandoned
    /// if not, so the data is durable only once something syncs the file.
    /// Either way the handle's slots are freed.
    fn drop(&mut self) {
        let mut d = self.disk.lock();
        if d.epoch != self.epoch {
            return;
        }
        d.catch_up();
        let now = d.clock.now();
        let has_multi = d
            .files
            .get(&self.id)
            .is_some_and(|f| f.ops.iter().any(|op| op.multi));
        if has_multi {
            d.advance_file_ops(self.id, now);
            if let Some(f) = d.files.get_mut(&self.id) {
                f.ops.retain(|op| op.owner != self.handle);
                f.cursors.retain(|(h, _)| *h != self.handle);
            }
            return;
        }
        if let Some(f) = d.files.get_mut(&self.id) {
            f.cursors.retain(|(h, _)| *h != self.handle);
        }
        let Some(op) = d.files.get(&self.id).and_then(|f| f.ops.front()) else {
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
                f.ops.clear();
            }
            d.check_gathered(now);
        } else if now >= op.ready_at {
            d.settle(self.id, true);
        } else if let Some(f) = d.files.get_mut(&self.id) {
            f.ops.clear();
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
        let mut d = self.live()?;
        let mut more = false;
        read_whole(offset, buf, |at, part| {
            let read = d.read(self.id, at, part, more);
            more = true;
            read
        })
    }

    fn read_direct(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut d = self.live()?;
        if d.read_range_fails(self.id, offset) {
            return Err(injected("read"));
        }
        d.read_direct(self.id, offset, buf)
    }

    fn read_ranges(&self, ranges: &mut [(u64, &mut [u8])]) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        let Ok(mut d) = self.live() else {
            return Ok(ranges.iter().map(|_| Err(dead())).collect());
        };
        let path = d.files[&self.id].dir.to_string();
        d.record_read_batch(&path, ranges.len());
        let mut out = Vec::with_capacity(ranges.len());
        for (offset, buf) in ranges.iter_mut() {
            let mut more = false;
            let res = read_whole(*offset, buf, |at, part| {
                let read = d.read(self.id, at, part, more);
                more = true;
                read
            });
            out.push(res);
        }
        Ok(out)
    }

    fn read_direct_ranges(
        &self,
        ranges: &mut [(u64, &mut [u8])],
    ) -> io::Result<Vec<io::Result<usize>>> {
        check_read_ranges(ranges.len())?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        let Ok(mut d) = self.live() else {
            return Ok(ranges.iter().map(|_| Err(dead())).collect());
        };
        let path = d.files[&self.id].dir.to_string();
        d.record_read_batch(&path, ranges.len());
        let mut out = Vec::with_capacity(ranges.len());
        for (offset, buf) in ranges.iter_mut() {
            let res = if d.read_range_fails(self.id, *offset) {
                Err(injected("read"))
            } else {
                d.read_direct(self.id, *offset, buf)
            };
            out.push(res);
        }
        Ok(out)
    }

    /// The disk's alignment of direct writes ([`SimDisk::set_direct_align`]):
    /// the one place a read past the cache of the simulated disk takes its
    /// alignment. Any offset and length are read all the same.
    fn direct_read_align(&self) -> io::Result<usize> {
        Ok(self.live()?.direct_align)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut d = self.live()?;
        d.stall();
        // Only the place is kept, only for a test that asked, and only once
        // the write is made: the count of sectors is of asynchronous writes,
        // as it was. A write leaves what is durable as it was.
        d.write(self.id, offset, data)
            .map_err(WriteError::into_io)?;
        if d.rewrites.is_some()
            && let Some((_, span)) = d.at_risk(self.id, offset, data)
        {
            d.note_rewrite(self.id, span);
        }
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        let mut d = self.live()?;
        d.stall();
        if d.files[&self.id].ops.iter().any(|op| op.multi) {
            let now = d.clock.now();
            d.advance_file_ops(self.id, now);
        }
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
        d.stall();
        let path = d.files[&self.id].dir.clone();
        if d.call_fails(&path, Call::SetLen) {
            return Err(injected(Call::SetLen.name()));
        }
        let (was, named) = d.extent(self.id);
        let grow = (len as usize).saturating_sub(was) as u64;
        if named && d.room(grow) < grow {
            d.found_full(self.id);
            return Err(full());
        }
        let now = d.clock.now();
        let f = d.files.get_mut(&self.id).expect("checked by live");
        f.current.resize(len as usize, 0);
        clip_ranges(&mut f.unreadable_current, len);
        clip_ranges(&mut f.current_damaged_ranges, len);
        f.pending.push(Pend::SetLen(len));
        f.pending_meta.push((now, 0));
        d.resized(self.id, was);
        Ok(())
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        let mut d = self.live()?;
        let cap = if d.flush.on { 1 } else { self.writes_in_flight };
        let multi = cap > 1;
        let now = d.clock.now();
        if multi || d.files[&self.id].ops.iter().any(|op| op.multi) {
            d.advance_file_ops(self.id, now);
        }
        if d.files[&self.id].ops.len() >= cap {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let write_len = buf.len();
        if write_len > 0 && !d.files[&self.id].ops.is_empty() {
            let unit = d.write_unit() as u64;
            let start_u = offset / unit;
            let end_u = offset.saturating_add(write_len as u64 - 1) / unit;
            let overlaps = d.files[&self.id].ops.iter().any(|op| {
                op.len > 0 && {
                    let os = op.offset / unit;
                    let oe = op.offset.saturating_add(op.len as u64 - 1) / unit;
                    start_u <= oe && os <= end_u
                }
            });
            if overlaps {
                d.stats.shared_unit_writes += 1;
                if let Some(dir) = d.dir_of(self.id) {
                    dir.stats.shared_unit_writes += 1;
                }
            }
        }
        let slot = if multi {
            let mut used = 0u16;
            for op in &d.files[&self.id].ops {
                if op.owner == self.handle {
                    used |= 1u16 << op.slot;
                }
            }
            (0..cap as u8)
                .find(|s| (used & (1u16 << *s)) == 0)
                .unwrap_or(0)
        } else {
            0
        };
        if multi
            && let Some(f) = d.files.get_mut(&self.id)
            && !f.cursors.iter().any(|(h, _)| *h == self.handle)
        {
            f.cursors
                .push((self.handle, [f.wb_err; MAX_WRITES_IN_FLIGHT]));
        }
        // One that hangs takes no part in a shared flush: nothing of it
        // ever gets that far.
        let hangs = d.hangs(self.id);
        let shared = (d.flush.on && !hangs).then(|| SharedOp {
            ticket: d.flush.failed,
            stage: Stage::Syncing,
        });
        let risked = d.count_rewrites(self.id, offset, &buf);
        let pend_before = d.files[&self.id].pending.len();
        let written = d.write(self.id, offset, &buf);
        if written.is_ok()
            && let Some(span) = risked
        {
            d.note_rewrite(self.id, span);
        }
        let sync_fails = written.is_ok() && d.roll_sync_failure(self.id);
        let (lo, hi) = d.faults.latency;
        let (write_at, due) = if multi {
            if let Some((wd, sd)) = d.scripted_times.pop_front() {
                (now + wd, now + sd.max(wd))
            } else {
                let a = d.rng.range(lo.min(hi), hi.max(lo));
                let b = d.rng.range(lo.min(hi), hi.max(lo));
                (now + a.min(b), now + a.max(b))
            }
        } else {
            let due = now + d.rng.range(lo.min(hi), hi.max(lo));
            (due, due)
        };
        let seq = d.next_op;
        d.next_op = d.next_op.saturating_add(1);
        let ready_at = if hangs { NEVER } else { due };
        let error = written.err().map(|e| e.message().to_string());
        let in_flight_now = if let Some(f) = d.files.get_mut(&self.id) {
            if multi {
                for meta in &mut f.pending_meta[pend_before..] {
                    *meta = (write_at, seq);
                }
            }
            f.ops.push_back(AsyncOp {
                owner: self.handle,
                seq,
                slot,
                multi,
                offset,
                len: write_len,
                write_at,
                ready_at,
                buf,
                error,
                sync_fails,
                shared,
                done: None,
            });
            f.ops.len() as u64
        } else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "file disappeared"));
        };
        if in_flight_now > d.stats.most_writes_in_flight {
            d.stats.most_writes_in_flight = in_flight_now;
        }
        if let Some(dir) = d.dir_of(self.id)
            && in_flight_now > dir.stats.most_writes_in_flight
        {
            dir.stats.most_writes_in_flight = in_flight_now;
        }
        Ok(())
    }

    fn writes_in_flight(&self) -> usize {
        if self.disk.lock().flush.on {
            1
        } else {
            self.writes_in_flight
        }
    }

    fn direct_align(&self) -> usize {
        self.disk.lock().direct_align
    }

    fn write_unit(&self) -> usize {
        self.disk.lock().write_unit()
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        let mut d = self.disk.lock();
        if d.epoch != self.epoch {
            return None;
        }
        let front = d.files.get(&self.id).and_then(|f| f.ops.front())?;
        if front.owner != self.handle {
            return None;
        }
        let is_multi = front.multi;
        d.catch_up();
        if is_multi {
            let now = d.clock.now();
            d.advance_file_ops(self.id, now);
            let ready = d
                .files
                .get(&self.id)?
                .ops
                .front()
                .is_some_and(|op| op.done.is_some());
            if !ready {
                return None;
            }
            let op = d.files.get_mut(&self.id)?.ops.pop_front()?;
            let result = op.done?.map_err(io::Error::other);
            Some((op.buf, result))
        } else {
            d.settle(self.id, false)
        }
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

    fn finish_pending(mut p: Box<dyn Pending>) -> io::Result<()> {
        loop {
            if let Some(res) = p.poll() {
                return res;
            }
            p.wait(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn prepare_makes_a_zeroed_file_that_survives() {
        let (disk, _) = disk(2);
        let dir = disk.dir("p");
        dir.begin_prepare("seg", 4096).poll().unwrap().unwrap();
        disk.crash();
        assert_eq!(disk.read_file("p", "seg").unwrap(), vec![0u8; 4096]);
        assert!(disk.corrupt("p", "seg", 10, 0xff));
        assert_eq!(disk.read_file("p", "seg").unwrap()[10], 0xff);
        assert!(!disk.corrupt("p", "seg", 5000, 1));

        disk.set_async_prepare(true);
        let mut p = dir.begin_prepare("seg2", 4096);
        assert!(p.poll().is_none(), "async prepare starts in flight");
        loop {
            if let Some(res) = p.poll() {
                res.unwrap();
                break;
            }
            p.wait(std::time::Duration::from_millis(10));
        }
        assert!(p.poll().is_none());
        disk.crash();
        assert_eq!(disk.read_file("p", "seg2").unwrap(), vec![0u8; 4096]);
    }

    #[test]
    fn crashes_during_prepare_are_counted_and_leave_clean_state() {
        // A 64 KiB segment with 4 KiB write unit splits zero-fill into four 16 KiB writes.
        let (d, clock) = disk(42);
        d.set_async_prepare(true);
        let dir = d.dir("p");
        let mut p = dir.begin_prepare("seg", 65_536);
        let mut pending_polls = 0u32;
        loop {
            match p.poll() {
                Some(res) => {
                    res.unwrap();
                    break;
                }
                None => {
                    pending_polls += 1;
                    clock.advance(50_000);
                }
            }
        }
        assert!(
            pending_polls >= 7,
            "expected multi-step prepare, got {pending_polls}"
        );
        assert_eq!(d.stats().writes, 4);
        assert_eq!(d.stats().crashes_during_prepare, 0);

        // Dropping an unfinished prepare removes it from tracking before a crash.
        {
            let _aborted = dir.begin_prepare("aborted", 16_384);
        }
        d.crash();
        assert_eq!(d.stats().crashes_during_prepare, 0);

        // Crashing at every step of prepare records the crash and leaves clean state.
        let mut crashes_seen = 0u64;
        for target_wait in 0..10u32 {
            let (d, _) = disk(100 + u64::from(target_wait));
            d.set_async_prepare(true);
            d.set_faults(Faults {
                crash_tear_block: (0, 1),
                ..Faults::default()
            });
            let dir = d.dir("p");
            let mut p = dir.begin_prepare("seg", 65_536);
            let mut finished = false;
            for _ in 0..target_wait {
                if let Some(res) = p.poll() {
                    res.unwrap();
                    finished = true;
                    break;
                }
                p.wait(std::time::Duration::from_millis(10));
            }
            if finished {
                break;
            }
            d.crash();
            crashes_seen += 1;
            assert_eq!(d.stats().crashes_during_prepare, 1);
            assert_eq!(d.stats_in("p").crashes_during_prepare, 1);
            let err = p
                .poll()
                .expect("post-crash poll reports error")
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains("disk crashed during segment preparation"),
                "{err}"
            );
            assert!(p.poll().is_none());
            let reopened = d.dir("p");
            if reopened.exists("seg").unwrap() {
                let bytes = d.read_file("p", "seg").unwrap();
                assert!(
                    bytes.iter().all(|&b| b == 0),
                    "partial prepare left non-zero bytes after crash"
                );
            }
        }
        assert!(
            crashes_seen >= 7,
            "expected crashes across prepare steps, got {crashes_seen}"
        );
    }

    /// Writes `len` non-zero bytes to a new pool file `name` of `dir` and
    /// syncs file and directory. Gives what the file held.
    fn pool_file(dir: &Arc<dyn Dir>, name: &str, len: usize) -> Vec<u8> {
        let held: Vec<u8> = (0..len).map(|i| (i % 251) as u8 + 1).collect();
        let mut f = dir.create(name).unwrap();
        f.write_at(0, &held).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();
        held
    }

    /// Renames `from` onto `to` in directory "p" of `disk` via
    /// [`Dir::begin_rename`], crashes, and gives what `to` holds then.
    fn renamed(disk: &SimDisk, from: &str, to: &str) -> Vec<u8> {
        let mut p = disk.dir("p").begin_rename(from, to);
        p.poll().unwrap().unwrap();
        disk.crash();
        disk.read_file("p", to).unwrap()
    }

    #[test]
    fn a_segment_renamed_with_earlier_lives_on_shapes_its_earlier_bytes() {
        let len = 4 * 4096;
        // begin_prepare always yields zeros even with earlier_life on, and
        // renaming with earlier_life off leaves the file untouched.
        {
            let (off, _) = disk(5);
            let dir = off.dir("p");
            let held = pool_file(&dir, "0000000001.pool", len);
            assert_eq!(renamed(&off, "0000000001.pool", "0000000002.seg"), held);
            assert_eq!(off.stats().earlier_lives, 0);
            assert_eq!(off.stats().renamed_in, 1);

            off.set_faults(Faults {
                earlier_life: (1, 1),
                ..Faults::default()
            });
            let p = dir.begin_prepare("0000000003.seg", len as u64);
            finish_pending(p).unwrap();
            off.crash();
            assert_eq!(
                off.read_file("p", "0000000003.seg").unwrap(),
                vec![0u8; len]
            );
            assert_eq!(off.stats().earlier_lives, 0);

            // A zero-filled file renamed onto .seg gets noise when the fault fires.
            let z = dir.begin_prepare("0000000003.pool", len as u64);
            finish_pending(z).unwrap();
            let noise = renamed(&off, "0000000003.pool", "0000000004.seg");
            assert!(noise.iter().any(|b| *b != 0));
            assert_eq!(off.stats().earlier_lives, 1);
        }

        // On: what the pool file held, kept as it was, with some 4 KiB blocks
        // replaced by noise, or rotated by whole write units. Never a file of
        // another suffix.
        let (mut same, mut noisy, mut turned) = (0, 0, 0);
        for seed in 1..=60 {
            let (disk, _) = disk(seed);
            disk.set_faults(Faults {
                earlier_life: (1, 1),
                ..Faults::default()
            });
            let dir = disk.dir("p");
            let other = pool_file(&dir, "spare.tmp", len);
            assert_eq!(renamed(&disk, "spare.tmp", "spare"), other);
            assert_eq!(disk.stats().earlier_lives, 0, "seed {seed}");
            let held = pool_file(&dir, "0000000001.pool", len);
            let got = renamed(&disk, "0000000001.pool", "0000000002.seg");
            assert_eq!(disk.stats().earlier_lives, 1, "seed {seed}");
            assert_eq!(disk.stats_in("p").earlier_lives, 1, "seed {seed}");
            let blocks = got.chunks(4096).zip(held.chunks(4096));
            if got == held {
                same += 1;
            } else if (1..4).any(|k| {
                let mut h = held.clone();
                h.rotate_right(k * 4096);
                h == got
            }) {
                turned += 1;
            } else if blocks
                .filter(|(g, h)| g != h)
                .all(|(g, _)| g.iter().any(|b| *b != 0))
            {
                noisy += 1;
            } else {
                panic!("seed {seed}: neither the earlier life nor one of its changes");
            }
        }
        assert!(
            same > 0 && noisy > 0 && turned > 0,
            "{same} {noisy} {turned}"
        );
    }

    #[test]
    fn bytes_from_before_a_segment_name_are_not_counted_as_put_at_risk() {
        let (disk, clock) = disk(6);
        disk.set_faults(Faults {
            earlier_life: (1, 1),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        // An earlier life handed on rename of a zero-filled pool file.
        let p = dir.begin_prepare("0000000001.pool", 4096);
        finish_pending(p).unwrap();
        dir.begin_rename("0000000001.pool", "0000000001.seg")
            .poll()
            .unwrap()
            .unwrap();
        let mut f = dir.open("0000000001.seg").unwrap();
        disk.record_rewrites();
        // Into part of a sector of the earlier life: nothing there is the
        // writer's.
        append(&mut f, &clock, 0, 100, 7);
        assert_eq!(disk.stats().rewritten_sectors, 0);
        // Into the rest of that sector: the first write is the writer's.
        append(&mut f, &clock, 100, 100, 8);
        assert_eq!(disk.stats().rewritten_sectors, 1);
        // Renamed onto a segment's name, what a file held is not the
        // writer's under that name.
        let mut g = dir.create("a.part").unwrap();
        g.write_at(0, &[5u8; 1024]).unwrap();
        g.sync().unwrap();
        dir.rename("a.part", "0000000002.seg").unwrap();
        append(&mut g, &clock, 0, 100, 6);
        assert_eq!(disk.stats().rewritten_sectors, 1);
        assert_eq!(disk.stats().renamed_in, 2);
        assert_eq!(disk.stats_in("p").renamed_in, 2);
        // Renamed onto any other name, it is counted and kept as before.
        let mut h = dir.create("b.part").unwrap();
        h.write_at(0, &[5u8; 1024]).unwrap();
        h.sync().unwrap();
        dir.rename("b.part", "b").unwrap();
        append(&mut h, &clock, 0, 100, 6);
        assert_eq!(disk.stats().rewritten_sectors, 2);
        assert_eq!(disk.stats().renamed_in, 2);
        let p = || "p".to_string();
        assert_eq!(
            disk.take_rewrites(),
            vec![
                (p(), "0000000001.seg".to_string(), 0..512),
                (p(), "b".to_string(), 0..512)
            ]
        );
    }

    #[test]
    fn a_write_torn_at_a_crash_over_an_earlier_life_is_counted() {
        let (disk, _) = disk(7);
        disk.set_faults(Faults {
            earlier_life: (1, 1),
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let p = dir.begin_prepare("0000000001.pool", 8192);
        finish_pending(p).unwrap();
        dir.begin_rename("0000000001.pool", "0000000001.seg")
            .poll()
            .unwrap()
            .unwrap();
        let mut f = dir.open("0000000001.seg").unwrap();
        f.write_at(0, &[9u8; 8192]).unwrap();
        // A file with no earlier life, torn too.
        let mut g = dir.create("a").unwrap();
        g.write_at(0, &[9u8; 4096]).unwrap();
        dir.sync().unwrap();
        disk.crash();
        let stats = disk.stats();
        assert_eq!(stats.torn_over_earlier, 16, "every sector held noise");
        assert_eq!(stats.damage(), 0, "an earlier life is not damage");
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

    #[test]
    fn every_file_reports_a_write_unit_of_4_kib_or_the_one_set_or_its_direct_alignment() {
        let (disk, _) = disk(3);
        let dir = disk.dir("p");
        let f = dir.create("a").unwrap();
        assert_eq!((f.write_unit(), dir.write_unit()), (4096, 4096));
        disk.set_write_unit(512);
        assert_eq!((f.write_unit(), dir.write_unit()), (512, 512));
        assert_eq!(dir.create("b").unwrap().write_unit(), 512);
        assert_eq!(disk.dir("q").write_unit(), 512);
        disk.set_direct_align(8192);
        assert_eq!((f.write_unit(), dir.write_unit()), (8192, 8192));
        // Whatever is set, the unit is a multiple of the alignments of the
        // direct path, so a read or a write rounded out to it meets them.
        for (unit, align) in [(4096, 512), (512, 4096), (1, 512), (65536, 8192)] {
            disk.set_write_unit(unit);
            disk.set_direct_align(align);
            let f = dir.create(&format!("c{unit}")).unwrap();
            assert_eq!(f.write_unit() % f.direct_align(), 0, "{unit} {align}");
            assert_eq!(f.write_unit() % f.direct_mem_align(), 0, "{unit} {align}");
            assert_eq!(f.write_unit(), dir.write_unit());
        }
        disk.set_direct_align(1);
        disk.set_write_unit(1);
        assert_eq!((f.write_unit(), dir.write_unit()), (1, 1));
        disk.set_write_unit(1 << 17);
        assert!(crate::checked_write_unit(&*f).is_err());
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

    #[test]
    fn writes_over_durable_data_are_kept_by_place_once_a_test_asks() {
        let (disk, clock) = disk(4);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.set_len(8192).unwrap();
        f.write_at(0, &[7u8; 1024]).unwrap();
        f.sync().unwrap();
        // Nobody asked yet: a write over what is durable leaves no trace.
        f.write_at(0, &[8u8; 512]).unwrap();
        f.sync().unwrap();
        assert!(disk.take_rewrites().is_empty());

        disk.record_rewrites();
        // Into zeros, and the same bytes over whole sectors: nothing is at
        // risk.
        f.write_at(4096, &[9u8; 4096]).unwrap();
        f.write_at(512, &[7u8; 512]).unwrap();
        assert!(disk.take_rewrites().is_empty());
        // What is in the cache and was never synced is not durable.
        f.write_at(4096, &[1u8; 512]).unwrap();
        assert!(disk.take_rewrites().is_empty());
        f.sync().unwrap();
        // A plain write over the first two sectors, which both hold data.
        f.write_at(0, &[3u8; 1024]).unwrap();
        // A write-and-sync over part of one sector, later in the file.
        append(&mut f, &clock, 4096 + 600, 100, 5);
        let p = || "p".to_string();
        let a = || "a".to_string();
        assert_eq!(
            disk.take_rewrites(),
            vec![(p(), a(), 0..1024), (p(), a(), 4608..5120)]
        );
        assert!(disk.take_rewrites().is_empty(), "taking them clears them");
        // The count is of write-and-syncs alone, as it was.
        assert_eq!(disk.stats().rewritten_sectors, 1);
    }

    #[test]
    fn a_write_over_durable_data_that_fails_is_not_kept_by_place() {
        let (disk, clock) = disk(4);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, &[7u8; 8192]).unwrap();
        f.sync().unwrap();
        disk.record_rewrites();
        // A plain write and a write-and-sync over durable data, both of
        // which fail.
        disk.fail_next_writes(1);
        assert!(f.write_at(0, &[3u8; 1024]).is_err());
        disk.fail_next_writes(1);
        f.begin_write_sync(4096, vec![4u8; 512]).unwrap();
        let failed = loop {
            if let Some((_, result)) = f.poll_write_sync() {
                break result.is_err();
            }
            clock.advance(10_000);
        };
        assert!(failed);
        assert!(disk.take_rewrites().is_empty());
        // The same writes, made, are kept.
        f.write_at(0, &[3u8; 1024]).unwrap();
        append(&mut f, &clock, 4096, 512, 4);
        let p = || "p".to_string();
        let a = || "a".to_string();
        assert_eq!(
            disk.take_rewrites(),
            vec![(p(), a(), 0..1024), (p(), a(), 4096..4608)]
        );
    }

    /// The first 100 bytes of a file as a crash leaves them, after they were
    /// synced and a second write, `offset` for `len` bytes, was not, with
    /// every torn sector scrambled that can be.
    fn after_torn_write(seed: u64, offset: u64, len: usize) -> Vec<u8> {
        after_torn_write_with(
            seed,
            offset,
            len,
            Faults {
                crash_scramble: (1, 1),
                ..Faults::default()
            },
        )
    }

    /// As [`after_torn_write`], with `faults` but for the write being torn
    /// for certain.
    fn after_torn_write_with(seed: u64, offset: u64, len: usize, faults: Faults) -> Vec<u8> {
        let (disk, clock) = disk(seed);
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..faults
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
    fn a_crash_with_the_default_faults_can_scramble_a_sector_a_torn_write_covered_in_part() {
        let damaged = (0..64)
            .filter(|seed| {
                after_torn_write_with(*seed, 100, 100, Faults::default()) != vec![7; 100]
            })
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
                crash_scramble: (0, 1),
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

    /// Writes at random to three files of a disk that shares full flushes,
    /// fails some syncs and flushes and scrambles torn sectors, crashes it,
    /// and returns the outcomes of the write-and-syncs, which of them
    /// succeeded, the files and the disk's counters. Each write fills a
    /// write unit of its own, as a writer that keeps what it acknowledged out
    /// of the way of its next writes does: a torn write then covers no
    /// sector in part, and no sector of another write is scrambled.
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
            crash_scramble: (1, 2),
            ..Faults::default()
        });
        disk.set_shared_full_flush(true);
        let dir = disk.dir("p");
        let unit = dir.write_unit() as u64;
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
                    let data = (step * 3 + i as u64)
                        .to_le_bytes()
                        .repeat(unit as usize / 8);
                    f.begin_write_sync(step * unit, data.clone()).unwrap();
                    on_way[i] = Some((step * unit, data));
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

    /// The faults a disk had before it could do more than tear, lose and
    /// fail writes and syncs: the default ones, with no torn sector
    /// scrambled.
    fn old_faults() -> Faults {
        Faults {
            crash_scramble: (0, 1),
            ..Faults::default()
        }
    }

    /// Folds `bytes` into `hash` (FNV-1a).
    fn fold(hash: &mut u64, bytes: &[u8]) {
        for b in bytes {
            *hash = (*hash ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    /// What `seed` makes of a script of the calls the disk has always had:
    /// files written, resized, synced and appended to, names made, changed,
    /// linked and removed, a file prepared, syncs and writes that fail by
    /// chance, and five crashes. The result folds in every name and every
    /// byte a crash left, and what the disk counted.
    fn old_script(seed: u64, faults: Faults) -> u64 {
        let (disk, clock) = disk(seed);
        disk.set_faults(Faults {
            sync_fail: (1, 12),
            write_fail: (1, 15),
            ..faults
        });
        let mut script = Rng::new(seed ^ 0x5c21_9700);
        let mut hash = 0xcbf2_9ce4_8422_2325;
        for round in 0..5u64 {
            let dir = disk.dir("p");
            let sub = dir.subdir("q").unwrap();
            for i in 0..4u64 {
                let name = format!("f{}", (round + i) % 6);
                let mut f = match dir.exists(&name).unwrap() {
                    true => dir.open(&name).unwrap(),
                    false => dir.create(&name).unwrap(),
                };
                let at = script.below(3000);
                let data = vec![(round * 16 + i) as u8 + 1; script.range(1, 1500) as usize];
                match script.below(3) {
                    0 => {
                        let _ = f.write_at(at, &data);
                        let _ = f.sync();
                    }
                    1 => {
                        f.begin_write_sync(at, data).unwrap();
                        clock.advance(script.range(0, 250_000));
                        let _ = f.poll_write_sync();
                    }
                    _ => {
                        let _ = f.set_len(at);
                        let _ = f.write_at(at / 2, &data);
                    }
                }
                if script.chance(1, 2) {
                    let _ = dir.sync();
                }
            }
            let _ = dir.rename(&format!("f{}", round % 6), "moved");
            let _ = dir.link_into("moved", "q", &format!("l{round}"));
            if script.chance(1, 2) {
                let _ = sub.sync();
            }
            let _ = dir.remove(&format!("f{}", (round + 1) % 6));
            let _ = finish_pending(dir.begin_prepare(&format!("s{round}"), 1024));
            if script.chance(1, 3) {
                let _ = dir.sync();
            }
            disk.crash();
            for path in ["p", "p/q"] {
                let dir = disk.dir(path);
                for name in dir.list().unwrap() {
                    let f = dir.open(&name).unwrap();
                    let mut content = vec![0u8; f.len().unwrap() as usize];
                    assert_eq!(f.read_at(0, &mut content).unwrap(), content.len());
                    fold(&mut hash, name.as_bytes());
                    fold(&mut hash, &content);
                }
            }
        }
        let stats = disk.stats();
        for n in [
            stats.syncs,
            stats.failed_syncs,
            stats.writes,
            stats.failed_writes,
            stats.dir_syncs,
            stats.crashes,
            stats.rewritten_sectors,
        ] {
            fold(&mut hash, &n.to_le_bytes());
        }
        hash
    }

    #[test]
    fn a_seed_gives_what_it_gave_before_the_disk_had_more_faults() {
        // What these seeds gave on the disk as it was before it had any of
        // the faults that are none by default. A fault that is none must
        // make no random choice, or every seed found so far would stand for
        // another run.
        let pinned: [(u64, u64); 6] = [
            (1, 7349788200465013545),
            (2, 10414771239207806314),
            (3, 9389728002054752690),
            (4, 13242071781902062916),
            (5, 5528983639201224312),
            (6, 12339903245164203416),
        ];
        let got = pinned.map(|(seed, _)| (seed, old_script(seed, old_faults())));
        assert_eq!(got, pinned);
    }

    #[test]
    fn a_failed_directory_sync_leaves_its_changes_in_doubt_and_a_later_sync_does_not_save_them() {
        let (mut lost, mut came_back) = (0, 0);
        for seed in 0..100 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            drop(dir.create("old").unwrap());
            dir.sync().unwrap();
            drop(dir.create("new").unwrap());
            dir.remove("old").unwrap();
            disk.fail_next_dir_syncs_in("p", 1);
            assert!(dir.sync().is_err());
            // Nothing changed for whoever reads the directory now.
            assert_eq!(dir.list().unwrap(), ["new"]);
            // The mistake a careless program makes: sync again and believe it.
            dir.sync().unwrap();
            disk.crash();
            let names = disk.dir("p").list().unwrap();
            lost += u32::from(!names.contains(&"new".to_string()));
            came_back += u32::from(names.contains(&"old".to_string()));
        }
        assert!(
            lost > 10 && lost < 100,
            "the new file was lost {lost} times"
        );
        assert!(
            came_back > 10 && came_back < 100,
            "the removed file came back {came_back} times"
        );
    }

    #[test]
    fn a_change_made_after_a_failed_directory_sync_is_durable_once_a_sync_succeeds() {
        for seed in 0..50 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            drop(dir.create("a").unwrap());
            disk.fail_next_dir_syncs_in("p", 1);
            assert!(dir.sync().is_err());
            drop(dir.create("b").unwrap());
            dir.sync().unwrap();
            disk.crash();
            assert!(disk.dir("p").exists("b").unwrap(), "seed {seed}");
        }
    }

    #[test]
    fn directory_syncs_fail_by_chance_when_the_faults_say_so_and_are_counted() {
        let (disk, _) = disk(21);
        disk.set_faults(Faults {
            dir_sync_fail: (1, 4),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let other = disk.dir("o");
        let mut failed = 0;
        for i in 0..200 {
            drop(dir.create(&format!("f{i}")).unwrap());
            failed += u64::from(dir.sync().is_err());
        }
        let _ = other.sync();
        assert!(failed > 20 && failed < 100, "{failed} of 200 failed");
        assert_eq!(disk.stats().dir_syncs, 201);
        assert_eq!(disk.stats_in("p").dir_syncs, 200);
        assert_eq!(disk.stats_in("p").failed_dir_syncs, failed);
        assert_eq!(
            disk.stats().failed_dir_syncs,
            failed + disk.stats_in("o").failed_dir_syncs
        );
    }

    #[test]
    fn a_create_a_rename_a_removal_and_a_resize_made_to_fail_change_nothing() {
        let (disk, _) = disk(3);
        let dir = disk.dir("p");
        let mut a = dir.create("a").unwrap();
        a.write_at(0, b"abc").unwrap();

        disk.fail_next_creates_in("p", 1);
        assert!(dir.create("b").is_err());
        assert!(!dir.exists("b").unwrap());
        // A create that would have failed anyway does not use the failure up.
        disk.fail_next_creates_in("p", 1);
        let taken = dir.create("a").err().map(|e| e.kind());
        assert_eq!(taken, Some(io::ErrorKind::AlreadyExists));
        assert!(dir.create("b").is_err());
        drop(dir.create("b").unwrap());

        disk.fail_next_renames_in("p", 1);
        assert!(dir.rename("a", "c").is_err());
        assert!(dir.exists("a").unwrap() && !dir.exists("c").unwrap());

        disk.fail_next_removes_in("p", 1);
        assert!(dir.remove("a").is_err());
        assert!(dir.exists("a").unwrap());

        disk.fail_next_set_lens_in("p", 1);
        assert!(a.set_len(100).is_err());
        assert_eq!(a.len().unwrap(), 3);

        // Failures aimed at one directory strike no other.
        disk.fail_next_creates_in("p", 1);
        drop(disk.dir("o").create("x").unwrap());
        assert!(dir.create("d").is_err());

        // Each works again once the failure is used up.
        dir.rename("a", "c").unwrap();
        dir.remove("c").unwrap();
        let stats = disk.stats();
        assert_eq!(
            [
                stats.failed_creates,
                stats.failed_renames,
                stats.failed_removes,
                stats.failed_set_lens
            ],
            [3, 1, 1, 1]
        );
        assert_eq!(disk.stats_in("p").failed_creates, 3);
        assert_eq!(disk.stats_in("o").failed_creates, 0);
    }

    #[test]
    fn creates_renames_removals_and_resizes_fail_by_chance_when_the_faults_say_so() {
        let (disk, _) = disk(8);
        disk.set_faults(Faults {
            create_fail: (1, 3),
            rename_fail: (1, 3),
            remove_fail: (1, 3),
            set_len_fail: (1, 3),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        for i in 0..100 {
            let Ok(mut f) = dir.create("a") else {
                continue;
            };
            let _ = f.set_len(i);
            let _ = dir.rename("a", "b");
            // Until both names are gone, so that the next round can start.
            while dir.remove("a").is_err() && dir.exists("a").unwrap() {}
            while dir.remove("b").is_err() && dir.exists("b").unwrap() {}
        }
        let stats = disk.stats();
        for failed in [
            stats.failed_creates,
            stats.failed_renames,
            stats.failed_removes,
            stats.failed_set_lens,
        ] {
            assert!(failed > 10 && failed < 80, "{stats:?}");
        }
    }

    #[test]
    fn what_is_done_undisturbed_does_not_fail_and_leaves_aimed_failures_for_later() {
        let (disk, _) = disk(9);
        disk.set_faults(Faults {
            dir_sync_fail: (1, 1),
            create_fail: (1, 1),
            rename_fail: (1, 1),
            remove_fail: (1, 1),
            set_len_fail: (1, 1),
            full: (1, 1),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        assert!(dir.create("a").is_err());
        disk.undisturbed(|| {
            let mut a = dir.create("a").unwrap();
            a.set_len(10).unwrap();
            a.write_at(10, b"more").unwrap();
            dir.rename("a", "b").unwrap();
            dir.sync().unwrap();
            dir.remove("b").unwrap();
        });
        assert!(dir.sync().is_err());
        assert_eq!(disk.room(), None);

        // A failure aimed at a call waits for one that is not undisturbed.
        disk.set_faults(Faults::default());
        disk.fail_next_creates_in("p", 1);
        disk.undisturbed(|| drop(dir.create("c").unwrap()));
        assert!(dir.create("d").is_err());
        assert_eq!(disk.stats().failed_creates, 2);
    }

    #[test]
    fn a_file_that_cannot_be_prepared_fails_at_any_of_its_steps_and_leaves_nothing_behind() {
        let (disk, _) = disk(4);
        disk.set_async_prepare(true);
        let dir = disk.dir("p");
        let aims: [fn(&SimDisk); 5] = [
            |disk| disk.fail_next_creates_in("p", 1),
            |disk| disk.fail_next_writes_in("p", 1),
            |disk| disk.fail_next_set_lens_in("p", 1),
            |disk| disk.fail_next_syncs_in("p", 1),
            |disk| disk.fail_next_dir_syncs_in("p", 1),
        ];
        for aim in aims {
            aim(&disk);
            assert!(finish_pending(dir.begin_prepare("seg", 4096)).is_err());
            assert!(
                !dir.exists("seg").unwrap(),
                "nothing is left under the name"
            );
        }
        // With the removal failing too, the file stays under its name, and
        // the next attempt finds the name taken.
        disk.fail_next_set_lens_in("p", 1);
        disk.fail_next_removes_in("p", 1);
        assert!(finish_pending(dir.begin_prepare("seg", 4096)).is_err());
        assert!(dir.exists("seg").unwrap());
        let taken = finish_pending(dir.begin_prepare("seg", 4096));
        assert_eq!(
            taken.err().map(|e| e.kind()),
            Some(io::ErrorKind::AlreadyExists)
        );
    }

    #[test]
    fn a_full_disk_takes_the_bytes_that_fit_and_lets_no_file_grow() {
        let (disk, clock) = disk(5);
        disk.set_faults(Faults {
            latency: (0, 0),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let mut a = dir.create("a").unwrap();
        let mut b = dir.create("b").unwrap();
        a.write_at(0, &[1; 1000]).unwrap();
        assert_eq!(disk.used(), 1000);
        assert_eq!(disk.room(), None);
        disk.set_room(Some(300));
        assert_eq!(disk.room(), Some(300));

        // A write that needs more takes what fits, and fails.
        let refused = b.write_at(0, &[2; 500]).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::StorageFull);
        assert_eq!(b.len().unwrap(), 300);
        assert_eq!(disk.room(), Some(0));
        // No file can grow, by a write, an append or a resize.
        assert!(a.write_at(1000, &[1]).is_err());
        assert_eq!(
            a.set_len(1001).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        a.begin_write_sync(1000, vec![1; 10]).unwrap();
        clock.advance(1);
        let (_, result) = a.poll_write_sync().unwrap();
        assert!(result.unwrap_err().to_string().contains("full"));
        assert_eq!(a.len().unwrap(), 1000);
        // Writing over what is there needs no room.
        a.write_at(0, &[3; 1000]).unwrap();
        a.set_len(1000).unwrap();
        // Creating an empty file needs none either.
        drop(dir.create("c").unwrap());
        let stats = disk.stats();
        assert_eq!(stats.no_room, 4);
        assert_eq!(stats.failed_writes, 3);
        assert_eq!(disk.stats_in("p").no_room, 4);
    }

    #[test]
    fn room_comes_back_when_a_file_goes_or_gets_shorter_or_room_is_made() {
        let (disk, _) = disk(6);
        let dir = disk.dir("p");
        let mut a = dir.create("a").unwrap();
        let mut b = dir.create("b").unwrap();
        a.write_at(0, &[1; 600]).unwrap();
        b.write_at(0, &[2; 400]).unwrap();
        disk.set_room(Some(0));
        assert!(a.write_at(600, &[1]).is_err());

        b.set_len(100).unwrap();
        assert_eq!(disk.room(), Some(300));
        dir.remove("b").unwrap();
        assert_eq!(disk.room(), Some(400));
        a.write_at(600, &[1; 400]).unwrap();
        assert!(a.write_at(1000, &[1]).is_err());

        // A file put in the place of another frees what that one held.
        let mut c = dir.create("c").unwrap();
        dir.rename("c", "a").unwrap();
        assert_eq!(disk.used(), 0);
        c.write_at(0, &[3; 1000]).unwrap();
        assert!(c.write_at(1000, &[3]).is_err());

        // A second name takes no room, and the file goes with its last one.
        dir.subdir("s").unwrap();
        dir.link_into("a", "s", "a2").unwrap();
        assert_eq!(disk.used(), 1000);
        dir.remove("a").unwrap();
        assert_eq!(disk.used(), 1000);
        disk.dir("p/s").remove("a2").unwrap();
        assert_eq!(disk.used(), 0);

        disk.set_room(None);
        assert_eq!(disk.room(), None);
        dir.create("d").unwrap().write_at(0, &[4; 5000]).unwrap();
    }

    #[test]
    fn after_a_crash_the_room_taken_is_that_of_the_files_it_left() {
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..50 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let mut a = dir.create("a").unwrap();
            a.write_at(0, &[1; 800]).unwrap();
            a.sync().unwrap();
            dir.sync().unwrap();
            // Not synced: more of that file, its removal, and another file.
            a.write_at(800, &[1; 2000]).unwrap();
            dir.remove("a").unwrap();
            dir.create("b").unwrap().write_at(0, &[2; 300]).unwrap();
            assert_eq!(disk.used(), 300);
            disk.crash();
            let dir = disk.dir("p");
            let held: u64 = dir
                .list()
                .unwrap()
                .iter()
                .map(|name| dir.open(name).unwrap().len().unwrap())
                .sum();
            assert_eq!(disk.used(), held, "seed {seed}");
            seen.insert(held);
        }
        assert!(seen.len() > 3, "the crashes left {seen:?}");
    }

    #[test]
    fn a_disk_turns_out_full_by_chance_when_the_faults_say_so_and_stays_full() {
        let mut filled = 0;
        for seed in 0..50 {
            let (disk, _) = disk(seed);
            disk.set_faults(Faults {
                full: (1, 40),
                ..Faults::default()
            });
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            let mut at = 0;
            while at < 40 * 512 {
                if let Err(e) = f.write_at(at, &[9; 512]) {
                    assert_eq!(e.kind(), io::ErrorKind::StorageFull);
                    break;
                }
                at += 512;
            }
            if at == 40 * 512 {
                assert_eq!(disk.room(), None, "seed {seed}");
                continue;
            }
            filled += 1;
            // Less than the write needed made it, and nothing more will.
            let len = f.len().unwrap();
            assert!(len >= at && len < at + 512, "seed {seed}: {len} at {at}");
            assert_eq!(disk.room(), Some(0), "seed {seed}");
            assert!(f.write_at(len, &[9]).is_err());
            assert!(dir.create("b").unwrap().write_at(0, &[9]).is_err());
            // Until there is room again.
            disk.set_faults(Faults::default());
            disk.set_room(None);
            f.write_at(len, &[9; 512]).unwrap();
        }
        assert!(filled > 15 && filled < 48, "{filled} of 50 disks filled up");
    }

    /// A disk on which a crash loses every write that was not synced and
    /// forgets nothing else by chance, with `faults` on top.
    fn losing(seed: u64, faults: Faults) -> (SimDisk, SimClock) {
        let (disk, clock) = disk(seed);
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..faults
        });
        (disk, clock)
    }

    /// Makes the file `name` in `dir` with `content`, and syncs the file
    /// and `dir`.
    fn durable_file(dir: &Arc<dyn Dir>, name: &str, content: &[u8]) {
        let mut f = dir.create(name).unwrap();
        f.write_at(0, content).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();
    }

    /// A disk that keeps nothing unsynced of file writes at a crash, whose
    /// write-and-syncs and directory syncs begun take 1 µs, with the file `a`
    /// durable in the directory `d` and renamed to `b` since its last sync.
    fn renamed_unsynced(seed: u64) -> (SimDisk, SimClock, Arc<dyn Dir>) {
        let (disk, clock) = losing(
            seed,
            Faults {
                latency: (1_000, 1_000),
                ..Faults::default()
            },
        );
        let dir = disk.dir("d");
        durable_file(&dir, "a", &[1; 10]);
        dir.rename("a", "b").unwrap();
        (disk, clock, dir)
    }

    #[test]
    fn a_directory_sync_begun_is_done_by_the_first_poll_once_its_time_has_come_and_not_before() {
        let (disk, clock, dir) = renamed_unsynced(3);
        let synced = disk.stats().dir_syncs;
        let mut sync = dir.begin_sync();
        assert!(sync.poll().is_none(), "its time has not come");
        assert_eq!(disk.stats().dir_syncs, synced, "nothing synced yet");
        assert_eq!(disk.durable_names("d"), vec!["a"]);
        clock.advance(1_000);
        assert!(sync.poll().expect("its time has come").is_ok());
        assert!(sync.poll().is_none(), "told once");
        assert_eq!(disk.stats().dir_syncs, synced + 1);
        assert_eq!(disk.durable_names("d"), vec!["b"]);
        disk.crash();
        assert_eq!(
            disk.read_file("d", "b"),
            Some(vec![1; 10]),
            "renamed for good"
        );
        assert_eq!(disk.read_file("d", "a"), None);
    }

    #[test]
    fn a_directory_sync_not_done_at_a_crash_saves_nothing_and_fails_when_polled() {
        let mut lost = 0;
        for seed in 0..100 {
            let (disk, clock, dir) = renamed_unsynced(seed);
            let synced = disk.stats().dir_syncs;
            let mut sync = dir.begin_sync();
            assert_eq!(disk.durable_names("d"), vec!["a"]);
            disk.crash();
            clock.advance(1_000);
            assert!(sync.poll().expect("told at once").is_err());
            assert!(sync.poll().is_none(), "told once");
            assert_eq!(disk.stats().dir_syncs, synced, "never synced");
            match (disk.read_file("d", "a"), disk.read_file("d", "b")) {
                (Some(a), None) => {
                    assert_eq!(a, vec![1; 10]);
                    lost += 1;
                }
                (None, Some(b)) => assert_eq!(b, vec![1; 10]),
                other => panic!("seed {seed}: unexpected names after crash: {other:?}"),
            }
        }
        assert!(
            lost > 0 && lost < 100,
            "an unsynced rename survives only sometimes: lost {lost} of 100"
        );
    }

    #[test]
    fn a_directory_sync_begun_that_fails_fails_when_done_and_leaves_its_changes_in_doubt() {
        let mut lost = 0;
        for seed in 0..100 {
            let (disk, clock, dir) = renamed_unsynced(seed);
            disk.set_faults(Faults {
                latency: (1_000, 1_000),
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                dir_sync_fail: (1, 1),
                ..Faults::default()
            });
            let mut sync = dir.begin_sync();
            assert!(sync.poll().is_none(), "its time has not come");
            clock.advance(1_000);
            assert!(sync.poll().expect("its time has come").is_err());
            assert!(sync.poll().is_none(), "told once");
            disk.set_faults(Faults::default());
            dir.sync().unwrap();
            disk.crash();
            if disk.read_file("d", "a") == Some(vec![1; 10]) {
                assert_eq!(disk.read_file("d", "b"), None);
                lost += 1;
            } else {
                assert_eq!(disk.read_file("d", "b"), Some(vec![1; 10]));
            }
        }
        assert!(
            lost > 0 && lost < 100,
            "a rename covered by a failed sync stays in doubt: lost {lost} of 100"
        );
    }

    #[test]
    fn a_directory_made_in_one_not_synced_since_is_lost_at_a_crash_with_all_that_is_in_it() {
        let (disk, _) = losing(
            1,
            Faults {
                crash_lose_dir: (1, 1),
                ..Faults::default()
            },
        );
        let root = disk.dir("data");
        let part = root.subdir("p0").unwrap();
        let log = part.subdir("log").unwrap();
        // Everything in the new directories is synced, and they are
        // themselves; the directory they were made in is not.
        durable_file(&log, "seg", &[7; 100]);
        durable_file(&part, "meta", &[8; 10]);
        assert!(disk.is_dir("data/p0") && disk.is_dir("data/p0/log"));
        disk.crash();
        assert!(disk.is_dir("data"));
        assert!(!disk.is_dir("data/p0") && !disk.is_dir("data/p0/log"));
        assert_eq!(disk.stats().lost_dirs, 2);
        assert_eq!(disk.read_file("data/p0/log", "seg"), None);
        assert_eq!(disk.used(), 0);
        // A handle from before finds nothing there.
        for gone in [&part, &log] {
            assert_eq!(gone.list().unwrap_err().kind(), io::ErrorKind::NotFound);
            assert_eq!(gone.sync().unwrap_err().kind(), io::ErrorKind::NotFound);
            assert_eq!(
                gone.create("x").err().map(|e| e.kind()),
                Some(io::ErrorKind::NotFound)
            );
            assert!(!gone.exists("seg").unwrap());
        }
        assert_eq!(
            log.subdir("deeper").err().map(|e| e.kind()),
            Some(io::ErrorKind::NotFound)
        );
        // Made again, it is empty.
        let again = root.subdir("p0").unwrap().subdir("log").unwrap();
        assert_eq!(again.list().unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_directory_is_durable_once_the_one_it_was_made_in_is_synced_and_not_before() {
        let (disk, _) = losing(
            2,
            Faults {
                crash_lose_dir: (1, 1),
                ..Faults::default()
            },
        );
        let root = disk.dir("data");
        let part = root.subdir("p0").unwrap();
        root.sync().unwrap();
        let log = part.subdir("log").unwrap();
        let snap = part.subdir("snap").unwrap();
        durable_file(&part, "meta", &[8; 10]);
        durable_file(&log, "seg", &[7; 100]);
        // The sync of `p0` above came after `log` was made and before
        // `snap` got its file: both are durable. One made after it is not.
        let late = part.subdir("late").unwrap();
        durable_file(&late, "seg", &[6; 50]);
        durable_file(&snap, "s", &[5; 5]);
        disk.crash();
        assert!(disk.is_dir("data/p0") && disk.is_dir("data/p0/log"));
        assert!(disk.is_dir("data/p0/snap"));
        assert!(!disk.is_dir("data/p0/late"));
        assert_eq!(disk.read_file("data/p0/log", "seg"), Some(vec![7; 100]));
        assert_eq!(disk.read_file("data/p0/snap", "s"), Some(vec![5; 5]));
        assert_eq!(disk.read_file("data/p0", "meta"), Some(vec![8; 10]));
        assert_eq!(disk.stats().lost_dirs, 1);
        assert_eq!(disk.used(), 115);
        // What a crash left is durable: the next one takes nothing.
        disk.crash();
        assert!(disk.is_dir("data/p0/log"));
        assert_eq!(disk.stats().lost_dirs, 1);
    }

    #[test]
    fn no_directory_is_lost_while_the_fault_is_none_and_one_from_the_disk_itself_never_is() {
        for seed in 0..20 {
            let (disk, _) = disk(seed);
            let root = disk.dir("data");
            let sub = root.subdir("p0").unwrap();
            durable_file(&sub, "seg", &[7; 100]);
            disk.crash();
            assert!(disk.is_dir("data/p0"), "seed {seed}");
            assert_eq!(disk.read_file("data/p0", "seg"), Some(vec![7; 100]));
            // One made by the disk, under another or not, is there from the
            // start.
            disk.set_faults(Faults {
                crash_lose_dir: (1, 1),
                ..Faults::default()
            });
            let made = disk.dir("data/made");
            durable_file(&made, "seg", &[7; 100]);
            disk.crash();
            assert!(disk.is_dir("data/made") && disk.is_dir("data/p0"));
            assert_eq!(disk.stats().lost_dirs, 0, "seed {seed}");
        }
    }

    #[test]
    fn new_directories_are_lost_by_chance_each_on_its_own_and_one_goes_with_the_one_above_it() {
        let (mut first, mut second, mut one_only) = (0, 0, 0);
        for seed in 0..200 {
            let (disk, _) = disk(seed);
            disk.set_faults(Faults {
                crash_lose_dir: (1, 2),
                ..Faults::default()
            });
            let root = disk.dir("data");
            let a = root.subdir("a").unwrap();
            root.subdir("b").unwrap();
            a.subdir("deep").unwrap();
            // The one under `a` is durable in `a`, and still goes with it.
            a.sync().unwrap();
            disk.crash();
            let (a, b) = (disk.is_dir("data/a"), disk.is_dir("data/b"));
            assert_eq!(disk.is_dir("data/a/deep"), a, "seed {seed}");
            first += u32::from(!a);
            second += u32::from(!b);
            one_only += u32::from(a != b);
            let lost = u64::from(!a) * 2 + u64::from(!b);
            assert_eq!(disk.stats().lost_dirs, lost, "seed {seed}");
        }
        for (what, n) in [("first", first), ("second", second), ("one", one_only)] {
            assert!(n > 60 && n < 140, "the {what} was lost in {n} of 200 seeds");
        }
    }

    #[test]
    fn a_failed_sync_of_the_directory_above_settles_a_new_one_and_a_later_sync_does_not_save_it() {
        let mut lost = 0;
        for seed in 0..100 {
            let (disk, _) = disk(seed);
            disk.set_faults(Faults {
                crash_lose_dir: (1, 2),
                ..Faults::default()
            });
            let root = disk.dir("data");
            let sub = root.subdir("p0").unwrap();
            durable_file(&sub, "seg", &[7; 100]);
            disk.fail_next_dir_syncs_in("data", 1);
            assert!(root.sync().is_err());
            // The second sync succeeds, and says nothing about `p0`.
            root.sync().unwrap();
            // One made after the failure is saved by it.
            let after = root.subdir("p1").unwrap();
            durable_file(&after, "seg", &[7; 100]);
            root.sync().unwrap();
            // Settled at the failure: the crash itself decides nothing.
            disk.set_faults(Faults::default());
            disk.crash();
            assert!(disk.is_dir("data/p1"), "seed {seed}");
            lost += u32::from(!disk.is_dir("data/p0"));
        }
        assert!(lost > 25 && lost < 75, "lost in {lost} of 100 seeds");
    }

    #[test]
    fn a_file_with_a_name_outside_a_lost_directory_lives_on_under_that_name() {
        let (disk, _) = losing(
            3,
            Faults {
                crash_lose_dir: (1, 1),
                ..Faults::default()
            },
        );
        let root = disk.dir("data");
        durable_file(&root, "blob", &[4; 64]);
        let sub = root.subdir("pinned").unwrap();
        root.link_into("blob", "pinned", "b1").unwrap();
        sub.sync().unwrap();
        assert_eq!(disk.read_file("data/pinned", "b1"), Some(vec![4; 64]));
        disk.crash();
        assert!(!disk.is_dir("data/pinned"));
        assert_eq!(disk.read_file("data", "blob"), Some(vec![4; 64]));
        assert_eq!(disk.used(), 64);
    }

    #[test]
    fn a_crash_of_the_process_alone_keeps_every_write_and_every_name_and_kills_every_handle() {
        let (disk, _) = losing(4, Faults::default());
        let dir = disk.dir("p");
        durable_file(&dir, "old", &[1; 10]);
        let mut old = dir.open("old").unwrap();
        old.write_at(10, &[2; 10]).unwrap();
        let mut new = dir.create("new").unwrap();
        new.write_at(0, &[3; 30]).unwrap();
        dir.rename("old", "moved").unwrap();
        let sub = dir.subdir("q").unwrap();
        disk.crash_process();
        assert_eq!(disk.stats().crashes, 1);
        assert_eq!(disk.stats().process_crashes, 1);
        assert!(old.write_at(0, &[9]).is_err());
        assert!(new.len().is_err());
        // Everything is there, synced or not.
        assert_eq!(dir.list().unwrap(), ["moved", "new"]);
        let mut both = vec![1; 10];
        both.extend([2; 10]);
        assert_eq!(disk.read_file("p", "moved"), Some(both));
        assert_eq!(disk.read_file("p", "new"), Some(vec![3; 30]));
        assert_eq!(sub.list().unwrap(), Vec::<String>::new());
        assert_eq!(disk.used(), 50);
        // And no more durable than it was: the machine can still lose it.
        assert_eq!(disk.durable_names("p"), ["old"]);
        disk.crash();
        assert_eq!(disk.stats().process_crashes, 1);
        // The names are kept or forgotten as ever; the bytes that were not
        // synced are gone under whichever name is left.
        let name = if dir.exists("old").unwrap() {
            "old"
        } else {
            "moved"
        };
        assert_eq!(disk.read_file("p", name), Some(vec![1; 10]));
        if let Some(new) = disk.read_file("p", "new") {
            assert_eq!(new, Vec::<u8>::new());
        }
        assert!(disk.is_dir("p/q"));
    }

    #[test]
    fn a_wiped_directory_holds_no_name_at_any_later_crash_and_the_directories_under_it_are_gone() {
        let (disk, _) = losing(7, Faults::default());
        let dir = disk.dir("p");
        let other = disk.dir("o");
        durable_file(&dir, "old", &[1; 10]);
        durable_file(&other, "kept", &[2; 10]);
        dir.remove("old").unwrap();
        drop(dir.create("new").unwrap());
        let sub = dir.subdir("q").unwrap();
        drop(sub.create("in").unwrap());
        disk.crash_process();
        // The removal is not durable: the name is in the durable view alone.
        assert_eq!(dir.list().unwrap(), ["new"]);
        assert_eq!(disk.durable_names("p"), ["old"]);
        disk.wipe("p");
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        assert_eq!(disk.durable_names("p"), Vec::<String>::new());
        assert!(!disk.is_dir("p/q"));
        disk.crash();
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        assert_eq!(other.list().unwrap(), ["kept"]);
        assert_eq!(disk.read_file("o", "kept"), Some(vec![2; 10]));
        // The directory is there to be used again.
        durable_file(&dir, "again", &[3; 4]);
        disk.crash();
        assert_eq!(disk.read_file("p", "again"), Some(vec![3; 4]));
    }

    #[test]
    fn what_a_crash_of_the_process_left_in_the_cache_is_durable_once_it_is_synced() {
        let (disk, _) = losing(5, Faults::default());
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, &[3; 30]).unwrap();
        disk.crash_process();
        let mut f = dir.open("a").unwrap();
        assert_eq!(f.len().unwrap(), 30);
        f.sync().unwrap();
        dir.sync().unwrap();
        disk.crash();
        assert_eq!(disk.read_file("p", "a"), Some(vec![3; 30]));
    }

    #[test]
    fn a_write_and_sync_cut_off_by_a_crash_of_the_process_is_durable_only_if_its_time_had_come() {
        for in_time in [false, true] {
            let (disk, clock) = losing(
                6,
                Faults {
                    latency: (1_000, 1_000),
                    ..Faults::default()
                },
            );
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            dir.sync().unwrap();
            f.begin_write_sync(0, vec![5; 40]).unwrap();
            clock.advance(if in_time { 1_000 } else { 999 });
            disk.crash_process();
            assert!(f.poll_write_sync().is_none());
            // The write reached the cache either way, and the file is free
            // for the next handle.
            assert_eq!(disk.read_file("p", "a"), Some(vec![5; 40]));
            let mut again = dir.open("a").unwrap();
            again.begin_write_sync(40, vec![6; 8]).unwrap();
            disk.crash();
            let left = disk.read_file("p", "a").unwrap();
            assert_eq!(left, if in_time { vec![5; 40] } else { vec![] });
        }
    }

    #[test]
    fn crashes_are_of_the_process_alone_by_chance_when_the_faults_say_so() {
        let (disk, _) = disk(7);
        disk.set_faults(Faults {
            crash_keep_cache: (1, 3),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        let mut kept = 0;
        for i in 0..300u64 {
            let name = format!("f{i}");
            let mut f = dir.create(&name).unwrap();
            f.write_at(0, &[1; 8]).unwrap();
            dir.sync().unwrap();
            let before = disk.stats().process_crashes;
            disk.crash();
            let process = disk.stats().process_crashes > before;
            if process {
                // Nothing was lost or torn.
                assert_eq!(disk.read_file("p", &name), Some(vec![1; 8]));
                kept += 1;
            }
            assert!(f.len().is_err());
        }
        assert_eq!(disk.stats().crashes, 300);
        assert_eq!(disk.stats().process_crashes, kept);
        assert!(kept > 60 && kept < 140, "{kept} of 300 crashes");
    }

    /// What a crash that tears every write by blocks leaves of a file of
    /// two blocks of sevens, synced, into which `len` eights were written at
    /// `offset` and not synced. Also how many blocks the disk says were left
    /// as noise.
    fn after_torn_block(seed: u64, offset: u64, len: usize) -> (Vec<u8>, u64) {
        let (disk, _) = disk(seed);
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            crash_tear_block: (1, 1),
            ..Faults::default()
        });
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 2 * BLOCK]);
        let mut f = dir.open("a").unwrap();
        f.write_at(offset, &vec![8; len]).unwrap();
        disk.crash();
        (disk.read_file("p", "a").unwrap(), disk.stats().torn_blocks)
    }

    #[test]
    fn a_torn_write_can_leave_a_whole_block_as_noise_with_what_else_it_held() {
        let (mut new, mut old, mut noise) = (0, 0, 0);
        for seed in 0..90 {
            // The second half of the first kilobyte, as the second copy of
            // a superblock that has its first copy before it.
            let (left, torn) = after_torn_block(seed, 512, 512);
            assert_eq!(left.len(), 2 * BLOCK);
            // The block after is never touched.
            assert_eq!(left[BLOCK..], [7; BLOCK], "seed {seed}");
            let mut written = vec![7; BLOCK];
            written[512..1024].fill(8);
            if left[..BLOCK] == written {
                new += 1;
                assert_eq!(torn, 0);
            } else if left[..BLOCK] == [7; BLOCK] {
                old += 1;
                assert_eq!(torn, 0);
            } else {
                noise += 1;
                assert_eq!(torn, 1);
                // Nothing of the block is left: not what the write did not
                // cover before it, nor after it.
                assert_ne!(left[..512], [7; 512], "seed {seed}");
                assert_ne!(left[1024..BLOCK], [7; BLOCK - 1024], "seed {seed}");
            }
        }
        for (what, n) in [("new", new), ("old", old), ("noise", noise)] {
            assert!(n >= 15, "the block was left {what} in {n} of 90 seeds");
        }
    }

    #[test]
    fn a_write_over_several_blocks_is_torn_block_by_block_and_no_further_than_the_file_reaches() {
        let mut shapes = std::collections::HashSet::new();
        for seed in 0..60 {
            // From the middle of the first block to the middle of a third
            // one that the file does not have yet.
            let (left, torn) = after_torn_block(seed, 2048, 2 * BLOCK);
            assert!(left.len() <= 2 * BLOCK + 2048, "seed {seed}");
            let mut shape = [0u8; 3];
            let mut noisy = 0;
            for (i, kind) in shape.iter_mut().enumerate() {
                let from = (i * BLOCK).min(left.len());
                let to = ((i + 1) * BLOCK).min(left.len());
                let block = &left[from..to];
                let before = if i < 2 { 7 } else { 0 };
                let (wrote_from, wrote_to) = (from.max(2048), to.min(2 * BLOCK + 2048));
                let mut written = vec![before; to - from];
                written[wrote_from - from..wrote_to - from].fill(8);
                *kind = if block == written {
                    1
                } else if block.iter().all(|b| *b == before) {
                    0
                } else {
                    noisy += 1;
                    2
                };
            }
            assert_eq!(torn, noisy, "seed {seed}: {shape:?}");
            shapes.insert(shape);
        }
        assert!(
            shapes.len() >= 12,
            "only {} shapes: {shapes:?}",
            shapes.len()
        );
    }

    #[test]
    fn a_torn_write_is_torn_by_sectors_unless_the_faults_say_by_blocks() {
        for seed in 0..40 {
            let (disk, _) = disk(seed);
            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                crash_scramble: (0, 1),
                ..Faults::default()
            });
            let dir = disk.dir("p");
            durable_file(&dir, "a", &[7; 2 * BLOCK]);
            let mut f = dir.open("a").unwrap();
            f.write_at(512, &[8; 512]).unwrap();
            disk.crash();
            let left = disk.read_file("p", "a").unwrap();
            assert_eq!(left[..512], [7; 512], "seed {seed}");
            assert_eq!(left[1024..], [7; 2 * BLOCK - 1024], "seed {seed}");
            assert_eq!(disk.stats().torn_blocks, 0);
        }
    }

    #[test]
    fn a_read_made_to_fail_changes_nothing_and_the_next_one_reads_what_is_there() {
        let (disk, _) = disk(2);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 1024]);
        let f = dir.open("a").unwrap();
        disk.fail_next_reads_in("p", 1);
        let mut buf = [0u8; 1024];
        assert!(f.read_at(0, &mut buf).is_err());
        assert_eq!(f.read_at(0, &mut buf).unwrap(), 1024);
        assert_eq!(buf, [7; 1024]);
        assert_eq!(disk.stats().failed_reads, 1);
        assert_eq!(disk.stats_in("p").failed_reads, 1);
        assert_eq!(disk.stats().damage(), 0);
        // A read in another directory is not struck by a failure aimed here.
        let other = disk.dir("q");
        durable_file(&other, "b", &[1; 16]);
        disk.fail_next_reads_in("p", 1);
        let mut small = [0u8; 16];
        assert_eq!(other.open("b").unwrap().read_at(0, &mut small).unwrap(), 16);
        assert!(f.read_at(0, &mut buf).is_err());
    }

    #[test]
    fn fail_write_of_counts_only_writes_to_that_file_and_offset() {
        let mut partial = 0u32;
        for seed in 0..32 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            let mut target = dir.create("target").unwrap();
            let mut other = dir.create("other").unwrap();
            target.write_at(0, &[0x11; 64]).unwrap();
            disk.fail_write_of("p", "target", 0, 1);
            // Writes to another file or another offset do not consume skip.
            other.write_at(0, &[0x22; 64]).unwrap();
            target.write_at(4096, &[0x33; 64]).unwrap();
            // First write to target at offset 0 is skipped (succeeds).
            target.write_at(0, &[0x44; 64]).unwrap();
            // Second write to target at offset 0 fails partway.
            assert!(target.write_at(0, &[0x55; 64]).is_err());
            let mut buf = [0u8; 64];
            assert_eq!(target.read_at(0, &mut buf).unwrap(), 64);
            if buf != [0x44; 64] && buf != [0x55; 64] {
                partial += 1;
            }
            // Hook is one-shot; the following write succeeds.
            target.write_at(0, &[0x66; 64]).unwrap();
        }
        assert!(partial > 0, "no failed write left a partial prefix");
    }

    #[test]
    fn fail_read_of_counts_only_reads_of_that_file() {
        let (disk, _) = disk(9);
        let dir = disk.dir("p");
        durable_file(&dir, "target", &[7; 64]);
        durable_file(&dir, "other", &[9; 64]);
        let target = dir.open("target").unwrap();
        let other = dir.open("other").unwrap();
        disk.fail_read_of("p", "target", 1);
        let mut buf = [0u8; 64];
        assert_eq!(other.read_at(0, &mut buf).unwrap(), 64);
        assert_eq!(target.read_at(0, &mut buf).unwrap(), 64);
        assert!(target.read_at(0, &mut buf).is_err());
        assert_eq!(target.read_at(0, &mut buf).unwrap(), 64);
        assert_eq!(buf, [7; 64]);
    }

    #[test]
    fn reads_fail_by_chance_when_the_faults_say_so_and_never_undisturbed() {
        let (disk, _) = disk(5);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 64]);
        disk.set_faults(Faults {
            read_fail: (1, 4),
            ..Faults::default()
        });
        let f = dir.open("a").unwrap();
        let mut buf = [0u8; 64];
        let failed = (0..200).filter(|_| f.read_at(0, &mut buf).is_err()).count();
        assert!(failed > 20 && failed < 90, "{failed} of 200 reads failed");
        assert_eq!(disk.stats().failed_reads, failed as u64);
        disk.undisturbed(|| {
            for _ in 0..200 {
                f.read_at(0, &mut buf).unwrap();
            }
        });
        assert_eq!(disk.stats().failed_reads, failed as u64);
        assert_eq!(buf, [7; 64]);
    }

    #[test]
    fn a_read_the_disk_cuts_short_still_fills_the_buffer_or_stops_at_the_end_of_the_file() {
        let (disk, _) = disk(6);
        let dir = disk.dir("p");
        let bytes: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 253) as u8).collect();
        durable_file(&dir, "a", &bytes);
        disk.set_faults(Faults {
            short_read: (1, 2),
            stall: (1, 9),
            read_fail: (0, 1),
            ..Faults::default()
        });
        let f = dir.open("a").unwrap();
        let mut rng = Rng::new(17);
        for _ in 0..2000 {
            let offset = rng.below(21_000);
            let len = rng.below(5000) as usize;
            let mut buf = vec![0xa5u8; len];
            let n = f.read_at(offset, &mut buf).unwrap();
            let start = (offset as usize).min(bytes.len());
            let there = len.min(bytes.len() - start);
            assert_eq!(n, there, "a read of {len} bytes at {offset}");
            assert_eq!(buf[..n], bytes[start..start + n], "a read at {offset}");
        }
        let cut = disk.stats().short_reads;
        assert!(cut > 600, "only {cut} of 2000 reads were cut short");
        disk.undisturbed(|| {
            let mut buf = vec![0u8; 5000];
            for _ in 0..200 {
                assert_eq!(f.read_at(100, &mut buf).unwrap(), 5000);
            }
        });
        assert_eq!(disk.stats().short_reads, cut);
    }

    /// The bits in which `left` differs from `right`.
    fn flipped(left: &[u8], right: &[u8]) -> u32 {
        assert_eq!(left.len(), right.len());
        left.iter()
            .zip(right)
            .map(|(a, b)| (a ^ b).count_ones())
            .sum()
    }

    #[test]
    fn a_bit_that_rots_under_a_read_stays_flipped_in_the_cache_on_the_medium_and_in_what_is_on_its_way()
     {
        let mut in_the_write = 0;
        for seed in 0..40 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            durable_file(&dir, "a", &[7; 1024]);
            let mut f = dir.open("a").unwrap();
            // The first half is written again and not synced yet.
            f.write_at(0, &[8; 512]).unwrap();
            let mut meant = vec![7u8; 1024];
            meant[..512].fill(8);

            disk.set_faults(Faults {
                rot: (1, 1),
                ..Faults::default()
            });
            let mut read = [0u8; 1024];
            assert_eq!(f.read_at(0, &mut read).unwrap(), 1024);
            assert_eq!(flipped(&read, &meant), 1, "seed {seed}");
            assert_eq!(disk.stats().rotted_bits, 1);
            assert_eq!(disk.stats().damage(), 1);
            // No bit flips under a read that is made undisturbed.
            let mut again = [0u8; 1024];
            disk.undisturbed(|| f.read_at(0, &mut again).unwrap());
            assert_eq!(again, read, "seed {seed}");
            disk.set_faults(Faults {
                crash_keep: (1, 1),
                crash_tear: (0, 1),
                ..Faults::default()
            });

            // Neither the sync of the write nor a crash brings the bit back.
            let at = read.iter().zip(&meant).position(|(a, b)| a != b).unwrap();
            in_the_write += u32::from(at < 512);
            f.sync().unwrap();
            disk.crash();
            let left = disk.read_file("p", "a").unwrap();
            assert_eq!(left, read, "seed {seed}");
        }
        assert!(
            (8..=32).contains(&in_the_write),
            "the bit was in the write on its way in {in_the_write} of 40 seeds"
        );
    }

    #[test]
    fn a_bit_that_rots_where_nothing_was_written_since_is_flipped_on_the_medium_after_a_crash() {
        let (disk, _) = disk(3);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 1024]);
        disk.set_faults(Faults {
            rot: (1, 1),
            ..Faults::default()
        });
        let f = dir.open("a").unwrap();
        let mut read = [0u8; 100];
        // A read past the end of the file reads nothing, and nothing rots.
        assert_eq!(f.read_at(1024, &mut read).unwrap(), 0);
        assert_eq!(disk.stats().rotted_bits, 0);
        assert_eq!(f.read_at(200, &mut read).unwrap(), 100);
        assert_eq!(flipped(&read, &[7; 100]), 1);
        disk.set_faults(Faults::default());
        disk.crash();
        let left = disk.read_file("p", "a").unwrap();
        assert_eq!(left[200..300], read);
        assert_eq!(flipped(&left, &[7; 1024]), 1);
    }

    #[test]
    fn a_write_the_disk_loses_is_reported_durable_and_is_gone_after_a_crash_of_the_machine() {
        let (disk, _) = disk(1);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 1024]);
        disk.set_faults(Faults {
            lost_write: (1, 1),
            ..Faults::default()
        });
        let mut f = dir.open("a").unwrap();
        f.write_at(0, &[8; 512]).unwrap();
        f.sync().unwrap();
        assert_eq!(disk.stats().lost_writes, 1);
        assert_eq!(disk.stats_in("p").lost_writes, 1);
        assert_eq!(disk.stats().damage(), 1);
        // The cache shows the write, also to a process that starts again.
        let mut read = [0u8; 512];
        f.read_at(0, &mut read).unwrap();
        assert_eq!(read, [8; 512]);
        disk.crash_process();
        assert_eq!(disk.read_file("p", "a").unwrap()[..512], [8; 512]);
        // The medium never had it.
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), [7; 1024]);
    }

    #[test]
    fn a_write_and_sync_the_disk_loses_completes_without_an_error() {
        let (disk, clock) = disk(1);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 1024]);
        disk.set_faults(Faults {
            lost_write: (1, 1),
            ..Faults::default()
        });
        let mut f = dir.open("a").unwrap();
        f.begin_write_sync(0, vec![8; 512]).unwrap();
        let result = loop {
            if let Some((_, result)) = f.poll_write_sync() {
                break result;
            }
            clock.advance(1_000_000);
        };
        result.unwrap();
        assert_eq!(disk.stats().lost_writes, 1);
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), [7; 1024]);
    }

    #[test]
    fn a_misdirected_write_lands_whole_sectors_away_and_leaves_its_own_place_as_it_was() {
        let mut places = std::collections::HashSet::new();
        for seed in 0..40 {
            let (disk, _) = disk(seed);
            let dir = disk.dir("p");
            durable_file(&dir, "a", &[7; 8 * SECTOR]);
            disk.set_faults(Faults {
                misdirected_write: (1, 1),
                ..Faults::default()
            });
            let mut f = dir.open("a").unwrap();
            // A hundred bytes, ten bytes into the third sector.
            let own = 2 * SECTOR + 10;
            f.write_at(own as u64, &[8; 100]).unwrap();
            f.sync().unwrap();
            assert_eq!(disk.stats().misdirected_writes, 1);
            assert_eq!(disk.stats().damage(), 1);
            assert_eq!(
                disk.read_file("p", "a").unwrap()[own..own + 100],
                [8; 100],
                "the cache shows the write where it belongs"
            );
            disk.crash();
            let left = disk.read_file("p", "a").unwrap();
            assert_eq!(left.len(), 8 * SECTOR);
            let at = left.iter().position(|b| *b == 8).expect("it is somewhere");
            assert_ne!(at, own, "seed {seed}");
            assert_eq!(at % SECTOR, 10, "seed {seed}: at {at}");
            let mut expect = vec![7u8; 8 * SECTOR];
            expect[at..at + 100].fill(8);
            assert_eq!(left, expect, "seed {seed}");
            places.insert(at / SECTOR);
        }
        assert!(places.len() >= 5, "only at sectors {places:?}");
    }

    #[test]
    fn a_misdirected_write_with_no_other_place_in_its_file_is_lost() {
        let (disk, _) = disk(6);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; SECTOR]);
        disk.set_faults(Faults {
            misdirected_write: (1, 1),
            ..Faults::default()
        });
        let mut f = dir.open("a").unwrap();
        f.write_at(0, &[8; SECTOR]).unwrap();
        f.sync().unwrap();
        assert_eq!(disk.stats().misdirected_writes, 0);
        assert_eq!(disk.stats().lost_writes, 1);
        disk.crash();
        assert_eq!(disk.read_file("p", "a").unwrap(), [7; SECTOR]);
    }

    #[test]
    fn a_disk_that_lies_keeps_what_is_written_and_synced_undisturbed() {
        let (disk, _) = disk(8);
        let dir = disk.dir("p");
        disk.set_faults(Faults {
            lost_write: (1, 2),
            misdirected_write: (1, 1),
            rot: (1, 1),
            read_fail: (1, 1),
            ..Faults::default()
        });
        disk.undisturbed(|| {
            durable_file(&dir, "a", &[7; 4 * SECTOR]);
            let mut f = dir.open("a").unwrap();
            f.write_at(SECTOR as u64, &[8; SECTOR]).unwrap();
            f.sync().unwrap();
            let mut read = [0u8; SECTOR];
            assert_eq!(f.read_at(SECTOR as u64, &mut read).unwrap(), SECTOR);
            assert_eq!(read, [8; SECTOR]);
        });
        assert_eq!(disk.stats().damage(), 0);
        assert_eq!(disk.stats().failed_reads, 0);
        disk.set_faults(Faults::default());
        disk.crash();
        let left = disk.read_file("p", "a").unwrap();
        assert_eq!(left[..SECTOR], [7; SECTOR]);
        assert_eq!(left[SECTOR..2 * SECTOR], [8; SECTOR]);
    }

    #[test]
    fn a_call_that_stalls_does_its_work_and_returns_with_the_clock_later() {
        let (disk, clock) = disk(4);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 64]);
        disk.set_faults(Faults {
            stall: (1, 1),
            stall_for: (2_000_000, 3_000_000),
            ..Faults::default()
        });
        let mut f = dir.open("a").unwrap();
        let mut buf = [0u8; 64];
        let mut calls = 0;
        let mut before = clock.now();
        let mut later = |what: &str| {
            let now = clock.now();
            let took = now - before;
            assert!(
                (2_000_000..=3_000_000).contains(&took),
                "{what} took {took}"
            );
            before = now;
            calls += 1;
        };
        assert_eq!(f.read_at(0, &mut buf).unwrap(), 64);
        later("a read");
        f.write_at(0, &[8; 64]).unwrap();
        later("a write");
        f.sync().unwrap();
        later("a sync");
        f.set_len(128).unwrap();
        later("a resize");
        drop(dir.create("b").unwrap());
        later("a creation");
        dir.rename("b", "c").unwrap();
        later("a rename");
        dir.remove("c").unwrap();
        later("a removal");
        dir.sync().unwrap();
        later("a directory sync");
        let stats = disk.stats();
        assert_eq!(stats.stalls, calls);
        assert_eq!(stats.stalled_nanos, clock.now());
        // What the calls did, they did.
        assert_eq!(disk.read_file("p", "a").unwrap()[..64], [8; 64]);
        assert_eq!(dir.list().unwrap(), ["a"]);

        // Nothing stalls for a look that is made undisturbed.
        let now = clock.now();
        disk.undisturbed(|| {
            f.read_at(0, &mut buf).unwrap();
            dir.sync().unwrap();
        });
        assert_eq!(clock.now(), now);
        assert_eq!(disk.stats().stalls, calls);
    }

    #[test]
    fn calls_stall_by_chance_when_the_faults_say_so_and_a_write_and_sync_that_was_due_has_ended() {
        let (disk, clock) = disk(12);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 64]);
        durable_file(&dir, "b", &[7; 64]);
        disk.set_faults(Faults {
            stall: (1, 4),
            stall_for: (1_000_000_000, 1_000_000_000),
            latency: (500_000, 500_000),
            ..Faults::default()
        });
        let a = dir.open("a").unwrap();
        let mut b = dir.open("b").unwrap();
        let mut buf = [0u8; 64];
        let mut stalled = 0;
        for _ in 0..200 {
            let before = clock.now();
            a.read_at(0, &mut buf).unwrap();
            stalled += u64::from(clock.now() > before);
        }
        assert!(
            stalled > 20 && stalled < 90,
            "{stalled} of 200 reads stalled"
        );
        assert_eq!(disk.stats().stalls, stalled);
        assert_eq!(disk.stats().stalled_nanos, stalled * 1_000_000_000);

        // A write-and-sync begun before a call stalled is over when the
        // call returns: its time came while the caller waited.
        b.begin_write_sync(0, vec![8; 64]).unwrap();
        assert!(b.poll_write_sync().is_none());
        let before = clock.now();
        while clock.now() == before {
            a.read_at(0, &mut buf).unwrap();
        }
        let (_, result) = b.poll_write_sync().expect("its time has come");
        result.unwrap();
    }

    #[test]
    fn a_write_and_sync_that_hangs_never_completes_and_its_write_is_only_in_the_cache() {
        let (disk, clock) = disk(3);
        let dir = disk.dir("p");
        durable_file(&dir, "a", &[7; 1024]);
        disk.hang_next_write_syncs_in("p", 1);
        let mut f = dir.open("a").unwrap();
        f.begin_write_sync(0, vec![8; 512]).unwrap();
        assert_eq!(disk.hung(), 1);
        assert_eq!(disk.stats().hung_write_syncs, 1);
        assert_eq!(disk.stats_in("p").hung_write_syncs, 1);
        for _ in 0..1_000 {
            clock.advance(1_000_000_000);
            assert!(f.poll_write_sync().is_none());
        }
        // The file is taken until the handle goes or the machine does.
        assert_eq!(
            f.begin_write_sync(512, vec![9; 16]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // Reads see the write. The medium may never.
        assert_eq!(disk.read_file("p", "a").unwrap()[..512], [8; 512]);
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        disk.crash();
        assert_eq!(disk.hung(), 0);
        assert_eq!(disk.read_file("p", "a").unwrap(), [7; 1024]);

        // Only the one that was aimed at hangs.
        let mut f = dir.open("a").unwrap();
        f.begin_write_sync(0, vec![8; 512]).unwrap();
        let result = loop {
            if let Some((_, result)) = f.poll_write_sync() {
                break result;
            }
            clock.advance(1_000_000);
        };
        result.unwrap();
        assert_eq!(disk.stats().hung_write_syncs, 1);
    }

    #[test]
    fn a_hung_write_and_sync_ends_with_its_handle_or_with_the_process_and_leaves_its_write_unsynced()
     {
        for by_the_process in [false, true] {
            let (disk, _) = disk(7);
            let dir = disk.dir("p");
            durable_file(&dir, "a", &[7; 1024]);
            disk.set_faults(Faults {
                hang: (1, 1),
                crash_keep: (0, 1),
                crash_tear: (0, 1),
                ..Faults::default()
            });
            let mut f = dir.open("a").unwrap();
            f.begin_write_sync(0, vec![8; 512]).unwrap();
            assert_eq!(disk.hung(), 1);
            if by_the_process {
                disk.crash_process();
            } else {
                drop(f);
            }
            assert_eq!(disk.hung(), 0);
            // The file is free again, and the write is where it was: in
            // the cache.
            let f = dir.open("a").unwrap();
            let mut buf = [0u8; 512];
            f.read_at(0, &mut buf).unwrap();
            assert_eq!(buf, [8; 512]);
            disk.crash();
            assert_eq!(disk.read_file("p", "a").unwrap(), [7; 1024]);
        }
    }

    #[test]
    fn write_and_syncs_hang_by_chance_when_the_faults_say_so_also_where_flushes_are_shared() {
        for shared in [false, true] {
            let (disk, clock) = disk(21);
            disk.set_shared_full_flush(shared);
            let dir = disk.dir("p");
            disk.set_faults(Faults {
                hang: (1, 4),
                ..Faults::default()
            });
            let (mut hung, mut done) = (0, 0);
            for i in 0..120 {
                let mut f = dir.create(&format!("f{i}")).unwrap();
                f.begin_write_sync(0, vec![8; 64]).unwrap();
                if disk.hung() == 1 {
                    hung += 1;
                    clock.advance(10_000_000_000);
                    assert!(f.poll_write_sync().is_none());
                } else {
                    let result = loop {
                        if let Some((_, result)) = f.poll_write_sync() {
                            break result;
                        }
                        clock.advance(1_000_000);
                    };
                    result.unwrap();
                    done += 1;
                }
            }
            assert!(
                hung > 10 && hung < 55,
                "{hung} of 120 hang, {done} completed"
            );
            assert_eq!(disk.stats().hung_write_syncs, hung);
            assert_eq!(disk.hung(), 0, "each went with its handle");
        }
    }

    #[test]
    fn persistent_unreadable_ranges_persist_across_crashes_and_heal_on_durable_overwrite() {
        let (disk, _) = disk(42);
        let dir = disk.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, &[1u8; 4 * SECTOR]).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();

        // Inject two adjacent/overlapping ranges -> sorted and merged.
        assert!(disk.fail_reads_persistently("p", "a", 512..1024));
        assert!(disk.fail_reads_persistently("p", "a", 1024..1536));
        assert!(!disk.fail_reads_persistently("p", "missing", 0..512));
        assert!(!disk.fail_reads_persistently("p", "a", 100..100));
        assert!(!disk.fail_reads_persistently("p", "a", 9000..9500));
        assert_eq!(disk.unreadable_ranges("p", "a"), vec![512..1536]);

        let mut buf = [0u8; 512];
        // Non-overlapping read succeeds.
        assert_eq!(f.read_at(0, &mut buf).unwrap(), 512);
        assert_eq!(f.read_direct(0, &mut buf).unwrap(), 512);
        // Overlapping cached and direct reads fail persistently.
        let err = f.read_at(512, &mut buf).unwrap_err();
        assert!(err.to_string().contains("persistent read error"), "{err}");
        let err = f.read_direct(1024, &mut buf).unwrap_err();
        assert!(err.to_string().contains("persistent read error"), "{err}");
        assert_eq!(disk.stats().persistent_read_errors, 2);
        assert_eq!(disk.stats().failed_reads, 2);
        assert_eq!(disk.stats_in("p").persistent_read_errors, 2);
        assert_eq!(disk.stats_in("p").failed_reads, 2);

        // Undisturbed bypasses persistent read errors.
        disk.undisturbed(|| {
            assert_eq!(f.read_at(512, &mut buf).unwrap(), 512);
        });

        // Unsynced write heals current view only; losing crash gamble restores it.
        f.write_at(512, &[2u8; 512]).unwrap();
        assert_eq!(disk.unreadable_ranges("p", "a"), vec![1024..1536]);
        assert_eq!(f.read_at(512, &mut buf).unwrap(), 512);
        assert!(f.read_direct(512, &mut buf).is_err());

        // Process crash preserves both current and durable unreadable ranges.
        disk.crash_process();
        assert_eq!(disk.unreadable_ranges("p", "a"), vec![1024..1536]);
        let f = disk.dir("p").open("a").unwrap();
        assert_eq!(f.read_at(512, &mut buf).unwrap(), 512);
        assert!(f.read_direct(512, &mut buf).is_err());

        // Machine crash where unsynced write is lost restores 512..1536.
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        disk.crash();
        assert_eq!(disk.unreadable_ranges("p", "a"), vec![512..1536]);

        // Durable overwrite heals only the written sub-range; truncate clips the rest.
        let mut f = disk.dir("p").open("a").unwrap();
        f.write_at(512, &[3u8; 512]).unwrap();
        f.sync().unwrap();
        assert_eq!(disk.unreadable_ranges("p", "a"), vec![1024..1536]);
        f.set_len(1200).unwrap();
        f.sync().unwrap();
        assert_eq!(disk.unreadable_ranges("p", "a"), vec![1024..1200]);
        disk.crash();
        assert_eq!(disk.unreadable_ranges("p", "a"), vec![1024..1200]);

        // Remove drops unreadable ranges cleanly.
        disk.dir("p").remove("a").unwrap();
        disk.dir("p").sync().unwrap();
        assert!(disk.unreadable_ranges("p", "a").is_empty());
    }

    #[test]
    fn latent_read_fail_draws_no_rng_when_disabled_and_persists_across_fault_changes() {
        let (one, _) = disk(77);
        let (two, _) = disk(77);
        two.set_latent_read_fail((0, 1));
        for d in [&one, &two] {
            let dir = d.dir("p");
            let mut f = dir.create("a").unwrap();
            f.write_at(0, &[9u8; 2 * SECTOR]).unwrap();
            f.sync().unwrap();
            let mut buf = [0u8; SECTOR];
            f.read_at(0, &mut buf).unwrap();
            f.read_direct(SECTOR as u64, &mut buf).unwrap();
        }
        let d1: Vec<u64> = (0..4).map(|_| one.lock().rng.next_u64()).collect();
        let d2: Vec<u64> = (0..4).map(|_| two.lock().rng.next_u64()).collect();
        assert_eq!(d1, d2);

        // Enabling latent read fail injects a persistent sector that survives set_faults.
        one.set_latent_read_fail((1, 1));
        let f = one.dir("p").open("a").unwrap();
        let mut buf = [0u8; SECTOR];
        assert!(f.read_at(0, &mut buf).is_err());
        assert_eq!(one.unreadable_ranges("p", "a"), vec![0..SECTOR as u64]);
        one.set_latent_read_fail((0, 1));
        one.set_faults(Faults::default());
        assert!(f.read_at(0, &mut buf).is_err());
        assert_eq!(one.stats().persistent_read_errors, 2);
    }

    #[test]
    fn damaged_ranges_and_dir_stats_track_true_disk_corruption() {
        // 1. Unsynced append's own torn block is NOT recorded as damage, while torn_blocks counts
        //    on both global and dir stats.
        let mut saw_append_tear = false;
        for seed in 0..80 {
            let (disk, _) = disk(seed);
            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                crash_tear_block: (1, 1),
                ..Faults::default()
            });
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            f.write_at(0, &[1u8; BLOCK]).unwrap();
            f.sync().unwrap();
            dir.sync().unwrap();
            // Pure append in a new 4 KiB block.
            f.write_at(BLOCK as u64, &[2u8; BLOCK]).unwrap();
            disk.crash();
            if disk.stats().torn_blocks > 0 {
                saw_append_tear = true;
                assert_eq!(disk.stats_in("p").torn_blocks, disk.stats().torn_blocks);
                assert!(disk.damaged_ranges("p", "a").is_empty());
                assert!(!disk.has_file_damage_in("p"));
                break;
            }
        }
        assert!(saw_append_tear, "expected at least one torn append block");

        // 2. Shared 4 KiB block tear records ONLY prior durable bytes outside the unsynced write.
        let mut saw_shared_tear = false;
        for seed in 0..80 {
            let (disk, _) = disk(seed);
            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                crash_tear_block: (1, 1),
                ..Faults::default()
            });
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            f.write_at(0, &[1u8; BLOCK]).unwrap();
            f.sync().unwrap();
            dir.sync().unwrap();
            f.write_at(SECTOR as u64, &[2u8; SECTOR]).unwrap();
            disk.crash();
            if disk.stats().torn_blocks > 0 {
                saw_shared_tear = true;
                assert_eq!(disk.stats_in("p").torn_blocks, disk.stats().torn_blocks);
                assert_eq!(
                    disk.damaged_ranges("p", "a"),
                    vec![0..SECTOR as u64, (2 * SECTOR) as u64..BLOCK as u64]
                );
                assert!(disk.has_file_damage_in("p"));
                break;
            }
        }
        assert!(saw_shared_tear, "expected at least one shared torn block");

        // 3. Sector scramble records damage and bumps dir stats.
        let mut saw_scramble = false;
        for seed in 0..120 {
            let (disk, _) = disk(seed);
            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                crash_tear_block: (0, 1),
                crash_scramble: (1, 1),
                ..Faults::default()
            });
            let dir = disk.dir("p");
            let mut f = dir.create("a").unwrap();
            f.write_at(0, &[1u8; SECTOR]).unwrap();
            f.sync().unwrap();
            dir.sync().unwrap();
            f.write_at(0, &[2u8; 100]).unwrap();
            disk.crash();
            if disk.stats().scrambled_sectors > 0 {
                saw_scramble = true;
                assert_eq!(
                    disk.stats_in("p").scrambled_sectors,
                    disk.stats().scrambled_sectors
                );
                assert_eq!(disk.damaged_ranges("p", "a"), vec![0..SECTOR as u64]);
                assert!(disk.has_file_damage_in("p"));
                break;
            }
        }
        assert!(saw_scramble, "expected at least one scrambled sector");

        // 4. Corrupt, lost write, misdirected write, rot, and dir_sync_fail lost_dirs.
        let (d, _) = self::disk(9);
        let dir = d.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, &[1u8; 4 * SECTOR]).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();
        assert!(!d.has_file_damage_in("p"));
        assert!(d.corrupt("p", "a", 10, 0x01));
        assert!(d.damaged_ranges("p", "a").is_empty());
        assert!(!d.has_file_damage_in("p"));

        d.lose_writes_in("p", 0, 1);
        f.write_at(SECTOR as u64, &[4u8; SECTOR]).unwrap();
        f.sync().unwrap();
        assert_eq!(
            d.damaged_ranges("p", "a"),
            vec![SECTOR as u64..(2 * SECTOR) as u64]
        );
        assert!(d.has_file_damage_in("p"));
        f.write_at(SECTOR as u64, &[9u8; SECTOR]).unwrap();
        f.sync().unwrap();
        assert!(d.damaged_ranges("p", "a").is_empty());
        // Durable overwrite heals damaged_ranges and current_damaged_ranges.
        assert!(!d.has_file_damage_in("p"));

        let (d, _) = self::disk(10);
        let dir = d.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, &[1u8; 4 * SECTOR]).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();
        d.misdirect_writes_in("p", 0, 1);
        f.write_at(0, &[5u8; SECTOR]).unwrap();
        f.sync().unwrap();
        let dmg = d.damaged_ranges("p", "a");
        let total_damaged: u64 = dmg.iter().map(|r| r.end - r.start).sum();
        assert_eq!(
            total_damaged,
            2 * SECTOR as u64,
            "expected origin and astray spans: {dmg:?}"
        );
        assert_eq!(dmg[0].start, 0);
        assert!(dmg[0].end >= SECTOR as u64);

        let (d, _) = self::disk(11);
        let dir = d.dir("p");
        let mut f = dir.create("a").unwrap();
        f.write_at(0, &[1u8; SECTOR]).unwrap();
        f.sync().unwrap();
        dir.sync().unwrap();
        d.set_faults(Faults {
            rot: (1, 1),
            ..Faults::default()
        });
        let mut buf = [0u8; SECTOR];
        f.read_at(0, &mut buf).unwrap();
        assert_eq!(d.damaged_ranges("p", "a").len(), 1);
        assert!(d.has_file_damage_in("p"));

        let mut saw_discarded_dir_op = false;
        for seed in 0..80 {
            let (d, _) = self::disk(seed);
            let dir = d.dir("p");
            dir.create("a").unwrap();
            dir.create("b").unwrap();
            dir.create("c").unwrap();
            d.fail_next_dir_syncs_in("p", 1);
            assert!(dir.sync().is_err());
            if d.stats_in("p").lost_dirs > 0 {
                saw_discarded_dir_op = true;
                assert!(d.has_file_damage_in("p"));
                break;
            }
        }
        assert!(
            saw_discarded_dir_op,
            "expected dir_sync_fail to discard at least one dirty name op"
        );
    }
}
