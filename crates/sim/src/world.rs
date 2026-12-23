//! The world one simulated partition lives in.

use std::fmt::Debug;
use std::sync::Arc;

use zr_base::Rng;
use zr_core::{App, CodecCtx, Hooks, IdemKey, Log, LogError, LogReader, Lsn, Nanos, StoreError};
use zr_engine::{Caller, Core, Engine, EngineError, Follower, Outcome, Replica, SharedView};
use zr_io::{Clock, SimClock, SimDisk, SimStats};
use zr_wal::{LogSecret, Wal, WalConfig};

use crate::follow::{Followers, Held, Slot, SlotCheck};
use crate::history::{Checked, History, Kind, Rule, Violation, name};
use crate::readers::{ReaderSteps, ReaderStepsOf};
use crate::snapshots::SnapshotFiles;
use crate::state::{Driver, DriverStats, Oracle, OracleStats};
use crate::tap::{Tap, lock};
use crate::{SimConfig, SimError};

/// The directory of the simulated disk that holds the log.
pub const LOG_DIR: &str = "wal";

/// The directory of the simulated disk that holds the snapshots.
pub const SNAP_DIR: &str = "snap";

/// The most steps [`World::settle`] takes before it gives up.
const SETTLE_STEPS: usize = 100_000;

/// The most remembered commands one check sends again.
const PROBES: usize = 32;

/// What a call that needs the engine says when there is none.
const DOWN: &str = "the world is down: its last recovery failed";

/// What the seed is mixed with to seed the draw of the log's secret, so that
/// the draw shares nothing with the choices the seed itself decides.
const LOG_SECRET_SEED: u64 = 0x6c6f_6773_6563_7265;

type Wrap = Box<dyn FnMut(Box<dyn Log>, &SimClock) -> Box<dyn Log>>;

/// Makes the hooks of each new engine, and the oracle's own.
type MakeHooks<H> = Box<dyn FnMut() -> H>;

/// A remembered command for a check to send again: its idempotency key,
/// its routing key, the position and the reply bytes of the first time, and
/// the command.
type Probe<C> = (IdemKey, Vec<u8>, Lsn, Vec<u8>, C);

/// What one recovery found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    /// The position of the snapshot the engine was restored from, if there
    /// was one.
    pub snapshot: Option<Lsn>,
    /// The first position the log held.
    pub first: Lsn,
    /// The last position the log held.
    pub last: Lsn,
    /// Records the engine had handed to the log that were not there any
    /// more. If the rules hold, none of them was acknowledged.
    pub lost: u64,
    /// Records that were there although the log had not yet said they were
    /// durable.
    pub kept: u64,
}

/// Counters of what happened to a world.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorldStats {
    /// Requests made through the world.
    pub requests: u64,
    /// Outcomes the engine released.
    pub outcomes: u64,
    /// Crashes of the simulated machine.
    pub crashes: u64,
    /// Restarts without a crash.
    pub restarts: u64,
    /// Recoveries that succeeded, counting the first start.
    pub recoveries: u64,
    /// Recoveries that started from a snapshot.
    pub from_snapshot: u64,
    /// Recoveries that failed.
    pub failed_recoveries: u64,
    /// Crashes and restarts that came while the engine held records that
    /// were not durable yet.
    pub mid_append: u64,
    /// Times an engine was found stopped.
    pub stops: u64,
    /// The sum of [`Recovery::lost`] over every recovery.
    pub lost: u64,
    /// The sum of [`Recovery::kept`] over every recovery.
    pub kept: u64,
    /// Steps of the replica that failed.
    pub replica_errors: u64,
    /// Times the log was let go of further: up to what the replica's
    /// snapshots cover, or less if a view or a sink still needed records.
    pub releases: u64,
    /// Snapshots saved while a view or a sink kept the log from being let
    /// go of as far as the snapshots allow.
    pub held_back: u64,
    /// Steps of views and sinks that failed.
    pub follower_errors: u64,
    /// Checks made.
    pub checks: u64,
}

/// One partition on a simulated disk and clock.
///
/// The engine, the log and the snapshot store are the ones that run in
/// production. The world gives them a [`SimDisk`] and a [`SimClock`], runs a
/// [`Replica`] that saves snapshots on the same disk (see
/// [`SnapshotFiles`]), and keeps the history that [`World::check`] checks
/// the rules against. Views and sinks can follow the log too (see
/// [`World::with_followers`]).
///
/// Requests made through the world get a token, a number that counts up
/// from 1. Their outcomes come back from [`World::advance`] and
/// [`World::settle`] with that token.
///
/// Everything is decided by [`SimConfig::seed`] and the calls made: the same
/// seed and the same calls give the same transcript and the same state.
///
/// For an application that declares tables, the replica is the partition's
/// standby: the world hands the engine the versions it publishes, runs the
/// loads the engine asks for and answers its want of a copy after a broken
/// limit, each when the seed says, and at moments the seed chooses empties
/// the engine's table so that its keys miss again. An oracle beside it runs
/// every command sent with an idempotency key again on a reference built
/// from the log, the engine's hooks too (see [`World::with_hooks`]), and
/// compares the engine's table with that reference whenever it is quiet;
/// what it finds is a violation of [`Rule::Diverged`]. Such a world keeps
/// its log: [`SimConfig::release`] is not used.
pub struct World<A: App, H: Hooks<A> = ()> {
    app: Arc<A>,
    cfg: SimConfig,
    clock: SimClock,
    disk: SimDisk,
    /// The directory of the disk that holds the log.
    log_dir: String,
    /// The directory of the disk that holds snapshots.
    snap_dir: String,
    rng: Rng,
    snapshots: SnapshotFiles,
    wrap: Option<Wrap>,
    engine: Option<Engine<A, u64, H>>,
    hooks: MakeHooks<H>,
    replica: Option<Replica<A>>,
    /// A reader of the log itself, below anything that wraps it.
    reader: Option<Box<dyn LogReader>>,
    history: History<A>,
    transcript: Vec<String>,
    stats: WorldStats,
    recovery: Option<Recovery>,
    /// Whether the replica's last step did any work.
    replica_busy: bool,
    /// The first position the log held when it was opened or last asked.
    first: Lsn,
    /// The log's sync and write counts when the engine was found stopped.
    frozen: Option<(u64, u64)>,
    /// The views, then the sinks.
    slots: Vec<Slot<A>>,
    /// How far the log has been released since the last recovery.
    released: Lsn,
    /// What the disk's faults had struck when the transcript last said.
    struck: Vec<u64>,
    /// The reference of an application with tables.
    oracle: Option<Oracle<A, H>>,
    /// What hands its engine versions, loads and copies.
    driver: Driver,
    /// The readers of an application with tables, which read the replica's
    /// versions as steps.
    readers: Option<ReaderStepsOf>,
}

/// Which followers take a step after an advance.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Follow {
    /// None.
    No,
    /// The replica, and each view and sink as the seed decides.
    Some,
    /// All of them.
    All,
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

const WAL_SEG_HEADER: usize = 64;
const WAL_FRAME_HEADER: usize = 48;
const WAL_FRAME_HEADER_V1: usize = 32;
const WAL_SEAL_KEY: [u8; 8] = *b"ZRB3seal";
const WAL_SEAL_KEY_V5: [u8; 8] = *b"ZRB5seal";
const WAL_MAGIC_KEY_V5: [u8; 8] = *b"ZRB5magc";

#[derive(Copy, Clone)]
struct WalSegHeader {
    format: u8,
    seq: u64,
    first: u64,
    prev_chain_hash: u64,
    secret: u64,
    kind: u8,
}

impl WalSegHeader {
    fn is_chained(self) -> bool {
        self.format >= 2
    }

    fn is_keyed(self) -> bool {
        self.format >= 3
    }

    fn is_reused(self) -> bool {
        self.format == 5 && self.kind == 1
    }

    fn frame_header_len(self) -> usize {
        if self.format == 1 {
            WAL_FRAME_HEADER_V1
        } else {
            WAL_FRAME_HEADER
        }
    }
}

struct WalFrameHeader {
    first: u64,
    count: u32,
    view: u64,
    parent: u64,
    body_len: u32,
    body_crc: u32,
    pad: u32,
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(x)
}

fn overlaps_byte_range(ranges: &[std::ops::Range<u64>], start: u64, end: u64) -> bool {
    start < end && ranges.iter().any(|r| r.start < end && r.end > start)
}

fn parse_wal_seg_seq(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".seg")?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn decode_wal_seg_header(b: &[u8]) -> Option<WalSegHeader> {
    if b.len() < WAL_SEG_HEADER {
        return None;
    }
    let format = match &b[..8] {
        b"ZRWAL\0\0\x01" => 1,
        b"ZRWAL\0\0\x02" => 2,
        b"ZRWAL\0\0\x03" => 3,
        b"ZRWAL\0\0\x05" => 5,
        _ => return None,
    };
    if zr_base::crc32c(&b[..WAL_SEG_HEADER - 4]) != le_u32(b, WAL_SEG_HEADER - 4) {
        return None;
    }
    let free_from = match format {
        1 => 32,
        2 => 48,
        3 => 56,
        _ => 57,
    };
    if format >= 2 && b[free_from..WAL_SEG_HEADER - 4].iter().any(|&x| x != 0) {
        return None;
    }
    let kind = if format == 5 {
        if b[56] > 1 {
            return None;
        }
        b[56]
    } else {
        0
    };
    Some(WalSegHeader {
        format,
        seq: le_u64(b, 8),
        first: le_u64(b, 16),
        prev_chain_hash: if format >= 2 { le_u64(b, 40) } else { 0 },
        secret: if format >= 3 { le_u64(b, 48) } else { 0 },
        kind,
    })
}

fn wal_reused_magic(secret: u64, seq: u64) -> [u8; 4] {
    let mut key = [0u8; 16];
    key[..8].copy_from_slice(&secret.to_le_bytes());
    key[8..].copy_from_slice(&WAL_MAGIC_KEY_V5);
    let raw = zr_base::chain::siphash24(&key, &seq.to_le_bytes()) as u32;
    (if raw == 0 { 1 } else { raw }).to_le_bytes()
}

fn decode_wal_frame_header(h: &[u8], seg: &WalSegHeader) -> Option<WalFrameHeader> {
    let len = seg.frame_header_len();
    if seg.is_reused() {
        if h[len - 4..len] != wal_reused_magic(seg.secret, seg.seq) {
            return None;
        }
        let mut key = [0u8; 16];
        key[..8].copy_from_slice(&seg.secret.to_le_bytes());
        key[8..].copy_from_slice(&WAL_SEAL_KEY_V5);
        let mut msg = [0u8; 8 + WAL_FRAME_HEADER - 4];
        msg[..8].copy_from_slice(&seg.seq.to_le_bytes());
        msg[8..].copy_from_slice(&h[4..len]);
        let check = zr_base::chain::siphash24(&key, &msg) as u32;
        if check != le_u32(h, 0) {
            return None;
        }
    } else {
        let magic = match seg.format {
            1 => *b"ZRB1",
            2 => *b"ZRB2",
            _ => *b"ZRB3",
        };
        if h[..4] != magic {
            return None;
        }
        let check = if seg.is_keyed() {
            let mut key = [0u8; 16];
            key[..8].copy_from_slice(&seg.secret.to_le_bytes());
            key[8..].copy_from_slice(&WAL_SEAL_KEY);
            zr_base::chain::siphash24(&key, &h[..len - 4]) as u32
        } else {
            zr_base::crc32c(&h[..len - 4])
        };
        if check != le_u32(h, len - 4) {
            return None;
        }
    }
    let frame = if seg.format == 1 {
        WalFrameHeader {
            count: le_u32(h, 4),
            first: le_u64(h, 8),
            view: 0,
            parent: 0,
            body_len: le_u32(h, 16),
            body_crc: le_u32(h, 20),
            pad: 0,
        }
    } else {
        let flags = le_u32(h, 40);
        let low = flags & 0xffff;
        if seg.format == 5 {
            if (low & !0xff) != 0 {
                return None;
            }
            let c = low & 0x0f;
            let k = (low >> 4) & 0x0f;
            if c > k {
                return None;
            }
        } else if low != 0 {
            return None;
        }
        WalFrameHeader {
            count: le_u32(h, 4),
            first: le_u64(h, 8),
            view: le_u64(h, 16),
            parent: le_u64(h, 24),
            body_len: le_u32(h, 32),
            body_crc: le_u32(h, 36),
            pad: flags >> 16,
        }
    };
    if frame.count == 0 || frame.first.checked_add(u64::from(frame.count)).is_none() {
        return None;
    }
    Some(frame)
}

fn wal_body_valid(body: &[u8], count: u32) -> bool {
    let mut at = 0usize;
    for _ in 0..count {
        if body.len() - at < 4 {
            return false;
        }
        let len = le_u32(body, at) as usize;
        at += 4;
        if body.len() - at < len {
            return false;
        }
        at += len;
    }
    at == body.len()
}

/// What the disk's faults have struck so far, of those that strike by
/// chance with nothing in the transcript to announce them.
fn struck(stats: &SimStats) -> Vec<(&'static str, u64)> {
    vec![
        ("directory sync(s) failed", stats.failed_dir_syncs),
        ("creation(s) of a file failed", stats.failed_creates),
        ("rename(s) failed", stats.failed_renames),
        ("removal(s) failed", stats.failed_removes),
        ("resize(s) failed", stats.failed_set_lens),
        ("call(s) found the disk full", stats.no_room),
        ("crash(es) of the process alone", stats.process_crashes),
        ("new directory(ies) lost", stats.lost_dirs),
        ("sector(s) scrambled", stats.scrambled_sectors),
        ("block(s) torn whole", stats.torn_blocks),
        ("read(s) failed", stats.failed_reads),
        ("read(s) cut short", stats.short_reads),
        ("bit(s) flipped", stats.rotted_bits),
        ("synced write(s) lost", stats.lost_writes),
        (
            "synced write(s) put in another place",
            stats.misdirected_writes,
        ),
        ("call(s) stalled", stats.stalls),
        ("write-and-sync(s) hang", stats.hung_write_syncs),
    ]
}

/// The first position the log still holds, found by asking for records.
///
/// `from` is a position known to be held or released already: the first
/// one held when the log was opened or last asked. The log only lets go of
/// records while it is open, so the answer is never before it.
fn first_held(reader: &mut dyn LogReader, from: Lsn) -> Lsn {
    let last = reader.last();
    let mut held = |lsn: u64| {
        !matches!(
            reader.read(Lsn(lsn), 1, &mut |_, _| Ok(())),
            Err(LogError::OutOfRange(_))
        )
    };
    let from = from.0.max(1);
    if last.0 < from || held(from) {
        return Lsn(from);
    }
    // That position is gone. The position after the last always reads as
    // nothing more, so the first one held lies between them.
    let (mut gone, mut there) = (from, last.0 + 1);
    while there - gone > 1 {
        let middle = gone + (there - gone) / 2;
        if held(middle) {
            there = middle;
        } else {
            gone = middle;
        }
    }
    Lsn(there)
}

impl<A: App> World<A>
where
    A::Command: Clone + Debug,
    A::Query: Debug,
    A::Reply: Debug,
    A::Rejection: Debug,
    A::Answer: Debug,
{
    /// A world with an empty disk, and the engine started on it.
    ///
    /// Fails only if the log cannot be created, which takes a fault setting
    /// that makes syncs fail by chance.
    pub fn new(app: impl Into<Arc<A>>, cfg: SimConfig) -> Result<World<A>, SimError> {
        World::build(app.into(), cfg, None, Followers::new(), Box::new(|| ()))
    }

    /// A world whose engine writes to the log through `wrap`.
    ///
    /// `wrap` is given the log on the simulated disk and the world's clock,
    /// and returns the log the engine is to use. It is called again at
    /// every recovery. This is how a test puts a log that misbehaves between
    /// the engine and the disk, to see that the check catches it. The check
    /// itself reads the log below the wrapper.
    pub fn with_log(
        app: impl Into<Arc<A>>,
        cfg: SimConfig,
        wrap: impl FnMut(Box<dyn Log>, &SimClock) -> Box<dyn Log> + 'static,
    ) -> Result<World<A>, SimError> {
        World::build(
            app.into(),
            cfg,
            Some(Box::new(wrap)),
            Followers::new(),
            Box::new(|| ()),
        )
    }

    /// A world in which views and sinks follow the log besides the replica.
    ///
    /// Each keeps its files in a directory of its own on the simulated
    /// disk: the views in [`VIEW_DIR`](crate::VIEW_DIR)`/0`, `/1` and on, in
    /// the order they were added, and the sinks likewise in
    /// [`SINK_DIR`](crate::SINK_DIR). Every recovery opens them there again;
    /// one that cannot be opened fails the recovery. They take their steps
    /// when the replica does, each as the seed decides, and the log is let
    /// go of only up to the slowest of them. [`World::check`] holds each to
    /// the log.
    pub fn with_followers(
        app: impl Into<Arc<A>>,
        cfg: SimConfig,
        followers: Followers<A>,
    ) -> Result<World<A>, SimError> {
        World::build(app.into(), cfg, None, followers, Box::new(|| ()))
    }

    /// A world on a disk that it shares with other worlds: its partition
    /// keeps its files in the directory `root` of `disk`, the log in
    /// `root/`[`LOG_DIR`] and the snapshots in `root/`[`SNAP_DIR`], and
    /// runs on the disk's clock.
    ///
    /// The partitions of one storage directory share the disk this way, and
    /// can share its full flushes ([`SimDisk::set_shared_full_flush`]). The
    /// disk's fault settings are the caller's, as is its clock:
    /// [`SimConfig::faults`], [`SimConfig::wall_base`],
    /// [`SimConfig::direct_align`] and [`SimConfig::write_unit`] are not
    /// used. Each world moves the clock in [`World::advance`], so one of
    /// them is usually given the time and the others are advanced by none.
    /// A crash of the machine is one [`World::crash`] and a
    /// [`World::crashed`] for each of the others.
    pub fn on_disk(
        app: impl Into<Arc<A>>,
        cfg: SimConfig,
        disk: &SimDisk,
        root: &str,
    ) -> Result<World<A>, SimError> {
        let mut rng = Rng::new(cfg.seed);
        // What a world of its own would have seeded its disk with, so that
        // the rest of its choices are the ones such a world would make.
        rng.next_u64();
        let followers = Followers::new();
        let parts = Parts {
            wrap: None,
            followers,
            hooks: Box::new(|| ()),
        };
        World::assemble(app.into(), cfg, parts, rng, disk.clone(), root)
    }
}

/// What a world is made of besides its application and settings.
struct Parts<A: App, H> {
    wrap: Option<Wrap>,
    followers: Followers<A>,
    hooks: MakeHooks<H>,
}

impl<A: App, H: Hooks<A>> World<A, H>
where
    A::Command: Clone + Debug,
    A::Query: Debug,
    A::Reply: Debug,
    A::Rejection: Debug,
    A::Answer: Debug,
{
    /// A world whose engine runs with hooks: `make` makes the hooks of each
    /// engine the world starts, at the first start and at every recovery,
    /// and, for an application with tables, the oracle's own, which it runs
    /// twice for every command it runs again (DX28226).
    pub fn with_hooks(
        app: impl Into<Arc<A>>,
        cfg: SimConfig,
        make: impl FnMut() -> H + 'static,
    ) -> Result<World<A, H>, SimError> {
        World::build(app.into(), cfg, None, Followers::new(), Box::new(make))
    }

    fn build(
        app: Arc<A>,
        cfg: SimConfig,
        wrap: Option<Wrap>,
        followers: Followers<A>,
        hooks: MakeHooks<H>,
    ) -> Result<World<A, H>, SimError> {
        let clock = SimClock::new(cfg.wall_base);
        let mut rng = Rng::new(cfg.seed);
        let disk = SimDisk::new(rng.next_u64(), clock);
        disk.set_faults(cfg.faults.clone());
        if cfg.direct_align > 1 {
            disk.set_direct_align(cfg.direct_align);
        }
        disk.set_write_unit(cfg.write_unit);
        let parts = Parts {
            wrap,
            followers,
            hooks,
        };
        World::assemble(app, cfg, parts, rng, disk, "")
    }

    fn assemble(
        app: Arc<A>,
        cfg: SimConfig,
        parts: Parts<A, H>,
        rng: Rng,
        disk: SimDisk,
        root: &str,
    ) -> Result<World<A, H>, SimError> {
        let Parts {
            wrap,
            followers,
            mut hooks,
        } = parts;
        let within = |dir: &str| match root {
            "" => dir.to_string(),
            root => format!("{root}/{dir}"),
        };
        let clock = disk.clock();
        let history = History::new(app.clone(), cfg.engine.clone());
        let snapshots = SnapshotFiles::new(disk.clone(), within(SNAP_DIR));
        let mut slots = followers.into_slots();
        for slot in &mut slots {
            slot.dir = within(&slot.dir);
        }
        let oracle = (!app.tables().is_empty()).then(|| {
            let idem = (cfg.engine.idem_entries, cfg.engine.idem_bytes);
            Oracle::new(app.clone(), cfg.engine.partition, idem, hooks())
        });
        let readers = (!app.tables().is_empty())
            .then(|| ReaderStepsOf::new(app.tables(), clock.clone(), cfg.seed));
        let mut world = World {
            app,
            cfg,
            clock,
            disk,
            log_dir: within(LOG_DIR),
            snap_dir: within(SNAP_DIR),
            rng,
            snapshots,
            wrap,
            engine: None,
            hooks,
            replica: None,
            reader: None,
            history,
            transcript: Vec::new(),
            stats: WorldStats::default(),
            recovery: None,
            replica_busy: false,
            first: Lsn(1),
            frozen: None,
            slots,
            released: Lsn::ZERO,
            struck: Vec::new(),
            oracle,
            driver: Driver::new(),
            readers,
        };
        world.struck = struck(&world.disk.stats()).iter().map(|s| s.1).collect();
        world.note(format!("world with seed {}", world.cfg.seed));
        world.recover()?;
        Ok(world)
    }

    // ---- what the world is made of

    /// Whether the engine is there. It is not after a recovery that failed.
    pub fn is_up(&self) -> bool {
        self.engine.is_some()
    }

    /// The engine.
    ///
    /// # Panics
    ///
    /// Panics if the world is down.
    pub fn engine(&self) -> &Engine<A, u64, H> {
        self.engine.as_ref().expect(DOWN)
    }

    /// The engine, to drive it directly. Requests made this way are not
    /// followed by the history: use a token of `1 << 32` or above for them,
    /// so that they cannot be taken for the world's own.
    ///
    /// # Panics
    ///
    /// Panics if the world is down.
    pub fn engine_mut(&mut self) -> &mut Engine<A, u64, H> {
        self.engine.as_mut().expect(DOWN)
    }

    /// What the oracle has checked, for an application with tables.
    pub fn oracle_stats(&self) -> Option<OracleStats> {
        self.oracle.as_ref().map(Oracle::stats)
    }

    /// What was handed to the engine of an application with tables:
    /// versions, loads, copies, and the times its table was emptied.
    pub fn driver_stats(&self) -> DriverStats {
        self.driver.stats()
    }

    /// What the readers of an application with tables read, as steps.
    pub fn reader_steps(&self) -> Option<ReaderSteps> {
        self.readers.as_ref().map(ReaderStepsOf::stats)
    }

    /// Test-only hook that drops facts emitted by unkeyed commands so the
    /// engine accepts them without writing a record.
    #[doc(hidden)]
    pub fn plant_drop_unkeyed_record(&mut self) {
        self.engine
            .as_mut()
            .expect(DOWN)
            .set_drop_unkeyed_facts(true);
    }

    /// Whether the seed may empty the engine's table of an application with
    /// tables, so that its keys miss again; it may unless told otherwise.
    /// Keys still miss when they were never read, when a range is read and
    /// when the table makes room.
    pub fn make_misses(&mut self, on: bool) {
        self.driver.set_forget(on);
    }

    /// The replica that takes the snapshots, if the world is up.
    pub fn replica(&self) -> Option<&Replica<A>> {
        self.replica.as_ref()
    }

    /// The store of the view added `i`-th, while the world is up.
    pub fn view(&self, i: usize) -> Option<&SharedView> {
        self.slots.get(i).and_then(Slot::store)
    }

    /// Closes and reopens the view added `i`-th without restarting the engine
    /// or the other followers.
    ///
    /// Returns `Ok(false)` when `i` does not name a view. If reopening fails,
    /// the view stays closed while continuing to hold the log at its last
    /// settled position until a later reopen or recovery succeeds.
    pub fn reopen_view(&mut self, i: usize) -> Result<bool, SimError> {
        let Some(engine) = self.engine.as_ref() else {
            return Err(SimError::Down);
        };
        let Some(slot) = self.slots.get_mut(i) else {
            return Ok(false);
        };
        if !slot.is_view() {
            return Ok(false);
        }
        let name = slot.name.clone();
        slot.close();
        let reader = match engine.reader().map_err(SimError::Log) {
            Ok(reader) => reader,
            Err(e) => {
                self.note_struck();
                self.note(format!("reopen {name} failed: {e}"));
                return Err(e);
            }
        };
        let partition = self.cfg.engine.partition;
        let dir = self.disk.dir(&slot.dir);
        let clock = Arc::new(self.clock.clone());
        let opened = slot.open(&self.app, partition, dir, clock, reader);
        self.note_struck();
        match opened {
            Ok(()) => {
                self.note(format!("reopened {name}"));
                Ok(true)
            }
            Err(e) => {
                self.note(format!("reopen {name} failed: {e}"));
                Err(e)
            }
        }
    }

    /// The directories of the views and then of the sinks, as
    /// [`World::with_followers`] gives them out. Empty for a world without
    /// any.
    pub fn follower_dirs(&self) -> Vec<String> {
        self.slots.iter().map(|slot| slot.dir.clone()).collect()
    }

    /// The clock. The world moves it in [`World::advance`].
    pub fn clock(&self) -> &SimClock {
        &self.clock
    }

    /// The disk. The log is in the directory [`LOG_DIR`] and the snapshots
    /// are in [`SNAP_DIR`], or in those under the world's own directory for
    /// a world made with [`World::on_disk`].
    pub fn disk(&self) -> &SimDisk {
        &self.disk
    }

    /// The directory of the disk that holds the log.
    pub fn log_dir(&self) -> &str {
        &self.log_dir
    }

    /// The world's random number generator.
    pub fn rng(&mut self) -> &mut Rng {
        &mut self.rng
    }

    /// The snapshot files, and what can be done to them.
    pub fn snapshots(&self) -> &SnapshotFiles {
        &self.snapshots
    }

    /// The configuration the world was made with.
    pub fn config(&self) -> &SimConfig {
        &self.cfg
    }

    /// Counters of what has happened so far.
    pub fn stats(&self) -> &WorldStats {
        &self.stats
    }

    /// What the last recovery that succeeded found.
    pub fn last_recovery(&self) -> Option<&Recovery> {
        self.recovery.as_ref()
    }

    /// The engine's state as snapshot bytes: the application's state, the
    /// commands remembered for idempotency and the timers. Empty if the
    /// application does not support snapshots.
    ///
    /// # Panics
    ///
    /// Panics if the world is down.
    pub fn snapshot_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.engine().core().snapshot(&mut bytes);
        bytes
    }

    /// The first position the log still holds, or the one after its last if
    /// it holds none.
    pub fn first_held(&mut self) -> Result<Lsn, SimError> {
        let reader = self.reader.as_mut().ok_or(SimError::Down)?;
        let from = self.first;
        self.first = self.disk.undisturbed(|| first_held(reader.as_mut(), from));
        Ok(self.first)
    }

    /// The records the log holds, in order, each with its position. They are
    /// read from the log on the disk, below anything that wraps it.
    ///
    /// The disk's faults are held off for these reads, as for everything
    /// the simulator itself reads ([`SimDisk::undisturbed`]).
    pub fn records(&mut self) -> Result<Vec<(Lsn, Vec<u8>)>, SimError> {
        let disk = self.disk.clone();
        disk.undisturbed(|| self.records_as_they_are())
    }

    fn records_as_they_are(&mut self) -> Result<Vec<(Lsn, Vec<u8>)>, SimError> {
        let reader = self.reader.as_mut().ok_or(SimError::Down)?;
        let last = reader.last();
        self.first = first_held(reader.as_mut(), self.first);
        let mut at = self.first;
        let mut records = Vec::new();
        while at <= last {
            let next = reader
                .read(at, 1024, &mut |lsn, payload| {
                    records.push((lsn, payload.to_vec()));
                    Ok(())
                })
                .map_err(SimError::Log)?;
            if next == at {
                break;
            }
            at = next;
        }
        Ok(records)
    }

    // ---- the transcript

    /// Everything that has happened, one line each: requests, outcomes,
    /// crashes, recoveries, injected failures and notes.
    pub fn transcript(&self) -> &[String] {
        &self.transcript
    }

    /// The last `lines` lines of the transcript, for a failure message.
    pub fn tail(&self, lines: usize) -> String {
        let from = self.transcript.len().saturating_sub(lines);
        self.transcript[from..].join("\n")
    }

    /// Adds a line to the transcript.
    pub fn note(&mut self, text: impl AsRef<str>) {
        self.transcript
            .push(format!("{:>12} {}", self.clock.now(), text.as_ref()));
    }

    /// Adds a line to the transcript for what the disk's faults have struck
    /// since it last said, if they struck anything. Faults that strike by
    /// chance are announced by nothing else, and a run that fails has to
    /// show where they struck (DX16009).
    fn note_struck(&mut self) {
        let now = struck(&self.disk.stats());
        let mut news = Vec::new();
        for ((what, n), before) in now.iter().zip(&self.struck) {
            if n > before {
                news.push(format!("{} {what}", n - before));
            }
        }
        if news.is_empty() {
            return;
        }
        self.struck = now.iter().map(|s| s.1).collect();
        self.note(format!("the disk: {}", news.join(", ")));
    }

    // ---- requests

    /// Offers a command for `key` and returns its token.
    ///
    /// # Panics
    ///
    /// Panics if the world is down, as every request does.
    pub fn command(&mut self, key: &[u8], idem: Option<IdemKey>, command: A::Command) -> u64 {
        self.stats.requests += 1;
        let engine = self.engine.as_mut().expect(DOWN);
        let kind = Kind::Command {
            key: key.to_vec(),
            idem,
            command: idem.map(|_| command.clone()),
        };
        let token = self
            .history
            .asked(kind, engine.assigned(), engine.is_stopped());
        if let Some(oracle) = self.oracle.as_mut() {
            oracle.asked(token, key, idem, &command, engine.assigned());
        }
        self.transcript.push(format!(
            "{:>12} -> {token} command {} {command:?}{}",
            self.clock.now(),
            text(key),
            idem.map(|k| format!(" idem {}", k.0)).unwrap_or_default(),
        ));
        engine.command(token, &Caller::key(key), idem, command);
        token
    }

    /// Offers a query for `key` and returns its token. `after` asks for an
    /// answer that reflects at least that position.
    pub fn query(&mut self, key: &[u8], after: Option<Lsn>, query: A::Query) -> u64 {
        self.stats.requests += 1;
        let engine = self.engine.as_mut().expect(DOWN);
        let token = self
            .history
            .asked(Kind::Query, engine.assigned(), engine.is_stopped());
        self.transcript.push(format!(
            "{:>12} -> {token} query {} {query:?}",
            self.clock.now(),
            text(key)
        ));
        engine.query(token, &Caller::key(key), after, query);
        token
    }

    /// Offers a signal for the subscribers of `key` and returns its token.
    pub fn signal(&mut self, key: &[u8], payload: &[u8]) -> u64 {
        self.stats.requests += 1;
        let engine = self.engine.as_mut().expect(DOWN);
        let token = self
            .history
            .asked(Kind::Signal, engine.assigned(), engine.is_stopped());
        self.transcript.push(format!(
            "{:>12} -> {token} signal {} {}",
            self.clock.now(),
            text(key),
            text(payload)
        ));
        engine.signal(token, key, payload.to_vec().into());
        token
    }

    /// Subscribes to `key` under a new token and returns it. The items for
    /// the subscriber come out with the same token.
    pub fn subscribe(&mut self, key: &[u8]) -> u64 {
        self.stats.requests += 1;
        let engine = self.engine.as_mut().expect(DOWN);
        let kind = Kind::Subscribe(key.to_vec());
        let token = self
            .history
            .asked(kind, engine.assigned(), engine.is_stopped());
        self.transcript.push(format!(
            "{:>12} -> {token} subscribe {}",
            self.clock.now(),
            text(key)
        ));
        engine.subscribe(token, key);
        token
    }

    /// Ends the subscription to `key` that was made under `token`. The
    /// answer comes out with the same token.
    pub fn unsubscribe(&mut self, token: u64, key: &[u8]) {
        self.stats.requests += 1;
        let engine = self.engine.as_mut().expect(DOWN);
        let kind = Kind::Unsubscribe(key.to_vec());
        self.history
            .asked_as(token, kind, engine.assigned(), engine.is_stopped());
        self.transcript.push(format!(
            "{:>12} -> {token} unsubscribe {}",
            self.clock.now(),
            text(key)
        ));
        engine.unsubscribe(token, key);
    }

    /// Removes the subscription to `key` made under `token` without an
    /// answer, as a driver does for a subscriber that has gone away. Returns
    /// whether there was one.
    pub fn drop_subscription(&mut self, token: u64, key: &[u8]) -> bool {
        self.stats.requests += 1;
        let engine = self.engine.as_mut().expect(DOWN);
        self.history.dropped(token, key);
        self.transcript.push(format!(
            "{:>12} -> {token} drop {}",
            self.clock.now(),
            text(key)
        ));
        engine.drop_subscription(&token, key)
    }

    /// How many requests made through the world are still waiting for
    /// their answer.
    pub fn unanswered(&self) -> usize {
        self.history.unanswered()
    }

    // ---- time

    /// Moves the clock on by `nanos`, gives the engine the time and ticks it
    /// once. Returns the outcomes the engine released, in order, each with
    /// its token.
    ///
    /// The replica runs at its own pace, as it does on a thread of its own:
    /// it takes a step after one advance in three, as the seed decides, so
    /// its snapshots lag the engine by a varying amount. Each view and sink
    /// then takes one too in half of those, again as the seed decides.
    ///
    /// Every outcome is looked at as it comes out, and what breaks a rule is
    /// kept for [`World::check`]. If the world is down only the clock moves.
    pub fn advance(&mut self, nanos: Nanos) -> Vec<(u64, Outcome<A>)> {
        let follow = if self.rng.chance(1, 3) {
            Follow::Some
        } else {
            Follow::No
        };
        self.step(nanos, follow)
    }

    /// One advance, and then the steps of the followers that `follow` says.
    fn step(&mut self, nanos: Nanos, follow: Follow) -> Vec<(u64, Outcome<A>)> {
        self.clock.advance(nanos);
        let now = self.clock.now();
        let mut released = Vec::new();
        let (Some(engine), Some(reader)) = (self.engine.as_mut(), self.reader.as_ref()) else {
            return released;
        };
        if self.oracle.is_some() {
            let all = follow == Follow::All;
            let replica = self.replica.as_ref();
            self.driver.step(engine, replica, &mut self.rng, all);
        }
        engine.set_time(self.clock.wall());
        engine.tick();
        if self.oracle.is_some() {
            self.driver
                .after_turn(engine, &mut self.rng, follow == Follow::All);
        }
        let durable = reader.last();
        self.history.seen_durable(durable);
        let stopped = engine.is_stopped();
        while let Some((token, outcome)) = engine.next_outcome() {
            if let Some(oracle) = self.oracle.as_mut() {
                oracle.released(token, &outcome, engine.assigned());
            }
            self.history.released(token, &outcome, durable, stopped);
            self.transcript
                .push(format!("{now:>12} <- {token} {outcome:?}"));
            released.push((token, outcome));
        }
        self.stats.outcomes += released.len() as u64;
        if let Some(oracle) = self.oracle.as_mut() {
            oracle.advance(durable.min(engine.durable()));
            for (rule, detail) in oracle.take_found() {
                self.history.violate(rule, detail);
            }
        }
        if let (Some(readers), Some(oracle)) = (self.readers.as_mut(), self.oracle.as_ref()) {
            readers.look(oracle.reference(), false);
            for (rule, detail) in readers.take_found() {
                self.history.violate(rule, detail);
            }
        }
        if engine.held() == 0 {
            self.history.nothing_held(stopped);
        }
        if stopped {
            // Only the log: the replica may still save a snapshot of what
            // is durable.
            let log = self.disk.stats_in(&self.log_dir);
            let counts = (log.syncs, log.writes);
            match self.frozen {
                None => {
                    self.frozen = Some(counts);
                    self.stats.stops += 1;
                    let reason = engine.stop_reason().unwrap_or_default();
                    self.transcript
                        .push(format!("{now:>12} the engine has stopped: {reason}"));
                }
                Some(before) if before != counts => {
                    self.frozen = Some(counts);
                    self.history.violate(
                        Rule::Stopped,
                        format!(
                            "the log was written or synced after the engine stopped: {} syncs and {} writes became {} and {}",
                            before.0, before.1, counts.0, counts.1
                        ),
                    );
                }
                Some(_) => {}
            }
        }
        if follow != Follow::No {
            self.follow(follow);
        }
        self.note_struck();
        released
    }

    /// One step of the replica, which reads what is durable and saves a
    /// snapshot when one is due, and of the views and sinks that `follow`
    /// says. Then the log is let go of what none of them needs any more.
    fn follow(&mut self, follow: Follow) {
        let Some(replica) = self.replica.as_mut() else {
            return;
        };
        let now = self.clock.now();
        let before = replica.newest();
        match replica.step() {
            Ok(progress) => self.replica_busy = progress,
            Err(e) => {
                self.replica_busy = false;
                self.stats.replica_errors += 1;
                self.transcript
                    .push(format!("{now:>12} the replica failed: {e}"));
            }
        }
        if self.oracle.is_some() {
            self.driver.followed(replica);
        }
        if let Some(readers) = self.readers.as_mut() {
            readers.follow(replica.core().tables_version());
        }
        let newest = replica.newest();
        let saved = newest != before;
        if saved {
            self.transcript
                .push(format!("{now:>12} snapshot at {newest}"));
        }
        for slot in &mut self.slots {
            if follow == Follow::Some && !self.rng.chance(1, 2) {
                continue;
            }
            if let Some(e) = slot.step() {
                self.stats.follower_errors += 1;
                self.transcript
                    .push(format!("{now:>12} {} failed: {e}", slot.name));
            }
        }
        self.release(saved);
    }

    /// Lets the log drop what neither the replica nor any view or sink
    /// needs any more, as the runtime does: up to the snapshot before the
    /// replica's newest, or less if a view or a sink is further behind.
    /// `saved` says whether the replica has just saved a snapshot.
    fn release(&mut self, saved: bool) {
        let Some(replica) = self.replica.as_mut() else {
            return;
        };
        if !self.cfg.release || self.oracle.is_some() {
            return;
        }
        let others = self
            .slots
            .iter()
            .filter_map(Slot::position)
            .min()
            .unwrap_or(Lsn(u64::MAX));
        let settled = replica.settled();
        if saved && others < settled {
            self.stats.held_back += 1;
        }
        let upto = settled.min(others);
        if upto <= self.released {
            return;
        }
        match replica.release(others) {
            Ok(()) => {
                self.released = upto;
                self.stats.releases += 1;
            }
            Err(e) => self.transcript.push(format!(
                "{:>12} the log was not released: {e}",
                self.clock.now()
            )),
        }
    }

    /// Advances by [`SimConfig::step`] until the engine has nothing in
    /// flight, nothing to write and nothing held, and the replica, the views
    /// and the sinks have read everything, or until the engine has stopped
    /// and said so to everyone. Each of them takes a step each time. One
    /// whose last step failed is not waited for. Returns the outcomes
    /// released on the way.
    ///
    /// Timers that are not due yet are not waited for. Neither is a
    /// write-and-sync that hangs ([`SimDisk::hung`]): nothing settles while
    /// one does, and only a crash ends it.
    pub fn settle(&mut self) -> Vec<(u64, Outcome<A>)> {
        let mut released = Vec::new();
        for _ in 0..SETTLE_STEPS {
            released.extend(self.step(self.cfg.step, Follow::All));
            if self.is_settled() {
                return released;
            }
            if self.disk.hung() > 0 {
                self.note("settle stopped: a write-and-sync hangs");
                return released;
            }
        }
        self.note("settle gave up");
        released
    }

    fn is_settled(&self) -> bool {
        let Some(engine) = &self.engine else {
            return true;
        };
        let quiet = if engine.is_stopped() {
            engine.held() == 0
        } else {
            engine.is_idle()
        };
        let handed = self.oracle.is_none() || self.driver.is_quiet(engine);
        quiet && handed && !self.replica_busy && self.slots.iter().all(|slot| !slot.busy)
    }

    // ---- faults

    /// Makes the next `n` syncs of the log fail. The failure strikes the
    /// next sync of a file of the log, whatever it is for: an append, the
    /// preparation of a new segment, or the opening of the log. Saves of
    /// snapshots are not struck; [`SnapshotFiles::fail_next_saves`] makes
    /// those fail.
    pub fn fail_next_syncs(&mut self, n: u32) {
        self.note(format!("the next {n} sync(s) of the log will fail"));
        self.disk.fail_next_syncs_in(&self.log_dir, n);
    }

    /// Makes the next `n` writes to the log fail part of the way through.
    pub fn fail_next_writes(&mut self, n: u32) {
        self.note(format!("the next {n} write(s) to the log will fail"));
        self.disk.fail_next_writes_in(&self.log_dir, n);
    }

    /// Makes the next `n` syncs of files in the directory `dir` fail. A
    /// test aims failures at one view or sink this way, with a directory
    /// from [`World::follower_dirs`].
    pub fn fail_next_syncs_in(&mut self, dir: &str, n: u32) {
        self.note(format!("the next {n} sync(s) in {dir} will fail"));
        self.disk.fail_next_syncs_in(dir, n);
    }

    /// Makes the next `n` writes to files in the directory `dir` fail part
    /// of the way through, as [`World::fail_next_syncs_in`] does for syncs.
    pub fn fail_next_writes_in(&mut self, dir: &str, n: u32) {
        self.note(format!("the next {n} write(s) in {dir} will fail"));
        self.disk.fail_next_writes_in(dir, n);
    }

    /// Crashes the simulated machine and recovers: unsynced writes are kept,
    /// lost or torn as the fault settings say, the engine and everything it
    /// held is gone, and a new engine is started from the newest snapshot
    /// that reads back intact and the log.
    ///
    /// If the recovery fails the world is down, and the call can be made
    /// again.
    pub fn crash(&mut self) -> Result<Recovery, SimError> {
        self.crash_and(|_| {})
    }

    /// Like [`World::crash`], and shows `look` the disk as the crash left
    /// it, before the log is opened again. A test uses it to see what a
    /// crash did to the files, or to damage them before the recovery.
    pub fn crash_and(&mut self, look: impl FnOnce(&SimDisk)) -> Result<Recovery, SimError> {
        self.note("crash");
        self.disk.crash();
        self.stats.crashes += 1;
        self.go_down();
        look(&self.disk);
        self.recover()
    }

    /// Recovers from a crash of the machine that has happened already: what
    /// [`World::crash`] does after the crash itself. Of the worlds that
    /// share a disk ([`World::on_disk`]), one crashes the machine and each
    /// of the others is told with this.
    ///
    /// If the recovery fails the world is down, and [`World::restart`] can
    /// try again.
    pub fn crashed(&mut self) -> Result<Recovery, SimError> {
        self.note("crash");
        self.stats.crashes += 1;
        self.go_down();
        self.recover()
    }

    /// Stops the process and starts it again, without a crash of the
    /// machine: the engine and everything it held is gone, and the disk
    /// keeps what was written to it, synced or not.
    ///
    /// If the recovery fails the world is down, and the call can be made
    /// again.
    pub fn restart(&mut self) -> Result<Recovery, SimError> {
        self.note("restart");
        self.stats.restarts += 1;
        self.go_down();
        self.recover()
    }

    fn go_down(&mut self) {
        if self
            .engine
            .as_ref()
            .is_some_and(|e| e.assigned() > e.durable())
        {
            self.stats.mid_append += 1;
        }
        self.engine = None;
        self.replica = None;
        self.reader = None;
        for slot in &mut self.slots {
            slot.close();
        }
        self.replica_busy = false;
        self.frozen = None;
        self.history.went_down();
        if let Some(oracle) = self.oracle.as_mut() {
            oracle.closed();
        }
        self.driver.reset();
        if let Some(readers) = self.readers.as_mut() {
            readers.reset();
        }
    }

    fn recover(&mut self) -> Result<Recovery, SimError> {
        let opened = self.open();
        self.note_struck();
        match opened {
            Ok(recovery) => {
                self.stats.recoveries += 1;
                self.stats.from_snapshot += u64::from(recovery.snapshot.is_some());
                self.stats.lost += recovery.lost;
                self.stats.kept += recovery.kept;
                self.note(format!(
                    "recovered: the log holds {} to {}, snapshot {}, {} lost, {} kept",
                    recovery.first,
                    recovery.last,
                    recovery
                        .snapshot
                        .map_or("none".to_string(), |lsn| format!("at {lsn}")),
                    recovery.lost,
                    recovery.kept
                ));
                self.recovery = Some(recovery.clone());
                Ok(recovery)
            }
            Err(e) => {
                self.stats.failed_recoveries += 1;
                self.note(format!("recovery failed: {e}"));
                Err(e)
            }
        }
    }

    /// Opens every view and sink, each with a reader of its own of the log
    /// of `engine`.
    fn open_followers(&mut self, engine: &Engine<A, u64, H>) -> Result<(), SimError> {
        let partition = self.cfg.engine.partition;
        let clock: Arc<dyn Clock> = Arc::new(self.clock.clone());
        for slot in &mut self.slots {
            let reader = engine.reader().map_err(SimError::Log)?;
            slot.open(
                &self.app,
                partition,
                self.disk.dir(&slot.dir),
                Arc::clone(&clock),
                reader,
            )?;
        }
        Ok(())
    }

    fn open(&mut self) -> Result<Recovery, SimError> {
        let wal_cfg = WalConfig {
            segment_size: self.cfg.segment_size,
            reuse_segments: self.cfg.reuse_segments,
            writes_in_flight: self.cfg.writes_in_flight,
        };
        // The log's secret is decided by the seed, like everything else, and
        // drawn apart from the world's own choices, which stay what they
        // were. A log that exists keeps the one it has (DX11318).
        let secret = LogSecret::new(Rng::new(self.cfg.seed ^ LOG_SECRET_SEED).next_u64());
        let dir = self.disk.dir(&self.log_dir);
        let dir = if self.cfg.writes_in_flight > 1 {
            dir.writes_in_flight(self.cfg.writes_in_flight)
                .map_err(|e| SimError::Log(LogError::Io(e)))?
        } else {
            dir
        };
        let wal = Wal::open_with_secret(dir, wal_cfg, secret).map_err(SimError::Log)?;
        let (first, last) = (wal.first(), wal.last());
        // Not what it was before: a crash can bring back a segment whose
        // removal was not durable.
        self.first = first;
        let reader = wal.reader().map_err(SimError::Log)?;
        let oracle_reader = match self.oracle {
            Some(_) => Some(wal.reader().map_err(SimError::Log)?),
            None => None,
        };
        let (lost, kept) = self.history.recovered(last);

        let mut log: Box<dyn Log> = Box::new(wal);
        if let Some(wrap) = self.wrap.as_mut() {
            log = wrap(log, &self.clock);
        }
        let log: Box<dyn Log> = Box::new(Tap::new(log, self.history.written()));

        let store_error = |e: StoreError| SimError::Engine(EngineError::Store(e));
        let mut store = self.snapshots.open().map_err(store_error)?;
        // A start that lacks records because the disk damaged the snapshots
        // that held them is told so here, as damage.
        let snapshot = store.latest_for(first).map_err(store_error)?;
        let cfg = self.cfg.engine.clone();
        let mut engine = Engine::open(
            self.app.clone(),
            (self.hooks)(),
            log,
            snapshot
                .as_ref()
                .map(|(lsn, bytes)| (*lsn, bytes.as_slice())),
            cfg.clone(),
        )
        .map_err(SimError::Engine)?;
        // A driver gives the engine the time before it offers anything, so
        // a request made before the first advance is decided at the
        // clock's time and not at the time of the last record.
        engine.set_time(self.clock.wall());

        // The replica starts from what the engine was opened from.
        let mut core = match &snapshot {
            Some((lsn, bytes)) => Core::restore(
                self.app.clone(),
                cfg.partition,
                cfg.idem_entries,
                cfg.idem_bytes,
                *lsn,
                bytes,
            )
            .map_err(SimError::Engine)?,
            None => Core::new(
                self.app.clone(),
                cfg.partition,
                cfg.idem_entries,
                cfg.idem_bytes,
            ),
        };
        core.set_idem_legacy_max_records(cfg.effective_idem_legacy_max_records());
        let follower = engine.reader().map_err(SimError::Log)?;
        let replica = Replica::new(core, follower, store, self.cfg.snapshot_every);
        if let Err(e) = self.open_followers(&engine) {
            for slot in &mut self.slots {
                slot.close();
            }
            return Err(e);
        }
        if let (Some(oracle), Some(reader)) = (self.oracle.as_mut(), oracle_reader) {
            oracle.opened(reader);
        }
        self.driver.reset();
        self.replica = Some(replica);
        self.engine = Some(engine);
        self.reader = Some(reader);
        self.replica_busy = false;
        self.frozen = None;
        self.released = Lsn::ZERO;
        Ok(Recovery {
            snapshot: snapshot.map(|(lsn, _)| lsn),
            first,
            last,
            lost,
            kept,
        })
    }

    // ---- the oracle

    /// Every rule broken so far, in the order it was seen.
    pub fn violations(&self) -> &[Violation] {
        self.history.violations()
    }

    /// Checks the log and the state against the history of the run.
    ///
    /// It can be called at any time, and is meant to be called after every
    /// recovery. It checks that:
    ///
    /// * every record the log holds is the record that was written at that
    ///   position, and the positions are consecutive;
    /// * every command that was acknowledged has its record in the log, at
    ///   the position it was acknowledged at, with the same routing key,
    ///   and for a command with an idempotency key the same reply;
    /// * no outcome ever released reflects a position the log does not
    ///   hold;
    /// * the engine's state is byte for byte the state that a fresh
    ///   partition reaches by applying every record from the first, and so
    ///   is every snapshot still held once the records after it are
    ///   applied to it;
    /// * a remembered command sent again comes back at once as a duplicate,
    ///   with the position and the reply of the first time, and leaves the
    ///   state as it was;
    /// * the snapshot the replica saved last, and the one before it that the
    ///   log is kept from, both read back intact;
    /// * every view holds what a fresh copy of its projection makes of the
    ///   records up to its checkpoint, and its checkpoint has not gone back
    ///   past one it committed;
    /// * every sink holds the records of the log from the first, each once
    ///   and in order, up to at least the last position it was delivered or
    ///   said it held;
    /// * the log still holds the record each view and sink needs next.
    ///
    /// The state is compared and commands are sent again only while the
    /// engine holds nothing that is not durable. [`Checked`] says what was
    /// looked at.
    ///
    /// Returns [`SimError::Broken`] with every violation seen so far,
    /// whether this call found it or an outcome showed it when it was
    /// released. Violations are never forgotten: once one is seen, every
    /// later check fails.
    ///
    /// What the check reads, it reads with the disk's faults held off
    /// ([`SimDisk::undisturbed`]): it looks at what is there. When the log
    /// refuses to read a position as corrupt and that exact position overlaps
    /// disk-injected damage in the log directory (or a lost directory entry
    /// there), the check ends with [`SimError::Unreadable`] and records no
    /// violation for it. Unexplained log corruption records a [`Rule::Lost`]
    /// violation instead.
    ///
    /// Likewise, when the disk has flipped a bit in, lost, or misdirected a
    /// synced write in a view's directory (or its `journal` subdirectory) and
    /// that view refuses to scan as corrupt with no other rule broken, the
    /// check ends with [`SimError::Follower`] carrying that corruption error.
    pub fn check(&mut self) -> Result<Checked, SimError> {
        let disk = self.disk.clone();
        disk.undisturbed(|| self.check_what_is_there())
    }

    /// Returns whether `err` represents corruption explained by disk-injected
    /// damage at the corresponding location (per-position WAL byte/header/chain
    /// overlap or lost directory entry for WAL corruption, snapshot directory
    /// file damage for snapshot corruption, or follower directory / `journal`
    /// file damage for view corruption).
    pub fn is_explained_damage(&self, err: &SimError) -> bool {
        match err {
            SimError::Log(LogError::Corrupt { lsn, .. })
            | SimError::Unreadable(LogError::Corrupt { lsn, .. })
            | SimError::Engine(EngineError::Log(LogError::Corrupt { lsn, .. })) => {
                self.wal_corrupt_overlaps_disk_damage(*lsn)
            }
            SimError::Engine(EngineError::Store(StoreError::Corrupt(_))) => {
                self.disk.has_file_damage_in(&self.snap_dir)
            }
            SimError::Follower {
                name,
                error: EngineError::Store(StoreError::Corrupt(_)),
            } => self
                .slots
                .iter()
                .find(|s| s.name == *name)
                .is_some_and(|s| {
                    self.disk.has_file_damage_in(&s.dir)
                        || self.disk.has_file_damage_in(&format!("{}/journal", s.dir))
                }),
            _ => false,
        }
    }

    /// Returns whether `LogError::Corrupt { lsn: corrupt_lsn, .. }` overlaps
    /// disk-injected damage in `self.log_dir`.
    fn wal_corrupt_overlaps_disk_damage(&self, corrupt_lsn: Lsn) -> bool {
        if self.disk.stats_in(&self.log_dir).lost_dirs > 0 {
            return true;
        }
        let names = self
            .disk
            .undisturbed(|| self.disk.dir(&self.log_dir).list().unwrap_or_default());
        let mut segs: Vec<(u64, String)> = names
            .iter()
            .filter_map(|name| parse_wal_seg_seq(name).map(|seq| (seq, name.clone())))
            .collect();
        segs.sort_by_key(|(seq, _)| *seq);

        if corrupt_lsn == Lsn::ZERO {
            for mark in [
                "closed",
                "idle",
                "archived",
                "archived.tmp",
                "settle",
                "settle.new",
                "settle.copy",
            ] {
                if !self.disk.damaged_ranges(&self.log_dir, mark).is_empty() {
                    return true;
                }
            }
            for (idx, (_, name)) in segs.iter().enumerate() {
                let ranges = self.disk.damaged_ranges(&self.log_dir, name);
                if !overlaps_byte_range(&ranges, 0, WAL_SEG_HEADER as u64) {
                    continue;
                }
                let header_invalid = self
                    .disk
                    .read_file(&self.log_dir, name)
                    .is_none_or(|bytes| decode_wal_seg_header(&bytes).is_none());
                if idx == 0 || header_invalid {
                    return true;
                }
            }
            return false;
        }

        // Parse valid segment headers in sequence order so we can map
        // `corrupt_lsn` to its segment `[seg.first, next_seg.first)`.
        let mut parsed: Vec<(usize, WalSegHeader)> = Vec::new();
        let mut bad_headers: Vec<usize> = Vec::new();
        for (idx, (_, name)) in segs.iter().enumerate() {
            let Some(bytes) = self.disk.read_file(&self.log_dir, name) else {
                bad_headers.push(idx);
                continue;
            };
            match decode_wal_seg_header(&bytes) {
                Some(hdr) => parsed.push((idx, hdr)),
                None => bad_headers.push(idx),
            }
        }
        // Check whether a damaged segment header stands where `corrupt_lsn`
        // would reside (before the first valid segment after a preceding one).
        for idx in bad_headers {
            let name = &segs[idx].1;
            let ranges = self.disk.damaged_ranges(&self.log_dir, name);
            if overlaps_byte_range(&ranges, 0, WAL_SEG_HEADER as u64) {
                let prev_first = parsed
                    .iter()
                    .rev()
                    .find(|(pidx, hdr)| *pidx < idx && hdr.first > 0)
                    .map(|(_, hdr)| hdr.first);
                let next_first = parsed
                    .iter()
                    .find(|(pidx, hdr)| *pidx > idx && hdr.first > 0)
                    .map(|(_, hdr)| hdr.first);
                let lo = prev_first.unwrap_or(1);
                let hi = next_first.unwrap_or(u64::MAX);
                if corrupt_lsn.0 >= lo && corrupt_lsn.0 < hi {
                    return true;
                }
            }
        }

        let active_segs: Vec<(usize, WalSegHeader)> = parsed
            .into_iter()
            .filter(|(_, hdr)| hdr.first > 0)
            .collect();
        let Some(pos) = active_segs.iter().enumerate().position(|(k, (_, hdr))| {
            let next_first = active_segs.get(k + 1).map_or(u64::MAX, |(_, nh)| nh.first);
            corrupt_lsn.0 >= hdr.first && corrupt_lsn.0 < next_first
        }) else {
            return false;
        };

        let (seg_idx, hdr) = active_segs[pos];
        let seg_name = &segs[seg_idx].1;
        let ranges = self.disk.damaged_ranges(&self.log_dir, seg_name);
        if overlaps_byte_range(&ranges, 0, WAL_SEG_HEADER as u64) {
            return true;
        }
        if corrupt_lsn.0 == hdr.first
            && pos > 0
            && !self
                .disk
                .damaged_ranges(&self.log_dir, &segs[active_segs[pos - 1].0].1)
                .is_empty()
        {
            return true;
        }
        let Some(bytes) = self.disk.read_file(&self.log_dir, seg_name) else {
            return false;
        };

        let hlen = hdr.frame_header_len();
        let mut offset = WAL_SEG_HEADER;
        let mut next_lsn = hdr.first;
        let mut prev_chain = hdr.prev_chain_hash;
        let mut prev_batch_range: Option<(u64, u64)> = None;
        while offset.saturating_add(hlen) <= bytes.len() {
            let h = &bytes[offset..offset + hlen];
            if h.iter().all(|&b| b == 0) {
                break;
            }
            let Some(frame) = decode_wal_frame_header(h, &hdr) else {
                if next_lsn == corrupt_lsn.0 {
                    return overlaps_byte_range(&ranges, offset as u64, (offset + hlen) as u64);
                }
                return false;
            };
            if frame.first != next_lsn {
                if next_lsn == corrupt_lsn.0 || frame.first == corrupt_lsn.0 {
                    return overlaps_byte_range(&ranges, offset as u64, (offset + hlen) as u64);
                }
                return false;
            }
            let body_start = offset + hlen;
            let body_end = body_start.saturating_add(frame.body_len as usize);
            let batch_end = body_end.saturating_add(frame.pad as usize);
            let batch_last_excl = frame.first.saturating_add(u64::from(frame.count));
            let covers = corrupt_lsn.0 >= frame.first && corrupt_lsn.0 < batch_last_excl;

            let chain_bad = hdr.is_chained() && frame.parent != prev_chain;
            let truncated = batch_end > bytes.len();
            let body_bad = truncated
                || zr_base::crc32c(&bytes[body_start..body_end]) != frame.body_crc
                || !wal_body_valid(&bytes[body_start..body_end], frame.count);
            let pad_bad = truncated || bytes[body_end..batch_end].iter().any(|&b| b != 0);

            if chain_bad || body_bad || pad_bad {
                let end_u64 = (batch_end.min(bytes.len())) as u64;
                if covers {
                    if overlaps_byte_range(&ranges, offset as u64, end_u64) {
                        return true;
                    }
                    if chain_bad
                        && let Some((ps, pe)) = prev_batch_range
                        && overlaps_byte_range(&ranges, ps, pe)
                    {
                        return true;
                    }
                    return false;
                }
                if next_lsn == corrupt_lsn.0
                    && overlaps_byte_range(&ranges, offset as u64, (offset + hlen) as u64)
                {
                    return true;
                }
                return false;
            }

            if covers {
                // Header, chain, body CRC, framing, and padding are all intact
                // at `corrupt_lsn`. Still check whether disk damage struck the
                // batch span itself (e.g. a record decoded poorly inside the
                // batch).
                return overlaps_byte_range(&ranges, offset as u64, batch_end as u64);
            }

            prev_batch_range = Some((offset as u64, batch_end as u64));
            if hdr.is_chained() {
                prev_chain = zr_base::batch_chain_hash(
                    frame.parent,
                    frame.view,
                    frame.first,
                    frame.count,
                    frame.body_crc,
                );
            }
            next_lsn = batch_last_excl;
            offset = batch_end;
        }
        false
    }

    fn check_what_is_there(&mut self) -> Result<Checked, SimError> {
        self.stats.checks += 1;
        let (first, pre_corrupt) = {
            let reader = self.reader.as_mut().ok_or(SimError::Down)?;
            let first = first_held(reader.as_mut(), self.first);
            let mut at = first;
            let last = reader.last();
            let mut found = None;
            while at <= last {
                match reader.read(at, 1024, &mut |_, _| Ok(())) {
                    Ok(next) if next > at => at = next,
                    Err(e @ LogError::Corrupt { .. }) => {
                        found = Some(e);
                        break;
                    }
                    _ => break,
                }
            }
            (first, found)
        };
        self.first = first;
        if let Some(e @ LogError::Corrupt { lsn, .. }) = pre_corrupt {
            if self.wal_corrupt_overlaps_disk_damage(lsn) {
                let line = format!(
                    "{:>12} check: the log reports damage where it is read: {e}",
                    self.clock.now()
                );
                self.transcript.push(line);
                return Err(SimError::Unreadable(e));
            }
            self.history.violate(
                Rule::Lost,
                format!("the log reports unexplained corruption at {lsn}: {e}"),
            );
        }
        let (Some(engine), Some(reader)) = (self.engine.as_mut(), self.reader.as_mut()) else {
            return Err(SimError::Down);
        };
        let quiet = !engine.is_stopped()
            && engine.assigned() == engine.durable()
            && engine.durable() == reader.last();
        let core = if quiet { Some(engine.core()) } else { None };
        let snapshots = match self.snapshots.intact() {
            Ok(snapshots) => snapshots,
            Err(e) => {
                self.history.violate(
                    Rule::Fallback,
                    format!("the snapshot files could not be read: {e}"),
                );
                Vec::new()
            }
        };
        if let Some(replica) = &self.replica {
            for (which, lsn) in [
                ("newest snapshot", replica.newest()),
                ("snapshot the log is kept from", replica.settled()),
            ] {
                if lsn > Lsn::ZERO && !snapshots.iter().any(|(at, _)| *at == lsn) {
                    let intact: Vec<Lsn> = snapshots.iter().map(|(at, _)| *at).collect();
                    self.history.violate(
                        Rule::Fallback,
                        format!(
                            "the replica's {which}, at {lsn}, does not read back intact; the snapshots that do are at {intact:?}"
                        ),
                    );
                }
            }
        }
        let last = reader.last();
        let mut checked = self.history.check(reader.as_mut(), first, core, &snapshots);
        let mut bad = Vec::new();
        let mut damaged_view: Option<(String, String)> = None;
        {
            let written = self.history.written();
            let written = lock(&written);
            let log = Held {
                written: &written,
                first,
                last,
            };
            let partition = self.cfg.engine.partition;
            let disk = &self.disk;
            let dir_media_damage = |path: &str| {
                let stats = disk.stats_in(path);
                stats.rotted_bits > 0 || stats.lost_writes > 0 || stats.misdirected_writes > 0
            };
            for slot in &mut self.slots {
                let dir = disk.dir(&slot.dir);
                let media_damage = dir_media_damage(&slot.dir)
                    || dir_media_damage(&format!("{}/journal", slot.dir));
                match slot.check(&self.app, partition, dir, &log, media_damage, &mut bad) {
                    SlotCheck::Skipped => {}
                    SlotCheck::Checked => match slot.store() {
                        Some(_) => checked.views += 1,
                        None => checked.sinks += 1,
                    },
                    SlotCheck::Damaged(msg) => {
                        checked.views += 1;
                        damaged_view.get_or_insert_with(|| (slot.name.clone(), msg));
                    }
                }
            }
        }
        for (rule, detail) in bad {
            self.history.violate(rule, detail);
        }
        if let (true, Some(oracle)) = (quiet, self.oracle.as_mut()) {
            oracle.advance(engine.durable());
            oracle.look(engine, &mut self.rng);
            for (rule, detail) in oracle.take_found() {
                self.history.violate(rule, detail);
            }
            if let Some(readers) = self.readers.as_mut() {
                readers.look(oracle.reference(), true);
                for (rule, detail) in readers.take_found() {
                    self.history.violate(rule, detail);
                }
            }
        }

        if quiet && engine.held() == 0 && !self.history.forgetful() {
            let known: Vec<Probe<A::Command>> = {
                let all: Vec<_> = self.history.known().collect();
                let stride = all.len().div_ceil(PROBES).max(1);
                let start = self.stats.checks as usize % stride;
                all.into_iter()
                    .skip(start)
                    .step_by(stride)
                    .map(|(idem, key, k)| {
                        (
                            idem,
                            key.to_vec(),
                            k.lsn,
                            k.reply.clone(),
                            k.command.clone(),
                        )
                    })
                    .collect()
            };
            let mut before = Vec::new();
            engine.core().snapshot_kernel(&mut before);
            for (idem, key, lsn, reply, command) in known {
                let token = self.history.token();
                engine.command(token, &Caller::key(&key), Some(idem), command);
                let what = format!(
                    "the command for {} with idempotency key {}, first acknowledged at position {lsn}, was sent again",
                    text(&key),
                    idem.0
                );
                match engine.next_outcome() {
                    Some((
                        _,
                        Outcome::Accepted {
                            position,
                            reply: again,
                            duplicate: true,
                        },
                    )) => {
                        let codec_ctx = CodecCtx::new(position.partition, &key, position);
                        let mut bytes = Vec::new();
                        self.app.encode_reply(&again, &codec_ctx, &mut bytes);
                        if position.lsn != lsn || bytes != reply {
                            self.history.violate(
                                Rule::Duplicate,
                                format!(
                                    "{what} and came back as a duplicate of position {} with {}",
                                    position.lsn,
                                    if bytes == reply {
                                        "the same reply"
                                    } else {
                                        "another reply"
                                    }
                                ),
                            );
                        }
                    }
                    Some((_, other)) => self.history.violate(
                        Rule::Duplicate,
                        format!(
                            "{what} and was answered {}, not as a duplicate",
                            name(&other)
                        ),
                    ),
                    None => self.history.violate(
                        Rule::Duplicate,
                        format!("{what} and was not answered at once, so it was decided again"),
                    ),
                }
                checked.duplicates += 1;
            }
            let mut after = Vec::new();
            engine.core().snapshot_kernel(&mut after);
            if before != after {
                self.history.violate(
                    Rule::Duplicate,
                    "sending remembered commands again changed the state".to_string(),
                );
            }
        }

        let broken = self.history.violations().to_vec();
        self.note(format!(
            "check: {} records, {} acknowledged, {} snapshots, {} sent again, {} violation(s)",
            checked.records,
            checked.acknowledged,
            checked.snapshots,
            checked.duplicates,
            broken.len()
        ));
        if let Some((name, msg)) = damaged_view
            && broken.is_empty()
        {
            self.note(format!(
                "check: {name} reports damage where it is read: {msg}"
            ));
            return Err(SimError::Follower {
                name,
                error: EngineError::Store(StoreError::Corrupt(msg)),
            });
        }
        if broken.is_empty() {
            Ok(checked)
        } else {
            Err(SimError::Broken(broken))
        }
    }
}
