//! `zr-bench view`: a view fed from the log by the view follower, as an
//! application's read model is fed, and measured.
//!
//! ```text
//! zr-bench view [--store map|mem] [--order random|ordered]
//!          [--entries 1000000 | --gib G] [--keys K] [--from P]
//!          [--log memory|disk] [--dir PATH] [--sync full|os]
//!          [--direct-io on|off] [--uring on|off]
//!          [--lookups 100000] [--busy-lookups 0] [--scan 1000000]
//! ```
//!
//! Each record of the log is 300 bytes as the log frames it: a key of 32
//! bytes, a reply of 44 bytes that the follower passes over, and one fact of
//! 200 bytes. The projection puts the fact under the record's key, so an
//! entry of the view is 240 bytes as the map view counts its entries: the
//! key, the value and 8.
//!
//! - `--store` names the view store: `map`, the view kept in a map in
//!   memory and in files under `--dir`/view ([`FileViewStore`]), or `mem`,
//!   the view in memory alone ([`MemViewStore`]). A folder that holds a view
//!   already is refused, since the view would be taken up where it ended.
//! - `--order`: keys at random, or in order.
//! - `--entries`: the records in the log; or `--gib`, as many as that many
//!   GiB of log holds.
//! - `--keys`: how many keys the records are spread over; by default each
//!   record has a key of its own. With fewer keys than records, later
//!   records put keys again, and the view holds one entry for each key.
//! - `--from`: the position the view starts at, empty; the records after it
//!   are fed.
//! - `--log memory`: each record is made as the follower reads it, so the
//!   figures are the follower's and the store's, and the making of each
//!   record, which the log alone shows the cost of. `--log disk`: the
//!   log under `--dir`/log, written in batches of 1,024 records, as many as
//!   the follower reads at a step; or the one there, if it was written for
//!   the same keys, extended where it is shorter, for the run alone. Reading
//!   it is then part of the figures: they are the rate at which a view is
//!   fed from a log.
//! - `--sync`, `--direct-io` and `--uring`: how the files under `--dir` are
//!   written.
//! - `--busy-lookups`: lookups a second made while the view is fed, on a
//!   thread of their own; none by default.
//!
//! A run that would write more than half the bytes free under `--dir` is
//! refused before it writes. A run makes its view, and a log it writes from
//! nothing, each in a folder of its own, `--dir`/view and `--dir`/log, and
//! `--dir` too when it is not there; one that is there already, even empty,
//! is refused before anything is written, and left. A run removes its view
//! once it is measured. A run cut short, by a panic or by SIGINT or SIGTERM,
//! also removes the other folders it made, whole, however far it got in
//! them, and ends with 128 and the signal's number when a signal cut it
//! short; a signal ignored when the run started, as by a command run in the
//! background, is left so. A log it found is left as it was found: a run
//! that writes past its end cuts it back to where it ended as the run ends,
//! however it ends, well too, so that each run of a log is fed from the log
//! as it was found.
//!
//! What it measures, in this order:
//!
//! - take-in: records fed a second, from the start to the end and over the
//!   last tenth; and the time of each step of the follower (a read of up to
//!   1,024 records, their projection and one commit) and of each commit,
//!   the time the store holds the follower's thread, with the commits' time
//!   in all. A step that hands over no batch the store takes is counted
//!   apart, and so are the batches the store gives back: one that only
//!   settles the view's writes on their way, or whose batch the store,
//!   holding as much as it may, gives back to be handed over again;
//! - resident memory an entry, what the process grew by while the view was
//!   fed, divided by the entries (Linux only);
//! - lookups of keys the view holds and of keys it lacks, spread among them,
//!   each timed on its own, so each time includes about one read of the
//!   clock, which is given;
//! - with `--busy-lookups`, lookups of keys the view holds made while it is
//!   fed, each timed twice: from when it was due, so that a lookup which
//!   meets a commit counts its wait, and so do those due while it waited,
//!   which is what a caller sees; and in the call alone, which leaves out
//!   the time the lookup thread was late, as on a loaded machine where it
//!   waits for a processor;
//! - a scan of the view from its first key, of `--scan` entries;
//! - the time to open the view again from its files (the map view only),
//!   warm: the files were just written and are in the page cache;
//! - the rate at which the same log gives the same records, parsed, with
//!   no view: what take-in cannot pass. It is warm too: it reads again what
//!   take-in has just read.
//!
//! The run ends with one line, `view name=value ...`, for scripts.

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use zr_base::Histogram;
use zr_core::record::{RecordView, RecordWriter};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Log, LogError, LogReader, Lsn,
    PartitionId, Projection, QueryCtx, Records, StoreError, Submitted, Timestamp, ViewBatch,
    ViewReader, ViewStore,
};
use zr_engine::{Follower, SharedView, ViewFollower, view_get, view_scan};
use zr_io::system::{free_bytes, on_stop};
use zr_io::{Dir, StdDir, StdOptions, SyncMode};
use zr_runtime::{DirStorage, Storage};
use zr_store::{FileViewStore, MemViewStore, ViewConfig};

use crate::Args;

/// The options of the load.
const KNOWN: &[&str] = &[
    "store",
    "order",
    "entries",
    "gib",
    "keys",
    "from",
    "log",
    "dir",
    "sync",
    "direct-io",
    "uring",
    "lookups",
    "busy-lookups",
    "scan",
];

/// The bytes of a record's key.
const KEY: usize = 32;
/// The bytes of a record's reply.
const REPLY: usize = 44;
/// The bytes of a record's fact, the value the view keeps.
const VALUE: usize = 200;
/// What the map view counts for an entry: its key, its value and 8.
const ENTRY: u64 = 8 + KEY as u64 + VALUE as u64;
/// The records of a batch of the log on disk: as many as the follower reads
/// at a step, so that each step reads whole batches.
const LOG_BATCH: u64 = 1024;
/// The bytes a record takes in the log on disk beyond its own, at most.
const LOG_RECORD_EXTRA: u64 = 4;
/// The bytes the log on disk may hold beyond its records: segments made
/// ahead of the end.
const LOG_SLACK: u64 = 128 << 20;
/// The bytes an entry put takes in the map view's files, at most.
const JOURNAL_ENTRY: u64 = ENTRY + 16;
/// The bytes the map view's files may hold beyond its entries.
const VIEW_SLACK: u64 = 2 << 20;
/// Cuts a run short, for tests, as [`Fail`] says.
const FAIL: &str = "ZR_BENCH_VIEW_FAIL";
/// The size of a log segment when [`FAIL`] asks for a signal as the log is
/// written, or [`SMALL`] is set: small, so that new segment files are made
/// all the while.
const SMALL_SEGMENT: u64 = 1 << 20;
/// Has the log make its new segments of [`SMALL_SEGMENT`], for tests that
/// write past the end of a log across segments: set to anything.
const SMALL: &str = "ZR_BENCH_VIEW_SMALL_SEGMENTS";
/// How many times a folder is removed again while it is there.
const PASSES: usize = 16;
/// Marks a key the view lacks. A key at random takes its first bytes from
/// its index with this bit set, which no index of a key it holds has.
const ABSENT: u64 = 1 << 63;
/// The bytes read or written at a time as a segment of a log the run found
/// is looked through or cut back.
const STEP: u64 = 1 << 20;

/// Runs the load and ends the process when the first word of `args` is
/// `view`; otherwise returns at once. The benchmark's `main` names the load
/// with this one call.
pub fn run_if_asked(args: &Args) {
    if args.words.first().is_some_and(|what| what == "view") {
        run(args);
        let _ = std::io::stdout().flush();
        std::process::exit(0);
    }
}

/// Runs the load with `args`, which begin with the word `view`.
pub fn run(args: &Args) {
    assert!(
        args.words.len() == 1,
        "zr-bench view takes no words after it: {:?}",
        &args.words[1..]
    );
    let options = ViewOptions::from_args(args);
    // A run stopped by SIGINT or SIGTERM removes what it wrote first.
    let stop = on_stop(stopped).unwrap_or_else(|e| panic!("the stop signals: {e}"));
    let figures = measure(&options);
    drop(stop);
    print(&options, &figures);
}

/// What a run removes: its view (`at_end`), once it is measured or when it
/// is cut short; and what else it wrote from nothing (`if_cut_short`: its
/// log, the log's mark and the folder it made) only when it is cut short. A
/// log it found was there before it, and is left as it was found: one the
/// run writes past the end of (`found`) is cut back to where it ended as the
/// run ends, however it ends.
struct Leave {
    at_end: Vec<PathBuf>,
    if_cut_short: Vec<PathBuf>,
    found: Option<Found>,
}

static LEAVE: Mutex<Leave> = Mutex::new(Leave {
    at_end: Vec::new(),
    if_cut_short: Vec::new(),
    found: None,
});

fn leave() -> std::sync::MutexGuard<'static, Leave> {
    LEAVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Removes what the run is to remove, all of it when it is `cut_short`, and
/// cuts a log it found back to where it was found; returns the list, emptied
/// and still locked.
fn remove_left(cut_short: bool) -> std::sync::MutexGuard<'static, Leave> {
    let mut leave = leave();
    if let Some(found) = leave.found.take()
        && let Err(e) = found.cut_back()
    {
        eprintln!(
            "{}: not cut back to where it was found: {e}",
            found.path.display()
        );
    }
    let mut paths = std::mem::take(&mut leave.at_end);
    let more = std::mem::take(&mut leave.if_cut_short);
    if cut_short {
        paths.extend(more);
    }
    // The latest first: what a folder holds before the folder.
    for path in paths.iter().rev() {
        let removed = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => remove_folder(path),
            Ok(_) => fs::remove_file(path),
            Err(e) => Err(e),
        };
        if let Err(e) = removed
            && e.kind() != ErrorKind::NotFound
        {
            eprintln!("{}: not removed: {e}", path.display());
        }
    }
    leave
}

/// Removes the folder `path` and all it holds.
fn remove_folder(path: &Path) -> std::io::Result<()> {
    remove_folder_by(path, remove_all)
}

/// One pass of the system's over the folder `path`: what it holds as it is
/// listed, then the folder.
fn remove_all(path: &Path) -> std::io::Result<()> {
    fs::remove_dir_all(path)
}

/// Removes the folder `path` with `pass`, again while it is there, up to
/// [`PASSES`] times. A pass fails when a file is made in the folder during
/// it, as the run's own thread goes on writing until the process ends. Once
/// the folder is gone nothing more is made in it: the run makes its folders
/// only under the list's lock, which a run stopped by a signal holds from
/// the removal to its end.
fn remove_folder_by(
    path: &Path,
    mut pass: impl FnMut(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut passes = 0;
    loop {
        passes += 1;
        let Err(e) = pass(path) else {
            return Ok(());
        };
        if fs::symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound) {
            return Ok(());
        }
        if passes == PASSES {
            return Err(e);
        }
    }
}

/// Refuses the folder `path`, which the run would make for `what`, if it is
/// there already: the run makes such a folder its own and removes it whole,
/// and one that was there before is not the run's to fill or to remove.
fn refuse_if_there(path: &Path, what: &str) {
    assert!(
        fs::symlink_metadata(path).is_err(),
        "{}: is there already; the run makes {what} in a folder of its own: remove it, or \
         name another --dir",
        path.display()
    );
}

/// Makes the folder `path`, which must not be there, and lists it in
/// `list`: the caller holds the list's lock, so that a run stopped
/// meanwhile removes the folder once it is made, and nothing makes it again.
fn make_own(path: &Path, list: &mut Vec<PathBuf>) -> std::io::Result<()> {
    fs::create_dir(path)?;
    list.push(path.to_path_buf());
    Ok(())
}

/// A log the run found with fewer records than it asks for, and writes past
/// the end of: where the log ended, so that the run cuts it back to there as
/// it ends, however it ends.
///
/// The log is a folder of segment files, `0000000001.seg` and on, each made
/// at its full size and filled with zeros before it is written, the next
/// one ahead of need; a segment that holds records starts with a header.
/// The end of a log is where the bytes of its last segment that are not
/// zero end, not where a file ends. Cut back, it is a log whose writer
/// stopped there: its next open finds the end as it finds one after a
/// crash, without a record of a close in order.
struct Found {
    /// The folder of the log's segments.
    dir: Arc<dyn Dir>,
    /// Where that folder is.
    path: PathBuf,
    /// The last segment with a header.
    seq: u64,
    /// Where the bytes of that segment that are not zero ended.
    end: u64,
}

impl Found {
    /// Notes where the log whose segments are in the folder `path` ends, as
    /// its open left it. Its syncs are as `io` asks.
    fn note(path: &Path, io: StdOptions) -> std::io::Result<Found> {
        let plain = StdOptions {
            uring: false,
            direct_io: false,
            shared_full_flush: false,
            ..io
        };
        let dir: Arc<dyn Dir> = StdDir::open(path, plain)?;
        let mut seqs = segment_numbers(&*dir)?;
        seqs.sort_unstable();
        for seq in seqs.into_iter().rev() {
            let file = dir.open(&segment_name(seq))?;
            let mut head = [0; 8];
            let n = file.read_at(0, &mut head)?;
            if head[..n].iter().any(|b| *b != 0) {
                let end = last_data(&*file, 0)?.unwrap_or(0);
                return Ok(Found {
                    dir,
                    path: path.to_path_buf(),
                    seq,
                    end,
                });
            }
        }
        Err(std::io::Error::other("no segment of the log has a header"))
    }

    /// Cuts the log back to where it was found. The writer of the log is
    /// done, or stopped where it cannot write: what it may still do is make
    /// its next segment, on a thread of its own.
    ///
    /// In an order that leaves a log an open takes, whenever the process is
    /// stopped: the segments after the next one, highest first, each emptied
    /// and synced before it goes; then the next one emptied and kept, a file
    /// without a byte, as a removal that a crash forgot leaves it, so that a
    /// segment made late above it is one more such file to the open, and not
    /// a segment made above one that is missing, which it refuses; then the
    /// last segment written with zeros from its end back to where it ended,
    /// so that what is left of a batch is never followed by data.
    fn cut_back(&self) -> std::io::Result<()> {
        let dir = &*self.dir;
        let mut later: Vec<u64> = segment_numbers(dir)?
            .into_iter()
            .filter(|seq| *seq > self.seq)
            .collect();
        later.sort_unstable();
        for seq in later.into_iter().rev() {
            let name = segment_name(seq);
            let mut file = dir.open(&name)?;
            file.set_len(0)?;
            file.sync()?;
            drop(file);
            if seq > self.seq + 1 {
                dir.remove(&name)?;
            }
        }
        let mut file = dir.open(&segment_name(self.seq))?;
        if let Some(to) = last_data(&*file, self.end)? {
            let zeros = vec![0; STEP.min(to - self.end) as usize];
            let mut at = to;
            while at > self.end {
                let from = at.saturating_sub(STEP).max(self.end);
                file.write_at(from, &zeros[..(at - from) as usize])?;
                at = from;
            }
            file.sync()?;
        }
        dir.sync()
    }
}

/// The numbers of the segment files in the folder of a log.
fn segment_numbers(dir: &dyn Dir) -> std::io::Result<Vec<u64>> {
    Ok(dir
        .list()?
        .iter()
        .filter_map(|name| {
            let digits = name.strip_suffix(".seg")?;
            if digits.len() < 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            digits.parse().ok()
        })
        .collect())
}

/// The name of segment `seq` of a log.
fn segment_name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// Where the bytes of `file` from `from` on that are not zero end; none if
/// all are zero.
fn last_data(file: &dyn zr_io::File, from: u64) -> std::io::Result<Option<u64>> {
    let size = file.len()?;
    let mut buf = vec![0; STEP.min(size.saturating_sub(from)) as usize];
    let mut at = from;
    let mut end = None;
    while at < size {
        let want = buf.len().min((size - at) as usize);
        let n = file.read_at(at, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        if let Some(p) = buf[..n].iter().rposition(|b| *b != 0) {
            end = Some(at + p as u64 + 1);
        }
        at += n as u64;
    }
    Ok(end)
}

/// How a test cuts a run short, as [`FAIL`] asks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fail {
    /// `panic`: a panic after take-in.
    Panic,
    /// `wait`: a wait after take-in, until a signal stops the run.
    Wait,
    /// `term-while-writing` or `int-while-writing`: the signal named, which
    /// the run sends itself as it writes its log, from nothing or past the
    /// end of one it found, once the log has made a new segment file; the
    /// run goes on writing, with segments of [`SMALL_SEGMENT`], then waits
    /// until the signal stops it.
    WhileWriting(&'static str),
}

impl Fail {
    fn asked() -> Option<Fail> {
        match std::env::var(FAIL).as_deref() {
            Err(_) => None,
            Ok("panic") => Some(Fail::Panic),
            Ok("wait") => Some(Fail::Wait),
            Ok("term-while-writing") => Some(Fail::WhileWriting("TERM")),
            Ok("int-while-writing") => Some(Fail::WhileWriting("INT")),
            Ok(other) => {
                panic!("{FAIL}={other}: panic, wait, term-while-writing or int-while-writing")
            }
        }
    }
}

/// Removes what a run cut short leaves, on a panic, and what it leaves at
/// its end otherwise.
struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        drop(remove_left(std::thread::panicking()));
    }
}

/// Called on the thread of [`on_stop`] when the run is sent SIGINT or
/// SIGTERM: removes what the run wrote and ends it as a shell says a
/// process the signal ended.
fn stopped(signal: i32) {
    // The list stays locked until the process ends, so that the run's own
    // thread, which may fail as what it writes is removed, cannot end the
    // process first with a code of its own.
    let _held = remove_left(true);
    eprintln!("stopped by signal {signal}; what the run wrote is removed");
    let _ = std::io::stdout().flush();
    std::process::exit(128 + signal);
}

/// Which view store is fed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoreKind {
    /// [`FileViewStore`]: a map in memory, kept in files.
    Map,
    /// [`MemViewStore`]: in memory alone.
    Mem,
}

impl StoreKind {
    fn name(self) -> &'static str {
        match self {
            StoreKind::Map => "map",
            StoreKind::Mem => "mem",
        }
    }

    /// Whether the store keeps files under `--dir`.
    fn keeps_files(self) -> bool {
        match self {
            StoreKind::Map => true,
            StoreKind::Mem => false,
        }
    }
}

/// The order of the records' keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    Random,
    Ordered,
}

impl Order {
    fn name(self) -> &'static str {
        match self {
            Order::Random => "random",
            Order::Ordered => "ordered",
        }
    }
}

/// What the records of the log hold. Each is made from its position alone,
/// so a log made as it is read and a log on disk hold the same records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shape {
    order: Order,
    /// The keys the records are spread over; none for a key each.
    keys: Option<u64>,
}

impl Shape {
    /// The index of the key of the record at `lsn`.
    fn index(self, lsn: u64) -> u64 {
        let i = lsn - 1;
        match self.keys {
            Some(keys) => i % keys,
            None => i,
        }
    }

    /// The key of index `index`, or a key the log never has, placed among
    /// its keys, when `absent`. A key at random takes each eight bytes from
    /// a mix of its index, so no two share their first eight; a key in
    /// order is its index, big-endian, then zeros. The last byte of a key
    /// the log has is zero and of one it lacks is one.
    fn key(self, index: u64, absent: bool) -> [u8; KEY] {
        let mut key = [0; KEY];
        match self.order {
            Order::Random => {
                let mut x = if absent { index | ABSENT } else { index };
                for bytes in key.as_chunks_mut::<8>().0 {
                    x = mix(x);
                    *bytes = x.to_be_bytes();
                }
            }
            Order::Ordered => key[..8].copy_from_slice(&index.to_be_bytes()),
        }
        key[KEY - 1] = u8::from(absent);
        key
    }

    /// Appends the record at `lsn` to `out`.
    fn record(self, lsn: u64, out: &mut Vec<u8>) {
        let key = self.key(self.index(lsn), false);
        let mut record = RecordWriter::begin(out, Timestamp(lsn), None, None, &key, &[0; REPLY]);
        record.fact(|out| {
            out.extend_from_slice(&lsn.to_le_bytes());
            out.resize(out.len() + VALUE - 8, 0x5a);
        });
        record.finish();
    }

    /// The bytes of a record as the log frames it.
    fn record_bytes(self) -> u64 {
        let mut one = Vec::new();
        self.record(1, &mut one);
        one.len() as u64 + 4
    }

    /// The keys of the log's first `records` records.
    fn distinct(self, records: u64) -> u64 {
        self.keys.map_or(records, |keys| keys.min(records))
    }

    /// How a log on disk says what it was written for.
    fn describe(self) -> String {
        match self.keys {
            Some(keys) => format!("keys {}, {keys} of them", self.order.name()),
            None => format!("keys {}, one for each record", self.order.name()),
        }
    }
}

/// The splitmix64 mix: a one-to-one map of 64 bits that spreads them well.
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Numbers that look random, the same at each run.
struct Draw(u64);

impl Draw {
    /// A number below `n`, which is above 0.
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(1);
        ((u128::from(mix(self.0)) * u128::from(n)) >> 64) as u64
    }
}

/// The options of a run.
struct ViewOptions {
    store: StoreKind,
    shape: Shape,
    /// The records of the log, the first at position 1.
    records: u64,
    /// The position the view starts at.
    from: u64,
    disk_log: bool,
    dir: Option<PathBuf>,
    io: StdOptions,
    lookups: u64,
    /// Lookups a second made while the view is fed; 0 for none.
    busy_lookups: u64,
    scan: u64,
}

impl ViewOptions {
    /// Reads the options, refusing any line that would measure something
    /// other than it seems to ask for.
    fn from_args(args: &Args) -> ViewOptions {
        args.only(KNOWN);
        let store = match args.get("store").unwrap_or("map") {
            "map" => StoreKind::Map,
            "mem" => StoreKind::Mem,
            other => panic!("--store {other}: map or mem"),
        };
        let order = match args.get("order").unwrap_or("random") {
            "random" => Order::Random,
            "ordered" => Order::Ordered,
            other => panic!("--order {other}: random or ordered"),
        };
        let disk_log = match args.get("log").unwrap_or("memory") {
            "memory" => false,
            "disk" => true,
            other => panic!("--log {other}: memory or disk"),
        };
        let keys = args.get("keys").map(|_| args.num("keys", 0u64));
        assert!(keys != Some(0), "--keys 0: at least 1");
        let shape = Shape { order, keys };
        let records = match (args.get("entries"), args.get("gib")) {
            (Some(_), Some(_)) => {
                panic!("--entries and --gib: give one, the records or the size of the log")
            }
            (None, Some(_)) => {
                let gib: f64 = args.num("gib", 0.0);
                assert!(gib > 0.0 && gib.is_finite(), "--gib {gib}: more than 0");
                (gib * (1u64 << 30) as f64 / shape.record_bytes() as f64) as u64
            }
            _ => args.num("entries", 1_000_000u64),
        };
        assert!(records > 0, "--entries 0: at least 1");
        let from = args.num("from", 0u64);
        assert!(
            from < records,
            "--from {from}: from 0 to {}, below the records of the log",
            records - 1
        );
        let dir = args.get("dir").map(PathBuf::from);
        if dir.is_none() {
            assert!(
                !store.keeps_files(),
                "--store {} needs --dir, where the view keeps its files",
                store.name()
            );
            assert!(!disk_log, "--log disk needs --dir, where the log is kept");
        }
        let io = StdOptions {
            sync: match args.get("sync").unwrap_or("full") {
                "full" => SyncMode::Full,
                "os" => SyncMode::Os,
                other => panic!("--sync {other}: full or os"),
            },
            uring: args.switch("uring", true),
            direct_io: args.switch("direct-io", false),
            ..StdOptions::default()
        };
        ViewOptions {
            store,
            shape,
            records,
            from,
            disk_log,
            dir,
            io,
            lookups: args.num("lookups", 100_000u64),
            busy_lookups: args.num("busy-lookups", 0u64),
            scan: args.num("scan", 1_000_000u64),
        }
    }

    /// Whether anything of the run is written to disk.
    fn on_disk(&self) -> bool {
        self.disk_log || self.store.keeps_files()
    }

    /// The entries of the view at its end.
    fn view_entries(&self) -> u64 {
        let fed = self.records - self.from;
        self.shape.keys.map_or(fed, |keys| keys.min(fed))
    }

    /// The folder under `--dir` named `name`.
    fn under(&self, name: &str) -> PathBuf {
        self.dir.as_ref().expect("--dir was checked for").join(name)
    }
}

/// An application whose facts are bytes, for the follower to decode.
struct Feed;

impl App for Feed {
    type Command = ();
    type Query = ();
    type Fact = Vec<u8>;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        _command: &(),
        _ctx: &DecideCtx<'_>,
        _facts: &mut Vec<Vec<u8>>,
    ) -> Result<(), ()> {
        Ok(())
    }

    fn apply(&self, _state: &mut (), _fact: &Vec<u8>, _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

    fn encode_fact(&self, fact: &Vec<u8>, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(fact);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.to_vec()))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

/// Puts each fact under its record's key: the view holds the latest fact
/// of each key.
struct Latest;

impl Projection<Feed> for Latest {
    fn name(&self) -> &str {
        "latest"
    }

    fn project(
        &mut self,
        _lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        fact: &Vec<u8>,
        out: &mut ViewBatch,
    ) {
        out.put(key, fact.as_slice());
    }
}

/// A log whose records are made as they are read, from their positions.
struct MadeLog {
    shape: Shape,
    last: u64,
    record: Vec<u8>,
}

impl LogReader for MadeLog {
    fn last(&self) -> Lsn {
        Lsn(self.last)
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let mut at = Lsn(from.0.max(1));
        let mut left = max;
        while left > 0 && at.0 <= self.last {
            self.record.clear();
            self.shape.record(at.0, &mut self.record);
            visit(at, &self.record)?;
            at = at.next();
            left -= 1;
        }
        Ok(at)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

/// A reader of a log that ends at `last`, however far the log goes on, so
/// that one log on disk serves runs of any length up to its own.
struct Upto {
    inner: Box<dyn LogReader>,
    last: u64,
    /// The records read, added to once a read.
    read: Arc<AtomicU64>,
}

impl LogReader for Upto {
    fn last(&self) -> Lsn {
        Lsn(self.inner.last().0.min(self.last))
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        if from.0 > self.last {
            return Ok(from);
        }
        let room = usize::try_from(self.last - from.0 + 1).unwrap_or(usize::MAX);
        let next = self.inner.read(from, max.min(room), visit)?;
        self.read
            .fetch_add(next.0.saturating_sub(from.0.max(1)), Ordering::Relaxed);
        Ok(next)
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }
}

/// A view store that times its commits, and the hand-overs of batches that
/// it takes, which stand for them, and passes on everything else, its
/// reader and its writing in the background too, so that reads and writes
/// go where they would without it.
struct Timed {
    inner: Box<dyn ViewStore>,
    commits: Arc<Mutex<Histogram>>,
    /// The hand-overs taken, so that the take-in knows a step that handed
    /// over a batch from one that only settled the writes on their way.
    taken: Arc<AtomicU64>,
    /// The hand-overs given back, the store holding as much as it may: the
    /// follower hands the batch over again at a later step.
    refused: Arc<AtomicU64>,
}

impl Timed {
    /// Records how long a call that began at `start` took.
    fn record(&self, start: Instant) {
        let took = nanos(start.elapsed());
        self.commits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(took);
    }

    /// Records a hand-over that began at `start` as a commit if the store
    /// took it, and counts it as given back if not.
    fn handed(&self, start: Instant, submitted: Option<&Submitted>) {
        match submitted {
            Some(Submitted::Taken) => {
                self.record(start);
                self.taken.fetch_add(1, Ordering::Relaxed);
            }
            Some(Submitted::Full(_)) => {
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
            None => {}
        }
    }
}

impl ViewStore for Timed {
    fn checkpoint(&self) -> Lsn {
        self.inner.checkpoint()
    }

    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        let start = Instant::now();
        let done = self.inner.submit(batch, checkpoint);
        self.handed(start, done.as_ref().ok());
        done
    }

    fn submit_if_count(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<Option<Submitted>, StoreError> {
        let start = Instant::now();
        let done = self.inner.submit_if_count(batch, checkpoint, count);
        self.handed(start, done.as_ref().ok().and_then(Option::as_ref));
        done
    }

    /// Not timed: it only says how to group what is handed over.
    fn set_catching_up(&mut self, catching_up: bool) -> Result<(), StoreError> {
        self.inner.set_catching_up(catching_up)
    }

    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        self.inner.poll_durable()
    }

    fn wait_durable(&mut self, timeout: Duration) {
        self.inner.wait_durable(timeout);
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        let start = Instant::now();
        let done = self.inner.commit(batch, checkpoint);
        self.record(start);
        done
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.inner.scan(prefix, visit)
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        self.inner.reader()
    }

    fn commit_count(&self) -> Option<u64> {
        self.inner.commit_count()
    }

    fn commit_if_count(
        &mut self,
        batch: &ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<bool, StoreError> {
        let start = Instant::now();
        let done = self.inner.commit_if_count(batch, checkpoint, count);
        self.record(start);
        done
    }

    fn damage(&self) -> Option<String> {
        self.inner.damage()
    }

    fn pin(&self) -> Option<Lsn> {
        self.inner.pin()
    }

    fn marks_cleared(&self) -> u64 {
        self.inner.marks_cleared()
    }

    fn isolates_behind(&self) -> bool {
        self.inner.isolates_behind()
    }

    fn is_durable(&self) -> bool {
        self.inner.is_durable()
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        let start = Instant::now();
        let done = self.inner.replace_all(entries, checkpoint);
        if matches!(done, Ok(true)) {
            self.record(start);
        }
        done
    }

    fn serve(
        &mut self,
        anchor: &mut dyn FnMut(Lsn) -> Option<zr_core::LogAnchor>,
    ) -> Result<(), StoreError> {
        self.inner.serve(anchor)
    }

    fn step(&mut self) -> Result<u64, StoreError> {
        self.inner.step()
    }
}

/// Opens the view store named `kind`, in `dir` where it keeps files.
fn open_store(kind: StoreKind, dir: Option<&Arc<dyn Dir>>) -> Box<dyn ViewStore> {
    match kind {
        StoreKind::Map => {
            let dir = dir.expect("the map view keeps files").clone();
            let store = FileViewStore::open(dir, ViewConfig::default())
                .unwrap_or_else(|e| panic!("the map view did not open: {e}"));
            Box::new(store)
        }
        StoreKind::Mem => Box::new(MemViewStore::new()),
    }
}

/// The bytes of the files under `path`.
fn bytes_under(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.metadata() {
            Ok(meta) if meta.is_dir() => bytes_under(&entry.path()),
            Ok(meta) => meta.len(),
            Err(_) => 0,
        })
        .sum()
}

/// The log on disk, and how it came to hold the records.
struct DiskLog {
    log: Box<dyn Log>,
    /// `written`, `extended` or `found`.
    made: &'static str,
    /// The records this run wrote, and the time it took.
    wrote: u64,
    write_time: Duration,
    /// The bytes of the log's files.
    disk_bytes: u64,
    /// The records its readers from [`log_reader`] gave, so that the run can
    /// check that what it measured read the log on disk.
    read: Arc<AtomicU64>,
    /// Whether the log is one the run found and writes past the end of,
    /// which it cuts back to where it was found as it ends. It is not closed
    /// in order: the record of the close would name the end it is cut back
    /// from.
    cut_back: bool,
}

/// Opens the log under `--dir`/log, and writes the records it lacks of the
/// first `options.records`, in new segments of `segment` bytes when it is
/// given. A log written for other keys is refused; one found with fewer
/// records is cut back to where it was found as the run ends.
fn disk_log(options: &ViewOptions, fail: Option<Fail>, segment: Option<u64>) -> DiskLog {
    let shape = options.shape;
    let asked = shape.describe();
    let mark = options.under("log-written-for");
    let path = options.under("log");
    let fresh = match fs::read_to_string(&mark) {
        Ok(found) => {
            assert!(
                found.trim() == asked,
                "{}: the log there was written for {}; this run asks for {asked}",
                path.display(),
                found.trim()
            );
            false
        }
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(e) => panic!("{}: {e}", mark.display()),
    };
    let signal = match fail {
        Some(Fail::WhileWriting(signal)) => Some(signal),
        _ => None,
    };
    // A log written from nothing: its folder and its mark are made and
    // listed, and the log opened, under the list's lock, so that a run
    // stopped meanwhile removes them once they are made, and nothing makes
    // the folder again.
    let opened = if fresh {
        let mut leave = leave();
        make_own(&path, &mut leave.if_cut_short)
            .and_then(|()| {
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&mark)?;
                leave.if_cut_short.push(mark.clone());
                file.write_all(format!("{asked}\n").as_bytes())
            })
            .map_err(|e| format!("{}: {e}", path.display()))
            .and_then(|()| open_log(&path, options, segment))
    } else {
        open_log(&path, options, segment)
    };
    let mut log = opened.unwrap_or_else(|e| panic!("{e}"));
    let files_at_open = files_under(&path);
    let mut sent = false;
    let have = log.last().0;
    if have > 0 {
        let mut expected = Vec::new();
        shape.record(have, &mut expected);
        let mut same = false;
        log.reader()
            .and_then(|mut reader| {
                reader.read(Lsn(have), 1, &mut |_, payload| {
                    same = payload == expected.as_slice();
                    Ok(())
                })
            })
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            same,
            "{}: its last record is not the one this load writes for {asked}",
            path.display()
        );
    }
    let made = if have == 0 {
        "written"
    } else if have < options.records {
        "extended"
    } else {
        "found"
    };
    // A log found with fewer records than asked for is cut back to where it
    // ends now as the run ends, however it ends: each run of a log it finds
    // is fed from the same log, and leaves it so.
    let cut_back = !fresh && have < options.records;
    if cut_back {
        // Where the storage keeps the log of partition 0.
        let segments = path.join("p0000").join("log");
        let found = Found::note(&segments, options.io)
            .unwrap_or_else(|e| panic!("{}: {e}", segments.display()));
        leave().found = Some(found);
    }
    let start = Instant::now();
    let mut batch = Records::new();
    let mut at = have + 1;
    while at <= options.records {
        // Batches end at whole multiples of 1,024, even after a log that
        // ended elsewhere.
        let end = (at.div_ceil(LOG_BATCH) * LOG_BATCH).min(options.records);
        batch.clear();
        for lsn in at..=end {
            batch.push_with(|out| shape.record(lsn, out));
        }
        // Under the list's lock, so that a run stopped meanwhile removes the
        // log, or cuts it back, with no write of the run's on its way.
        {
            let _held = leave();
            append(log.as_mut(), &batch).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
        at = end + 1;
        if let Some(signal) = signal
            && !sent
            && files_under(&path) >= files_at_open + 2
        {
            send_self(signal);
            sent = true;
        }
    }
    if let Some(signal) = signal {
        assert!(
            sent,
            "{FAIL}: the log made no new segment file as it was written"
        );
        eprintln!("the run has written its log and waits for SIG{signal}, as {FAIL} asks");
        std::thread::sleep(Duration::from_secs(60));
        panic!("SIG{signal} did not stop the run in 60 s, as {FAIL} asks");
    }
    let write_time = start.elapsed();
    DiskLog {
        log,
        made,
        wrote: options.records.saturating_sub(have),
        write_time,
        disk_bytes: bytes_under(&path),
        read: Arc::new(AtomicU64::new(0)),
        cut_back,
    }
}

/// Opens the log under `path` as `options` ask, with segments of `segment`
/// bytes when it is given.
fn open_log(
    path: &Path,
    options: &ViewOptions,
    segment: Option<u64>,
) -> Result<Box<dyn Log>, String> {
    let mut storage =
        DirStorage::open_with(path, options.io).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(segment) = segment {
        storage.segment_size = segment;
    }
    storage
        .log(0)
        .map_err(|e| format!("{}: the log did not open: {e}", path.display()))
}

/// The files under `path`, in all its folders.
fn files_under(path: &Path) -> usize {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(kind) if kind.is_dir() => files_under(&entry.path()),
            Ok(_) => 1,
            Err(_) => 0,
        })
        .sum()
}

/// Sends the run `signal`, TERM or INT, as [`FAIL`] asks.
fn send_self(signal: &str) {
    eprintln!("the run sends itself SIG{signal} as it writes its log, as {FAIL} asks");
    let sent = std::process::Command::new("kill")
        .args([format!("-{signal}"), std::process::id().to_string()])
        .status();
    assert!(
        sent.as_ref().is_ok_and(std::process::ExitStatus::success),
        "kill -{signal}: {sent:?}"
    );
}

/// A reader of the log that ends at `last`: of the log on disk when there
/// is one, or else of a log made as it is read, in `shape`.
fn log_reader(disk: Option<&DiskLog>, shape: Shape, last: u64) -> Box<dyn LogReader> {
    match disk {
        Some(disk) => {
            let inner = disk
                .log
                .reader()
                .unwrap_or_else(|e| panic!("the log gave no reader: {e}"));
            Box::new(Upto {
                inner,
                last,
                read: disk.read.clone(),
            })
        }
        None => Box::new(MadeLog {
            shape,
            last,
            record: Vec::new(),
        }),
    }
}

/// Checks that `what` read the `fed` records from the log on disk, when
/// there is one, and not records made as they were read: the figures are
/// then those of a log on disk.
fn read_from_disk(disk: Option<&DiskLog>, fed: u64, what: &str) {
    if let Some(disk) = disk {
        let read = disk.read.swap(0, Ordering::Relaxed);
        assert_eq!(
            read, fed,
            "{what} read {read} records from the log on disk, where {fed} were fed"
        );
    }
}

/// The bytes free under `--dir`, and the most the run may write there.
#[derive(Clone, Copy)]
struct Room {
    free: u64,
    writes: u64,
}

/// Refuses a run that would write more than half the bytes free under
/// `--dir`, before it writes, and returns the room there was.
fn check_room(options: &ViewOptions) -> Option<Room> {
    if !options.on_disk() {
        return None;
    }
    let mut writes = 0u64;
    if options.disk_log {
        let records = options
            .records
            .saturating_mul(options.shape.record_bytes() + LOG_RECORD_EXTRA)
            .saturating_add(LOG_SLACK);
        writes = writes.saturating_add(records.saturating_sub(bytes_under(&options.under("log"))));
    }
    if options.store.keeps_files() {
        let fed = options.records - options.from;
        writes = writes.saturating_add(view_files_bound(fed, options.view_entries()));
    }
    let dir = options.dir.as_ref().expect("--dir was checked for");
    // The folder may not be there yet: the nearest one above it that is.
    let mut at = dir.clone();
    let free = loop {
        match free_bytes(&at) {
            Ok(free) => break free,
            Err(e) if e.kind() == ErrorKind::NotFound && at != Path::new(".") => {
                at = match at.parent() {
                    Some(up) if !up.as_os_str().is_empty() => up.to_path_buf(),
                    _ => PathBuf::from("."),
                };
            }
            Err(e) => panic!("{}: the free disk could not be read: {e}", at.display()),
        }
    };
    assert!(
        writes <= free / 2,
        "{}: not enough free disk: the run would write up to {writes} bytes there, more than \
         half of the {free} free; ask for fewer with --entries or --gib",
        dir.display()
    );
    Some(Room { free, writes })
}

/// The most bytes the map view's files take, fed `fed` entries of which
/// `live` remain.
fn view_files_bound(fed: u64, live: u64) -> u64 {
    // Keys all distinct: the journal is never compacted, as it never holds
    // twice the live entries, and it holds every entry put. Keys that
    // repeat: the journal is compacted once it holds twice the live
    // entries. While a compaction runs the files hold the old base, the
    // journal, and the new base, and each batch committed meanwhile goes
    // into both of the last two: at most about four and a half times the
    // live entries, so five.
    let puts = if live >= fed {
        fed
    } else {
        live.saturating_mul(5)
    };
    puts.saturating_mul(JOURNAL_ENTRY)
        .saturating_add(VIEW_SLACK)
}

/// Appends `records` and waits until they are durable.
fn append(log: &mut dyn Log, records: &Records) -> Result<(), LogError> {
    log.begin_append(records)?;
    loop {
        if let Some(done) = log.poll_append() {
            return done.map(|_| ());
        }
        log.wait_append(Duration::from_millis(10));
    }
}

/// The process's resident memory, in bytes, where the system says it.
fn resident() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let kb = status.lines().find_map(|line| {
        let rest = line.strip_prefix("VmRSS:")?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })?;
    Some(kb * 1024)
}

/// What a read of the clock costs, in nanoseconds.
fn clock_cost() -> f64 {
    const READS: u32 = 100_000;
    let start = Instant::now();
    let mut last = start;
    for _ in 0..READS {
        last = std::hint::black_box(Instant::now());
    }
    (last - start).as_nanos() as f64 / f64::from(READS)
}

fn nanos(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

/// Records a second over `time`.
fn rate(records: u64, time: Duration) -> f64 {
    records as f64 / time.as_secs_f64().max(1e-9)
}

/// What a run measured.
struct Figures {
    record_bytes: u64,
    log_made: &'static str,
    log_disk_bytes: Option<u64>,
    log_wrote: u64,
    log_write_time: Duration,
    take_in: Duration,
    /// The records of the last tenth, from the start of the step that
    /// passed nine tenths, and their time.
    last_tenth: (u64, Duration),
    /// The steps that handed over a batch the store took, one for each.
    steps: Histogram,
    /// The steps that handed over no batch the store took: those that only
    /// settled the writes on their way, and those whose batch was given
    /// back.
    settle_steps: u64,
    /// The hand-overs the store gave back.
    refused: u64,
    commits: Histogram,
    resident: Option<f64>,
    hits: Histogram,
    misses: Histogram,
    clock_ns: f64,
    scanned: u64,
    scan_time: Duration,
    entries: u64,
    open: Option<Duration>,
    source: Duration,
    /// The lookups made while the view was fed, when they were asked for.
    busy: Option<Busy>,
    room: Option<Room>,
}

/// Feeds the view and measures it.
fn measure(options: &ViewOptions) -> Figures {
    let shape = options.shape;
    let records = options.records;
    let from = options.from;
    let fed = records - from;

    // What the run wrote is removed as it ends, however it ends.
    let _cleanup = Cleanup;
    let fail = Fail::asked();

    // Refuse a folder the run would make that is there already, and a run
    // the disk has no room for, before anything is written.
    let view_path = options.store.keeps_files().then(|| options.under("view"));
    if let Some(path) = &view_path {
        refuse_if_there(path, "its view");
    }
    if options.disk_log && fs::symlink_metadata(options.under("log-written-for")).is_err() {
        refuse_if_there(&options.under("log"), "a log it writes from nothing");
    }
    let room = check_room(options);
    // `--dir`, when it is not there, is made the run's own; the folders
    // above it are made too, and kept.
    if let Some(dir) = options.dir.as_ref().filter(|_| options.on_disk())
        && fs::symlink_metadata(dir).is_err()
    {
        if let Some(up) = dir.parent().filter(|up| !up.as_os_str().is_empty()) {
            fs::create_dir_all(up).unwrap_or_else(|e| panic!("{}: {e}", up.display()));
        }
        let made = make_own(dir, &mut leave().if_cut_short);
        if let Err(e) = made
            && e.kind() != ErrorKind::AlreadyExists
        {
            panic!("{}: {e}", dir.display());
        }
    }

    // The log.
    let small = matches!(fail, Some(Fail::WhileWriting(_))) || std::env::var_os(SMALL).is_some();
    let segment = small.then_some(SMALL_SEGMENT);
    let mut disk = options.disk_log.then(|| disk_log(options, fail, segment));

    // The view, empty at `from`, in a folder made and listed, and opened,
    // under the list's lock.
    let before = resident();
    let view_dir: Option<Arc<dyn Dir>> = view_path.as_ref().map(|path| {
        let opened = {
            let mut leave = leave();
            make_own(path, &mut leave.at_end).and_then(|()| StdDir::open(path, options.io))
        };
        let dir: Arc<dyn Dir> = opened.unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        dir
    });
    let mut store = open_store(options.store, view_dir.as_ref());
    if from > 0 {
        store
            .commit(&ViewBatch::new(), Lsn(from))
            .unwrap_or_else(|e| panic!("the view did not start at {from}: {e}"));
    }
    let commits = Arc::new(Mutex::new(Histogram::new()));
    let taken = Arc::new(AtomicU64::new(0));
    let refused = Arc::new(AtomicU64::new(0));
    let view = SharedView::new(Box::new(Timed {
        inner: store,
        commits: commits.clone(),
        taken: taken.clone(),
        refused: refused.clone(),
    }));
    let mut follower = ViewFollower::new(
        Arc::new(Feed),
        0,
        Box::new(Latest),
        view.clone(),
        log_reader(disk.as_ref(), shape, records),
    );

    // Lookups while the view is fed, on a thread of their own, when asked
    // for.
    let settled = Arc::new(AtomicU64::new(from));
    let stop = Arc::new(AtomicBool::new(false));
    let busy = (options.busy_lookups > 0).then(|| {
        let view = view.clone();
        let settled = settled.clone();
        let stop = stop.clone();
        let rate = options.busy_lookups;
        std::thread::Builder::new()
            .name("zr-busy-lookups".to_string())
            .spawn(move || busy_lookups(&view, shape, from, rate, &settled, &stop))
            .unwrap_or_else(|e| panic!("the thread of lookups while fed: {e}"))
    });

    // Take-in.
    let tenth = from + (fed * 9).div_ceil(10);
    let mut steps = Histogram::new();
    let mut settle_steps = 0;
    let mut last_tenth = None;
    let start = Instant::now();
    let mut end = start;
    loop {
        let handed = taken.load(Ordering::Relaxed);
        let began = Instant::now();
        let at = follower.settled().0;
        let more = follower
            .step()
            .unwrap_or_else(|e| panic!("the follower failed: {e}"));
        if !more {
            // A step that finds only the view's write still on its way did
            // nothing: wait for it to land, so the take-in ends when the
            // view holds the whole log, not when the last write is sent.
            if follower.in_flight() {
                follower.wait(Duration::from_millis(10));
                continue;
            }
            break;
        }
        end = Instant::now();
        // A step is counted, and timed, as one that handed over a batch the
        // store took. One that only settled the writes on their way, or
        // whose batch was given back, is counted apart: the follower hands
        // a batch over without waiting for its write, and the store gives
        // one back while it holds as much as it may.
        if taken.load(Ordering::Relaxed) > handed {
            steps.record(nanos(end - began));
        } else {
            settle_steps += 1;
        }
        settled.store(follower.settled().0, Ordering::Release);
        if last_tenth.is_none() && follower.settled().0 >= tenth {
            last_tenth = Some((began, at));
        }
    }
    assert_eq!(
        follower.settled(),
        Lsn(records),
        "the follower stopped short of the end of the log"
    );
    read_from_disk(disk.as_ref(), fed, "take-in");
    let take_in = end - start;
    stop.store(true, Ordering::Release);
    let busy = busy.map(|thread| {
        thread
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    });
    match fail {
        Some(Fail::Panic) => panic!("cut short after take-in, as {FAIL} asks"),
        Some(Fail::Wait) => {
            eprintln!("the run waits, as {FAIL} asks");
            std::thread::sleep(Duration::from_secs(600));
            panic!("no signal came in 600 s, as {FAIL} asks");
        }
        Some(Fail::WhileWriting(_)) | None => {}
    }
    let (tenth_start, tenth_at) = last_tenth.unwrap_or((start, from));
    let last_tenth = (records - tenth_at, end - tenth_start);
    let after = resident();
    let commits = std::mem::take(&mut *commits.lock().unwrap_or_else(PoisonError::into_inner));
    let refused = refused.load(Ordering::Relaxed);

    // Lookups, of keys the view holds and of keys it lacks, in turn.
    let clock_ns = clock_cost();
    let mut draw = Draw(0x5eed);
    let held: Vec<[u8; KEY]> = (0..options.lookups)
        .map(|_| shape.key(shape.index(from + 1 + draw.below(fed)), false))
        .collect();
    let lacked: Vec<[u8; KEY]> = (0..options.lookups)
        .map(|_| shape.key(draw.below(shape.distinct(records)), true))
        .collect();
    let mut hits = Histogram::new();
    let mut misses = Histogram::new();
    for (held, lacked) in held.iter().zip(&lacked) {
        let start = Instant::now();
        let found = view_get(&view, held);
        hits.record(nanos(start.elapsed()));
        let found = found.unwrap_or_else(|e| panic!("a lookup failed: {e}"));
        assert!(found.is_some(), "a key the view holds was not found");
        let start = Instant::now();
        let found = view_get(&view, lacked);
        misses.record(nanos(start.elapsed()));
        let found = found.unwrap_or_else(|e| panic!("a lookup failed: {e}"));
        assert!(found.is_none(), "a key the view lacks was found");
    }

    // A scan from the first key.
    let mut scanned = 0u64;
    let mut bytes = 0usize;
    let start = Instant::now();
    if options.scan > 0 {
        view_scan(&view, b"", &mut |key, value| {
            scanned += 1;
            bytes += key.len() + value.len();
            scanned < options.scan
        })
        .unwrap_or_else(|e| panic!("the scan failed: {e}"));
    }
    let scan_time = start.elapsed();
    std::hint::black_box(bytes);

    // The entries, counted with a scan of them all, untimed.
    let mut entries = 0u64;
    view_scan(&view, b"", &mut |_, _| {
        entries += 1;
        true
    })
    .unwrap_or_else(|e| panic!("the count failed: {e}"));
    let distinct = match shape.keys {
        Some(keys) => fed.min(keys),
        None => fed,
    };
    assert_eq!(
        entries, distinct,
        "the view holds {entries} entries where {distinct} keys were fed"
    );

    // The view opened again from its files.
    drop(follower);
    drop(view);
    let open = view_dir.map(|dir| {
        let start = Instant::now();
        let store = open_store(options.store, Some(&dir));
        let took = start.elapsed();
        assert_eq!(
            store.checkpoint(),
            Lsn(records),
            "the view opened at another position than it was fed to"
        );
        took
    });

    // The log alone.
    let mut source = log_reader(disk.as_ref(), shape, records);
    let mut at = Lsn(from + 1);
    let mut facts = 0usize;
    let start = Instant::now();
    loop {
        let next = source
            .read(at, LOG_BATCH as usize, &mut |lsn, payload| {
                let record = RecordView::parse(payload).map_err(|e| LogError::Corrupt {
                    lsn,
                    detail: e.to_string(),
                })?;
                facts += record.facts().map(<[u8]>::len).sum::<usize>();
                Ok(())
            })
            .unwrap_or_else(|e| panic!("the log could not be read: {e}"));
        if next == at {
            break;
        }
        at = next;
    }
    let source_time = start.elapsed();
    assert_eq!(at, Lsn(records + 1), "the log ended short");
    read_from_disk(disk.as_ref(), fed, "the log alone");
    std::hint::black_box(facts);
    drop(source);

    let (log_made, log_disk_bytes, log_wrote, log_write_time) = match &mut disk {
        Some(disk) => {
            if !disk.cut_back {
                disk.log
                    .close()
                    .unwrap_or_else(|e| panic!("the log did not close: {e}"));
            }
            (
                disk.made,
                Some(disk.disk_bytes),
                disk.wrote,
                disk.write_time,
            )
        }
        None => ("made", None, 0, Duration::ZERO),
    };
    Figures {
        record_bytes: shape.record_bytes(),
        log_made,
        log_disk_bytes,
        log_wrote,
        log_write_time,
        take_in,
        last_tenth,
        steps,
        settle_steps,
        refused,
        commits,
        resident: before
            .zip(after)
            .map(|(before, after)| (after as f64 - before as f64) / entries.max(1) as f64),
        hits,
        misses,
        clock_ns,
        scanned,
        scan_time,
        entries,
        open,
        source: source_time,
        busy,
        room,
    }
}

/// The lookups made while the view was fed, each timed twice.
struct Busy {
    /// From when the lookup was due to its end.
    due: Histogram,
    /// From the start of the call to its end.
    call: Histogram,
}

/// Looks up keys the view holds, `rate` a second, while it is fed, until
/// `stop`. Each lookup is timed from when it was due, so a lookup that meets
/// a commit counts its wait, and so do those due while it waited; and in
/// the call alone, from the last read of the clock before it, which leaves
/// out how late the thread was. The thread waits for a lookup's time by
/// spinning, on a processor of its own.
fn busy_lookups(
    view: &SharedView,
    shape: Shape,
    from: u64,
    rate: u64,
    settled: &AtomicU64,
    stop: &AtomicBool,
) -> Busy {
    let every = Duration::from_secs_f64(1.0 / rate as f64);
    let mut draw = Draw(0xb05e);
    let mut busy = Busy {
        due: Histogram::new(),
        call: Histogram::new(),
    };
    // The first lookup is due once the first commit is in.
    while settled.load(Ordering::Acquire) <= from {
        if stop.load(Ordering::Acquire) {
            return busy;
        }
        std::thread::yield_now();
    }
    let mut due = Instant::now();
    while !stop.load(Ordering::Acquire) {
        // A key of a position the follower has settled, so the view holds it.
        let held = settled.load(Ordering::Acquire);
        let key = shape.key(shape.index(from + 1 + draw.below(held - from)), false);
        let mut began = Instant::now();
        while began < due {
            std::hint::spin_loop();
            began = Instant::now();
        }
        let found = view_get(view, &key);
        let end = Instant::now();
        busy.due.record(nanos(end - due));
        busy.call.record(nanos(end - began));
        let found = found.unwrap_or_else(|e| panic!("a lookup while the view was fed failed: {e}"));
        assert!(
            found.is_some(),
            "a key the view holds was not found while it was fed"
        );
        due += every;
    }
    busy
}

fn micros(nanos: u64) -> f64 {
    nanos as f64 / 1000.0
}

/// The time the store took over all its commits, in seconds.
fn commit_total(commits: &Histogram) -> f64 {
    commits.mean() * commits.count() as f64 / 1e9
}

/// A figure of the lookups made while the view was fed, or `none`.
fn busy_field(f: &Figures, figure: impl Fn(&Busy) -> String) -> String {
    f.busy.as_ref().map_or("none".to_string(), figure)
}

/// Prints the figures for a reader, then on one line for scripts.
fn print(options: &ViewOptions, f: &Figures) {
    let records = options.records;
    let fed = records - options.from;
    let shape = options.shape;
    let sync = if options.on_disk() {
        match options.io.sync {
            SyncMode::Full => "full",
            SyncMode::Os => "os",
        }
    } else {
        "none"
    };
    let direct = if options.io.direct_io { "on" } else { "off" };
    let log = if options.disk_log { "disk" } else { "memory" };
    println!(
        "the {} view: {} records of {} B in a log in {log} ({}), {}; fed from {} on; files: {}",
        options.store.name(),
        records,
        f.record_bytes,
        f.log_made,
        shape.describe(),
        options.from,
        match &options.dir {
            Some(dir) if options.on_disk() =>
                format!("{}, sync {sync}, direct I/O {direct}", dir.display()),
            _ => "none".to_string(),
        }
    );
    if let (Some(room), Some(dir)) = (f.room, &options.dir) {
        println!(
            "disk: the run writes up to {} B under {}, where {} B were free",
            room.writes,
            dir.display(),
            room.free
        );
    }
    if options.disk_log {
        println!(
            "log: wrote {} records in {:.2} s; {} B on disk",
            f.log_wrote,
            f.log_write_time.as_secs_f64(),
            f.log_disk_bytes.unwrap_or(0)
        );
    }
    println!(
        "take-in: {fed} records in {:.3} s, {:.0} a second; the last tenth {:.0} a second",
        f.take_in.as_secs_f64(),
        rate(fed, f.take_in),
        rate(f.last_tenth.0, f.last_tenth.1)
    );
    println!(
        "steps: {}, each up to 1,024 records: p50 {:.1} us, p99 {:.1} us, max {:.1} us; {} more \
         that handed over no batch taken; {} batches given back",
        f.steps.count(),
        micros(f.steps.quantile(0.5)),
        micros(f.steps.quantile(0.99)),
        micros(f.steps.max()),
        f.settle_steps,
        f.refused
    );
    println!(
        "commits: {}: p50 {:.1} us, p99 {:.1} us, max {:.1} us; {:.3} s in all, {:.0}% of take-in",
        f.commits.count(),
        micros(f.commits.quantile(0.5)),
        micros(f.commits.quantile(0.99)),
        micros(f.commits.max()),
        commit_total(&f.commits),
        100.0 * commit_total(&f.commits) / f.take_in.as_secs_f64().max(1e-9)
    );
    println!(
        "lookups: {} of keys held, p50 {} ns, p99 {} ns; {} of keys lacked, p50 {} ns, p99 {} ns; a read of the clock {:.0} ns",
        f.hits.count(),
        f.hits.quantile(0.5),
        f.hits.quantile(0.99),
        f.misses.count(),
        f.misses.quantile(0.5),
        f.misses.quantile(0.99),
        f.clock_ns
    );
    match &f.busy {
        Some(busy) => println!(
            "lookups while the view was fed: {}, {} a second; from when each was due: p50 {} ns, p99 {} ns, max {} ns; in the call: p50 {} ns, p99 {} ns, max {} ns",
            busy.due.count(),
            options.busy_lookups,
            busy.due.quantile(0.5),
            busy.due.quantile(0.99),
            busy.due.max(),
            busy.call.quantile(0.5),
            busy.call.quantile(0.99),
            busy.call.max()
        ),
        None => println!("lookups while the view was fed: none asked for"),
    }
    println!(
        "scan: {} entries in {:.3} s, {:.0} a second",
        f.scanned,
        f.scan_time.as_secs_f64(),
        rate(f.scanned, f.scan_time)
    );
    println!(
        "the view holds {} entries of {ENTRY} B; resident memory {} an entry; open, warm, {}",
        f.entries,
        f.resident
            .map_or("not known here".to_string(), |b| format!("{b:.0} B")),
        f.open
            .map_or("none, kept in memory alone".to_string(), |t| format!(
                "{:.3} s",
                t.as_secs_f64()
            ))
    );
    println!(
        "the log alone, read again, warm: {fed} records in {:.3} s, {:.0} a second",
        f.source.as_secs_f64(),
        rate(fed, f.source)
    );
    let fields: Vec<(&str, String)> = vec![
        ("store", options.store.name().to_string()),
        ("order", shape.order.name().to_string()),
        ("log", log.to_string()),
        ("sync", sync.to_string()),
        ("direct_io", direct.to_string()),
        ("records", records.to_string()),
        ("from", options.from.to_string()),
        ("keys", shape.distinct(records).to_string()),
        ("view_entries", f.entries.to_string()),
        ("entry_bytes", ENTRY.to_string()),
        ("record_bytes", f.record_bytes.to_string()),
        ("log_bytes", (records * f.record_bytes).to_string()),
        (
            "log_disk_bytes",
            f.log_disk_bytes
                .map_or("none".to_string(), |b| b.to_string()),
        ),
        ("log_made", f.log_made.to_string()),
        ("take_in_s", format!("{:.6}", f.take_in.as_secs_f64())),
        ("take_in_per_s", format!("{:.0}", rate(fed, f.take_in))),
        (
            "last_tenth_per_s",
            format!("{:.0}", rate(f.last_tenth.0, f.last_tenth.1)),
        ),
        ("steps", f.steps.count().to_string()),
        (
            "step_p50_us",
            format!("{:.1}", micros(f.steps.quantile(0.5))),
        ),
        (
            "step_p99_us",
            format!("{:.1}", micros(f.steps.quantile(0.99))),
        ),
        ("step_max_us", format!("{:.1}", micros(f.steps.max()))),
        ("commits", f.commits.count().to_string()),
        (
            "commit_p50_us",
            format!("{:.1}", micros(f.commits.quantile(0.5))),
        ),
        (
            "commit_p99_us",
            format!("{:.1}", micros(f.commits.quantile(0.99))),
        ),
        ("commit_max_us", format!("{:.1}", micros(f.commits.max()))),
        ("commit_total_s", format!("{:.6}", commit_total(&f.commits))),
        ("lookups", f.hits.count().to_string()),
        ("get_p50_ns", f.hits.quantile(0.5).to_string()),
        ("get_p99_ns", f.hits.quantile(0.99).to_string()),
        ("miss_p50_ns", f.misses.quantile(0.5).to_string()),
        ("miss_p99_ns", f.misses.quantile(0.99).to_string()),
        (
            "busy_lookups",
            busy_field(f, |busy| busy.due.count().to_string()),
        ),
        (
            "busy_get_p50_ns",
            busy_field(f, |busy| busy.due.quantile(0.5).to_string()),
        ),
        (
            "busy_get_p99_ns",
            busy_field(f, |busy| busy.due.quantile(0.99).to_string()),
        ),
        (
            "busy_get_max_ns",
            busy_field(f, |busy| busy.due.max().to_string()),
        ),
        (
            "busy_call_p50_ns",
            busy_field(f, |busy| busy.call.quantile(0.5).to_string()),
        ),
        (
            "busy_call_p99_ns",
            busy_field(f, |busy| busy.call.quantile(0.99).to_string()),
        ),
        (
            "busy_call_max_ns",
            busy_field(f, |busy| busy.call.max().to_string()),
        ),
        ("clock_ns", format!("{:.0}", f.clock_ns)),
        ("scanned", f.scanned.to_string()),
        ("scan_s", format!("{:.6}", f.scan_time.as_secs_f64())),
        ("scan_per_s", format!("{:.0}", rate(f.scanned, f.scan_time))),
        (
            "open_warm_s",
            f.open
                .map_or("none".to_string(), |t| format!("{:.6}", t.as_secs_f64())),
        ),
        (
            "rss_bytes_per_entry",
            f.resident.map_or("none".to_string(), |b| format!("{b:.0}")),
        ),
        ("source_warm_per_s", format!("{:.0}", rate(fed, f.source))),
    ];
    let line: Vec<String> = fields
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    println!("view {}", line.join(" "));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_a_file_is_made_in_while_it_is_removed_is_removed_all_the_same() {
        let dir =
            std::env::temp_dir().join(format!("zr-bench-view-late-file-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("log")).expect("the folder");
        fs::write(dir.join("log").join("segment"), b"written").expect("a file");
        let mut passes = 0;
        let removed = remove_folder_by(&dir, |path| {
            passes += 1;
            if passes > 1 {
                return fs::remove_dir_all(path);
            }
            // A pass as the system makes one: what the folder held when it
            // was listed goes, then the folder itself; but the run's own
            // thread, which goes on writing, made a file in it meanwhile.
            fs::remove_dir_all(path.join("log"))?;
            fs::write(path.join("late"), b"made as the folder was removed")?;
            fs::remove_dir(path)
        });
        let left = dir.exists();
        let _ = fs::remove_dir_all(&dir);
        removed.expect("the folder removed");
        assert!(!left, "the folder is left");
        assert_eq!(passes, 2);
    }

    #[test]
    fn the_room_asked_for_a_map_view_covers_its_files_while_it_compacts() {
        // Keys all distinct: the journal is never compacted, and holds every
        // entry put.
        assert_eq!(
            view_files_bound(1000, 1000),
            1000 * JOURNAL_ENTRY + VIEW_SLACK
        );
        // Keys that repeat: from the second compaction on, while one runs,
        // the files hold the old base, a journal of twice the live entries
        // and the new base, and the batches committed meanwhile go into both
        // of the last two.
        assert!(view_files_bound(4100, 1000) >= 4500 * JOURNAL_ENTRY);
        assert_eq!(
            view_files_bound(1_000_000, 1000),
            5 * 1000 * JOURNAL_ENTRY + VIEW_SLACK
        );
    }

    #[test]
    fn a_record_is_300_bytes_and_its_entry_240() {
        for order in [Order::Random, Order::Ordered] {
            let shape = Shape { order, keys: None };
            assert_eq!(shape.record_bytes(), 300);
            let mut record = Vec::new();
            shape.record(7, &mut record);
            let view = RecordView::parse(&record).expect("a record");
            assert_eq!(view.key, shape.key(6, false));
            let facts: Vec<&[u8]> = view.facts().collect();
            assert_eq!(facts.len(), 1);
            assert_eq!(facts[0].len(), VALUE);
            assert_eq!(ENTRY, 240);
        }
    }

    #[test]
    fn keys_lacked_fall_among_the_keys_held_and_are_never_one_of_them() {
        for order in [Order::Random, Order::Ordered] {
            let shape = Shape {
                order,
                keys: Some(1000),
            };
            let held: std::collections::BTreeSet<[u8; KEY]> =
                (0..1000).map(|i| shape.key(i, false)).collect();
            assert_eq!(held.len(), 1000);
            let mut below_first = 0;
            let mut past_last = 0;
            for i in 0..1000 {
                let lacked = shape.key(i, true);
                assert!(!held.contains(&lacked));
                below_first += usize::from(&lacked < held.first().expect("held"));
                past_last += usize::from(&lacked > held.last().expect("held"));
            }
            // Spread among them, not all at one end of the view.
            assert!(below_first + past_last < 20, "{order:?}");
            // The record at a position past the keys puts a key again.
            assert_eq!(shape.index(1001), 0);
        }
    }

    #[test]
    fn a_view_fed_from_a_log_on_disk_holds_what_that_log_holds() {
        // A log on disk written for keys in order, read with a shape of keys
        // at random: the view must hold the keys of the log on disk, up to
        // where the reader was told to end.
        let dir = std::env::temp_dir().join(format!("zr-bench-view-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let on_disk = Shape {
            order: Order::Ordered,
            keys: None,
        };
        let other = Shape {
            order: Order::Random,
            keys: None,
        };
        let options = ViewOptions {
            store: StoreKind::Mem,
            shape: on_disk,
            records: 3000,
            from: 0,
            disk_log: true,
            dir: Some(dir.clone()),
            io: StdOptions {
                sync: SyncMode::Os,
                uring: false,
                ..StdOptions::default()
            },
            lookups: 0,
            busy_lookups: 0,
            scan: 0,
        };
        // The run makes `--dir` before it writes its log there.
        fs::create_dir_all(&dir).expect("the folder");
        let mut disk = disk_log(&options, None, None);
        assert_eq!(disk.made, "written");
        let view = SharedView::new(Box::new(MemViewStore::new()));
        let mut follower = ViewFollower::new(
            Arc::new(Feed),
            0,
            Box::new(Latest),
            view.clone(),
            log_reader(Some(&disk), other, 2500),
        );
        loop {
            if follower.step().expect("a step") {
                continue;
            }
            if !follower.in_flight() {
                break;
            }
            follower.wait(Duration::from_millis(10));
        }
        assert_eq!(follower.settled(), Lsn(2500));
        assert_eq!(disk.read.load(Ordering::Relaxed), 2500);
        let get = |key: [u8; KEY]| view_get(&view, &key).expect("a lookup");
        for lsn in [1, 1000, 2500] {
            let value = get(on_disk.key(on_disk.index(lsn), false)).expect("a key of the log");
            assert_eq!(value[..8], lsn.to_le_bytes());
            assert!(get(other.key(other.index(lsn), false)).is_none());
        }
        assert!(get(on_disk.key(on_disk.index(2501), false)).is_none());
        drop(follower);
        drop(view);
        disk.log.close().expect("the log closed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_log_found_shorter_than_asked_is_cut_back_to_where_it_was_found() {
        // A log of 3,000 records in segments of 1 MiB, found by a run that
        // asks for more: once written past its end across new segments, and
        // once within its last segment. As the run ends the log is cut back,
        // and an open finds the records it was found with, even with a
        // segment made late, as the log's own thread may, where its next one
        // would go: above every file the writing left, and so above segments
        // the cut removed.
        let dir =
            std::env::temp_dir().join(format!("zr-bench-view-unit-found-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("the folder");
        let shape = Shape {
            order: Order::Ordered,
            keys: None,
        };
        let options = |records| ViewOptions {
            store: StoreKind::Mem,
            shape,
            records,
            from: 0,
            disk_log: true,
            dir: Some(dir.clone()),
            io: StdOptions {
                sync: SyncMode::Os,
                uring: false,
                ..StdOptions::default()
            },
            lookups: 0,
            busy_lookups: 0,
            scan: 0,
        };
        let mut disk = disk_log(&options(3000), None, Some(SMALL_SEGMENT));
        assert_eq!(disk.made, "written");
        disk.log.close().expect("the log closed");
        drop(disk);
        // Where the storage keeps the log of partition 0: the numbers of its
        // segment files, in order, each with whether it has a header.
        let segments = dir.join("log").join("p0000").join("log");
        let numbers = || {
            let mut found: Vec<(u64, bool)> = fs::read_dir(&segments)
                .expect("the log's folder")
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    let seq = name.strip_suffix(".seg")?.parse().ok()?;
                    let bytes = fs::read(entry.path()).ok()?;
                    Some((seq, bytes.first().is_some_and(|b| *b != 0)))
                })
                .collect();
            found.sort_unstable();
            found
        };
        for (records, rolls) in [(12_000, true), (3100, false)] {
            let disk = disk_log(&options(records), None, Some(SMALL_SEGMENT));
            assert_eq!(disk.made, "extended");
            assert_eq!(disk.log.last(), Lsn(records));
            let headed = numbers().iter().filter(|(_, headed)| *headed).count();
            if rolls {
                assert!(headed >= 3, "{headed} segments written");
            } else {
                assert_eq!(headed, 1, "written past its last segment");
            }
            drop(disk);
            let top = numbers().last().map_or(0, |(seq, _)| *seq);
            // The run ends.
            drop(remove_left(false));
            fs::write(
                segments.join(format!("{:010}.seg", top + 1)),
                vec![0; SMALL_SEGMENT as usize],
            )
            .expect("a segment prepared late");
            let log = open_log(&dir.join("log"), &options(records), Some(SMALL_SEGMENT))
                .unwrap_or_else(|e| panic!("written up to {records}: {e}"));
            assert_eq!(log.last(), Lsn(3000), "written up to {records}");
            let mut expected = Vec::new();
            shape.record(3000, &mut expected);
            let mut same = false;
            log.reader()
                .and_then(|mut reader| {
                    reader.read(Lsn(3000), 1, &mut |_, payload| {
                        same = payload == expected.as_slice();
                        Ok(())
                    })
                })
                .expect("the last record read");
            assert!(same, "its last record is not the one it was found with");
            drop(log);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_log_made_as_it_is_read_ends_where_it_was_told_and_reads_from_any_position() {
        let shape = Shape {
            order: Order::Random,
            keys: None,
        };
        let mut log = MadeLog {
            shape,
            last: 2500,
            record: Vec::new(),
        };
        let mut seen = Vec::new();
        let next = log
            .read(Lsn(2000), 1024, &mut |lsn, _| {
                seen.push(lsn.0);
                Ok(())
            })
            .expect("read");
        assert_eq!(next, Lsn(2501));
        assert_eq!(seen.len(), 501);
        let read = Arc::new(AtomicU64::new(0));
        let mut upto = Upto {
            inner: Box::new(log),
            last: 2100,
            read: read.clone(),
        };
        assert_eq!(upto.last(), Lsn(2100));
        let next = upto
            .read(Lsn(2050), 1024, &mut |_, _| Ok(()))
            .expect("read");
        assert_eq!(next, Lsn(2101));
        let next = upto
            .read(Lsn(2101), 1024, &mut |_, _| Ok(()))
            .expect("read");
        assert_eq!(next, Lsn(2101));
        assert_eq!(read.load(Ordering::Relaxed), 51);
    }
}
