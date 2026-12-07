//! Writes past the page cache, which a runtime makes only where it is asked
//! to ([`RuntimeConfig::direct_io`](zero_rs_runtime::RuntimeConfig::direct_io)):
//! neither profile asks. A runtime asked asks its storage, as it starts, to
//! write the partitions' logs past the page cache, each write its own sync.
//! Where the storage or its file system cannot, found by trying, its health
//! names `direct_io` with why, and the logs write through the page cache.
//!
//! These tests expect a directory to take direct writes where its log goes
//! through io_uring, on ext4 or xfs, under Linux 6.1 or later (which says
//! how such writes must be aligned); a refusal there fails them. Where
//! `ZR_EXPECT_URING` is set, as the gate sets it, the directory they write
//! under must be such a one, and they skip nothing; elsewhere what they
//! skip is said on the output.

#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use zero_rs_runtime::{DirStorage, Outcome, Profile, Runtime};
use zr_io::{StdDir, StdOptions, StdStats};
use zr_testkit::ledger::{Command, Ledger};

/// The longest any one answer is waited for.
const ANSWER: Duration = Duration::from_secs(10);

/// Sends `count` commands, one after the other, each waited for.
fn send(runtime: &Runtime<Ledger>, count: usize) {
    let handle = runtime.handle();
    for k in 0..count {
        match handle
            .command(format!("k{k}"), Command::Memo(vec![7; 64]))
            .wait_timeout(ANSWER)
        {
            Ok(Outcome::Accepted { .. }) => {}
            Ok(other) => panic!("a command was not accepted: {other:?}"),
            Err(_) => panic!("a command had no answer in {ANSWER:?}"),
        }
    }
}

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Runs one runtime at a time: one in the latency profile takes a whole
/// processor while it runs.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether this is a machine where these tests may skip nothing: where
/// io_uring must be used, and the directory they write under must take
/// direct writes. One where `ZR_EXPECT_URING` is set, as the gate sets it.
fn expected() -> bool {
    std::env::var_os("ZR_EXPECT_URING").is_some()
}

/// Where the runs of these tests may pin their one partition: the last
/// processor this process may run on, where it may run on one more, for the
/// threads that are not pinned. `None`, said on the output, where it may
/// not; that fails where nothing may be skipped.
fn last_processor() -> Option<usize> {
    let Some(here) = zr_io::thread::allowed_cores().filter(|here| here.len() >= 2) else {
        assert!(
            !expected(),
            "the process may run on {:?}, and this needs two processors",
            zr_io::thread::allowed_cores()
        );
        println!(
            "skipped: this needs two processors, one for the partition and one left over, and \
             the process may run on {:?}",
            zr_io::thread::allowed_cores()
        );
        return None;
    };
    here.iter().last()
}

/// The type of the file system `path` is on, from this process's mounts:
/// that of the last mounted of the deepest mount points it is under.
fn file_system(path: &Path) -> Option<String> {
    let path = path.canonicalize().ok()?;
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut found: Option<(usize, String)> = None;
    for line in mounts.lines() {
        // The mount point is the fifth field; the type is the first after
        // the ` - ` that ends the optional fields.
        let Some((fields, rest)) = line.split_once(" - ") else {
            continue;
        };
        let (Some(point), Some(kind)) = (fields.split(' ').nth(4), rest.split(' ').next()) else {
            continue;
        };
        let point = unescape(point);
        let depth = point.components().count();
        if path.starts_with(&point) && found.as_ref().is_none_or(|(deepest, _)| depth >= *deepest) {
            found = Some((depth, kind.to_string()));
        }
    }
    found.map(|(_, kind)| kind)
}

/// A field of `/proc/self/mountinfo` as the path it names: a space, a tab,
/// a newline and a backslash are written there as `\` and three octal
/// digits.
fn unescape(field: &str) -> PathBuf {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = bytes
            .get(at + 1..at + 4)
            .filter(|digits| digits.iter().all(|digit| (b'0'..=b'7').contains(digit)))
            .and_then(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok());
        match (bytes[at], code) {
            (b'\\', Some(code)) => {
                out.push(code);
                at += 4;
            }
            (byte, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    PathBuf::from(OsString::from_vec(out))
}

/// The running kernel's release, as it names itself: `6.8.0-151-generic`.
fn release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|release| release.trim().to_string())
        .unwrap_or_default()
}

/// Whether `release` is Linux `major.minor` or later.
fn at_least(release: &str, major: u32, minor: u32) -> bool {
    let mut numbers = release
        .split(|c: char| !c.is_ascii_digit())
        .map(|number| number.parse::<u32>().unwrap_or(0));
    (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0)) >= (major, minor)
}

/// Where a run wrote, as these tests judge it.
struct Place {
    /// What is known of it, for the output.
    named: String,
    /// Whether it should take direct writes: `Some(true)` where its log
    /// went through io_uring, on ext4 or xfs, under Linux 6.1 or later;
    /// `Some(false)` where its log did not go through io_uring, or it is
    /// tmpfs, or the kernel is older; `None` where these tests do not know
    /// its file system.
    takes_direct: Option<bool>,
}

impl Place {
    fn of(root: &Path, uring: bool) -> Place {
        let kind = file_system(root);
        let release = release();
        let takes_direct = match kind.as_deref() {
            _ if !uring => Some(false),
            Some("ext4" | "xfs") => Some(at_least(&release, 6, 1)),
            Some("tmpfs") => Some(false),
            _ => None,
        };
        let through = if uring { "through" } else { "not through" };
        Place {
            named: format!(
                "{} under Linux {release}, {through} io_uring",
                kind.as_deref().unwrap_or("a file system not found")
            ),
            takes_direct,
        }
    }
}

/// A new directory for a run, under `base`.
fn fresh(base: &Path, tag: &str) -> PathBuf {
    let root = base.join(format!("zr-direct-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    root
}

/// What a run did: the counts of its directory's files, the settings its
/// health names as refused, the names it left at the top of its directory,
/// whether its files wrote through io_uring, and where it wrote.
struct Ran {
    stats: StdStats,
    refused: Vec<(&'static str, String)>,
    left: Vec<String>,
    uring: bool,
    place: Place,
}

impl Ran {
    /// Why `direct_io` was refused, if it was.
    fn direct_refused(&self) -> Option<&str> {
        self.refused
            .iter()
            .find(|(setting, _)| *setting == "direct_io")
            .map(|(_, why)| why.as_str())
    }

    /// That a run asked for `direct_io` wrote its log past the page cache,
    /// or else that its health names why not and none of its writes went
    /// past it, where these tests allow that. `false`, said on the output,
    /// where it was refused.
    fn wrote_direct(&self) -> bool {
        let Some(why) = self.direct_refused() else {
            assert!(self.stats.direct_writes > 0, "{:?}", self.stats);
            assert_eq!(
                self.stats.direct_staged, 0,
                "copied first: {:?}",
                self.stats
            );
            assert_eq!(
                self.stats.paired_writes, 0,
                "buffered paired write on direct path: {:?}",
                self.stats
            );
            assert_eq!(
                self.stats.thread_writes, 0,
                "buffered thread write on direct path: {:?}",
                self.stats
            );
            return true;
        };
        assert!(!why.is_empty());
        assert_eq!(self.stats.direct_writes, 0, "{:?}", self.stats);
        assert!(
            self.place.takes_direct != Some(true) && !expected(),
            "direct_io was refused on {}: {why}",
            self.place.named
        );
        println!(
            "skipped: direct_io was refused on {}: {why}",
            self.place.named
        );
        false
    }

    /// That a run not asked for `direct_io` wrote its log through the page
    /// cache, as it was not asked to, and named nothing as refused.
    fn wrote_through_the_page_cache(&self) {
        assert_eq!(self.direct_refused(), None, "{:?}", self.refused);
        assert_eq!(self.stats.direct_writes, 0, "{:?}", self.stats);
        if self.uring {
            assert!(self.stats.paired_writes > 0, "{:?}", self.stats);
        } else {
            assert!(self.stats.thread_writes > 0, "{:?}", self.stats);
        }
    }
}

/// Starts a runtime of one partition in `profile`, pinned to `core`, its
/// log in a directory at `root` written through io_uring where it can be,
/// with the settings `configure` changes; sends it commands; and says what
/// it did.
fn run(
    profile: Profile,
    core: usize,
    root: &Path,
    configure: impl FnOnce(&mut zero_rs_runtime::RuntimeConfig),
) -> Ran {
    let _one = one_at_a_time();
    let options = StdOptions {
        uring: true,
        ..StdOptions::default()
    };
    let dir = StdDir::open(root, options).unwrap();
    let uring = dir.uses_uring();
    assert!(
        uring || !expected(),
        "io_uring was expected, and the directory's files do not write through it"
    );
    let place = Place::of(root, uring);
    let runtime = Runtime::builder(Ledger)
        .profile(profile)
        .configure(|cfg| {
            cfg.partitions = 1;
            cfg.pin_from = Some(core);
            configure(cfg);
        })
        .storage(DirStorage::new(dir.clone()))
        .start()
        .unwrap();
    send(&runtime, 32);
    let refused = runtime.health().refused;
    runtime.shutdown();
    let stats = dir.stats();
    drop(dir);
    let mut left: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    let _ = std::fs::remove_dir_all(root);
    Ran {
        stats,
        refused,
        left,
        uring,
        place,
    }
}

/// That a run left nothing a direct write was tried with at the top of its
/// directory: no hidden file.
fn only_its_own(ran: &Ran) {
    assert!(
        ran.left.iter().all(|name| !name.starts_with('.')),
        "{:?}",
        ran.left
    );
}

#[test]
fn a_runtime_in_the_latency_profile_writes_its_log_through_the_page_cache_unless_asked() {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "latency");
    let ran = run(Profile::Latency, core, &root, |_| {});
    ran.wrote_through_the_page_cache();
    only_its_own(&ran);
}

#[test]
fn a_runtime_in_the_latency_profile_asked_for_direct_io_writes_its_log_past_the_page_cache_where_its_file_system_allows_it()
 {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "latency-on");
    let ran = run(Profile::Latency, core, &root, |cfg| cfg.direct_io = true);
    ran.wrote_direct();
    only_its_own(&ran);
}

#[test]
fn a_runtime_asked_for_direct_io_names_it_in_its_health_on_a_file_system_that_says_nothing_of_direct_writes()
 {
    // tmpfs, which does not say how a direct write must be aligned.
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        assert!(!expected(), "there is no /dev/shm here");
        println!("skipped: there is no /dev/shm here");
        return;
    }
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(shm, "tmpfs");
    let ran = run(Profile::Latency, core, &root, |cfg| cfg.direct_io = true);
    let why = ran.direct_refused();
    assert!(why.is_some_and(|why| !why.is_empty()), "{:?}", ran.refused);
    assert_eq!(ran.stats.direct_writes, 0, "{:?}", ran.stats);
    only_its_own(&ran);
}

#[test]
fn a_runtime_in_the_latency_profile_asked_for_direct_io_writes_each_batch_past_the_page_cache_from_where_it_was_built()
 {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "in-place");
    let ran = run(Profile::Latency, core, &root, |cfg| cfg.direct_io = true);
    if !ran.wrote_direct() {
        return;
    }
    assert!(ran.stats.direct_writes > 0, "{:?}", ran.stats);
    assert_eq!(ran.stats.direct_staged, 0, "copied first: {:?}", ran.stats);
}

#[test]
fn a_runtime_in_the_latency_profile_with_direct_io_off_writes_its_log_through_the_page_cache() {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "latency-off");
    let ran = run(Profile::Latency, core, &root, |cfg| cfg.direct_io = false);
    assert_eq!(ran.direct_refused(), None, "{:?}", ran.refused);
    assert_eq!(ran.stats.direct_writes, 0, "{:?}", ran.stats);
    assert!(ran.stats.paired_writes > 0, "{:?}", ran.stats);
}

#[test]
fn a_runtime_in_the_frugal_profile_asked_for_direct_io_writes_its_log_past_the_page_cache_where_it_can()
 {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "frugal-on");
    let ran = run(Profile::Frugal, core, &root, |cfg| cfg.direct_io = true);
    ran.wrote_direct();
    only_its_own(&ran);
}

#[test]
fn a_runtime_in_the_frugal_profile_writes_its_log_through_the_page_cache() {
    let Some(core) = last_processor() else {
        return;
    };
    let root = fresh(Path::new(env!("CARGO_TARGET_TMPDIR")), "frugal");
    let ran = run(Profile::Frugal, core, &root, |_| {});
    assert_eq!(ran.direct_refused(), None, "{:?}", ran.refused);
    assert_eq!(ran.stats.direct_writes, 0, "{:?}", ran.stats);
}

#[test]
fn a_mount_point_and_a_kernel_release_are_read_as_the_system_writes_them() {
    assert_eq!(unescape(r"/mnt/a\040b\134c"), PathBuf::from("/mnt/a b\\c"));
    assert_eq!(unescape(r"/mnt/a\9b"), PathBuf::from(r"/mnt/a\9b"));
    assert!(at_least("6.8.0-151-generic", 6, 1));
    assert!(at_least("7.0", 6, 1));
    assert!(!at_least("5.15.0-1", 6, 1));
    assert!(!at_least("", 6, 1));
}
