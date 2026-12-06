//! Measuring the work one input causes, so that a target can hold it to a
//! bound that grows with the input (D462).
//!
//! Most of what is counted does not depend on the machine: the allocations
//! made while an input runs, and what each target counts for itself, such
//! as the rounds a connection takes to come to rest and the bytes it sends.
//! Work that neither allocates nor moves bytes, such as a scan over bytes
//! already held, shows only as time, so each input is also held to a time
//! limit that grows with its length ([`timed`]), and, where a target builds
//! much from a few bytes, with what it built ([`allow`]). The server the
//! targets run on is shared, and a slow moment of the machine must not look
//! like a slow input: the wall clock only picks out the inputs to look at
//! again, and an input fails only if it is over its limit on the thread's
//! own CPU clock, each of the times it is run again. libFuzzer's
//! `-timeout`, more than three times the limit of the longest input, so
//! more than the three runs of an input that fails, is left to catch an
//! input that never returns.

use std::cell::Cell;
use std::sync::Mutex;
use std::time::Instant;

use zr_base::alloc::Counting;

/// Every fuzz target allocates through this, so that the allocations an
/// input causes can be counted.
#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// Runs `f` and counts the allocations it makes on the calling thread, where
/// every target does its work: libFuzzer's own threads and, in the
/// library's tests, the test harness and the other tests do not enter the
/// count. The allocator keeps one count, so one count runs at a time, and a
/// count asked for on another thread meanwhile waits for it; `f` must not
/// ask for a count itself.
pub fn counted<R>(f: impl FnOnce() -> R) -> (R, u64) {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    ALLOCATOR.start_here();
    let result = f();
    (result, ALLOCATOR.stop())
}

/// A limit that grows linearly with what a run was given.
#[derive(Copy, Clone, Debug)]
pub struct Linear {
    /// What any run may take, however little it was given.
    pub base: u64,
    /// What each unit given adds.
    pub per_unit: u64,
}

impl Linear {
    /// The limit for `units` given.
    pub fn at(self, units: u64) -> u64 {
        self.base
            .saturating_add(self.per_unit.saturating_mul(units))
    }

    /// Fails the run if `used` is over the limit for `units` given.
    #[track_caller]
    pub fn check(self, what: &'static str, used: u64, units: u64) {
        note(what, used, units);
        let limit = self.at(units);
        assert!(
            used <= limit,
            "{what}: {used} for {units} given, over the limit of {limit} ({} + {} each)",
            self.base,
            self.per_unit
        );
    }
}

/// Whether the targets should print what they measure: set
/// `ZR_FUZZ_STATS` to see each input's figures, to set the limits by.
pub fn stats_wanted() -> bool {
    use std::sync::OnceLock;
    static WANTED: OnceLock<bool> = OnceLock::new();
    *WANTED.get_or_init(|| std::env::var_os("ZR_FUZZ_STATS").is_some())
}

/// How many times an input over its time limit on the wall clock is run
/// again on the thread's CPU clock before it fails.
const AGAIN: usize = 2;

thread_local! {
    /// The nanoseconds the run under way has allowed itself beyond its
    /// target's time limit ([`allow`]).
    static ALLOWED: Cell<u64> = const { Cell::new(0) };
}

/// Allows the run under way `nanos` more than its target's time limit
/// gives for the length of its input ([`timed`]).
///
/// A target that builds much from a few bytes calls this with a bound of
/// its own on the time of what it built: three bytes of input can ask for
/// an answer nested 65,535 deep, which the code under test reads and may
/// write back, and that work grows with what was built, not with the
/// input. The rest of the run is still held to the limit for the input's
/// length.
pub fn allow(nanos: u64) {
    ALLOWED.with(|allowed| allowed.set(allowed.get().saturating_add(nanos)));
}

/// The nanoseconds a run of `run` on `data` allows itself beyond its
/// target's time limit ([`allow`]).
pub fn allowed(data: &[u8], run: impl Fn(&[u8])) -> u64 {
    once(data, &run).1
}

/// Runs `run` on `data` once: the nanoseconds it took on the wall clock,
/// and the nanoseconds it allowed itself ([`allow`]).
fn once(data: &[u8], run: &impl Fn(&[u8])) -> (u64, u64) {
    ALLOWED.with(|allowed| allowed.set(0));
    let start = Instant::now();
    run(data);
    let wall = nanos_since(start);
    (wall, ALLOWED.with(Cell::get))
}

/// Runs `run` on `data`, and fails the input if it takes longer than
/// `limit` gives for its length, in nanoseconds, and what the run allowed
/// itself for what it built ([`allow`]).
///
/// One run is timed on the wall clock, which costs next to nothing. Only an
/// input over its limit there is run again, [`AGAIN`] times, on the
/// thread's own CPU clock, where the time the machine gave to other work
/// does not count; it fails if every one of those runs is over the limit
/// too. Where the thread's CPU clock cannot be read, the runs again are
/// timed on the wall clock. With [`stats_wanted`], each input is run three
/// times and the least of the three is noted, in microseconds.
pub fn timed(what: &str, limit: Linear, data: &[u8], run: impl Fn(&[u8])) {
    let units = data.len() as u64;
    let (wall, allowed) = once(data, &run);
    if stats_wanted() {
        let least = (0..2).fold(wall, |least, _| least.min(once(data, &run).0));
        note("time in microseconds", least / 1_000, units);
        if allowed > 0 {
            note(
                "time allowed for what was built, in microseconds",
                allowed / 1_000,
                units,
            );
        }
    }
    let held = Linear {
        base: limit.base.saturating_add(allowed),
        ..limit
    };
    if let Err(least) = judge(held, units, wall, || cpu_time(|| run(data))) {
        panic!(
            "{what}: an input of {units} bytes took {least} ns on each run, over its time limit \
             of {} ns ({} + {} for each byte, and {allowed} for what the run built)",
            held.at(units),
            limit.base,
            limit.per_unit
        );
    }
}

/// Whether a run of `units` that took `first` nanoseconds on the wall clock
/// is within `limit`, timing it `again` if it is not: `Err` with the least
/// time of the runs again if each of them is over the limit too.
fn judge(limit: Linear, units: u64, first: u64, mut again: impl FnMut() -> u64) -> Result<(), u64> {
    let allowed = limit.at(units);
    if first <= allowed {
        return Ok(());
    }
    let mut least = u64::MAX;
    for _ in 0..AGAIN {
        least = least.min(again());
        if least <= allowed {
            return Ok(());
        }
    }
    Err(least)
}

/// The nanoseconds since `start` on the wall clock.
fn nanos_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// The nanoseconds `f` takes on the calling thread's CPU clock, or on the
/// wall clock where that cannot be read.
fn cpu_time(f: impl FnOnce()) -> u64 {
    let wall = Instant::now();
    let Some(before) = thread_cpu_nanos() else {
        f();
        return nanos_since(wall);
    };
    f();
    match thread_cpu_nanos() {
        Some(after) => after.saturating_sub(before),
        None => nanos_since(wall),
    }
}

/// The CPU time the calling thread has had, in nanoseconds, as Linux gives
/// it in `/proc/thread-self/schedstat`. The figure for a running thread is
/// brought up to date only when the scheduler looks at it, at each tick or
/// when the thread gives way, so the thread gives way first: without that,
/// a run shorter than a tick could read as no time at all.
fn thread_cpu_nanos() -> Option<u64> {
    std::thread::yield_now();
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    text.split_ascii_whitespace().next()?.parse().ok()
}

/// Notes what a run used, when [`stats_wanted`]: whenever a run uses more
/// than any before it with about as much given (the same power of two), the
/// figures are printed, so that a short run shows how the use grows.
pub fn note(what: &'static str, used: u64, units: u64) {
    use std::collections::HashMap;
    static MOST: Mutex<Option<HashMap<(&'static str, u32), u64>>> = Mutex::new(None);
    if !stats_wanted() {
        return;
    }
    let size = units.checked_ilog2().map_or(0, |b| b + 1);
    let mut most = MOST.lock().unwrap_or_else(|e| e.into_inner());
    let seen = most
        .get_or_insert_with(HashMap::new)
        .entry((what, size))
        .or_insert(0);
    if used > *seen {
        *seen = used;
        eprintln!("zr-fuzz-stats {what}: {used} for {units} given");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Linear = Linear {
        base: 1_000,
        per_unit: 10,
    };

    #[test]
    fn a_run_within_its_limit_is_not_timed_again() {
        let mut again = 0;
        let judged = judge(LIMIT, 100, 2_000, || {
            again += 1;
            u64::MAX
        });
        assert_eq!(judged, Ok(()));
        assert_eq!(again, 0);
    }

    #[test]
    fn a_run_over_its_limit_passes_if_a_run_again_is_within_it() {
        let mut times = [5_000, 1_500].into_iter();
        let judged = judge(LIMIT, 100, 2_001, || times.next().unwrap());
        assert_eq!(judged, Ok(()));
        assert_eq!(times.next(), None, "both runs again were made");
    }

    #[test]
    fn a_run_fails_only_if_every_run_again_is_over_its_limit_too() {
        let mut times = [9_000, 4_000].into_iter();
        let judged = judge(LIMIT, 100, 2_001, || times.next().unwrap());
        assert_eq!(judged, Err(4_000), "the least of the runs again is given");
    }

    /// What a run allows itself is added up over the run, and a run allows
    /// itself nothing of what the run before it did.
    #[test]
    fn a_run_allows_itself_what_it_says_and_no_more() {
        let run = |data: &[u8]| {
            for &b in data {
                allow(u64::from(b));
            }
        };
        assert_eq!(allowed(&[5, 7], run), 12);
        assert_eq!(allowed(&[], run), 0);
        assert_eq!(allowed(&[1], |_| allow(u64::MAX)), u64::MAX);
        let twice = |_: &[u8]| {
            allow(u64::MAX);
            allow(1);
        };
        assert_eq!(allowed(&[1], twice), u64::MAX);
        assert_eq!(allowed(&[9], run), 9);
    }

    /// A count is the calling thread's own: neither another thread's
    /// allocations nor another thread's count, started while it runs, enter
    /// it, as when the library's tests run side by side.
    #[test]
    fn a_count_is_the_calling_threads_own() {
        use std::sync::atomic::{AtomicU8, Ordering};
        // 1: the count here has started; 2: the other thread has allocated
        // and goes on to count six allocations of its own.
        let step = AtomicU8::new(0);
        let wait_for = |n: u8| {
            while step.load(Ordering::SeqCst) < n {
                std::hint::spin_loop();
            }
        };
        std::thread::scope(|s| {
            let other = s.spawn(|| {
                wait_for(1);
                drop(std::hint::black_box(vec![0u8; 64]));
                step.store(2, Ordering::SeqCst);
                counted(|| (0..5).map(Box::new).collect::<Vec<_>>()).1
            });
            let ((), here) = counted(|| {
                step.store(1, Ordering::SeqCst);
                wait_for(2);
                std::thread::sleep(std::time::Duration::from_millis(50));
            });
            let there = other.join().expect("the other thread counts");
            assert_eq!(here, 0, "the count here, which allocated nothing");
            assert_eq!(
                there, 6,
                "the other thread's count: five boxes and a vector"
            );
        });
    }

    #[test]
    fn the_limit_grows_with_the_input() {
        assert_eq!(judge(LIMIT, 0, 1_000, || u64::MAX), Ok(()));
        assert_eq!(judge(LIMIT, 0, 1_001, || 1_001), Err(1_001));
        assert_eq!(judge(LIMIT, 1_000, 11_000, || u64::MAX), Ok(()));
    }

    /// The clock is read where the targets run, and is up to date when it
    /// is read: work far shorter than a scheduler tick still shows, every
    /// time.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_threads_cpu_clock_is_up_to_date_where_the_targets_run() {
        for _ in 0..50 {
            let before = thread_cpu_nanos().expect("the CPU clock can be read");
            let mut x = 1u64;
            for i in 0..20_000u64 {
                x = std::hint::black_box(x.wrapping_mul(i | 1));
            }
            std::hint::black_box(x);
            let after = thread_cpu_nanos().expect("the CPU clock can be read");
            assert!(
                after > before,
                "the clock moved with the work: {before} to {after}"
            );
        }
    }
}
