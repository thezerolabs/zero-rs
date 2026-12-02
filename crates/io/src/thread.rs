//! Threads: naming them, and pinning them to processors in a way that is
//! checked.

use std::cell::Cell;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::thread::JoinHandle;

/// The most processors a [`CoreSet`] can name, and so the highest-numbered
/// processor a thread can be pinned to, plus one: as many as Linux's own
/// set of processors holds.
pub const MAX_CORES: usize = 1024;

/// Whether this system can pin a thread to a processor. Linux can; other
/// systems (macOS in particular) offer no hard affinity.
const CAN_PIN: bool = cfg!(target_os = "linux");

/// A set of processors, by number, below [`MAX_CORES`].
#[derive(Copy, Clone, PartialEq, Eq, Hash, Default)]
pub struct CoreSet {
    bits: [u64; MAX_CORES / 64],
}

impl CoreSet {
    /// The empty set.
    pub const fn new() -> CoreSet {
        CoreSet {
            bits: [0; MAX_CORES / 64],
        }
    }

    /// The set of one processor. Empty if `core` is [`MAX_CORES`] or more.
    pub fn one(core: usize) -> CoreSet {
        let mut set = CoreSet::new();
        set.insert(core);
        set
    }

    /// Adds a processor. Returns false, and adds nothing, for one numbered
    /// [`MAX_CORES`] or more.
    pub fn insert(&mut self, core: usize) -> bool {
        if core >= MAX_CORES {
            return false;
        }
        self.bits[core / 64] |= 1 << (core % 64);
        true
    }

    /// Takes a processor out.
    pub fn remove(&mut self, core: usize) {
        if core < MAX_CORES {
            self.bits[core / 64] &= !(1 << (core % 64));
        }
    }

    /// Whether the set holds `core`.
    pub fn contains(&self, core: usize) -> bool {
        core < MAX_CORES && self.bits[core / 64] & (1 << (core % 64)) != 0
    }

    /// How many processors the set holds.
    pub fn len(&self) -> usize {
        self.bits
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum()
    }

    /// Whether the set holds none.
    pub fn is_empty(&self) -> bool {
        self.bits.iter().all(|word| *word == 0)
    }

    /// The processors of the set, in order.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..MAX_CORES).filter(|core| self.contains(*core))
    }
}

impl FromIterator<usize> for CoreSet {
    fn from_iter<I: IntoIterator<Item = usize>>(cores: I) -> CoreSet {
        let mut set = CoreSet::new();
        for core in cores {
            set.insert(core);
        }
        set
    }
}

/// As Linux lists processors: `0-3,8`, and `none` for the empty set.
impl fmt::Display for CoreSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_empty() {
            return f.write_str("none");
        }
        let mut cores = self.iter().peekable();
        let mut first = true;
        while let Some(from) = cores.next() {
            let mut to = from;
            while cores.next_if(|next| *next == to + 1).is_some() {
                to += 1;
            }
            if !first {
                f.write_str(",")?;
            }
            first = false;
            if to == from {
                write!(f, "{from}")?;
            } else {
                write!(f, "{from}-{to}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for CoreSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CoreSet({self})")
    }
}

/// The number of processor cores this process may run on.
pub fn available_cores() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// Whether this system can pin a thread to a processor: true on Linux,
/// false elsewhere.
pub fn can_pin() -> bool {
    CAN_PIN
}

/// The processors the calling thread may run on, where the system says:
/// on Linux, the thread's affinity, which it inherited from the thread
/// that started it unless it changed it. `None` elsewhere.
pub fn allowed_cores() -> Option<CoreSet> {
    os::affinity().ok()
}

/// Lets the calling thread run on `cores` only. Fails where the system
/// cannot pin, for an empty set, and for a set the system refuses, such as
/// one with no processor the process's control group allows.
pub fn set_affinity(cores: &CoreSet) -> io::Result<()> {
    if cores.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a thread cannot be kept to no processor",
        ));
    }
    os::set_affinity(cores)
}

/// Pins the calling thread to one core. Returns whether it worked: the
/// system took the pin, and the thread's affinity reads back as that one
/// processor.
///
/// Works on Linux. Other systems (macOS in particular) offer no hard
/// affinity, so this returns `false` there and the thread runs wherever the
/// scheduler puts it.
pub fn pin_to_core(core: usize) -> bool {
    pin(core).is_ok()
}

/// Pins the calling thread to `core`, or says why it could not.
fn pin(core: usize) -> Result<(), String> {
    if !CAN_PIN {
        return Err("this system cannot pin a thread to a processor".to_string());
    }
    if core >= MAX_CORES {
        return Err(format!("the system numbers processors below {MAX_CORES}"));
    }
    let one = CoreSet::one(core);
    os::set_affinity(&one).map_err(|e| format!("the system refused: {e}"))?;
    match os::affinity() {
        Ok(now) if now == one => Ok(()),
        Ok(now) => Err(format!("the thread may run on {now} after the pin")),
        Err(e) => Err(format!("the thread's processors cannot be read back: {e}")),
    }
}

/// Why a thread could not be pinned. [`spawn`] returns it as the inner
/// error of its `io::Error`; [`pin_error`] finds it there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinError {
    /// The processor the thread was to be pinned to.
    pub core: usize,
    /// Why it was not.
    pub reason: String,
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a thread could not be pinned to processor {}: {}",
            self.core, self.reason
        )
    }
}

impl std::error::Error for PinError {}

/// The pin that failed, if that is why [`spawn`] returned `error`.
pub fn pin_error(error: &io::Error) -> Option<&PinError> {
    error.get_ref()?.downcast_ref()
}

/// Starts a named thread, optionally pinned to a processor.
///
/// A thread given a processor pins itself before it runs `body`, and this
/// waits until it has. If it could not, because the system cannot pin,
/// because the processor is not one of those the calling thread may run on
/// (which the new thread inherits: a process started under `taskset` may
/// pin only within its set), or because the system refused, `body` is
/// never run, and the error carries a [`PinError`]: the result of the pin.
/// The thread has ended when this returns (where panics abort the process,
/// it is left asleep instead).
///
/// A thread started with no processor while the calling thread keeps the
/// threads it starts to some processors ([`keep_unpinned_on`]) is kept to
/// them. Either way the new thread keeps the threads it starts where the
/// calling thread does.
pub fn spawn<T: Send + 'static>(
    name: &str,
    core: Option<usize>,
    body: impl FnOnce() -> T + Send + 'static,
) -> io::Result<JoinHandle<T>> {
    let builder = std::thread::Builder::new().name(name.to_string());
    let kept = KEPT_ON.get();
    let Some(core) = core else {
        return builder.spawn(move || {
            KEPT_ON.set(kept);
            if let Some(cores) = kept {
                // Where the set cannot be had, the thread runs where its
                // starter may: being kept off the partitions' processors
                // makes them faster, and a thread that did not start could
                // stop one.
                let _ = set_affinity(&cores);
            }
            body()
        });
    };
    let (told, hear) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let thread = builder.spawn(move || {
        KEPT_ON.set(kept);
        let pinned = within_inherited(core).and_then(|()| pin(core));
        let failed = pinned.is_err();
        let _ = told.send(pinned);
        if failed {
            not_started();
        }
        body()
    })?;
    let failure = match hear.recv() {
        Ok(Ok(())) => return Ok(thread),
        Ok(Err(reason)) => reason,
        Err(_) => "the thread ended before it said whether it was pinned".to_string(),
    };
    // Where panics abort, the thread sleeps for good instead of ending, and
    // is left to.
    #[cfg(panic = "unwind")]
    let _ = thread.join();
    #[cfg(not(panic = "unwind"))]
    drop(thread);
    let kind = if CAN_PIN {
        io::ErrorKind::InvalidInput
    } else {
        io::ErrorKind::Unsupported
    };
    Err(io::Error::new(
        kind,
        PinError {
            core,
            reason: failure,
        },
    ))
}

thread_local! {
    /// The processors that the threads this thread starts with no
    /// processor are kept to, if they are.
    static KEPT_ON: Cell<Option<CoreSet>> = const { Cell::new(None) };
}

/// Keeps every thread that the calling thread starts with [`spawn`] and no
/// processor to `cores`, until the guard this returns is dropped; `None`
/// lets them run wherever the calling thread may, as they do without it.
///
/// The threads [`spawn`] starts keep the threads they start in turn to the
/// same set, pinned or not, for as long as they run. A runtime with pinned
/// partitions sets it while it starts, to the processors no partition is
/// pinned to: the threads that write and sync a partition's log, which its
/// thread starts later, then keep off every partition's processor.
pub fn keep_unpinned_on(cores: Option<CoreSet>) -> KeptOn {
    KeptOn {
        before: KEPT_ON.replace(cores),
        here: PhantomData,
    }
}

/// The processors the calling thread keeps the threads it starts with no
/// processor to, if it does: see [`keep_unpinned_on`].
pub fn unpinned_kept_on() -> Option<CoreSet> {
    KEPT_ON.get()
}

/// Puts back, when dropped, the set that [`keep_unpinned_on`] replaced. It
/// stays on the thread that made it.
#[must_use = "the set is put back when this is dropped"]
pub struct KeptOn {
    before: Option<CoreSet>,
    here: PhantomData<*const ()>,
}

impl Drop for KeptOn {
    fn drop(&mut self) {
        KEPT_ON.set(self.before);
    }
}

/// Moves the calling thread to `core` alone, until the guard this returns
/// is dropped; then it may run where it may now again. Memory the thread is
/// the first to touch meanwhile is placed as for a thread pinned there: on
/// that processor's node, where there are several. It fails as a pin by
/// [`spawn`] does, with a [`PinError`], and leaves the thread where it was.
pub fn visit(core: usize) -> io::Result<Visit> {
    let back = os::affinity()?;
    if let Err(reason) = within_inherited(core).and_then(|()| pin(core)) {
        let _ = os::set_affinity(&back);
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            PinError { core, reason },
        ));
    }
    Ok(Visit {
        back,
        here: PhantomData,
    })
}

/// Lets the thread that [`visit`] moved run where it could before, when
/// dropped. It stays on that thread.
#[must_use = "the thread goes back when this is dropped"]
pub struct Visit {
    back: CoreSet,
    here: PhantomData<*const ()>,
}

impl Drop for Visit {
    fn drop(&mut self) {
        let _ = os::set_affinity(&self.back);
    }
}

/// Whether `core` is one of the processors the calling thread may run on,
/// where the system says which those are.
fn within_inherited(core: usize) -> Result<(), String> {
    match os::affinity() {
        Ok(allowed) if !allowed.contains(core) => Err(format!(
            "it is not one of the processors the starting thread may run on ({allowed})"
        )),
        _ => Ok(()),
    }
}

/// What a thread that was not pinned ends with, in place of its body.
struct NotPinned;

/// Ends a thread that could not be pinned without running its body, and
/// without the message a panic prints: the thread's starter reports it.
/// Where panics abort the process, the thread is left asleep instead, so
/// that its starter can still refuse to start.
fn not_started() -> ! {
    #[cfg(panic = "unwind")]
    std::panic::resume_unwind(Box::new(NotPinned));
    #[cfg(not(panic = "unwind"))]
    loop {
        let _ = NotPinned;
        std::thread::park();
    }
}

#[cfg(target_os = "linux")]
mod os {
    use std::io;

    use super::{CoreSet, MAX_CORES};

    /// `cores` as the system's own set.
    pub(super) fn to_system(cores: &CoreSet) -> libc::cpu_set_t {
        // SAFETY: `cpu_set_t` is a plain array of bits, valid when zeroed.
        let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        for core in cores.iter().filter(|core| *core < system_size()) {
            // SAFETY: `core` is below the number of bits `set` holds, so
            // the bit set is within it.
            unsafe { libc::CPU_SET(core, &mut set) };
        }
        set
    }

    /// The system's set as a [`CoreSet`].
    pub(super) fn from_system(set: &libc::cpu_set_t) -> CoreSet {
        let holds = |core: &usize| {
            // SAFETY: `core` is below the number of bits `set` holds, so
            // the bit read is within it.
            unsafe { libc::CPU_ISSET(*core, set) }
        };
        (0..system_size().min(MAX_CORES)).filter(holds).collect()
    }

    /// How many processors the system's set can name.
    fn system_size() -> usize {
        8 * std::mem::size_of::<libc::cpu_set_t>()
    }

    pub(super) fn set_affinity(cores: &CoreSet) -> io::Result<()> {
        let set = to_system(cores);
        // SAFETY: `set` is a valid `cpu_set_t`, and the system reads
        // `size_of::<cpu_set_t>()` bytes from it, which is its size.
        let rc =
            unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn affinity() -> io::Result<CoreSet> {
        let mut set = to_system(&CoreSet::new());
        // SAFETY: `set` is a valid `cpu_set_t`, and the system writes at
        // most `size_of::<cpu_set_t>()` bytes into it, which is its size.
        let rc =
            unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
        if rc == 0 {
            Ok(from_system(&set))
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod os {
    use std::io;

    use super::CoreSet;

    pub(super) fn set_affinity(_cores: &CoreSet) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this system cannot keep a thread to some processors",
        ))
    }

    pub(super) fn affinity() -> io::Result<CoreSet> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this system does not say which processors a thread may run on",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_names_the_thread() {
        let name = spawn("zr-test", None, || {
            std::thread::current().name().map(str::to_string)
        })
        .unwrap()
        .join()
        .unwrap();
        assert_eq!(name.as_deref(), Some("zr-test"));
        assert!(available_cores() >= 1);
    }

    #[test]
    fn pinning_reports_honestly() {
        let pinned = spawn("zr-pin", None, || pin_to_core(0))
            .unwrap()
            .join()
            .unwrap();
        if cfg!(target_os = "linux") {
            // Core 0 may be outside the allowed set in a restricted
            // container, so only the call itself is exercised here.
            let _ = pinned;
        } else {
            assert!(!pinned);
        }
        let far = spawn("zr-pin", None, || pin_to_core(1 << 20))
            .unwrap()
            .join()
            .unwrap();
        assert!(!far);
    }

    #[test]
    fn a_thread_that_cannot_be_pinned_where_it_was_asked_is_not_started() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        // Within the size of the system's set of processors on Linux, and on
        // no machine this runs on.
        for core in [1000, 1 << 20] {
            let ran = Arc::new(AtomicBool::new(false));
            let body = ran.clone();
            let spawned = spawn("zr-pin", Some(core), move || {
                body.store(true, Ordering::SeqCst)
            });
            let started = spawned.is_ok();
            if let Ok(thread) = spawned {
                thread.join().unwrap();
            }
            assert!(
                !started,
                "a thread asked to run on processor {core} was started"
            );
            assert!(!ran.load(Ordering::SeqCst), "and it ran");
        }
    }

    #[test]
    fn a_failed_pin_says_which_processor_and_why() {
        let error = spawn("zr-pin", Some(1000), || ()).unwrap_err();
        let pin = pin_error(&error).expect("the error carries the pin's");
        assert_eq!(pin.core, 1000);
        if can_pin() {
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        } else {
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(pin.reason.contains("cannot pin"), "{}", pin.reason);
        }
        assert!(error.to_string().contains("processor 1000"), "{error}");
        let other = io::Error::other("something else");
        assert!(pin_error(&other).is_none());
    }

    #[test]
    fn a_thread_is_pinned_to_a_processor_it_may_run_on_and_runs_there() {
        let Some(allowed) = allowed_cores() else {
            assert!(!can_pin());
            return;
        };
        let last = allowed.iter().last().expect("a thread runs somewhere");
        let there = spawn("zr-pin", Some(last), allowed_cores)
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(there, Some(CoreSet::one(last)));
    }

    #[test]
    fn a_thread_kept_to_some_processors_cannot_start_one_pinned_to_another() {
        let Some(allowed) = allowed_cores() else {
            return;
        };
        let mut cores = allowed.iter();
        let (Some(mine), Some(other)) = (cores.next(), cores.next()) else {
            return;
        };
        let outcome = std::thread::spawn(move || {
            set_affinity(&CoreSet::one(mine)).unwrap();
            spawn("zr-pin", Some(other), || ()).map(|thread| thread.join())
        })
        .join()
        .unwrap();
        let error = outcome.expect_err("the pin went outside the starting thread's set");
        let pin = pin_error(&error).unwrap();
        assert_eq!(pin.core, other);
        assert!(pin.reason.contains(&mine.to_string()), "{}", pin.reason);
    }

    #[test]
    fn a_thread_that_visits_a_processor_runs_there_alone_and_comes_back_after() {
        let Some(allowed) = allowed_cores() else {
            // Where nothing can be pinned, a visit says so.
            let error = visit(0).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            return;
        };
        let (Some(first), Some(last)) = (allowed.iter().next(), allowed.iter().last()) else {
            return;
        };
        let seen = std::thread::spawn(move || {
            let guard = visit(last).unwrap();
            let there = allowed_cores();
            drop(guard);
            let back = allowed_cores();
            // A processor the thread may not run on cannot be visited, and
            // the thread stays where it was.
            set_affinity(&CoreSet::one(first)).unwrap();
            let refused = (first != last).then(|| visit(last).err().unwrap());
            (there, back, refused, allowed_cores())
        })
        .join()
        .unwrap();
        assert_eq!(seen.0, Some(CoreSet::one(last)));
        assert_eq!(seen.1, Some(allowed));
        if let Some(refused) = seen.2 {
            let pin = pin_error(&refused).unwrap();
            assert_eq!(pin.core, last);
            assert!(pin.reason.contains(&first.to_string()), "{}", pin.reason);
        }
        assert_eq!(seen.3, Some(CoreSet::one(first)));
    }

    #[test]
    fn threads_started_unpinned_while_some_processors_are_kept_run_there_and_keep_theirs_there() {
        let Some(allowed) = allowed_cores() else {
            return;
        };
        let (Some(first), Some(last)) = (allowed.iter().next(), allowed.iter().last()) else {
            return;
        };
        if first == last {
            return;
        }
        let kept = CoreSet::one(last);
        let seen = std::thread::spawn(move || {
            let guard = keep_unpinned_on(Some(kept));
            let unpinned = spawn("zr-kept", None, || {
                let theirs = spawn("zr-kept", None, allowed_cores).unwrap();
                (allowed_cores(), theirs.join().unwrap())
            })
            .unwrap()
            .join()
            .unwrap();
            let pinned = spawn("zr-pin", Some(first), || {
                let theirs = spawn("zr-kept", None, allowed_cores).unwrap();
                (allowed_cores(), theirs.join().unwrap())
            })
            .unwrap()
            .join()
            .unwrap();
            drop(guard);
            let after = spawn("zr-free", None, allowed_cores)
                .unwrap()
                .join()
                .unwrap();
            (unpinned, pinned, after, unpinned_kept_on())
        })
        .join()
        .unwrap();
        let (unpinned, pinned, after, left) = seen;
        assert_eq!(unpinned, (Some(kept), Some(kept)));
        assert_eq!(pinned, (Some(CoreSet::one(first)), Some(kept)));
        assert_eq!(after, Some(allowed));
        assert_eq!(left, None);
    }

    #[test]
    fn a_set_of_processors_lists_as_the_system_lists_it() {
        assert_eq!(CoreSet::new().to_string(), "none");
        assert!(CoreSet::new().is_empty());
        let set: CoreSet = [0, 1, 2, 3, 8, 10, 11, 1023].into_iter().collect();
        assert_eq!(set.to_string(), "0-3,8,10-11,1023");
        assert_eq!(set.len(), 8);
        assert!(set.contains(1023) && !set.contains(9) && !set.contains(1 << 20));
        let mut set = set;
        assert!(!set.insert(MAX_CORES));
        set.remove(1023);
        set.remove(1 << 20);
        assert_eq!(set.iter().collect::<Vec<_>>(), vec![0, 1, 2, 3, 8, 10, 11]);
        assert_eq!(CoreSet::one(MAX_CORES), CoreSet::new());
    }

    /// The conversions to and from the system's set, which hold the only
    /// `unsafe` code of this module that is not a system call, and so the
    /// part that Miri can run.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_set_of_processors_goes_to_the_system_and_back_unchanged() {
        for set in [
            CoreSet::new(),
            CoreSet::one(0),
            [1, 5, 63, 64, 65, 500, 1023]
                .into_iter()
                .collect::<CoreSet>(),
            (0..MAX_CORES).collect::<CoreSet>(),
        ] {
            assert_eq!(os::from_system(&os::to_system(&set)), set);
        }
    }
}
