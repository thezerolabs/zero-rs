//! Calls to the system that crates above this one need and cannot make
//! without `unsafe` code: the bytes free on a file system, and the signals
//! that ask the process to stop.

use std::ffi::CString;
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// The bytes a program without privilege may still write on the file
/// system that holds `path`, as the system counts them.
pub fn free_bytes(path: &Path) -> io::Result<u64> {
    let name = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL in it"))?;
    free_of(&name)
}

#[cfg(target_os = "macos")]
fn free_of(name: &CString) -> io::Result<u64> {
    // `statfs` here, as `statvfs` counts blocks in 32 bits on macOS.
    let mut st = MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `statfs` reads the name, which ends in a NUL and lives across
    // the call, and fills the struct it is given.
    if unsafe { libc::statfs(name.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all zeros is a valid `statfs`, and the call filled it.
    let st = unsafe { st.assume_init() };
    Ok(st.f_bavail.saturating_mul(u64::from(st.f_bsize)))
}

#[cfg(not(target_os = "macos"))]
fn free_of(name: &CString) -> io::Result<u64> {
    let mut st = MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `statvfs` reads the name, which ends in a NUL and lives across
    // the call, and fills the struct it is given.
    if unsafe { libc::statvfs(name.as_ptr(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all zeros is a valid `statvfs`, and the call filled it.
    let st = unsafe { st.assume_init() };
    #[allow(
        clippy::unnecessary_cast,
        reason = "the fields are of other types on other targets"
    )]
    let free = (st.f_bavail as u64).saturating_mul(st.f_frsize as u64);
    Ok(free)
}

/// The signals [`on_stop`] takes: an interrupt from the terminal, and the
/// request to end that a service manager or `kill` sends.
const SIGNALS: [libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM];

/// The signal last received, or 0. The handler does no more than store it.
static RECEIVED: AtomicI32 = AtomicI32::new(0);

/// Whether a [`Stop`] lives: there is one at a time.
static TAKEN: AtomicBool = AtomicBool::new(false);

/// How long the thread of a [`Stop`] sleeps between looks for a signal.
const LOOK: Duration = Duration::from_millis(20);

extern "C" fn received(signal: libc::c_int) {
    RECEIVED.store(signal, Ordering::SeqCst);
}

/// SIGINT and SIGTERM taken from their default, which ends the process at
/// once, while this lives; dropping it puts back the actions there were.
#[must_use = "the signals are given back when this is dropped"]
pub struct Stop {
    old: [libc::sigaction; 2],
    done: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Takes SIGINT and SIGTERM, and calls `then` with the signal's number on a
/// thread of its own, within about 20 ms of one being received, so that a
/// program can remove what it would leave behind before it ends: `then`
/// would end the process as a rule. If it returns, the next signal calls it
/// again. System calls a signal interrupts are restarted.
///
/// One [`Stop`] lives at a time: while one does, another is refused.
pub fn on_stop(then: fn(i32)) -> io::Result<Stop> {
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the stop signals are taken already",
        ));
    }
    RECEIVED.store(0, Ordering::SeqCst);
    // SAFETY: all zeros is a valid `sigaction`: the default action.
    let mut old: [libc::sigaction; 2] = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = received as extern "C" fn(libc::c_int) as libc::sighandler_t;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: `sigemptyset` fills the set it is given, which lives across
    // the call.
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    for (at, signal) in SIGNALS.iter().enumerate() {
        // SAFETY: `sigaction` reads the action and fills the old one, both
        // of which live across the call; the handler only stores to an
        // atomic, which a handler may do.
        if unsafe { libc::sigaction(*signal, &action, &mut old[at]) } != 0 {
            let e = io::Error::last_os_error();
            give_back(&old[..at]);
            TAKEN.store(false, Ordering::SeqCst);
            return Err(e);
        }
    }
    let done = Arc::new(AtomicBool::new(false));
    let watch = done.clone();
    let thread = std::thread::Builder::new()
        .name("zr-stop".to_string())
        .spawn(move || {
            while !watch.load(Ordering::SeqCst) {
                match RECEIVED.swap(0, Ordering::SeqCst) {
                    0 => std::thread::sleep(LOOK),
                    signal => then(signal),
                }
            }
        });
    match thread {
        Ok(thread) => Ok(Stop {
            old,
            done,
            thread: Some(thread),
        }),
        Err(e) => {
            give_back(&old);
            TAKEN.store(false, Ordering::SeqCst);
            Err(e)
        }
    }
}

/// Puts back the actions `old` of the first of [`SIGNALS`].
fn give_back(old: &[libc::sigaction]) {
    for (signal, old) in SIGNALS.iter().zip(old) {
        // SAFETY: `sigaction` reads the action, which lives across the call,
        // and is given no old one to fill.
        unsafe { libc::sigaction(*signal, old, std::ptr::null_mut()) };
    }
}

impl Drop for Stop {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        give_back(&self.old);
        TAKEN.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::time::Instant;

    #[test]
    fn a_folder_has_free_bytes_and_a_missing_one_an_error() {
        let free = free_bytes(&std::env::temp_dir()).expect("the free bytes");
        assert!(free > 0);
        let missing = free_bytes(Path::new("/no/such/folder/for/zero-rs"));
        assert_eq!(missing.expect_err("no folder").kind(), ErrorKind::NotFound);
    }

    static GOT: AtomicI32 = AtomicI32::new(0);

    fn note(signal: i32) {
        GOT.store(signal, Ordering::SeqCst);
    }

    #[test]
    fn a_stop_signal_reaches_the_thread_and_the_default_is_back_after() {
        let stop = on_stop(note).expect("the signals taken");
        assert!(on_stop(note).is_err(), "one at a time");
        // SAFETY: `raise` takes a signal's number and touches no memory.
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        let start = Instant::now();
        while GOT.load(Ordering::SeqCst) == 0 && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(GOT.load(Ordering::SeqCst), libc::SIGTERM);
        drop(stop);
        for signal in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: all zeros is a valid `sigaction`, which the call fills;
            // with no new action given it changes nothing.
            let now = unsafe {
                let mut now: libc::sigaction = std::mem::zeroed();
                assert_eq!(libc::sigaction(signal, std::ptr::null(), &mut now), 0);
                now
            };
            assert_eq!(now.sa_sigaction, libc::SIG_DFL, "signal {signal}");
        }
        let again = on_stop(note).expect("taken again once given back");
        drop(again);
    }
}
