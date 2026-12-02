//! Threads: naming them and pinning them to processor cores.

use std::io;
use std::thread::JoinHandle;

/// The number of processor cores this process may run on.
pub fn available_cores() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// Pins the calling thread to one core. Returns whether it worked.
///
/// Works on Linux. Other systems (macOS in particular) offer no hard
/// affinity, so this returns `false` there and the thread runs wherever the
/// scheduler puts it.
pub fn pin_to_core(core: usize) -> bool {
    pin(core)
}

#[cfg(target_os = "linux")]
fn pin(core: usize) -> bool {
    if core >= libc::CPU_SETSIZE as usize {
        return false;
    }
    // SAFETY: `set` is a plain bit set that is valid when zeroed; the libc
    // helpers only touch it within its size, which the check above ensures;
    // and `sched_setaffinity` reads `size_of::<cpu_set_t>()` bytes from it.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(core, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
    }
}

#[cfg(not(target_os = "linux"))]
fn pin(_core: usize) -> bool {
    false
}

/// Starts a named thread, optionally pinned to a core.
pub fn spawn<T: Send + 'static>(
    name: &str,
    core: Option<usize>,
    body: impl FnOnce() -> T + Send + 'static,
) -> io::Result<JoinHandle<T>> {
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || {
            if let Some(core) = core {
                pin_to_core(core);
            }
            body()
        })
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
}
