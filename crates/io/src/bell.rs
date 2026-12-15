//! A bell another thread rings to wake this one from a wait in the kernel.
//!
//! A thread that waits in an io_uring for its write to finish is not woken
//! by being unparked. A thread that installs a bell, and then makes a ring,
//! has the ring watch the bell: the wait ends when another thread rings it,
//! as well as when the ring's own work is done (D406).

use std::cell::RefCell;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// A bell that wakes one thread from a wait in the kernel: an eventfd, on
/// Linux. There are none elsewhere, and [`Doorbell::install`] gives none.
pub struct Doorbell {
    #[cfg(target_os = "linux")]
    fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    never: std::convert::Infallible,
}

thread_local! {
    static BELL: RefCell<Option<Arc<Doorbell>>> = const { RefCell::new(None) };
}

impl Doorbell {
    /// This thread's bell, made now if it has none. `None` where there are
    /// no bells, or none could be made.
    ///
    /// Rings that this thread makes from now on watch it; rings made before
    /// do not.
    pub fn install() -> Option<Arc<Doorbell>> {
        BELL.with(|slot| {
            if let Some(bell) = slot.borrow().as_ref() {
                return Some(bell.clone());
            }
            let bell = Arc::new(Doorbell::new()?);
            *slot.borrow_mut() = Some(bell.clone());
            Some(bell)
        })
    }

    /// This thread's bell, if it has installed one.
    pub fn current() -> Option<Arc<Doorbell>> {
        BELL.with(|slot| slot.borrow().clone())
    }

    /// Creates an independent bell not tied to a thread-local slot.
    #[doc(hidden)]
    pub fn standalone() -> Option<Arc<Doorbell>> {
        Doorbell::new().map(Arc::new)
    }

    /// Clears any pending rings without blocking.
    #[doc(hidden)]
    pub fn drain(&self) {
        #[cfg(target_os = "linux")]
        {
            let _ = self.take();
        }
        #[cfg(not(target_os = "linux"))]
        match self.never {}
    }

    /// Waits up to `timeout` until either this bell rings or `extra_fd` (when
    /// `Some(fd)` with `fd >= 0`) becomes readable.
    #[doc(hidden)]
    pub fn wait_or_readable(&self, extra_fd: Option<i32>, timeout: Duration) -> bool {
        #[cfg(target_os = "linux")]
        {
            if self.take() {
                return true;
            }
            let Some(extra) = extra_fd.filter(|&fd| fd >= 0) else {
                return self.wait(timeout);
            };
            let mut fds = [
                libc::pollfd {
                    fd: self.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: extra,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let ts = libc::timespec {
                tv_sec: timeout.as_secs().min(i64::MAX as u64) as libc::time_t,
                tv_nsec: timeout.subsec_nanos() as libc::c_long,
            };
            // SAFETY: `ppoll` reads two stack-local `pollfd` entries and `ts`
            // and writes only their `revents`; all live across the call.
            let n = unsafe { libc::ppoll(fds.as_mut_ptr(), 2, &ts, std::ptr::null()) };
            if n <= 0 {
                return false;
            }
            if fds[0].revents != 0 {
                self.take();
            }
            true
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (extra_fd, timeout);
            match self.never {}
        }
    }

    #[cfg(target_os = "linux")]
    fn new() -> Option<Doorbell> {
        // SAFETY: `eventfd` takes no pointers. A descriptor it returns is
        // new, and nothing else owns it.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return None;
        }
        // SAFETY: as above: `fd` is open and owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Some(Doorbell { fd })
    }

    #[cfg(not(target_os = "linux"))]
    fn new() -> Option<Doorbell> {
        None
    }

    /// Rings the bell: a wait on it, or in a ring that watches it, ends.
    /// A ring that nobody waits for is kept until the next wait, which then
    /// ends at once.
    pub fn ring(&self) {
        #[cfg(target_os = "linux")]
        {
            let one: u64 = 1;
            // SAFETY: writes the 8 bytes of `one`, which lives across the
            // call, to a descriptor `self` owns. A bell rung so often that
            // its count would overflow refuses the write, and is rung all
            // the same.
            let _ = unsafe { libc::write(self.fd.as_raw_fd(), (&raw const one).cast(), 8) };
        }
        #[cfg(not(target_os = "linux"))]
        match self.never {}
    }

    /// Waits until the bell rings, for at most `timeout`, and takes the
    /// rings so far. Returns whether it rang.
    pub fn wait(&self, timeout: Duration) -> bool {
        #[cfg(target_os = "linux")]
        {
            // A bell rung already, or a wait of no time, needs no `ppoll`.
            if self.take() {
                return true;
            }
            if timeout.is_zero() {
                return false;
            }
            let mut ready = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ts = libc::timespec {
                tv_sec: timeout.as_secs().min(i64::MAX as u64) as libc::time_t,
                tv_nsec: timeout.subsec_nanos() as libc::c_long,
            };
            // SAFETY: `ppoll` reads one `pollfd` and the timeout and writes
            // the `pollfd`'s `revents`; both live across the call. No signal
            // mask is given.
            let n = unsafe { libc::ppoll(&mut ready, 1, &ts, std::ptr::null()) };
            if n <= 0 {
                return false;
            }
            // It rang, even if another wait takes the rings first.
            self.take();
            true
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = timeout;
            match self.never {}
        }
    }

    /// Takes the rings so far, without waiting. Returns whether there were
    /// any.
    #[cfg(target_os = "linux")]
    fn take(&self) -> bool {
        let mut count: u64 = 0;
        // SAFETY: reads at most 8 bytes into `count`, which lives across the
        // call, from a descriptor `self` owns. The descriptor does not
        // block: with no rings, the read fails at once.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), (&raw mut count).cast(), 8) };
        n == 8
    }

    /// The eventfd, for a ring to watch.
    #[cfg(target_os = "linux")]
    pub(crate) fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl fmt::Debug for Doorbell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Doorbell").finish_non_exhaustive()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn a_thread_has_one_bell_and_another_thread_has_its_own() {
        let mine = Doorbell::install().expect("a bell");
        assert!(Arc::ptr_eq(&mine, &Doorbell::install().unwrap()));
        assert!(Arc::ptr_eq(&mine, &Doorbell::current().unwrap()));
        let theirs = std::thread::spawn(|| {
            assert!(Doorbell::current().is_none());
            Doorbell::install().is_some()
        });
        assert!(theirs.join().unwrap());
    }

    #[test]
    fn a_bell_rung_from_another_thread_ends_a_wait_and_is_taken_by_it() {
        let bell = Doorbell::install().unwrap();
        assert!(!bell.wait(Duration::from_millis(1)), "nobody rang");
        let ringer = bell.clone();
        let started = Instant::now();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            ringer.ring();
        });
        assert!(bell.wait(Duration::from_secs(10)));
        assert!(started.elapsed() < Duration::from_secs(5));
        thread.join().unwrap();
        assert!(!bell.wait(Duration::ZERO), "the ring was taken");
    }

    #[test]
    fn a_bell_rung_before_the_wait_ends_it_at_once() {
        let bell = Doorbell::install().unwrap();
        bell.ring();
        bell.ring();
        assert!(bell.wait(Duration::from_secs(10)));
        assert!(!bell.wait(Duration::ZERO));
    }
}
