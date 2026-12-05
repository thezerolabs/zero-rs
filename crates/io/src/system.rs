//! Calls to the system that crates above this one need and cannot make
//! without `unsafe` code: the bytes free on a file system, and the signals
//! that ask the process to stop.

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::path::Path;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::{Duration, Instant};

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
