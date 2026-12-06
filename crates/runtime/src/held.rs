//! The runtime's threads, and the storage they hold.
//!
//! A runtime takes an exclusive lock on its storage as it starts
//! ([`Storage::lock`](crate::Storage::lock)), and every thread it starts
//! holds the lock with it until it ends. A thread that a shutdown leaves
//! running, one held by a disk that does not answer, so holds the storage
//! past the shutdown, until it ends: no other runtime, in this process or
//! another, opens the storage meanwhile and has its files written over.
//!
//! The threads left running are counted as the shutdown leaves them, at its
//! end, and each takes itself off the count as it ends, once it has let go
//! of its hold. So once the shutdown has returned, a count of none says that
//! no thread of the runtime holds the storage any more; before then the
//! count is none while the threads it is about to leave still run.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::thread::JoinHandle;

use zr_io::DirLock;

/// A thread that runs, and that nothing has given up waiting for.
const RUNNING: u8 = 0;
/// A thread a shutdown left running, and counted as left.
const LEFT: u8 = 1;
/// A thread whose body has ended.
const ENDED: u8 = 2;

/// What every thread of a runtime is started with: a hold on the storage's
/// lock, if it has one, and the count of the threads left running.
pub(crate) struct Lease {
    lock: Option<Arc<DirLock>>,
    left: Arc<AtomicUsize>,
}

impl Lease {
    pub(crate) fn new(lock: Option<DirLock>) -> Lease {
        Lease {
            lock: lock.map(Arc::new),
            left: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// The count of the threads left running at shutdown that have not
    /// ended yet.
    pub(crate) fn left(&self) -> Arc<AtomicUsize> {
        self.left.clone()
    }

    /// Starts a thread as [`zr_io::thread::spawn`] does, which holds the
    /// storage until `body` has returned and what it owned is dropped.
    pub(crate) fn spawn(
        &self,
        name: &str,
        core: Option<usize>,
        body: impl FnOnce() + Send + 'static,
    ) -> io::Result<Thread> {
        let mark = Arc::new(AtomicU8::new(RUNNING));
        let hold = Hold {
            lock: self.lock.clone(),
            mark: mark.clone(),
            left: self.left.clone(),
        };
        let handle = zr_io::thread::spawn(name, core, move || {
            // Dropped last, after what `body` owned, and on a panic too.
            let _hold = hold;
            body();
        })?;
        Ok(Thread {
            handle,
            mark,
            left: self.left.clone(),
        })
    }

    /// Lets go of the runtime's own hold on the storage. Threads still
    /// running keep theirs.
    pub(crate) fn let_go(&mut self) {
        self.lock = None;
    }
}

/// A thread's hold on the storage, and its mark.
struct Hold {
    lock: Option<Arc<DirLock>>,
    mark: Arc<AtomicU8>,
    left: Arc<AtomicUsize>,
}

impl Drop for Hold {
    fn drop(&mut self) {
        // The lock first: once a thread left is off the count, it holds
        // nothing.
        drop(self.lock.take());
        if self.mark.swap(ENDED, Ordering::SeqCst) == LEFT {
            self.left.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// A thread of the runtime.
pub(crate) struct Thread {
    handle: JoinHandle<()>,
    mark: Arc<AtomicU8>,
    left: Arc<AtomicUsize>,
}

impl Thread {
    pub(crate) fn thread(&self) -> &std::thread::Thread {
        self.handle.thread()
    }

    /// The thread's name, or none.
    pub(crate) fn name(&self) -> String {
        self.handle.thread().name().unwrap_or_default().to_string()
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    pub(crate) fn join(self) {
        let _ = self.handle.join();
    }

    /// Leaves the thread running, counted as left until it ends. Returns
    /// whether it was: one whose body ended meanwhile is joined instead,
    /// and not counted.
    pub(crate) fn leave(self) -> bool {
        // Counted before it is marked, so that a thread that ends at once
        // never takes the count below what it was.
        self.left.fetch_add(1, Ordering::SeqCst);
        let marked = self
            .mark
            .compare_exchange(RUNNING, LEFT, Ordering::SeqCst, Ordering::SeqCst);
        if marked.is_ok() {
            return true;
        }
        self.left.fetch_sub(1, Ordering::SeqCst);
        self.join();
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A thread left is counted until it ends, after it has let go of the
    /// lock; one that ended before it could be left is not counted.
    #[test]
    fn a_thread_left_is_counted_until_it_ends_and_holds_the_lock_till_then() {
        let held = Arc::new(());
        let lease = Lease::new(Some(DirLock::new(Box::new(held.clone()))));
        let (go, wait) = mpsc::channel::<()>();
        let left = lease.spawn("held-left", None, move || {
            let _ = wait.recv();
        });
        let quick = lease.spawn("held-quick", None, || {}).unwrap();
        let mut lease = lease;
        let count = lease.left();
        while !quick.is_finished() {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!quick.leave(), "a thread that ended was left");
        assert_eq!(count.load(Ordering::SeqCst), 0);
        assert!(left.unwrap().leave());
        assert_eq!(count.load(Ordering::SeqCst), 1);
        lease.let_go();
        // Let go by the runtime, and by the thread that ended: the lock
        // lives on in the thread left.
        assert!(lease.lock.is_none());
        assert_eq!(Arc::strong_count(&held), 2);
        go.send(()).unwrap();
        let start = std::time::Instant::now();
        while count.load(Ordering::SeqCst) > 0 {
            assert!(start.elapsed() < Duration::from_secs(20));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(Arc::strong_count(&held), 1, "the lock outlived the count");
    }
}
