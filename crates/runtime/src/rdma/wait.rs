//! Waiting policies, message-free wake-up signals, completion-channel arm/poll
//! helper, and top-level unwind guard for the RDMA poller thread.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use zr_io::Doorbell;
use zr_io::rdma::verbs::{AsyncEvent, Failed, Refused, Verbs};

use super::select::RdmaPoll;
use crate::Profile;

/// Default poll slice while waiting for completions or stop signals.
pub const DEFAULT_POLL: Duration = Duration::from_millis(50);

/// How the RDMA poller waits when a poll finds the completion queue empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitPolicy {
    /// Sleep immediately until a completion event, wake-up ring, or timeout.
    Event,
    /// Spin for `spin_for`, then sleep as in [`WaitPolicy::Event`].
    SpinThenEvent {
        /// Maximum duration to spin before sleeping.
        spin_for: Duration,
    },
    /// Poll continuously without sleeping.
    Busy,
}

impl WaitPolicy {
    /// Derives the waiting policy from the RDMA poll setting, the runtime
    /// [`Profile`], and the spin budget for latency-profile link threads.
    #[inline]
    pub const fn from_config(poll: RdmaPoll, profile: Profile, latency_spin: Duration) -> Self {
        match (poll, profile) {
            (RdmaPoll::Busy, _) => Self::Busy,
            (RdmaPoll::Profile, Profile::Frugal) => Self::Event,
            (RdmaPoll::Profile, Profile::Latency) => {
                if latency_spin.is_zero() {
                    Self::Event
                } else {
                    Self::SpinThenEvent {
                        spin_for: latency_spin,
                    }
                }
            }
        }
    }
}

/// Lock-free-when-awake wake-up signal that can be rung without enqueuing a
/// peer message.
///
/// Uses a sequentially-consistent fence pair between `pending` and `parked` so
/// no ring is lost while avoiding any mutex acquisition when the receiver is
/// actively spinning or processing work.
#[derive(Debug)]
pub struct Wake {
    pending: AtomicBool,
    parked: AtomicBool,
    gate: Mutex<()>,
    cv: Condvar,
    bell: Option<Arc<Doorbell>>,
}

impl Wake {
    /// Creates a new wake-up signal without an attached kernel doorbell.
    pub fn new() -> Self {
        Self {
            pending: AtomicBool::new(false),
            parked: AtomicBool::new(false),
            gate: Mutex::new(()),
            cv: Condvar::new(),
            bell: None,
        }
    }

    /// Creates a wake-up signal that also rings `bell` whenever woken.
    pub fn with_doorbell(bell: Arc<Doorbell>) -> Self {
        Self {
            bell: Some(bell),
            ..Self::new()
        }
    }

    /// Rings the wake-up. Takes no lock when the waiter is not parked.
    pub fn ring(&self) {
        self.pending.store(true, Ordering::Release);
        fence(Ordering::SeqCst);
        if self.parked.load(Ordering::Relaxed) {
            let guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            self.cv.notify_one();
            drop(guard);
        }
        if let Some(bell) = &self.bell {
            bell.ring();
        }
    }

    /// Returns whether a ring is pending without clearing it.
    #[inline]
    pub fn peek(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    /// Returns whether a ring is pending, clearing it if so.
    #[inline]
    pub fn take(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }

    /// Returns whether the waiter is currently parked.
    #[inline]
    pub fn is_parked(&self) -> bool {
        self.parked.load(Ordering::Relaxed)
    }

    /// Parks until [`Self::ring`] is called or `timeout` elapses, returning
    /// `true` if a ring was consumed.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        if self.pending.swap(false, Ordering::AcqRel) {
            return true;
        }
        if timeout.is_zero() {
            return false;
        }
        let guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.parked.store(true, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        if self.pending.swap(false, Ordering::AcqRel) {
            self.parked.store(false, Ordering::Relaxed);
            return true;
        }
        let (guard, _) = self
            .cv
            .wait_timeout(guard, timeout)
            .unwrap_or_else(PoisonError::into_inner);
        self.parked.store(false, Ordering::Relaxed);
        drop(guard);
        self.pending.swap(false, Ordering::AcqRel)
    }

    /// Parks up to `timeout` until [`Self::ring`] fires or `channel_fd` (when
    /// `Some(fd)` with `fd >= 0` and an attached [`Doorbell`]) becomes readable
    /// with a completion notification.
    pub fn wait_channel_timeout(&self, channel_fd: Option<i32>, timeout: Duration) -> bool {
        if self.pending.swap(false, Ordering::AcqRel) {
            if let Some(bell) = &self.bell {
                bell.drain();
            }
            return true;
        }
        if let Some(bell) = &self.bell {
            let woke = bell.wait_or_readable(channel_fd, timeout);
            return self.pending.swap(false, Ordering::AcqRel) || woke;
        }
        self.wait_timeout(timeout)
    }

    /// Waits up to `timeout` until either `ready()` returns `true` or
    /// [`Self::ring`] fires. When `allow_spin` is `true` and `spin` is
    /// non-zero, polls `pending` and `ready()` for at most `spin.min(timeout)`
    /// before parking.
    pub fn wait_timeout_if(
        &self,
        timeout: Duration,
        spin: Duration,
        allow_spin: bool,
        ready: impl Fn() -> bool,
    ) -> bool {
        let mut remaining = timeout;
        if allow_spin && !spin.is_zero() && !self.pending.load(Ordering::Acquire) && !ready() {
            let budget = spin.min(timeout);
            if !budget.is_zero() {
                let start = Instant::now();
                while !self.pending.load(Ordering::Acquire) && !ready() {
                    if start.elapsed() >= budget {
                        break;
                    }
                    core::hint::spin_loop();
                }
                remaining = timeout.saturating_sub(start.elapsed());
            }
        }
        if self.pending.swap(false, Ordering::AcqRel) || ready() {
            return true;
        }
        if remaining.is_zero() {
            return false;
        }
        let guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.parked.store(true, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        if self.pending.swap(false, Ordering::AcqRel) || ready() {
            self.parked.store(false, Ordering::Relaxed);
            return true;
        }
        let (guard, _) = self
            .cv
            .wait_timeout(guard, remaining)
            .unwrap_or_else(PoisonError::into_inner);
        self.parked.store(false, Ordering::Relaxed);
        drop(guard);
        self.pending.swap(false, Ordering::AcqRel) || ready()
    }
}

impl Default for Wake {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs one arm-poll-wait-ack-poll cycle following the standard completion
/// queue notification protocol so no completion is lost between polling and
/// sleeping.
///
/// `poll_all` must drain all currently available completions and return how
/// many it handled. Returns the total completions handled across the cycle.
pub fn arm_and_wait<V: Verbs>(
    verbs: &V,
    cq: &V::Cq,
    wake: &Wake,
    policy: WaitPolicy,
    max_wait: Duration,
    mut poll_all: impl FnMut() -> Result<usize, Failed>,
) -> Result<usize, Refused> {
    let mut total = poll_all()?;
    if total > 0 {
        return Ok(total);
    }

    match policy {
        WaitPolicy::Busy => {
            core::hint::spin_loop();
            total += poll_all()?;
            return Ok(total);
        }
        WaitPolicy::SpinThenEvent { spin_for } => {
            let until = Instant::now()
                .checked_add(spin_for.min(max_wait))
                .unwrap_or_else(Instant::now);
            while Instant::now() < until {
                if wake.take() {
                    total += poll_all()?;
                    return Ok(total);
                }
                let n = poll_all()?;
                if n > 0 {
                    return Ok(n);
                }
                core::hint::spin_loop();
            }
        }
        WaitPolicy::Event => {}
    }

    // 1. Arm the completion queue before checking once more.
    verbs.arm(cq)?;
    // 2. Poll again in case a completion arrived before arm took effect.
    let before_wait = poll_all()?;
    if before_wait > 0 {
        return Ok(before_wait);
    }
    // 3. Wait for a wake-up ring or timeout.
    let _ = wake.wait_timeout(max_wait);
    // 4. Consume any pending completion-channel events (acknowledged in batches
    //    by the verbs binding).
    while verbs.take_cq_event(cq)? {}
    // 5. Poll until empty, re-arm, and poll once more.
    total += poll_all()?;
    verbs.arm(cq)?;
    total += poll_all()?;
    Ok(total)
}

/// Drains all pending non-blocking asynchronous events from `context`, calling
/// `on_event` for each acknowledged event. Returns how many events were taken.
pub fn drain_async_events<V: Verbs>(
    verbs: &V,
    context: &V::Context,
    mut on_event: impl FnMut(AsyncEvent),
) -> Result<usize, Failed> {
    let mut count = 0usize;
    while let Some(event) = verbs.take_async_event(context)? {
        count += 1;
        on_event(event);
    }
    Ok(count)
}

/// Executes `body` behind a top-level unwind guard.
///
/// If `body` panics, `on_panic` is called to close every session on the node
/// and record the panic counter, and `false` is returned. Returns `true` on a
/// normal return.
pub fn run_guarded<F, C>(body: F, on_panic: C) -> bool
where
    F: FnOnce(),
    C: FnOnce(),
{
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(()) => true,
        Err(_) => {
            on_panic();
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_policy_matches_poll_and_profile() {
        let spin = Duration::from_micros(50);
        assert_eq!(
            WaitPolicy::from_config(RdmaPoll::Profile, Profile::Frugal, spin),
            WaitPolicy::Event
        );
        assert_eq!(
            WaitPolicy::from_config(RdmaPoll::Profile, Profile::Latency, spin),
            WaitPolicy::SpinThenEvent { spin_for: spin }
        );
        assert_eq!(
            WaitPolicy::from_config(RdmaPoll::Profile, Profile::Latency, Duration::ZERO),
            WaitPolicy::Event
        );
        assert_eq!(
            WaitPolicy::from_config(RdmaPoll::Busy, Profile::Frugal, spin),
            WaitPolicy::Busy
        );
    }

    #[test]
    fn wake_ring_before_and_during_wait() {
        let wake = Arc::new(Wake::new());
        assert!(!wake.wait_timeout(Duration::ZERO));
        wake.ring();
        assert!(wake.wait_timeout(Duration::from_secs(1)));
        assert!(!wake.take());

        let w2 = Arc::clone(&wake);
        let h = std::thread::spawn(move || {
            while !w2.is_parked() {
                std::thread::yield_now();
            }
            w2.ring();
        });
        assert!(wake.wait_timeout(Duration::from_secs(5)));
        h.join().unwrap();
    }

    #[test]
    fn run_guarded_catches_panic_and_invokes_cleanup() {
        let mut cleaned = false;
        let ok = run_guarded(
            || {
                panic!("simulated poller fault");
            },
            || {
                cleaned = true;
            },
        );
        assert!(!ok);
        assert!(cleaned);

        let mut cleaned2 = false;
        assert!(run_guarded(|| {}, || cleaned2 = true));
        assert!(!cleaned2);
    }
}
