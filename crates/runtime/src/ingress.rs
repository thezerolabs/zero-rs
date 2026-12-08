//! Lock-free, zero-allocation hard ingress queue-depth cap ([`IngressGate`])
//! for explicit `Overloaded` shedding under saturation.
//!
//! Unbounded or loosely capped ingress queues turn transient overload into
//! spiraling tail latency. [`IngressGate`] enforces a hard atomic ceiling
//! ([`IngressCapConfig::max_depth`]) in nanoseconds without locks or heap
//! allocations:
//!
//! * Below `max_depth`, [`IngressGate::try_admit`] (or
//!   [`IngressGate::try_admit_owned`]) increments the depth counter via a
//!   lock-free compare-and-swap and returns an RAII permit ([`IngressPermit`]
//!   or [`OwnedIngressPermit`]) that decrements depth automatically when the
//!   request completes or is dropped.
//! * At `max_depth`, admission immediately fails with [`IngressOverloaded`],
//!   carrying the observed depth, configured cap, and `retry_after_ms` hint so
//!   edge gateways shed excess load cleanly with `503 Service Unavailable` /
//!   `Retry-After` or `RefusalCode::Overloaded`.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use zr_base::CachePadded;
use zr_core::Refusal;

/// Default hard ingress queue-depth cap (`4,096` concurrent queued/in-flight
/// requests).
pub const DEFAULT_INGRESS_MAX_DEPTH: usize = 4096;

/// Default retry hint advertised when ingress sheds load (`100 ms`).
pub const DEFAULT_INGRESS_RETRY_AFTER_MS: u32 = 100;

/// Configuration for a hard ingress queue-depth cap.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IngressCapConfig {
    /// Maximum number of requests allowed in ingress simultaneously. Setting
    /// `0` sheds every admission immediately.
    pub max_depth: usize,
    /// Retry delay hint in milliseconds reported in [`IngressOverloaded`] and
    /// translated into `Retry-After` / `zr-retry-after-ms`.
    pub retry_after_ms: u32,
}

impl IngressCapConfig {
    /// Creates an ingress cap configuration with `max_depth` and
    /// `retry_after_ms`.
    pub const fn new(max_depth: usize, retry_after_ms: u32) -> IngressCapConfig {
        IngressCapConfig {
            max_depth,
            retry_after_ms,
        }
    }
}

impl Default for IngressCapConfig {
    fn default() -> IngressCapConfig {
        IngressCapConfig {
            max_depth: DEFAULT_INGRESS_MAX_DEPTH,
            retry_after_ms: DEFAULT_INGRESS_RETRY_AFTER_MS,
        }
    }
}

/// Immediate load-shedding error returned by [`IngressGate`] when the ingress
/// queue has reached [`IngressCapConfig::max_depth`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct IngressOverloaded {
    /// Observed ingress queue depth when the request was shed.
    pub depth: usize,
    /// Configured hard queue-depth cap.
    pub cap: usize,
    /// Retry hint in milliseconds for the caller.
    pub retry_after_ms: u32,
}

impl IngressOverloaded {
    /// Converts `retry_after_ms` to whole seconds for HTTP `Retry-After`,
    /// rounded up and at least `1` second.
    pub const fn retry_after_secs(&self) -> u32 {
        let secs = self.retry_after_ms.div_ceil(1000);
        if secs == 0 { 1 } else { secs }
    }

    /// Converts this overload event into a zero-allocation
    /// [`Refusal::overloaded`] carrying `retry_after_ms`.
    pub fn to_refusal(&self) -> Refusal {
        Refusal::overloaded(self.retry_after_ms)
    }

    /// Converts this overload event into a [`Refusal::overloaded`] with human-
    /// readable queue-depth detail.
    pub fn to_detailed_refusal(&self) -> Refusal {
        let mut refusal = Refusal::overloaded(self.retry_after_ms);
        refusal.detail = format!(
            "ingress queue depth {}/{} reached hard cap",
            self.depth, self.cap
        );
        refusal
    }
}

impl fmt::Display for IngressOverloaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ingress overloaded (depth {}/{}, retry after {} ms)",
            self.depth, self.cap, self.retry_after_ms
        )
    }
}

impl std::error::Error for IngressOverloaded {}

impl From<IngressOverloaded> for Refusal {
    fn from(value: IngressOverloaded) -> Refusal {
        value.to_refusal()
    }
}

/// Point-in-time counters for an [`IngressGate`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct IngressStats {
    /// Current number of active admitted permits.
    pub depth: usize,
    /// Configured hard depth ceiling.
    pub cap: usize,
    /// Peak observed depth since gate creation.
    pub high_water: usize,
    /// Cumulative number of admitted requests.
    pub admitted_total: u64,
    /// Cumulative number of shed (`Overloaded`) requests.
    pub shed_total: u64,
    /// Cumulative number of released permits.
    pub completed_total: u64,
}

/// Lock-free atomic hard ingress queue-depth cap.
///
/// The hot-path `depth` counter is cache-line padded to avoid false sharing
/// with the monotonic metrics counters.
#[derive(Debug)]
pub struct IngressGate {
    config: IngressCapConfig,
    depth: CachePadded<AtomicUsize>,
    high_water: AtomicUsize,
    admitted_total: AtomicU64,
    shed_total: AtomicU64,
    completed_total: AtomicU64,
}

impl IngressGate {
    /// Creates a new ingress gate enforcing `config`.
    pub const fn new(config: IngressCapConfig) -> IngressGate {
        IngressGate {
            config,
            depth: CachePadded::new(AtomicUsize::new(0)),
            high_water: AtomicUsize::new(0),
            admitted_total: AtomicU64::new(0),
            shed_total: AtomicU64::new(0),
            completed_total: AtomicU64::new(0),
        }
    }

    /// Creates a new `Arc`-wrapped ingress gate suitable for sharing across
    /// edge threads and issuing [`OwnedIngressPermit`]s.
    pub fn shared(config: IngressCapConfig) -> Arc<IngressGate> {
        Arc::new(IngressGate::new(config))
    }

    /// Returns the gate's configuration.
    pub const fn config(&self) -> IngressCapConfig {
        self.config
    }

    /// Returns the configured hard depth ceiling.
    pub const fn cap(&self) -> usize {
        self.config.max_depth
    }

    /// Returns the configured retry hint in milliseconds.
    pub const fn retry_after_ms(&self) -> u32 {
        self.config.retry_after_ms
    }

    /// Returns the current ingress queue depth.
    pub fn depth(&self) -> usize {
        self.depth.load(Ordering::Acquire)
    }

    /// Returns `true` if the gate is currently at its hard depth ceiling.
    pub fn is_saturated(&self) -> bool {
        self.depth() >= self.config.max_depth
    }

    /// Attempts to reserve one ingress slot without blocking or allocating.
    ///
    /// Uses a compare-and-swap loop so the observed depth never transiently
    /// exceeds [`IngressCapConfig::max_depth`] even under heavy multi-thread
    /// contention.
    pub fn try_admit(&self) -> Result<IngressPermit<'_>, IngressOverloaded> {
        let depth_after = self.acquire_slot()?;
        Ok(IngressPermit {
            gate: self,
            depth_after,
        })
    }

    /// Attempts to reserve one ingress slot and returns an `'static + Send`
    /// [`OwnedIngressPermit`] that can accompany a request through bounded
    /// queues across threads.
    pub fn try_admit_owned(self: &Arc<Self>) -> Result<OwnedIngressPermit, IngressOverloaded> {
        let depth_after = self.acquire_slot()?;
        Ok(OwnedIngressPermit {
            gate: Arc::clone(self),
            depth_after,
        })
    }

    /// Checks an externally tracked bounded ring depth against this gate's
    /// hard cap without modifying the internal permit counter.
    ///
    /// Useful when an existing ring buffer already owns its occupancy counter
    /// and wants uniform `IngressOverloaded` shedding and metrics accounting.
    pub fn check_external_depth(&self, external_depth: usize) -> Result<(), IngressOverloaded> {
        let cap = self.config.max_depth;
        if external_depth >= cap {
            self.shed_total.fetch_add(1, Ordering::Relaxed);
            return Err(IngressOverloaded {
                depth: external_depth,
                cap,
                retry_after_ms: self.config.retry_after_ms,
            });
        }
        self.admitted_total.fetch_add(1, Ordering::Relaxed);
        self.high_water
            .fetch_max(external_depth.saturating_add(1), Ordering::Relaxed);
        Ok(())
    }

    /// Returns a snapshot of current depth, high-water mark, and admission /
    /// shedding counters.
    pub fn stats(&self) -> IngressStats {
        IngressStats {
            depth: self.depth.load(Ordering::Acquire),
            cap: self.config.max_depth,
            high_water: self.high_water.load(Ordering::Relaxed),
            admitted_total: self.admitted_total.load(Ordering::Relaxed),
            shed_total: self.shed_total.load(Ordering::Relaxed),
            completed_total: self.completed_total.load(Ordering::Relaxed),
        }
    }

    fn acquire_slot(&self) -> Result<usize, IngressOverloaded> {
        let cap = self.config.max_depth;
        let mut cur = self.depth.load(Ordering::Relaxed);
        loop {
            if cur >= cap {
                self.shed_total.fetch_add(1, Ordering::Relaxed);
                return Err(IngressOverloaded {
                    depth: cur,
                    cap,
                    retry_after_ms: self.config.retry_after_ms,
                });
            }
            let next = cur + 1;
            match self
                .depth
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    self.admitted_total.fetch_add(1, Ordering::Relaxed);
                    self.high_water.fetch_max(next, Ordering::Relaxed);
                    return Ok(next);
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn release_slot(&self) {
        self.depth.fetch_sub(1, Ordering::Release);
        self.completed_total.fetch_add(1, Ordering::Relaxed);
    }
}

/// Borrowed RAII ingress admission permit issued by [`IngressGate::try_admit`].
///
/// Dropping the permit immediately releases the ingress slot.
#[derive(Debug)]
#[must_use = "dropping an IngressPermit releases the ingress slot immediately"]
pub struct IngressPermit<'a> {
    gate: &'a IngressGate,
    depth_after: usize,
}

impl IngressPermit<'_> {
    /// Ingress queue depth immediately after this permit was admitted.
    pub const fn depth_after_admit(&self) -> usize {
        self.depth_after
    }
}

impl Drop for IngressPermit<'_> {
    fn drop(&mut self) {
        self.gate.release_slot();
    }
}

/// Owned `'static + Send` RAII ingress admission permit issued by
/// [`IngressGate::try_admit_owned`].
///
/// Dropping the permit immediately releases the ingress slot, even when the
/// request completes on a different thread than the edge that admitted it.
#[derive(Debug)]
#[must_use = "dropping an OwnedIngressPermit releases the ingress slot immediately"]
pub struct OwnedIngressPermit {
    gate: Arc<IngressGate>,
    depth_after: usize,
}

impl OwnedIngressPermit {
    /// Ingress queue depth immediately after this permit was admitted.
    pub const fn depth_after_admit(&self) -> usize {
        self.depth_after
    }
}

impl Drop for OwnedIngressPermit {
    fn drop(&mut self) {
        self.gate.release_slot();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::RefusalCode;

    #[test]
    fn hard_cap_enforces_exact_depth_and_sheds_immediately() {
        let gate = IngressGate::new(IngressCapConfig::new(3, 250));
        assert_eq!(gate.cap(), 3);
        assert_eq!(gate.retry_after_ms(), 250);
        assert!(!gate.is_saturated());

        let p1 = gate.try_admit().expect("admit 1");
        assert_eq!(p1.depth_after_admit(), 1);
        let p2 = gate.try_admit().expect("admit 2");
        assert_eq!(p2.depth_after_admit(), 2);
        let p3 = gate.try_admit().expect("admit 3");
        assert_eq!(p3.depth_after_admit(), 3);
        assert!(gate.is_saturated());

        let err = gate.try_admit().expect_err("shed at cap");
        assert_eq!(
            err,
            IngressOverloaded {
                depth: 3,
                cap: 3,
                retry_after_ms: 250,
            }
        );
        assert_eq!(err.retry_after_secs(), 1);
        let refusal: Refusal = err.into();
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(refusal.retry_after_ms, 250);

        let detailed = err.to_detailed_refusal();
        assert_eq!(detailed.code, RefusalCode::Overloaded);
        assert!(detailed.detail.contains("3/3"));

        drop(p2);
        assert_eq!(gate.depth(), 2);
        assert!(!gate.is_saturated());

        let p4 = gate.try_admit().expect("admit after release");
        assert_eq!(p4.depth_after_admit(), 3);
        drop((p1, p3, p4));

        let st = gate.stats();
        assert_eq!(st.depth, 0);
        assert_eq!(st.cap, 3);
        assert_eq!(st.high_water, 3);
        assert_eq!(st.admitted_total, 4);
        assert_eq!(st.shed_total, 1);
        assert_eq!(st.completed_total, 4);
    }

    #[test]
    fn zero_cap_sheds_every_request() {
        let gate = IngressGate::new(IngressCapConfig::new(0, 1500));
        assert!(gate.is_saturated());
        let err = gate.try_admit().expect_err("zero cap sheds");
        assert_eq!(err.depth, 0);
        assert_eq!(err.cap, 0);
        assert_eq!(err.retry_after_secs(), 2);
        assert_eq!(gate.stats().shed_total, 1);
        assert_eq!(gate.stats().admitted_total, 0);
    }

    #[test]
    fn check_external_depth_tracks_bounded_ring_capacity() {
        let gate = IngressGate::new(IngressCapConfig::new(16, 50));
        assert!(gate.check_external_depth(0).is_ok());
        assert!(gate.check_external_depth(15).is_ok());
        let err = gate.check_external_depth(16).expect_err("ring full");
        assert_eq!(err.depth, 16);
        assert_eq!(err.cap, 16);
        let st = gate.stats();
        assert_eq!(st.high_water, 16);
        assert_eq!(st.admitted_total, 2);
        assert_eq!(st.shed_total, 1);
    }

    #[test]
    fn owned_permits_enforce_cap_across_threads() {
        let gate = IngressGate::shared(IngressCapConfig::new(8, 100));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let g = Arc::clone(&gate);
            threads.push(std::thread::spawn(move || {
                for _ in 0..500 {
                    if let Ok(permit) = g.try_admit_owned() {
                        assert!(permit.depth_after_admit() <= 8);
                        assert!(g.depth() <= 8);
                        std::thread::yield_now();
                        drop(permit);
                    }
                }
            }));
        }
        for t in threads {
            t.join().expect("worker joined");
        }
        let st = gate.stats();
        assert_eq!(st.depth, 0);
        assert!(st.high_water <= 8);
        assert_eq!(st.admitted_total + st.shed_total, 2000);
        assert_eq!(st.completed_total, st.admitted_total);
    }
}
