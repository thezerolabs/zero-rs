//! The bytes the connections of a server hold for their clients, counted
//! together across every edge.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The most bytes the carriers of a server's connections may hold together
/// in the buffers that grow with what their clients do: request bodies
/// still arriving, uploads among them, and output waiting for clients that
/// read slowly.
///
/// A carrier keeps a [`Charge`] for what it holds between calls, and makes
/// it larger as that grows. When the budget has no room, the carrier sheds
/// what asked for it, in its protocol's own words: a request whose body is
/// arriving is refused, a stream or a connection whose output does not fit
/// is ended. What is held only during one call, such as a request that
/// arrives whole and is handed on at once, is not counted, so each thread
/// may go past the budget by what one connection takes in or is given at a
/// time.
///
/// A budget is a handle: its clones share one count. The default has no
/// limit and counts nothing.
#[derive(Clone, Default)]
pub struct Budget {
    shared: Option<Arc<Shared>>,
}

struct Shared {
    limit: usize,
    used: AtomicUsize,
}

impl Budget {
    /// A budget of `limit` bytes.
    pub fn new(limit: usize) -> Budget {
        Budget {
            shared: Some(Arc::new(Shared {
                limit,
                used: AtomicUsize::new(0),
            })),
        }
    }

    /// A budget with no limit, which counts nothing.
    pub const fn unlimited() -> Budget {
        Budget { shared: None }
    }

    /// The limit, if there is one.
    pub fn limit(&self) -> Option<usize> {
        self.shared.as_ref().map(|shared| shared.limit)
    }

    /// The bytes charged now.
    pub fn used(&self) -> usize {
        self.shared
            .as_ref()
            .map_or(0, |shared| shared.used.load(Ordering::Relaxed))
    }
}

impl fmt::Debug for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Budget")
            .field("limit", &self.limit())
            .field("used", &self.used())
            .finish()
    }
}

/// Bytes taken from a [`Budget`]. They go back when the charge is made
/// smaller and when it is dropped.
///
/// A new charge holds nothing and belongs to no budget yet: it takes its
/// first bytes from the budget [`Charge::hold`] is given, and keeps to that
/// budget while it holds any.
#[derive(Default)]
pub struct Charge {
    budget: Option<Arc<Shared>>,
    bytes: usize,
}

impl Charge {
    /// A charge of nothing.
    pub const fn new() -> Charge {
        Charge {
            budget: None,
            bytes: 0,
        }
    }

    /// The bytes charged.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Makes the charge `bytes`. Fewer bytes than it holds always do; more
    /// only when `budget` has room for the difference. Returns whether the
    /// charge is now `bytes`. When it is not, the charge is as it was.
    pub fn hold(&mut self, budget: &Budget, bytes: usize) -> bool {
        if bytes <= self.bytes {
            self.shrink(bytes);
            return true;
        }
        if self.bytes == 0 && !same(&self.budget, &budget.shared) {
            self.budget = budget.shared.clone();
        }
        if let Some(shared) = &self.budget {
            let more = bytes - self.bytes;
            let taken = shared
                .used
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    used.checked_add(more)
                        .filter(|&total| total <= shared.limit)
                });
            if taken.is_err() {
                return false;
            }
        }
        self.bytes = bytes;
        true
    }

    /// Gives back what the charge holds beyond `bytes`, if anything.
    pub fn shrink(&mut self, bytes: usize) {
        if bytes >= self.bytes {
            return;
        }
        if let Some(shared) = &self.budget {
            shared.used.fetch_sub(self.bytes - bytes, Ordering::Relaxed);
        }
        self.bytes = bytes;
    }
}

/// Whether two budgets are the same one. Comparing the pointers costs
/// nothing; cloning the handle would touch a count every thread shares.
fn same(a: &Option<Arc<Shared>>, b: &Option<Arc<Shared>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.shrink(0);
    }
}

impl fmt::Debug for Charge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Charge")
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_charge_takes_bytes_while_the_budget_has_room() {
        let budget = Budget::new(100);
        let mut a = Charge::new();
        let mut b = Charge::new();
        assert!(a.hold(&budget, 60));
        assert!(b.hold(&budget, 40));
        assert_eq!(budget.used(), 100);
        // No room for one more byte: the charge stays as it was.
        assert!(!b.hold(&budget, 41));
        assert_eq!((b.bytes(), budget.used()), (40, 100));
        // Less always fits, and gives the rest back.
        assert!(a.hold(&budget, 10));
        assert_eq!(budget.used(), 50);
        assert!(b.hold(&budget, 90));
        assert_eq!(budget.used(), 100);
        b.shrink(0);
        assert_eq!(budget.used(), 10);
    }

    #[test]
    fn a_charge_gives_its_bytes_back_when_dropped() {
        let budget = Budget::new(1000);
        let charges: Vec<Charge> = (0..10)
            .map(|_| {
                let mut charge = Charge::new();
                assert!(charge.hold(&budget, 100));
                charge
            })
            .collect();
        assert_eq!(budget.used(), 1000);
        assert!(!Charge::new().hold(&budget, 1));
        drop(charges);
        assert_eq!(budget.used(), 0);
        assert!(Charge::new().hold(&budget, 1000));
    }

    #[test]
    fn a_charge_keeps_to_the_budget_it_took_bytes_from() {
        let (one, other) = (Budget::new(100), Budget::new(100));
        let mut charge = Charge::new();
        assert!(charge.hold(&one, 30));
        assert!(charge.hold(&other, 50));
        assert_eq!((one.used(), other.used()), (50, 0));
        // Once it holds nothing, it may move.
        charge.shrink(0);
        assert!(charge.hold(&other, 20));
        assert_eq!((one.used(), other.used()), (0, 20));
    }

    #[test]
    fn an_unlimited_budget_counts_nothing() {
        let budget = Budget::unlimited();
        let mut charge = Charge::new();
        assert!(charge.hold(&budget, usize::MAX));
        assert_eq!(
            (charge.bytes(), budget.used(), budget.limit()),
            (usize::MAX, 0, None)
        );
        assert_eq!(Budget::default().limit(), None);
    }

    #[test]
    fn charges_on_many_threads_never_take_more_than_the_budget() {
        let budget = Budget::new(10_000);
        // No thread lets go of its charges before every thread has taken
        // what it could.
        let all_charged = std::sync::Barrier::new(8);
        let held: usize = std::thread::scope(|s| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    let (budget, all_charged) = (budget.clone(), &all_charged);
                    s.spawn(move || {
                        let mut charges = Vec::new();
                        for _ in 0..1000 {
                            let mut charge = Charge::new();
                            if charge.hold(&budget, 7) {
                                charges.push(charge);
                            }
                        }
                        all_charged.wait();
                        charges.iter().map(Charge::bytes).sum::<usize>()
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).sum()
        });
        // As many sevens as fit, and every charge given back with its
        // thread.
        assert_eq!(held, 10_000 / 7 * 7);
        assert_eq!(budget.used(), 0);
    }
}
