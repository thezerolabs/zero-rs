//! The bytes the connections of a server hold for their clients, counted
//! together across every edge, and each connection's share of them.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// The most bytes a server may hold together for its connections in what
/// grows with what their clients do: in the carriers, request bodies still
/// arriving, uploads among them, and output waiting for clients that read
/// slowly, and in the gateway, the keys of the subscriptions the
/// connections hold.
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
/// The gateway keeps a charge of its own for each connection, for the keys
/// of its subscriptions, against the budget it was given with
/// [`Gateway::with_budget`](crate::Gateway::with_budget). A subscribe
/// whose key the budget has no room for is refused, and the bytes go back
/// when the subscription ends and when the connection closes.
///
/// A budget is a handle: its clones share one count. The default has no
/// limit and counts nothing.
///
/// # A connection's share
///
/// One connection must not hold the whole budget, however many requests it
/// has in flight. So the owner of a connection gives its carrier not the
/// server's budget but a share of it, made with [`Budget::share`]: a budget
/// with a ceiling of its own, whose bytes count against the server's as
/// well. Every charge the carrier makes for the connection draws on the one
/// share, whether the carrier keeps one charge or one for each stream, and
/// so do the buffers of its link. Growth past the share is refused as
/// growth past the whole budget is.
///
/// The gateway's charge for the keys of a connection's subscriptions does
/// not draw on the share. It draws on the budget the gateway was given,
/// which is the server's, and is bounded for one connection by the number
/// of subscriptions it may hold and the length a key may have.
///
/// A carrier needs to know none of this to keep to its share: what
/// [`Dispatch::budget`](crate::Dispatch::budget) gives it is the share,
/// and [`Charge::hold`] refuses past it. What a carrier does have to do is
/// ask before it queues a reply (DX11101):
///
/// ```
/// use zero_rs_gateway::{Budget, Charge};
///
/// let server = Budget::new(1 << 30);
/// // What the carrier is given as `gateway.budget()`.
/// let budget = server.share(64 << 10);
/// let mut charge = Charge::new();
/// assert!(charge.hold(&budget, 60 << 10));
///
/// // A reply of 16 KiB has come for one of the connection's requests.
/// // It would take the connection past its share, so it is not queued:
/// // the carrier answers that request with its protocol's overload answer
/// // in its place. The no has been counted.
/// assert!(!budget.admit_reply(16 << 10));
/// assert_eq!(server.refused().replies, 1);
/// // A small one still fits.
/// assert!(budget.admit_reply(2 << 10));
/// assert!(charge.hold(&budget, 62 << 10));
/// ```
///
/// The command behind a reply that was not queued may have taken effect,
/// as after any answer that is lost on its way: a protocol's documentation
/// should say so where it describes its overload answer.
///
/// # What input may not take
///
/// What a client sends faster than it is taken in, a request body still
/// arriving or a frame not yet whole, can be held for as long as the
/// client takes to send the rest. Many clients doing so together would
/// hold the whole budget, and leave nothing for the answers, subscriptions
/// and requests that arrive whole. So a budget may keep a reserve, made
/// with [`Budget::with_reserve`], that such input does not take: a carrier
/// charges what it holds of it with [`Charge::hold_input`], which grows
/// only while the budget would keep its reserve free, and everything else
/// with [`Charge::hold`], which may take the budget whole.
///
/// ```
/// use zero_rs_gateway::{Budget, Charge};
///
/// // A quarter of the budget is kept from input.
/// let server = Budget::with_reserve(1000, 250);
/// let mut body = Charge::new();
/// assert!(body.hold_input(&server.share(1000), 750));
/// assert!(!body.hold_input(&server.share(1000), 751));
/// // An answer may take the reserve.
/// let mut answer = Charge::new();
/// assert!(answer.hold(&server.share(1000), 250));
/// ```
#[derive(Clone, Default)]
pub struct Budget {
    shared: Option<Arc<Shared>>,
}

struct Shared {
    limit: usize,
    /// The bytes growth for input leaves free in this budget.
    reserve: usize,
    used: AtomicUsize,
    /// The budget this one is a share of, if it is one. What is taken from
    /// a share is taken from this too.
    pool: Option<Arc<Shared>>,
    /// Times growth was refused because this budget was full.
    full: AtomicU64,
    /// Times growth was refused because a share of this budget was full.
    share: AtomicU64,
    /// Replies [`Budget::admit_reply`] found no room for, asked of this
    /// budget or of a share of it.
    replies: AtomicU64,
}

impl Shared {
    fn new(limit: usize, reserve: usize, pool: Option<Arc<Shared>>) -> Arc<Shared> {
        Arc::new(Shared {
            limit,
            reserve,
            used: AtomicUsize::new(0),
            pool,
            full: AtomicU64::new(0),
            share: AtomicU64::new(0),
            replies: AtomicU64::new(0),
        })
    }

    /// Takes `more` bytes from this budget and from every budget it is a
    /// share of, or from none of them. A share is asked before its pool,
    /// so a connection at its ceiling does not touch the count every
    /// thread shares. Bytes for `input` leave each budget's reserve free.
    fn take(&self, more: usize, input: bool) -> bool {
        let limit = if input {
            self.limit.saturating_sub(self.reserve)
        } else {
            self.limit
        };
        let taken = self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(more).filter(|&total| total <= limit)
            });
        if taken.is_err() {
            self.full.fetch_add(1, Ordering::Relaxed);
            let mut above = &self.pool;
            while let Some(pool) = above {
                pool.share.fetch_add(1, Ordering::Relaxed);
                above = &pool.pool;
            }
            return false;
        }
        if let Some(pool) = &self.pool
            && !pool.take(more, input)
        {
            self.used.fetch_sub(more, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Gives `less` bytes back to this budget and to every budget it is a
    /// share of.
    fn give(&self, less: usize) {
        self.used.fetch_sub(less, Ordering::Relaxed);
        if let Some(pool) = &self.pool {
            pool.give(less);
        }
    }

    /// How many more bytes this budget, and every budget it is a share of,
    /// could give now.
    fn room(&self) -> usize {
        let own = self.limit.saturating_sub(self.used.load(Ordering::Relaxed));
        match &self.pool {
            Some(pool) => own.min(pool.room()),
            None => own,
        }
    }
}

/// What a [`Budget`] has refused so far.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Refused {
    /// Times a charge could not grow because the budget itself was full,
    /// or, for input ([`Charge::hold_input`]), had no more than its
    /// reserve left.
    pub full: u64,
    /// Times a charge could not grow because a share of the budget, one
    /// connection's, was full. Always zero for a share itself, whose own
    /// ceiling is counted in `full`.
    pub share: u64,
    /// Replies [`Budget::admit_reply`] found no room for, asked of this
    /// budget or of a share of it.
    pub replies: u64,
}

impl Budget {
    /// A budget of `limit` bytes.
    pub fn new(limit: usize) -> Budget {
        Budget::with_reserve(limit, 0)
    }

    /// A budget of `limit` bytes that keeps `reserve` of them from input:
    /// a charge grows for input ([`Charge::hold_input`]) only while it
    /// leaves at least `reserve` bytes of the budget free. Other charges
    /// may take it all. A reserve as large as the limit keeps everything
    /// from input.
    pub fn with_reserve(limit: usize, reserve: usize) -> Budget {
        Budget {
            shared: Some(Shared::new(limit, reserve, None)),
        }
    }

    /// A budget with no limit, which counts nothing.
    pub const fn unlimited() -> Budget {
        Budget { shared: None }
    }

    /// A share of this budget for one connection: a budget of `ceiling`
    /// bytes whose bytes count against this one too. A charge that takes
    /// from the share grows only while both have room.
    ///
    /// The share of a budget with no limit has its ceiling and nothing
    /// above it. Each call makes a share of its own; the clones of one
    /// share are one share.
    pub fn share(&self, ceiling: usize) -> Budget {
        Budget {
            shared: Some(Shared::new(ceiling, 0, self.shared.clone())),
        }
    }

    /// The limit, if there is one: of a share, its ceiling.
    pub fn limit(&self) -> Option<usize> {
        self.shared.as_ref().map(|shared| shared.limit)
    }

    /// The bytes charged now: to a share, those of its connection.
    pub fn used(&self) -> usize {
        self.shared
            .as_ref()
            .map_or(0, |shared| shared.used.load(Ordering::Relaxed))
    }

    /// How many more bytes a charge could take now: what is left of this
    /// budget, or of the budget it is a share of if that is less.
    ///
    /// It is counted against what is charged at this moment, so a carrier
    /// charges what it holds before it asks. Another thread may take what
    /// is left of the whole budget in the meantime; what is left of a
    /// connection's share only its own carrier and link take.
    pub fn room(&self) -> usize {
        self.shared
            .as_ref()
            .map_or(usize::MAX, |shared| shared.room())
    }

    /// Asks whether a reply of `bytes` may be queued for the connection:
    /// whether [`Budget::room`] has that many. A no is counted in
    /// [`Refused::replies`], here and in the budget this is a share of.
    ///
    /// A carrier asks this once for each reply, with the bytes the reply
    /// adds to what it holds, before it queues it. On a no it does not
    /// queue the reply. It answers that request with its protocol's
    /// overload answer, which is small, in its place.
    pub fn admit_reply(&self, bytes: usize) -> bool {
        let Some(shared) = &self.shared else {
            return true;
        };
        if shared.room() >= bytes {
            return true;
        }
        let mut at = Some(shared);
        while let Some(budget) = at {
            budget.replies.fetch_add(1, Ordering::Relaxed);
            at = budget.pool.as_ref();
        }
        false
    }

    /// What this budget has refused so far.
    pub fn refused(&self) -> Refused {
        self.shared.as_ref().map_or(Refused::default(), |shared| {
            let relaxed = Ordering::Relaxed;
            Refused {
                full: shared.full.load(relaxed),
                share: shared.share.load(relaxed),
                replies: shared.replies.load(relaxed),
            }
        })
    }
}

impl fmt::Debug for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Budget")
            .field("limit", &self.limit())
            .field("used", &self.used())
            .field(
                "share",
                &self.shared.as_ref().is_some_and(|s| s.pool.is_some()),
            )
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
    /// only when `budget` has room for the difference, and where `budget`
    /// is a connection's share, when the budget it is a share of has room
    /// too. Returns whether the charge is now `bytes`. When it is not, the
    /// charge is as it was, and the refusal has been counted
    /// ([`Budget::refused`]).
    pub fn hold(&mut self, budget: &Budget, bytes: usize) -> bool {
        self.grow(budget, bytes, false)
    }

    /// Makes the charge `bytes`, as [`Charge::hold`] does, for input: what
    /// a client has sent and is held until the rest of it arrives, such as
    /// a request body or a frame not yet whole. More bytes than it holds
    /// are taken only where they leave the reserve of `budget`, and of
    /// every budget it is a share of, free ([`Budget::with_reserve`]).
    pub fn hold_input(&mut self, budget: &Budget, bytes: usize) -> bool {
        self.grow(budget, bytes, true)
    }

    fn grow(&mut self, budget: &Budget, bytes: usize, input: bool) -> bool {
        if bytes <= self.bytes {
            self.shrink(bytes);
            return true;
        }
        if self.bytes == 0 && !same(&self.budget, &budget.shared) {
            self.budget = budget.shared.clone();
        }
        if let Some(shared) = &self.budget
            && !shared.take(bytes - self.bytes, input)
        {
            return false;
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
            shared.give(self.bytes - bytes);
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

    #[test]
    fn a_share_refuses_growth_past_its_ceiling_while_the_budget_has_room() {
        let server = Budget::new(1000);
        let share = server.share(100);
        assert_eq!((share.limit(), share.used()), (Some(100), 0));
        let mut charge = Charge::new();
        assert!(charge.hold(&share, 100));
        assert_eq!((share.used(), server.used()), (100, 100));
        // One more byte is past the share: the charge stays as it was.
        assert!(!charge.hold(&share, 101));
        assert_eq!(
            (charge.bytes(), share.used(), server.used()),
            (100, 100, 100)
        );
        // Less always fits.
        assert!(charge.hold(&share, 40));
        assert_eq!((share.used(), server.used()), (40, 40));
    }

    #[test]
    fn a_second_share_still_grows_while_the_first_is_at_its_ceiling() {
        let server = Budget::new(1000);
        let (first, second) = (server.share(100), server.share(100));
        let (mut a, mut b) = (Charge::new(), Charge::new());
        assert!(a.hold(&first, 100));
        assert!(!a.hold(&first, 150));
        assert!(b.hold(&second, 100));
        assert_eq!(
            (first.used(), second.used(), server.used()),
            (100, 100, 200)
        );
        // The clones of a share are the same share.
        let again = first.clone();
        assert!(!Charge::new().hold(&again, 1));
        assert_eq!(again.used(), 100);
    }

    #[test]
    fn the_charges_of_one_connection_add_up_against_its_share() {
        let server = Budget::new(1000);
        let share = server.share(100);
        // One charge for each of its streams, and one for its link.
        let mut charges: Vec<Charge> = (0..4).map(|_| Charge::new()).collect();
        for charge in &mut charges {
            assert!(charge.hold(&share, 25));
        }
        assert_eq!((share.used(), server.used()), (100, 100));
        // However many more streams it opens, it gets no more.
        for _ in 0..100 {
            assert!(!Charge::new().hold(&share, 1));
        }
        assert!(!charges[0].hold(&share, 26));
        // What one stream gives back another may take.
        charges[3].shrink(5);
        assert!(charges[0].hold(&share, 45));
        assert_eq!((share.used(), server.used()), (100, 100));
    }

    #[test]
    fn a_refusal_by_the_whole_budget_leaves_the_share_as_it_was() {
        let server = Budget::new(150);
        let (first, second) = (server.share(100), server.share(100));
        let (mut a, mut b) = (Charge::new(), Charge::new());
        assert!(a.hold(&first, 100));
        assert!(b.hold(&second, 30));
        // The second share has room for 70 more, the budget for 20.
        assert!(!b.hold(&second, 51));
        assert_eq!((b.bytes(), second.used(), server.used()), (30, 30, 130));
        assert!(b.hold(&second, 50));
        assert_eq!((second.used(), server.used()), (50, 150));
    }

    #[test]
    fn shrinking_and_dropping_give_back_to_the_share_and_to_the_budget() {
        let server = Budget::new(1000);
        let share = server.share(100);
        let (mut a, mut b) = (Charge::new(), Charge::new());
        assert!(a.hold(&share, 60));
        assert!(b.hold(&share, 40));
        a.shrink(10);
        assert_eq!((share.used(), server.used()), (50, 50));
        drop(b);
        assert_eq!((share.used(), server.used()), (10, 10));
        // A charge outlives the handle of its share, and still gives back
        // to the budget.
        drop(share);
        assert_eq!(server.used(), 10);
        drop(a);
        assert_eq!(server.used(), 0);
    }

    #[test]
    fn room_is_the_least_left_of_the_share_and_of_the_budget() {
        let server = Budget::new(150);
        let (first, second) = (server.share(100), server.share(100));
        assert_eq!((server.room(), first.room()), (150, 100));
        let mut a = Charge::new();
        assert!(a.hold(&first, 90));
        assert_eq!((server.room(), first.room(), second.room()), (60, 10, 60));
        assert!(a.hold(&first, 100));
        assert_eq!((first.room(), second.room()), (0, 50));
        // No limit is all the room there is.
        assert_eq!(Budget::unlimited().room(), usize::MAX);
        assert_eq!(Budget::unlimited().share(7).room(), 7);
    }

    #[test]
    fn a_reply_is_admitted_only_while_there_is_room_for_it() {
        let server = Budget::new(150);
        let (first, second) = (server.share(100), server.share(100));
        let mut a = Charge::new();
        assert!(a.hold(&first, 60));
        assert!(first.admit_reply(40));
        assert!(first.admit_reply(0));
        assert!(!first.admit_reply(41));
        // Asking takes nothing.
        assert_eq!((first.used(), server.used()), (60, 60));
        // A no is counted for the connection and for the server, and a
        // yes is not.
        assert_eq!(first.refused().replies, 1);
        assert_eq!(second.refused().replies, 0);
        assert_eq!(server.refused().replies, 1);
        // Where the whole budget is what is short, the answer is no too.
        let mut b = Charge::new();
        assert!(b.hold(&second, 80));
        assert!(!first.admit_reply(20));
        assert!(first.admit_reply(10));
        assert_eq!((first.refused().replies, server.refused().replies), (2, 2));
        // Asked of the server's budget itself, as a carrier with no share
        // would.
        assert!(!server.admit_reply(11));
        assert_eq!((first.refused().replies, server.refused().replies), (2, 3));
        // No limit admits everything and counts nothing.
        let unlimited = Budget::unlimited();
        assert!(unlimited.admit_reply(usize::MAX));
        assert_eq!(unlimited.refused(), Refused::default());
    }

    #[test]
    fn each_refusal_is_counted_where_it_happened() {
        let server = Budget::new(150);
        let (first, second) = (server.share(100), server.share(100));
        let (mut a, mut b) = (Charge::new(), Charge::new());
        assert!(a.hold(&first, 100));
        assert_eq!(server.refused(), Refused::default());
        // Past the first connection's share, twice.
        assert!(!a.hold(&first, 101));
        assert!(!Charge::new().hold(&first, 1));
        let at_share = Refused {
            full: 2,
            share: 0,
            replies: 0,
        };
        assert_eq!(first.refused(), at_share);
        assert_eq!(second.refused(), Refused::default());
        assert_eq!(
            server.refused(),
            Refused {
                full: 0,
                share: 2,
                replies: 0
            }
        );
        // Past the whole budget, through the second connection, whose
        // own share had room.
        assert!(!b.hold(&second, 51));
        assert_eq!(second.refused(), Refused::default());
        assert_eq!(first.refused(), at_share);
        assert_eq!(
            server.refused(),
            Refused {
                full: 1,
                share: 2,
                replies: 0
            }
        );
        // Growth that fits and every shrink count nothing.
        assert!(b.hold(&second, 50));
        b.shrink(0);
        assert_eq!(server.refused().full, 1);
    }

    #[test]
    fn input_leaves_the_reserve_free_and_everything_else_may_take_it() {
        let server = Budget::with_reserve(1000, 250);
        let (first, second) = (server.share(800), server.share(800));
        let (mut body, mut other_body) = (Charge::new(), Charge::new());
        assert!(body.hold_input(&first, 500));
        assert!(other_body.hold_input(&second, 250));
        // A byte more of input would take the reserve, though the share
        // has room for it.
        assert!(!other_body.hold_input(&second, 251));
        assert_eq!((other_body.bytes(), server.used()), (250, 750));
        assert_eq!(
            server.refused(),
            Refused {
                full: 1,
                share: 0,
                replies: 0
            }
        );
        assert_eq!(second.refused(), Refused::default());
        // An answer, a key, anything not input, takes the reserve.
        let mut answer = Charge::new();
        assert!(answer.hold(&second, 250));
        assert_eq!(server.used(), 1000);
        assert!(!answer.hold(&second, 251));
        // Less input always fits, and what it gives back input may take
        // again, as far as what everything holds leaves the reserve free:
        // with the answer held, 500 bytes of input are as far as it goes.
        assert!(body.hold_input(&first, 100));
        assert!(other_body.hold_input(&second, 400));
        assert!(!other_body.hold_input(&second, 401));
        assert_eq!(server.used(), 750);
        answer.shrink(0);
        assert!(other_body.hold_input(&second, 650));
        assert!(!other_body.hold_input(&second, 651));
        assert_eq!(server.used(), 750);
    }

    #[test]
    fn a_budget_with_no_reserve_takes_input_to_its_limit() {
        let server = Budget::new(100);
        let mut charge = Charge::new();
        assert!(charge.hold_input(&server.share(100), 100));
        assert!(!charge.hold_input(&server.share(100), 101));
        // A reserve past the limit keeps everything from input, and
        // nothing else.
        let kept = Budget::with_reserve(100, 200);
        assert!(!Charge::new().hold_input(&kept, 1));
        assert!(Charge::new().hold(&kept, 100));
        // Without a limit, input is not counted either.
        assert!(Charge::new().hold_input(&Budget::unlimited(), usize::MAX));
    }

    #[test]
    fn a_share_of_a_budget_with_no_limit_still_has_its_ceiling() {
        let server = Budget::unlimited();
        let share = server.share(100);
        let mut charge = Charge::new();
        assert!(charge.hold(&share, 100));
        assert!(!charge.hold(&share, 101));
        assert_eq!(
            (share.limit(), share.used(), server.used()),
            (Some(100), 100, 0)
        );
        assert_eq!(share.refused().full, 1);
        assert_eq!(server.refused(), Refused::default());
    }

    #[test]
    fn a_share_of_a_share_counts_against_every_budget_above_it() {
        let server = Budget::new(1000);
        let connection = server.share(100);
        let stream = connection.share(10);
        let mut charge = Charge::new();
        assert!(charge.hold(&stream, 10));
        assert_eq!(
            (stream.used(), connection.used(), server.used()),
            (10, 10, 10)
        );
        assert!(!charge.hold(&stream, 11));
        assert_eq!((connection.refused().share, server.refused().share), (1, 1));
        assert!(!stream.admit_reply(1));
        assert_eq!(
            (connection.refused().replies, server.refused().replies),
            (1, 1)
        );
        drop(charge);
        assert_eq!((connection.used(), server.used()), (0, 0));
    }

    #[test]
    fn shares_on_many_threads_never_take_more_than_their_ceilings_or_the_budget() {
        // Eight connections of 2,000 bytes each want 16,000 of a budget of
        // 10,000.
        let server = Budget::new(10_000);
        let all_charged = std::sync::Barrier::new(8);
        let held: Vec<usize> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    let (share, all_charged) = (server.share(2000), &all_charged);
                    s.spawn(move || {
                        let mut charges = Vec::new();
                        for _ in 0..1000 {
                            let mut charge = Charge::new();
                            if charge.hold(&share, 7) {
                                charges.push(charge);
                            }
                        }
                        all_charged.wait();
                        let held: usize = charges.iter().map(Charge::bytes).sum();
                        assert_eq!(held, share.used());
                        held
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).collect()
        });
        assert!(held.iter().all(|&bytes| bytes <= 2000 / 7 * 7), "{held:?}");
        // What a connection was refused at its ceiling was left for the
        // others, so together they took as many sevens as the budget has,
        // and every charge went back with its thread.
        assert_eq!(held.iter().sum::<usize>(), 10_000 / 7 * 7);
        assert_eq!(server.used(), 0);
    }
}
