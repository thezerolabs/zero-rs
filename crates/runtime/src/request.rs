//! What travels from callers to a partition core.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use bytes::Bytes;
use zr_base::SmallBytes;
use zr_core::{App, IdemKey, Lsn, Mark, Nanos, Refusal, RefusalCode};
use zr_engine::Outcome;

use crate::slot::{Abandoned, SlotTx};
use crate::stream::StreamTx;

/// Where the outcome of a request goes. This is the token the engine carries
/// for the runtime.
pub(crate) enum Token<A: App> {
    /// A call from the embedding program. The sender is held here itself,
    /// so that sending a call allocates nothing (D251).
    Slot {
        tx: SlotTx<Outcome<A>>,
        /// Whether the call took a place in the embedding program's count
        /// of its requests in the queue, which the partition gives back
        /// when it takes the call: not while no share holds the embedding
        /// program, with no edge port alive (see
        /// [`Request::count`]).
        counted: bool,
    },
    /// A subscription held by the embedding program.
    Stream(Arc<StreamTx<A>>),
    /// A request that came through an edge port.
    Edge { edge: u32, conn: u64, request: u64 },
}

impl<A: App> Token<A> {
    /// The token of a call whose answer goes to `tx`, not yet counted.
    pub(crate) fn call(tx: SlotTx<Outcome<A>>) -> Token<A> {
        Token::Slot { tx, counted: false }
    }
}

impl<A: App> Clone for Token<A> {
    fn clone(&self) -> Token<A> {
        match self {
            Token::Slot { tx, counted } => Token::Slot {
                tx: tx.clone(),
                counted: *counted,
            },
            Token::Stream(stream) => Token::Stream(stream.clone()),
            Token::Edge {
                edge,
                conn,
                request,
            } => Token::Edge {
                edge: *edge,
                conn: *conn,
                request: *request,
            },
        }
    }
}

impl<A: App> PartialEq for Token<A> {
    fn eq(&self, other: &Token<A>) -> bool {
        match (self, other) {
            (Token::Slot { tx: a, .. }, Token::Slot { tx: b, .. }) => a == b,
            (Token::Stream(a), Token::Stream(b)) => Arc::ptr_eq(a, b),
            (
                Token::Edge {
                    edge: e1,
                    conn: c1,
                    request: r1,
                },
                Token::Edge {
                    edge: e2,
                    conn: c2,
                    request: r2,
                },
            ) => e1 == e2 && c1 == c2 && r1 == r2,
            _ => false,
        }
    }
}

impl<A: App> Eq for Token<A> {}

impl<A: App> Hash for Token<A> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Token::Slot { tx, .. } => {
                0u8.hash(state);
                tx.hash(state);
            }
            Token::Stream(stream) => {
                1u8.hash(state);
                Arc::as_ptr(stream).hash(state);
            }
            Token::Edge {
                edge,
                conn,
                request,
            } => {
                2u8.hash(state);
                edge.hash(state);
                conn.hash(state);
                request.hash(state);
            }
        }
    }
}

/// A [`Token`] paired with the monotonic arrival time of a command at its
/// partition, encoded as `now.saturating_add(1)` so `0` marks requests that
/// are not timed as commands. Kept outside [`Token`] so queued requests keep
/// a three-word token.
pub(crate) struct Stamped<A: App> {
    pub(crate) token: Token<A>,
    pub(crate) arrived: u64,
}

impl<A: App> Stamped<A> {
    /// Wraps a token with no command arrival stamp.
    #[inline]
    pub(crate) fn plain(token: Token<A>) -> Stamped<A> {
        Stamped { token, arrived: 0 }
    }

    /// Wraps a command token with its monotonic arrival timestamp.
    #[inline]
    pub(crate) fn command(token: Token<A>, now: Nanos) -> Stamped<A> {
        Stamped {
            token,
            arrived: now.saturating_add(1),
        }
    }

    /// Returns elapsed nanoseconds since arrival if this token carries a
    /// command stamp.
    #[inline]
    pub(crate) fn elapsed(&self, now: Nanos) -> Option<u64> {
        (self.arrived != 0).then(|| now.saturating_sub(self.arrived - 1))
    }
}

impl<A: App> Clone for Stamped<A> {
    fn clone(&self) -> Stamped<A> {
        Stamped {
            token: self.token.clone(),
            arrived: self.arrived,
        }
    }
}

impl<A: App> PartialEq for Stamped<A> {
    fn eq(&self, other: &Stamped<A>) -> bool {
        self.token == other.token
    }
}

impl<A: App> Eq for Stamped<A> {}

impl<A: App> Hash for Stamped<A> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.token.hash(state);
    }
}

/// One message for a partition core. Commands and queries arrive decoded:
/// decoding is done by whoever sends, never on the partition core.
pub(crate) enum Request<A: App> {
    Command {
        to: Token<A>,
        key: SmallBytes,
        principal: SmallBytes,
        tenant: SmallBytes,
        idem: Option<IdemKey>,
        command: A::Command,
    },
    Query {
        to: Token<A>,
        key: SmallBytes,
        principal: SmallBytes,
        tenant: SmallBytes,
        after: Option<Lsn>,
        query: A::Query,
    },
    Signal {
        to: Token<A>,
        key: SmallBytes,
        payload: Bytes,
    },
    Subscribe {
        to: Token<A>,
        key: SmallBytes,
        /// Catch up from the log on everything after this mark first.
        after: Option<Box<Mark>>,
    },
    Unsubscribe {
        to: Token<A>,
        key: SmallBytes,
    },
    /// End a subscription without an answer: the subscriber is gone.
    Drop {
        to: Token<A>,
        key: SmallBytes,
    },
}

impl<A: App> Request<A> {
    /// Where its outcome goes.
    #[inline]
    pub(crate) fn to(&self) -> &Token<A> {
        match self {
            Request::Command { to, .. }
            | Request::Query { to, .. }
            | Request::Signal { to, .. }
            | Request::Subscribe { to, .. }
            | Request::Unsubscribe { to, .. }
            | Request::Drop { to, .. } => to,
        }
    }

    /// Marks a request of the embedding program's as taking a place in its
    /// count of its requests in the queue if `counted`, and says whether it
    /// takes one. A call through the handle goes uncounted when it is not
    /// to be counted; a request of a subscription of the embedding
    /// program's always takes a place, being rare.
    #[inline]
    pub(crate) fn count(&mut self, counted: bool) -> bool {
        match self {
            Request::Command { to, .. }
            | Request::Query { to, .. }
            | Request::Signal { to, .. }
            | Request::Subscribe { to, .. }
            | Request::Unsubscribe { to, .. }
            | Request::Drop { to, .. } => match to {
                Token::Slot { counted: mark, .. } => {
                    *mark = counted;
                    counted
                }
                Token::Stream(_) | Token::Edge { .. } => true,
            },
        }
    }
}

fn gone() -> Refusal {
    Refusal::new(
        RefusalCode::Internal,
        "the partition went away before it answered",
    )
}

impl<A: App> Abandoned for Outcome<A> {
    fn abandoned() -> Outcome<A> {
        Outcome::Refused(gone())
    }
}

impl<T> Abandoned for Result<T, Refusal> {
    fn abandoned() -> Result<T, Refusal> {
        Err(gone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_testkit::ledger::Ledger;

    #[test]
    fn request_keeps_its_size_at_base() {
        assert_eq!(std::mem::size_of::<Request<Ledger>>(), 192);
    }
}
