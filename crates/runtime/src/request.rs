//! What travels from callers to a partition core.

use std::sync::Arc;

use bytes::Bytes;
use zr_base::SmallBytes;
use zr_core::{App, IdemKey, Lsn, Refusal, RefusalCode};
use zr_engine::Outcome;

use crate::slot::{Abandoned, SlotTx};
use crate::stream::StreamTx;

/// Where the outcome of a request goes. This is the token the engine carries
/// for the runtime.
pub(crate) enum Token<A: App> {
    /// A call from the embedding program. The sender is held here itself,
    /// so that sending a call allocates nothing (DX0106).
    Slot(SlotTx<Outcome<A>>),
    /// A subscription held by the embedding program.
    Stream(Arc<StreamTx<A>>),
    /// A request that came through an edge port.
    Edge { edge: u32, conn: u64, request: u64 },
}

impl<A: App> Clone for Token<A> {
    fn clone(&self) -> Token<A> {
        match self {
            Token::Slot(slot) => Token::Slot(slot.clone()),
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
            (Token::Slot(a), Token::Slot(b)) => a == b,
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
        /// Catch up from the log on everything after this position first.
        after: Option<Lsn>,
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
