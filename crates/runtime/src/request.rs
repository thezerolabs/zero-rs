//! What travels from callers to a partition core.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use bytes::Bytes;
use zr_base::{NamespaceId, SmallBytes};
use zr_core::{App, IdemKey, Lsn, Mark, Nanos, Promise, Refusal, RefusalCode};
use zr_engine::Outcome;
use zr_wal::CausalEnvelope;

use crate::priority_admission::AdmissionClass;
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
    /// A request that came through an edge port. `generation` distinguishes
    /// successive lendings of a reusable resident port while fitting in the
    /// enum's alignment padding so `Token` stays three words wide.
    Edge {
        edge: u32,
        generation: u16,
        conn: u64,
        request: u64,
    },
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
                generation,
                conn,
                request,
            } => Token::Edge {
                edge: *edge,
                generation: *generation,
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
                    generation: g1,
                    conn: c1,
                    request: r1,
                },
                Token::Edge {
                    edge: e2,
                    generation: g2,
                    conn: c2,
                    request: r2,
                },
            ) => e1 == e2 && g1 == g2 && c1 == c2 && r1 == r2,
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
                generation,
                conn,
                request,
            } => {
                2u8.hash(state);
                edge.hash(state);
                generation.hash(state);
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

/// Tag combining presence of an idempotency key with `Option<Promise>`.
#[derive(Copy, Clone)]
#[repr(u8)]
enum CommandTag {
    NoIdemDefault = 0,
    NoIdemDurable = 1,
    NoIdemReplicated = 2,
    IdemDefault = 3,
    IdemDurable = 4,
    IdemReplicated = 5,
}

#[inline]
const fn pack_admission(admission: Option<AdmissionClass>) -> u8 {
    match admission {
        None => 0,
        Some(AdmissionClass::Online) => 1,
        Some(AdmissionClass::BackgroundCatchUp) => 2,
    }
}

#[inline]
const fn unpack_admission(packed: u8) -> Option<AdmissionClass> {
    match packed {
        1 => Some(AdmissionClass::Online),
        2 => Some(AdmissionClass::BackgroundCatchUp),
        _ => None,
    }
}

/// Optional idempotency key, optional command promise, optional admission
/// class, and optional boxed [`CausalEnvelope`], packed into the 15 padding
/// bytes ahead of `idem: u128` to keep the exact same 32-byte size and
/// alignment as `Option<IdemKey>`.
#[derive(Clone)]
#[repr(C)]
pub(crate) struct CommandMeta {
    tag: CommandTag,
    admission: u8,
    causal: Option<Box<CausalEnvelope>>,
    idem: u128,
}

impl CommandMeta {
    #[inline]
    pub(crate) fn with_causal_and_admission(
        idem: Option<IdemKey>,
        promise: Option<Promise>,
        causal: Option<CausalEnvelope>,
        admission: Option<AdmissionClass>,
    ) -> CommandMeta {
        let (has_idem, raw) = match idem {
            Some(key) => (true, key.0),
            None => (false, 0),
        };
        let tag = match (has_idem, promise) {
            (false, None) => CommandTag::NoIdemDefault,
            (false, Some(Promise::Durable)) => CommandTag::NoIdemDurable,
            (false, Some(Promise::Replicated)) => CommandTag::NoIdemReplicated,
            (true, None) => CommandTag::IdemDefault,
            (true, Some(Promise::Durable)) => CommandTag::IdemDurable,
            (true, Some(Promise::Replicated)) => CommandTag::IdemReplicated,
        };
        CommandMeta {
            tag,
            admission: pack_admission(admission),
            causal: causal.map(Box::new),
            idem: raw,
        }
    }

    #[inline]
    pub(crate) fn causal_namespace(&self) -> Option<NamespaceId> {
        self.causal.as_deref().map(|env| env.namespace_id)
    }

    #[inline]
    pub(crate) fn admission(&self) -> Option<AdmissionClass> {
        unpack_admission(self.admission)
    }

    #[inline]
    pub(crate) fn unpack(
        self,
    ) -> (
        Option<IdemKey>,
        Option<Promise>,
        Option<Box<CausalEnvelope>>,
    ) {
        let (idem, promise) = match self.tag {
            CommandTag::NoIdemDefault => (None, None),
            CommandTag::NoIdemDurable => (None, Some(Promise::Durable)),
            CommandTag::NoIdemReplicated => (None, Some(Promise::Replicated)),
            CommandTag::IdemDefault => (Some(IdemKey(self.idem)), None),
            CommandTag::IdemDurable => (Some(IdemKey(self.idem)), Some(Promise::Durable)),
            CommandTag::IdemReplicated => (Some(IdemKey(self.idem)), Some(Promise::Replicated)),
        };
        (idem, promise, self.causal)
    }
}

/// Tag combining `(has_after, has_incarnation, Option<Promise>)`.
#[derive(Copy, Clone)]
#[repr(u8)]
enum QueryTag {
    NoneDefault = 0,
    NoneDurable = 1,
    NoneReplicated = 2,
    NoneWithIncDefault = 3,
    NoneWithIncDurable = 4,
    NoneWithIncReplicated = 5,
    AfterDefault = 6,
    AfterDurable = 7,
    AfterReplicated = 8,
    AfterIncDefault = 9,
    AfterIncDurable = 10,
    AfterIncReplicated = 11,
}

/// Optional query barrier, its optional incarnation, and optional read point,
/// packed into the same 16 bytes as `Option<Lsn>`.
#[derive(Copy, Clone)]
pub(crate) struct QueryMeta {
    lsn: u64,
    incarnation: u32,
    tag: QueryTag,
    admission: u8,
}

impl QueryMeta {
    #[inline]
    pub(crate) fn new_with_admission(
        after: Option<Lsn>,
        after_incarnation: Option<u32>,
        promise: Option<Promise>,
        admission: Option<AdmissionClass>,
    ) -> QueryMeta {
        let tag = match (after.is_some(), after_incarnation.is_some(), promise) {
            (false, false, None) => QueryTag::NoneDefault,
            (false, false, Some(Promise::Durable)) => QueryTag::NoneDurable,
            (false, false, Some(Promise::Replicated)) => QueryTag::NoneReplicated,
            (false, true, None) => QueryTag::NoneWithIncDefault,
            (false, true, Some(Promise::Durable)) => QueryTag::NoneWithIncDurable,
            (false, true, Some(Promise::Replicated)) => QueryTag::NoneWithIncReplicated,
            (true, false, None) => QueryTag::AfterDefault,
            (true, false, Some(Promise::Durable)) => QueryTag::AfterDurable,
            (true, false, Some(Promise::Replicated)) => QueryTag::AfterReplicated,
            (true, true, None) => QueryTag::AfterIncDefault,
            (true, true, Some(Promise::Durable)) => QueryTag::AfterIncDurable,
            (true, true, Some(Promise::Replicated)) => QueryTag::AfterIncReplicated,
        };
        QueryMeta {
            lsn: after.map_or(0, |l| l.0),
            incarnation: after_incarnation.unwrap_or(0),
            tag,
            admission: pack_admission(admission),
        }
    }

    #[inline]
    pub(crate) fn admission(&self) -> Option<AdmissionClass> {
        unpack_admission(self.admission)
    }

    #[inline]
    pub(crate) fn unpack(self) -> (Option<Lsn>, Option<u32>, Option<Promise>) {
        match self.tag {
            QueryTag::NoneDefault => (None, None, None),
            QueryTag::NoneDurable => (None, None, Some(Promise::Durable)),
            QueryTag::NoneReplicated => (None, None, Some(Promise::Replicated)),
            QueryTag::NoneWithIncDefault => (None, Some(self.incarnation), None),
            QueryTag::NoneWithIncDurable => (None, Some(self.incarnation), Some(Promise::Durable)),
            QueryTag::NoneWithIncReplicated => {
                (None, Some(self.incarnation), Some(Promise::Replicated))
            }
            QueryTag::AfterDefault => (Some(Lsn(self.lsn)), None, None),
            QueryTag::AfterDurable => (Some(Lsn(self.lsn)), None, Some(Promise::Durable)),
            QueryTag::AfterReplicated => (Some(Lsn(self.lsn)), None, Some(Promise::Replicated)),
            QueryTag::AfterIncDefault => (Some(Lsn(self.lsn)), Some(self.incarnation), None),
            QueryTag::AfterIncDurable => (
                Some(Lsn(self.lsn)),
                Some(self.incarnation),
                Some(Promise::Durable),
            ),
            QueryTag::AfterIncReplicated => (
                Some(Lsn(self.lsn)),
                Some(self.incarnation),
                Some(Promise::Replicated),
            ),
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
        meta: CommandMeta,
        command: A::Command,
    },
    Query {
        to: Token<A>,
        key: SmallBytes,
        principal: SmallBytes,
        tenant: SmallBytes,
        meta: QueryMeta,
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
        /// The caller [`App::admit`](zr_core::App::admit) judges on the
        /// partition thread: the principal of a network subscribe, empty if
        /// no check named one. `None` only for the embedding program's own
        /// subscribe, which is not judged.
        caller: Option<SmallBytes>,
        /// Catch up from the log on everything after this mark first.
        after: Option<Box<Mark>>,
        after_incarnation: Option<u32>,
        promise: Option<Promise>,
    },
    Unsubscribe {
        to: Token<A>,
        key: SmallBytes,
    },
    /// Wait until `lsn` in `incarnation` is durable on this partition.
    WaitDurable {
        to: Token<A>,
        incarnation: u32,
        lsn: Lsn,
    },
    /// List closed incarnation boundaries strictly after `since`.
    Boundaries {
        to: Token<A>,
        since: Option<u32>,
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
            | Request::WaitDurable { to, .. }
            | Request::Boundaries { to, .. }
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
            | Request::WaitDurable { to, .. }
            | Request::Boundaries { to, .. }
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
        assert_eq!(
            std::mem::size_of::<CommandMeta>(),
            std::mem::size_of::<Option<IdemKey>>()
        );
        assert_eq!(
            std::mem::size_of::<QueryMeta>(),
            std::mem::size_of::<Option<Lsn>>()
        );
        assert_eq!(std::mem::size_of::<Request<Ledger>>(), 192);
    }
}
