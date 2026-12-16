//! Promise tracking, lost-answer detection, and promise-aware reply/error types.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;

use bytes::Bytes;
use zr_core::{Lsn, PartitionId, Position, Promise, RefusalCode};
use zr_gateway::message::Promised;
use zr_gateway::{Kind, Outbound, Reply, RequestId};
use zr_wire::frame::FrameError;

/// Largest routing key retained in memory per in-flight request / partition so
/// automatic `boundaries` queries satisfy multi-partition gateway routing.
const MAX_SAMPLE_KEY: usize = 256;

/// Cap on simultaneously tracked in-flight routing keys.
const MAX_IN_FLIGHT_KEYS: usize = 4096;

/// Why the client side could not do what was asked, or why the connection is
/// over.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientError {
    /// The request does not fit a frame the server accepts. Nothing was queued
    /// and the connection is as it was.
    Request(FrameError),
    /// The output buffer holds as much as it may. Nothing was queued. Send
    /// what is waiting, then try again.
    OutputFull {
        /// How many bytes are waiting to be sent.
        queued: usize,
        /// The most that may wait.
        max: usize,
    },
    /// What the server sent is not the protocol. The connection cannot be used
    /// any further.
    Protocol(FrameError),
    /// The server said it is closing the connection, and why.
    GoneAway {
        /// Why, in the terms of a refusal.
        code: RefusalCode,
        /// Text for a person.
        detail: String,
    },
    /// The server's stream ended inside a frame.
    Truncated,
    /// The server ended the connection without saying why.
    Closed,
    /// A request was sent and no answer to it can come: the connection was
    /// lost, or the server went silent, while the request was in flight.
    OutcomeUnknown {
        /// The request, when the error is about that one alone and the client
        /// goes on, on a connection made again. `None` when the connection is
        /// over with every request in flight on it.
        request: Option<RequestId>,
        /// What happened, for a person.
        why: String,
    },
    /// A position sent to the server lay above the kept boundary of its closed
    /// incarnation. Nothing was carried out.
    PositionLost {
        /// The position's own incarnation.
        incarnation: u32,
        /// The last position kept from `incarnation`.
        boundary: Lsn,
    },
    /// A position sent to the server belonged to an incarnation the server has
    /// not yet applied. Nothing was carried out; callers may retry after
    /// `retry_after_ms`.
    NotCaughtUp {
        /// The server's current applied incarnation.
        incarnation: u32,
        /// Server retry delay hint in milliseconds (`0` when unset).
        retry_after_ms: u32,
    },
    /// A server refusal returned by a typed position or boundary query
    /// (`wait_durable`, `wait_durable_on`, `boundaries`, `boundaries_on`).
    /// Nothing was carried out and the connection remains open.
    Refused(zr_core::Refusal),
}

impl ClientError {
    /// Whether the connection is over. If not, the error is about one request
    /// and the client can go on.
    pub fn is_fatal(&self) -> bool {
        !matches!(
            self,
            ClientError::Request(_)
                | ClientError::OutputFull { .. }
                | ClientError::OutcomeUnknown {
                    request: Some(_),
                    ..
                }
                | ClientError::PositionLost { .. }
                | ClientError::NotCaughtUp { .. }
                | ClientError::Refused(_)
        )
    }
}

impl From<zr_wire::ClientError> for ClientError {
    fn from(error: zr_wire::ClientError) -> ClientError {
        match error {
            zr_wire::ClientError::Request(e) => ClientError::Request(e),
            zr_wire::ClientError::OutputFull { queued, max } => {
                ClientError::OutputFull { queued, max }
            }
            zr_wire::ClientError::Protocol(e) => ClientError::Protocol(e),
            zr_wire::ClientError::GoneAway { code, detail } => {
                ClientError::GoneAway { code, detail }
            }
            zr_wire::ClientError::Truncated => ClientError::Truncated,
            zr_wire::ClientError::Closed => ClientError::Closed,
            zr_wire::ClientError::OutcomeUnknown { request, why } => {
                ClientError::OutcomeUnknown { request, why }
            }
            other => ClientError::OutcomeUnknown {
                request: None,
                why: other.to_string(),
            },
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Request(error) => write!(f, "the request cannot be sent: {error}"),
            ClientError::OutputFull { queued, max } => write!(
                f,
                "{queued} bytes are waiting to be sent and the most allowed is {max}"
            ),
            ClientError::Protocol(error) => write!(f, "the server broke the protocol: {error}"),
            ClientError::GoneAway { code, detail } if detail.is_empty() => {
                write!(f, "the server closed the connection: {code:?}")
            }
            ClientError::GoneAway { code, detail } => {
                write!(f, "the server closed the connection: {code:?}: {detail}")
            }
            ClientError::Truncated => f.write_str("the connection ended inside a frame"),
            ClientError::Closed => f.write_str("the server closed the connection"),
            ClientError::OutcomeUnknown {
                request: Some(request),
                why,
            } => write!(f, "request {request}: outcome unknown: {why}"),
            ClientError::OutcomeUnknown { request: None, why } => {
                write!(f, "outcome unknown: {why}")
            }
            ClientError::PositionLost {
                incarnation,
                boundary,
            } => write!(
                f,
                "position in incarnation {incarnation} is above kept boundary {boundary}"
            ),
            ClientError::NotCaughtUp {
                incarnation,
                retry_after_ms: 0,
            } => write!(
                f,
                "server is at incarnation {incarnation} and has not reached the requested incarnation"
            ),
            ClientError::NotCaughtUp {
                incarnation,
                retry_after_ms,
            } => write!(
                f,
                "server is at incarnation {incarnation} and has not reached the requested incarnation (retry after {retry_after_ms} ms)"
            ),
            ClientError::Refused(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// An event produced by [`Client`](crate::Client) while tracking replicated
/// answers across incarnation changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientEvent {
    /// A kept `Replicated` answer (or opt-in memory-point query answer) lay
    /// above its closed incarnation's kept `boundary`.
    Lost {
        /// The incarnation in which the answer was returned.
        incarnation: u32,
        /// The last position kept from `incarnation`.
        boundary: Lsn,
        /// The position of the lost answer.
        lsn: Lsn,
    },
}

/// A [`Reply`] paired with the partition incarnation and durable point carried
/// by its wire wrapper when promises are negotiated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromisedReply {
    /// The underlying reply.
    pub reply: Reply,
    /// Where the partition stood when the reply was released, if wrapped.
    pub promised: Option<Promised>,
}

impl PromisedReply {
    /// The promise reached by a positioned reply: [`Promise::Replicated`] when
    /// its position is above `durable_through`, [`Promise::Durable`] otherwise,
    /// and `None` for replies without a log position.
    pub fn promise(&self) -> Option<Promise> {
        let position = self.reply.position()?;
        Some(match self.promised {
            Some(p) if position.lsn > p.durable_through => Promise::Replicated,
            _ => Promise::Durable,
        })
    }

    /// The partition incarnation of a positioned reply (`0` when unwrapped),
    /// or `None` for replies without a log position.
    pub fn incarnation(&self) -> Option<u32> {
        self.reply.position()?;
        Some(self.promised.map_or(0, |p| p.incarnation))
    }

    /// The durable point reported with a positioned reply (its own position
    /// when unwrapped), or `None` for replies without a log position.
    pub fn durable_through(&self) -> Option<Lsn> {
        let position = self.reply.position()?;
        Some(self.promised.map_or(position.lsn, |p| p.durable_through))
    }

    /// The reply's log position, if it carries one.
    pub fn position(&self) -> Option<Position> {
        self.reply.position()
    }
}

impl From<Outbound> for PromisedReply {
    fn from(outbound: Outbound) -> PromisedReply {
        PromisedReply {
            reply: outbound.reply,
            promised: outbound.promised,
        }
    }
}

/// Promise metadata accessors on [`Outbound`].
pub trait OutboundExt {
    /// The partition incarnation of a positioned reply (`0` when unwrapped),
    /// or `None` for replies without a log position.
    fn incarnation(&self) -> Option<u32>;

    /// The durable point reported with a positioned reply (its own position
    /// when unwrapped), or `None` for replies without a log position.
    fn durable_through(&self) -> Option<Lsn>;
}

impl OutboundExt for Outbound {
    fn incarnation(&self) -> Option<u32> {
        self.reply.position()?;
        Some(self.promised.map_or(0, |p| p.incarnation))
    }

    fn durable_through(&self) -> Option<Lsn> {
        let position = self.reply.position()?;
        Some(self.promised.map_or(position.lsn, |p| p.durable_through))
    }
}

/// Client-side state for tracking not-yet-durable `Replicated` answers and
/// reporting losses when a reply reveals a higher incarnation.
#[derive(Debug, Default)]
pub(crate) struct PromiseState {
    /// Kept `(partition, incarnation, lsn)` entries not yet known durable.
    kept: BTreeSet<(PartitionId, u32, Lsn)>,
    /// Highest incarnation observed per partition.
    seen: BTreeMap<PartitionId, u32>,
    /// Known closed boundaries keyed by `(partition, incarnation)`. Holds at
    /// most one entry per closed incarnation per observed partition, bounded
    /// in practice by the lifetime partition restart count.
    known: BTreeMap<(PartitionId, u32), Lsn>,
    /// Partitions with kept entries below their highest observed incarnation.
    pending_boundaries: BTreeSet<PartitionId>,
    /// Loss notices waiting to be polled by the caller. Left unbounded rather
    /// than dropping notices so callers never silently miss a loss; callers
    /// using [`Promise::Replicated`] should drain via
    /// [`Client::poll_event`](crate::Client::poll_event) or
    /// [`Client::take_events`](crate::Client::take_events).
    events: VecDeque<ClientEvent>,
    /// Bounded map from in-flight request id to routing key, used to learn one
    /// sample key per partition for multi-partition `boundaries` requests.
    in_flight_keys: HashMap<RequestId, Bytes>,
    /// One sample routing key (at most `MAX_SAMPLE_KEY` bytes) per observed
    /// partition.
    partition_keys: BTreeMap<PartitionId, Bytes>,
    /// Guard against nested `boundaries` RPCs while resolving.
    pub(crate) resolving: bool,
}

impl PromiseState {
    /// Whether `kind` and `key` should be remembered so an automatic
    /// `boundaries` call can carry a routing key matching the partition.
    pub(crate) fn wants_sample_key(&self, kind: Kind, key: &[u8]) -> bool {
        matches!(kind, Kind::Command | Kind::Query | Kind::Subscribe)
            && !key.is_empty()
            && key.len() <= MAX_SAMPLE_KEY
            && self.in_flight_keys.len() < MAX_IN_FLIGHT_KEYS
    }

    /// Stores a pre-cloned routing key for `request` without cloning again.
    pub(crate) fn insert_sample_key(&mut self, request: RequestId, key: Bytes) {
        self.in_flight_keys.insert(request, key);
    }

    /// Removes `partition` from the pending fetch set if present, returning
    /// whether it was queued.
    pub(crate) fn take_pending(&mut self, partition: PartitionId) -> bool {
        self.pending_boundaries.remove(&partition)
    }

    pub(crate) fn clear_in_flight_keys(&mut self) {
        self.in_flight_keys.clear();
    }

    pub(crate) fn kept_len(&self) -> usize {
        self.kept.len()
    }

    pub(crate) fn poll_event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    pub(crate) fn take_events(&mut self) -> Vec<ClientEvent> {
        self.events.drain(..).collect()
    }

    pub(crate) fn has_pending_boundaries(&self) -> bool {
        !self.pending_boundaries.is_empty()
    }

    /// Observes one outbound message decoded from the wire.
    pub(crate) fn observe(&mut self, outbound: &Outbound) {
        if !self.in_flight_keys.is_empty()
            && let Some(key) = self.in_flight_keys.remove(&outbound.request)
            && let Some(pos) = outbound.reply.position()
        {
            self.partition_keys.entry(pos.partition).or_insert(key);
        }
        if let Reply::Durable {
            incarnation,
            position,
        } = outbound.reply
        {
            self.prune_through(position.partition, incarnation, position.lsn);
            let entry = self.seen.entry(position.partition).or_insert(incarnation);
            if incarnation > *entry {
                *entry = incarnation;
            }
            let current = *entry;
            if self.has_older_kept(position.partition, current) {
                self.pending_boundaries.insert(position.partition);
            }
            return;
        }
        let (Some(pos), Some(promised)) = (outbound.reply.position(), outbound.promised) else {
            return;
        };
        // Durability barriers hold strictly within one incarnation.
        self.prune_through(
            pos.partition,
            promised.incarnation,
            promised.durable_through,
        );

        let entry = self
            .seen
            .entry(pos.partition)
            .or_insert(promised.incarnation);
        if promised.incarnation > *entry {
            *entry = promised.incarnation;
        }
        let current = *entry;

        // Opt-in query answers are tracked alongside Replicated command replies.
        let trackable = matches!(
            outbound.reply,
            Reply::Accepted { .. }
                | Reply::Withheld { .. }
                | Reply::ReplyErased { .. }
                | Reply::Answer { .. }
        );
        if trackable && pos.lsn > promised.durable_through {
            self.kept
                .insert((pos.partition, promised.incarnation, pos.lsn));
        }

        if self.has_older_kept(pos.partition, current) {
            self.pending_boundaries.insert(pos.partition);
        }
    }

    /// Returns the next partition that still requires a `boundaries` RPC after
    /// resolving any kept entries whose boundaries are already cached.
    ///
    /// Computes `since` from the lowest unresolved kept incarnation strictly
    /// below `seen[partition]` (`min_missing.checked_sub(1)`), so a prior
    /// manual `boundaries(Some(s))` that skipped earlier incarnations never
    /// hides an unresolved kept answer in `0..=s`.
    pub(crate) fn next_pending_fetch(&mut self) -> Option<(PartitionId, Option<u32>, Bytes)> {
        while let Some(partition) = self.pending_boundaries.pop_first() {
            self.resolve_known(partition);
            let current = self.seen.get(&partition).copied().unwrap_or(0);
            if let Some(min_missing) = self.lowest_unresolved_incarnation(partition, current) {
                let since = min_missing.checked_sub(1);
                let key = self
                    .partition_keys
                    .get(&partition)
                    .cloned()
                    .unwrap_or_default();
                return Some((partition, since, key));
            }
        }
        None
    }

    /// Re-queues `partition` after a failed or incomplete `boundaries` fetch
    /// if it still has unresolved kept entries from earlier incarnations.
    pub(crate) fn requeue_boundary(&mut self, partition: PartitionId) {
        let current = self.seen.get(&partition).copied().unwrap_or(0);
        if self.has_older_kept(partition, current) {
            self.pending_boundaries.insert(partition);
        }
    }

    /// Merges closed `(incarnation, boundary)` pairs for `partition`, emits
    /// `ClientEvent::Lost` for every kept entry strictly above its own
    /// incarnation's boundary, and queues `partition` if `seen` now lies past
    /// any still-unresolved kept entry.
    pub(crate) fn apply_boundaries(&mut self, partition: PartitionId, boundaries: &[(u32, Lsn)]) {
        for &(inc, boundary) in boundaries {
            self.known.insert((partition, inc), boundary);
            let next = inc.saturating_add(1);
            self.seen
                .entry(partition)
                .and_modify(|cur| *cur = (*cur).max(next))
                .or_insert(next);
        }
        self.resolve_known(partition);
        let current = self.seen.get(&partition).copied().unwrap_or(0);
        if self.has_older_kept(partition, current) {
            self.pending_boundaries.insert(partition);
        }
    }

    fn lowest_unresolved_incarnation(&self, partition: PartitionId, current: u32) -> Option<u32> {
        if current == 0 || self.kept.is_empty() {
            return None;
        }
        self.kept
            .range((partition, 0, Lsn::ZERO)..(partition, current, Lsn::ZERO))
            .find(|&&(p, inc, _)| !self.known.contains_key(&(p, inc)))
            .map(|&(_, inc, _)| inc)
    }

    fn prune_through(&mut self, partition: PartitionId, incarnation: u32, through: Lsn) {
        while let Some(&entry) = self
            .kept
            .range((partition, incarnation, Lsn::ZERO)..=(partition, incarnation, through))
            .next()
        {
            self.kept.remove(&entry);
        }
    }

    fn has_older_kept(&self, partition: PartitionId, current: u32) -> bool {
        if current == 0 || self.kept.is_empty() {
            return false;
        }
        self.kept
            .range((partition, 0, Lsn::ZERO)..(partition, current, Lsn::ZERO))
            .next()
            .is_some()
    }

    fn resolve_known(&mut self, partition: PartitionId) {
        let current = self.seen.get(&partition).copied().unwrap_or(0);
        if current == 0 || self.kept.is_empty() {
            return;
        }
        let ready: Vec<(PartitionId, u32, Lsn, Lsn)> = self
            .kept
            .range((partition, 0, Lsn::ZERO)..(partition, current, Lsn::ZERO))
            .filter_map(|&(p, inc, lsn)| {
                self.known
                    .get(&(p, inc))
                    .map(|&boundary| (p, inc, lsn, boundary))
            })
            .collect();
        for (p, inc, lsn, boundary) in ready {
            self.kept.remove(&(p, inc, lsn));
            if lsn > boundary {
                self.events.push_back(ClientEvent::Lost {
                    incarnation: inc,
                    boundary,
                    lsn,
                });
            }
        }
    }
}
