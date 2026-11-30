//! The gateway proper: what every message passes through on its way from a
//! carrier to the engine, and what every reply passes through on its way back.
//!
//! For each message, in this order:
//!
//! 1. the size limits;
//! 2. the early-data rule: a message that arrived as early data is taken only
//!    if handling it twice has the same effect as handling it once;
//! 3. the connection's own bookkeeping: how many requests it has open, how
//!    many subscriptions it holds, and whether an unsubscribe names one of
//!    them;
//! 4. the check slots, after the principal and the tenant have been cleared,
//!    so only a check can set them;
//! 5. a position to read after must come from the partition that owns the
//!    key;
//! 6. the backend, which queues the message for its partition.
//!
//! Every step runs in memory and returns at once. A refusal is returned to
//! the carrier, and nothing is queued.

use std::collections::BTreeMap;

use bytes::Bytes;
use zr_core::{BlobRef, Nanos, PartitionId, Refusal, RefusalCode, Timestamp};

use crate::carrier::Dispatch;
use crate::check::{CheckCtx, Checks, Verdict};
use crate::conn::ConnInfo;
use crate::message::{Kind, Message, Outbound, Reply, RequestId};

/// Where admitted messages go: in a server, the queues to the partitions.
///
/// Every method returns at once.
pub trait Backend {
    /// The partition that owns `key`.
    fn partition_of(&self, key: &[u8]) -> PartitionId;

    /// Queues a message that passed every step for the partition that owns
    /// its key. Its outcome comes back later, carrying `conn` and the
    /// message's request id.
    fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal>;

    /// Ends a subscription without an answer, because its connection is gone.
    fn drop_subscription(&mut self, conn: u64, request: RequestId, key: Bytes);

    /// Queues a blob to be stored.
    fn store_blob(&mut self, conn: u64, request: RequestId, data: Bytes) -> Result<(), Refusal>;

    /// Queues a blob to be loaded.
    fn load_blob(&mut self, conn: u64, request: RequestId, blob: BlobRef) -> Result<(), Refusal>;
}

/// The gateway's limits. A message over any of them is refused `TooLarge`,
/// and a connection over one of its counts is refused before anything is
/// queued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The longest command, query or signal name, in bytes.
    pub max_name: usize,
    /// The longest routing key, in bytes.
    pub max_key: usize,
    /// The largest payload, in bytes.
    pub max_payload: usize,
    /// The longest credential, in bytes.
    pub max_credential: usize,
    /// The largest blob, in bytes.
    pub max_blob: usize,
    /// The most requests one connection may have waiting for an answer.
    pub max_in_flight: usize,
    /// The most subscriptions one connection may hold.
    pub max_subscriptions: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_name: 256,
            max_key: 1024,
            max_payload: 1 << 20,
            max_credential: 8 << 10,
            max_blob: 64 << 20,
            max_in_flight: 4096,
            max_subscriptions: 1024,
        }
    }
}

/// Counts of what the gateway has done, for metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayStats {
    /// Messages and blob requests handed to the backend.
    pub routed: u64,
    /// Refused for a size limit.
    pub too_large: u64,
    /// Refused by the early-data rule.
    pub too_early: u64,
    /// Refused by the connection's bookkeeping.
    pub bookkeeping: u64,
    /// Refused by a check.
    pub checks: u64,
    /// Refused by the backend, mostly for a full queue.
    pub backend: u64,
    /// Pushes and notices dropped because their subscription was unknown.
    pub dropped: u64,
}

/// One subscription a connection holds.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sub {
    key: Bytes,
    /// An unsubscribe for it has been queued.
    ending: bool,
}

/// What the gateway keeps for one connection.
#[derive(Clone, Debug)]
pub struct ConnState {
    info: ConnInfo,
    subs: BTreeMap<RequestId, Sub>,
    in_flight: usize,
    closed: bool,
}

impl ConnState {
    /// The state of a new connection.
    pub fn new(info: ConnInfo) -> ConnState {
        ConnState {
            info,
            subs: BTreeMap::new(),
            in_flight: 0,
            closed: false,
        }
    }

    /// What is known about the connection.
    pub fn info(&self) -> &ConnInfo {
        &self.info
    }

    /// Changes what is known about the connection, for example once a
    /// handshake has chosen a protocol.
    pub fn info_mut(&mut self) -> &mut ConnInfo {
        &mut self.info
    }

    /// The connection's id.
    pub fn id(&self) -> u64 {
        self.info.id
    }

    /// How many subscriptions the connection holds.
    pub fn subscriptions(&self) -> usize {
        self.subs.len()
    }

    /// How many of its requests are waiting for an answer.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Whether the connection has been closed.
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

/// The gateway of one edge core.
pub struct Gateway<B: Backend> {
    backend: B,
    checks: Checks,
    limits: Limits,
    now: Nanos,
    wall: Timestamp,
    stats: GatewayStats,
}

impl<B: Backend> Gateway<B> {
    /// A gateway in front of `backend`.
    pub fn new(backend: B, checks: Checks, limits: Limits) -> Gateway<B> {
        Gateway {
            backend,
            checks,
            limits,
            now: 0,
            wall: Timestamp::default(),
            stats: GatewayStats::default(),
        }
    }

    /// The backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The backend, to change.
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// The limits.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// What the gateway has done so far.
    pub fn stats(&self) -> &GatewayStats {
        &self.stats
    }

    /// Sets the time the checks see and `wall` reports. The owner calls this
    /// before each round of work.
    pub fn set_time(&mut self, now: Nanos, wall: Timestamp) {
        self.now = now;
        self.wall = wall;
    }

    /// The gateway as one connection's carrier sees it.
    pub fn conn<'a>(&'a mut self, state: &'a mut ConnState) -> ConnGate<'a, B> {
        ConnGate {
            gateway: self,
            state,
        }
    }

    /// Takes a reply or a push on its way to a connection, and says whether
    /// the carrier should be given it.
    ///
    /// A push or a lag notice for a subscription the connection does not
    /// hold is dropped. A reply that ends a subscription removes it.
    pub fn outgoing(&mut self, state: &mut ConnState, out: &Outbound) -> bool {
        let is_answer = !matches!(out.reply, Reply::Push { .. } | Reply::Lagged { .. });
        if is_answer {
            state.in_flight = state.in_flight.saturating_sub(1);
        }
        match state.subs.get(&out.request) {
            Some(_) => {
                if !matches!(out.reply, Reply::Subscribed { .. } | Reply::Push { .. }) {
                    state.subs.remove(&out.request);
                }
                true
            }
            None if is_answer => true,
            None => {
                self.stats.dropped += 1;
                false
            }
        }
    }

    /// Takes the notice that a subscription ended without the client asking:
    /// the partition stopped or the server is shutting down. Returns what to
    /// give the carrier, a refusal of the subscribe, if the connection still
    /// holds the subscription.
    pub fn ended(
        &mut self,
        state: &mut ConnState,
        request: RequestId,
        refusal: Refusal,
    ) -> Option<Outbound> {
        if state.subs.remove(&request).is_some() {
            Some(Outbound {
                request,
                reply: Reply::Refused(refusal),
            })
        } else {
            self.stats.dropped += 1;
            None
        }
    }

    /// The connection has closed. Every subscription it held is dropped.
    pub fn closed(&mut self, state: &mut ConnState) {
        if state.closed {
            return;
        }
        state.closed = true;
        let id = state.info.id;
        for (request, sub) in std::mem::take(&mut state.subs) {
            self.backend.drop_subscription(id, request, sub.key);
        }
    }

    fn refuse_size(&mut self, what: &str, len: usize, max: usize) -> Result<(), Refusal> {
        if len > max {
            self.stats.too_large += 1;
            return Err(Refusal::new(
                RefusalCode::TooLarge,
                format!("the {what} is {len} bytes, more than the {max} allowed"),
            ));
        }
        Ok(())
    }

    fn submit(&mut self, state: &mut ConnState, mut message: Message) -> Result<(), Refusal> {
        if state.closed {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "the connection is closed",
            ));
        }
        let limits = &self.limits;
        let (max_name, max_key, max_payload, max_credential) = (
            limits.max_name,
            limits.max_key,
            limits.max_payload,
            limits.max_credential,
        );
        self.refuse_size("name", message.name.len(), max_name)?;
        self.refuse_size("key", message.key.len(), max_key)?;
        self.refuse_size("payload", message.payload.len(), max_payload)?;
        self.refuse_size("credential", message.credential.len(), max_credential)?;

        if message.early && !message.safe_to_repeat() {
            self.stats.too_early += 1;
            return Err(Refusal::new(
                RefusalCode::TooEarly,
                "this message cannot be taken as early data; send it again after the handshake",
            ));
        }

        // The connection's own bookkeeping.
        let mut ending = false;
        match message.kind {
            Kind::Subscribe => {
                if state.subs.contains_key(&message.request) {
                    self.stats.bookkeeping += 1;
                    return Err(Refusal::new(
                        RefusalCode::BadMessage,
                        "this request id is already in use for a subscription",
                    ));
                }
                if state.subs.len() >= self.limits.max_subscriptions {
                    self.stats.bookkeeping += 1;
                    return Err(Refusal::new(
                        RefusalCode::RateLimited,
                        format!(
                            "this connection already holds {} subscriptions, the most it may",
                            state.subs.len()
                        ),
                    ));
                }
            }
            Kind::Unsubscribe => match state.subs.get(&message.request) {
                None => {
                    self.stats.bookkeeping += 1;
                    return Err(Refusal::new(
                        RefusalCode::NotFound,
                        "this connection holds no subscription with that request id",
                    ));
                }
                Some(sub) if sub.key != message.key => {
                    self.stats.bookkeeping += 1;
                    return Err(Refusal::new(
                        RefusalCode::BadMessage,
                        "the key is not the one the subscription was opened with",
                    ));
                }
                Some(sub) if sub.ending => {
                    self.stats.bookkeeping += 1;
                    return Err(Refusal::new(
                        RefusalCode::BadMessage,
                        "this subscription is already being ended",
                    ));
                }
                Some(_) => ending = true,
            },
            _ => {}
        }
        if !ending && state.in_flight >= self.limits.max_in_flight {
            self.stats.bookkeeping += 1;
            let mut refusal = Refusal::overloaded(1);
            refusal.detail = format!(
                "this connection has {} requests waiting for an answer, the most it may",
                state.in_flight
            );
            return Err(refusal);
        }

        // Only a check may say who sent the message. Ending a subscription
        // the connection holds needs no check: it can only reduce work, and
        // the connection has shown it holds the subscription.
        message.principal = Bytes::new();
        message.tenant = Bytes::new();
        if !ending {
            let ctx = CheckCtx {
                conn: &state.info,
                now: self.now,
                wall: self.wall,
            };
            if let Verdict::Refuse(refusal) = self.checks.run(&mut message, &ctx) {
                self.stats.checks += 1;
                return Err(refusal);
            }
        }

        if let Some(after) = message.after {
            let owner = self.backend.partition_of(&message.key);
            if after.partition != owner {
                self.stats.bookkeeping += 1;
                return Err(Refusal::new(
                    RefusalCode::BadMessage,
                    format!(
                        "the position is in partition {}, but the key belongs to partition {owner}",
                        after.partition
                    ),
                ));
            }
        }

        let kind = message.kind;
        let request = message.request;
        let key = message.key.clone();
        if let Err(refusal) = self.backend.route(state.info.id, message) {
            self.stats.backend += 1;
            return Err(refusal);
        }
        self.stats.routed += 1;
        // An unsubscribe is answered under the subscribe's request id, which
        // is already counted.
        if !ending {
            state.in_flight += 1;
        }
        match kind {
            Kind::Subscribe => {
                state.subs.insert(request, Sub { key, ending: false });
            }
            Kind::Unsubscribe => {
                if let Some(sub) = state.subs.get_mut(&request) {
                    sub.ending = true;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn blob_admitted(&mut self, state: &mut ConnState) -> Result<(), Refusal> {
        if state.closed {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "the connection is closed",
            ));
        }
        if state.in_flight >= self.limits.max_in_flight {
            self.stats.bookkeeping += 1;
            return Err(Refusal::overloaded(1));
        }
        Ok(())
    }
}

/// One connection's view of the gateway: what its carrier is given as
/// [`Dispatch`].
pub struct ConnGate<'a, B: Backend> {
    gateway: &'a mut Gateway<B>,
    state: &'a mut ConnState,
}

impl<B: Backend> ConnGate<'_, B> {
    /// The connection's state.
    pub fn state(&self) -> &ConnState {
        self.state
    }
}

impl<B: Backend> Dispatch for ConnGate<'_, B> {
    fn submit(&mut self, message: Message) -> Result<(), Refusal> {
        self.gateway.submit(self.state, message)
    }

    fn store_blob(&mut self, request: RequestId, data: Bytes) -> Result<(), Refusal> {
        let max = self.gateway.limits.max_blob;
        self.gateway.refuse_size("blob", data.len(), max)?;
        self.gateway.blob_admitted(self.state)?;
        if let Err(refusal) = self
            .gateway
            .backend
            .store_blob(self.state.info.id, request, data)
        {
            self.gateway.stats.backend += 1;
            return Err(refusal);
        }
        self.gateway.stats.routed += 1;
        self.state.in_flight += 1;
        Ok(())
    }

    fn load_blob(&mut self, request: RequestId, blob: BlobRef) -> Result<(), Refusal> {
        let max = self.gateway.limits.max_blob;
        self.gateway
            .refuse_size("blob", usize::try_from(blob.len).unwrap_or(usize::MAX), max)?;
        self.gateway.blob_admitted(self.state)?;
        if let Err(refusal) = self
            .gateway
            .backend
            .load_blob(self.state.info.id, request, blob)
        {
            self.gateway.stats.backend += 1;
            return Err(refusal);
        }
        self.gateway.stats.routed += 1;
        self.state.in_flight += 1;
        Ok(())
    }

    fn wall(&self) -> Timestamp {
        self.gateway.wall
    }
}
