//! The gateway proper: what every message passes through on its way from a
//! carrier to the engine, and what every reply passes through on its way back.
//!
//! For each message, in this order:
//!
//! 1. the size limits;
//! 2. the early-data rule: a message that arrived as early data is taken only
//!    if handling it twice has the same effect as handling it once;
//! 3. the connection's own bookkeeping: how many requests it has open, how
//!    many subscriptions it holds, whether the request id is that of one of
//!    them, whether the id of a subscribe is above every id the connection
//!    has sent, and whether an unsubscribe names one of them;
//! 4. the check slots, after the principal and the tenant have been cleared,
//!    so only a check can set them, and then the size limits again, with
//!    room for [`MAX_KEY_PREFIX`] more bytes in the key, since a check may
//!    have rewritten it: the backend never sees a key longer than
//!    [`Limits::max_key`] plus that;
//! 5. a position to read after, or to catch a subscription up from, must
//!    come from the partition that owns the key;
//! 6. for a subscribe, room in the server's budget for the keys the
//!    subscription keeps;
//! 7. the backend, which queues the message for its partition.
//!
//! A request to store or load a blob passes the size limits, the
//! connection's bookkeeping and the check slots too, as a command named
//! [`BLOB_STORE`] or a query named [`BLOB_LOAD`], carrying any key the carrier
//! set on the blob message (empty by default, up to [`Limits::max_key`]) and,
//! for [`BLOB_LOAD`], the canonical blob id (`<hex>-<len>`) as the payload.
//! The early-data rule takes a load, which is a read, and refuses a store:
//! storing the same bytes again holds them once, but each replay would write
//! them and read them back again.
//!
//! Every step runs in memory and returns at once. A refusal is returned to
//! the carrier, and nothing is queued.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use zr_core::{
    BlobRef, IdemDomain, IdemKey, Nanos, PartitionId, PartitionRule, Refusal, RefusalCode,
    Timestamp,
};

use crate::budget::{Budget, Charge};
use crate::carrier::{Dispatch, SharedCredential};
use crate::check::{CheckCtx, Checks, Ends, Grant, Hold, Revoke, Taken, Verdict};
use crate::conn::{ConnInfo, Transport, VerifiedName};
use crate::message::{BLOB_LOAD, BLOB_STORE, Kind, Message, Outbound, Reply, RequestId};

/// Where admitted messages go: in a server, the queues to the partitions.
///
/// Every method returns at once.
pub trait Backend {
    /// The partition that owns `key`.
    fn partition_of(&self, key: &[u8]) -> PartitionId;

    /// The partition rule that turns a routing key into its placement key.
    ///
    /// The default is [`PartitionRule::WholeKey`].
    fn partition_rule(&self) -> PartitionRule {
        PartitionRule::WholeKey
    }

    /// The idempotency key that `input`, carried by the protocol `domain`,
    /// gives: derived as [`IdemDeriver::derive`](zr_core::IdemDeriver::derive)
    /// derives it with the deployment's routing seed, which the backend
    /// holds and never hands out. The gateway asks for one for each message
    /// with an [`IdemInput`](crate::IdemInput).
    fn derive_idem(&self, domain: IdemDomain, input: &[u8]) -> IdemKey;

    /// Queues a message that passed every step for the partition that owns
    /// its key. Its outcome comes back later, carrying `conn` and the
    /// message's request id.
    fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal>;

    /// Queues a subscribe that passed every step, to be judged by
    /// [`App::admit`](zr_core::App::admit) on the partition thread as the
    /// caller [`Message::principal`] names: the principal the check slots
    /// set, or the empty caller if none did. The gateway hands every
    /// subscribe here, never to [`Backend::route`]; a backend that puts a
    /// network subscribe in place without judging it lets a client that
    /// sent no credential past `App::admit`.
    ///
    /// The default forwards `message` to [`Backend::route`] so existing
    /// backends continue to compile unchanged.
    fn subscribe_as(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
        self.route(conn, message)
    }

    /// Ends a subscription without an answer, because its connection is gone.
    fn drop_subscription(&mut self, conn: u64, request: RequestId, key: Bytes);

    /// Queues a blob to be stored for `tenant`, the tenant the checks gave
    /// the request, which is empty if none did. A store that keeps blobs
    /// apart by tenant names it in the tenant's space.
    fn store_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal>;

    /// Queues a blob to be loaded for `tenant`, the tenant the checks gave
    /// the request, which is empty if none did.
    fn load_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal>;

    /// Requests that connection `conn` be handed over to `partition`'s serving
    /// thread. The default refuses with [`RefusalCode::Unsupported`].
    fn attach(&mut self, conn: u64, partition: PartitionId) -> Result<(), Refusal> {
        let _ = (conn, partition);
        Err(Refusal::new(
            RefusalCode::Unsupported,
            "partition-affine connections are not enabled",
        ))
    }

    /// Number of partitions to advertise in a native hello when not already
    /// configured on the carrier. The default returns `None`.
    fn partitions(&self) -> Option<u32> {
        None
    }

    /// Whether the host offers the partition-affine capability in the native
    /// hello. The default returns `false`.
    fn supports_attach(&self) -> bool {
        false
    }
}

/// The most bytes the checks may put in front of a routing key: room for a
/// tenant name of up to 255 bytes and the byte between it and the key, the
/// form a tenant check gives a key when it isolates keys.
///
/// The gateway measures a message again after its checks, which may have
/// rewritten its key, and refuses it `TooLarge` if the key is now longer
/// than [`Limits::max_key`] plus this. So the backend is never given a key
/// longer than `max_key + MAX_KEY_PREFIX` bytes, whatever the checks do.
pub const MAX_KEY_PREFIX: usize = 256;

/// The gateway's limits. A message over any of them is refused `TooLarge`,
/// and a connection over one of its counts is refused before anything is
/// queued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The longest command, query or signal name, in bytes.
    pub max_name: usize,
    /// The longest routing key a client may send, in bytes. The checks may
    /// lengthen it by up to [`MAX_KEY_PREFIX`] bytes, for a tenant, before
    /// it is routed.
    pub max_key: usize,
    /// The largest payload, in bytes.
    pub max_payload: usize,
    /// The longest credential, in bytes.
    pub max_credential: usize,
    /// The largest blob, in bytes.
    pub max_blob: usize,
    /// The most requests one connection may have waiting for an answer.
    ///
    /// A connection counts what waits in 32 bits: this and
    /// [`Limits::max_subscriptions`] together, since an unsubscribe is
    /// taken past this limit, may be no more than `u32::MAX`.
    pub max_in_flight: usize,
    /// The most subscriptions one connection may hold.
    pub max_subscriptions: usize,
}

impl Limits {
    /// Whether a connection's count of what waits fits in 32 bits:
    /// `max_in_flight + max_subscriptions` is no more than `u32::MAX`.
    pub fn counts_in_32_bits(&self) -> bool {
        self.max_in_flight
            .checked_add(self.max_subscriptions)
            .is_some_and(|most| most <= u32::MAX as usize)
    }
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
///
/// Its keys are kept in buffers of their own length. The key a message
/// arrives with is a part of the frame the message came in, and keeping
/// that would keep the whole frame, payload and all, for as long as the
/// subscription lasts (DX11005).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sub {
    /// The key it was made with, after the checks: a tenant check may have
    /// put the tenant in front of it.
    key: Bytes,
    /// The key the client sent, if a check changed it: see [`Sub::sent`].
    changed: Option<Bytes>,
    /// An unsubscribe for it has been queued and not answered yet.
    ending: bool,
    /// What the checks knew of the credential it was made under, if it
    /// runs out: see [`Gateway::lapsed`].
    grant: Option<Grant>,
    /// Its subscribe has been answered.
    answered: bool,
    /// Its credential has run out or been revoked while it could not be
    /// ended at once: no push for it is let through, and the answer to its
    /// subscribe, if that has yet to come, becomes the refusal.
    cut: bool,
}

impl Sub {
    /// A subscription made with `key`, by a client that sent `sent`, under
    /// a credential the checks granted `grant`.
    fn new(key: &[u8], sent: &[u8], grant: Option<Grant>) -> Sub {
        Sub {
            key: Bytes::copy_from_slice(key),
            changed: (sent != key).then(|| Bytes::copy_from_slice(sent)),
            ending: false,
            grant,
            answered: false,
            cut: false,
        }
    }

    /// The key the client sent. The client ends the subscription with it,
    /// and pushes and lag notices name it.
    fn sent(&self) -> &Bytes {
        self.changed.as_ref().unwrap_or(&self.key)
    }

    /// The bytes a subscription with these keys holds for as long as it
    /// lasts, which the server's budget is charged.
    fn held(key: &[u8], sent: &[u8]) -> usize {
        match sent == key {
            true => key.len(),
            false => key.len() + sent.len(),
        }
    }
}

/// How long a client whose subscribe the budget had no room for is asked to
/// wait before it tries again, in milliseconds. Room comes back as other
/// subscriptions end and other connections are read, neither of which is
/// quick.
const NO_ROOM_RETRY_MS: u32 = 100;

/// The refusal of a request sent under the id of a subscription the
/// connection holds.
fn id_in_use() -> Refusal {
    Refusal::new(
        RefusalCode::BadMessage,
        "this request id is already in use for a subscription",
    )
}

/// The refusal of a subscribe whose request id is not above every id the
/// connection has sent.
fn id_not_new() -> Refusal {
    Refusal::new(
        RefusalCode::BadMessage,
        "the request id of a subscribe must be greater than every request id sent before it",
    )
}

/// The refusal that ends a subscription whose credential has run out by
/// `wall`, or else been revoked or stopped being taken, as when the key it
/// was signed with is removed.
fn lapsed_refusal(grant: Grant, wall: Timestamp) -> Refusal {
    let detail = if wall >= grant.expires {
        "the credential this subscription was made under has expired"
    } else {
        "the credential this subscription was made under has been revoked or is no longer accepted"
    };
    Refusal::new(RefusalCode::Unauthorized, detail)
}

/// The subscriptions the connections of one edge core hold under a
/// credential that runs out, by when it does, by its id and by its key, so
/// that a round asks one question of them all (see [`Gateway::lapsing`]),
/// and a change finds those it can end without looking at the others.
///
/// An entry is added when such a subscription is made and taken away when
/// it ends, in whatever way, so the table holds no more than the
/// subscriptions do.
#[derive(Debug)]
struct Lapses {
    /// By the time the credential is refused from.
    by_time: BTreeSet<(Timestamp, u64, RequestId)>,
    /// By the credential's id, for those that have one.
    by_id: BTreeSet<([u8; 16], u64, RequestId)>,
    /// By the key that verified the credential, for those whose grant
    /// names one.
    by_key: BTreeSet<(u32, u64, RequestId)>,
    /// Each one's grant, by connection and request, for the checks to be
    /// asked whether they still hold it after a change.
    held: BTreeMap<(u64, RequestId), Grant>,
    /// Those made under an id revoked, or a grant a check stopped holding,
    /// since the owner last took what has lapsed.
    revoked: Vec<(u64, RequestId)>,
    /// From when the owner has something to take: the start of time while
    /// `revoked` holds any, or else the earliest time in `by_time`, or the
    /// end of time when that is empty.
    due: Timestamp,
}

impl Lapses {
    fn new() -> Lapses {
        Lapses {
            by_time: BTreeSet::new(),
            by_id: BTreeSet::new(),
            by_key: BTreeSet::new(),
            held: BTreeMap::new(),
            revoked: Vec::new(),
            due: Timestamp(u64::MAX),
        }
    }

    fn refresh(&mut self) {
        self.due = if self.revoked.is_empty() {
            self.by_time
                .first()
                .map_or(Timestamp(u64::MAX), |&(at, _, _)| at)
        } else {
            Timestamp(0)
        };
    }

    fn add(&mut self, conn: u64, request: RequestId, grant: Grant) {
        self.by_time.insert((grant.expires, conn, request));
        if let Some(id) = grant.id {
            self.by_id.insert((id, conn, request));
        }
        if let Some(key) = grant.key {
            self.by_key.insert((key, conn, request));
        }
        self.held.insert((conn, request), grant);
        self.due = self.due.min(grant.expires);
    }

    fn remove(&mut self, conn: u64, request: RequestId, grant: Grant) {
        let removed = self.by_time.remove(&(grant.expires, conn, request));
        if let Some(id) = grant.id {
            self.by_id.remove(&(id, conn, request));
        }
        if let Some(key) = grant.key {
            self.by_key.remove(&(key, conn, request));
        }
        self.held.remove(&(conn, request));
        if removed && grant.expires == self.due {
            self.refresh();
        }
    }

    /// Names, as lapsed, every subscription made under the id `id`,
    /// found by it.
    fn revoke(&mut self, id: [u8; 16]) {
        let before = self.revoked.len();
        let under = self
            .by_id
            .range((id, 0, 0)..=(id, u64::MAX, RequestId::MAX))
            .map(|&(_, conn, request)| (conn, request));
        self.revoked.extend(under);
        self.named(before);
    }

    /// Names, as lapsed, every subscription whose grant `holds` no longer
    /// holds, asking about each one that holds a grant.
    fn withdraw(&mut self, holds: impl Fn(&Grant) -> bool) {
        let before = self.revoked.len();
        self.revoked.extend(
            self.held
                .iter()
                .filter(|(_, grant)| !holds(grant))
                .map(|(&at, _)| at),
        );
        self.named(before);
    }

    /// Names, as lapsed, every subscription made under one of `keys` whose
    /// grant `holds` no longer holds. Only those are asked about: the
    /// others are not looked at.
    fn withdraw_keys(&mut self, keys: &[u32], holds: impl Fn(&Grant) -> bool) {
        let before = self.revoked.len();
        for &key in keys {
            let under = self
                .by_key
                .range((key, 0, 0)..=(key, u64::MAX, RequestId::MAX));
            for &(_, conn, request) in under {
                if self
                    .held
                    .get(&(conn, request))
                    .is_some_and(|grant| !holds(grant))
                {
                    self.revoked.push((conn, request));
                }
            }
        }
        self.named(before);
    }

    /// After subscriptions were named from `before` on, keeps each one
    /// named once, however many ways it lapsed, and says when the owner
    /// has something to take.
    fn named(&mut self, before: usize) {
        if self.revoked.len() > before {
            self.revoked.sort_unstable();
            self.revoked.dedup();
        }
        self.refresh();
    }

    fn take(&mut self, wall: Timestamp, out: &mut Vec<(u64, RequestId)>) {
        out.append(&mut self.revoked);
        while let Some(&(at, conn, request)) = self.by_time.first() {
            if at > wall {
                break;
            }
            self.by_time.pop_first();
            out.push((conn, request));
        }
        self.refresh();
    }
}

/// What the gateway keeps for one connection.
///
/// The keys of the subscriptions it holds are charged to the budget the
/// gateway was given, and go back as each subscription ends, when the
/// connection is closed, and when this is dropped.
#[derive(Debug)]
pub struct ConnState {
    info: ConnInfo,
    subs: BTreeMap<RequestId, Sub>,
    /// The highest request id the connection has sent, whatever became of
    /// the request: see [`ConnState::sent`].
    highest: Option<RequestId>,
    /// How many of its requests wait for an answer: at most
    /// `max_in_flight + max_subscriptions`, which [`Gateway::new`] holds
    /// to 32 bits.
    in_flight: u32,
    closed: bool,
    /// What is taken from the server's budget for the keys of the
    /// subscriptions.
    held: Charge,
}

impl ConnState {
    /// The state of a new connection.
    pub fn new(info: ConnInfo) -> ConnState {
        ConnState {
            info,
            subs: BTreeMap::new(),
            highest: None,
            in_flight: 0,
            closed: false,
            held: Charge::new(),
        }
    }

    /// Notes the id of a request the connection has sent, and says whether
    /// it is above every id the connection sent before.
    ///
    /// A subscribe is taken only under such an id. A subscription is known
    /// by its id alone, and the gateway keeps no list of the single requests
    /// that wait. Under an id that has been used, the answer to the earlier
    /// request, or a notice for an earlier subscription, may still be on its
    /// way, and would be read as the end of the new subscription while the
    /// backend holds it or goes on to make it. One number tells that no such
    /// thing can be on its way (DX11013).
    fn sent(&mut self, request: RequestId) -> bool {
        let new = self.highest.is_none_or(|highest| request > highest);
        if new {
            self.highest = Some(request);
        }
        new
    }

    /// Ends a subscription, if the connection holds it, and gives back what
    /// its keys took from the budget.
    fn end(&mut self, request: RequestId) -> Option<Sub> {
        let sub = self.subs.remove(&request)?;
        let held = Sub::held(&sub.key, sub.sent());
        self.held.shrink(self.held.bytes().saturating_sub(held));
        Some(sub)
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

    /// Updates the connection's id after moving it onto another serving table
    /// (for example, when a partition thread adopts an attached connection).
    pub fn set_id(&mut self, id: u64) {
        self.info.id = id;
    }

    /// Whether the connection is still open and has sent no request, holds no
    /// subscription, and has nothing in flight.
    pub fn is_pristine(&self) -> bool {
        !self.closed && self.highest.is_none() && self.subs.is_empty() && self.in_flight == 0
    }

    /// How many subscriptions the connection holds.
    pub fn subscriptions(&self) -> usize {
        self.subs.len()
    }

    /// How many of its requests are waiting for an answer.
    pub fn in_flight(&self) -> usize {
        self.in_flight as usize
    }

    /// Whether the connection has been closed.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// The name of the certificate the client proved at the handshake, as
    /// [`Connection::verified_name`](crate::Connection::verified_name) gave
    /// it; `None` if it proved none. It is the connection's
    /// [`ConnInfo::verified_name`], which checks see too.
    pub fn verified_name(&self) -> Option<&VerifiedName> {
        self.info.verified_name.as_deref()
    }

    /// Notes the name of the certificate the client proved, in the
    /// connection's [`ConnInfo::verified_name`]. The host calls it once,
    /// when the handshake ends, with what the connection's
    /// [`Connection::verified_name`](crate::Connection::verified_name) says.
    pub fn set_verified_name(&mut self, name: Option<VerifiedName>) {
        self.info.verified_name = name.map(Arc::new);
    }
}

/// The gateway of one edge core.
pub struct Gateway<B: Backend> {
    backend: B,
    checks: Checks,
    limits: Limits,
    budget: Budget,
    now: Nanos,
    wall: Timestamp,
    stats: GatewayStats,
    lapses: Lapses,
}

impl<B: Backend> Gateway<B> {
    /// A gateway in front of `backend`, with no budget for what connections
    /// hold: see [`Gateway::with_budget`].
    ///
    /// # Panics
    ///
    /// If `limits.max_in_flight + limits.max_subscriptions` is more than
    /// `u32::MAX`, past what a connection counts in.
    pub fn new(backend: B, checks: Checks, limits: Limits) -> Gateway<B> {
        assert!(
            limits.counts_in_32_bits(),
            "max_in_flight {} and max_subscriptions {} together are past u32::MAX",
            limits.max_in_flight,
            limits.max_subscriptions
        );
        Gateway {
            backend,
            checks,
            limits,
            budget: Budget::unlimited(),
            now: 0,
            wall: Timestamp::default(),
            stats: GatewayStats::default(),
            lapses: Lapses::new(),
        }
    }

    /// Gives the carriers `budget` to charge what their connections hold,
    /// usually a budget every edge of the server shares. The gateway
    /// charges it too, for the keys of the subscriptions each connection
    /// holds.
    pub fn with_budget(mut self, budget: Budget) -> Gateway<B> {
        self.budget = budget;
        self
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

    /// Hands `change` to the checks, between rounds of work, and returns
    /// what they did with it: see [`Checks::change`]. The checks are given
    /// the time of the round, as set by [`Gateway::set_time`].
    ///
    /// A [`Revoke`], or a [`Hold`] read back from the log, also ends every
    /// subscription the connections hold under its id, whether or not a
    /// check applied it: they are found by the id, and no check is asked
    /// about them. And the checks that
    /// applied a change say which subscriptions they may no longer hold the
    /// grant of (see [`Ends`]): every check is asked, once for each of
    /// those, whether it still holds the grant (see [`Check::holds`]), and
    /// a subscription whose grant one no longer holds ends too. With
    /// [`Ends::Keys`], those are the subscriptions whose grant names one of
    /// the keys, found by the key; with [`Ends::Any`], every subscription
    /// that holds a grant; with [`Ends::Nothing`], none. So a change costs
    /// work in proportion to the subscriptions it can end, not to all the
    /// connections hold. Those that end are named by the next call to
    /// [`Gateway::lapsed`].
    ///
    /// [`Check::holds`]: crate::Check::holds
    /// [`Revoke`]: crate::Revoke
    /// [`Hold`]: crate::Hold
    pub fn change(&mut self, change: &dyn Any) -> Taken {
        let taken = self.checks.change(change, self.wall);
        if let Some(revoke) = change.downcast_ref::<Revoke>() {
            self.lapses.revoke(revoke.id);
        } else if let Some(hold) = change.downcast_ref::<Hold>() {
            self.lapses.revoke(hold.id);
        }
        let checks = &self.checks;
        match &taken.ends {
            Ends::Nothing => {}
            Ends::Keys(keys) => self.lapses.withdraw_keys(keys, |grant| checks.holds(grant)),
            Ends::Any => self.lapses.withdraw(|grant| checks.holds(grant)),
        }
        taken
    }

    /// Whether a subscription's credential has run out by the time set
    /// last, or been revoked, since [`Gateway::lapsed`] was called. The
    /// owner asks once a round, after [`Gateway::set_time`]: it is one
    /// compare, and a round with nothing due does no other work for it.
    pub fn lapsing(&self) -> bool {
        self.wall >= self.lapses.due
    }

    /// The earliest time at which the credential of a subscription the
    /// connections hold runs out, if any does: an owner that sleeps
    /// between rounds wakes for it.
    pub fn next_lapse(&self) -> Option<Timestamp> {
        self.lapses.by_time.first().map(|&(at, _, _)| at)
    }

    /// Adds to `out` the subscriptions whose credential has run out by the
    /// time set last, or been revoked, as each one's connection and
    /// request id, and forgets them here. The owner ends each one with
    /// [`Gateway::lapse`].
    pub fn lapsed(&mut self, out: &mut Vec<(u64, RequestId)>) {
        self.lapses.take(self.wall, out);
    }

    /// Ends the subscription `request` of `state`, which
    /// [`Gateway::lapsed`] named, because its credential has run out or
    /// been revoked. Returns what to give the carrier: a refusal of the
    /// subscribe that says which, `Unauthorized`. The partition is told to
    /// drop the subscription.
    ///
    /// While an unsubscribe for it waits for its answer, nothing is
    /// returned and the subscription stays until that answer, as with
    /// [`Gateway::ended`], but no push for it reaches the carrier from now
    /// on. While its subscribe waits for its answer, nothing is returned
    /// either: that answer, when it comes, is turned into the refusal, so
    /// that the client is told once. Nothing is returned for a subscription
    /// the connection does not hold, or one made under nothing that runs
    /// out.
    pub fn lapse(&mut self, state: &mut ConnState, request: RequestId) -> Option<Outbound> {
        let sub = state.subs.get_mut(&request)?;
        let grant = sub.grant?;
        if sub.ending || !sub.answered {
            sub.cut = true;
            return None;
        }
        let sub = self.end(state, request)?;
        self.backend
            .drop_subscription(state.info.id, request, sub.key);
        Some(Outbound {
            request,
            reply: Reply::Refused(lapsed_refusal(grant, self.wall)),
            promised: None,
        })
    }

    /// Ends a subscription, if the connection holds it, and forgets it in
    /// the table of credentials that run out.
    fn end(&mut self, state: &mut ConnState, request: RequestId) -> Option<Sub> {
        let sub = state.end(request)?;
        if let Some(grant) = sub.grant {
            self.lapses.remove(state.info.id, request, grant);
        }
        Some(sub)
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
    /// hold is dropped. One for a subscription it holds is given the key the
    /// client sent, if a check rewrote it.
    ///
    /// A subscription is removed only by a reply that ends it: a lag notice,
    /// the answer to its unsubscribe, or a refusal. Any other reply under
    /// its id answers a request the client sent under that id before it
    /// subscribed, and leaves the subscription alone (DX11001).
    ///
    /// A refusal ends the subscription whatever it answers, since the
    /// client reads it so. With an unsubscribe waiting, the backend holds
    /// the subscription no longer: it refuses an unsubscribe only once it
    /// has let go of its subscriptions (DX11003). With none waiting, the
    /// refusal answers the subscribe, or a request sent under the same id
    /// before it, and the gateway cannot tell which. The backend is told to
    /// drop the subscription, in case it has put it in place or is about to
    /// (DX11004).
    pub fn outgoing(&mut self, state: &mut ConnState, out: &mut Outbound) -> bool {
        let is_answer = !matches!(out.reply, Reply::Push { .. } | Reply::Lagged { .. });
        if is_answer {
            state.in_flight = state.in_flight.saturating_sub(1);
        }
        let Some(sub) = state.subs.get_mut(&out.request) else {
            if !is_answer {
                self.stats.dropped += 1;
            }
            return is_answer;
        };
        if sub.cut {
            // Its credential has run out or been revoked: nothing more
            // reaches the client but what ends it.
            match &out.reply {
                Reply::Push { .. } => {
                    self.stats.dropped += 1;
                    return false;
                }
                Reply::Subscribed { .. } if !sub.ending => {
                    if let Some(grant) = sub.grant {
                        out.reply = Reply::Refused(lapsed_refusal(grant, self.wall));
                    }
                }
                _ => {}
            }
        }
        if let Reply::Push { topic, .. } | Reply::Lagged { topic, .. } = &mut out.reply
            && *topic == sub.key
        {
            *topic = sub.sent().clone();
        }
        let ends = match &out.reply {
            Reply::Lagged { .. } | Reply::Refused(_) => true,
            Reply::Unsubscribed => sub.ending,
            Reply::Subscribed { .. } => {
                sub.answered = true;
                false
            }
            Reply::Push { .. }
            | Reply::Accepted { .. }
            | Reply::Rejected { .. }
            | Reply::Answer { .. }
            | Reply::Signalled
            | Reply::BlobStored { .. }
            | Reply::Blob { .. } => false,
            Reply::Durable { .. }
            | Reply::Boundaries { .. }
            | Reply::Withheld { .. }
            | Reply::ReplyErased { .. } => false,
        };
        if ends
            && let Some(sub) = self.end(state, out.request)
            && matches!(out.reply, Reply::Refused(_))
            && !sub.ending
        {
            self.backend
                .drop_subscription(state.info.id, out.request, sub.key);
        }
        true
    }

    /// Takes the notice that a subscription ended without the client asking:
    /// the partition stopped or stepped down, or the server is shutting
    /// down. Returns what to give the carrier, a refusal of the subscribe,
    /// if the connection still holds the subscription. The notice answers no
    /// request, so the count of requests waiting stays as it is.
    ///
    /// While an unsubscribe for the subscription waits for its answer,
    /// nothing is returned and the subscription stays. The answer to the
    /// unsubscribe, which a partition that has let go of its subscriptions
    /// refuses, is the one thing the client is told, and it ends the
    /// subscription here (DX11003).
    pub fn ended(
        &mut self,
        state: &mut ConnState,
        request: RequestId,
        refusal: Refusal,
    ) -> Option<Outbound> {
        match state.subs.get(&request) {
            Some(sub) if sub.ending => None,
            Some(_) => {
                self.end(state, request);
                Some(Outbound {
                    request,
                    reply: Reply::Refused(refusal),
                    promised: None,
                })
            }
            None => {
                self.stats.dropped += 1;
                None
            }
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
            if let Some(grant) = sub.grant {
                self.lapses.remove(id, request, grant);
            }
            self.backend.drop_subscription(id, request, sub.key);
        }
        state.held.shrink(0);
    }

    /// Gives a command that carries what its idempotency key is derived
    /// from the key the backend derives, and drops what it came from, before
    /// the checks or anything else see the message: from here on it holds a
    /// key or none, as a message from a native client does. A key the
    /// message carries already is kept.
    fn derive_idem(&self, message: &mut Message) {
        if let Some(given) = message.idem_input.take()
            && message.idem.is_none()
            && message.kind == Kind::Command
        {
            message.idem = Some(self.backend.derive_idem(given.domain, &given.input));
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

    /// Measures a message again after the checks, which may have rewritten
    /// its key, with room in the key for a tenant in front of it.
    fn refuse_checked_size(&mut self, message: &Message) -> Result<(), Refusal> {
        let limits = &self.limits;
        let sizes = [
            ("name", message.name.len(), limits.max_name),
            (
                "key",
                message.key.len(),
                limits.max_key.saturating_add(MAX_KEY_PREFIX),
            ),
            ("payload", message.payload.len(), limits.max_payload),
            (
                "credential",
                message.credential.len(),
                limits.max_credential,
            ),
        ];
        for (what, len, max) in sizes {
            if len > max {
                self.stats.too_large += 1;
                return Err(Refusal::new(
                    RefusalCode::TooLarge,
                    format!(
                        "the {what} is {len} bytes after the checks, more than the {max} allowed"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Takes a message for the gateway. A message sent with a batch's
    /// shared credential comes with `shared`, which keeps what the checks
    /// that look at nothing but the credential decided.
    fn submit(
        &mut self,
        state: &mut ConnState,
        mut message: Message,
        shared: Option<&mut SharedCredential>,
    ) -> Result<(), Refusal> {
        if state.closed {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "the connection is closed",
            ));
        }
        // Noted before anything can refuse the message: a request that was
        // refused has used its id too.
        let new_id = state.sent(message.request);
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
        self.derive_idem(&mut message);

        if message.early && !message.safe_to_repeat() {
            self.stats.too_early += 1;
            return Err(Refusal::new(
                RefusalCode::TooEarly,
                "this message cannot be taken as early data; send it again after the handshake",
            ));
        }

        // The connection's own bookkeeping. Only subscriptions retain the key
        // the client sent (a check may rewrite it before routing).
        let sent = if message.kind == Kind::Subscribe {
            message.key.clone()
        } else {
            Bytes::new()
        };
        let mut ending = None;
        match message.kind {
            Kind::Unsubscribe => match state.subs.get(&message.request) {
                None => {
                    self.stats.bookkeeping += 1;
                    return Err(Refusal::new(
                        RefusalCode::NotFound,
                        "this connection holds no subscription with that request id",
                    ));
                }
                Some(sub) if *sub.sent() != message.key => {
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
                Some(sub) => ending = Some(sub.key.clone()),
            },
            kind => {
                // The id of a subscription names it until it has ended: its
                // pushes carry the id, and so does the reply that ends it.
                // Only its unsubscribe may be sent under it (DX11001).
                if state.subs.contains_key(&message.request) {
                    self.stats.bookkeeping += 1;
                    return Err(id_in_use());
                }
                // And a subscription is given no id that anything sent
                // before it could still be answered under (DX11013).
                if kind == Kind::Subscribe && !new_id {
                    self.stats.bookkeeping += 1;
                    return Err(id_not_new());
                }
                if kind == Kind::Subscribe && state.subs.len() >= self.limits.max_subscriptions {
                    self.stats.bookkeeping += 1;
                    return Err(Refusal::new(
                        RefusalCode::RateLimited,
                        "this connection has reached its subscription limit",
                    ));
                }
            }
        }
        // An unsubscribe is taken even from a connection at its limit, since
        // it can only reduce work. At most one can wait per subscription, so
        // the count stays under `max_in_flight + max_subscriptions`.
        if ending.is_none() && state.in_flight as usize >= self.limits.max_in_flight {
            self.stats.bookkeeping += 1;
            let mut refusal = Refusal::overloaded(1);
            refusal.detail = "this connection has reached its in-flight request limit".into();
            return Err(refusal);
        }

        // Only a check may say who sent the message. Ending a subscription
        // the connection holds needs no check: it can only reduce work, and
        // the connection has shown it holds the subscription.
        message.principal = Bytes::new();
        message.tenant = Bytes::new();
        message.background_catch_up = false;
        // What the checks know of the credential a subscription is made
        // under, if it runs out.
        let mut grant = None;
        if let Some(key) = ending {
            // The unsubscribe goes under the key the subscription was made
            // with.
            message.key = key;
        } else {
            let ctx = CheckCtx {
                conn: &state.info,
                now: self.now,
                wall: self.wall,
            };
            let subscribe = message.kind == Kind::Subscribe;
            let verdict = match shared {
                Some(shared) => {
                    let verdict = self.checks.run_shared(&mut message, &ctx, shared);
                    if subscribe && verdict == Verdict::Pass {
                        grant = self.checks.grant_shared(shared);
                    }
                    verdict
                }
                None => {
                    let verdict = self.checks.run(&mut message, &ctx);
                    if subscribe && verdict == Verdict::Pass {
                        grant = self.checks.grant();
                    }
                    verdict
                }
            };
            if let Verdict::Refuse(refusal) = verdict {
                self.stats.checks += 1;
                return Err(refusal);
            }
        }
        // A check may have lengthened the key: the backend is given none
        // longer than the documented bound.
        self.refuse_checked_size(&message)?;

        if matches!(
            message.kind,
            Kind::Command | Kind::Query | Kind::Signal | Kind::Subscribe
        ) && let Err(why) = self.backend.partition_rule().placement_key(&message.key)
        {
            self.stats.bookkeeping += 1;
            return Err(Refusal::new(RefusalCode::BadMessage, why.to_string()));
        }

        if let Some(after) = message.after_position() {
            // Refused as the partition refuses a position it has not
            // reached, naming neither partition: the key may have been
            // rewritten for a tenant, and its partition is no business of
            // the client's.
            if after.partition != self.backend.partition_of(&message.key) {
                self.stats.bookkeeping += 1;
                return Err(Refusal::no_such_position());
            }
        }

        let kind = message.kind;
        let request = message.request;
        let key = if kind == Kind::Subscribe {
            message.key.clone()
        } else {
            Bytes::new()
        };
        // A subscription lasts as long as the client likes, so what is kept
        // for it is charged to the server's budget, and a subscribe the
        // budget has no room for is refused before anything is queued
        // (DX11005).
        let held = match kind {
            Kind::Subscribe => Sub::held(&key, &sent),
            _ => 0,
        };
        if held > 0 && !state.held.hold(&self.budget, state.held.bytes() + held) {
            self.stats.bookkeeping += 1;
            let mut refusal = Refusal::overloaded(NO_ROOM_RETRY_MS);
            refusal.detail = "the server has no room to keep another subscription".into();
            return Err(refusal);
        }
        // Every subscribe is put to `App::admit`, the one a check named no
        // principal for as the empty caller.
        let routed = if kind == Kind::Subscribe {
            self.backend.subscribe_as(state.info.id, message)
        } else {
            self.backend.route(state.info.id, message)
        };
        if let Err(refusal) = routed {
            state.held.shrink(state.held.bytes() - held);
            self.stats.backend += 1;
            return Err(refusal);
        }
        self.stats.routed += 1;
        // Every request is answered once. A subscribe is answered by
        // `Subscribed` or a refusal, and its unsubscribe, under the same
        // request id, by `Unsubscribed` or a refusal of its own.
        state.in_flight += 1;
        match kind {
            Kind::Subscribe => {
                state.subs.insert(request, Sub::new(&key, &sent, grant));
                if let Some(grant) = grant {
                    self.lapses.add(state.info.id, request, grant);
                }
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

    /// Runs the connection's bookkeeping and checks for a blob request, as a
    /// message of `kind` named `name`. A key set on a blob message is kept
    /// (up to [`Limits::max_key`]); a message carrying another name has its
    /// key cleared. For a load (`blob` is `Some`), the payload is set to the
    /// canonical `<hex>-<len>` blob id; for a store it is empty. Returns the
    /// request id and the tenant the checks gave it.
    fn blob_admitted(
        &mut self,
        state: &mut ConnState,
        mut ask: Message,
        kind: Kind,
        name: &'static str,
        blob: Option<BlobRef>,
        shared: Option<&mut SharedCredential>,
    ) -> Result<(RequestId, Bytes), Refusal> {
        if state.closed {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "the connection is closed",
            ));
        }
        let max_credential = self.limits.max_credential;
        let max_key = self.limits.max_key;
        self.refuse_size("credential", ask.credential.len(), max_credential)?;
        if ask.name.as_ref() != name.as_bytes() {
            ask.key = Bytes::new();
        }
        self.refuse_size("key", ask.key.len(), max_key)?;
        if state.subs.contains_key(&ask.request) {
            self.stats.bookkeeping += 1;
            return Err(id_in_use());
        }
        if state.in_flight as usize >= self.limits.max_in_flight {
            self.stats.bookkeeping += 1;
            return Err(Refusal::overloaded(1));
        }
        ask.kind = kind;
        ask.name = Bytes::from_static(name.as_bytes());
        ask.payload = match blob {
            Some(blob) => Bytes::from(format!("{}-{}", blob.hex(), blob.len)),
            None => Bytes::new(),
        };
        ask.idem = None;
        ask.idem_input = None;
        ask.after = None;
        ask.principal = Bytes::new();
        ask.tenant = Bytes::new();
        ask.background_catch_up = false;
        let ctx = CheckCtx {
            conn: &state.info,
            now: self.now,
            wall: self.wall,
        };
        let verdict = match shared {
            Some(shared) => self.checks.run_shared(&mut ask, &ctx, shared),
            None => self.checks.run(&mut ask, &ctx),
        };
        if let Verdict::Refuse(refusal) = verdict {
            self.stats.checks += 1;
            return Err(refusal);
        }
        Ok((ask.request, ask.tenant))
    }

    /// Runs the size limits and the checks for a message that is judged
    /// and not sent on: no bookkeeping, nothing queued (DX11604). Returns
    /// the principal and the tenant the checks left on it.
    fn judged(
        &mut self,
        state: &ConnState,
        message: Message,
    ) -> Result<crate::carrier::Judged, Refusal> {
        self.judged_by(state, message, None)
    }

    /// Runs the size limits and the checks for a message that is judged
    /// and not sent on, as [`Gateway::judged`] does: every check, or, for
    /// the head of a request, only those that say who sent it and whether
    /// it may, keeping in `head` what those that look at nothing but the
    /// credential decided (see [`Dispatch::judge_head`]).
    fn judged_by(
        &mut self,
        state: &ConnState,
        mut message: Message,
        head: Option<&mut SharedCredential>,
    ) -> Result<crate::carrier::Judged, Refusal> {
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
        self.derive_idem(&mut message);
        // Only a check may say who sent the message.
        message.principal = Bytes::new();
        message.tenant = Bytes::new();
        message.background_catch_up = false;
        let ctx = CheckCtx {
            conn: &state.info,
            now: self.now,
            wall: self.wall,
        };
        let verdict = match head {
            None => self.checks.run(&mut message, &ctx),
            Some(head) => self.checks.run_head(&mut message, &ctx, head),
        };
        if let Verdict::Refuse(refusal) = verdict {
            self.stats.checks += 1;
            return Err(refusal);
        }
        self.refuse_checked_size(&message)?;
        Ok(crate::carrier::Judged {
            principal: message.principal,
            tenant: message.tenant,
        })
    }

    /// Validates connection state and forwards a partition attach request to
    /// the backend.
    fn attach(&mut self, state: &mut ConnState, partition: PartitionId) -> Result<(), Refusal> {
        if state.closed {
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "the connection is closed",
            ));
        }
        if !state.is_pristine() {
            self.stats.bookkeeping += 1;
            return Err(Refusal::new(
                RefusalCode::BadMessage,
                "attach must precede the connection's first request",
            ));
        }
        if state.info.transport == Transport::Quic {
            return Err(Refusal::new(
                RefusalCode::Unsupported,
                "only TCP connections may attach to a partition",
            ));
        }
        if let Err(refusal) = self.backend.attach(state.info.id, partition) {
            self.stats.backend += 1;
            return Err(refusal);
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

    /// Stores a blob, with what the checks decided at the head of its
    /// request where there is that.
    fn store_blob_with(
        &mut self,
        ask: Message,
        data: Bytes,
        shared: Option<&mut SharedCredential>,
    ) -> Result<(), Refusal> {
        self.state.sent(ask.request);
        let max = self.gateway.limits.max_blob;
        self.gateway.refuse_size("blob", data.len(), max)?;
        if ask.early {
            self.gateway.stats.too_early += 1;
            return Err(Refusal::new(
                RefusalCode::TooEarly,
                "a blob cannot be stored from early data; send it again after the handshake",
            ));
        }
        let (request, tenant) =
            self.gateway
                .blob_admitted(self.state, ask, Kind::Command, BLOB_STORE, None, shared)?;
        if let Err(refusal) =
            self.gateway
                .backend
                .store_blob(self.state.info.id, request, tenant, data)
        {
            self.gateway.stats.backend += 1;
            return Err(refusal);
        }
        self.gateway.stats.routed += 1;
        self.state.in_flight += 1;
        Ok(())
    }
}

impl<B: Backend> Dispatch for ConnGate<'_, B> {
    fn submit(&mut self, message: Message) -> Result<(), Refusal> {
        self.gateway.submit(self.state, message, None)
    }

    fn submit_shared(
        &mut self,
        mut message: Message,
        shared: &mut SharedCredential,
    ) -> Result<(), Refusal> {
        if message.credential.is_empty() {
            message.credential = shared.credential().clone();
        } else if message.credential != *shared.credential() {
            return self.gateway.submit(self.state, message, None);
        }
        self.gateway.submit(self.state, message, Some(shared))
    }

    fn store_blob(&mut self, ask: Message, data: Bytes) -> Result<(), Refusal> {
        self.store_blob_with(ask, data, None)
    }

    fn store_blob_shared(
        &mut self,
        ask: Message,
        data: Bytes,
        shared: &mut SharedCredential,
    ) -> Result<(), Refusal> {
        let shared = (ask.credential == *shared.credential()).then_some(shared);
        self.store_blob_with(ask, data, shared)
    }

    fn load_blob(&mut self, ask: Message, blob: BlobRef) -> Result<(), Refusal> {
        self.state.sent(ask.request);
        let max = self.gateway.limits.max_blob;
        self.gateway
            .refuse_size("blob", usize::try_from(blob.len).unwrap_or(usize::MAX), max)?;
        let (request, tenant) = self.gateway.blob_admitted(
            self.state,
            ask,
            Kind::Query,
            BLOB_LOAD,
            Some(blob),
            None,
        )?;
        if let Err(refusal) =
            self.gateway
                .backend
                .load_blob(self.state.info.id, request, tenant, blob)
        {
            self.gateway.stats.backend += 1;
            return Err(refusal);
        }
        self.gateway.stats.routed += 1;
        self.state.in_flight += 1;
        Ok(())
    }

    fn drop_subscription(&mut self, request: RequestId) {
        if let Some(sub) = self.gateway.end(self.state, request) {
            let id = self.state.info.id;
            self.gateway.backend.drop_subscription(id, request, sub.key);
        }
    }

    fn wall(&self) -> Timestamp {
        self.gateway.wall
    }

    fn budget(&self) -> &Budget {
        &self.gateway.budget
    }

    fn judge(&mut self, message: Message) -> Result<(), Refusal> {
        self.gateway.judged(self.state, message).map(|_| ())
    }

    fn judge_head(&mut self, message: Message) -> Result<SharedCredential, Refusal> {
        let mut head = SharedCredential::new(message.credential.clone());
        self.gateway
            .judged_by(self.state, message, Some(&mut head))
            .map(|_| head)
    }

    fn judge_caller(
        &mut self,
        message: Message,
    ) -> Result<Option<crate::carrier::Judged>, Refusal> {
        self.gateway.judged(self.state, message).map(Some)
    }

    fn attach(&mut self, partition: PartitionId) -> Result<(), Refusal> {
        self.gateway.attach(self.state, partition)
    }

    fn partitions(&self) -> Option<u32> {
        self.gateway.backend.partitions()
    }

    fn supports_attach(&self) -> bool {
        self.gateway.backend.supports_attach()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{Check, Slot};

    #[derive(Default)]
    struct SpyBackend {
        routed: Vec<(u64, Message)>,
        subscribed_as: Vec<(u64, Message)>,
        refuse_subscribe: Option<Refusal>,
    }

    impl Backend for SpyBackend {
        fn partition_of(&self, _key: &[u8]) -> PartitionId {
            0
        }

        fn derive_idem(&self, _domain: IdemDomain, _input: &[u8]) -> IdemKey {
            IdemKey(0)
        }

        fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
            self.routed.push((conn, message));
            Ok(())
        }

        fn subscribe_as(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
            if let Some(refusal) = self.refuse_subscribe.take() {
                return Err(refusal);
            }
            self.subscribed_as.push((conn, message));
            Ok(())
        }

        fn drop_subscription(&mut self, _conn: u64, _request: RequestId, _key: Bytes) {}

        fn store_blob(
            &mut self,
            _conn: u64,
            _request: RequestId,
            _tenant: Bytes,
            _data: Bytes,
        ) -> Result<(), Refusal> {
            Ok(())
        }

        fn load_blob(
            &mut self,
            _conn: u64,
            _request: RequestId,
            _tenant: Bytes,
            _blob: BlobRef,
        ) -> Result<(), Refusal> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct DefaultBackend {
        routed: Vec<(u64, Message)>,
    }

    impl Backend for DefaultBackend {
        fn partition_of(&self, _key: &[u8]) -> PartitionId {
            0
        }

        fn derive_idem(&self, _domain: IdemDomain, _input: &[u8]) -> IdemKey {
            IdemKey(0)
        }

        fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
            self.routed.push((conn, message));
            Ok(())
        }

        fn drop_subscription(&mut self, _conn: u64, _request: RequestId, _key: Bytes) {}

        fn store_blob(
            &mut self,
            _conn: u64,
            _request: RequestId,
            _tenant: Bytes,
            _data: Bytes,
        ) -> Result<(), Refusal> {
            Ok(())
        }

        fn load_blob(
            &mut self,
            _conn: u64,
            _request: RequestId,
            _tenant: Bytes,
            _blob: BlobRef,
        ) -> Result<(), Refusal> {
            Ok(())
        }
    }

    struct CredAsPrincipal;

    impl Check for CredAsPrincipal {
        fn name(&self) -> &'static str {
            "cred-as-principal"
        }

        fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
            if !message.credential.is_empty() {
                message.principal = message.credential.clone();
            }
            Verdict::Pass
        }
    }

    #[test]
    fn every_subscribe_dispatches_to_backend_subscribe_as() {
        let mut checks = Checks::new();
        checks.add(Slot::Authenticate, Box::new(CredAsPrincipal));
        let mut gate = Gateway::new(SpyBackend::default(), checks, Limits::default());
        let mut conn = ConnState::new(ConnInfo::memory(7));

        {
            let mut d = gate.conn(&mut conn);
            d.submit(Message::subscribe(1, "room:1").with_credential("alice"))
                .expect("authenticated subscribe accepted");
            d.submit(Message::subscribe(2, "room:1"))
                .expect("anonymous subscribe accepted");
        }

        // The one no check named a principal for is judged too, as the
        // empty caller.
        let subscribed = &gate.backend().subscribed_as;
        assert_eq!(subscribed.len(), 2);
        assert_eq!(subscribed[0].0, 7);
        assert_eq!(&subscribed[0].1.principal[..], b"alice");
        assert_eq!(subscribed[1].0, 7);
        assert_eq!(subscribed[1].1.request, 2);
        assert!(subscribed[1].1.principal.is_empty());
        assert!(gate.backend().routed.is_empty());
    }

    #[test]
    fn default_subscribe_as_forwards_to_route() {
        let mut checks = Checks::new();
        checks.add(Slot::Authenticate, Box::new(CredAsPrincipal));
        let mut gate = Gateway::new(DefaultBackend::default(), checks, Limits::default());
        let mut conn = ConnState::new(ConnInfo::memory(3));

        gate.conn(&mut conn)
            .submit(Message::subscribe(1, "room:1").with_credential("bob"))
            .expect("default subscribe_as forwards to route");

        assert_eq!(gate.backend().routed.len(), 1);
        assert_eq!(&gate.backend().routed[0].1.principal[..], b"bob");
    }

    #[test]
    fn refused_subscribe_as_releases_subscription_budget() {
        let mut checks = Checks::new();
        checks.add(Slot::Authenticate, Box::new(CredAsPrincipal));
        let backend = SpyBackend {
            refuse_subscribe: Some(Refusal::moved(Some(2), "key moved")),
            ..SpyBackend::default()
        };
        let mut gate = Gateway::new(backend, checks, Limits::default());
        let mut conn = ConnState::new(ConnInfo::memory(9));

        let err = gate
            .conn(&mut conn)
            .submit(Message::subscribe(1, "room:1").with_credential("alice"))
            .expect_err("moved refusal propagated");
        assert_eq!(err.code, RefusalCode::Moved);
        assert_eq!(err.partition, Some(2));
        assert_eq!(gate.stats().backend, 1);
        assert_eq!(gate.budget.used(), 0);
    }

    #[test]
    fn gateway_clears_client_background_catch_up_and_preserves_check_assigned_flag() {
        struct SpokeTagCheck;
        impl Check for SpokeTagCheck {
            fn name(&self) -> &'static str {
                "spoke-tag"
            }

            fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
                assert!(
                    !message.background_catch_up,
                    "gateway must clear untrusted background_catch_up before running checks"
                );
                message.tenant = Bytes::from_static(b"acme");
                if &message.credential[..] == b"spoke-sync" {
                    message.principal = Bytes::from_static(b"spoke-1");
                    message.background_catch_up = true;
                } else {
                    message.principal = Bytes::from_static(b"user-1");
                }
                Verdict::Pass
            }
        }

        let mut checks = Checks::new();
        checks.add(Slot::Authenticate, Box::new(SpokeTagCheck));
        let mut gate = Gateway::new(DefaultBackend::default(), checks, Limits::default());
        let mut conn = ConnState::new(ConnInfo::memory(11));

        let mut spoke = Message::command(1, "deposit", "acct", "1").with_credential("spoke-sync");
        spoke.background_catch_up = true;
        gate.conn(&mut conn).submit(spoke).unwrap();

        let mut user = Message::command(2, "deposit", "acct", "1").with_credential("live-user");
        user.background_catch_up = true;
        gate.conn(&mut conn).submit(user).unwrap();

        let routed = &gate.backend().routed;
        assert_eq!(routed.len(), 2);
        assert_eq!(&routed[0].1.tenant[..], b"acme");
        assert!(routed[0].1.background_catch_up);
        assert_eq!(&routed[1].1.tenant[..], b"acme");
        assert!(!routed[1].1.background_catch_up);
    }
}
