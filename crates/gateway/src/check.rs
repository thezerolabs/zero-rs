//! Check slots: where policy plugs into the gateway.
//!
//! The gateway owns the mechanism: a fixed sequence of slots that every
//! message passes through, for every protocol, before it is routed. What sits
//! in a slot is policy and comes from outside: an extension crate or the
//! application.
//!
//! A check runs in memory on an edge core, and—when partition-affine
//! attachment is enabled—also on each partition thread. It must not block, do
//! I/O or wait on anything; state it needs must already be in memory. A slow
//! check delays every commit on its partition, and per-instance limits apply
//! across every edge and partition instance (`edges + partitions`).

use std::any::Any;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_core::{Nanos, Refusal, Timestamp};

use crate::carrier::{Decided, SharedCredential};
use crate::conn::ConnInfo;
use crate::message::Message;

/// The slots, in the order they run.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Slot {
    /// Establishes who sent the message, from its credential or the
    /// connection, and sets `principal`.
    Authenticate = 0,
    /// Establishes the tenant and sets `tenant`.
    Tenant = 1,
    /// Decides whether this principal may send this message.
    Authorize = 2,
    /// Applies rate limits and quotas.
    RateLimit = 3,
    /// Anything else.
    Custom = 4,
}

/// The outcome of a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Let the message through to the next slot.
    Pass,
    /// Refuse the message.
    Refuse(Refusal),
}

/// What a check may know besides the message.
#[derive(Clone, Debug)]
pub struct CheckCtx<'a> {
    /// The connection the message came in on.
    pub conn: &'a ConnInfo,
    /// Monotonic time.
    pub now: Nanos,
    /// Wall-clock time.
    pub wall: Timestamp,
}

/// What a check knows of the credential a message passed under: the time
/// from which it is no longer taken, its id if it has one, and the id of
/// the key it was signed with if it was signed.
///
/// A subscription keeps the grant of the subscribe that made it, and ends
/// with a refusal at the first round of its edge core at or after
/// `expires`, once a [`Revoke`] of its id reaches that core, or once a
/// change the checks of that core applied leaves a check that no longer
/// [`holds`](Check::holds) it, as when the key it was signed with is
/// removed: see [`Gateway::lapsed`](crate::Gateway::lapsed). A grant holds
/// no allocation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Grant {
    /// The first wall-clock time at which the credential is refused.
    pub expires: Timestamp,
    /// The credential's id, which a [`Revoke`] names.
    pub id: Option<[u8; 16]>,
    /// The id of the key the credential was signed with, as the check that
    /// verified it numbers its keys.
    pub key: Option<u32>,
}

impl Grant {
    /// A credential refused from `expires` on, with the id `id`, signed
    /// with no key the grant names.
    pub const fn new(expires: Timestamp, id: Option<[u8; 16]>) -> Grant {
        Grant {
            expires,
            id,
            key: None,
        }
    }

    /// The same grant, for a credential signed with the key `key`.
    pub const fn with_key(mut self, key: u32) -> Grant {
        self.key = Some(key);
        self
    }

    /// Two grants as one: the earlier expiry, and the first id and the
    /// first key there are.
    fn and(self, later: Grant) -> Grant {
        Grant {
            expires: self.expires.min(later.expires),
            id: self.id.or(later.id),
            key: self.key.or(later.key),
        }
    }
}

/// A credential to refuse from now on, sent to the checks of every edge
/// core while the server runs: see [`Check::change`].
///
/// A check that knows credentials by id refuses the one with `id` from then
/// on, at least until `until`, the time it would have expired anyway, and
/// for as long as its own rules say a credential that passed when it took
/// the change could still pass; an [`Unrevoke`] ends that early. The gateway
/// of each core also ends every subscription made under that id, whether or
/// not a check there took the change: see
/// [`Gateway::change`](crate::Gateway::change).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Revoke {
    /// The id of the credential.
    pub id: [u8; 16],
    /// When the credential would have expired.
    pub until: Timestamp,
}

impl Revoke {
    /// Revokes the credential with id `id`, which would have expired at
    /// `until`.
    pub const fn new(id: [u8; 16], until: Timestamp) -> Revoke {
        Revoke { id, until }
    }
}

/// A credential to take again, sent to the checks of every edge core while
/// the server runs: it ends what a [`Revoke`] of the same id began, in a
/// check that holds the id. Subscriptions that the revoke ended stay ended.
/// See [`Check::change`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Unrevoke {
    /// The id of the credential.
    pub id: [u8; 16],
}

impl Unrevoke {
    /// Takes the credential with id `id` again.
    pub const fn new(id: [u8; 16]) -> Unrevoke {
        Unrevoke { id }
    }
}

/// A revoke read back from the log the server keeps them in: the checks
/// refuse the credential with `id` while their wall clock is before `end`,
/// which the server worked out when the revoke was made (see
/// [`Revocation::end`]). Sent to the checks of every edge core at the
/// server's start, for each revoke still in force, and as each new one is
/// applied, in the order of the log; the gateway of each core ends every
/// subscription made under `id`, as for a [`Revoke`].
///
/// It is never turned down: the revoke is already in the log. A check
/// whose table of revoked ids is full drops the entry that ends first, the
/// one closest to running out anyway, to make room. An `end` that has
/// passed holds nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Hold {
    /// The id of the credential.
    pub id: [u8; 16],
    /// The first wall-clock time at which the id is no longer refused.
    pub end: Timestamp,
}

impl Hold {
    /// Refuses the credential with id `id` until `end`.
    pub const fn new(id: [u8; 16], end: Timestamp) -> Hold {
        Hold { id, end }
    }
}

/// A key retired for good, read back from the log: a check that numbers
/// its keys refuses every credential signed with the key `key` from then
/// on, drops the key if it holds it, and turns down any later change that
/// would hold it again under that id. Only the id is in the log, never the
/// key itself. Never turned down.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RetireKey {
    /// The key's id, as the check numbers its keys.
    pub key: u32,
}

impl RetireKey {
    /// Retires the key with id `key`.
    pub const fn new(key: u32) -> RetireKey {
        RetireKey { key }
    }
}

/// How long a check goes on taking a credential, for working out how long
/// a revoke of it must be held: see [`Check::revocation`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Revocation {
    /// The longest lifetime, in nanoseconds, the check takes a credential
    /// for after it was issued, whatever its own expiry says; `None` if
    /// the check sets no cap, and then a revoke is held until it is
    /// withdrawn.
    pub longest: Option<u64>,
    /// The leeway, in nanoseconds, the check gives a credential's times.
    pub leeway: u64,
}

impl Revocation {
    /// A check that takes a credential for at most `longest` nanoseconds,
    /// if that is given, with a leeway of `leeway` nanoseconds.
    pub const fn new(longest: Option<u64>, leeway: u64) -> Revocation {
        Revocation { longest, leeway }
    }

    /// The end of the [`Hold`] for a revoke made at `now` of a credential
    /// that would have expired at `until`, given that the clocks of the
    /// nodes differ by at most `skew` nanoseconds.
    ///
    /// The check takes a credential while its clock is before the
    /// credential's expiry plus the leeway, and one that passed at `now`
    /// for at most the longest lifetime plus twice the leeway after; so a
    /// hold that lasts until `max(until + leeway, now + longest + 2 *
    /// leeway)` outlasts every check that could still take it. The hold's
    /// entry is dropped from the log's table by the time of a later
    /// record, which is the clock of another node: adding `skew` keeps it
    /// until every node's clock has passed that time. With no cap on
    /// lifetimes the hold never ends by itself.
    ///
    /// # Errors
    ///
    /// [`ChangeRefusal::Passed`] if `until` plus the leeway is not later
    /// than `now`: no check takes the credential any longer.
    pub fn end(
        &self,
        until: Timestamp,
        now: Timestamp,
        skew: u64,
    ) -> Result<Timestamp, ChangeRefusal> {
        let expired = until.0.saturating_add(self.leeway);
        if expired <= now.0 {
            return Err(ChangeRefusal::Passed);
        }
        let Some(longest) = self.longest else {
            return Ok(Timestamp(u64::MAX));
        };
        let passed = now
            .0
            .saturating_add(longest)
            .saturating_add(self.leeway.saturating_mul(2));
        Ok(Timestamp(expired.max(passed).saturating_add(skew)))
    }

    /// What two checks need held, together: the longer lifetime (none
    /// capped if one is not) and the longer leeway.
    pub fn and(self, other: Revocation) -> Revocation {
        Revocation {
            longest: self.longest.zip(other.longest).map(|(a, b)| a.max(b)),
            leeway: self.leeway.max(other.leeway),
        }
    }
}

/// Whether this node's copy of the revokes is fresh enough to vouch for a
/// credential: sent to the checks of every edge core at the server's
/// start. A check that takes it refuses a credential it would verify with
/// `Unavailable` and a retry hint of `retry_after_ms` while
/// [`Freshness::fresh`] says no.
///
/// `until` is the time, on another monotonic clock, before which the copy
/// is fresh: the node has applied every revoke the log held at some moment
/// it heard of, and the bound after that moment has not yet passed. It
/// only moves forward. `shift` turns the edge core's monotonic time into
/// that clock's.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Freshness {
    /// The time before which the copy of the revokes is fresh, on the
    /// clock `shift` leads to.
    pub until: Arc<AtomicU64>,
    /// What to add to the edge core's monotonic time, modulo 2^64, to read
    /// it on `until`'s clock.
    pub shift: u64,
    /// The retry hint of the refusal, in milliseconds.
    pub retry_after_ms: u32,
}

impl Freshness {
    /// A copy fresh before `until`, read on the edge core's clock plus
    /// `shift`, refused with a hint of `retry_after_ms`.
    pub fn new(until: Arc<AtomicU64>, shift: u64, retry_after_ms: u32) -> Freshness {
        Freshness {
            until,
            shift,
            retry_after_ms,
        }
    }

    /// Whether the copy is fresh at `now`, the edge core's monotonic time:
    /// one relaxed load and a compare. Relaxed is enough: `until` only
    /// moves forward, so a load that sees an older value than the latest
    /// can only say no where yes was due, refusing more, never less.
    #[inline]
    pub fn fresh(&self, now: Nanos) -> bool {
        now.wrapping_add(self.shift) < self.until.load(Ordering::Relaxed)
    }

    /// The refusal of a credential while the copy is not fresh.
    pub fn refusal(&self) -> Refusal {
        Refusal::unavailable(
            self.retry_after_ms,
            "this node has not heard of the latest revokes: try again, or another node",
        )
    }
}

/// What a check did with a change sent to it while the server runs: see
/// [`Check::change`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Changed {
    /// The check takes no change of this type, as the default says.
    NotMine,
    /// The check applied the change. [`Ends`] says which subscriptions it
    /// may no longer hold the grant of from then on.
    Applied(Ends),
    /// The check takes changes of this type and turned this one down, for
    /// the reason given. Nothing of it was applied.
    Refused(ChangeRefusal),
}

/// The subscriptions whose grant a check may have stopped holding with a
/// change it applied: those the gateway asks it about, with
/// [`Check::holds`], and ends if it no longer holds them. The gateway asks
/// about no other, so the work a change costs is in proportion to the
/// subscriptions it can end.
///
/// There is no default: a check names what it may have dropped, since
/// saying too little leaves subscriptions running under grants it no
/// longer holds. One that cannot tell says [`Ends::Any`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ends {
    /// None: the check holds every grant it held before. The subscriptions
    /// made under the id of a [`Revoke`] end whatever a check says, so a
    /// check that applied one says this.
    Nothing,
    /// Those whose grant names one of these keys: see [`Grant::key`].
    Keys(Vec<u32>),
    /// Any of them: the gateway asks about every grant its subscriptions
    /// hold, a cost in proportion to all of them.
    Any,
}

impl Ends {
    /// What two checks may no longer hold, together.
    fn and(self, other: Ends) -> Ends {
        match (self, other) {
            (Ends::Any, _) | (_, Ends::Any) => Ends::Any,
            (Ends::Nothing, ends) | (ends, Ends::Nothing) => ends,
            (Ends::Keys(mut keys), Ends::Keys(more)) => {
                keys.extend(more);
                Ends::Keys(keys)
            }
        }
    }
}

/// Why a check turned down a change of a type it takes: see
/// [`Changed::Refused`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChangeRefusal {
    /// A [`Revoke`] cannot be held: the check holds as many revoked ids as
    /// it can, and none of them has run out.
    Full,
    /// The time the change gives has passed: a [`Revoke`] whose `until`,
    /// with the check's leeway, is not later than the time of the round.
    Passed,
    /// The change binds the id `key` of a key the check holds to another
    /// secret. A new secret takes a new id.
    Rebound {
        /// The key's id.
        key: u32,
    },
    /// The change holds a key under the id `key`, which a [`RetireKey`]
    /// retired for good. A new key takes a new id.
    Retired {
        /// The key's id.
        key: u32,
    },
    /// Another reason, in the check's words.
    Other(String),
}

impl fmt::Display for ChangeRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeRefusal::Full => f.write_str(
                "the table of revoked ids is full of ids that have not run out: unrevoke some, \
                 or retire their key",
            ),
            ChangeRefusal::Passed => f.write_str("the time given, with the leeway, has passed"),
            ChangeRefusal::Rebound { key } => write!(
                f,
                "key {key} is held with another secret: give the new secret a new id"
            ),
            ChangeRefusal::Retired { key } => write!(
                f,
                "key {key} was retired for good: give the new key a new id"
            ),
            ChangeRefusal::Other(reason) => f.write_str(reason),
        }
    }
}

/// What the checks of one edge core did with a change: see
/// [`Checks::change`]. The default is what no check did anything with:
/// none applied it, none turned it down, and nothing ends.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Taken {
    /// How many checks applied it.
    pub applied: usize,
    /// Why the first check, in slot order, that turned it down did, if one
    /// did.
    pub refused: Option<ChangeRefusal>,
    /// Which subscriptions the checks that applied it may no longer hold
    /// the grant of, together.
    pub ends: Ends,
}

impl Default for Taken {
    fn default() -> Taken {
        Taken {
            applied: 0,
            refused: None,
            ends: Ends::Nothing,
        }
    }
}

/// One check. Each serving thread (each edge core, and each partition thread
/// when partition-affine attachment is enabled) has its own instance, so a
/// check needs no locking for its own state. Because checks also run on
/// partition threads for attached connections, a slow check delays commits on
/// that partition and per-instance quotas multiply by `edges + partitions`.
pub trait Check: Send + 'static {
    /// A short name, used in metrics and logs.
    fn name(&self) -> &'static str;

    /// Looks at a message and passes or refuses it. A check may fill in
    /// `principal` and `tenant`, and may rewrite the routing key.
    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict;

    /// Whether the check looks at nothing but the message's credential.
    ///
    /// A check that says so decides from the credential and the context
    /// alone, sets nothing but `principal` and `tenant`, reads them only as
    /// the checks before it in the same run set them, and keeps nothing
    /// from one message for the next but what it counts about the
    /// credential's source, so that a batch's shared credential is counted
    /// once. Apart from such a count, it decides the same way whenever it is
    /// given the same credential and the same context.
    ///
    /// When the checks at the front of the line all say so, the gateway
    /// runs them once for the messages of a batch that share a credential
    /// (see [`Dispatch::submit_shared`](crate::Dispatch::submit_shared)), and
    /// gives each of those messages what they decided. It does the same for
    /// a request judged at its head and the message the whole request
    /// sends, while what they granted holds (see
    /// [`Dispatch::judge_head`](crate::Dispatch::judge_head)). Every check
    /// after them still runs for each message, and those of the
    /// `Authenticate`, `Tenant` and `Authorize` slots run for the head as
    /// well, so such a check counts nothing it is shown.
    ///
    /// The default is false: the check runs for every message (D262).
    fn credential_only(&self) -> bool {
        false
    }

    /// Whether the check lets a message that comes with no credential
    /// through as anonymous because it was set up to, as
    /// `TokenAuth::allow_anonymous(true)` is. A check that says so tells
    /// the others of its edge core, through [`Lineup::anonymous`], that
    /// anonymous messages are meant there. A custom check returns true only
    /// when it was set up to let such messages through, and false
    /// otherwise, as the default does: a check that never says so is never
    /// taken to allow anonymous use.
    fn allows_anonymous(&self) -> bool {
        false
    }

    /// Whether the check authenticates every message it lets through without
    /// setting `principal` (for instance, from a client certificate on the
    /// connection) and checks that the sender may use the connection's server
    /// name. A check that says so tells the others of its edge core, through
    /// [`Lineup::authenticates_without_principal`], that a message left
    /// without a principal is authenticated rather than anonymous or
    /// unverified, so the tenant check may give it the tenant of its server
    /// name under `ServerNameRule::Checked`.
    ///
    /// Belongs on a check that runs before the tenant check (ordinarily in
    /// [`Slot::Authenticate`]). Return `true` only when every message this
    /// check lets pass without a `principal` has been verified for the server
    /// name it came with, and every other message is refused. The default is
    /// `false`: a check that does not say so leaves an unnamed message
    /// carrying a credential refused as forbidden, and one without a
    /// credential treated as anonymous.
    ///
    /// A check that wraps another passes this on to it.
    fn authenticates_without_principal(&self) -> bool {
        false
    }

    /// Tells the check what the checks of its edge core are, itself among
    /// them. [`Checks::add`] calls it on every check each time one is
    /// added, so the last call describes them all. A custom check whose
    /// work does not depend on the others keeps the default, which does
    /// nothing.
    fn joined(&mut self, lineup: Lineup) {
        let _ = lineup;
    }

    /// Why the check, among the others it was told of by
    /// [`joined`](Check::joined), would refuse every message of a kind its
    /// settings are there to let through, if it would. A server acts on a
    /// reason only when one of its listeners carries the server name a
    /// client asks for (HTTPS, HTTP/3, SMTPS, SMTP with STARTTLS): it then
    /// refuses to start and gives the reason. With plain listeners only, a
    /// reason is not read. So a custom check returns a reason only about
    /// messages that come with a server name, one that says what to add,
    /// and none otherwise, as the default does.
    ///
    /// A check that wraps another passes
    /// [`allows_anonymous`](Check::allows_anonymous),
    /// [`authenticates_without_principal`](Check::authenticates_without_principal),
    /// [`joined`](Check::joined) and this call on to it. A wrapped check
    /// that is never told of the others refuses what it was set to let
    /// through, and the server cannot say why at its start.
    fn misconfigured(&self) -> Option<String> {
        None
    }

    /// What the check knows of the credential of the last message it
    /// passed: when that credential stops being taken, and its id. `None`
    /// if the check holds a message to nothing that runs out, as the
    /// default says.
    ///
    /// The gateway asks right after the checks have passed a subscribe, and
    /// ends the subscription with a refusal when the grant runs out or its
    /// id is revoked (see [`Grant`]). For a batch that shares a credential,
    /// it asks the checks that look at nothing but the credential when
    /// they decide it, once, and keeps the answer for the batch's other
    /// subscribes (see [`Check::credential_only`]). It is asked on the edge
    /// core's thread, between one message and the next, so it must be
    /// cheap: no allocation and no lock.
    ///
    /// A check that wraps another passes this on to it.
    fn grant(&self) -> Option<Grant> {
        None
    }

    /// Takes a change sent to the checks of every edge core while the
    /// server runs, such as new keys or a [`Revoke`], and says what it did
    /// with it.
    ///
    /// The edge core calls this between rounds of work, never while a
    /// message is being checked, so a check keeps reading its own state
    /// without a lock. `wall` is the time of the round. A check downcasts
    /// `change` to the types it knows and returns [`Changed::NotMine`] for
    /// any other, as the default does: a server that sends a change no
    /// check applied says so to its caller. A check that turns down a
    /// change of a type it takes returns [`Changed::Refused`] with the
    /// reason, which the server gives its caller. One that applies a change
    /// says, with [`Ends`], which subscriptions it may no longer hold the
    /// grant of: the gateway asks about those only.
    ///
    /// A check that wraps another passes this on to it.
    fn change(&mut self, change: &dyn Any, wall: Timestamp) -> Changed {
        let _ = (change, wall);
        Changed::NotMine
    }

    /// How long the check goes on taking a credential, for a server that
    /// keeps revokes in its log: it holds each one until
    /// [`Revocation::end`], worked out from the [`Revocation`] of all its
    /// checks together. `None`, the default, for a check that takes no
    /// [`Revoke`].
    ///
    /// A check that wraps another passes this on to it.
    fn revocation(&self) -> Option<Revocation> {
        None
    }

    /// Whether the check still takes the credential a subscription was
    /// made under, as [`grant`](Check::grant) described it then. True by
    /// default.
    ///
    /// After a change that some check of the edge core applied, the
    /// gateway asks this of every check for each grant the change may end
    /// (see [`Ends`]), once for the change and never for a message, and
    /// ends with a refusal each subscription whose grant a check no longer
    /// holds: a token check, for one, holds no grant whose key it no longer
    /// has or whose id it has revoked. The question is about the check's
    /// own state, so it must be cheap: no allocation and no lock.
    ///
    /// A check that wraps another passes this on to it.
    fn holds(&self, grant: &Grant) -> bool {
        let _ = grant;
        true
    }
}

/// What the checks of one edge core are, as each of them is told by
/// [`Check::joined`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Lineup {
    /// Whether a check sits in [`Slot::Authenticate`].
    pub authenticates: bool,
    /// Whether a check says it lets messages with no credential through as
    /// anonymous because it was set up to: see [`Check::allows_anonymous`].
    pub anonymous: bool,
    /// Whether a check says it authenticates every message it lets through
    /// without setting `principal`: see
    /// [`Check::authenticates_without_principal`].
    pub authenticates_without_principal: bool,
}

/// The checks of one edge core, in slot order.
#[derive(Default)]
pub struct Checks {
    checks: Vec<(Slot, Box<dyn Check>)>,
    /// How many checks at the front say they look at nothing but the
    /// credential.
    lead: usize,
}

impl Checks {
    /// No checks: every message passes. This is the lineup of a server that
    /// was given none, so such a server admits every caller.
    pub fn new() -> Checks {
        Checks::default()
    }

    /// Adds a check to a slot. Checks in the same slot run in the order they
    /// were added. Every check is then told what the checks are now: see
    /// [`Check::joined`].
    pub fn add(&mut self, slot: Slot, check: Box<dyn Check>) {
        let at = self.checks.partition_point(|(s, _)| *s <= slot);
        self.checks.insert(at, (slot, check));
        self.lead = self
            .checks
            .iter()
            .take_while(|(_, check)| check.credential_only())
            .count();
        let authenticates = self
            .checks
            .iter()
            .any(|(slot, _)| *slot == Slot::Authenticate);
        let anonymous = self
            .checks
            .iter()
            .any(|(_, check)| check.allows_anonymous());
        let mut seen_unnamed = false;
        for (slot, check) in &mut self.checks {
            check.joined(Lineup {
                authenticates,
                anonymous,
                authenticates_without_principal: seen_unnamed,
            });
            if *slot <= Slot::Tenant && check.authenticates_without_principal() {
                seen_unnamed = true;
            }
        }
    }

    /// The first reason a check gives that it would refuse every message
    /// of a kind its settings are there to let through, among the others:
    /// see [`Check::misconfigured`]. A server acts on it only when one of
    /// its listeners carries the server name a client asks for.
    pub fn misconfigured(&self) -> Option<String> {
        self.checks
            .iter()
            .find_map(|(_, check)| check.misconfigured())
    }

    /// Whether the lineup requires every caller to present a credential:
    /// at least one check sits in [`Slot::Authenticate`], no check returns
    /// `true` from [`Check::allows_anonymous`], and no check in
    /// [`Slot::Authenticate`] or [`Slot::Tenant`] returns `true` from
    /// [`Check::authenticates_without_principal`].
    pub fn requires_credential(&self) -> bool {
        let mut authenticates = false;
        for (slot, check) in &self.checks {
            if check.allows_anonymous() {
                return false;
            }
            if *slot <= Slot::Tenant && check.authenticates_without_principal() {
                return false;
            }
            if *slot == Slot::Authenticate {
                authenticates = true;
            }
        }
        authenticates
    }

    /// Adds a check to a slot.
    pub fn with(mut self, slot: Slot, check: Box<dyn Check>) -> Checks {
        self.add(slot, check);
        self
    }

    /// The number of checks.
    pub fn len(&self) -> usize {
        self.checks.len()
    }

    /// Whether there are no checks.
    pub fn is_empty(&self) -> bool {
        self.checks.is_empty()
    }

    /// Hands `change` to every check, in slot order, and returns what they
    /// did with it: how many applied it, the reason of the first that
    /// turned it down, and the subscriptions those that applied it may no
    /// longer hold the grant of. See [`Check::change`].
    pub fn change(&mut self, change: &dyn Any, wall: Timestamp) -> Taken {
        let mut taken = Taken::default();
        for (_, check) in &mut self.checks {
            match check.change(change, wall) {
                Changed::NotMine => {}
                Changed::Applied(ends) => {
                    taken.applied += 1;
                    taken.ends = std::mem::replace(&mut taken.ends, Ends::Nothing).and(ends);
                }
                Changed::Refused(reason) => {
                    taken.refused.get_or_insert(reason);
                }
            }
        }
        taken
    }

    /// How long the checks together go on taking a credential: the
    /// [`Revocation`] of each check that gives one, joined with
    /// [`Revocation::and`]. `None` if no check gives one.
    pub fn revocation(&self) -> Option<Revocation> {
        self.checks
            .iter()
            .filter_map(|(_, check)| check.revocation())
            .reduce(Revocation::and)
    }

    /// Whether every check still holds `grant`: see [`Check::holds`].
    pub fn holds(&self, grant: &Grant) -> bool {
        self.checks.iter().all(|(_, check)| check.holds(grant))
    }

    /// What the checks know, together, of the credential of the message
    /// they last passed: the earliest time at which one of their grants
    /// runs out, and the first id in slot order. `None` if no check gives a
    /// grant. Right after [`Checks::run`] has passed a message, this is that
    /// message's grant. See [`Check::grant`].
    pub fn grant(&self) -> Option<Grant> {
        grant_of(&self.checks)
    }

    /// The grant of a message that [`Checks::run_shared`] has just passed
    /// with `shared`'s credential: what the checks that look at nothing but
    /// the credential granted when they decided it, with the grants of the
    /// checks after them, which ran for this message.
    pub(crate) fn grant_shared(&self, shared: &SharedCredential) -> Option<Grant> {
        let Some(decided) = shared.decided.as_ref().filter(|decided| decided.covers > 0) else {
            return self.grant();
        };
        match (decided.grant, grant_of(&self.checks[decided.covers..])) {
            (Some(first), Some(rest)) => Some(first.and(rest)),
            (first, rest) => first.or(rest),
        }
    }

    /// Runs every check in order and stops at the first refusal.
    pub fn run(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        run_all(&mut self.checks, message, ctx)
    }

    /// Runs the checks of the slots that say who sent the message and
    /// whether it may send it, [`Slot::Authenticate`], [`Slot::Tenant`] and
    /// [`Slot::Authorize`], in order, for the head of a request, and stops
    /// at the first that refuses. The rate limits and custom checks after
    /// them do not run. What those at the front that look at nothing but
    /// the credential decided is kept in `shared`, for the message the
    /// whole request sends: see [`Checks::run_shared`].
    pub(crate) fn run_head(
        &mut self,
        message: &mut Message,
        ctx: &CheckCtx<'_>,
        shared: &mut SharedCredential,
    ) -> Verdict {
        let end = self.admission_end();
        let covers = self.lead.min(end);
        shared.decided = None;
        if covers == 0 {
            return run_all(&mut self.checks[..end], message, ctx);
        }
        if let Verdict::Refuse(refusal) = run_all(&mut self.checks[..covers], message, ctx) {
            return Verdict::Refuse(refusal);
        }
        shared.decided = Some(Decided {
            conn: ctx.conn.id,
            now: ctx.now,
            wall: ctx.wall,
            outcome: Ok((
                message.principal.clone(),
                message.tenant.clone(),
                message.background_catch_up,
            )),
            grant: grant_of(&self.checks[..covers]),
            covers,
            head: true,
        });
        run_all(&mut self.checks[covers..end], message, ctx)
    }

    /// Where the checks of the slots that say who sent a message and
    /// whether it may send it end.
    fn admission_end(&self) -> usize {
        self.checks
            .partition_point(|(slot, _)| *slot <= Slot::Authorize)
    }

    /// What `decided` decided, if it may be taken for a message judged
    /// with `ctx`: one decided at the same time on the same connection, or
    /// one decided at the head of a request on that connection that passed,
    /// whose grant has not run out and is still held by every check.
    fn decided_for(&self, decided: &Decided, ctx: &CheckCtx<'_>) -> bool {
        if decided.conn != ctx.conn.id {
            return false;
        }
        if (decided.now, decided.wall) == (ctx.now, ctx.wall) {
            return true;
        }
        decided.head
            && decided.outcome.is_ok()
            && decided
                .grant
                .is_none_or(|grant| ctx.wall < grant.expires && self.holds(&grant))
    }

    /// Runs every check for a message sent with `shared`'s credential, and
    /// decides as [`Checks::run`] would.
    ///
    /// The checks at the front that look at nothing but the credential run
    /// for the first such message on the connection at this time, and what
    /// they decided is kept in `shared` for the others: the verdict, and the
    /// principal and tenant they set. The checks after them run for each
    /// message. What [`Checks::run_head`] kept at the head of a request is
    /// taken at a later time too, while its grant holds.
    pub(crate) fn run_shared(
        &mut self,
        message: &mut Message,
        ctx: &CheckCtx<'_>,
        shared: &mut SharedCredential,
    ) -> Verdict {
        let lead = self.lead;
        if lead == 0 {
            return self.run(message, ctx);
        }
        let kept = shared
            .decided
            .as_ref()
            .filter(|decided| self.decided_for(decided, ctx))
            .map(|decided| (decided.outcome.clone(), decided.covers));
        let (outcome, covers) = match kept {
            Some(kept) => kept,
            None => {
                let (outcome, grant) = match run_all(&mut self.checks[..lead], message, ctx) {
                    Verdict::Pass => (
                        Ok((
                            message.principal.clone(),
                            message.tenant.clone(),
                            message.background_catch_up,
                        )),
                        grant_of(&self.checks[..lead]),
                    ),
                    Verdict::Refuse(refusal) => (Err(refusal), None),
                };
                shared.decided = Some(Decided {
                    conn: ctx.conn.id,
                    now: ctx.now,
                    wall: ctx.wall,
                    outcome: outcome.clone(),
                    grant,
                    covers: lead,
                    head: false,
                });
                (outcome, lead)
            }
        };
        match outcome {
            Ok((principal, tenant, background_catch_up)) => {
                message.principal = principal;
                message.tenant = tenant;
                message.background_catch_up = background_catch_up;
                run_all(&mut self.checks[covers..], message, ctx)
            }
            Err(refusal) => Verdict::Refuse(refusal),
        }
    }
}

/// What `checks` know, together, of the credential of the message they
/// last passed: see [`Checks::grant`].
fn grant_of(checks: &[(Slot, Box<dyn Check>)]) -> Option<Grant> {
    checks
        .iter()
        .filter_map(|(_, check)| check.grant())
        .reduce(Grant::and)
}

/// Runs `checks` in order and stops at the first refusal.
fn run_all(
    checks: &mut [(Slot, Box<dyn Check>)],
    message: &mut Message,
    ctx: &CheckCtx<'_>,
) -> Verdict {
    for (_, check) in checks {
        if let Verdict::Refuse(r) = check.check(message, ctx) {
            return Verdict::Refuse(r);
        }
    }
    Verdict::Pass
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Kind;
    use zr_core::RefusalCode;

    struct Tag(&'static str);
    impl Check for Tag {
        fn name(&self) -> &'static str {
            self.0
        }
        fn check(&mut self, m: &mut Message, _: &CheckCtx<'_>) -> Verdict {
            let mut v = m.principal.to_vec();
            v.extend_from_slice(self.0.as_bytes());
            m.principal = v.into();
            Verdict::Pass
        }
    }
    struct Deny;
    impl Check for Deny {
        fn name(&self) -> &'static str {
            "deny"
        }
        fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
            Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "no"))
        }
    }

    #[test]
    fn checks_run_in_slot_order_and_stop_at_a_refusal() {
        let info = ConnInfo::memory(1);
        let ctx = CheckCtx {
            conn: &info,
            now: 0,
            wall: Timestamp(0),
        };
        let mut checks = Checks::new()
            .with(Slot::Custom, Box::new(Tag("e")))
            .with(Slot::Tenant, Box::new(Tag("b")))
            .with(Slot::Authenticate, Box::new(Tag("a")))
            .with(Slot::Tenant, Box::new(Tag("c")));
        let mut m = Message::new(Kind::Query, 1);
        assert_eq!(checks.run(&mut m, &ctx), Verdict::Pass);
        assert_eq!(&m.principal[..], b"abce");

        checks.add(Slot::Authorize, Box::new(Deny));
        let mut m = Message::new(Kind::Query, 1);
        assert!(
            matches!(checks.run(&mut m, &ctx), Verdict::Refuse(r) if r.code == RefusalCode::Forbidden)
        );
        assert_eq!(
            &m.principal[..],
            b"abc",
            "checks after the refusal must not run"
        );
    }

    /// Looks at nothing but the credential.
    struct Token(&'static str);
    impl Check for Token {
        fn name(&self) -> &'static str {
            self.0
        }
        fn check(&mut self, m: &mut Message, _: &CheckCtx<'_>) -> Verdict {
            m.principal = m.credential.clone();
            Verdict::Pass
        }
        fn credential_only(&self) -> bool {
            true
        }
    }

    #[test]
    fn only_the_checks_at_the_front_that_look_at_nothing_but_the_credential_are_shared() {
        let lead = |checks: &Checks| checks.lead;
        let checks = Checks::new()
            .with(Slot::Authorize, Box::new(Tag("x")))
            .with(Slot::Authenticate, Box::new(Token("a")))
            .with(Slot::Tenant, Box::new(Token("b")));
        assert_eq!(lead(&checks), 2);
        // Another in a later slot does not join them while one that is not
        // shared stands before it.
        let checks = checks.with(Slot::Custom, Box::new(Token("c")));
        assert_eq!(lead(&checks), 2);
        // One that is not shared, added ahead of them, ends the run.
        let checks = Checks::new()
            .with(Slot::Authenticate, Box::new(Tag("x")))
            .with(Slot::Authenticate, Box::new(Token("a")));
        assert_eq!(lead(&checks), 0);
        assert_eq!(lead(&Checks::new()), 0);
    }

    /// Keeps what it was last told of the others, and says it lets
    /// anonymous messages in when `anonymous` or authenticates without
    /// setting a principal when `unnamed`.
    struct Told {
        anonymous: bool,
        unnamed: bool,
        lineup: std::sync::Arc<std::sync::Mutex<Lineup>>,
    }
    impl Check for Told {
        fn name(&self) -> &'static str {
            "told"
        }
        fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
            Verdict::Pass
        }
        fn allows_anonymous(&self) -> bool {
            self.anonymous
        }
        fn authenticates_without_principal(&self) -> bool {
            self.unnamed
        }
        fn joined(&mut self, lineup: Lineup) {
            *self.lineup.lock().unwrap() = lineup;
        }
        fn misconfigured(&self) -> Option<String> {
            (!self.lineup.lock().unwrap().authenticates).then(|| "alone".to_string())
        }
    }

    #[test]
    fn every_check_is_told_what_the_checks_are_as_each_is_added() {
        let told = std::sync::Arc::new(std::sync::Mutex::new(Lineup::default()));
        let mut checks = Checks::new().with(
            Slot::Tenant,
            Box::new(Told {
                anonymous: false,
                unnamed: false,
                lineup: told.clone(),
            }),
        );
        assert_eq!(*told.lock().unwrap(), Lineup::default());
        assert_eq!(checks.misconfigured().as_deref(), Some("alone"));
        // A check in another slot is neither.
        checks.add(Slot::Custom, Box::new(Tag("x")));
        assert_eq!(*told.lock().unwrap(), Lineup::default());
        checks.add(Slot::Authenticate, Box::new(Tag("a")));
        let lineup = *told.lock().unwrap();
        assert!(
            lineup.authenticates && !lineup.anonymous && !lineup.authenticates_without_principal,
            "{lineup:?}"
        );
        assert_eq!(checks.misconfigured(), None);
        checks.add(
            Slot::Custom,
            Box::new(Told {
                anonymous: true,
                unnamed: false,
                lineup: std::sync::Arc::new(std::sync::Mutex::new(Lineup::default())),
            }),
        );
        let lineup = *told.lock().unwrap();
        assert!(
            lineup.authenticates && lineup.anonymous && !lineup.authenticates_without_principal,
            "{lineup:?}"
        );
        // A check placed after the tenant check does not count for it.
        checks.add(
            Slot::Custom,
            Box::new(Told {
                anonymous: false,
                unnamed: true,
                lineup: std::sync::Arc::new(std::sync::Mutex::new(Lineup::default())),
            }),
        );
        let lineup = *told.lock().unwrap();
        assert!(!lineup.authenticates_without_principal, "{lineup:?}");
        checks.add(
            Slot::Authenticate,
            Box::new(Told {
                anonymous: false,
                unnamed: true,
                lineup: std::sync::Arc::new(std::sync::Mutex::new(Lineup::default())),
            }),
        );
        let lineup = *told.lock().unwrap();
        assert!(lineup.authenticates_without_principal, "{lineup:?}");
        // A check that never heard of these is told nothing it reads, says
        // it lets nobody in as anonymous or unnamed and has nothing to say
        // against itself.
        let tag = Tag("t");
        assert!(!tag.allows_anonymous());
        assert!(!tag.authenticates_without_principal());
        assert_eq!(tag.misconfigured(), None);
    }
}
