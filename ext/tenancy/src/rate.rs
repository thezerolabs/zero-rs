//! The rate-limit check: a token bucket per tenant or per principal.
//!
//! # The arithmetic
//!
//! A bucket holds up to `burst` tokens and starts full. It gains
//! `per_second` tokens every second, and every message takes one. A message
//! that finds less than one token is refused.
//!
//! Levels are kept as whole numbers of a billionth of a token, so a rate of
//! one token per second adds exactly one unit per nanosecond and nothing is
//! ever lost to rounding. The refill is worked out in 128 bits and capped at
//! the burst before it is stored, so no gap between messages, however long,
//! can overflow.
//!
//! The hint given with a refusal is the time until the bucket holds one
//! whole token, rounded up to a millisecond: a client that waits that long
//! and is the only one drawing from the bucket is let through.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use zr_core::{Nanos, Refusal, RefusalCode};
use zr_gateway::{Check, CheckCtx, Message, Verdict};

use crate::error::ConfigError;
use crate::key::MAX_TENANT_LEN;
use crate::tenant::MAX_PRINCIPAL_LEN;

/// The number of buckets a [`RateLimit`] keeps unless told otherwise.
pub const DEFAULT_MAX_BUCKETS: usize = 16_384;

/// The most buckets a [`RateLimit`] can be told to keep.
pub const MAX_BUCKETS: usize = 1 << 20;

/// The most tenants a [`RateLimit`] holds a limit of their own for.
pub const MAX_OVERRIDES: usize = 65_536;

/// One token, in the unit bucket levels are kept in.
const TOKEN: u64 = 1_000_000_000;

const NANOS_PER_MILLI: u64 = 1_000_000;

/// The index that stands for "no bucket" in the list of buckets by age.
const NIL: u32 = u32::MAX;

/// How many buckets are looked at for one that has filled up again, when a
/// new sender needs a place in a full table.
const LOOK_AT: usize = 8;

/// What a client is told when it is over its limit.
const DETAIL_LIMITED: &str = "rate limit exceeded";
/// What a client is told when its tenant or principal is too long to count.
const DETAIL_TOO_LONG: &str = "identity too long";

/// How fast messages may arrive.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limit {
    /// Tokens added to a bucket each second: the rate messages may keep up
    /// for ever. Zero means a bucket is never refilled.
    pub per_second: u32,
    /// The most tokens a bucket holds: how many messages may arrive at once
    /// after a quiet spell. Zero means no message ever passes.
    pub burst: u32,
}

impl Limit {
    /// A limit of `per_second` messages a second with bursts of up to
    /// `burst`.
    pub const fn new(per_second: u32, burst: u32) -> Limit {
        Limit { per_second, burst }
    }

    /// The level of a full bucket.
    const fn capacity(self) -> u64 {
        self.burst as u64 * TOKEN
    }

    /// The whole milliseconds, rounded up, until a bucket that is `deficit`
    /// short of a token has one. Zero if that never happens.
    fn wait_ms(self, deficit: u64) -> u32 {
        if self.per_second == 0 || self.burst == 0 {
            return 0;
        }
        let nanos = deficit.div_ceil(self.per_second as u64);
        let millis = nanos.div_ceil(NANOS_PER_MILLI).max(1);
        u32::try_from(millis).unwrap_or(u32::MAX)
    }
}

/// What a bucket is kept for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// One bucket for each tenant: everything a tenant sends draws from it.
    Tenant,
    /// One bucket for each principal within each tenant.
    Principal,
}

/// What a bucket answers to one message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Take {
    /// A token was taken.
    Pass,
    /// No token was there. The number is the hint in milliseconds, zero for
    /// no hint.
    Wait(u32),
}

#[derive(Clone, Debug)]
struct Bucket {
    key: Arc<[u8]>,
    limit: Limit,
    /// Billionths of a token.
    level: u64,
    /// The latest time this bucket was drawn from.
    seen: Nanos,
    /// The bucket used next after this one, or `NIL`.
    newer: u32,
    /// The bucket used last before this one, or `NIL`.
    older: u32,
}

impl Bucket {
    /// A full bucket.
    fn new(key: Arc<[u8]>, limit: Limit, now: Nanos) -> Bucket {
        Bucket {
            key,
            limit,
            level: limit.capacity(),
            seen: now,
            newer: NIL,
            older: NIL,
        }
    }

    /// Refills for the time since the bucket was last drawn from, then takes
    /// one token if there is one. A clock that goes backwards adds nothing.
    fn take(&mut self, now: Nanos) -> Take {
        let elapsed = now.saturating_sub(self.seen);
        self.seen = self.seen.max(now);
        let refilled = self.level as u128 + elapsed as u128 * self.limit.per_second as u128;
        let capacity = self.limit.capacity();
        self.level = if refilled >= capacity as u128 {
            capacity
        } else {
            refilled as u64
        };
        if self.level >= TOKEN {
            self.level -= TOKEN;
            Take::Pass
        } else {
            Take::Wait(self.limit.wait_ms(TOKEN - self.level))
        }
    }

    /// How far the bucket is from full at `now`, in billionths of a token:
    /// zero once it has filled up again. A clock that goes backwards adds
    /// nothing.
    fn shortfall(&self, now: Nanos) -> u64 {
        let elapsed = now.saturating_sub(self.seen);
        let refilled = self.level as u128 + elapsed as u128 * self.limit.per_second as u128;
        (self.limit.capacity() as u128).saturating_sub(refilled) as u64
    }
}

/// A bounded set of buckets, with a list of them from the most to the least
/// recently used threaded through the buckets themselves.
#[derive(Clone, Debug)]
struct Table {
    index: BTreeMap<Arc<[u8]>, u32>,
    buckets: Vec<Bucket>,
    newest: u32,
    oldest: u32,
    max: usize,
}

impl Table {
    fn new(max: usize) -> Table {
        Table {
            index: BTreeMap::new(),
            buckets: Vec::new(),
            newest: NIL,
            oldest: NIL,
            max: max.clamp(1, MAX_BUCKETS),
        }
    }

    /// The bucket for `key`, now the most recently used. If there is none,
    /// a full one is made with the limit `limit` returns; if the table is
    /// full, it takes the place of a bucket that has filled up again, as
    /// [`Table::reclaim`] finds one. If it finds none, no bucket is made and
    /// the error is the hint for the sender, in milliseconds.
    fn bucket(
        &mut self,
        key: &[u8],
        now: Nanos,
        limit: impl FnOnce() -> Limit,
    ) -> Result<&mut Bucket, u32> {
        let at = match self.index.get(key) {
            Some(&at) => {
                self.unlink(at);
                at
            }
            None => self.insert(key, now, limit)?,
        };
        self.link_newest(at);
        Ok(&mut self.buckets[at as usize])
    }

    /// Stores a full bucket for `key`, not yet in the list, and returns
    /// where it is, or the hint if a full table has no place for it.
    fn insert(
        &mut self,
        key: &[u8],
        now: Nanos,
        limit: impl FnOnce() -> Limit,
    ) -> Result<u32, u32> {
        let place = if self.buckets.len() < self.max {
            None
        } else {
            Some(self.reclaim(now)?)
        };
        let key: Arc<[u8]> = Arc::from(key);
        let bucket = Bucket::new(Arc::clone(&key), limit(), now);
        let at = match place {
            None => {
                self.buckets.push(bucket);
                (self.buckets.len() - 1) as u32
            }
            Some(at) => {
                let old = std::mem::replace(&mut self.buckets[at as usize], bucket);
                self.index.remove(&old.key);
                at
            }
        };
        self.index.insert(key, at);
        Ok(at)
    }

    /// Finds a bucket that has filled up again and takes it out of the
    /// list. Such a bucket holds nothing a new one would not, so giving it
    /// up lets nobody off anything. Up to [`LOOK_AT`] buckets are looked at,
    /// from the one used longest ago, and each one passed over goes to the
    /// head of the list, so that the next search looks at others.
    ///
    /// If none of them has filled up, the error is the hint for the sender
    /// who needs the place: the milliseconds until the first of them will
    /// have, or zero if none of them ever will.
    fn reclaim(&mut self, now: Nanos) -> Result<u32, u32> {
        let mut hint = 0;
        for _ in 0..self.buckets.len().min(LOOK_AT) {
            let at = self.oldest;
            let bucket = &self.buckets[at as usize];
            let shortfall = bucket.shortfall(now);
            let wait = bucket.limit.wait_ms(shortfall);
            self.unlink(at);
            if shortfall == 0 {
                return Ok(at);
            }
            if wait > 0 && (hint == 0 || wait < hint) {
                hint = wait;
            }
            self.link_newest(at);
        }
        Err(hint)
    }

    /// Takes a bucket out of the list.
    fn unlink(&mut self, at: u32) {
        let (newer, older) = {
            let bucket = &mut self.buckets[at as usize];
            (
                std::mem::replace(&mut bucket.newer, NIL),
                std::mem::replace(&mut bucket.older, NIL),
            )
        };
        if newer == NIL {
            self.newest = older;
        } else {
            self.buckets[newer as usize].older = older;
        }
        if older == NIL {
            self.oldest = newer;
        } else {
            self.buckets[older as usize].newer = newer;
        }
    }

    /// Puts a bucket that is not in the list at its head.
    fn link_newest(&mut self, at: u32) {
        let was = self.newest;
        self.buckets[at as usize].older = was;
        if was == NIL {
            self.oldest = at;
        } else {
            self.buckets[was as usize].newer = at;
        }
        self.newest = at;
    }
}

/// Limits how fast each tenant, or each principal, may send. Belongs in
/// [`Slot::RateLimit`](zr_gateway::Slot::RateLimit).
///
/// Every message of every kind takes one token from its sender's bucket; see
/// the [module documentation](self) for the arithmetic. A message that finds
/// the bucket empty is refused with [`RefusalCode::RateLimited`], and
/// `retry_after_ms` says when a token will be there. A refused message takes
/// nothing. There is no hint, and `retry_after_ms` is zero, when waiting
/// cannot help: the limit has a rate of zero or a burst of zero.
///
/// # Whose bucket
///
/// With [`Scope::Tenant`], the default, there is one bucket for each tenant,
/// and messages without a tenant share one. With [`Scope::Principal`] there
/// is one for each principal within each tenant, so the same principal name
/// under two tenants is counted twice.
///
/// In the principal scope, a message without a principal is counted by the
/// address it came from instead, within its tenant: all of an IPv4 address,
/// or the first 64 bits of an IPv6 address, since one host can take any
/// number of addresses within its /64. So one client without a principal
/// cannot use up the limit of every other. Clients behind one NAT or proxy
/// share a bucket, and a server behind a proxy sees the proxy's address.
///
/// A tenant or principal longer than 255 bytes is refused with
/// [`RefusalCode::Forbidden`] rather than counted, which keeps the table's
/// memory bounded.
///
/// The limit is the one given to [`new`](RateLimit::new), unless the
/// message's tenant has one of its own from
/// [`with_override`](RateLimit::with_override); in the principal scope that
/// limit applies to each of the tenant's principals.
///
/// # Bounds
///
/// The check keeps at most [`max_buckets`](RateLimit::max_buckets) buckets.
/// In the principal scope it keeps as many again for senders without a
/// principal, apart from the others, so that however many hosts send
/// without one, they never take or hold a principal's place.
///
/// When a new sender arrives and the table is full, it takes the place of a
/// bucket that has filled up again. Such a bucket holds nothing a new one
/// would not, so its sender loses nothing by it, and gains nothing if it
/// comes back: no sender is ever let off what it owes. The check looks at no
/// more than eight buckets, oldest first, and moves each one it passes over
/// to the back of the line, so that the next search looks at others. If
/// none of them has filled up, the new sender is refused with
/// [`RefusalCode::RateLimited`], and `retry_after_ms` says when the first of
/// them will have.
///
/// So a table too small for its senders turns new ones away for a while, but
/// never lets anyone send more than the limit. An emptied bucket fills up
/// again in `burst / per_second` seconds, so a sender holds on to its place
/// for longer only by sending at close to its rate. With a rate of zero, a
/// bucket that has been drawn from never fills up again, and keeps its place
/// for good.
///
/// A full table does not give up its oldest bucket to make room (DX11507).
/// If it did, senders with one identity more than the table has buckets
/// could reset their buckets by taking turns, and together they could send
/// without limit. As it is, all the senders of one table together are let
/// send at most `max_buckets × (burst + per_second × seconds)`, with the
/// largest burst and the largest rate among the limit and its overrides.
/// The price is that senders who keep every bucket short of full shut out
/// those who have no bucket, a sender whose bucket has filled up again
/// among them, for as long as they go on sending at their rate.
///
/// # One instance per edge core
///
/// The gateway gives every edge core its own instance, and instances do not
/// share buckets. A tenant whose connections are spread over several cores
/// can therefore send up to the limit on each of them. Divide the limit by
/// the number of cores to bound the total. A connection stays on the core
/// that took it, so a client with one connection then gets only that share.
///
/// Time is the monotonic [`CheckCtx::now`]; the check never reads a clock.
#[derive(Clone, Debug)]
pub struct RateLimit {
    default: Limit,
    overrides: BTreeMap<Vec<u8>, Limit>,
    scope: Scope,
    /// The buckets of tenants, or of principals.
    table: Table,
    /// In the principal scope, the buckets of senders without a principal.
    hosts: Table,
    /// Where the key of a principal's or a host's bucket is put together.
    scratch: Vec<u8>,
}

impl RateLimit {
    /// A check that gives every tenant a bucket with this limit and keeps
    /// up to [`DEFAULT_MAX_BUCKETS`] buckets.
    pub fn new(limit: Limit) -> RateLimit {
        RateLimit {
            default: limit,
            overrides: BTreeMap::new(),
            scope: Scope::Tenant,
            table: Table::new(DEFAULT_MAX_BUCKETS),
            hosts: Table::new(DEFAULT_MAX_BUCKETS),
            scratch: Vec::new(),
        }
    }

    /// Sets what a bucket is kept for. Any buckets already filled are
    /// forgotten.
    pub fn scope(mut self, scope: Scope) -> RateLimit {
        self.scope = scope;
        self.forget();
        self
    }

    /// Sets how many buckets are kept, from 1 to [`MAX_BUCKETS`]; a number
    /// outside that range is brought into it. In the principal scope, as
    /// many again are kept for senders without a principal. Any buckets
    /// already filled are forgotten.
    pub fn max_buckets(mut self, max: usize) -> RateLimit {
        self.table = Table::new(max);
        self.hosts = Table::new(max);
        self
    }

    /// Gives one tenant a limit of its own. Giving the same tenant another
    /// replaces the earlier one. Any buckets already filled are forgotten.
    pub fn with_override(
        mut self,
        tenant: impl Into<Vec<u8>>,
        limit: Limit,
    ) -> Result<RateLimit, ConfigError> {
        let tenant = tenant.into();
        if tenant.is_empty() || tenant.len() > MAX_TENANT_LEN {
            return Err(ConfigError::Tenant);
        }
        if self.overrides.len() >= MAX_OVERRIDES && !self.overrides.contains_key(&tenant) {
            return Err(ConfigError::Full);
        }
        self.overrides.insert(tenant, limit);
        self.forget();
        Ok(self)
    }

    /// Empties both tables, keeping their size.
    fn forget(&mut self) {
        self.table = Table::new(self.table.max);
        self.hosts = Table::new(self.hosts.max);
    }

    /// The limit that applies to `tenant`: its own if it has one, otherwise
    /// the default.
    pub fn limit_for(&self, tenant: &[u8]) -> Limit {
        self.overrides.get(tenant).copied().unwrap_or(self.default)
    }

    /// The number of buckets held right now, for principals and for hosts
    /// together.
    pub fn buckets(&self) -> usize {
        self.table.buckets.len() + self.hosts.buckets.len()
    }

    /// The most buckets held at once for tenants or principals. In the
    /// principal scope, as many again may be held for senders without a
    /// principal.
    pub fn bucket_limit(&self) -> usize {
        self.table.max
    }
}

/// Adds to `key` the part of `ip` that stands for one host: all of an IPv4
/// address, or the first 64 bits of an IPv6 one. An IPv4 address written as
/// IPv6 counts as IPv4.
fn push_host(key: &mut Vec<u8>, ip: IpAddr) {
    match ip.to_canonical() {
        IpAddr::V4(ip) => key.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => key.extend_from_slice(&ip.octets()[..8]),
    }
}

fn refuse(code: RefusalCode, detail: &str, retry_after_ms: u32) -> Verdict {
    let mut refusal = Refusal::new(code, detail);
    refusal.retry_after_ms = retry_after_ms;
    Verdict::Refuse(refusal)
}

impl Check for RateLimit {
    fn name(&self) -> &'static str {
        "rate-limit"
    }

    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        let tenant = &message.tenant[..];
        if tenant.len() > MAX_TENANT_LEN {
            return refuse(RefusalCode::Forbidden, DETAIL_TOO_LONG, 0);
        }
        let (key, table) = match self.scope {
            Scope::Tenant => (tenant, &mut self.table),
            Scope::Principal => {
                let principal = &message.principal[..];
                if principal.len() > MAX_PRINCIPAL_LEN {
                    return refuse(RefusalCode::Forbidden, DETAIL_TOO_LONG, 0);
                }
                // The tenant's length comes first, so no two pairs of names
                // put together the same key. A sender without a principal is
                // known by its address, in a table of its own.
                self.scratch.clear();
                self.scratch.push(tenant.len() as u8);
                self.scratch.extend_from_slice(tenant);
                if principal.is_empty() {
                    push_host(&mut self.scratch, ctx.conn.peer.ip());
                    (&self.scratch[..], &mut self.hosts)
                } else {
                    self.scratch.extend_from_slice(principal);
                    (&self.scratch[..], &mut self.table)
                }
            }
        };
        let (default, overrides) = (self.default, &self.overrides);
        let made = table.bucket(key, ctx.now, || {
            overrides.get(tenant).copied().unwrap_or(default)
        });
        let bucket = match made {
            Ok(bucket) => bucket,
            Err(millis) => return refuse(RefusalCode::RateLimited, DETAIL_LIMITED, millis),
        };
        match bucket.take(ctx.now) {
            Take::Pass => Verdict::Pass,
            Take::Wait(millis) => refuse(RefusalCode::RateLimited, DETAIL_LIMITED, millis),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1_000_000_000;
    const MILLI: u64 = 1_000_000;

    fn bucket(per_second: u32, burst: u32) -> Bucket {
        Bucket::new(Arc::from(&b"k"[..]), Limit::new(per_second, burst), 0)
    }

    /// Takes until refused; returns how many passed and the hint.
    fn drain(bucket: &mut Bucket, now: Nanos) -> (u64, u32) {
        let mut passed = 0;
        loop {
            match bucket.take(now) {
                Take::Pass => passed += 1,
                Take::Wait(hint) => return (passed, hint),
            }
        }
    }

    #[test]
    fn a_new_bucket_holds_the_burst() {
        let mut b = bucket(10, 5);
        assert_eq!(b.level, 5 * TOKEN);
        assert_eq!(drain(&mut b, 0), (5, 100));
        assert_eq!(b.level, 0);
    }

    #[test]
    fn tokens_arrive_at_the_rate() {
        let mut b = bucket(10, 5);
        drain(&mut b, 0);
        // One token every 100 ms.
        assert_eq!(b.take(99 * MILLI), Take::Wait(1));
        assert_eq!(b.take(100 * MILLI - 1), Take::Wait(1));
        assert_eq!(b.take(100 * MILLI), Take::Pass);
        assert_eq!(b.take(100 * MILLI), Take::Wait(100));
        assert_eq!(b.take(150 * MILLI), Take::Wait(50));
        assert_eq!(b.take(350 * MILLI), Take::Pass);
        assert_eq!(b.take(350 * MILLI), Take::Pass);
        assert_eq!(b.take(350 * MILLI), Take::Wait(50));
    }

    #[test]
    fn a_refusal_takes_nothing() {
        let mut b = bucket(1, 1);
        assert_eq!(b.take(0), Take::Pass);
        for _ in 0..1000 {
            assert_eq!(b.take(SECOND / 2), Take::Wait(500));
        }
        assert_eq!(b.level, TOKEN / 2);
        assert_eq!(b.take(SECOND), Take::Pass);
    }

    #[test]
    fn the_level_never_exceeds_the_burst() {
        let mut b = bucket(10, 5);
        drain(&mut b, 0);
        assert_eq!(drain(&mut b, 3_600 * SECOND), (5, 100));
        assert_eq!(drain(&mut b, 3_600 * SECOND + 250 * MILLI), (2, 50));
    }

    #[test]
    fn the_hint_is_rounded_up_to_a_millisecond() {
        // A third of a second is 333.33... ms.
        let mut b = bucket(3, 1);
        assert_eq!(drain(&mut b, 0), (1, 334));
        // A nanosecond more than a millisecond to go says two; a
        // millisecond or less says one.
        let mut b = bucket(1, 1);
        drain(&mut b, 0);
        assert_eq!(b.take(SECOND - MILLI - 1), Take::Wait(2));
        assert_eq!(b.take(SECOND - MILLI), Take::Wait(1));
        assert_eq!(b.take(SECOND - 1), Take::Wait(1));
        assert_eq!(b.take(SECOND), Take::Pass);
        // The fastest rate still says at least one.
        let mut b = bucket(u32::MAX, 1);
        assert_eq!(drain(&mut b, 0), (1, 1));
    }

    #[test]
    fn waiting_for_the_hint_is_enough_and_one_millisecond_less_is_not() {
        for per_second in [1, 2, 3, 7, 10, 60, 999, 1_000, 1_001, 12_345, 1_000_000] {
            for elapsed in [0, 1, 999, MILLI, 7 * MILLI + 13, 250 * MILLI] {
                let mut b = bucket(per_second, 1);
                assert_eq!(b.take(0), Take::Pass);
                let hint = match b.take(elapsed) {
                    Take::Wait(hint) => hint,
                    Take::Pass => continue,
                };
                assert!(hint >= 1);
                let mut early = b.clone();
                let mut on_time = b.clone();
                if hint > 1 {
                    let at = elapsed + (hint as u64 - 1) * MILLI;
                    assert!(
                        matches!(early.take(at), Take::Wait(_)),
                        "{per_second}/s after {elapsed} ns: passed before the hint"
                    );
                }
                assert_eq!(
                    on_time.take(elapsed + hint as u64 * MILLI),
                    Take::Pass,
                    "{per_second}/s after {elapsed} ns: refused at the hint {hint}"
                );
            }
        }
    }

    #[test]
    fn a_zero_rate_never_refills_and_gives_no_hint() {
        let mut b = bucket(0, 3);
        assert_eq!(drain(&mut b, 0), (3, 0));
        assert_eq!(b.take(u64::MAX), Take::Wait(0));
    }

    #[test]
    fn a_zero_burst_never_passes_and_gives_no_hint() {
        let mut b = bucket(1_000, 0);
        assert_eq!(b.take(0), Take::Wait(0));
        assert_eq!(b.take(u64::MAX), Take::Wait(0));
        let mut b = bucket(0, 0);
        assert_eq!(b.take(5), Take::Wait(0));
    }

    #[test]
    fn the_longest_gap_and_the_largest_limit_do_not_overflow() {
        let mut b = bucket(u32::MAX, u32::MAX);
        assert_eq!(b.level, u32::MAX as u64 * TOKEN);
        assert_eq!(b.take(0), Take::Pass);
        assert_eq!(b.take(u64::MAX), Take::Pass);
        assert_eq!(b.level, (u32::MAX as u64 - 1) * TOKEN);

        let mut b = bucket(u32::MAX, 2);
        assert_eq!(drain(&mut b, 0), (2, 1));
        assert_eq!(drain(&mut b, u64::MAX), (2, 1));

        let mut b = bucket(1, u32::MAX);
        b.level = 0;
        assert_eq!(b.take(u64::MAX), Take::Pass);
        assert_eq!(b.level, u32::MAX as u64 * TOKEN - TOKEN);
    }

    #[test]
    fn a_clock_that_goes_backwards_adds_nothing() {
        let mut b = bucket(10, 1);
        assert_eq!(b.take(10 * SECOND), Take::Pass);
        assert_eq!(b.take(SECOND), Take::Wait(100));
        assert_eq!(b.take(0), Take::Wait(100));
        assert_eq!(b.seen, 10 * SECOND);
        // Time is counted from the latest moment seen.
        assert_eq!(b.take(10 * SECOND + 50 * MILLI), Take::Wait(50));
        assert_eq!(b.take(10 * SECOND + 100 * MILLI), Take::Pass);
    }

    /// The keys in the table from the most to the least recently used,
    /// checking the list in both directions on the way.
    fn order(table: &Table) -> Vec<Vec<u8>> {
        let mut forward = Vec::new();
        let mut at = table.newest;
        let mut before = NIL;
        while at != NIL {
            let bucket = &table.buckets[at as usize];
            assert_eq!(bucket.newer, before);
            assert_eq!(table.index.get(&bucket.key), Some(&at));
            forward.push(bucket.key.to_vec());
            before = at;
            at = bucket.older;
        }
        assert_eq!(table.oldest, before);
        assert_eq!(forward.len(), table.buckets.len());
        assert_eq!(forward.len(), table.index.len());
        forward
    }

    /// Uses the bucket for `key` without drawing from it, so that it stays
    /// full.
    fn touch(table: &mut Table, key: &[u8], now: Nanos) {
        table.bucket(key, now, || Limit::new(1, 1)).unwrap();
    }

    /// Uses the bucket for `key` and draws one token from it.
    fn draw(table: &mut Table, key: &[u8], now: Nanos, limit: Limit) -> Take {
        table.bucket(key, now, || limit).unwrap().take(now)
    }

    #[test]
    fn the_table_keeps_buckets_in_order_of_use() {
        let mut table = Table::new(4);
        assert!(order(&table).is_empty());
        touch(&mut table, b"a", 1);
        assert_eq!(order(&table), [b"a"]);
        touch(&mut table, b"a", 2);
        assert_eq!(order(&table), [b"a"]);
        touch(&mut table, b"b", 3);
        touch(&mut table, b"c", 4);
        assert_eq!(order(&table), [b"c", b"b", b"a"]);
        touch(&mut table, b"a", 5);
        assert_eq!(order(&table), [b"a", b"c", b"b"]);
        touch(&mut table, b"c", 6);
        assert_eq!(order(&table), [b"c", b"a", b"b"]);
        touch(&mut table, b"c", 7);
        assert_eq!(order(&table), [b"c", b"a", b"b"]);
        touch(&mut table, b"b", 8);
        assert_eq!(order(&table), [b"b", b"c", b"a"]);
    }

    #[test]
    fn a_full_table_replaces_the_bucket_idle_for_longest() {
        let mut table = Table::new(3);
        touch(&mut table, b"a", 1);
        touch(&mut table, b"b", 2);
        touch(&mut table, b"c", 3);
        touch(&mut table, b"a", 4);
        // "b" has been idle for longest.
        touch(&mut table, b"d", 5);
        assert_eq!(order(&table), [b"d", b"a", b"c"]);
        assert_eq!(table.buckets.len(), 3);
        touch(&mut table, b"e", 6);
        assert_eq!(order(&table), [b"e", b"d", b"a"]);
        touch(&mut table, b"b", 7);
        assert_eq!(order(&table), [b"b", b"e", b"d"]);
    }

    #[test]
    fn a_table_of_one_bucket_works() {
        let mut table = Table::new(1);
        touch(&mut table, b"a", 1);
        touch(&mut table, b"a", 2);
        assert_eq!(order(&table), [b"a"]);
        touch(&mut table, b"b", 3);
        assert_eq!(order(&table), [b"b"]);
        touch(&mut table, b"a", 4);
        assert_eq!(order(&table), [b"a"]);
    }

    #[test]
    fn the_table_size_is_brought_into_range() {
        assert_eq!(Table::new(0).max, 1);
        assert_eq!(Table::new(7).max, 7);
        assert_eq!(Table::new(usize::MAX).max, MAX_BUCKETS);
        assert_eq!(
            RateLimit::new(Limit::new(1, 1)).bucket_limit(),
            DEFAULT_MAX_BUCKETS
        );
        assert_eq!(
            RateLimit::new(Limit::new(1, 1))
                .max_buckets(0)
                .bucket_limit(),
            1
        );
    }

    #[test]
    fn a_replaced_bucket_keeps_nothing_of_the_old_one() {
        let mut table = Table::new(1);
        let a = table.bucket(b"a", 0, || Limit::new(1, 2)).unwrap();
        assert_eq!(a.take(0), Take::Pass);
        assert_eq!(a.take(0), Take::Pass);
        assert_eq!(a.take(0), Take::Wait(1000));
        // By two seconds "a" has filled up again, so "b" may have its place.
        let b = table.bucket(b"b", 2 * SECOND, || Limit::new(7, 3)).unwrap();
        assert_eq!(b.limit, Limit::new(7, 3));
        assert_eq!(b.level, 3 * TOKEN);
        assert_eq!(b.seen, 2 * SECOND);
        assert_eq!(&b.key[..], b"b");
    }

    #[test]
    fn a_bucket_is_given_up_only_once_it_has_filled_up_again() {
        let limit = Limit::new(1, 1);
        let mut table = Table::new(2);
        assert_eq!(draw(&mut table, b"a", 0, limit), Take::Pass);
        touch(&mut table, b"b", 0);
        // "a" was used longest ago but still owes a token, so "b" goes.
        touch(&mut table, b"c", 1);
        assert_eq!(order(&table), [b"c", b"a"]);
        touch(&mut table, b"d", 2);
        assert_eq!(order(&table), [b"d", b"a"]);
        // A second after it was drawn from, "a" is full and may go.
        touch(&mut table, b"e", SECOND);
        assert_eq!(order(&table), [b"e", b"d"]);
    }

    #[test]
    fn a_full_table_with_no_bucket_filled_up_has_no_place() {
        let limit = Limit::new(10, 1);
        let mut table = Table::new(2);
        assert_eq!(draw(&mut table, b"a", 0, limit), Take::Pass);
        assert_eq!(draw(&mut table, b"b", 20 * MILLI, limit), Take::Pass);
        // "a" fills up at 100 ms and "b" at 120 ms.
        let mut asked = false;
        let refused = table.bucket(b"c", 50 * MILLI, || {
            asked = true;
            limit
        });
        assert_eq!(refused.err(), Some(50));
        assert!(!asked, "no bucket was made");
        assert_eq!(order(&table), [b"b", b"a"]);
        assert_eq!(table.bucket(b"c", 99 * MILLI, || limit).err(), Some(1));
        // Nothing of "a" or "b" was forgotten.
        assert_eq!(draw(&mut table, b"b", 99 * MILLI, limit), Take::Wait(21));
        touch(&mut table, b"c", 100 * MILLI);
        assert_eq!(order(&table), [b"c", b"b"]);
    }

    #[test]
    fn with_a_rate_of_zero_a_bucket_drawn_from_keeps_its_place() {
        let limit = Limit::new(0, 1);
        let mut table = Table::new(1);
        assert_eq!(draw(&mut table, b"a", 0, limit), Take::Pass);
        assert_eq!(table.bucket(b"b", u64::MAX, || limit).err(), Some(0));
        assert_eq!(order(&table), [b"a"]);
        // A bucket that never held anything is always full.
        let mut table = Table::new(1);
        assert_eq!(draw(&mut table, b"a", 0, Limit::new(0, 0)), Take::Wait(0));
        touch(&mut table, b"b", 0);
        assert_eq!(order(&table), [b"b"]);
    }

    #[test]
    fn the_search_for_a_place_is_bounded_and_moves_on() {
        let limit = Limit::new(1, 1);
        let mut table = Table::new(10);
        let keys: Vec<Vec<u8>> = (0..10u8).map(|i| vec![b'k', i]).collect();
        for key in &keys[..LOOK_AT] {
            assert_eq!(draw(&mut table, key, 0, limit), Take::Pass);
        }
        for key in &keys[LOOK_AT..] {
            touch(&mut table, key, 0);
        }
        // The eight used longest ago all still owe a token. The search
        // stops there, though two full buckets are held behind them.
        assert_eq!(table.bucket(b"new", 1, || limit).err(), Some(1000));
        assert_eq!(table.buckets.len(), 10);
        // Those eight went to the end of the line, so the next search finds
        // a full one at once.
        touch(&mut table, b"new", 2);
        assert_eq!(table.buckets.len(), 10);
        let held = order(&table);
        assert_eq!(held[0], b"new");
        assert!(!held.contains(&keys[LOOK_AT]));
        assert!(held.contains(&keys[LOOK_AT + 1]));
    }

    #[test]
    fn the_limit_is_asked_for_only_when_a_bucket_is_made() {
        let mut table = Table::new(2);
        let mut asked = 0;
        for _ in 0..3 {
            table
                .bucket(b"a", 0, || {
                    asked += 1;
                    Limit::new(1, 1)
                })
                .unwrap();
        }
        assert_eq!(asked, 1);
    }

    #[test]
    fn overrides_are_validated_and_bounded() {
        let limit = Limit::new(1, 1);
        assert_eq!(
            RateLimit::new(limit).with_override("", limit).err(),
            Some(ConfigError::Tenant)
        );
        assert_eq!(
            RateLimit::new(limit)
                .with_override(vec![b'x'; MAX_TENANT_LEN + 1], limit)
                .err(),
            Some(ConfigError::Tenant)
        );
        let mut check = RateLimit::new(limit);
        for i in 0..MAX_OVERRIDES {
            check = check.with_override(format!("t{i}"), limit).unwrap();
        }
        let check = check.with_override("t0", Limit::new(9, 9)).unwrap();
        assert_eq!(check.limit_for(b"t0"), Limit::new(9, 9));
        assert_eq!(check.limit_for(b"t1"), limit);
        assert_eq!(
            check.with_override("one-more", limit).err(),
            Some(ConfigError::Full)
        );
    }
}
