//! Requests set aside: a command whose run missed data the engine's table
//! does not hold, and every request for the same routing key that came
//! after it, in a chain for that key, served first in, first out.
//!
//! Everything is reserved at start: the slots, the index of chains, the
//! counts by tenant, the queue of chains ready to run and the queue of
//! deadlines. A slot keeps its buffer for the caller's bytes from one
//! request to the next.

use std::collections::VecDeque;

use bytes::Bytes;
use zr_core::{App, IdemKey, Lsn, Mark, Promise, Timestamp, hash64};

use crate::engine::{Caller, Judgement};
use crate::observer::CommandMeta;

pub(crate) const NONE: u32 = u32::MAX;

/// What a caller's bytes take in a slot before it grows.
const CALLER_BYTES: usize = 256;

/// A request set aside.
pub(crate) enum Request<A: App, T> {
    /// The point its answer waits for is the one `promise` names.
    Command {
        token: T,
        idem: Option<IdemKey>,
        command: A::Command,
        meta: Option<Box<CommandMeta>>,
        promise: Promise,
    },
    /// The point its answer waits for is the one `promise` names.
    Query {
        token: T,
        after: Option<Lsn>,
        query: A::Query,
        promise: Promise,
    },
    Signal {
        token: T,
        payload: Bytes,
    },
    /// An authenticated subscribe decided by `App::admit`, ordered behind any
    /// parked requests for its key.
    Subscribe {
        token: T,
        after: Option<Mark>,
        promise: Promise,
        override_judgement: Option<Judgement>,
    },
    /// A timer's command: nobody waits for it, so it is never refused, but
    /// dropped with its timer left due.
    Timer {
        id: u64,
        stamp: u64,
        command: A::Command,
    },
}

impl<A: App, T> Request<A, T> {
    /// Where its answer goes; a timer's command has none.
    pub(crate) fn token(&self) -> Option<&T> {
        match self {
            Request::Command { token, .. }
            | Request::Query { token, .. }
            | Request::Signal { token, .. }
            | Request::Subscribe { token, .. } => Some(token),
            Request::Timer { .. } => None,
        }
    }

    /// Whether it writes a record if it runs to the end.
    pub(crate) fn writes(&self) -> bool {
        matches!(self, Request::Command { .. } | Request::Timer { .. })
    }

    /// Its token, the rest dropped.
    pub(crate) fn into_token(self) -> Option<T> {
        match self {
            Request::Command { token, .. }
            | Request::Query { token, .. }
            | Request::Signal { token, .. }
            | Request::Subscribe { token, .. } => Some(token),
            Request::Timer { .. } => None,
        }
    }
}

/// One slot of the park.
pub(crate) struct Slot<A: App, T> {
    pub(crate) request: Option<Request<A, T>>,
    /// The routing key, the principal and the tenant, one after another.
    bytes: Vec<u8>,
    key: usize,
    principal: usize,
    tenant: u64,
    /// The next request of the chain.
    next: u32,
    /// Runs of `decide` so far that missed.
    pub(crate) runs: u8,
    /// Its turn of asking for loads, which the jobs it asks carry, so a job
    /// that comes back after the request left or asked again is known.
    pub(crate) turn: u32,
    /// Jobs asked and not back.
    pub(crate) out: u16,
    /// Jobs back and held for it until it is decided, a list through
    /// `LoadJob::next`.
    pub(crate) held: u32,
    /// Bytes of the jobs it holds.
    pub(crate) held_bytes: usize,
    /// When it last asked for loads.
    pub(crate) since: Timestamp,
    /// It could not ask for every load it needs, the pool of jobs being
    /// empty, and waits for a job as for a load.
    pub(crate) starved: bool,
    /// The framed bytes of its record when the record did not fit what was
    /// left of the batch: it runs again only once that much is left, so it
    /// loses at most one run to the batch. Zero otherwise.
    pub(crate) needed: u32,
    used: bool,
}

#[derive(Clone, Copy)]
struct Chain {
    hash: u64,
    head: u32,
    tail: u32,
}

const NO_CHAIN: Chain = Chain {
    hash: 0,
    head: NONE,
    tail: NONE,
};

/// The bound a new request was refused at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Full {
    Partition,
    Tenant,
    Bytes,
}

impl Full {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Full::Partition => "parked_commands_max",
            Full::Tenant => "parked_per_tenant",
            Full::Bytes => "parked_commands_bytes",
        }
    }
}

pub(crate) struct Park<A: App, T> {
    slots: Vec<Slot<A, T>>,
    free: Vec<u32>,
    chains: Vec<Chain>,
    chain_mask: usize,
    tenants: Vec<(u64, u32)>,
    tenant_mask: usize,
    /// Heads of chains that have every load they asked for, oldest first.
    ready: VecDeque<u32>,
    /// Requests waiting for loads, with their turn, in the order they asked.
    waits: VecDeque<(u32, u32, Timestamp)>,
    len: usize,
    bytes: usize,
    max: usize,
    per_tenant: usize,
    max_bytes: usize,
}

fn slot_cost<A: App, T>() -> usize {
    std::mem::size_of::<Slot<A, T>>()
}

impl<A: App, T> Park<A, T> {
    pub(crate) fn new(max: usize, per_tenant: usize, max_bytes: usize) -> Park<A, T> {
        let max = max.max(1);
        let slots = (0..max)
            .map(|_| Slot {
                request: None,
                bytes: Vec::with_capacity(CALLER_BYTES),
                key: 0,
                principal: 0,
                tenant: 0,
                next: NONE,
                runs: 0,
                turn: 0,
                out: 0,
                held: NONE,
                held_bytes: 0,
                since: Timestamp(0),
                starved: false,
                needed: 0,
                used: false,
            })
            .collect();
        let n = (2 * max).next_power_of_two();
        Park {
            slots,
            free: (0..max as u32).rev().collect(),
            chains: vec![NO_CHAIN; n],
            chain_mask: n - 1,
            tenants: vec![(0, 0); n],
            tenant_mask: n - 1,
            ready: VecDeque::with_capacity(max),
            waits: VecDeque::with_capacity(8 * max),
            len: 0,
            bytes: 0,
            max,
            per_tenant: per_tenant.max(1),
            max_bytes,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn slot(&self, at: u32) -> &Slot<A, T> {
        &self.slots[at as usize]
    }

    pub(crate) fn slot_mut(&mut self, at: u32) -> &mut Slot<A, T> {
        &mut self.slots[at as usize]
    }

    pub(crate) fn key(&self, at: u32) -> &[u8] {
        let s = &self.slots[at as usize];
        &s.bytes[..s.key]
    }

    /// Takes the caller's bytes out of the slot while its request runs, with
    /// where the key and the principal end; [`Park::give_caller`] puts them
    /// back. Nothing is copied or allocated.
    pub(crate) fn take_caller(&mut self, at: u32) -> (Vec<u8>, usize, usize) {
        let s = &mut self.slots[at as usize];
        (std::mem::take(&mut s.bytes), s.key, s.principal)
    }

    pub(crate) fn give_caller(&mut self, at: u32, bytes: Vec<u8>) {
        self.slots[at as usize].bytes = bytes;
    }

    /// Whether the slot holds a request that is in its turn of asking
    /// `turn`: a job that comes back for anything else is stale.
    pub(crate) fn is_waiting(&self, at: u32, turn: u32) -> bool {
        let s = &self.slots[at as usize];
        s.used && s.turn == turn
    }

    /// Whether the slot holds a request.
    pub(crate) fn is_used(&self, at: u32) -> bool {
        self.slots[at as usize].used
    }

    /// Whether a request waits for loads or for jobs to ask them with.
    fn waits(s: &Slot<A, T>, turn: u32) -> bool {
        s.used && s.turn == turn && (s.out > 0 || s.starved)
    }

    fn find_chain(&self, key: &[u8]) -> Option<usize> {
        let hash = hash64(key);
        let mut i = hash as usize & self.chain_mask;
        loop {
            let c = self.chains[i];
            if c.head == NONE {
                return None;
            }
            if c.hash == hash && self.key(c.head) == key {
                return Some(i);
            }
            i = (i + 1) & self.chain_mask;
        }
    }

    /// The first request of the chain for `key`, if there is one.
    pub(crate) fn chain(&self, key: &[u8]) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        self.find_chain(key).map(|i| self.chains[i].head)
    }

    fn tenant_at(&self, tenant: u64) -> (usize, bool) {
        let mut i = tenant as usize & self.tenant_mask;
        loop {
            let (t, n) = self.tenants[i];
            if n == 0 {
                return (i, false);
            }
            if t == tenant {
                return (i, true);
            }
            i = (i + 1) & self.tenant_mask;
        }
    }

    /// The bound a new request of `caller` would break, if any.
    pub(crate) fn full(&self, caller: &Caller<'_>) -> Option<Full> {
        if self.len >= self.max {
            return Some(Full::Partition);
        }
        let (at, found) = self.tenant_at(hash64(caller.tenant));
        if found && self.tenants[at].1 as usize >= self.per_tenant {
            return Some(Full::Tenant);
        }
        let need =
            slot_cost::<A, T>() + caller.key.len() + caller.principal.len() + caller.tenant.len();
        if self.bytes + need > self.max_bytes {
            return Some(Full::Bytes);
        }
        None
    }

    /// Sets `request` aside at the end of the chain for its key, made if
    /// there is none. Returns its slot, and whether it is the chain's first.
    /// The caller has checked [`Park::full`].
    pub(crate) fn park(&mut self, caller: &Caller<'_>, request: Request<A, T>) -> (u32, bool) {
        let at = self
            .free
            .pop()
            .expect("the bound of parked requests was checked");
        let tenant = hash64(caller.tenant);
        {
            let s = &mut self.slots[at as usize];
            s.bytes.clear();
            s.bytes.extend_from_slice(caller.key);
            s.key = s.bytes.len();
            s.bytes.extend_from_slice(caller.principal);
            s.principal = s.bytes.len();
            s.bytes.extend_from_slice(caller.tenant);
            s.tenant = tenant;
            s.request = Some(request);
            s.next = NONE;
            s.runs = 0;
            s.out = 0;
            s.held = NONE;
            s.held_bytes = 0;
            s.starved = false;
            s.needed = 0;
            s.used = true;
        }
        self.len += 1;
        self.bytes += slot_cost::<A, T>() + self.slots[at as usize].bytes.len();
        let (t, found) = self.tenant_at(tenant);
        if found {
            self.tenants[t].1 += 1;
        } else {
            self.tenants[t] = (tenant, 1);
        }
        match self.find_chain(caller.key) {
            Some(i) => {
                let tail = self.chains[i].tail;
                self.slots[tail as usize].next = at;
                self.chains[i].tail = at;
                (at, false)
            }
            None => {
                let hash = hash64(caller.key);
                let mut i = hash as usize & self.chain_mask;
                while self.chains[i].head != NONE {
                    i = (i + 1) & self.chain_mask;
                }
                self.chains[i] = Chain {
                    hash,
                    head: at,
                    tail: at,
                };
                (at, true)
            }
        }
    }

    /// Removes the first request of its chain, whose request has been
    /// taken and whose jobs have been given back. Returns the chain's next
    /// request, now its first, if any.
    pub(crate) fn leave(&mut self, at: u32) -> Option<u32> {
        let i = self
            .find_chain(self.key(at))
            .expect("a parked request is in its chain");
        debug_assert_eq!(self.chains[i].head, at);
        let next = self.slots[at as usize].next;
        if next == NONE {
            self.remove_chain(i);
        } else {
            self.chains[i].head = next;
        }
        self.free_slot(at);
        (next != NONE).then_some(next)
    }

    /// The first request of the chain for `key` that `pick` chooses, with
    /// the request before it in the chain, [`NONE`] if it is the first.
    pub(crate) fn find_in_chain(
        &self,
        key: &[u8],
        mut pick: impl FnMut(&Request<A, T>) -> bool,
    ) -> Option<(u32, u32)> {
        let mut prev = NONE;
        let mut at = self.chain(key)?;
        while at != NONE {
            let s = &self.slots[at as usize];
            if s.request.as_ref().is_some_and(&mut pick) {
                return Some((at, prev));
            }
            prev = at;
            at = s.next;
        }
        None
    }

    /// Removes a request that is not the first of its chain, the one after
    /// `prev`, whose request has been taken and whose jobs have been given
    /// back. The chain keeps its order.
    pub(crate) fn unlink(&mut self, at: u32, prev: u32) {
        let i = self
            .find_chain(self.key(at))
            .expect("a parked request is in its chain");
        debug_assert_ne!(self.chains[i].head, at);
        debug_assert_eq!(self.slots[prev as usize].next, at);
        let next = self.slots[at as usize].next;
        self.slots[prev as usize].next = next;
        if self.chains[i].tail == at {
            self.chains[i].tail = prev;
        }
        self.free_slot(at);
    }

    /// Frees the slot of a request that has left its chain.
    fn free_slot(&mut self, at: u32) {
        let s = &mut self.slots[at as usize];
        debug_assert!(s.held == NONE && s.out == 0);
        s.used = false;
        s.request = None;
        s.turn = s.turn.wrapping_add(1);
        let tenant = s.tenant;
        self.bytes -= slot_cost::<A, T>() + s.bytes.len() + s.held_bytes;
        s.held_bytes = 0;
        if s.bytes.capacity() > CALLER_BYTES * 16 {
            s.bytes = Vec::with_capacity(CALLER_BYTES);
        }
        self.len -= 1;
        let (t, found) = self.tenant_at(tenant);
        debug_assert!(found);
        self.tenants[t].1 -= 1;
        if self.tenants[t].1 == 0 {
            self.remove_tenant(t);
        }
        self.free.push(at);
    }

    fn remove_chain(&mut self, mut i: usize) {
        // Backward shift: each entry after the hole that would be found from
        // its home through the hole moves into it.
        loop {
            self.chains[i] = NO_CHAIN;
            let mut j = i;
            loop {
                j = (j + 1) & self.chain_mask;
                let c = self.chains[j];
                if c.head == NONE {
                    return;
                }
                let home = c.hash as usize & self.chain_mask;
                let between = if i <= j {
                    i < home && home <= j
                } else {
                    i < home || home <= j
                };
                if !between {
                    self.chains[i] = c;
                    i = j;
                    break;
                }
            }
        }
    }

    fn remove_tenant(&mut self, mut i: usize) {
        loop {
            self.tenants[i] = (0, 0);
            let mut j = i;
            loop {
                j = (j + 1) & self.tenant_mask;
                let (t, n) = self.tenants[j];
                if n == 0 {
                    return;
                }
                let home = t as usize & self.tenant_mask;
                let between = if i <= j {
                    i < home && home <= j
                } else {
                    i < home || home <= j
                };
                if !between {
                    self.tenants[i] = (t, n);
                    i = j;
                    break;
                }
            }
        }
    }

    /// Charges or releases bytes of jobs held for the request at `at`.
    pub(crate) fn charge(&mut self, at: u32, bytes: usize) {
        self.slots[at as usize].held_bytes += bytes;
        self.bytes += bytes;
    }

    pub(crate) fn release(&mut self, at: u32, bytes: usize) {
        self.slots[at as usize].held_bytes -= bytes;
        self.bytes -= bytes;
    }

    /// Marks the first request of a chain ready to run again.
    pub(crate) fn ready(&mut self, at: u32) {
        self.ready.push_back(at);
    }

    /// Puts the first request of a chain back at the front of those ready,
    /// when the turn ends before it could run.
    pub(crate) fn ready_first(&mut self, at: u32) {
        self.ready.push_front(at);
    }

    /// Takes the first request of a chain off the queue of those ready to
    /// run, when it leaves before it runs: its slot may be taken again.
    pub(crate) fn unready(&mut self, at: u32) {
        self.ready.retain(|&ready| ready != at);
    }

    pub(crate) fn next_ready(&mut self) -> Option<u32> {
        self.ready.pop_front()
    }

    pub(crate) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Notes that the request at `at` asked for loads at `now`, in a new
    /// turn of asking.
    pub(crate) fn waiting(&mut self, at: u32, now: Timestamp) -> u32 {
        let s = &mut self.slots[at as usize];
        s.turn = s.turn.wrapping_add(1);
        s.since = now;
        let turn = s.turn;
        if self.waits.len() == self.waits.capacity() {
            // Drop what no longer waits before the queue would grow.
            let slots = &self.slots;
            self.waits.retain(|&(at, turn, _)| {
                slots[at as usize].used && slots[at as usize].turn == turn
            });
        }
        self.waits.push_back((at, turn, now));
        turn
    }

    /// The oldest request still waiting for loads since before `before`.
    pub(crate) fn overdue(&mut self, before: Timestamp) -> Option<u32> {
        while let Some(&(at, turn, since)) = self.waits.front() {
            if !Park::waits(&self.slots[at as usize], turn) {
                self.waits.pop_front();
                continue;
            }
            if since >= before {
                return None;
            }
            self.waits.pop_front();
            return Some(at);
        }
        None
    }

    /// When the oldest wait for loads began, if any request waits.
    pub(crate) fn oldest_wait(&self) -> Option<Timestamp> {
        self.waits
            .iter()
            .find(|&&(at, turn, _)| Park::waits(&self.slots[at as usize], turn))
            .map(|&(_, _, since)| since)
    }

    /// Takes every request set aside, in no particular order, and forgets
    /// them all. The jobs they hold are the caller's to take back.
    pub(crate) fn drain(&mut self, mut each: impl FnMut(Request<A, T>)) {
        for s in &mut self.slots {
            if let Some(request) = s.request.take() {
                each(request);
            }
            s.held = NONE;
            s.out = 0;
            s.starved = false;
        }
        self.reset();
    }

    /// Forgets every request, once each has been taken and its jobs given
    /// back.
    pub(crate) fn reset(&mut self) {
        self.free.clear();
        for (i, s) in self.slots.iter_mut().enumerate().rev() {
            debug_assert!(s.request.is_none() && s.held == NONE);
            s.used = false;
            s.request = None;
            s.turn = s.turn.wrapping_add(1);
            s.held_bytes = 0;
            self.free.push(i as u32);
        }
        self.chains.fill(NO_CHAIN);
        self.tenants.fill((0, 0));
        self.ready.clear();
        self.waits.clear();
        self.len = 0;
        self.bytes = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{DecideCtx, QueryCtx};

    struct Nothing;

    impl App for Nothing {
        type Command = u32;
        type Query = ();
        type Fact = ();
        type Reply = ();
        type Answer = ();
        type Rejection = ();
        type State = ();

        fn init(&self, _: u32) {}

        fn decide(&self, _: &(), _: &u32, _: &DecideCtx<'_>, _: &mut Vec<()>) -> Result<(), ()> {
            Ok(())
        }

        fn apply(&self, _: &mut (), _: &(), _: &mut zr_core::ApplyCtx<'_>) {}

        fn query(&self, _: &(), _: &(), _: &QueryCtx<'_>) {}

        fn encode_fact(&self, _: &(), _: &zr_core::CodecCtx<'_>, _: &mut Vec<u8>) {}

        fn decode_fact(
            &self,
            _: &[u8],
            _: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<()>, zr_core::CodecError> {
            Ok(zr_core::DecodeOutcome::Value(()))
        }

        fn encode_reply(&self, _: &(), _: &zr_core::CodecCtx<'_>, _: &mut Vec<u8>) {}

        fn decode_reply(
            &self,
            _: &[u8],
            _: &zr_core::CodecCtx<'_>,
        ) -> Result<zr_core::DecodeOutcome<()>, zr_core::CodecError> {
            Ok(zr_core::DecodeOutcome::Value(()))
        }
    }

    fn caller<'a>(key: &'a [u8], tenant: &'a [u8]) -> Caller<'a> {
        Caller {
            key,
            principal: b"p",
            tenant,
        }
    }

    fn command(n: u32) -> Request<Nothing, u32> {
        Request::Command {
            token: n,
            idem: None,
            command: n,
            meta: None,
            promise: Promise::Durable,
        }
    }

    fn token(r: &Request<Nothing, u32>) -> u32 {
        match r {
            Request::Command { token, .. } => *token,
            _ => unreachable!(),
        }
    }

    #[test]
    fn chains_keep_the_order_of_arrival_for_a_key() {
        let mut park: Park<Nothing, u32> = Park::new(64, 64, 1 << 20);
        let mut rng = zr_base::Rng::new(7);
        let keys: [&[u8]; 5] = [b"a", b"b", b"c", b"d", b"e"];
        let mut model: Vec<VecDeque<u32>> = vec![VecDeque::new(); keys.len()];
        let mut heads: Vec<Option<u32>> = vec![None; keys.len()];
        let mut n = 0;
        for _ in 0..20_000 {
            let k = rng.below(keys.len() as u64) as usize;
            if rng.chance(1, 2) && park.full(&caller(keys[k], b"t")).is_none() {
                n += 1;
                let (at, first) = park.park(&caller(keys[k], b"t"), command(n));
                assert_eq!(first, model[k].is_empty());
                if first {
                    heads[k] = Some(at);
                }
                model[k].push_back(n);
            } else if let Some(head) = heads[k] {
                assert_eq!(park.chain(keys[k]), Some(head));
                let r = park.slot_mut(head).request.take().unwrap();
                assert_eq!(Some(token(&r)), model[k].pop_front());
                heads[k] = park.leave(head);
                assert_eq!(heads[k].is_none(), model[k].is_empty());
            } else {
                assert_eq!(park.chain(keys[k]), None);
            }
            assert_eq!(park.len(), model.iter().map(VecDeque::len).sum::<usize>());
        }
    }

    #[test]
    fn a_request_taken_from_inside_its_chain_leaves_the_rest_in_order() {
        let mut park: Park<Nothing, u32> = Park::new(64, 64, 1 << 20);
        let mut rng = zr_base::Rng::new(11);
        let keys: [&[u8]; 3] = [b"a", b"b", b"c"];
        let mut model: Vec<VecDeque<(u32, u32)>> = vec![VecDeque::new(); keys.len()];
        let mut n = 0;
        for _ in 0..20_000 {
            let k = rng.below(keys.len() as u64) as usize;
            match rng.below(3) {
                0 if park.full(&caller(keys[k], b"t")).is_none() => {
                    n += 1;
                    let (at, first) = park.park(&caller(keys[k], b"t"), command(n));
                    assert_eq!(first, model[k].is_empty());
                    model[k].push_back((at, n));
                }
                1 if model[k].len() >= 2 => {
                    let i = 1 + rng.below(model[k].len() as u64 - 1) as usize;
                    let (at, wanted) = model[k][i];
                    let found = park.find_in_chain(keys[k], |r| token(r) == wanted);
                    assert_eq!(found, Some((at, model[k][i - 1].0)));
                    park.slot_mut(at).request = None;
                    park.unlink(at, model[k][i - 1].0);
                    model[k].remove(i);
                }
                _ => {
                    if let Some((head, wanted)) = model[k].pop_front() {
                        assert_eq!(park.chain(keys[k]), Some(head));
                        let r = park.slot_mut(head).request.take().unwrap();
                        assert_eq!(token(&r), wanted);
                        assert_eq!(park.leave(head), model[k].front().map(|&(at, _)| at));
                    } else {
                        assert_eq!(park.chain(keys[k]), None);
                    }
                }
            }
            assert_eq!(park.len(), model.iter().map(VecDeque::len).sum::<usize>());
        }
        // Every chain still runs to its end in order, and every slot is free.
        for k in 0..keys.len() {
            while let Some((head, wanted)) = model[k].pop_front() {
                let r = park.slot_mut(head).request.take().unwrap();
                assert_eq!(token(&r), wanted);
                assert_eq!(park.leave(head), model[k].front().map(|&(at, _)| at));
            }
            assert_eq!(park.chain(keys[k]), None);
        }
        assert!(park.is_empty());
        assert_eq!(park.free.len(), 64);
        assert_eq!(park.bytes, 0);
    }

    #[test]
    fn bounds_are_named() {
        let mut park: Park<Nothing, u32> = Park::new(4, 2, 1 << 20);
        park.park(&caller(b"a", b"x"), command(1));
        park.park(&caller(b"b", b"x"), command(2));
        assert_eq!(park.full(&caller(b"c", b"x")), Some(Full::Tenant));
        assert_eq!(park.full(&caller(b"c", b"y")), None);
        park.park(&caller(b"c", b"y"), command(3));
        park.park(&caller(b"d", b"z"), command(4));
        assert_eq!(park.full(&caller(b"e", b"w")), Some(Full::Partition));
        let small: Park<Nothing, u32> = Park::new(4, 4, 10);
        assert_eq!(small.full(&caller(b"e", b"w")), Some(Full::Bytes));
        assert_eq!(Full::Bytes.name(), "parked_commands_bytes");
    }
}
