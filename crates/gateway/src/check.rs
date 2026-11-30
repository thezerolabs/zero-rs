//! Check slots: where policy plugs into the gateway.
//!
//! The gateway owns the mechanism: a fixed sequence of slots that every
//! message passes through, for every protocol, before it is routed. What sits
//! in a slot is policy and comes from outside: an extension crate or the
//! application.
//!
//! A check runs in memory on an edge core. It must not block, do I/O or wait
//! on anything; state it needs must already be in memory.

use zr_core::{Nanos, Refusal, Timestamp};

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

/// One check. Each edge core has its own instance, so a check needs no
/// locking for its own state.
pub trait Check: Send + 'static {
    /// A short name, used in metrics and logs.
    fn name(&self) -> &'static str;

    /// Looks at a message and passes or refuses it. A check may fill in
    /// `principal` and `tenant`, and may rewrite the routing key.
    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict;
}

/// The checks of one edge core, in slot order.
#[derive(Default)]
pub struct Checks {
    checks: Vec<(Slot, Box<dyn Check>)>,
}

impl Checks {
    /// No checks: every message passes.
    pub fn new() -> Checks {
        Checks::default()
    }

    /// Adds a check to a slot. Checks in the same slot run in the order they
    /// were added.
    pub fn add(&mut self, slot: Slot, check: Box<dyn Check>) {
        let at = self.checks.partition_point(|(s, _)| *s <= slot);
        self.checks.insert(at, (slot, check));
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

    /// Runs every check in order and stops at the first refusal.
    pub fn run(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        for (_, check) in &mut self.checks {
            if let Verdict::Refuse(r) = check.check(message, ctx) {
                return Verdict::Refuse(r);
            }
        }
        Verdict::Pass
    }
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
}
