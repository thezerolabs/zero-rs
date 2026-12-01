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

/// One check. Each edge core has its own instance, so a check needs no
/// locking for its own state.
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
    /// gives each of those messages what they decided. Every check after
    /// them still runs for each message.
    ///
    /// The default is false: the check runs for every message (D262).
    fn credential_only(&self) -> bool {
        false
    }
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
    /// No checks: every message passes.
    pub fn new() -> Checks {
        Checks::default()
    }

    /// Adds a check to a slot. Checks in the same slot run in the order they
    /// were added.
    pub fn add(&mut self, slot: Slot, check: Box<dyn Check>) {
        let at = self.checks.partition_point(|(s, _)| *s <= slot);
        self.checks.insert(at, (slot, check));
        self.lead = self
            .checks
            .iter()
            .take_while(|(_, check)| check.credential_only())
            .count();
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
        run_all(&mut self.checks, message, ctx)
    }

    /// Runs every check for a message sent with `shared`'s credential, and
    /// decides as [`Checks::run`] would.
    ///
    /// The checks at the front that look at nothing but the credential run
    /// for the first such message on the connection at this time, and what
    /// they decided is kept in `shared` for the others: the verdict, and the
    /// principal and tenant they set. The checks after them run for each
    /// message.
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
        let key = (ctx.conn.id, ctx.now, ctx.wall);
        let outcome = match &shared.decided {
            Some(decided) if (decided.conn, decided.now, decided.wall) == key => {
                decided.outcome.clone()
            }
            _ => {
                let outcome = match run_all(&mut self.checks[..lead], message, ctx) {
                    Verdict::Pass => Ok((message.principal.clone(), message.tenant.clone())),
                    Verdict::Refuse(refusal) => Err(refusal),
                };
                shared.decided = Some(Decided {
                    conn: ctx.conn.id,
                    now: ctx.now,
                    wall: ctx.wall,
                    outcome: outcome.clone(),
                });
                outcome
            }
        };
        match outcome {
            Ok((principal, tenant)) => {
                message.principal = principal;
                message.tenant = tenant;
                run_all(&mut self.checks[lead..], message, ctx)
            }
            Err(refusal) => Verdict::Refuse(refusal),
        }
    }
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
}
