//! A message that is judged and not sent on: the size limits and the checks
//! say yes or no, and nothing else happens.

use bytes::Bytes;
use zero_rs_gateway::{
    Backend, Check, CheckCtx, Checks, ConnInfo, ConnState, Dispatch, Gateway, Limits, Message,
    RequestId, Slot, Verdict,
};
use zr_core::{BlobRef, PartitionId, Refusal, RefusalCode, Timestamp};

/// A backend that counts what reaches it.
#[derive(Default)]
struct Fake {
    routed: usize,
    others: usize,
}

impl Backend for Fake {
    fn partition_of(&self, _key: &[u8]) -> PartitionId {
        0
    }

    fn route(&mut self, _conn: u64, _message: Message) -> Result<(), Refusal> {
        self.routed += 1;
        Ok(())
    }

    fn drop_subscription(&mut self, _conn: u64, _request: RequestId, _key: Bytes) {
        self.others += 1;
    }

    fn store_blob(
        &mut self,
        _conn: u64,
        _request: RequestId,
        _tenant: Bytes,
        _data: Bytes,
    ) -> Result<(), Refusal> {
        self.others += 1;
        Ok(())
    }

    fn load_blob(
        &mut self,
        _conn: u64,
        _request: RequestId,
        _tenant: Bytes,
        _blob: BlobRef,
    ) -> Result<(), Refusal> {
        self.others += 1;
        Ok(())
    }
}

/// Passes a credential `user:<name>` and refuses every other. It refuses
/// too a message that comes with a principal already set, and counts what
/// it is shown.
#[derive(Default)]
struct Users {
    seen: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Check for Users {
    fn name(&self) -> &'static str {
        "users"
    }

    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        self.seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(ctx.now, 77, "checks see the time the gateway was given");
        if !message.principal.is_empty() || !message.tenant.is_empty() {
            return Verdict::Refuse(Refusal::new(
                RefusalCode::Forbidden,
                "the carrier said who sent the message",
            ));
        }
        match message.credential.strip_prefix(b"user:") {
            Some(name) => {
                message.principal = Bytes::copy_from_slice(name);
                Verdict::Pass
            }
            None => Verdict::Refuse(Refusal::new(
                RefusalCode::Unauthorized,
                "unknown credential",
            )),
        }
    }
}

fn gateway(
    limits: Limits,
) -> (
    Gateway<Fake>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let users = Users::default();
    let seen = users.seen.clone();
    let checks = Checks::new().with(Slot::Authenticate, Box::new(users));
    let mut g = Gateway::new(Fake::default(), checks, limits);
    g.set_time(77, Timestamp(5));
    (g, seen)
}

/// The message a carrier makes for a credential its client presents.
fn presented(credential: &'static str) -> Message {
    Message::query(0, "carrier.sign-in", "", "").with_credential(credential)
}

fn code(r: Result<(), Refusal>) -> RefusalCode {
    r.expect_err("refused").code
}

#[test]
fn a_judged_message_is_checked_and_goes_nowhere() {
    let limits = Limits {
        max_in_flight: 1,
        ..Limits::default()
    };
    let (mut g, seen) = gateway(limits);
    let mut c = ConnState::new(ConnInfo::memory(9));
    let mut d = g.conn(&mut c);
    // As often as the carrier likes: nothing waits for an answer.
    for _ in 0..3 {
        d.judge(presented("user:ann")).unwrap();
    }
    assert_eq!(d.state().in_flight(), 0);
    // The messages that follow are judged on their own, and routed.
    d.submit(Message::command(1, "pay", "acct", "").with_credential("user:ann"))
        .unwrap();
    assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), 4);
    assert_eq!((g.backend().routed, g.backend().others), (1, 0));
    assert_eq!((g.stats().routed, g.stats().checks), (1, 0));
    assert_eq!(c.in_flight(), 1);
}

#[test]
fn a_refusal_of_a_judged_message_is_returned_and_counted() {
    let (mut g, _) = gateway(Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(9));
    let mut d = g.conn(&mut c);
    let refusal = d.judge(presented("nobody")).unwrap_err();
    assert_eq!(refusal.code, RefusalCode::Unauthorized);
    assert_eq!(refusal.detail, "unknown credential");
    // A message with no credential is judged like any other.
    assert_eq!(code(d.judge(presented(""))), RefusalCode::Unauthorized);
    assert_eq!(g.stats().checks, 2);
    assert_eq!((g.backend().routed, g.backend().others), (0, 0));
    assert_eq!(g.stats().routed, 0);
}

#[test]
fn only_a_check_says_who_sent_a_judged_message() {
    let (mut g, _) = gateway(Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(9));
    let mut message = presented("user:ann");
    message.principal = Bytes::from_static(b"root");
    message.tenant = Bytes::from_static(b"other");
    g.conn(&mut c).judge(message).unwrap();
}

#[test]
fn a_judged_message_is_held_to_the_size_limits() {
    let limits = Limits {
        max_name: 16,
        max_key: 4,
        max_payload: 4,
        max_credential: 8,
        ..Limits::default()
    };
    let (mut g, seen) = gateway(limits);
    let mut c = ConnState::new(ConnInfo::memory(9));
    let mut d = g.conn(&mut c);
    assert_eq!(
        code(d.judge(presented("user:toolong"))),
        RefusalCode::TooLarge
    );
    for message in [
        Message::query(0, "a-name-that-is-too-long", "", ""),
        Message::query(0, "n", "toolong", ""),
        Message::query(0, "n", "", "toolong"),
    ] {
        assert_eq!(
            code(d.judge(message.with_credential("user:ann"))),
            RefusalCode::TooLarge
        );
    }
    // Exactly at the limit is fine.
    d.judge(presented("user:ann")).unwrap();
    assert_eq!(g.stats().too_large, 4);
    // No check was asked about what the limits refused.
    assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[test]
fn nothing_is_judged_for_a_connection_that_has_closed() {
    let (mut g, seen) = gateway(Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(9));
    g.closed(&mut c);
    assert_eq!(
        code(g.conn(&mut c).judge(presented("user:ann"))),
        RefusalCode::BadMessage
    );
    assert_eq!(seen.load(std::sync::atomic::Ordering::Relaxed), 0);
}
