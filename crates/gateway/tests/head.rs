//! A request whose caller is judged at its head, before its body is kept,
//! and then again with what the whole request sends: the checks that look
//! at nothing but the credential judge it once, while what they granted
//! holds, and every other check judges the message itself.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use zero_rs_gateway::{
    Backend, Check, CheckCtx, Checks, ConnInfo, ConnState, Dispatch, Gateway, Grant, Limits,
    Message, RequestId, Slot, Verdict,
};
use zr_core::{BlobRef, PartitionId, Refusal, RefusalCode, Timestamp};

/// A backend that keeps the key of each message routed to it, and counts
/// the blobs it is asked to store.
#[derive(Default)]
struct Keys {
    routed: Vec<Bytes>,
    stored: usize,
}

impl Backend for Keys {
    fn partition_of(&self, _key: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        zr_core::IdemDeriver::NONE.derive(domain, input)
    }

    fn route(&mut self, _conn: u64, message: Message) -> Result<(), Refusal> {
        self.routed.push(message.key);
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
        self.stored += 1;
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

/// When the credentials [`Users`] passes are refused.
const EXPIRES: Timestamp = Timestamp(100);

/// Knows a caller by a credential `user:<name>` and refuses any other, as
/// an authentication check does. It looks at nothing but the credential,
/// grants what it passes until [`EXPIRES`], holds that grant until it is
/// told it is revoked, and counts what it is shown.
#[derive(Clone, Default)]
struct Users {
    seen: Arc<AtomicUsize>,
    revoked: Arc<AtomicBool>,
}

impl Check for Users {
    fn name(&self) -> &'static str {
        "users"
    }

    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        self.seen.fetch_add(1, Ordering::Relaxed);
        if ctx.wall >= EXPIRES || self.revoked.load(Ordering::Relaxed) {
            return Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "expired"));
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

    fn credential_only(&self) -> bool {
        true
    }

    fn grant(&self) -> Option<Grant> {
        Some(Grant::new(EXPIRES, Some([1; 16])))
    }

    fn holds(&self, _grant: &Grant) -> bool {
        !self.revoked.load(Ordering::Relaxed)
    }
}

/// Puts the principal in front of the key, as a tenant check that keeps
/// tenants apart does, and counts what it is shown.
#[derive(Clone, Default)]
struct Apart(Arc<AtomicUsize>);

impl Check for Apart {
    fn name(&self) -> &'static str {
        "apart"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        self.0.fetch_add(1, Ordering::Relaxed);
        let mut key = message.principal.to_vec();
        key.push(b'/');
        key.extend_from_slice(&message.key);
        message.key = key.into();
        Verdict::Pass
    }
}

/// Counts what it is shown, and looks at nothing but the credential: one
/// that does not run at the head, since its slot is not one of the three.
#[derive(Clone, Default)]
struct Counts(Arc<AtomicUsize>);

impl Check for Counts {
    fn name(&self) -> &'static str {
        "counts"
    }

    fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        self.0.fetch_add(1, Ordering::Relaxed);
        Verdict::Pass
    }

    fn credential_only(&self) -> bool {
        true
    }
}

/// A gateway with the three checks, at a time before [`EXPIRES`].
struct Rig {
    gateway: Gateway<Keys>,
    state: ConnState,
    users: Users,
    apart: Apart,
    counts: Counts,
}

impl Rig {
    fn new() -> Rig {
        let (users, apart, counts) = (Users::default(), Apart::default(), Counts::default());
        let checks = Checks::new()
            .with(Slot::Authenticate, Box::new(users.clone()))
            .with(Slot::Tenant, Box::new(apart.clone()))
            .with(Slot::RateLimit, Box::new(counts.clone()));
        let mut gateway = Gateway::new(Keys::default(), checks, Limits::default());
        gateway.set_time(1_000, Timestamp(5));
        Rig {
            gateway,
            state: ConnState::new(ConnInfo::memory(1)),
            users,
            apart,
            counts,
        }
    }

    /// How many times each check has run.
    fn seen(&self) -> (usize, usize, usize) {
        (
            self.users.seen.load(Ordering::Relaxed),
            self.apart.0.load(Ordering::Relaxed),
            self.counts.0.load(Ordering::Relaxed),
        )
    }
}

fn head(credential: &'static str) -> Message {
    Message::command(0, "pay", "k1", "").with_credential(credential)
}

fn whole(credential: &'static str) -> Message {
    Message::command(1, "pay", "k1", "the body").with_credential(credential)
}

#[test]
fn a_caller_judged_at_the_head_is_judged_once_by_the_checks_of_its_credential() {
    let mut r = Rig::new();
    let mut decided = r
        .gateway
        .conn(&mut r.state)
        .judge_head(head("user:ann"))
        .unwrap();
    // At the head, the three slots ran and the rate limit did not.
    assert_eq!(r.seen(), (1, 1, 0));
    // The body arrives later.
    r.gateway.set_time(9_000, Timestamp(50));
    r.gateway
        .conn(&mut r.state)
        .submit_shared(whole("user:ann"), &mut decided)
        .unwrap();
    // The check of the credential did not run again; the check that
    // rewrites the key ran on the message that went on, and so did the
    // rate limit, once.
    assert_eq!(r.seen(), (1, 2, 1));
    assert_eq!(r.gateway.backend().routed, vec![Bytes::from("ann/k1")]);
}

#[test]
fn a_blob_judged_at_the_head_is_judged_once_by_the_checks_of_its_credential() {
    let mut r = Rig::new();
    let ask = |request| Message::store_blob(request).with_credential("user:ann");
    let mut decided = r.gateway.conn(&mut r.state).judge_head(ask(0)).unwrap();
    r.gateway.set_time(9_000, Timestamp(50));
    r.gateway
        .conn(&mut r.state)
        .store_blob_shared(ask(1), Bytes::from_static(b"blob"), &mut decided)
        .unwrap();
    assert_eq!(r.seen(), (1, 2, 1));
    assert_eq!(r.gateway.backend().stored, 1);
}

#[test]
fn a_grant_that_has_run_out_since_the_head_has_the_caller_judged_again() {
    let mut r = Rig::new();
    let mut decided = r
        .gateway
        .conn(&mut r.state)
        .judge_head(head("user:ann"))
        .unwrap();
    r.gateway.set_time(9_000, EXPIRES);
    let refused = r
        .gateway
        .conn(&mut r.state)
        .submit_shared(whole("user:ann"), &mut decided)
        .unwrap_err();
    assert_eq!(refused.code, RefusalCode::Unauthorized);
    assert_eq!(r.seen(), (2, 1, 0));
    assert!(r.gateway.backend().routed.is_empty());
}

#[test]
fn a_grant_a_check_no_longer_holds_has_the_caller_judged_again() {
    let mut r = Rig::new();
    let mut decided = r
        .gateway
        .conn(&mut r.state)
        .judge_head(head("user:ann"))
        .unwrap();
    r.users.revoked.store(true, Ordering::Relaxed);
    r.gateway.set_time(9_000, Timestamp(50));
    let refused = r
        .gateway
        .conn(&mut r.state)
        .submit_shared(whole("user:ann"), &mut decided)
        .unwrap_err();
    assert_eq!(refused.code, RefusalCode::Unauthorized);
    assert_eq!(r.seen(), (2, 1, 0));
}

#[test]
fn another_credential_or_another_connection_has_the_caller_judged_again() {
    let mut r = Rig::new();
    let mut decided = r
        .gateway
        .conn(&mut r.state)
        .judge_head(head("user:ann"))
        .unwrap();
    r.gateway.set_time(9_000, Timestamp(50));
    r.gateway
        .conn(&mut r.state)
        .submit_shared(whole("user:bob"), &mut decided)
        .unwrap();
    assert_eq!(r.seen(), (2, 2, 1));
    let mut other = ConnState::new(ConnInfo::memory(2));
    r.gateway
        .conn(&mut other)
        .submit_shared(whole("user:ann"), &mut decided)
        .unwrap();
    assert_eq!(r.seen(), (3, 3, 2));
    assert_eq!(
        r.gateway.backend().routed,
        vec![Bytes::from("bob/k1"), Bytes::from("ann/k1")]
    );
}

#[test]
fn a_caller_refused_at_the_head_is_refused_once() {
    let mut r = Rig::new();
    let refused = r
        .gateway
        .conn(&mut r.state)
        .judge_head(head("nobody"))
        .unwrap_err();
    assert_eq!(refused.code, RefusalCode::Unauthorized);
    assert_eq!(r.seen(), (1, 0, 0));
}
