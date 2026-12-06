//! A subscription ends with the credential it was made under: at the first
//! round at or after the credential runs out, and at the first round after
//! its id is revoked.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use zero_rs_gateway::{
    Backend, ChangeRefusal, Changed, Check, CheckCtx, Checks, ConnInfo, ConnState, Dispatch, Ends,
    Gateway, Grant, Hold, Kind, Limits, Message, Outbound, Reply, RequestId, Revoke,
    SharedCredential, Slot, Verdict,
};
use zr_core::{BlobRef, Lsn, PartitionId, Position, Refusal, RefusalCode, Timestamp};

/// A backend that takes everything and keeps the subscriptions it is told
/// to drop.
#[derive(Default)]
struct Fake {
    dropped: Vec<(u64, RequestId)>,
}

impl Backend for Fake {
    fn partition_of(&self, _key: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        zr_core::IdemDeriver::NONE.derive(domain, input)
    }

    fn route(&mut self, _conn: u64, _message: Message) -> Result<(), Refusal> {
        Ok(())
    }

    fn drop_subscription(&mut self, conn: u64, request: RequestId, _key: Bytes) {
        self.dropped.push((conn, request));
    }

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

/// Passes a credential `<name>/<expires>/<id>` until the wall-clock time
/// `<expires>`, as `<name>`, and grants it that expiry and an id of sixteen
/// copies of the first byte of `<id>`, or no id if `<id>` is empty. It
/// refuses an id it has been told is revoked, and counts what it is shown
/// and how many grants it is asked about.
#[derive(Default)]
struct Expiring {
    seen: Arc<AtomicUsize>,
    asked: Arc<AtomicUsize>,
    revoked: Vec<[u8; 16]>,
    last: Option<Grant>,
}

impl Check for Expiring {
    fn name(&self) -> &'static str {
        "expiring"
    }

    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        self.seen.fetch_add(1, Ordering::Relaxed);
        let text = std::str::from_utf8(&message.credential).unwrap();
        let mut parts = text.split('/');
        let name = parts.next().unwrap();
        let expires: u64 = parts.next().unwrap().parse().unwrap();
        let id = parts.next().unwrap();
        let id = (!id.is_empty()).then(|| [id.as_bytes()[0]; 16]);
        if ctx.wall.0 >= expires || id.is_some_and(|id| self.revoked.contains(&id)) {
            return Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "not now"));
        }
        message.principal = Bytes::copy_from_slice(name.as_bytes());
        self.last = Some(Grant::new(Timestamp(expires), id));
        Verdict::Pass
    }

    fn credential_only(&self) -> bool {
        true
    }

    fn grant(&self) -> Option<Grant> {
        self.last
    }

    fn change(&mut self, change: &dyn Any, _wall: Timestamp) -> Changed {
        match change.downcast_ref::<Revoke>() {
            Some(revoke) => {
                self.revoked.push(revoke.id);
                Changed::Applied(Ends::Nothing)
            }
            None => Changed::NotMine,
        }
    }

    fn holds(&self, grant: &Grant) -> bool {
        self.asked.fetch_add(1, Ordering::Relaxed);
        grant.id.is_none_or(|id| !self.revoked.contains(&id))
    }
}

/// Passes everything, and keeps every default.
struct Plain;

impl Check for Plain {
    fn name(&self) -> &'static str {
        "plain"
    }

    fn check(&mut self, _message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }
}

/// Passes everything, and grants what it was made with.
struct Fixed(Grant);

impl Check for Fixed {
    fn name(&self) -> &'static str {
        "fixed"
    }

    fn check(&mut self, _message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn grant(&self) -> Option<Grant> {
        Some(self.0)
    }
}

/// Passes a credential `<name>/<key>` as `<name>` while it holds the key
/// numbered `<key>`, and grants it that key, with no expiry and no id. It
/// takes a list of key numbers as a change: the keys it holds from then on.
/// It says the subscriptions under the keys a change removed may end, or,
/// if `vague`, that any may; and counts how many grants it is asked about.
#[derive(Default)]
struct Keyed {
    keys: Vec<u32>,
    vague: bool,
    asked: Arc<AtomicUsize>,
    last: Option<Grant>,
}

impl Keyed {
    fn new(keys: Vec<u32>) -> Keyed {
        Keyed {
            keys,
            ..Keyed::default()
        }
    }
}

impl Check for Keyed {
    fn name(&self) -> &'static str {
        "keyed"
    }

    fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        let text = std::str::from_utf8(&message.credential).unwrap();
        let (name, key) = text.split_once('/').unwrap();
        let key: u32 = key.parse().unwrap();
        if !self.keys.contains(&key) {
            return Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "no such key"));
        }
        message.principal = Bytes::copy_from_slice(name.as_bytes());
        self.last = Some(Grant::new(Timestamp(u64::MAX), None).with_key(key));
        Verdict::Pass
    }

    fn credential_only(&self) -> bool {
        true
    }

    fn grant(&self) -> Option<Grant> {
        self.last
    }

    fn change(&mut self, change: &dyn Any, _wall: Timestamp) -> Changed {
        let Some(keys) = change.downcast_ref::<Vec<u32>>() else {
            return Changed::NotMine;
        };
        let removed: Vec<u32> = self
            .keys
            .iter()
            .copied()
            .filter(|key| !keys.contains(key))
            .collect();
        self.keys.clone_from(keys);
        Changed::Applied(if self.vague {
            Ends::Any
        } else if removed.is_empty() {
            Ends::Nothing
        } else {
            Ends::Keys(removed)
        })
    }

    fn holds(&self, grant: &Grant) -> bool {
        self.asked.fetch_add(1, Ordering::Relaxed);
        grant.key.is_none_or(|key| self.keys.contains(&key))
    }
}

/// Passes everything, and turns down every change with the reason it was
/// made with.
struct Refusing(ChangeRefusal);

impl Check for Refusing {
    fn name(&self) -> &'static str {
        "refusing"
    }

    fn check(&mut self, _message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn change(&mut self, _change: &dyn Any, _wall: Timestamp) -> Changed {
        Changed::Refused(self.0.clone())
    }
}

/// A gateway with an [`Expiring`] check, at the wall-clock time 100, and
/// the count of what the check was shown.
fn gateway() -> (Gateway<Fake>, Arc<AtomicUsize>) {
    let check = Expiring::default();
    let seen = check.seen.clone();
    let checks = Checks::new().with(Slot::Authenticate, Box::new(check));
    let mut gateway = Gateway::new(Fake::default(), checks, Limits::default());
    gateway.set_time(1, Timestamp(100));
    (gateway, seen)
}

/// Makes a subscription, and gives the gateway the partition's answer to
/// it.
fn subscribe(
    gateway: &mut Gateway<Fake>,
    state: &mut ConnState,
    request: RequestId,
    key: &'static str,
    credential: &'static str,
) {
    gateway
        .conn(state)
        .submit(Message::subscribe(request, key).with_credential(credential))
        .unwrap();
    answer(gateway, state, request);
}

/// Gives the gateway the partition's answer to the subscribe `request`,
/// and returns what the carrier is to be given.
fn answer(gateway: &mut Gateway<Fake>, state: &mut ConnState, request: RequestId) -> Outbound {
    let mut out = Outbound {
        request,
        reply: Reply::Subscribed {
            mark: zr_core::Mark::whole(Position {
                partition: 0,
                lsn: Lsn(1),
            }),
        },
        promised: None,
    };
    assert!(gateway.outgoing(state, &mut out));
    out
}

/// What an edge core does once a round, after setting the time: ends what
/// has lapsed. Returns what each connection's carrier is given, by the
/// connection's id.
fn round(gateway: &mut Gateway<Fake>, conns: &mut [&mut ConnState]) -> Vec<(u64, Outbound)> {
    let mut given = Vec::new();
    if !gateway.lapsing() {
        return given;
    }
    let mut lapsed = Vec::new();
    gateway.lapsed(&mut lapsed);
    for (conn, request) in lapsed {
        let state = conns
            .iter_mut()
            .find(|state| state.id() == conn)
            .expect("a connection the test holds");
        if let Some(out) = gateway.lapse(state, request) {
            given.push((conn, out));
        }
    }
    given
}

fn refusal(out: &Outbound) -> &Refusal {
    match &out.reply {
        Reply::Refused(refusal) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_subscription_ends_with_a_refusal_at_the_first_round_at_or_after_its_credential_expires() {
    let (mut g, _) = gateway();
    let mut c = ConnState::new(ConnInfo::memory(9));
    subscribe(&mut g, &mut c, 1, "acct", "ann/200/a");
    subscribe(&mut g, &mut c, 2, "other", "ann/300/");
    assert_eq!(g.next_lapse(), Some(Timestamp(200)));

    g.set_time(2, Timestamp(199));
    assert!(!g.lapsing(), "nothing has run out yet");
    assert!(round(&mut g, &mut [&mut c]).is_empty());

    g.set_time(3, Timestamp(200));
    assert!(g.lapsing());
    let given = round(&mut g, &mut [&mut c]);
    assert_eq!(given.len(), 1, "{given:?}");
    assert_eq!((given[0].0, given[0].1.request), (9, 1));
    let refused = refusal(&given[0].1);
    assert_eq!(refused.code, RefusalCode::Unauthorized);
    assert!(refused.detail.contains("expired"), "{}", refused.detail);
    assert_eq!(c.subscriptions(), 1);
    assert_eq!(g.backend().dropped, [(9, 1)], "the partition is told");
    assert!(!g.lapsing(), "what has ended is not named again");
    assert_eq!(g.next_lapse(), Some(Timestamp(300)));

    g.set_time(4, Timestamp(10_000));
    let given = round(&mut g, &mut [&mut c]);
    assert_eq!(given.len(), 1, "{given:?}");
    assert_eq!(given[0].1.request, 2);
    assert_eq!(c.subscriptions(), 0);
    assert_eq!(g.next_lapse(), None);
    assert!(!g.lapsing());
}

#[test]
fn a_shared_credentials_subscriptions_end_at_its_expiry() {
    let (mut g, seen) = gateway();
    let mut c = ConnState::new(ConnInfo::memory(9));
    let mut shared = SharedCredential::new(Bytes::from_static(b"ann/200/a"));
    {
        let mut d = g.conn(&mut c);
        for (request, key) in [(1, "k1"), (2, "k2"), (3, "k3")] {
            d.submit_shared(Message::subscribe(request, key), &mut shared)
                .unwrap();
        }
    }
    assert_eq!(seen.load(Ordering::Relaxed), 1, "verified once for all");
    // A message with a credential of its own, in the same batch, is checked
    // on its own, and what it was granted is not the batch's.
    g.conn(&mut c)
        .submit(Message::query(4, "q", "k", "").with_credential("bob/900/b"))
        .unwrap();
    g.conn(&mut c)
        .submit_shared(Message::subscribe(5, "k5"), &mut shared)
        .unwrap();
    assert_eq!(seen.load(Ordering::Relaxed), 2);
    assert_eq!(c.subscriptions(), 4);
    for request in [1, 2, 3, 5] {
        answer(&mut g, &mut c, request);
    }

    g.set_time(2, Timestamp(200));
    let mut ended: Vec<RequestId> = round(&mut g, &mut [&mut c])
        .iter()
        .map(|(_, out)| out.request)
        .collect();
    ended.sort_unstable();
    assert_eq!(ended, [1, 2, 3, 5]);
    assert_eq!(c.subscriptions(), 0);
}

#[test]
fn a_revoke_ends_every_subscription_made_under_its_id_at_the_next_round() {
    let (mut g, _) = gateway();
    let mut c9 = ConnState::new(ConnInfo::memory(9));
    let mut c7 = ConnState::new(ConnInfo::memory(7));
    subscribe(&mut g, &mut c9, 1, "k", "ann/900/a");
    subscribe(&mut g, &mut c9, 2, "k2", "bob/900/b");
    subscribe(&mut g, &mut c7, 5, "k", "ann/900/a");
    assert!(!g.lapsing());

    assert_eq!(
        g.change(&Revoke::new([b'a'; 16], Timestamp(900))).applied,
        1,
        "the check took the revoke"
    );
    assert!(g.lapsing(), "with no time passing: at the next round");
    let given = round(&mut g, &mut [&mut c9, &mut c7]);
    let mut ended: Vec<(u64, RequestId)> = given
        .iter()
        .map(|(conn, out)| (*conn, out.request))
        .collect();
    ended.sort_unstable();
    assert_eq!(ended, [(7, 5), (9, 1)]);
    for (_, out) in &given {
        let refused = refusal(out);
        assert_eq!(refused.code, RefusalCode::Unauthorized);
        assert!(refused.detail.contains("revoked"), "{}", refused.detail);
    }
    assert_eq!((c9.subscriptions(), c7.subscriptions()), (1, 0));
    assert!(!g.lapsing());
    // The check refuses the id from now on.
    let refused = g
        .conn(&mut c7)
        .submit(Message::subscribe(6, "k").with_credential("ann/900/a"))
        .unwrap_err();
    assert_eq!(refused.code, RefusalCode::Unauthorized);
}

/// A revoke read back from the log ends the subscriptions made under its
/// id as a revoke does, though no check here takes it.
#[test]
fn a_hold_ends_every_subscription_made_under_its_id_at_the_next_round() {
    let (mut g, _) = gateway();
    let mut c9 = ConnState::new(ConnInfo::memory(9));
    let mut c7 = ConnState::new(ConnInfo::memory(7));
    subscribe(&mut g, &mut c9, 1, "k", "ann/900/a");
    subscribe(&mut g, &mut c9, 2, "k2", "bob/900/b");
    subscribe(&mut g, &mut c7, 5, "k", "ann/900/a");

    let taken = g.change(&Hold::new([b'a'; 16], Timestamp(5_000)));
    assert_eq!(taken.applied, 0, "no check here takes a hold");
    assert!(g.lapsing(), "with no time passing: at the next round");
    let given = round(&mut g, &mut [&mut c9, &mut c7]);
    let mut ended: Vec<(u64, RequestId)> = given
        .iter()
        .map(|(conn, out)| (*conn, out.request))
        .collect();
    ended.sort_unstable();
    assert_eq!(ended, [(7, 5), (9, 1)]);
    for (_, out) in &given {
        let refused = refusal(out);
        assert_eq!(refused.code, RefusalCode::Unauthorized);
        assert!(refused.detail.contains("revoked"), "{}", refused.detail);
    }
    assert_eq!((c9.subscriptions(), c7.subscriptions()), (1, 0));
}

#[test]
fn a_change_after_which_a_check_no_longer_holds_a_grant_ends_its_subscriptions_at_the_next_round() {
    let checks = Checks::new().with(Slot::Authenticate, Box::new(Keyed::new(vec![1, 2])));
    let mut g = Gateway::new(Fake::default(), checks, Limits::default());
    g.set_time(1, Timestamp(100));
    let mut c9 = ConnState::new(ConnInfo::memory(9));
    let mut c7 = ConnState::new(ConnInfo::memory(7));
    subscribe(&mut g, &mut c9, 1, "k1", "ann/1");
    subscribe(&mut g, &mut c9, 2, "k2", "bob/2");
    subscribe(&mut g, &mut c7, 5, "k1", "ann/1");
    assert!(!g.lapsing());
    // A change no check applies leaves every subscription as it was.
    assert_eq!(g.change(&"a change no check knows").applied, 0);
    assert!(!g.lapsing());

    // Key 1 is removed.
    assert_eq!(g.change(&vec![2u32]).applied, 1);
    assert!(g.lapsing(), "with no time passing: at the next round");
    let given = round(&mut g, &mut [&mut c9, &mut c7]);
    let mut ended: Vec<(u64, RequestId)> = given
        .iter()
        .map(|(conn, out)| (*conn, out.request))
        .collect();
    ended.sort_unstable();
    assert_eq!(ended, [(7, 5), (9, 1)]);
    for (_, out) in &given {
        let refused = refusal(out);
        assert_eq!(refused.code, RefusalCode::Unauthorized);
        assert!(
            refused.detail.contains("no longer accepted"),
            "{}",
            refused.detail
        );
    }
    assert_eq!((c9.subscriptions(), c7.subscriptions()), (1, 0));
    assert_eq!(g.backend().dropped.len(), 2, "the partitions are told");
    assert!(!g.lapsing(), "what has ended is not named again");
    // The check refuses the key from now on.
    let refused = g
        .conn(&mut c7)
        .submit(Message::subscribe(6, "k").with_credential("ann/1"))
        .unwrap_err();
    assert_eq!(refused.code, RefusalCode::Unauthorized);
}

#[test]
fn checks_say_how_many_of_them_applied_a_change() {
    let mut checks = Checks::new()
        .with(Slot::Authenticate, Box::new(Expiring::default()))
        .with(Slot::Authorize, Box::new(Plain))
        .with(Slot::Custom, Box::new(Expiring::default()));
    let taken = checks.change(&Revoke::new([1; 16], Timestamp(5)), Timestamp(1));
    assert_eq!(
        (taken.applied, taken.refused, taken.ends),
        (2, None, Ends::Nothing)
    );
    assert_eq!(
        checks
            .change(&"a change no check knows", Timestamp(1))
            .applied,
        0
    );
    assert_eq!(
        Checks::new()
            .change(&Revoke::new([1; 16], Timestamp(5)), Timestamp(1))
            .applied,
        0
    );
}

#[test]
fn checks_name_the_first_refusal_of_a_change_and_join_what_may_end() {
    let mut checks = Checks::new()
        .with(Slot::Authenticate, Box::new(Keyed::new(vec![1, 2, 3])))
        .with(Slot::Authorize, Box::new(Refusing(ChangeRefusal::Passed)))
        .with(Slot::Custom, Box::new(Keyed::new(vec![2, 4])))
        .with(Slot::Custom, Box::new(Refusing(ChangeRefusal::Full)));
    let taken = checks.change(&vec![2u32], Timestamp(1));
    assert_eq!(taken.applied, 2, "the two that know keys applied them");
    assert_eq!(
        taken.refused,
        Some(ChangeRefusal::Passed),
        "the first refusal, in slot order"
    );
    assert_eq!(taken.ends, Ends::Keys(vec![1, 3, 4]));
    assert_eq!(
        ChangeRefusal::Rebound { key: 7 }.to_string(),
        "key 7 is held with another secret: give the new secret a new id"
    );
    // A check that cannot say which grants it dropped makes it any.
    let vague = Keyed {
        keys: vec![1],
        vague: true,
        ..Keyed::default()
    };
    let mut checks = Checks::new()
        .with(Slot::Authenticate, Box::new(Keyed::new(vec![1, 2])))
        .with(Slot::Custom, Box::new(vague));
    assert_eq!(checks.change(&vec![2u32], Timestamp(1)).ends, Ends::Any);
}

/// Makes `n` subscriptions on `state`, from the request `first` on, all
/// under `credential`.
fn subscribe_many(
    gateway: &mut Gateway<Fake>,
    state: &mut ConnState,
    first: RequestId,
    n: u64,
    credential: &'static str,
) {
    for request in first..first + n {
        subscribe(gateway, state, request, "k", credential);
    }
}

#[test]
fn a_revoke_asks_the_checks_about_no_subscription_and_ends_only_those_under_its_id() {
    let check = Expiring::default();
    let asked = check.asked.clone();
    let checks = Checks::new().with(Slot::Authenticate, Box::new(check));
    let mut g = Gateway::new(Fake::default(), checks, Limits::default());
    g.set_time(1, Timestamp(100));
    let mut c9 = ConnState::new(ConnInfo::memory(9));
    let mut c7 = ConnState::new(ConnInfo::memory(7));
    subscribe_many(&mut g, &mut c9, 1, 1_000, "bob/900/b");
    subscribe(&mut g, &mut c9, 2_000, "k", "ann/900/a");
    subscribe(&mut g, &mut c7, 5, "k", "ann/900/a");

    assert_eq!(
        g.change(&Revoke::new([b'a'; 16], Timestamp(900))).applied,
        1
    );
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "the subscriptions under the id are found by it, and no grant is asked about"
    );
    let given = round(&mut g, &mut [&mut c9, &mut c7]);
    let mut ended: Vec<(u64, RequestId)> = given
        .iter()
        .map(|(conn, out)| (*conn, out.request))
        .collect();
    ended.sort_unstable();
    assert_eq!(ended, [(7, 5), (9, 2_000)]);
    assert_eq!((c9.subscriptions(), c7.subscriptions()), (1_000, 0));
}

#[test]
fn removing_a_key_asks_the_checks_about_the_subscriptions_under_it_only() {
    let keyed = Keyed::new(vec![1, 2]);
    let asked = keyed.asked.clone();
    let checks = Checks::new().with(Slot::Authenticate, Box::new(keyed));
    let mut g = Gateway::new(Fake::default(), checks, Limits::default());
    g.set_time(1, Timestamp(100));
    let mut c9 = ConnState::new(ConnInfo::memory(9));
    let mut c7 = ConnState::new(ConnInfo::memory(7));
    subscribe_many(&mut g, &mut c9, 1, 1_000, "bob/2");
    subscribe(&mut g, &mut c9, 2_000, "k", "ann/1");
    subscribe(&mut g, &mut c7, 5, "k", "ann/1");

    // A change that removes no key asks about nothing.
    assert_eq!(g.change(&vec![1u32, 2, 3]).applied, 1);
    assert_eq!(asked.load(Ordering::Relaxed), 0);
    assert!(!g.lapsing());
    // Key 1 is removed: the two subscriptions under it are asked about,
    // and the thousand under key 2 are not.
    assert_eq!(g.change(&vec![2u32, 3]).applied, 1);
    assert_eq!(asked.load(Ordering::Relaxed), 2);
    let given = round(&mut g, &mut [&mut c9, &mut c7]);
    let mut ended: Vec<(u64, RequestId)> = given
        .iter()
        .map(|(conn, out)| (*conn, out.request))
        .collect();
    ended.sort_unstable();
    assert_eq!(ended, [(7, 5), (9, 2_000)]);
    assert_eq!((c9.subscriptions(), c7.subscriptions()), (1_000, 0));
}

#[test]
fn a_check_that_cannot_say_which_grants_a_change_dropped_is_asked_about_every_one() {
    let keyed = Keyed {
        keys: vec![1, 2],
        vague: true,
        ..Keyed::default()
    };
    let asked = keyed.asked.clone();
    let checks = Checks::new().with(Slot::Authenticate, Box::new(keyed));
    let mut g = Gateway::new(Fake::default(), checks, Limits::default());
    g.set_time(1, Timestamp(100));
    let mut c9 = ConnState::new(ConnInfo::memory(9));
    subscribe_many(&mut g, &mut c9, 1, 100, "bob/2");
    subscribe(&mut g, &mut c9, 2_000, "k", "ann/1");

    assert_eq!(g.change(&vec![2u32]).applied, 1);
    assert_eq!(asked.load(Ordering::Relaxed), 101);
    let given = round(&mut g, &mut [&mut c9]);
    assert_eq!(given.len(), 1);
    assert_eq!(given[0].1.request, 2_000);
}

#[test]
fn the_grant_of_the_checks_is_the_earliest_expiry_and_the_first_id() {
    let mut checks = Checks::new()
        .with(
            Slot::Custom,
            Box::new(Fixed(Grant::new(Timestamp(400), Some([3; 16])))),
        )
        .with(Slot::Authorize, Box::new(Plain))
        .with(
            Slot::Authenticate,
            Box::new(Fixed(Grant::new(Timestamp(500), None))),
        )
        .with(
            Slot::Tenant,
            Box::new(Fixed(Grant::new(Timestamp(300), Some([2; 16])))),
        );
    let info = ConnInfo::memory(1);
    let ctx = CheckCtx {
        conn: &info,
        now: 0,
        wall: Timestamp(0),
    };
    assert_eq!(
        checks.run(&mut Message::new(Kind::Query, 1), &ctx),
        Verdict::Pass
    );
    assert_eq!(
        checks.grant(),
        Some(Grant::new(Timestamp(300), Some([2; 16])))
    );
    assert_eq!(
        Checks::new().with(Slot::Authorize, Box::new(Plain)).grant(),
        None
    );
}

#[test]
fn a_subscription_that_ends_another_way_is_forgotten() {
    let (mut g, _) = gateway();
    let mut c = ConnState::new(ConnInfo::memory(9));
    subscribe(&mut g, &mut c, 1, "k1", "ann/200/a");
    subscribe(&mut g, &mut c, 2, "k2", "ann/300/a");
    subscribe(&mut g, &mut c, 3, "k3", "ann/250/");
    subscribe(&mut g, &mut c, 4, "k4", "ann/260/a");
    subscribe(&mut g, &mut c, 5, "k5", "ann/270/a");
    assert_eq!(g.next_lapse(), Some(Timestamp(200)));

    // Its unsubscribe is answered.
    g.conn(&mut c)
        .submit(Message::unsubscribe(1, "k1"))
        .unwrap();
    let mut answer = Outbound {
        request: 1,
        reply: Reply::Unsubscribed,
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut answer));
    assert_eq!(g.next_lapse(), Some(Timestamp(250)));
    // Its carrier lets go of it.
    g.conn(&mut c).drop_subscription(3);
    assert_eq!(g.next_lapse(), Some(Timestamp(260)));
    // Its partition ends it.
    let ended = g.ended(&mut c, 4, Refusal::new(RefusalCode::Stopped, "gone"));
    assert!(ended.is_some());
    assert_eq!(g.next_lapse(), Some(Timestamp(270)));
    // It is refused.
    let mut refused = Outbound {
        request: 5,
        reply: Reply::Refused(Refusal::new(RefusalCode::Stopped, "no")),
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut refused));
    assert_eq!(g.next_lapse(), Some(Timestamp(300)));
    // Its connection closes.
    g.closed(&mut c);
    assert_eq!(g.next_lapse(), None);

    g.set_time(2, Timestamp(10_000));
    assert!(!g.lapsing());
    assert_eq!(
        g.change(&Revoke::new([b'a'; 16], Timestamp(900))).applied,
        1
    );
    assert!(!g.lapsing(), "no subscription is held under the id");
    let mut lapsed = Vec::new();
    g.lapsed(&mut lapsed);
    assert!(lapsed.is_empty(), "{lapsed:?}");
}

#[test]
fn no_push_reaches_the_client_once_the_credential_has_run_out_while_an_unsubscribe_waits() {
    let (mut g, _) = gateway();
    let mut c = ConnState::new(ConnInfo::memory(9));
    subscribe(&mut g, &mut c, 1, "k", "ann/200/a");
    g.conn(&mut c).submit(Message::unsubscribe(1, "k")).unwrap();

    g.set_time(2, Timestamp(200));
    assert!(g.lapsing());
    let mut lapsed = Vec::new();
    g.lapsed(&mut lapsed);
    assert_eq!(lapsed, [(9, 1)]);
    assert_eq!(
        g.lapse(&mut c, 1),
        None,
        "the answer to the unsubscribe is what the client is told"
    );
    assert_eq!(c.subscriptions(), 1);
    let mut push = Outbound {
        request: 1,
        reply: Reply::Push {
            topic: Bytes::from_static(b"k"),
            place: zr_core::Place::whole(Position {
                partition: 0,
                lsn: Lsn(5),
            }),
            body: Bytes::from_static(b"x"),
        },
        promised: None,
    };
    assert!(
        !g.outgoing(&mut c, &mut push),
        "no push reaches the client after its credential ran out"
    );
    let mut answer = Outbound {
        request: 1,
        reply: Reply::Unsubscribed,
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut answer));
    assert_eq!(c.subscriptions(), 0);
    assert!(
        g.backend().dropped.is_empty(),
        "the unsubscribe has let go of it already"
    );
}

#[test]
fn a_subscribe_whose_credential_lapses_before_it_is_answered_is_answered_with_the_refusal() {
    let (mut g, _) = gateway();
    let mut c = ConnState::new(ConnInfo::memory(9));
    g.conn(&mut c)
        .submit(Message::subscribe(1, "k").with_credential("ann/200/a"))
        .unwrap();

    g.set_time(2, Timestamp(200));
    assert!(g.lapsing());
    let mut lapsed = Vec::new();
    g.lapsed(&mut lapsed);
    assert_eq!(lapsed, [(9, 1)]);
    assert_eq!(
        g.lapse(&mut c, 1),
        None,
        "the subscribe has yet to be answered"
    );
    assert_eq!(c.subscriptions(), 1);
    let given = answer(&mut g, &mut c, 1);
    let refused = refusal(&given);
    assert_eq!(refused.code, RefusalCode::Unauthorized);
    assert!(refused.detail.contains("expired"), "{}", refused.detail);
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 0));
    assert_eq!(g.backend().dropped, [(9, 1)], "the partition is told");
}
