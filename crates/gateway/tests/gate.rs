//! The gateway between carriers and the backend.

use bytes::Bytes;
use zero_rs_gateway::testing::Recorder;
use zero_rs_gateway::{
    BLOB_LOAD, BLOB_STORE, Backend, Budget, Check, CheckCtx, Checks, ConnInfo, ConnState, Dispatch,
    Gateway, Kind, Limits, MAX_KEY_PREFIX, Message, Outbound, Reply, RequestId, SharedCredential,
    Slot, Verdict,
};
use zr_core::{
    BlobRef, IdemDeriver, IdemDomain, IdemKey, Lsn, PartitionId, PartitionRule, Partitioner,
    Position, Refusal, RefusalCode, RoutingSeed, Timestamp,
};

/// The routing seed the fake backend derives idempotency keys with.
const SEED: [u8; 16] = *b"a gate test seed";

/// The key the fake backend derives from `input` carried by `domain`.
fn derived(domain: IdemDomain, input: &[u8]) -> IdemKey {
    IdemDeriver::new(RoutingSeed::from_bytes(SEED)).derive(domain, input)
}

/// A backend that records what reaches it.
#[derive(Default)]
struct Fake {
    routed: Vec<(u64, Message)>,
    dropped: Vec<(u64, RequestId, Bytes)>,
    stored: Vec<(u64, RequestId, usize)>,
    loaded: Vec<(u64, RequestId, BlobRef)>,
    /// The tenant each blob request came with, stores and loads in order.
    blob_tenants: Vec<Bytes>,
    refuse: Option<Refusal>,
}

impl Backend for Fake {
    fn partition_of(&self, key: &[u8]) -> PartitionId {
        if key.starts_with(b"b") { 1 } else { 0 }
    }

    fn derive_idem(&self, domain: zr_core::IdemDomain, input: &[u8]) -> zr_core::IdemKey {
        zr_core::IdemDeriver::new(zr_core::RoutingSeed::from_bytes(SEED)).derive(domain, input)
    }

    fn route(&mut self, conn: u64, message: Message) -> Result<(), Refusal> {
        if let Some(r) = self.refuse.take() {
            return Err(r);
        }
        self.routed.push((conn, message));
        Ok(())
    }

    fn drop_subscription(&mut self, conn: u64, request: RequestId, key: Bytes) {
        self.dropped.push((conn, request, key));
    }

    fn store_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal> {
        self.stored.push((conn, request, data.len()));
        self.blob_tenants.push(tenant);
        Ok(())
    }

    fn load_blob(
        &mut self,
        conn: u64,
        request: RequestId,
        tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal> {
        self.loaded.push((conn, request, blob));
        self.blob_tenants.push(tenant);
        Ok(())
    }
}

/// Sets the principal from a credential `user:<name>` and refuses anything
/// else that carries a credential.
struct Users;

impl Check for Users {
    fn name(&self) -> &'static str {
        "users"
    }

    fn check(&mut self, message: &mut Message, ctx: &CheckCtx<'_>) -> Verdict {
        assert_eq!(ctx.now, 77, "checks see the time the gateway was given");
        match message.credential.strip_prefix(b"user:") {
            Some(name) => {
                message.principal = Bytes::copy_from_slice(name);
                Verdict::Pass
            }
            None if message.credential.is_empty() => Verdict::Pass,
            None => Verdict::Refuse(Refusal::new(
                RefusalCode::Unauthorized,
                "unknown credential",
            )),
        }
    }
}

/// Refuses everything.
struct Closed;

impl Check for Closed {
    fn name(&self) -> &'static str {
        "closed"
    }

    fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "closed"))
    }
}

fn gateway(checks: Checks, limits: Limits) -> Gateway<Fake> {
    let mut g = Gateway::new(Fake::default(), checks, limits);
    g.set_time(77, Timestamp(5));
    g
}

fn code(r: Result<(), Refusal>) -> RefusalCode {
    r.expect_err("refused").code
}

fn push(request: RequestId, n: u64) -> Outbound {
    Outbound {
        request,
        reply: Reply::Push {
            topic: Bytes::from_static(b"k"),
            place: zr_core::Place::whole(Position {
                partition: 0,
                lsn: Lsn(n),
            }),
            body: Bytes::new(),
        },
        promised: None,
    }
}

fn answer(request: RequestId) -> Outbound {
    Outbound {
        request,
        reply: Reply::Signalled,
        promised: None,
    }
}

fn subscribed(request: RequestId) -> Outbound {
    Outbound {
        request,
        reply: Reply::Subscribed {
            mark: zr_core::Mark::whole(Position {
                partition: 0,
                lsn: Lsn(1),
            }),
        },
        promised: None,
    }
}

fn unsubscribed(request: RequestId) -> Outbound {
    Outbound {
        request,
        reply: Reply::Unsubscribed,
        promised: None,
    }
}

#[test]
fn each_size_limit_refuses_before_anything_is_queued() {
    let limits = Limits {
        max_name: 4,
        max_key: 4,
        max_payload: 4,
        max_credential: 4,
        max_blob: 4,
        ..Limits::default()
    };
    let mut g = gateway(Checks::new(), limits);
    let mut c = ConnState::new(ConnInfo::memory(9));
    let mut d = g.conn(&mut c);
    assert_eq!(
        code(d.submit(Message::command(1, "toolong", "k", ""))),
        RefusalCode::TooLarge
    );
    assert_eq!(
        code(d.submit(Message::command(1, "n", "toolong", ""))),
        RefusalCode::TooLarge
    );
    assert_eq!(
        code(d.submit(Message::command(1, "n", "k", "toolong"))),
        RefusalCode::TooLarge
    );
    assert_eq!(
        code(d.submit(Message::command(1, "n", "k", "").with_credential("toolong"))),
        RefusalCode::TooLarge
    );
    assert_eq!(
        code(d.store_blob(Message::store_blob(2), Bytes::from_static(b"toolong"))),
        RefusalCode::TooLarge
    );
    let big = BlobRef {
        hash: [0; 32],
        len: 5,
    };
    assert_eq!(
        code(d.load_blob(Message::load_blob(3), big)),
        RefusalCode::TooLarge
    );
    // Exactly at the limit is fine.
    d.submit(Message::command(4, "nnnn", "kkkk", "pppp").with_credential("cccc"))
        .unwrap();
    assert_eq!(g.backend().routed.len(), 1);
    assert_eq!(g.stats().too_large, 6);
}

#[test]
fn early_data_is_taken_only_for_what_is_safe_to_repeat() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    let mut d = g.conn(&mut c);
    let early = |mut m: Message| {
        m.early = true;
        m
    };
    assert_eq!(
        code(d.submit(early(Message::command(1, "n", "k", "")))),
        RefusalCode::TooEarly
    );
    assert_eq!(
        code(d.submit(early(Message::signal(2, "n", "k", "")))),
        RefusalCode::TooEarly
    );
    d.submit(early(
        Message::command(3, "n", "k", "").with_idem(IdemKey(7)),
    ))
    .unwrap();
    d.submit(early(Message::query(4, "n", "k", ""))).unwrap();
    d.submit(early(Message::subscribe(5, "k"))).unwrap();
    let routed: Vec<_> = g.backend().routed.iter().map(|(_, m)| m.request).collect();
    assert_eq!(routed, vec![3, 4, 5]);
}

#[test]
fn a_command_is_routed_with_the_key_the_backend_derives_from_what_its_protocol_carried() {
    let seen = Seen::default();
    let log = seen.0.clone();
    let mut g = gateway(
        Checks::new().with(Slot::Authenticate, Box::new(seen)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(1));
    let mut d = g.conn(&mut c);
    let domains = [
        IdemDomain::Http,
        IdemDomain::Mqtt,
        IdemDomain::Smtp,
        IdemDomain::Jmap,
    ];
    for (request, domain) in (1..).zip(domains) {
        let command = Message::command(request, "n", "k", "")
            .with_credential("c")
            .with_idem_input(domain, "order-42");
        d.submit(command).unwrap();
    }
    let keys = domains.map(|domain| Some(derived(domain, b"order-42")));
    let routed: Vec<_> = g.backend().routed.iter().map(|(_, m)| m.idem).collect();
    assert_eq!(routed, keys);
    assert!(
        g.backend()
            .routed
            .iter()
            .all(|(_, m)| m.idem_input.is_none())
    );
    // The checks see the key, and not what it was derived from.
    let checked: Vec<_> = log.lock().unwrap().iter().map(|m| m.idem).collect();
    assert_eq!(checked, keys);
    assert!(log.lock().unwrap().iter().all(|m| m.idem_input.is_none()));
}

#[test]
fn a_command_that_carries_a_key_keeps_it_and_what_one_would_be_derived_from_goes() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    let mut d = g.conn(&mut c);
    let command = Message::command(1, "n", "k", "")
        .with_idem(IdemKey(7))
        .with_idem_input(IdemDomain::Http, "order-42");
    d.submit(command).unwrap();
    let (_, routed) = &g.backend().routed[0];
    assert_eq!((routed.idem, &routed.idem_input), (Some(IdemKey(7)), &None));
}

#[test]
fn a_judged_message_shows_the_checks_the_derived_key_and_not_what_it_came_from() {
    let seen = Seen::default();
    let log = seen.0.clone();
    let mut g = gateway(
        Checks::new().with(Slot::Authenticate, Box::new(seen)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(1));
    let mut d = g.conn(&mut c);
    let command = Message::command(1, "n", "k", "")
        .with_credential("c")
        .with_idem_input(IdemDomain::Jmap, "order-42");
    d.judge(command).unwrap();
    assert!(g.backend().routed.is_empty());
    let checked: Vec<_> = log
        .lock()
        .unwrap()
        .iter()
        .map(|m| (m.idem, m.idem_input.clone()))
        .collect();
    assert_eq!(
        checked,
        [(Some(derived(IdemDomain::Jmap, b"order-42")), None)]
    );
}

#[test]
fn a_blob_request_carries_nothing_to_derive_a_key_from() {
    let seen = Seen::default();
    let log = seen.0.clone();
    let mut g = gateway(
        Checks::new().with(Slot::Authenticate, Box::new(seen)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(1));
    let blob = BlobRef {
        hash: [1; 32],
        len: 3,
    };
    let mut d = g.conn(&mut c);
    let ask = |request| {
        Message::command(request, "n", "k", "")
            .with_credential("c")
            .with_idem_input(IdemDomain::Smtp, "order-42")
    };
    d.store_blob(ask(1), Bytes::from_static(b"abc")).unwrap();
    d.load_blob(ask(2), blob).unwrap();
    let checked: Vec<_> = log
        .lock()
        .unwrap()
        .iter()
        .map(|m| (m.idem, m.idem_input.clone()))
        .collect();
    assert_eq!(checked, [(None, None), (None, None)]);
}

#[test]
fn early_data_is_taken_for_a_command_whose_key_is_derived() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    let mut d = g.conn(&mut c);
    let mut command =
        Message::command(1, "n", "k", "").with_idem_input(IdemDomain::Mqtt, "order-42");
    // Safe to repeat as a carrier sees it, before the gateway derives its key.
    assert!(command.safe_to_repeat());
    command.early = true;
    d.submit(command).unwrap();
    let mut shared = SharedCredential::new(Bytes::from_static(b"c"));
    let mut batched =
        Message::command(2, "n", "k", "").with_idem_input(IdemDomain::Http, "order-43");
    batched.early = true;
    d.submit_shared(batched, &mut shared).unwrap();
    let routed: Vec<_> = g.backend().routed.iter().map(|(_, m)| m.idem).collect();
    assert_eq!(
        routed,
        [
            Some(derived(IdemDomain::Mqtt, b"order-42")),
            Some(derived(IdemDomain::Http, b"order-43"))
        ]
    );
}

#[test]
fn only_a_check_can_say_who_sent_a_message() {
    let mut g = gateway(
        Checks::new().with(Slot::Authenticate, Box::new(Users)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(3));
    let mut d = g.conn(&mut c);
    let mut forged = Message::command(1, "n", "k", "");
    forged.principal = Bytes::from_static(b"root");
    forged.tenant = Bytes::from_static(b"other");
    d.submit(forged).unwrap();
    d.submit(Message::command(2, "n", "k", "").with_credential("user:ann"))
        .unwrap();
    assert_eq!(
        code(d.submit(Message::command(3, "n", "k", "").with_credential("bad"))),
        RefusalCode::Unauthorized
    );
    let routed = &g.backend().routed;
    assert_eq!(routed.len(), 2);
    assert_eq!(
        (routed[0].1.principal.as_ref(), routed[0].1.tenant.as_ref()),
        (&b""[..], &b""[..])
    );
    assert_eq!(routed[1].1.principal.as_ref(), b"ann");
    assert!(routed.iter().all(|(conn, _)| *conn == 3));
    assert_eq!(g.stats().checks, 1);
}

#[test]
fn a_position_must_come_from_the_partition_that_owns_the_key() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    let mut d = g.conn(&mut c);
    let mut q = Message::query(1, "n", "alice", "");
    q.after = Some(zero_rs_gateway::After::Position(Position {
        partition: 1,
        lsn: Lsn(4),
    }));
    assert_eq!(code(d.submit(q.clone())), RefusalCode::BadMessage);
    q.key = Bytes::from_static(b"bob");
    d.submit(q).unwrap();
}

#[test]
fn a_subscription_from_a_position_must_name_the_partition_that_owns_the_key() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    let at = Position {
        partition: 1,
        lsn: Lsn(4),
    };
    let elsewhere = Message::subscribe(1, "alice").with_after(at);
    assert_eq!(
        code(g.conn(&mut c).submit(elsewhere)),
        RefusalCode::BadMessage
    );
    // A refused subscribe leaves nothing behind to end.
    assert_eq!(c.subscriptions(), 0);

    g.conn(&mut c)
        .submit(Message::subscribe(2, "bob").with_after(at))
        .unwrap();
    assert_eq!(c.subscriptions(), 1);
    let routed = &g.backend().routed;
    assert_eq!(routed.len(), 1);
    assert_eq!(routed[0].1.after_position(), Some(at));
}

#[test]
fn a_subscription_is_tracked_until_something_ends_it() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.conn(&mut c).submit(Message::subscribe(10, "k")).unwrap();
    assert_eq!(c.subscriptions(), 1);
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(10, "j"))),
        RefusalCode::BadMessage
    );

    let mut subscribed = Outbound {
        request: 10,
        reply: Reply::Subscribed {
            mark: zr_core::Mark::whole(Position {
                partition: 0,
                lsn: Lsn(1),
            }),
        },
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut subscribed));
    assert!(g.outgoing(&mut c, &mut push(10, 2)));
    let mut lagged = Outbound {
        request: 10,
        reply: Reply::Lagged {
            topic: Bytes::from_static(b"k"),
            position: Position {
                partition: 0,
                lsn: Lsn(3),
            },
        },
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut lagged));
    assert_eq!(c.subscriptions(), 0);
    // Nothing for it is passed on after that.
    assert!(!g.outgoing(&mut c, &mut push(10, 4)));
    assert!(!g.outgoing(&mut c, &mut lagged));
    assert_eq!(g.stats().dropped, 2);
    // The id can be used again, by any request but a subscribe: a
    // subscription is given no id that has been used.
    g.conn(&mut c)
        .submit(Message::query(10, "n", "k", ""))
        .unwrap();
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(10, "k"))),
        RefusalCode::BadMessage
    );
    g.conn(&mut c).submit(Message::subscribe(11, "k")).unwrap();
}

#[test]
fn an_unsubscribe_must_name_a_subscription_the_connection_holds() {
    let checks = Checks::new().with(Slot::Authorize, Box::new(Closed));
    let mut g = gateway(checks, Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    // The check refuses everything, so the subscription is put in place by
    // hand, as if it had been allowed, under the next request id: the
    // refused subscribe has used its own.
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(0, "k"))),
        RefusalCode::Forbidden
    );
    let mut g = gateway(Checks::new(), Limits::default());
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(1)));
    let mut d = g.conn(&mut c);
    assert_eq!(
        code(d.submit(Message::unsubscribe(2, "k"))),
        RefusalCode::NotFound
    );
    assert_eq!(
        code(d.submit(Message::unsubscribe(1, "j"))),
        RefusalCode::BadMessage
    );
    d.submit(Message::unsubscribe(1, "k")).unwrap();
    assert_eq!(
        code(d.submit(Message::unsubscribe(1, "k"))),
        RefusalCode::BadMessage,
        "twice"
    );
    // Pushes still reach it until the answer comes.
    assert!(g.outgoing(&mut c, &mut push(1, 5)));
    assert!(g.outgoing(&mut c, &mut unsubscribed(1)));
    assert_eq!(c.subscriptions(), 0);
    assert_eq!(
        c.in_flight(),
        0,
        "the subscribe and the unsubscribe were each answered once"
    );
}

#[test]
fn ending_a_subscription_needs_no_check() {
    struct OnlyOnce(bool);
    impl Check for OnlyOnce {
        fn name(&self) -> &'static str {
            "once"
        }
        fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
            if std::mem::replace(&mut self.0, true) {
                Verdict::Refuse(Refusal::new(RefusalCode::RateLimited, "once"))
            } else {
                Verdict::Pass
            }
        }
    }
    let mut g = gateway(
        Checks::new().with(Slot::RateLimit, Box::new(OnlyOnce(false))),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    assert_eq!(
        code(g.conn(&mut c).submit(Message::query(2, "n", "k", ""))),
        RefusalCode::RateLimited
    );
    g.conn(&mut c).submit(Message::unsubscribe(1, "k")).unwrap();
}

#[test]
fn a_connection_holds_only_so_many_subscriptions_and_requests() {
    let limits = Limits {
        max_subscriptions: 2,
        max_in_flight: 3,
        ..Limits::default()
    };
    let mut g = gateway(Checks::new(), limits);
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.conn(&mut c).submit(Message::subscribe(1, "a")).unwrap();
    g.conn(&mut c).submit(Message::subscribe(2, "b")).unwrap();
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(3, "c"))),
        RefusalCode::RateLimited
    );
    g.conn(&mut c)
        .submit(Message::query(4, "n", "k", ""))
        .unwrap();
    let full = g
        .conn(&mut c)
        .submit(Message::query(5, "n", "k", ""))
        .unwrap_err();
    assert_eq!(
        (full.code, full.retry_after_ms),
        (RefusalCode::Overloaded, 1)
    );
    assert_eq!(
        code(
            g.conn(&mut c)
                .store_blob(Message::store_blob(6), Bytes::new())
        ),
        RefusalCode::Overloaded
    );
    // A full connection can still end a subscription, since that can only
    // reduce work. The unsubscribe is counted until it is answered.
    g.conn(&mut c).submit(Message::unsubscribe(1, "a")).unwrap();
    assert_eq!(c.in_flight(), 4);
    // Answers make room.
    assert!(g.outgoing(&mut c, &mut answer(4)));
    assert!(g.outgoing(&mut c, &mut unsubscribed(1)));
    g.conn(&mut c)
        .submit(Message::query(5, "n", "k", ""))
        .unwrap();
    // Pushes are not answers.
    assert!(g.outgoing(&mut c, &mut push(2, 1)));
    assert_eq!(c.in_flight(), 3);
}

#[test]
fn a_refusal_from_the_backend_leaves_nothing_tracked() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.backend_mut().refuse = Some(Refusal::overloaded(3));
    let r = g
        .conn(&mut c)
        .submit(Message::subscribe(1, "k"))
        .unwrap_err();
    assert_eq!((r.code, r.retry_after_ms), (RefusalCode::Overloaded, 3));
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 0));
    assert_eq!(g.stats().backend, 1);
}

#[test]
fn a_subscription_ended_by_the_server_is_told_once_as_a_refusal() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    let stop = Refusal::new(RefusalCode::ShuttingDown, "bye");
    assert_eq!(
        g.ended(&mut c, 1, stop.clone()),
        Some(Outbound {
            request: 1,
            reply: Reply::Refused(stop.clone()),
            promised: None,
        })
    );
    assert_eq!(g.ended(&mut c, 1, stop), None, "a second notice is dropped");
    assert_eq!(c.subscriptions(), 0);
}

#[test]
fn a_closed_connection_drops_its_subscriptions_and_takes_nothing_more() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(42));
    g.conn(&mut c).submit(Message::subscribe(1, "a")).unwrap();
    g.conn(&mut c).submit(Message::subscribe(2, "b")).unwrap();
    g.conn(&mut c).submit(Message::unsubscribe(2, "b")).unwrap();
    g.closed(&mut c);
    g.closed(&mut c);
    let dropped: Vec<_> = g
        .backend()
        .dropped
        .iter()
        .map(|(c, r, k)| (*c, *r, k.clone()))
        .collect();
    assert_eq!(
        dropped,
        vec![
            (42, 1, Bytes::from_static(b"a")),
            (42, 2, Bytes::from_static(b"b"))
        ]
    );
    assert!(c.is_closed());
    assert_eq!(
        code(g.conn(&mut c).submit(Message::query(3, "n", "k", ""))),
        RefusalCode::BadMessage
    );
}

#[test]
fn blobs_go_to_the_backend_with_the_connection_id_and_the_wall_clock_is_given() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(8));
    let mut d = g.conn(&mut c);
    d.store_blob(Message::store_blob(1), Bytes::from_static(b"abc"))
        .unwrap();
    let blob = BlobRef {
        hash: [1; 32],
        len: 3,
    };
    d.load_blob(Message::load_blob(2), blob).unwrap();
    assert_eq!(d.wall(), Timestamp(5));
    assert_eq!(g.backend().stored, vec![(8, 1, 3)]);
    assert_eq!(g.backend().loaded, vec![(8, 2, blob)]);
    assert_eq!(c.in_flight(), 2);
}

#[test]
fn a_subscribe_and_its_unsubscribe_are_each_counted_until_answered() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(1)));
    assert_eq!(c.in_flight(), 0, "the subscribe was answered");
    g.conn(&mut c)
        .submit(Message::query(2, "n", "k", ""))
        .unwrap();
    g.conn(&mut c).submit(Message::unsubscribe(1, "k")).unwrap();
    assert_eq!(c.in_flight(), 2, "the query and the unsubscribe wait");
    assert!(g.outgoing(&mut c, &mut unsubscribed(1)));
    assert_eq!(c.in_flight(), 1, "the query still waits");

    // Many rounds leave the count where it was.
    for request in 10..110 {
        g.conn(&mut c)
            .submit(Message::subscribe(request, "k"))
            .unwrap();
        assert!(g.outgoing(&mut c, &mut subscribed(request)));
        g.conn(&mut c)
            .submit(Message::unsubscribe(request, "k"))
            .unwrap();
        assert!(g.outgoing(&mut c, &mut unsubscribed(request)));
    }
    assert_eq!(c.in_flight(), 1);

    // An unsubscribe sent before the subscribe is answered.
    g.conn(&mut c).submit(Message::subscribe(110, "k")).unwrap();
    g.conn(&mut c)
        .submit(Message::unsubscribe(110, "k"))
        .unwrap();
    assert_eq!(c.in_flight(), 3);
    assert!(g.outgoing(&mut c, &mut subscribed(110)));
    assert!(g.outgoing(&mut c, &mut unsubscribed(110)));
    assert_eq!(c.in_flight(), 1);

    // The subscription lags before the unsubscribe is answered. The answer
    // still comes, and still counts.
    g.conn(&mut c).submit(Message::subscribe(111, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(111)));
    g.conn(&mut c)
        .submit(Message::unsubscribe(111, "k"))
        .unwrap();
    let mut lagged = Outbound {
        request: 111,
        reply: Reply::Lagged {
            topic: Bytes::from_static(b"k"),
            position: Position {
                partition: 0,
                lsn: Lsn(2),
            },
        },
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut lagged));
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 2));
    assert!(g.outgoing(&mut c, &mut unsubscribed(111)));
    assert_eq!(c.in_flight(), 1);

    assert!(g.outgoing(&mut c, &mut answer(2)));
    assert_eq!(c.in_flight(), 0);
}

/// Puts `t/` in front of every key, the way a tenant check isolates keys.
struct Prefix;

impl Check for Prefix {
    fn name(&self) -> &'static str {
        "prefix"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        let mut key = b"t/".to_vec();
        key.extend_from_slice(&message.key);
        message.key = key.into();
        Verdict::Pass
    }
}

#[test]
fn a_subscription_whose_key_a_check_rewrote_is_ended_and_pushed_under_the_key_the_client_sent() {
    let mut g = gateway(
        Checks::new().with(Slot::Tenant, Box::new(Prefix)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(5));
    g.conn(&mut c)
        .submit(Message::subscribe(1, "room"))
        .unwrap();
    g.conn(&mut c)
        .submit(Message::subscribe(2, "hall"))
        .unwrap();
    assert_eq!(&g.backend().routed[0].1.key[..], b"t/room");
    assert!(g.outgoing(&mut c, &mut subscribed(1)));

    // What comes back for the subscription names the key the client sent.
    let mut out = Outbound {
        request: 1,
        reply: Reply::Push {
            topic: Bytes::from_static(b"t/room"),
            place: zr_core::Place::whole(Position {
                partition: 0,
                lsn: Lsn(2),
            }),
            body: Bytes::from_static(b"hi"),
        },
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut out));
    let Reply::Push { topic, .. } = &out.reply else {
        panic!("not a push: {out:?}");
    };
    assert_eq!(&topic[..], b"room");

    // The client ends it with the key it sent; the backend is given the key
    // the subscription was made with.
    g.conn(&mut c)
        .submit(Message::unsubscribe(1, "room"))
        .unwrap();
    let (_, sent) = g.backend().routed.last().unwrap();
    assert_eq!(
        (sent.kind, &sent.key[..]),
        (Kind::Unsubscribe, &b"t/room"[..])
    );
    assert_eq!(
        code(g.conn(&mut c).submit(Message::unsubscribe(2, "t/hall"))),
        RefusalCode::BadMessage,
        "the rewritten key is not the client's"
    );
    let mut lagged = Outbound {
        request: 2,
        reply: Reply::Lagged {
            topic: Bytes::from_static(b"t/hall"),
            position: Position {
                partition: 0,
                lsn: Lsn(3),
            },
        },
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut subscribed(2)));
    g.conn(&mut c)
        .submit(Message::subscribe(3, "yard"))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut lagged));
    let Reply::Lagged { topic, .. } = &lagged.reply else {
        panic!("not a lag notice: {lagged:?}");
    };
    assert_eq!(&topic[..], b"hall");

    // A closed connection drops what it holds under the rewritten key.
    g.closed(&mut c);
    let dropped: Vec<_> = g
        .backend()
        .dropped
        .iter()
        .map(|(_, r, k)| (*r, k.clone()))
        .collect();
    assert_eq!(
        dropped,
        vec![
            (1, Bytes::from_static(b"t/room")),
            (3, Bytes::from_static(b"t/yard"))
        ]
    );
}

#[test]
fn a_carrier_can_let_go_of_a_subscription_without_an_answer() {
    let mut g = gateway(
        Checks::new().with(Slot::Tenant, Box::new(Prefix)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(6));
    g.conn(&mut c)
        .submit(Message::subscribe(1, "room"))
        .unwrap();
    g.conn(&mut c).drop_subscription(1);
    g.conn(&mut c).drop_subscription(1);
    g.conn(&mut c).drop_subscription(9);
    assert_eq!(
        g.backend().dropped,
        vec![(6, 1, Bytes::from_static(b"t/room"))],
        "once, under the key the subscription was made with"
    );
    assert_eq!(c.subscriptions(), 0);
    // The subscribe is still answered, and the answer still counts; what
    // follows it is not passed on.
    assert_eq!(c.in_flight(), 1);
    assert!(g.outgoing(&mut c, &mut subscribed(1)));
    assert_eq!(c.in_flight(), 0);
    assert!(!g.outgoing(&mut c, &mut push(1, 2)));
}

/// Records what each check saw, and refuses whatever has no credential.
#[derive(Default)]
struct Seen(std::sync::Arc<std::sync::Mutex<Vec<Message>>>);

impl Check for Seen {
    fn name(&self) -> &'static str {
        "seen"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        self.0.lock().unwrap().push(message.clone());
        if message.credential.is_empty() {
            return Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "who are you"));
        }
        Verdict::Pass
    }
}

#[test]
fn blob_requests_pass_the_checks_like_any_message() {
    let seen = Seen::default();
    let log = seen.0.clone();
    let mut g = gateway(
        Checks::new().with(Slot::Authenticate, Box::new(seen)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(8));
    let blob = BlobRef {
        hash: [1; 32],
        len: 3,
    };
    let mut d = g.conn(&mut c);
    // Without a credential, the check refuses both, and nothing is queued.
    assert_eq!(
        code(d.store_blob(Message::store_blob(1), Bytes::from_static(b"abc"))),
        RefusalCode::Unauthorized
    );
    assert_eq!(
        code(d.load_blob(Message::load_blob(2), blob)),
        RefusalCode::Unauthorized
    );
    assert!(g.backend().stored.is_empty() && g.backend().loaded.is_empty());
    assert_eq!((c.in_flight(), g.stats().checks), (0, 2));

    // With one they pass. The checks see a command and a query under the
    // blob names; a misused non-blob message has its key and payload wiped,
    // while a load carries the canonical `<hex>-<len>` blob id in payload.
    let mut sneaky = Message::command(3, "orders.create", "k", "p").with_credential("t");
    sneaky.principal = Bytes::from_static(b"root");
    let mut load = Message::load_blob(4).with_credential("t");
    load.payload = Bytes::from_static(b"spoofed");
    let mut d = g.conn(&mut c);
    d.store_blob(sneaky, Bytes::from_static(b"abc")).unwrap();
    d.load_blob(load, blob).unwrap();
    assert_eq!(g.backend().stored, vec![(8, 3, 3)]);
    assert_eq!(g.backend().loaded, vec![(8, 4, blob)]);
    let expected_blob_id = Bytes::from(format!("{}-{}", blob.hex(), blob.len));
    let guard = log.lock().unwrap();
    let seen: Vec<_> = guard[2..]
        .iter()
        .map(|m| {
            (
                m.kind,
                m.name_str().to_string(),
                m.key.clone(),
                m.payload.clone(),
                m.principal.is_empty(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        vec![
            (
                Kind::Command,
                BLOB_STORE.to_string(),
                Bytes::new(),
                Bytes::new(),
                true,
            ),
            (
                Kind::Query,
                BLOB_LOAD.to_string(),
                Bytes::new(),
                expected_blob_id,
                true,
            ),
        ]
    );
    drop(guard);

    // Keys set on real blob messages are preserved and bounded by max_key.
    let mut keyed_store = Message::store_blob(5).with_credential("t");
    keyed_store.key = Bytes::from_static(b"acct-a");
    let mut keyed_load = Message::load_blob(6).with_credential("t");
    keyed_load.key = Bytes::from_static(b"acct-b");
    let mut too_long = Message::load_blob(7).with_credential("t");
    too_long.key = Bytes::from(vec![b'k'; Limits::default().max_key + 1]);
    let mut d = g.conn(&mut c);
    d.store_blob(keyed_store, Bytes::from_static(b"abc"))
        .unwrap();
    d.load_blob(keyed_load, blob).unwrap();
    assert_eq!(code(d.load_blob(too_long, blob)), RefusalCode::TooLarge);
    let guard = log.lock().unwrap();
    let keyed: Vec<_> = guard[4..]
        .iter()
        .map(|m| (m.name_str().to_string(), m.key.clone(), m.payload.clone()))
        .collect();
    assert_eq!(
        keyed,
        vec![
            (
                BLOB_STORE.to_string(),
                Bytes::from_static(b"acct-a"),
                Bytes::new(),
            ),
            (
                BLOB_LOAD.to_string(),
                Bytes::from_static(b"acct-b"),
                Bytes::from(format!("{}-{}", blob.hex(), blob.len)),
            ),
        ]
    );
}

/// Gives each message the tenant its credential names, as an
/// authentication check does.
struct Tenants;

impl Check for Tenants {
    fn name(&self) -> &'static str {
        "tenants"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        message.tenant = message.credential.clone();
        Verdict::Pass
    }
}

#[test]
fn a_blob_request_reaches_the_backend_with_the_tenant_the_checks_gave_it() {
    let mut g = gateway(
        Checks::new().with(Slot::Authenticate, Box::new(Tenants)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(8));
    let blob = BlobRef {
        hash: [1; 32],
        len: 3,
    };
    let mut d = g.conn(&mut c);
    // Whatever tenant the client wrote is cleared before the checks run.
    let mut forged = Message::store_blob(1).with_credential("acme");
    forged.tenant = Bytes::from_static(b"globex");
    d.store_blob(forged, Bytes::from_static(b"abc")).unwrap();
    d.load_blob(Message::load_blob(2).with_credential("initech"), blob)
        .unwrap();
    let mut untold = Message::load_blob(3);
    untold.tenant = Bytes::from_static(b"globex");
    d.load_blob(untold, blob).unwrap();
    assert_eq!(
        g.backend().blob_tenants,
        vec![
            Bytes::from_static(b"acme"),
            Bytes::from_static(b"initech"),
            Bytes::new(),
        ]
    );
}

#[test]
fn a_blob_is_stored_only_after_the_handshake_but_may_be_loaded_in_early_data() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(8));
    let mut store = Message::store_blob(1);
    store.early = true;
    let mut load = Message::load_blob(2);
    load.early = true;
    let mut d = g.conn(&mut c);
    // Storing the same bytes twice holds them once, but each replay of the
    // early data would write and read them again (D241).
    assert_eq!(
        code(d.store_blob(store, Bytes::from_static(b"abc"))),
        RefusalCode::TooEarly
    );
    d.load_blob(
        load,
        BlobRef {
            hash: [1; 32],
            len: 3,
        },
    )
    .unwrap();
    assert_eq!(g.stats().too_early, 1);
    assert!(g.backend().stored.is_empty());
    assert_eq!(g.backend().loaded.len(), 1);
    // After the handshake the same store is taken.
    let mut d = g.conn(&mut c);
    d.store_blob(Message::store_blob(3), Bytes::from_static(b"abc"))
        .unwrap();
    assert_eq!(g.backend().stored.len(), 1);
}

#[test]
fn a_blob_request_with_a_credential_over_the_limit_is_refused() {
    let limits = Limits {
        max_credential: 4,
        ..Limits::default()
    };
    let mut g = gateway(Checks::new(), limits);
    let mut c = ConnState::new(ConnInfo::memory(8));
    let ask = Message::store_blob(1).with_credential("toolong");
    assert_eq!(
        code(g.conn(&mut c).store_blob(ask, Bytes::new())),
        RefusalCode::TooLarge
    );
}

/// Reads a credential `user:<name>` or `user:<name>@<tenant>`, sets the
/// principal and the tenant from it, and refuses any other credential. It
/// looks at nothing but the credential, and counts the messages it saw.
#[derive(Default)]
struct Tokens(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl Tokens {
    fn calls(&self) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        self.0.clone()
    }
}

impl Check for Tokens {
    fn name(&self) -> &'static str {
        "tokens"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(rest) = message.credential.strip_prefix(b"user:") else {
            return Verdict::Refuse(Refusal::new(
                RefusalCode::Unauthorized,
                "unknown credential",
            ));
        };
        match rest.iter().position(|&b| b == b'@') {
            Some(at) => {
                message.principal = Bytes::copy_from_slice(&rest[..at]);
                message.tenant = Bytes::copy_from_slice(&rest[at + 1..]);
            }
            None => message.principal = Bytes::copy_from_slice(rest),
        }
        Verdict::Pass
    }

    fn credential_only(&self) -> bool {
        true
    }
}

fn calls(count: &std::sync::atomic::AtomicUsize) -> usize {
    count.load(std::sync::atomic::Ordering::Relaxed)
}

#[test]
fn a_shared_credential_is_checked_once_for_the_messages_that_carry_none() {
    let tokens = Tokens::default();
    let count = tokens.calls();
    let seen = Seen::default();
    let log = seen.0.clone();
    let mut g = gateway(
        Checks::new()
            .with(Slot::Authorize, Box::new(seen))
            .with(Slot::Authenticate, Box::new(tokens)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(4));
    let mut shared = SharedCredential::new(Bytes::from_static(b"user:ann@acme"));
    let mut d = g.conn(&mut c);
    for request in 1..=3 {
        let mut message = Message::command(request, "n", "k", "");
        message.principal = Bytes::from_static(b"root");
        d.submit_shared(message, &mut shared).unwrap();
    }
    // A message with a credential of its own has it checked as usual.
    let own = Message::query(4, "n", "k", "").with_credential("user:bob");
    d.submit_shared(own, &mut shared).unwrap();
    d.submit_shared(Message::command(5, "n", "k", ""), &mut shared)
        .unwrap();
    assert_eq!(calls(&count), 2);
    // The check after it, which does not look only at the credential, saw
    // every message, each with what the first check decided.
    {
        let log = log.lock().unwrap();
        assert_eq!(log.len(), 5);
        assert!(log.iter().all(|m| !m.principal.is_empty()));
    }
    let routed: Vec<_> = g
        .backend()
        .routed
        .iter()
        .map(|(_, m)| {
            (
                m.request,
                m.credential.clone(),
                m.principal.clone(),
                m.tenant.clone(),
            )
        })
        .collect();
    let ann = |request| {
        (
            request,
            Bytes::from_static(b"user:ann@acme"),
            Bytes::from_static(b"ann"),
            Bytes::from_static(b"acme"),
        )
    };
    let bob = (
        4,
        Bytes::from_static(b"user:bob"),
        Bytes::from_static(b"bob"),
        Bytes::new(),
    );
    assert_eq!(routed, vec![ann(1), ann(2), ann(3), bob, ann(5)]);
    assert_eq!(c.in_flight(), 5);

    // At another time, or for another batch, it is checked afresh.
    g.set_time(78, Timestamp(5));
    let mut d = g.conn(&mut c);
    d.submit_shared(Message::command(6, "n", "k", ""), &mut shared)
        .unwrap();
    assert_eq!(calls(&count), 3);
    let mut next = SharedCredential::new(Bytes::from_static(b"user:cy"));
    d.submit_shared(Message::command(7, "n", "k", ""), &mut next)
        .unwrap();
    d.submit_shared(Message::command(8, "n", "k", ""), &mut next)
        .unwrap();
    assert_eq!(calls(&count), 4);
    let last = &g.backend().routed[7].1;
    assert_eq!(
        (&last.principal[..], &last.tenant[..]),
        (&b"cy"[..], &b""[..])
    );
}

#[test]
fn a_refused_shared_credential_refuses_each_message_that_uses_it_and_no_other() {
    let tokens = Tokens::default();
    let count = tokens.calls();
    let mut g = gateway(
        Checks::new().with(Slot::Authenticate, Box::new(tokens)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(5));
    let mut shared = SharedCredential::new(Bytes::from_static(b"stolen"));
    let mut d = g.conn(&mut c);
    for request in 1..=3 {
        let refused = d.submit_shared(Message::command(request, "n", "k", ""), &mut shared);
        assert_eq!(code(refused), RefusalCode::Unauthorized);
    }
    let own = Message::command(4, "n", "k", "").with_credential("user:ann");
    d.submit_shared(own, &mut shared).unwrap();
    assert_eq!(calls(&count), 2);
    let routed: Vec<_> = g.backend().routed.iter().map(|(_, m)| m.request).collect();
    assert_eq!(routed, vec![4]);
    assert_eq!((g.stats().checks, c.in_flight()), (3, 1));
}

#[test]
fn each_message_sent_with_a_shared_credential_meets_every_other_rule_on_its_own() {
    let tokens = Tokens::default();
    let count = tokens.calls();
    let limits = Limits {
        max_in_flight: 3,
        max_payload: 8,
        ..Limits::default()
    };
    let mut g = gateway(
        Checks::new()
            .with(Slot::Authenticate, Box::new(tokens))
            .with(Slot::Authorize, Box::new(Users)),
        limits,
    );
    let mut c = ConnState::new(ConnInfo::memory(6));
    let mut shared = SharedCredential::new(Bytes::from_static(b"user:ann"));
    let early = |mut m: Message| {
        m.early = true;
        m
    };
    let mut d = g.conn(&mut c);
    let mut send = |message: Message| d.submit_shared(message, &mut shared);
    // Early data: a command that is not safe to repeat is refused, and the
    // query after it is taken.
    assert_eq!(
        code(send(early(Message::command(1, "n", "k", "")))),
        RefusalCode::TooEarly
    );
    assert_eq!(
        code(send(Message::command(2, "n", "k", vec![0u8; 9]))),
        RefusalCode::TooLarge
    );
    send(early(Message::query(3, "n", "k", ""))).unwrap();
    send(Message::command(4, "n", "k", "")).unwrap();
    send(Message::command(5, "n", "k", "")).unwrap();
    // The connection's limit on requests in flight counts each message.
    assert_eq!(
        code(send(Message::command(6, "n", "k", ""))),
        RefusalCode::Overloaded
    );
    let routed: Vec<_> = g.backend().routed.iter().map(|(_, m)| m.request).collect();
    assert_eq!(routed, vec![3, 4, 5]);
    let stats = g.stats();
    assert_eq!(
        (stats.too_early, stats.too_large, stats.bookkeeping),
        (1, 1, 1)
    );
    assert_eq!(calls(&count), 1);

    // A shared credential over the limit is refused for each message, before
    // any check sees it.
    let limits = Limits {
        max_credential: 4,
        ..Limits::default()
    };
    let tokens = Tokens::default();
    let count = tokens.calls();
    let mut g = gateway(
        Checks::new().with(Slot::Authenticate, Box::new(tokens)),
        limits,
    );
    let mut c = ConnState::new(ConnInfo::memory(7));
    let mut d = g.conn(&mut c);
    for request in 1..=2 {
        let refused = d.submit_shared(Message::query(request, "n", "k", ""), &mut shared);
        assert_eq!(code(refused), RefusalCode::TooLarge);
    }
    assert_eq!(calls(&count), 0);
}

#[test]
fn checks_behind_one_that_looks_at_more_than_the_credential_run_for_every_message() {
    let tokens = Tokens::default();
    let count = tokens.calls();
    let seen = Seen::default();
    let log = seen.0.clone();
    let mut g = gateway(
        Checks::new()
            .with(Slot::Authenticate, Box::new(seen))
            .with(Slot::Authenticate, Box::new(tokens)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(9));
    let mut shared = SharedCredential::new(Bytes::from_static(b"user:ann"));
    let mut d = g.conn(&mut c);
    for request in 1..=3 {
        d.submit_shared(Message::query(request, "n", "k", ""), &mut shared)
            .unwrap();
    }
    assert_eq!((calls(&count), log.lock().unwrap().len()), (3, 3));
    assert!(
        g.backend()
            .routed
            .iter()
            .all(|(_, m)| &m.principal[..] == b"ann")
    );
}

#[test]
fn a_dispatch_of_its_own_gives_each_message_the_shared_credential_by_default() {
    let mut recorder = Recorder::new();
    let mut shared = SharedCredential::new(Bytes::from_static(b"shared"));
    recorder
        .submit_shared(Message::query(1, "n", "k", ""), &mut shared)
        .unwrap();
    let own = Message::query(2, "n", "k", "").with_credential("own");
    recorder.submit_shared(own, &mut shared).unwrap();
    let credentials: Vec<_> = recorder.take().into_iter().map(|m| m.credential).collect();
    assert_eq!(credentials, vec!["shared", "own"]);
    assert_eq!(&shared.credential()[..], b"shared");
}

fn refused(request: RequestId, code: RefusalCode) -> Outbound {
    Outbound {
        request,
        reply: Reply::Refused(Refusal::new(code, "")),
        promised: None,
    }
}

#[test]
fn a_request_under_the_id_of_a_subscription_is_refused_until_the_subscription_ends() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    let blob = BlobRef {
        hash: [1; 32],
        len: 3,
    };
    // While the subscribe waits for its answer, and once it is in place.
    for answered in [false, true] {
        let mut d = g.conn(&mut c);
        for message in [
            Message::query(1, "n", "k", ""),
            Message::command(1, "n", "k", ""),
            Message::signal(1, "n", "k", ""),
            Message::subscribe(1, "j"),
        ] {
            assert_eq!(code(d.submit(message)), RefusalCode::BadMessage);
        }
        let mut shared = SharedCredential::new(Bytes::from_static(b"token"));
        assert_eq!(
            code(d.submit_shared(Message::query(1, "n", "k", ""), &mut shared)),
            RefusalCode::BadMessage
        );
        assert_eq!(
            code(d.store_blob(Message::store_blob(1), Bytes::from_static(b"abc"))),
            RefusalCode::BadMessage
        );
        assert_eq!(
            code(d.load_blob(Message::load_blob(1), blob)),
            RefusalCode::BadMessage
        );
        if !answered {
            assert!(g.outgoing(&mut c, &mut subscribed(1)));
        }
    }
    // None of them reached the backend or took a slot.
    assert_eq!(g.backend().routed.len(), 1);
    assert!(g.backend().stored.is_empty());
    assert!(g.backend().loaded.is_empty());
    assert_eq!(g.stats().bookkeeping, 14);
    assert_eq!((c.subscriptions(), c.in_flight()), (1, 0));

    // The unsubscribe is the one message that may carry the id. Until it is
    // answered the subscription is still there, and so is the rule.
    g.conn(&mut c).submit(Message::unsubscribe(1, "k")).unwrap();
    assert_eq!(
        code(g.conn(&mut c).submit(Message::query(1, "n", "k", ""))),
        RefusalCode::BadMessage
    );
    assert!(g.outgoing(&mut c, &mut unsubscribed(1)));
    g.conn(&mut c)
        .submit(Message::query(1, "n", "k", ""))
        .unwrap();
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 1));
}

#[test]
fn only_a_reply_that_ends_a_subscription_removes_it() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    // A query is still waiting when the client subscribes. The query has an
    // id of its own: a subscribe under the id of a query is no longer
    // taken, so nothing the client sent can be answered under the id of
    // the subscription. What follows holds the gateway to its bookkeeping
    // all the same, for a backend that answers under that id.
    g.conn(&mut c)
        .submit(Message::query(0, "n", "j", ""))
        .unwrap();
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    assert_eq!((c.subscriptions(), c.in_flight()), (1, 2));
    let position = Position {
        partition: 0,
        lsn: Lsn(1),
    };
    let blob = BlobRef {
        hash: [1; 32],
        len: 3,
    };
    // The answer to a query is passed on and leaves the subscription alone,
    // before the subscribe is answered and after.
    let mut query_answered = Outbound {
        request: 1,
        reply: Reply::Answer {
            position,
            body: Bytes::new(),
        },
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut query_answered));
    assert_eq!((c.subscriptions(), c.in_flight()), (1, 1));
    assert!(g.outgoing(&mut c, &mut subscribed(1)));
    assert_eq!((c.subscriptions(), c.in_flight()), (1, 0));
    // So does every other reply that is not the end of a subscription, and
    // the answer to an unsubscribe that this subscription did not ask for.
    for reply in [
        Reply::Accepted {
            position,
            body: Bytes::new(),
        },
        Reply::Rejected { body: Bytes::new() },
        Reply::Answer {
            position,
            body: Bytes::new(),
        },
        Reply::Signalled,
        Reply::BlobStored { blob },
        Reply::Blob {
            blob,
            body: Bytes::new(),
        },
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position),
        },
        Reply::Unsubscribed,
    ] {
        let mut out = Outbound::new(1, reply);
        assert!(g.outgoing(&mut c, &mut out), "{out:?}");
        assert_eq!(c.subscriptions(), 1, "{out:?}");
    }
    assert!(g.outgoing(&mut c, &mut push(1, 2)));
    assert_eq!(g.stats().dropped, 0);
    // The backend still holds it, so a closed connection still drops it.
    g.closed(&mut c);
    assert_eq!(g.backend().dropped, vec![(1, 1, Bytes::from_static(b"k"))]);
}

#[test]
fn a_subscription_the_server_ends_while_its_unsubscribe_waits_is_ended_by_the_answer_to_that() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    let stop = Refusal::new(RefusalCode::Stopped, "the partition stopped");

    // The notice comes before the answer to the unsubscribe. Nothing is
    // passed on for it: the answer is what the client is waiting for.
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(1)));
    g.conn(&mut c).submit(Message::unsubscribe(1, "k")).unwrap();
    assert_eq!(g.ended(&mut c, 1, stop.clone()), None);
    assert_eq!((c.subscriptions(), c.in_flight()), (1, 1));
    assert_eq!(
        g.stats().dropped,
        0,
        "it was not for a subscription unknown"
    );
    assert!(g.outgoing(&mut c, &mut refused(1, RefusalCode::Stopped)));
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 0));

    // The answer comes before the notice, which then finds nothing.
    g.conn(&mut c).submit(Message::subscribe(2, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(2)));
    g.conn(&mut c).submit(Message::unsubscribe(2, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut refused(2, RefusalCode::Stopped)));
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 0));
    assert_eq!(g.ended(&mut c, 2, stop), None);
    assert_eq!(g.stats().dropped, 1);

    // Either way the backend has let go of the subscription itself.
    assert!(g.backend().dropped.is_empty());
}

#[test]
fn a_refusal_that_ends_a_subscription_with_no_unsubscribe_waiting_has_the_backend_drop_it() {
    let mut g = gateway(
        Checks::new().with(Slot::Tenant, Box::new(Prefix)),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(7));
    // A subscribe is refused while a query waits. A subscribe can no longer
    // go under the id of a query that waits, so the refusal is the
    // subscribe's own; the gateway tells the backend to drop all the same,
    // since it cannot know what a backend that refuses has kept.
    g.conn(&mut c)
        .submit(Message::query(6, "n", "j", ""))
        .unwrap();
    g.conn(&mut c).submit(Message::subscribe(9, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut refused(9, RefusalCode::Stopped)));
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 1));
    assert_eq!(
        g.backend().dropped,
        vec![(7, 9, Bytes::from_static(b"t/k"))],
        "under the key the subscription was made with"
    );
    // A backend that answers the subscribe all the same has that passed
    // on, and nothing follows it.
    assert!(g.outgoing(&mut c, &mut subscribed(9)));
    assert_eq!(c.in_flight(), 0);
    assert!(!g.outgoing(&mut c, &mut push(9, 2)));

    // The same when the subscription was already in place: on a connection
    // of its own, with the same number, since an id below 9 is no longer
    // one this connection can subscribe under.
    let mut c = ConnState::new(ConnInfo::memory(7));
    g.conn(&mut c)
        .submit(Message::query(6, "n", "j", ""))
        .unwrap();
    g.conn(&mut c).submit(Message::subscribe(8, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(8)));
    assert!(g.outgoing(&mut c, &mut refused(8, RefusalCode::Stopped)));
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 0));
    assert_eq!(g.backend().dropped.len(), 2);
    assert_eq!(g.backend().dropped[1].1, 8);
}

fn lagged(request: RequestId) -> Outbound {
    Outbound {
        request,
        reply: Reply::Lagged {
            topic: Bytes::from_static(b"k"),
            position: Position {
                partition: 0,
                lsn: Lsn(9),
            },
        },
        promised: None,
    }
}

/// A subscribe as it comes out of a frame: its key is a part of the buffer
/// the whole frame arrived in, which is returned beside it.
fn subscribe_in_a_frame(request: RequestId, key: &str) -> (Message, Bytes) {
    let mut frame = key.as_bytes().to_vec();
    frame.resize(key.len() + 4096, 0x5a);
    let frame = Bytes::from(frame);
    let mut message = Message::subscribe(request, frame.slice(..key.len()));
    message.payload = frame.slice(key.len()..);
    (message, frame)
}

/// Whether `part` lies in the buffer of `whole`.
fn is_part_of(part: &Bytes, whole: &Bytes) -> bool {
    whole.as_ptr_range().contains(&part.as_ptr())
}

#[test]
fn the_key_of_a_subscription_is_charged_to_the_budget_until_the_subscription_ends() {
    let budget = Budget::new(1 << 20);
    let mut g = gateway(Checks::new(), Limits::default()).with_budget(budget.clone());
    let mut c = ConnState::new(ConnInfo::memory(11));

    // A request that is not a subscription is handed on and holds nothing.
    g.conn(&mut c)
        .submit(Message::query(1, "get", "account", "a payload"))
        .unwrap();
    assert_eq!(budget.used(), 0);
    assert!(g.outgoing(&mut c, &mut answer(1)));

    // A subscription holds its key, and nothing of the payload it came with.
    let (subscribe, _frame) = subscribe_in_a_frame(2, "room-2");
    g.conn(&mut c).submit(subscribe).unwrap();
    assert_eq!(budget.used(), 6);
    // Its subscribe is refused.
    assert!(g.outgoing(&mut c, &mut refused(2, RefusalCode::Stopped)));
    assert_eq!(budget.used(), 0);

    // It lags.
    g.conn(&mut c)
        .submit(Message::subscribe(3, "room-03"))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(3)));
    assert_eq!(budget.used(), 7);
    assert!(g.outgoing(&mut c, &mut lagged(3)));
    assert_eq!(budget.used(), 0);

    // The client ends it: the key is held until the unsubscribe is answered.
    g.conn(&mut c)
        .submit(Message::subscribe(4, "room-004"))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(4)));
    g.conn(&mut c)
        .submit(Message::unsubscribe(4, "room-004"))
        .unwrap();
    assert_eq!(budget.used(), 8);
    assert!(g.outgoing(&mut c, &mut unsubscribed(4)));
    assert_eq!(budget.used(), 0);

    // The server ends it.
    g.conn(&mut c)
        .submit(Message::subscribe(5, "room-0005"))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(5)));
    assert_eq!(budget.used(), 9);
    let stop = Refusal::new(RefusalCode::Stopped, "the partition stopped");
    assert!(g.ended(&mut c, 5, stop).is_some());
    assert_eq!(budget.used(), 0);

    // The carrier lets go of it.
    g.conn(&mut c)
        .submit(Message::subscribe(6, "room-00006"))
        .unwrap();
    assert_eq!(budget.used(), 10);
    g.conn(&mut c).drop_subscription(6);
    assert_eq!(budget.used(), 0);

    // The connection closes with several in place.
    for request in 7..10 {
        g.conn(&mut c)
            .submit(Message::subscribe(request, format!("room-{request}")))
            .unwrap();
    }
    assert_eq!((c.subscriptions(), budget.used()), (3, 18));
    g.closed(&mut c);
    assert_eq!((c.subscriptions(), budget.used()), (0, 0));

    // A connection that is dropped without being closed gives back what it
    // held all the same.
    let mut d = ConnState::new(ConnInfo::memory(12));
    g.conn(&mut d)
        .submit(Message::subscribe(1, "room"))
        .unwrap();
    assert_eq!(budget.used(), 4);
    drop(d);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_subscription_keeps_its_keys_in_buffers_of_their_own_and_is_charged_for_both() {
    let budget = Budget::new(1 << 20);
    let mut g = gateway(
        Checks::new().with(Slot::Tenant, Box::new(Prefix)),
        Limits::default(),
    )
    .with_budget(budget.clone());
    let mut c = ConnState::new(ConnInfo::memory(13));
    let (subscribe, frame) = subscribe_in_a_frame(1, "room");
    assert!(is_part_of(&subscribe.key, &frame));
    g.conn(&mut c).submit(subscribe).unwrap();
    // The key the subscription was made with, `t/room`, and the key the
    // client sent, which differs from it and is kept beside it.
    assert_eq!(budget.used(), 6 + 4);
    assert!(g.outgoing(&mut c, &mut subscribed(1)));

    // What a push is given as its topic is the key the client sent, as the
    // subscription keeps it: not a part of the frame the subscribe came in,
    // which would be kept whole for as long as the subscription lasts.
    let mut out = Outbound {
        request: 1,
        reply: Reply::Push {
            topic: Bytes::from_static(b"t/room"),
            place: zr_core::Place::whole(Position {
                partition: 0,
                lsn: Lsn(2),
            }),
            body: Bytes::new(),
        },
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut out));
    let Reply::Push { topic, .. } = &out.reply else {
        panic!("not a push: {out:?}");
    };
    assert_eq!(&topic[..], b"room");
    assert!(!is_part_of(topic, &frame), "the key the client sent");

    // A key no check changed is kept once, and so charged once.
    let mut plain = gateway(Checks::new(), Limits::default()).with_budget(budget.clone());
    let mut d = ConnState::new(ConnInfo::memory(14));
    let (subscribe, plain_frame) = subscribe_in_a_frame(2, "hall");
    plain.conn(&mut d).submit(subscribe).unwrap();
    assert_eq!(budget.used(), 10 + 4);

    // The backend is told to drop each under the key it was made with, as
    // the subscription keeps it.
    plain.closed(&mut d);
    g.closed(&mut c);
    assert_eq!(budget.used(), 0);
    let (_, _, key) = &plain.backend().dropped[0];
    assert_eq!(&key[..], b"hall");
    assert!(!is_part_of(key, &plain_frame), "the key it was made with");
    let (_, _, key) = &g.backend().dropped[0];
    assert_eq!(&key[..], b"t/room");
}

#[test]
fn a_subscribe_the_budget_has_no_room_for_is_refused_before_anything_is_queued() {
    let budget = Budget::new(10);
    let mut g = gateway(Checks::new(), Limits::default()).with_budget(budget.clone());
    let mut c = ConnState::new(ConnInfo::memory(15));
    g.conn(&mut c)
        .submit(Message::subscribe(1, "room-1"))
        .unwrap();
    assert_eq!(budget.used(), 6);

    // Four bytes are left, and the next key needs six.
    let refusal = g
        .conn(&mut c)
        .submit(Message::subscribe(2, "room-2"))
        .expect_err("refused");
    assert_eq!(refusal.code, RefusalCode::Overloaded);
    assert!(refusal.retry_after_ms > 0);
    assert_eq!(g.backend().routed.len(), 1, "nothing was queued");
    assert_eq!((c.subscriptions(), c.in_flight()), (1, 1));
    assert_eq!(budget.used(), 6);
    assert_eq!(g.stats().bookkeeping, 1);

    // Another connection of the server meets the same budget.
    let mut d = ConnState::new(ConnInfo::memory(16));
    assert_eq!(
        code(g.conn(&mut d).submit(Message::subscribe(1, "room-1"))),
        RefusalCode::Overloaded
    );
    // A shorter key fits, under the next request id: the refused subscribe
    // has used its own.
    g.conn(&mut d)
        .submit(Message::subscribe(2, "room"))
        .unwrap();
    assert_eq!(budget.used(), 10);

    // What holds nothing between calls is still taken.
    g.conn(&mut c)
        .submit(Message::query(3, "get", "account", ""))
        .unwrap();
    // So is an unsubscribe, which gives room back once it is answered.
    assert!(g.outgoing(&mut c, &mut subscribed(1)));
    g.conn(&mut c)
        .submit(Message::unsubscribe(1, "room-1"))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut unsubscribed(1)));
    assert_eq!(budget.used(), 4);
    // The subscribe that had no room is sent again, under a new request id.
    g.conn(&mut c)
        .submit(Message::subscribe(4, "room-2"))
        .unwrap();
    assert_eq!(budget.used(), 10);
    assert!(g.outgoing(&mut c, &mut lagged(4)));

    // A subscribe the backend refuses holds nothing either.
    g.backend_mut().refuse = Some(Refusal::overloaded(5));
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(5, "room-4"))),
        RefusalCode::Overloaded
    );
    assert_eq!((c.subscriptions(), budget.used()), (0, 4));
}

#[test]
fn a_subscribe_is_taken_only_under_an_id_above_every_id_the_connection_has_sent() {
    let limits = Limits {
        max_key: 4,
        ..Limits::default()
    };
    let mut g = gateway(Checks::new(), limits);
    let mut c = ConnState::new(ConnInfo::memory(1));
    let blob = BlobRef {
        hash: [1; 32],
        len: 3,
    };
    // Requests of every kind use their ids, answered or not: a query that
    // has its answer, a command and a signal that wait, a blob to store and
    // one to load, and a query that is refused for its size.
    g.conn(&mut c)
        .submit(Message::query(3, "n", "k", ""))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut answer(3)));
    g.conn(&mut c)
        .submit(Message::command(5, "n", "k", ""))
        .unwrap();
    g.conn(&mut c)
        .submit(Message::signal(4, "n", "k", ""))
        .unwrap();
    g.conn(&mut c)
        .store_blob(Message::store_blob(7), Bytes::from_static(b"abc"))
        .unwrap();
    g.conn(&mut c)
        .load_blob(Message::load_blob(9), blob)
        .unwrap();
    assert_eq!(
        code(
            g.conn(&mut c)
                .submit(Message::query(11, "n", "too-long", ""))
        ),
        RefusalCode::TooLarge
    );
    let routed = g.backend().routed.len();
    let refused = g.stats().bookkeeping;
    for request in [0, 3, 4, 5, 6, 7, 9, 10, 11] {
        let refusal = g
            .conn(&mut c)
            .submit(Message::subscribe(request, "k"))
            .expect_err("refused");
        assert_eq!(refusal.code, RefusalCode::BadMessage, "{request}");
        assert!(refusal.detail.contains("greater"), "{}", refusal.detail);
    }
    // In a batch too.
    let mut shared = SharedCredential::new(Bytes::from_static(b"token"));
    assert_eq!(
        code(
            g.conn(&mut c)
                .submit_shared(Message::subscribe(8, "k"), &mut shared)
        ),
        RefusalCode::BadMessage
    );
    assert_eq!(g.backend().routed.len(), routed);
    assert_eq!(g.stats().bookkeeping, refused + 10);
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 4));

    // Above them all a subscribe is taken.
    g.conn(&mut c).submit(Message::subscribe(12, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(12)));
    assert_eq!((c.subscriptions(), c.in_flight()), (1, 4));
    // Its unsubscribe carries its id, and once it has ended the id is free
    // for any request but another subscribe.
    g.conn(&mut c)
        .submit(Message::unsubscribe(12, "k"))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut unsubscribed(12)));
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(12, "k"))),
        RefusalCode::BadMessage
    );
    g.conn(&mut c)
        .submit(Message::query(12, "n", "k", ""))
        .unwrap();
    // An id below the highest is as good as any for a request that is not
    // a subscribe.
    g.conn(&mut c)
        .submit(Message::query(2, "n", "k", ""))
        .unwrap();
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 6));

    // A subscribe that was refused has used its id too, whoever refused it:
    // here the backend.
    g.backend_mut().refuse = Some(Refusal::overloaded(1));
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(20, "k"))),
        RefusalCode::Overloaded
    );
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(20, "k"))),
        RefusalCode::BadMessage
    );
    g.conn(&mut c).submit(Message::subscribe(21, "k")).unwrap();
    assert_eq!((c.subscriptions(), c.in_flight()), (1, 7));
}

#[test]
fn the_highest_request_id_there_is_can_be_subscribed_once_and_ends_the_ids_for_subscribes() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.conn(&mut c)
        .submit(Message::subscribe(u64::MAX, "k"))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(u64::MAX)));
    g.conn(&mut c)
        .submit(Message::unsubscribe(u64::MAX, "k"))
        .unwrap();
    assert!(g.outgoing(&mut c, &mut unsubscribed(u64::MAX)));
    for request in [u64::MAX, u64::MAX - 1, 0] {
        assert_eq!(
            code(g.conn(&mut c).submit(Message::subscribe(request, "k"))),
            RefusalCode::BadMessage,
            "{request}"
        );
    }
    // Other requests go on.
    g.conn(&mut c)
        .submit(Message::query(u64::MAX, "n", "k", ""))
        .unwrap();
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 1));
}

#[test]
fn a_subscription_that_lags_while_its_unsubscribe_waits_does_not_free_its_id_for_a_subscribe() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(1)));
    g.conn(&mut c).submit(Message::unsubscribe(1, "k")).unwrap();
    let mut lagged = Outbound {
        request: 1,
        reply: Reply::Lagged {
            topic: Bytes::from_static(b"k"),
            position: Position {
                partition: 0,
                lsn: Lsn(2),
            },
        },
        promised: None,
    };
    assert!(g.outgoing(&mut c, &mut lagged));
    // The subscription is over and the answer to its unsubscribe is still
    // to come. A subscribe under the id now would be ended by that answer,
    // or by one after it, while the backend kept it.
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 1));
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(1, "k"))),
        RefusalCode::BadMessage
    );
    assert_eq!(g.backend().routed.len(), 2);
    assert!(g.outgoing(&mut c, &mut unsubscribed(1)));
    assert_eq!((c.subscriptions(), c.in_flight()), (0, 0));
    assert!(g.backend().dropped.is_empty());
}

#[test]
fn a_subscription_the_backend_was_told_to_drop_does_not_free_its_id_for_a_subscribe() {
    let mut g = gateway(Checks::new(), Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    // The carrier lets go of one subscription, and a refusal ends another.
    // The backend is told to drop each, and may act on that late.
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
    g.conn(&mut c).drop_subscription(1);
    g.conn(&mut c).submit(Message::subscribe(2, "k")).unwrap();
    assert!(g.outgoing(&mut c, &mut subscribed(2)));
    assert!(g.outgoing(&mut c, &mut refused(2, RefusalCode::Stopped)));
    let dropped = vec![
        (1, 1, Bytes::from_static(b"k")),
        (1, 2, Bytes::from_static(b"k")),
    ];
    assert_eq!(g.backend().dropped, dropped);
    assert_eq!(c.subscriptions(), 0);
    // A subscribe for the same connection, request id and key is what a
    // late drop would end. There is none: the backend is asked for a
    // subscription under one request id once in the life of a connection.
    let routed = g.backend().routed.len();
    for request in [1, 2] {
        assert_eq!(
            code(g.conn(&mut c).submit(Message::subscribe(request, "k"))),
            RefusalCode::BadMessage,
            "{request}"
        );
    }
    assert_eq!(g.backend().routed.len(), routed);
    assert_eq!(g.backend().dropped, dropped);
    assert_eq!(c.subscriptions(), 0);
}

/// Puts as many bytes in front of every key as the message's payload is
/// long: a check of the application's that lengthens keys by any amount.
struct Lengthen;

impl Check for Lengthen {
    fn name(&self) -> &'static str {
        "lengthen"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        let mut key = vec![b'x'; message.payload.len()];
        key.extend_from_slice(&message.key);
        message.key = key.into();
        Verdict::Pass
    }
}

#[test]
fn a_key_the_checks_lengthen_past_the_room_for_a_tenant_is_refused_before_the_backend() {
    let limits = Limits {
        max_key: 8,
        ..Limits::default()
    };
    let mut g = gateway(Checks::new().with(Slot::Custom, Box::new(Lengthen)), limits);
    let mut c = ConnState::new(ConnInfo::memory(1));
    let grown = |request, by: usize| Message::command(request, "n", "12345678", vec![0u8; by]);

    // Up to the room for a tenant, the longer key is routed.
    g.conn(&mut c).submit(grown(1, MAX_KEY_PREFIX)).unwrap();
    assert_eq!(g.backend().routed[0].1.key.len(), 8 + MAX_KEY_PREFIX);

    // One byte more is refused for its size, and nothing reaches the
    // backend.
    let refused = g
        .conn(&mut c)
        .submit(grown(2, MAX_KEY_PREFIX + 1))
        .unwrap_err();
    assert_eq!(
        refused,
        Refusal::new(
            RefusalCode::TooLarge,
            format!(
                "the key is {} bytes after the checks, more than the {} allowed",
                8 + MAX_KEY_PREFIX + 1,
                8 + MAX_KEY_PREFIX
            )
        )
    );
    assert_eq!(g.backend().routed.len(), 1);
    assert_eq!(g.stats().too_large, 1);

    // A message that is only judged is measured again too.
    let refused = g
        .conn(&mut c)
        .judge(grown(3, MAX_KEY_PREFIX + 1))
        .unwrap_err();
    assert_eq!(refused.code, RefusalCode::TooLarge);
    assert_eq!(g.stats().too_large, 2);
    g.conn(&mut c).judge(grown(4, MAX_KEY_PREFIX)).unwrap();
}

struct PrefixBackend {
    partitioner: Partitioner,
    routed: Vec<Message>,
}

impl PrefixBackend {
    fn new(partitions: u32, rule: PartitionRule) -> Self {
        Self {
            partitioner: Partitioner::new(partitions, RoutingSeed::from_bytes(SEED))
                .with_rule(rule)
                .unwrap(),
            routed: Vec::new(),
        }
    }
}

impl Backend for PrefixBackend {
    fn partition_of(&self, key: &[u8]) -> PartitionId {
        self.partitioner.partition_of(key)
    }

    fn partition_rule(&self) -> PartitionRule {
        self.partitioner.rule()
    }

    fn derive_idem(&self, domain: IdemDomain, input: &[u8]) -> IdemKey {
        derived(domain, input)
    }

    fn route(&mut self, _conn: u64, message: Message) -> Result<(), Refusal> {
        self.routed.push(message);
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

#[test]
fn prefix_rule_refuses_empty_and_overlong_placement_keys_at_gate() {
    let rule = PartitionRule::prefix(0x1F, 1).unwrap();
    let mut g = Gateway::new(
        PrefixBackend::new(8, rule),
        Checks::new(),
        Limits::default(),
    );
    let mut c = ConnState::new(ConnInfo::memory(1));

    // Empty key and leading separator both yield an empty placement key.
    let mut req = 1u64;
    for kind in [Kind::Command, Kind::Query, Kind::Signal, Kind::Subscribe] {
        for bad_key in [&b""[..], &b"\x1Fitem"[..], &b"\x1F"[..]] {
            let mut m = Message::new(kind, req);
            m.key = Bytes::copy_from_slice(bad_key);
            let err = g.conn(&mut c).submit(m).unwrap_err();
            assert_eq!(err.code, RefusalCode::BadMessage, "{kind:?} {bad_key:?}");
            req += 1;
        }
    }

    // 256-byte placement key (with and without trailing separator) is refused.
    let too_long_bare = vec![b'a'; PartitionRule::MAX_PLACEMENT_KEY_LEN + 1];
    let mut too_long_sep = too_long_bare.clone();
    too_long_sep.push(0x1F);
    too_long_sep.extend_from_slice(b"tail");
    for bad_key in [too_long_bare, too_long_sep] {
        let m = Message::command(req, "put", bad_key, "");
        let err = g.conn(&mut c).submit(m).unwrap_err();
        assert_eq!(err.code, RefusalCode::BadMessage);
        req += 1;
    }
    assert_eq!(g.stats().bookkeeping, 14);

    // WaitDurable and Boundaries carry empty routing keys and skip placement-key checks.
    let empty_part = g.backend().partition_of(b"");
    let mut wait = Message::new(Kind::WaitDurable, req).with_after(Position {
        partition: empty_part,
        lsn: Lsn(1),
    });
    wait.after_incarnation = Some(1);
    g.conn(&mut c).submit(wait).unwrap();
    req += 1;
    let boundaries = Message::new(Kind::Boundaries, req).with_after(Position {
        partition: empty_part,
        lsn: Lsn(0),
    });
    g.conn(&mut c).submit(boundaries).unwrap();
    req += 1;

    // Exactly 255-byte placement key with a longer suffix is admitted.
    let mut exact = vec![b'a'; PartitionRule::MAX_PLACEMENT_KEY_LEN];
    exact.push(0x1F);
    exact.extend_from_slice(&[b'z'; 400]);
    g.conn(&mut c)
        .submit(Message::command(req, "put", exact, ""))
        .unwrap();
    req += 1;

    // A subscribe admitted with a valid key can be unsubscribed cleanly.
    g.conn(&mut c)
        .submit(Message::subscribe(req, "acme\x1Froom-1"))
        .unwrap();
    let sub_id = req;
    req += 1;
    g.conn(&mut c)
        .submit(Message::unsubscribe(sub_id, "acme\x1Froom-1"))
        .unwrap();

    // `after` position checks use the placement key's partition.
    let target_part = g.backend().partition_of(b"acme\x1Froom-1");
    let ok_query = Message::query(req, "get", "acme\x1Froom-2", "").with_after(Position {
        partition: target_part,
        lsn: Lsn(1),
    });
    g.conn(&mut c).submit(ok_query).unwrap();
    req += 1;

    let wrong_query = Message::query(req, "get", "acme\x1Froom-2", "").with_after(Position {
        partition: (target_part + 1) % 8,
        lsn: Lsn(1),
    });
    let err = g.conn(&mut c).submit(wrong_query).unwrap_err();
    assert_eq!(err, Refusal::no_such_position());
    assert_eq!(g.stats().bookkeeping, 15);
    assert_eq!(g.backend().routed.len(), 6);
}

#[test]
fn prefix_rule_checks_key_after_check_slot_rewrite() {
    struct PrependTenant(&'static [u8]);
    impl Check for PrependTenant {
        fn name(&self) -> &'static str {
            "prepend-tenant"
        }
        fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
            let mut key = Vec::with_capacity(self.0.len() + 1 + message.key.len());
            key.extend_from_slice(self.0);
            key.push(0x1F);
            key.extend_from_slice(&message.key);
            message.key = key.into();
            Verdict::Pass
        }
    }

    let rule = PartitionRule::prefix(0x1F, 2).unwrap();
    let checks = Checks::new().with(Slot::Tenant, Box::new(PrependTenant(b"acme")));
    let mut g = Gateway::new(PrefixBackend::new(8, rule), checks, Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));

    // Even when the client sends an empty key, after tenant rewrite it is `acme\x1F`
    // (length 5, non-empty).
    g.conn(&mut c)
        .submit(Message::command(1, "put", "", ""))
        .unwrap();

    // A scope of 251 bytes makes `acme\x1F` (5) + 251 = 256 bytes (> 255) -> BadMessage.
    let mut over = vec![b's'; 251];
    over.push(0x1F);
    over.extend_from_slice(b"item");
    let err = g
        .conn(&mut c)
        .submit(Message::command(2, "put", over, ""))
        .unwrap_err();
    assert_eq!(err.code, RefusalCode::BadMessage);

    // 250 bytes makes `acme\x1F` (5) + 250 = 255 bytes -> admitted.
    let mut fit = vec![b's'; 250];
    fit.push(0x1F);
    fit.extend_from_slice(b"item");
    g.conn(&mut c)
        .submit(Message::command(3, "put", fit, ""))
        .unwrap();
    assert_eq!(g.backend().routed.len(), 2);
}
