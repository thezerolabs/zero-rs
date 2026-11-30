//! The gateway between carriers and the backend.

use bytes::Bytes;
use zero_rs_gateway::{
    Backend, Check, CheckCtx, Checks, ConnInfo, ConnState, Dispatch, Gateway, Limits, Message,
    Outbound, Reply, RequestId, Slot, Verdict,
};
use zr_core::{BlobRef, IdemKey, Lsn, PartitionId, Position, Refusal, RefusalCode, Timestamp};

/// A backend that records what reaches it.
#[derive(Default)]
struct Fake {
    routed: Vec<(u64, Message)>,
    dropped: Vec<(u64, RequestId, Bytes)>,
    stored: Vec<(u64, RequestId, usize)>,
    loaded: Vec<(u64, RequestId, BlobRef)>,
    refuse: Option<Refusal>,
}

impl Backend for Fake {
    fn partition_of(&self, key: &[u8]) -> PartitionId {
        if key.starts_with(b"b") { 1 } else { 0 }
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

    fn store_blob(&mut self, conn: u64, request: RequestId, data: Bytes) -> Result<(), Refusal> {
        self.stored.push((conn, request, data.len()));
        Ok(())
    }

    fn load_blob(&mut self, conn: u64, request: RequestId, blob: BlobRef) -> Result<(), Refusal> {
        self.loaded.push((conn, request, blob));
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
            position: Position {
                partition: 0,
                lsn: Lsn(n),
            },
            body: Bytes::new(),
        },
    }
}

fn answer(request: RequestId) -> Outbound {
    Outbound {
        request,
        reply: Reply::Signalled,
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
        code(d.store_blob(2, Bytes::from_static(b"toolong"))),
        RefusalCode::TooLarge
    );
    let big = BlobRef {
        hash: [0; 32],
        len: 5,
    };
    assert_eq!(code(d.load_blob(3, big)), RefusalCode::TooLarge);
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
    q.after = Some(Position {
        partition: 1,
        lsn: Lsn(4),
    });
    assert_eq!(code(d.submit(q.clone())), RefusalCode::BadMessage);
    q.key = Bytes::from_static(b"bob");
    d.submit(q).unwrap();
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

    let subscribed = Outbound {
        request: 10,
        reply: Reply::Subscribed {
            position: Position {
                partition: 0,
                lsn: Lsn(1),
            },
        },
    };
    assert!(g.outgoing(&mut c, &subscribed));
    assert!(g.outgoing(&mut c, &push(10, 2)));
    let lagged = Outbound {
        request: 10,
        reply: Reply::Lagged {
            topic: Bytes::from_static(b"k"),
            position: Position {
                partition: 0,
                lsn: Lsn(3),
            },
        },
    };
    assert!(g.outgoing(&mut c, &lagged));
    assert_eq!(c.subscriptions(), 0);
    // Nothing for it is passed on after that.
    assert!(!g.outgoing(&mut c, &push(10, 4)));
    assert!(!g.outgoing(&mut c, &lagged));
    assert_eq!(g.stats().dropped, 2);
    // The id can be used again.
    g.conn(&mut c).submit(Message::subscribe(10, "k")).unwrap();
}

#[test]
fn an_unsubscribe_must_name_a_subscription_the_connection_holds() {
    let checks = Checks::new().with(Slot::Authorize, Box::new(Closed));
    let mut g = gateway(checks, Limits::default());
    let mut c = ConnState::new(ConnInfo::memory(1));
    // The check refuses everything, so the subscription is put in place by
    // hand, as if it had been allowed.
    assert_eq!(
        code(g.conn(&mut c).submit(Message::subscribe(1, "k"))),
        RefusalCode::Forbidden
    );
    let mut g = gateway(Checks::new(), Limits::default());
    g.conn(&mut c).submit(Message::subscribe(1, "k")).unwrap();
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
    assert!(g.outgoing(&mut c, &push(1, 5)));
    assert!(g.outgoing(
        &mut c,
        &Outbound {
            request: 1,
            reply: Reply::Unsubscribed
        }
    ));
    assert_eq!(c.subscriptions(), 0);
    assert_eq!(
        c.in_flight(),
        0,
        "the subscribe was answered once, by the unsubscribe"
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
        code(g.conn(&mut c).store_blob(6, Bytes::new())),
        RefusalCode::Overloaded
    );
    // An unsubscribe is answered under a request that is already counted, so
    // a full connection can still end a subscription.
    g.conn(&mut c).submit(Message::unsubscribe(1, "a")).unwrap();
    // An answer makes room.
    assert!(g.outgoing(&mut c, &answer(4)));
    g.conn(&mut c)
        .submit(Message::query(5, "n", "k", ""))
        .unwrap();
    // Pushes are not answers.
    assert!(g.outgoing(&mut c, &push(2, 1)));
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
            reply: Reply::Refused(stop.clone())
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
    d.store_blob(1, Bytes::from_static(b"abc")).unwrap();
    let blob = BlobRef {
        hash: [1; 32],
        len: 3,
    };
    d.load_blob(2, blob).unwrap();
    assert_eq!(d.wall(), Timestamp(5));
    assert_eq!(g.backend().stored, vec![(8, 1, 3)]);
    assert_eq!(g.backend().loaded, vec![(8, 2, blob)]);
    assert_eq!(c.in_flight(), 2);
}
