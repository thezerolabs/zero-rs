//! What a client that keeps its session can rely on: a publish refused for
//! now is sent again and taken once, pushes go out at the QoS granted, and a
//! subscription resumes with nothing missed, after the last record whose
//! pushes the client acknowledged, however often its connection is cut.

mod support;

use support::{
    Harness, LASTING, PASSING, Rng, SECOND, Tail, accepted, connect, publish, publish_parts,
    publish1, refusal, refused, suback, subscribe, subscribed, text, unsubscribe,
};
use zero_rs_mqtt::codec::{Connack, Connect, Packet, Publish, ReturnCode};
use zero_rs_mqtt::{CONNECT_NAME, MqttConfig, SessionLimits, Sessions};
use zr_core::{Lsn, Nanos, Position, RefusalCode};
use zr_gateway::carrier::Judged;
use zr_gateway::{Budget, Carrier, Charge, Connection, Kind, Message, Reply, StreamId};

/// A position in the log of partition 3.
fn at(lsn: u64) -> Position {
    Position {
        partition: 3,
        lsn: Lsn(lsn),
    }
}

/// A CONNECT that asks for the session of `id` to be kept.
fn keeping(id: &str) -> Connect {
    Connect {
        clean_session: false,
        client_id: text(id),
        ..connect()
    }
}

/// A CONNECT that asks for a clean session for `id`.
fn clean(id: &str) -> Connect {
    Connect {
        client_id: text(id),
        ..connect()
    }
}

/// `connect`, sent with `password` and a user name, which MQTT 3.1.1 asks
/// of a CONNECT with a password.
fn with_password(connect: Connect, password: &str) -> Connect {
    Connect {
        username: Some(text("device-7")),
        password: Some(text(password)),
        ..connect
    }
}

/// The CONNACK that turns a client away with `code`.
fn turned_away(code: ReturnCode) -> Packet {
    Packet::Connack(Connack {
        session_present: false,
        code,
    })
}

/// The CONNACK that accepts a connection, saying whether a session was
/// present.
fn connack(session_present: bool) -> Packet {
    Packet::Connack(Connack {
        session_present,
        code: ReturnCode::Accepted,
    })
}

/// A client that connects to the server whose MQTT settings are `config`,
/// on a connection of its own. Returns the connection and the one packet it
/// was answered with.
fn join(config: &MqttConfig, connect: Connect) -> (Harness, Packet) {
    let mut h = Harness::new(config.clone());
    h.send(&Packet::Connect(connect));
    let mut packets = h.packets();
    assert_eq!(packets.len(), 1, "{packets:?}");
    (h, packets.remove(0))
}

/// As [`join`], on a connection whose clock reads `now`, of a server whose
/// memory budget is `budget`.
fn join_at(
    config: &MqttConfig,
    connect: Connect,
    now: Nanos,
    budget: &Budget,
) -> (Harness, Packet) {
    let mut h = Harness::new(config.clone());
    h.now = now;
    h.gateway.budget = budget.clone();
    h.send(&Packet::Connect(connect));
    let mut packets = h.packets();
    assert_eq!(packets.len(), 1, "{packets:?}");
    (h, packets.remove(0))
}

/// One item pushed for a subscription to `key`, from the record at `lsn`.
fn pushed(key: &str, lsn: u64, body: &str) -> Reply {
    Reply::Push {
        topic: text(key),
        place: zr_core::Place::whole(at(lsn)),
        body: text(body),
    }
}

/// The client goes away without a word.
fn cut_off(h: &mut Harness) {
    h.client.close(0, b"gone");
    h.drive();
    assert!(h.carrier.is_done());
}

/// A subscription to `t/<key>` at QoS 1 on a new connection that keeps the
/// session of `id`, in place from `lsn` on. Returns the request of the
/// subscription.
fn subscribed_at(config: &MqttConfig, id: &str, key: &str, lsn: u64) -> (Harness, u64) {
    let (mut h, _) = join(config, keeping(id));
    let filter = format!("t/{key}");
    h.send(&subscribe(1, &[(filter.as_str(), 1)]));
    let messages = h.gateway.take();
    assert_eq!(
        messages,
        [Message::subscribe(messages[0].request, text(key))]
    );
    let request = messages[0].request;
    h.deliver(
        request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(lsn)),
        },
    );
    assert_eq!(h.packets(), [suback(1, &[1])]);
    (h, request)
}

// A publish refused for now.

#[test]
fn a_publish_refused_for_now_ends_the_connection_once_those_before_it_are_answered() {
    for code in PASSING {
        // Refused as it is handed over.
        let (mut h, _) = join(&MqttConfig::default(), keeping("client-1"));
        h.send(&publish1("c/pay/acct", 1, "a"));
        h.gateway.refuse.push_back(refusal(code));
        h.send(&publish1("c/pay/acct", 2, "b"));
        // Nothing more is read from the client.
        h.send(&publish1("c/pay/acct", 3, "c"));
        h.send(&Packet::Pingreq);
        let messages = h.gateway.take();
        assert_eq!(messages.len(), 1, "{code:?}");
        assert_eq!(h.read(), [], "{code:?}");
        assert!(!h.carrier.is_done(), "{code:?}");
        // The publish in flight is answered, and then the connection ends
        // cleanly, with the refused one unacknowledged.
        h.deliver(messages[0].request, accepted());
        assert_eq!(h.packets(), [Packet::Puback { packet_id: 1 }], "{code:?}");
        assert_eq!(h.tail(), Tail::Ended, "{code:?}");
        assert!(h.carrier.is_done(), "{code:?}");
        assert_eq!(h.closed(), None, "{code:?}");

        // Refused as the reply, with others in flight before and after it.
        let (mut h, _) = join(&MqttConfig::default(), keeping("client-1"));
        h.send(&publish1("c/pay/acct", 1, "a"));
        h.send(&publish1("c/pay/acct", 2, "b"));
        h.send(&publish1("s/typing/room", 3, "c"));
        let messages = h.gateway.take();
        assert_eq!(messages.len(), 3);
        h.deliver(messages[1].request, refused(code));
        assert_eq!(h.read(), [], "{code:?}");
        assert!(!h.carrier.is_done(), "{code:?}");
        h.send(&publish1("c/pay/acct", 4, "d"));
        assert!(h.gateway.messages.is_empty(), "{code:?}");
        h.deliver(messages[2].request, Reply::Signalled);
        assert_eq!(h.packets(), [Packet::Puback { packet_id: 3 }], "{code:?}");
        assert!(!h.carrier.is_done(), "{code:?}");
        h.deliver(messages[0].request, accepted());
        assert_eq!(h.packets(), [Packet::Puback { packet_id: 1 }], "{code:?}");
        assert_eq!(h.tail(), Tail::Ended, "{code:?}");
        assert_eq!(h.closed(), None, "{code:?}");

        // With nothing else in flight it ends at once, whatever the session.
        let (mut h, _) = join(&MqttConfig::default(), clean("client-1"));
        h.gateway.refuse.push_back(refusal(code));
        h.send(&publish1("c/pay/acct", 9, "x"));
        assert_eq!(h.tail(), Tail::Ended, "{code:?}");
        assert!(h.carrier.is_done(), "{code:?}");

        // At QoS 0 the message is lost, as QoS 0 allows, and the connection
        // goes on.
        let (mut h, _) = join(&MqttConfig::default(), keeping("client-1"));
        h.gateway.refuse.push_back(refusal(code));
        h.send(&publish("c/pay/acct", "x"));
        h.send(&Packet::Pingreq);
        assert_eq!(h.packets(), [Packet::Pingresp], "{code:?}");
        assert!(!h.carrier.is_done(), "{code:?}");
    }
}

#[test]
fn the_publishes_in_flight_are_waited_for_only_so_long() {
    let config = MqttConfig::default();
    let (mut h, _) = join(&config, keeping("client-1"));
    h.send(&publish1("c/pay/acct", 1, "a"));
    h.gateway.refuse.push_back(refusal(RefusalCode::Overloaded));
    h.send(&publish1("c/pay/acct", 2, "b"));
    assert!(!h.carrier.is_done());
    let deadline = h.carrier.next_timeout().expect("a deadline");
    assert!(deadline <= h.now + config.write_timeout);
    h.now = deadline;
    h.drive();
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
}

#[test]
fn a_client_that_keeps_its_session_sends_a_refused_publish_again_and_it_is_taken_once() {
    let config = MqttConfig::default();
    let (mut first, answer) = join(&config, keeping("meter-7"));
    assert_eq!(answer, connack(false));
    first.send(&publish1("c/read/meter-7", 7, "42"));
    let offered = first.gateway.take();
    assert_eq!(offered.len(), 1);
    first.deliver(offered[0].request, refused(RefusalCode::Overloaded));
    // The connection ends, and the publish was not acknowledged.
    assert_eq!(first.read(), []);
    assert_eq!(first.tail(), Tail::Ended);

    // The client connects again keeping its session and, as MQTT 3.1.1
    // section 4.4 has it do, sends the publish again with its identifier.
    let (mut second, answer) = join(&config, keeping("meter-7"));
    assert_eq!(answer, connack(true));
    second.send(&Packet::Publish(Publish {
        packet_id: Some(7),
        dup: true,
        ..publish_parts("c/read/meter-7", "42")
    }));
    let again = second.gateway.take();
    assert_eq!(
        again,
        [Message::command(again[0].request, "read", "meter-7", "42")]
    );
    second.deliver(again[0].request, accepted());
    assert_eq!(second.packets(), [Packet::Puback { packet_id: 7 }]);
    assert!(!second.carrier.is_done());
}

// Session present.

#[test]
fn session_present_says_whether_a_session_was_kept() {
    let config = MqttConfig::default();
    let (mut h, answer) = join(&config, keeping("a"));
    assert_eq!(answer, connack(false));
    h.send(&Packet::Disconnect);
    assert!(h.carrier.is_done());

    let (mut h, answer) = join(&config, keeping("a"));
    assert_eq!(answer, connack(true));
    cut_off(&mut h);
    let (mut h, answer) = join(&config, keeping("a"));
    assert_eq!(answer, connack(true));
    h.send(&Packet::Disconnect);

    // Another client has a session of its own.
    let (mut other, answer) = join(&config, keeping("b"));
    assert_eq!(answer, connack(false));
    other.send(&Packet::Disconnect);

    // A clean session is told there is none, and ends the one kept.
    let (mut h, answer) = join(&config, clean("a"));
    assert_eq!(answer, connack(false));
    h.send(&Packet::Disconnect);
    let (mut h, answer) = join(&config, keeping("a"));
    assert_eq!(answer, connack(false));
    h.send(&Packet::Disconnect);

    // A clean session is not kept when it ends.
    let (mut h, answer) = join(&config, clean("c"));
    assert_eq!(answer, connack(false));
    h.send(&Packet::Disconnect);
    let (_h, answer) = join(&config, keeping("c"));
    assert_eq!(answer, connack(false));

    // Settings made apart from these keep sessions apart too.
    let (_h, answer) = join(&MqttConfig::default(), keeping("b"));
    assert_eq!(answer, connack(false));
}

// Pushes at the QoS granted.

#[test]
fn pushes_go_out_at_the_qos_granted() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&subscribe(
        1,
        &[("t/room", 1), ("t/hall", 0), ("t/yard", 2)],
    ));
    let subs = h.gateway.take();
    assert_eq!(subs.len(), 3);
    for sub in &subs {
        h.deliver(sub.request, subscribed());
    }
    assert_eq!(h.packets(), [suback(1, &[1, 0, 1])]);
    h.deliver(subs[0].request, pushed("room", 50, "one"));
    h.deliver(subs[1].request, pushed("hall", 51, "two"));
    h.deliver(subs[2].request, pushed("yard", 52, "three"));
    h.deliver(subs[0].request, pushed("room", 53, "four"));
    assert_eq!(
        h.packets(),
        [
            publish1("t/room", 1, "one"),
            publish("t/hall", "two"),
            publish1("t/yard", 2, "three"),
            publish1("t/room", 3, "four"),
        ]
    );
    for packet_id in [2, 1, 3] {
        h.send(&Packet::Puback { packet_id });
    }
    // A PUBACK for nothing that waits is let pass.
    h.send(&Packet::Puback { packet_id: 77 });
    h.send(&Packet::Pingreq);
    assert_eq!(h.packets(), [Packet::Pingresp]);

    // Subscribing again to a filter replaces its QoS, as MQTT 3.1.1 section
    // 3.8.4 has it.
    h.send(&subscribe(2, &[("t/room", 0), ("t/hall", 1)]));
    assert_eq!(h.packets(), [suback(2, &[0, 1])]);
    assert!(h.gateway.messages.is_empty());
    h.deliver(subs[0].request, pushed("room", 54, "five"));
    h.deliver(subs[1].request, pushed("hall", 55, "six"));
    assert_eq!(
        h.packets(),
        [publish("t/room", "five"), publish1("t/hall", 4, "six")]
    );
    assert!(!h.carrier.is_done());
}

// Resuming a session.

#[test]
fn a_session_resumes_after_the_last_push_acknowledged() {
    let config = MqttConfig::default();
    let (mut h, request) = subscribed_at(&config, "c", "room", 10);
    for (lsn, body) in [(11, "a"), (12, "b"), (13, "c")] {
        h.deliver(request, pushed("room", lsn, body));
    }
    assert_eq!(
        h.packets(),
        [
            publish1("t/room", 1, "a"),
            publish1("t/room", 2, "b"),
            publish1("t/room", 3, "c"),
        ]
    );
    // The client acknowledges the second before the first, and never the
    // third.
    h.send(&Packet::Puback { packet_id: 2 });
    h.send(&Packet::Puback { packet_id: 1 });
    cut_off(&mut h);

    let (mut h, answer) = join(&config, keeping("c"));
    assert_eq!(answer, connack(true));
    // The subscription is made again by itself, after the last push
    // acknowledged, with no SUBACK: the client asked for nothing.
    let resumed = h.gateway.take();
    assert_eq!(
        resumed,
        [Message::subscribe(resumed[0].request, "room").with_after(at(12))]
    );
    h.deliver(
        resumed[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(20)),
        },
    );
    assert_eq!(h.read(), []);
    h.deliver(resumed[0].request, pushed("room", 13, "c"));
    h.deliver(resumed[0].request, pushed("room", 21, "d"));
    assert_eq!(
        h.packets(),
        [publish1("t/room", 1, "c"), publish1("t/room", 2, "d")]
    );
    // Only an unbroken run of PUBACKs from the oldest moves the session on.
    h.send(&Packet::Puback { packet_id: 2 });
    cut_off(&mut h);
    let (mut h, _) = join(&config, keeping("c"));
    let resumed = h.gateway.take();
    assert_eq!(
        resumed,
        [Message::subscribe(resumed[0].request, "room").with_after(at(12))]
    );

    // A client that subscribes again, as some do, waits for the
    // subscription the session makes.
    h.send(&subscribe(4, &[("t/room", 1)]));
    assert!(h.gateway.messages.is_empty());
    assert_eq!(h.read(), []);
    h.deliver(
        resumed[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(21)),
        },
    );
    assert_eq!(h.packets(), [suback(4, &[1])]);
}

#[test]
fn a_session_keeps_its_subscriptions_at_qos0_without_catching_up() {
    let config = MqttConfig::default();
    let (mut h, _) = join(&config, keeping("e"));
    h.send(&subscribe(1, &[("t/room", 0)]));
    let sub = h.gateway.take();
    h.deliver(
        sub[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    h.deliver(sub[0].request, pushed("room", 11, "a"));
    assert_eq!(h.packets(), [suback(1, &[0]), publish("t/room", "a")]);
    cut_off(&mut h);
    let (mut h, answer) = join(&config, keeping("e"));
    assert_eq!(answer, connack(true));
    let resumed = h.gateway.take();
    assert_eq!(resumed, [Message::subscribe(resumed[0].request, "room")]);
    h.deliver(
        resumed[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(30)),
        },
    );
    h.deliver(resumed[0].request, pushed("room", 31, "b"));
    assert_eq!(h.packets(), [publish("t/room", "b")]);
}

#[test]
fn unsubscribing_takes_the_filter_out_of_the_session() {
    let config = MqttConfig::default();
    let (mut h, _) = join(&config, keeping("f"));
    h.send(&subscribe(1, &[("t/room", 1), ("t/hall", 1)]));
    let subs = h.gateway.take();
    for sub in &subs {
        h.deliver(
            sub.request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(10)),
            },
        );
    }
    assert_eq!(h.packets(), [suback(1, &[1, 1])]);
    h.send(&unsubscribe(2, &["t/room"]));
    assert_eq!(h.packets(), [Packet::Unsuback { packet_id: 2 }]);
    h.send(&Packet::Disconnect);
    let (mut h, answer) = join(&config, keeping("f"));
    assert_eq!(answer, connack(true));
    let resumed = h.gateway.take();
    assert_eq!(
        resumed,
        [Message::subscribe(resumed[0].request, "hall").with_after(at(10))]
    );
}

#[test]
fn a_filter_the_gateway_refuses_is_not_kept() {
    let config = MqttConfig::default();
    let (mut h, _) = join(&config, keeping("g"));
    h.send(&subscribe(1, &[("t/room", 1), ("t/hall", 1)]));
    let subs = h.gateway.take();
    h.deliver(subs[0].request, refused(RefusalCode::Forbidden));
    h.deliver(
        subs[1].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    assert_eq!(h.packets(), [suback(1, &[0x80, 1])]);
    // One the connection ends before it is in place is not kept either.
    h.send(&subscribe(2, &[("t/yard", 1)]));
    assert_eq!(h.gateway.take().len(), 1);
    cut_off(&mut h);
    let (mut h, _) = join(&config, keeping("g"));
    let resumed = h.gateway.take();
    assert_eq!(
        resumed,
        [Message::subscribe(resumed[0].request, "hall").with_after(at(10))]
    );
}

#[test]
fn a_session_that_cannot_catch_up_is_ended() {
    let config = MqttConfig::default();
    let (mut h, request) = subscribed_at(&config, "h", "room", 10);
    h.deliver(request, pushed("room", 11, "a"));
    h.deliver(request, pushed("room", 12, "b"));
    h.packets();
    h.send(&Packet::Puback { packet_id: 1 });
    cut_off(&mut h);

    // The log no longer holds what came after the last push acknowledged.
    let (mut h, answer) = join(&config, keeping("h"));
    assert_eq!(answer, connack(true));
    let resumed = h.gateway.take();
    assert_eq!(resumed[0].after_position(), Some(at(11)));
    h.deliver(
        resumed[0].request,
        Reply::Lagged {
            topic: text("room"),
            position: at(500),
        },
    );
    h.assert_closed("session cannot catch up");
    // So the client is told there is no session, and subscribes afresh.
    let (h, answer) = join(&config, keeping("h"));
    assert_eq!(answer, connack(false));
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn a_session_that_cannot_catch_up_is_ended_though_its_subscription_was_made() {
    let config = MqttConfig::default();
    let (mut h, request) = subscribed_at(&config, "n", "room", 10);
    h.deliver(request, pushed("room", 11, "a"));
    h.deliver(request, pushed("room", 12, "b"));
    h.packets();
    h.send(&Packet::Puback { packet_id: 1 });
    cut_off(&mut h);

    // As the engine answers when the log no longer holds what came after
    // the position: the subscription is made, and at once lags at the first
    // position the log holds.
    let (mut h, answer) = join(&config, keeping("n"));
    assert_eq!(answer, connack(true));
    let resumed = h.gateway.take();
    assert_eq!(resumed[0].after_position(), Some(at(11)));
    h.deliver(
        resumed[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(11)),
        },
    );
    h.deliver(
        resumed[0].request,
        Reply::Lagged {
            topic: text("room"),
            position: at(500),
        },
    );
    h.assert_closed("session cannot catch up");
    let (h, answer) = join(&config, keeping("n"));
    assert_eq!(answer, connack(false));
    assert!(h.gateway.messages.is_empty());

    // One that lags once it has caught up on something keeps its session.
    let (mut h, request) = subscribed_at(&config, "p", "room", 10);
    h.deliver(request, pushed("room", 11, "a"));
    h.deliver(request, pushed("room", 12, "b"));
    h.packets();
    h.send(&Packet::Puback { packet_id: 1 });
    cut_off(&mut h);
    let (mut h, _) = join(&config, keeping("p"));
    let resumed = h.gateway.take();
    h.deliver(
        resumed[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(12)),
        },
    );
    h.deliver(resumed[0].request, pushed("room", 12, "b"));
    assert_eq!(h.packets(), [publish1("t/room", 1, "b")]);
    h.deliver(
        resumed[0].request,
        Reply::Lagged {
            topic: text("room"),
            position: at(40),
        },
    );
    h.assert_closed("subscription lagged");
    let (mut h, answer) = join(&config, keeping("p"));
    assert_eq!(answer, connack(true));
    assert_eq!(h.gateway.take()[0].after_position(), Some(at(11)));
}

#[test]
fn a_session_whose_subscription_is_refused_for_good_is_ended() {
    let config = MqttConfig::default();
    for (n, code) in LASTING.into_iter().enumerate() {
        // Refused as it is handed over: the client is told to come back.
        let id = format!("u{n}");
        let (mut h, _) = subscribed_at(&config, &id, "room", 10);
        cut_off(&mut h);
        let mut h = Harness::new(config.clone());
        h.gateway.refuse.push_back(refusal(code));
        h.send(&Packet::Connect(keeping(&id)));
        assert_eq!(
            h.packets(),
            [Packet::Connack(Connack {
                session_present: false,
                code: ReturnCode::ServerUnavailable,
            })],
            "{code:?}"
        );
        assert_eq!(h.tail(), Tail::Ended, "{code:?}");
        // When it does, it is told no session is present, and subscribes
        // afresh: making the session again would be refused again.
        let (h, answer) = join(&config, keeping(&id));
        assert_eq!(answer, connack(false), "{code:?}");
        assert!(h.gateway.messages.is_empty(), "{code:?}");

        // Refused as the reply.
        let id = format!("v{n}");
        let (mut h, _) = subscribed_at(&config, &id, "room", 10);
        cut_off(&mut h);
        let (mut h, answer) = join(&config, keeping(&id));
        assert_eq!(answer, connack(true), "{code:?}");
        let resumed = h.gateway.take();
        h.deliver(resumed[0].request, refused(code));
        h.assert_closed("session cannot be made again");
        let (h, answer) = join(&config, keeping(&id));
        assert_eq!(answer, connack(false), "{code:?}");
        assert!(h.gateway.messages.is_empty(), "{code:?}");
    }
}

#[test]
fn a_session_subscription_at_qos0_that_lags_keeps_the_session() {
    // Made again from now, not from a position, so a lag says nothing of
    // what the log holds.
    let config = MqttConfig::default();
    let (mut h, _) = join(&config, keeping("t"));
    h.send(&subscribe(1, &[("t/room", 0)]));
    let sub = h.gateway.take();
    h.deliver(
        sub[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    assert_eq!(h.packets(), [suback(1, &[0])]);
    cut_off(&mut h);
    let (mut h, answer) = join(&config, keeping("t"));
    assert_eq!(answer, connack(true));
    let resumed = h.gateway.take();
    assert_eq!(resumed[0].after_position(), None);
    h.deliver(
        resumed[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(30)),
        },
    );
    h.deliver(
        resumed[0].request,
        Reply::Lagged {
            topic: text("room"),
            position: at(31),
        },
    );
    h.assert_closed("subscription lagged");
    let (mut h, answer) = join(&config, keeping("t"));
    assert_eq!(answer, connack(true));
    assert_eq!(h.gateway.take().len(), 1);
}

#[test]
fn a_subscription_of_a_session_unsubscribed_before_it_is_made_again_ends_quietly() {
    let config = MqttConfig::default();
    let lagged = Reply::Lagged {
        topic: text("room"),
        position: at(500),
    };
    let replies = [
        lagged,
        refused(RefusalCode::Overloaded),
        refused(RefusalCode::NotLeader),
    ];
    for (n, reply) in replies.into_iter().enumerate() {
        let id = format!("q{n}");
        let (mut h, _) = subscribed_at(&config, &id, "room", 10);
        cut_off(&mut h);
        let (mut h, answer) = join(&config, keeping(&id));
        assert_eq!(answer, connack(true));
        let resumed = h.gateway.take();
        assert_eq!(resumed.len(), 1);
        h.send(&unsubscribe(2, &["t/room"]));
        assert_eq!(h.packets(), [Packet::Unsuback { packet_id: 2 }]);
        // The client no longer has the subscription, so how it ends is
        // nothing to it.
        h.deliver(resumed[0].request, reply.clone());
        h.send(&Packet::Pingreq);
        assert_eq!(h.packets(), [Packet::Pingresp], "{reply:?}");
        assert!(!h.carrier.is_done(), "{reply:?}");
        h.send(&Packet::Disconnect);
        // The session is kept, without the subscription.
        let (h, answer) = join(&config, keeping(&id));
        assert_eq!(answer, connack(true), "{reply:?}");
        assert!(h.gateway.messages.is_empty(), "{reply:?}");
    }
}

#[test]
fn a_session_resumes_before_a_record_whose_items_it_may_not_all_have() {
    let config = MqttConfig::default();
    // A record that publishes two items gives both its position. Resuming
    // after that position would skip the second.
    let (mut h, request) = subscribed_at(&config, "r", "room", 10);
    h.deliver(request, pushed("room", 11, "a1"));
    h.deliver(request, pushed("room", 11, "a2"));
    assert_eq!(
        h.packets(),
        [publish1("t/room", 1, "a1"), publish1("t/room", 2, "a2")]
    );
    h.send(&Packet::Puback { packet_id: 1 });
    cut_off(&mut h);
    let (mut h, _) = join(&config, keeping("r"));
    assert_eq!(h.gateway.take()[0].after_position(), Some(at(10)));
    cut_off(&mut h);

    // Every item sent has its PUBACK, but more of the record may not have
    // been sent: only a push from a later record shows that it was whole.
    let (mut h, request) = subscribed_at(&config, "s", "room", 10);
    h.deliver(request, pushed("room", 11, "a1"));
    h.deliver(request, pushed("room", 11, "a2"));
    h.packets();
    h.send(&Packet::Puback { packet_id: 1 });
    h.send(&Packet::Puback { packet_id: 2 });
    cut_off(&mut h);
    let (mut h, _) = join(&config, keeping("s"));
    let resumed = h.gateway.take();
    assert_eq!(resumed[0].after_position(), Some(at(10)));
    h.deliver(
        resumed[0].request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(20)),
        },
    );
    for (lsn, body) in [(11, "a1"), (11, "a2"), (12, "b")] {
        h.deliver(resumed[0].request, pushed("room", lsn, body));
    }
    assert_eq!(h.packets().len(), 3);
    h.send(&Packet::Puback { packet_id: 1 });
    h.send(&Packet::Puback { packet_id: 2 });
    cut_off(&mut h);
    let (mut h, _) = join(&config, keeping("s"));
    assert_eq!(h.gateway.take()[0].after_position(), Some(at(11)));
}

#[test]
fn a_session_whose_subscription_could_not_be_made_again_for_now_is_kept() {
    let config = MqttConfig::default();
    let (mut h, _) = subscribed_at(&config, "i", "room", 10);
    cut_off(&mut h);

    // Refused as it is handed over: the server is unavailable for now.
    let mut h = Harness::new(config.clone());
    h.gateway.refuse.push_back(refusal(RefusalCode::Overloaded));
    h.send(&Packet::Connect(keeping("i")));
    assert_eq!(
        h.packets(),
        [Packet::Connack(Connack {
            session_present: false,
            code: ReturnCode::ServerUnavailable,
        })]
    );
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());

    // Refused as the reply.
    let (mut h, answer) = join(&config, keeping("i"));
    assert_eq!(answer, connack(true));
    let resumed = h.gateway.take();
    h.deliver(resumed[0].request, refused(RefusalCode::Overloaded));
    h.assert_closed("subscription ended");

    let (mut h, answer) = join(&config, keeping("i"));
    assert_eq!(answer, connack(true));
    let resumed = h.gateway.take();
    assert_eq!(resumed[0].after_position(), Some(at(10)));
}

#[test]
fn a_subscription_that_lags_ends_the_connection_and_the_session_resumes() {
    let config = MqttConfig::default();
    let (mut h, request) = subscribed_at(&config, "j", "room", 10);
    h.deliver(request, pushed("room", 11, "a"));
    h.deliver(request, pushed("room", 12, "b"));
    h.packets();
    h.send(&Packet::Puback { packet_id: 1 });
    h.deliver(
        request,
        Reply::Lagged {
            topic: text("room"),
            position: at(40),
        },
    );
    h.assert_closed("subscription lagged");
    let (mut h, answer) = join(&config, keeping("j"));
    assert_eq!(answer, connack(true));
    let resumed = h.gateway.take();
    assert_eq!(resumed[0].after_position(), Some(at(11)));
}

// Taking over.

#[test]
fn a_newer_connection_with_the_same_client_identifier_takes_over() {
    let config = MqttConfig::default();
    let (mut old, request) = subscribed_at(&config, "k", "room", 10);
    old.deliver(request, pushed("room", 11, "a"));
    assert_eq!(old.packets(), [publish1("t/room", 1, "a")]);

    let (mut new, answer) = join(&config, keeping("k"));
    assert_eq!(answer, connack(true));
    let resumed = new.gateway.take();
    assert_eq!(resumed[0].after_position(), Some(at(10)));

    // The old connection is closed as soon as anything happens on it, and
    // what it was sent then changes nothing.
    old.send(&Packet::Puback { packet_id: 1 });
    old.assert_closed("taken over by a newer connection");
    assert!(old.gateway.messages.is_empty());
    cut_off(&mut new);
    let (mut third, answer) = join(&config, keeping("k"));
    assert_eq!(answer, connack(true));
    assert_eq!(third.gateway.take()[0].after_position(), Some(at(10)));

    // A reply that reaches a connection taken over closes it too.
    let (mut fourth, _) = join(&config, keeping("k"));
    third.deliver(request, pushed("room", 12, "b"));
    third.assert_closed("taken over by a newer connection");
    assert_eq!(third.read(), []);
    fourth.send(&Packet::Disconnect);

    // Clean sessions are taken over the same way.
    let (mut old, _) = join(&config, clean("m"));
    let (mut new, answer) = join(&config, clean("m"));
    assert_eq!(answer, connack(false));
    old.send(&Packet::Pingreq);
    old.assert_closed("taken over by a newer connection");
    // And the one taken over does not end the newer one's when it goes.
    new.send(&Packet::Pingreq);
    assert_eq!(new.packets(), [Packet::Pingresp]);
    assert!(!new.carrier.is_done());
}

// Limits.

#[test]
fn a_client_that_leaves_too_many_pushes_unacknowledged_is_disconnected() {
    let config = MqttConfig {
        max_unacknowledged: 3,
        ..MqttConfig::default()
    };
    let (mut h, request) = subscribed_at(&config, "k", "room", 10);
    for lsn in 11..=13 {
        h.deliver(request, pushed("room", lsn, "x"));
    }
    assert_eq!(h.packets().len(), 3);
    // A push counts until every push before it has its PUBACK as well: the
    // second acknowledged frees nothing, the first frees both.
    h.send(&Packet::Puback { packet_id: 2 });
    h.deliver(request, pushed("room", 14, "y"));
    h.assert_closed("too many pushes unacknowledged");
    assert_eq!(h.packets(), []);
    let (mut h, answer) = join(&config, keeping("k"));
    assert_eq!(answer, connack(true));
    assert_eq!(h.gateway.take()[0].after_position(), Some(at(10)));

    let (mut h, request) = subscribed_at(&config, "j", "room", 10);
    for lsn in 11..=13 {
        h.deliver(request, pushed("room", lsn, "x"));
    }
    h.packets();
    h.send(&Packet::Puback { packet_id: 2 });
    h.send(&Packet::Puback { packet_id: 1 });
    h.deliver(request, pushed("room", 14, "y"));
    h.deliver(request, pushed("room", 15, "z"));
    assert_eq!(
        h.packets(),
        [publish1("t/room", 4, "y"), publish1("t/room", 5, "z")]
    );
    h.deliver(request, pushed("room", 16, "w"));
    h.assert_closed("too many pushes unacknowledged");

    // Pushes at QoS 0 wait for nothing, and zero is taken as one.
    let config = MqttConfig {
        max_unacknowledged: 0,
        ..MqttConfig::default()
    };
    let (mut h, _) = join(&config, keeping("k"));
    h.send(&subscribe(1, &[("t/room", 0), ("t/hall", 1)]));
    let messages = h.gateway.take();
    for message in &messages {
        h.deliver(
            message.request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(10)),
            },
        );
    }
    assert_eq!(h.packets(), [suback(1, &[0, 1])]);
    for lsn in 11..=20 {
        h.deliver(messages[0].request, pushed("room", lsn, "x"));
    }
    assert_eq!(h.packets().len(), 10);
    h.deliver(messages[1].request, pushed("hall", 21, "y"));
    assert_eq!(h.packets(), [publish1("t/hall", 1, "y")]);
    h.send(&Packet::Puback { packet_id: 1 });
    h.deliver(messages[1].request, pushed("hall", 22, "z"));
    assert_eq!(h.packets(), [publish1("t/hall", 2, "z")]);
    h.deliver(messages[1].request, pushed("hall", 23, "w"));
    h.assert_closed("too many pushes unacknowledged");
}

#[test]
fn packet_identifiers_of_pushes_pass_over_zero_and_those_in_use() {
    let config = MqttConfig::default();
    let (mut h, room) = subscribed_at(&config, "k", "room", 0);
    h.send(&subscribe(2, &[("t/hall", 1)]));
    let hall = h.gateway.take()[0].request;
    h.deliver(
        hall,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(0)),
        },
    );
    assert_eq!(h.packets(), [suback(2, &[1])]);
    // A push for one subscription that is never acknowledged.
    h.deliver(room, pushed("room", 1, "first"));
    assert_eq!(h.packets(), [publish1("t/room", 1, "first")]);
    // Every push for the other is acknowledged at once.
    for packet_id in 2..=u16::MAX {
        h.deliver(hall, pushed("hall", u64::from(packet_id), "x"));
        assert_eq!(h.packets(), [publish1("t/hall", packet_id, "x")]);
        h.send(&Packet::Puback { packet_id });
    }
    h.deliver(hall, pushed("hall", 70_000, "after"));
    assert_eq!(h.packets(), [publish1("t/hall", 2, "after")]);
    // The PUBACK of the first, so long after, still counts.
    h.send(&Packet::Puback { packet_id: 1 });
    h.deliver(room, pushed("room", 70_001, "second"));
    assert_eq!(h.packets(), [publish1("t/room", 3, "second")]);
    cut_off(&mut h);
    let (mut h, _) = join(&config, keeping("k"));
    let resumed = h.gateway.take();
    let after: Vec<_> = resumed
        .iter()
        .map(|message| (message.key.clone(), message.after_position()))
        .collect();
    assert_eq!(
        after,
        [
            (text("hall"), Some(at(65_535))),
            (text("room"), Some(at(1)))
        ]
    );
}

#[test]
fn a_full_table_ends_no_session_to_make_room() {
    let config = MqttConfig {
        sessions: Sessions::new(2),
        ..MqttConfig::default()
    };
    let unavailable = turned_away(ReturnCode::ServerUnavailable);
    let (mut a, _) = join(&config, keeping("a"));
    let (mut b, _) = join(&config, keeping("b"));
    assert_eq!(config.sessions.kept(), 2);
    // Both are held, so there is no room for a third.
    let (mut c, answer) = join(&config, keeping("c"));
    assert_eq!(answer, unavailable);
    assert_eq!(c.tail(), Tail::Ended);
    // A session that lasts as long as its connection needs no room.
    let (mut d, answer) = join(&config, clean("d"));
    assert_eq!(answer, connack(false));
    d.send(&Packet::Disconnect);
    // Nor is there once no connection holds them: neither is ended to make
    // room.
    cut_off(&mut a);
    cut_off(&mut b);
    let (_c, answer) = join(&config, keeping("c"));
    assert_eq!(answer, unavailable);
    assert_eq!(config.sessions.kept(), 2);
    let (_a, answer) = join(&config, keeping("a"));
    assert_eq!(answer, connack(true));
    let (_b, answer) = join(&config, keeping("b"));
    assert_eq!(answer, connack(true));
    // A client that ends its own session makes room.
    let (mut b, answer) = join(&config, clean("b"));
    assert_eq!(answer, connack(false));
    b.send(&Packet::Disconnect);
    assert_eq!(config.sessions.kept(), 1);
    let (_c, answer) = join(&config, keeping("c"));
    assert_eq!(answer, connack(false));
    assert_eq!(config.sessions.kept(), 2);

    // A table that keeps none tells every client that none is present.
    let config = MqttConfig {
        sessions: Sessions::new(0),
        ..MqttConfig::default()
    };
    let (mut h, request) = subscribed_at(&config, "k", "room", 10);
    h.deliver(request, pushed("room", 11, "x"));
    assert_eq!(h.packets(), [publish1("t/room", 1, "x")]);
    cut_off(&mut h);
    let (mut h, answer) = join(&config, keeping("k"));
    assert_eq!(answer, connack(false));
    assert!(h.gateway.take().is_empty());
    assert_eq!(config.sessions.kept(), 0);
}

#[test]
fn a_subscription_the_session_has_no_room_for_fails() {
    let config = MqttConfig::default();
    let budget = Budget::new(1 << 20);
    let (mut h, _) = join_at(&config, keeping("k"), 0, &budget);
    // All but a little of the budget is taken.
    let mut rest = Charge::new();
    assert!(rest.hold(&budget, budget.room() - 32));
    h.send(&subscribe(1, &[("t/room", 1)]));
    let request = h.gateway.take()[0].request;
    h.deliver(
        request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    assert_eq!(h.packets(), [suback(1, &[0x80])]);
    // The subscription made is ended, and nothing is pushed for it.
    assert_eq!(h.gateway.take(), [Message::unsubscribe(request, "room")]);
    h.deliver(request, pushed("room", 11, "x"));
    assert_eq!(h.read(), []);
    h.deliver(request, Reply::Unsubscribed);
    assert!(!h.carrier.is_done());
    // With room, it can be asked for again, and is kept.
    let before = budget.used() - rest.bytes();
    drop(rest);
    h.send(&subscribe(2, &[("t/room", 1)]));
    let again = h.gateway.take()[0].request;
    h.deliver(
        again,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(12)),
        },
    );
    assert_eq!(h.packets(), [suback(2, &[1])]);
    assert!(budget.used() > before);
    cut_off(&mut h);
    let (mut h, answer) = join(&config, keeping("k"));
    assert_eq!(answer, connack(true));
    assert_eq!(h.gateway.take()[0].after_position(), Some(at(12)));
}

// What a kept session holds, and whose it is.

#[test]
fn a_kept_session_is_counted_against_the_memory_budget_from_the_moment_it_is_kept() {
    let config = MqttConfig::default();
    let budget = Budget::new(1 << 20);
    let (mut h, answer) = join_at(&config, keeping("k"), 0, &budget);
    assert_eq!(answer, connack(false));
    cut_off(&mut h);
    drop(h);
    // Its connection is gone, and it has no subscription: what it holds is
    // counted all the same.
    assert!(budget.used() > 0);
    // A clean session for the same client ends it, and gives that back.
    let (mut h, answer) = join_at(&config, clean("k"), 0, &budget);
    assert_eq!(answer, connack(false));
    cut_off(&mut h);
    drop(h);
    assert_eq!(budget.used(), 0);

    // With no room for it, the client is told the server is unavailable,
    // and nothing is kept. A session that is not kept is charged its name
    // while its connection lives, so it finds no room either.
    let budget = Budget::new(100);
    let (h, answer) = join_at(&config, keeping("k"), 0, &budget);
    assert_eq!(answer, turned_away(ReturnCode::ServerUnavailable));
    assert!(h.carrier.is_done());
    assert_eq!(config.sessions.kept(), 0);
    let (h, answer) = join_at(&config, clean("k"), 0, &budget);
    assert_eq!(answer, turned_away(ReturnCode::ServerUnavailable));
    assert!(h.carrier.is_done());
    assert_eq!(budget.used(), 0);
}

#[test]
fn the_table_tells_what_its_kept_sessions_are_charged() {
    let config = MqttConfig::default();
    let budget = Budget::new(1 << 20);
    assert_eq!(config.sessions.kept_bytes(), 0);
    let (mut h, _) = join_at(&config, keeping("k"), 0, &budget);
    let kept = config.sessions.kept_bytes();
    assert!(kept > 0);
    h.send(&subscribe(1, &[("t/room", 1)]));
    let request = h.gateway.take()[0].request;
    h.deliver(
        request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    assert_eq!(h.packets(), [suback(1, &[1])]);
    cut_off(&mut h);
    drop(h);
    let held = config.sessions.kept_bytes();
    assert!(held > kept);
    assert_eq!(budget.used(), held);
    let (mut h, _) = join_at(&config, clean("k"), 0, &budget);
    cut_off(&mut h);
    drop(h);
    assert_eq!(config.sessions.kept_bytes(), 0);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_kept_session_has_a_client_identifier_of_at_most_128_bytes() {
    let config = MqttConfig::default();
    // MQTT 3.1.1 obliges a server to take 1 to 23 bytes.
    let (_h, answer) = join(&config, keeping(&"i".repeat(23)));
    assert_eq!(answer, connack(false));
    let (_h, answer) = join(&config, keeping(&"j".repeat(128)));
    assert_eq!(answer, connack(false));
    assert_eq!(config.sessions.kept(), 2);
    let (h, answer) = join(&config, keeping(&"k".repeat(129)));
    assert_eq!(answer, turned_away(ReturnCode::IdentifierRejected));
    assert!(h.carrier.is_done());
    assert_eq!(config.sessions.kept(), 2);
    // One that lasts as long as its connection is not kept, and may be
    // longer.
    let (_h, answer) = join(&config, clean(&"m".repeat(1_000)));
    assert_eq!(answer, connack(false));
}

#[test]
fn a_flood_of_kept_sessions_from_one_client_ends_no_session_of_another() {
    let config = MqttConfig {
        sessions: Sessions::new(4),
        ..MqttConfig::default()
    };
    // A subscriber keeps its session, and goes away with a push it has not
    // acknowledged.
    let victim = with_password(keeping("v"), "victim's");
    let (mut v, _) = join(&config, victim.clone());
    v.send(&subscribe(1, &[("t/room", 1)]));
    let request = v.gateway.take()[0].request;
    v.deliver(
        request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    assert_eq!(v.packets(), [suback(1, &[1])]);
    v.deliver(request, pushed("room", 11, "x"));
    assert_eq!(v.packets(), [publish1("t/room", 1, "x")]);
    cut_off(&mut v);
    // Another connects and goes, with a new identifier each time, more
    // often than the table has room for. Once it is full, it is told the
    // server is unavailable.
    for n in 0..12 {
        let flood = with_password(keeping(&format!("f{n}")), "flood's");
        let (_f, answer) = join(&config, flood);
        let expected = if n < 3 {
            connack(false)
        } else {
            turned_away(ReturnCode::ServerUnavailable)
        };
        assert_eq!(answer, expected, "{n}");
    }
    // The subscriber's session is still there, and the push it did not
    // acknowledge is pushed again.
    let (mut v, answer) = join(&config, victim);
    assert_eq!(answer, connack(true));
    assert_eq!(v.gateway.take()[0].after_position(), Some(at(10)));
}

#[test]
fn without_credentials_a_flood_of_kept_sessions_ends_no_session() {
    // With no password, every client is the same caller, whose share of
    // the table is 1,024 sessions.
    let config = MqttConfig::default();
    let (mut v, request) = subscribed_at(&config, "v", "room", 10);
    v.deliver(request, pushed("room", 11, "x"));
    assert_eq!(v.packets(), [publish1("t/room", 1, "x")]);
    cut_off(&mut v);
    for n in 1..1_024 {
        let (_f, answer) = join(&config, keeping(&format!("f{n}")));
        assert_eq!(answer, connack(false), "{n}");
    }
    for n in 1_024..1_040 {
        let (_f, answer) = join(&config, keeping(&format!("f{n}")));
        assert_eq!(answer, turned_away(ReturnCode::ServerUnavailable), "{n}");
    }
    assert_eq!(config.sessions.kept(), 1_024);
    let (mut v, answer) = join(&config, keeping("v"));
    assert_eq!(answer, connack(true));
    assert_eq!(v.gateway.take()[0].after_position(), Some(at(10)));
}

#[test]
fn a_client_the_gateway_refuses_keeps_no_session_and_ends_none() {
    let config = MqttConfig::default();
    let refused_connack = || turned_away(ReturnCode::BadUserNameOrPassword);
    let mut h = Harness::new(config.clone());
    h.gateway
        .judging
        .push_back(refusal(RefusalCode::Unauthorized));
    h.send(&Packet::Connect(keeping("k")));
    assert_eq!(h.packets(), [refused_connack()]);
    assert_eq!(config.sessions.kept(), 0);

    // One the gateway accepts was judged, with its password, before its
    // session was kept.
    let (mut held, request) = subscribed_at(&config, "k", "room", 10);
    assert_eq!(config.sessions.kept(), 1);
    // A refused client that names the session neither takes over the
    // connection that holds it nor ends it.
    for connect in [keeping("k"), clean("k")] {
        let mut h = Harness::new(config.clone());
        h.gateway
            .judging
            .push_back(refusal(RefusalCode::Unauthorized));
        h.send(&Packet::Connect(connect));
        assert_eq!(h.packets(), [refused_connack()]);
    }
    // The connection that holds it goes on: the client acknowledges the
    // push from one record, which a push from the next shows was whole.
    held.deliver(request, pushed("room", 11, "x"));
    held.deliver(request, pushed("room", 12, "y"));
    assert_eq!(
        held.packets(),
        [publish1("t/room", 1, "x"), publish1("t/room", 2, "y")]
    );
    held.send(&Packet::Puback { packet_id: 1 });
    cut_off(&mut held);
    // Nor ends it once no connection holds it.
    let mut h = Harness::new(config.clone());
    h.gateway
        .judging
        .push_back(refusal(RefusalCode::Unauthorized));
    h.send(&Packet::Connect(clean("k")));
    assert_eq!(h.packets(), [refused_connack()]);
    let (mut h, answer) = join(&config, keeping("k"));
    assert_eq!(answer, connack(true));
    assert_eq!(h.gateway.take()[0].after_position(), Some(at(11)));
    assert_eq!(h.gateway.judged.len(), 1);
    assert_eq!(h.gateway.judged[0].name, CONNECT_NAME.as_bytes());
}

#[test]
fn two_callers_with_one_client_identifier_have_sessions_of_their_own() {
    let config = MqttConfig::default();
    let as_x = |connect| with_password(connect, "x's");
    let as_y = |connect| with_password(connect, "y's");
    let (mut x, _) = join(&config, as_x(keeping("k")));
    x.send(&subscribe(1, &[("t/room", 1)]));
    let request = x.gateway.take()[0].request;
    x.deliver(
        request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    assert_eq!(x.packets(), [suback(1, &[1])]);
    // Another caller with the same identifier finds no session, and takes
    // nothing over.
    let (mut y, answer) = join(&config, as_y(keeping("k")));
    assert_eq!(answer, connack(false));
    assert!(y.gateway.take().is_empty());
    y.send(&Packet::Disconnect);
    let (mut y, answer) = join(&config, as_y(clean("k")));
    assert_eq!(answer, connack(false));
    y.send(&Packet::Disconnect);
    // The client acknowledges the push from one record, which a push from
    // the next shows was whole.
    x.deliver(request, pushed("room", 11, "x"));
    x.deliver(request, pushed("room", 12, "y"));
    assert_eq!(
        x.packets(),
        [publish1("t/room", 1, "x"), publish1("t/room", 2, "y")]
    );
    x.send(&Packet::Puback { packet_id: 1 });
    cut_off(&mut x);
    // Each finds its own when it comes back.
    let (mut y, answer) = join(&config, as_y(keeping("k")));
    assert_eq!(answer, connack(false));
    assert!(y.gateway.take().is_empty());
    let (mut x, answer) = join(&config, as_x(keeping("k")));
    assert_eq!(answer, connack(true));
    assert_eq!(x.gateway.take()[0].after_position(), Some(at(11)));
}

/// As [`join`], for a client the gateway's checks take for `caller`.
fn join_as(config: &MqttConfig, connect: Connect, caller: Option<Judged>) -> (Harness, Packet) {
    let mut h = Harness::new(config.clone());
    h.gateway.caller = caller;
    h.send(&Packet::Connect(connect));
    let mut packets = h.packets();
    assert_eq!(packets.len(), 1, "{packets:?}");
    (h, packets.remove(0))
}

/// The principal `ann` of the tenant `acme`.
fn ann() -> Option<Judged> {
    Some(Judged::new("ann", "acme"))
}

/// A table that keeps at most `sessions` sessions for one caller.
fn per_caller(sessions: usize) -> MqttConfig {
    MqttConfig {
        sessions: Sessions::with_limits(SessionLimits {
            max_kept_per_caller: sessions,
            ..SessionLimits::default()
        }),
        ..MqttConfig::default()
    }
}

/// Whether the connection of `h` is still open: it answers a ping.
fn still_open(h: &mut Harness) -> bool {
    h.send(&Packet::Pingreq);
    h.packets() == [Packet::Pingresp] && !h.carrier.is_done()
}

#[test]
fn two_passwords_of_one_principal_reach_one_session_and_share_one_callers_share() {
    let config = per_caller(2);
    let (mut first, answer) = join_as(&config, with_password(keeping("k"), "first"), ann());
    assert_eq!(answer, connack(false));
    first.send(&subscribe(1, &[("t/room", 1)]));
    let request = first.gateway.take()[0].request;
    first.deliver(
        request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    assert_eq!(first.packets(), [suback(1, &[1])]);
    cut_off(&mut first);
    // The same principal under another password finds the session.
    let (mut second, answer) = join_as(&config, with_password(keeping("k"), "second"), ann());
    assert_eq!(answer, connack(true));
    assert_eq!(second.gateway.take()[0].after_position(), Some(at(10)));
    // Its sessions count against one share, whatever the password.
    let (_third, answer) = join_as(&config, with_password(keeping("l"), "third"), ann());
    assert_eq!(answer, connack(false));
    let (_fourth, answer) = join_as(&config, with_password(keeping("m"), "fourth"), ann());
    assert_eq!(answer, turned_away(ReturnCode::ServerUnavailable));
    assert_eq!(config.sessions.kept(), 2);
}

#[test]
fn a_clean_connect_under_another_password_of_the_principal_takes_over_and_ends_its_session() {
    let config = MqttConfig::default();
    let (mut held, answer) = join_as(&config, with_password(keeping("k"), "first"), ann());
    assert_eq!(answer, connack(false));
    assert_eq!(config.sessions.kept(), 1);
    // The client identifier is held by a session the checks judged, so the
    // clean CONNECT is judged too, and found to be the same caller.
    let (mut clean, answer) = join_as(&config, with_password(clean("k"), "second"), ann());
    assert_eq!(answer, connack(false));
    assert_eq!(clean.gateway.judged.len(), 1);
    assert_eq!(config.sessions.kept(), 0);
    held.send(&Packet::Pingreq);
    held.assert_closed("taken over by a newer connection");
    assert!(still_open(&mut clean));
    // Nothing was kept for the client to come back to.
    let (_back, answer) = join_as(&config, with_password(keeping("k"), "first"), ann());
    assert_eq!(answer, connack(false));
}

#[test]
fn clients_the_checks_know_by_their_certificates_are_callers_of_their_own() {
    let config = per_caller(1);
    let cert = |principal: &'static str| Some(Judged::new(principal, ""));
    // No password: the checks know each client by its connection.
    let (mut a, answer) = join_as(&config, keeping("k"), cert("cn=a"));
    assert_eq!(answer, connack(false));
    // Another with the same identifier finds no session, and takes nothing
    // over.
    let (mut b, answer) = join_as(&config, keeping("k"), cert("cn=b"));
    assert_eq!(answer, connack(false));
    assert!(still_open(&mut a));
    assert!(still_open(&mut b));
    assert_eq!(config.sessions.kept(), 2);
    // Each has a share of its own, which the first has filled.
    let (_c, answer) = join_as(&config, keeping("l"), cert("cn=a"));
    assert_eq!(answer, turned_away(ReturnCode::ServerUnavailable));
    // And each finds its own session when it comes back.
    cut_off(&mut a);
    let (_a, answer) = join_as(&config, keeping("k"), cert("cn=a"));
    assert_eq!(answer, connack(true));
    assert!(still_open(&mut b));
}

#[test]
fn two_passwords_with_no_principal_are_two_callers() {
    // The checks let both through and say who neither is, or the gateway
    // does not say: the password is the caller.
    for caller in [None, Some(Judged::default()), Some(Judged::new("", "acme"))] {
        let config = per_caller(1);
        let (mut x, answer) = join_as(&config, with_password(keeping("k"), "x's"), caller.clone());
        assert_eq!(answer, connack(false), "{caller:?}");
        let (_y, answer) = join_as(&config, with_password(keeping("k"), "y's"), caller.clone());
        assert_eq!(answer, connack(false), "{caller:?}");
        assert!(still_open(&mut x), "{caller:?}");
        assert_eq!(config.sessions.kept(), 2);
        let (_x, answer) = join_as(&config, with_password(keeping("l"), "x's"), caller.clone());
        assert_eq!(
            answer,
            turned_away(ReturnCode::ServerUnavailable),
            "{caller:?}"
        );
    }
}

#[test]
fn a_principal_of_another_tenant_is_another_caller() {
    for (one, other) in [
        (Judged::new("ann", "acme"), Judged::new("ann", "globex")),
        // The tenant and the principal are told apart where they meet.
        (Judged::new("c", "ab"), Judged::new("bc", "a")),
    ] {
        let config = MqttConfig::default();
        let password = |connect| with_password(connect, "the same");
        let (mut a, answer) = join_as(&config, password(keeping("k")), Some(one.clone()));
        assert_eq!(answer, connack(false), "{one:?}");
        let (_b, answer) = join_as(&config, password(keeping("k")), Some(other.clone()));
        assert_eq!(answer, connack(false), "{other:?}");
        assert!(still_open(&mut a), "{one:?}");
        assert_eq!(config.sessions.kept(), 2);
    }
}

#[test]
fn anonymous_clients_of_two_tenants_are_two_callers_whatever_their_password() {
    // The checks let both through without saying who they are, but say
    // which tenant each belongs to, as by the name of the server it asked
    // for.
    let anonymous = |tenant: &'static str| Some(Judged::new("", tenant));
    for password in [None, Some("the same")] {
        let config = per_caller(1);
        let connect = |id: &str| match password {
            Some(password) => with_password(keeping(id), password),
            None => keeping(id),
        };
        let (mut a, answer) = join_as(&config, connect("k"), anonymous("acme"));
        assert_eq!(answer, connack(false), "{password:?}");
        a.send(&subscribe(1, &[("t/room", 1)]));
        let request = a.gateway.take()[0].request;
        a.deliver(
            request,
            Reply::Subscribed {
                mark: zr_core::Mark::whole(at(10)),
            },
        );
        assert_eq!(a.packets(), [suback(1, &[1])]);
        // The same client identifier in another tenant finds no session,
        // and takes nothing over.
        let (mut b, answer) = join_as(&config, connect("k"), anonymous("globex"));
        assert_eq!(answer, connack(false), "{password:?}");
        assert!(still_open(&mut a), "{password:?}");
        assert!(still_open(&mut b), "{password:?}");
        assert_eq!(config.sessions.kept(), 2);
        // Each tenant's clients have a share of their own, which each has
        // filled.
        let (_c, answer) = join_as(&config, connect("l"), anonymous("acme"));
        assert_eq!(
            answer,
            turned_away(ReturnCode::ServerUnavailable),
            "{password:?}"
        );
        // Neither ended the other.
        cut_off(&mut a);
        let (mut a, answer) = join_as(&config, connect("k"), anonymous("acme"));
        assert_eq!(answer, connack(true), "{password:?}");
        assert_eq!(a.gateway.take()[0].after_position(), Some(at(10)));
        assert!(still_open(&mut b), "{password:?}");
    }
}

#[test]
fn a_connection_nobody_judged_is_taken_over_by_its_password_judged_as_a_principal() {
    let config = MqttConfig::default();
    // A clean session for an identifier no session has: not judged.
    let (mut first, answer) = join_as(&config, with_password(clean("k"), "pw"), ann());
    assert_eq!(answer, connack(false));
    assert!(first.gateway.judged.is_empty());
    // The same password, judged, is the same client.
    let (mut second, answer) = join_as(&config, with_password(keeping("k"), "pw"), ann());
    assert_eq!(answer, connack(false));
    assert_eq!(second.gateway.judged.len(), 1);
    first.send(&Packet::Pingreq);
    first.assert_closed("taken over by a newer connection");
    assert!(still_open(&mut second));
    // And another password of no one the checks know is not.
    let (mut other, answer) = join_as(&config, with_password(clean("k"), "another"), None);
    assert_eq!(answer, connack(false));
    assert!(still_open(&mut second));
    assert!(still_open(&mut other));
}

#[test]
fn a_session_no_connection_holds_for_a_day_is_ended() {
    const DAY: Nanos = 24 * 60 * 60 * SECOND;
    let config = MqttConfig::default();
    let budget = Budget::new(1 << 20);
    let (mut h, _) = join_at(&config, keeping("k"), 0, &budget);
    cut_off(&mut h);
    drop(h);
    let (mut h, answer) = join_at(&config, keeping("k"), DAY - 1, &budget);
    assert_eq!(answer, connack(true));
    cut_off(&mut h);
    drop(h);
    // A day after it was let go of, it is ended when the next client
    // connects, and what it held is given back.
    let (h, _) = join_at(&config, clean("other"), 2 * DAY - 1, &budget);
    assert_eq!(config.sessions.kept(), 0);
    drop(h);
    assert_eq!(budget.used(), 0);
    let (_h, answer) = join_at(&config, keeping("k"), 2 * DAY - 1, &budget);
    assert_eq!(answer, connack(false));
}

#[test]
fn an_idle_session_is_ended_at_the_next_drive_of_any_connection_after_it_falls_due() {
    let config = MqttConfig {
        sessions: Sessions::with_limits(SessionLimits {
            max_idle: 10 * SECOND,
            ..SessionLimits::default()
        }),
        ..MqttConfig::default()
    };
    let budget = Budget::new(1 << 20);
    // A connection that keeps nothing, there all along.
    let (mut other, answer) = join_at(&config, clean("other"), 0, &budget);
    assert_eq!(answer, connack(false));
    // A session with a subscription, let go of at one second.
    let (mut h, answer) = join_at(&config, keeping("k"), SECOND, &budget);
    assert_eq!(answer, connack(false));
    h.send(&subscribe(1, &[("t/room", 1)]));
    let request = h.gateway.take()[0].request;
    h.deliver(
        request,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(at(10)),
        },
    );
    assert_eq!(h.packets(), [suback(1, &[1])]);
    cut_off(&mut h);
    drop(h);
    let held = config.sessions.kept_bytes();
    assert!(held > 0);
    let used = budget.used();
    assert!(used >= held);
    // Not due yet: a drive of the other connection leaves it.
    other.now = 11 * SECOND - 1;
    other.drive();
    assert_eq!(config.sessions.kept(), 1);
    assert_eq!(budget.used(), used);
    // Due: the next drive of any connection ends it, with no CONNECT, and
    // gives back what it held.
    other.now = 11 * SECOND;
    other.drive();
    assert_eq!(config.sessions.kept(), 0);
    assert_eq!(config.sessions.kept_bytes(), 0);
    assert_eq!(budget.used(), used - held);
    assert!(still_open(&mut other));
    // The client that comes back finds none.
    let (_h, answer) = join_at(&config, keeping("k"), 11 * SECOND, &budget);
    assert_eq!(answer, connack(false));
}

// No gaps.

#[test]
fn a_subscriber_that_keeps_its_session_misses_nothing_however_often_it_is_cut_off() {
    let config = MqttConfig::default();
    let mut rng = Rng(0x5e55_1011_dead_beef);
    // What was published for the key, in the order of its positions.
    let mut log: Vec<(u64, String)> = Vec::new();
    let mut head = 100u64;
    // What the client handled, in order, as the index of each in `log`: the
    // pushes it acknowledged. One it was sent and did not acknowledge may
    // never have reached it.
    let mut seen: Vec<usize> = Vec::new();
    for round in 0..1000 {
        // Some records are published while the client is away.
        for _ in 0..rng.below(3) {
            if round > 0 {
                publish_record(&mut log, &mut head, &mut rng);
            }
        }
        let (mut h, answer) = join(&config, keeping("watcher"));
        assert_eq!(answer, connack(round > 0), "round {round}");
        let request = if round == 0 {
            h.send(&subscribe(1, &[("t/feed", 1)]));
            let sub = h.gateway.take();
            assert_eq!(sub[0].after_position(), None);
            h.deliver(
                sub[0].request,
                Reply::Subscribed {
                    mark: zr_core::Mark::whole(at(head)),
                },
            );
            assert_eq!(h.packets(), [suback(1, &[1])]);
            sub[0].request
        } else {
            let sub = h.gateway.take();
            assert_eq!(sub.len(), 1, "round {round}");
            assert_eq!(sub[0].kind, Kind::Subscribe);
            let after = sub[0]
                .after_position()
                .expect("a session resumes after a position");
            h.deliver(
                sub[0].request,
                Reply::Subscribed {
                    mark: zr_core::Mark::whole(at(head)),
                },
            );
            // What the log holds after that position comes first.
            for (lsn, body) in log.iter().filter(|(lsn, _)| *lsn > after.lsn.0) {
                h.deliver(sub[0].request, pushed("feed", *lsn, body));
            }
            sub[0].request
        };
        // More is published while it is connected.
        for _ in 0..rng.below(4) {
            for (lsn, body) in publish_record(&mut log, &mut head, &mut rng) {
                h.deliver(request, pushed("feed", lsn, &body));
            }
        }
        // The client handles the start of what it was sent, acknowledges
        // that in order, and is cut off: all of it the last time.
        let mut ids = Vec::new();
        let mut sent = Vec::new();
        for packet in h.packets() {
            let Packet::Publish(publish) = packet else {
                panic!("round {round}: {packet:?}");
            };
            let body = String::from_utf8(publish.payload.to_vec()).unwrap();
            let index = log.iter().position(|(_, b)| *b == body).unwrap();
            // In order within a connection.
            assert!(
                sent.last().is_none_or(|&last| index > last),
                "round {round}"
            );
            sent.push(index);
            ids.push(publish.packet_id.expect("QoS 1"));
        }
        let acknowledged = if round == 999 {
            ids.len()
        } else {
            rng.below(ids.len() + 1)
        };
        for &packet_id in &ids[..acknowledged] {
            h.send(&Packet::Puback { packet_id });
        }
        seen.extend_from_slice(&sent[..acknowledged]);
        match rng.below(3) {
            0 => cut_off(&mut h),
            1 => {
                h.client.finish(StreamId::SINGLE).unwrap();
                h.drive();
            }
            _ => h.send(&Packet::Disconnect),
        }
        assert!(h.carrier.is_done(), "round {round}");
    }
    // Nothing was skipped: each item the client handled is either one it
    // had handled before or the next one after all of those.
    let mut next = 0;
    for &index in &seen {
        assert!(index <= next, "item {index} came before item {next}");
        if index == next {
            next += 1;
        }
    }
    assert_eq!(next, log.len());
    assert!(log.len() > 1000);
}

/// Publishes a record of one to three items to `log`, at a position past
/// `head`, which it moves on. The positions are not all one apart, and every
/// item of a record has the record's position. Returns the items with their
/// position.
fn publish_record(
    log: &mut Vec<(u64, String)>,
    head: &mut u64,
    rng: &mut Rng,
) -> Vec<(u64, String)> {
    *head += 1 + (*head * 7) % 3;
    let items: Vec<(u64, String)> = (0..=rng.below(3))
        .map(|n| (*head, format!("item-{head}-{n}")))
        .collect();
    log.extend(items.iter().cloned());
    items
}
