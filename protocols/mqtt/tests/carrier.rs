//! The carrier against an in-memory connection: the connect rules, the plain
//! binding with its replies and refusals, limits, timers and back-pressure.

mod support;

use bytes::Bytes;
use support::{
    CONNACK_ACCEPTED, Harness, LASTING, PASSING, SECOND, Tail, accepted, connect, decode_all,
    encoded, publish, publish_parts, publish1, push, refusal, refused, rejected, suback, subscribe,
    subscribed, text, unsubscribe,
};
use zero_rs_mqtt::codec::{Connack, Connect, Packet, Publish, ReturnCode, Will, encode};
use zero_rs_mqtt::{MqttCarrier, MqttConfig};
use zr_core::{IdemDomain, IdemKey, RefusalCode};
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Budget, Carrier, ConnEvent, Connection, IdemInput, Message, Reply, StreamId, StreamKind,
};

/// A harness with one subscription to `t/room` in place. Returns the request
/// of the subscription too.
fn subscribed_to_room(config: MqttConfig) -> (Harness, u64) {
    let mut h = Harness::connected(config);
    h.send(&subscribe(1, &[("t/room", 0)]));
    let request = h.gateway.take()[0].request;
    h.deliver(request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0])]);
    (h, request)
}

// Connecting.

#[test]
fn connect_is_accepted_with_no_session_present() {
    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(connect()));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert!(!h.carrier.is_done());
    assert_eq!(h.tail(), Tail::Open);
    assert!(h.gateway.messages.is_empty());

    // Asking for the session to be kept changes nothing: none is.
    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(Connect {
        clean_session: false,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
}

#[test]
fn the_first_packet_must_be_connect() {
    for packet in [
        Packet::Pingreq,
        Packet::Disconnect,
        publish("c/pay/acct", "x"),
        subscribe(1, &[("t/room", 0)]),
    ] {
        let mut h = Harness::new(MqttConfig::default());
        h.send(&packet);
        h.assert_closed("first packet is not CONNECT");
        assert_eq!(h.read(), []);
        assert!(h.gateway.messages.is_empty());
    }
}

#[test]
fn a_second_connect_closes_the_connection() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&Packet::Connect(connect()));
    h.assert_closed("second CONNECT");
    assert_eq!(h.read(), []);
}

#[test]
fn another_protocol_level_gets_return_code_1() {
    for level in [0u8, 3, 5, 0x84] {
        let mut h = Harness::new(MqttConfig::default());
        let mut bytes = encoded(&Packet::Connect(connect()));
        bytes[8] = level;
        h.write(&bytes);
        assert_eq!(h.read(), [0x20, 0x02, 0x00, 0x01], "level {level}");
        assert_eq!(h.tail(), Tail::Ended);
        assert!(h.carrier.is_done());
        assert_eq!(h.carrier.next_timeout(), None);
        assert_eq!(h.closed(), None);
    }
    // MQTT 3.1 names itself differently and is told the same.
    let mut h = Harness::new(MqttConfig::default());
    h.write(b"\x10\x12\x00\x06MQIsdp\x03\x02\x00\x1e\x00\x04abcd");
    assert_eq!(h.read(), [0x20, 0x02, 0x00, 0x01]);
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
}

#[test]
fn another_protocol_name_closes_without_an_answer() {
    let mut h = Harness::new(MqttConfig::default());
    let mut bytes = encoded(&Packet::Connect(connect()));
    bytes[4..8].copy_from_slice(b"HTTP");
    h.write(&bytes);
    h.assert_closed("protocol name is not MQTT");
    assert_eq!(h.read(), []);
}

#[test]
fn a_will_is_refused_with_return_code_5() {
    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(Connect {
        will: Some(Will {
            topic: text("c/gone/client-1"),
            message: text("bye"),
            qos: 1,
            retain: false,
        }),
        ..connect()
    }));
    assert_eq!(h.read(), [0x20, 0x02, 0x00, 0x05]);
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn an_empty_client_identifier_needs_a_clean_session() {
    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(Connect {
        client_id: Bytes::new(),
        clean_session: false,
        ..connect()
    }));
    assert_eq!(h.read(), [0x20, 0x02, 0x00, 0x02]);
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());

    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(Connect {
        client_id: Bytes::new(),
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
}

#[test]
fn nothing_after_a_refused_connect_is_looked_at() {
    let mut h = Harness::new(MqttConfig::default());
    let mut bytes = encoded(&Packet::Connect(connect()));
    bytes[8] = 5;
    encode(&publish("c/pay/acct", "x"), &mut bytes).unwrap();
    h.write(&bytes);
    assert_eq!(h.read(), [0x20, 0x02, 0x00, 0x01]);
    assert!(h.gateway.messages.is_empty());
    assert!(h.carrier.is_done());
}

#[test]
fn a_malformed_connect_closes_without_an_answer() {
    // The reserved flag.
    let mut h = Harness::new(MqttConfig::default());
    let mut bytes = encoded(&Packet::Connect(connect()));
    bytes[9] |= 0x01;
    h.write(&bytes);
    h.assert_closed("malformed packet");
    assert_eq!(h.read(), []);

    // Longer than a packet may be.
    let config = MqttConfig {
        max_packet: 16,
        ..MqttConfig::default()
    };
    let mut h = Harness::new(config);
    h.send(&Packet::Connect(connect()));
    h.assert_closed("packet too large");
}

#[test]
fn connect_must_arrive_in_time() {
    let mut h = Harness::new(MqttConfig::default());
    // Before the first drive the carrier does not know what time it is.
    assert_eq!(h.carrier.next_timeout(), Some(0));
    h.now = 7 * SECOND;
    h.drive();
    assert_eq!(h.carrier.next_timeout(), Some(17 * SECOND));
    // Part of a CONNECT is not a CONNECT.
    let bytes = encoded(&Packet::Connect(connect()));
    h.write(&bytes[..bytes.len() - 1]);
    h.now = 17 * SECOND - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), Some(17 * SECOND));
    h.now = 17 * SECOND;
    h.drive();
    h.assert_closed("no CONNECT in time");
    assert_eq!(h.read(), []);
}

#[test]
fn a_connect_at_the_deadline_is_in_time() {
    let config = MqttConfig {
        connect_timeout: 2 * SECOND,
        ..MqttConfig::default()
    };
    let mut h = Harness::new(config);
    h.drive();
    h.now = 2 * SECOND;
    h.send(&Packet::Connect(connect()));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert!(!h.carrier.is_done());
}

#[test]
fn the_password_is_the_credential_of_every_message() {
    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(Connect {
        username: Some(text("device-7")),
        password: Some(Bytes::from_static(b"s3cret\x00\xff")),
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    h.send(&publish("c/pay/acct", "x"));
    h.send(&publish1("s/typing/room", 1, "x"));
    h.send(&subscribe(2, &[("t/room", 0)]));
    let request = h.gateway.messages[2].request;
    h.deliver(request, subscribed());
    h.send(&unsubscribe(3, &["t/room"]));
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 4);
    for message in &messages {
        assert_eq!(message.credential, &b"s3cret\x00\xff"[..], "{message:?}");
        assert!(message.principal.is_empty() && message.tenant.is_empty());
    }

    // No password, no credential, whatever the user name.
    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(Connect {
        username: Some(text("device-7")),
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    h.send(&publish("c/pay/acct", "x"));
    h.send(&subscribe(2, &[("t/room", 0)]));
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().all(|m| m.credential.is_empty()));
}

// Publishing.

#[test]
fn a_publish_to_a_command_topic_is_a_command() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&publish("c/transfer/acct-1", "{\"amount\":5}"));
    let messages = h.gateway.take();
    let request = messages[0].request;
    assert_eq!(
        messages,
        [Message::command(
            request,
            "transfer",
            "acct-1",
            "{\"amount\":5}"
        )]
    );
    // At QoS 0 nothing is sent back, whatever the outcome.
    h.deliver(request, accepted());
    assert_eq!(h.read(), []);
    assert!(!h.carrier.is_done());
}

#[test]
fn a_qos1_command_is_acknowledged_when_its_reply_arrives() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&publish1("c/transfer/acct-1", 7, "x"));
    let messages = h.gateway.take();
    let request = messages[0].request;
    assert_eq!(
        messages,
        [Message::command(request, "transfer", "acct-1", "x")]
    );
    assert_eq!(h.read(), []);
    h.drive();
    assert_eq!(h.read(), []);
    h.deliver(request, accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 7 }]);
    // A reply to a request that is over is nothing.
    h.deliver(request, accepted());
    assert_eq!(h.read(), []);
}

#[test]
fn a_rejected_command_is_acknowledged_too() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&publish1("c/transfer/acct-1", 0xffff, "x"));
    let request = h.gateway.take()[0].request;
    h.deliver(request, rejected());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 0xffff }]);
    assert!(!h.carrier.is_done());
}

#[test]
fn the_fourth_level_of_a_command_topic_is_the_idempotency_key() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&publish("c/pay/acct-1", "x"));
    h.send(&publish(
        "c/pay/acct-1/0123456789abcdef0123456789ABCDEF",
        "x",
    ));
    h.send(&publish1("c/pay/acct-1/order-42", 2, "x"));
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 3);
    assert_eq!(messages[0].idem, None);
    assert_eq!(
        messages[1].idem,
        Some(IdemKey(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef))
    );
    assert_eq!(messages[1].idem_input, None);
    // Anything else is handed to the gateway, which derives the key.
    assert_eq!(messages[2].idem, None);
    assert_eq!(messages[2].idem_input, Some(mqtt_input("order-42")));
    for message in &messages {
        assert_eq!(message.name, "pay");
        assert_eq!(message.key, "acct-1");
    }
}

/// What the gateway is handed to derive a key from, for a fourth level of
/// `level`.
fn mqtt_input(level: &'static str) -> IdemInput {
    IdemInput {
        domain: IdemDomain::Mqtt,
        input: Bytes::from_static(level.as_bytes()),
    }
}

#[test]
fn only_exactly_thirty_two_hex_digits_in_a_topic_are_a_key() {
    let mut h = Harness::connected(MqttConfig::default());
    let levels = [
        "0123456789abcdef0123456789abcde",
        "0123456789abcdef0123456789abcdef0",
        "gggggggggggggggggggggggggggggggg",
        "ffffffffffffffffffffffffffffffff",
    ];
    for level in levels {
        h.send(&publish(&format!("c/pay/acct-1/{level}"), "x"));
    }
    let messages = h.gateway.take();
    let sent: Vec<_> = messages
        .iter()
        .map(|m| (m.idem, m.idem_input.clone()))
        .collect();
    assert_eq!(
        sent,
        [
            (None, Some(mqtt_input(levels[0]))),
            (None, Some(mqtt_input(levels[1]))),
            (None, Some(mqtt_input(levels[2]))),
            (Some(IdemKey(u128::MAX)), None),
        ]
    );
}

#[test]
fn a_publish_to_a_signal_topic_is_a_signal() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&publish("s/typing/room-9", "on"));
    h.send(&publish1("s/typing/room-9", 3, "off"));
    let messages = h.gateway.take();
    assert_eq!(
        messages,
        [
            Message::signal(messages[0].request, "typing", "room-9", "on"),
            Message::signal(messages[1].request, "typing", "room-9", "off"),
        ]
    );
    assert_ne!(messages[0].request, messages[1].request);
    h.deliver(messages[0].request, Reply::Signalled);
    assert_eq!(h.read(), []);
    h.deliver(messages[1].request, Reply::Signalled);
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 3 }]);
}

#[test]
fn the_retain_flag_is_ignored() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&Packet::Publish(Publish {
        retain: true,
        ..publish_parts("c/pay/acct", "x")
    }));
    h.send(&Packet::Publish(Publish {
        retain: true,
        ..publish_parts("s/typing/room", "")
    }));
    let messages = h.gateway.take();
    assert_eq!(
        messages,
        [
            Message::command(messages[0].request, "pay", "acct", "x"),
            Message::signal(messages[1].request, "typing", "room", ""),
        ]
    );
    assert!(!h.carrier.is_done());
}

#[test]
fn a_publish_to_any_other_topic_closes_the_connection() {
    for topic in [
        "t/room",
        "x/pay/acct",
        "c/pay",
        "c/pay/",
        "c//acct",
        "c/pay/acct/",
        "c/pay/acct/key/more",
        "s/typing",
        "s/typing/room/extra",
        "hello",
        "/",
    ] {
        for qos1 in [false, true] {
            let mut h = Harness::connected(MqttConfig::default());
            if qos1 {
                h.send(&publish1(topic, 1, "x"));
            } else {
                h.send(&publish(topic, "x"));
            }
            h.assert_closed("unknown topic");
            assert_eq!(h.read(), [], "{topic}");
            assert!(h.gateway.messages.is_empty(), "{topic}");
        }
    }
}

#[test]
fn a_qos2_publish_closes_the_connection() {
    let mut h = Harness::connected(MqttConfig::default());
    h.write(b"\x34\x0f\x00\x0ac/pay/acct\x00\x01xx");
    h.assert_closed("QoS 2 is not supported");
    assert!(h.gateway.messages.is_empty());

    // So do the packets of the QoS 2 exchange.
    let mut h = Harness::connected(MqttConfig::default());
    h.write(b"\x62\x02\x00\x01");
    h.assert_closed("QoS 2 is not supported");
}

#[test]
fn a_refusal_that_may_pass_leaves_a_publish_unacknowledged() {
    for code in PASSING {
        let mut h = Harness::connected(MqttConfig::default());
        h.gateway.refuse.push_back(refusal(code));
        h.send(&publish1("c/pay/acct", 9, "x"));
        assert!(h.gateway.messages.is_empty());
        // The connection ends cleanly, so that the client sends it again
        // when it connects again.
        assert_eq!(h.tail(), Tail::Ended, "{code:?}");
        assert_eq!(h.closed(), None, "{code:?}");

        // At QoS 0 the message is simply lost, and the connection goes on.
        let mut h = Harness::connected(MqttConfig::default());
        h.gateway.refuse.push_back(refusal(code));
        h.send(&publish("c/pay/acct", "x"));
        assert!(h.gateway.messages.is_empty());
        assert_eq!(h.read(), []);
        assert!(!h.carrier.is_done());
    }
}

#[test]
fn a_refusal_that_would_be_repeated_closes_the_connection() {
    for code in LASTING {
        for qos1 in [false, true] {
            let mut h = Harness::connected(MqttConfig::default());
            h.gateway.refuse.push_back(refusal(code));
            if qos1 {
                h.send(&publish1("c/pay/acct", 9, "x"));
            } else {
                h.send(&publish("s/typing/room", "x"));
            }
            h.assert_closed("message refused");
            assert_eq!(h.read(), [], "{code:?}");
        }
    }
}

#[test]
fn a_refusal_that_arrives_as_the_reply_is_treated_the_same() {
    for code in PASSING {
        let config = MqttConfig {
            max_inflight: 1,
            ..MqttConfig::default()
        };
        let mut h = Harness::connected(config);
        h.send(&publish1("c/pay/acct", 9, "x"));
        h.send(&publish("c/pay/acct", "y"));
        // The second is not read while the first is in flight.
        let request = h.gateway.take()[0].request;
        h.deliver(request, refused(code));
        // Nothing more is read, and the connection ends cleanly.
        assert_eq!(h.tail(), Tail::Ended, "{code:?}");
        assert!(h.gateway.messages.is_empty(), "{code:?}");

        // At QoS 0 the connection goes on.
        let mut h = Harness::connected(MqttConfig::default());
        h.send(&publish("c/pay/acct", "y"));
        let request = h.gateway.take()[0].request;
        h.deliver(request, refused(code));
        assert!(!h.carrier.is_done(), "{code:?}");
    }
    for code in LASTING {
        let mut h = Harness::connected(MqttConfig::default());
        h.send(&publish1("c/pay/acct", 9, "x"));
        let request = h.gateway.take()[0].request;
        h.deliver(request, refused(code));
        h.assert_closed("message refused");
        assert_eq!(h.read(), [], "{code:?}");

        let mut h = Harness::connected(MqttConfig::default());
        h.send(&publish("c/pay/acct", "x"));
        let request = h.gateway.take()[0].request;
        h.deliver(request, refused(code));
        h.assert_closed("message refused");
    }
}

#[test]
fn a_repeat_of_a_publish_still_in_flight_is_dropped() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&publish1("c/pay/acct", 9, "x"));
    h.send(&Packet::Publish(Publish {
        packet_id: Some(9),
        dup: true,
        ..publish_parts("c/pay/acct", "x")
    }));
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 1);
    h.deliver(messages[0].request, accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 9 }]);
    // After that the identifier is free to be used again.
    h.send(&publish1("c/pay/acct", 9, "y"));
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 1);
    h.deliver(messages[0].request, accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 9 }]);
}

#[test]
fn replies_that_do_not_fit_a_publish_acknowledge_nothing() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&publish1("c/pay/acct", 9, "x"));
    let request = h.gateway.take()[0].request;
    // Not final, so the publish stays in flight.
    h.deliver(request, subscribed());
    h.deliver(request, push("acct", "x"));
    assert_eq!(h.read(), []);
    h.deliver(request, accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 9 }]);
    // A reply for a request that was never made.
    h.deliver(0xdead_beef_0000_0001, accepted());
    h.deliver(0xdead_beef_0000_0002, subscribed());
    h.deliver(0xdead_beef_0000_0003, accepted());
    assert_eq!(h.read(), []);
    assert!(!h.carrier.is_done());
}

// Subscribing.

#[test]
fn a_suback_waits_for_the_outcome_of_every_filter() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&subscribe(
        11,
        &[
            ("t/room-1", 0),
            ("t/+", 1),
            ("t/room-2", 2),
            ("other/topic", 0),
            ("t/room-3", 1),
            ("t/room-4", 1),
        ],
    ));
    let messages = h.gateway.take();
    assert_eq!(
        messages,
        [
            Message::subscribe(messages[0].request, "room-1"),
            Message::subscribe(messages[1].request, "room-2"),
            Message::subscribe(messages[2].request, "room-3"),
            Message::subscribe(messages[3].request, "room-4"),
        ]
    );
    assert_eq!(h.read(), []);
    h.deliver(messages[3].request, subscribed());
    h.deliver(messages[1].request, subscribed());
    h.deliver(messages[2].request, refused(RefusalCode::Forbidden));
    assert_eq!(h.read(), []);
    h.deliver(messages[0].request, subscribed());
    // QoS 2 is granted as QoS 1; wildcards, other topics and refusals fail.
    assert_eq!(h.packets(), [suback(11, &[0, 0x80, 1, 0x80, 0x80, 1])]);
    assert!(!h.carrier.is_done());
}

#[test]
fn filters_this_binding_does_not_serve_fail_at_once() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&subscribe(
        5,
        &[
            ("#", 0),
            ("+", 1),
            ("t/#", 2),
            ("t/a/b", 0),
            ("t/", 0),
            ("t", 0),
            ("c/pay/acct", 1),
            ("$SYS/#", 0),
        ],
    ));
    assert_eq!(h.packets(), [suback(5, &[0x80; 8])]);
    assert!(h.gateway.messages.is_empty());
    assert!(!h.carrier.is_done());
}

#[test]
fn a_subscribe_the_gateway_refuses_at_once_fails() {
    let mut h = Harness::connected(MqttConfig::default());
    h.gateway.refuse.push_back(refusal(RefusalCode::Overloaded));
    h.send(&subscribe(5, &[("t/room-1", 1), ("t/room-2", 1)]));
    let messages = h.gateway.take();
    assert_eq!(
        messages,
        [Message::subscribe(messages[0].request, "room-2")]
    );
    assert_eq!(h.read(), []);
    h.deliver(messages[0].request, subscribed());
    assert_eq!(h.packets(), [suback(5, &[0x80, 1])]);
    // The key that failed can be asked for again.
    h.send(&subscribe(6, &[("t/room-1", 0)]));
    assert_eq!(h.gateway.take().len(), 1);
}

#[test]
fn pushes_are_published_at_qos0_to_the_topic_subscribed_to() {
    let (mut h, request) = subscribed_to_room(MqttConfig::default());
    h.deliver(request, push("room", "hello"));
    h.deliver(request, push("room", ""));
    assert_eq!(
        h.packets(),
        [publish("t/room", "hello"), publish("t/room", "")]
    );
    assert_eq!(h.read(), []);
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn a_push_before_the_subscription_is_in_place_is_not_sent() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&subscribe(1, &[("t/room", 1)]));
    let request = h.gateway.take()[0].request;
    h.deliver(request, push("room", "early"));
    assert_eq!(h.read(), []);
    h.deliver(request, subscribed());
    h.deliver(request, push("room", "on time"));
    assert_eq!(
        h.packets(),
        [suback(1, &[1]), publish1("t/room", 1, "on time")]
    );
}

#[test]
fn a_lagged_subscription_closes_the_connection() {
    let (mut h, request) = subscribed_to_room(MqttConfig::default());
    h.deliver(
        request,
        Reply::Lagged {
            topic: text("room"),
            position: Default::default(),
        },
    );
    h.assert_closed("subscription lagged");
    assert_eq!(h.read(), []);
}

#[test]
fn a_subscription_the_gateway_ends_closes_the_connection() {
    let (mut h, request) = subscribed_to_room(MqttConfig::default());
    h.deliver(request, refused(RefusalCode::ShuttingDown));
    h.assert_closed("subscription ended");
}

#[test]
fn unsubscribe_names_the_request_of_its_subscribe() {
    let (mut h, request) = subscribed_to_room(MqttConfig::default());
    h.send(&unsubscribe(
        2,
        &["t/room", "t/never-subscribed", "not/ours", "#"],
    ));
    assert_eq!(h.gateway.take(), [Message::unsubscribe(request, "room")]);
    assert_eq!(h.packets(), [Packet::Unsuback { packet_id: 2 }]);
    // Nothing more is sent for it, and its end is no reason to close.
    h.deliver(request, push("room", "late"));
    assert_eq!(h.read(), []);
    h.deliver(request, Reply::Unsubscribed);
    assert_eq!(h.read(), []);
    assert!(!h.carrier.is_done());
    // Unsubscribing again asks nothing of the gateway.
    h.send(&unsubscribe(3, &["t/room"]));
    assert_eq!(h.packets(), [Packet::Unsuback { packet_id: 3 }]);
    assert!(h.gateway.messages.is_empty());
    // The key can be subscribed to afresh.
    h.send(&subscribe(4, &[("t/room", 1)]));
    let again = h.gateway.take();
    assert_eq!(again, [Message::subscribe(again[0].request, "room")]);
    assert_ne!(again[0].request, request);
    h.deliver(again[0].request, subscribed());
    h.deliver(again[0].request, push("room", "fresh"));
    assert_eq!(
        h.packets(),
        [suback(4, &[1]), publish1("t/room", 1, "fresh")]
    );
}

#[test]
fn an_unsubscribe_the_gateway_refuses_lets_the_subscription_go_without_an_answer() {
    let (mut h, request) = subscribed_to_room(MqttConfig::default());
    h.gateway.refuse.push_back(refusal(RefusalCode::Overloaded));
    h.send(&unsubscribe(2, &["t/room"]));
    assert_eq!(h.packets(), [Packet::Unsuback { packet_id: 2 }]);
    assert!(h.gateway.messages.is_empty());
    assert_eq!(h.gateway.dropped, [request]);
    // Its entry has gone: nothing late for it is sent, and its end is no
    // reason to close.
    h.deliver(request, push("room", "late"));
    h.deliver(request, Reply::Unsubscribed);
    assert_eq!(h.read(), []);
    assert!(!h.carrier.is_done());
    // The key can be subscribed to afresh.
    h.send(&subscribe(3, &[("t/room", 1)]));
    let again = h.gateway.take();
    assert_eq!(again, [Message::subscribe(again[0].request, "room")]);
}

#[test]
fn a_key_can_be_subscribed_to_again_before_its_old_subscription_is_gone() {
    let (mut h, old) = subscribed_to_room(MqttConfig::default());
    h.send(&unsubscribe(2, &["t/room"]));
    h.send(&subscribe(3, &[("t/room", 0)]));
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 2);
    let new = messages[1].request;
    h.deliver(new, subscribed());
    h.deliver(old, push("room", "for the old one"));
    h.deliver(new, push("room", "for the new one"));
    h.deliver(old, Reply::Unsubscribed);
    h.deliver(new, push("room", "again"));
    assert_eq!(
        h.packets(),
        [
            Packet::Unsuback { packet_id: 2 },
            suback(3, &[0]),
            publish("t/room", "for the new one"),
            publish("t/room", "again"),
        ]
    );
    assert!(!h.carrier.is_done());
}

#[test]
fn an_unsubscribe_that_overtakes_its_subscription_is_sent_once_that_exists() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&subscribe(1, &[("t/room", 1)]));
    let request = h.gateway.take()[0].request;
    h.send(&unsubscribe(2, &["t/room"]));
    assert_eq!(h.packets(), [Packet::Unsuback { packet_id: 2 }]);
    assert!(h.gateway.messages.is_empty());
    h.deliver(request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[1])]);
    assert_eq!(h.gateway.take(), [Message::unsubscribe(request, "room")]);
    h.deliver(request, push("room", "late"));
    h.deliver(request, Reply::Unsubscribed);
    assert_eq!(h.read(), []);
    assert!(!h.carrier.is_done());
}

#[test]
fn an_unsubscribe_for_a_subscription_that_then_fails_asks_nothing() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&subscribe(1, &[("t/room", 1)]));
    let request = h.gateway.take()[0].request;
    h.send(&unsubscribe(2, &["t/room"]));
    h.deliver(request, refused(RefusalCode::Overloaded));
    assert_eq!(
        h.packets(),
        [Packet::Unsuback { packet_id: 2 }, suback(1, &[0x80])]
    );
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn subscribing_again_to_a_key_makes_no_second_subscription() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&subscribe(1, &[("t/room", 0)]));
    let request = h.gateway.take()[0].request;
    // Before the first has its outcome: both wait for it.
    h.send(&subscribe(2, &[("t/room", 2), ("t/room", 0)]));
    assert!(h.gateway.messages.is_empty());
    assert_eq!(h.read(), []);
    h.deliver(request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0]), suback(2, &[1, 0])]);
    // Once it is in place: answered at once.
    h.send(&subscribe(3, &[("t/room", 2)]));
    assert_eq!(h.packets(), [suback(3, &[1])]);
    assert!(h.gateway.messages.is_empty());
    // Still one subscription, now at the QoS last asked for: one PUBLISH
    // for each push.
    h.deliver(request, push("room", "once"));
    assert_eq!(h.packets(), [publish1("t/room", 1, "once")]);
}

#[test]
fn subscriptions_beyond_the_limit_fail() {
    let config = MqttConfig {
        max_subscriptions: 3,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config);
    // One subscription is held already, so that a packet of three filters,
    // as many as one packet may name, asks for one more than there is room
    // for.
    h.send(&subscribe(9, &[("t/z", 0)]));
    let held = h.gateway.take();
    assert_eq!(held.len(), 1);
    h.deliver(held[0].request, subscribed());
    assert_eq!(h.packets(), [suback(9, &[0])]);
    h.send(&subscribe(1, &[("t/a", 0), ("t/b", 0), ("t/c", 0)]));
    let first = h.gateway.take();
    assert_eq!(first.len(), 2);
    h.deliver(first[0].request, subscribed());
    h.deliver(first[1].request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0, 0, 0x80])]);
    h.send(&subscribe(2, &[("t/d", 0)]));
    assert_eq!(h.packets(), [suback(2, &[0x80])]);
    assert!(h.gateway.messages.is_empty());
    // What is already subscribed can still be asked for.
    h.send(&subscribe(3, &[("t/b", 1)]));
    assert_eq!(h.packets(), [suback(3, &[1])]);
    // An ended subscription counts until the gateway says it is gone.
    h.send(&unsubscribe(4, &["t/a"]));
    assert_eq!(h.packets(), [Packet::Unsuback { packet_id: 4 }]);
    assert_eq!(h.gateway.take().len(), 1);
    h.send(&subscribe(5, &[("t/d", 0)]));
    assert_eq!(h.packets(), [suback(5, &[0x80])]);
    h.deliver(first[0].request, Reply::Unsubscribed);
    h.send(&subscribe(6, &[("t/d", 0)]));
    let last = h.gateway.take();
    assert_eq!(last, [Message::subscribe(last[0].request, "d")]);
    h.deliver(last[0].request, subscribed());
    assert_eq!(h.packets(), [suback(6, &[0])]);
}

#[test]
fn reading_stops_while_too_many_subscribes_wait() {
    let config = MqttConfig {
        max_pending_subscribes: 2,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config);
    let mut bytes = Vec::new();
    for (id, filter) in [(1, "t/a"), (2, "t/b"), (3, "t/c")] {
        encode(&subscribe(id, &[(filter, 0)]), &mut bytes).unwrap();
    }
    encode(&Packet::Pingreq, &mut bytes).unwrap();
    h.write(&bytes);
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 2);
    h.drive();
    assert!(h.gateway.messages.is_empty());
    assert_eq!(h.read(), []);
    h.deliver(messages[1].request, subscribed());
    assert_eq!(h.packets(), [suback(2, &[0])]);
    // The third SUBSCRIBE has been read, and the limit is reached again.
    let third = h.gateway.take();
    assert_eq!(third.len(), 1);
    h.deliver(third[0].request, refused(RefusalCode::Overloaded));
    assert_eq!(h.packets(), [suback(3, &[0x80]), Packet::Pingresp]);
    h.deliver(messages[0].request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0])]);
}

// Limits, timers and endings.

#[test]
fn reading_stops_at_the_in_flight_limit() {
    let config = MqttConfig {
        max_inflight: 2,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config);
    let mut bytes = Vec::new();
    for id in 1..=5u16 {
        encode(&publish1("c/pay/acct", id, "x"), &mut bytes).unwrap();
    }
    encode(&Packet::Pingreq, &mut bytes).unwrap();
    h.write(&bytes);
    let mut requests: Vec<u64> = h.gateway.take().iter().map(|m| m.request).collect();
    assert_eq!(requests.len(), 2);
    // Nothing more is read however often the carrier is driven.
    h.drive();
    h.drive();
    assert!(h.gateway.messages.is_empty());
    assert_eq!(h.read(), []);

    h.deliver(requests[0], accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 1 }]);
    requests.extend(h.gateway.take().iter().map(|m| m.request));
    assert_eq!(requests.len(), 3);

    h.deliver(requests[2], accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 3 }]);
    requests.extend(h.gateway.take().iter().map(|m| m.request));
    assert_eq!(requests.len(), 4);

    h.deliver(requests[1], accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 2 }]);
    requests.extend(h.gateway.take().iter().map(|m| m.request));
    assert_eq!(requests.len(), 5);

    // With one publish in flight there is room, and the ping is read.
    h.deliver(requests[3], accepted());
    assert_eq!(
        h.packets(),
        [Packet::Puback { packet_id: 4 }, Packet::Pingresp]
    );
    h.deliver(requests[4], accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 5 }]);
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn qos0_publishes_do_not_count_as_in_flight() {
    let config = MqttConfig {
        max_inflight: 1,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config);
    let mut bytes = Vec::new();
    for _ in 0..50 {
        encode(&publish("c/pay/acct", "x"), &mut bytes).unwrap();
    }
    h.write(&bytes);
    assert_eq!(h.gateway.messages.len(), 50);
}

#[test]
fn a_limit_of_zero_is_taken_as_one() {
    let config = MqttConfig {
        max_inflight: 0,
        max_pending_subscribes: 0,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config);
    h.send(&publish1("c/pay/acct", 1, "x"));
    h.send(&publish1("c/pay/acct", 2, "x"));
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 1);
    h.deliver(messages[0].request, accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 1 }]);
    assert_eq!(h.gateway.messages.len(), 1);
}

#[test]
fn a_ping_is_answered() {
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&Packet::Pingreq);
    h.send(&Packet::Pingreq);
    assert_eq!(h.read(), [0xd0, 0x00, 0xd0, 0x00]);
}

#[test]
fn packets_only_a_server_sends_close_the_connection() {
    for packet in [
        Packet::Connack(Connack {
            session_present: false,
            code: ReturnCode::Accepted,
        }),
        suback(1, &[0]),
        Packet::Unsuback { packet_id: 1 },
        Packet::Pingresp,
    ] {
        let mut h = Harness::connected(MqttConfig::default());
        h.send(&packet);
        h.assert_closed("packet a client may not send");
    }
    // A PUBACK for no push that waits for one is let pass.
    let mut h = Harness::connected(MqttConfig::default());
    h.send(&Packet::Puback { packet_id: 1 });
    h.send(&Packet::Pingreq);
    assert_eq!(h.packets(), [Packet::Pingresp]);
}

#[test]
fn a_packet_that_does_not_decode_closes_the_connection() {
    let cases: [(&[u8], &str); 6] = [
        (b"\x00\x00", "reserved packet type"),
        (b"\xf0\x00", "reserved packet type"),
        (b"\xc1\x00", "wrong flags for the packet type"),
        (b"\x30\xff\xff\xff\xff\x01", "malformed remaining length"),
        (
            b"\x30\x05\x00\x03a\xffb",
            "string is not valid UTF-8 or holds U+0000",
        ),
        (b"\x30\x05\x00\x03a/#", "invalid topic name or topic filter"),
    ];
    for (bytes, why) in cases {
        let mut h = Harness::connected(MqttConfig::default());
        h.write(bytes);
        h.assert_closed(why);
        assert_eq!(h.read(), []);
    }
    let config = MqttConfig {
        max_packet: 64,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config);
    h.send(&publish("c/pay/acct", &"x".repeat(100)));
    h.assert_closed("packet too large");
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn silence_for_one_and_a_half_keep_alives_closes_the_connection() {
    let mut h = Harness::new(MqttConfig::default());
    h.now = SECOND;
    h.send(&Packet::Connect(Connect {
        keep_alive: 10,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert_eq!(h.carrier.next_timeout(), Some(16 * SECOND));
    // Whatever arrives starts the count again.
    h.now = 15 * SECOND;
    h.send(&Packet::Pingreq);
    assert_eq!(h.packets(), [Packet::Pingresp]);
    assert_eq!(h.carrier.next_timeout(), Some(30 * SECOND));
    h.now = 30 * SECOND - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = 30 * SECOND;
    h.drive();
    h.assert_closed("keep-alive timeout");
    assert_eq!(h.read(), []);
}

#[test]
fn a_keep_alive_of_zero_means_no_limit() {
    // Where the server sets no bound of its own.
    let config = MqttConfig {
        idle_timeout: 0,
        ..MqttConfig::default()
    };
    let mut h = Harness::new(config);
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert_eq!(h.carrier.next_timeout(), None);
    h.now = 1_000_000 * SECOND;
    h.drive();
    assert!(!h.carrier.is_done());
    h.send(&Packet::Pingreq);
    assert_eq!(h.packets(), [Packet::Pingresp]);
}

#[test]
fn the_longest_keep_alive_is_counted_without_overflow() {
    let mut h = Harness::new(MqttConfig {
        max_keep_alive: 0,
        ..MqttConfig::default()
    });
    h.send(&Packet::Connect(Connect {
        keep_alive: u16::MAX,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    let deadline = 65_535 * SECOND * 3 / 2;
    assert_eq!(h.carrier.next_timeout(), Some(deadline));
    h.now = deadline - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = deadline;
    h.drive();
    h.assert_closed("keep-alive timeout");
}

#[test]
fn the_keep_alive_does_not_run_while_reading_is_held_back() {
    let config = MqttConfig {
        max_inflight: 1,
        ..MqttConfig::default()
    };
    let mut h = Harness::new(config);
    h.send(&Packet::Connect(Connect {
        keep_alive: 10,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    h.send(&publish1("c/pay/acct", 1, "x"));
    let request = h.gateway.take()[0].request;
    // The client may well be sending; nobody is reading.
    assert_eq!(h.carrier.next_timeout(), None);
    h.now = 500 * SECOND;
    h.drive();
    assert!(!h.carrier.is_done());
    h.deliver(request, accepted());
    assert_eq!(h.packets(), [Packet::Puback { packet_id: 1 }]);
    // The count starts again when reading does.
    assert_eq!(h.carrier.next_timeout(), Some(515 * SECOND));
    h.now = 515 * SECOND;
    h.drive();
    h.assert_closed("keep-alive timeout");
}

#[test]
fn disconnect_ends_the_connection_cleanly() {
    let mut h = Harness::connected(MqttConfig::default());
    let mut bytes = encoded(&Packet::Disconnect);
    // What follows a DISCONNECT is not looked at.
    encode(&publish("c/pay/acct", "x"), &mut bytes).unwrap();
    h.write(&bytes);
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    assert_eq!(h.closed(), None);
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn replies_after_the_end_are_dropped() {
    let (mut h, subscription) = subscribed_to_room(MqttConfig::default());
    h.send(&publish1("c/pay/acct", 1, "x"));
    let request = h.gateway.take()[0].request;
    h.send(&Packet::Disconnect);
    assert!(h.carrier.is_done());
    h.deliver(request, accepted());
    h.deliver(subscription, push("room", "late"));
    h.deliver(subscription, refused(RefusalCode::ShuttingDown));
    h.drive();
    assert_eq!(h.tail(), Tail::Ended);
    assert_eq!(h.closed(), None);
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn the_client_ending_its_side_ends_the_connection() {
    let mut h = Harness::connected(MqttConfig::default());
    h.client
        .write_all(StreamId::SINGLE, &encoded(&publish("c/pay/acct", "x")));
    h.client.finish(StreamId::SINGLE).unwrap();
    h.drive();
    // What came before the end is handled.
    assert_eq!(h.gateway.messages.len(), 1);
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
    assert_eq!(h.closed(), None);
}

#[test]
fn the_client_closing_finishes_the_carrier() {
    let mut h = Harness::connected(MqttConfig::default());
    h.client
        .write_all(StreamId::SINGLE, &encoded(&publish("c/pay/acct", "x")));
    h.client.close(0, b"bye");
    h.drive();
    // What came before the close is handled.
    assert_eq!(h.gateway.messages.len(), 1);
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    // Nothing done after that does anything.
    let request = h.gateway.take()[0].request;
    h.deliver(request, accepted());
    h.drive();
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn a_client_that_does_not_read_is_disconnected() {
    let config = MqttConfig {
        max_pending_output: 1024,
        ..MqttConfig::default()
    };
    let (mut h, request) = subscribed_to_room(config);
    h.server.set_window(256);
    let body = "x".repeat(200);
    let mut sent = 0;
    while !h.carrier.is_done() {
        h.deliver(request, push("room", &body));
        sent += 1;
        assert!(sent < 100, "output is not limited");
    }
    // 256 bytes fit the connection and 1024 may wait; a push is 210 bytes.
    assert!((5..=8).contains(&sent), "{sent} pushes");
    h.assert_closed("client is not reading");
}

#[test]
fn a_packet_that_arrives_in_parts_is_charged_and_the_client_dropped_past_the_budget() {
    let mut h = Harness::connected_within(MqttConfig::default(), Budget::new(1000));
    let packet = encoded(&publish("t/room", &"x".repeat(1500)));
    // The first part of the publish is held until the rest comes, and
    // charged.
    h.write(&packet[..600]);
    assert!(!h.carrier.is_done());
    assert!(h.gateway.budget.used() >= 590);
    // More than the budget has room for: the client is disconnected and
    // what its connection held is let go.
    h.write(&packet[600..1200]);
    h.assert_closed("the server is short of memory");
    assert_eq!(h.gateway.budget.used(), 0);
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn output_waiting_for_a_slow_reader_is_charged() {
    let mut h = Harness::connected_within(MqttConfig::default(), Budget::new(1000));
    h.send(&subscribe(1, &[("t/room", 0)]));
    let request = h.gateway.take()[0].request;
    h.deliver(request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0])]);
    h.server.set_window(100);
    let body = "y".repeat(600);
    h.deliver(request, push("room", &body));
    let waiting = h.gateway.budget.used();
    assert!(waiting >= 400, "{waiting} bytes charged");
    h.deliver(request, push("room", &body));
    h.assert_closed("the server is short of memory");
    assert_eq!(h.gateway.budget.used(), 0);
}

#[test]
fn many_small_answers_to_a_client_that_does_not_read_are_limited_too() {
    let config = MqttConfig {
        max_pending_output: 64,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config);
    h.server.set_window(16);
    let mut sent = 0;
    while !h.carrier.is_done() {
        h.send(&Packet::Pingreq);
        sent += 1;
        assert!(sent < 1000, "output is not limited");
    }
    assert_eq!(sent, 8 + 32 + 1);
    h.assert_closed("client is not reading");
}

#[test]
fn output_the_connection_does_not_take_is_sent_when_there_is_room() {
    let (mut h, request) = subscribed_to_room(MqttConfig::default());
    h.server.set_window(100);
    let body = "y".repeat(1000);
    h.deliver(request, push("room", &body));
    h.deliver(request, push("room", "next"));
    h.send(&Packet::Pingreq);
    let mut bytes = Vec::new();
    let mut rounds = 0;
    loop {
        let more = h.read();
        if more.is_empty() {
            break;
        }
        assert!(more.len() <= 100);
        bytes.extend(more);
        // The room the client made is reported to the carrier here.
        h.drive();
        rounds += 1;
        assert!(rounds < 100);
    }
    assert!(rounds > 10, "written in {rounds} pieces");
    assert_eq!(
        decode_all(&bytes),
        [
            publish("t/room", &body),
            publish("t/room", "next"),
            Packet::Pingresp
        ]
    );
    assert!(!h.carrier.is_done());
}

#[test]
fn output_that_makes_no_progress_closes_the_connection() {
    // With no minimum rate and no bound on a client with no keep-alive.
    let config = MqttConfig {
        write_timeout: 5 * SECOND,
        min_rate: 0,
        idle_timeout: 0,
        ..MqttConfig::default()
    };
    let mut h = Harness::new(config);
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    h.send(&subscribe(1, &[("t/room", 0)]));
    let request = h.gateway.take()[0].request;
    h.deliver(request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0])]);
    assert_eq!(h.carrier.next_timeout(), None);

    h.server.set_window(64);
    h.now = 100 * SECOND;
    h.deliver(request, push("room", &"z".repeat(500)));
    assert_eq!(h.carrier.next_timeout(), Some(105 * SECOND));
    // Progress moves the deadline.
    h.now = 103 * SECOND;
    assert_eq!(h.read().len(), 64);
    h.drive();
    assert_eq!(h.carrier.next_timeout(), Some(108 * SECOND));
    h.now = 108 * SECOND - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = 108 * SECOND;
    h.drive();
    assert_eq!(h.read().len(), 64);
    h.assert_closed("client is not reading");
}

#[test]
fn a_clean_end_waits_for_queued_output() {
    let (mut h, request) = subscribed_to_room(MqttConfig::default());
    h.server.set_window(50);
    h.deliver(request, push("room", &"q".repeat(300)));
    h.send(&Packet::Disconnect);
    assert!(!h.carrier.is_done());
    let mut bytes = Vec::new();
    for _ in 0..20 {
        bytes.extend(h.read());
        h.drive();
    }
    assert_eq!(bytes, encoded(&publish("t/room", &"q".repeat(300))));
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
    assert_eq!(h.closed(), None);
}

#[test]
fn following_the_timer_always_ends() {
    // Never connected.
    let mut h = Harness::new(MqttConfig::default());
    assert_eq!(h.follow_timer(), 2);
    h.assert_closed("no CONNECT in time");

    // Connected and silent.
    let mut h = Harness::connected(MqttConfig::default());
    assert_eq!(h.follow_timer(), 1);
    h.assert_closed("keep-alive timeout");

    // Ending, with output the client does not read.
    let (mut h, request) = subscribed_to_room(MqttConfig::default());
    h.server.set_window(10);
    h.deliver(request, push("room", "0123456789abcdef"));
    h.send(&Packet::Disconnect);
    assert!(!h.carrier.is_done());
    assert_eq!(h.follow_timer(), 1);
    h.assert_closed("client is not reading");
}

#[test]
fn messages_read_as_early_data_are_marked() {
    let mut h = Harness::connected(MqttConfig::default());
    h.client.set_early(true);
    h.send(&publish("c/pay/acct/key-1", "x"));
    h.send(&subscribe(1, &[("t/room", 0)]));
    h.client.set_early(false);
    h.send(&publish("c/pay/acct/key-2", "x"));
    let messages = h.gateway.take();
    assert_eq!(messages.len(), 3);
    assert!(messages[0].early && messages[1].early);
    assert!(!messages[2].early);
}

#[test]
fn on_a_transport_with_many_streams_the_first_stream_is_used() {
    let (mut client, mut server) = MemConn::pair_multi();
    let mut carrier = MqttCarrier::new(MqttConfig::default());
    let mut gateway = Recorder::new();
    carrier.drive(&mut server, &mut gateway, 0);
    assert!(!carrier.is_done());

    let stream = client.open(StreamKind::Bi).unwrap();
    assert_eq!(stream, StreamId::SINGLE);
    let mut bytes = encoded(&Packet::Connect(connect()));
    encode(&publish("c/pay/acct", "x"), &mut bytes).unwrap();
    client.write_all(stream, &bytes);
    let other = client.open(StreamKind::Bi).unwrap();
    client.write_all(other, b"junk");
    let one_way = client.open(StreamKind::Uni).unwrap();
    carrier.drive(&mut server, &mut gateway, 0);

    assert_eq!(client.read_available(stream).unwrap().0, CONNACK_ACCEPTED);
    assert_eq!(gateway.messages.len(), 1);
    let events = client.events();
    assert!(events.contains(&ConnEvent::Stopped {
        stream: other,
        code: 1
    }));
    assert!(events.contains(&ConnEvent::Reset {
        stream: other,
        code: 1
    }));
    assert!(events.contains(&ConnEvent::Stopped {
        stream: one_way,
        code: 1
    }));
    assert!(!carrier.is_done());

    // Abandoning the stream abandons the connection.
    client.reset(stream, 9);
    carrier.drive(&mut server, &mut gateway, 0);
    assert!(carrier.is_done());
}
