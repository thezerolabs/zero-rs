//! A client that owes bytes and moves them one at a time: output it does
//! not read, and a packet it does not finish. Each is closed within twice
//! the time it is allowed to stall, and what was held for it is given back.

mod support;

use support::{
    CONNACK_ACCEPTED, Harness, SECOND, connect, encoded, publish, push, suback, subscribe,
    subscribed,
};
use zero_rs_mqtt::MqttConfig;
use zero_rs_mqtt::codec::{Connect, Packet};
use zr_core::Nanos;
use zr_gateway::{Budget, Carrier, Connection, Read, StreamId};

/// Lets time pass until the carrier is done or `until` has come. The
/// carrier is driven whenever it asks to be, as its owner drives it, and
/// the client makes its move every `every` nanoseconds.
fn drip(h: &mut Harness, every: Nanos, until: Nanos, mut step: impl FnMut(&mut Harness)) {
    let mut next_move = h.now + every;
    while !h.carrier.is_done() && h.now <= until {
        match h.carrier.next_timeout() {
            Some(at) if at <= next_move => {
                h.now = h.now.max(at);
                h.drive();
            }
            _ => {
                h.now = next_move;
                step(h);
                h.drive();
                next_move += every;
            }
        }
    }
}

#[test]
fn a_client_that_takes_a_byte_of_its_output_just_inside_the_timeout_is_closed_all_the_same() {
    let config = MqttConfig::default();
    let grace = config.write_timeout;
    // The client asks for no keep-alive, so that only the time its output
    // may wait can close it: it sends nothing while it reads.
    let mut h = Harness::new(config);
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    h.gateway.budget = Budget::new(1 << 20);
    h.send(&subscribe(1, &[("t/room", 0)]));
    let request = h.gateway.take()[0].request;
    h.deliver(request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0])]);
    let before = h.gateway.budget.used();

    h.server.set_window(64);
    h.now = 100 * SECOND;
    h.deliver(request, push("room", &"z".repeat(4000)));
    assert!(h.gateway.budget.used() >= before + 3000);
    let start = h.now;
    drip(&mut h, grace - 1, start + 2 * grace, |h| {
        let mut byte = [0u8; 1];
        assert!(matches!(
            h.client.read(StreamId::SINGLE, &mut byte),
            Ok(Read::Data(1))
        ));
    });
    assert!(
        h.now <= start + 2 * grace,
        "still open {} seconds after the output began to wait",
        (h.now - start) / SECOND
    );
    h.assert_closed("client is not reading");
    assert_eq!(h.gateway.budget.used(), before);
}

#[test]
fn a_client_that_sends_a_byte_of_a_packet_just_inside_the_timeout_is_closed_all_the_same() {
    let grace = MqttConfig::default().write_timeout;
    // One and a half times the keep-alive of 30 seconds the client asks
    // for: what a silent client was given before. And the time a packet may
    // stall.
    for every in [45 * SECOND - 1, grace - 1] {
        let mut h = Harness::connected(MqttConfig::default());
        h.gateway.budget = Budget::new(1 << 20);
        let before = h.gateway.budget.used();
        let packet = encoded(&publish("c/pay/acct", &"x".repeat(100_000)));
        h.now = 100 * SECOND;
        h.write(&packet[..1000]);
        assert!(h.gateway.budget.used() >= before + 990);
        let start = h.now;
        let mut sent = 1000;
        drip(&mut h, every, start + 2 * grace, |h| {
            h.client
                .write_all(StreamId::SINGLE, &packet[sent..sent + 1]);
            sent += 1;
        });
        assert!(
            h.now <= start + 2 * grace,
            "still open {} seconds after the packet began to arrive",
            (h.now - start) / SECOND
        );
        h.assert_closed("packet is arriving too slowly");
        assert_eq!(h.gateway.budget.used(), before);
        assert!(h.gateway.messages.is_empty());
    }
}

#[test]
fn with_no_keep_alive_a_packet_one_byte_short_is_closed_all_the_same() {
    let grace = MqttConfig::default().write_timeout;
    let mut h = Harness::new(MqttConfig::default());
    h.gateway.budget = Budget::new(1 << 20);
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    let before = h.gateway.budget.used();
    let packet = encoded(&publish("c/pay/acct", &"x".repeat(2000)));
    h.now = 100 * SECOND;
    h.write(&packet[..packet.len() - 1]);
    assert!(h.gateway.budget.used() >= before + 2000);
    assert!(!h.carrier.is_done());

    // The client says nothing more, and the carrier asks to be driven when
    // the packet has stalled for as long as it may.
    let start = h.now;
    assert_eq!(h.carrier.next_timeout(), Some(start + grace));
    h.now = start + grace - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = start + grace;
    h.drive();
    h.assert_closed("packet is arriving too slowly");
    assert_eq!(h.gateway.budget.used(), before);
    assert!(h.gateway.messages.is_empty());
}
