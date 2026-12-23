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
    let config = MqttConfig {
        idle_timeout: 0,
        ..MqttConfig::default()
    };
    let grace = config.write_timeout;
    // The client asks for no keep-alive, so that only the time its output
    // may wait can close it: it sends nothing while it reads.
    let mut h = Harness::new(config);
    h.gateway.budget = Budget::new(1 << 20);
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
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
    // Everything the connection held is given back, its session among it.
    assert_eq!(h.gateway.budget.used(), 0);
}

#[test]
fn a_client_that_sends_a_byte_of_a_packet_just_inside_the_timeout_is_closed_all_the_same() {
    let grace = MqttConfig::default().write_timeout;
    // One and a half times the keep-alive of 30 seconds the client asks
    // for: what a silent client was given before. And the time a packet may
    // stall.
    for every in [45 * SECOND - 1, grace - 1] {
        let mut h = Harness::connected_within(MqttConfig::default(), Budget::new(1 << 20));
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
        assert_eq!(h.gateway.budget.used(), 0);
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
    assert_eq!(h.gateway.budget.used(), 0);
    assert!(h.gateway.messages.is_empty());
}

/// A carrier whose client has connected with no keep-alive and has read
/// its CONNACK.
fn connected_with_no_keep_alive(config: MqttConfig) -> Harness {
    let mut h = Harness::new(config);
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    h
}

#[test]
fn a_client_that_keeps_to_the_minimum_rate_is_never_closed_for_being_slow() {
    let config = MqttConfig::default();
    let (grace, rate) = (config.write_timeout, config.min_rate as usize);

    // A packet that takes more than three times as long to arrive as a
    // packet may stall.
    let mut h = Harness::connected(config.clone());
    let packet = encoded(&publish("c/pay/acct", &"x".repeat(100_000)));
    let start = h.now;
    for piece in packet.chunks(rate) {
        h.now += SECOND;
        h.write(piece);
        assert!(!h.carrier.is_done());
    }
    assert!(h.now - start > 3 * grace);
    assert_eq!(h.gateway.take()[0].payload.len(), 100_000);
    // Between packets only the keep-alive runs.
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 45 * SECOND));

    // Output that takes as long to be read.
    let output_config = MqttConfig {
        idle_timeout: 0,
        ..config
    };
    let mut h = connected_with_no_keep_alive(output_config);
    h.send(&subscribe(1, &[("t/room", 0)]));
    let request = h.gateway.take()[0].request;
    h.deliver(request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0])]);
    h.server.set_window(rate);
    let body = "z".repeat(100_000);
    h.deliver(request, push("room", &body));
    let start = h.now;
    let mut bytes = Vec::new();
    loop {
        let more = h.read();
        if more.is_empty() {
            break;
        }
        assert!(more.len() <= rate);
        bytes.extend(more);
        h.now += SECOND;
        // The room the client made is reported to the carrier here.
        h.drive();
        assert!(!h.carrier.is_done());
    }
    assert!(h.now - start > 3 * grace);
    assert_eq!(support::decode_all(&bytes), [publish("t/room", &body)]);
    // Nothing is owed any more.
    assert_eq!(h.carrier.next_timeout(), None);
}

#[test]
fn with_no_minimum_rate_any_byte_starts_the_time_again() {
    let config = MqttConfig {
        min_rate: 0,
        idle_timeout: 0,
        ..MqttConfig::default()
    };
    let grace = config.write_timeout;
    let mut h = connected_with_no_keep_alive(config);
    let packet = encoded(&publish("c/pay/acct", &"x".repeat(100_000)));
    h.now = 100 * SECOND;
    h.write(&packet[..1000]);
    let start = h.now;
    let mut sent = 1000;
    drip(&mut h, grace - 1, start + 10 * grace, |h| {
        h.client
            .write_all(StreamId::SINGLE, &packet[sent..sent + 1]);
        sent += 1;
    });
    assert!(!h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), Some(h.now + grace));
    // And is closed when no byte comes.
    assert_eq!(h.follow_timer(), 1);
    h.assert_closed("packet is arriving too slowly");
}

#[test]
fn each_packet_starts_with_a_time_of_its_own() {
    let config = MqttConfig {
        idle_timeout: 0,
        ..MqttConfig::default()
    };
    let grace = config.write_timeout;
    let mut h = connected_with_no_keep_alive(config);
    assert_eq!(h.carrier.next_timeout(), None);
    let packet = encoded(&publish("c/pay/acct", &"x".repeat(500)));
    let (head, tail) = packet.split_at(100);

    // A whole packet and the start of the next.
    h.now = 100 * SECOND;
    h.write(&[&packet[..], head].concat());
    assert_eq!(h.gateway.take().len(), 1);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + grace));
    // The rest of that one, and the start of another, just before the
    // time is up: the new packet has all of its own.
    h.now += grace - 1;
    h.write(&[tail, head].concat());
    assert_eq!(h.gateway.take().len(), 1);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + grace));
    // Once a packet has ended and no other has begun, nothing is owed.
    h.now += grace - 1;
    h.write(tail);
    assert_eq!(h.gateway.take().len(), 1);
    assert_eq!(h.carrier.next_timeout(), None);
}

#[test]
fn bytes_that_come_once_the_time_is_up_buy_no_more_of_it() {
    let config = MqttConfig {
        idle_timeout: 0,
        ..MqttConfig::default()
    };
    let grace = config.write_timeout;
    let mut h = connected_with_no_keep_alive(config);
    let packet = encoded(&publish("c/pay/acct", &"x".repeat(50_000)));
    h.now = 100 * SECOND;
    h.write(&packet[..100]);
    // Far more bytes than the time is worth, in the turn in which it ends.
    h.now += grace;
    h.write(&packet[100..40_000]);
    h.assert_closed("packet is arriving too slowly");
}

#[test]
fn a_client_with_no_keep_alive_is_given_the_default_idle_timeout() {
    let default_idle = 60 * SECOND;
    assert_eq!(MqttConfig::default().idle_timeout, default_idle);
    let mut h = Harness::new(MqttConfig::default());
    h.now = SECOND;
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert_eq!(h.carrier.next_timeout(), Some(SECOND + default_idle));
    // A packet starts the count again.
    h.now = 50 * SECOND;
    h.send(&Packet::Pingreq);
    assert_eq!(h.packets(), [Packet::Pingresp]);
    assert_eq!(h.carrier.next_timeout(), Some(50 * SECOND + default_idle));
    h.now = 50 * SECOND + default_idle - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = 50 * SECOND + default_idle;
    h.drive();
    h.assert_closed("idle timeout");

    // A deployment sets its own bound.
    let config = MqttConfig {
        idle_timeout: 120 * SECOND,
        ..MqttConfig::default()
    };
    let mut h = connected_with_no_keep_alive(config);
    assert_eq!(h.carrier.next_timeout(), Some(120 * SECOND));
    assert_eq!(h.follow_timer(), 1);
    h.assert_closed("idle timeout");
}

#[test]
fn under_default_config_silent_unauthenticated_clients_hit_idle_and_keep_alive_caps() {
    // keep_alive = 0 closes at 60 s.
    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert_eq!(h.carrier.next_timeout(), Some(60 * SECOND));
    h.now = 60 * SECOND - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = 60 * SECOND;
    h.drive();
    h.assert_closed("idle timeout");

    // keep_alive = u16::MAX is capped at max_keep_alive (300 s -> 450 s silence).
    let mut h = Harness::new(MqttConfig::default());
    h.send(&Packet::Connect(Connect {
        keep_alive: u16::MAX,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert_eq!(h.carrier.next_timeout(), Some(450 * SECOND));
    h.now = 450 * SECOND - 1;
    h.drive();
    assert!(!h.carrier.is_done());
    h.now = 450 * SECOND;
    h.drive();
    h.assert_closed("keep-alive timeout");
}

#[test]
fn a_client_holding_a_large_backlog_at_min_rate_is_abandoned_within_twice_write_timeout() {
    let config = MqttConfig {
        idle_timeout: 0,
        max_pending_output: 4 << 20,
        ..MqttConfig::default()
    };
    let grace = config.write_timeout;
    let rate = config.min_rate as usize;
    let mut h = Harness::new(config);
    h.gateway.budget = Budget::new(4 << 20);
    h.send(&Packet::Connect(Connect {
        keep_alive: 0,
        ..connect()
    }));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    h.send(&subscribe(1, &[("t/room", 0)]));
    let request = h.gateway.take()[0].request;
    h.deliver(request, subscribed());
    assert_eq!(h.packets(), [suback(1, &[0])]);

    // 3 MB held requires ~5,000 B/s under default drain_time = 600 s; reading
    // at min_rate (1,024 B/s) must still be abandoned within <= 2 * write_timeout.
    h.server.set_window(0);
    h.now = 100 * SECOND;
    h.deliver(request, push("room", &"z".repeat(3_000_000)));
    assert!(h.gateway.budget.used() >= 3_000_000);
    h.server.set_window(rate);
    let start = h.now;
    let mut buf = vec![0u8; rate];
    drip(&mut h, SECOND, start + 2 * grace, |h| {
        let _ = h.client.read(StreamId::SINGLE, &mut buf);
    });
    assert!(
        h.now <= start + 2 * grace,
        "still open {} seconds after the backlog began to wait",
        (h.now - start) / SECOND
    );
    h.assert_closed("client is not reading");
    assert_eq!(h.gateway.budget.used(), 0);
}
