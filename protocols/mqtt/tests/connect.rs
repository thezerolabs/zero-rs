//! What a client does first: a CONNECT, and nothing is held for a client
//! that starts with anything else. What it connects with is counted like
//! everything else the carrier holds for it.

mod support;

use bytes::Bytes;
use support::{CONNACK_ACCEPTED, Harness, Tail, connect, text};
use zero_rs_mqtt::MqttConfig;
use zero_rs_mqtt::codec::{Connack, Connect, Packet, ReturnCode};
use zr_gateway::{Budget, Carrier};

/// A CONNECT with a password of `len` bytes.
fn connect_with_password(len: usize) -> Packet {
    Packet::Connect(Connect {
        username: Some(text("device-7")),
        password: Some(Bytes::from(vec![b'p'; len])),
        ..connect()
    })
}

#[test]
fn a_first_packet_that_is_not_connect_is_turned_away_at_its_first_byte() {
    // PUBLISH at QoS 0 and 1, PUBACK, SUBSCRIBE, UNSUBSCRIBE, PINGREQ and
    // DISCONNECT, and the four packets only a server sends.
    for first in [
        0x30u8, 0x32, 0x40, 0x82, 0xa2, 0xc0, 0xe0, 0x20, 0x90, 0xb0, 0xd0,
    ] {
        let mut h = Harness::new(MqttConfig::default());
        h.write(&[first]);
        h.assert_closed("first packet is not CONNECT");
        assert_eq!(h.read(), [], "{first:#04x}");
    }
}

#[test]
fn nothing_of_a_first_packet_that_is_not_connect_is_held() {
    let mut h = Harness::new(MqttConfig::default());
    h.gateway.budget = Budget::new(1 << 20);
    // A PUBLISH that promises 16,383 bytes and brings a thousand of them.
    let mut bytes = vec![0x30, 0xff, 0x7f];
    bytes.extend_from_slice(&[b'x'; 1000]);
    h.write(&bytes);
    h.assert_closed("first packet is not CONNECT");
    assert_eq!(h.gateway.budget.used(), 0);
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn the_password_a_client_connects_with_is_charged_while_the_connection_lives() {
    let mut h = Harness::new(MqttConfig::default());
    h.gateway.budget = Budget::new(1 << 20);
    h.send(&connect_with_password(5000));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    // Kept to be the credential of every message, and counted for it.
    let used = h.gateway.budget.used();
    assert!(used >= 5000, "{used} bytes charged");
    h.send(&Packet::Disconnect);
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
    assert_eq!(h.gateway.budget.used(), 0);
}

#[test]
fn a_password_the_budget_has_no_room_for_is_refused_at_connect() {
    let mut h = Harness::new(MqttConfig::default());
    h.gateway.budget = Budget::new(4096);
    h.send(&connect_with_password(5000));
    assert_eq!(
        h.packets(),
        [Packet::Connack(Connack {
            session_present: false,
            code: ReturnCode::ServerUnavailable,
        })]
    );
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
    assert_eq!(h.closed(), None);
    assert_eq!(h.gateway.budget.used(), 0);
}
