//! A SUBSCRIBE or an UNSUBSCRIBE names no more topic filters than a
//! connection may hold subscriptions. One that names more is refused where
//! the first filter too many begins, and nothing after that is looked at.

mod support;

use support::{Harness, suback, subscribe, unsubscribe};
use zero_rs_mqtt::MqttConfig;
use zero_rs_mqtt::codec::Packet;
use zr_gateway::Carrier;

/// Why a connection is closed for a packet with too many filters.
const TOO_MANY: &str = "too many topic filters in one packet";

/// The filters `t/key-0`, `t/key-1` and so on, `n` of them.
fn filters(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("t/key-{i}")).collect()
}

/// A packet from its first byte and its body.
fn raw(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    let mut len = body.len();
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

/// The body of a SUBSCRIBE with packet identifier 1 that asks for each of
/// `filters` at QoS 1.
fn subscribe_body(filters: &[String]) -> Vec<u8> {
    let mut body = vec![0, 1];
    for filter in filters {
        body.extend_from_slice(&(filter.len() as u16).to_be_bytes());
        body.extend_from_slice(filter.as_bytes());
        body.push(1);
    }
    body
}

#[test]
fn a_subscribe_with_one_filter_too_many_closes_the_connection() {
    let mut h = Harness::connected(MqttConfig::default());
    let names = filters(257);
    let requests: Vec<(&str, u8)> = names.iter().map(|f| (f.as_str(), 1)).collect();
    h.send(&subscribe(1, &requests));
    h.assert_closed(TOO_MANY);
    // No SUBACK, and the gateway was asked for nothing.
    assert_eq!(h.read(), []);
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn an_unsubscribe_with_one_filter_too_many_closes_the_connection() {
    let mut h = Harness::connected(MqttConfig::default());
    let names = filters(257);
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    h.send(&unsubscribe(1, &names));
    h.assert_closed(TOO_MANY);
    assert_eq!(h.read(), []);
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn as_many_filters_as_a_connection_may_hold_are_served() {
    let config = MqttConfig {
        max_subscriptions: 3,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config.clone());
    h.send(&subscribe(1, &[("t/a", 0), ("t/b", 1), ("t/c", 0)]));
    assert_eq!(h.gateway.messages.len(), 3);
    h.answer_all();
    assert_eq!(h.packets(), [suback(1, &[0, 1, 0])]);
    h.send(&unsubscribe(2, &["t/a", "t/b", "t/c"]));
    assert_eq!(h.packets(), [Packet::Unsuback { packet_id: 2 }]);
    assert!(!h.carrier.is_done());

    // One more in either packet, and the connection is closed.
    let mut h = Harness::connected(config.clone());
    h.send(&subscribe(
        1,
        &[("t/a", 0), ("t/b", 1), ("t/c", 0), ("t/d", 0)],
    ));
    h.assert_closed(TOO_MANY);
    assert!(h.gateway.messages.is_empty());
    let mut h = Harness::connected(config);
    h.send(&unsubscribe(1, &["t/a", "t/b", "t/c", "t/d"]));
    h.assert_closed(TOO_MANY);
}

#[test]
fn what_follows_the_first_filter_too_many_is_not_looked_at() {
    // After 257 filters, a request for QoS 3, which no packet may hold. A
    // decoder that read on would refuse the packet for that.
    let mut body = subscribe_body(&filters(257));
    body.extend_from_slice(&[0, 3, b't', b'/', b'x', 3]);
    let mut h = Harness::connected(MqttConfig::default());
    h.write(&raw(0x82, &body));
    h.assert_closed(TOO_MANY);

    // The same for an UNSUBSCRIBE, with a filter that is not UTF-8.
    let mut body = vec![0, 1];
    for filter in filters(257) {
        body.extend_from_slice(&(filter.len() as u16).to_be_bytes());
        body.extend_from_slice(filter.as_bytes());
    }
    body.extend_from_slice(&[0, 2, 0xff, 0xfe]);
    let mut h = Harness::connected(MqttConfig::default());
    h.write(&raw(0xa2, &body));
    h.assert_closed(TOO_MANY);
}
