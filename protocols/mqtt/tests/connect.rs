//! What a client does first: a CONNECT, and nothing is held for a client
//! that starts with anything else. What it connects with is counted like
//! everything else the carrier holds for it, and where a credential is
//! required, it is judged before the client is let in.

mod support;

use bytes::Bytes;
use support::{
    CONNACK_ACCEPTED, Harness, Tail, connect, encoded, publish, refusal, subscribe, text,
};
use zero_rs_mqtt::codec::{Connack, Connect, Packet, ReturnCode};
use zero_rs_mqtt::{CONNECT_NAME, MqttConfig};
use zr_core::RefusalCode;
use zr_gateway::{Budget, Carrier, Kind};

/// The settings of a listener that requires a credential.
fn requiring() -> MqttConfig {
    MqttConfig {
        require_credential: true,
        ..MqttConfig::default()
    }
}

/// A CONNECT with the password given.
fn connect_with(password: &'static [u8]) -> Packet {
    Packet::Connect(Connect {
        username: Some(text("device-7")),
        password: Some(Bytes::from_static(password)),
        ..connect()
    })
}

/// The CONNACK that refuses with `code`.
fn connack(code: ReturnCode) -> Packet {
    Packet::Connack(Connack {
        session_present: false,
        code,
    })
}

/// Checks that the carrier answered with the CONNACK that refuses with
/// `code` and ended the connection cleanly, with nothing left charged.
fn assert_refused(h: &mut Harness, code: ReturnCode) {
    assert_eq!(h.packets(), [connack(code)]);
    assert_eq!(h.tail(), Tail::Ended);
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    assert_eq!(h.closed(), None);
    assert_eq!(h.gateway.budget.used(), 0);
    assert!(h.gateway.messages.is_empty());
}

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

#[test]
fn a_first_byte_that_starts_no_packet_is_refused_as_that() {
    for (first, why) in [
        (0x00u8, "reserved packet type"),
        (0xf0, "reserved packet type"),
        (0x38, "wrong flags for the packet type"),
        (0x80, "wrong flags for the packet type"),
        (0x34, "QoS 2 is not supported"),
        (0x62, "QoS 2 is not supported"),
        // A CONNECT is known by its type, and held to its flags.
        (0x11, "wrong flags for the packet type"),
    ] {
        let mut h = Harness::new(MqttConfig::default());
        h.write(&[first]);
        h.assert_closed(why);
    }
}

#[test]
fn a_connect_that_comes_a_byte_at_a_time_is_still_a_connect() {
    let mut h = Harness::new(MqttConfig::default());
    // Only its first byte is looked at for the type: the second, its
    // length, has the type bits of another packet.
    let bytes = encoded(&connect_with(b"s3cret"));
    assert_ne!(bytes[1] >> 4, 1);
    for byte in bytes {
        assert!(!h.carrier.is_done());
        h.write(&[byte]);
    }
    assert_eq!(h.read(), CONNACK_ACCEPTED);
}

#[test]
fn a_bad_credential_is_refused_at_connect_where_one_is_required() {
    let mut h = Harness::new(requiring());
    h.gateway.budget = Budget::new(1 << 20);
    h.gateway
        .judging
        .push_back(refusal(RefusalCode::Unauthorized));
    h.send(&connect_with(b"wrong"));
    assert_refused(&mut h, ReturnCode::BadUserNameOrPassword);
    // The gateway was asked, and that was all.
    assert!(h.gateway.judging.is_empty());
    assert!(h.gateway.judged.is_empty());
}

#[test]
fn a_credential_the_gateway_accepts_connects_where_one_is_required() {
    let mut h = Harness::new(requiring());
    h.send(&connect_with(b"s3cret\x00\xff"));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert!(!h.carrier.is_done());
    // Judged as a query under the carrier's reserved name, and sent
    // nowhere.
    assert_eq!(h.gateway.judged.len(), 1);
    let judged = &h.gateway.judged[0];
    assert_eq!(judged.kind, Kind::Query);
    assert_eq!(judged.name, CONNECT_NAME.as_bytes());
    assert_eq!(judged.credential, &b"s3cret\x00\xff"[..]);
    assert!(judged.key.is_empty() && judged.payload.is_empty());
    assert!(!judged.early);
    assert!(h.gateway.messages.is_empty());
    // What follows is judged message by message, as it was.
    h.send(&publish("c/pay/acct", "x"));
    assert_eq!(h.gateway.messages.len(), 1);
    assert_eq!(h.gateway.messages[0].credential, &b"s3cret\x00\xff"[..]);
    assert_eq!(h.gateway.judged.len(), 1);
}

#[test]
fn a_connect_in_early_data_is_judged_as_early() {
    let mut h = Harness::new(requiring());
    h.server.set_early(true);
    h.send(&connect_with(b"s3cret"));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    assert!(h.gateway.judged[0].early);
}

#[test]
fn a_connect_with_no_password_is_refused_where_a_credential_is_required() {
    for connect in [
        connect(),
        Connect {
            username: Some(text("device-7")),
            ..connect()
        },
        Connect {
            username: Some(text("device-7")),
            password: Some(Bytes::new()),
            ..connect()
        },
    ] {
        let mut h = Harness::new(requiring());
        h.send(&Packet::Connect(connect));
        assert_refused(&mut h, ReturnCode::BadUserNameOrPassword);
        // There was nothing to ask the gateway about.
        assert!(h.gateway.judged.is_empty());
    }
}

#[test]
fn each_refusal_of_a_connect_has_its_return_code() {
    use RefusalCode::*;
    use ReturnCode::{BadUserNameOrPassword, NotAuthorized, ServerUnavailable};
    for (refused, code) in [
        // The credential, as it stands, was not accepted.
        (Unauthorized, BadUserNameOrPassword),
        (TooLarge, BadUserNameOrPassword),
        (BadMessage, BadUserNameOrPassword),
        // Refused for good, whatever is presented.
        (Forbidden, NotAuthorized),
        (Unsupported, NotAuthorized),
        (NotFound, NotAuthorized),
        // Refused for now.
        (Overloaded, ServerUnavailable),
        (Stopped, ServerUnavailable),
        (TooEarly, ServerUnavailable),
        (RateLimited, ServerUnavailable),
        (ShuttingDown, ServerUnavailable),
        (Internal, ServerUnavailable),
        (NotLeader, ServerUnavailable),
        (Unknown, ServerUnavailable),
    ] {
        let mut h = Harness::new(requiring());
        h.gateway.judging.push_back(refusal(refused));
        h.send(&connect_with(b"s3cret"));
        assert_refused(&mut h, code);
    }
}

#[test]
fn where_no_credential_is_required_a_connect_is_not_judged() {
    let mut h = Harness::new(MqttConfig::default());
    h.gateway
        .refuse
        .push_back(refusal(RefusalCode::Unauthorized));
    h.send(&connect_with(b"wrong"));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    // Nobody asked: the refusal is still waiting, for the first message.
    assert_eq!(h.gateway.refuse.len(), 1);
    assert!(h.gateway.judged.is_empty());
    h.send(&publish("c/pay/acct", "x"));
    h.assert_closed("message refused");
}

#[test]
fn a_password_the_gateway_finds_too_long_is_refused_at_connect() {
    let mut h = Harness::new(requiring());
    h.gateway.budget = Budget::new(1 << 20);
    h.gateway.judging.push_back(refusal(RefusalCode::TooLarge));
    h.send(&connect_with_password(60_000));
    assert_refused(&mut h, ReturnCode::BadUserNameOrPassword);
}

/// A CONNECT for a session that lasts as long as its connection, with a
/// client identifier of `len` bytes.
fn clean_with_identifier(len: usize) -> Packet {
    Packet::Connect(Connect {
        client_id: Bytes::from(vec![b'i'; len]),
        ..connect()
    })
}

/// The 256 longest filters a client may hold: `t/` and a 1,024-byte key.
fn longest_filters() -> Vec<String> {
    (0..256).map(|n| format!("t/{n:0>1024}")).collect()
}

/// Subscribes to `filters`, sixteen to a packet, and answers each
/// subscribe as an application that agrees would, while the connection
/// lasts. Returns how many SUBSCRIBE packets were sent.
fn subscribe_all(h: &mut Harness, filters: &[String]) -> usize {
    let mut sent = 0;
    for (n, chunk) in filters.chunks(16).enumerate() {
        if h.carrier.is_done() {
            break;
        }
        let wanted: Vec<(&str, u8)> = chunk.iter().map(|filter| (filter.as_str(), 0)).collect();
        h.send(&subscribe(n as u16 + 1, &wanted));
        h.answer_all();
        sent += 1;
    }
    sent
}

#[test]
fn a_clean_sessions_identifier_and_filters_are_charged_while_the_connection_lives() {
    let mut h = Harness::new(MqttConfig::default());
    h.client.set_window(1 << 20);
    h.gateway.budget = Budget::new(64 << 20);
    h.send(&clean_with_identifier(65_535));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    // The session's name is kept for as long as the connection lives.
    let named = h.gateway.budget.used();
    assert!(named >= 65_535, "{named} bytes charged");
    let filters = longest_filters();
    assert_eq!(subscribe_all(&mut h, &filters), 16);
    h.read();
    assert!(!h.carrier.is_done());
    // And so is each filter it subscribed with.
    let used = h.gateway.budget.used();
    assert!(used >= named + 256 * 1026, "{used} bytes charged");
    h.send(&Packet::Disconnect);
    assert!(h.carrier.is_done());
    assert_eq!(h.gateway.budget.used(), 0);
}

#[test]
fn a_clean_session_the_budget_has_no_room_for_is_refused() {
    // No room for the name of the session.
    let mut h = Harness::new(MqttConfig::default());
    h.client.set_window(1 << 20);
    h.gateway.budget = Budget::new(32 << 10);
    h.send(&clean_with_identifier(65_535));
    assert_refused(&mut h, ReturnCode::ServerUnavailable);
    // Room for the name, and not for every filter: the connection goes.
    let mut h = Harness::new(MqttConfig::default());
    h.client.set_window(1 << 20);
    h.gateway.budget = Budget::new(128 << 10);
    h.send(&clean_with_identifier(65_535));
    assert_eq!(h.read(), CONNACK_ACCEPTED);
    subscribe_all(&mut h, &longest_filters());
    assert!(h.carrier.is_done());
    assert!(h.closed().is_some());
    assert_eq!(h.gateway.budget.used(), 0);
}
