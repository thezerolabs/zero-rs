//! Truncated, shredded and hostile input. The carrier never panics, sends
//! nothing but whole packets, and never keeps a connection without a
//! deadline it will act on.

mod support;

use std::collections::BTreeSet;

use support::{
    Harness, Rng, SECOND, accepted, connect, decode_all, encoded, publish, publish1, refused,
    rejected, subscribe, subscribed, text, unsubscribe,
};
use zero_rs_mqtt::MqttConfig;
use zero_rs_mqtt::codec::{Connect, Packet, encode};
use zr_core::RefusalCode;
use zr_gateway::testing::MemConn;
use zr_gateway::{
    Carrier, ConnEvent, ConnInfo, Connection, Kind, Message, Read, Reply, StreamError, StreamId,
    StreamKind,
};

/// A session that uses every kind of packet a client sends, without its
/// DISCONNECT.
fn session() -> Vec<u8> {
    let packets = [
        Packet::Connect(Connect {
            username: Some(text("device-7")),
            password: Some(text("s3cret")),
            ..connect()
        }),
        subscribe(1, &[("t/room", 1), ("t/+", 0), ("t/lobby", 2)]),
        publish("c/pay/acct", "one"),
        publish1("c/pay/acct/order-1", 2, "two"),
        publish1("s/typing/room", 3, "three"),
        Packet::Pingreq,
        Packet::Puback { packet_id: 9 },
        publish1("c/pay/acct/0123456789abcdef0123456789abcdef", 4, "four"),
        unsubscribe(5, &["t/room", "t/nothing"]),
    ];
    let mut bytes = Vec::new();
    for packet in &packets {
        encode(packet, &mut bytes).unwrap();
    }
    bytes
}

/// Runs a session fed in the pieces given: the requests, then every answer,
/// then DISCONNECT. Returns what the gateway was handed and what the client
/// was sent.
fn run(pieces: &[&[u8]]) -> (Vec<Message>, Vec<u8>) {
    let mut h = Harness::new(MqttConfig::default());
    for piece in pieces {
        h.write(piece);
    }
    let messages = h.answer_all();
    for byte in encoded(&Packet::Disconnect) {
        h.write(&[byte]);
    }
    assert!(h.carrier.is_done());
    (messages, h.read())
}

/// Lets the carrier's deadlines pass with the client silent, and checks that
/// the connection ends. Only a client that asked for no keep-alive is waited
/// for without limit, and only until it goes away.
fn end(h: &mut Harness) {
    h.follow_timer();
    if !h.carrier.is_done() {
        h.client.finish(StreamId::SINGLE).unwrap();
        h.drive();
    }
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
}

#[test]
fn a_session_is_the_same_however_it_is_cut() {
    let bytes = session();
    let (messages, output) = run(&[&bytes]);
    assert_eq!(messages.len(), 7);
    assert_eq!(decode_all(&output).len(), 7);

    // One byte for each call to `drive`.
    let single: Vec<&[u8]> = bytes.chunks(1).collect();
    assert_eq!(run(&single), (messages.clone(), output.clone()));

    // In two pieces, cut at every place.
    for cut in 0..=bytes.len() {
        let (a, b) = bytes.split_at(cut);
        let pieces: Vec<&[u8]> = [a, b].into_iter().filter(|p| !p.is_empty()).collect();
        assert_eq!(run(&pieces), (messages.clone(), output.clone()), "{cut}");
    }

    // In pieces of uneven sizes.
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for _ in 0..200 {
        let mut pieces = Vec::new();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let (piece, more) = rest.split_at((1 + rng.below(40)).min(rest.len()));
            pieces.push(piece);
            rest = more;
        }
        assert_eq!(run(&pieces), (messages.clone(), output.clone()));
    }
}

#[test]
fn every_truncation_of_a_session_ends_when_the_client_does() {
    let mut bytes = session();
    let (full, _) = run(&[&bytes]);
    encode(&Packet::Disconnect, &mut bytes).unwrap();
    for cut in 0..=bytes.len() {
        let mut h = Harness::new(MqttConfig::default());
        h.write(&bytes[..cut]);
        let messages = h.answer_all();
        // Whatever was understood is the start of the whole session.
        assert!(full.starts_with(&messages), "cut at {cut}");
        h.client.finish(StreamId::SINGLE).unwrap();
        h.drive();
        assert!(h.carrier.is_done(), "cut at {cut}");
        assert_eq!(h.carrier.next_timeout(), None);
        assert_eq!(h.closed(), None, "cut at {cut}");
        // Nothing but whole packets was sent.
        let output = h.read();
        decode_all(&output);
        assert!(h.gateway.messages.is_empty());
    }
}

#[test]
fn every_truncation_of_a_session_runs_into_a_deadline() {
    let mut bytes = session();
    encode(&Packet::Disconnect, &mut bytes).unwrap();
    for cut in 0..bytes.len() {
        // A packet may stall for longer here than the keep-alive allows
        // silence, so the keep-alive is what ends a session cut inside
        // one.
        let config = MqttConfig {
            write_timeout: 60 * SECOND,
            ..MqttConfig::default()
        };
        let mut h = Harness::new(config);
        h.write(&bytes[..cut]);
        h.answer_all();
        assert!(!h.carrier.is_done(), "cut at {cut}");
        // The client says nothing more.
        h.follow_timer();
        assert!(h.carrier.is_done(), "cut at {cut}");
        let (code, why) = h.closed().expect("closed");
        assert_eq!(code, 1);
        assert!(
            why == "no CONNECT in time" || why == "keep-alive timeout",
            "cut at {cut}: {why}"
        );
        decode_all(&h.read());
    }
}

#[test]
fn garbage_never_panics_and_never_stays() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..4000 {
        let config = MqttConfig {
            max_packet: 96,
            ..MqttConfig::default()
        };
        let mut h = Harness::new(config);
        if round % 2 == 0 {
            h.send(&Packet::Connect(connect()));
        }
        let len = rng.below(160);
        let garbage: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let mut rest = &garbage[..];
        while !rest.is_empty() && !h.carrier.is_done() {
            let (piece, more) = rest.split_at((1 + rng.below(24)).min(rest.len()));
            h.write(piece);
            h.answer_all();
            rest = more;
        }
        decode_all(&h.read());
        end(&mut h);
    }
}

#[test]
fn a_damaged_session_never_panics_and_never_stays() {
    let mut whole = session();
    encode(&Packet::Disconnect, &mut whole).unwrap();
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..4000 {
        let mut bytes = whole.clone();
        for _ in 0..1 + rng.below(3) {
            let at = rng.below(bytes.len());
            match rng.below(4) {
                0 => bytes[at] = rng.next() as u8,
                1 => bytes[at] ^= 1 << rng.below(8),
                2 => {
                    bytes.remove(at);
                }
                _ => bytes.insert(at, rng.next() as u8),
            }
        }
        let mut h = Harness::new(MqttConfig::default());
        let mut rest = &bytes[..];
        while !rest.is_empty() && !h.carrier.is_done() {
            let (piece, more) = rest.split_at((1 + rng.below(48)).min(rest.len()));
            h.write(piece);
            h.answer_all();
            rest = more;
        }
        decode_all(&h.read());
        end(&mut h);
        decode_all(&h.read());
    }
}

#[test]
fn a_packet_may_be_exactly_as_long_as_the_limit() {
    let config = MqttConfig {
        max_packet: 4096,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config.clone());
    let fits = publish("c/pay/acct", &"x".repeat(4081));
    assert_eq!(encoded(&fits).len(), 4096);
    h.send(&fits);
    assert_eq!(h.gateway.take()[0].payload.len(), 4081);
    assert!(!h.carrier.is_done());

    let mut h = Harness::connected(config);
    h.send(&publish("c/pay/acct", &"x".repeat(4082)));
    h.assert_closed("packet too large");
    assert!(h.gateway.messages.is_empty());
}

#[test]
fn a_header_that_promises_a_large_packet_is_waited_for_and_no_more() {
    // A packet may stall for longer here than the keep-alive allows
    // silence, so the keep-alive is what ends the wait.
    let config = MqttConfig {
        write_timeout: 60 * SECOND,
        ..MqttConfig::default()
    };
    let mut h = Harness::connected(config);
    // A PUBLISH of just under a mebibyte, of which only the start arrives.
    h.write(&[0x30, 0xf0, 0xff, 0x3f, 0x00, 0x0a]);
    assert!(!h.carrier.is_done());
    assert!(h.gateway.messages.is_empty());
    h.follow_timer();
    h.assert_closed("keep-alive timeout");
}

#[test]
fn one_subscribe_cannot_ask_for_more_than_a_connection_may_hold() {
    let filters: Vec<String> = (0..10_000).map(|i| format!("t/key-{i}")).collect();
    let requests: Vec<(&str, u8)> = filters.iter().map(|f| (f.as_str(), 1)).collect();

    // As many as a connection may hold, in one packet: every one is made
    // and granted.
    let mut h = Harness::connected(MqttConfig::default());
    h.client.set_window(1 << 20);
    h.send(&subscribe(1, &requests[..256]));
    assert_eq!(h.gateway.messages.len(), 256);
    h.answer_all();
    let packets = h.packets();
    let [Packet::Suback(suback)] = &packets[..] else {
        panic!("not one SUBACK: {} packets", packets.len());
    };
    assert_eq!(suback.codes.len(), 256);
    assert!(suback.codes.iter().all(|&code| code == 1));
    assert!(!h.carrier.is_done());

    // Ten thousand: the packet is refused whole, where its first filter
    // too many begins. No subscription is made, no list of ten thousand
    // codes is built to answer it, and the connection is closed.
    let mut h = Harness::connected(MqttConfig::default());
    h.client.set_window(1 << 20);
    h.send(&subscribe(1, &requests));
    h.assert_closed("too many topic filters in one packet");
    assert!(h.gateway.messages.is_empty());
    assert_eq!(h.read(), []);
}

/// What a client is still owed.
#[derive(Default)]
struct Owed {
    pubacks: BTreeSet<u16>,
    subacks: BTreeSet<u16>,
    unsubacks: BTreeSet<u16>,
    pings: usize,
    /// The identifiers of the pushes sent at QoS 1, none of which the
    /// client acknowledges.
    pushes: BTreeSet<u16>,
}

impl Owed {
    /// Takes what the server sent off what is owed. Everything it sends
    /// must be owed, or be a push.
    fn settle(&mut self, packets: Vec<Packet>) {
        for packet in packets {
            match packet {
                Packet::Puback { packet_id } => assert!(self.pubacks.remove(&packet_id)),
                Packet::Suback(suback) => assert!(self.subacks.remove(&suback.packet_id)),
                Packet::Unsuback { packet_id } => assert!(self.unsubacks.remove(&packet_id)),
                Packet::Pingresp => {
                    assert!(self.pings > 0);
                    self.pings -= 1;
                }
                Packet::Publish(publish) => {
                    assert!(publish.topic.starts_with(b"t/key-"));
                    // One at QoS 1 has an identifier of its own.
                    if let Some(packet_id) = publish.packet_id {
                        assert!(self.pushes.insert(packet_id));
                    }
                }
                other => panic!("the server sent {other:?}"),
            }
        }
    }

    fn nothing(&self) -> bool {
        self.pubacks.is_empty()
            && self.subacks.is_empty()
            && self.unsubacks.is_empty()
            && self.pings == 0
    }
}

/// Answers a message the way an application in a changeable mood would.
fn answer(h: &mut Harness, message: &Message, rng: &mut Rng) {
    let reply = match message.kind {
        Kind::Command if rng.below(4) == 0 => rejected(),
        Kind::Command => accepted(),
        Kind::Signal => Reply::Signalled,
        Kind::Subscribe if rng.below(3) == 0 => refused(RefusalCode::Overloaded),
        Kind::Subscribe => subscribed(),
        Kind::Unsubscribe => Reply::Unsubscribed,
        Kind::WaitDurable | Kind::Boundaries => panic!("a {:?} from MQTT", message.kind),
        Kind::Query => panic!("a query from MQTT"),
        _ => panic!("a {:?} from MQTT", message.kind),
    };
    let subscription = message.kind == Kind::Subscribe && matches!(reply, Reply::Subscribed { .. });
    h.deliver(message.request, reply);
    if subscription && rng.below(2) == 0 {
        let key = String::from_utf8_lossy(&message.key).into_owned();
        h.deliver(message.request, support::push(&key, "pushed"));
    }
}

#[test]
fn random_traffic_gets_every_answer_it_is_owed() {
    let mut rng = Rng(0x0dd0_5eed_cafe_f00d);
    for _ in 0..300 {
        let config = MqttConfig {
            max_inflight: 3,
            max_subscriptions: 3,
            max_pending_subscribes: 2,
            ..MqttConfig::default()
        };
        let mut h = Harness::connected(config);
        let mut owed = Owed::default();
        let mut waiting: Vec<Message> = Vec::new();
        let mut next_id = 0u16;
        for _ in 0..80 {
            next_id += 1;
            let key = format!("key-{}", rng.below(5));
            match rng.below(8) {
                0 => h.send(&publish(&format!("c/pay/{key}"), "x")),
                1 | 2 => {
                    owed.pubacks.insert(next_id);
                    let topic = if rng.below(2) == 0 {
                        format!("c/pay/{key}/idem-{next_id}")
                    } else {
                        format!("s/typing/{key}")
                    };
                    h.send(&publish1(&topic, next_id, "x"));
                }
                3 => {
                    owed.subacks.insert(next_id);
                    let other = format!("t/key-{}", rng.below(5));
                    let filter = format!("t/{key}");
                    let requests = [(filter.as_str(), 1), ("t/#", 0), (other.as_str(), 0)];
                    h.send(&subscribe(next_id, &requests));
                }
                4 => {
                    owed.unsubacks.insert(next_id);
                    let filter = format!("t/{key}");
                    h.send(&unsubscribe(next_id, &[filter.as_str()]));
                }
                5 => {
                    owed.pings += 1;
                    h.send(&Packet::Pingreq);
                }
                _ => {
                    if !waiting.is_empty() {
                        let message = waiting.remove(rng.below(waiting.len()));
                        answer(&mut h, &message, &mut rng);
                    }
                }
            }
            waiting.extend(h.gateway.take());
            owed.settle(h.packets());
            assert!(!h.carrier.is_done());
        }
        // Once the application has answered everything, so has the carrier.
        while !waiting.is_empty() {
            let message = waiting.remove(rng.below(waiting.len()));
            answer(&mut h, &message, &mut rng);
            waiting.extend(h.gateway.take());
        }
        owed.settle(h.packets());
        assert!(owed.nothing());
        assert!(!h.carrier.is_done());
        h.send(&Packet::Disconnect);
        assert!(h.carrier.is_done());
    }
}

/// A connection that does not keep its word: every read says it brought
/// data, and brings none. Everything else is the connection underneath.
struct EmptyReads<'a>(&'a mut MemConn);

impl Connection for EmptyReads<'_> {
    fn info(&self) -> &ConnInfo {
        self.0.info()
    }

    fn is_multi_stream(&self) -> bool {
        self.0.is_multi_stream()
    }

    fn in_early_data(&self) -> bool {
        self.0.in_early_data()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.0.poll_event()
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.0.open(kind)
    }

    fn read(&mut self, _stream: StreamId, _buf: &mut [u8]) -> Result<Read, StreamError> {
        Ok(Read::Data(0))
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        self.0.write(stream, data)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.0.finish(stream)
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.0.reset(stream, code)
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.0.stop(stream, code)
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.0.close(code, reason)
    }
}

#[test]
fn a_read_of_no_bytes_does_not_hold_the_carrier_up() {
    let mut h = Harness::new(MqttConfig::default());
    h.client
        .write_all(StreamId::SINGLE, &encoded(&Packet::Connect(connect())));
    // The connection says there is something to read and hands over
    // nothing. The carrier comes back all the same.
    h.carrier
        .drive(&mut EmptyReads(&mut h.server), &mut h.gateway, h.now);
    assert!(!h.carrier.is_done());
    assert!(h.gateway.messages.is_empty());
    assert!(h.read().is_empty());
    // And the time for CONNECT runs out as it would on any connection.
    assert_eq!(h.carrier.next_timeout(), Some(10 * SECOND));
    h.now = 10 * SECOND;
    h.carrier
        .drive(&mut EmptyReads(&mut h.server), &mut h.gateway, h.now);
    h.assert_closed("no CONNECT in time");
}
