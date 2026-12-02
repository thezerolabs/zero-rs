//! `fuzz_mqtt`: the MQTT 3.1.1 codec and MQTT connections.
//!
//! The first byte picks one of two runs.
//!
//! - The decoder: bytes go in whole and in pieces, and both must give the
//!   same packets and the same error. It uses what it is given, holds no
//!   more than one packet's body within its limit, stays failed after an
//!   error, and each packet it gives, encoded again, decodes the same.
//! - A client on an edge ([`crate::edge`]) speaking to an `MqttCarrier`:
//!   CONNECT with any flags, protocol and fields, PUBLISH at any QoS to
//!   commands, signals and topics of any shape, SUBSCRIBE and UNSUBSCRIBE
//!   with any filters, PUBACK, PINGREQ, DISCONNECT, packets of any type and
//!   flags whose remaining length may be long, padded or a lie, and raw
//!   bytes, among answers, pushes and the clock. The carrier's settings are
//!   the server's, or for some inputs ones small enough to be reached.

use zr_gateway::{Kind, StreamId};
use zr_mqtt::codec::{
    self, Connect, DecodeError, Decoder, Packet, Publish, Subscribe, SubscribeRequest, Unsubscribe,
    Will,
};
use zr_mqtt::{MqttCarrier, MqttConfig};

use crate::edge::{Bounds, Edge, SECOND, Setup, write_answer, write_push};
use crate::input::{Input, Script, split};
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 64,
};

/// What one connection may cost, for each byte of input.
const BOUNDS: Bounds = Bounds {
    drives: Linear {
        base: 400,
        per_unit: 8,
    },
    sent: Linear {
        base: 16_384,
        per_unit: 512,
    },
};

/// Topics a client publishes to: commands with and without an idempotency
/// key, a signal, and ones the binding does not know or must refuse.
const TOPICS: [&str; 12] = [
    "c/pay/acct",
    "c/pay/acct/order-1",
    "s/typing/room",
    "c/pay/acct/0123456789abcdef0123456789abcdef",
    "t/room",
    "c/pay",
    "c//acct",
    "s/typing/room/extra",
    "c/pay/+",
    "#",
    "$SYS/uptime",
    "",
];

/// Filters a client subscribes to: the topics pushes go to, wildcards, and
/// ones that are wrong.
const FILTERS: [&str; 12] = [
    "t/room",
    "t/+",
    "t/#",
    "#",
    "+/+",
    "t/lobby",
    "t/",
    "t/room/x",
    "c/pay/acct",
    "",
    "+",
    "t/ro#",
];

/// Runs one input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        let mut input = Input::new(data);
        if !input.bool() {
            decoder(&mut input);
        } else {
            connection(&mut input, data.len() as u64);
        }
    });
    ALLOCATIONS.check("mqtt allocations", allocations, data.len() as u64);
}

type Decoded = (Vec<Packet>, Option<DecodeError>);

/// Decodes the pieces one after another, as they would arrive.
fn decode_all(max: usize, pieces: &[&[u8]]) -> Decoded {
    let mut decoder = Decoder::new(max);
    let mut packets = Vec::new();
    for piece in pieces {
        let mut rest = *piece;
        loop {
            match decoder.decode(rest) {
                Ok((used, packet)) => {
                    assert!(used <= rest.len(), "used {used} of {} bytes", rest.len());
                    rest = &rest[used..];
                    assert!(
                        decoder.held() <= max,
                        "the decoder holds {} bytes",
                        decoder.held()
                    );
                    match packet {
                        Some(packet) => packets.push(packet),
                        None => {
                            assert!(rest.is_empty(), "{} bytes left unused", rest.len());
                            break;
                        }
                    }
                }
                Err(error) => {
                    assert_eq!(decoder.decode(b"\xc0\x00"), Err(error), "an error stays");
                    return (packets, Some(error));
                }
            }
        }
    }
    (packets, None)
}

fn decoder(input: &mut Input<'_>) {
    let max = match input.u16() {
        0 => codec::MAX_REMAINING_LENGTH + 5,
        n => usize::from(n),
    };
    let pattern = input.u64();
    let bytes = input.rest();
    let whole = decode_all(max, &[bytes]);
    let pieces = decode_all(max, &split(bytes, pattern));
    assert_eq!(whole, pieces, "packets whole and in pieces");
    for packet in whole.0 {
        let mut out = Vec::new();
        codec::encode(&packet, &mut out)
            .unwrap_or_else(|e| panic!("{packet:?} does not encode again: {e:?}"));
        assert!(out.len() <= max, "{packet:?} grew to {} bytes", out.len());
        let (again, error) = decode_all(max, &[&out]);
        assert_eq!(error, None, "{packet:?} encoded again decodes");
        assert_eq!(again, [packet]);
    }
}

/// A packet: the first byte, the remaining length and the body.
fn packet(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    codec::put_remaining_length(body.len(), &mut out).expect("a body of at most 64 KiB");
    out.extend_from_slice(body);
    out
}

/// A string as MQTT writes one: two bytes of length, then the bytes.
fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s);
}

/// One of `list`, or for some inputs any bytes.
fn one_of(input: &mut Input<'_>, list: &[&str]) -> Vec<u8> {
    match list.get(usize::from(input.byte() % 16)) {
        Some(s) => s.as_bytes().to_vec(),
        None => input.piece().to_vec(),
    }
}

/// A CONNECT: the protocol name and level, the flags as they come, the
/// keep-alive, the client identifier, and the will, user name and password
/// its flags ask for.
fn connect(input: &mut Input<'_>) -> Vec<u8> {
    let mut body = Vec::new();
    match input.byte() % 4 {
        0 | 1 => {
            string(&mut body, b"MQTT");
            body.push(4);
        }
        2 => {
            string(&mut body, b"MQTT");
            body.push(input.byte());
        }
        _ => {
            string(&mut body, b"MQIsdp");
            body.push(3);
        }
    }
    let flags = input.byte();
    body.push(flags);
    body.extend_from_slice(&input.u16().to_be_bytes());
    string(&mut body, input.piece());
    if flags & 0x04 != 0 {
        string(&mut body, &one_of(input, &TOPICS));
        string(&mut body, input.piece());
    }
    if flags & 0x80 != 0 {
        string(&mut body, input.piece());
    }
    if flags & 0x40 != 0 {
        string(&mut body, input.piece());
    }
    packet(0x10, &body)
}

/// A PUBLISH: its flags as they come, so any QoS, the topic, the packet
/// identifier its QoS asks for, and the payload.
fn publish(input: &mut Input<'_>) -> Vec<u8> {
    let flags = input.byte() & 0x0f;
    let mut body = Vec::new();
    string(&mut body, &one_of(input, &TOPICS));
    if flags & 0x06 != 0 {
        body.extend_from_slice(&input.u16().to_be_bytes());
    }
    body.extend_from_slice(input.piece());
    packet(0x30 | flags, &body)
}

/// A SUBSCRIBE or UNSUBSCRIBE: the packet identifier and up to seven
/// filters, each with a QoS of any value when subscribing.
fn subscribe(input: &mut Input<'_>, unsubscribe: bool) -> Vec<u8> {
    let mut body = input.u16().to_be_bytes().to_vec();
    for _ in 0..input.byte() % 8 {
        string(&mut body, &one_of(input, &FILTERS));
        if !unsubscribe {
            body.push(input.byte() % 4);
        }
    }
    packet(if unsubscribe { 0xa2 } else { 0x82 }, &body)
}

/// A packet of any type and flags, whose remaining length is the body's,
/// the body's written in more bytes than it needs, or any.
fn raw_packet(input: &mut Input<'_>) -> Vec<u8> {
    let first = input.byte();
    let how = input.byte();
    let body = input.piece();
    let mut out = vec![first];
    match how % 4 {
        0 | 1 => codec::put_remaining_length(body.len(), &mut out).expect("at most 64 KiB"),
        2 => {
            // The length in five bytes, where four are the most allowed.
            let n = body.len();
            out.extend_from_slice(&[
                0x80 | (n & 0x7f) as u8,
                0x80 | ((n >> 7) & 0x7f) as u8,
                0x80 | ((n >> 14) & 0x7f) as u8,
                0x80,
                0x00,
            ]);
        }
        _ => {
            let n = input.u32();
            for i in 0..4 {
                let more = if i < 3 { 0x80 } else { 0 };
                out.push(more | ((n >> (7 * i)) & 0x7f) as u8);
            }
        }
    }
    out.extend_from_slice(body);
    out
}

/// The carrier's settings: the server's, or small ones.
fn config(input: &mut Input<'_>, small: bool) -> MqttConfig {
    if !small {
        return MqttConfig::default();
    }
    MqttConfig {
        max_packet: 16 + usize::from(input.u16() % 4096),
        connect_timeout: SECOND,
        max_inflight: 1 + usize::from(input.byte() % 4),
        max_subscriptions: 1 + usize::from(input.byte() % 4),
        max_pending_subscribes: 1 + usize::from(input.byte() % 4),
        max_pending_output: 64 + usize::from(input.u16()),
        write_timeout: 3 * SECOND,
        ..MqttConfig::default()
    }
}

fn connection(input: &mut Input<'_>, units: u64) {
    let setup = Setup::read(input);
    let small = input.bool();
    let config = config(input, small);
    // The carrier has a table of sessions of its own, which goes with it.
    // The sessions it keeps outlive the connection, charged to the budget.
    let sessions = config.sessions.clone();
    let carrier = MqttCarrier::new(config);
    let mut edge = Edge::new("mqtt", Box::new(carrier), &setup, false, BOUNDS, units);
    edge.keeps(Box::new(move || sessions.kept_bytes()));
    edge.start();
    let s = StreamId::SINGLE;
    while !input.is_empty() {
        let bytes = match input.byte() % 20 {
            op @ 0..=9 => {
                edge.common(op, input);
                continue;
            }
            10 => connect(input),
            11 | 12 => publish(input),
            13 => subscribe(input, false),
            14 => subscribe(input, true),
            15 => packet(0x40, &input.u16().to_be_bytes()),
            16 => {
                if input.bool() {
                    packet(0xc0, &[])
                } else {
                    packet(0xe0, &[])
                }
            }
            17 => raw_packet(input),
            18 => input.piece().to_vec(),
            _ => {
                edge.fin(s);
                continue;
            }
        };
        edge.send(s, &bytes);
    }
    edge.finish();
}

fn text(s: &str) -> bytes::Bytes {
    bytes::Bytes::copy_from_slice(s.as_bytes())
}

/// The packets of a session that uses every kind a client sends, from the
/// carrier's own tests, and the server's packets.
fn packets() -> Vec<Packet> {
    let publish = |topic: &str, packet_id: Option<u16>, payload: &str| {
        Packet::Publish(Publish {
            topic: text(topic),
            packet_id,
            dup: false,
            retain: false,
            payload: text(payload),
        })
    };
    vec![
        Packet::Connect(Connect {
            clean_session: true,
            keep_alive: 30,
            client_id: text("client-1"),
            will: Some(Will {
                topic: text("s/gone/client-1"),
                message: text("bye"),
                qos: 1,
                retain: false,
            }),
            username: Some(text("device-7")),
            password: Some(text("s3cret")),
        }),
        Packet::Subscribe(Subscribe {
            packet_id: 1,
            requests: vec![
                SubscribeRequest {
                    filter: text("t/room"),
                    qos: 1,
                },
                SubscribeRequest {
                    filter: text("t/+"),
                    qos: 0,
                },
                SubscribeRequest {
                    filter: text("t/lobby"),
                    qos: 2,
                },
            ],
        }),
        publish("c/pay/acct", None, "one"),
        publish("c/pay/acct/order-1", Some(2), "two"),
        publish("s/typing/room", Some(3), "three"),
        Packet::Pingreq,
        Packet::Puback { packet_id: 9 },
        publish(
            "c/pay/acct/0123456789abcdef0123456789abcdef",
            Some(4),
            "four",
        ),
        Packet::Unsubscribe(Unsubscribe {
            packet_id: 5,
            filters: vec![text("t/room"), text("t/nothing")],
        }),
    ]
}

/// The inputs the corpus starts from: the session's packets for the
/// decoder, whole and in pieces, and the session sent to the carrier and
/// answered, with the server's settings and small ones, and written from
/// the input packet by packet; and a session kept after its connection.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut session = Vec::new();
    for packet in packets() {
        codec::encode(&packet, &mut session).expect("a packet of the session");
    }
    let mut server = Vec::new();
    for packet in [
        Packet::Connack(codec::Connack {
            session_present: false,
            code: codec::ReturnCode::Accepted,
        }),
        Packet::Suback(codec::Suback {
            packet_id: 1,
            codes: vec![1, 0, codec::SUBACK_FAILURE],
        }),
        Packet::Unsuback { packet_id: 5 },
        Packet::Pingresp,
        Packet::Disconnect,
    ] {
        codec::encode(&packet, &mut server).expect("a packet of the server");
    }
    let mut seeds = vec![
        Script::new()
            .byte(0)
            .u16(0)
            .u64(0x0101_0101_0101_0101)
            .raw(&session)
            .build(),
        Script::new()
            .byte(0)
            .u16(64)
            .u64(0x0307_0102_0b05_0004)
            .raw(&session)
            .build(),
        Script::new()
            .byte(0)
            .u16(0)
            .u64(0x0002_0300_0901_0105)
            .raw(&server)
            .build(),
    ];
    for small in [false, true] {
        let mut script = Script::new();
        script.byte(1).byte(0).byte(u8::from(small));
        if small {
            script.u16(1024).byte(1).byte(1).byte(1).u16(512);
        }
        script.byte(18).piece(&session);
        write_answer(&mut script, Some(Kind::Subscribe), b"");
        write_answer(&mut script, Some(Kind::Subscribe), b"");
        write_answer(&mut script, Some(Kind::Command), b"one");
        write_answer(&mut script, Some(Kind::Command), b"two");
        write_answer(&mut script, Some(Kind::Signal), b"");
        write_push(&mut script, b"news");
        write_answer(&mut script, Some(Kind::Command), b"four");
        write_answer(&mut script, Some(Kind::Unsubscribe), b"");
        script.byte(16).byte(0);
        seeds.push(script.build());
    }
    let mut script = Script::new();
    script.byte(1).byte(0).byte(0);
    script
        .byte(10)
        .byte(0)
        .byte(0xc2)
        .u16(30)
        .piece(b"client-2");
    script.piece(b"device-7").piece(b"s3cret");
    script
        .byte(13)
        .u16(1)
        .byte(2)
        .byte(0)
        .byte(1)
        .byte(1)
        .byte(0);
    write_answer(&mut script, Some(Kind::Subscribe), b"");
    write_push(&mut script, b"pushed");
    script.byte(11).byte(0x02).byte(1).u16(7).piece(b"payload");
    write_answer(&mut script, Some(Kind::Command), b"done");
    script.byte(12).byte(0x00).byte(2).piece(b"typing");
    script.byte(15).u16(1);
    script.byte(14).u16(8).byte(1).byte(0);
    script
        .byte(17)
        .byte(0x30)
        .byte(3)
        .piece(b"\x00\x01ab")
        .u32(0x0fff_ffff);
    script.byte(16).byte(1);
    script.byte(16).byte(0);
    seeds.push(script.build());
    seeds.push(kept_session_seed());
    seeds
}

/// A client whose session is kept, which subscribes and goes away: the
/// session outlives the connection, charged to the budget, until the
/// carrier goes.
fn kept_session_seed() -> Vec<u8> {
    let mut script = Script::new();
    script.byte(1).byte(0).byte(0);
    script
        .byte(10)
        .byte(0)
        .byte(0xc0)
        .u16(30)
        .piece(b"client-3");
    script.piece(b"device-7").piece(b"s3cret");
    script.byte(13).u16(1).byte(1).byte(0).byte(1);
    write_answer(&mut script, Some(Kind::Subscribe), b"");
    script.build()
}

#[cfg(test)]
mod tests {
    use super::{kept_session_seed, run};

    /// The seed of a session kept after its connection runs clean.
    #[test]
    fn a_session_kept_after_its_connection_is_charged_until_the_carrier_goes() {
        run(&kept_session_seed());
    }
}
