//! A harness for driving the carrier in memory, and the packets and replies
//! to drive it with.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};

use bytes::Bytes;
use zero_rs_mqtt::codec::{
    self, Connect, Decoder, Packet, Publish, Suback, Subscribe, SubscribeRequest, Unsubscribe,
};
use zero_rs_mqtt::{MqttCarrier, MqttConfig};
use zr_core::{BlobRef, Lsn, Nanos, Position, Refusal, RefusalCode, Timestamp};
use zr_gateway::carrier::Judged;
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Budget, Carrier, CloseReason, ConnEvent, Connection, Dispatch, Kind, Message, Outbound, Read,
    Reply, RequestId, StreamId,
};

/// One second, in nanoseconds.
pub const SECOND: Nanos = 1_000_000_000;

/// The CONNACK that accepts a connection.
pub const CONNACK_ACCEPTED: [u8; 4] = [0x20, 0x02, 0x00, 0x00];

/// How the server's side of the stream stands, as the client sees it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tail {
    /// Open: more may come.
    Open,
    /// The server finished its side cleanly.
    Ended,
    /// The connection was closed.
    Closed,
}

/// A gateway that records, as [`Recorder`] does, and judges on its own: a
/// refusal queued in `judging` is for the next message handed over to be
/// judged, and one queued in the recorder's `refuse` for the next message
/// routed. Asked who the sender of a message it let through is, it answers
/// with the recorder's `caller`.
#[derive(Default)]
pub struct Gateway {
    pub recorder: Recorder,
    /// Refusals for the messages handed over to be judged, one per call.
    /// Any other is let through, and recorded in the recorder's `judged`.
    pub judging: VecDeque<Refusal>,
}

impl Deref for Gateway {
    type Target = Recorder;

    fn deref(&self) -> &Recorder {
        &self.recorder
    }
}

impl DerefMut for Gateway {
    fn deref_mut(&mut self) -> &mut Recorder {
        &mut self.recorder
    }
}

impl Dispatch for Gateway {
    fn submit(&mut self, message: Message) -> Result<(), Refusal> {
        self.recorder.submit(message)
    }

    fn judge(&mut self, message: Message) -> Result<(), Refusal> {
        if let Some(refusal) = self.judging.pop_front() {
            return Err(refusal);
        }
        self.recorder.judged.push(message);
        Ok(())
    }

    fn store_blob(&mut self, ask: Message, data: Bytes) -> Result<(), Refusal> {
        self.recorder.store_blob(ask, data)
    }

    fn load_blob(&mut self, ask: Message, blob: BlobRef) -> Result<(), Refusal> {
        self.recorder.load_blob(ask, blob)
    }

    fn drop_subscription(&mut self, request: RequestId) {
        self.recorder.drop_subscription(request);
    }

    fn wall(&self) -> Timestamp {
        self.recorder.wall()
    }

    fn budget(&self) -> &Budget {
        self.recorder.budget()
    }

    /// Judges as `judge` does, and says the sender is the recorder's
    /// `caller`.
    fn judge_caller(&mut self, message: Message) -> Result<Option<Judged>, Refusal> {
        self.judge(message)?;
        Ok(self.recorder.caller.clone())
    }
}

/// A carrier, the two ends of its connection and a gateway that records.
pub struct Harness {
    pub carrier: MqttCarrier,
    pub client: MemConn,
    pub server: MemConn,
    pub gateway: Gateway,
    pub now: Nanos,
    tail: Tail,
    closed: Option<(u64, String)>,
    decoder: Decoder,
}

impl Harness {
    /// A carrier on a new connection. Nothing has been driven yet.
    pub fn new(config: MqttConfig) -> Harness {
        let (client, server) = MemConn::pair_single();
        Harness {
            carrier: MqttCarrier::new(config),
            client,
            server,
            gateway: Gateway::default(),
            now: 0,
            tail: Tail::Open,
            closed: None,
            decoder: Decoder::new(usize::MAX),
        }
    }

    /// A carrier whose client has connected and has read its CONNACK.
    pub fn connected(config: MqttConfig) -> Harness {
        let mut h = Harness::new(config);
        h.send(&Packet::Connect(connect()));
        assert_eq!(h.read(), CONNACK_ACCEPTED);
        h
    }

    /// A carrier whose client has connected and has read its CONNACK, with
    /// what it holds charged to `budget` from the start.
    pub fn connected_within(config: MqttConfig, budget: Budget) -> Harness {
        let mut h = Harness::new(config);
        h.gateway.budget = budget;
        h.send(&Packet::Connect(connect()));
        assert_eq!(h.read(), CONNACK_ACCEPTED);
        h
    }

    /// Drives the carrier at the current time.
    pub fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
    }

    /// Sends bytes from the client and drives the carrier.
    pub fn write(&mut self, bytes: &[u8]) {
        self.client.write_all(StreamId::SINGLE, bytes);
        self.drive();
    }

    /// Sends a packet from the client and drives the carrier.
    pub fn send(&mut self, packet: &Packet) {
        self.write(&encoded(packet));
    }

    /// Hands the carrier a reply.
    pub fn deliver(&mut self, request: RequestId, reply: Reply) {
        let out = Outbound::new(request, reply);
        self.carrier
            .deliver(&mut self.server, &mut self.gateway, out, self.now);
    }

    /// Answers every message the gateway has recorded the way an
    /// application that agrees to everything would, until no more come.
    /// Returns the messages.
    pub fn answer_all(&mut self) -> Vec<Message> {
        let mut answered = Vec::new();
        loop {
            let batch = self.gateway.take();
            if batch.is_empty() {
                return answered;
            }
            for message in batch {
                let reply = match message.kind {
                    Kind::Command => accepted(),
                    Kind::Signal => Reply::Signalled,
                    Kind::Subscribe => subscribed(),
                    Kind::Unsubscribe => Reply::Unsubscribed,
                    Kind::WaitDurable | Kind::Boundaries => refused(RefusalCode::Unsupported),
                    Kind::Query => refused(RefusalCode::Unsupported),
                    _ => refused(RefusalCode::Unsupported),
                };
                self.deliver(message.request, reply);
                answered.push(message);
            }
        }
    }

    /// Everything the server has sent that the client has not read yet.
    pub fn read(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.client.read(StreamId::SINGLE, &mut buf) {
                Ok(Read::Data(n)) => out.extend_from_slice(&buf[..n]),
                Ok(Read::Blocked) => return out,
                Ok(Read::End) => {
                    self.tail = Tail::Ended;
                    return out;
                }
                Err(_) => {
                    self.tail = Tail::Closed;
                    return out;
                }
            }
        }
    }

    /// The packets the server has sent that the client has not read yet.
    pub fn packets(&mut self) -> Vec<Packet> {
        let bytes = self.read();
        let mut packets = Vec::new();
        let mut used = 0;
        while used < bytes.len() {
            let (n, packet) = self
                .decoder
                .decode(&bytes[used..])
                .expect("the server sent something that is not a packet");
            used += n;
            packets.extend(packet);
        }
        packets
    }

    /// How the server's side of the stream stands. Everything sent must have
    /// been read already.
    pub fn tail(&mut self) -> Tail {
        let unread = self.read();
        assert!(unread.is_empty(), "unread output: {unread:02x?}");
        self.tail
    }

    /// The code and reason the server closed the connection with, if it did.
    pub fn closed(&mut self) -> Option<(u64, String)> {
        for event in self.client.events() {
            if let ConnEvent::Closed {
                reason: CloseReason::Peer { code, reason },
            } = event
            {
                self.closed = Some((code, String::from_utf8_lossy(&reason).into_owned()));
            }
        }
        self.closed.clone()
    }

    /// Checks that the carrier gave the connection up for the reason given.
    pub fn assert_closed(&mut self, why: &str) {
        assert_eq!(self.closed(), Some((1, why.to_string())));
        assert!(self.carrier.is_done());
        assert_eq!(self.carrier.next_timeout(), None);
    }

    /// Calls `drive` whenever the carrier asks for it, with nothing else
    /// happening, until it asks no more. Returns how many times that was.
    pub fn follow_timer(&mut self) -> usize {
        let mut rounds = 0;
        while let Some(at) = self.carrier.next_timeout() {
            self.now = self.now.max(at);
            self.drive();
            rounds += 1;
            assert!(rounds < 16, "the timer never runs out");
        }
        rounds
    }
}

/// The bytes of a packet.
pub fn encoded(packet: &Packet) -> Vec<u8> {
    let mut out = Vec::new();
    codec::encode(packet, &mut out).expect("a valid packet");
    out
}

/// The packets in `bytes`, which must hold nothing else.
pub fn decode_all(bytes: &[u8]) -> Vec<Packet> {
    let mut decoder = Decoder::new(usize::MAX);
    let mut packets = Vec::new();
    let mut used = 0;
    while used < bytes.len() {
        let (n, packet) = decoder
            .decode(&bytes[used..])
            .expect("something that is not a packet");
        used += n;
        packets.extend(packet);
    }
    assert!(decoder.is_idle(), "the bytes end inside a packet");
    packets
}

/// Bytes for a piece of text.
pub fn text(s: &str) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

/// A plain CONNECT: clean session, 30 seconds of keep-alive, no password.
pub fn connect() -> Connect {
    Connect {
        clean_session: true,
        keep_alive: 30,
        client_id: text("client-1"),
        will: None,
        username: None,
        password: None,
    }
}

/// The parts of a PUBLISH with QoS 0.
pub fn publish_parts(topic: &str, payload: &str) -> Publish {
    Publish {
        topic: text(topic),
        packet_id: None,
        dup: false,
        retain: false,
        payload: text(payload),
    }
}

/// A PUBLISH with QoS 0.
pub fn publish(topic: &str, payload: &str) -> Packet {
    Packet::Publish(publish_parts(topic, payload))
}

/// A PUBLISH with QoS 1.
pub fn publish1(topic: &str, packet_id: u16, payload: &str) -> Packet {
    Packet::Publish(Publish {
        packet_id: Some(packet_id),
        ..publish_parts(topic, payload)
    })
}

/// A SUBSCRIBE for filters with the QoS asked for each.
pub fn subscribe(packet_id: u16, requests: &[(&str, u8)]) -> Packet {
    let requests = requests
        .iter()
        .map(|&(filter, qos)| SubscribeRequest {
            filter: text(filter),
            qos,
        })
        .collect();
    Packet::Subscribe(Subscribe {
        packet_id,
        requests,
    })
}

/// A SUBACK.
pub fn suback(packet_id: u16, codes: &[u8]) -> Packet {
    Packet::Suback(Suback {
        packet_id,
        codes: codes.to_vec(),
    })
}

/// An UNSUBSCRIBE.
pub fn unsubscribe(packet_id: u16, filters: &[&str]) -> Packet {
    Packet::Unsubscribe(Unsubscribe {
        packet_id,
        filters: filters.iter().map(|filter| text(filter)).collect(),
    })
}

fn position() -> Position {
    Position {
        partition: 3,
        lsn: Lsn(41),
    }
}

/// The reply to a command that was accepted.
pub fn accepted() -> Reply {
    Reply::Accepted {
        position: position(),
        body: Bytes::from_static(b"done"),
    }
}

/// The reply to a command the application turned down.
pub fn rejected() -> Reply {
    Reply::Rejected {
        body: Bytes::from_static(b"no"),
    }
}

/// The reply to a subscribe that worked.
pub fn subscribed() -> Reply {
    Reply::Subscribed {
        mark: zr_core::Mark::whole(position()),
    }
}

/// One item pushed for a subscription to `key`.
pub fn push(key: &str, body: &str) -> Reply {
    Reply::Push {
        topic: text(key),
        place: zr_core::Place::whole(position()),
        body: text(body),
    }
}

/// A refusal.
pub fn refused(code: RefusalCode) -> Reply {
    Reply::Refused(refusal(code))
}

/// The details of a refusal.
pub fn refusal(code: RefusalCode) -> Refusal {
    Refusal::new(code, "said the gateway")
}

/// The refusals that may not be given the next time.
pub const PASSING: [RefusalCode; 8] = [
    RefusalCode::Overloaded,
    RefusalCode::Stopped,
    RefusalCode::TooEarly,
    RefusalCode::RateLimited,
    RefusalCode::ShuttingDown,
    RefusalCode::Internal,
    RefusalCode::NotLeader,
    RefusalCode::Unknown,
];

/// The refusals that would be given every time.
pub const LASTING: [RefusalCode; 6] = [
    RefusalCode::Unauthorized,
    RefusalCode::Forbidden,
    RefusalCode::TooLarge,
    RefusalCode::BadMessage,
    RefusalCode::Unsupported,
    RefusalCode::NotFound,
];

/// A small deterministic generator of pseudo-random numbers.
pub struct Rng(pub u64);

impl Rng {
    /// The next number.
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A number below `n`.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}
