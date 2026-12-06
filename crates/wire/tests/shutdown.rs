//! Graceful shutdown of the native wire carrier: requests already read are
//! answered before the final `GOAWAY`, later requests are refused with
//! `ShuttingDown` without reaching the gateway, and idle or subscription-only
//! connections send `GOAWAY` immediately.

use bytes::Bytes;
use zero_rs_wire::frame::{self, CAP_BATCHES, ClientHello, Direction, FrameDecoder, OutboundBatch};
use zero_rs_wire::{ClientEvent, FrameLimits, PREFACE, WireCarrier, WireConfig};
use zr_core::{BlobRef, Lsn, Nanos, Position, RefusalCode};
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{Carrier, Connection, Message, Outbound, Reply, RequestId, StreamId};

const S: StreamId = StreamId::SINGLE;
const NOW: Nanos = 1_000_000_000_000;

struct Rig {
    client: MemConn,
    server: MemConn,
    carrier: WireCarrier,
    gateway: Recorder,
    decoder: FrameDecoder,
    limits: FrameLimits,
    now: Nanos,
    ended: bool,
}

impl Rig {
    fn open(config: WireConfig) -> Rig {
        let (client, server) = MemConn::pair_single();
        let limits = config.limits();
        let mut rig = Rig {
            client,
            server,
            carrier: WireCarrier::new(config),
            gateway: Recorder::new(),
            decoder: FrameDecoder::new(Direction::ToClient, limits),
            limits,
            now: NOW,
            ended: false,
        };
        rig.send(&PREFACE);
        rig
    }

    fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
    }

    fn send(&mut self, bytes: &[u8]) {
        self.client.write_all(S, bytes);
        self.drive();
    }

    fn deliver(&mut self, request: RequestId, reply: Reply) {
        self.carrier.deliver(
            &mut self.server,
            &mut self.gateway,
            Outbound::new(request, reply),
            self.now,
        );
    }

    fn shutdown(&mut self) -> bool {
        self.carrier
            .shutdown(&mut self.server, &mut self.gateway, self.now)
    }

    fn read(&mut self) -> Vec<ClientEvent> {
        let (bytes, end) = self.client.read_available(S).expect("read failed");
        self.ended |= end;
        let mut input = &bytes[..];
        let mut events = Vec::new();
        while let Some(got) = self.decoder.decode(&mut input).expect("valid server frame") {
            if got.kind == frame::HELLO {
                continue;
            }
            if got.kind == frame::OUTBOUND_BATCH {
                let batch = OutboundBatch::parse(got, &self.limits).expect("valid batch");
                for outbound in batch {
                    events.push(ClientEvent::Outbound(outbound.expect("valid batch entry")));
                }
            } else {
                events.push(ClientEvent::parse(got).expect("valid server payload"));
            }
        }
        events
    }
}

fn cmd(id: RequestId) -> Message {
    Message::command(id, "deposit", "k", "1")
}

fn msg_frame(message: &Message, limits: &FrameLimits) -> Vec<u8> {
    let mut out = Vec::new();
    frame::put_message(&mut out, message, limits.max_frame).unwrap();
    out
}

fn accepted(body: &'static str) -> Reply {
    Reply::Accepted {
        position: Position {
            partition: 0,
            lsn: Lsn(1),
        },
        body: Bytes::from_static(body.as_bytes()),
    }
}

#[test]
fn shutdown_while_idle_or_subscribed_only_sends_goaway_at_once() {
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&msg_frame(&Message::subscribe(1, "k"), &rig.limits));
    assert_eq!(rig.gateway.take().len(), 1);
    rig.deliver(
        1,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(Position::default()),
        },
    );
    let _ = rig.read();
    assert_eq!(rig.carrier.in_flight(), 0);
    assert_eq!(rig.carrier.subscriptions(), 1);

    assert!(rig.shutdown());
    let events = rig.read();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(matches!(
        &events[0],
        ClientEvent::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        }
    ));
    assert!(rig.ended);
    assert!(rig.carrier.is_done());
}

#[test]
fn shutdown_with_in_flight_requests_answers_them_refuses_later_ones_and_ends_with_goaway() {
    let mut rig = Rig::open(WireConfig::default());
    let mut first = Vec::new();
    first.extend_from_slice(&msg_frame(&cmd(1), &rig.limits));
    first.extend_from_slice(&msg_frame(&cmd(2), &rig.limits));
    rig.send(&first);
    assert_eq!(rig.gateway.take().len(), 2);
    assert_eq!(rig.carrier.in_flight(), 2);

    assert!(rig.shutdown());
    assert!(!rig.carrier.is_done());
    assert!(!rig.carrier.is_open());
    // Asking again is a no-op.
    assert!(rig.shutdown());
    assert!(rig.read().is_empty());

    // Later single message, batch, store_blob, load_blob are all refused with
    // ShuttingDown without touching the gateway; pings are still answered.
    let mut later = Vec::new();
    later.extend_from_slice(&msg_frame(&cmd(3), &rig.limits));
    frame::put_message_batch(&mut later, b"", &[cmd(4), cmd(5)], &rig.limits).unwrap();
    frame::put_store_blob(&mut later, 6, b"", b"blob", rig.limits.max_blob_frame).unwrap();
    frame::put_load_blob(
        &mut later,
        7,
        b"",
        &BlobRef {
            hash: [9; 32],
            len: 4,
        },
    )
    .unwrap();
    frame::put_ping(&mut later, b"alive").unwrap();
    rig.send(&later);
    assert!(
        rig.gateway.take().is_empty(),
        "later requests must not reach gateway"
    );
    assert!(rig.gateway.stored.is_empty());
    assert!(rig.gateway.loaded.is_empty());
    assert_eq!(rig.carrier.in_flight(), 2);

    let events = rig.read();
    assert_eq!(events.len(), 6, "{events:?}");
    for (idx, expected_id) in [3u64, 4, 5, 6, 7].into_iter().enumerate() {
        match &events[idx] {
            ClientEvent::Outbound(out) => {
                assert_eq!(out.request, expected_id);
                assert!(matches!(
                    &out.reply,
                    Reply::Refused(r) if r.code == RefusalCode::ShuttingDown
                ));
            }
            other => panic!("expected refusal for {expected_id}, got {other:?}"),
        }
    }
    assert_eq!(events[5], ClientEvent::Pong(Bytes::from_static(b"alive")));
    assert!(!rig.carrier.is_done());

    // In-flight requests 1 and 2 are answered, then GOAWAY follows as the final frame.
    rig.deliver(1, accepted("one"));
    assert!(!rig.carrier.is_done());
    rig.deliver(2, accepted("two"));
    assert!(rig.carrier.is_done());

    let tail = rig.read();
    assert_eq!(tail.len(), 3, "{tail:?}");
    assert_eq!(
        tail[0],
        ClientEvent::Outbound(Outbound::new(1, accepted("one")))
    );
    assert_eq!(
        tail[1],
        ClientEvent::Outbound(Outbound::new(2, accepted("two")))
    );
    assert!(matches!(
        &tail[2],
        ClientEvent::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        }
    ));
    assert!(rig.ended);
}

#[test]
fn shutdown_refuses_kept_request_at_max_in_flight_and_batches_final_replies_before_goaway() {
    let config = WireConfig {
        max_in_flight: 1,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config);
    // Negotiate CAP_BATCHES via ClientHello.
    let mut hello = Vec::new();
    let body = ClientHello {
        version: zero_rs_wire::VERSION,
        capabilities: CAP_BATCHES,
        max_frame: rig.limits.max_frame as u32,
    }
    .encode();
    frame::put_ping(&mut hello, &body).unwrap();
    rig.send(&hello);
    let _ = rig.read();

    // Send 2 requests in one write; with max_in_flight == 1, request 2 stays kept.
    let mut both = Vec::new();
    both.extend_from_slice(&msg_frame(&cmd(1), &rig.limits));
    both.extend_from_slice(&msg_frame(&cmd(2), &rig.limits));
    rig.send(&both);
    assert_eq!(rig.gateway.take().len(), 1);

    assert!(rig.shutdown());
    assert!(rig.gateway.take().is_empty());
    let events = rig.read();
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(matches!(
        &events[0],
        ClientEvent::Outbound(Outbound {
            request: 2,
            reply: Reply::Refused(r),
            ..
        }) if r.code == RefusalCode::ShuttingDown
    ));

    // Answer request 1: reply and GOAWAY flush together even with batching active.
    rig.deliver(1, accepted("ok"));
    assert!(rig.carrier.is_done());
    let tail = rig.read();
    assert_eq!(tail.len(), 2, "{tail:?}");
    assert_eq!(
        tail[0],
        ClientEvent::Outbound(Outbound::new(1, accepted("ok")))
    );
    assert!(matches!(
        &tail[1],
        ClientEvent::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        }
    ));
    assert!(rig.ended);
}

#[test]
fn shutdown_keeps_draining_if_client_ends_stream_mid_frame() {
    let mut rig = Rig::open(WireConfig::default());
    rig.send(&msg_frame(&cmd(1), &rig.limits));
    assert_eq!(rig.gateway.take().len(), 1);
    assert!(rig.shutdown());

    // Client sends a partial frame and closes its write half.
    rig.client.write_all(S, &[20, 0, 0, 0, frame::MESSAGE, 0]);
    rig.client.finish(S).unwrap();
    rig.drive();
    assert!(!rig.carrier.is_done());

    rig.deliver(1, accepted("survived"));
    assert!(rig.carrier.is_done());
    let tail = rig.read();
    assert_eq!(tail.len(), 2, "{tail:?}");
    assert_eq!(
        tail[0],
        ClientEvent::Outbound(Outbound::new(1, accepted("survived")))
    );
    assert!(matches!(
        &tail[1],
        ClientEvent::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        }
    ));
    assert!(rig.ended);
}
