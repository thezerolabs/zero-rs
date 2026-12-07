//! Integration tests for partition-affine wire negotiation (`CAP_AFFINE`),
//! `ATTACH` / `ATTACHED` framing, input holding during hand-over, attached
//! inbound limits, older-peer compatibility, and per-connection input pausing.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use bytes::Bytes;
use zero_rs_wire::frame::{
    self, ATTACH, ATTACHED, ATTACHED_MAX_BATCH, ATTACHED_MAX_BATCH_FRAME, ATTACHED_MAX_FRAME,
    Attached, CAP_AFFINE, CAP_PROMISE, CAPABILITIES, ClientFrame, Direction, Frame, FrameDecoder,
    FrameError, FrameLimits, HEADER_LEN, ServerHello,
};
use zero_rs_wire::{
    ClientCodec, ClientConfig, ClientError, ClientEvent, PREFACE, VERSION, WireCarrier, WireConfig,
};
use zr_core::{
    BlobRef, Lsn, Mark, Nanos, PartitionId, Place, Position, Refusal, RefusalCode, Timestamp,
};
use zr_gateway::carrier::AttachedLimits;
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Budget, Carrier, Dispatch, Message, Outbound, Reply, RequestId, StreamId, Transport,
};

const SECOND: Nanos = 1_000_000_000;
const S: StreamId = StreamId::SINGLE;

/// Test `Dispatch` wrapping [`Recorder`] with configurable attach support,
/// partition count, and per-connection input pause hooks.
struct AffineDispatch {
    inner: Recorder,
    supports_attach: bool,
    partitions: Option<u32>,
    attach_requests: Vec<PartitionId>,
    attach_results: VecDeque<Result<(), Refusal>>,
    paused: bool,
    decoded_bytes: usize,
    decoded_frames: usize,
    /// Optional byte ceiling: once `decoded_bytes` reaches this value,
    /// `input_paused()` becomes `true` immediately inside `frame_decoded`.
    pause_after_bytes: Option<usize>,
}

impl AffineDispatch {
    fn new(supports_attach: bool, partitions: Option<u32>) -> Self {
        Self {
            inner: Recorder::new(),
            supports_attach,
            partitions,
            attach_requests: Vec::new(),
            attach_results: VecDeque::new(),
            paused: false,
            decoded_bytes: 0,
            decoded_frames: 0,
            pause_after_bytes: None,
        }
    }

    fn take(&mut self) -> Vec<Message> {
        self.inner.take()
    }
}

impl Dispatch for AffineDispatch {
    fn submit(&mut self, message: Message) -> Result<(), Refusal> {
        self.inner.submit(message)
    }

    fn judge(&mut self, message: Message) -> Result<(), Refusal> {
        self.inner.judge(message)
    }

    fn store_blob(&mut self, ask: Message, data: Bytes) -> Result<(), Refusal> {
        self.inner.store_blob(ask, data)
    }

    fn load_blob(&mut self, ask: Message, blob: BlobRef) -> Result<(), Refusal> {
        self.inner.load_blob(ask, blob)
    }

    fn drop_subscription(&mut self, request: RequestId) {
        self.inner.drop_subscription(request);
    }

    fn wall(&self) -> Timestamp {
        self.inner.wall()
    }

    fn budget(&self) -> &Budget {
        self.inner.budget()
    }

    fn attach(&mut self, partition: PartitionId) -> Result<(), Refusal> {
        self.attach_requests.push(partition);
        if let Some(outcome) = self.attach_results.pop_front() {
            return outcome;
        }
        if self.supports_attach {
            Ok(())
        } else {
            Err(Refusal::new(
                RefusalCode::Unsupported,
                "partition-affine connections are not enabled",
            ))
        }
    }

    fn partitions(&self) -> Option<u32> {
        self.partitions
    }

    fn supports_attach(&self) -> bool {
        self.supports_attach
    }

    fn input_paused(&self) -> bool {
        self.paused
    }

    fn frame_decoded(&mut self, bytes: usize) {
        self.decoded_frames += 1;
        self.decoded_bytes += bytes;
        if let Some(limit) = self.pause_after_bytes
            && self.decoded_bytes >= limit
        {
            self.paused = true;
        }
    }
}

/// Server `WireCarrier` wired over an in-memory single-stream pair.
struct Rig {
    client: MemConn,
    server: MemConn,
    carrier: WireCarrier,
    gateway: AffineDispatch,
    now: Nanos,
    raw: FrameDecoder,
}

impl Rig {
    fn open(config: WireConfig, supports_attach: bool, partitions: Option<u32>) -> Self {
        let (client, server) = MemConn::pair_single();
        client.set_window(2 << 20);
        let wide = FrameLimits {
            max_frame: config.max_frame.max(2 << 20),
            max_blob_frame: config.max_blob_frame.max(2 << 20),
            max_batch_frame: config.max_batch_frame.max(2 << 20),
            max_batch: config.max_batch_messages.max(4096),
        };
        Self {
            client,
            server,
            carrier: WireCarrier::new(config),
            gateway: AffineDispatch::new(supports_attach, partitions),
            now: 1_000 * SECOND,
            raw: FrameDecoder::new(Direction::ToClient, wide),
        }
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        self.client.write_all(S, bytes);
        self.drive();
    }

    fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
    }

    fn deliver(&mut self, out: Outbound) {
        self.carrier
            .deliver(&mut self.server, &mut self.gateway, out, self.now);
        self.drive();
    }

    fn finish_attach(&mut self, outcome: Result<AttachedLimits, RefusalCode>) {
        self.carrier
            .finish_attach(&mut self.server, &mut self.gateway, outcome, self.now);
    }

    fn read_frames(&mut self) -> (Vec<Frame>, bool) {
        let (bytes, eof) = self.client.read_available(S).expect("client read");
        let mut rest = bytes.as_slice();
        let mut out = Vec::new();
        while let Some(frame) = self.raw.decode(&mut rest).expect("valid server frame") {
            out.push(frame);
        }
        assert!(rest.is_empty(), "leftover bytes: {}", rest.len());
        (out, eof)
    }

    fn handshake(&mut self, client_caps: u32) -> ServerHello {
        let mut codec = ClientCodec::asking(ClientConfig::default(), client_caps);
        codec.hello().expect("hello fits");
        self.send_raw(codec.output());
        let (frames, eof) = self.read_frames();
        assert!(!eof, "server closed on hello");
        assert_eq!(frames.len(), 1, "expected single HELLO frame");
        assert_eq!(frames[0].kind, frame::HELLO);
        ServerHello::parse(&frames[0].body).expect("valid ServerHello")
    }
}

fn raw_frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    let len = u32::try_from(1 + body.len()).expect("frame fits u32");
    out.extend_from_slice(&len.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(body);
    out
}

fn assert_unknown_attach_goaway(rig: &mut Rig, label: &str) {
    let (frames, eof) = rig.read_frames();
    assert!(eof, "{label}: connection should close after GOAWAY");
    assert_eq!(frames.len(), 1, "{label}: expected one GOAWAY frame");
    let event = ClientEvent::parse(frames[0].clone()).expect("parse GOAWAY");
    match event {
        ClientEvent::GoAway { code, detail } => {
            assert_eq!(code, RefusalCode::BadMessage, "{label}: {detail}");
            assert!(
                detail.contains("unknown frame type 9"),
                "{label}: unexpected detail {detail:?}"
            );
        }
        other => panic!("{label}: expected GOAWAY, got {other:?}"),
    }
    assert!(rig.carrier.is_done(), "{label}: carrier should be done");
}

fn ok_answer(request: RequestId, partition: PartitionId, body: Bytes) -> Outbound {
    Outbound {
        request,
        reply: Reply::Answer {
            position: Position {
                partition,
                lsn: Lsn(request),
            },
            body,
        },
        promised: None,
    }
}

fn sample_blob() -> BlobRef {
    BlobRef {
        hash: [0x22; 32],
        len: 128,
    }
}

#[test]
fn a_client_that_did_not_name_the_capability_and_sends_attach_is_ended_as_for_any_unknown_type() {
    // (a) Version 2 client without CAP_AFFINE at a CAP_AFFINE-enabled server:
    // both a valid short ATTACH(0) and an oversize 300-byte type-9 frame fail
    // at header decode as unknown frame type 9.
    for (label, payload) in [
        ("short attach without cap", {
            let mut b = Vec::new();
            frame::put_attach(&mut b, 0).unwrap();
            b
        }),
        (
            "300-byte type 9 without cap",
            raw_frame(ATTACH, &[0u8; 300]),
        ),
    ] {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let hello = rig.handshake(0);
        assert_ne!(hello.capabilities & CAP_AFFINE, 0);
        assert!(!rig.carrier.reads_affine());
        rig.send_raw(&payload);
        assert_unknown_attach_goaway(&mut rig, label);
        assert!(rig.gateway.attach_requests.is_empty(), "{label}");
    }

    // (b) Version 2 client asking for CAP_AFFINE at a server with attach off:
    // server omits bit 2 from HELLO and rejects type 9 as unknown.
    {
        let mut rig = Rig::open(WireConfig::default(), false, Some(4));
        let hello = rig.handshake(CAP_AFFINE);
        assert_eq!(hello.capabilities & CAP_AFFINE, 0);
        assert!(!rig.carrier.reads_affine());
        let mut b = Vec::new();
        frame::put_attach(&mut b, 1).unwrap();
        rig.send_raw(&b);
        assert_unknown_attach_goaway(&mut rig, "server without CAP_AFFINE");
        assert!(rig.gateway.attach_requests.is_empty());
    }

    // (c) Version 1 client (no hello) at a CAP_AFFINE-enabled server.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let mut b = PREFACE.to_vec();
        frame::put_attach(&mut b, 0).unwrap();
        rig.send_raw(&b);
        assert_unknown_attach_goaway(&mut rig, "v1 client");
    }

    // (d) ClientCodec without CAP_AFFINE receiving type 9 fails with UnknownType(9).
    {
        let mut codec = ClientCodec::new(ClientConfig::default());
        let raw = raw_frame(ATTACHED, &[0, 0]);
        let mut rest = raw.as_slice();
        assert_eq!(
            codec.receive(&mut rest),
            Err(ClientError::Protocol(FrameError::UnknownType(ATTACHED)))
        );
    }

    // (e) FrameDecoder::with_attach(false) rejects type 9 in both directions.
    for dir in [Direction::ToServer, Direction::ToClient] {
        let mut dec = FrameDecoder::new(dir, FrameLimits::default()).with_attach(false);
        let raw = raw_frame(ATTACH, &[0]);
        let mut rest = raw.as_slice();
        assert_eq!(dec.decode(&mut rest), Err(FrameError::UnknownType(ATTACH)));
    }
}

#[test]
fn attach_after_a_request_is_refused_and_the_connection_goes_on() {
    // 1. After an answered request, ATTACH is refused BadMessage and the
    //    connection answers subsequent requests normally.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);
        assert!(rig.carrier.reads_affine());

        let mut req1 = Vec::new();
        frame::put_message(&mut req1, &Message::query(1, "get", "k", ""), usize::MAX).unwrap();
        rig.send_raw(&req1);
        assert_eq!(rig.gateway.take().len(), 1);
        rig.deliver(ok_answer(1, 0, Bytes::from_static(b"v1")));
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 1);

        let mut attach = Vec::new();
        frame::put_attach(&mut attach, 2).unwrap();
        rig.send_raw(&attach);
        assert_eq!(rig.carrier.pending_attach(), None);
        assert!(rig.gateway.attach_requests.is_empty());
        let (frames, eof) = rig.read_frames();
        assert!(!eof, "connection stays open after refused ATTACH");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, ATTACHED);
        let ans = Attached::parse(&frames[0].body).unwrap();
        assert_eq!(ans, Attached::refused(2, RefusalCode::BadMessage));

        let mut req2 = Vec::new();
        frame::put_message(&mut req2, &Message::query(2, "get", "k", ""), usize::MAX).unwrap();
        rig.send_raw(&req2);
        assert_eq!(rig.gateway.take().len(), 1);
        rig.deliver(ok_answer(2, 0, Bytes::from_static(b"v2")));
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 1);
    }

    // 2. While a request is in flight, ATTACH is refused BadMessage.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);
        let mut buf = Vec::new();
        frame::put_message(&mut buf, &Message::query(1, "get", "k", ""), usize::MAX).unwrap();
        frame::put_attach(&mut buf, 1).unwrap();
        rig.send_raw(&buf);
        assert_eq!(rig.gateway.take().len(), 1);
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 1);
        assert_eq!(
            Attached::parse(&frames[0].body).unwrap(),
            Attached::refused(1, RefusalCode::BadMessage)
        );
        rig.deliver(ok_answer(1, 0, Bytes::from_static(b"ok")));
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 1);
    }

    // 3. After a refused request, ATTACH is still refused BadMessage.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);
        rig.gateway.inner.refuse.push_back(Refusal::overloaded(5));
        let mut buf = Vec::new();
        frame::put_message(&mut buf, &Message::query(1, "get", "k", ""), usize::MAX).unwrap();
        frame::put_attach(&mut buf, 0).unwrap();
        rig.send_raw(&buf);
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 2);
        assert_eq!(
            Attached::parse(&frames[1].body).unwrap(),
            Attached::refused(0, RefusalCode::BadMessage)
        );
    }

    // 4. PING before ATTACH does not count as a request; second ATTACH (after
    //    success or after backend refusal) is refused BadMessage while staying open.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);
        let mut ping = Vec::new();
        frame::put_ping(&mut ping, b"hi").unwrap();
        rig.send_raw(&ping);
        let (frames, _) = rig.read_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, frame::PONG);

        let mut a1 = Vec::new();
        frame::put_attach(&mut a1, 3).unwrap();
        rig.send_raw(&a1);
        assert_eq!(rig.carrier.pending_attach(), Some(3));
        rig.finish_attach(Ok(AttachedLimits::default()));
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert!(Attached::parse(&frames[0].body).unwrap().is_ok());

        let mut a2 = Vec::new();
        frame::put_attach(&mut a2, 1).unwrap();
        rig.send_raw(&a2);
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(
            Attached::parse(&frames[0].body).unwrap(),
            Attached::refused(1, RefusalCode::BadMessage)
        );
        assert_eq!(rig.carrier.attached_partition(), Some(3));
    }

    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);
        rig.gateway.attach_results.push_back(Err(Refusal::new(
            RefusalCode::NotFound,
            "no such partition",
        )));
        let mut a1 = Vec::new();
        frame::put_attach(&mut a1, 99).unwrap();
        frame::put_attach(&mut a1, 0).unwrap();
        rig.send_raw(&a1);
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 2);
        assert_eq!(
            Attached::parse(&frames[0].body).unwrap(),
            Attached::refused(99, RefusalCode::NotFound)
        );
        assert_eq!(
            Attached::parse(&frames[1].body).unwrap(),
            Attached::refused(0, RefusalCode::BadMessage)
        );
        assert_eq!(rig.gateway.attach_requests, vec![99]);
    }
}

#[test]
fn after_attach_the_carrier_takes_no_frame_until_it_is_told_and_then_takes_the_rest_in_order() {
    // Adoption succeeds: pipelined PING + MESSAGE(1) + MESSAGE(2) in the same
    // write and MESSAGE(3) in a second write all wait behind ATTACH(2), idle
    // timeout does not fire while awaiting finish_attach, then ATTACHED comes
    // first and every buffered frame runs in order.
    {
        let config = WireConfig {
            idle_timeout: 5 * SECOND,
            ..WireConfig::default()
        };
        let mut rig = Rig::open(config, true, Some(8));
        let _ = rig.handshake(CAP_AFFINE);

        let mut burst = Vec::new();
        frame::put_attach(&mut burst, 2).unwrap();
        frame::put_ping(&mut burst, b"hold").unwrap();
        frame::put_message(&mut burst, &Message::query(1, "q", "k", "one"), usize::MAX).unwrap();
        frame::put_message(&mut burst, &Message::query(2, "q", "k", "two"), usize::MAX).unwrap();
        rig.send_raw(&burst);

        assert_eq!(rig.carrier.pending_attach(), Some(2));
        assert!(rig.gateway.take().is_empty(), "no message taken yet");
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert!(frames.is_empty(), "not even PONG sent before finish_attach");

        // Second write while pending, plus advancing well past idle_timeout.
        let mut extra = Vec::new();
        frame::put_message(
            &mut extra,
            &Message::query(3, "q", "k", "three"),
            usize::MAX,
        )
        .unwrap();
        rig.send_raw(&extra);
        rig.now += 60 * SECOND;
        rig.drive();
        assert!(!rig.carrier.is_done(), "idle timeout must wait for attach");
        assert_eq!(rig.carrier.pending_attach(), Some(2));
        assert!(rig.gateway.take().is_empty());
        assert!(rig.read_frames().0.is_empty());

        rig.finish_attach(Ok(AttachedLimits::default()));
        assert_eq!(rig.carrier.pending_attach(), None);
        assert_eq!(rig.carrier.attached_partition(), Some(2));

        let taken = rig.gateway.take();
        let ids: Vec<RequestId> = taken.iter().map(|m| m.request).collect();
        assert_eq!(ids, vec![1, 2, 3], "messages resumed in exact order");

        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 2, "ATTACHED then PONG");
        assert_eq!(frames[0].kind, ATTACHED);
        let attached = Attached::parse(&frames[0].body).unwrap();
        assert!(attached.is_ok());
        assert_eq!(attached.partition, 2);
        assert_eq!(frames[1].kind, frame::PONG);
        assert_eq!(&frames[1].body[..], b"hold");
    }

    // Adoption rollback (dock closed while moving): finish_attach(Err(Stopped))
    // sends ATTACHED(Stopped), keeps ordinary limits, and resumes held frames.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(8));
        let _ = rig.handshake(CAP_AFFINE);
        let before = *rig.carrier.limits();

        let mut burst = Vec::new();
        frame::put_attach(&mut burst, 5).unwrap();
        let big_payload = vec![b'x'; 80 * 1024];
        frame::put_message(
            &mut burst,
            &Message::command(1, "put", "k", big_payload),
            usize::MAX,
        )
        .unwrap();
        rig.send_raw(&burst);
        assert_eq!(rig.carrier.pending_attach(), Some(5));
        assert!(rig.gateway.take().is_empty());

        rig.finish_attach(Err(RefusalCode::Stopped));
        assert_eq!(rig.carrier.pending_attach(), None);
        assert_eq!(rig.carrier.attached_partition(), None);
        assert_eq!(*rig.carrier.limits(), before, "ordinary limits kept");
        assert_eq!(rig.gateway.take().len(), 1, "80 KiB command accepted");

        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 1);
        assert_eq!(
            Attached::parse(&frames[0].body).unwrap(),
            Attached::refused(5, RefusalCode::Stopped)
        );
    }
}

#[test]
fn frames_after_attached_are_held_to_the_attached_limits() {
    // 1. Intersecting limits never raises above a smaller hello limit.
    {
        let small = WireConfig {
            max_frame: 32 * 1024,
            max_batch_frame: 48 * 1024,
            max_batch_messages: 12,
            ..WireConfig::default()
        };
        let mut rig = Rig::open(small, true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);
        let mut b = Vec::new();
        frame::put_attach(&mut b, 0).unwrap();
        rig.send_raw(&b);
        rig.finish_attach(Ok(AttachedLimits::default()));
        let (frames, _) = rig.read_frames();
        let ans = Attached::parse(&frames[0].body).unwrap();
        assert_eq!(ans.max_frame, Some(32 * 1024));
        assert_eq!(ans.max_blob_frame, Some(0));
        assert_eq!(ans.max_batch_frame, Some(48 * 1024));
        assert_eq!(ans.max_batch, Some(12));
    }

    // 2. Default attached limits: pipelined >64 KiB MESSAGE refused TooLarge,
    //    repeated STORE_BLOB (<= 4 * 64 KiB) and LOAD_BLOB refused Unsupported
    //    alone, small command still answered, and >64 KiB reply arrives intact.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);

        let mut burst = Vec::new();
        frame::put_attach(&mut burst, 1).unwrap();
        // 80 KiB MESSAGE (> 64 KiB attached limit, <= 256 KiB oversize window).
        frame::put_message(
            &mut burst,
            &Message::command(1, "put", "k", vec![b'a'; 80 * 1024]),
            usize::MAX,
        )
        .unwrap();
        rig.send_raw(&burst);
        assert_eq!(rig.carrier.pending_attach(), Some(1));

        let requested = AttachedLimits {
            max_batch: 4,
            ..AttachedLimits::default()
        };
        rig.finish_attach(Ok(requested));
        assert!(rig.gateway.take().is_empty());

        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(frames.len(), 2);
        let ans = Attached::parse(&frames[0].body).unwrap();
        assert_eq!(ans.max_frame, Some(ATTACHED_MAX_FRAME as u64));
        assert_eq!(ans.max_blob_frame, Some(0));
        assert_eq!(ans.max_batch_frame, Some(ATTACHED_MAX_BATCH_FRAME as u64));
        assert_eq!(ans.max_batch, Some(4));
        match ClientEvent::parse(frames[1].clone()).unwrap() {
            ClientEvent::Outbound(out) => {
                assert_eq!(out.request, 1);
                assert!(matches!(
                    out.reply,
                    Reply::Refused(r) if r.code == RefusalCode::TooLarge
                ));
            }
            other => panic!("expected TooLarge refusal, got {other:?}"),
        }

        // Two STORE_BLOB frames (both <= 4 * 64 KiB) + one LOAD_BLOB are each
        // refused Unsupported alone (connection stays alive, blob_passed_over is
        // not tripped when max_blob_frame == 0).
        let mut blobs = Vec::new();
        frame::put_store_blob(&mut blobs, 2, b"", &[b'b'; 1024], usize::MAX).unwrap();
        frame::put_store_blob(&mut blobs, 3, b"", &[b'c'; 100 * 1024], usize::MAX).unwrap();
        frame::put_load_blob(&mut blobs, 4, b"", &sample_blob()).unwrap();
        frame::put_message(&mut blobs, &Message::query(5, "get", "k", ""), usize::MAX).unwrap();
        rig.send_raw(&blobs);

        let taken = rig.gateway.take();
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].request, 5);
        assert!(rig.gateway.inner.stored.is_empty());
        assert!(rig.gateway.inner.loaded.is_empty());

        // Deliver a 128 KiB reply (> 64 KiB attached inbound limit!).
        let big_reply = Bytes::from(vec![b'z'; 128 * 1024]);
        rig.deliver(ok_answer(5, 1, big_reply.clone()));

        let (frames, eof) = rig.read_frames();
        assert!(!eof, "connection stays alive after blob refusals");
        let mut events = Vec::new();
        for f in frames {
            if f.kind == frame::OUTBOUND_BATCH {
                let batch = frame::OutboundBatch::parse(f, &FrameLimits::default()).unwrap();
                for item in batch {
                    events.push(ClientEvent::Outbound(item.unwrap()));
                }
            } else {
                events.push(ClientEvent::parse(f).unwrap());
            }
        }
        assert_eq!(events.len(), 4);
        for (idx, expected_id) in [2u64, 3, 4].into_iter().enumerate() {
            match &events[idx] {
                ClientEvent::Outbound(out) => {
                    assert_eq!(out.request, expected_id);
                    assert!(
                        matches!(&out.reply, Reply::Refused(r) if r.code == RefusalCode::Unsupported),
                        "request {expected_id}: got {:?}",
                        out.reply
                    );
                }
                other => panic!("expected Refused(Unsupported), got {other:?}"),
            }
        }
        match &events[3] {
            ClientEvent::Outbound(out) => {
                assert_eq!(out.request, 5);
                assert!(matches!(&out.reply, Reply::Answer { body, .. } if body == &big_reply));
            }
            other => panic!("expected 128 KiB Answer, got {other:?}"),
        }

        // Frame batch count > attached max_batch (4) closes with GOAWAY(BadMessage).
        let msgs: Vec<Message> = (6..=10)
            .map(|id| Message::query(id, "q", "k", ""))
            .collect();
        let mut over_batch = Vec::new();
        frame::put_message_batch(&mut over_batch, b"", &msgs, &FrameLimits::default()).unwrap();
        rig.send_raw(&over_batch);
        let (frames, eof) = rig.read_frames();
        assert!(eof);
        assert!(matches!(
            ClientEvent::parse(frames[0].clone()).unwrap(),
            ClientEvent::GoAway {
                code: RefusalCode::BadMessage,
                ..
            }
        ));
    }

    // 3. MESSAGE > 4 * 64 KiB, MESSAGE_BATCH > 64 KiB, and STORE_BLOB > 4 * 64 KiB
    //    each end the attached connection with GOAWAY(BadMessage).
    let oversized_cases: [(&str, Vec<u8>); 3] = [
        ("MESSAGE > 4 * max_frame", {
            let mut b = Vec::new();
            frame::put_message(
                &mut b,
                &Message::command(1, "put", "k", vec![0u8; 4 * ATTACHED_MAX_FRAME + 64]),
                usize::MAX,
            )
            .unwrap();
            b
        }),
        ("MESSAGE_BATCH > max_batch_frame", {
            let msgs = [
                Message::command(1, "put", "k", vec![0u8; 40 * 1024]),
                Message::command(2, "put", "k", vec![0u8; 40 * 1024]),
            ];
            let mut b = Vec::new();
            frame::put_message_batch(&mut b, b"", &msgs, &FrameLimits::default()).unwrap();
            b
        }),
        ("STORE_BLOB > 4 * max_frame", {
            let mut b = Vec::new();
            let blob = vec![0u8; 4 * ATTACHED_MAX_FRAME + 64];
            frame::put_store_blob(&mut b, 1, b"", &blob, usize::MAX).unwrap();
            b
        }),
    ];
    for (label, bytes) in oversized_cases {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);
        let mut a = Vec::new();
        frame::put_attach(&mut a, 0).unwrap();
        rig.send_raw(&a);
        rig.finish_attach(Ok(AttachedLimits::default()));
        let _ = rig.read_frames();

        rig.send_raw(&bytes);
        let (frames, eof) = rig.read_frames();
        assert!(eof, "{label}: expected EOF");
        assert!(
            matches!(
                ClientEvent::parse(frames[0].clone()).unwrap(),
                ClientEvent::GoAway {
                    code: RefusalCode::BadMessage,
                    ..
                }
            ),
            "{label}: expected GOAWAY(BadMessage)"
        );
    }

    // 4. FrameLimits::attached caps max_batch at intake_burst.max(1) and 1024.
    let base = FrameLimits::default();
    assert_eq!(base.attached(0).max_batch, 1);
    assert_eq!(base.attached(64).max_batch, 64);
    assert_eq!(base.attached(5000).max_batch, ATTACHED_MAX_BATCH);
    assert_eq!(base.attached(64).max_frame, ATTACHED_MAX_FRAME);
    assert_eq!(base.attached(64).max_batch_frame, ATTACHED_MAX_BATCH_FRAME);
    assert_eq!(base.attached(64).max_blob_frame, 0);
}

#[test]
fn a_hello_with_the_new_bit_and_field_is_read_by_a_client_that_knows_neither() {
    // Build a raw HELLO frame containing CAP_AFFINE (bit 2), an unknown future
    // capability bit (1 << 30), field 9 (partitions = 8), plus unknown TLV
    // field 8 (unused id) and field 99.
    let mut body = Vec::new();
    body.push(VERSION);
    let caps = CAPABILITIES | CAP_AFFINE | (1u32 << 30);
    body.extend_from_slice(&caps.to_le_bytes());
    // field 1: max_frame = 65536 (varint: 0x80, 0x80, 0x04)
    body.extend_from_slice(&[1, 3, 0x80, 0x80, 0x04]);
    // field 8: unused/unknown 2-byte field (skipped cleanly)
    body.extend_from_slice(&[8, 2, 0x08, 0x00]);
    // field 9: partitions = 8
    body.extend_from_slice(&[9, 1, 8]);
    // field 99: future unknown field (skipped cleanly)
    body.extend_from_slice(&[99, 3, 0xDE, 0xAD, 0xBE]);
    let raw_hello = raw_frame(frame::HELLO, &body);

    // Default ClientCodec asks for neither CAP_AFFINE nor (1 << 30).
    let mut codec = ClientCodec::new(ClientConfig::default());
    codec.hello().unwrap();
    let n = codec.output().len();
    codec.advance(n);

    let mut rest = raw_hello.as_slice();
    assert_eq!(codec.receive(&mut rest), Ok(None));
    assert!(rest.is_empty());
    assert!(!codec.awaiting_hello());
    assert_eq!(codec.capabilities() & CAP_AFFINE, 0);
    assert_eq!(codec.capabilities() & (1u32 << 30), 0);
    assert!(!codec.reads_affine());
    let server = codec.server_hello().expect("parsed server hello");
    assert_eq!(server.partitions, Some(8));
    assert_eq!(server.max_frame, Some(65_536));

    // The server carrier also fills field 9 and CAP_AFFINE from Dispatch hooks
    // without modifying WireConfig::default().
    let mut rig = Rig::open(WireConfig::default(), true, Some(12));
    let hello = rig.handshake(0);
    assert_ne!(hello.capabilities & CAP_AFFINE, 0);
    assert_eq!(hello.partitions, Some(12));
    assert!(!rig.carrier.reads_affine());
}

#[test]
fn paused_input_stops_decoding_kept_frames_and_pushes_cannot_starve_reads() {
    let config = WireConfig {
        idle_timeout: 5 * SECOND,
        ..WireConfig::default()
    };
    let mut rig = Rig::open(config, true, Some(4));
    let _ = rig.handshake(CAP_AFFINE);

    // Open a subscription so continuous pushes can fill the outbound budget.
    let mut sub = Vec::new();
    frame::put_message(&mut sub, &Message::subscribe(1, "topic"), usize::MAX).unwrap();
    rig.send_raw(&sub);
    assert_eq!(rig.gateway.take().len(), 1);
    rig.deliver(Outbound {
        request: 1,
        reply: Reply::Subscribed {
            mark: Mark::whole(Position {
                partition: 0,
                lsn: Lsn(1),
            }),
        },
        promised: None,
    });
    let _ = rig.read_frames();

    // Part A: when `frame_decoded` trips the byte cap mid-chunk, subsequent
    // frames stay in `kept` and are NOT decoded while `input_paused()` is true.
    rig.gateway.decoded_bytes = 0;
    rig.gateway.decoded_frames = 0;
    rig.gateway.pause_after_bytes = Some(1);

    let mut two = Vec::new();
    frame::put_message(&mut two, &Message::query(2, "q", "k", "first"), usize::MAX).unwrap();
    frame::put_message(&mut two, &Message::query(3, "q", "k", "second"), usize::MAX).unwrap();
    rig.send_raw(&two);

    let first = rig.gateway.take();
    assert_eq!(first.len(), 1, "only the first frame decoded before pause");
    assert_eq!(first[0].request, 2);
    assert!(rig.gateway.paused);
    assert_eq!(rig.gateway.decoded_frames, 1);

    // Answer request 2 and drain output so `in_flight == 0` and
    // `pending_output == 0` throughout the paused turns (proving paused kept
    // input itself suppresses `idle_timeout`).
    rig.deliver(ok_answer(2, 0, Bytes::from_static(b"r2")));
    let _ = rig.read_frames();

    // Continuous pushes arrive across 3 paused turns (client drains socket so
    // pending_output stays low). No second request is decoded and idle_timeout
    // does not close the connection because kept bytes are paused.
    const READ_SHARE_PERIOD: u64 = 4;
    for turn in 1..READ_SHARE_PERIOD {
        rig.now += 10 * SECOND;
        rig.deliver(Outbound {
            request: 1,
            reply: Reply::Push {
                topic: Bytes::from_static(b"topic"),
                place: Place::whole(Position {
                    partition: 0,
                    lsn: Lsn(1 + turn),
                }),
                body: Bytes::from_static(b"push-payload"),
            },
            promised: None,
        });
        rig.drive();
        assert!(!rig.carrier.is_done(), "paused kept input suppresses idle");
        assert!(
            rig.gateway.take().is_empty(),
            "turn {turn}: paused carrier must not decode kept frame"
        );
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert!(!frames.is_empty(), "turn {turn}: push still flushed");
    }

    // Turn 4 reserves a read share (`paused = false`) with NO new Readable
    // event: the kept request (id 3) is decoded immediately on drive().
    rig.gateway.pause_after_bytes = None;
    rig.gateway.paused = false;
    rig.drive();
    let second = rig.gateway.take();
    assert_eq!(second.len(), 1, "kept request decoded on unpaused turn");
    assert_eq!(second[0].request, 3);
    rig.deliver(ok_answer(3, 0, Bytes::from_static(b"r3")));
    let _ = rig.read_frames();

    // Part B: with a fresh request still sitting in the transport pipe (not yet
    // read into `kept`) while pushes run continuously on paused turns, unpausing
    // on the scheduled turn reads it WITHOUT any new ConnEvent::Readable.
    rig.gateway.paused = true;
    let mut third_frame = Vec::new();
    frame::put_message(
        &mut third_frame,
        &Message::query(4, "q", "k", "third"),
        usize::MAX,
    )
    .unwrap();
    rig.client.write_all(S, &third_frame);

    for turn in 1..READ_SHARE_PERIOD {
        rig.now += 10 * SECOND;
        rig.deliver(Outbound {
            request: 1,
            reply: Reply::Push {
                topic: Bytes::from_static(b"topic"),
                place: Place::whole(Position {
                    partition: 0,
                    lsn: Lsn(10 + turn),
                }),
                body: Bytes::from_static(b"push-payload"),
            },
            promised: None,
        });
        rig.drive();
        assert!(!rig.carrier.is_done(), "paused readable suppresses idle");
        assert!(rig.gateway.take().is_empty(), "turn {turn}: stayed paused");
        let _ = rig.read_frames();
    }

    // Release pause with zero new socket writes or Readable events.
    rig.gateway.paused = false;
    rig.drive();
    let third = rig.gateway.take();
    assert_eq!(
        third.len(),
        1,
        "socket request read within {READ_SHARE_PERIOD} turns without new Readable"
    );
    assert_eq!(third[0].request, 4);
}

#[test]
fn client_codec_attach_round_trip_and_strict_validation() {
    // Asking only for CAP_AFFINE does not inflate inbound limits by PROMISED_EXTRA.
    let cfg = ClientConfig::default();
    let mut codec = ClientCodec::asking(cfg.clone(), CAP_AFFINE);
    // Attach refused before hello is answered.
    assert!(matches!(codec.attach(0), Err(ClientError::Request(_))));
    codec.hello().unwrap();
    let mut rig = Rig::open(WireConfig::default(), true, Some(4));
    let n = codec.output().len();
    rig.send_raw(codec.output());
    codec.advance(n);

    let (hello_bytes, _) = rig.client.read_available(S).unwrap();
    let mut rest = hello_bytes.as_slice();
    assert_eq!(codec.receive(&mut rest), Ok(None));
    assert!(codec.reads_affine());
    assert_eq!(codec.capabilities() & CAP_PROMISE, 0);

    // Send ATTACH(2); while awaiting ATTACHED, no other frame may be queued.
    codec.attach(2).unwrap();
    assert!(codec.awaiting_attach());
    assert!(matches!(
        codec.request(Message::query(1, "q", "k", "")),
        Err(ClientError::Request(_))
    ));
    assert!(matches!(codec.ping(b"x"), Err(ClientError::Request(_))));
    assert!(matches!(codec.attach(2), Err(ClientError::Request(_))));

    let n = codec.output().len();
    rig.send_raw(codec.output());
    codec.advance(n);
    assert_eq!(rig.carrier.pending_attach(), Some(2));
    rig.finish_attach(Ok(AttachedLimits::default()));

    let (attached_bytes, _) = rig.client.read_available(S).unwrap();
    let mut rest = attached_bytes.as_slice();
    assert_eq!(codec.receive(&mut rest), Ok(None));
    assert!(!codec.awaiting_attach());
    assert_eq!(codec.attached_partition(), Some(2));
    assert_eq!(codec.limits().max_frame, ATTACHED_MAX_FRAME);
    assert_eq!(codec.limits().max_blob_frame, 0);
    assert_eq!(codec.limits().max_batch_frame, ATTACHED_MAX_BATCH_FRAME);
    assert_eq!(codec.limits().max_batch, ATTACHED_MAX_BATCH);

    // Second attach, store_blob, and load_blob are rejected locally.
    assert!(matches!(codec.attach(2), Err(ClientError::Request(_))));
    assert!(matches!(
        codec.store_blob(b"abc"),
        Err(ClientError::Request(_))
    ));
    assert!(matches!(
        codec.load_blob(&sample_blob()),
        Err(ClientError::Request(_))
    ));

    // Large reply (> 64 KiB) is still decoded by ClientCodec because `takes`
    // stays at the pre-attach limit.
    let req_id = codec.request(Message::query(0, "q", "k", "")).unwrap();
    let n = codec.output().len();
    rig.send_raw(codec.output());
    codec.advance(n);
    assert_eq!(rig.gateway.take().len(), 1);
    let large = Bytes::from(vec![b'r'; 128 * 1024]);
    rig.deliver(ok_answer(req_id, 2, large.clone()));
    let (reply_bytes, _) = rig.client.read_available(S).unwrap();
    let mut rest = reply_bytes.as_slice();
    assert_eq!(
        codec.receive(&mut rest),
        Ok(Some(ClientEvent::Outbound(ok_answer(req_id, 2, large))))
    );

    // Unsolicited ATTACHED is a protocol error.
    let mut extra = Vec::new();
    frame::put_attached(&mut extra, &Attached::ok(2, FrameLimits::default())).unwrap();
    let mut rest = extra.as_slice();
    assert!(matches!(
        codec.receive(&mut rest),
        Err(ClientError::Protocol(FrameError::BadBody { .. }))
    ));

    // Mismatched partition in ATTACHED is a protocol error.
    let mut mismatch = ClientCodec::asking(cfg.clone(), CAP_AFFINE);
    mismatch.hello().unwrap();
    let mut sh = ServerHello::new();
    sh.capabilities |= CAP_AFFINE;
    let mut sh_bytes = Vec::new();
    frame::put_server_hello(&mut sh_bytes, &sh).unwrap();
    let mut rest = sh_bytes.as_slice();
    assert_eq!(mismatch.receive(&mut rest), Ok(None));
    mismatch.attach(3).unwrap();
    let mut wrong = Vec::new();
    frame::put_attached(&mut wrong, &Attached::refused(4, RefusalCode::Stopped)).unwrap();
    let mut rest = wrong.as_slice();
    assert!(matches!(
        mismatch.receive(&mut rest),
        Err(ClientError::Protocol(FrameError::BadBody { .. }))
    ));

    // ClientCodec::attach rejected after a request was already sent.
    let mut after_req = ClientCodec::asking(cfg, CAP_AFFINE);
    after_req.hello().unwrap();
    let mut rest = sh_bytes.as_slice();
    assert_eq!(after_req.receive(&mut rest), Ok(None));
    after_req.request(Message::query(0, "q", "k", "")).unwrap();
    assert!(matches!(after_req.attach(0), Err(ClientError::Request(_))));

    // Strict parser edge cases for ATTACH and ATTACHED.
    for bad in [
        &[][..],
        &[0x80, 0x00][..],
        &[0x01, 0x00][..],
        &[0x80, 0x80, 0x80, 0x80, 0x10][..],
    ] {
        let f = Frame {
            kind: ATTACH,
            body: Bytes::copy_from_slice(bad),
        };
        assert!(
            matches!(
                ClientFrame::parse_with(f, &FrameLimits::default()),
                Err(FrameError::BadBody { .. })
            ),
            "bad ATTACH {bad:x?}"
        );
    }
    let unknown_code = Attached::parse(&[200, 7]).unwrap();
    assert_eq!(unknown_code.refusal, Some(RefusalCode::Unknown));
    assert_eq!(unknown_code.partition, 7);
    assert!(matches!(
        ClientEvent::parse(Frame {
            kind: ATTACHED,
            body: Bytes::from_static(&[0, 0]),
        }),
        Err(FrameError::BadBody { .. })
    ));
}

#[test]
fn attach_on_quic_or_draining_keeps_connection_open() {
    // QUIC transport: refused Unsupported, connection stays open.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        rig.server.info_mut().transport = Transport::Quic;
        let _ = rig.handshake(CAP_AFFINE);
        let mut a = Vec::new();
        frame::put_attach(&mut a, 0).unwrap();
        rig.send_raw(&a);
        assert_eq!(rig.carrier.pending_attach(), None);
        assert!(rig.gateway.attach_requests.is_empty());
        let (frames, eof) = rig.read_frames();
        assert!(!eof);
        assert_eq!(
            Attached::parse(&frames[0].body).unwrap(),
            Attached::refused(0, RefusalCode::Unsupported)
        );
    }

    // Draining connection (with an in-flight request): ATTACH is refused
    // ShuttingDown while the connection stays open to answer the in-flight request.
    {
        let mut rig = Rig::open(WireConfig::default(), true, Some(4));
        let _ = rig.handshake(CAP_AFFINE);
        let mut req = Vec::new();
        frame::put_message(&mut req, &Message::query(1, "q", "k", ""), usize::MAX).unwrap();
        rig.send_raw(&req);
        assert_eq!(rig.gateway.take().len(), 1);
        assert!(
            rig.carrier
                .shutdown(&mut rig.server, &mut rig.gateway, rig.now)
        );
        let mut a = Vec::new();
        frame::put_attach(&mut a, 0).unwrap();
        rig.send_raw(&a);
        let (frames, eof) = rig.read_frames();
        assert!(!eof, "draining connection waits for in-flight request");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].kind, ATTACHED);
        assert_eq!(
            Attached::parse(&frames[0].body).unwrap(),
            Attached::refused(0, RefusalCode::ShuttingDown)
        );
        rig.deliver(ok_answer(1, 0, Bytes::from_static(b"done")));
        let (frames, eof) = rig.read_frames();
        assert!(
            eof,
            "connection finishes once in-flight request is answered"
        );
        assert!(!frames.is_empty());
    }
}
